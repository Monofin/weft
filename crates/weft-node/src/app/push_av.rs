//! The Push AV Stream Transport cluster (App 11.7): uploads of a
//! camera's streams to a server, started by a trigger (a command, motion,
//! or always).
//!
//! The node keeps the allocated transports (persistently), checks every
//! request against the camera's streams, privacy modes, zones and the
//! time, runs the triggers (the motion time control, blind periods,
//! five-minute CMAF sessions, expiry) and numbers the CMAF sessions. The
//! application uploads: it gets [`Action`]s to start and stop each
//! recording, and the transports' options; [`cmaf`] names the uploads.
//! It reports motion with [`Activity::Motion`](super::camera::Activity).
//!
//! The TLS endpoints a transport uploads through belong to the TLS Client
//! Management cluster (Core 14); the node asks the application about them
//! through [`Config::tls_endpoints`], and tells it of each transport
//! that starts or stops using one ([`Action::Allocated`],
//! [`Action::Deallocated`]), for the endpoint's ReferenceCount.

use std::collections::BTreeMap;
use std::sync::Arc;

use weft_im::engine::model::Invoked;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, EventDef, FeatureDef, InstanceConfig,
    Privilege, Response, quality,
};
use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_im::{Status, StatusIB};
use weft_tlv::{Element, Value};

use super::camera::{self, Action as CameraAction, Activity, AvState, usage};
use super::{Call, Effect, Out, Part, WallClock, ctx, status};
use crate::clusters::basic_information::event_def;
use crate::clusters::{enum8, ev, f, octstr};

/// Cluster ID (App 11.7.5).
pub const ID: u32 = 0x0555;
/// ClusterRevision (App 11.7.3).
pub const REVISION: u16 = 2;

/// Feature bits (App 11.7.6).
pub mod feature {
    /// PerZoneSensitivity (PERZONESENS).
    pub const PER_ZONE_SENSITIVITY: u32 = 1 << 0;
    /// Metadata (METADATA), provisional.
    #[cfg(feature = "provisional")]
    pub const METADATA: u32 = 1 << 1;
}

/// Attribute IDs (App 11.7.9).
pub mod attr {
    #![allow(missing_docs)]
    pub const SUPPORTED_FORMATS: u32 = 0x0000;
    pub const CURRENT_CONNECTIONS: u32 = 0x0001;
}

/// Command IDs (App 11.7.10).
pub mod cmd {
    #![allow(missing_docs)]
    pub const ALLOCATE_PUSH_TRANSPORT: u32 = 0x00;
    pub const ALLOCATE_PUSH_TRANSPORT_RESPONSE: u32 = 0x01;
    pub const DEALLOCATE_PUSH_TRANSPORT: u32 = 0x02;
    pub const MODIFY_PUSH_TRANSPORT: u32 = 0x03;
    pub const SET_TRANSPORT_STATUS: u32 = 0x04;
    pub const MANUALLY_TRIGGER_TRANSPORT: u32 = 0x05;
    pub const FIND_TRANSPORT: u32 = 0x06;
    pub const FIND_TRANSPORT_RESPONSE: u32 = 0x07;
}

/// Event IDs (App 11.7.11).
pub mod event {
    #![allow(missing_docs)]
    pub const PUSH_TRANSPORT_BEGIN: u32 = 0x00;
    pub const PUSH_TRANSPORT_END: u32 = 0x01;
}

/// StatusCodeEnum (App 11.7.8.1).
pub mod code {
    #![allow(missing_docs)]
    pub const INVALID_TLS_ENDPOINT: u8 = 0x02;
    pub const INVALID_STREAM: u8 = 0x03;
    pub const INVALID_URL: u8 = 0x04;
    pub const INVALID_ZONE: u8 = 0x05;
    pub const INVALID_COMBINATION: u8 = 0x06;
    pub const INVALID_TRIGGER_TYPE: u8 = 0x07;
    pub const INVALID_TRANSPORT_STATUS: u8 = 0x08;
    pub const INVALID_OPTIONS: u8 = 0x09;
    pub const INVALID_STREAM_USAGE: u8 = 0x0A;
    pub const INVALID_TIME: u8 = 0x0B;
    pub const INVALID_PRE_ROLL_LENGTH: u8 = 0x0C;
    pub const DUPLICATE_STREAM_VALUES: u8 = 0x0D;
}

/// ContainerFormatEnum CMAF (App 11.7.7.3).
pub const CONTAINER_CMAF: u8 = 0;
/// IngestMethodsEnum CMAFIngest (App 11.7.7.4).
pub const INGEST_CMAF: u8 = 0;
/// CMAFInterfaceEnum Interface1 (App 11.7.7.7).
pub const CMAF_INTERFACE_1: u8 = 0;
/// CMAFInterfaceEnum Interface2DASH (App 11.7.7.7), provisional.
#[cfg(feature = "provisional")]
pub const CMAF_INTERFACE_2_DASH: u8 = 1;
/// CMAFInterfaceEnum Interface2HLS (App 11.7.7.7), provisional.
#[cfg(feature = "provisional")]
pub const CMAF_INTERFACE_2_HLS: u8 = 2;
/// The longest a CMAF session lasts, in milliseconds (App 11.7.1.6).
pub const SESSION_MS: u64 = 5 * 60 * 1000;
/// The motion sensitivity used when none is given and the endpoint has
/// no Zone Management cluster (App 11.7.7.13.3).
pub const DEFAULT_SENSITIVITY: u8 = 10;

/// TransportTriggerTypeEnum (App 11.7.7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TriggerType {
    /// Command: only by a command.
    Command = 0,
    /// Motion: by motion detection or a command.
    Motion = 1,
    /// Continuous: always, while the transport is Active.
    Continuous = 2,
}

impl TriggerType {
    fn from_u64(v: u64) -> Option<Self> {
        match v {
            0 => Some(Self::Command),
            1 => Some(Self::Motion),
            2 => Some(Self::Continuous),
            _ => None,
        }
    }
}

/// TransportStatusEnum (App 11.7.7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportStatus {
    /// Active: the transport can transport.
    Active = 0,
    /// Inactive: it cannot.
    Inactive = 1,
}

/// TriggerActivationReasonEnum (App 11.7.7.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActivationReason {
    /// UserInitiated.
    UserInitiated = 0,
    /// Automation.
    Automation = 1,
    /// Emergency.
    Emergency = 2,
    /// DoorbellPressed.
    DoorbellPressed = 3,
}

impl ActivationReason {
    fn from_u64(v: u64) -> Option<Self> {
        match v {
            0 => Some(Self::UserInitiated),
            1 => Some(Self::Automation),
            2 => Some(Self::Emergency),
            3 => Some(Self::DoorbellPressed),
            _ => None,
        }
    }
}

/// A supported combination of container format and ingest method
/// (SupportedFormatStruct, App 11.7.7.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SupportedFormat {
    /// ContainerFormat (ContainerFormatEnum).
    pub container_format: u8,
    /// IngestMethod (IngestMethodsEnum).
    pub ingest_method: u8,
}

/// A stream of a transport, with its name: the CMAF track name
/// (VideoStreamStruct and AudioStreamStruct, App 11.7.7.8, 11.7.7.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedStream {
    /// VideoStreamName or AudioStreamName, 1 to 16 bytes.
    pub name: String,
    /// VideoStreamID or AudioStreamID.
    pub id: u16,
}

/// CMAFContainerOptionsStruct (App 11.7.7.10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CmafOptions {
    /// CMAFInterface (CMAFInterfaceEnum).
    pub interface: u8,
    /// SegmentDuration, in milliseconds.
    pub segment_duration: u16,
    /// ChunkDuration, in milliseconds; 0 for no chunks.
    pub chunk_duration: u16,
    /// MetadataEnabled (provisional): AVMetadataStruct metadata tracks and
    /// boxes may go into the segments; without it they SHALL NOT
    /// (App 11.7.7.10.6).
    #[cfg(feature = "provisional")]
    pub metadata_enabled: bool,
}

impl CmafOptions {
    /// The segment duration a client is advised to ask for, in
    /// milliseconds (App 11.7.7.10.2).
    pub const RECOMMENDED_SEGMENT_MS: u16 = 4000;

    /// Options without chunks, with the advised segment duration.
    pub fn recommended(interface: u8) -> Self {
        Self {
            interface,
            segment_duration: Self::RECOMMENDED_SEGMENT_MS,
            chunk_duration: 0,
            #[cfg(feature = "provisional")]
            metadata_enabled: false,
        }
    }

    /// Options cutting each segment into `parts` chunks, the advised
    /// half, quarter or eighth of a segment (App 11.7.7.10.3); `None` for
    /// another number of parts or a segment they do not divide evenly.
    pub fn chunked(interface: u8, segment_duration: u16, parts: u16) -> Option<Self> {
        if ![2, 4, 8].contains(&parts) || !segment_duration.is_multiple_of(parts) {
            return None;
        }
        Some(Self {
            interface,
            segment_duration,
            chunk_duration: segment_duration / parts,
            #[cfg(feature = "provisional")]
            metadata_enabled: false,
        })
    }

    /// The chunk duration, if the uploads are chunked: a ChunkDuration of
    /// 0 means whole segments (App 11.7.7.10.3).
    pub fn chunk(&self) -> Option<u16> {
        (self.chunk_duration != 0).then_some(self.chunk_duration)
    }

    /// Whether the chunks divide the segment evenly and each holds a whole
    /// number of video frames at `video_fps` and of audio frames of
    /// `audio_frame_us` microseconds (App 11.7.7.10.3). Unchunked options
    /// always do.
    pub fn chunks_align(&self, video_fps: u16, audio_frame_us: u32) -> bool {
        let Some(c) = self.chunk() else {
            return true;
        };
        let us = u64::from(c) * 1000;
        self.segment_duration.is_multiple_of(c)
            && video_fps != 0
            && (u64::from(c) * u64::from(video_fps)) % 1000 == 0
            && audio_frame_us != 0
            && us % u64::from(audio_frame_us) == 0
    }
}

/// The MaxPreRollLen a client is advised to ask for with segments of
/// `segment_duration` ms: two segments, so that a whole one is always
/// there to upload (App 11.7.7.10.6).
pub fn recommended_pre_roll(segment_duration: u16) -> u16 {
    segment_duration.saturating_mul(2)
}

/// ContainerOptionsStruct (App 11.7.7.11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerOptions {
    /// ContainerType (ContainerFormatEnum).
    pub container_type: u8,
    /// CMAFContainerOptions, for CMAF.
    pub cmaf: Option<CmafOptions>,
}

/// A zone of a motion trigger (TransportZoneOptionsStruct, App
/// 11.7.7.12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneOptions {
    /// Zone: a motion zone, or `None` for motion outside every zone.
    pub zone: Option<u16>,
    /// Sensitivity, with PerZoneSensitivity.
    pub sensitivity: Option<u8>,
}

/// TransportMotionTriggerTimeControlStruct (App 11.7.7.14).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeControl {
    /// InitialDuration, in seconds.
    pub initial: u16,
    /// AugmentationDuration, in seconds.
    pub augmentation: u16,
    /// MaxDuration, in seconds.
    pub max: u32,
    /// BlindDuration, in seconds.
    pub blind: u16,
}

/// TransportTriggerOptionsStruct (App 11.7.7.13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TriggerOptions {
    /// TriggerType.
    pub trigger_type: TriggerType,
    /// MotionZones: `None` when null or not given.
    pub motion_zones: Option<Vec<ZoneOptions>>,
    /// MotionSensitivity: `None` when null or not given.
    pub motion_sensitivity: Option<u8>,
    /// MotionTimeControl.
    pub motion_time_control: Option<TimeControl>,
    /// MaxPreRollLen, in milliseconds.
    pub max_pre_roll_len: Option<u16>,
}

/// TransportOptionsStruct (App 11.7.7.15).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportOptions {
    /// StreamUsage (StreamUsageEnum).
    pub stream_usage: u8,
    /// TLSEndpointID.
    pub tls_endpoint: u16,
    /// URL: the CMAF publishing_point_URL.
    pub url: String,
    /// TriggerOptions.
    pub trigger: TriggerOptions,
    /// IngestMethod (IngestMethodsEnum).
    pub ingest_method: u8,
    /// ContainerOptions.
    pub container: ContainerOptions,
    /// ExpiryTime: seconds the allocation lives; `None` for ever.
    pub expiry_time: Option<u32>,
    /// VideoStreams.
    pub video_streams: Vec<NamedStream>,
    /// AudioStreams.
    pub audio_streams: Vec<NamedStream>,
}

/// An allocated transport, as the application uploads through it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transport {
    /// ConnectionID.
    pub connection: u16,
    /// The fabric that allocated it.
    pub fabric: u8,
    /// TransportStatus.
    pub status: TransportStatus,
    /// TransportOptions.
    pub options: TransportOptions,
    /// The motion sensitivity the trigger uses without per-zone
    /// sensitivities: MotionSensitivity, else the Zone Management
    /// cluster's Sensitivity, else 10 (App 11.7.7.13.3).
    pub motion_sensitivity: u8,
}

/// What the application is to do for the Push AV Stream Transport
/// cluster.
#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    /// A transport was allocated: the TLS endpoint it uses has one more
    /// user.
    Allocated(Transport),
    /// A transport's options changed; `old_tls_endpoint` is the endpoint
    /// it used before, which has one user fewer if it differs.
    Modified {
        /// The transport as it now is.
        transport: Transport,
        /// The TLSEndpointID before.
        old_tls_endpoint: u16,
    },
    /// A transport was deallocated (by a command, by expiry, or with its
    /// fabric): the TLS endpoint it used has one user fewer.
    Deallocated {
        /// ConnectionID.
        connection: u16,
        /// TLSEndpointID.
        tls_endpoint: u16,
    },
    /// Start uploading a recording: CMAF session `session_number` of the
    /// transport, with up to `max_pre_roll_len` milliseconds before the
    /// trigger point.
    Start {
        /// ConnectionID.
        connection: u16,
        /// The CMAF SessionNumber.
        session_number: u64,
        /// The type of trigger that started it (Command for a manual
        /// trigger).
        trigger: TriggerType,
        /// ActivationReason, for a manual trigger.
        reason: Option<ActivationReason>,
        /// MaxPreRollLen, in milliseconds (0 for none).
        max_pre_roll_len: u16,
        /// UserDefined metadata of a manual trigger (provisional Metadata
        /// feature), for the UserDefined field of the recording's
        /// AVMetadataStruct (App 11.2.6.14.4).
        #[cfg(feature = "provisional")]
        user_defined: Option<Vec<u8>>,
    },
    /// Stop uploading the recording: finish it (its last segment, the
    /// closing uploads of the container), or, when `cancel`, drop what is
    /// queued and cancel the uploads in progress first (App 11.7.10.5.3).
    /// A motion or command session is to hold two segments at least
    /// (App 11.7.1.6): when the trigger's time control ends it sooner,
    /// the uploader fills it out from the pre-roll it kept.
    Stop {
        /// ConnectionID.
        connection: u16,
        /// The CMAF SessionNumber.
        session_number: u64,
        /// Whether the transport was set Inactive or went.
        cancel: bool,
    },
}

/// Whether a TLS endpoint can carry uploads for a fabric: the answer of
/// the TLS Client Management cluster's ProvisionedEndpoints (Core 14).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsEndpoint {
    /// No such endpoint.
    Missing,
    /// It belongs to another fabric.
    OtherFabric,
    /// It has no client certificate (a null CCDID).
    NoCertificate,
    /// It can be used.
    Valid,
}

/// The application's view of the TLS Client Management cluster: the state
/// of TLSEndpointID `endpoint` for the accessing fabric `fabric`.
pub type TlsEndpoints = Arc<dyn Fn(u8, u16) -> TlsEndpoint + Send + Sync>;

/// A Push AV Stream Transport cluster's configuration.
#[derive(Clone)]
pub struct Config {
    /// PerZoneSensitivity.
    pub per_zone_sensitivity: bool,
    /// SupportedFormats: at least CMAF with CMAFIngest.
    pub supported_formats: Vec<SupportedFormat>,
    /// The TLS endpoints the node can see.
    pub tls_endpoints: TlsEndpoints,
    /// Metadata (provisional): CMAF uploads may carry AVMetadataStruct
    /// metadata, per transport, and a manual trigger may give user
    /// defined metadata for the recording (App 11.7.6.2).
    #[cfg(feature = "provisional")]
    pub metadata: bool,
}

impl Config {
    /// CMAF with CMAFIngest only, a single motion sensitivity, and the
    /// TLS endpoints as `tls_endpoints` tells.
    pub fn new(tls_endpoints: TlsEndpoints) -> Self {
        Self {
            per_zone_sensitivity: false,
            supported_formats: vec![SupportedFormat {
                container_format: CONTAINER_CMAF,
                ingest_method: INGEST_CMAF,
            }],
            tls_endpoints,
            #[cfg(feature = "provisional")]
            metadata: false,
        }
    }
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("per_zone_sensitivity", &self.per_zone_sensitivity)
            .field("supported_formats", &self.supported_formats)
            .finish_non_exhaustive()
    }
}

/// Naming the uploads of a CMAF transport (App 11.7.1.2 to 11.7.1.5).
pub mod cmaf {
    /// The first SegmentNumber of each track in each session.
    pub const FIRST_SEGMENT: u16 = 1001;

    /// The session_name of CMAF session `session_number`.
    pub fn session_name(session_number: u64) -> String {
        format!("session_{session_number}")
    }

    /// The extended path of a segment, after the publishing_point_URL:
    /// session_name/track_name/segment_name.
    pub fn segment_path(session_number: u64, track: &str, segment: u16) -> String {
        format!(
            "{}/{track}/segment_{segment}.m4s",
            session_name(session_number)
        )
    }

    /// The extended path of a track's init segment.
    pub fn init_path(session_number: u64, track: &str) -> String {
        format!("{}/{track}/{track}.init", session_name(session_number))
    }

    /// The POST_URL of a segment: the publishing_point_URL (which ends
    /// with a slash) and the segment's extended path.
    pub fn post_url(
        publishing_point: &str,
        session_number: u64,
        track: &str,
        segment: u16,
    ) -> String {
        format!(
            "{publishing_point}{}",
            segment_path(session_number, track, segment)
        )
    }

    /// The SegmentNumber of a track within a session: 1001 for the
    /// first segment, then one more for each.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Track {
        next: u16,
    }

    impl Default for Track {
        fn default() -> Self {
            Self {
                next: FIRST_SEGMENT,
            }
        }
    }

    impl Track {
        /// A track at the start of a session.
        pub fn new() -> Self {
            Self::default()
        }

        /// The number of the next segment, counted.
        pub fn next_segment(&mut self) -> u16 {
            let n = self.next;
            self.next = self.next.wrapping_add(1);
            n
        }
    }

    /// What metadata tracks in CMAF segments use (App 11.7.7.10.6),
    /// provisional: the codec type, the content type and the URI.
    #[cfg(feature = "provisional")]
    pub mod metadata {
        /// The codec type of a metadata track.
        pub const CODEC: &str = "urim";
        /// The content type of a metadata track.
        pub const CONTENT_TYPE: &str = "meta";
        /// The URI naming AVMetadataStruct TLV content.
        pub const URI: &str = crate::app::camera_av_stream::AV_METADATA_URN;
    }

    /// The Interface-2 uploads (App 11.7.1.8), provisional: the DASH
    /// manifest or the HLS playlists of a session, and the order they go
    /// up in among the segments.
    ///
    /// A [`Session`] says, step by step, which file goes up next and what
    /// it holds; the application does the HTTP. The segment paths are
    /// those of Interface-1 ([`super::segment_path`], [`super::init_path`]).
    #[cfg(feature = "provisional")]
    pub mod interface2 {
        use std::fmt::Write as _;

        use super::{FIRST_SEGMENT, init_path, segment_path, session_name};
        use crate::app::push_av::{CMAF_INTERFACE_2_DASH, CMAF_INTERFACE_2_HLS};

        /// The HTTP header carrying a HLS segment's duration.
        pub const EXTINF_HEADER: &str = "X-EXTINF-duration";

        /// Which of the two Interface-2 flavours a session uses.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Mode {
            /// Interface2DASH.
            Dash,
            /// Interface2HLS.
            Hls,
        }

        impl Mode {
            /// The mode of a CMAFInterfaceEnum value; `None` for Interface-1.
            pub fn from_interface(interface: u8) -> Option<Self> {
                match interface {
                    CMAF_INTERFACE_2_DASH => Some(Self::Dash),
                    CMAF_INTERFACE_2_HLS => Some(Self::Hls),
                    _ => None,
                }
            }
        }

        /// What a track carries.
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub enum Content {
            /// Video, of this size in pixels.
            Video {
                /// Width.
                width: u16,
                /// Height.
                height: u16,
            },
            /// Audio, at this sample rate.
            Audio {
                /// Samples per second.
                sample_rate: u32,
            },
            /// Timed AVMetadataStruct metadata (DASH only: HLS has no
            /// rendition type for it, so metadata goes there in boxes).
            Metadata,
        }

        /// A track of the session.
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct Track {
            /// The track_name: the stream's name.
            pub name: String,
            /// What it carries.
            pub content: Content,
            /// The RFC 6381 codecs string (ignored for metadata, which
            /// uses its own codec type).
            pub codecs: String,
            /// The peak bit rate, bits per second.
            pub bandwidth: u32,
        }

        /// A file to upload, relative to the publishing point.
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct Upload {
            /// Its extended path.
            pub path: String,
            /// The manifest or playlist text; `None` for media the
            /// application has (an init segment or a segment).
            pub body: Option<String>,
            /// Extra HTTP headers.
            pub headers: Vec<(&'static str, String)>,
        }

        impl Upload {
            fn file(path: String, body: String) -> Self {
                Self {
                    path,
                    body: Some(body),
                    headers: Vec::new(),
                }
            }

            fn media(path: String) -> Self {
                Self {
                    path,
                    body: None,
                    headers: Vec::new(),
                }
            }
        }

        /// What went wrong in the order of a session's uploads.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum OrderError {
            /// The first manifest or playlist has not finished uploading.
            NotStarted,
            /// No such track in the session.
            NoTrack,
            /// The track has not started, or has finished.
            TrackNotRunning,
            /// A HLS session cannot list a metadata track.
            MetadataInHls,
            /// A session needs a track.
            NoTracks,
            /// Timed metadata takes a single track.
            MetadataTracks,
        }

        #[derive(Clone, Debug, PartialEq, Eq)]
        enum TrackState {
            Waiting,
            Running(Vec<u32>),
            Done(Vec<u32>),
        }

        /// The uploads of one Interface-2 session, in their order.
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct Session {
            mode: Mode,
            number: u64,
            tracks: Vec<Track>,
            state: Vec<TrackState>,
            segment_ms: u16,
            availability_start: String,
            started: bool,
        }

        impl Session {
            /// A session numbered `number` of these tracks, with
            /// segments of `segment_ms` milliseconds; a DASH manifest
            /// names `availability_start` (xs:dateTime, UTC) as its
            /// availabilityStartTime.
            pub fn new(
                mode: Mode,
                number: u64,
                tracks: Vec<Track>,
                segment_ms: u16,
                availability_start: &str,
            ) -> Result<Self, OrderError> {
                if tracks.is_empty() {
                    return Err(OrderError::NoTracks);
                }
                if mode == Mode::Hls && tracks.iter().any(|t| t.content == Content::Metadata) {
                    return Err(OrderError::MetadataInHls);
                }
                if tracks
                    .iter()
                    .filter(|t| t.content == Content::Metadata)
                    .count()
                    > 1
                {
                    return Err(OrderError::MetadataTracks);
                }
                Ok(Self {
                    mode,
                    number,
                    state: vec![TrackState::Waiting; tracks.len()],
                    tracks,
                    segment_ms,
                    availability_start: availability_start.to_owned(),
                    started: false,
                })
            }

            /// The first upload of the session: the dynamic DASH
            /// manifest, or the HLS multivariant playlist. No track goes
            /// up before it has finished ([`Session::started`]).
            pub fn first(&self) -> Upload {
                match self.mode {
                    Mode::Dash => Upload::file(self.manifest_path(), self.dash(None)),
                    Mode::Hls => Upload::file(self.manifest_path(), self.multivariant()),
                }
            }

            /// The first upload finished: the tracks may go.
            pub fn started(&mut self) {
                self.started = true;
            }

            /// The session's manifest (DASH) or multivariant playlist
            /// (HLS) path.
            pub fn manifest_path(&self) -> String {
                let file = match self.mode {
                    Mode::Dash => "index.mpd",
                    Mode::Hls => "index.m3u8",
                };
                format!("{}/{file}", session_name(self.number))
            }

            /// A track starts: for HLS its initial media playlist, then
            /// its init segment; for DASH its init segment.
            pub fn start_track(&mut self, track: &str) -> Result<Vec<Upload>, OrderError> {
                if !self.started {
                    return Err(OrderError::NotStarted);
                }
                let i = self.index(track)?;
                if self.state[i] != TrackState::Waiting {
                    return Err(OrderError::TrackNotRunning);
                }
                self.state[i] = TrackState::Running(Vec::new());
                let mut v = Vec::new();
                if self.mode == Mode::Hls {
                    v.push(Upload::file(
                        self.media_playlist_path(track),
                        self.media_playlist(i, &[]),
                    ));
                }
                v.push(Upload::media(init_path(self.number, track)));
                Ok(v)
            }

            /// The track's next segment, of `duration_ms` milliseconds;
            /// a HLS segment carries its duration in a header.
            pub fn segment(&mut self, track: &str, duration_ms: u32) -> Result<Upload, OrderError> {
                let i = self.index(track)?;
                let TrackState::Running(d) = &mut self.state[i] else {
                    return Err(OrderError::TrackNotRunning);
                };
                let n = FIRST_SEGMENT.wrapping_add(d.len() as u16);
                d.push(duration_ms);
                let mut u = Upload::media(segment_path(self.number, track, n));
                if self.mode == Mode::Hls {
                    u.headers.push((EXTINF_HEADER, extinf(duration_ms)));
                }
                Ok(u)
            }

            /// The track's last segment finished uploading: for HLS its
            /// final media playlist; for DASH, once every track is done,
            /// the final static manifest.
            pub fn finish_track(&mut self, track: &str) -> Result<Option<Upload>, OrderError> {
                let i = self.index(track)?;
                let TrackState::Running(d) = &mut self.state[i] else {
                    return Err(OrderError::TrackNotRunning);
                };
                let d = std::mem::take(d);
                self.state[i] = TrackState::Done(d.clone());
                Ok(match self.mode {
                    Mode::Hls => Some(Upload::file(
                        self.media_playlist_path(track),
                        self.media_playlist(i, &d),
                    )),
                    Mode::Dash => self.finished().then(|| {
                        let all: Vec<Vec<u32>> = self
                            .state
                            .iter()
                            .map(|s| match s {
                                TrackState::Done(d) => d.clone(),
                                _ => Vec::new(),
                            })
                            .collect();
                        Upload::file(self.manifest_path(), self.dash(Some(&all)))
                    }),
                })
            }

            /// Whether every track is done.
            pub fn finished(&self) -> bool {
                self.state.iter().all(|s| matches!(s, TrackState::Done(_)))
            }

            fn index(&self, track: &str) -> Result<usize, OrderError> {
                self.tracks
                    .iter()
                    .position(|t| t.name == track)
                    .ok_or(OrderError::NoTrack)
            }

            fn media_playlist_path(&self, track: &str) -> String {
                format!("{}/{track}/index.m3u8", session_name(self.number))
            }

            /// The DASH manifest: dynamic with a plain SegmentTemplate
            /// while the session runs; static with a SegmentTimeline of
            /// every segment's duration once `done` holds them.
            fn dash(&self, done: Option<&[Vec<u32>]>) -> String {
                let mut m = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
                let _ = write!(
                    m,
                    "<MPD xmlns=\"urn:mpeg:dash:schema:mpd:2011\" \
                     profiles=\"urn:mpeg:dash:profile:isoff-live:2011\" \
                     type=\"{}\" availabilityStartTime=\"{}\" minBufferTime=\"PT{}S\"",
                    if done.is_some() { "static" } else { "dynamic" },
                    self.availability_start,
                    secs(u32::from(self.segment_ms)),
                );
                if let Some(d) = done {
                    let longest = d.iter().map(|t| t.iter().sum::<u32>()).max().unwrap_or(0);
                    let _ = write!(m, " mediaPresentationDuration=\"PT{}S\"", secs(longest));
                }
                m.push_str(">\n  <Period id=\"0\" start=\"PT0S\">\n");
                for (i, t) in self.tracks.iter().enumerate() {
                    let (kind, codecs) = match t.content {
                        Content::Video { .. } => ("video", t.codecs.as_str()),
                        Content::Audio { .. } => ("audio", t.codecs.as_str()),
                        Content::Metadata => {
                            (super::metadata::CONTENT_TYPE, super::metadata::CODEC)
                        }
                    };
                    let _ = writeln!(
                        m,
                        "    <AdaptationSet id=\"{i}\" contentType=\"{kind}\" mimeType=\"{}\">",
                        if t.content == Content::Metadata {
                            "application/mp4"
                        } else if kind == "video" {
                            "video/mp4"
                        } else {
                            "audio/mp4"
                        }
                    );
                    let _ = write!(
                        m,
                        "      <Representation id=\"{}\" codecs=\"{codecs}\" bandwidth=\"{}\"",
                        t.name, t.bandwidth
                    );
                    match t.content {
                        Content::Video { width, height } => {
                            let _ = write!(m, " width=\"{width}\" height=\"{height}\"");
                        }
                        Content::Audio { sample_rate } => {
                            let _ = write!(m, " audioSamplingRate=\"{sample_rate}\"");
                        }
                        Content::Metadata => {}
                    }
                    m.push_str(">\n");
                    if t.content == Content::Metadata {
                        let _ = writeln!(
                            m,
                            "        <Role schemeIdUri=\"{}\" value=\"metadata\"/>",
                            super::metadata::URI
                        );
                    }
                    let _ = write!(
                        m,
                        "        <SegmentTemplate timescale=\"1000\" startNumber=\"{FIRST_SEGMENT}\" \
                         initialization=\"$RepresentationID$/$RepresentationID$.init\" \
                         media=\"$RepresentationID$/segment_$Number$.m4s\""
                    );
                    match done {
                        None => {
                            let _ = writeln!(m, " duration=\"{}\"/>", self.segment_ms);
                        }
                        Some(d) => {
                            m.push_str(">\n          <SegmentTimeline>\n");
                            let mut at = 0u64;
                            for dur in &d[i] {
                                let _ = writeln!(m, "            <S t=\"{at}\" d=\"{dur}\"/>");
                                at += u64::from(*dur);
                            }
                            m.push_str(
                                "          </SegmentTimeline>\n        </SegmentTemplate>\n",
                            );
                        }
                    }
                    m.push_str("      </Representation>\n    </AdaptationSet>\n");
                }
                m.push_str("  </Period>\n</MPD>\n");
                m
            }

            /// The HLS multivariant playlist: an EXT-X-MEDIA line for each
            /// audio track, an EXT-X-STREAM-INF entry for each video
            /// track (an audio-only session lists its audio as the
            /// variants).
            fn multivariant(&self) -> String {
                let mut m =
                    String::from("#EXTM3U\n#EXT-X-VERSION:7\n#EXT-X-INDEPENDENT-SEGMENTS\n");
                let video = self
                    .tracks
                    .iter()
                    .any(|t| matches!(t.content, Content::Video { .. }));
                let audio: Vec<&Track> = self
                    .tracks
                    .iter()
                    .filter(|t| matches!(t.content, Content::Audio { .. }))
                    .collect();
                if video {
                    for (k, a) in audio.iter().enumerate() {
                        let _ = writeln!(
                            m,
                            "#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"audio\",NAME=\"{0}\",DEFAULT={1},\
                             AUTOSELECT=YES,URI=\"{0}/index.m3u8\"",
                            a.name,
                            if k == 0 { "YES" } else { "NO" }
                        );
                    }
                }
                let audio_codecs = audio.first().map(|a| a.codecs.clone());
                for t in &self.tracks {
                    match t.content {
                        Content::Video { width, height } => {
                            let mut codecs = t.codecs.clone();
                            if let Some(a) = &audio_codecs {
                                codecs = format!("{codecs},{a}");
                            }
                            let _ = write!(
                                m,
                                "#EXT-X-STREAM-INF:BANDWIDTH={},CODECS=\"{codecs}\",\
                                 RESOLUTION={width}x{height}",
                                t.bandwidth + audio.first().map_or(0, |a| a.bandwidth)
                            );
                            if audio_codecs.is_some() {
                                m.push_str(",AUDIO=\"audio\"");
                            }
                            let _ = writeln!(m, "\n{}/index.m3u8", t.name);
                        }
                        Content::Audio { .. } if !video => {
                            let _ = writeln!(
                                m,
                                "#EXT-X-STREAM-INF:BANDWIDTH={},CODECS=\"{}\"\n{}/index.m3u8",
                                t.bandwidth, t.codecs, t.name
                            );
                        }
                        _ => {}
                    }
                }
                m
            }

            /// A track's media playlist: with no segments, the initial
            /// one (an EVENT playlist and nothing more); with them, the
            /// final one listing each and ending the list.
            fn media_playlist(&self, i: usize, segments: &[u32]) -> String {
                let t = &self.tracks[i];
                let target = segments
                    .iter()
                    .copied()
                    .max()
                    .unwrap_or(u32::from(self.segment_ms))
                    .div_ceil(1000);
                let mut m = format!(
                    "#EXTM3U\n#EXT-X-VERSION:7\n#EXT-X-TARGETDURATION:{target}\n\
                     #EXT-X-MEDIA-SEQUENCE:{FIRST_SEGMENT}\n#EXT-X-PLAYLIST-TYPE:EVENT\n\
                     #EXT-X-MAP:URI=\"{}.init\"\n",
                    t.name
                );
                if segments.is_empty() {
                    return m;
                }
                for (k, d) in segments.iter().enumerate() {
                    let n = FIRST_SEGMENT.wrapping_add(k as u16);
                    let _ = writeln!(m, "#EXTINF:{},\nsegment_{n}.m4s", extinf(*d));
                }
                m.push_str("#EXT-X-ENDLIST\n");
                m
            }
        }

        /// A duration in milliseconds as decimal seconds, five places.
        pub fn extinf(duration_ms: u32) -> String {
            format!("{}.{:03}00", duration_ms / 1000, duration_ms % 1000)
        }

        fn secs(ms: u32) -> String {
            format!("{}.{:03}", ms / 1000, ms % 1000)
        }
    }
}

// ----- definitions ------------------------------------------------------------

static FEATURES: [FeatureDef; 2] = [
    FeatureDef {
        bit: 0,
        code: "PERZONESENS",
        name: "PerZoneSensitivity",
        conformance: "O",
    },
    FeatureDef {
        bit: 1,
        code: "METADATA",
        name: "Metadata",
        conformance: "P, O",
    },
];

static TRIGGER_TYPE_VALUES: [EnumValue; 3] = [
    ev(0, "Command", "M"),
    ev(1, "Motion", "M"),
    ev(2, "Continuous", "M"),
];
static TRIGGER_TYPE: DataType = enum8(&TRIGGER_TYPE_VALUES);
static STATUS_VALUES: [EnumValue; 2] = [ev(0, "Active", "M"), ev(1, "Inactive", "M")];
static TRANSPORT_STATUS: DataType = enum8(&STATUS_VALUES);
static CONTAINER_VALUES: [EnumValue; 1] = [ev(0, "CMAF", "M")];
static CONTAINER_FORMAT: DataType = enum8(&CONTAINER_VALUES);
static INGEST_VALUES: [EnumValue; 1] = [ev(0, "CMAFIngest", "M")];
static INGEST_METHOD: DataType = enum8(&INGEST_VALUES);
static REASON_VALUES: [EnumValue; 4] = [
    ev(0, "UserInitiated", "M"),
    ev(1, "Automation", "M"),
    ev(2, "Emergency", "M"),
    ev(3, "DoorbellPressed", "M"),
];
static ACTIVATION_REASON: DataType = enum8(&REASON_VALUES);
#[cfg(not(feature = "provisional"))]
static INTERFACE_VALUES: [EnumValue; 1] = [ev(0, "Interface1", "M")];
#[cfg(feature = "provisional")]
static INTERFACE_VALUES: [EnumValue; 3] = [
    ev(0, "Interface1", "M"),
    ev(1, "Interface2DASH", "P, M"),
    ev(2, "Interface2HLS", "P, M"),
];
static CMAF_INTERFACE: DataType = enum8(&INTERFACE_VALUES);

static FORMAT_FIELDS: [Field; 2] = [
    f(0, "ContainerFormat", &CONTAINER_FORMAT, "M"),
    f(1, "IngestMethod", &INGEST_METHOD, "M"),
];
static FORMAT_STRUCT: StructDef = StructDef {
    name: "SupportedFormatStruct",
    fields: &FORMAT_FIELDS,
    fabric_scoped: false,
};
static FORMAT: DataType = strukt(&FORMAT_STRUCT);
static FORMATS: DataType = DataType {
    kind: Kind::List(&FORMAT),
    nullable: false,
    constraint: Constraint::Min(1),
};

static STREAM_NAME: DataType = DataType {
    kind: Kind::String(None),
    nullable: false,
    constraint: Constraint::Range(1, 16),
};
static VIDEO_STREAM_FIELDS: [Field; 2] = [
    f(0, "VideoStreamName", &STREAM_NAME, "M"),
    f(1, "VideoStreamID", &t::UINT16, "M"),
];
static VIDEO_STREAM_STRUCT: StructDef = StructDef {
    name: "VideoStreamStruct",
    fields: &VIDEO_STREAM_FIELDS,
    fabric_scoped: false,
};
static VIDEO_STREAM: DataType = strukt(&VIDEO_STREAM_STRUCT);
static VIDEO_STREAMS: DataType = DataType {
    kind: Kind::List(&VIDEO_STREAM),
    nullable: false,
    constraint: Constraint::Range(1, 16),
};
static AUDIO_STREAM_FIELDS: [Field; 2] = [
    f(0, "AudioStreamName", &STREAM_NAME, "M"),
    f(1, "AudioStreamID", &t::UINT16, "M"),
];
static AUDIO_STREAM_STRUCT: StructDef = StructDef {
    name: "AudioStreamStruct",
    fields: &AUDIO_STREAM_FIELDS,
    fabric_scoped: false,
};
static AUDIO_STREAM: DataType = strukt(&AUDIO_STREAM_STRUCT);
static AUDIO_STREAMS: DataType = DataType {
    kind: Kind::List(&AUDIO_STREAM),
    nullable: false,
    constraint: Constraint::Range(1, 16),
};

static SEGMENT_DURATION: DataType = t::UINT16.constrained(Constraint::Range(500, 65500));
static CMAF_FIELDS: [Field; 4] = [
    f(0, "CMAFInterface", &CMAF_INTERFACE, "M"),
    f(1, "SegmentDuration", &SEGMENT_DURATION, "M"),
    f(2, "ChunkDuration", &t::UINT16, "M"),
    f(7, "MetadataEnabled", &t::BOOL, "[METADATA]"),
];
static CMAF_STRUCT: StructDef = StructDef {
    name: "CMAFContainerOptionsStruct",
    fields: &CMAF_FIELDS,
    fabric_scoped: false,
};
static CMAF_OPTIONS: DataType = strukt(&CMAF_STRUCT);
static CONTAINER_FIELDS: [Field; 2] = [
    f(0, "ContainerType", &CONTAINER_FORMAT, "M"),
    f(1, "CMAFContainerOptions", &CMAF_OPTIONS, "O"),
];
static CONTAINER_STRUCT: StructDef = StructDef {
    name: "ContainerOptionsStruct",
    fields: &CONTAINER_FIELDS,
    fabric_scoped: false,
};
static CONTAINER_OPTIONS: DataType = strukt(&CONTAINER_STRUCT);

static ZONE_ID_X: DataType = t::UINT16.nullable();
static SENSITIVITY: DataType = t::UINT8.constrained(Constraint::Range(1, 10));
static SENSITIVITY_X: DataType = t::UINT8.nullable().constrained(Constraint::Range(1, 10));
static ZONE_FIELDS: [Field; 2] = [
    f(0, "Zone", &ZONE_ID_X, "M"),
    f(1, "Sensitivity", &SENSITIVITY, "PERZONESENS"),
];
static ZONE_STRUCT: StructDef = StructDef {
    name: "TransportZoneOptionsStruct",
    fields: &ZONE_FIELDS,
    fabric_scoped: false,
};
static ZONE: DataType = strukt(&ZONE_STRUCT);
static ZONES: DataType = DataType {
    kind: Kind::List(&ZONE),
    nullable: true,
    constraint: Constraint::All,
};
static INITIAL: DataType = t::UINT16.constrained(Constraint::Min(1));
static TIME_CONTROL_FIELDS: [Field; 4] = [
    f(0, "InitialDuration", &INITIAL, "M"),
    f(1, "AugmentationDuration", &t::UINT16, "M"),
    f(2, "MaxDuration", &t::ELAPSED_S, "M"),
    f(3, "BlindDuration", &t::UINT16, "M"),
];
static TIME_CONTROL_STRUCT: StructDef = StructDef {
    name: "TransportMotionTriggerTimeControlStruct",
    fields: &TIME_CONTROL_FIELDS,
    fabric_scoped: false,
};
static TIME_CONTROL: DataType = strukt(&TIME_CONTROL_STRUCT);
static TRIGGER_FIELDS: [Field; 5] = [
    f(0, "TriggerType", &TRIGGER_TYPE, "M"),
    f(1, "MotionZones", &ZONES, "O"),
    f(2, "MotionSensitivity", &SENSITIVITY_X, "O"),
    f(3, "MotionTimeControl", &TIME_CONTROL, "O"),
    f(4, "MaxPreRollLen", &t::UINT16, "O"),
];
static TRIGGER_STRUCT: StructDef = StructDef {
    name: "TransportTriggerOptionsStruct",
    fields: &TRIGGER_FIELDS,
    fabric_scoped: false,
};
static TRIGGER: DataType = strukt(&TRIGGER_STRUCT);
static TLS_ENDPOINT_ID: DataType = t::UINT16.constrained(Constraint::Range(0, 65534));
static URL: DataType = DataType {
    kind: Kind::String(None),
    nullable: false,
    constraint: Constraint::Range(13, 2000),
};
static OPTIONS_FIELDS: [Field; 9] = [
    f(0, "StreamUsage", &super::webrtc::USAGE, "M"),
    f(3, "TLSEndpointID", &TLS_ENDPOINT_ID, "M"),
    f(4, "URL", &URL, "M"),
    f(5, "TriggerOptions", &TRIGGER, "M"),
    f(6, "IngestMethod", &INGEST_METHOD, "M"),
    f(7, "ContainerOptions", &CONTAINER_OPTIONS, "M"),
    f(8, "ExpiryTime", &t::EPOCH_S, "O"),
    f(9, "VideoStreams", &VIDEO_STREAMS, "O"),
    f(10, "AudioStreams", &AUDIO_STREAMS, "O"),
];
static OPTIONS_STRUCT: StructDef = StructDef {
    name: "TransportOptionsStruct",
    fields: &OPTIONS_FIELDS,
    fabric_scoped: false,
};
static OPTIONS: DataType = strukt(&OPTIONS_STRUCT);
static CONNECTION_ID: DataType = t::UINT16.constrained(Constraint::Range(0, 65534));
static CONNECTION_ID_X: DataType = t::UINT16.nullable();
static CONFIGURATION_FIELDS: [Field; 3] = [
    f(0, "ConnectionID", &CONNECTION_ID, "M"),
    f(1, "TransportStatus", &TRANSPORT_STATUS, "M"),
    f(2, "TransportOptions", &OPTIONS, "O"),
];
static CONFIGURATION_STRUCT: StructDef = StructDef {
    name: "TransportConfigurationStruct",
    fields: &CONFIGURATION_FIELDS,
    fabric_scoped: true,
};
static CONFIGURATION: DataType = strukt(&CONFIGURATION_STRUCT);
// The same struct, alone in a response: no fabric-scoped list holds it.
static CONFIGURATION_ONE_STRUCT: StructDef = StructDef {
    name: "TransportConfigurationStruct",
    fields: &CONFIGURATION_FIELDS,
    fabric_scoped: false,
};
static CONFIGURATION_ONE: DataType = strukt(&CONFIGURATION_ONE_STRUCT);
static CONFIGURATIONS: DataType = DataType {
    kind: Kind::List(&CONFIGURATION),
    nullable: false,
    constraint: Constraint::All,
};

const fn strukt(s: &'static StructDef) -> DataType {
    DataType {
        kind: Kind::Struct(s),
        nullable: false,
        constraint: Constraint::All,
    }
}

static ATTRIBUTES: [AttributeDef; 2] = [
    AttributeDef::ro(attr::SUPPORTED_FORMATS, "SupportedFormats", &FORMATS, "M").q(quality::FIXED),
    AttributeDef::ro(
        attr::CURRENT_CONNECTIONS,
        "CurrentConnections",
        &CONFIGURATIONS,
        "M",
    )
    .q(quality::NON_VOLATILE)
    .fabric(true),
];

static ALLOCATE_FIELDS: [Field; 1] = [f(0, "TransportOptions", &OPTIONS, "M")];
static CONFIGURATION_RESPONSE_FIELDS: [Field; 1] =
    [f(0, "TransportConfiguration", &CONFIGURATION_ONE, "M")];
static CONNECTION_FIELDS: [Field; 1] = [f(0, "ConnectionID", &CONNECTION_ID, "M")];
static MODIFY_FIELDS: [Field; 2] = [
    f(0, "ConnectionID", &CONNECTION_ID, "M"),
    f(1, "TransportOptions", &OPTIONS, "M"),
];
static SET_STATUS_FIELDS: [Field; 2] = [
    f(0, "ConnectionID", &CONNECTION_ID_X, "M"),
    f(1, "TransportStatus", &TRANSPORT_STATUS, "M"),
];
static USER_DEFINED: DataType = octstr(Constraint::Max(256));
static TRIGGER_FIELDS_CMD: [Field; 4] = [
    f(0, "ConnectionID", &CONNECTION_ID, "M"),
    f(1, "ActivationReason", &ACTIVATION_REASON, "M"),
    f(2, "TimeControl", &TIME_CONTROL, "O"),
    f(3, "UserDefined", &USER_DEFINED, "[METADATA]"),
];
static FIND_FIELDS: [Field; 1] = [f(0, "ConnectionID", &CONNECTION_ID_X, "M")];
static FIND_RESPONSE_FIELDS: [Field; 1] = [f(0, "TransportConfigurations", &CONFIGURATIONS, "M")];

static COMMANDS: [CommandDef; 8] = [
    CommandDef::request(
        cmd::ALLOCATE_PUSH_TRANSPORT,
        "AllocatePushTransport",
        Response::Command(cmd::ALLOCATE_PUSH_TRANSPORT_RESPONSE),
        &ALLOCATE_FIELDS,
        "M",
    )
    .privilege(Privilege::Manage)
    .fabric()
    .large(),
    CommandDef::response(
        cmd::ALLOCATE_PUSH_TRANSPORT_RESPONSE,
        "AllocatePushTransportResponse",
        &CONFIGURATION_RESPONSE_FIELDS,
        "M",
    )
    .large(),
    CommandDef::request(
        cmd::DEALLOCATE_PUSH_TRANSPORT,
        "DeallocatePushTransport",
        Response::Status,
        &CONNECTION_FIELDS,
        "M",
    )
    .privilege(Privilege::Manage)
    .fabric(),
    CommandDef::request(
        cmd::MODIFY_PUSH_TRANSPORT,
        "ModifyPushTransport",
        Response::Status,
        &MODIFY_FIELDS,
        "M",
    )
    .privilege(Privilege::Manage)
    .fabric(),
    CommandDef::request(
        cmd::SET_TRANSPORT_STATUS,
        "SetTransportStatus",
        Response::Status,
        &SET_STATUS_FIELDS,
        "M",
    )
    .privilege(Privilege::Manage)
    .fabric(),
    CommandDef::request(
        cmd::MANUALLY_TRIGGER_TRANSPORT,
        "ManuallyTriggerTransport",
        Response::Status,
        &TRIGGER_FIELDS_CMD,
        "M",
    )
    .fabric(),
    CommandDef::request(
        cmd::FIND_TRANSPORT,
        "FindTransport",
        Response::Command(cmd::FIND_TRANSPORT_RESPONSE),
        &FIND_FIELDS,
        "M",
    )
    .fabric()
    .large(),
    CommandDef::response(
        cmd::FIND_TRANSPORT_RESPONSE,
        "FindTransportResponse",
        &FIND_RESPONSE_FIELDS,
        "M",
    )
    .large(),
];

static SESSION_NUMBER: DataType = t::UINT64;
static BEGIN_FIELDS: [Field; 5] = [
    f(0, "ConnectionID", &CONNECTION_ID, "M"),
    f(1, "TriggerType", &TRIGGER_TYPE, "M"),
    f(2, "ActivationReason", &ACTIVATION_REASON, "O"),
    f(3, "ContainerType", &CONTAINER_FORMAT, "M"),
    f(4, "CMAFSessionNumber", &SESSION_NUMBER, "O"),
];
static END_FIELDS: [Field; 3] = [
    f(0, "ConnectionID", &CONNECTION_ID, "M"),
    f(1, "ContainerType", &CONTAINER_FORMAT, "M"),
    f(2, "CMAFSessionNumber", &SESSION_NUMBER, "O"),
];
static EVENTS: [EventDef; 2] = [
    event_def(
        event::PUSH_TRANSPORT_BEGIN,
        "PushTransportBegin",
        Priority::Info,
        &BEGIN_FIELDS,
        "M",
    ),
    event_def(
        event::PUSH_TRANSPORT_END,
        "PushTransportEnd",
        Priority::Info,
        &END_FIELDS,
        "M",
    ),
];

/// The cluster definition (App 11.7).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Push AV Stream Transport",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

// ----- encoding and decoding ---------------------------------------------------

fn list(v: &Value) -> &[Element] {
    match v {
        Value::Array(m) | Value::List(m) => m,
        _ => &[],
    }
}

fn u(n: impl Into<u64>) -> Value {
    Value::Unsigned(n.into())
}

fn get_u<T: TryFrom<u64>>(v: &Value, tag: u8) -> Option<T> {
    crate::fields::uint(v, tag).and_then(|n| T::try_from(n).ok())
}

impl TimeControl {
    fn encode(&self) -> Value {
        Value::Structure(vec![
            ctx(0, u(self.initial)),
            ctx(1, u(self.augmentation)),
            ctx(2, u(self.max)),
            ctx(3, u(self.blind)),
        ])
    }

    fn decode(v: &Value) -> Option<Self> {
        Some(Self {
            initial: get_u(v, 0)?,
            augmentation: get_u(v, 1)?,
            max: get_u(v, 2)?,
            blind: get_u(v, 3)?,
        })
    }
}

fn named(v: &Value) -> Option<NamedStream> {
    Some(NamedStream {
        name: crate::fields::string(v, 0)?.to_string(),
        id: get_u(v, 1)?,
    })
}

fn encode_named(l: &[NamedStream]) -> Value {
    Value::Array(
        l.iter()
            .map(|s| {
                Element::anonymous(Value::Structure(vec![
                    ctx(0, Value::Utf8(s.name.clone())),
                    ctx(1, u(s.id)),
                ]))
            })
            .collect(),
    )
}

impl TransportOptions {
    /// The options as their struct, TransportOptionsStruct, as a client
    /// sends them: every sensitivity that is set goes in.
    pub fn encode(&self) -> Value {
        self.encode_for(None)
    }

    /// The struct, with the trigger fields its type and the cluster's
    /// features call for only (App 11.7.7.13): the motion fields for a
    /// Motion trigger (MotionZones and, without PerZoneSensitivity,
    /// MotionSensitivity as null when not set), MaxPreRollLen for a
    /// Command or Motion trigger. With `per_zone` given, the
    /// sensitivities the feature leaves out are left out.
    pub(crate) fn encode_for(&self, per_zone: Option<bool>) -> Value {
        let tr = &self.trigger;
        let motion = tr.trigger_type == TriggerType::Motion;
        let mut trigger = vec![ctx(0, u(tr.trigger_type as u8))];
        if motion {
            trigger.push(ctx(
                1,
                tr.motion_zones.as_ref().map_or(Value::Null, |z| {
                    Value::Array(
                        z.iter()
                            .map(|z| {
                                let mut m = vec![ctx(0, super::opt_u(z.zone))];
                                if let Some(s) = z.sensitivity.filter(|_| per_zone != Some(false)) {
                                    m.push(ctx(1, u(s)));
                                }
                                Element::anonymous(Value::Structure(m))
                            })
                            .collect(),
                    )
                }),
            ));
            if per_zone != Some(true) {
                trigger.push(ctx(2, super::opt_u(tr.motion_sensitivity)));
            }
            if let Some(t) = &tr.motion_time_control {
                trigger.push(ctx(3, t.encode()));
            }
        }
        if tr.trigger_type != TriggerType::Continuous
            && let Some(p) = tr.max_pre_roll_len
        {
            trigger.push(ctx(4, u(p)));
        }
        let mut container = vec![ctx(0, u(self.container.container_type))];
        if let Some(c) = &self.container.cmaf {
            #[allow(unused_mut)]
            let mut m = vec![
                ctx(0, u(c.interface)),
                ctx(1, u(c.segment_duration)),
                ctx(2, u(c.chunk_duration)),
            ];
            #[cfg(feature = "provisional")]
            if c.metadata_enabled {
                m.push(ctx(7, Value::Bool(true)));
            }
            container.push(ctx(1, Value::Structure(m)));
        }
        let mut m = vec![
            ctx(0, u(self.stream_usage)),
            ctx(3, u(self.tls_endpoint)),
            ctx(4, Value::Utf8(self.url.clone())),
            ctx(5, Value::Structure(trigger)),
            ctx(6, u(self.ingest_method)),
            ctx(7, Value::Structure(container)),
        ];
        if let Some(e) = self.expiry_time {
            m.push(ctx(8, u(e)));
        }
        if !self.video_streams.is_empty() {
            m.push(ctx(9, encode_named(&self.video_streams)));
        }
        if !self.audio_streams.is_empty() {
            m.push(ctx(10, encode_named(&self.audio_streams)));
        }
        Value::Structure(m)
    }

    /// The options from their struct; `None` if malformed.
    pub fn decode(v: &Value) -> Option<Self> {
        let tr = crate::fields::get(v, 5)?;
        let motion_zones = match crate::fields::get(tr, 1) {
            None | Some(Value::Null) => None,
            Some(l) => Some(
                list(l)
                    .iter()
                    .map(|e| {
                        Some(ZoneOptions {
                            zone: super::nullable(crate::fields::get(&e.value, 0)?)?
                                .map(u16::try_from)
                                .transpose()
                                .ok()?,
                            sensitivity: get_u(&e.value, 1),
                        })
                    })
                    .collect::<Option<Vec<_>>>()?,
            ),
        };
        let trigger = TriggerOptions {
            trigger_type: TriggerType::from_u64(crate::fields::uint(tr, 0)?)?,
            motion_zones,
            motion_sensitivity: get_u(tr, 2),
            motion_time_control: match crate::fields::get(tr, 3) {
                Some(t) => Some(TimeControl::decode(t)?),
                None => None,
            },
            max_pre_roll_len: get_u(tr, 4),
        };
        let c = crate::fields::get(v, 7)?;
        let cmaf = match crate::fields::get(c, 1) {
            Some(o) => Some(CmafOptions {
                interface: get_u(o, 0)?,
                segment_duration: get_u(o, 1)?,
                chunk_duration: get_u(o, 2)?,
                #[cfg(feature = "provisional")]
                metadata_enabled: match crate::fields::get(o, 7) {
                    None => false,
                    Some(Value::Bool(b)) => *b,
                    Some(_) => return None,
                },
            }),
            None => None,
        };
        let streams = |tag: u8| -> Option<Vec<NamedStream>> {
            match crate::fields::get(v, tag) {
                None => Some(Vec::new()),
                Some(l) => list(l).iter().map(|e| named(&e.value)).collect(),
            }
        };
        Some(Self {
            stream_usage: get_u(v, 0)?,
            tls_endpoint: get_u(v, 3)?,
            url: crate::fields::string(v, 4)?.to_string(),
            trigger,
            ingest_method: get_u(v, 6)?,
            container: ContainerOptions {
                container_type: get_u(c, 0)?,
                cmaf,
            },
            expiry_time: get_u(v, 8),
            video_streams: streams(9)?,
            audio_streams: streams(10)?,
        })
    }
}

/// Whether a URL is a publishing_point_URL Matter allows: https, with a
/// host, no fragment or query, ending with a slash (App 11.7.1.2).
fn valid_url(url: &str) -> bool {
    if !url
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    {
        return false;
    }
    let tail = &url[8..];
    let host = tail.split('/').next().unwrap_or("");
    !host.is_empty()
        && tail.contains('/')
        && url.ends_with('/')
        && !url.contains(['#', '?'])
        && url.chars().all(|c| {
            c.is_ascii_graphic()
                && !matches!(c, '<' | '>' | '"' | '\\' | '^' | '`' | '{' | '|' | '}')
        })
}

// ----- the cluster -------------------------------------------------------------

/// What a transport's trigger is doing.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Run {
    /// Waiting for its trigger.
    Idle,
    /// Uploading a recording.
    Transmitting(Window),
    /// After a motion recording: no motion activates the trigger until
    /// then (System Time, ms).
    Blind(u64),
}

/// A recording in progress, and its time control (App 11.7.7.14).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Window {
    /// The trigger type the Begin event named.
    trigger: TriggerType,
    /// The ActivationReason of a manual trigger.
    reason: Option<ActivationReason>,
    /// System Time of the activation, ms.
    started: u64,
    /// The time control; `None` for a continuous recording.
    control: Option<TimeControl>,
    /// MotionDetectedDuration, in seconds.
    detected: u32,
    /// MotionDetectedDuration before its last increase.
    previous: Option<u32>,
    /// Whether further motion extends the recording.
    motion: bool,
    /// Whether the BlindDuration follows.
    blind: bool,
    /// UserDefined metadata a manual trigger gave (provisional Metadata
    /// feature); kept across the recording's CMAF sessions.
    user_defined: Option<Vec<u8>>,
}

impl Window {
    /// When the recording ends, if it ends by its time control.
    fn ends(&self) -> Option<u64> {
        let c = self.control?;
        let limit = self.detected.min(c.max);
        Some(self.started + u64::from(limit) * 1000)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Connection {
    id: u16,
    fabric: u8,
    status: TransportStatus,
    options: TransportOptions,
    /// SessionNumber of the CMAF session last used, or to use first.
    session_number: u64,
    /// SessionStartedTimestamp, System Time ms.
    session_started: u64,
    /// Whether `session_number` has been used.
    session_used: bool,
    /// System Time the allocation expires at, ms, as counted from the
    /// allocation, or from a restart while the wall clock is unknown.
    expires: Option<u64>,
    /// UTC the allocation expires at, ms since the Matter epoch: what
    /// counts once the wall clock is known, across restarts.
    expires_utc: Option<u64>,
    run: Run,
    /// Restored as transmitting: restarts at the next look.
    resume: bool,
}

impl Connection {
    fn transmitting(&self) -> bool {
        matches!(self.run, Run::Transmitting(_))
    }

    fn encode(&self, with_options: bool, per_zone: bool) -> Value {
        let mut m = vec![ctx(0, u(self.id)), ctx(1, u(self.status as u8))];
        if with_options {
            m.push(ctx(2, self.options.encode_for(Some(per_zone))));
        }
        m.push(ctx(0xFE, u(self.fabric)));
        Value::Structure(m)
    }
}

#[derive(Clone)]
pub(crate) struct PushAv {
    config: Config,
    connections: Vec<Connection>,
    next_id: u16,
    utc_known: bool,
    clock: Option<WallClock>,
    /// The privacy modes and zones as last seen.
    av: AvState,
    zones: Option<camera::Zones>,
    /// Streams taken into use or let go of, for the Camera AV Stream
    /// Management cluster.
    references: camera::References,
}

fn ids(l: &[NamedStream]) -> Vec<u16> {
    l.iter().map(|s| s.id).collect()
}

fn cluster_status(c: u8) -> Invoked {
    Invoked::Status(StatusIB::cluster(c))
}

/// A request's outcome before its answer: a status, or a cluster code.
enum Fail {
    Status(Status),
    Code(u8),
}

impl From<Status> for Fail {
    fn from(s: Status) -> Self {
        Self::Status(s)
    }
}

impl Fail {
    fn invoked(self) -> Invoked {
        match self {
            Self::Status(s) => status(s),
            Self::Code(c) => cluster_status(c),
        }
    }
}

impl PushAv {
    fn new(config: Config) -> Self {
        Self {
            config,
            connections: Vec::new(),
            next_id: 0,
            utc_known: false,
            clock: None,
            av: AvState::default(),
            zones: None,
            references: camera::References::default(),
        }
    }

    fn take_streams(&mut self, o: &TransportOptions) {
        self.references
            .add(&ids(&o.video_streams), &ids(&o.audio_streams));
    }

    fn let_go(&mut self, o: &TransportOptions) {
        self.references
            .remove(&ids(&o.video_streams), &ids(&o.audio_streams));
    }

    fn act(out: &mut Out, a: Action) {
        out.effects.push(Effect::Camera(CameraAction::PushAv(a)));
    }

    fn changed(out: &mut Out) {
        out.changed.push((ID, attr::CURRENT_CONNECTIONS));
        out.persist = true;
    }

    fn per_zone(&self) -> bool {
        self.config.per_zone_sensitivity
    }

    fn view(&self, c: &Connection) -> Transport {
        let sensitivity = c
            .options
            .trigger
            .motion_sensitivity
            .or(self.zones.as_ref().and_then(|z| z.sensitivity))
            .unwrap_or(DEFAULT_SENSITIVITY);
        Transport {
            connection: c.id,
            fabric: c.fabric,
            status: c.status,
            options: c.options.clone(),
            motion_sensitivity: sensitivity,
        }
    }

    fn own(&self, id: u16, call: &Call) -> Result<usize, Status> {
        self.connections
            .iter()
            .position(|c| c.id == id && Some(c.fabric) == call.fabric)
            .ok_or(Status::NOT_FOUND)
    }

    /// The checks of a transport's options (App 11.7.10.1.2), in order.
    fn check_options(
        &self,
        o: &TransportOptions,
        call: &Call,
        av: &AvState,
        zones: &Option<camera::Zones>,
        replacing: Option<u16>,
    ) -> Result<(), Fail> {
        let fabric = call.fabric.ok_or(Status::UNSUPPORTED_ACCESS)?;
        if (self.config.tls_endpoints)(fabric, o.tls_endpoint) != TlsEndpoint::Valid {
            return Err(Fail::Code(code::INVALID_TLS_ENDPOINT));
        }
        let combination = SupportedFormat {
            container_format: o.container.container_type,
            ingest_method: o.ingest_method,
        };
        if !self.config.supported_formats.contains(&combination) {
            return Err(Fail::Code(code::INVALID_COMBINATION));
        }
        // The CMAF options come with a CMAF container, and chunks fit
        // twice in a segment at least.
        let cmaf = match (o.container.container_type, &o.container.cmaf) {
            (CONTAINER_CMAF, None) => return Err(Status::INVALID_COMMAND.into()),
            (CONTAINER_CMAF, Some(c)) => {
                if c.chunk_duration > c.segment_duration / 2
                    || INTERFACE_VALUES
                        .iter()
                        .all(|v| v.value != u16::from(c.interface))
                {
                    return Err(Status::CONSTRAINT_ERROR.into());
                }
                Some(c)
            }
            _ => None,
        };
        if !valid_url(&o.url) {
            return Err(Fail::Code(code::INVALID_URL));
        }
        if !av.priorities.contains(&o.stream_usage) {
            return Err(Fail::Code(code::INVALID_STREAM_USAGE));
        }
        let tr = &o.trigger;
        if tr.trigger_type == TriggerType::Motion && tr.motion_time_control.is_none() {
            return Err(Status::INVALID_COMMAND.into());
        }
        if let Some(t) = &tr.motion_time_control
            && t.max < u32::from(t.initial)
        {
            return Err(Status::CONSTRAINT_ERROR.into());
        }
        if let Some(mz) = &tr.motion_zones {
            let mut seen = std::collections::BTreeSet::new();
            if !mz.iter().all(|z| seen.insert(z.zone)) {
                return Err(Status::ALREADY_EXISTS.into());
            }
            let max = zones.as_ref().map_or(0, |z| usize::from(z.max_zones));
            if zones.is_some() && mz.len() > max {
                return Err(Status::DYNAMIC_CONSTRAINT_ERROR.into());
            }
            let known = |id: u16| {
                zones
                    .as_ref()
                    .is_some_and(|z| z.zones.iter().any(|(z, motion)| *z == id && *motion))
            };
            if mz.iter().any(|z| z.zone.is_some_and(|id| !known(id))) {
                return Err(Fail::Code(code::INVALID_ZONE));
            }
        }
        if !self.fits(o, av, replacing) {
            return Err(Status::RESOURCE_EXHAUSTED.into());
        }
        if o.video_streams.is_empty() && o.audio_streams.is_empty() {
            return Err(Fail::Code(code::INVALID_STREAM));
        }
        let pre_roll = tr.max_pre_roll_len.unwrap_or(0);
        for (i, v) in o.video_streams.iter().enumerate() {
            let others = &o.video_streams[..i];
            if others.iter().any(|x| x.name == v.name || x.id == v.id) {
                return Err(Fail::Code(code::DUPLICATE_STREAM_VALUES));
            }
            let Some(s) = av.video(v.id) else {
                return Err(Fail::Code(code::INVALID_STREAM));
            };
            if let Some(c) = cmaf
                && (s.key_frame_interval == 0 || c.segment_duration % s.key_frame_interval != 0)
            {
                return Err(Fail::Code(code::INVALID_OPTIONS));
            }
            if pre_roll != 0 && pre_roll < s.key_frame_interval {
                return Err(Fail::Code(code::INVALID_PRE_ROLL_LENGTH));
            }
        }
        for (i, a) in o.audio_streams.iter().enumerate() {
            let others = &o.audio_streams[..i];
            if others.iter().any(|x| x.name == a.name || x.id == a.id)
                || o.video_streams.iter().any(|v| v.name == a.name)
            {
                return Err(Fail::Code(code::DUPLICATE_STREAM_VALUES));
            }
            if av.audio(a.id).is_none() {
                return Err(Fail::Code(code::INVALID_STREAM));
            }
        }
        Ok(())
    }

    /// The bit rate of a transport's streams.
    fn rate(o: &TransportOptions, av: &AvState) -> u64 {
        let v: u64 = o
            .video_streams
            .iter()
            .filter_map(|s| av.video(s.id))
            .map(|s| u64::from(s.max_bit_rate))
            .sum();
        let a: u64 = o
            .audio_streams
            .iter()
            .filter_map(|s| av.audio(s.id))
            .map(|s| u64::from(s.bit_rate))
            .sum();
        v + a
    }

    /// Whether the transports, with `o` (in place of `replacing`), stay
    /// within the camera's MaxNetworkBandwidth.
    fn fits(&self, o: &TransportOptions, av: &AvState, replacing: Option<u16>) -> bool {
        let Some(max) = av.max_bandwidth else {
            return true;
        };
        let others: u64 = self
            .connections
            .iter()
            .filter(|c| Some(c.id) != replacing)
            .map(|c| Self::rate(&c.options, av))
            .sum();
        others + Self::rate(o, av) <= u64::from(max)
    }

    fn allocate(
        &mut self,
        fields: &Value,
        call: &Call,
        av: &AvState,
        zones: &Option<camera::Zones>,
        out: &mut Out,
    ) -> Result<Invoked, Fail> {
        let o = self.options(crate::fields::get(fields, 0))?;
        if !self.utc_known {
            return Err(Fail::Code(code::INVALID_TIME));
        }
        self.check_options(&o, call, av, zones, None)?;
        let fabric = call.fabric.ok_or(Status::UNSUPPORTED_ACCESS)?;
        let id =
            super::webrtc::next_free(self.next_id, |i| self.connections.iter().any(|c| c.id == i))
                .ok_or(Status::RESOURCE_EXHAUSTED)?;
        self.next_id = if id >= 65534 { 0 } else { id + 1 };
        let c = Connection {
            id,
            fabric,
            status: TransportStatus::Inactive,
            expires: o.expiry_time.map(|e| call.now + u64::from(e) * 1000),
            expires_utc: self.expiry_utc(&o, call.now),
            options: o,
            session_number: 1,
            session_started: call.now,
            session_used: false,
            run: Run::Idle,
            resume: false,
        };
        let response = c.encode(true, self.per_zone());
        Self::act(out, Action::Allocated(self.view(&c)));
        self.take_streams(&c.options);
        self.connections.push(c);
        Self::changed(out);
        Ok(Invoked::Response(
            cmd::ALLOCATE_PUSH_TRANSPORT_RESPONSE,
            Value::Structure(vec![ctx(0, response)]),
        ))
    }

    /// The options of a request, with the sensitivities the features
    /// leave out dropped: a zone's own without PerZoneSensitivity, the
    /// single MotionSensitivity with it (App 11.7.7.12.2, 11.7.7.13.3).
    /// The trigger fields follow their conformance (App 11.7.7.13): a
    /// field the trigger type calls for and the request lacks fails it,
    /// one the type has no use for is dropped.
    fn options(&self, v: Option<&Value>) -> Result<TransportOptions, Status> {
        let v = v.ok_or(Status::INVALID_COMMAND)?;
        let mut o = TransportOptions::decode(v).ok_or(Status::INVALID_COMMAND)?;
        let raw = crate::fields::get(v, 5).ok_or(Status::INVALID_COMMAND)?;
        let has = |tag: u8| crate::fields::get(raw, tag).is_some();
        let per_zone = self.per_zone();
        let tr = &mut o.trigger;
        let motion = tr.trigger_type == TriggerType::Motion;
        let missing = (motion && (!has(1) || !has(3) || (!per_zone && !has(2))))
            || (tr.trigger_type != TriggerType::Continuous && !has(4))
            || (motion
                && per_zone
                && tr
                    .motion_zones
                    .iter()
                    .flatten()
                    .any(|z| z.sensitivity.is_none()));
        if missing {
            return Err(Status::INVALID_COMMAND);
        }
        if !motion {
            tr.motion_zones = None;
            tr.motion_sensitivity = None;
            tr.motion_time_control = None;
        }
        if tr.trigger_type == TriggerType::Continuous {
            tr.max_pre_roll_len = None;
        }
        if per_zone {
            tr.motion_sensitivity = None;
        } else {
            for z in tr.motion_zones.iter_mut().flatten() {
                z.sensitivity = None;
            }
        }
        // MetadataEnabled exists with the Metadata feature only.
        #[cfg(feature = "provisional")]
        if !self.config.metadata
            && let Some(c) = o.container.cmaf.as_mut()
        {
            c.metadata_enabled = false;
        }
        Ok(o)
    }

    fn connection_id(fields: &Value) -> Result<u16, Status> {
        get_u(fields, 0).ok_or(Status::INVALID_COMMAND)
    }

    fn deallocate(&mut self, fields: &Value, call: &Call, out: &mut Out) -> Result<(), Fail> {
        let i = self.own(Self::connection_id(fields)?, call)?;
        if self.connections[i].transmitting() {
            return Err(Status::BUSY.into());
        }
        let c = self.connections.remove(i);
        self.let_go(&c.options);
        Self::changed(out);
        Self::act(
            out,
            Action::Deallocated {
                connection: c.id,
                tls_endpoint: c.options.tls_endpoint,
            },
        );
        Ok(())
    }

    fn modify(
        &mut self,
        fields: &Value,
        call: &Call,
        av: &AvState,
        zones: &Option<camera::Zones>,
        out: &mut Out,
    ) -> Result<(), Fail> {
        let id = Self::connection_id(fields)?;
        let o = self.options(crate::fields::get(fields, 1))?;
        if !self.utc_known {
            return Err(Fail::Code(code::INVALID_TIME));
        }
        let i = self.own(id, call)?;
        if self.connections[i].transmitting() {
            return Err(Status::BUSY.into());
        }
        self.check_options(&o, call, av, zones, Some(id))?;
        let old = self.connections[i].options.clone();
        self.let_go(&old);
        self.take_streams(&o);
        let expires_utc = self.expiry_utc(&o, call.now);
        let c = &mut self.connections[i];
        let old_tls_endpoint = c.options.tls_endpoint;
        c.expires = o.expiry_time.map(|e| call.now + u64::from(e) * 1000);
        c.expires_utc = expires_utc;
        c.options = o;
        let transport = self.view(&self.connections[i]);
        Self::changed(out);
        Self::act(
            out,
            Action::Modified {
                transport,
                old_tls_endpoint,
            },
        );
        Ok(())
    }

    /// Starts a recording of connection `i`: a new CMAF session but for
    /// the first, the Begin event (App 11.7.1.6, 11.7.11.1).
    #[allow(clippy::too_many_arguments)]
    fn begin(
        &mut self,
        i: usize,
        trigger: TriggerType,
        reason: Option<ActivationReason>,
        control: Option<TimeControl>,
        user_defined: Option<Vec<u8>>,
        now: u64,
        out: &mut Out,
    ) {
        let c = &mut self.connections[i];
        if c.session_used {
            c.session_number += 1;
        }
        c.session_used = true;
        c.session_started = now;
        let motion = c.options.trigger.trigger_type == TriggerType::Motion;
        c.run = Run::Transmitting(Window {
            trigger,
            reason,
            started: now,
            control,
            detected: control.map_or(0, |t| u32::from(t.initial)),
            previous: None,
            motion,
            blind: reason.is_none() && trigger == TriggerType::Motion,
            #[cfg(feature = "provisional")]
            user_defined: user_defined.clone(),
            #[cfg(not(feature = "provisional"))]
            user_defined,
        });
        let (id, n) = (c.id, c.session_number);
        let pre_roll = c.options.trigger.max_pre_roll_len.unwrap_or(0);
        let container = c.options.container.container_type;
        let mut data = vec![ctx(0, u(id)), ctx(1, u(trigger as u8))];
        if let Some(r) = reason {
            data.push(ctx(2, u(r as u8)));
        }
        data.push(ctx(3, u(container)));
        if container == CONTAINER_CMAF {
            data.push(ctx(4, u(n)));
        }
        out.events.push((
            ID,
            event::PUSH_TRANSPORT_BEGIN,
            Priority::Info,
            Value::Structure(data),
        ));
        out.persist = true;
        Self::act(
            out,
            Action::Start {
                connection: id,
                session_number: n,
                trigger,
                reason,
                max_pre_roll_len: pre_roll,
                #[cfg(feature = "provisional")]
                user_defined,
            },
        );
    }

    /// The PushTransportEnd event of a connection's current session.
    fn end_event(c: &Connection, out: &mut Out) {
        let container = c.options.container.container_type;
        let mut data = vec![ctx(0, u(c.id)), ctx(1, u(container))];
        if container == CONTAINER_CMAF {
            data.push(ctx(2, u(c.session_number)));
        }
        out.events.push((
            ID,
            event::PUSH_TRANSPORT_END,
            Priority::Info,
            Value::Structure(data),
        ));
        out.persist = true;
    }

    /// Ends connection `i`'s recording: the End event, and the blind
    /// period after a motion recording.
    fn end(&mut self, i: usize, cancel: bool, now: u64, out: &mut Out) {
        let c = &mut self.connections[i];
        let Run::Transmitting(w) = &c.run else {
            return;
        };
        let blind = w
            .control
            .filter(|_| w.blind && !cancel)
            .map(|t| now + u64::from(t.blind) * 1000);
        c.run = match blind {
            Some(until) if until > now => Run::Blind(until),
            _ => Run::Idle,
        };
        Self::end_event(c, out);
        Self::act(
            out,
            Action::Stop {
                connection: c.id,
                session_number: c.session_number,
                cancel,
            },
        );
    }

    fn set_status(
        &mut self,
        fields: &Value,
        call: &Call,
        av: &AvState,
        out: &mut Out,
    ) -> Result<(), Fail> {
        let id = super::nullable(crate::fields::get(fields, 0).ok_or(Status::INVALID_COMMAND)?)
            .ok_or(Status::INVALID_COMMAND)?;
        let st = match crate::fields::uint(fields, 1) {
            Some(0) => TransportStatus::Active,
            Some(1) => TransportStatus::Inactive,
            _ => return Err(Status::CONSTRAINT_ERROR.into()),
        };
        if st == TransportStatus::Active && !self.utc_known {
            return Err(Fail::Code(code::INVALID_TIME));
        }
        let targets: Vec<usize> = match id {
            None => (0..self.connections.len())
                .filter(|&i| Some(self.connections[i].fabric) == call.fabric)
                .collect(),
            Some(id) => {
                let id = u16::try_from(id).map_err(|_| Status::NOT_FOUND)?;
                vec![self.own(id, call)?]
            }
        };
        for i in targets {
            match st {
                TransportStatus::Inactive => {
                    // The End event comes for each transport set Inactive,
                    // and a recording in progress is cancelled.
                    if self.connections[i].transmitting() {
                        self.end(i, true, call.now, out);
                    } else {
                        Self::end_event(&self.connections[i], out);
                    }
                    // The motion detected state is superseded.
                    self.connections[i].run = Run::Idle;
                }
                TransportStatus::Active => {
                    let c = &self.connections[i];
                    if !av.blocks(c.options.stream_usage)
                        && c.options.trigger.trigger_type == TriggerType::Continuous
                        && !c.transmitting()
                    {
                        self.begin(i, TriggerType::Continuous, None, None, None, call.now, out);
                    }
                }
            }
            if self.connections[i].status != st {
                self.connections[i].status = st;
                Self::changed(out);
            }
        }
        Ok(())
    }

    fn manually_trigger(
        &mut self,
        fields: &Value,
        call: &Call,
        av: &AvState,
        out: &mut Out,
    ) -> Result<(), Fail> {
        let id = Self::connection_id(fields)?;
        let reason = crate::fields::uint(fields, 1)
            .and_then(ActivationReason::from_u64)
            .ok_or(Status::CONSTRAINT_ERROR)?;
        let control = match crate::fields::get(fields, 2) {
            Some(t) => Some(TimeControl::decode(t).ok_or(Status::INVALID_COMMAND)?),
            None => None,
        };
        // UserDefined exists with the Metadata feature only; without it
        // the field is not looked at.
        #[cfg(feature = "provisional")]
        let user_defined = match crate::fields::get(fields, 3) {
            Some(_) if !self.config.metadata => None,
            Some(Value::Bytes(b)) if b.len() <= 256 => Some(b.clone()),
            Some(Value::Bytes(_)) => return Err(Status::CONSTRAINT_ERROR.into()),
            Some(_) => return Err(Status::INVALID_COMMAND.into()),
            None => None,
        };
        #[cfg(not(feature = "provisional"))]
        let user_defined = None;
        if !self.utc_known {
            return Err(Fail::Code(code::INVALID_TIME));
        }
        let i = self.own(id, call)?;
        let c = &self.connections[i];
        if av.blocks(c.options.stream_usage) {
            return Err(Status::INVALID_IN_STATE.into());
        }
        if c.transmitting() {
            return Err(Status::BUSY.into());
        }
        if c.status == TransportStatus::Inactive {
            return Err(Fail::Code(code::INVALID_TRANSPORT_STATUS));
        }
        let tt = c.options.trigger.trigger_type;
        if tt == TriggerType::Continuous {
            return Err(Fail::Code(code::INVALID_TRIGGER_TYPE));
        }
        if tt == TriggerType::Command && control.is_none() {
            return Err(Status::DYNAMIC_CONSTRAINT_ERROR.into());
        }
        if let Some(t) = &control
            && t.max < u32::from(t.initial)
        {
            return Err(Status::CONSTRAINT_ERROR.into());
        }
        let control = control.or(c.options.trigger.motion_time_control);
        self.begin(
            i,
            TriggerType::Command,
            Some(reason),
            control,
            user_defined,
            call.now,
            out,
        );
        Ok(())
    }

    fn find(&self, fields: &Value, call: &Call) -> Result<Invoked, Fail> {
        let id = super::nullable(crate::fields::get(fields, 0).ok_or(Status::INVALID_COMMAND)?)
            .ok_or(Status::INVALID_COMMAND)?;
        let found: Vec<&Connection> = match id {
            None => {
                if self.connections.is_empty() {
                    return Err(Status::NOT_FOUND.into());
                }
                self.connections
                    .iter()
                    .filter(|c| Some(c.fabric) == call.fabric)
                    .collect()
            }
            Some(id) => {
                let id = u16::try_from(id).map_err(|_| Status::NOT_FOUND)?;
                vec![&self.connections[self.own(id, call)?]]
            }
        };
        // Other fabrics' transports only: nothing found (11.7.10.7.2).
        if found.is_empty() {
            return Err(Status::NOT_FOUND.into());
        }
        Ok(Invoked::Response(
            cmd::FIND_TRANSPORT_RESPONSE,
            Value::Structure(vec![ctx(
                0,
                Value::Array(
                    found
                        .iter()
                        .map(|c| Element::anonymous(c.encode(true, self.per_zone())))
                        .collect(),
                ),
            )]),
        ))
    }

    /// Motion was detected in `zone` (App 11.7.7.13.2, 11.7.7.14).
    fn motion(&mut self, zone: Option<u16>, now: u64, out: &mut Out) {
        for i in 0..self.connections.len() {
            let c = &self.connections[i];
            let tr = &c.options.trigger;
            if tr.trigger_type != TriggerType::Motion || c.status != TransportStatus::Active {
                continue;
            }
            let anywhere =
                self.zones.is_none() || tr.motion_zones.as_ref().is_none_or(|z| z.is_empty());
            let matched = anywhere || tr.motion_zones.iter().flatten().any(|z| z.zone == zone);
            if !matched {
                continue;
            }
            match &mut self.connections[i].run {
                Run::Blind(until) if *until > now => {}
                Run::Transmitting(w) => {
                    if !w.motion {
                        continue;
                    }
                    let Some(t) = w.control else { continue };
                    let since = u32::try_from((now - w.started) / 1000).unwrap_or(u32::MAX);
                    // Within the recording; after the first extension only
                    // once the duration before it has passed.
                    let may = since <= w.detected && w.previous.is_none_or(|p| since > p);
                    if may {
                        w.previous = Some(w.detected);
                        w.detected = w.detected.saturating_add(u32::from(t.augmentation));
                    }
                }
                _ => {
                    if self.av.blocks(self.connections[i].options.stream_usage) {
                        continue;
                    }
                    let control = self.connections[i].options.trigger.motion_time_control;
                    self.begin(i, TriggerType::Motion, None, control, None, now, out);
                }
            }
        }
    }

    fn run(
        &mut self,
        command: u32,
        fields: &Value,
        call: &Call,
        av: &AvState,
        zones: &Option<camera::Zones>,
        out: &mut Out,
    ) -> Invoked {
        let r = match command {
            cmd::ALLOCATE_PUSH_TRANSPORT => self.allocate(fields, call, av, zones, out),
            cmd::DEALLOCATE_PUSH_TRANSPORT => self
                .deallocate(fields, call, out)
                .map(|()| status(Status::SUCCESS)),
            cmd::MODIFY_PUSH_TRANSPORT => self
                .modify(fields, call, av, zones, out)
                .map(|()| status(Status::SUCCESS)),
            cmd::SET_TRANSPORT_STATUS => self
                .set_status(fields, call, av, out)
                .map(|()| status(Status::SUCCESS)),
            cmd::MANUALLY_TRIGGER_TRANSPORT => self
                .manually_trigger(fields, call, av, out)
                .map(|()| status(Status::SUCCESS)),
            cmd::FIND_TRANSPORT => self.find(fields, call),
            _ => Err(Status::UNSUPPORTED_COMMAND.into()),
        };
        r.unwrap_or_else(Fail::invoked)
    }

    /// UTC an allocation with options `o` made at System Time `now`
    /// expires at, if it expires and the wall clock is known.
    fn expiry_utc(&self, o: &TransportOptions, now: u64) -> Option<u64> {
        let e = o.expiry_time?;
        Some(self.clock?.utc_ms_at(now) + u64::from(e) * 1000)
    }

    /// The System Time an allocation expires at: by the wall clock when
    /// it is known (so that the time a restart took counts), else as
    /// counted on System Time.
    fn expiry(&self, c: &Connection) -> Option<u64> {
        match (self.clock, c.expires_utc) {
            (Some(k), Some(u)) => Some(u.saturating_sub(k.utc_ms_at(0))),
            _ => c.expires,
        }
    }

    fn due(&self, c: &Connection) -> Option<u64> {
        let run = match &c.run {
            Run::Transmitting(w) => {
                let roll = (w.started.max(c.session_started)) + SESSION_MS;
                Some(w.ends().map_or(roll, |e| e.min(roll)))
            }
            Run::Blind(until) => Some(*until),
            Run::Idle => None,
        };
        [run, self.expiry(c)].into_iter().flatten().min()
    }

    fn restart(&mut self, now: u64, out: &mut Out) {
        for i in 0..self.connections.len() {
            if !self.connections[i].resume {
                continue;
            }
            self.connections[i].resume = false;
            let Run::Transmitting(w) = self.connections[i].run.clone() else {
                continue;
            };
            self.connections[i].run = Run::Idle;
            self.begin(i, w.trigger, w.reason, w.control, w.user_defined, now, out);
        }
    }
}

impl Part for PushAv {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    /// Uploads authenticate with the TLS endpoints the node's TLS Client
    /// Management cluster provisions (App 11.7).
    fn needs_tls_client(&self) -> bool {
        true
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut i = InstanceConfig::default();
        if self.per_zone() {
            i.feature_map |= feature::PER_ZONE_SENSITIVITY;
        }
        // The provisional Metadata feature ("P, O"), offered as optional.
        #[cfg(feature = "provisional")]
        if self.config.metadata {
            i.feature_map |= feature::METADATA;
            i.feature_conformance.insert("METADATA", "O");
        }
        i
    }

    /// SupportedFormats holds CMAF with CMAFIngest (App 11.7.9.1).
    fn check(&self) -> Result<(), ()> {
        let base = SupportedFormat {
            container_format: CONTAINER_CMAF,
            ingest_method: INGEST_CMAF,
        };
        let f = &self.config.supported_formats;
        let mut seen = std::collections::BTreeSet::new();
        (f.contains(&base)
            && f.iter()
                .all(|s| seen.insert((s.container_format, s.ingest_method))))
        .then_some(())
        .ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        match attribute {
            attr::SUPPORTED_FORMATS => Ok(Value::Array(
                self.config
                    .supported_formats
                    .iter()
                    .map(|s| {
                        Element::anonymous(Value::Structure(vec![
                            ctx(0, u(s.container_format)),
                            ctx(1, u(s.ingest_method)),
                        ]))
                    })
                    .collect(),
            )),
            // Read over a transport that is not large-message capable,
            // as every transport of the node is: the options are left
            // out (App 11.7.9.2).
            attr::CURRENT_CONNECTIONS => Ok(Value::Array(
                self.connections
                    .iter()
                    .map(|c| Element::anonymous(c.encode(false, self.per_zone())))
                    .collect(),
            )),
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
        let zones = camera::zones(peers, call.now);
        self.run(command, fields, call, &av, &zones, out)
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
        self.clock = clock;
    }

    /// The transports are the node's: they change once the thing has
    /// taken the command.
    fn keeps(&self, command: u32) -> bool {
        command != cmd::FIND_TRANSPORT
    }

    fn next_due(&self) -> Option<u64> {
        self.connections.iter().filter_map(|c| self.due(c)).min()
    }

    fn tick(&mut self, now: u64, out: &mut Out) {
        // Expired allocations go, their recording stopped first.
        while let Some(i) = self
            .connections
            .iter()
            .position(|c| self.expiry(c).is_some_and(|e| e <= now))
        {
            self.end(i, true, now, out);
            let c = self.connections.remove(i);
            self.let_go(&c.options);
            Self::changed(out);
            Self::act(
                out,
                Action::Deallocated {
                    connection: c.id,
                    tls_endpoint: c.options.tls_endpoint,
                },
            );
        }
        for i in 0..self.connections.len() {
            match self.connections[i].run.clone() {
                Run::Blind(until) if until <= now => self.connections[i].run = Run::Idle,
                Run::Transmitting(w) => {
                    if w.ends().is_some_and(|e| e <= now) {
                        self.end(i, false, now, out);
                    } else if now >= self.connections[i].session_started + SESSION_MS {
                        // A CMAF session lasts five minutes at most: the
                        // recording goes on in the next one.
                        let c = &self.connections[i];
                        let (id, old) = (c.id, c.session_number);
                        Self::end_event(c, out);
                        Self::act(
                            out,
                            Action::Stop {
                                connection: id,
                                session_number: old,
                                cancel: false,
                            },
                        );
                        let started = w.started;
                        let detected = w.detected;
                        let previous = w.previous;
                        self.begin(i, w.trigger, w.reason, w.control, w.user_defined, now, out);
                        if let Run::Transmitting(n) = &mut self.connections[i].run {
                            n.started = started;
                            n.detected = detected;
                            n.previous = previous;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn acts_among(&self) -> bool {
        true
    }

    /// Keeps the privacy modes and zones of the endpoint at hand, starts
    /// a continuous transport the privacy modes no longer hold back, and
    /// restarts the recordings a restart broke off.
    fn among(&mut self, now: u64, peers: &mut BTreeMap<u32, Box<dyn Part>>, out: &mut Out) {
        self.av = camera::av_state(peers, now);
        self.zones = camera::zones(peers, now);
        self.references.flush(peers, out);
        self.restart(now, out);
        for i in 0..self.connections.len() {
            let c = &self.connections[i];
            if c.status == TransportStatus::Active
                && c.options.trigger.trigger_type == TriggerType::Continuous
                && matches!(c.run, Run::Idle)
                && !self.av.blocks(c.options.stream_usage)
                && self.utc_known
            {
                self.begin(i, TriggerType::Continuous, None, None, None, now, out);
            }
        }
    }

    fn camera_activity(&mut self, a: &Activity, now: u64, out: &mut Out) -> Result<(), Status> {
        match a {
            Activity::Motion { zone } => {
                self.motion(*zone, now, out);
                Ok(())
            }
            _ => Err(Status::UNSUPPORTED_CLUSTER),
        }
    }

    fn remove_fabric(&mut self, fabric: u8, out: &mut Out) {
        while let Some(i) = self.connections.iter().position(|c| c.fabric == fabric) {
            // A recording in progress is cut off: Stop, and its End event.
            self.end(i, true, 0, out);
            let c = self.connections.remove(i);
            self.let_go(&c.options);
            Self::changed(out);
            Self::act(
                out,
                Action::Deallocated {
                    connection: c.id,
                    tls_endpoint: c.options.tls_endpoint,
                },
            );
        }
    }

    fn save(&self) -> Option<Value> {
        Some(Value::Structure(vec![
            ctx(0, u(self.next_id)),
            ctx(
                1,
                Value::Array(
                    self.connections
                        .iter()
                        .map(|c| {
                            let window = match &c.run {
                                Run::Transmitting(w) => {
                                    let mut m = vec![
                                        ctx(0, u(w.trigger as u8)),
                                        ctx(1, w.control.map_or(Value::Null, |t| t.encode())),
                                    ];
                                    if let Some(r) = w.reason {
                                        m.push(ctx(2, u(r as u8)));
                                    }
                                    if let Some(b) = &w.user_defined {
                                        m.push(ctx(3, Value::Bytes(b.clone())));
                                    }
                                    Value::Structure(m)
                                }
                                _ => Value::Null,
                            };
                            Element::anonymous(Value::Structure(vec![
                                ctx(0, u(c.id)),
                                ctx(1, u(c.fabric)),
                                ctx(2, u(c.status as u8)),
                                ctx(3, c.options.encode()),
                                ctx(4, u(c.session_number)),
                                ctx(5, u(c.session_started)),
                                ctx(6, Value::Bool(c.session_used)),
                                ctx(7, window),
                                ctx(8, super::opt_u(c.expires_utc)),
                            ]))
                        })
                        .collect(),
                ),
            ),
        ]))
    }

    /// The transports come back; those that were transmitting restart
    /// (App 11.7.10.1.2), and an expiry counts again from the restart.
    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let bad = Status::INVALID_DATA_TYPE;
        self.next_id = get_u(saved, 0).ok_or(bad)?;
        let mut connections = Vec::new();
        for e in list(crate::fields::get(saved, 1).ok_or(bad)?) {
            let v = &e.value;
            let options = crate::fields::get(v, 3)
                .and_then(TransportOptions::decode)
                .ok_or(bad)?;
            let run = match crate::fields::get(v, 7) {
                Some(w @ Value::Structure(_)) => Run::Transmitting(Window {
                    trigger: crate::fields::uint(w, 0)
                        .and_then(TriggerType::from_u64)
                        .ok_or(bad)?,
                    reason: crate::fields::uint(w, 2).and_then(ActivationReason::from_u64),
                    started: 0,
                    control: crate::fields::get(w, 1).and_then(TimeControl::decode),
                    detected: 0,
                    previous: None,
                    motion: false,
                    blind: false,
                    user_defined: match crate::fields::get(w, 3) {
                        Some(Value::Bytes(b)) => Some(b.clone()),
                        _ => None,
                    },
                }),
                _ => Run::Idle,
            };
            connections.push(Connection {
                id: get_u(v, 0).ok_or(bad)?,
                fabric: get_u(v, 1).ok_or(bad)?,
                status: if crate::fields::uint(v, 2) == Some(0) {
                    TransportStatus::Active
                } else {
                    TransportStatus::Inactive
                },
                expires: None,
                expires_utc: get_u(v, 8),
                resume: matches!(run, Run::Transmitting(_)),
                session_number: get_u(v, 4).ok_or(bad)?,
                session_started: get_u(v, 5).ok_or(bad)?,
                session_used: crate::fields::boolean(v, 6).ok_or(bad)?,
                run,
                options,
            });
        }
        // The expiry counts from now: System Time starts again.
        for c in &mut connections {
            c.expires = c.options.expiry_time.map(|e| u64::from(e) * 1000);
        }
        self.connections = connections;
        Ok(())
    }
}

impl super::Device {
    /// With a Push AV Stream Transport cluster (App 11.7), which reads the
    /// Camera AV Stream Management cluster of the endpoint for its
    /// privacy modes, stream usages and streams, and its Zone Management
    /// cluster, if any, for the motion zones.
    pub fn with_push_av_stream_transport(self, config: Config) -> Self {
        self.with_part(PushAv::new(config))
    }
}

/// The stream usages a soft privacy mode holds back, for tests and
/// applications reasoning about them.
pub fn held_back_by_soft_privacy(recording: bool, livestream: bool) -> Vec<u8> {
    let mut v = Vec::new();
    if recording {
        v.extend([usage::RECORDING, usage::ANALYSIS]);
    }
    if livestream {
        v.push(usage::LIVE_VIEW);
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::camera::testing::{Av, Peers, Zones, call, camera, peers};

    const F1: u8 = 1;
    const F2: u8 = 2;

    fn tls() -> TlsEndpoints {
        Arc::new(|fabric, id| match (fabric, id) {
            (_, 9) => TlsEndpoint::Missing,
            (F1, 1) | (F2, 2) => TlsEndpoint::Valid,
            (_, 3) => TlsEndpoint::NoCertificate,
            _ => TlsEndpoint::OtherFabric,
        })
    }

    fn cam() -> Av {
        Av {
            priorities: vec![usage::RECORDING, usage::LIVE_VIEW],
            video: vec![(1, 1000, 2_000_000), (2, 2000, 1_000_000)],
            audio: vec![(5, 64_000)],
            bandwidth: Some(20_000_000),
            ..Default::default()
        }
    }

    fn control(initial: u16, augmentation: u16, max: u32, blind: u16) -> TimeControl {
        TimeControl {
            initial,
            augmentation,
            max,
            blind,
        }
    }

    fn opts(trigger: TriggerType) -> TransportOptions {
        TransportOptions {
            stream_usage: usage::RECORDING,
            tls_endpoint: 1,
            url: "https://ingest.example.org/home/cam1/".into(),
            trigger: TriggerOptions {
                trigger_type: trigger,
                motion_zones: None,
                motion_sensitivity: None,
                motion_time_control: (trigger == TriggerType::Motion)
                    .then_some(control(10, 5, 60, 20)),
                max_pre_roll_len: (trigger != TriggerType::Continuous).then_some(0),
            },
            ingest_method: INGEST_CMAF,
            container: ContainerOptions {
                container_type: CONTAINER_CMAF,
                cmaf: Some(CmafOptions {
                    interface: CMAF_INTERFACE_1,
                    segment_duration: 4000,
                    chunk_duration: 0,
                    #[cfg(feature = "provisional")]
                    metadata_enabled: false,
                }),
            },
            expiry_time: None,
            video_streams: vec![NamedStream {
                name: "video".into(),
                id: 1,
            }],
            audio_streams: vec![NamedStream {
                name: "audio".into(),
                id: 5,
            }],
        }
    }

    struct T {
        p: PushAv,
        peers: Peers,
        out: Out,
    }

    impl T {
        fn new(zones: Option<Zones>) -> Self {
            let mut p = PushAv::new(Config::new(tls()));
            p.utc_known = true;
            let mut t = Self {
                p,
                peers: peers(cam(), zones),
                out: Out::default(),
            };
            t.look(0);
            t
        }

        fn look(&mut self, now: u64) {
            self.p.among(now, &mut self.peers, &mut self.out);
        }

        fn invoke(&mut self, command: u32, fields: Vec<Element>, fabric: u8, now: u64) -> Invoked {
            let c = call(fabric, 0x99, now);
            let r = self.p.invoke_among(
                command,
                &Value::Structure(fields),
                &c,
                &mut self.peers,
                &mut self.out,
            );
            self.look(now);
            r
        }

        fn allocate(&mut self, o: &TransportOptions, fabric: u8) -> Invoked {
            self.invoke(
                cmd::ALLOCATE_PUSH_TRANSPORT,
                vec![ctx(0, o.encode())],
                fabric,
                0,
            )
        }

        fn status(&mut self, id: Option<u16>, active: bool, fabric: u8, now: u64) -> Invoked {
            let id = id.map_or(Value::Null, u);
            self.invoke(
                cmd::SET_TRANSPORT_STATUS,
                vec![ctx(0, id), ctx(1, u(u8::from(!active)))],
                fabric,
                now,
            )
        }

        fn trigger(&mut self, id: u16, t: Option<TimeControl>, now: u64) -> Invoked {
            let mut f = vec![
                ctx(0, u(id)),
                ctx(1, u(ActivationReason::DoorbellPressed as u8)),
            ];
            if let Some(t) = t {
                f.push(ctx(2, t.encode()));
            }
            self.invoke(cmd::MANUALLY_TRIGGER_TRANSPORT, f, F1, now)
        }

        fn tick(&mut self, now: u64) {
            self.p.tick(now, &mut self.out);
        }

        fn motion(&mut self, zone: Option<u16>, now: u64) {
            self.p
                .camera_activity(&Activity::Motion { zone }, now, &mut self.out)
                .unwrap();
        }

        fn actions(&mut self) -> Vec<Action> {
            std::mem::take(&mut self.out.effects)
                .into_iter()
                .filter_map(|e| match e {
                    Effect::Camera(CameraAction::PushAv(a)) => Some(a),
                    _ => None,
                })
                .collect()
        }

        /// The events since the last look: (event, fields).
        fn events(&mut self) -> Vec<(u32, Value)> {
            std::mem::take(&mut self.out.events)
                .into_iter()
                .map(|(_, e, _, v)| (e, v))
                .collect()
        }
    }

    fn code(i: &Invoked) -> (Status, Option<u8>) {
        match i {
            Invoked::Status(s) => (s.status, s.cluster_status),
            _ => (Status::SUCCESS, None),
        }
    }

    fn fails(c: u8) -> (Status, Option<u8>) {
        (Status::FAILURE, Some(c))
    }

    fn plain(s: Status) -> (Status, Option<u8>) {
        (s, None)
    }

    fn begin(
        id: u16,
        trigger: TriggerType,
        reason: Option<ActivationReason>,
        session: u64,
    ) -> (u32, Value) {
        let mut m = vec![ctx(0, u(id)), ctx(1, u(trigger as u8))];
        if let Some(r) = reason {
            m.push(ctx(2, u(r as u8)));
        }
        m.push(ctx(3, u(CONTAINER_CMAF)));
        m.push(ctx(4, u(session)));
        (event::PUSH_TRANSPORT_BEGIN, Value::Structure(m))
    }

    fn end(id: u16, session: u64) -> (u32, Value) {
        (
            event::PUSH_TRANSPORT_END,
            Value::Structure(vec![
                ctx(0, u(id)),
                ctx(1, u(CONTAINER_CMAF)),
                ctx(2, u(session)),
            ]),
        )
    }

    // The cluster is at revision 2, with PerZoneSensitivity as
    // configured (Metadata, provisional, left out); SupportedFormats
    // holds CMAF with CMAFIngest, without which the cluster is refused.
    // req: APP-11.7.3-001, APP-11.7.6-001, APP-11.7.9.1-001, APP-11.7.9.1-002, APP-11.7.7.1.3-001, APP-11.7.7.1.3-002, APP-11.7.7.1.3-003, APP-11.7.7.1.3-004, APP-11.7.1-004
    #[test]
    fn definition_and_formats() {
        assert_eq!(DEF.revision, 2);
        assert!(DEF.check().is_empty(), "{:?}", DEF.check());
        let mut c = Config::new(tls());
        let p = PushAv::new(c.clone());
        assert_eq!(p.instance_config().feature_map, 0);
        assert_eq!(p.check(), Ok(()));
        assert_eq!(
            p.read(attr::SUPPORTED_FORMATS, 0).unwrap(),
            Value::Array(vec![Element::anonymous(Value::Structure(vec![
                ctx(0, u(CONTAINER_CMAF)),
                ctx(1, u(INGEST_CMAF)),
            ]))])
        );
        c.per_zone_sensitivity = true;
        assert_eq!(
            PushAv::new(c.clone()).instance_config().feature_map,
            feature::PER_ZONE_SENSITIVITY
        );
        c.supported_formats.clear();
        assert_eq!(PushAv::new(c).check(), Err(()));
    }

    // AllocatePushTransport keeps an Inactive transport of the accessing
    // fabric under a new ID and answers with it whole; CurrentConnections
    // lists it without its options, which no large-message transport
    // carries; the application learns of it, with the motion sensitivity
    // the trigger uses, and the camera of its streams.
    // req: APP-11.7-001, APP-11.7.10.1-001, APP-11.7.10.1.1-001, APP-11.7.10.1.2-001, APP-11.7.10.1.2-003, APP-11.7.10.1.2-005, APP-11.7.9.2-001, APP-11.7.9.2-002, APP-11.7.7.10.6-049, APP-11.7.7.10.6-050, APP-11.7.7.10.6-051, APP-11.7.7.10.6-052, APP-11.7.7.10.6-017, APP-11.7.7.10.6-038, APP-11.7.7.10.6-042, APP-11.7.7.10.6-043, APP-11.7.7.10.6-044, APP-11.7.7.10.6-047, APP-11.7.7.10.6-048, APP-11.7.7.10.6-004, APP-11.7.7.10.1-001, APP-11.7.7.10.2-001, APP-11.7.7.10.3-001
    #[test]
    fn allocate() {
        let mut t = T::new(None);
        let o = opts(TriggerType::Motion);
        let r = t.allocate(&o, F1);
        let Invoked::Response(cmd::ALLOCATE_PUSH_TRANSPORT_RESPONSE, v) = r else {
            panic!("{r:?}")
        };
        let conf = crate::fields::get(&v, 0).unwrap();
        assert_eq!(crate::fields::uint(conf, 0), Some(0));
        assert_eq!(
            crate::fields::uint(conf, 1),
            Some(TransportStatus::Inactive as u64)
        );
        assert_eq!(
            TransportOptions::decode(crate::fields::get(conf, 2).unwrap()),
            Some(o.clone())
        );
        let current = t.p.read(attr::CURRENT_CONNECTIONS, 0).unwrap();
        assert_eq!(
            current,
            Value::Array(vec![Element::anonymous(Value::Structure(vec![
                ctx(0, u(0u8)),
                ctx(1, u(TransportStatus::Inactive as u8)),
                ctx(0xFE, u(F1)),
            ]))])
        );
        let a = t.actions();
        let [Action::Allocated(tr)] = &a[..] else {
            panic!("{a:?}")
        };
        assert_eq!(tr.motion_sensitivity, DEFAULT_SENSITIVITY);
        assert_eq!(tr.options, o);
        assert_eq!(camera(&t.peers).references, vec![(vec![1], vec![5], true)]);
        assert!(t.out.persist);
        // The next allocation takes the next ID.
        let r = t.allocate(&o, F1);
        assert!(matches!(r, Invoked::Response(_, ref v)
            if crate::fields::uint(crate::fields::get(v, 0).unwrap(), 0) == Some(1)));
    }

    // The motion sensitivity of a trigger: MotionSensitivity, else the
    // Zone Management cluster's Sensitivity, else 10.
    // req: APP-11.7.7.10.6-013, APP-11.7.7.10.6-015, APP-11.7.7.10.6-016, APP-11.7.7.10.6-017
    #[test]
    fn motion_sensitivity() {
        let zones = Zones {
            zones: vec![(1, true)],
            max_zones: 4,
            sensitivity: Some(4),
        };
        let mut t = T::new(Some(zones));
        let mut o = opts(TriggerType::Motion);
        t.allocate(&o, F1);
        o.trigger.motion_sensitivity = Some(7);
        t.allocate(&o, F1);
        let a = t.actions();
        let s: Vec<u8> = a
            .iter()
            .filter_map(|a| match a {
                Action::Allocated(tr) => Some(tr.motion_sensitivity),
                _ => None,
            })
            .collect();
        assert_eq!(s, vec![4, 7]);
    }

    // A zone's own sensitivity counts with PerZoneSensitivity only, the
    // single MotionSensitivity without it.
    // req: APP-11.7.7.10.6-008, APP-11.7.7.10.6-014
    #[test]
    fn sensitivities_by_feature() {
        let zones = || Zones {
            zones: vec![(1, true)],
            max_zones: 4,
            sensitivity: Some(3),
        };
        let mut o = opts(TriggerType::Motion);
        o.trigger.motion_zones = Some(vec![ZoneOptions {
            zone: Some(1),
            sensitivity: Some(8),
        }]);
        o.trigger.motion_sensitivity = Some(6);
        let mut t = T::new(Some(zones()));
        t.allocate(&o, F1);
        let a = t.actions();
        let [Action::Allocated(tr)] = &a[..] else {
            panic!("{a:?}")
        };
        assert_eq!(tr.motion_sensitivity, 6);
        assert_eq!(
            tr.options.trigger.motion_zones.as_ref().unwrap()[0].sensitivity,
            None
        );
        let mut t = T::new(Some(zones()));
        t.p.config.per_zone_sensitivity = true;
        t.allocate(&o, F1);
        let a = t.actions();
        let [Action::Allocated(tr)] = &a[..] else {
            panic!("{a:?}")
        };
        assert_eq!(tr.options.trigger.motion_sensitivity, None);
        assert_eq!(
            tr.options.trigger.motion_zones.as_ref().unwrap()[0].sensitivity,
            Some(8)
        );
    }

    // The checks of AllocatePushTransport, in the order of 11.7.10.1.2,
    // each failing alone.
    // req: APP-11.7.10.1.2-001, APP-11.7.1.1.3-001, APP-11.7.1.1.3-014, APP-11.7.7.10.2-002, APP-11.7.7.10.6-005, APP-11.7.7.10.6-006, APP-11.7.7.10.6-012, APP-11.7.7.10.6-019, APP-11.7.7.10.6-021, APP-11.7.7.10.6-039, APP-11.7.7.10.6-040, APP-11.7.7.10.6-041, APP-11.7.7.1.3-005, APP-11.7.7.1.3-006, APP-11.7.7.1.3-007, APP-11.7.7.1.3-008
    #[test]
    fn allocation_checks() {
        let zones = || Zones {
            zones: vec![(1, true), (2, true), (3, false)],
            max_zones: 2,
            sensitivity: None,
        };
        let check = |o: TransportOptions| {
            let mut t = T::new(Some(zones()));
            code(&t.allocate(&o, F1))
        };
        let ok = opts(TriggerType::Command);
        assert_eq!(check(ok.clone()), plain(Status::SUCCESS));
        let mut t = T::new(None);
        t.p.utc_known = false;
        assert_eq!(code(&t.allocate(&ok, F1)), fails(code::INVALID_TIME));
        for tls in [9, 2, 3] {
            assert_eq!(
                check(TransportOptions {
                    tls_endpoint: tls,
                    ..ok.clone()
                }),
                fails(code::INVALID_TLS_ENDPOINT)
            );
        }
        assert_eq!(
            check(TransportOptions {
                ingest_method: 1,
                ..ok.clone()
            }),
            fails(code::INVALID_COMBINATION)
        );
        for url in [
            "http://ingest.example.org/cam/",
            "https://ingest.example.org/cam",
            "https://ingest.example.org/cam/#a/",
            "https://ingest.example.org/c?x=1/",
            "https:///nohost/",
        ] {
            assert_eq!(
                check(TransportOptions {
                    url: url.into(),
                    ..ok.clone()
                }),
                fails(code::INVALID_URL),
                "{url}"
            );
        }
        assert_eq!(
            check(TransportOptions {
                stream_usage: usage::ANALYSIS,
                ..ok.clone()
            }),
            fails(code::INVALID_STREAM_USAGE)
        );
        let with_zones = |z: Vec<Option<u16>>| {
            let mut o = opts(TriggerType::Motion);
            o.trigger.motion_zones = Some(
                z.into_iter()
                    .map(|zone| ZoneOptions {
                        zone,
                        sensitivity: None,
                    })
                    .collect(),
            );
            o
        };
        assert_eq!(
            check(with_zones(vec![Some(1), None])),
            plain(Status::SUCCESS)
        );
        assert_eq!(
            check(with_zones(vec![Some(1), Some(1)])),
            plain(Status::ALREADY_EXISTS)
        );
        assert_eq!(
            check(with_zones(vec![Some(1), Some(2), None])),
            plain(Status::DYNAMIC_CONSTRAINT_ERROR)
        );
        assert_eq!(check(with_zones(vec![Some(7)])), fails(code::INVALID_ZONE));
        // Zone 3 is not a motion zone.
        assert_eq!(check(with_zones(vec![Some(3)])), fails(code::INVALID_ZONE));
        let mut big = ok.clone();
        big.video_streams = vec![
            NamedStream {
                name: "a".into(),
                id: 1,
            },
            NamedStream {
                name: "b".into(),
                id: 2,
            },
        ];
        assert_eq!(check(big.clone()), plain(Status::SUCCESS));
        let mut t = T::new(None);
        t.peers.insert(
            camera::av::ID,
            Box::new(Av {
                bandwidth: Some(5_000_000),
                ..cam()
            }),
        );
        assert_eq!(code(&t.allocate(&big, F1)), plain(Status::SUCCESS));
        assert_eq!(
            code(&t.allocate(&big, F1)),
            plain(Status::RESOURCE_EXHAUSTED)
        );
        assert_eq!(
            check(TransportOptions {
                video_streams: vec![],
                audio_streams: vec![],
                ..ok.clone()
            }),
            fails(code::INVALID_STREAM)
        );
        let named = |n: &str, id: u16| NamedStream { name: n.into(), id };
        assert_eq!(
            check(TransportOptions {
                video_streams: vec![named("a", 1), named("a", 2)],
                ..ok.clone()
            }),
            fails(code::DUPLICATE_STREAM_VALUES)
        );
        assert_eq!(
            check(TransportOptions {
                video_streams: vec![named("a", 1), named("b", 1)],
                ..ok.clone()
            }),
            fails(code::DUPLICATE_STREAM_VALUES)
        );
        assert_eq!(
            check(TransportOptions {
                audio_streams: vec![named("video", 5)],
                ..ok.clone()
            }),
            fails(code::DUPLICATE_STREAM_VALUES)
        );
        assert_eq!(
            check(TransportOptions {
                video_streams: vec![named("v", 8)],
                ..ok.clone()
            }),
            fails(code::INVALID_STREAM)
        );
        let mut odd = ok.clone();
        odd.container.cmaf.as_mut().unwrap().segment_duration = 4500;
        assert_eq!(check(odd), fails(code::INVALID_OPTIONS));
        let mut pre = ok.clone();
        pre.trigger.max_pre_roll_len = Some(500);
        assert_eq!(check(pre.clone()), fails(code::INVALID_PRE_ROLL_LENGTH));
        pre.trigger.max_pre_roll_len = Some(8000);
        assert_eq!(check(pre), plain(Status::SUCCESS));
        assert_eq!(
            check(TransportOptions {
                audio_streams: vec![named("a", 6)],
                ..ok.clone()
            }),
            fails(code::INVALID_STREAM)
        );
        // A motion trigger needs its time control; a time control's
        // MaxDuration reaches InitialDuration; a CMAF container has its
        // options, with chunks of half a segment at most.
        let mut m = opts(TriggerType::Motion);
        m.trigger.motion_time_control = None;
        assert_eq!(check(m.clone()), plain(Status::INVALID_COMMAND));
        m.trigger.motion_time_control = Some(control(10, 0, 9, 0));
        assert_eq!(check(m), plain(Status::CONSTRAINT_ERROR));
        let mut c = ok.clone();
        c.container.cmaf = None;
        assert_eq!(check(c), plain(Status::INVALID_COMMAND));
        let mut c = ok.clone();
        c.container.cmaf.as_mut().unwrap().chunk_duration = 2001;
        assert_eq!(check(c), plain(Status::CONSTRAINT_ERROR));
    }

    // DeallocatePushTransport and ModifyPushTransport: NOT_FOUND for
    // another fabric's transport, BUSY while it uploads; Modify checks
    // the time first and replaces the options; Deallocate takes the
    // transport out, lets the camera's streams and the TLS endpoint go.
    // req: APP-11.7.10.1.2-007, APP-11.7.10.1.2-008, APP-11.7.10.1.2-009, APP-11.7.10.1.2-010, APP-11.7.10.1.2-011, APP-11.7.10.1.2-012, APP-11.7.10.1.2-013
    #[test]
    fn deallocate_and_modify() {
        let mut t = T::new(None);
        t.allocate(&opts(TriggerType::Command), F1);
        t.actions();
        let id = || vec![ctx(0, u(0u8))];
        let mut changed = opts(TriggerType::Command);
        changed.url = "https://other.example.org/x/".into();
        let modify = |o: &TransportOptions| vec![ctx(0, u(0u8)), ctx(1, o.encode())];
        assert_eq!(
            code(&t.invoke(cmd::DEALLOCATE_PUSH_TRANSPORT, id(), F2, 0)),
            plain(Status::NOT_FOUND)
        );
        assert_eq!(
            code(&t.invoke(cmd::MODIFY_PUSH_TRANSPORT, modify(&changed), F2, 0)),
            plain(Status::NOT_FOUND)
        );
        t.p.utc_known = false;
        assert_eq!(
            code(&t.invoke(cmd::MODIFY_PUSH_TRANSPORT, modify(&changed), F1, 0)),
            fails(code::INVALID_TIME)
        );
        t.p.utc_known = true;
        t.status(Some(0), true, F1, 0);
        t.trigger(0, Some(control(30, 0, 30, 0)), 0);
        assert_eq!(
            code(&t.invoke(cmd::DEALLOCATE_PUSH_TRANSPORT, id(), F1, 0)),
            plain(Status::BUSY)
        );
        assert_eq!(
            code(&t.invoke(cmd::MODIFY_PUSH_TRANSPORT, modify(&changed), F1, 0)),
            plain(Status::BUSY)
        );
        t.tick(30_000);
        t.actions();
        assert_eq!(
            code(&t.invoke(cmd::MODIFY_PUSH_TRANSPORT, modify(&changed), F1, 31_000)),
            plain(Status::SUCCESS)
        );
        let a = t.actions();
        assert!(
            matches!(&a[..], [Action::Modified { transport, old_tls_endpoint: 1 }] if transport.options == changed),
            "{a:?}"
        );
        assert_eq!(
            code(&t.invoke(cmd::DEALLOCATE_PUSH_TRANSPORT, id(), F1, 31_000)),
            plain(Status::SUCCESS)
        );
        assert_eq!(
            t.actions(),
            vec![Action::Deallocated {
                connection: 0,
                tls_endpoint: 1
            }]
        );
        assert_eq!(
            t.p.read(attr::CURRENT_CONNECTIONS, 0).unwrap(),
            Value::Array(vec![])
        );
        assert_eq!(
            camera(&t.peers).references,
            vec![
                (vec![1], vec![5], true),
                (vec![1], vec![5], false),
                (vec![1], vec![5], true),
                (vec![1], vec![5], false),
            ]
        );
    }

    // SetTransportStatus: Active needs the time; a null ID sets every
    // transport of the fabric; a continuous transport starts at once, in
    // CMAF session 1, and ends (End event, uploads cancelled) when set
    // Inactive; every transport set Inactive gets its End event.
    // req: APP-11.7.10.1.2-014, APP-11.7.10.1.2-015, APP-11.7.10.1.2-016, APP-11.7.11.1-001, APP-11.7.11.1-002, APP-11.7.11.1.1-001, APP-11.7.11.1.2-001, APP-11.7.11.1.4-001, APP-11.7.11.1.5-001, APP-11.7.11.1.5-002, APP-11.7.11.1.5-003, APP-11.7.11.1.5-004, APP-11.7.11.1.5-005, APP-11.7.11.1.5-006, APP-11.7.11.1.5-007, APP-11.7.7.10.6-009, APP-11.7.7.10.6-010, APP-11.7.1.1.3-004, APP-11.7.1.1.3-011
    #[test]
    fn set_transport_status() {
        let mut t = T::new(None);
        t.allocate(&opts(TriggerType::Continuous), F1);
        t.allocate(&opts(TriggerType::Command), F1);
        let mut other = opts(TriggerType::Continuous);
        other.tls_endpoint = 2;
        t.allocate(&other, F2);
        t.actions();
        t.p.utc_known = false;
        assert_eq!(
            code(&t.status(None, true, F1, 0)),
            fails(code::INVALID_TIME)
        );
        t.p.utc_known = true;
        assert_eq!(
            code(&t.status(Some(2), true, F1, 0)),
            plain(Status::NOT_FOUND)
        );
        assert_eq!(code(&t.status(None, true, F1, 0)), plain(Status::SUCCESS));
        assert_eq!(t.events(), vec![begin(0, TriggerType::Continuous, None, 1)]);
        assert!(matches!(
            &t.actions()[..],
            [Action::Start {
                connection: 0,
                session_number: 1,
                trigger: TriggerType::Continuous,
                reason: None,
                ..
            }]
        ));
        let statuses: Vec<_> = list(&t.p.read(attr::CURRENT_CONNECTIONS, 0).unwrap())
            .iter()
            .map(|e| crate::fields::uint(&e.value, 1).unwrap())
            .collect();
        assert_eq!(statuses, vec![0, 0, 1]);
        assert_eq!(
            code(&t.status(None, false, F1, 1000)),
            plain(Status::SUCCESS)
        );
        assert_eq!(t.events(), vec![end(0, 1), end(1, 1)]);
        assert_eq!(
            t.actions(),
            vec![Action::Stop {
                connection: 0,
                session_number: 1,
                cancel: true
            }]
        );
        // Active again: the next recording is the next session.
        t.status(Some(0), true, F1, 2000);
        assert_eq!(t.events(), vec![begin(0, TriggerType::Continuous, None, 2)]);
    }

    // A privacy mode holds a continuous transport back; it starts once
    // the mode is off.
    // req: APP-11.7.10.1.2-016
    #[test]
    fn privacy_holds_a_continuous_transport_back() {
        let mut t = T::new(None);
        t.peers.insert(
            camera::av::ID,
            Box::new(Av {
                soft_recording: true,
                ..cam()
            }),
        );
        t.look(0);
        t.allocate(&opts(TriggerType::Continuous), F1);
        t.status(Some(0), true, F1, 0);
        assert!(t.events().is_empty());
        t.peers.insert(camera::av::ID, Box::new(cam()));
        t.look(5000);
        assert_eq!(t.events(), vec![begin(0, TriggerType::Continuous, None, 1)]);
    }

    // ManuallyTriggerTransport: the time, the transport, privacy, BUSY,
    // the status, the trigger type and the time control are checked in
    // turn; then the recording starts with the reason, as a Command
    // trigger, and ends by its time control, with no blind period after.
    // req: APP-11.7.10.1.2-017, APP-11.7.10.1.2-018, APP-11.7.10.1.2-019, APP-11.7.10.1.2-020, APP-11.7.10.1.2-022, APP-11.7.11.1-003, APP-11.7.11.1-004, APP-11.7.11.1.3-001, APP-11.7.7.10.6-020
    #[test]
    fn manual_trigger() {
        let mut t = T::new(None);
        t.allocate(&opts(TriggerType::Command), F1);
        t.allocate(&opts(TriggerType::Continuous), F1);
        t.allocate(&opts(TriggerType::Motion), F1);
        t.actions();
        let tc = Some(control(10, 0, 10, 99));
        t.p.utc_known = false;
        assert_eq!(code(&t.trigger(0, tc, 0)), fails(code::INVALID_TIME));
        t.p.utc_known = true;
        assert_eq!(code(&t.trigger(7, tc, 0)), plain(Status::NOT_FOUND));
        assert_eq!(
            code(&t.invoke(
                cmd::MANUALLY_TRIGGER_TRANSPORT,
                vec![ctx(0, u(0u8)), ctx(1, u(0u8))],
                F2,
                0
            )),
            plain(Status::NOT_FOUND)
        );
        t.peers.insert(
            camera::av::ID,
            Box::new(Av {
                hard: true,
                ..cam()
            }),
        );
        assert_eq!(code(&t.trigger(0, tc, 0)), plain(Status::INVALID_IN_STATE));
        t.peers.insert(
            camera::av::ID,
            Box::new(Av {
                soft_recording: true,
                ..cam()
            }),
        );
        assert_eq!(code(&t.trigger(0, tc, 0)), plain(Status::INVALID_IN_STATE));
        t.peers.insert(camera::av::ID, Box::new(cam()));
        assert_eq!(
            code(&t.trigger(0, tc, 0)),
            fails(code::INVALID_TRANSPORT_STATUS)
        );
        t.status(None, true, F1, 0);
        t.events();
        t.actions();
        assert_eq!(code(&t.trigger(1, tc, 0)), plain(Status::BUSY));
        // Continuous, Active and not transmitting: its trigger type.
        let mut x = T::new(None);
        x.allocate(&opts(TriggerType::Continuous), F1);
        x.peers.insert(
            camera::av::ID,
            Box::new(Av {
                soft_recording: true,
                ..cam()
            }),
        );
        x.look(0);
        x.status(Some(0), true, F1, 0);
        x.peers.insert(
            camera::av::ID,
            Box::new(Av {
                soft_livestream: true,
                ..cam()
            }),
        );
        assert_eq!(
            code(&x.trigger(0, tc, 0)),
            fails(code::INVALID_TRIGGER_TYPE)
        );
        assert_eq!(
            code(&t.trigger(0, None, 0)),
            plain(Status::DYNAMIC_CONSTRAINT_ERROR)
        );
        t.actions();
        t.events();
        assert_eq!(code(&t.trigger(0, tc, 100)), plain(Status::SUCCESS));
        assert_eq!(
            t.events(),
            vec![begin(
                0,
                TriggerType::Command,
                Some(ActivationReason::DoorbellPressed),
                1
            )]
        );
        assert!(matches!(
            &t.actions()[..],
            [Action::Start {
                reason: Some(ActivationReason::DoorbellPressed),
                trigger: TriggerType::Command,
                ..
            }]
        ));
        assert_eq!(t.p.next_due(), Some(10_100));
        t.tick(10_099);
        assert!(t.events().is_empty());
        t.tick(10_100);
        assert_eq!(t.events(), vec![end(0, 1)]);
        // No blind period after a manual trigger: at once again.
        assert_eq!(code(&t.trigger(0, tc, 10_100)), plain(Status::SUCCESS));
        // A motion transport takes its own time control when none is
        // given.
        assert_eq!(code(&t.trigger(2, None, 0)), plain(Status::SUCCESS));
        let Run::Transmitting(w) = &t.p.connections[2].run else {
            panic!()
        };
        assert_eq!(w.control, Some(control(10, 5, 60, 20)));
    }

    // Motion activates a motion trigger: the recording lasts
    // InitialDuration, extended by AugmentationDuration for motion within
    // it (after the first extension, only once the duration before it is
    // past), never past MaxDuration; then no motion activates it for
    // BlindDuration. Each transport runs its own trigger; motion outside
    // a transport's zones leaves it be.
    // req: APP-11.7.7.10.6-011, APP-11.7.7.10.6-012, APP-11.7.7.10.6-023, APP-11.7.7.10.6-024, APP-11.7.7.10.6-025, APP-11.7.7.10.6-026, APP-11.7.7.10.6-027, APP-11.7.7.10.6-028, APP-11.7.7.10.6-029, APP-11.7.7.10.6-030, APP-11.7.7.10.6-031, APP-11.7.7.10.6-032, APP-11.7.7.10.6-033, APP-11.7.7.10.6-018
    #[test]
    fn motion_time_control() {
        let zones = Zones {
            zones: vec![(1, true), (2, true)],
            max_zones: 4,
            sensitivity: None,
        };
        let mut t = T::new(Some(zones));
        // 0: anywhere; 1: zone 2 only; 2: outside every zone.
        t.allocate(&opts(TriggerType::Motion), F1);
        let mut z2 = opts(TriggerType::Motion);
        z2.trigger.motion_zones = Some(vec![ZoneOptions {
            zone: Some(2),
            sensitivity: None,
        }]);
        t.allocate(&z2, F1);
        let mut outside = opts(TriggerType::Motion);
        outside.trigger.motion_zones = Some(vec![ZoneOptions {
            zone: None,
            sensitivity: None,
        }]);
        t.allocate(&outside, F1);
        t.status(None, true, F1, 0);
        t.events();
        t.actions();
        t.motion(Some(1), 0);
        assert_eq!(t.events(), vec![begin(0, TriggerType::Motion, None, 1)]);
        // Within the initial 10 s: 15 s now.
        t.motion(Some(1), 4000);
        // After the first extension, motion before 10 s extends nothing.
        t.motion(Some(1), 9000);
        assert_eq!(t.p.next_due(), Some(15_000));
        // Past 10 s: 20 s.
        t.motion(Some(1), 11_000);
        assert_eq!(t.p.next_due(), Some(20_000));
        t.tick(20_000);
        assert_eq!(t.events(), vec![end(0, 1)]);
        // Blind for 20 s.
        t.motion(Some(1), 30_000);
        assert!(t.events().is_empty());
        t.tick(40_000);
        t.motion(Some(1), 40_000);
        assert_eq!(t.events(), vec![begin(0, TriggerType::Motion, None, 2)]);
        // Motion outside every zone: transport 2 only, plus the one that
        // takes motion anywhere (busy now).
        t.motion(None, 41_000);
        assert_eq!(t.events(), vec![begin(2, TriggerType::Motion, None, 1)]);
        t.motion(Some(2), 41_000);
        assert_eq!(t.events(), vec![begin(1, TriggerType::Motion, None, 1)]);
        // MaxDuration bounds the extensions.
        let mut t = T::new(None);
        let mut o = opts(TriggerType::Motion);
        o.trigger.motion_time_control = Some(control(10, 30, 20, 0));
        t.allocate(&o, F1);
        t.status(None, true, F1, 0);
        t.motion(None, 0);
        t.motion(None, 1000);
        assert_eq!(t.p.next_due(), Some(20_000));
    }

    // A recording lasts one CMAF session of five minutes at most: a
    // continuous recording goes on in the next session, numbered one
    // more, which starts its five minutes then.
    // req: APP-11.7.1.1.3-008, APP-11.7.1.1.3-012, APP-11.7.1.1.3-013
    #[test]
    fn five_minute_sessions() {
        let mut t = T::new(None);
        t.allocate(&opts(TriggerType::Continuous), F1);
        t.status(None, true, F1, 1000);
        t.events();
        assert_eq!(t.p.next_due(), Some(1000 + SESSION_MS));
        t.tick(1000 + SESSION_MS);
        assert_eq!(
            t.events(),
            vec![end(0, 1), begin(0, TriggerType::Continuous, None, 2)]
        );
        assert_eq!(t.p.next_due(), Some(1000 + 2 * SESSION_MS));
    }

    // An allocation with ExpiryTime goes once that many seconds have
    // passed, its recording stopped first; one without stays.
    // req: APP-11.7.10.1.2-002, APP-11.7.7.10.6-045, APP-11.7.7.10.6-046
    #[test]
    fn expiry() {
        let mut t = T::new(None);
        let mut o = opts(TriggerType::Continuous);
        o.expiry_time = Some(60);
        t.allocate(&o, F1);
        t.allocate(&opts(TriggerType::Command), F1);
        t.status(Some(0), true, F1, 0);
        t.events();
        t.actions();
        assert_eq!(t.p.next_due(), Some(60_000));
        t.tick(60_000);
        assert_eq!(t.events(), vec![end(0, 1)]);
        assert_eq!(
            t.actions(),
            vec![
                Action::Stop {
                    connection: 0,
                    session_number: 1,
                    cancel: true
                },
                Action::Deallocated {
                    connection: 0,
                    tls_endpoint: 1
                },
            ]
        );
        assert_eq!(t.p.connections.len(), 1);
        assert_eq!(t.p.next_due(), None);
    }

    // An expiry is kept by the wall clock across a restart: the time the
    // node was down counts. Before the clock is known again it counts
    // from the restart.
    // req: APP-11.7.10.1.2-002
    #[test]
    fn expiry_across_a_restart() {
        let utc = 800_000_000_000;
        let clock = |utc: u64, now: u64| Some(WallClock::from_epoch_ms(utc, 0, now));
        let mut t = T::new(None);
        t.p.set_clock(clock(utc, 5_000), Some(5_000), &mut Out::default());
        let mut o = opts(TriggerType::Command);
        o.expiry_time = Some(60);
        t.invoke(
            cmd::ALLOCATE_PUSH_TRANSPORT,
            vec![ctx(0, o.encode())],
            F1,
            5_000,
        );
        assert_eq!(t.p.next_due(), Some(65_000));
        let saved = t.p.save().unwrap();
        // Back 50 s of wall time later, System Time starting again.
        let mut again = T::new(None);
        again.p.restore(&saved).unwrap();
        assert_eq!(again.p.next_due(), Some(60_000));
        again
            .p
            .set_clock(clock(utc + 50_000, 0), Some(0), &mut Out::default());
        assert_eq!(again.p.next_due(), Some(10_000));
        again.tick(9_999);
        assert_eq!(again.p.connections.len(), 1);
        again.tick(10_000);
        assert!(again.p.connections.is_empty());
        assert_eq!(
            again.actions(),
            vec![Action::Deallocated {
                connection: 0,
                tls_endpoint: 1
            }]
        );
    }

    // The trigger's fields follow its type: what a Motion trigger needs
    // (MotionZones, MotionSensitivity without PerZoneSensitivity, a
    // zone's Sensitivity with it, MotionTimeControl) and what a Command
    // or Motion trigger needs (MaxPreRollLen) must be there; what a type
    // has no use for is dropped. A null MotionZones or MotionSensitivity
    // reads back as null.
    // req: APP-11.7.7.10.6-010, APP-11.7.7.10.6-011, APP-11.7.7.10.6-013, APP-11.7.7.10.6-014, APP-11.7.7.10.6-018, APP-11.7.7.10.6-019, APP-11.7.7.10.6-008
    #[test]
    fn trigger_fields_by_type() {
        let without = |o: &TransportOptions, tag: u8| {
            let Value::Structure(mut m) = o.encode() else {
                panic!()
            };
            for e in &mut m {
                if e.tag == weft_tlv::Tag::Context(5)
                    && let Value::Structure(tr) = &mut e.value
                {
                    tr.retain(|f| f.tag != weft_tlv::Tag::Context(tag));
                }
            }
            Value::Structure(m)
        };
        let alloc = |t: &mut T, v: Value| {
            code(&t.invoke(cmd::ALLOCATE_PUSH_TRANSPORT, vec![ctx(0, v)], F1, 0))
        };
        let zones = || Zones {
            zones: vec![(1, true)],
            max_zones: 4,
            sensitivity: None,
        };
        let motion = opts(TriggerType::Motion);
        let command = opts(TriggerType::Command);
        let mut t = T::new(Some(zones()));
        for tag in [1, 2, 3, 4] {
            assert_eq!(
                alloc(&mut t, without(&motion, tag)),
                plain(Status::INVALID_COMMAND),
                "{tag}"
            );
        }
        assert_eq!(
            alloc(&mut t, without(&command, 4)),
            plain(Status::INVALID_COMMAND)
        );
        assert!(t.p.connections.is_empty());
        // With PerZoneSensitivity, MotionSensitivity may be left out, but
        // a zone needs its own.
        let mut z = motion.clone();
        z.trigger.motion_zones = Some(vec![ZoneOptions {
            zone: Some(1),
            sensitivity: None,
        }]);
        let mut pz = T::new(Some(zones()));
        pz.p.config.per_zone_sensitivity = true;
        assert_eq!(alloc(&mut pz, z.encode()), plain(Status::INVALID_COMMAND));
        z.trigger.motion_zones.as_mut().unwrap()[0].sensitivity = Some(5);
        assert_eq!(alloc(&mut pz, without(&z, 2)), plain(Status::SUCCESS));
        // Null MotionZones and MotionSensitivity come back as null.
        assert_eq!(alloc(&mut t, motion.encode()), plain(Status::SUCCESS));
        // A Continuous trigger with motion fields and a pre-roll keeps none.
        let mut c = opts(TriggerType::Continuous);
        c.trigger.motion_time_control = Some(control(10, 5, 60, 20));
        c.trigger.max_pre_roll_len = Some(4000);
        let Value::Structure(mut m) = c.encode() else {
            panic!()
        };
        for e in &mut m {
            if e.tag == weft_tlv::Tag::Context(5)
                && let Value::Structure(tr) = &mut e.value
            {
                tr.push(ctx(3, control(10, 5, 60, 20).encode()));
                tr.push(ctx(4, u(4000u16)));
            }
        }
        assert_eq!(alloc(&mut t, Value::Structure(m)), plain(Status::SUCCESS));
        let Invoked::Response(_, v) =
            t.invoke(cmd::FIND_TRANSPORT, vec![ctx(0, Value::Null)], F1, 0)
        else {
            panic!()
        };
        let found = list(crate::fields::get(&v, 0).unwrap()).to_vec();
        let trigger = |i: usize| {
            crate::fields::get(crate::fields::get(&found[i].value, 2).unwrap(), 5)
                .unwrap()
                .clone()
        };
        assert_eq!(
            trigger(0),
            Value::Structure(vec![
                ctx(0, u(TriggerType::Motion as u8)),
                ctx(1, Value::Null),
                ctx(2, Value::Null),
                ctx(3, control(10, 5, 60, 20).encode()),
                ctx(4, u(0u8)),
            ])
        );
        assert_eq!(
            trigger(1),
            Value::Structure(vec![ctx(0, u(TriggerType::Continuous as u8))])
        );
    }

    // The transports, their session numbers and whether they were
    // transmitting are kept across a restart; a transport that was
    // transmitting starts again, in the next session.
    // req: APP-11.7.10.1.2-003, APP-11.7.10.1.2-004, APP-11.7.1.1.3-010
    #[test]
    fn transports_survive_a_restart() {
        let mut t = T::new(None);
        t.allocate(&opts(TriggerType::Command), F1);
        t.allocate(&opts(TriggerType::Command), F1);
        t.status(None, true, F1, 0);
        t.trigger(1, Some(control(100, 0, 100, 0)), 0);
        t.events();
        let saved = t.p.save().unwrap();
        let mut again = T::new(None);
        again.p.restore(&saved).unwrap();
        assert_eq!(
            again.p.read(attr::CURRENT_CONNECTIONS, 0),
            t.p.read(attr::CURRENT_CONNECTIONS, 0)
        );
        again.look(0);
        assert_eq!(
            again.events(),
            vec![begin(
                1,
                TriggerType::Command,
                Some(ActivationReason::DoorbellPressed),
                2
            )]
        );
        // The ID counter goes on.
        let r = again.allocate(&opts(TriggerType::Command), F1);
        assert!(matches!(r, Invoked::Response(_, ref v)
            if crate::fields::uint(crate::fields::get(v, 0).unwrap(), 0) == Some(2)));
    }

    // FindTransport: the fabric's transports whole for a null ID (none
    // at all, or none of the fabric's, is NOT_FOUND), one by its ID if
    // the fabric's.
    // req: APP-11.7.10.1.2-023, APP-11.7.10.1.2-024, APP-11.7.10.1.2-025, APP-11.7.10.1.2-026, APP-11.7.10.1.2-027
    #[test]
    fn find_transport() {
        let mut t = T::new(None);
        let find = |t: &mut T, id: Value, fabric: u8| {
            t.invoke(cmd::FIND_TRANSPORT, vec![ctx(0, id)], fabric, 0)
        };
        assert_eq!(
            code(&find(&mut t, Value::Null, F1)),
            plain(Status::NOT_FOUND)
        );
        let o = opts(TriggerType::Command);
        t.allocate(&o, F1);
        assert_eq!(
            code(&find(&mut t, Value::Null, F2)),
            plain(Status::NOT_FOUND)
        );
        assert_eq!(code(&find(&mut t, u(0u8), F2)), plain(Status::NOT_FOUND));
        let Invoked::Response(_, v) = find(&mut t, u(0u8), F1) else {
            panic!()
        };
        let l = list(crate::fields::get(&v, 0).unwrap());
        assert_eq!(l.len(), 1);
        assert_eq!(
            TransportOptions::decode(crate::fields::get(&l[0].value, 2).unwrap()),
            Some(o)
        );
    }

    // The transports of a fabric that leaves go with it.
    // req: APP-11.7.9.2-001, APP-11.7.11.1.5-003
    #[test]
    fn a_fabric_leaving_takes_its_transports() {
        let mut t = T::new(None);
        t.allocate(&opts(TriggerType::Continuous), F1);
        let mut o = opts(TriggerType::Command);
        o.tls_endpoint = 2;
        t.allocate(&o, F2);
        t.status(None, true, F1, 0);
        t.actions();
        t.events();
        t.p.remove_fabric(F1, &mut t.out);
        // The recording cut off ends with its End event.
        assert_eq!(t.events(), vec![end(0, 1)]);
        assert_eq!(
            t.actions(),
            vec![
                Action::Stop {
                    connection: 0,
                    session_number: 1,
                    cancel: true
                },
                Action::Deallocated {
                    connection: 0,
                    tls_endpoint: 1
                },
            ]
        );
        assert_eq!(t.p.connections.len(), 1);
    }

    // The names of a CMAF session's uploads: session_N/track/segment_M.m4s
    // after the publishing point, segments numbered from 1001 in each
    // track.
    // req: APP-11.7.1.1.3-002, APP-11.7.1.1.3-003, APP-11.7.1.1.3-005, APP-11.7.1.1.3-006, APP-11.7.1.1.3-007, APP-11.7.7.1.3-006, APP-11.7.7.1.3-008
    #[test]
    fn cmaf_names() {
        assert_eq!(cmaf::session_name(1), "session_1");
        assert_eq!(
            cmaf::segment_path(1, "media1", 1001),
            "session_1/media1/segment_1001.m4s"
        );
        assert_eq!(cmaf::init_path(3, "video"), "session_3/video/video.init");
        assert_eq!(
            cmaf::post_url("https://ingest.example.org/cam/", 2, "audio", 1002),
            "https://ingest.example.org/cam/session_2/audio/segment_1002.m4s"
        );
        let mut track = cmaf::Track::new();
        assert_eq!(track.next_segment(), 1001);
        assert_eq!(track.next_segment(), 1002);
    }

    // Uploads go over TLS only: an https URL, and a TLS endpoint of the
    // fabric that carries a client certificate, which identifies and
    // authorizes the camera; the transport the application gets names
    // that endpoint.
    // req: APP-11.7-002, APP-11.7-003
    #[test]
    fn uploads_go_over_tls_with_client_certificates() {
        let ok = opts(TriggerType::Command);
        let check = |o: TransportOptions| code(&T::new(None).allocate(&o, F1));
        assert_eq!(
            check(TransportOptions {
                url: "http://ingest.example.org/home/cam1/".into(),
                ..ok.clone()
            }),
            fails(code::INVALID_URL)
        );
        assert_eq!(
            check(TransportOptions {
                tls_endpoint: 3,
                ..ok.clone()
            }),
            fails(code::INVALID_TLS_ENDPOINT)
        );
        let mut t = T::new(None);
        assert!(matches!(t.allocate(&ok, F1), Invoked::Response(..)));
        let a = t.actions();
        let [Action::Allocated(tr)] = &a[..] else {
            panic!("{a:?}")
        };
        assert_eq!(tr.options.tls_endpoint, 1);
        assert!(tr.options.url.starts_with("https://"));
    }

    // What a client is advised to ask for: 4 s segments, chunks of a half,
    // quarter or eighth of a segment that hold whole video and audio
    // frames, and a pre-roll of two segments; a ChunkDuration of 0 means
    // no chunks.
    // req: APP-11.7.7.10.2-003, APP-11.7.7.10.3-002, APP-11.7.7.10.3-003, APP-11.7.7.10.3-004, APP-11.7.7.10.6-022
    #[test]
    fn advised_cmaf_options() {
        let r = CmafOptions::recommended(CMAF_INTERFACE_1);
        assert_eq!(r.segment_duration, 4000);
        assert_eq!(r.chunk(), None);
        assert!(r.chunks_align(30, 21_333));
        let chunks: Vec<_> = [2, 4, 8, 3, 5]
            .into_iter()
            .map(|n| CmafOptions::chunked(CMAF_INTERFACE_1, 4000, n).and_then(|c| c.chunk()))
            .collect();
        assert_eq!(chunks, vec![Some(2000), Some(1000), Some(500), None, None]);
        assert_eq!(CmafOptions::chunked(CMAF_INTERFACE_1, 4001, 2), None);
        // 500 ms: 15 frames at 30 fps and 25 AAC frames of 20 ms; not a
        // whole number of 21.333 ms frames.
        let c = CmafOptions::chunked(CMAF_INTERFACE_1, 4000, 8).unwrap();
        assert!(c.chunks_align(30, 20_000));
        assert!(!c.chunks_align(30, 21_333));
        assert!(c.chunks_align(24, 20_000));
        // 12.5 frames at 25 fps.
        assert!(!c.chunks_align(25, 20_000));
        assert_eq!(recommended_pre_roll(4000), 8000);
        // The node takes a chunkless transport and hands it on as such.
        let mut t = T::new(None);
        assert!(matches!(
            t.allocate(&opts(TriggerType::Command), F1),
            Invoked::Response(..)
        ));
        let a = t.actions();
        let [Action::Allocated(tr)] = &a[..] else {
            panic!("{a:?}")
        };
        assert_eq!(tr.options.container.cmaf.as_ref().unwrap().chunk(), None);
    }

    // With the Metadata feature the cluster offers Interface-2 DASH and
    // HLS and the MetadataEnabled option; a transport keeps the option
    // only when the feature is on, and an interface value beyond the
    // enumeration is refused.
    // req: APP-11.7.6.2-001, APP-11.7.7.10.6-001
    #[cfg(feature = "provisional")]
    #[test]
    fn metadata_option_and_interface_2() {
        let mut o = opts(TriggerType::Continuous);
        let c = o.container.cmaf.as_mut().unwrap();
        c.interface = CMAF_INTERFACE_2_HLS;
        c.metadata_enabled = true;
        // Feature off: the option is dropped, the interface accepted.
        let mut t = T::new(None);
        assert_eq!(t.p.instance_config().feature_map & feature::METADATA, 0);
        assert_eq!(code(&t.allocate(&o, F1)), plain(Status::SUCCESS));
        let c = t.p.connections[0].options.container.cmaf.clone().unwrap();
        assert!(!c.metadata_enabled);
        assert_eq!(c.interface, CMAF_INTERFACE_2_HLS);
        // Feature on: kept, and encoded back as field 7.
        let mut cfg = Config::new(tls());
        cfg.metadata = true;
        let mut m = T::new(None);
        m.p = PushAv::new(cfg);
        m.p.utc_known = true;
        m.look(0);
        let ic = m.p.instance_config();
        assert_ne!(ic.feature_map & feature::METADATA, 0);
        assert_eq!(ic.feature_conformance.get("METADATA"), Some(&"O"));
        assert_eq!(code(&m.allocate(&o, F1)), plain(Status::SUCCESS));
        let kept = m.p.connections[0].options.clone();
        assert!(kept.container.cmaf.as_ref().unwrap().metadata_enabled);
        assert_eq!(TransportOptions::decode(&kept.encode()), Some(kept));
        // An unknown interface.
        let mut bad = o.clone();
        bad.container.cmaf.as_mut().unwrap().interface = 3;
        assert_eq!(code(&m.allocate(&bad, F1)), plain(Status::CONSTRAINT_ERROR));
        assert!(DEF.check().is_empty(), "{:?}", DEF.check());
    }

    // A manual trigger's UserDefined metadata, with the Metadata
    // feature, goes to the application with the recording and stays
    // with it into the next CMAF session; without the feature it is not
    // looked at.
    // req: APP-11.7.10.1.2-021, APP-11.7.6.2-001
    #[cfg(feature = "provisional")]
    #[test]
    fn manual_trigger_user_defined() {
        let user = |t: &mut T| -> Vec<Option<Vec<u8>>> {
            t.actions()
                .into_iter()
                .filter_map(|a| match a {
                    Action::Start { user_defined, .. } => Some(user_defined),
                    _ => None,
                })
                .collect()
        };
        let fields = |id: u8, ud: Value| {
            vec![
                ctx(0, u(id)),
                ctx(1, u(ActivationReason::UserInitiated as u8)),
                ctx(2, control(400, 0, 400, 0).encode()),
                ctx(3, ud),
            ]
        };
        let mut cfg = Config::new(tls());
        cfg.metadata = true;
        let mut t = T::new(None);
        t.p = PushAv::new(cfg);
        t.p.utc_known = true;
        t.look(0);
        t.allocate(&opts(TriggerType::Command), F1);
        t.status(None, true, F1, 0);
        t.actions();
        let too_long = Value::Bytes(vec![0; 257]);
        let r = t.invoke(cmd::MANUALLY_TRIGGER_TRANSPORT, fields(0, too_long), F1, 0);
        assert_eq!(code(&r), plain(Status::CONSTRAINT_ERROR));
        let r = t.invoke(
            cmd::MANUALLY_TRIGGER_TRANSPORT,
            fields(0, Value::Bytes(b"tag".to_vec())),
            F1,
            0,
        );
        assert_eq!(code(&r), plain(Status::SUCCESS));
        assert_eq!(user(&mut t), vec![Some(b"tag".to_vec())]);
        // The next five-minute session carries it on.
        t.tick(SESSION_MS);
        assert_eq!(user(&mut t), vec![Some(b"tag".to_vec())]);
        // It survives a restart of the recording.
        let saved = t.p.save().unwrap();
        let mut r2 = PushAv::new(Config::new(tls()));
        r2.restore(&saved).unwrap();
        let Run::Transmitting(w) = &r2.connections[0].run else {
            panic!("not transmitting");
        };
        assert_eq!(w.user_defined.as_deref(), Some(&b"tag"[..]));
        // Without the feature the field is ignored.
        let mut n = T::new(None);
        n.allocate(&opts(TriggerType::Command), F1);
        n.status(None, true, F1, 0);
        n.actions();
        let r = n.invoke(
            cmd::MANUALLY_TRIGGER_TRANSPORT,
            fields(0, Value::Bytes(b"tag".to_vec())),
            F1,
            0,
        );
        assert_eq!(code(&r), plain(Status::SUCCESS));
        assert_eq!(user(&mut n), vec![None]);
    }

    // The Interface-2 DASH order: the dynamic manifest first, tracks
    // only after it, init segments then the segments in order, and once
    // the last track ends the static manifest with a timeline of every
    // segment; metadata tracks carry the urim codec and meta type.
    // req: APP-11.7.1.1.3-015, APP-11.7.1.1.3-016, APP-11.7.1.1.3-017, APP-11.7.1.1.3-018, APP-11.7.1.1.3-019, APP-11.7.1.1.3-020, APP-11.7.1.1.3-021, APP-11.7.7.10.6-002, APP-11.7.7.10.6-003
    #[cfg(feature = "provisional")]
    #[test]
    fn interface_2_dash() {
        use cmaf::interface2::{Content, Mode, OrderError, Session, Track};
        let tracks = vec![
            Track {
                name: "video".into(),
                content: Content::Video {
                    width: 1280,
                    height: 720,
                },
                codecs: "avc1.64001f".into(),
                bandwidth: 2_000_000,
            },
            Track {
                name: "meta".into(),
                content: Content::Metadata,
                codecs: String::new(),
                bandwidth: 1000,
            },
        ];
        assert_eq!(
            Mode::from_interface(CMAF_INTERFACE_2_DASH),
            Some(Mode::Dash)
        );
        assert_eq!(Mode::from_interface(CMAF_INTERFACE_1), None);
        let mut two = tracks.clone();
        two.push(two[1].clone());
        assert_eq!(
            Session::new(Mode::Dash, 3, two, 4000, "").err(),
            Some(OrderError::MetadataTracks)
        );
        let mut s = Session::new(Mode::Dash, 3, tracks, 4000, "2026-01-01T00:00:00Z").unwrap();
        let first = s.first();
        assert_eq!(first.path, "session_3/index.mpd");
        let body = first.body.unwrap();
        assert!(body.contains("type=\"dynamic\""));
        assert!(body.contains("<SegmentTemplate") && !body.contains("SegmentTimeline"));
        assert!(body.contains("codecs=\"urim\"") && body.contains("contentType=\"meta\""));
        assert!(body.contains(cmaf::metadata::URI));
        assert_eq!(s.start_track("video"), Err(OrderError::NotStarted));
        s.started();
        let v = s.start_track("video").unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].path, "session_3/video/video.init");
        assert_eq!(s.start_track("other"), Err(OrderError::NoTrack));
        s.start_track("meta").unwrap();
        assert_eq!(
            s.segment("video", 4000).unwrap().path,
            "session_3/video/segment_1001.m4s"
        );
        let u = s.segment("video", 3500).unwrap();
        assert_eq!(u.path, "session_3/video/segment_1002.m4s");
        assert!(u.headers.is_empty());
        s.segment("meta", 7500).unwrap();
        assert_eq!(s.finish_track("video"), Ok(None));
        assert_eq!(s.segment("video", 1), Err(OrderError::TrackNotRunning));
        let last = s.finish_track("meta").unwrap().unwrap();
        assert_eq!(last.path, "session_3/index.mpd");
        let body = last.body.unwrap();
        assert!(body.contains("type=\"static\""));
        assert!(body.contains("<S t=\"0\" d=\"4000\"/>"));
        assert!(body.contains("<S t=\"4000\" d=\"3500\"/>"));
        assert!(body.contains("<S t=\"0\" d=\"7500\"/>"));
        assert!(s.finished());
    }

    // The Interface-2 HLS order: the multivariant playlist first, then
    // per track an initial EVENT media playlist without segments, the
    // init segment, the segments with their duration header, and a final
    // playlist listing each segment and ending the list.
    // req: APP-11.7.1.1.3-022, APP-11.7.1.1.3-023, APP-11.7.1.1.3-024, APP-11.7.1.1.3-025, APP-11.7.1.1.3-026, APP-11.7.1.1.3-027, APP-11.7.1.1.3-028
    #[cfg(feature = "provisional")]
    #[test]
    fn interface_2_hls() {
        use cmaf::interface2::{Content, EXTINF_HEADER, Mode, OrderError, Session, Track};
        let video = Track {
            name: "video1".into(),
            content: Content::Video {
                width: 640,
                height: 480,
            },
            codecs: "avc1.64001f".into(),
            bandwidth: 1_000_000,
        };
        let audio = Track {
            name: "audio1".into(),
            content: Content::Audio {
                sample_rate: 48_000,
            },
            codecs: "mp4a.40.2".into(),
            bandwidth: 64_000,
        };
        let meta = Track {
            name: "m".into(),
            content: Content::Metadata,
            codecs: String::new(),
            bandwidth: 0,
        };
        assert_eq!(
            Session::new(Mode::Hls, 1, vec![meta], 4000, "").err(),
            Some(OrderError::MetadataInHls)
        );
        let mut s = Session::new(Mode::Hls, 1, vec![video, audio], 4000, "").unwrap();
        let first = s.first();
        assert_eq!(first.path, "session_1/index.m3u8");
        let body = first.body.unwrap();
        let tracks = body
            .lines()
            .filter(|l| l.contains("EXT-X-MEDIA") || l.contains("EXT-X-STREAM-INF"))
            .count();
        assert_eq!(tracks, 2);
        assert_eq!(s.start_track("video1"), Err(OrderError::NotStarted));
        s.started();
        let v = s.start_track("video1").unwrap();
        assert_eq!(v[0].path, "session_1/video1/index.m3u8");
        let initial = v[0].body.clone().unwrap();
        assert!(initial.contains("#EXT-X-PLAYLIST-TYPE:EVENT"));
        assert!(!initial.contains("#EXT-X-ENDLIST") && !initial.contains("#EXTINF"));
        assert!(!initial.contains(".m4s"));
        assert_eq!(v[1].path, "session_1/video1/video1.init");
        let seg = s.segment("video1", 4000).unwrap();
        assert_eq!(seg.headers, vec![(EXTINF_HEADER, "4.00000".to_string())]);
        let seg = s.segment("video1", 1234).unwrap();
        assert_eq!(seg.headers[0].1, "1.23400");
        let fin = s.finish_track("video1").unwrap().unwrap();
        assert_eq!(fin.path, "session_1/video1/index.m3u8");
        let body = fin.body.unwrap();
        assert!(body.contains("#EXTINF:4.00000,\nsegment_1001.m4s"));
        assert!(body.contains("#EXTINF:1.23400,\nsegment_1002.m4s"));
        assert_eq!(body.lines().last(), Some("#EXT-X-ENDLIST"));
        assert!(!s.finished());
        s.start_track("audio1").unwrap();
        s.finish_track("audio1").unwrap();
        assert!(s.finished());
    }
}
