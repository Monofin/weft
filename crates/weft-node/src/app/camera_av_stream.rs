//! The Camera AV Stream Management cluster (App 11.2) and the data types
//! the camera clusters share (App 11.1.3).
//!
//! The node does not encode anything: the application's camera does. The
//! node keeps the streams allocated on the camera (their IDs, parameters
//! and priorities), checks each request against the capabilities the
//! application describes in [`Config`] and the resources the streams
//! already take, and hands each allocation, change and release to the
//! application as an [`Effect::CameraAvStream`](super::Effect). The
//! camera's settings (privacy, night vision, the viewport, speaker and
//! microphone, image rotation and flips, local recording, the status
//! light) are written by clients and handed over as
//! [`Effect::Written`](super::Effect::Written).
//!
//! The application reports what the camera knows itself with
//! [`crate::runtime::Node::report_attribute`]: CurrentFrameRate,
//! HardPrivacyModeOn (a physical switch), any setting changed at the
//! camera, and the whole AllocatedVideoStreams, AllocatedAudioStreams or
//! AllocatedSnapshotStreams list when it changes them itself (an Internal
//! stream of its own, or the ReferenceCount of the transports using a
//! stream).
//!
//! CaptureSnapshot is always the camera's to answer: the node picks the
//! stream and hands the request over as a [`super::DeviceCommand`],
//! which the application completes with
//! [`crate::runtime::Node::complete_command_response`] and the fields of
//! [`snapshot_response`].

use std::collections::BTreeMap;

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, InstanceConfig, Privilege,
    Response, quality,
};
use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_tlv::{Element, Value};

use super::{Call, Effect, Out, Part, ctx, status};
use crate::clusters::{enum8, ev, f};

/// Cluster ID.
pub const ID: u32 = 0x0551;
/// ClusterRevision (App 11.2.2).
pub const REVISION: u16 = 2;

/// Feature bits (App 11.2.5).
pub mod feature {
    /// Audio.
    pub const ADO: u32 = 1 << 0;
    /// Video.
    pub const VDO: u32 = 1 << 1;
    /// Snapshot.
    pub const SNP: u32 = 1 << 2;
    /// Privacy.
    pub const PRIV: u32 = 1 << 3;
    /// Speaker.
    pub const SPKR: u32 = 1 << 4;
    /// ImageControl.
    pub const ICTL: u32 = 1 << 5;
    /// Watermark.
    pub const WMARK: u32 = 1 << 6;
    /// OnScreenDisplay.
    pub const OSD: u32 = 1 << 7;
    /// LocalStorage.
    pub const STOR: u32 = 1 << 8;
    /// HighDynamicRange.
    pub const HDR: u32 = 1 << 9;
    /// NightVision.
    pub const NV: u32 = 1 << 10;
}

/// Attribute IDs (App 11.2.7).
pub mod attr {
    #![allow(missing_docs)]
    pub const MAX_CONCURRENT_ENCODERS: u32 = 0x0000;
    pub const MAX_ENCODED_PIXEL_RATE: u32 = 0x0001;
    pub const VIDEO_SENSOR_PARAMS: u32 = 0x0002;
    pub const NIGHT_VISION_USES_INFRARED: u32 = 0x0003;
    pub const MIN_VIEWPORT_RESOLUTION: u32 = 0x0004;
    pub const RATE_DISTORTION_TRADE_OFF_POINTS: u32 = 0x0005;
    pub const MAX_CONTENT_BUFFER_SIZE: u32 = 0x0006;
    pub const MICROPHONE_CAPABILITIES: u32 = 0x0007;
    pub const SPEAKER_CAPABILITIES: u32 = 0x0008;
    pub const TWO_WAY_TALK_SUPPORT: u32 = 0x0009;
    pub const SNAPSHOT_CAPABILITIES: u32 = 0x000A;
    pub const MAX_NETWORK_BANDWIDTH: u32 = 0x000B;
    pub const CURRENT_FRAME_RATE: u32 = 0x000C;
    pub const HDR_MODE_ENABLED: u32 = 0x000D;
    pub const SUPPORTED_STREAM_USAGES: u32 = 0x000E;
    pub const ALLOCATED_VIDEO_STREAMS: u32 = 0x000F;
    pub const ALLOCATED_AUDIO_STREAMS: u32 = 0x0010;
    pub const ALLOCATED_SNAPSHOT_STREAMS: u32 = 0x0011;
    pub const STREAM_USAGE_PRIORITIES: u32 = 0x0012;
    pub const SOFT_RECORDING_PRIVACY_MODE_ENABLED: u32 = 0x0013;
    pub const SOFT_LIVESTREAM_PRIVACY_MODE_ENABLED: u32 = 0x0014;
    pub const HARD_PRIVACY_MODE_ON: u32 = 0x0015;
    pub const NIGHT_VISION: u32 = 0x0016;
    pub const NIGHT_VISION_ILLUM: u32 = 0x0017;
    pub const VIEWPORT: u32 = 0x0018;
    pub const SPEAKER_MUTED: u32 = 0x0019;
    pub const SPEAKER_VOLUME_LEVEL: u32 = 0x001A;
    pub const SPEAKER_MAX_LEVEL: u32 = 0x001B;
    pub const SPEAKER_MIN_LEVEL: u32 = 0x001C;
    pub const MICROPHONE_MUTED: u32 = 0x001D;
    pub const MICROPHONE_VOLUME_LEVEL: u32 = 0x001E;
    pub const MICROPHONE_MAX_LEVEL: u32 = 0x001F;
    pub const MICROPHONE_MIN_LEVEL: u32 = 0x0020;
    pub const MICROPHONE_AGC_ENABLED: u32 = 0x0021;
    pub const IMAGE_ROTATION: u32 = 0x0022;
    pub const IMAGE_FLIP_HORIZONTAL: u32 = 0x0023;
    pub const IMAGE_FLIP_VERTICAL: u32 = 0x0024;
    pub const LOCAL_VIDEO_RECORDING_ENABLED: u32 = 0x0025;
    pub const LOCAL_SNAPSHOT_RECORDING_ENABLED: u32 = 0x0026;
    pub const STATUS_LIGHT_ENABLED: u32 = 0x0027;
    pub const STATUS_LIGHT_BRIGHTNESS: u32 = 0x0028;
}

/// Command IDs (App 11.2.8).
pub mod cmd {
    #![allow(missing_docs)]
    pub const AUDIO_STREAM_ALLOCATE: u32 = 0x00;
    pub const AUDIO_STREAM_ALLOCATE_RESPONSE: u32 = 0x01;
    pub const AUDIO_STREAM_DEALLOCATE: u32 = 0x02;
    pub const VIDEO_STREAM_ALLOCATE: u32 = 0x03;
    pub const VIDEO_STREAM_ALLOCATE_RESPONSE: u32 = 0x04;
    pub const VIDEO_STREAM_MODIFY: u32 = 0x05;
    pub const VIDEO_STREAM_DEALLOCATE: u32 = 0x06;
    pub const SNAPSHOT_STREAM_ALLOCATE: u32 = 0x07;
    pub const SNAPSHOT_STREAM_ALLOCATE_RESPONSE: u32 = 0x08;
    pub const SNAPSHOT_STREAM_MODIFY: u32 = 0x09;
    pub const SNAPSHOT_STREAM_DEALLOCATE: u32 = 0x0A;
    pub const SET_STREAM_PRIORITIES: u32 = 0x0B;
    pub const CAPTURE_SNAPSHOT: u32 = 0x0C;
    pub const CAPTURE_SNAPSHOT_RESPONSE: u32 = 0x0D;
}

/// StreamUsageEnum (App 11.1.3.1).
pub mod usage {
    #![allow(missing_docs)]
    pub const INTERNAL: u8 = 0;
    pub const RECORDING: u8 = 1;
    pub const ANALYSIS: u8 = 2;
    pub const LIVE_VIEW: u8 = 3;
}

/// VideoCodecEnum (App 11.2.6.1).
pub mod video_codec {
    #![allow(missing_docs)]
    pub const H264: u8 = 0;
    pub const HEVC: u8 = 1;
    pub const VVC: u8 = 2;
    pub const AV1: u8 = 3;
}

/// AudioCodecEnum (App 11.2.6.2).
pub mod audio_codec {
    #![allow(missing_docs)]
    pub const OPUS: u8 = 0;
    pub const AAC_LC: u8 = 1;
}

/// ImageCodecEnum (App 11.2.6.3).
pub mod image_codec {
    #![allow(missing_docs)]
    pub const JPEG: u8 = 0;
    pub const HEIC: u8 = 1;
}

/// TwoWayTalkSupportTypeEnum (App 11.2.6.4).
pub mod two_way_talk {
    #![allow(missing_docs)]
    pub const NOT_SUPPORTED: u8 = 0;
    pub const HALF_DUPLEX: u8 = 1;
    pub const FULL_DUPLEX: u8 = 2;
}

/// TriStateAutoEnum (App 11.2.6.5).
pub mod tri_state {
    #![allow(missing_docs)]
    pub const OFF: u8 = 0;
    pub const ON: u8 = 1;
    pub const AUTO: u8 = 2;
}

/// ThreeLevelAutoEnum (Core 7.19.2.50), of StatusLightBrightness.
pub mod three_level {
    #![allow(missing_docs)]
    pub const AUTO: u8 = 0;
    pub const LOW: u8 = 1;
    pub const MEDIUM: u8 = 2;
    pub const HIGH: u8 = 3;
}

// ----- definitions -------------------------------------------------------------

static FEATURES: [FeatureDef; 11] = [
    FeatureDef {
        bit: 0,
        code: "ADO",
        name: "Audio",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 1,
        code: "VDO",
        name: "Video",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 2,
        code: "SNP",
        name: "Snapshot",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 3,
        code: "PRIV",
        name: "Privacy",
        conformance: "O",
    },
    FeatureDef {
        bit: 4,
        code: "SPKR",
        name: "Speaker",
        conformance: "[ADO]",
    },
    FeatureDef {
        bit: 5,
        code: "ICTL",
        name: "ImageControl",
        conformance: "[VDO | SNP]",
    },
    FeatureDef {
        bit: 6,
        code: "WMARK",
        name: "Watermark",
        conformance: "[VDO | SNP]",
    },
    FeatureDef {
        bit: 7,
        code: "OSD",
        name: "OnScreenDisplay",
        conformance: "[VDO | SNP]",
    },
    FeatureDef {
        bit: 8,
        code: "STOR",
        name: "LocalStorage",
        conformance: "O",
    },
    FeatureDef {
        bit: 9,
        code: "HDR",
        name: "HighDynamicRange",
        conformance: "[VDO | SNP]",
    },
    FeatureDef {
        bit: 10,
        code: "NV",
        name: "NightVision",
        conformance: "[VDO | SNP]",
    },
];

static USAGE_VALUES: [EnumValue; 4] = [
    ev(0, "Internal", "M"),
    ev(1, "Recording", "O"),
    ev(2, "Analysis", "O"),
    ev(3, "LiveView", "M"),
];
/// StreamUsageEnum (App 11.1.3.1).
pub static STREAM_USAGE: DataType = enum8(&USAGE_VALUES);
static ALLOC_USAGE_VALUES: [EnumValue; 3] = [
    ev(1, "Recording", "O"),
    ev(2, "Analysis", "O"),
    ev(3, "LiveView", "M"),
];
// The usages a client may allocate a stream for: Internal is the
// camera's own.
static ALLOC_USAGE: DataType = enum8(&ALLOC_USAGE_VALUES);
static USAGES: DataType = DataType {
    kind: Kind::List(&STREAM_USAGE),
    nullable: false,
    constraint: Constraint::All,
};
static PRIORITIES: DataType = DataType {
    kind: Kind::List(&STREAM_USAGE),
    nullable: false,
    constraint: Constraint::Desc,
};

static VIDEO_CODEC_VALUES: [EnumValue; 4] = [
    ev(0, "H264", "M"),
    ev(1, "HEVC", "O"),
    ev(2, "VVC", "O"),
    ev(3, "AV1", "O"),
];
/// VideoCodecEnum (App 11.2.6.1).
pub static VIDEO_CODEC: DataType = enum8(&VIDEO_CODEC_VALUES);
static AUDIO_CODEC_VALUES: [EnumValue; 2] = [ev(0, "OPUS", "M"), ev(1, "AAC-LC", "O")];
/// AudioCodecEnum (App 11.2.6.2).
pub static AUDIO_CODEC: DataType = enum8(&AUDIO_CODEC_VALUES);
static IMAGE_CODEC_VALUES: [EnumValue; 2] = [ev(0, "JPEG", "M"), ev(1, "HEIC", "O")];
/// ImageCodecEnum (App 11.2.6.3).
pub static IMAGE_CODEC: DataType = enum8(&IMAGE_CODEC_VALUES);
static TWO_WAY_VALUES: [EnumValue; 3] = [
    ev(0, "NotSupported", "M"),
    ev(1, "HalfDuplex", "M"),
    ev(2, "FullDuplex", "M"),
];
static TWO_WAY: DataType = enum8(&TWO_WAY_VALUES);
static TRI_STATE_VALUES: [EnumValue; 3] = [ev(0, "Off", "M"), ev(1, "On", "M"), ev(2, "Auto", "M")];
static TRI_STATE: DataType = enum8(&TRI_STATE_VALUES);
static THREE_LEVEL_VALUES: [EnumValue; 4] = [
    ev(0, "Auto", "M"),
    ev(1, "Low", "M"),
    ev(2, "Medium", "M"),
    ev(3, "High", "M"),
];
static THREE_LEVEL: DataType = enum8(&THREE_LEVEL_VALUES);

const fn structure(s: &'static StructDef) -> DataType {
    DataType {
        kind: Kind::Struct(s),
        nullable: false,
        constraint: Constraint::All,
    }
}

const fn list(of: &'static DataType, c: Constraint) -> DataType {
    DataType {
        kind: Kind::List(of),
        nullable: false,
        constraint: c,
    }
}

static VIEWPORT_FIELDS: [Field; 4] = [
    f(0, "X1", &t::UINT16, "M"),
    f(1, "Y1", &t::UINT16, "M"),
    f(2, "X2", &t::UINT16, "M"),
    f(3, "Y2", &t::UINT16, "M"),
];
static VIEWPORT_STRUCT: StructDef = StructDef {
    name: "ViewportStruct",
    fields: &VIEWPORT_FIELDS,
    fabric_scoped: false,
};
/// ViewportStruct (App 11.1.3.2).
pub static VIEWPORT: DataType = structure(&VIEWPORT_STRUCT);

static MIN64: DataType = t::UINT16.constrained(Constraint::Min(64));
static MIN1_U16: DataType = t::UINT16.constrained(Constraint::Min(1));
static MIN1_U32: DataType = t::UINT32.constrained(Constraint::Min(1));
static DESC_U16: DataType = t::UINT16.constrained(Constraint::Desc);
static DESC_U32: DataType = t::UINT32.constrained(Constraint::Desc);
static SENSOR_FIELDS: [Field; 4] = [
    f(0, "SensorWidth", &MIN64, "M"),
    f(1, "SensorHeight", &MIN64, "M"),
    f(2, "MaxFPS", &MIN1_U16, "M"),
    f(3, "MaxHDRFPS", &DESC_U16, "HDR"),
];
static SENSOR_STRUCT: StructDef = StructDef {
    name: "VideoSensorParamsStruct",
    fields: &SENSOR_FIELDS,
    fabric_scoped: false,
};
static SENSOR: DataType = structure(&SENSOR_STRUCT);

static RESOLUTION_FIELDS: [Field; 2] = [
    f(0, "Width", &MIN1_U16, "M"),
    f(1, "Height", &MIN1_U16, "M"),
];
static RESOLUTION_STRUCT: StructDef = StructDef {
    name: "VideoResolutionStruct",
    fields: &RESOLUTION_FIELDS,
    fabric_scoped: false,
};
/// VideoResolutionStruct (App 11.2.6.7).
pub static RESOLUTION: DataType = structure(&RESOLUTION_STRUCT);

static RATE_DISTORTION_FIELDS: [Field; 3] = [
    f(0, "Codec", &VIDEO_CODEC, "M"),
    f(1, "Resolution", &RESOLUTION, "M"),
    f(2, "MinBitRate", &MIN1_U32, "M"),
];
static RATE_DISTORTION_STRUCT: StructDef = StructDef {
    name: "RateDistortionTradeOffPointsStruct",
    fields: &RATE_DISTORTION_FIELDS,
    fabric_scoped: false,
};
static RATE_DISTORTION: DataType = structure(&RATE_DISTORTION_STRUCT);
static RATE_DISTORTIONS: DataType = list(&RATE_DISTORTION, Constraint::All);

static SNAPSHOT_CAP_FIELDS: [Field; 5] = [
    f(0, "Resolution", &RESOLUTION, "M"),
    f(1, "MaxFrameRate", &MIN1_U16, "M"),
    f(2, "ImageCodec", &IMAGE_CODEC, "M"),
    f(3, "RequiresEncodedPixels", &t::BOOL, "M"),
    f(
        4,
        "RequiresHardwareEncoder",
        &t::BOOL,
        "RequiresEncodedPixels",
    ),
];
static SNAPSHOT_CAP_STRUCT: StructDef = StructDef {
    name: "SnapshotCapabilitiesStruct",
    fields: &SNAPSHOT_CAP_FIELDS,
    fabric_scoped: false,
};
static SNAPSHOT_CAP: DataType = structure(&SNAPSHOT_CAP_STRUCT);
static SNAPSHOT_CAPS: DataType = list(&SNAPSHOT_CAP, Constraint::All);

static MIN1_U8: DataType = t::UINT8.constrained(Constraint::Min(1));
static AUDIO_CODECS: DataType = list(&AUDIO_CODEC, Constraint::Min(1));
static SAMPLE_RATES: DataType = list(&t::UINT32, Constraint::Min(1));
static BIT_DEPTHS: DataType = list(&t::UINT8, Constraint::Min(1));
static AUDIO_CAP_FIELDS: [Field; 4] = [
    f(0, "MaxNumberOfChannels", &MIN1_U8, "M"),
    f(1, "SupportedCodecs", &AUDIO_CODECS, "M"),
    f(2, "SupportedSampleRates", &SAMPLE_RATES, "M"),
    f(3, "SupportedBitDepths", &BIT_DEPTHS, "M"),
];
static AUDIO_CAP_STRUCT: StructDef = StructDef {
    name: "AudioCapabilitiesStruct",
    fields: &AUDIO_CAP_FIELDS,
    fabric_scoped: false,
};
static AUDIO_CAP: DataType = structure(&AUDIO_CAP_STRUCT);

static KEY_FRAME: DataType = t::UINT16.constrained(Constraint::Range(0, 65500));
static VIDEO_FIELDS: [Field; 13] = [
    f(0, "VideoStreamID", &t::UINT16, "M"),
    f(1, "StreamUsage", &STREAM_USAGE, "M"),
    f(2, "VideoCodec", &VIDEO_CODEC, "M"),
    f(3, "MinFrameRate", &DESC_U16, "M"),
    f(4, "MaxFrameRate", &MIN1_U16, "M"),
    f(5, "MinResolution", &RESOLUTION, "M"),
    f(6, "MaxResolution", &RESOLUTION, "M"),
    f(7, "MinBitRate", &DESC_U32, "M"),
    f(8, "MaxBitRate", &MIN1_U32, "M"),
    f(9, "KeyFrameInterval", &KEY_FRAME, "M"),
    f(10, "WatermarkEnabled", &t::BOOL, "WMARK"),
    f(11, "OSDEnabled", &t::BOOL, "OSD"),
    f(12, "ReferenceCount", &t::UINT8, "M"),
];
static VIDEO_STRUCT: StructDef = StructDef {
    name: "VideoStreamStruct",
    fields: &VIDEO_FIELDS,
    fabric_scoped: false,
};
static VIDEO_STREAM: DataType = structure(&VIDEO_STRUCT);
static VIDEO_STREAMS: DataType = list(&VIDEO_STREAM, Constraint::All);

static CHANNELS: DataType = t::UINT8.constrained(Constraint::Range(1, 8));
static DEPTHS: [Constraint; 4] = [
    Constraint::Exact(8),
    Constraint::Exact(16),
    Constraint::Exact(24),
    Constraint::Exact(32),
];
static BIT_DEPTH: DataType = t::UINT8.constrained(Constraint::Union(&DEPTHS));
static AUDIO_FIELDS: [Field; 8] = [
    f(0, "AudioStreamID", &t::UINT16, "M"),
    f(1, "StreamUsage", &STREAM_USAGE, "M"),
    f(2, "AudioCodec", &AUDIO_CODEC, "M"),
    f(3, "ChannelCount", &CHANNELS, "M"),
    f(4, "SampleRate", &MIN1_U32, "M"),
    f(5, "BitRate", &MIN1_U32, "M"),
    f(6, "BitDepth", &BIT_DEPTH, "M"),
    f(7, "ReferenceCount", &t::UINT8, "M"),
];
static AUDIO_STRUCT: StructDef = StructDef {
    name: "AudioStreamStruct",
    fields: &AUDIO_FIELDS,
    fabric_scoped: false,
};
static AUDIO_STREAM: DataType = structure(&AUDIO_STRUCT);
static AUDIO_STREAMS: DataType = list(&AUDIO_STREAM, Constraint::All);

static QUALITY: DataType = t::UINT8.constrained(Constraint::Range(1, 100));
static SNAPSHOT_FIELDS: [Field; 11] = [
    f(0, "SnapshotStreamID", &t::UINT16, "M"),
    f(1, "ImageCodec", &IMAGE_CODEC, "M"),
    f(2, "FrameRate", &MIN1_U16, "M"),
    f(3, "MinResolution", &RESOLUTION, "M"),
    f(4, "MaxResolution", &RESOLUTION, "M"),
    f(5, "Quality", &QUALITY, "M"),
    f(6, "ReferenceCount", &t::UINT8, "M"),
    f(7, "EncodedPixels", &t::BOOL, "M"),
    f(8, "HardwareEncoder", &t::BOOL, "M"),
    f(9, "WatermarkEnabled", &t::BOOL, "WMARK"),
    f(10, "OSDEnabled", &t::BOOL, "OSD"),
];
static SNAPSHOT_STRUCT: StructDef = StructDef {
    name: "SnapshotStreamStruct",
    fields: &SNAPSHOT_FIELDS,
    fabric_scoped: false,
};
static SNAPSHOT_STREAM: DataType = structure(&SNAPSHOT_STRUCT);
static SNAPSHOT_STREAMS: DataType = list(&SNAPSHOT_STREAM, Constraint::All);

static VOLUME: DataType = t::UINT8.constrained(Constraint::Desc);
static ROTATION: DataType = t::UINT16.constrained(Constraint::Max(359));
static LEVEL_MAX: DataType = t::UINT8.constrained(Constraint::Max(254));

const N: u16 = quality::NON_VOLATILE;
const FX: u16 = quality::FIXED;
const V: Option<Privilege> = Some(Privilege::View);
const M: Option<Privilege> = Some(Privilege::Manage);

static ATTRIBUTES: [AttributeDef; 41] = [
    AttributeDef::ro(
        attr::MAX_CONCURRENT_ENCODERS,
        "MaxConcurrentEncoders",
        &t::UINT8,
        "VDO | SNP",
    )
    .q(FX),
    AttributeDef::ro(
        attr::MAX_ENCODED_PIXEL_RATE,
        "MaxEncodedPixelRate",
        &t::UINT32,
        "VDO | SNP",
    )
    .q(FX),
    AttributeDef::ro(
        attr::VIDEO_SENSOR_PARAMS,
        "VideoSensorParams",
        &SENSOR,
        "VDO",
    )
    .q(FX),
    AttributeDef::ro(
        attr::NIGHT_VISION_USES_INFRARED,
        "NightVisionUsesInfrared",
        &t::BOOL,
        "NV",
    )
    .q(FX),
    AttributeDef::ro(
        attr::MIN_VIEWPORT_RESOLUTION,
        "MinViewportResolution",
        &RESOLUTION,
        "VDO",
    )
    .q(FX),
    AttributeDef::ro(
        attr::RATE_DISTORTION_TRADE_OFF_POINTS,
        "RateDistortionTradeOffPoints",
        &RATE_DISTORTIONS,
        "VDO",
    )
    .q(FX),
    AttributeDef::ro(
        attr::MAX_CONTENT_BUFFER_SIZE,
        "MaxContentBufferSize",
        &t::UINT32,
        "M",
    )
    .q(FX),
    AttributeDef::ro(
        attr::MICROPHONE_CAPABILITIES,
        "MicrophoneCapabilities",
        &AUDIO_CAP,
        "ADO",
    )
    .q(FX),
    AttributeDef::ro(
        attr::SPEAKER_CAPABILITIES,
        "SpeakerCapabilities",
        &AUDIO_CAP,
        "SPKR",
    )
    .q(FX),
    AttributeDef::ro(
        attr::TWO_WAY_TALK_SUPPORT,
        "TwoWayTalkSupport",
        &TWO_WAY,
        "SPKR",
    )
    .q(FX),
    AttributeDef::ro(
        attr::SNAPSHOT_CAPABILITIES,
        "SnapshotCapabilities",
        &SNAPSHOT_CAPS,
        "SNP",
    )
    .q(FX),
    AttributeDef::ro(
        attr::MAX_NETWORK_BANDWIDTH,
        "MaxNetworkBandwidth",
        &t::UINT32,
        "M",
    )
    .q(FX),
    AttributeDef::ro(
        attr::CURRENT_FRAME_RATE,
        "CurrentFrameRate",
        &t::UINT16,
        "VDO",
    ),
    AttributeDef::rw(attr::HDR_MODE_ENABLED, "HDRModeEnabled", &t::BOOL, "HDR")
        .q(N)
        .access(V, M),
    AttributeDef::ro(
        attr::SUPPORTED_STREAM_USAGES,
        "SupportedStreamUsages",
        &USAGES,
        "M",
    )
    .q(FX),
    AttributeDef::ro(
        attr::ALLOCATED_VIDEO_STREAMS,
        "AllocatedVideoStreams",
        &VIDEO_STREAMS,
        "VDO",
    )
    .q(N),
    AttributeDef::ro(
        attr::ALLOCATED_AUDIO_STREAMS,
        "AllocatedAudioStreams",
        &AUDIO_STREAMS,
        "ADO",
    )
    .q(N),
    AttributeDef::ro(
        attr::ALLOCATED_SNAPSHOT_STREAMS,
        "AllocatedSnapshotStreams",
        &SNAPSHOT_STREAMS,
        "SNP",
    )
    .q(N),
    AttributeDef::ro(
        attr::STREAM_USAGE_PRIORITIES,
        "StreamUsagePriorities",
        &PRIORITIES,
        "M",
    )
    .q(N),
    AttributeDef::rw(
        attr::SOFT_RECORDING_PRIVACY_MODE_ENABLED,
        "SoftRecordingPrivacyModeEnabled",
        &t::BOOL,
        "PRIV",
    )
    .q(N),
    AttributeDef::rw(
        attr::SOFT_LIVESTREAM_PRIVACY_MODE_ENABLED,
        "SoftLivestreamPrivacyModeEnabled",
        &t::BOOL,
        "PRIV",
    )
    .q(N),
    AttributeDef::ro(
        attr::HARD_PRIVACY_MODE_ON,
        "HardPrivacyModeOn",
        &t::BOOL,
        "O",
    ),
    AttributeDef::rw(attr::NIGHT_VISION, "NightVision", &TRI_STATE, "NV")
        .q(N)
        .access(V, M),
    AttributeDef::rw(
        attr::NIGHT_VISION_ILLUM,
        "NightVisionIllum",
        &TRI_STATE,
        "[NV]",
    )
    .q(N)
    .access(V, M),
    AttributeDef::rw(attr::VIEWPORT, "Viewport", &VIEWPORT, "VDO")
        .q(N)
        .access(V, M),
    AttributeDef::rw(attr::SPEAKER_MUTED, "SpeakerMuted", &t::BOOL, "SPKR")
        .q(N)
        .access(V, M),
    AttributeDef::rw(
        attr::SPEAKER_VOLUME_LEVEL,
        "SpeakerVolumeLevel",
        &VOLUME,
        "SPKR",
    )
    .q(N)
    .access(V, M),
    AttributeDef::ro(
        attr::SPEAKER_MAX_LEVEL,
        "SpeakerMaxLevel",
        &LEVEL_MAX,
        "SPKR",
    )
    .access(M, None),
    AttributeDef::ro(attr::SPEAKER_MIN_LEVEL, "SpeakerMinLevel", &VOLUME, "SPKR").access(M, None),
    AttributeDef::rw(attr::MICROPHONE_MUTED, "MicrophoneMuted", &t::BOOL, "ADO")
        .q(N)
        .access(V, M),
    AttributeDef::rw(
        attr::MICROPHONE_VOLUME_LEVEL,
        "MicrophoneVolumeLevel",
        &VOLUME,
        "ADO",
    )
    .q(N)
    .access(V, M),
    AttributeDef::ro(
        attr::MICROPHONE_MAX_LEVEL,
        "MicrophoneMaxLevel",
        &LEVEL_MAX,
        "ADO",
    )
    .access(M, None),
    AttributeDef::ro(
        attr::MICROPHONE_MIN_LEVEL,
        "MicrophoneMinLevel",
        &VOLUME,
        "ADO",
    )
    .access(M, None),
    AttributeDef::rw(
        attr::MICROPHONE_AGC_ENABLED,
        "MicrophoneAGCEnabled",
        &t::BOOL,
        "[ADO]",
    )
    .q(N)
    .access(V, M),
    AttributeDef::rw(
        attr::IMAGE_ROTATION,
        "ImageRotation",
        &ROTATION,
        "[ICTL].b+",
    )
    .q(N)
    .access(V, M),
    AttributeDef::rw(
        attr::IMAGE_FLIP_HORIZONTAL,
        "ImageFlipHorizontal",
        &t::BOOL,
        "[ICTL].b+",
    )
    .q(N)
    .access(V, M),
    AttributeDef::rw(
        attr::IMAGE_FLIP_VERTICAL,
        "ImageFlipVertical",
        &t::BOOL,
        "[ICTL].b+",
    )
    .q(N)
    .access(V, M),
    AttributeDef::rw(
        attr::LOCAL_VIDEO_RECORDING_ENABLED,
        "LocalVideoRecordingEnabled",
        &t::BOOL,
        "VDO & STOR",
    )
    .q(N)
    .access(V, M),
    AttributeDef::rw(
        attr::LOCAL_SNAPSHOT_RECORDING_ENABLED,
        "LocalSnapshotRecordingEnabled",
        &t::BOOL,
        "SNP & STOR",
    )
    .q(N)
    .access(V, M),
    AttributeDef::rw(
        attr::STATUS_LIGHT_ENABLED,
        "StatusLightEnabled",
        &t::BOOL,
        "O",
    )
    .q(N)
    .access(V, M),
    AttributeDef::rw(
        attr::STATUS_LIGHT_BRIGHTNESS,
        "StatusLightBrightness",
        &THREE_LEVEL,
        "O",
    )
    .q(N)
    .access(V, M),
];

static AUDIO_ALLOCATE_FIELDS: [Field; 6] = [
    f(0, "StreamUsage", &ALLOC_USAGE, "M"),
    f(1, "AudioCodec", &AUDIO_CODEC, "M"),
    f(2, "ChannelCount", &CHANNELS, "M"),
    f(3, "SampleRate", &MIN1_U32, "M"),
    f(4, "BitRate", &MIN1_U32, "M"),
    f(5, "BitDepth", &BIT_DEPTH, "M"),
];
static AUDIO_ID_FIELDS: [Field; 1] = [f(0, "AudioStreamID", &t::UINT16, "M")];
static VIDEO_ALLOCATE_FIELDS: [Field; 11] = [
    f(0, "StreamUsage", &ALLOC_USAGE, "M"),
    f(1, "VideoCodec", &VIDEO_CODEC, "M"),
    f(2, "MinFrameRate", &DESC_U16, "M"),
    f(3, "MaxFrameRate", &MIN1_U16, "M"),
    f(4, "MinResolution", &RESOLUTION, "M"),
    f(5, "MaxResolution", &RESOLUTION, "M"),
    f(6, "MinBitRate", &DESC_U32, "M"),
    f(7, "MaxBitRate", &MIN1_U32, "M"),
    f(8, "KeyFrameInterval", &KEY_FRAME, "M"),
    f(9, "WatermarkEnabled", &t::BOOL, "WMARK"),
    f(10, "OSDEnabled", &t::BOOL, "OSD"),
];
static VIDEO_ID_FIELDS: [Field; 1] = [f(0, "VideoStreamID", &t::UINT16, "M")];
static VIDEO_MODIFY_FIELDS: [Field; 3] = [
    f(0, "VideoStreamID", &t::UINT16, "M"),
    f(1, "WatermarkEnabled", &t::BOOL, "[WMARK].d+"),
    f(2, "OSDEnabled", &t::BOOL, "[OSD].d+"),
];
static SNAPSHOT_ALLOCATE_FIELDS: [Field; 7] = [
    f(0, "ImageCodec", &IMAGE_CODEC, "M"),
    f(1, "MaxFrameRate", &MIN1_U16, "M"),
    f(2, "MinResolution", &RESOLUTION, "M"),
    f(3, "MaxResolution", &RESOLUTION, "M"),
    f(4, "Quality", &QUALITY, "M"),
    f(5, "WatermarkEnabled", &t::BOOL, "WMARK"),
    f(6, "OSDEnabled", &t::BOOL, "OSD"),
];
static SNAPSHOT_ID_FIELDS: [Field; 1] = [f(0, "SnapshotStreamID", &t::UINT16, "M")];
static SNAPSHOT_MODIFY_FIELDS: [Field; 3] = [
    f(0, "SnapshotStreamID", &t::UINT16, "M"),
    f(1, "WatermarkEnabled", &t::BOOL, "[WMARK].c+"),
    f(2, "OSDEnabled", &t::BOOL, "[OSD].c+"),
];
static PRIORITY_FIELDS: [Field; 1] = [f(0, "StreamPriorities", &PRIORITIES, "M")];
static SNAPSHOT_ID_N: DataType = t::UINT16.nullable();
static CAPTURE_FIELDS: [Field; 2] = [
    f(0, "SnapshotStreamID", &SNAPSHOT_ID_N, "M"),
    f(1, "RequestedResolution", &RESOLUTION, "M"),
];
static CAPTURE_RESPONSE_FIELDS: [Field; 3] = [
    f(0, "Data", &t::OCTSTR, "M"),
    f(1, "ImageCodec", &IMAGE_CODEC, "M"),
    f(2, "Resolution", &RESOLUTION, "M"),
];

static COMMANDS: [CommandDef; 14] = [
    CommandDef::request(
        cmd::AUDIO_STREAM_ALLOCATE,
        "AudioStreamAllocate",
        Response::Command(cmd::AUDIO_STREAM_ALLOCATE_RESPONSE),
        &AUDIO_ALLOCATE_FIELDS,
        "ADO",
    )
    .privilege(Privilege::Manage),
    CommandDef::response(
        cmd::AUDIO_STREAM_ALLOCATE_RESPONSE,
        "AudioStreamAllocateResponse",
        &AUDIO_ID_FIELDS,
        "ADO",
    ),
    CommandDef::request(
        cmd::AUDIO_STREAM_DEALLOCATE,
        "AudioStreamDeallocate",
        Response::Status,
        &AUDIO_ID_FIELDS,
        "ADO",
    )
    .privilege(Privilege::Manage),
    CommandDef::request(
        cmd::VIDEO_STREAM_ALLOCATE,
        "VideoStreamAllocate",
        Response::Command(cmd::VIDEO_STREAM_ALLOCATE_RESPONSE),
        &VIDEO_ALLOCATE_FIELDS,
        "VDO",
    )
    .privilege(Privilege::Manage),
    CommandDef::response(
        cmd::VIDEO_STREAM_ALLOCATE_RESPONSE,
        "VideoStreamAllocateResponse",
        &VIDEO_ID_FIELDS,
        "VDO",
    ),
    CommandDef::request(
        cmd::VIDEO_STREAM_MODIFY,
        "VideoStreamModify",
        Response::Status,
        &VIDEO_MODIFY_FIELDS,
        "VDO & (WMARK | OSD)",
    )
    .privilege(Privilege::Manage),
    CommandDef::request(
        cmd::VIDEO_STREAM_DEALLOCATE,
        "VideoStreamDeallocate",
        Response::Status,
        &VIDEO_ID_FIELDS,
        "VDO",
    )
    .privilege(Privilege::Manage),
    CommandDef::request(
        cmd::SNAPSHOT_STREAM_ALLOCATE,
        "SnapshotStreamAllocate",
        Response::Command(cmd::SNAPSHOT_STREAM_ALLOCATE_RESPONSE),
        &SNAPSHOT_ALLOCATE_FIELDS,
        "SNP",
    )
    .privilege(Privilege::Manage),
    CommandDef::response(
        cmd::SNAPSHOT_STREAM_ALLOCATE_RESPONSE,
        "SnapshotStreamAllocateResponse",
        &SNAPSHOT_ID_FIELDS,
        "SNP",
    ),
    CommandDef::request(
        cmd::SNAPSHOT_STREAM_MODIFY,
        "SnapshotStreamModify",
        Response::Status,
        &SNAPSHOT_MODIFY_FIELDS,
        "SNP & (WMARK | OSD)",
    )
    .privilege(Privilege::Manage),
    CommandDef::request(
        cmd::SNAPSHOT_STREAM_DEALLOCATE,
        "SnapshotStreamDeallocate",
        Response::Status,
        &SNAPSHOT_ID_FIELDS,
        "SNP",
    )
    .privilege(Privilege::Manage),
    CommandDef::request(
        cmd::SET_STREAM_PRIORITIES,
        "SetStreamPriorities",
        Response::Status,
        &PRIORITY_FIELDS,
        "M",
    )
    .privilege(Privilege::Administer),
    CommandDef::request(
        cmd::CAPTURE_SNAPSHOT,
        "CaptureSnapshot",
        Response::Command(cmd::CAPTURE_SNAPSHOT_RESPONSE),
        &CAPTURE_FIELDS,
        "SNP",
    )
    .large(),
    CommandDef::response(
        cmd::CAPTURE_SNAPSHOT_RESPONSE,
        "CaptureSnapshotResponse",
        &CAPTURE_RESPONSE_FIELDS,
        "SNP",
    )
    .large(),
];

/// The cluster definition (App 11.2).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Camera AV Stream Management",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

// ----- values ----------------------------------------------------------------

fn u(n: impl Into<u64>) -> Value {
    Value::Unsigned(n.into())
}

fn st(fields: Vec<Element>) -> Value {
    Value::Structure(fields)
}

fn arr(items: impl IntoIterator<Item = Value>) -> Value {
    Value::Array(items.into_iter().map(Element::anonymous).collect())
}

fn get_u<T: TryFrom<u64>>(v: &Value, tag: u8) -> Option<T> {
    crate::fields::uint(v, tag).and_then(|n| T::try_from(n).ok())
}

fn items(v: &Value) -> Option<&[Element]> {
    match v {
        Value::Array(a) | Value::List(a) => Some(a),
        _ => None,
    }
}

/// VideoResolutionStruct (App 11.2.6.7): a size in pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Resolution {
    /// Width.
    pub width: u16,
    /// Height.
    pub height: u16,
}

impl Resolution {
    /// `width` by `height`.
    pub const fn new(width: u16, height: u16) -> Self {
        Self { width, height }
    }

    /// The struct as TLV.
    pub fn to_value(&self) -> Value {
        st(vec![ctx(0, u(self.width)), ctx(1, u(self.height))])
    }

    /// The struct from TLV; both sizes at least 1.
    pub fn from_value(v: &Value) -> Option<Self> {
        let r = Self {
            width: get_u(v, 0)?,
            height: get_u(v, 1)?,
        };
        (r.width >= 1 && r.height >= 1).then_some(r)
    }

    fn pixels(&self) -> u64 {
        u64::from(self.width) * u64::from(self.height)
    }

    /// Whether this is at most `o` on both sides.
    fn within(&self, o: &Self) -> bool {
        self.width <= o.width && self.height <= o.height
    }
}

/// ViewportStruct (App 11.1.3.2): a rectangle on the image sensor, from
/// its upper left (X1, Y1) to its lower right (X2, Y2) corner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Viewport {
    /// X1.
    pub x1: u16,
    /// Y1.
    pub y1: u16,
    /// X2.
    pub x2: u16,
    /// Y2.
    pub y2: u16,
}

impl Viewport {
    /// The rectangle from (`x1`, `y1`) to (`x2`, `y2`).
    pub const fn new(x1: u16, y1: u16, x2: u16, y2: u16) -> Self {
        Self { x1, y1, x2, y2 }
    }

    /// The struct as TLV.
    pub fn to_value(&self) -> Value {
        st(vec![
            ctx(0, u(self.x1)),
            ctx(1, u(self.y1)),
            ctx(2, u(self.x2)),
            ctx(3, u(self.y2)),
        ])
    }

    /// The struct from TLV.
    pub fn from_value(v: &Value) -> Option<Self> {
        Some(Self {
            x1: get_u(v, 0)?,
            y1: get_u(v, 1)?,
            x2: get_u(v, 2)?,
            y2: get_u(v, 3)?,
        })
    }

    /// Width, 0 for a rectangle turned inside out.
    pub fn width(&self) -> u16 {
        self.x2.saturating_sub(self.x1)
    }

    /// Height, 0 for a rectangle turned inside out.
    pub fn height(&self) -> u16 {
        self.y2.saturating_sub(self.y1)
    }

    /// Whether the rectangle lies on a sensor of `sensor` and is at least
    /// `min` in size.
    pub fn fits(&self, sensor: Resolution, min: Resolution) -> bool {
        self.x1 < self.x2
            && self.y1 < self.y2
            && self.x2 <= sensor.width
            && self.y2 <= sensor.height
            && self.width() >= min.width
            && self.height() >= min.height
    }
}

/// VideoSensorParamsStruct (App 11.2.6.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SensorParams {
    /// SensorWidth, at least 64.
    pub width: u16,
    /// SensorHeight, at least 64.
    pub height: u16,
    /// MaxFPS, at least 1.
    pub max_fps: u16,
    /// MaxHDRFPS, 1 to MaxFPS: with the HDR feature only.
    pub max_hdr_fps: Option<u16>,
}

impl SensorParams {
    /// The sensor's size.
    pub fn size(&self) -> Resolution {
        Resolution::new(self.width, self.height)
    }

    fn to_value(self) -> Value {
        let mut v = vec![
            ctx(0, u(self.width)),
            ctx(1, u(self.height)),
            ctx(2, u(self.max_fps)),
        ];
        if let Some(h) = self.max_hdr_fps {
            v.push(ctx(3, u(h)));
        }
        st(v)
    }

    /// The struct from TLV.
    pub fn from_value(v: &Value) -> Option<Self> {
        Some(Self {
            width: get_u(v, 0)?,
            height: get_u(v, 1)?,
            max_fps: get_u(v, 2)?,
            max_hdr_fps: get_u(v, 3),
        })
    }
}

/// RateDistortionTradeOffPointsStruct (App 11.2.6.8): the least bitrate a
/// hardware encoder needs for a codec at a resolution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateDistortionPoint {
    /// Codec: VideoCodecEnum.
    pub codec: u8,
    /// Resolution.
    pub resolution: Resolution,
    /// MinBitRate, bits per second, at least 1.
    pub min_bit_rate: u32,
}

/// SnapshotCapabilitiesStruct (App 11.2.6.9): a snapshot the camera can
/// produce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotCapability {
    /// Resolution.
    pub resolution: Resolution,
    /// MaxFrameRate, at least 1.
    pub max_frame_rate: u16,
    /// ImageCodec: ImageCodecEnum.
    pub codec: u8,
    /// RequiresEncodedPixels.
    pub requires_encoded_pixels: bool,
    /// RequiresHardwareEncoder; meaningful (and present) only when
    /// RequiresEncodedPixels.
    pub requires_hardware_encoder: bool,
}

/// AudioCapabilitiesStruct (App 11.2.6.10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioCapabilities {
    /// MaxNumberOfChannels, at least 1.
    pub max_channels: u8,
    /// SupportedCodecs: AudioCodecEnum, at least one.
    pub codecs: Vec<u8>,
    /// SupportedSampleRates in Hz, at least one.
    pub sample_rates: Vec<u32>,
    /// SupportedBitDepths, at least one.
    pub bit_depths: Vec<u8>,
}

impl AudioCapabilities {
    fn to_value(&self) -> Value {
        st(vec![
            ctx(0, u(self.max_channels)),
            ctx(1, arr(self.codecs.iter().map(|c| u(*c)))),
            ctx(2, arr(self.sample_rates.iter().map(|c| u(*c)))),
            ctx(3, arr(self.bit_depths.iter().map(|c| u(*c)))),
        ])
    }

    fn valid(&self) -> bool {
        // Opus is a mandatory value of AudioCodecEnum.
        self.max_channels >= 1
            && self.codecs.contains(&audio_codec::OPUS)
            && self.codecs.iter().all(|c| *c <= audio_codec::AAC_LC)
            && !self.sample_rates.is_empty()
            && !self.bit_depths.is_empty()
    }
}

/// VideoStreamStruct (App 11.2.6.11): an allocated video stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VideoStream {
    /// VideoStreamID.
    pub id: u16,
    /// StreamUsage: StreamUsageEnum.
    pub usage: u8,
    /// VideoCodec: VideoCodecEnum.
    pub codec: u8,
    /// MinFrameRate.
    pub min_frame_rate: u16,
    /// MaxFrameRate.
    pub max_frame_rate: u16,
    /// MinResolution.
    pub min_resolution: Resolution,
    /// MaxResolution.
    pub max_resolution: Resolution,
    /// MinBitRate, bits per second.
    pub min_bit_rate: u32,
    /// MaxBitRate, bits per second.
    pub max_bit_rate: u32,
    /// KeyFrameInterval in milliseconds; 0 for none.
    pub key_frame_interval: u16,
    /// WatermarkEnabled, with the Watermark feature.
    pub watermark: Option<bool>,
    /// OSDEnabled, with the OnScreenDisplay feature.
    pub osd: Option<bool>,
    /// ReferenceCount: the transports using the stream.
    pub references: u8,
}

impl VideoStream {
    /// The struct as TLV.
    pub fn to_value(&self) -> Value {
        let mut v = vec![
            ctx(0, u(self.id)),
            ctx(1, u(self.usage)),
            ctx(2, u(self.codec)),
            ctx(3, u(self.min_frame_rate)),
            ctx(4, u(self.max_frame_rate)),
            ctx(5, self.min_resolution.to_value()),
            ctx(6, self.max_resolution.to_value()),
            ctx(7, u(self.min_bit_rate)),
            ctx(8, u(self.max_bit_rate)),
            ctx(9, u(self.key_frame_interval)),
        ];
        if let Some(w) = self.watermark {
            v.push(ctx(10, Value::Bool(w)));
        }
        if let Some(o) = self.osd {
            v.push(ctx(11, Value::Bool(o)));
        }
        v.push(ctx(12, u(self.references)));
        st(v)
    }

    /// The struct from TLV.
    pub fn from_value(v: &Value) -> Option<Self> {
        let res = |t| crate::fields::get(v, t).and_then(Resolution::from_value);
        Some(Self {
            id: get_u(v, 0)?,
            usage: get_u(v, 1)?,
            codec: get_u(v, 2)?,
            min_frame_rate: get_u(v, 3)?,
            max_frame_rate: get_u(v, 4)?,
            min_resolution: res(5)?,
            max_resolution: res(6)?,
            min_bit_rate: get_u(v, 7)?,
            max_bit_rate: get_u(v, 8)?,
            key_frame_interval: get_u(v, 9)?,
            watermark: crate::fields::boolean(v, 10),
            osd: crate::fields::boolean(v, 11),
            references: get_u(v, 12)?,
        })
    }

    /// The same parameters as `o`, whatever the usage, ID and users: a
    /// stream that can serve the request `o` stands for.
    fn same_as(&self, o: &Self) -> bool {
        Self {
            id: 0,
            usage: 0,
            references: 0,
            ..*self
        } == Self {
            id: 0,
            usage: 0,
            references: 0,
            ..*o
        }
    }

    fn pixel_rate(&self) -> u64 {
        self.max_resolution.pixels() * u64::from(self.max_frame_rate)
    }
}

/// AudioStreamStruct (App 11.2.6.12): an allocated audio stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioStream {
    /// AudioStreamID.
    pub id: u16,
    /// StreamUsage: StreamUsageEnum.
    pub usage: u8,
    /// AudioCodec: AudioCodecEnum.
    pub codec: u8,
    /// ChannelCount, 1 to 8.
    pub channels: u8,
    /// SampleRate in Hz.
    pub sample_rate: u32,
    /// BitRate, bits per second.
    pub bit_rate: u32,
    /// BitDepth: 8, 16, 24 or 32.
    pub bit_depth: u8,
    /// ReferenceCount.
    pub references: u8,
}

impl AudioStream {
    /// The struct as TLV.
    pub fn to_value(&self) -> Value {
        st(vec![
            ctx(0, u(self.id)),
            ctx(1, u(self.usage)),
            ctx(2, u(self.codec)),
            ctx(3, u(self.channels)),
            ctx(4, u(self.sample_rate)),
            ctx(5, u(self.bit_rate)),
            ctx(6, u(self.bit_depth)),
            ctx(7, u(self.references)),
        ])
    }

    /// The struct from TLV.
    pub fn from_value(v: &Value) -> Option<Self> {
        Some(Self {
            id: get_u(v, 0)?,
            usage: get_u(v, 1)?,
            codec: get_u(v, 2)?,
            channels: get_u(v, 3)?,
            sample_rate: get_u(v, 4)?,
            bit_rate: get_u(v, 5)?,
            bit_depth: get_u(v, 6)?,
            references: get_u(v, 7)?,
        })
    }

    fn same_as(&self, o: &Self) -> bool {
        (
            self.codec,
            self.channels,
            self.sample_rate,
            self.bit_rate,
            self.bit_depth,
        ) == (o.codec, o.channels, o.sample_rate, o.bit_rate, o.bit_depth)
    }
}

/// SnapshotStreamStruct (App 11.2.6.13): an allocated snapshot stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotStream {
    /// SnapshotStreamID.
    pub id: u16,
    /// ImageCodec: ImageCodecEnum.
    pub codec: u8,
    /// FrameRate.
    pub frame_rate: u16,
    /// MinResolution.
    pub min_resolution: Resolution,
    /// MaxResolution.
    pub max_resolution: Resolution,
    /// Quality, 1 to 100.
    pub quality: u8,
    /// ReferenceCount.
    pub references: u8,
    /// EncodedPixels: whether the stream counts in MaxEncodedPixelRate.
    pub encoded_pixels: bool,
    /// HardwareEncoder: whether it takes one of MaxConcurrentEncoders.
    pub hardware_encoder: bool,
    /// WatermarkEnabled, with the Watermark feature.
    pub watermark: Option<bool>,
    /// OSDEnabled, with the OnScreenDisplay feature.
    pub osd: Option<bool>,
}

impl SnapshotStream {
    /// The struct as TLV.
    pub fn to_value(&self) -> Value {
        let mut v = vec![
            ctx(0, u(self.id)),
            ctx(1, u(self.codec)),
            ctx(2, u(self.frame_rate)),
            ctx(3, self.min_resolution.to_value()),
            ctx(4, self.max_resolution.to_value()),
            ctx(5, u(self.quality)),
            ctx(6, u(self.references)),
            ctx(7, Value::Bool(self.encoded_pixels)),
            ctx(8, Value::Bool(self.hardware_encoder)),
        ];
        if let Some(w) = self.watermark {
            v.push(ctx(9, Value::Bool(w)));
        }
        if let Some(o) = self.osd {
            v.push(ctx(10, Value::Bool(o)));
        }
        st(v)
    }

    /// The struct from TLV.
    pub fn from_value(v: &Value) -> Option<Self> {
        let res = |t| crate::fields::get(v, t).and_then(Resolution::from_value);
        Some(Self {
            id: get_u(v, 0)?,
            codec: get_u(v, 1)?,
            frame_rate: get_u(v, 2)?,
            min_resolution: res(3)?,
            max_resolution: res(4)?,
            quality: get_u(v, 5)?,
            references: get_u(v, 6)?,
            encoded_pixels: crate::fields::boolean(v, 7)?,
            hardware_encoder: crate::fields::boolean(v, 8)?,
            watermark: crate::fields::boolean(v, 9),
            osd: crate::fields::boolean(v, 10),
        })
    }

    fn same_as(&self, o: &Self) -> bool {
        Self {
            id: 0,
            references: 0,
            ..*self
        } == Self {
            id: 0,
            references: 0,
            ..*o
        }
    }

    fn pixel_rate(&self) -> u64 {
        if self.encoded_pixels {
            self.max_resolution.pixels() * u64::from(self.frame_rate)
        } else {
            0
        }
    }
}

/// AVMetadataStruct (App 11.2.6.14): the metadata a transport carries with
/// the camera's audio and video.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvMetadata {
    /// UTCTime in epoch-us, from the Time Synchronization cluster; `None`
    /// when the node has no wall clock time.
    pub utc_time: Option<u64>,
    /// MotionZonesActive: the zones currently triggered, if any are known.
    pub motion_zones_active: Option<Vec<u16>>,
    /// BlackAndWhiteActive.
    pub black_and_white_active: Option<bool>,
    /// UserDefined, at most 256 bytes.
    pub user_defined: Option<Vec<u8>>,
}

/// The name of AVMetadataStruct's TLV encoding inside other standards
/// (App 11.2.6.14).
pub const AV_METADATA_URN: &str = "urn:csa:matter:av-metadata";

impl AvMetadata {
    /// The struct as TLV; `None` when a field breaks its constraint (an
    /// empty MotionZonesActive list, UserDefined over 256 bytes).
    pub fn to_value(&self) -> Option<Value> {
        let mut v = vec![ctx(1, self.utc_time.map_or(Value::Null, Value::Unsigned))];
        if let Some(z) = &self.motion_zones_active {
            if z.is_empty() {
                return None;
            }
            v.push(ctx(2, arr(z.iter().map(|z| u(*z)))));
        }
        if let Some(b) = self.black_and_white_active {
            v.push(ctx(3, Value::Bool(b)));
        }
        if let Some(d) = &self.user_defined {
            if d.len() > 256 {
                return None;
            }
            v.push(ctx(4, Value::Bytes(d.clone())));
        }
        Some(st(v))
    }

    /// The struct encoded as a TLV element with an anonymous tag, as a
    /// transport places it inside another standard under
    /// [`AV_METADATA_URN`].
    pub fn encode(&self) -> Option<Vec<u8>> {
        Element::anonymous(self.to_value()?).encode().ok()
    }
}

/// An allocator of stream IDs (App 11.2.6.15 to 11.2.6.17): from 0, one
/// more each time, back to 0 after 65534, skipping IDs in use.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StreamIds {
    /// The next ID to try.
    pub next: u16,
}

impl StreamIds {
    /// The next free ID, `None` when all 65535 are taken.
    pub fn allocate(&mut self, taken: impl Fn(u16) -> bool) -> Option<u16> {
        for _ in 0..=u32::from(u16::MAX) {
            let id = self.next;
            self.next = if id >= 65534 { 0 } else { id + 1 };
            if !taken(id) {
                return Some(id);
            }
        }
        None
    }
}

// ----- configuration -----------------------------------------------------------

/// The video side of a camera (the Video feature).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Video {
    /// VideoSensorParams; MaxHDRFPS with the HighDynamicRange feature only.
    pub sensor: SensorParams,
    /// MinViewportResolution.
    pub min_viewport: Resolution,
    /// RateDistortionTradeOffPoints: one or more for each codec the
    /// encoders take; a video stream is allocated only with one of them.
    pub rate_distortion: Vec<RateDistortionPoint>,
}

/// A camera's microphone (the Audio feature).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Microphone {
    /// MicrophoneCapabilities.
    pub capabilities: AudioCapabilities,
    /// MicrophoneMinLevel.
    pub min_level: u8,
    /// MicrophoneMaxLevel, up to 254.
    pub max_level: u8,
    /// Whether MicrophoneAGCEnabled is served.
    pub agc: bool,
}

/// A camera's speaker (the Speaker feature).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Speaker {
    /// SpeakerCapabilities.
    pub capabilities: AudioCapabilities,
    /// TwoWayTalkSupport: TwoWayTalkSupportTypeEnum.
    pub two_way_talk: u8,
    /// SpeakerMinLevel.
    pub min_level: u8,
    /// SpeakerMaxLevel, up to 254.
    pub max_level: u8,
}

/// Which image controls a camera has (the ImageControl feature): one or
/// more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageControl {
    /// ImageRotation, any angle.
    pub rotation: bool,
    /// ImageFlipHorizontal.
    pub flip_horizontal: bool,
    /// ImageFlipVertical.
    pub flip_vertical: bool,
}

/// A camera's night vision (the NightVision feature).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NightVision {
    /// NightVisionUsesInfrared.
    pub uses_infrared: bool,
    /// Whether it has its own illumination (NightVisionIllum).
    pub illumination: bool,
}

/// What a camera is and can do: its features and its fixed attributes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// Video streams (VDO).
    pub video: Option<Video>,
    /// Audio streams from a microphone (ADO).
    pub microphone: Option<Microphone>,
    /// Snapshot streams (SNP): SnapshotCapabilities.
    pub snapshots: Option<Vec<SnapshotCapability>>,
    /// Soft privacy modes (PRIV).
    pub privacy: bool,
    /// HardPrivacyModeOn: a physical privacy switch.
    pub hard_privacy: bool,
    /// A speaker (SPKR, which needs ADO).
    pub speaker: Option<Speaker>,
    /// Image control (ICTL).
    pub image_control: Option<ImageControl>,
    /// Watermarks (WMARK).
    pub watermark: bool,
    /// On-screen display (OSD).
    pub osd: bool,
    /// Local storage (STOR).
    pub local_storage: bool,
    /// High dynamic range (HDR): the sensor's MaxHDRFPS is then given.
    pub hdr: bool,
    /// Night vision (NV).
    pub night_vision: Option<NightVision>,
    /// MaxConcurrentEncoders (VDO or SNP).
    pub max_concurrent_encoders: u8,
    /// MaxEncodedPixelRate (VDO or SNP), pixels per second.
    pub max_encoded_pixel_rate: u32,
    /// MaxContentBufferSize, in bytes.
    pub max_content_buffer_size: u32,
    /// MaxNetworkBandwidth, bits per second.
    pub max_network_bandwidth: u32,
    /// SupportedStreamUsages, in the default order of priority.
    pub supported_usages: Vec<u8>,
    /// StatusLightEnabled.
    pub status_light: bool,
    /// StatusLightBrightness.
    pub status_light_brightness: bool,
}

impl Config {
    /// A camera with every feature and optional attribute: a 1080p H.264
    /// and HEVC video sensor, a microphone and speaker, JPEG snapshots,
    /// privacy, image control, watermarks, OSD, local storage, HDR and
    /// infrared night vision.
    pub fn full() -> Self {
        let opus = || AudioCapabilities {
            max_channels: 2,
            codecs: vec![audio_codec::OPUS, audio_codec::AAC_LC],
            sample_rates: vec![48_000, 16_000],
            bit_depths: vec![16, 24],
        };
        let hd = Resolution::new(1920, 1080);
        let sd = Resolution::new(640, 360);
        Self {
            video: Some(Video {
                sensor: SensorParams {
                    width: 1920,
                    height: 1080,
                    max_fps: 60,
                    max_hdr_fps: Some(30),
                },
                min_viewport: Resolution::new(320, 180),
                rate_distortion: vec![
                    RateDistortionPoint {
                        codec: video_codec::H264,
                        resolution: sd,
                        min_bit_rate: 500_000,
                    },
                    RateDistortionPoint {
                        codec: video_codec::H264,
                        resolution: hd,
                        min_bit_rate: 2_000_000,
                    },
                    RateDistortionPoint {
                        codec: video_codec::HEVC,
                        resolution: hd,
                        min_bit_rate: 1_000_000,
                    },
                ],
            }),
            microphone: Some(Microphone {
                capabilities: opus(),
                min_level: 0,
                max_level: 100,
                agc: true,
            }),
            snapshots: Some(vec![
                SnapshotCapability {
                    resolution: hd,
                    max_frame_rate: 10,
                    codec: image_codec::JPEG,
                    requires_encoded_pixels: true,
                    requires_hardware_encoder: true,
                },
                SnapshotCapability {
                    resolution: sd,
                    max_frame_rate: 5,
                    codec: image_codec::JPEG,
                    requires_encoded_pixels: false,
                    requires_hardware_encoder: false,
                },
            ]),
            privacy: true,
            hard_privacy: true,
            speaker: Some(Speaker {
                capabilities: opus(),
                two_way_talk: two_way_talk::FULL_DUPLEX,
                min_level: 0,
                max_level: 100,
            }),
            image_control: Some(ImageControl {
                rotation: true,
                flip_horizontal: true,
                flip_vertical: true,
            }),
            watermark: true,
            osd: true,
            local_storage: true,
            hdr: true,
            night_vision: Some(NightVision {
                uses_infrared: true,
                illumination: true,
            }),
            max_concurrent_encoders: 3,
            max_encoded_pixel_rate: 1920 * 1080 * 90,
            max_content_buffer_size: 4 * 1024 * 1024,
            max_network_bandwidth: 20_000_000,
            supported_usages: vec![usage::LIVE_VIEW, usage::RECORDING, usage::ANALYSIS],
            status_light: true,
            status_light_brightness: true,
        }
    }

    fn feature_map(&self) -> u32 {
        let mut m = 0;
        let mut set = |on: bool, b: u32| {
            if on {
                m |= b;
            }
        };
        set(self.microphone.is_some(), feature::ADO);
        set(self.video.is_some(), feature::VDO);
        set(self.snapshots.is_some(), feature::SNP);
        set(self.privacy, feature::PRIV);
        set(self.speaker.is_some(), feature::SPKR);
        set(self.image_control.is_some(), feature::ICTL);
        set(self.watermark, feature::WMARK);
        set(self.osd, feature::OSD);
        set(self.local_storage, feature::STOR);
        set(self.hdr, feature::HDR);
        set(self.night_vision.is_some(), feature::NV);
        m
    }

    /// The video codecs the encoders take.
    fn video_codecs(&self) -> Vec<u8> {
        let mut c: Vec<u8> = self
            .video
            .iter()
            .flat_map(|v| v.rate_distortion.iter().map(|p| p.codec))
            .collect();
        c.sort_unstable();
        c.dedup();
        c
    }
}

// ----- what goes to the camera -------------------------------------------------

/// What the application's camera is to do with its streams (App 11.2.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Set up a video stream with these parameters.
    AllocateVideo(VideoStream),
    /// Change a video stream's watermark or OSD; `None` leaves it.
    ModifyVideo {
        /// VideoStreamID.
        id: u16,
        /// WatermarkEnabled.
        watermark: Option<bool>,
        /// OSDEnabled.
        osd: Option<bool>,
    },
    /// Release a video stream.
    DeallocateVideo(u16),
    /// Set up an audio stream.
    AllocateAudio(AudioStream),
    /// Release an audio stream.
    DeallocateAudio(u16),
    /// Set up a snapshot stream.
    AllocateSnapshot(SnapshotStream),
    /// Change a snapshot stream's watermark or OSD; `None` leaves it.
    ModifySnapshot {
        /// SnapshotStreamID.
        id: u16,
        /// WatermarkEnabled.
        watermark: Option<bool>,
        /// OSDEnabled.
        osd: Option<bool>,
    },
    /// Release a snapshot stream.
    DeallocateSnapshot(u16),
    /// Give resources to the stream usages in this order (StreamUsagePriorities).
    Priorities(Vec<u8>),
    /// Take a snapshot from this stream, at the requested resolution if
    /// it is smaller than the stream's and the camera can downscale.
    CaptureSnapshot {
        /// The snapshot stream the node picked.
        stream: u16,
        /// The stream's ImageCodec, which the response carries.
        codec: u8,
        /// RequestedResolution.
        requested: Resolution,
    },
}

/// The fields of a CaptureSnapshotResponse (App 11.2.8.14), for
/// [`crate::runtime::Node::complete_command_response`]: the image, in the
/// codec of the stream the node picked (from the command's
/// [`Action::CaptureSnapshot`]), and its resolution.
pub fn snapshot_response(data: Vec<u8>, codec: u8, resolution: Resolution) -> Value {
    st(vec![
        ctx(0, Value::Bytes(data)),
        ctx(1, u(codec)),
        ctx(2, resolution.to_value()),
    ])
}

// ----- the part ----------------------------------------------------------------

/// Which kind of stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamKind {
    /// A video stream.
    Video,
    /// An audio stream.
    Audio,
    /// A snapshot stream.
    Snapshot,
}

#[derive(Clone)]
pub(crate) struct CameraAvStreams {
    config: Config,
    /// The writable settings and the reported booleans, by attribute.
    settings: BTreeMap<u32, Value>,
    current_frame_rate: u16,
    priorities: Vec<u8>,
    video: Vec<VideoStream>,
    audio: Vec<AudioStream>,
    snapshot: Vec<SnapshotStream>,
    video_ids: StreamIds,
    audio_ids: StreamIds,
    snapshot_ids: StreamIds,
}

impl CameraAvStreams {
    fn new(config: Config) -> Self {
        let c = &config;
        let mut s = BTreeMap::new();
        let mut put = |on: bool, a: u32, v: Value| {
            if on {
                s.insert(a, v);
            }
        };
        put(c.hdr, attr::HDR_MODE_ENABLED, Value::Bool(false));
        put(
            c.privacy,
            attr::SOFT_RECORDING_PRIVACY_MODE_ENABLED,
            Value::Bool(false),
        );
        put(
            c.privacy,
            attr::SOFT_LIVESTREAM_PRIVACY_MODE_ENABLED,
            Value::Bool(false),
        );
        put(
            c.hard_privacy,
            attr::HARD_PRIVACY_MODE_ON,
            Value::Bool(false),
        );
        put(
            c.night_vision.is_some(),
            attr::NIGHT_VISION,
            u(tri_state::AUTO),
        );
        put(
            c.night_vision.is_some_and(|n| n.illumination),
            attr::NIGHT_VISION_ILLUM,
            u(tri_state::AUTO),
        );
        if let Some(v) = &c.video {
            put(
                true,
                attr::VIEWPORT,
                Viewport::new(0, 0, v.sensor.width, v.sensor.height).to_value(),
            );
        }
        if let Some(sp) = &c.speaker {
            put(true, attr::SPEAKER_MUTED, Value::Bool(false));
            put(true, attr::SPEAKER_VOLUME_LEVEL, u(sp.max_level));
        }
        if let Some(m) = &c.microphone {
            put(true, attr::MICROPHONE_MUTED, Value::Bool(false));
            put(true, attr::MICROPHONE_VOLUME_LEVEL, u(m.max_level));
            put(m.agc, attr::MICROPHONE_AGC_ENABLED, Value::Bool(true));
        }
        if let Some(i) = c.image_control {
            put(i.rotation, attr::IMAGE_ROTATION, u(0u8));
            put(
                i.flip_horizontal,
                attr::IMAGE_FLIP_HORIZONTAL,
                Value::Bool(false),
            );
            put(
                i.flip_vertical,
                attr::IMAGE_FLIP_VERTICAL,
                Value::Bool(false),
            );
        }
        put(
            c.local_storage && c.video.is_some(),
            attr::LOCAL_VIDEO_RECORDING_ENABLED,
            Value::Bool(false),
        );
        put(
            c.local_storage && c.snapshots.is_some(),
            attr::LOCAL_SNAPSHOT_RECORDING_ENABLED,
            Value::Bool(false),
        );
        put(
            c.status_light,
            attr::STATUS_LIGHT_ENABLED,
            Value::Bool(true),
        );
        put(
            c.status_light_brightness,
            attr::STATUS_LIGHT_BRIGHTNESS,
            u(three_level::AUTO),
        );
        Self {
            priorities: config.supported_usages.clone(),
            settings: s,
            current_frame_rate: 0,
            video: Vec::new(),
            audio: Vec::new(),
            snapshot: Vec::new(),
            video_ids: StreamIds::default(),
            audio_ids: StreamIds::default(),
            snapshot_ids: StreamIds::default(),
            config,
        }
    }

    fn flag(&self, a: u32) -> bool {
        matches!(self.settings.get(&a), Some(Value::Bool(true)))
    }

    fn hdr_on(&self) -> bool {
        self.flag(attr::HDR_MODE_ENABLED)
    }

    /// The video streams allocated.
    #[allow(dead_code)] // for the transports (App 11.5 to 11.7)
    pub(crate) fn video_streams(&self) -> &[VideoStream] {
        &self.video
    }

    /// The audio streams allocated.
    #[allow(dead_code)] // for the transports (App 11.5 to 11.7)
    pub(crate) fn audio_streams(&self) -> &[AudioStream] {
        &self.audio
    }

    /// The snapshot streams allocated.
    #[allow(dead_code)] // for the transports (App 11.5 to 11.7)
    pub(crate) fn snapshot_streams(&self) -> &[SnapshotStream] {
        &self.snapshot
    }

    /// Whether a privacy mode keeps the streams of `usage` from a
    /// transport: the soft mode of the usage or the hard one.
    #[allow(dead_code)] // for the transports (App 11.5 to 11.7)
    pub(crate) fn privacy_blocks(&self, stream_usage: u8) -> bool {
        self.flag(attr::HARD_PRIVACY_MODE_ON)
            || match stream_usage {
                usage::RECORDING | usage::ANALYSIS => {
                    self.flag(attr::SOFT_RECORDING_PRIVACY_MODE_ENABLED)
                }
                usage::LIVE_VIEW => self.flag(attr::SOFT_LIVESTREAM_PRIVACY_MODE_ENABLED),
                _ => false,
            }
    }

    /// A transport starts (`hold` true) or stops using a stream: its
    /// ReferenceCount moves by one. NOT_FOUND for a stream not allocated,
    /// RESOURCE_EXHAUSTED past 255 users.
    #[allow(dead_code)] // for the transports (App 11.5 to 11.7)
    pub(crate) fn reference(
        &mut self,
        kind: StreamKind,
        id: u16,
        hold: bool,
        out: &mut Out,
    ) -> Result<(), Status> {
        let (count, a) = match kind {
            StreamKind::Video => (
                self.video
                    .iter_mut()
                    .find(|s| s.id == id)
                    .map(|s| &mut s.references),
                attr::ALLOCATED_VIDEO_STREAMS,
            ),
            StreamKind::Audio => (
                self.audio
                    .iter_mut()
                    .find(|s| s.id == id)
                    .map(|s| &mut s.references),
                attr::ALLOCATED_AUDIO_STREAMS,
            ),
            StreamKind::Snapshot => (
                self.snapshot
                    .iter_mut()
                    .find(|s| s.id == id)
                    .map(|s| &mut s.references),
                attr::ALLOCATED_SNAPSHOT_STREAMS,
            ),
        };
        let count = count.ok_or(Status::NOT_FOUND)?;
        *count = if hold {
            count.checked_add(1).ok_or(Status::RESOURCE_EXHAUSTED)?
        } else {
            count.saturating_sub(1)
        };
        out.changed.push((ID, a));
        Ok(())
    }

    /// The encoders in use: one for each video stream, and one for each
    /// snapshot stream on a hardware encoder.
    fn encoders(&self) -> usize {
        self.video.len() + self.snapshot.iter().filter(|s| s.hardware_encoder).count()
    }

    fn pixel_rate(&self) -> u64 {
        self.video.iter().map(VideoStream::pixel_rate).sum::<u64>()
            + self
                .snapshot
                .iter()
                .map(SnapshotStream::pixel_rate)
                .sum::<u64>()
    }

    fn bandwidth(&self) -> u64 {
        self.video
            .iter()
            .map(|s| u64::from(s.max_bit_rate))
            .sum::<u64>()
            + self
                .audio
                .iter()
                .map(|s| u64::from(s.bit_rate))
                .sum::<u64>()
    }

    fn changed(&self, a: u32, out: &mut Out) {
        out.changed.push((ID, a));
        out.persist = true;
    }

    // ----- commands --------------------------------------------------------

    fn audio_allocate(&mut self, f: &Value, out: &mut Out) -> Invoked {
        let req = (|| {
            Some(AudioStream {
                id: 0,
                usage: get_u(f, 0)?,
                codec: get_u(f, 1)?,
                channels: get_u(f, 2)?,
                sample_rate: get_u(f, 3)?,
                bit_rate: get_u(f, 4)?,
                bit_depth: get_u(f, 5)?,
                references: 0,
            })
        })();
        let Some(mut req) = req else {
            return status(Status::INVALID_COMMAND);
        };
        if !self.priorities.contains(&req.usage) {
            return status(Status::INVALID_IN_STATE);
        }
        let Some(m) = &self.config.microphone else {
            return status(Status::UNSUPPORTED_COMMAND);
        };
        let caps = &m.capabilities;
        if !caps.codecs.contains(&req.codec)
            || req.channels > caps.max_channels
            || !caps.sample_rates.contains(&req.sample_rate)
            || !caps.bit_depths.contains(&req.bit_depth)
            || u64::from(req.bit_rate) > u64::from(self.config.max_network_bandwidth)
        {
            return status(Status::DYNAMIC_CONSTRAINT_ERROR);
        }
        let existing = self
            .audio
            .iter()
            .filter(|s| s.same_as(&req))
            .max_by_key(|s| s.usage == req.usage)
            .map(|s| s.id);
        if let Some(id) = existing {
            return allocated(cmd::AUDIO_STREAM_ALLOCATE_RESPONSE, id);
        }
        if self.bandwidth() + u64::from(req.bit_rate) > u64::from(self.config.max_network_bandwidth)
        {
            return status(Status::RESOURCE_EXHAUSTED);
        }
        let taken: Vec<u16> = self.audio.iter().map(|s| s.id).collect();
        let Some(id) = self.audio_ids.allocate(|i| taken.contains(&i)) else {
            return status(Status::RESOURCE_EXHAUSTED);
        };
        req.id = id;
        self.audio.push(req);
        self.changed(attr::ALLOCATED_AUDIO_STREAMS, out);
        out.effects
            .push(Effect::CameraAvStream(Action::AllocateAudio(req)));
        allocated(cmd::AUDIO_STREAM_ALLOCATE_RESPONSE, id)
    }

    /// The least bitrate the encoders need for `codec` at `res`: that of
    /// the largest trade-off point within `res`, or of the smallest one
    /// when none is.
    fn least_bit_rate(&self, codec: u8, res: Resolution) -> Option<u32> {
        let points: Vec<&RateDistortionPoint> = self
            .config
            .video
            .iter()
            .flat_map(|v| v.rate_distortion.iter())
            .filter(|p| p.codec == codec)
            .collect();
        points
            .iter()
            .filter(|p| p.resolution.within(&res))
            .max_by_key(|p| p.resolution.pixels())
            .or_else(|| points.iter().min_by_key(|p| p.resolution.pixels()))
            .map(|p| p.min_bit_rate)
    }

    fn video_allocate(&mut self, f: &Value, out: &mut Out) -> Invoked {
        let res = |t| crate::fields::get(f, t).and_then(Resolution::from_value);
        let req = (|| {
            Some(VideoStream {
                id: 0,
                usage: get_u(f, 0)?,
                codec: get_u(f, 1)?,
                min_frame_rate: get_u(f, 2)?,
                max_frame_rate: get_u(f, 3)?,
                min_resolution: res(4)?,
                max_resolution: res(5)?,
                min_bit_rate: get_u(f, 6)?,
                max_bit_rate: get_u(f, 7)?,
                key_frame_interval: get_u(f, 8)?,
                watermark: self
                    .config
                    .watermark
                    .then(|| crate::fields::boolean(f, 9))
                    .flatten(),
                osd: self
                    .config
                    .osd
                    .then(|| crate::fields::boolean(f, 10))
                    .flatten(),
                references: 0,
            })
        })();
        let Some(mut req) = req else {
            return status(Status::INVALID_COMMAND);
        };
        if (self.config.watermark && req.watermark.is_none())
            || (self.config.osd && req.osd.is_none())
        {
            return status(Status::INVALID_COMMAND);
        }
        // The fields' own constraints that name another field.
        if req.min_frame_rate < 1
            || req.min_frame_rate > req.max_frame_rate
            || req.min_bit_rate < 1
            || req.min_bit_rate > req.max_bit_rate
        {
            return status(Status::CONSTRAINT_ERROR);
        }
        if !self.priorities.contains(&req.usage) {
            return status(Status::INVALID_IN_STATE);
        }
        let Some(v) = &self.config.video else {
            return status(Status::UNSUPPORTED_COMMAND);
        };
        let fps = if self.hdr_on() {
            v.sensor.max_hdr_fps.unwrap_or(v.sensor.max_fps)
        } else {
            v.sensor.max_fps
        };
        let supported = self.config.video_codecs().contains(&req.codec)
            && req.max_frame_rate <= fps
            && req.min_resolution.within(&req.max_resolution)
            && req.max_resolution.within(&v.sensor.size())
            && self
                .least_bit_rate(req.codec, req.min_resolution)
                .is_some_and(|b| req.max_bit_rate >= b)
            && req.max_bit_rate <= self.config.max_network_bandwidth;
        if !supported {
            return status(Status::DYNAMIC_CONSTRAINT_ERROR);
        }
        let existing = self
            .video
            .iter()
            .filter(|s| s.same_as(&req))
            .max_by_key(|s| s.usage == req.usage)
            .map(|s| s.id);
        if let Some(id) = existing {
            return allocated(cmd::VIDEO_STREAM_ALLOCATE_RESPONSE, id);
        }
        if self.encoders() >= usize::from(self.config.max_concurrent_encoders)
            || self.pixel_rate() + req.pixel_rate() > u64::from(self.config.max_encoded_pixel_rate)
            || self.bandwidth() + u64::from(req.max_bit_rate)
                > u64::from(self.config.max_network_bandwidth)
        {
            return status(Status::RESOURCE_EXHAUSTED);
        }
        let taken: Vec<u16> = self.video.iter().map(|s| s.id).collect();
        let Some(id) = self.video_ids.allocate(|i| taken.contains(&i)) else {
            return status(Status::RESOURCE_EXHAUSTED);
        };
        req.id = id;
        self.video.push(req);
        self.changed(attr::ALLOCATED_VIDEO_STREAMS, out);
        out.effects
            .push(Effect::CameraAvStream(Action::AllocateVideo(req)));
        allocated(cmd::VIDEO_STREAM_ALLOCATE_RESPONSE, id)
    }

    fn snapshot_allocate(&mut self, f: &Value, out: &mut Out) -> Invoked {
        let res = |t| crate::fields::get(f, t).and_then(Resolution::from_value);
        let req = (|| {
            Some(SnapshotStream {
                id: 0,
                codec: get_u(f, 0)?,
                frame_rate: get_u(f, 1)?,
                min_resolution: res(2)?,
                max_resolution: res(3)?,
                quality: get_u(f, 4)?,
                references: 0,
                encoded_pixels: false,
                hardware_encoder: false,
                watermark: self
                    .config
                    .watermark
                    .then(|| crate::fields::boolean(f, 5))
                    .flatten(),
                osd: self
                    .config
                    .osd
                    .then(|| crate::fields::boolean(f, 6))
                    .flatten(),
            })
        })();
        let Some(mut req) = req else {
            return status(Status::INVALID_COMMAND);
        };
        if (self.config.watermark && req.watermark.is_none())
            || (self.config.osd && req.osd.is_none())
        {
            return status(Status::INVALID_COMMAND);
        }
        let Some(caps) = &self.config.snapshots else {
            return status(Status::UNSUPPORTED_COMMAND);
        };
        // The capability the stream is made from: of the codec, with a
        // resolution between the requested ones (the largest such), and
        // a frame rate at least the one requested.
        let cap = caps
            .iter()
            .filter(|c| {
                c.codec == req.codec
                    && req.min_resolution.within(&c.resolution)
                    && c.resolution.within(&req.max_resolution)
                    && req.frame_rate <= c.max_frame_rate
            })
            .max_by_key(|c| c.resolution.pixels());
        let Some(cap) = cap.filter(|_| req.min_resolution.within(&req.max_resolution)) else {
            return status(Status::DYNAMIC_CONSTRAINT_ERROR);
        };
        req.encoded_pixels = cap.requires_encoded_pixels;
        req.hardware_encoder = cap.requires_encoded_pixels && cap.requires_hardware_encoder;
        let existing = self.snapshot.iter().find(|s| s.same_as(&req)).map(|s| s.id);
        if let Some(id) = existing {
            return allocated(cmd::SNAPSHOT_STREAM_ALLOCATE_RESPONSE, id);
        }
        if (req.hardware_encoder
            && self.encoders() >= usize::from(self.config.max_concurrent_encoders))
            || self.pixel_rate() + req.pixel_rate() > u64::from(self.config.max_encoded_pixel_rate)
        {
            return status(Status::RESOURCE_EXHAUSTED);
        }
        let taken: Vec<u16> = self.snapshot.iter().map(|s| s.id).collect();
        let Some(id) = self.snapshot_ids.allocate(|i| taken.contains(&i)) else {
            return status(Status::RESOURCE_EXHAUSTED);
        };
        req.id = id;
        self.snapshot.push(req);
        self.changed(attr::ALLOCATED_SNAPSHOT_STREAMS, out);
        out.effects
            .push(Effect::CameraAvStream(Action::AllocateSnapshot(req)));
        allocated(cmd::SNAPSHOT_STREAM_ALLOCATE_RESPONSE, id)
    }

    /// The WatermarkEnabled and OSDEnabled of a Modify command, those of
    /// the features the camera has; INVALID_COMMAND with neither.
    fn modify_fields(&self, f: &Value) -> Result<(Option<bool>, Option<bool>), Status> {
        let w = crate::fields::boolean(f, 1).filter(|_| self.config.watermark);
        let o = crate::fields::boolean(f, 2).filter(|_| self.config.osd);
        if w.is_none() && o.is_none() {
            return Err(Status::INVALID_COMMAND);
        }
        Ok((w, o))
    }

    fn video_modify(&mut self, f: &Value, out: &mut Out) -> Invoked {
        let Some(id) = get_u::<u16>(f, 0) else {
            return status(Status::INVALID_COMMAND);
        };
        let Some(i) = self.video.iter().position(|s| s.id == id) else {
            return status(Status::NOT_FOUND);
        };
        if self.video[i].usage == usage::INTERNAL {
            return status(Status::DYNAMIC_CONSTRAINT_ERROR);
        }
        let (w, o) = match self.modify_fields(f) {
            Ok(x) => x,
            Err(s) => return status(s),
        };
        let s = &mut self.video[i];
        s.watermark = w.or(s.watermark);
        s.osd = o.or(s.osd);
        self.changed(attr::ALLOCATED_VIDEO_STREAMS, out);
        out.effects
            .push(Effect::CameraAvStream(Action::ModifyVideo {
                id,
                watermark: w,
                osd: o,
            }));
        status(Status::SUCCESS)
    }

    fn snapshot_modify(&mut self, f: &Value, out: &mut Out) -> Invoked {
        let Some(id) = get_u::<u16>(f, 0) else {
            return status(Status::INVALID_COMMAND);
        };
        let Some(i) = self.snapshot.iter().position(|s| s.id == id) else {
            return status(Status::NOT_FOUND);
        };
        if !self.snapshot[i].hardware_encoder {
            return status(Status::DYNAMIC_CONSTRAINT_ERROR);
        }
        let (w, o) = match self.modify_fields(f) {
            Ok(x) => x,
            Err(s) => return status(s),
        };
        let s = &mut self.snapshot[i];
        s.watermark = w.or(s.watermark);
        s.osd = o.or(s.osd);
        self.changed(attr::ALLOCATED_SNAPSHOT_STREAMS, out);
        out.effects
            .push(Effect::CameraAvStream(Action::ModifySnapshot {
                id,
                watermark: w,
                osd: o,
            }));
        status(Status::SUCCESS)
    }

    fn deallocate(&mut self, kind: StreamKind, f: &Value, out: &mut Out) -> Invoked {
        let Some(id) = get_u::<u16>(f, 0) else {
            return status(Status::INVALID_COMMAND);
        };
        // (references, usage) of the stream.
        let found = match kind {
            StreamKind::Video => self
                .video
                .iter()
                .find(|s| s.id == id)
                .map(|s| (s.references, s.usage)),
            StreamKind::Audio => self
                .audio
                .iter()
                .find(|s| s.id == id)
                .map(|s| (s.references, s.usage)),
            StreamKind::Snapshot => self
                .snapshot
                .iter()
                .find(|s| s.id == id)
                .map(|s| (s.references, usage::LIVE_VIEW)),
        };
        let Some((refs, used_for)) = found else {
            return status(Status::NOT_FOUND);
        };
        if refs > 0 {
            return status(Status::INVALID_IN_STATE);
        }
        if used_for == usage::INTERNAL {
            return status(Status::DYNAMIC_CONSTRAINT_ERROR);
        }
        let (a, action) = match kind {
            StreamKind::Video => {
                self.video.retain(|s| s.id != id);
                (attr::ALLOCATED_VIDEO_STREAMS, Action::DeallocateVideo(id))
            }
            StreamKind::Audio => {
                self.audio.retain(|s| s.id != id);
                (attr::ALLOCATED_AUDIO_STREAMS, Action::DeallocateAudio(id))
            }
            StreamKind::Snapshot => {
                self.snapshot.retain(|s| s.id != id);
                (
                    attr::ALLOCATED_SNAPSHOT_STREAMS,
                    Action::DeallocateSnapshot(id),
                )
            }
        };
        self.changed(a, out);
        out.effects.push(Effect::CameraAvStream(action));
        status(Status::SUCCESS)
    }

    fn set_priorities(&mut self, f: &Value, out: &mut Out) -> Invoked {
        let Some(list) = crate::fields::get(f, 0).and_then(items) else {
            return status(Status::INVALID_COMMAND);
        };
        let Some(list) = list
            .iter()
            .map(|e| super::uint(&e.value).and_then(|n| u8::try_from(n).ok()))
            .collect::<Option<Vec<u8>>>()
        else {
            return status(Status::INVALID_COMMAND);
        };
        if !(self.video.is_empty() && self.audio.is_empty() && self.snapshot.is_empty()) {
            return status(Status::INVALID_IN_STATE);
        }
        if list
            .iter()
            .any(|x| !self.config.supported_usages.contains(x))
        {
            return status(Status::DYNAMIC_CONSTRAINT_ERROR);
        }
        let mut seen = list.clone();
        seen.sort_unstable();
        seen.dedup();
        if seen.len() != list.len() {
            return status(Status::ALREADY_EXISTS);
        }
        if list != self.priorities {
            self.priorities = list.clone();
            self.changed(attr::STREAM_USAGE_PRIORITIES, out);
        }
        out.effects
            .push(Effect::CameraAvStream(Action::Priorities(list)));
        status(Status::SUCCESS)
    }

    fn capture_snapshot(&mut self, f: &Value, out: &mut Out) -> Invoked {
        let (Some(id), Some(requested)) = (
            crate::fields::get(f, 0).and_then(super::nullable),
            crate::fields::get(f, 1).and_then(Resolution::from_value),
        ) else {
            return status(Status::INVALID_COMMAND);
        };
        if self.snapshot.is_empty() {
            return status(Status::NOT_FOUND);
        }
        let chosen = match id {
            Some(id) => {
                let Some(s) = self.snapshot.iter().find(|s| u64::from(s.id) == id) else {
                    return status(Status::NOT_FOUND);
                };
                *s
            }
            None => self.closest_snapshot(requested),
        };
        if self.flag(attr::SOFT_LIVESTREAM_PRIVACY_MODE_ENABLED)
            || self.flag(attr::HARD_PRIVACY_MODE_ON)
        {
            return status(Status::INVALID_IN_STATE);
        }
        out.effects
            .push(Effect::CameraAvStream(Action::CaptureSnapshot {
                stream: chosen.id,
                codec: chosen.codec,
                requested,
            }));
        Invoked::Response(
            cmd::CAPTURE_SNAPSHOT_RESPONSE,
            snapshot_response(Vec::new(), chosen.codec, requested),
        )
    }

    /// The stream for a snapshot of `want` with no stream named: the
    /// smallest at least as large as `want` on both sides, else the one
    /// nearest in size.
    fn closest_snapshot(&self, want: Resolution) -> SnapshotStream {
        let larger = self
            .snapshot
            .iter()
            .filter(|s| want.within(&s.max_resolution))
            .min_by_key(|s| s.max_resolution.pixels());
        let nearest = || {
            self.snapshot
                .iter()
                .min_by_key(|s| s.max_resolution.pixels().abs_diff(want.pixels()))
        };
        *larger.or_else(nearest).unwrap_or(&self.snapshot[0])
    }

    // ----- settings --------------------------------------------------------

    /// The value a setting may take, checked as a write would be.
    fn check_setting(&self, a: u32, v: &Value) -> Result<(), Status> {
        let c = &self.config;
        let level = |n: u64, lo: u8, hi: u8| {
            if n >= u64::from(lo) && n <= u64::from(hi) {
                Ok(())
            } else {
                Err(Status::CONSTRAINT_ERROR)
            }
        };
        match (a, v) {
            (attr::NIGHT_VISION | attr::NIGHT_VISION_ILLUM, Value::Unsigned(n)) => {
                level(*n, tri_state::OFF, tri_state::AUTO)
            }
            (attr::STATUS_LIGHT_BRIGHTNESS, Value::Unsigned(n)) => {
                level(*n, three_level::AUTO, three_level::HIGH)
            }
            (attr::IMAGE_ROTATION, Value::Unsigned(n)) if *n <= 359 => Ok(()),
            (attr::SPEAKER_VOLUME_LEVEL, Value::Unsigned(n)) => {
                let s = c.speaker.as_ref().ok_or(Status::UNSUPPORTED_ATTRIBUTE)?;
                level(*n, s.min_level, s.max_level)
            }
            (attr::MICROPHONE_VOLUME_LEVEL, Value::Unsigned(n)) => {
                let m = c.microphone.as_ref().ok_or(Status::UNSUPPORTED_ATTRIBUTE)?;
                level(*n, m.min_level, m.max_level)
            }
            (attr::VIEWPORT, v) => {
                let vd = c.video.as_ref().ok_or(Status::UNSUPPORTED_ATTRIBUTE)?;
                let vp = Viewport::from_value(v).ok_or(Status::CONSTRAINT_ERROR)?;
                if vp.fits(vd.sensor.size(), vd.min_viewport) {
                    Ok(())
                } else {
                    Err(Status::CONSTRAINT_ERROR)
                }
            }
            (
                attr::HDR_MODE_ENABLED
                | attr::SOFT_RECORDING_PRIVACY_MODE_ENABLED
                | attr::SOFT_LIVESTREAM_PRIVACY_MODE_ENABLED
                | attr::HARD_PRIVACY_MODE_ON
                | attr::SPEAKER_MUTED
                | attr::MICROPHONE_MUTED
                | attr::MICROPHONE_AGC_ENABLED
                | attr::IMAGE_FLIP_HORIZONTAL
                | attr::IMAGE_FLIP_VERTICAL
                | attr::LOCAL_VIDEO_RECORDING_ENABLED
                | attr::LOCAL_SNAPSHOT_RECORDING_ENABLED
                | attr::STATUS_LIGHT_ENABLED,
                Value::Bool(_),
            ) => Ok(()),
            _ => Err(Status::CONSTRAINT_ERROR),
        }
    }

    /// Takes a setting's new value; a change only if it differs.
    fn set_setting(&mut self, a: u32, v: &Value, out: &mut Out) -> Result<(), Status> {
        if !self.settings.contains_key(&a) {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        self.check_setting(a, v)?;
        if self.settings.get(&a) != Some(v) {
            self.settings.insert(a, v.clone());
            self.changed(a, out);
        }
        Ok(())
    }

    /// A whole stream list the camera reports: the streams it has, its
    /// Internal ones and the transports using each included.
    fn report_streams(&mut self, a: u32, value: &Value, out: &mut Out) -> Result<(), Status> {
        let list = items(value).ok_or(Status::CONSTRAINT_ERROR)?;
        let unique = |ids: Vec<u16>| {
            let mut s = ids.clone();
            s.sort_unstable();
            s.dedup();
            s.len() == ids.len()
        };
        match a {
            attr::ALLOCATED_VIDEO_STREAMS if self.config.video.is_some() => {
                let l = list
                    .iter()
                    .map(|e| VideoStream::from_value(&e.value))
                    .collect::<Option<Vec<_>>>()
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                let ok = unique(l.iter().map(|s| s.id).collect())
                    && l.iter().all(|s| {
                        s.usage <= usage::LIVE_VIEW
                            && s.codec <= video_codec::AV1
                            && s.max_frame_rate >= 1
                            && (1..=s.max_frame_rate).contains(&s.min_frame_rate)
                            && (1..=s.max_bit_rate).contains(&s.min_bit_rate)
                            && s.key_frame_interval <= 65500
                    });
                if !ok {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                if l != self.video {
                    self.video = l;
                    self.changed(a, out);
                }
            }
            attr::ALLOCATED_AUDIO_STREAMS if self.config.microphone.is_some() => {
                let l = list
                    .iter()
                    .map(|e| AudioStream::from_value(&e.value))
                    .collect::<Option<Vec<_>>>()
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                let ok = unique(l.iter().map(|s| s.id).collect())
                    && l.iter().all(|s| {
                        s.usage <= usage::LIVE_VIEW
                            && s.codec <= audio_codec::AAC_LC
                            && (1..=8).contains(&s.channels)
                            && s.sample_rate >= 1
                            && s.bit_rate >= 1
                            && [8, 16, 24, 32].contains(&s.bit_depth)
                    });
                if !ok {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                if l != self.audio {
                    self.audio = l;
                    self.changed(a, out);
                }
            }
            attr::ALLOCATED_SNAPSHOT_STREAMS if self.config.snapshots.is_some() => {
                let l = list
                    .iter()
                    .map(|e| SnapshotStream::from_value(&e.value))
                    .collect::<Option<Vec<_>>>()
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                let ok = unique(l.iter().map(|s| s.id).collect())
                    && l.iter().all(|s| {
                        s.codec <= image_codec::HEIC
                            && s.frame_rate >= 1
                            && (1..=100).contains(&s.quality)
                    });
                if !ok {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                if l != self.snapshot {
                    self.snapshot = l;
                    self.changed(a, out);
                }
            }
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
        Ok(())
    }
}

fn allocated(response: u32, id: u16) -> Invoked {
    Invoked::Response(response, st(vec![ctx(0, u(id))]))
}

fn caps_value(c: &SnapshotCapability) -> Value {
    let mut v = vec![
        ctx(0, c.resolution.to_value()),
        ctx(1, u(c.max_frame_rate)),
        ctx(2, u(c.codec)),
        ctx(3, Value::Bool(c.requires_encoded_pixels)),
    ];
    if c.requires_encoded_pixels {
        v.push(ctx(4, Value::Bool(c.requires_hardware_encoder)));
    }
    st(v)
}

impl Part for CameraAvStreams {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut i = InstanceConfig {
            feature_map: self.config.feature_map(),
            ..Default::default()
        };
        for a in self.settings.keys() {
            i.attributes.insert(*a);
        }
        i
    }

    /// The feature dependencies (App 11.2.5) and the fixed attributes'
    /// constraints.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let vs = c.video.is_some() || c.snapshots.is_some();
        let mut usages = c.supported_usages.clone();
        usages.sort_unstable();
        usages.dedup();
        let level = |lo: u8, hi: u8| lo <= hi && hi <= 254;
        let ok = (c.video.is_some() || c.microphone.is_some() || c.snapshots.is_some())
            && (c.speaker.is_none() || c.microphone.is_some())
            && (vs
                || !(c.image_control.is_some()
                    || c.watermark
                    || c.osd
                    || c.hdr
                    || c.night_vision.is_some()))
            && c.image_control
                .is_none_or(|i| i.rotation || i.flip_horizontal || i.flip_vertical)
            && !c.supported_usages.is_empty()
            && usages.len() == c.supported_usages.len()
            && usages.iter().all(|u| *u <= usage::LIVE_VIEW)
            && c.video.as_ref().is_none_or(|v| {
                let s = v.sensor;
                s.width >= 64
                    && s.height >= 64
                    && s.max_fps >= 1
                    && s.max_hdr_fps.is_some() == c.hdr
                    && s.max_hdr_fps.is_none_or(|h| h >= 1 && h <= s.max_fps)
                    && v.min_viewport.width >= 1
                    && v.min_viewport.height >= 1
                    && v.min_viewport.within(&s.size())
                    && !v.rate_distortion.is_empty()
                    // H.264 is a mandatory value of VideoCodecEnum.
                    && v.rate_distortion.iter().any(|p| p.codec == video_codec::H264)
                    && v.rate_distortion.iter().all(|p| {
                        p.codec <= video_codec::AV1
                            && p.min_bit_rate >= 1
                            && p.resolution.width >= 1
                            && p.resolution.height >= 1
                    })
            })
            && c.microphone
                .as_ref()
                .is_none_or(|m| m.capabilities.valid() && level(m.min_level, m.max_level))
            && c.speaker.as_ref().is_none_or(|s| {
                s.capabilities.valid()
                    && s.two_way_talk <= two_way_talk::FULL_DUPLEX
                    && level(s.min_level, s.max_level)
            })
            && c.snapshots.as_ref().is_none_or(|l| {
                // JPEG is a mandatory value of ImageCodecEnum.
                l.iter().any(|s| s.codec == image_codec::JPEG)
                    && l.iter().all(|s| {
                        s.max_frame_rate >= 1
                            && s.codec <= image_codec::HEIC
                            && s.resolution.width >= 1
                            && s.resolution.height >= 1
                    })
            });
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        let c = &self.config;
        let vs = c.video.is_some() || c.snapshots.is_some();
        let none = Err(Status::UNSUPPORTED_ATTRIBUTE);
        match attribute {
            attr::MAX_CONCURRENT_ENCODERS if vs => Ok(u(c.max_concurrent_encoders)),
            attr::MAX_ENCODED_PIXEL_RATE if vs => Ok(u(c.max_encoded_pixel_rate)),
            attr::VIDEO_SENSOR_PARAMS => c.video.as_ref().map_or(none, |v| {
                let mut s = v.sensor;
                if !c.hdr {
                    s.max_hdr_fps = None;
                }
                Ok(s.to_value())
            }),
            attr::NIGHT_VISION_USES_INFRARED => c
                .night_vision
                .map_or(none, |n| Ok(Value::Bool(n.uses_infrared))),
            attr::MIN_VIEWPORT_RESOLUTION => c
                .video
                .as_ref()
                .map_or(none, |v| Ok(v.min_viewport.to_value())),
            attr::RATE_DISTORTION_TRADE_OFF_POINTS => c.video.as_ref().map_or(none, |v| {
                Ok(arr(v.rate_distortion.iter().map(|p| {
                    st(vec![
                        ctx(0, u(p.codec)),
                        ctx(1, p.resolution.to_value()),
                        ctx(2, u(p.min_bit_rate)),
                    ])
                })))
            }),
            attr::MAX_CONTENT_BUFFER_SIZE => Ok(u(c.max_content_buffer_size)),
            attr::MICROPHONE_CAPABILITIES => c
                .microphone
                .as_ref()
                .map_or(none, |m| Ok(m.capabilities.to_value())),
            attr::SPEAKER_CAPABILITIES => c
                .speaker
                .as_ref()
                .map_or(none, |s| Ok(s.capabilities.to_value())),
            attr::TWO_WAY_TALK_SUPPORT => {
                c.speaker.as_ref().map_or(none, |s| Ok(u(s.two_way_talk)))
            }
            attr::SNAPSHOT_CAPABILITIES => c
                .snapshots
                .as_ref()
                .map_or(none, |l| Ok(arr(l.iter().map(caps_value)))),
            attr::MAX_NETWORK_BANDWIDTH => Ok(u(c.max_network_bandwidth)),
            attr::CURRENT_FRAME_RATE if c.video.is_some() => Ok(u(self.current_frame_rate)),
            attr::SUPPORTED_STREAM_USAGES => Ok(arr(c.supported_usages.iter().map(|x| u(*x)))),
            attr::ALLOCATED_VIDEO_STREAMS if c.video.is_some() => {
                Ok(arr(self.video.iter().map(VideoStream::to_value)))
            }
            attr::ALLOCATED_AUDIO_STREAMS if c.microphone.is_some() => {
                Ok(arr(self.audio.iter().map(AudioStream::to_value)))
            }
            attr::ALLOCATED_SNAPSHOT_STREAMS if c.snapshots.is_some() => {
                Ok(arr(self.snapshot.iter().map(SnapshotStream::to_value)))
            }
            attr::STREAM_USAGE_PRIORITIES => Ok(arr(self.priorities.iter().map(|x| u(*x)))),
            attr::SPEAKER_MAX_LEVEL => c.speaker.as_ref().map_or(none, |s| Ok(u(s.max_level))),
            attr::SPEAKER_MIN_LEVEL => c.speaker.as_ref().map_or(none, |s| Ok(u(s.min_level))),
            attr::MICROPHONE_MAX_LEVEL => {
                c.microphone.as_ref().map_or(none, |m| Ok(u(m.max_level)))
            }
            attr::MICROPHONE_MIN_LEVEL => {
                c.microphone.as_ref().map_or(none, |m| Ok(u(m.min_level)))
            }
            a => self
                .settings
                .get(&a)
                .cloned()
                .ok_or(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn write(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        let writable = DEF.attribute(attribute).is_some_and(|a| a.write.is_some());
        if !writable {
            return Err(if self.settings.contains_key(&attribute) {
                Status::UNSUPPORTED_WRITE
            } else {
                Status::UNSUPPORTED_ATTRIBUTE
            });
        }
        // The device hands the new value to the camera.
        self.set_setting(attribute, value, out)
    }

    fn invoke(&mut self, command: u32, fields: &Value, _call: &Call, out: &mut Out) -> Invoked {
        match command {
            cmd::AUDIO_STREAM_ALLOCATE => self.audio_allocate(fields, out),
            cmd::AUDIO_STREAM_DEALLOCATE => self.deallocate(StreamKind::Audio, fields, out),
            cmd::VIDEO_STREAM_ALLOCATE => self.video_allocate(fields, out),
            cmd::VIDEO_STREAM_MODIFY => self.video_modify(fields, out),
            cmd::VIDEO_STREAM_DEALLOCATE => self.deallocate(StreamKind::Video, fields, out),
            cmd::SNAPSHOT_STREAM_ALLOCATE => self.snapshot_allocate(fields, out),
            cmd::SNAPSHOT_STREAM_MODIFY => self.snapshot_modify(fields, out),
            cmd::SNAPSHOT_STREAM_DEALLOCATE => self.deallocate(StreamKind::Snapshot, fields, out),
            cmd::SET_STREAM_PRIORITIES => self.set_priorities(fields, out),
            cmd::CAPTURE_SNAPSHOT => self.capture_snapshot(fields, out),
            _ => status(Status::UNSUPPORTED_COMMAND),
        }
    }

    /// Only the camera has the image.
    fn defers_command(&self, command: u32) -> bool {
        command == cmd::CAPTURE_SNAPSHOT
    }

    /// The streams and their priorities are the node's to keep, once the
    /// camera has set them up.
    fn keeps(&self, command: u32) -> bool {
        command != cmd::CAPTURE_SNAPSHOT
    }

    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::CURRENT_FRAME_RATE if self.config.video.is_some() => {
                let n = super::uint(value)
                    .and_then(|n| u16::try_from(n).ok())
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                if n != self.current_frame_rate {
                    self.current_frame_rate = n;
                    out.changed.push((ID, attribute));
                }
                Ok(())
            }
            attr::ALLOCATED_VIDEO_STREAMS
            | attr::ALLOCATED_AUDIO_STREAMS
            | attr::ALLOCATED_SNAPSHOT_STREAMS => self.report_streams(attribute, value, out),
            a => self.set_setting(a, value, out),
        }
    }

    fn save(&self) -> Option<Value> {
        // ReferenceCount is not kept: the transports count again.
        let video = self.video.iter().map(|s| {
            VideoStream {
                references: 0,
                ..*s
            }
            .to_value()
        });
        let audio = self.audio.iter().map(|s| {
            AudioStream {
                references: 0,
                ..*s
            }
            .to_value()
        });
        let snapshot = self.snapshot.iter().map(|s| {
            SnapshotStream {
                references: 0,
                ..*s
            }
            .to_value()
        });
        let settings = self
            .settings
            .iter()
            .map(|(a, v)| st(vec![ctx(0, u(*a)), ctx(1, v.clone())]));
        Some(st(vec![
            ctx(0, arr(video)),
            ctx(1, arr(audio)),
            ctx(2, arr(snapshot)),
            ctx(3, arr(self.priorities.iter().map(|x| u(*x)))),
            ctx(4, arr(settings)),
            ctx(5, u(self.video_ids.next)),
            ctx(6, u(self.audio_ids.next)),
            ctx(7, u(self.snapshot_ids.next)),
        ]))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let list = |t| crate::fields::get(saved, t).and_then(items).unwrap_or(&[]);
        let mut ignore = Out::default();
        if self.config.video.is_some() {
            self.video = list(0)
                .iter()
                .filter_map(|e| VideoStream::from_value(&e.value))
                .collect();
        }
        if self.config.microphone.is_some() {
            self.audio = list(1)
                .iter()
                .filter_map(|e| AudioStream::from_value(&e.value))
                .collect();
        }
        if self.config.snapshots.is_some() {
            self.snapshot = list(2)
                .iter()
                .filter_map(|e| SnapshotStream::from_value(&e.value))
                .collect();
        }
        let p: Vec<u8> = list(3)
            .iter()
            .filter_map(|e| super::uint(&e.value).and_then(|n| u8::try_from(n).ok()))
            .filter(|x| self.config.supported_usages.contains(x))
            .collect();
        if crate::fields::get(saved, 3).is_some() {
            self.priorities = p;
        }
        for e in list(4) {
            if let (Some(a), Some(v)) = (
                crate::fields::uint(&e.value, 0).and_then(|a| u32::try_from(a).ok()),
                crate::fields::get(&e.value, 1),
            ) {
                let _ = self.set_setting(a, v, &mut ignore);
            }
        }
        for (t, ids) in [
            (5, &mut self.video_ids),
            (6, &mut self.audio_ids),
            (7, &mut self.snapshot_ids),
        ] {
            if let Some(n) = crate::fields::uint(saved, t).and_then(|n| u16::try_from(n).ok()) {
                ids.next = n.min(65534);
            }
        }
        Ok(())
    }
}

impl super::Device {
    /// With a Camera AV Stream Management cluster (App 11.2).
    pub fn with_camera_av_stream_management(self, config: Config) -> Self {
        self.with_part(CameraAvStreams::new(config))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call() -> Call {
        Call {
            now: 0,
            fabric: Some(1),
            group: false,
            writer: None,
            granted: Default::default(),
            fail_safe: None,
            completing: false,
        }
    }

    fn res(w: u64, h: u64) -> Value {
        st(vec![ctx(0, u(w)), ctx(1, u(h))])
    }

    fn snapshot(cam: &mut CameraAvStreams, min: (u64, u64), max: (u64, u64)) -> Invoked {
        let f = st(vec![
            ctx(0, u(image_codec::JPEG)),
            ctx(1, u(5u8)),
            ctx(2, res(min.0, min.1)),
            ctx(3, res(max.0, max.1)),
            ctx(4, u(80u8)),
            ctx(5, Value::Bool(false)),
            ctx(6, Value::Bool(false)),
        ]);
        cam.invoke(
            cmd::SNAPSHOT_STREAM_ALLOCATE,
            &f,
            &call(),
            &mut Out::default(),
        )
    }

    fn capture(cam: &mut CameraAvStreams, id: Option<u64>, w: u64, h: u64) -> (Invoked, Out) {
        let f = st(vec![
            ctx(0, id.map_or(Value::Null, Value::Unsigned)),
            ctx(1, res(w, h)),
        ]);
        let mut out = Out::default();
        (
            cam.invoke(cmd::CAPTURE_SNAPSHOT, &f, &call(), &mut out),
            out,
        )
    }

    fn stream_of(out: &Out) -> Option<u16> {
        match out.effects.first() {
            Some(Effect::CameraAvStream(Action::CaptureSnapshot { stream, .. })) => Some(*stream),
            _ => None,
        }
    }

    fn status_of(r: &Invoked) -> Status {
        match r {
            Invoked::Status(s) => s.status,
            _ => Status::SUCCESS,
        }
    }

    // CaptureSnapshot (App 11.2.8.13.3): NOT_FOUND without snapshot
    // streams or for one not allocated; INVALID_IN_STATE under the
    // livestream or hard privacy mode; with no stream named, the smallest
    // stream at least as large as the size asked for, else the one
    // nearest in size. The camera is to take the picture (the command
    // goes to it) and its response carries the stream's codec and the
    // resolution of the image.
    // req: APP-11.2.8.10.2-013, APP-11.2.8.10.2-014, APP-11.2.8.10.2-015, APP-11.2.8.10.2-016, APP-11.2.8.10.2-017, APP-11.2.8.10.2-018, APP-11.2.8.10.2-019, APP-11.2.8.10.2-020, APP-11.2.8.10.2-021
    #[test]
    fn capture_snapshot_picks_a_stream() {
        let mut cam = CameraAvStreams::new(Config::full());
        assert!(cam.defers_command(cmd::CAPTURE_SNAPSHOT));
        assert!(!cam.keeps(cmd::CAPTURE_SNAPSHOT));
        let (r, _) = capture(&mut cam, None, 640, 360);
        assert_eq!(status_of(&r), Status::NOT_FOUND);
        assert!(matches!(
            snapshot(&mut cam, (640, 360), (1920, 1080)),
            Invoked::Response(..)
        ));
        assert!(matches!(
            snapshot(&mut cam, (320, 180), (640, 360)),
            Invoked::Response(..)
        ));
        let (r, _) = capture(&mut cam, Some(5), 640, 360);
        assert_eq!(status_of(&r), Status::NOT_FOUND);
        let (r, out) = capture(&mut cam, None, 800, 450);
        assert_eq!(stream_of(&out), Some(0));
        let Invoked::Response(id, f) = r else {
            panic!("{r:?}")
        };
        assert_eq!(id, cmd::CAPTURE_SNAPSHOT_RESPONSE);
        assert_eq!(crate::fields::get(&f, 1), Some(&u(image_codec::JPEG)));
        assert_eq!(crate::fields::get(&f, 2), Some(&res(800, 450)));
        assert_eq!(stream_of(&capture(&mut cam, None, 320, 180).1), Some(1));
        assert_eq!(stream_of(&capture(&mut cam, None, 3840, 2160).1), Some(0));
        assert_eq!(
            stream_of(&capture(&mut cam, Some(1), 1920, 1080).1),
            Some(1)
        );
        // The fields the camera answers with.
        let v = snapshot_response(vec![1, 2], image_codec::JPEG, Resolution::new(8, 6));
        assert_eq!(crate::fields::get(&v, 0), Some(&Value::Bytes(vec![1, 2])));
        let mut out = Out::default();
        cam.write(
            attr::SOFT_LIVESTREAM_PRIVACY_MODE_ENABLED,
            &Value::Bool(true),
            0,
            &mut out,
        )
        .unwrap();
        let (r, mut out) = capture(&mut cam, None, 640, 360);
        assert_eq!(status_of(&r), Status::INVALID_IN_STATE);
        assert!(out.effects.is_empty());
        cam.write(
            attr::SOFT_LIVESTREAM_PRIVACY_MODE_ENABLED,
            &Value::Bool(false),
            0,
            &mut out,
        )
        .unwrap();
        cam.report(attr::HARD_PRIVACY_MODE_ON, &Value::Bool(true), 0, &mut out)
            .unwrap();
        let (r, _) = capture(&mut cam, Some(0), 640, 360);
        assert_eq!(status_of(&r), Status::INVALID_IN_STATE);
    }

    // The transports' view of the streams: ReferenceCount moves as they
    // take and leave a stream, and the privacy modes stop the usages they
    // cover.
    // req: APP-11.2.6.10.4-015, APP-11.2.6.10.4-024, APP-11.2.6.10.4-032
    #[test]
    fn transports_count_their_streams() {
        let mut cam = CameraAvStreams::new(Config::full());
        assert!(matches!(
            snapshot(&mut cam, (640, 360), (1920, 1080)),
            Invoked::Response(..)
        ));
        let mut out = Out::default();
        assert_eq!(
            cam.reference(StreamKind::Video, 0, true, &mut out),
            Err(Status::NOT_FOUND)
        );
        cam.reference(StreamKind::Snapshot, 0, true, &mut out)
            .unwrap();
        cam.reference(StreamKind::Snapshot, 0, true, &mut out)
            .unwrap();
        assert_eq!(cam.snapshot_streams()[0].references, 2);
        cam.reference(StreamKind::Snapshot, 0, false, &mut out)
            .unwrap();
        assert_eq!(cam.snapshot_streams()[0].references, 1);
        assert!(cam.video_streams().is_empty() && cam.audio_streams().is_empty());
        assert!(!cam.privacy_blocks(usage::LIVE_VIEW));
        cam.write(
            attr::SOFT_RECORDING_PRIVACY_MODE_ENABLED,
            &Value::Bool(true),
            0,
            &mut out,
        )
        .unwrap();
        assert!(cam.privacy_blocks(usage::RECORDING));
        assert!(cam.privacy_blocks(usage::ANALYSIS));
        assert!(!cam.privacy_blocks(usage::LIVE_VIEW));
    }
}
