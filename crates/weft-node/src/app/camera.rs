//! What the camera transport clusters (WebRTC Transport Provider and
//! Requestor, App 11.5 and 11.6; Push AV Stream Transport, App 11.7) and
//! the Chime cluster (App 11.8) exchange with the application, and how
//! they read the other camera clusters of their endpoint.
//!
//! The node keeps the clusters' data and runs their rules; it runs no
//! WebRTC peer connection and no HTTP upload itself. Those are the
//! application's: it takes [`Effect::Camera`](super::Effect::Camera)
//! actions (an SDP offer to answer, a recording to start uploading, a
//! command to send to a peer's Requestor cluster) and tells the node what
//! the camera did with [`crate::runtime::Node::camera_activity`].
//!
//! The clusters read the Camera AV Stream Management cluster (App 11.2)
//! and the Zone Management cluster (App 2.14) of their endpoint through
//! those clusters' attributes, by the IDs of the specification, and tell
//! the former of the streams a session uses with
//! [`super::Part::stream_references`].

use std::collections::BTreeMap;

use weft_tlv::Value;

use super::{Part, chime, push_av, webrtc};

/// What the application is to do for a camera transport or a chime.
#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    /// For the WebRTC Transport Provider cluster (App 11.5).
    Provider(webrtc::ProviderAction),
    /// For the WebRTC Transport Requestor cluster (App 11.6).
    Requestor(webrtc::RequestorAction),
    /// For the Push AV Stream Transport cluster (App 11.7).
    PushAv(push_av::Action),
    /// Play a chime sound (App 11.8).
    Chime(chime::Play),
}

/// What the camera behind an endpoint did, as the application reports it
/// ([`crate::runtime::Node::camera_activity`]).
#[derive(Clone, Debug, PartialEq)]
pub enum Activity {
    /// The camera went into standby (true) or came out of it (false): a
    /// SolicitOffer while in standby is answered with DeferredOffer
    /// (App 11.5.6.1.10).
    Standby(bool),
    /// The camera ended a WebRTC session of its Provider cluster itself
    /// (a media timeout, low power), having sent End to the peer: the
    /// session goes as EndSession would end it (App 11.5.6.7.3).
    ProviderSessionEnded {
        /// The WebRTCSessionID.
        session: u16,
    },
    /// The application, as a Requestor's client, opened a session with a
    /// remote Provider (the response to its SolicitOffer, `solicited`,
    /// or to its ProvideOffer): the session goes into the Requestor
    /// cluster's CurrentSessions (App 11.5.6.2, 11.5.6.4).
    RequestorSessionOpened {
        /// The session, its peer the remote Provider.
        session: webrtc::Session,
        /// Opened by SolicitOffer: the Provider's Offer is to come
        /// within 30 seconds, or the session failed.
        solicited: bool,
    },
    /// The application ended a session of the Requestor cluster itself
    /// (it sent EndSession to the Provider).
    RequestorSessionEnded {
        /// The accessing fabric of the session.
        fabric: u8,
        /// The WebRTCSessionID.
        session: u16,
    },
    /// Motion was detected: in a zone of the Zone Management cluster, or
    /// (`None`) outside every zone or with no zones, for the push
    /// transports' motion triggers (App 11.7.7.13).
    Motion {
        /// The zone, if any.
        zone: Option<u16>,
    },
    /// The chime sound being played finished (App 11.8.6.1.2).
    ChimeFinished,
}

impl Activity {
    /// The cluster the activity is for.
    pub(crate) fn cluster(&self) -> u32 {
        match self {
            Self::Standby(_) | Self::ProviderSessionEnded { .. } => webrtc::PROVIDER_ID,
            Self::RequestorSessionOpened { .. } | Self::RequestorSessionEnded { .. } => {
                webrtc::REQUESTOR_ID
            }
            Self::Motion { .. } => push_av::ID,
            Self::ChimeFinished => chime::ID,
        }
    }
}

/// Camera AV Stream Management (App 11.2): its cluster ID and the
/// attributes the transports read.
pub mod av {
    #![allow(missing_docs)]
    pub const ID: u32 = 0x0551;
    pub const MAX_NETWORK_BANDWIDTH: u32 = 0x000B;
    pub const ALLOCATED_VIDEO_STREAMS: u32 = 0x000F;
    pub const ALLOCATED_AUDIO_STREAMS: u32 = 0x0010;
    pub const STREAM_USAGE_PRIORITIES: u32 = 0x0012;
    pub const SOFT_RECORDING_PRIVACY_MODE_ENABLED: u32 = 0x0013;
    pub const SOFT_LIVESTREAM_PRIVACY_MODE_ENABLED: u32 = 0x0014;
    pub const HARD_PRIVACY_MODE_ON: u32 = 0x0015;
}

/// Zone Management (App 2.14): its cluster ID and the attributes the
/// push transports read.
pub mod zone {
    #![allow(missing_docs)]
    pub const ID: u32 = 0x0550;
    pub const MAX_ZONES: u32 = 0x0001;
    pub const ZONES: u32 = 0x0002;
    pub const SENSITIVITY: u32 = 0x0005;
    /// ZoneUseEnum Motion (App 2.14.5.2).
    pub const USE_MOTION: u64 = 0;
}

/// StreamUsageEnum (App 11.1.3.1).
pub mod usage {
    #![allow(missing_docs)]
    pub const INTERNAL: u8 = 0;
    pub const RECORDING: u8 = 1;
    pub const ANALYSIS: u8 = 2;
    pub const LIVE_VIEW: u8 = 3;
}

/// An allocated video stream, as the transports need it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct VideoStream {
    pub id: u16,
    /// KeyFrameInterval, in milliseconds.
    pub key_frame_interval: u16,
    /// MaxBitRate, in bits per second.
    pub max_bit_rate: u32,
}

/// An allocated audio stream, as the transports need it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AudioStream {
    pub id: u16,
    /// BitRate, in bits per second.
    pub bit_rate: u32,
}

/// What the transports read of the Camera AV Stream Management cluster
/// of their endpoint. Without the cluster nothing is allocated and no
/// usage has a priority, so every request for a stream fails.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AvState {
    pub hard_privacy: bool,
    pub soft_recording: bool,
    pub soft_livestream: bool,
    pub priorities: Vec<u8>,
    pub video: Vec<VideoStream>,
    pub audio: Vec<AudioStream>,
    pub max_bandwidth: Option<u32>,
}

impl AvState {
    /// Whether a privacy mode keeps streams of `usage` from being used
    /// (App 11.2.7.20 to 11.2.7.22).
    pub fn blocks(&self, usage: u8) -> bool {
        self.hard_privacy
            || (self.soft_livestream && usage == usage::LIVE_VIEW)
            || (self.soft_recording && matches!(usage, usage::RECORDING | usage::ANALYSIS))
    }

    pub fn video(&self, id: u16) -> Option<&VideoStream> {
        self.video.iter().find(|v| v.id == id)
    }

    pub fn audio(&self, id: u16) -> Option<&AudioStream> {
        self.audio.iter().find(|a| a.id == id)
    }
}

fn entries(v: &Value) -> &[weft_tlv::Element] {
    match v {
        Value::Array(m) | Value::List(m) => m,
        _ => &[],
    }
}

fn n(v: &Value, tag: u8) -> Option<u64> {
    crate::fields::uint(v, tag)
}

/// Reads the Camera AV Stream Management cluster among `peers`.
pub(crate) fn av_state(peers: &BTreeMap<u32, Box<dyn Part>>, now: u64) -> AvState {
    let Some(p) = peers.get(&av::ID) else {
        return AvState::default();
    };
    let read = |a: u32| p.read(a, now).ok();
    let flag = |a: u32| matches!(read(a), Some(Value::Bool(true)));
    let priorities = read(av::STREAM_USAGE_PRIORITIES)
        .map(|v| {
            entries(&v)
                .iter()
                .filter_map(|e| super::uint(&e.value).and_then(|u| u8::try_from(u).ok()))
                .collect()
        })
        .unwrap_or_default();
    let video = read(av::ALLOCATED_VIDEO_STREAMS)
        .map(|v| {
            entries(&v)
                .iter()
                .filter_map(|e| {
                    Some(VideoStream {
                        id: u16::try_from(n(&e.value, 0)?).ok()?,
                        key_frame_interval: n(&e.value, 9)
                            .and_then(|k| u16::try_from(k).ok())
                            .unwrap_or(0),
                        max_bit_rate: n(&e.value, 8)
                            .and_then(|b| u32::try_from(b).ok())
                            .unwrap_or(0),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let audio = read(av::ALLOCATED_AUDIO_STREAMS)
        .map(|v| {
            entries(&v)
                .iter()
                .filter_map(|e| {
                    Some(AudioStream {
                        id: u16::try_from(n(&e.value, 0)?).ok()?,
                        bit_rate: n(&e.value, 5)
                            .and_then(|b| u32::try_from(b).ok())
                            .unwrap_or(0),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    AvState {
        hard_privacy: flag(av::HARD_PRIVACY_MODE_ON),
        soft_recording: flag(av::SOFT_RECORDING_PRIVACY_MODE_ENABLED),
        soft_livestream: flag(av::SOFT_LIVESTREAM_PRIVACY_MODE_ENABLED),
        priorities,
        video,
        audio,
        max_bandwidth: read(av::MAX_NETWORK_BANDWIDTH)
            .and_then(|v| super::uint(&v))
            .and_then(|b| u32::try_from(b).ok()),
    }
}

/// What the push transports read of the Zone Management cluster.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Zones {
    pub max_zones: u8,
    /// The zones by ZoneID, and whether each is a motion zone (a zone
    /// with no two-dimensional description is taken as one).
    pub zones: Vec<(u16, bool)>,
    /// Sensitivity, when the cluster has it (without PerZoneSensitivity).
    pub sensitivity: Option<u8>,
}

/// Reads the Zone Management cluster among `peers`, if there is one.
pub(crate) fn zones(peers: &BTreeMap<u32, Box<dyn Part>>, now: u64) -> Option<Zones> {
    let p = peers.get(&zone::ID)?;
    let read = |a: u32| p.read(a, now).ok();
    let zones = read(zone::ZONES)
        .map(|v| {
            entries(&v)
                .iter()
                .filter_map(|e| {
                    let id = u16::try_from(n(&e.value, 0)?).ok()?;
                    let motion = crate::fields::get(&e.value, 3)
                        .and_then(|z| n(z, 1))
                        .is_none_or(|u| u == zone::USE_MOTION);
                    Some((id, motion))
                })
                .collect()
        })
        .unwrap_or_default();
    Some(Zones {
        max_zones: read(zone::MAX_ZONES)
            .and_then(|v| super::uint(&v))
            .and_then(|m| u8::try_from(m).ok())
            .unwrap_or(0),
        zones,
        sensitivity: read(zone::SENSITIVITY)
            .and_then(|v| super::uint(&v))
            .and_then(|s| u8::try_from(s).ok()),
    })
}

/// Streams a transport started or stopped using, for the Camera AV
/// Stream Management cluster's ReferenceCount (App 11.2.6.11.13,
/// 11.2.6.12.8): handed over when the node takes the device's changes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct References {
    pending: Vec<(Vec<u16>, Vec<u16>, bool)>,
}

impl References {
    pub fn add(&mut self, video: &[u16], audio: &[u16]) {
        self.pending.push((video.to_vec(), audio.to_vec(), true));
    }

    pub fn remove(&mut self, video: &[u16], audio: &[u16]) {
        self.pending.push((video.to_vec(), audio.to_vec(), false));
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Tells the Camera AV Stream Management cluster among `peers`.
    pub fn flush(&mut self, peers: &mut BTreeMap<u32, Box<dyn Part>>, out: &mut super::Out) {
        let pending = std::mem::take(&mut self.pending);
        if let Some(p) = peers.get_mut(&av::ID) {
            for (v, a, add) in pending {
                p.stream_references(&v, &a, add, out);
            }
        }
    }
}

/// Stand-ins for the Camera AV Stream Management and Zone Management
/// clusters, for the transports' own tests.
#[cfg(test)]
pub(crate) mod testing {
    use std::collections::BTreeMap;

    use weft_im::Status;
    use weft_im::model::cluster::{Classification, ClusterDef, InstanceConfig};
    use weft_tlv::{Element, Value};

    use super::{av, zone};
    use crate::app::{Call, Out, Part, ctx};

    static AV_DEF: ClusterDef = ClusterDef {
        id: av::ID,
        name: "Camera AV Stream Management",
        revision: 1,
        classification: Classification::Application,
        quality: 0,
        features: &[],
        attributes: &[],
        commands: &[],
        events: &[],
    };

    static ZONE_DEF: ClusterDef = ClusterDef {
        id: zone::ID,
        name: "Zone Management",
        revision: 1,
        classification: Classification::Application,
        quality: 0,
        features: &[],
        attributes: &[],
        commands: &[],
        events: &[],
    };

    /// The camera's streams and modes; the stream references it was told
    /// of.
    #[derive(Clone, Default)]
    pub struct Av {
        pub priorities: Vec<u8>,
        /// (ID, KeyFrameInterval, MaxBitRate)
        pub video: Vec<(u16, u16, u32)>,
        /// (ID, BitRate)
        pub audio: Vec<(u16, u32)>,
        pub hard: bool,
        pub soft_recording: bool,
        pub soft_livestream: bool,
        pub bandwidth: Option<u32>,
        pub references: Vec<(Vec<u16>, Vec<u16>, bool)>,
    }

    fn n(v: u64) -> Value {
        Value::Unsigned(v)
    }

    impl Part for Av {
        fn def(&self) -> &'static ClusterDef {
            &AV_DEF
        }

        fn instance_config(&self) -> InstanceConfig {
            InstanceConfig::default()
        }

        fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
            match attribute {
                av::STREAM_USAGE_PRIORITIES => Ok(Value::Array(
                    self.priorities
                        .iter()
                        .map(|p| Element::anonymous(n((*p).into())))
                        .collect(),
                )),
                av::ALLOCATED_VIDEO_STREAMS => Ok(Value::Array(
                    self.video
                        .iter()
                        .map(|(id, k, r)| {
                            Element::anonymous(Value::Structure(vec![
                                ctx(0, n((*id).into())),
                                ctx(8, n((*r).into())),
                                ctx(9, n((*k).into())),
                            ]))
                        })
                        .collect(),
                )),
                av::ALLOCATED_AUDIO_STREAMS => Ok(Value::Array(
                    self.audio
                        .iter()
                        .map(|(id, r)| {
                            Element::anonymous(Value::Structure(vec![
                                ctx(0, n((*id).into())),
                                ctx(5, n((*r).into())),
                            ]))
                        })
                        .collect(),
                )),
                av::HARD_PRIVACY_MODE_ON => Ok(Value::Bool(self.hard)),
                av::SOFT_RECORDING_PRIVACY_MODE_ENABLED => Ok(Value::Bool(self.soft_recording)),
                av::SOFT_LIVESTREAM_PRIVACY_MODE_ENABLED => Ok(Value::Bool(self.soft_livestream)),
                av::MAX_NETWORK_BANDWIDTH => self
                    .bandwidth
                    .map(|b| n(b.into()))
                    .ok_or(Status::UNSUPPORTED_ATTRIBUTE),
                _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
            }
        }

        fn report(&mut self, _: u32, _: &Value, _: u64, _: &mut Out) -> Result<(), Status> {
            Err(Status::UNSUPPORTED_ATTRIBUTE)
        }

        fn stream_references(&mut self, video: &[u16], audio: &[u16], add: bool, _: &mut Out) {
            self.references.push((video.to_vec(), audio.to_vec(), add));
        }
    }

    /// Zones: (ZoneID, whether a motion zone), MaxZones, Sensitivity.
    #[derive(Clone, Default)]
    pub struct Zones {
        pub zones: Vec<(u16, bool)>,
        pub max_zones: u8,
        pub sensitivity: Option<u8>,
    }

    impl Part for Zones {
        fn def(&self) -> &'static ClusterDef {
            &ZONE_DEF
        }

        fn instance_config(&self) -> InstanceConfig {
            InstanceConfig::default()
        }

        fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
            match attribute {
                zone::MAX_ZONES => Ok(n(self.max_zones.into())),
                zone::SENSITIVITY => self
                    .sensitivity
                    .map(|s| n(s.into()))
                    .ok_or(Status::UNSUPPORTED_ATTRIBUTE),
                zone::ZONES => Ok(Value::Array(
                    self.zones
                        .iter()
                        .map(|(id, motion)| {
                            let use_ = if *motion { zone::USE_MOTION } else { 1 };
                            Element::anonymous(Value::Structure(vec![
                                ctx(0, n((*id).into())),
                                ctx(3, Value::Structure(vec![ctx(1, n(use_))])),
                            ]))
                        })
                        .collect(),
                )),
                _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
            }
        }

        fn report(&mut self, _: u32, _: &Value, _: u64, _: &mut Out) -> Result<(), Status> {
            Err(Status::UNSUPPORTED_ATTRIBUTE)
        }
    }

    pub type Peers = BTreeMap<u32, Box<dyn Part>>;

    /// The endpoint's other clusters: the camera, and zones if given.
    pub fn peers(a: Av, z: Option<Zones>) -> Peers {
        let mut p: Peers = BTreeMap::new();
        p.insert(av::ID, Box::new(a));
        if let Some(z) = z {
            p.insert(zone::ID, Box::new(z));
        }
        p
    }

    /// The camera among `p`.
    pub fn camera(p: &Peers) -> &Av {
        p[&av::ID].as_any().downcast_ref::<Av>().unwrap()
    }

    /// A call from node `writer` on `fabric` at `now`.
    pub fn call(fabric: u8, writer: u64, now: u64) -> Call {
        Call {
            now,
            fabric: Some(fabric),
            group: false,
            writer: Some(writer),
            granted: Default::default(),
            fail_safe: None,
            completing: false,
        }
    }
}
