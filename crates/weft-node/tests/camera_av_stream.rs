//! Camera AV Stream Management (App 11.2) on an application endpoint,
//! end to end: the camera's capabilities, stream allocation against them
//! and the resources in use, the camera's settings, snapshots, and a
//! camera that follows its own reports.

mod support;

use support::NODE;
use support::wire::*;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::camera_av_stream::{
    self as av, Action, AvMetadata, Config, Resolution, StreamIds, Viewport, attr, cmd, usage,
};
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;
const ACCEPTED: u32 = 0xFFF9;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn endpoint(w: &mut World, d: Device) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(b"cam", e, now).unwrap()
}

fn setup(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let n = endpoint(&mut w, d);
    w.node.take_effects();
    T { w, a, c, n }
}

fn camera() -> Device {
    Device::new().with_camera_av_stream_management(Config::full())
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

fn bo(b: bool) -> Value {
    Value::Bool(b)
}

fn st(f: Vec<(u8, Value)>) -> Value {
    Value::Structure(
        f.into_iter()
            .map(|(t, v)| Element::new(Tag::Context(t), v))
            .collect(),
    )
}

fn list(v: Vec<Value>) -> Value {
    Value::Array(v.into_iter().map(Element::anonymous).collect())
}

fn res(w: u64, h: u64) -> Value {
    st(vec![(0, u(w)), (1, u(h))])
}

fn get(v: &Value, t: u8) -> Value {
    support::field(v, t).cloned().unwrap_or(Value::Null)
}

fn items(v: &Value) -> Vec<Value> {
    match v {
        Value::Array(l) => l.iter().map(|e| e.value.clone()).collect(),
        _ => panic!("not a list: {v:?}"),
    }
}

/// VideoStreamAllocate's fields: LiveView H.264, 15 to 30 fps, 640x360 to
/// 1920x1080, 1 to `max_br` bit/s, a key frame each 4 s, no watermark,
/// OSD on.
fn video(stream_usage: u8, codec: u8, max_fps: u64, max: (u64, u64), max_br: u64) -> Value {
    st(vec![
        (0, u(stream_usage.into())),
        (1, u(codec.into())),
        (2, u(15)),
        (3, u(max_fps)),
        (4, res(640, 360)),
        (5, res(max.0, max.1)),
        (6, u(1_000_000)),
        (7, u(max_br)),
        (8, u(4000)),
        (9, bo(false)),
        (10, bo(true)),
    ])
}

fn live() -> Value {
    video(
        usage::LIVE_VIEW,
        av::video_codec::H264,
        30,
        (1920, 1080),
        4_000_000,
    )
}

fn audio(stream_usage: u8, channels: u64, rate: u64, bit_rate: u64, depth: u64) -> Value {
    st(vec![
        (0, u(stream_usage.into())),
        (1, u(av::audio_codec::OPUS.into())),
        (2, u(channels)),
        (3, u(rate)),
        (4, u(bit_rate)),
        (5, u(depth)),
    ])
}

fn snapshot(codec: u8, fps: u64, min: (u64, u64), max: (u64, u64), quality: u64) -> Value {
    st(vec![
        (0, u(codec.into())),
        (1, u(fps)),
        (2, res(min.0, min.1)),
        (3, res(max.0, max.1)),
        (4, u(quality)),
        (5, bo(false)),
        (6, bo(false)),
    ])
}

impl T {
    fn rd(&mut self, at: u32) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, av::ID, at).expect("readable")
    }

    fn wr(&mut self, at: u32, v: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .write(a, c, AttributePath::new(n, av::ID, at), v)
            .unwrap()[0]
    }

    /// The response's fields, or the status.
    fn inv(&mut self, command: u32, fields: Value) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        let response = match command {
            cmd::VIDEO_STREAM_ALLOCATE => Some(cmd::VIDEO_STREAM_ALLOCATE_RESPONSE),
            cmd::AUDIO_STREAM_ALLOCATE => Some(cmd::AUDIO_STREAM_ALLOCATE_RESPONSE),
            cmd::SNAPSHOT_STREAM_ALLOCATE => Some(cmd::SNAPSHOT_STREAM_ALLOCATE_RESPONSE),
            _ => None,
        };
        let r = self
            .w
            .invoke_at(a, c, n, av::ID, command, fields, response)
            .expect("response");
        match support::response(&r) {
            Ok((_, f)) => Ok(f),
            Err(s) if s.status == Status::SUCCESS => Ok(Value::Null),
            Err(s) => Err(s.status),
        }
    }

    /// The ID an allocation gave.
    fn alloc(&mut self, command: u32, fields: Value) -> Result<u64, Status> {
        self.inv(command, fields).map(|f| match get(&f, 0) {
            Value::Unsigned(id) => id,
            x => panic!("no ID: {x:?}"),
        })
    }

    fn st(&mut self, command: u32, fields: Value) -> Status {
        self.inv(command, fields).err().unwrap_or(Status::SUCCESS)
    }

    fn report(&mut self, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"cam", av::ID, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    fn actions(&mut self) -> Vec<Action> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::CameraAvStream(a) => Some(a),
                _ => None,
            })
            .collect()
    }

    fn written(&mut self) -> Vec<(u32, Value)> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::Written {
                    cluster: av::ID,
                    attribute,
                    value,
                } => Some((attribute, value)),
                _ => None,
            })
            .collect()
    }
}

// The camera's features and fixed attributes as configured: every
// feature of a full camera, its sensor, encoders, rate distortion trade
// off points, snapshot and audio capabilities; the stream usages it
// supports, which are also the priorities until a client sets them; and
// the Viewport over the whole sensor. ImageRotationDiscreteAngles is
// provisional and not served.
// req: APP-11.2.2-001, APP-11.2.5-001, APP-11.2.6.1.4-002, APP-11.2.6.1.4-003, APP-11.2.6.1.4-004, APP-11.2.6.1.4-005, APP-11.2.6.1.4-006, APP-11.2.6.1.4-007, APP-11.2.6.1.4-008, APP-11.2.6.1.4-009, APP-11.2.6.1.4-010, APP-11.2.6.1.4-011, APP-11.2.6.1.4-012, APP-11.2.6.1.4-013, APP-11.2.6.1.4-014, APP-11.2.6.1.4-015, APP-11.2.6.10.1-001, APP-11.2.6.10.2-001, APP-11.2.6.10.3-001, APP-11.2.6.10.4-001, APP-11.2.7.1-001, APP-11.2.7.2-001, APP-11.2.7.2-002, APP-11.2.7.3-001, APP-11.2.7.4-001, APP-11.2.7.5-001, APP-11.2.7.6-001, APP-11.2.7.7-001, APP-11.2.7.8-001, APP-11.2.7.9-001, APP-11.2.7.10-001, APP-11.2.7.11-001, APP-11.2.7.12-001, APP-11.2.7.15-001, APP-11.2.7.15-003, APP-11.2.7.19-001, APP-11.2.7.19-002, APP-11.2.7.25-001, APP-11.2.7.25-003
#[test]
fn capabilities_and_defaults() {
    let mut t = setup(camera());
    assert_eq!(t.rd(CLUSTER_REVISION), u(2));
    assert_eq!(t.rd(FEATURE_MAP), u(0x7FF));
    let Value::Array(attrs) = t.rd(ATTRIBUTE_LIST) else {
        panic!()
    };
    let ids: Vec<u64> = attrs
        .iter()
        .filter_map(|e| match e.value {
            Value::Unsigned(n) => Some(n),
            _ => None,
        })
        .collect();
    for a in 0..=0x28 {
        assert!(ids.contains(&a), "attribute {a:#x} missing");
    }
    assert!(!ids.contains(&0x29));
    assert_eq!(t.rd(attr::MAX_CONCURRENT_ENCODERS), u(3));
    assert_eq!(t.rd(attr::MAX_ENCODED_PIXEL_RATE), u(1920 * 1080 * 90));
    assert_eq!(
        t.rd(attr::VIDEO_SENSOR_PARAMS),
        st(vec![(0, u(1920)), (1, u(1080)), (2, u(60)), (3, u(30))])
    );
    assert_eq!(t.rd(attr::NIGHT_VISION_USES_INFRARED), bo(true));
    assert_eq!(t.rd(attr::MIN_VIEWPORT_RESOLUTION), res(320, 180));
    let points = items(&t.rd(attr::RATE_DISTORTION_TRADE_OFF_POINTS));
    assert_eq!(points.len(), 3);
    assert_eq!(
        points[2],
        st(vec![(0, u(1)), (1, res(1920, 1080)), (2, u(1_000_000))])
    );
    assert_eq!(t.rd(attr::MAX_CONTENT_BUFFER_SIZE), u(4 * 1024 * 1024));
    let caps = st(vec![
        (0, u(2)),
        (1, list(vec![u(0), u(1)])),
        (2, list(vec![u(48_000), u(16_000)])),
        (3, list(vec![u(16), u(24)])),
    ]);
    assert_eq!(t.rd(attr::MICROPHONE_CAPABILITIES), caps);
    assert_eq!(t.rd(attr::SPEAKER_CAPABILITIES), caps);
    assert_eq!(t.rd(attr::TWO_WAY_TALK_SUPPORT), u(2));
    let snaps = items(&t.rd(attr::SNAPSHOT_CAPABILITIES));
    assert_eq!(
        snaps[0],
        st(vec![
            (0, res(1920, 1080)),
            (1, u(10)),
            (2, u(0)),
            (3, bo(true)),
            (4, bo(true)),
        ])
    );
    // RequiresHardwareEncoder only with RequiresEncodedPixels.
    assert_eq!(
        snaps[1],
        st(vec![
            (0, res(640, 360)),
            (1, u(5)),
            (2, u(0)),
            (3, bo(false))
        ])
    );
    assert_eq!(t.rd(attr::MAX_NETWORK_BANDWIDTH), u(20_000_000));
    let supported = list(vec![u(3), u(1), u(2)]);
    assert_eq!(t.rd(attr::SUPPORTED_STREAM_USAGES), supported);
    assert_eq!(t.rd(attr::STREAM_USAGE_PRIORITIES), supported);
    assert_eq!(
        t.rd(attr::VIEWPORT),
        Viewport::new(0, 0, 1920, 1080).to_value()
    );
    for a in [
        attr::ALLOCATED_VIDEO_STREAMS,
        attr::ALLOCATED_AUDIO_STREAMS,
        attr::ALLOCATED_SNAPSHOT_STREAMS,
    ] {
        assert_eq!(t.rd(a), list(vec![]));
    }
    let Value::Array(accepted) = t.rd(ACCEPTED) else {
        panic!()
    };
    assert_eq!(accepted.len(), 10);
}

// A camera's features hang together (App 11.2.5): one of Audio, Video
// and Snapshot; Speaker only with Audio; Image Control, Watermark, OSD,
// HDR and Night Vision only with Video or Snapshot, and Image Control
// with at least one of its attributes; HDR exactly when the sensor gives
// its HDR frame rate. The mandatory codec values (H.264, Opus, JPEG) are
// among those the camera takes.
// req: APP-11.2.5.5-001, APP-11.2.5.6-001, APP-11.2.5-001, CORE-7.19.2.19-005
#[test]
fn features_depend_on_each_other() {
    let build = |c: Config| {
        let w = World::new(CommissioningFlow::Standard);
        w.node
            .device(Device::new().with_camera_av_stream_management(c))
            .is_ok()
    };
    assert!(build(Config::full()));
    let mut c = Config::full();
    c.microphone = None;
    assert!(!build(c.clone()), "speaker without audio");
    c.speaker = None;
    assert!(build(c));
    let mut c = Config::full();
    c.video = None;
    c.snapshots = None;
    c.hdr = false;
    c.night_vision = None;
    c.watermark = false;
    c.osd = false;
    assert!(!build(c.clone()), "image control without video");
    c.image_control = None;
    c.local_storage = false;
    assert!(build(c.clone()), "an audio-only camera");
    c.microphone = None;
    c.speaker = None;
    assert!(!build(c), "no streams at all");
    let mut c = Config::full();
    c.image_control = Some(av::ImageControl {
        rotation: false,
        flip_horizontal: false,
        flip_vertical: false,
    });
    assert!(!build(c));
    // The mandatory codecs: H.264 video, Opus audio, JPEG snapshots.
    let mut c = Config::full();
    if let Some(v) = &mut c.video {
        v.rate_distortion
            .retain(|p| p.codec != av::video_codec::H264);
    }
    assert!(!build(c), "video without H.264");
    let mut c = Config::full();
    if let Some(m) = &mut c.microphone {
        m.capabilities.codecs = vec![av::audio_codec::AAC_LC];
    }
    assert!(!build(c), "a microphone without Opus");
    let mut c = Config::full();
    if let Some(s) = &mut c.speaker {
        s.capabilities.codecs = vec![av::audio_codec::AAC_LC];
    }
    assert!(!build(c), "a speaker without Opus");
    let mut c = Config::full();
    if let Some(l) = &mut c.snapshots {
        for s in l.iter_mut() {
            s.codec = av::image_codec::HEIC;
        }
    }
    assert!(!build(c), "snapshots without JPEG");
    let mut c = Config::full();
    c.hdr = false;
    assert!(!build(c.clone()), "HDR frame rate without HDR");
    if let Some(v) = &mut c.video {
        v.sensor.max_hdr_fps = None;
    }
    assert!(build(c));
}

// VideoStreamAllocate: the request is checked against the priorities,
// the encoders' codecs and trade-off points, the sensor and the network;
// an identical stream is reused (preferring one of the same usage);
// otherwise a new ID is given, the stream listed with every parameter,
// and handed to the camera; past the encoders, pixel rate or bandwidth,
// RESOURCE_EXHAUSTED.
// req: APP-11.2.1.2.1-001, APP-11.2.1.2.1-002, APP-11.2.1.2.1-003, APP-11.2.7.16-001, APP-11.2.8.1.7-007, APP-11.2.8.1.7-008, APP-11.2.8.1.7-009, APP-11.2.8.1.7-010, APP-11.2.8.1.7-011, APP-11.2.8.1.7-012, APP-11.2.8.1.7-013, APP-11.2.8.1.7-014, APP-11.2.8.1.7-015, APP-11.2.8.1.7-016, APP-11.2.8.1.7-017, APP-11.2.8.1.7-018, APP-11.2.8.1.7-019, APP-11.2.8.1.7-020, APP-11.2.8.1.7-021, APP-11.2.6.10.4-002, APP-11.2.6.10.4-003, APP-11.2.6.10.4-004, APP-11.2.6.10.4-005, APP-11.2.6.10.4-006, APP-11.2.6.10.4-007, APP-11.2.6.10.4-008, APP-11.2.6.10.4-009, APP-11.2.6.10.4-010, APP-11.2.6.10.4-011, APP-11.2.6.10.4-015
#[test]
fn video_streams_are_allocated_and_reused() {
    let mut t = setup(camera());
    assert_eq!(t.alloc(cmd::VIDEO_STREAM_ALLOCATE, live()), Ok(0));
    let s = st(vec![
        (0, u(0)),
        (1, u(3)),
        (2, u(0)),
        (3, u(15)),
        (4, u(30)),
        (5, res(640, 360)),
        (6, res(1920, 1080)),
        (7, u(1_000_000)),
        (8, u(4_000_000)),
        (9, u(4000)),
        (10, bo(false)),
        (11, bo(true)),
        (12, u(0)),
    ]);
    assert_eq!(t.rd(attr::ALLOCATED_VIDEO_STREAMS), list(vec![s.clone()]));
    let a = t.actions();
    assert_eq!(a.len(), 1);
    assert!(matches!(&a[0], Action::AllocateVideo(v) if v.id == 0 && v.max_bit_rate == 4_000_000));
    // The same parameters: the same stream, nothing for the camera.
    assert_eq!(t.alloc(cmd::VIDEO_STREAM_ALLOCATE, live()), Ok(0));
    let rec = || video(usage::RECORDING, 0, 30, (1920, 1080), 4_000_000);
    assert_eq!(t.alloc(cmd::VIDEO_STREAM_ALLOCATE, rec()), Ok(0));
    assert!(t.actions().is_empty());
    // A different one: a new ID.
    let small = || video(usage::RECORDING, 0, 30, (1280, 720), 3_000_000);
    assert_eq!(t.alloc(cmd::VIDEO_STREAM_ALLOCATE, small()), Ok(1));
    // Two alike: the one of the same usage is chosen.
    let live_small = video(usage::LIVE_VIEW, 0, 30, (1280, 720), 3_000_000);
    let shown = items(&t.rd(attr::ALLOCATED_VIDEO_STREAMS));
    let mut twin = shown[1].clone();
    if let Value::Structure(f) = &mut twin {
        f[0].value = u(7);
        f[1].value = u(3);
    }
    assert!(t.report(
        attr::ALLOCATED_VIDEO_STREAMS,
        list(vec![s, twin, shown[1].clone()]),
    ));
    assert_eq!(t.alloc(cmd::VIDEO_STREAM_ALLOCATE, live_small), Ok(7));
    assert_eq!(t.alloc(cmd::VIDEO_STREAM_ALLOCATE, small()), Ok(1));
    // Checks: an unsupported codec, frame rate, size or bitrate.
    let dce = Err(Status::DYNAMIC_CONSTRAINT_ERROR);
    let vvc = video(usage::LIVE_VIEW, 2, 30, (1920, 1080), 4_000_000);
    assert_eq!(t.alloc(cmd::VIDEO_STREAM_ALLOCATE, vvc), dce);
    let fast = video(usage::LIVE_VIEW, 0, 61, (1920, 1080), 4_000_000);
    assert_eq!(t.alloc(cmd::VIDEO_STREAM_ALLOCATE, fast), dce);
    let big = video(usage::LIVE_VIEW, 0, 30, (2560, 1440), 4_000_000);
    assert_eq!(t.alloc(cmd::VIDEO_STREAM_ALLOCATE, big), dce);
    // Below the least bitrate of H.264 at 640x360.
    let thin = st(vec![
        (0, u(3)),
        (1, u(0)),
        (2, u(15)),
        (3, u(30)),
        (4, res(640, 360)),
        (5, res(1920, 1080)),
        (6, u(100_000)),
        (7, u(400_000)),
        (8, u(0)),
        (9, bo(false)),
        (10, bo(false)),
    ]);
    assert_eq!(t.alloc(cmd::VIDEO_STREAM_ALLOCATE, thin), dce);
    let wide = video(usage::LIVE_VIEW, 0, 30, (1920, 1080), 30_000_000);
    assert_eq!(t.alloc(cmd::VIDEO_STREAM_ALLOCATE, wide), dce);
    // The minimum above the maximum breaks the field's constraint.
    let upside = video(usage::LIVE_VIEW, 0, 10, (1920, 1080), 4_000_000);
    assert_eq!(
        t.alloc(cmd::VIDEO_STREAM_ALLOCATE, upside),
        Err(Status::CONSTRAINT_ERROR)
    );
    // Internal streams are the camera's: not a usage to ask for.
    let internal = video(usage::INTERNAL, 0, 30, (1920, 1080), 4_000_000);
    assert_eq!(
        t.alloc(cmd::VIDEO_STREAM_ALLOCATE, internal),
        Err(Status::CONSTRAINT_ERROR)
    );
    // HDR lowers the frame rate the sensor gives.
    assert_eq!(t.wr(attr::HDR_MODE_ENABLED, bo(true)), Status::SUCCESS);
    let hdr = video(usage::LIVE_VIEW, 1, 31, (1280, 720), 2_000_000);
    assert_eq!(t.alloc(cmd::VIDEO_STREAM_ALLOCATE, hdr), dce);
    // Resources: three encoders, two of them taken by streams 0 and 1
    // (stream 7 the camera's own report made a third).
    let hevc = video(usage::LIVE_VIEW, 1, 30, (640, 360), 2_000_000);
    assert_eq!(
        t.alloc(cmd::VIDEO_STREAM_ALLOCATE, hevc),
        Err(Status::RESOURCE_EXHAUSTED)
    );
}

// Resources run out by encoded pixel rate and network bandwidth too.
// req: APP-11.2.8.1.7-019
#[test]
fn video_resources_run_out() {
    let mut c = Config::full();
    c.max_concurrent_encoders = 10;
    c.max_encoded_pixel_rate = 1920 * 1080 * 30 + 1280 * 720 * 30;
    let mut t = setup(Device::new().with_camera_av_stream_management(c));
    assert_eq!(t.alloc(cmd::VIDEO_STREAM_ALLOCATE, live()), Ok(0));
    let hd = video(usage::RECORDING, 0, 30, (1280, 720), 3_000_000);
    assert_eq!(t.alloc(cmd::VIDEO_STREAM_ALLOCATE, hd), Ok(1));
    let more = video(usage::RECORDING, 0, 30, (640, 360), 1_000_000);
    assert_eq!(
        t.alloc(cmd::VIDEO_STREAM_ALLOCATE, more),
        Err(Status::RESOURCE_EXHAUSTED)
    );
    let mut c = Config::full();
    c.max_concurrent_encoders = 10;
    c.max_network_bandwidth = 6_000_000;
    let mut t = setup(Device::new().with_camera_av_stream_management(c));
    assert_eq!(t.alloc(cmd::VIDEO_STREAM_ALLOCATE, live()), Ok(0));
    let hd = video(usage::RECORDING, 0, 30, (1280, 720), 3_000_000);
    assert_eq!(
        t.alloc(cmd::VIDEO_STREAM_ALLOCATE, hd),
        Err(Status::RESOURCE_EXHAUSTED)
    );
}

// VideoStreamModify changes only the fields given; VideoStreamDeallocate
// frees a stream no transport uses. Internal streams, which the camera
// reports, are neither modified nor freed; a stream in use is not freed.
// req: APP-11.1.3.1.1-001, APP-11.2.8.1.7-022, APP-11.2.8.1.7-023, APP-11.2.8.1.7-024, APP-11.2.8.1.7-025, APP-11.2.8.1.7-026, APP-11.2.8.1.7-027, APP-11.2.8.1.7-028, APP-11.2.8.1.7-029, APP-11.2.8.1.7-030, APP-11.2.8.1.7-031, APP-11.2.6.10.4-015
#[test]
fn video_streams_are_modified_and_freed() {
    let mut t = setup(camera());
    assert_eq!(t.alloc(cmd::VIDEO_STREAM_ALLOCATE, live()), Ok(0));
    t.actions();
    let modify = |w: Option<bool>, o: Option<bool>| {
        let mut f = vec![(0, u(0))];
        if let Some(w) = w {
            f.push((1, bo(w)));
        }
        if let Some(o) = o {
            f.push((2, bo(o)));
        }
        st(f)
    };
    assert_eq!(
        t.st(cmd::VIDEO_STREAM_MODIFY, modify(Some(true), None)),
        Status::SUCCESS
    );
    let s = &items(&t.rd(attr::ALLOCATED_VIDEO_STREAMS))[0];
    assert_eq!((get(s, 10), get(s, 11)), (bo(true), bo(true)));
    assert_eq!(
        t.actions(),
        vec![Action::ModifyVideo {
            id: 0,
            watermark: Some(true),
            osd: None
        }]
    );
    assert_eq!(
        t.st(cmd::VIDEO_STREAM_MODIFY, modify(None, Some(false))),
        Status::SUCCESS
    );
    let s = &items(&t.rd(attr::ALLOCATED_VIDEO_STREAMS))[0];
    assert_eq!((get(s, 10), get(s, 11)), (bo(true), bo(false)));
    assert_eq!(
        t.st(cmd::VIDEO_STREAM_MODIFY, st(vec![(0, u(9)), (1, bo(true))])),
        Status::NOT_FOUND
    );
    // The camera's own Internal stream 5, and stream 0 now used by a
    // transport.
    let mut l = items(&t.rd(attr::ALLOCATED_VIDEO_STREAMS));
    let mut internal = l[0].clone();
    if let Value::Structure(f) = &mut internal {
        f[0].value = u(5);
        f[1].value = u(0);
    }
    if let Value::Structure(f) = &mut l[0] {
        f.last_mut().unwrap().value = u(1);
    }
    l.push(internal);
    assert!(t.report(attr::ALLOCATED_VIDEO_STREAMS, list(l)));
    assert_eq!(
        t.st(cmd::VIDEO_STREAM_MODIFY, st(vec![(0, u(5)), (1, bo(true))])),
        Status::DYNAMIC_CONSTRAINT_ERROR
    );
    let id = |n| st(vec![(0, u(n))]);
    assert_eq!(
        t.st(cmd::VIDEO_STREAM_DEALLOCATE, id(5)),
        Status::DYNAMIC_CONSTRAINT_ERROR
    );
    assert_eq!(
        t.st(cmd::VIDEO_STREAM_DEALLOCATE, id(0)),
        Status::INVALID_IN_STATE
    );
    assert_eq!(t.st(cmd::VIDEO_STREAM_DEALLOCATE, id(3)), Status::NOT_FOUND);
    // The transport let go.
    let mut l = items(&t.rd(attr::ALLOCATED_VIDEO_STREAMS));
    if let Value::Structure(f) = &mut l[0] {
        f.last_mut().unwrap().value = u(0);
    }
    assert!(t.report(attr::ALLOCATED_VIDEO_STREAMS, list(l)));
    t.actions();
    assert_eq!(t.st(cmd::VIDEO_STREAM_DEALLOCATE, id(0)), Status::SUCCESS);
    assert_eq!(t.actions(), vec![Action::DeallocateVideo(0)]);
    let l = items(&t.rd(attr::ALLOCATED_VIDEO_STREAMS));
    assert_eq!(l.len(), 1);
    assert_eq!(get(&l[0], 0), u(5));
}

// AudioStreamAllocate against the microphone's capabilities and the
// network, reusing a stream alike; AudioStreamDeallocate.
// req: APP-11.2.7.17-001, APP-11.2.8.1-001, APP-11.2.8.1.1-001, APP-11.2.8.1.2-001, APP-11.2.8.1.3-001, APP-11.2.8.1.4-001, APP-11.2.8.1.5-001, APP-11.2.8.1.6-001, APP-11.2.8.1.7-001, APP-11.2.8.1.7-002, APP-11.2.8.1.7-003, APP-11.2.8.1.7-004, APP-11.2.8.1.7-005, APP-11.2.8.1.7-006, APP-11.2.6.10.4-017, APP-11.2.6.10.4-018, APP-11.2.6.10.4-019, APP-11.2.6.10.4-020, APP-11.2.6.10.4-021, APP-11.2.6.10.4-022, APP-11.2.6.10.4-023, APP-11.2.6.10.4-024, APP-11.2.1.2.1-002
#[test]
fn audio_streams() {
    let mut t = setup(camera());
    let voice = || audio(usage::LIVE_VIEW, 1, 48_000, 64_000, 16);
    assert_eq!(t.alloc(cmd::AUDIO_STREAM_ALLOCATE, voice()), Ok(0));
    assert_eq!(
        t.rd(attr::ALLOCATED_AUDIO_STREAMS),
        list(vec![st(vec![
            (0, u(0)),
            (1, u(3)),
            (2, u(0)),
            (3, u(1)),
            (4, u(48_000)),
            (5, u(64_000)),
            (6, u(16)),
            (7, u(0)),
        ])])
    );
    assert!(matches!(&t.actions()[..], [Action::AllocateAudio(a)] if a.id == 0));
    assert_eq!(t.alloc(cmd::AUDIO_STREAM_ALLOCATE, voice()), Ok(0));
    assert!(t.actions().is_empty());
    let dce = Err(Status::DYNAMIC_CONSTRAINT_ERROR);
    for bad in [
        audio(usage::LIVE_VIEW, 3, 48_000, 64_000, 16),
        audio(usage::LIVE_VIEW, 1, 44_100, 64_000, 16),
        audio(usage::LIVE_VIEW, 1, 48_000, 64_000, 8),
        audio(usage::LIVE_VIEW, 1, 48_000, 30_000_000, 16),
    ] {
        assert_eq!(t.alloc(cmd::AUDIO_STREAM_ALLOCATE, bad), dce);
    }
    assert_eq!(
        t.alloc(
            cmd::AUDIO_STREAM_ALLOCATE,
            audio(usage::LIVE_VIEW, 9, 48_000, 64_000, 16)
        ),
        Err(Status::CONSTRAINT_ERROR)
    );
    assert_eq!(
        t.alloc(
            cmd::AUDIO_STREAM_ALLOCATE,
            audio(usage::RECORDING, 2, 16_000, 128_000, 24)
        ),
        Ok(1)
    );
    let id = |n| st(vec![(0, u(n))]);
    assert_eq!(t.st(cmd::AUDIO_STREAM_DEALLOCATE, id(4)), Status::NOT_FOUND);
    // In use by a transport, and an Internal stream of the camera.
    let mut l = items(&t.rd(attr::ALLOCATED_AUDIO_STREAMS));
    if let Value::Structure(f) = &mut l[0] {
        f[7].value = u(2);
    }
    if let Value::Structure(f) = &mut l[1] {
        f[1].value = u(0);
    }
    assert!(t.report(attr::ALLOCATED_AUDIO_STREAMS, list(l)));
    assert_eq!(
        t.st(cmd::AUDIO_STREAM_DEALLOCATE, id(0)),
        Status::INVALID_IN_STATE
    );
    assert_eq!(
        t.st(cmd::AUDIO_STREAM_DEALLOCATE, id(1)),
        Status::DYNAMIC_CONSTRAINT_ERROR
    );
    let mut l = items(&t.rd(attr::ALLOCATED_AUDIO_STREAMS));
    if let Value::Structure(f) = &mut l[0] {
        f[7].value = u(0);
    }
    assert!(t.report(attr::ALLOCATED_AUDIO_STREAMS, list(l)));
    t.actions();
    assert_eq!(t.st(cmd::AUDIO_STREAM_DEALLOCATE, id(0)), Status::SUCCESS);
    assert_eq!(t.actions(), vec![Action::DeallocateAudio(0)]);
    assert_eq!(items(&t.rd(attr::ALLOCATED_AUDIO_STREAMS)).len(), 1);
    // The bandwidth left: 20 Mbit/s less 128 kbit/s.
    assert_eq!(
        t.alloc(
            cmd::AUDIO_STREAM_ALLOCATE,
            audio(usage::LIVE_VIEW, 2, 48_000, 19_900_000, 24)
        ),
        Err(Status::RESOURCE_EXHAUSTED)
    );
}

// An allocation whose usage is not among the StreamUsagePriorities is
// refused; SetStreamPriorities takes a list of supported usages without
// duplicates, only while no stream is allocated.
// req: APP-11.2.1.2-001, APP-11.2.8.10.2-009, APP-11.2.8.10.2-010, APP-11.2.8.10.2-011, APP-11.2.8.10.2-012, APP-11.2.8.1.7-001, APP-11.2.8.1.7-019, APP-11.2.7.19-001
#[test]
fn stream_priorities() {
    let mut t = setup(camera());
    let prio = |l: Vec<u64>| st(vec![(0, list(l.into_iter().map(u).collect()))]);
    assert_eq!(
        t.st(cmd::SET_STREAM_PRIORITIES, prio(vec![3, 0])),
        Status::DYNAMIC_CONSTRAINT_ERROR
    );
    assert_eq!(
        t.st(cmd::SET_STREAM_PRIORITIES, prio(vec![3, 1, 3])),
        Status::ALREADY_EXISTS
    );
    assert_eq!(
        t.st(cmd::SET_STREAM_PRIORITIES, prio(vec![1, 3])),
        Status::SUCCESS
    );
    assert_eq!(t.rd(attr::STREAM_USAGE_PRIORITIES), list(vec![u(1), u(3)]));
    assert_eq!(t.actions(), vec![Action::Priorities(vec![1, 3])]);
    let analysis = video(usage::ANALYSIS, 0, 30, (1920, 1080), 4_000_000);
    assert_eq!(
        t.alloc(cmd::VIDEO_STREAM_ALLOCATE, analysis),
        Err(Status::INVALID_IN_STATE)
    );
    assert_eq!(
        t.alloc(
            cmd::AUDIO_STREAM_ALLOCATE,
            audio(usage::ANALYSIS, 1, 48_000, 64_000, 16)
        ),
        Err(Status::INVALID_IN_STATE)
    );
    assert_eq!(t.alloc(cmd::VIDEO_STREAM_ALLOCATE, live()), Ok(0));
    assert_eq!(
        t.st(cmd::SET_STREAM_PRIORITIES, prio(vec![3, 1, 2])),
        Status::INVALID_IN_STATE
    );
    assert_eq!(t.rd(attr::STREAM_USAGE_PRIORITIES), list(vec![u(1), u(3)]));
}

// SnapshotStreamAllocate picks the capability for the codec and sizes:
// EncodedPixels and HardwareEncoder come from it, and a stream on a
// hardware encoder takes one. SnapshotStreamModify only on a hardware
// encoder; SnapshotStreamDeallocate.
// req: APP-11.2.7.18-001, APP-11.2.8.1.7-032, APP-11.2.8.1.7-033, APP-11.2.8.1.7-034, APP-11.2.8.1.7-035, APP-11.2.8.1.7-036, APP-11.2.8.1.7-037, APP-11.2.8.1.7-038, APP-11.2.8.1.7-039, APP-11.2.8.1.7-040, APP-11.2.8.1.7-041, APP-11.2.8.1.7-042, APP-11.2.8.1.7-043, APP-11.2.8.10.1-001, APP-11.2.8.10.2-001, APP-11.2.8.10.2-002, APP-11.2.8.10.2-003, APP-11.2.8.10.2-004, APP-11.2.8.10.2-005, APP-11.2.8.10.2-006, APP-11.2.8.10.2-007, APP-11.2.8.10.2-008, APP-11.2.6.10.4-026, APP-11.2.6.10.4-027, APP-11.2.6.10.4-028, APP-11.2.6.10.4-029, APP-11.2.6.10.4-030, APP-11.2.6.10.4-031, APP-11.2.6.10.4-032, APP-11.2.6.10.4-034, APP-11.2.6.10.4-035, APP-11.2.6.10.4-036, APP-11.2.6.10.4-037
#[test]
fn snapshot_streams() {
    let mut t = setup(camera());
    let jpeg = av::image_codec::JPEG;
    let hd = || snapshot(jpeg, 5, (640, 360), (1920, 1080), 80);
    assert_eq!(t.alloc(cmd::SNAPSHOT_STREAM_ALLOCATE, hd()), Ok(0));
    assert_eq!(
        items(&t.rd(attr::ALLOCATED_SNAPSHOT_STREAMS))[0],
        st(vec![
            (0, u(0)),
            (1, u(0)),
            (2, u(5)),
            (3, res(640, 360)),
            (4, res(1920, 1080)),
            (5, u(80)),
            (6, u(0)),
            (7, bo(true)),
            (8, bo(true)),
            (9, bo(false)),
            (10, bo(false)),
        ])
    );
    assert!(matches!(&t.actions()[..], [Action::AllocateSnapshot(s)] if s.hardware_encoder));
    assert_eq!(t.alloc(cmd::SNAPSHOT_STREAM_ALLOCATE, hd()), Ok(0));
    // The small capability needs no encoder.
    let sd = snapshot(jpeg, 5, (320, 180), (640, 360), 50);
    assert_eq!(t.alloc(cmd::SNAPSHOT_STREAM_ALLOCATE, sd), Ok(1));
    let s = &items(&t.rd(attr::ALLOCATED_SNAPSHOT_STREAMS))[1];
    assert_eq!((get(s, 7), get(s, 8)), (bo(false), bo(false)));
    let dce = Err(Status::DYNAMIC_CONSTRAINT_ERROR);
    let heic = snapshot(av::image_codec::HEIC, 5, (640, 360), (1920, 1080), 80);
    assert_eq!(t.alloc(cmd::SNAPSHOT_STREAM_ALLOCATE, heic), dce);
    let fast = snapshot(jpeg, 11, (640, 360), (1920, 1080), 80);
    assert_eq!(t.alloc(cmd::SNAPSHOT_STREAM_ALLOCATE, fast), dce);
    let none = snapshot(jpeg, 5, (100, 100), (200, 200), 80);
    assert_eq!(t.alloc(cmd::SNAPSHOT_STREAM_ALLOCATE, none), dce);
    t.actions();
    // Modify: only the fields given, and only on a hardware encoder.
    let modify = |id: u64, f: Vec<(u8, Value)>| {
        let mut v = vec![(0, u(id))];
        v.extend(f);
        st(v)
    };
    assert_eq!(
        t.st(cmd::SNAPSHOT_STREAM_MODIFY, modify(0, vec![(2, bo(true))])),
        Status::SUCCESS
    );
    let s = &items(&t.rd(attr::ALLOCATED_SNAPSHOT_STREAMS))[0];
    assert_eq!((get(s, 9), get(s, 10)), (bo(false), bo(true)));
    assert_eq!(
        t.actions(),
        vec![Action::ModifySnapshot {
            id: 0,
            watermark: None,
            osd: Some(true)
        }]
    );
    assert_eq!(
        t.st(cmd::SNAPSHOT_STREAM_MODIFY, modify(1, vec![(1, bo(true))])),
        Status::DYNAMIC_CONSTRAINT_ERROR
    );
    assert_eq!(
        t.st(cmd::SNAPSHOT_STREAM_MODIFY, modify(4, vec![(1, bo(true))])),
        Status::NOT_FOUND
    );
    // Deallocate: not while in use.
    let mut l = items(&t.rd(attr::ALLOCATED_SNAPSHOT_STREAMS));
    if let Value::Structure(f) = &mut l[1] {
        f[6].value = u(1);
    }
    assert!(t.report(attr::ALLOCATED_SNAPSHOT_STREAMS, list(l)));
    let id = |n| st(vec![(0, u(n))]);
    assert_eq!(
        t.st(cmd::SNAPSHOT_STREAM_DEALLOCATE, id(1)),
        Status::INVALID_IN_STATE
    );
    assert_eq!(
        t.st(cmd::SNAPSHOT_STREAM_DEALLOCATE, id(2)),
        Status::NOT_FOUND
    );
    assert_eq!(
        t.st(cmd::SNAPSHOT_STREAM_DEALLOCATE, id(0)),
        Status::SUCCESS
    );
    assert_eq!(t.actions(), vec![Action::DeallocateSnapshot(0)]);
    assert_eq!(items(&t.rd(attr::ALLOCATED_SNAPSHOT_STREAMS)).len(), 1);
}

// CaptureSnapshot and its response have the Large Message quality: over
// UDP, the only transport the node has, they are refused for the
// transport, before the cluster sees them (the cluster's handling is
// shown by the module's own tests).
// req: APP-11.2.8.10.2-013
#[test]
fn capture_snapshot_needs_a_large_message_transport() {
    let mut t = setup(camera());
    let jpeg = av::image_codec::JPEG;
    let hd = snapshot(jpeg, 5, (640, 360), (1920, 1080), 80);
    assert_eq!(t.alloc(cmd::SNAPSHOT_STREAM_ALLOCATE, hd), Ok(0));
    let f = st(vec![(0, Value::Null), (1, res(640, 360))]);
    assert_eq!(
        t.st(cmd::CAPTURE_SNAPSHOT, f),
        Status::INVALID_TRANSPORT_TYPE
    );
    assert!(t.w.node.take_commands().is_empty());
}

// Stream IDs count up from 0, past 65534 back to 0, skipping those in
// use, for each kind of stream; the camera's own streams are skipped.
// req: APP-11.2.6.10.4-043, APP-11.2.6.10.4-044, APP-11.2.6.10.4-045, APP-11.2.6.10.4-046, APP-11.2.6.10.4-047, APP-11.2.6.10.4-048, APP-11.2.6.10.4-049, APP-11.2.6.10.4-050, APP-11.2.6.10.4-051
#[test]
fn stream_ids_wrap_and_skip() {
    let mut ids = StreamIds { next: 65533 };
    let taken = [65534u16, 0, 2];
    assert_eq!(ids.allocate(|i| taken.contains(&i)), Some(65533));
    assert_eq!(ids.allocate(|i| taken.contains(&i)), Some(1));
    assert_eq!(ids.allocate(|i| taken.contains(&i)), Some(3));
    let mut full = StreamIds::default();
    assert_eq!(full.allocate(|_| true), None);
    // On the cluster: the camera's Internal stream 0 is skipped, for
    // video, audio and snapshot streams alike.
    let mut t = setup(camera());
    assert_eq!(t.alloc(cmd::VIDEO_STREAM_ALLOCATE, live()), Ok(0));
    let mut v = items(&t.rd(attr::ALLOCATED_VIDEO_STREAMS))[0].clone();
    if let Value::Structure(f) = &mut v {
        f[0].value = u(1);
        f[1].value = u(0);
    }
    let mut l = items(&t.rd(attr::ALLOCATED_VIDEO_STREAMS));
    l.push(v);
    assert!(t.report(attr::ALLOCATED_VIDEO_STREAMS, list(l)));
    let other = video(usage::RECORDING, 0, 30, (1280, 720), 3_000_000);
    assert_eq!(t.alloc(cmd::VIDEO_STREAM_ALLOCATE, other), Ok(2));
    let a0 = st(vec![
        (0, u(0)),
        (1, u(0)),
        (2, u(0)),
        (3, u(1)),
        (4, u(16_000)),
        (5, u(32_000)),
        (6, u(16)),
        (7, u(0)),
    ]);
    assert!(t.report(attr::ALLOCATED_AUDIO_STREAMS, list(vec![a0])));
    assert_eq!(
        t.alloc(
            cmd::AUDIO_STREAM_ALLOCATE,
            audio(usage::LIVE_VIEW, 1, 48_000, 64_000, 16)
        ),
        Ok(1)
    );
    let s0 = st(vec![
        (0, u(0)),
        (1, u(0)),
        (2, u(1)),
        (3, res(320, 180)),
        (4, res(640, 360)),
        (5, u(10)),
        (6, u(0)),
        (7, bo(false)),
        (8, bo(false)),
        (9, bo(false)),
        (10, bo(false)),
    ]);
    assert!(t.report(attr::ALLOCATED_SNAPSHOT_STREAMS, list(vec![s0])));
    assert_eq!(
        t.alloc(
            cmd::SNAPSHOT_STREAM_ALLOCATE,
            snapshot(0, 5, (320, 180), (640, 360), 80)
        ),
        Ok(1)
    );
    // A list breaking its constraints is refused.
    let bad = st(vec![(0, u(9))]);
    assert!(!t.report(attr::ALLOCATED_VIDEO_STREAMS, list(vec![bad])));
}

// The streams, priorities and settings are kept across a restart; the
// ReferenceCount of each stream starts from 0 again, the transports
// counting their users anew.
// req: APP-11.2.6.10.4-016, APP-11.2.6.10.4-025, APP-11.2.6.10.4-033
#[test]
fn kept_across_a_restart_with_counts_recomputed() {
    let mut t = setup(camera());
    assert_eq!(t.alloc(cmd::VIDEO_STREAM_ALLOCATE, live()), Ok(0));
    assert_eq!(
        t.alloc(
            cmd::AUDIO_STREAM_ALLOCATE,
            audio(usage::LIVE_VIEW, 1, 48_000, 64_000, 16)
        ),
        Ok(0)
    );
    assert_eq!(
        t.alloc(
            cmd::SNAPSHOT_STREAM_ALLOCATE,
            snapshot(0, 5, (640, 360), (1920, 1080), 80)
        ),
        Ok(0)
    );
    for a in [
        attr::ALLOCATED_VIDEO_STREAMS,
        attr::ALLOCATED_AUDIO_STREAMS,
        attr::ALLOCATED_SNAPSHOT_STREAMS,
    ] {
        let mut l = items(&t.rd(a));
        if let Value::Structure(f) = &mut l[0] {
            let rc = if a == attr::ALLOCATED_VIDEO_STREAMS {
                12
            } else if a == attr::ALLOCATED_AUDIO_STREAMS {
                7
            } else {
                6
            };
            f.iter_mut()
                .find(|e| e.tag == Tag::Context(rc))
                .unwrap()
                .value = u(2);
        }
        assert!(t.report(a, list(l)));
    }
    assert_eq!(t.wr(attr::NIGHT_VISION, u(1)), Status::SUCCESS);
    let T { w, .. } = t;
    let mut w = w.restart();
    let n = endpoint(&mut w, camera());
    let now = w.now;
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = support::drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).expect("case");
    let mut t = T { w, a, c, n };
    let v = items(&t.rd(attr::ALLOCATED_VIDEO_STREAMS));
    assert_eq!(v.len(), 1);
    assert_eq!(get(&v[0], 12), u(0));
    assert_eq!(
        get(&items(&t.rd(attr::ALLOCATED_AUDIO_STREAMS))[0], 7),
        u(0)
    );
    assert_eq!(
        get(&items(&t.rd(attr::ALLOCATED_SNAPSHOT_STREAMS))[0], 6),
        u(0)
    );
    assert_eq!(t.rd(attr::NIGHT_VISION), u(1));
    // The IDs go on from where they were.
    let other = video(usage::RECORDING, 0, 30, (1280, 720), 3_000_000);
    assert_eq!(t.alloc(cmd::VIDEO_STREAM_ALLOCATE, other), Ok(1));
}

// The camera's settings: written by clients within their constraints
// (the Viewport on the sensor and no smaller than MinViewportResolution,
// the volumes within their levels) and handed to the camera; changed at
// the camera, reported. CurrentFrameRate and HardPrivacyModeOn come
// from the camera.
// req: APP-11.2.7.13-001, APP-11.2.7.25-001, APP-11.1.3.1.4-001, APP-11.1.3.1.4-002, APP-11.1.3.1.4-003, APP-11.1.3.1.4-004
#[test]
fn settings() {
    let mut t = setup(camera());
    let ok = Status::SUCCESS;
    let cons = Status::CONSTRAINT_ERROR;
    let vp = |x1, y1, x2, y2| Viewport::new(x1, y1, x2, y2).to_value();
    assert_eq!(t.wr(attr::VIEWPORT, vp(100, 100, 1060, 640)), ok);
    assert_eq!(t.written(), vec![(attr::VIEWPORT, vp(100, 100, 1060, 640))]);
    assert_eq!(t.rd(attr::VIEWPORT), vp(100, 100, 1060, 640));
    // X1, Y1 the starting vertex, X2, Y2 the ending one.
    let read = Viewport::from_value(&t.rd(attr::VIEWPORT)).unwrap();
    assert_eq!((read.x1, read.y1, read.x2, read.y2), (100, 100, 1060, 640));
    assert_eq!((read.width(), read.height()), (960, 540));
    assert_eq!(t.wr(attr::VIEWPORT, vp(0, 0, 1921, 1080)), cons);
    assert_eq!(t.wr(attr::VIEWPORT, vp(0, 0, 100, 100)), cons);
    assert_eq!(t.wr(attr::VIEWPORT, vp(500, 0, 100, 1080)), cons);
    assert_eq!(t.wr(attr::SPEAKER_VOLUME_LEVEL, u(101)), cons);
    assert_eq!(t.wr(attr::SPEAKER_VOLUME_LEVEL, u(40)), ok);
    assert_eq!(t.wr(attr::MICROPHONE_VOLUME_LEVEL, u(101)), cons);
    assert_eq!(t.wr(attr::IMAGE_ROTATION, u(360)), cons);
    assert_eq!(t.wr(attr::IMAGE_ROTATION, u(90)), ok);
    assert_eq!(t.wr(attr::NIGHT_VISION_ILLUM, u(0)), ok);
    assert_eq!(t.wr(attr::STATUS_LIGHT_BRIGHTNESS, u(3)), ok);
    for a in [
        attr::SPEAKER_MUTED,
        attr::MICROPHONE_MUTED,
        attr::MICROPHONE_AGC_ENABLED,
        attr::IMAGE_FLIP_HORIZONTAL,
        attr::IMAGE_FLIP_VERTICAL,
        attr::LOCAL_VIDEO_RECORDING_ENABLED,
        attr::LOCAL_SNAPSHOT_RECORDING_ENABLED,
        attr::STATUS_LIGHT_ENABLED,
        attr::SOFT_RECORDING_PRIVACY_MODE_ENABLED,
    ] {
        assert_eq!(t.wr(a, bo(true)), ok, "{a:#x}");
        assert_eq!(t.rd(a), bo(true));
    }
    assert_eq!(t.written().len(), 13);
    assert_eq!(
        t.wr(attr::HARD_PRIVACY_MODE_ON, bo(true)),
        Status::UNSUPPORTED_WRITE
    );
    assert_eq!(
        t.wr(attr::CURRENT_FRAME_RATE, u(5)),
        Status::UNSUPPORTED_WRITE
    );
    assert!(t.report(attr::CURRENT_FRAME_RATE, u(25)));
    assert_eq!(t.rd(attr::CURRENT_FRAME_RATE), u(25));
    // Muted at the camera itself.
    assert!(t.report(attr::SPEAKER_MUTED, bo(false)));
    assert_eq!(t.rd(attr::SPEAKER_MUTED), bo(false));
    assert!(t.written().is_empty());
    assert!(!t.report(attr::SPEAKER_VOLUME_LEVEL, u(200)));
}

// On a camera that follows its reports, an allocation goes to the camera
// and changes nothing until it is set up; the camera may refuse it (the
// FAILURE a resource conflict gives), and then nothing is allocated.
// req: APP-11.2.1.2.2-003, APP-11.2.8.1.7-020
#[test]
fn a_following_camera_sets_streams_up_first() {
    let mut t = setup(camera().following_reports());
    let (a, c, n) = (t.a, t.c, t.n);
    let start = |t: &mut T| {
        t.w.start_invoke_at(
            a,
            c,
            n,
            av::ID,
            cmd::VIDEO_STREAM_ALLOCATE,
            live(),
            Some(cmd::VIDEO_STREAM_ALLOCATE_RESPONSE),
        )
    };
    let answer = |t: &mut T, i| {
        t.w.events_of(a, i).into_iter().find_map(|e| match e {
            weft_im::engine::client::ClientEvent::InvokeResponse(_, r) => {
                Some(support::response(&r))
            }
            _ => None,
        })
    };
    let i = start(&mut t);
    let h = t.w.node.take_commands().remove(0).1;
    assert!(
        matches!(&h.effects[..], [Effect::CameraAvStream(Action::AllocateVideo(v))] if v.id == 0)
    );
    assert_eq!(t.rd(attr::ALLOCATED_VIDEO_STREAMS), list(vec![]));
    let now = t.w.now;
    t.w.node
        .complete_command(h.ticket, Err(Status::FAILURE), now)
        .unwrap();
    assert_eq!(
        answer(&mut t, i).unwrap().unwrap_err().status,
        Status::FAILURE
    );
    assert_eq!(t.rd(attr::ALLOCATED_VIDEO_STREAMS), list(vec![]));
    let i = start(&mut t);
    let h = t.w.node.take_commands().remove(0).1;
    let now = t.w.now;
    t.w.node.complete_command(h.ticket, Ok(()), now).unwrap();
    let (id, f) = answer(&mut t, i).unwrap().unwrap();
    assert_eq!(id, cmd::VIDEO_STREAM_ALLOCATE_RESPONSE);
    assert_eq!(get(&f, 0), u(0));
    assert_eq!(items(&t.rd(attr::ALLOCATED_VIDEO_STREAMS)).len(), 1);
}

// AVMetadataStruct: UTCTime (null without a clock), the motion zones
// active, black and white, and user data of at most 256 bytes, in TLV as
// a transport carries it.
// req: APP-11.2.6.10.4-038, APP-11.2.6.10.4-039, APP-11.2.6.10.4-040, APP-11.2.6.10.4-041, APP-11.2.6.10.4-042
#[test]
fn av_metadata() {
    assert_eq!(av::AV_METADATA_URN, "urn:csa:matter:av-metadata");
    let m = AvMetadata {
        utc_time: Some(789_000_000_000_000),
        motion_zones_active: Some(vec![1, 4]),
        black_and_white_active: Some(true),
        user_defined: Some(b"porch".to_vec()),
    };
    let v = m.to_value().unwrap();
    assert_eq!(get(&v, 1), u(789_000_000_000_000));
    assert_eq!(get(&v, 2), list(vec![u(1), u(4)]));
    assert_eq!(get(&v, 3), bo(true));
    assert_eq!(get(&v, 4), Value::Bytes(b"porch".to_vec()));
    let bytes = m.encode().unwrap();
    assert_eq!(bytes[0], 0x15, "an anonymous structure");
    let bare = AvMetadata {
        utc_time: None,
        motion_zones_active: None,
        black_and_white_active: None,
        user_defined: None,
    };
    assert_eq!(bare.to_value().unwrap(), st(vec![(1, Value::Null)]));
    let long = AvMetadata {
        user_defined: Some(vec![0; 257]),
        ..bare.clone()
    };
    assert!(long.to_value().is_none());
    let empty = AvMetadata {
        motion_zones_active: Some(vec![]),
        ..bare
    };
    assert!(empty.to_value().is_none());
    let _ = Resolution::new(1, 1);
}
