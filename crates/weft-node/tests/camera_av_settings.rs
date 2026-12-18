//! Camera AV Settings User Level Management (App 11.3) on an application
//! endpoint, end to end: mechanical pan, tilt and zoom with presets, and
//! the digital viewports of the video streams of the Camera AV Stream
//! Management cluster beside it.

mod support;

use support::NODE;
use support::wire::*;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::camera_av_settings::{self as us, Action, Config, Mptz, attr, cmd, movement};
use weft_node::app::camera_av_stream::{self as av, Viewport};
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ACCEPTED: u32 = 0xFFF9;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn setup(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"cam", e, now).unwrap();
    w.node.take_effects();
    T { w, a, c, n }
}

fn camera() -> Device {
    Device::new()
        .with_camera_av_stream_management(av::Config::full())
        .with_camera_av_settings(Config::full())
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

fn i(n: i64) -> Value {
    Value::Signed(n)
}

fn st(f: Vec<(u8, Value)>) -> Value {
    Value::Structure(
        f.into_iter()
            .map(|(t, v)| Element::new(Tag::Context(t), v))
            .collect(),
    )
}

fn items(v: &Value) -> Vec<Value> {
    match v {
        Value::Array(l) => l.iter().map(|e| e.value.clone()).collect(),
        _ => panic!("not a list: {v:?}"),
    }
}

fn res(w: u64, h: u64) -> Value {
    st(vec![(0, u(w)), (1, u(h))])
}

fn vp(x1: u16, y1: u16, x2: u16, y2: u16) -> Viewport {
    Viewport::new(x1, y1, x2, y2)
}

fn mptz(pan: i16, tilt: i16, zoom: u8) -> Mptz {
    Mptz {
        pan: Some(pan),
        tilt: Some(tilt),
        zoom: Some(zoom),
    }
}

impl T {
    fn rd(&mut self, cl: u32, at: u32) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, cl, at).expect("readable")
    }

    fn inv(&mut self, cl: u32, command: u32, fields: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        let response = (cl == av::ID && command == av::cmd::VIDEO_STREAM_ALLOCATE)
            .then_some(av::cmd::VIDEO_STREAM_ALLOCATE_RESPONSE);
        let r = self
            .w
            .invoke_at(a, c, n, cl, command, fields, response)
            .expect("response");
        support::status(&r).status
    }

    fn us(&mut self, command: u32, fields: Vec<(u8, Value)>) -> Status {
        self.inv(us::ID, command, st(fields))
    }

    fn report(&mut self, cl: u32, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"cam", cl, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    fn actions(&mut self) -> Vec<Action> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::CameraAvSettings(a) => Some(a),
                _ => None,
            })
            .collect()
    }

    fn position(&mut self) -> Value {
        self.rd(us::ID, attr::MPTZ_POSITION)
    }

    fn state(&mut self) -> Value {
        self.rd(us::ID, attr::MOVEMENT_STATE)
    }

    /// The camera reports it got there.
    fn arrived(&mut self) {
        assert!(self.report(us::ID, attr::MOVEMENT_STATE, u(movement::IDLE.into())));
    }

    fn dptz(&mut self) -> Vec<(u64, Viewport)> {
        items(&self.rd(us::ID, attr::DPTZ_STREAMS))
            .iter()
            .map(|e| {
                let id = match support::field(e, 0) {
                    Some(Value::Unsigned(n)) => *n,
                    _ => panic!(),
                };
                (
                    id,
                    Viewport::from_value(support::field(e, 1).unwrap()).unwrap(),
                )
            })
            .collect()
    }

    fn video(&mut self, max: (u64, u64), max_br: u64, stream_usage: u8) -> Status {
        let f = st(vec![
            (0, u(stream_usage.into())),
            (1, u(0)),
            (2, u(15)),
            (3, u(30)),
            (4, res(640, 360)),
            (5, res(max.0, max.1)),
            (6, u(1_000_000)),
            (7, u(max_br)),
            (8, u(4000)),
            (9, Value::Bool(false)),
            (10, Value::Bool(false)),
        ]);
        self.inv(av::ID, av::cmd::VIDEO_STREAM_ALLOCATE, f)
    }
}

// The features and attributes of a camera with every one; the ranges of
// its axes. A camera's features hang together: at least one; presets
// need a mechanical axis.
// req: APP-11.3.1-001, APP-11.3.4-001, APP-11.3.6.5-001, APP-11.3.6.6-001, APP-11.3.6.7-001, APP-11.3.6.8-001, APP-11.3.6.9-001, APP-11.3.6.10-001
#[test]
fn features_and_ranges() {
    let mut t = setup(camera());
    assert_eq!(t.rd(us::ID, CLUSTER_REVISION), u(1));
    assert_eq!(t.rd(us::ID, FEATURE_MAP), u(0x1F));
    assert_eq!(t.rd(us::ID, attr::MAX_PRESETS), u(8));
    assert_eq!(t.rd(us::ID, attr::ZOOM_MAX), u(10));
    assert_eq!(t.rd(us::ID, attr::TILT_MIN), i(-90));
    assert_eq!(t.rd(us::ID, attr::TILT_MAX), i(90));
    assert_eq!(t.rd(us::ID, attr::PAN_MIN), i(-170));
    assert_eq!(t.rd(us::ID, attr::PAN_MAX), i(170));
    assert_eq!(t.position(), mptz(0, 0, 1).to_value());
    assert_eq!(t.state(), u(0));
    assert_eq!(t.rd(us::ID, attr::MPTZ_PRESETS), Value::Array(vec![]));
    assert_eq!(t.rd(us::ID, attr::DPTZ_STREAMS), Value::Array(vec![]));
    let Value::Array(accepted) = t.rd(us::ID, ACCEPTED) else {
        panic!()
    };
    assert_eq!(accepted.len(), 7);
    let builds = |c: Config| {
        let w = World::new(CommissioningFlow::Standard);
        w.node
            .device(
                Device::new()
                    .with_camera_av_stream_management(av::Config::full())
                    .with_camera_av_settings(c),
            )
            .is_ok()
    };
    let none = Config {
        digital_ptz: false,
        dptz_relative_move: false,
        pan: None,
        tilt: None,
        zoom_max: None,
        max_presets: None,
    };
    assert!(!builds(none));
    assert!(!builds(Config {
        digital_ptz: true,
        max_presets: Some(4),
        ..none
    }));
    assert!(!builds(Config {
        pan: Some((-190, 10)),
        ..none
    }));
    assert!(!builds(Config {
        zoom_max: Some(1),
        ..none
    }));
    assert!(builds(Config {
        tilt: Some((-45, 45)),
        ..none
    }));
    // Digital PTZ follows the streams of the cluster beside it.
    let w = World::new(CommissioningFlow::Standard);
    assert!(
        w.node
            .device(Device::new().with_camera_av_settings(Config::full()))
            .is_err()
    );
}

// MPTZSetPosition: each axis within its range; the camera is sent to
// it, MovementState is Moving and a second move is BUSY until the camera
// reports Idle, when MPTZPosition takes the target on the axes the
// command named and keeps the others. The signs pass to the camera as
// given: left and down negative.
// req: APP-11.3.7.1-001, APP-11.3.7.1-002, APP-11.3.7.1.1-001, APP-11.3.7.1.2-001, APP-11.3.7.1.3-001, APP-11.3.7.1.4-001, APP-11.3.7.1.4-002, APP-11.3.5.1.2-003, APP-11.3.5.1.2-004, APP-11.3.5.1.2-005, APP-11.3.5.1.2-006, APP-11.3.5.1.2-007, APP-11.3.5.1.2-008, APP-11.3.5.1.2-009, APP-11.3.5.1.2-010, APP-11.3.5.1.2-011, APP-11.3.5.1.2-012, APP-11.3.5.1.2-013, APP-11.3.6.10-001
#[test]
fn set_position() {
    let mut t = setup(camera());
    let ce = Status::CONSTRAINT_ERROR;
    assert_eq!(t.us(cmd::MPTZ_SET_POSITION, vec![(0, i(171))]), ce);
    assert_eq!(t.us(cmd::MPTZ_SET_POSITION, vec![(1, i(-91))]), ce);
    assert_eq!(t.us(cmd::MPTZ_SET_POSITION, vec![(2, u(0))]), ce);
    assert_eq!(t.us(cmd::MPTZ_SET_POSITION, vec![(2, u(11))]), ce);
    assert_eq!(
        t.us(cmd::MPTZ_SET_POSITION, vec![]),
        Status::INVALID_COMMAND
    );
    assert_eq!(
        t.us(cmd::MPTZ_SET_POSITION, vec![(0, i(-30)), (1, i(-10))]),
        Status::SUCCESS
    );
    let to = Mptz {
        pan: Some(-30),
        tilt: Some(-10),
        zoom: None,
    };
    assert_eq!(t.actions(), vec![Action::Move(to)]);
    assert_eq!(t.state(), u(1));
    assert_eq!(t.position(), mptz(0, 0, 1).to_value());
    assert_eq!(t.us(cmd::MPTZ_SET_POSITION, vec![(2, u(5))]), Status::BUSY);
    t.arrived();
    assert_eq!(t.state(), u(0));
    assert_eq!(t.position(), mptz(-30, -10, 1).to_value());
    assert_eq!(
        t.us(cmd::MPTZ_SET_POSITION, vec![(2, u(10))]),
        Status::SUCCESS
    );
    t.arrived();
    assert_eq!(t.position(), mptz(-30, -10, 10).to_value());
    // A camera that knows where it is says so.
    assert!(t.report(us::ID, attr::MPTZ_POSITION, mptz(5, 6, 2).to_value()));
    assert_eq!(t.position(), mptz(5, 6, 2).to_value());
    assert!(!t.report(us::ID, attr::MPTZ_POSITION, mptz(5, 100, 2).to_value()));
}

// MPTZRelativeMove adds the deltas to the position and clips the result
// to each axis's range; a delta beyond an axis's span breaks its
// constraint.
// req: APP-11.3.7.1.4-003, APP-11.3.7.1.4-004, APP-11.3.7.1.4-005, APP-11.3.7.1.4-006, APP-11.3.7.1.4-007, APP-11.3.7.1.4-008
#[test]
fn relative_move() {
    let mut t = setup(camera());
    assert_eq!(
        t.us(cmd::MPTZ_RELATIVE_MOVE, vec![(0, i(341))]),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.us(cmd::MPTZ_RELATIVE_MOVE, vec![(2, i(-10))]),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.us(
            cmd::MPTZ_RELATIVE_MOVE,
            vec![(0, i(200)), (1, i(-50)), (2, i(3))]
        ),
        Status::SUCCESS
    );
    assert_eq!(t.actions(), vec![Action::Move(mptz(170, -50, 4))]);
    assert_eq!(t.us(cmd::MPTZ_RELATIVE_MOVE, vec![(1, i(5))]), Status::BUSY);
    t.arrived();
    assert_eq!(t.position(), mptz(170, -50, 4).to_value());
    assert_eq!(
        t.us(cmd::MPTZ_RELATIVE_MOVE, vec![(1, i(-60)), (2, i(9))]),
        Status::SUCCESS
    );
    assert_eq!(t.actions(), vec![Action::Move(mptz(170, -90, 10))]);
}

// Presets: MPTZSavePreset keeps the current position under a new ID (1
// upward, back to 1 past MaxPresets, skipping those taken) or the ID
// given, renaming and moving one that exists; RESOURCE_EXHAUSTED when
// full. MPTZMoveToPreset sends the camera there; MPTZRemovePreset
// removes one. An unknown ID is NOT_FOUND.
// req: APP-11.3.6.3-001, APP-11.3.5.1.2-014, APP-11.3.5.1.2-015, APP-11.3.5.1.2-016, APP-11.3.7.1.4-009, APP-11.3.7.1.4-010, APP-11.3.7.1.4-011, APP-11.3.7.1.4-012, APP-11.3.7.1.4-013, APP-11.3.7.1.4-014, APP-11.3.7.1.4-015, APP-11.3.7.1.4-016, APP-11.3.7.1.4-017, APP-11.3.7.1.4-018, APP-11.3.7.1.4-019
#[test]
fn presets() {
    let mut c = Config::full();
    c.max_presets = Some(3);
    let mut t = setup(
        Device::new()
            .with_camera_av_stream_management(av::Config::full())
            .with_camera_av_settings(c),
    );
    let name = |s: &str| Value::Utf8(s.into());
    let ok = Status::SUCCESS;
    assert_eq!(t.us(cmd::MPTZ_SAVE_PRESET, vec![(1, name("Home"))]), ok);
    assert_eq!(t.us(cmd::MPTZ_SET_POSITION, vec![(0, i(45))]), ok);
    t.arrived();
    assert_eq!(t.us(cmd::MPTZ_SAVE_PRESET, vec![(1, name("Gate"))]), ok);
    let p = items(&t.rd(us::ID, attr::MPTZ_PRESETS));
    assert_eq!(
        p,
        vec![
            st(vec![
                (0, u(1)),
                (1, name("Home")),
                (2, mptz(0, 0, 1).to_value())
            ]),
            st(vec![
                (0, u(2)),
                (1, name("Gate")),
                (2, mptz(45, 0, 1).to_value())
            ]),
        ]
    );
    // By ID: an update, then a new one.
    assert_eq!(
        t.us(cmd::MPTZ_SAVE_PRESET, vec![(0, u(1)), (1, name("Porch"))]),
        ok
    );
    let p = items(&t.rd(us::ID, attr::MPTZ_PRESETS));
    assert_eq!(
        p[0],
        st(vec![
            (0, u(1)),
            (1, name("Porch")),
            (2, mptz(45, 0, 1).to_value())
        ])
    );
    assert_eq!(
        t.us(cmd::MPTZ_SAVE_PRESET, vec![(0, u(4)), (1, name("X"))]),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(t.us(cmd::MPTZ_SAVE_PRESET, vec![(1, name("Drive"))]), ok);
    assert_eq!(
        t.us(cmd::MPTZ_SAVE_PRESET, vec![(1, name("More"))]),
        Status::RESOURCE_EXHAUSTED
    );
    assert_eq!(
        t.us(cmd::MPTZ_SAVE_PRESET, vec![(0, u(2)), (1, name("Gate 2"))]),
        ok
    );
    // Remove and save again: the ID wraps past 3 to 1, then the next free.
    assert_eq!(t.us(cmd::MPTZ_REMOVE_PRESET, vec![(0, u(1))]), ok);
    assert_eq!(
        t.us(cmd::MPTZ_REMOVE_PRESET, vec![(0, u(1))]),
        Status::NOT_FOUND
    );
    assert_eq!(t.us(cmd::MPTZ_SAVE_PRESET, vec![(1, name("Back"))]), ok);
    let ids: Vec<Value> = items(&t.rd(us::ID, attr::MPTZ_PRESETS))
        .iter()
        .map(|p| support::field(p, 0).unwrap().clone())
        .collect();
    assert_eq!(ids, vec![u(2), u(3), u(1)]);
    t.actions();
    // Move to one.
    assert_eq!(t.us(cmd::MPTZ_MOVE_TO_PRESET, vec![(0, u(3))]), ok);
    assert_eq!(t.actions(), vec![Action::Move(mptz(45, 0, 1))]);
    assert_eq!(
        t.us(cmd::MPTZ_MOVE_TO_PRESET, vec![(0, u(1))]),
        Status::BUSY
    );
    t.arrived();
    assert_eq!(t.us(cmd::MPTZ_REMOVE_PRESET, vec![(0, u(3))]), ok);
    assert_eq!(
        t.us(cmd::MPTZ_MOVE_TO_PRESET, vec![(0, u(3))]),
        Status::NOT_FOUND
    );
}

// DPTZStreams follows the video streams: an entry for each allocated
// (the camera's Internal ones aside) with the global Viewport, gone with
// the stream; a new global Viewport applies to all.
// req: APP-11.3.6.4-001, APP-11.3.5.1.2-001, APP-11.3.5.1.2-002, APP-11.2.7.25-004
#[test]
fn dptz_streams_follow_the_video_streams() {
    let mut t = setup(camera());
    assert_eq!(t.video((1920, 1080), 4_000_000, 3), Status::SUCCESS);
    let full = vp(0, 0, 1920, 1080);
    assert_eq!(t.dptz(), vec![(0, full)]);
    let half = vp(480, 270, 1440, 810);
    let (a, c, n) = (t.a, t.c, t.n);
    let st_w =
        t.w.write(
            a,
            c,
            AttributePath::new(n, av::ID, av::attr::VIEWPORT),
            half.to_value(),
        )
        .unwrap();
    assert_eq!(st_w, [Status::SUCCESS]);
    assert_eq!(t.dptz(), vec![(0, half)]);
    assert_eq!(t.video((1280, 720), 3_000_000, 1), Status::SUCCESS);
    assert_eq!(t.dptz(), vec![(0, half), (1, half)]);
    // An Internal stream of the camera's own has none.
    let mut l = items(&t.rd(av::ID, av::attr::ALLOCATED_VIDEO_STREAMS));
    let mut internal = l[0].clone();
    if let Value::Structure(f) = &mut internal {
        f[0].value = u(9);
        f[1].value = u(0);
    }
    l.push(internal);
    assert!(t.report(
        av::ID,
        av::attr::ALLOCATED_VIDEO_STREAMS,
        Value::Array(l.into_iter().map(Element::anonymous).collect())
    ));
    assert_eq!(t.dptz().len(), 2);
    assert_eq!(
        t.inv(
            av::ID,
            av::cmd::VIDEO_STREAM_DEALLOCATE,
            st(vec![(0, u(0))])
        ),
        Status::SUCCESS
    );
    assert_eq!(t.dptz(), vec![(1, half)]);
}

// DPTZSetViewport: NOT_FOUND for a stream without an entry; the
// viewport on the sensor, no smaller than MinViewportResolution and of
// the stream's aspect, else DYNAMIC_CONSTRAINT_ERROR; applied to the
// stream.
// req: APP-11.3.7.1.4-020, APP-11.3.7.1.4-021, APP-11.3.7.1.4-022, APP-11.3.7.1.4-023, APP-11.3.7.1.4-024
#[test]
fn dptz_set_viewport() {
    let mut t = setup(camera());
    assert_eq!(t.video((1920, 1080), 4_000_000, 3), Status::SUCCESS);
    t.actions();
    let set = |t: &mut T, id: u64, v: Viewport| {
        t.us(cmd::DPTZ_SET_VIEWPORT, vec![(0, u(id)), (1, v.to_value())])
    };
    assert_eq!(set(&mut t, 4, vp(0, 0, 960, 540)), Status::NOT_FOUND);
    let dce = Status::DYNAMIC_CONSTRAINT_ERROR;
    assert_eq!(set(&mut t, 0, vp(1000, 600, 1960, 1140)), dce);
    assert_eq!(set(&mut t, 0, vp(0, 0, 160, 90)), dce);
    assert_eq!(set(&mut t, 0, vp(0, 0, 960, 960)), dce);
    assert_eq!(set(&mut t, 0, vp(100, 50, 1100, 612)), Status::SUCCESS);
    assert_eq!(t.dptz(), vec![(0, vp(100, 50, 1100, 612))]);
    assert_eq!(
        t.actions(),
        vec![Action::Viewport {
            stream: 0,
            viewport: vp(100, 50, 1100, 612)
        }]
    );
}

// DPTZRelativeMove moves the viewport, scales it about its centre
// (positive smaller), clips it to the stream's aspect keeping its upper
// left, holds it to the least size and the sensor, and keeps it on the
// sensor.
// req: APP-11.3.7.1.4-025, APP-11.3.7.1.4-027, APP-11.3.7.1.4-028, APP-11.3.7.1.4-029, APP-11.3.7.1.4-030, APP-11.3.7.1.4-031, APP-11.3.7.1.4-032
#[test]
fn dptz_relative_move() {
    let mut t = setup(camera());
    assert_eq!(t.video((1920, 1080), 4_000_000, 3), Status::SUCCESS);
    let mv = |t: &mut T, f: Vec<(u8, Value)>| {
        let mut v = vec![(0, u(0))];
        v.extend(f);
        t.us(cmd::DPTZ_RELATIVE_MOVE, v)
    };
    assert_eq!(
        t.us(cmd::DPTZ_RELATIVE_MOVE, vec![(0, u(3)), (1, i(10))]),
        Status::NOT_FOUND
    );
    // Neither delta nor zoom: one of them is needed.
    assert_eq!(mv(&mut t, vec![]), Status::INVALID_COMMAND);
    assert!(t.actions().is_empty());
    // Zoom in by half about the centre.
    assert_eq!(mv(&mut t, vec![(3, i(50))]), Status::SUCCESS);
    assert_eq!(t.dptz(), vec![(0, vp(480, 270, 1440, 810))]);
    // Move right and down.
    assert_eq!(mv(&mut t, vec![(1, i(100)), (2, i(30))]), Status::SUCCESS);
    assert_eq!(t.dptz(), vec![(0, vp(580, 300, 1540, 840))]);
    // Past the sensor's edge: back on it.
    assert_eq!(mv(&mut t, vec![(1, i(1000))]), Status::SUCCESS);
    assert_eq!(t.dptz(), vec![(0, vp(960, 300, 1920, 840))]);
    // Zoom in all the way: the least viewport, 320x180.
    assert_eq!(mv(&mut t, vec![(3, i(100))]), Status::SUCCESS);
    let v = t.dptz()[0].1;
    assert_eq!((v.width(), v.height()), (320, 180));
    // Zoom out far: no larger than the sensor.
    for _ in 0..4 {
        assert_eq!(mv(&mut t, vec![(3, i(-100))]), Status::SUCCESS);
    }
    assert_eq!(t.dptz(), vec![(0, vp(0, 0, 1920, 1080))]);
    let a = t.actions();
    assert!(matches!(a.last(), Some(Action::Viewport { stream: 0, .. })));
    // A viewport of another aspect is clipped to the stream's.
    let square = vp(0, 0, 1080, 1080);
    assert!(t.dptz()[0].1 != square);
    assert_eq!(
        t.us(
            cmd::DPTZ_SET_VIEWPORT,
            vec![(0, u(0)), (1, square.to_value())]
        ),
        Status::DYNAMIC_CONSTRAINT_ERROR
    );
}

// A camera that follows its reports: a move changes nothing until the
// camera reports it moving, and arriving; the target is the position it
// reached when it does not say. The presets are the node's and change at
// once.
// req: APP-11.3.7.1.4-001, APP-11.3.7.1.4-015
#[test]
fn a_following_camera_reports_its_moves() {
    let mut t = setup(camera().following_reports());
    let (a, c, n) = (t.a, t.c, t.n);
    let i1 = t.w.start_invoke_at(
        a,
        c,
        n,
        us::ID,
        cmd::MPTZ_SET_POSITION,
        st(vec![(0, i(20))]),
        None,
    );
    let h = t.w.node.take_commands().remove(0).1;
    assert_eq!(
        h.effects,
        vec![Effect::CameraAvSettings(Action::Move(Mptz {
            pan: Some(20),
            tilt: None,
            zoom: None
        }))]
    );
    assert_eq!(t.state(), u(0));
    let now = t.w.now;
    t.w.node.complete_command(h.ticket, Ok(()), now).unwrap();
    t.w.events_of(a, i1);
    assert_eq!(t.state(), u(0));
    assert!(t.report(us::ID, attr::MOVEMENT_STATE, u(1)));
    assert_eq!(t.state(), u(1));
    t.arrived();
    assert_eq!(t.position(), mptz(20, 0, 1).to_value());
    assert_eq!(
        t.us(cmd::MPTZ_SAVE_PRESET, vec![(1, Value::Utf8("Here".into()))]),
        Status::SUCCESS
    );
    assert_eq!(items(&t.rd(us::ID, attr::MPTZ_PRESETS)).len(), 1);
    assert!(t.w.node.take_commands().is_empty());
}
