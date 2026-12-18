//! The Closure Dimension cluster (App 5.5) end to end, alone and as the
//! panel of a closure: SetTarget and Step set the target and reach the
//! application, the panel reports where it is, and the associated Closure
//! Control cluster governs and reflects its motion (App 5.4.4, 5.5.4);
//! and the Closure, Closure Panel and Closure Controller device types
//! (DEV 8.5 to 8.7).

mod support;

use std::time::Duration;

use support::wire::*;
use support::*;
use weft_im::engine::model::Endpoint;
use weft_im::model::cluster::InstanceConfig;
use weft_im::model::common::SemanticTag;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::closure_control::{
    self as cc, current_position as cp, latch_control, main_state as ms, speed,
};
use weft_node::app::closure_dimension::{
    self as cd, Config, DimensionState, Target, attr, cmd, feature, modulation, overflow, rotation,
    translation, unit,
};
use weft_node::app::identify::{self, IdentifyType};
use weft_node::app::{Device, Effect};
use weft_node::clusters::binding::{self, BindingServer, BindingTable};
use weft_node::device_types::Violation;
use weft_node::runtime::ExposeError;
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;
const ACCEPTED_COMMAND_LIST: u32 = 0xFFF9;

const CLOSURE: u32 = 0x0230;
const PANEL: u32 = 0x0231;
const CONTROLLER: u32 = 0x023E;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    /// The panel's endpoint.
    n: u16,
    /// The closure's endpoint, when the panel is part of one.
    top: u16,
}

fn tag(namespace: u8, tag: u8) -> SemanticTag {
    SemanticTag {
        mfg_code: None,
        namespace,
        tag,
        label: None,
    }
}

fn endpoint(w: &World, d: Device, types: Vec<(u32, u16)>, parent: u16) -> Endpoint {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: types,
        parent,
        ..Default::default()
    };
    e.clusters.extend(clusters);
    e
}

fn identify() -> identify::Config {
    identify::Config {
        identify_type: IdentifyType::None,
        trigger_effect: false,
    }
}

fn world() -> (World, usize, SessionHandle) {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    (w, a, c)
}

/// A panel alone, on a vendor device type.
fn setup_device(d: Device) -> T {
    let (mut w, a, c) = world();
    let e = endpoint(&w, d, vec![(0xFFF1_0001, 1)], 0);
    let now = w.now;
    let n = w.node.expose(b"panel", e, now).unwrap();
    w.node.take_effects();
    T { w, a, c, n, top: 0 }
}

fn setup(c: Config) -> T {
    setup_device(Device::new().with_closure_dimension(c))
}

/// A Closure with this Closure Control configuration and one Closure
/// Panel with this Closure Dimension configuration, linked.
fn closure(control: cc::Config, mut panel: Config) -> T {
    let (mut w, a, c) = world();
    panel.link = Some(control.link.clone());
    let mut top = endpoint(
        &w,
        Device::new()
            .with_identify(identify())
            .with_closure_control(control),
        vec![(CLOSURE, 1)],
        0,
    );
    top.tags = vec![tag(0x44, 0)];
    let now = w.now;
    let t = w.node.expose(b"closure", top, now).unwrap();
    let mut p = endpoint(
        &w,
        Device::new().with_closure_dimension(panel),
        vec![(PANEL, 1)],
        t,
    );
    p.tags = vec![tag(0x45, 0)];
    let n = w.node.expose(b"panel", p, now).unwrap();
    w.node.take_effects();
    T { w, a, c, n, top: t }
}

fn ids(v: &Value) -> Vec<u64> {
    match v {
        Value::Array(a) => a
            .iter()
            .map(|e| match e.value {
                Value::Unsigned(n) => n,
                ref v => panic!("{v:?}"),
            })
            .collect(),
        v => panic!("{v:?}"),
    }
}

fn bv(b: bool) -> Value {
    Value::Bool(b)
}

fn state(position: Option<u64>, latch: Option<bool>, sp: Option<u64>) -> Value {
    let mut f = Vec::new();
    if let Some(p) = position {
        f.push((0, u(p)));
    }
    if let Some(l) = latch {
        f.push((1, bv(l)));
    }
    if let Some(s) = sp {
        f.push((2, u(s)));
    }
    fields(&f)
}

impl T {
    fn read_at(&mut self, n: u16, cl: u32, at: u32) -> Result<Value, Status> {
        let (a, c) = (self.a, self.c);
        self.w.read_at(a, c, n, cl, at)
    }

    fn rd(&mut self, at: u32) -> Value {
        let n = self.n;
        self.read_at(n, cd::ID, at).expect("readable")
    }

    fn main(&mut self) -> Value {
        let n = self.top;
        self.read_at(n, cc::ID, cc::attr::MAIN_STATE)
            .expect("readable")
    }

    fn invoke_at(&mut self, n: u16, cl: u32, command: u32, f: Value) -> Status {
        let (a, c) = (self.a, self.c);
        let r = self
            .w
            .invoke_timed_at(a, c, n, cl, command, f, None)
            .unwrap();
        status(&r).status
    }

    fn set_target(&mut self, f: &[(u8, Value)]) -> Status {
        let n = self.n;
        self.invoke_at(n, cd::ID, cmd::SET_TARGET, fields(f))
    }

    fn step(&mut self, f: &[(u8, Value)]) -> Status {
        let n = self.n;
        self.invoke_at(n, cd::ID, cmd::STEP, fields(f))
    }

    fn report_on(&mut self, key: &[u8], cl: u32, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(key, cl, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    fn report(&mut self, at: u32, v: Value) -> bool {
        self.report_on(b"panel", cd::ID, at, v)
    }

    fn targets(&mut self) -> Vec<Target> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::ClosureDimension(t) => Some(t),
                _ => None,
            })
            .collect()
    }

    fn reported(&mut self) -> Vec<(u32, Value)> {
        self.w.advance(Duration::ZERO);
        let a = self.a;
        self.w
            .take_attribute_reports(a)
            .into_iter()
            .flatten()
            .filter(|(p, _)| p.cluster == Some(cd::ID))
            .map(|(p, v)| (p.attribute.unwrap(), v))
            .collect()
    }
}

fn lift() -> Config {
    let mut c = Config::new(
        feature::PS | feature::LT | feature::UT | feature::LM | feature::SP | feature::TR,
    );
    c.resolution = 250;
    c.step_value = 500;
    c.unit_range = Some((0, 2400));
    c.limit_range = (500, 9500);
    c.translation_direction = translation::UPWARD;
    c.latch_control_modes = latch_control::REMOTE_LATCHING | latch_control::REMOTE_UNLATCHING;
    c
}

// The attributes of each feature, as configured; the states unknown and
// without a target until the panel reports and is told.
// req: APP-5.5.1-001, APP-5.5.5-001, APP-5.5.5.1-001, APP-5.5.5.2-001, APP-5.5.5.3-001, APP-5.5.5.4-001, APP-5.5.5.5-001, APP-5.5.5.6-001, APP-5.5.5.7-001, APP-5.5.5.8-001, APP-5.5.6.9.3-003, APP-5.5.6.9.3-004, APP-5.5.7.1-001, APP-5.5.7.1-002, APP-5.5.7.2-001, APP-5.5.7.2-002, APP-5.5.7.3-001, APP-5.5.7.4-001, APP-5.5.7.5-001, APP-5.5.7.6-001, APP-5.5.7.6.2-001, APP-5.5.7.6.2-003, APP-5.5.7.6.2-005, APP-5.5.7.6.2-007, APP-5.5.7.6.2-009, APP-5.5.7.6.2-011
#[test]
fn attributes_of_each_feature() {
    let mut t = setup(lift());
    assert_eq!(t.rd(CLUSTER_REVISION), u(1));
    assert_eq!(t.rd(FEATURE_MAP), u(0b11_1111));
    let attrs = ids(&t.rd(ATTRIBUTE_LIST));
    for a in [0, 1, 2, 3, 4, 5, 6, 7, 0xB] {
        assert!(attrs.contains(&a), "{a}");
    }
    for a in [8, 9, 0xA] {
        assert!(!attrs.contains(&a), "{a}");
    }
    assert_eq!(ids(&t.rd(ACCEPTED_COMMAND_LIST)), vec![0, 1]);
    assert_eq!(t.rd(attr::CURRENT_STATE), Value::Null);
    assert_eq!(t.rd(attr::TARGET_STATE), Value::Null);
    assert_eq!(t.rd(attr::RESOLUTION), u(250));
    assert_eq!(t.rd(attr::STEP_VALUE), u(500));
    assert_eq!(t.rd(attr::UNIT), u(unit::MILLIMETER.into()));
    assert_eq!(
        t.rd(attr::UNIT_RANGE),
        fields(&[(0, Value::Signed(0)), (1, Value::Signed(2400))])
    );
    assert_eq!(
        t.rd(attr::LIMIT_RANGE),
        fields(&[(0, u(500)), (1, u(9500))])
    );
    assert_eq!(
        t.rd(attr::TRANSLATION_DIRECTION),
        u(translation::UPWARD.into())
    );
    assert_eq!(t.rd(attr::LATCH_CONTROL_MODES), u(3));
    // Rotation.
    let mut c = Config::new(feature::PS | feature::RO);
    c.rotation_axis = rotation::TOP;
    c.overflow = overflow::INSIDE;
    let mut t = setup(c);
    assert_eq!(t.rd(attr::ROTATION_AXIS), u(rotation::TOP.into()));
    assert_eq!(t.rd(attr::OVERFLOW), u(overflow::INSIDE.into()));
    let attrs = ids(&t.rd(ATTRIBUTE_LIST));
    assert!(!attrs.contains(&7) && !attrs.contains(&0xA) && !attrs.contains(&0xB));
    // Modulation.
    let mut c = Config::new(feature::PS | feature::MD);
    c.modulation_type = modulation::OPACITY;
    let mut t = setup(c);
    assert_eq!(t.rd(attr::MODULATION_TYPE), u(modulation::OPACITY.into()));
    // Latching only: no positioning attributes nor Step.
    let mut t = setup(Config::new(feature::LT));
    let attrs = ids(&t.rd(ATTRIBUTE_LIST));
    assert!(!attrs.contains(&2) && !attrs.contains(&3));
    assert_eq!(ids(&t.rd(ACCEPTED_COMMAND_LIST)), vec![0]);
    // A unit range not set up yet is null, and the panel may report it.
    let mut c = lift();
    c.unit_range = None;
    let mut t = setup(c);
    assert_eq!(t.rd(attr::UNIT_RANGE), Value::Null);
    assert!(t.report(
        attr::UNIT_RANGE,
        fields(&[(0, Value::Signed(0)), (1, Value::Signed(1800))])
    ));
    assert_eq!(
        t.rd(attr::UNIT_RANGE),
        fields(&[(0, Value::Signed(0)), (1, Value::Signed(1800))])
    );
}

// Configurations the cluster forbids are refused: features out of
// conformance, a step or limits off the resolution, unit ranges out of
// their unit's bounds, an overflow that does not fit a centred axis.
// req: APP-5.5.5-001, APP-5.5.7.4-002, APP-5.5.7.6.1-001, APP-5.5.7.6.2-002, APP-5.5.7.6.2-008
#[test]
fn bad_configurations() {
    let w = World::new(CommissioningFlow::Standard);
    let ok = |c: Config| {
        w.node
            .device(Device::new().with_closure_dimension(c))
            .is_ok()
    };
    assert!(ok(lift()));
    assert!(!ok(Config::new(0)));
    assert!(!ok(Config::new(feature::PS)));
    assert!(!ok(Config::new(feature::PS | feature::TR | feature::RO)));
    assert!(!ok(Config::new(feature::LT | feature::TR)));
    for f in [feature::UT, feature::LM, feature::SP] {
        assert!(!ok(Config::new(feature::LT | f)));
    }
    let mut c = lift();
    c.step_value = 600;
    assert!(!ok(c));
    let mut c = lift();
    c.limit_range = (100, 9500);
    assert!(!ok(c));
    let mut c = lift();
    c.limit_range = (9500, 500);
    assert!(!ok(c));
    let mut c = lift();
    c.unit_range = Some((-1, 100));
    assert!(!ok(c));
    let mut c = lift();
    c.unit = unit::DEGREE;
    c.unit_range = Some((-90, 90));
    assert!(ok(c.clone()));
    c.unit_range = Some((-180, 181));
    assert!(!ok(c));
    let mut c = Config::new(feature::PS | feature::RO);
    c.rotation_axis = rotation::CENTERED_VERTICAL;
    c.overflow = overflow::INSIDE;
    assert!(!ok(c.clone()));
    c.overflow = overflow::LEFT_INSIDE;
    assert!(ok(c));
    // A reported unit range or limit out of bounds is refused.
    let mut t = setup(lift());
    assert!(!t.report(
        attr::UNIT_RANGE,
        fields(&[(0, Value::Signed(-5)), (1, Value::Signed(10))])
    ));
    assert!(!t.report(attr::LIMIT_RANGE, fields(&[(0, u(510)), (1, u(9000))])));
    assert!(t.report(attr::LIMIT_RANGE, fields(&[(0, u(1000)), (1, u(9000))])));
    assert_eq!(
        t.rd(attr::LIMIT_RANGE),
        fields(&[(0, u(1000)), (1, u(9000))])
    );
}

// SetTarget: a position rounded to the resolution and kept within the
// limits; fallbacks on the target; the latch guarding the position; the
// speed set in the target; a command matching the state has no effect.
// req: APP-5.5.8.1.1-001, APP-5.5.8.1.1-003, APP-5.5.8.1.1-004, APP-5.5.8.1.1-005, APP-5.5.8.1.1-006, APP-5.5.8.1.2-001, APP-5.5.8.1.2-003, APP-5.5.8.1.2-004, APP-5.5.8.1.2-005, APP-5.5.8.1.2-006, APP-5.5.8.1.3-001, APP-5.5.8.1.3-003, APP-5.5.8.1.3-004, APP-5.5.8.1.3-005, APP-5.5.8.1.3-006, APP-5.5.8.1.4-007, APP-5.5.8.1.4-008, APP-5.5.8.1.4-009, APP-5.5.7.2-005, APP-5.5.7.3-001, APP-5.5.6.9.1-001, APP-5.5.6.9.2-001, APP-5.5.6.9.3-001, APP-5.5.6.9.3-002, APP-5.5.7.2-003, APP-5.5.7.2-004
#[test]
fn set_target() {
    let mut t = setup(lift());
    // Nothing known and no target: the latch and position stay as they
    // are, only the speed is set.
    assert_eq!(t.set_target(&[(2, u(speed::LOW.into()))]), Status::SUCCESS);
    assert_eq!(
        t.rd(attr::TARGET_STATE),
        fields(&[(0, Value::Null), (1, Value::Null), (2, u(1))])
    );
    assert_eq!(
        t.targets(),
        vec![Target {
            position: None,
            latch: None,
            speed: Some(speed::LOW)
        }]
    );
    assert!(t.report(attr::CURRENT_STATE, state(Some(5000), Some(true), None)));
    assert_eq!(
        t.rd(attr::CURRENT_STATE),
        fields(&[(0, u(5000)), (1, bv(true)), (2, u(0))])
    );
    // Out of range.
    assert_eq!(t.set_target(&[(0, u(10001))]), Status::CONSTRAINT_ERROR);
    assert_eq!(t.set_target(&[(2, u(4))]), Status::CONSTRAINT_ERROR);
    assert_eq!(t.set_target(&[(1, u(1))]), Status::INVALID_COMMAND);
    // Latched: no move unless unlatched with it.
    assert_eq!(t.set_target(&[(0, u(3000))]), Status::INVALID_IN_STATE);
    assert_eq!(
        t.set_target(&[(0, u(3000)), (1, bv(true))]),
        Status::INVALID_IN_STATE
    );
    assert!(t.targets().is_empty());
    // Rounded to the resolution of 2.50%.
    assert_eq!(
        t.set_target(&[(0, u(3130)), (1, bv(false)), (2, u(speed::HIGH.into()))]),
        Status::SUCCESS
    );
    assert_eq!(
        t.rd(attr::TARGET_STATE),
        fields(&[(0, u(3250)), (1, bv(false)), (2, u(3))])
    );
    assert_eq!(
        t.targets(),
        vec![Target {
            position: Some(3250),
            latch: Some(false),
            speed: Some(speed::HIGH)
        }]
    );
    // Within the limits.
    assert_eq!(
        t.set_target(&[(0, u(9900)), (1, bv(false))]),
        Status::SUCCESS
    );
    assert_eq!(
        t.targets(),
        vec![Target {
            position: Some(9500),
            latch: Some(false),
            speed: Some(speed::AUTO)
        }]
    );
    // Fallbacks: position and latch from the target.
    assert!(t.report(attr::CURRENT_STATE, state(Some(5000), Some(false), None)));
    assert_eq!(
        t.set_target(&[(2, u(speed::MEDIUM.into()))]),
        Status::SUCCESS
    );
    assert_eq!(
        t.targets(),
        vec![Target {
            position: Some(9500),
            latch: Some(false),
            speed: Some(speed::MEDIUM)
        }]
    );
    // Arrived and unlatched: a command for the same changes nothing.
    assert!(t.report(attr::CURRENT_STATE, state(Some(9500), Some(false), Some(2))));
    assert_eq!(
        t.set_target(&[(0, u(9500)), (1, bv(false)), (2, u(2))]),
        Status::SUCCESS
    );
    assert!(t.targets().is_empty());
    // A latch without remote latching is refused.
    let mut c = lift();
    c.latch_control_modes = latch_control::REMOTE_UNLATCHING;
    let mut t = setup(c);
    assert!(t.report(attr::CURRENT_STATE, state(Some(5000), Some(false), None)));
    assert_eq!(t.set_target(&[(1, bv(true))]), Status::INVALID_IN_STATE);
    assert_eq!(t.set_target(&[(1, bv(false))]), Status::SUCCESS);
    // Reported positions are on the resolution too; a speed out of range
    // is refused.
    assert!(t.report(attr::CURRENT_STATE, state(Some(5100), None, None)));
    assert_eq!(
        support::field(&t.rd(attr::CURRENT_STATE), 0),
        Some(&u(5000))
    );
    assert!(!t.report(attr::CURRENT_STATE, state(Some(10001), None, None)));
    assert!(!t.report(attr::CURRENT_STATE, state(None, None, Some(4))));
}

// Fields of unsupported features are ignored, whatever their values.
// req: APP-5.5.8.1.1-002, APP-5.5.8.1.2-002, APP-5.5.8.1.3-002, APP-5.5.8.1.4-002, APP-5.5.8.1.4-003, APP-5.5.8.1.4-004, APP-5.5.8.1.4-005, APP-5.5.8.1.4-006
#[test]
fn unsupported_fields_are_ignored() {
    let mut c = Config::new(feature::LT);
    c.latch_control_modes = latch_control::REMOTE_LATCHING | latch_control::REMOTE_UNLATCHING;
    let mut t = setup(c);
    assert_eq!(
        t.set_target(&[(0, u(60000)), (1, bv(false)), (2, u(9))]),
        Status::SUCCESS
    );
    assert_eq!(
        t.targets(),
        vec![Target {
            position: None,
            latch: Some(false),
            speed: None
        }]
    );
    assert_eq!(t.rd(attr::TARGET_STATE), fields(&[(1, bv(false))]));
    let mut t = setup(Config::new(feature::PS | feature::TR));
    assert_eq!(
        t.set_target(&[(0, u(2000)), (1, bv(true)), (2, u(9))]),
        Status::SUCCESS
    );
    assert_eq!(t.rd(attr::TARGET_STATE), fields(&[(0, u(2000))]));
}

// Step: from where the panel is by steps of StepValue, within 0 and 100%
// or the limits; the speed set if given; refused latched or with the
// position unknown.
// req: APP-5.5.8.1.5.1-001, APP-5.5.8.1.5.1-002, APP-5.5.8.1.5.1-003, APP-5.5.8.1.5.1-004, APP-5.5.8.1.5.1-006, APP-5.5.8.1.5.1-007, APP-5.5.8.1.5.1-008, APP-5.5.8.1.5.1-009, APP-5.5.8.1.5.1-010, APP-5.5.8.1.5.1-011, APP-5.5.7.4-001
#[test]
fn step() {
    let mut t = setup(lift());
    assert_eq!(t.step(&[(0, u(1)), (1, u(1))]), Status::INVALID_IN_STATE);
    assert_eq!(t.step(&[(0, u(1)), (1, u(0))]), Status::CONSTRAINT_ERROR);
    assert_eq!(t.step(&[(0, u(2)), (1, u(1))]), Status::CONSTRAINT_ERROR);
    assert!(t.report(attr::CURRENT_STATE, state(Some(5000), Some(true), None)));
    assert_eq!(t.step(&[(0, u(1)), (1, u(1))]), Status::INVALID_IN_STATE);
    assert!(t.report(attr::CURRENT_STATE, state(Some(5000), Some(false), None)));
    assert_eq!(
        t.step(&[(0, u(1)), (1, u(3)), (2, u(speed::HIGH.into()))]),
        Status::SUCCESS
    );
    assert_eq!(support::field(&t.rd(attr::TARGET_STATE), 0), Some(&u(6500)));
    assert_eq!(support::field(&t.rd(attr::TARGET_STATE), 2), Some(&u(3)));
    assert_eq!(
        t.targets(),
        vec![Target {
            position: Some(6500),
            latch: None,
            speed: Some(speed::HIGH)
        }]
    );
    // To the limit, the speed left as it was.
    assert_eq!(t.step(&[(0, u(1)), (1, u(100))]), Status::SUCCESS);
    assert_eq!(
        t.rd(attr::TARGET_STATE),
        fields(&[(0, u(9500)), (1, Value::Null), (2, u(3))])
    );
    assert_eq!(t.step(&[(0, u(0)), (1, u(65535))]), Status::SUCCESS);
    assert_eq!(support::field(&t.rd(attr::TARGET_STATE), 0), Some(&u(500)));
    // Without Limitation: 0 and 100%.
    let mut t = setup(Config::new(feature::PS | feature::TR));
    assert!(t.report(attr::CURRENT_STATE, state(Some(5000), None, None)));
    assert_eq!(t.step(&[(0, u(1)), (1, u(80))]), Status::SUCCESS);
    assert_eq!(t.rd(attr::TARGET_STATE), fields(&[(0, u(10000))]));
    assert_eq!(t.step(&[(0, u(0)), (1, u(80)), (2, u(9))]), Status::SUCCESS);
    assert_eq!(t.rd(attr::TARGET_STATE), fields(&[(0, u(0))]));
}

// CurrentState is reported at once when it becomes known or unknown,
// when its latch or speed changes or the target is reached, and a
// position that merely moves at most every five seconds.
// req: APP-5.5.7.1-002, APP-5.5.7.1-003
#[test]
fn current_state_reporting() {
    let mut t = setup(lift());
    let (a, c, n) = (t.a, t.c, t.n);
    t.w.subscribe_attributes(
        a,
        c,
        vec![AttributePath::new(n, cd::ID, attr::CURRENT_STATE)],
        3600,
    )
    .expect("subscribed");
    t.w.take_attribute_reports(a);
    assert!(t.report(attr::CURRENT_STATE, state(Some(1000), Some(false), None)));
    assert_eq!(t.reported().len(), 1);
    assert_eq!(t.set_target(&[(0, u(5000))]), Status::SUCCESS);
    t.w.advance(Duration::from_secs(1));
    assert!(t.report(attr::CURRENT_STATE, state(Some(2000), Some(false), None)));
    assert!(t.reported().is_empty());
    t.w.advance(Duration::from_secs(1));
    assert!(t.report(attr::CURRENT_STATE, state(Some(3000), Some(false), None)));
    assert!(t.reported().is_empty());
    // Five seconds after the last: the latest position.
    t.w.advance(Duration::from_secs(3));
    let r = t.reported();
    assert_eq!(r.len(), 1);
    assert_eq!(support::field(&r[0].1, 0), Some(&u(3000)));
    // The target reached: at once.
    t.w.advance(Duration::from_secs(1));
    assert!(t.report(attr::CURRENT_STATE, state(Some(5000), Some(false), None)));
    assert_eq!(t.reported().len(), 1);
    // Latch and speed changes: at once.
    assert!(t.report(attr::CURRENT_STATE, state(Some(5000), Some(true), None)));
    assert_eq!(t.reported().len(), 1);
    assert!(t.report(attr::CURRENT_STATE, state(Some(5000), Some(true), Some(1))));
    assert_eq!(t.reported().len(), 1);
    // Position unknown and known again; the whole state unknown.
    assert!(t.report(attr::CURRENT_STATE, state(None, Some(true), Some(1))));
    assert_eq!(t.reported().len(), 1);
    assert!(t.report(attr::CURRENT_STATE, state(Some(4000), Some(true), Some(1))));
    assert_eq!(t.reported().len(), 1);
    assert!(t.report(attr::CURRENT_STATE, Value::Null));
    assert_eq!(t.reported(), vec![(attr::CURRENT_STATE, Value::Null)]);
}

// A Closure with one panel: the panel refuses to move while the closure
// is in a state that forbids motion; its motion shows in the closure's
// MainState until it arrives; a Stop of the closure stops it where it is;
// a MoveTo of the closure waits for the panel's report.
// req: APP-5.4.4-001, APP-5.5.4-001, APP-5.5.8.1.4-001, APP-5.5.8.1.5.1-005, DEV-8.5.4-003, DEV-8.5.4-004, DEV-8.5.4-005, APP-5.4.9.2-001
#[test]
fn a_closure_and_its_panel() {
    let mut control =
        cc::Config::new(cc::feature::PS | cc::feature::CL | cc::feature::PT | cc::feature::MO);
    control.current = Some(cc::CurrentState {
        position: Some(cp::FULLY_CLOSED),
        latch: None,
        speed: 0,
        secure: None,
    });
    let mut t = closure(control, Config::new(feature::PS | feature::TR));
    assert!(t.report(attr::CURRENT_STATE, state(Some(10000), None, None)));
    let top = t.top;
    for s in [
        ms::DISENGAGED,
        ms::PROTECTED,
        ms::CALIBRATING,
        ms::SETUP_REQUIRED,
        ms::ERROR,
    ] {
        assert!(t.report_on(b"closure", cc::ID, cc::attr::MAIN_STATE, u(s.into())));
        assert_eq!(t.set_target(&[(0, u(0))]), Status::INVALID_IN_STATE);
        assert_eq!(t.step(&[(0, u(0)), (1, u(1))]), Status::INVALID_IN_STATE);
    }
    assert!(t.report_on(
        b"closure",
        cc::ID,
        cc::attr::MAIN_STATE,
        u(ms::STOPPED.into())
    ));
    // The panel moves: the closure is moving until it arrives.
    assert_eq!(t.set_target(&[(0, u(0))]), Status::SUCCESS);
    assert_eq!(t.main(), u(ms::MOVING.into()));
    assert!(t.report(attr::CURRENT_STATE, state(Some(4000), None, None)));
    assert_eq!(t.main(), u(ms::MOVING.into()));
    assert!(t.report(attr::CURRENT_STATE, state(Some(0), None, None)));
    assert_eq!(t.main(), u(ms::STOPPED.into()));
    // The closure tells it reached the open position too.
    assert!(t.report_on(
        b"closure",
        cc::ID,
        cc::attr::OVERALL_CURRENT_STATE,
        fields(&[(0, u(cp::FULLY_OPENED.into()))])
    ));
    // Moving again, then the closure is stopped: the panel's target is
    // where it stopped.
    assert_eq!(t.set_target(&[(0, u(8000))]), Status::SUCCESS);
    assert!(t.report(attr::CURRENT_STATE, state(Some(3000), None, None)));
    assert_eq!(t.main(), u(ms::MOVING.into()));
    assert_eq!(
        t.invoke_at(top, cc::ID, cc::cmd::STOP, fields(&[])),
        Status::SUCCESS
    );
    assert_eq!(t.main(), u(ms::STOPPED.into()));
    assert_eq!(t.rd(attr::TARGET_STATE), fields(&[(0, u(3000))]));
    // The closure is told to close: it moves until the panel and the
    // closure report they are there.
    assert_eq!(
        t.invoke_at(top, cc::ID, cc::cmd::MOVE_TO, fields(&[(0, u(0))])),
        Status::SUCCESS
    );
    assert_eq!(t.main(), u(ms::MOVING.into()));
    // The application sends the panel down.
    assert!(t.report(attr::TARGET_STATE, state(Some(10000), None, None)));
    assert!(t.report_on(
        b"closure",
        cc::ID,
        cc::attr::OVERALL_CURRENT_STATE,
        fields(&[(0, u(cp::FULLY_CLOSED.into()))])
    ));
    assert_eq!(t.main(), u(ms::MOVING.into()));
    assert!(t.report(attr::CURRENT_STATE, state(Some(10000), None, None)));
    assert_eq!(t.main(), u(ms::STOPPED.into()));
    let completed =
        t.w.node
            .engine
            .events
            .records()
            .filter(|r| r.endpoint == top && r.event == cc::event::MOVEMENT_COMPLETED)
            .count();
    assert_eq!(completed, 3);
}

// On a device that follows its thing's reports, SetTarget goes to the
// thing and TargetState is what the thing reports.
// req: APP-5.5.8.1.1-001
#[test]
fn a_following_panel() {
    let mut t = setup_device(
        Device::new()
            .with_closure_dimension(Config::new(feature::PS | feature::TR))
            .following_reports(),
    );
    let (a, c, n) = (t.a, t.c, t.n);
    let i =
        t.w.start_timed_invoke_at(a, c, n, cd::ID, cmd::SET_TARGET, fields(&[(0, u(2500))]));
    let cmds = t.w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    assert_eq!(
        cmds[0].1.effects,
        vec![Effect::ClosureDimension(Target {
            position: Some(2500),
            latch: None,
            speed: None
        })]
    );
    assert_eq!(t.rd(attr::TARGET_STATE), Value::Null);
    assert!(t.report(attr::TARGET_STATE, state(Some(2500), None, None)));
    let now = t.w.now;
    assert!(
        t.w.node
            .complete_command(cmds[0].1.ticket, Ok(()), now)
            .unwrap()
    );
    assert!(t.w.events_of(a, i).into_iter().any(|e| {
        matches!(e, weft_im::engine::client::ClientEvent::InvokeResponse(_, r)
            if support::status(&r).status == Status::SUCCESS)
    }));
    assert_eq!(t.rd(attr::TARGET_STATE), fields(&[(0, u(2500))]));
}

fn violations(w: &mut World, key: &[u8], e: Endpoint) -> Vec<Violation> {
    let now = w.now;
    match w.node.expose(key, e, now) {
        Err(ExposeError::DeviceType(v)) => v,
        Ok(_) => Vec::new(),
        Err(e) => panic!("{e:?}"),
    }
}

// The Closure and Closure Panel device types: their clusters, the tags
// that say what they are, and a panel only as part of a closure; the
// Closure Controller's client clusters.
// req: DEV-8.5.1-001, DEV-8.5.5-001, DEV-8.5.5-T001, DEV-8.5.5-T002, DEV-8.5.5-T003, DEV-8.5.5-T004, DEV-8.5.6-001, DEV-8.5.6-002, DEV-8.5.6-003, DEV-8.5.6-T001, DEV-8.6-001, DEV-8.6-002, DEV-8.6.3-001, DEV-8.6.3-002, DEV-8.6.3-T001, DEV-8.6.3-T002, DEV-8.6.3-T003, DEV-8.6.4-001, DEV-8.6.4-002, DEV-8.6.4-003, DEV-8.6.4-T001, DEV-8.7.6-001, DEV-8.7.6-T001, DEV-8.7.6-T002, DEV-8.7.6-T003
#[test]
fn closure_device_types() {
    let (mut w, _, _) = world();
    let control = || cc::Config::new(cc::feature::PS);
    let dim = || Config::new(feature::PS | feature::TR);
    let top = |w: &World, d: Device, tags: Vec<SemanticTag>| {
        let mut e = endpoint(w, d, vec![(CLOSURE, 1)], 0);
        e.tags = tags;
        e
    };
    let full = || {
        Device::new()
            .with_identify(identify())
            .with_closure_control(control())
    };
    // Identify and Closure Control are mandatory.
    let e = top(
        &w,
        Device::new().with_closure_control(control()),
        vec![tag(0x44, 0)],
    );
    assert!(violations(&mut w, b"c", e).contains(&Violation::Cluster {
        device_type: CLOSURE,
        cluster: 0x0003,
        server: true
    }));
    let e = top(
        &w,
        Device::new().with_identify(identify()),
        vec![tag(0x44, 0)],
    );
    assert!(violations(&mut w, b"c", e).contains(&Violation::Cluster {
        device_type: CLOSURE,
        cluster: cc::ID,
        server: true
    }));
    // Window Covering and Closure Dimension are not allowed beside it.
    let wc = weft_node::app::window_covering::Config::roller_shade();
    let e = top(&w, full().with_window_covering(wc), vec![tag(0x44, 0)]);
    assert!(
        violations(&mut w, b"c", e).contains(&Violation::DisallowedCluster {
            device_type: CLOSURE,
            cluster: 0x0102,
            server: true
        })
    );
    let e = top(&w, full().with_closure_dimension(dim()), vec![tag(0x44, 0)]);
    assert!(
        violations(&mut w, b"c", e).contains(&Violation::DisallowedCluster {
            device_type: CLOSURE,
            cluster: cd::ID,
            server: true
        })
    );
    // Exactly one Closure tag, no Closure Panel tag; TagList is
    // mandatory.
    for (tags, ns) in [
        (vec![], 0x44),
        (vec![tag(0x44, 0), tag(0x44, 1)], 0x44),
        (vec![tag(0x44, 0), tag(0x45, 0)], 0x45),
    ] {
        let e = top(&w, full(), tags);
        let v = violations(&mut w, b"c", e);
        assert!(
            v.contains(&Violation::NamespaceTags {
                device_type: CLOSURE,
                namespace: ns
            }),
            "{v:?}"
        );
    }
    let e = top(&w, full(), vec![]);
    assert!(violations(&mut w, b"c", e).contains(&Violation::Element {
        device_type: CLOSURE,
        cluster: 0x001D,
        name: "TagList"
    }));
    // A panel with no Closure above it.
    let mut p = endpoint(
        &w,
        Device::new().with_closure_dimension(dim()),
        vec![(PANEL, 1)],
        0,
    );
    p.tags = vec![tag(0x45, 0)];
    assert_eq!(
        violations(&mut w, b"p", p),
        vec![Violation::Parent {
            device_type: PANEL,
            parent: CLOSURE
        }]
    );
    // The closure, then its panels.
    let e = top(&w, full(), vec![tag(0x44, 0), tag(0x46, 0)]);
    let now = w.now;
    let n = w.node.expose(b"c", e, now).unwrap();
    let panel = |w: &World, d: Device, tags: Vec<SemanticTag>| {
        let mut p = endpoint(w, d, vec![(PANEL, 1)], n);
        p.tags = tags;
        p
    };
    let p = panel(&w, Device::new(), vec![tag(0x45, 0)]);
    assert!(violations(&mut w, b"p", p).contains(&Violation::Cluster {
        device_type: PANEL,
        cluster: cd::ID,
        server: true
    }));
    let p = panel(
        &w,
        Device::new()
            .with_closure_dimension(dim())
            .with_closure_control(control()),
        vec![tag(0x45, 0)],
    );
    assert!(
        violations(&mut w, b"p", p).contains(&Violation::DisallowedCluster {
            device_type: PANEL,
            cluster: cc::ID,
            server: true
        })
    );
    let p = panel(
        &w,
        Device::new()
            .with_closure_dimension(dim())
            .with_window_covering(weft_node::app::window_covering::Config::roller_shade()),
        vec![tag(0x45, 0)],
    );
    assert!(
        violations(&mut w, b"p", p).contains(&Violation::DisallowedCluster {
            device_type: PANEL,
            cluster: 0x0102,
            server: true
        })
    );
    for (tags, ns) in [
        (vec![], 0x45),
        (vec![tag(0x45, 0), tag(0x45, 1)], 0x45),
        (vec![tag(0x45, 0), tag(0x44, 0)], 0x44),
    ] {
        let p = panel(&w, Device::new().with_closure_dimension(dim()), tags);
        assert!(
            violations(&mut w, b"p", p).contains(&Violation::NamespaceTags {
                device_type: PANEL,
                namespace: ns
            })
        );
    }
    let p = panel(
        &w,
        Device::new().with_closure_dimension(dim()),
        vec![tag(0x45, 0)],
    );
    assert!(violations(&mut w, b"p", p).is_empty());
    let p = panel(
        &w,
        Device::new().with_closure_dimension(dim()),
        vec![tag(0x45, 1)],
    );
    assert!(violations(&mut w, b"p2", p).is_empty());
    // The Closure Controller: Closure Control client mandatory, Identify
    // and Closure Dimension clients optional.
    // With client clusters, an endpoint has a Binding (DEV 1.1).
    let controller = |clients: &[u32]| {
        let server = BindingServer::new(
            BindingTable::default(),
            clients.iter().copied().collect(),
            3,
            9,
        );
        let b = weft_node::clusters::cluster(&binding::DEF, &InstanceConfig::default(), server)
            .unwrap();
        let mut e = Endpoint {
            device_types: vec![(CONTROLLER, 2)],
            client_clusters: clients.iter().copied().collect(),
            ..Default::default()
        };
        e.clusters.insert(binding::ID, b);
        e
    };
    assert!(
        violations(&mut w, b"k", controller(&[0x0003, cd::ID])).contains(&Violation::Cluster {
            device_type: CONTROLLER,
            cluster: cc::ID,
            server: false
        })
    );
    let v = violations(&mut w, b"k", controller(&[cc::ID]));
    assert!(v.is_empty(), "{v:?}");
    let now = w.now;
    w.node.withdraw(b"k", now).unwrap();
    let v = violations(&mut w, b"k2", controller(&[0x0003, cc::ID, cd::ID]));
    assert!(v.is_empty(), "{v:?}");
}

// The default speed shows until one is asked for, and a speed asked
// for does not change it.
// req: APP-5.5.6.9.3-002, APP-5.5.8.1.3-007
#[test]
fn default_speed() {
    let mut c = lift();
    c.default_speed = speed::MEDIUM;
    c.current = Some(DimensionState {
        position: Some(1000),
        latch: Some(false),
        speed: speed::MEDIUM,
    });
    let mut t = setup(c);
    assert_eq!(support::field(&t.rd(attr::CURRENT_STATE), 2), Some(&u(2)));
    assert_eq!(
        t.set_target(&[(0, u(2000)), (2, u(speed::HIGH.into()))]),
        Status::SUCCESS
    );
    assert_eq!(support::field(&t.rd(attr::TARGET_STATE), 2), Some(&u(3)));
    // The panel says where it is but not how fast: the default.
    assert!(t.report(attr::CURRENT_STATE, state(Some(2000), Some(false), None)));
    assert_eq!(support::field(&t.rd(attr::CURRENT_STATE), 2), Some(&u(2)));
}

// A MoveTo of the closure to where it already is, while a panel moves,
// stops the panel too: the closure stays Stopped and the panel's target
// is where it stands.
// req: APP-5.4.8.2.4-010, APP-5.4.4-001, APP-5.5.4-001
#[test]
fn a_matching_move_stops_the_panels() {
    let mut control = cc::Config::new(cc::feature::PS);
    control.current = Some(cc::CurrentState {
        position: Some(cp::FULLY_CLOSED),
        latch: None,
        speed: 0,
        secure: None,
    });
    let mut t = closure(control, Config::new(feature::PS | feature::TR));
    assert!(t.report(attr::CURRENT_STATE, state(Some(10000), None, None)));
    assert_eq!(t.set_target(&[(0, u(0))]), Status::SUCCESS);
    assert!(t.report(attr::CURRENT_STATE, state(Some(6000), None, None)));
    assert_eq!(t.main(), u(ms::MOVING.into()));
    let top = t.top;
    assert_eq!(
        t.invoke_at(top, cc::ID, cc::cmd::MOVE_TO, fields(&[(0, u(0))])),
        Status::SUCCESS
    );
    t.w.pump();
    assert_eq!(t.main(), u(ms::STOPPED.into()));
    assert_eq!(t.rd(attr::TARGET_STATE), fields(&[(0, u(6000))]));
    assert!(
        t.w.node
            .take_effects()
            .into_iter()
            .any(|(_, e)| e == Effect::ClosureControl(cc::Action::Stop))
    );
}
