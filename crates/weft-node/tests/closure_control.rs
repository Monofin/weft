//! The Closure Control cluster (App 5.4) end to end: MoveTo, Stop and
//! Calibrate run the MainState machine and reach the application as
//! actions, the thing reports its state, errors and countdown, and the
//! events follow.

mod support;

use std::time::Duration;

use support::wire::*;
use support::*;
use weft_im::engine::model::Endpoint;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::closure_control::{
    self as cc, Action, Config, CurrentState, attr, cmd, current_position as cp, event, feature,
    latch_control, main_state as ms, speed, target_position as tp,
};
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;
const ACCEPTED_COMMAND_LIST: u32 = 0xFFF9;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn expose(w: &mut World, d: Device) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(b"gate", e, now).unwrap()
}

fn setup_device(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c0) = w.commission(a, NODE);
    let n = expose(&mut w, d);
    w.node.take_effects();
    T { w, a, c: c0, n }
}

fn setup(c: Config) -> T {
    setup_device(Device::new().with_closure_control(c))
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

fn list(items: &[u64]) -> Value {
    Value::Array(items.iter().map(|n| Element::anonymous(u(*n))).collect())
}

fn bv(b: bool) -> Value {
    Value::Bool(b)
}

/// An OverallCurrentState as the thing reports it.
fn current(position: Option<u8>, latch: Option<bool>, sp: Option<u8>) -> Value {
    let mut f = Vec::new();
    if let Some(p) = position {
        f.push((0, u(p.into())));
    }
    if let Some(l) = latch {
        f.push((1, bv(l)));
    }
    if let Some(s) = sp {
        f.push((2, u(s.into())));
    }
    fields(&f)
}

impl T {
    fn read(&mut self, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, cc::ID, at)
    }

    fn rd(&mut self, at: u32) -> Value {
        self.read(at).expect("readable")
    }

    fn main(&mut self) -> u64 {
        match self.rd(attr::MAIN_STATE) {
            Value::Unsigned(n) => n,
            v => panic!("{v:?}"),
        }
    }

    fn field(&mut self, at: u32, tag: u8) -> Option<Value> {
        support::field(&self.rd(at), tag).cloned()
    }

    fn invoke(&mut self, command: u32, f: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self
            .w
            .invoke_timed_at(a, c, n, cc::ID, command, f, None)
            .unwrap();
        status(&r).status
    }

    fn move_to(&mut self, f: &[(u8, Value)]) -> Status {
        self.invoke(cmd::MOVE_TO, fields(f))
    }

    fn report(&mut self, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"gate", cc::ID, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    fn actions(&mut self) -> Vec<Action> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::ClosureControl(a) => Some(a),
                _ => None,
            })
            .collect()
    }

    fn events(&self) -> Vec<(u32, Value)> {
        self.w
            .node
            .engine
            .events
            .records()
            .filter(|r| r.endpoint == self.n && r.cluster == cc::ID)
            .map(|r| (r.event, r.data.clone()))
            .collect()
    }

    fn subscribe(&mut self, attrs: &[u32]) {
        let paths = attrs
            .iter()
            .map(|at| AttributePath::new(self.n, cc::ID, *at))
            .collect();
        let (a, c) = (self.a, self.c);
        self.w
            .subscribe_attributes(a, c, paths, 3600)
            .expect("subscribed");
        self.w.take_attribute_reports(a);
    }

    fn reported(&mut self) -> Vec<(u32, Value)> {
        self.w.advance(Duration::ZERO);
        let a = self.a;
        self.w
            .take_attribute_reports(a)
            .into_iter()
            .flatten()
            .filter(|(p, _)| p.cluster == Some(cc::ID))
            .map(|(p, v)| (p.attribute.unwrap(), v))
            .collect()
    }
}

fn gate() -> Config {
    let mut c = Config::new(
        feature::PS
            | feature::LT
            | feature::SP
            | feature::VT
            | feature::PD
            | feature::CL
            | feature::PT
            | feature::MO,
    );
    c.latch_control_modes = latch_control::REMOTE_LATCHING | latch_control::REMOTE_UNLATCHING;
    c
}

// Every feature: the revision, the attributes and commands they bring,
// the state unknown and no target until the closure reports and is told.
// req: APP-5.4.1-001, APP-5.4.5-001, APP-5.4.5.1-001, APP-5.4.5.2-001, APP-5.4.5.4-001, APP-5.4.5.4.4-001, APP-5.4.5.4.4-002, APP-5.4.5.4.4-003, APP-5.4.5.4.4-004, APP-5.4.5.4.4-005, APP-5.4.7.2-001, APP-5.4.7.2.1-001, APP-5.4.7.2.1-002, APP-5.4.7.2.1-005, APP-5.4.7.2.1-007, APP-5.4.7.2.1-008, APP-5.4.6.1.1-024, APP-5.4.6.1.1-025
#[test]
fn every_feature() {
    let mut t = setup(gate());
    assert_eq!(t.rd(CLUSTER_REVISION), u(1));
    assert_eq!(t.rd(FEATURE_MAP), u(0x1FB));
    let attrs = ids(&t.rd(ATTRIBUTE_LIST));
    for a in 0..=5 {
        assert!(attrs.contains(&a), "{a}");
    }
    assert_eq!(ids(&t.rd(ACCEPTED_COMMAND_LIST)), vec![0, 1, 2]);
    assert_eq!(t.main(), u64::from(ms::STOPPED));
    assert_eq!(t.rd(attr::CURRENT_ERROR_LIST), list(&[]));
    assert_eq!(t.rd(attr::OVERALL_CURRENT_STATE), Value::Null);
    assert_eq!(t.rd(attr::OVERALL_TARGET_STATE), Value::Null);
    assert_eq!(t.rd(attr::COUNTDOWN_TIME), Value::Null);
    assert_eq!(t.rd(attr::LATCH_CONTROL_MODES), u(3));
    // Latching only: no countdown, no Calibrate.
    let mut t = setup(Config::new(feature::LT));
    let attrs = ids(&t.rd(ATTRIBUTE_LIST));
    assert!(!attrs.contains(&0) && attrs.contains(&5));
    assert_eq!(ids(&t.rd(ACCEPTED_COMMAND_LIST)), vec![0, 1]);
    assert_eq!(t.rd(attr::LATCH_CONTROL_MODES), u(0));
    assert_eq!(
        t.read(attr::COUNTDOWN_TIME),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    // Positioning only: no LatchControlModes.
    let mut t = setup(Config::new(feature::PS));
    assert!(!ids(&t.rd(ATTRIBUTE_LIST)).contains(&5));
}

// Feature combinations the cluster forbids are refused.
// req: APP-5.4.5-001, APP-5.4.5.3-002
#[test]
fn feature_conformance() {
    let w = World::new(CommissioningFlow::Standard);
    let ok = |c: Config| w.node.device(Device::new().with_closure_control(c)).is_ok();
    assert!(ok(gate()));
    assert!(!ok(Config::new(0)));
    assert!(!ok(Config::new(feature::PS | feature::IS | feature::SP)));
    assert!(!ok(Config::new(feature::LT | feature::SP)));
    for f in [feature::VT, feature::PD, feature::CL] {
        assert!(!ok(Config::new(feature::LT | f)));
        assert!(ok(Config::new(feature::PS | f)));
    }
    let mut c = Config::new(feature::PS);
    c.latch_control_modes = 1;
    assert!(!ok(c));
    let mut c = Config::new(feature::PS);
    c.main_state = ms::CALIBRATING;
    assert!(!ok(c));
    let mut c = Config::new(feature::PS);
    c.current = Some(CurrentState {
        position: Some(cp::OPENED_FOR_VENTILATION),
        latch: None,
        speed: 0,
        secure: None,
    });
    assert!(!ok(c));
}

// A latched gate: MoveTo needs a timed invoke and an unlatch to move;
// the target, speed, countdown and MainState follow the command, and the
// motion ends when the gate reports it arrived.
// req: APP-5.4.8.2-001, APP-5.4.8.2.1-001, APP-5.4.8.2.2-001, APP-5.4.8.2.3-001, APP-5.4.8.2.3-004, APP-5.4.8.2.4-007, APP-5.4.8.2.4-008, APP-5.4.8.2.4-009, APP-5.4.8.2.4-011, APP-5.4.6.1.1-004, APP-5.4.6.1.1-005, APP-5.4.6.1.1-006, APP-5.4.6.1.1-009, APP-5.4.6.1.1-010, APP-5.4.6.1.1-011, APP-5.4.6.1.1-012, APP-5.4.6.1.1-013, APP-5.4.6.1.1-014, APP-5.4.6.1.1-015, APP-5.4.6.1.1-016, APP-5.4.6.1.1-017, APP-5.4.6.1.1-018, APP-5.4.6.1.1-020, APP-5.4.6.1.1-022, APP-5.4.6.1.1-023, APP-5.4.7.2.1-004, APP-5.4.7.2.1-006, APP-5.4.7.1-001, APP-5.4.9.2-001, APP-5.4.9.4-001, APP-5.4.9.4-002
#[test]
fn move_a_latched_gate() {
    let mut t = setup(gate());
    // Unknown state: the fields are null and SecureState too.
    assert!(t.report(attr::OVERALL_CURRENT_STATE, fields(&[])));
    assert_eq!(
        t.rd(attr::OVERALL_CURRENT_STATE),
        fields(&[
            (0, Value::Null),
            (1, Value::Null),
            (2, u(0)),
            (3, Value::Null)
        ])
    );
    assert!(t.events().is_empty());
    // Closed and latched: secure.
    assert!(t.report(
        attr::OVERALL_CURRENT_STATE,
        current(Some(cp::FULLY_CLOSED), Some(true), None)
    ));
    assert_eq!(t.field(attr::OVERALL_CURRENT_STATE, 3), Some(bv(true)));
    assert_eq!(
        t.events(),
        vec![(event::SECURE_STATE_CHANGED, fields(&[(0, bv(true))]))]
    );
    // MoveTo is a timed command.
    let (a, c, n) = (t.a, t.c, t.n);
    let f = fields(&[(0, u(tp::MOVE_TO_FULLY_OPEN.into()))]);
    let r =
        t.w.invoke_at(a, c, n, cc::ID, cmd::MOVE_TO, f, None)
            .unwrap();
    assert_eq!(status(&r).status, Status::NEEDS_TIMED_INTERACTION);
    // Latched, it does not move unless unlatched with it.
    assert_eq!(
        t.move_to(&[(0, u(tp::MOVE_TO_FULLY_OPEN.into()))]),
        Status::INVALID_IN_STATE
    );
    assert_eq!(
        t.move_to(&[(0, u(tp::MOVE_TO_FULLY_OPEN.into())), (1, bv(true))]),
        Status::INVALID_IN_STATE
    );
    assert!(t.actions().is_empty());
    assert_eq!(t.main(), u64::from(ms::STOPPED));
    assert_eq!(
        t.move_to(&[
            (0, u(tp::MOVE_TO_FULLY_OPEN.into())),
            (1, bv(false)),
            (2, u(speed::HIGH.into()))
        ]),
        Status::SUCCESS
    );
    assert_eq!(
        t.actions(),
        vec![Action::MoveTo {
            position: Some(tp::MOVE_TO_FULLY_OPEN),
            latch: Some(false),
            speed: Some(speed::HIGH)
        }]
    );
    assert_eq!(
        t.rd(attr::OVERALL_TARGET_STATE),
        fields(&[(0, u(1)), (1, bv(false)), (2, u(3))])
    );
    assert_eq!(t.main(), u64::from(ms::MOVING));
    // The speed shows at once; the time it takes is the gate's to say.
    assert_eq!(t.field(attr::OVERALL_CURRENT_STATE, 2), Some(u(3)));
    assert_eq!(t.rd(attr::COUNTDOWN_TIME), Value::Null);
    assert!(t.report(attr::COUNTDOWN_TIME, u(30)));
    t.w.advance(Duration::from_secs(10));
    assert_eq!(t.rd(attr::COUNTDOWN_TIME), u(20));
    // Unlatched, partly open: no longer secure.
    assert!(t.report(
        attr::OVERALL_CURRENT_STATE,
        current(Some(cp::PARTIALLY_OPENED), Some(false), Some(3))
    ));
    assert_eq!(t.field(attr::OVERALL_CURRENT_STATE, 3), Some(bv(false)));
    assert_eq!(t.main(), u64::from(ms::MOVING));
    // There: the motion completes, the countdown is 0 and the speed is
    // the default again.
    assert!(t.report(
        attr::OVERALL_CURRENT_STATE,
        current(Some(cp::FULLY_OPENED), Some(false), Some(3))
    ));
    assert_eq!(t.main(), u64::from(ms::STOPPED));
    assert_eq!(t.rd(attr::COUNTDOWN_TIME), u(0));
    assert_eq!(t.field(attr::OVERALL_CURRENT_STATE, 2), Some(u(0)));
    let ev: Vec<u32> = t.events().into_iter().map(|(e, _)| e).collect();
    assert_eq!(
        ev,
        vec![
            event::SECURE_STATE_CHANGED,
            event::SECURE_STATE_CHANGED,
            event::MOVEMENT_COMPLETED
        ]
    );
    assert_eq!(
        t.events()[1].1,
        fields(&[(0, bv(false))]),
        "the second SecureStateChanged"
    );
    // A secure state the conditions deny is not secure.
    assert!(t.report(
        attr::OVERALL_CURRENT_STATE,
        fields(&[
            (0, u(cp::FULLY_OPENED.into())),
            (1, bv(true)),
            (3, bv(true))
        ])
    ));
    assert_eq!(t.field(attr::OVERALL_CURRENT_STATE, 3), Some(bv(false)));
    // The closure may say it is not secure though closed and latched.
    assert!(t.report(
        attr::OVERALL_CURRENT_STATE,
        fields(&[
            (0, u(cp::FULLY_CLOSED.into())),
            (1, bv(true)),
            (3, bv(false))
        ])
    ));
    assert_eq!(t.field(attr::OVERALL_CURRENT_STATE, 3), Some(bv(false)));
    // A reported state outside the features is refused.
    assert!(!t.report(attr::OVERALL_CURRENT_STATE, current(Some(9), None, None)));
    assert!(!t.report(attr::OVERALL_CURRENT_STATE, current(None, None, Some(4))));
}

// Fields of unsupported features are ignored, values out of range of
// supported ones refused; missing position and latch fall back to the
// target, or to nothing when it is null; and a latch the closure cannot
// work remotely is refused.
// req: APP-5.4.8.2.1-002, APP-5.4.8.2.1-003, APP-5.4.8.2.1-004, APP-5.4.8.2.1-005, APP-5.4.8.2.2-002, APP-5.4.8.2.2-003, APP-5.4.8.2.2-004, APP-5.4.8.2.2-005, APP-5.4.8.2.2-006, APP-5.4.8.2.3-002, APP-5.4.8.2.3-003, APP-5.4.8.2.4-002, APP-5.4.8.2.4-003, APP-5.4.8.2.4-004, APP-5.4.8.2.4-005, APP-5.4.8.2.4-006, APP-5.4.6.1.1-019, APP-5.4.6.1.1-021
#[test]
fn move_to_fields() {
    // Positioning only: Latch and Speed are ignored whatever their value.
    let mut t = setup(Config::new(feature::PS));
    assert_eq!(
        t.move_to(&[(0, u(0)), (1, bv(true)), (2, u(77))]),
        Status::SUCCESS
    );
    assert_eq!(
        t.actions(),
        vec![Action::MoveTo {
            position: Some(0),
            latch: None,
            speed: None
        }]
    );
    assert_eq!(t.rd(attr::OVERALL_TARGET_STATE), fields(&[(0, u(0))]));
    // Out of range, or a position of a feature not supported.
    assert_eq!(t.move_to(&[(0, u(5))]), Status::CONSTRAINT_ERROR);
    assert_eq!(
        t.move_to(&[(0, u(tp::MOVE_TO_PEDESTRIAN_POSITION.into()))]),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.move_to(&[(0, u(tp::MOVE_TO_VENTILATION_POSITION.into()))]),
        Status::CONSTRAINT_ERROR
    );
    assert!(t.actions().is_empty());
    // Latching only: a Position is ignored, whatever its value.
    let mut t = setup(Config::new(feature::LT));
    assert_eq!(t.move_to(&[(0, u(200)), (2, u(1))]), Status::SUCCESS);
    // Nothing left to do: no action, and no target set from fields the
    // closure ignores.
    assert!(t.actions().is_empty());
    assert_eq!(t.rd(attr::OVERALL_TARGET_STATE), Value::Null);
    // No target yet: nothing to fall back on, the latch is left alone.
    assert_eq!(t.move_to(&[]), Status::SUCCESS);
    assert_eq!(t.rd(attr::OVERALL_TARGET_STATE), Value::Null);
    assert!(t.events().is_empty());
    // The latch cannot be worked remotely.
    assert_eq!(t.move_to(&[(1, bv(true))]), Status::INVALID_IN_STATE);
    assert_eq!(t.move_to(&[(1, u(1))]), Status::INVALID_COMMAND);
    // With speed: out of range is refused.
    let mut c = Config::new(feature::PS | feature::LT | feature::SP);
    c.latch_control_modes = latch_control::REMOTE_LATCHING;
    let mut t = setup(c);
    assert!(t.report(
        attr::OVERALL_CURRENT_STATE,
        current(Some(cp::FULLY_OPENED), Some(false), None)
    ));
    assert_eq!(t.move_to(&[(2, u(4))]), Status::CONSTRAINT_ERROR);
    // The target is null: only the speed changes, at Low.
    assert_eq!(t.move_to(&[(2, u(speed::LOW.into()))]), Status::SUCCESS);
    assert_eq!(
        t.actions(),
        vec![Action::MoveTo {
            position: None,
            latch: None,
            speed: Some(speed::LOW)
        }]
    );
    assert_eq!(
        t.rd(attr::OVERALL_TARGET_STATE),
        fields(&[(0, Value::Null), (1, Value::Null), (2, u(1))])
    );
    assert!(t.report(attr::MAIN_STATE, u(ms::STOPPED.into())));
    // Latch with remote latching.
    assert_eq!(
        t.move_to(&[(0, u(tp::MOVE_TO_FULLY_CLOSED.into())), (1, bv(true))]),
        Status::SUCCESS
    );
    t.actions();
    // Missing fields fall back on the target; a missing speed is Auto.
    assert_eq!(t.move_to(&[(2, u(speed::HIGH.into()))]), Status::SUCCESS);
    assert_eq!(
        t.actions(),
        vec![Action::MoveTo {
            position: Some(tp::MOVE_TO_FULLY_CLOSED),
            latch: Some(true),
            speed: Some(speed::HIGH)
        }]
    );
    assert_eq!(t.move_to(&[]), Status::SUCCESS);
    assert_eq!(
        t.actions(),
        vec![Action::MoveTo {
            position: Some(tp::MOVE_TO_FULLY_CLOSED),
            latch: Some(true),
            speed: Some(speed::AUTO)
        }]
    );
    // Latched by the closure: unlatching remotely is not possible.
    assert!(t.report(
        attr::OVERALL_CURRENT_STATE,
        current(Some(cp::FULLY_CLOSED), Some(true), None)
    ));
    assert_eq!(t.move_to(&[(1, bv(false))]), Status::INVALID_IN_STATE);
}

// A command that asks for what the closure already is stops it there;
// the Signature position is the fully opened one unless the closure has
// its own; Ventilation and Pedestrian positions with their features.
// req: APP-5.4.8.2.4-010, APP-5.4.6.1.1-001, APP-5.4.5.4.4-001, APP-5.4.5.4.4-002
#[test]
fn positions_and_no_motion() {
    let mut t = setup(Config::new(feature::PS | feature::VT | feature::PD));
    assert!(t.report(
        attr::OVERALL_CURRENT_STATE,
        current(Some(cp::FULLY_CLOSED), None, None)
    ));
    assert_eq!(
        t.move_to(&[(0, u(tp::MOVE_TO_FULLY_CLOSED.into()))]),
        Status::SUCCESS
    );
    assert_eq!(t.main(), u64::from(ms::STOPPED));
    assert!(t.actions().is_empty());
    // Moving, then asked where it is: it stops.
    assert_eq!(
        t.move_to(&[(0, u(tp::MOVE_TO_FULLY_OPEN.into()))]),
        Status::SUCCESS
    );
    assert_eq!(t.main(), u64::from(ms::MOVING));
    t.actions();
    assert_eq!(
        t.move_to(&[(0, u(tp::MOVE_TO_FULLY_CLOSED.into()))]),
        Status::SUCCESS
    );
    assert_eq!(t.main(), u64::from(ms::STOPPED));
    assert_eq!(t.actions(), vec![Action::Stop]);
    // The Signature position without one of its own: fully opened.
    assert_eq!(
        t.move_to(&[(0, u(tp::MOVE_TO_SIGNATURE_POSITION.into()))]),
        Status::SUCCESS
    );
    assert!(t.report(
        attr::OVERALL_CURRENT_STATE,
        current(Some(cp::FULLY_OPENED), None, None)
    ));
    assert_eq!(t.main(), u64::from(ms::STOPPED));
    // Ventilation and Pedestrian.
    for (to, at) in [
        (tp::MOVE_TO_VENTILATION_POSITION, cp::OPENED_FOR_VENTILATION),
        (tp::MOVE_TO_PEDESTRIAN_POSITION, cp::OPENED_FOR_PEDESTRIAN),
    ] {
        assert_eq!(t.move_to(&[(0, u(to.into()))]), Status::SUCCESS);
        assert_eq!(t.main(), u64::from(ms::MOVING));
        assert!(t.report(attr::OVERALL_CURRENT_STATE, current(Some(at), None, None)));
        assert_eq!(t.main(), u64::from(ms::STOPPED));
    }
    // With a Signature position of its own, it must get there.
    let mut c = Config::new(feature::PS);
    c.signature = true;
    let mut t = setup(c);
    assert_eq!(
        t.move_to(&[(0, u(tp::MOVE_TO_SIGNATURE_POSITION.into()))]),
        Status::SUCCESS
    );
    assert!(t.report(
        attr::OVERALL_CURRENT_STATE,
        current(Some(cp::FULLY_OPENED), None, None)
    ));
    assert_eq!(t.main(), u64::from(ms::MOVING));
    assert!(t.report(
        attr::OVERALL_CURRENT_STATE,
        current(Some(cp::OPENED_AT_SIGNATURE), None, None)
    ));
    assert_eq!(t.main(), u64::from(ms::STOPPED));
    // Without the features those positions are not reported.
    assert!(!t.report(
        attr::OVERALL_CURRENT_STATE,
        current(Some(cp::OPENED_FOR_PEDESTRIAN), None, None)
    ));
}

// Stop: always SUCCESS, and Stopped from motion or calibration;
// Calibrate from Stopped or SetupRequired only, a no-op while
// calibrating; MoveTo refused out of the motion states.
// req: APP-5.4.8.1-001, APP-5.4.8.1-002, APP-5.4.8.1-003, APP-5.4.8.2.4-001, APP-5.4.8.2.4-012, APP-5.4.8.2.4-013, APP-5.4.8.2.4-014, APP-5.4.8.2.4-015, APP-5.4.8.2.4-016, APP-5.4.9.2-001
#[test]
fn stop_and_calibrate() {
    let mut t = setup(gate());
    assert_eq!(t.invoke(cmd::STOP, fields(&[])), Status::SUCCESS);
    assert_eq!(t.actions(), vec![Action::Stop]);
    assert_eq!(t.main(), u64::from(ms::STOPPED));
    assert_eq!(t.move_to(&[(0, u(1)), (1, bv(false))]), Status::SUCCESS);
    t.actions();
    assert_eq!(t.main(), u64::from(ms::MOVING));
    assert_eq!(
        t.invoke(cmd::CALIBRATE, fields(&[])),
        Status::INVALID_IN_STATE
    );
    assert!(t.actions().is_empty());
    assert_eq!(t.invoke(cmd::STOP, fields(&[])), Status::SUCCESS);
    assert_eq!(t.actions(), vec![Action::Stop]);
    assert_eq!(t.main(), u64::from(ms::STOPPED));
    assert_eq!(
        t.events().into_iter().map(|(e, _)| e).collect::<Vec<_>>(),
        vec![event::MOVEMENT_COMPLETED]
    );
    // Waiting for motion stops too.
    assert_eq!(t.move_to(&[(0, u(0))]), Status::SUCCESS);
    assert!(t.report(attr::MAIN_STATE, u(ms::WAITING_FOR_MOTION.into())));
    assert_eq!(t.move_to(&[(0, u(1))]), Status::SUCCESS);
    assert_eq!(t.main(), u64::from(ms::WAITING_FOR_MOTION));
    assert_eq!(t.invoke(cmd::STOP, fields(&[])), Status::SUCCESS);
    assert_eq!(t.main(), u64::from(ms::STOPPED));
    t.actions();
    // Calibrate.
    assert_eq!(t.invoke(cmd::CALIBRATE, fields(&[])), Status::SUCCESS);
    assert_eq!(t.actions(), vec![Action::Calibrate]);
    assert_eq!(t.main(), u64::from(ms::CALIBRATING));
    assert_eq!(t.invoke(cmd::CALIBRATE, fields(&[])), Status::SUCCESS);
    assert!(t.actions().is_empty());
    assert_eq!(t.move_to(&[(0, u(0))]), Status::INVALID_IN_STATE);
    assert_eq!(t.invoke(cmd::STOP, fields(&[])), Status::SUCCESS);
    assert_eq!(t.main(), u64::from(ms::STOPPED));
    // Set-up required: calibration is how out of it, and MoveTo is
    // refused.
    assert!(t.report(attr::MAIN_STATE, u(ms::SETUP_REQUIRED.into())));
    assert_eq!(t.move_to(&[(0, u(0))]), Status::INVALID_IN_STATE);
    assert_eq!(t.invoke(cmd::CALIBRATE, fields(&[])), Status::SUCCESS);
    assert_eq!(t.main(), u64::from(ms::CALIBRATING));
    assert!(t.report(attr::MAIN_STATE, u(ms::STOPPED.into())));
    // Protected and Disengaged refuse MoveTo and Calibrate.
    for s in [ms::PROTECTED, ms::DISENGAGED, ms::ERROR] {
        assert!(t.report(attr::MAIN_STATE, u(s.into())));
        assert_eq!(t.move_to(&[(0, u(0))]), Status::INVALID_IN_STATE);
        assert_eq!(
            t.invoke(cmd::CALIBRATE, fields(&[])),
            Status::INVALID_IN_STATE
        );
    }
    // Calibrate is a timed command.
    let (a, c, n) = (t.a, t.c, t.n);
    assert!(t.report(attr::MAIN_STATE, u(ms::STOPPED.into())));
    let r =
        t.w.invoke_at(a, c, n, cc::ID, cmd::CALIBRATE, fields(&[]), None)
            .unwrap();
    assert_eq!(status(&r).status, Status::NEEDS_TIMED_INTERACTION);
}

// Errors the closure reports: an OperationalError with them, MainState
// Error, and Stopped once they are gone; Disengaged and back with
// EngageStateChanged; states outside the features refused.
// req: APP-5.4.7.2.1-001, APP-5.4.7.2.1-002, APP-5.4.7.2.1-003, APP-5.4.9.1-001, APP-5.4.9.1-002, APP-5.4.9.1-003, APP-5.4.9.3-001, APP-5.4.9.3-002, APP-5.4.7.2-001
#[test]
fn errors_and_engagement() {
    let mut t = setup(gate());
    assert!(t.report(attr::CURRENT_ERROR_LIST, list(&[0, 0x80])));
    assert_eq!(t.rd(attr::CURRENT_ERROR_LIST), list(&[0, 0x80]));
    assert_eq!(t.main(), u64::from(ms::ERROR));
    assert_eq!(
        t.events(),
        vec![(event::OPERATIONAL_ERROR, fields(&[(0, list(&[0, 0x80]))]))]
    );
    // One less is no new error.
    assert!(t.report(attr::CURRENT_ERROR_LIST, list(&[0x80])));
    assert_eq!(t.events().len(), 1);
    // Duplicates, values out of the ranges and over ten are refused.
    assert!(!t.report(attr::CURRENT_ERROR_LIST, list(&[1, 1])));
    assert!(!t.report(attr::CURRENT_ERROR_LIST, list(&[5])));
    assert!(!t.report(attr::CURRENT_ERROR_LIST, list(&[0xC0])));
    assert!(!t.report(
        attr::CURRENT_ERROR_LIST,
        list(&[0, 1, 2, 3, 4, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85])
    ));
    assert!(t.report(attr::CURRENT_ERROR_LIST, list(&[])));
    assert_eq!(t.rd(attr::CURRENT_ERROR_LIST), list(&[]));
    assert_eq!(t.main(), u64::from(ms::STOPPED));
    // Disengaged and engaged again.
    assert!(t.report(attr::MAIN_STATE, u(ms::DISENGAGED.into())));
    assert!(t.report(attr::MAIN_STATE, u(ms::PROTECTED.into())));
    assert!(t.report(attr::MAIN_STATE, u(ms::STOPPED.into())));
    let engage: Vec<Value> = t
        .events()
        .into_iter()
        .filter(|(e, _)| *e == event::ENGAGE_STATE_CHANGED)
        .map(|(_, v)| v)
        .collect();
    assert_eq!(
        engage,
        vec![fields(&[(0, bv(false))]), fields(&[(0, bv(true))])]
    );
    // Without CL, PT and MO those states are not the closure's.
    let mut t = setup(Config::new(feature::PS));
    for s in [ms::CALIBRATING, ms::PROTECTED, ms::DISENGAGED, 8] {
        assert!(!t.report(attr::MAIN_STATE, u(s.into())));
    }
    assert!(t.report(attr::MAIN_STATE, u(ms::SETUP_REQUIRED.into())));
}

// CountdownTime runs down with the time without being reported, and is
// reported when the operation changes, when it starts or reaches 0, goes
// null, or the closure's estimate changes.
// req: APP-5.4.7.1-001, APP-5.4.7.1-002, APP-5.4.7.1-003
#[test]
fn countdown_reporting() {
    let mut t = setup(Config::new(feature::PS));
    t.subscribe(&[attr::COUNTDOWN_TIME]);
    assert_eq!(t.move_to(&[(0, u(1))]), Status::SUCCESS);
    assert_eq!(t.reported(), vec![(attr::COUNTDOWN_TIME, Value::Null)]);
    assert!(t.report(attr::COUNTDOWN_TIME, u(30)));
    assert_eq!(t.reported(), vec![(attr::COUNTDOWN_TIME, u(30))]);
    t.w.advance(Duration::from_secs(5));
    assert!(t.reported().is_empty());
    assert_eq!(t.rd(attr::COUNTDOWN_TIME), u(25));
    // The same estimate as the time gives: nothing new.
    assert!(t.report(attr::COUNTDOWN_TIME, u(25)));
    assert!(t.reported().is_empty());
    // Longer than thought.
    assert!(t.report(attr::COUNTDOWN_TIME, u(40)));
    assert_eq!(t.reported(), vec![(attr::COUNTDOWN_TIME, u(40))]);
    // Shorter than thought.
    assert!(t.report(attr::COUNTDOWN_TIME, u(10)));
    assert_eq!(t.reported(), vec![(attr::COUNTDOWN_TIME, u(10))]);
    t.w.advance(Duration::from_secs(9));
    assert!(t.reported().is_empty());
    t.w.advance(Duration::from_secs(1));
    assert_eq!(t.reported(), vec![(attr::COUNTDOWN_TIME, u(0))]);
    assert!(!t.report(attr::COUNTDOWN_TIME, u(259_201)));
}

// An instantaneous closure is where it is told at once: no motion, no
// Stop, no countdown, no MovementCompleted.
// req: APP-5.4.5.3-001, APP-5.4.5.3-002, APP-5.4.5.3-003
#[test]
fn instantaneous() {
    let mut t = setup(Config::new(feature::PS | feature::IS));
    let attrs = ids(&t.rd(ATTRIBUTE_LIST));
    assert!(!attrs.contains(&u64::from(attr::COUNTDOWN_TIME)));
    assert_eq!(ids(&t.rd(ACCEPTED_COMMAND_LIST)), vec![1]);
    assert_eq!(
        t.invoke(cmd::STOP, fields(&[])),
        Status::UNSUPPORTED_COMMAND
    );
    assert_eq!(t.move_to(&[(0, u(1))]), Status::SUCCESS);
    assert_eq!(t.main(), u64::from(ms::STOPPED));
    assert_eq!(
        t.rd(attr::OVERALL_CURRENT_STATE),
        fields(&[(0, u(cp::FULLY_OPENED.into())), (3, bv(false))])
    );
    // A report keeps to the target.
    assert!(t.report(
        attr::OVERALL_CURRENT_STATE,
        current(Some(cp::FULLY_CLOSED), None, None)
    ));
    assert_eq!(
        t.field(attr::OVERALL_CURRENT_STATE, 0),
        Some(u(cp::FULLY_OPENED.into()))
    );
    // Known now, and not secure; no motion to complete.
    assert_eq!(
        t.events(),
        vec![(event::SECURE_STATE_CHANGED, fields(&[(0, bv(false))]))]
    );
}

// On a device that follows its thing's reports, the command goes to the
// thing and the state is what the thing reports.
// req: APP-5.4.8.2-001, APP-5.4.8.1-001
#[test]
fn a_following_closure() {
    let mut t = setup_device(
        Device::new()
            .with_closure_control(gate())
            .following_reports(),
    );
    let (a, c, n) = (t.a, t.c, t.n);
    let f = fields(&[(0, u(1)), (1, bv(false))]);
    let i = t.w.start_timed_invoke_at(a, c, n, cc::ID, cmd::MOVE_TO, f);
    let cmds = t.w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    assert_eq!(
        cmds[0].1.effects,
        vec![Effect::ClosureControl(Action::MoveTo {
            position: Some(1),
            latch: Some(false),
            speed: Some(0)
        })]
    );
    assert_eq!(t.main(), u64::from(ms::STOPPED));
    assert_eq!(t.rd(attr::OVERALL_TARGET_STATE), Value::Null);
    assert!(t.report(attr::MAIN_STATE, u(ms::MOVING.into())));
    assert!(t.report(
        attr::OVERALL_TARGET_STATE,
        fields(&[(0, u(1)), (1, bv(false)), (2, u(0))])
    ));
    let now = t.w.now;
    assert!(
        t.w.node
            .complete_command(cmds[0].1.ticket, Ok(()), now)
            .unwrap()
    );
    let done = t.w.events_of(a, i).into_iter().any(|e| {
        matches!(e, weft_im::engine::client::ClientEvent::InvokeResponse(_, r)
            if support::status(&r).status == Status::SUCCESS)
    });
    assert!(done);
    // The thing's state stands: arriving does not stop it here.
    assert!(t.report(
        attr::OVERALL_CURRENT_STATE,
        current(Some(cp::FULLY_OPENED), Some(false), None)
    ));
    assert_eq!(t.main(), u64::from(ms::MOVING));
    assert!(t.report(attr::MAIN_STATE, u(ms::STOPPED.into())));
    assert_eq!(
        t.events().last().map(|(e, _)| *e),
        Some(event::MOVEMENT_COMPLETED)
    );
}

// A motion the closure reports on its own (a local control, say) is the
// closure's to end: the node does not stop it because the target is
// already reached.
// req: APP-5.4.7.2-001, APP-5.4.9.2-001
#[test]
fn reported_motion_stands() {
    let mut t = setup(Config::new(feature::PS));
    assert!(t.report(
        attr::OVERALL_CURRENT_STATE,
        current(Some(cp::FULLY_CLOSED), None, None)
    ));
    assert!(t.report(attr::MAIN_STATE, u(ms::MOVING.into())));
    assert_eq!(t.main(), u64::from(ms::MOVING));
    assert!(t.report(
        attr::OVERALL_CURRENT_STATE,
        current(Some(cp::PARTIALLY_OPENED), None, None)
    ));
    assert_eq!(t.main(), u64::from(ms::MOVING));
    let completed = |t: &T| {
        t.events()
            .into_iter()
            .filter(|(e, _)| *e == event::MOVEMENT_COMPLETED)
            .count()
    };
    assert_eq!(completed(&t), 0);
    assert!(t.report(attr::MAIN_STATE, u(ms::STOPPED.into())));
    assert_eq!(completed(&t), 1);
    // Waiting first, then moving: the same.
    assert!(t.report(attr::MAIN_STATE, u(ms::WAITING_FOR_MOTION.into())));
    assert_eq!(t.main(), u64::from(ms::WAITING_FOR_MOTION));
    assert!(t.report(attr::MAIN_STATE, u(ms::MOVING.into())));
    assert_eq!(t.main(), u64::from(ms::MOVING));
    // A MoveTo takes the motion over: it ends at the target.
    assert_eq!(
        t.move_to(&[(0, u(tp::MOVE_TO_FULLY_OPEN.into()))]),
        Status::SUCCESS
    );
    assert!(t.report(
        attr::OVERALL_CURRENT_STATE,
        current(Some(cp::FULLY_OPENED), None, None)
    ));
    assert_eq!(t.main(), u64::from(ms::STOPPED));
}

// A configured state's latch means nothing to a closure without
// MotionLatching: it neither shows nor holds the closure in place.
// req: APP-5.4.7.2.1-004
#[test]
fn configured_state_keeps_to_the_features() {
    let mut c = Config::new(feature::PS);
    c.current = Some(CurrentState {
        position: Some(cp::FULLY_CLOSED),
        latch: Some(true),
        speed: 0,
        secure: None,
    });
    let mut t = setup(c);
    assert_eq!(
        t.rd(attr::OVERALL_CURRENT_STATE),
        fields(&[(0, u(cp::FULLY_CLOSED.into())), (3, Value::Null)])
    );
    assert_eq!(
        t.move_to(&[(0, u(tp::MOVE_TO_FULLY_OPEN.into()))]),
        Status::SUCCESS
    );
    assert_eq!(t.main(), u64::from(ms::MOVING));
}
