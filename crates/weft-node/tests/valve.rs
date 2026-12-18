//! Valve Configuration and Control (App 4.6) on an application endpoint,
//! end to end, and the Water Valve device type (DEV 5.6).

mod support;

use std::time::{Duration, UNIX_EPOCH};

use support::NODE;
use support::wire::*;
use weft_im::engine::model::Endpoint;
use weft_im::model::cluster::InstanceConfig;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::identify::{self as idf, IdentifyType};
use weft_node::app::measurement::{self as msr, Measure};
use weft_node::app::valve::{self as vc, Config, Motion, attr, cmd, event, fault, feature, state};
use weft_node::app::{Device, Effect};
use weft_node::clusters::binding::{self, BindingServer, BindingTable};
use weft_node::device_types::Violation;
use weft_node::runtime::ExposeError;
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;
const WATER_VALVE: u32 = 0x0042;
const FLOW: u32 = 0x0404;

/// 2026-12-18 00:00:00 UTC, in Unix seconds.
const UNIX_UTC: u64 = 1_797_552_000;
/// The Matter epoch in Unix seconds.
const MATTER_EPOCH: u64 = 946_684_800;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
    seen: usize,
}

fn identify() -> idf::Config {
    idf::Config {
        identify_type: IdentifyType::Actuator,
        trigger_effect: false,
    }
}

fn valve(c: Config) -> Device {
    Device::new().with_identify(identify()).with_valve(c)
}

fn endpoint(w: &mut World, d: Device) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(WATER_VALVE, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(b"thing", e, now).unwrap()
}

/// A node with the Time Synchronization cluster, which the TimeSync
/// feature needs (APP-4.6.4.1-002).
fn timed_world() -> World {
    let mut cfg = weft_node::runtime::Config::new("eth0");
    cfg.root.time_sync = Some(Default::default());
    World::configured(
        CommissioningFlow::Standard,
        cfg,
        weft_node::runtime::MemoryStore::default(),
        std::time::Instant::now(),
    )
}

fn setup(d: Device) -> T {
    let mut w = timed_world();
    let a = w.admin();
    let (_, s) = w.commission(a, NODE);
    let n = endpoint(&mut w, d);
    w.node.take_effects();
    T {
        w,
        a,
        c: s,
        n,
        seen: 0,
    }
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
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

fn open_fields(duration: Option<Value>, level: Option<u64>) -> Vec<Element> {
    let mut f = Vec::new();
    if let Some(d) = duration {
        f.push(Element::new(Tag::Context(0), d));
    }
    if let Some(l) = level {
        f.push(Element::new(Tag::Context(1), u(l)));
    }
    f
}

impl T {
    fn read(&mut self, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, vc::ID, at)
    }

    fn rd(&mut self, at: u32) -> Value {
        self.read(at).expect("readable")
    }

    fn wr(&mut self, at: u32, v: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .write(a, c, AttributePath::new(n, vc::ID, at), v)
            .unwrap()[0]
    }

    fn invoke(&mut self, command: u32, fields: Vec<Element>) -> StatusIB {
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self
            .w
            .invoke_at(a, c, n, vc::ID, command, Value::Structure(fields), None)
            .expect("response");
        support::status(&r)
    }

    fn open(&mut self, duration: Option<Value>, level: Option<u64>) -> StatusIB {
        self.invoke(cmd::OPEN, open_fields(duration, level))
    }

    fn close(&mut self) -> StatusIB {
        self.invoke(cmd::CLOSE, vec![])
    }

    fn report(&mut self, cl: u32, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"thing", cl, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    fn rep(&mut self, at: u32, v: Value) -> bool {
        self.report(vc::ID, at, v)
    }

    fn motions(&mut self) -> Vec<Motion> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::Valve(m) => Some(m),
                _ => None,
            })
            .collect()
    }

    /// The cluster's events since the last call.
    fn events(&mut self) -> Vec<(u32, Value)> {
        let all: Vec<(u32, Value)> = self
            .w
            .node
            .engine
            .events
            .records()
            .filter(|r| r.endpoint == self.n && r.cluster == vc::ID)
            .map(|r| (r.event, r.data.clone()))
            .collect();
        let new = all[self.seen..].to_vec();
        self.seen = all.len();
        new
    }

    fn states(&mut self) -> (Value, Value) {
        (self.rd(attr::CURRENT_STATE), self.rd(attr::TARGET_STATE))
    }

    fn subscribe(&mut self, attrs: &[u32]) {
        let paths = attrs
            .iter()
            .map(|at| AttributePath::new(self.n, vc::ID, *at))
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
            .filter(|(p, _)| p.cluster == Some(vc::ID))
            .map(|(p, v)| (p.attribute.unwrap(), v))
            .collect()
    }

    fn clock(&mut self, unix_s: u64) {
        let now = self.w.now;
        let utc = UNIX_EPOCH + Duration::from_secs(unix_s);
        self.w.node.set_wall_clock(Some((utc, 0)), now).unwrap();
    }
}

fn state_event(s: u8, level: Option<u8>) -> (u32, Value) {
    let mut f = vec![Element::new(Tag::Context(0), u(s.into()))];
    if let Some(l) = level {
        f.push(Element::new(Tag::Context(1), u(l.into())));
    }
    (event::VALVE_STATE_CHANGED, Value::Structure(f))
}

fn fault_event(v: u16) -> (u32, Value) {
    (
        event::VALVE_FAULT,
        Value::Structure(vec![Element::new(Tag::Context(0), u(v.into()))]),
    )
}

fn plain(open: bool) -> Motion {
    Motion {
        open,
        level: None,
        duration_s: None,
    }
}

// The cluster's identity and elements; Open and Close set the target at
// once, the valve's reported state completes the movement, and each new
// state is a ValveStateChanged event.
// req: APP-4.6.1-001, APP-4.6.4-001, APP-4.6.7.5-001, APP-4.6.7.5-002, APP-4.6.7.6-001, APP-4.6.7.6-002, APP-4.6.7.1-002, APP-4.6.8.1.3-002, APP-4.6.8.1.3-016, APP-4.6.8.1.3-020, APP-4.6.8.1.3-022, APP-4.6.8.1.3-024, APP-4.6.9.1-001, APP-4.6.9.1.1-001, CORE-9.12.4.1-001, CORE-9.12.4.2-001
#[test]
fn open_and_close() {
    let mut t = setup(valve(Config::new()));
    assert_eq!(t.rd(CLUSTER_REVISION), u(1));
    assert_eq!(t.rd(FEATURE_MAP), u(0));
    assert_eq!(
        ids(&t.rd(ATTRIBUTE_LIST)),
        vec![0, 1, 3, 4, 5, 9, 0xFFF8, 0xFFF9, 0xFFFB, 0xFFFC, 0xFFFD]
    );
    assert_eq!(
        t.read(attr::AUTO_CLOSE_TIME),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    assert_eq!(
        t.read(attr::CURRENT_LEVEL),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    // Not known until the valve says.
    assert_eq!(t.states(), (Value::Null, Value::Null));
    assert_eq!(t.rd(attr::VALVE_FAULT), u(0));
    assert_eq!(t.open(None, None), StatusIB::SUCCESS);
    assert_eq!(
        t.states(),
        (u(state::TRANSITIONING.into()), u(state::OPEN.into()))
    );
    // No duration: open until closed.
    assert_eq!(t.rd(attr::OPEN_DURATION), Value::Null);
    assert_eq!(t.rd(attr::REMAINING_DURATION), Value::Null);
    assert_eq!(t.motions(), vec![plain(true)]);
    assert!(t.events().is_empty());
    assert!(t.rep(attr::CURRENT_STATE, u(state::OPEN.into())));
    assert_eq!(t.states(), (u(state::OPEN.into()), Value::Null));
    assert_eq!(t.events(), vec![state_event(state::OPEN, None)]);
    t.w.advance(Duration::from_secs(3600));
    assert_eq!(t.rd(attr::CURRENT_STATE), u(state::OPEN.into()));
    assert!(t.motions().is_empty());
    assert_eq!(t.close(), StatusIB::SUCCESS);
    assert_eq!(
        t.states(),
        (u(state::TRANSITIONING.into()), u(state::CLOSED.into()))
    );
    assert_eq!(t.motions(), vec![plain(false)]);
    assert!(t.rep(attr::CURRENT_STATE, u(state::CLOSED.into())));
    assert_eq!(t.states(), (u(state::CLOSED.into()), Value::Null));
    assert_eq!(t.events(), vec![state_event(state::CLOSED, None)]);
    // Values outside the enumeration are refused.
    assert!(!t.rep(attr::CURRENT_STATE, u(3)));
    assert!(!t.rep(attr::OPEN_DURATION, u(3)));
}

// A valve already where a command sends it has nothing to move: the
// command still goes to the thing, the state stays and no event comes.
// A failed movement ends with TargetState null.
// req: APP-4.6.7.6-002
#[test]
fn nothing_to_move_and_failed_moves() {
    let mut c = Config::new();
    c.current_state = Some(state::CLOSED);
    let mut t = setup(valve(c));
    assert_eq!(t.close(), StatusIB::SUCCESS);
    assert_eq!(t.states(), (u(state::CLOSED.into()), Value::Null));
    assert_eq!(t.motions(), vec![plain(false)]);
    assert!(t.events().is_empty());
    assert_eq!(t.open(None, None), StatusIB::SUCCESS);
    // The valve could not open.
    assert!(t.rep(attr::TARGET_STATE, Value::Null));
    assert_eq!(t.states(), (u(state::TRANSITIONING.into()), Value::Null));
    assert!(t.rep(attr::CURRENT_STATE, u(state::CLOSED.into())));
    assert_eq!(t.states(), (u(state::CLOSED.into()), Value::Null));
    assert!(!t.rep(attr::TARGET_STATE, u(state::TRANSITIONING.into())));
}

// DefaultOpenDuration, the OpenDuration field, RemainingDuration counting
// down, and the valve closing by itself when it reaches 0.
// req: APP-4.6.7.1-001, APP-4.6.7.1-002, APP-4.6.7.2-001, APP-4.6.7.2-002, APP-4.6.7.4-001, APP-4.6.7.4-002, APP-4.6.7.4-005, APP-4.6.7.4-006, APP-4.6.7.4-007, APP-4.6.8.1.1-001, APP-4.6.8.1.1-002, APP-4.6.8.1.3-003, APP-4.6.8.1.3-004, APP-4.6.8.1.3-005, APP-4.6.8.1.3-007, APP-4.6.8.1.3-014, APP-4.6.8.1.3-018, APP-4.6.8.1.3-020
#[test]
fn durations_and_auto_close() {
    let mut c = Config::new();
    c.current_state = Some(state::CLOSED);
    let mut t = setup(valve(c));
    assert_eq!(t.rd(attr::DEFAULT_OPEN_DURATION), Value::Null);
    assert_eq!(
        t.wr(attr::DEFAULT_OPEN_DURATION, u(0)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(t.wr(attr::DEFAULT_OPEN_DURATION, u(30)), Status::SUCCESS);
    assert_eq!(t.rd(attr::DEFAULT_OPEN_DURATION), u(30));
    // No field: the default.
    assert_eq!(t.open(None, None), StatusIB::SUCCESS);
    assert_eq!(t.rd(attr::OPEN_DURATION), u(30));
    assert_eq!(t.rd(attr::REMAINING_DURATION), u(30));
    assert_eq!(
        t.motions(),
        vec![Motion {
            open: true,
            level: None,
            duration_s: Some(30),
        }]
    );
    assert!(t.rep(attr::CURRENT_STATE, u(state::OPEN.into())));
    t.w.advance(Duration::from_millis(10_500));
    assert_eq!(t.rd(attr::REMAINING_DURATION), u(20));
    // The field over the default; a null field means no auto close.
    assert_eq!(t.open(Some(u(5)), None), StatusIB::SUCCESS);
    assert_eq!(t.rd(attr::OPEN_DURATION), u(5));
    assert_eq!(t.rd(attr::REMAINING_DURATION), u(5));
    assert_eq!(t.open(Some(Value::Null), None), StatusIB::SUCCESS);
    assert_eq!(t.rd(attr::OPEN_DURATION), Value::Null);
    assert_eq!(t.rd(attr::REMAINING_DURATION), Value::Null);
    t.w.advance(Duration::from_secs(60));
    assert_eq!(t.rd(attr::CURRENT_STATE), u(state::OPEN.into()));
    assert_eq!(t.open(Some(u(0)), None).status, Status::CONSTRAINT_ERROR);
    assert_eq!(t.open(Some(u(5)), None), StatusIB::SUCCESS);
    t.motions();
    t.w.advance(Duration::from_millis(4_999));
    assert_eq!(t.rd(attr::REMAINING_DURATION), u(1));
    assert!(t.motions().is_empty());
    t.w.advance(Duration::from_millis(1));
    // Closed as by Close.
    assert_eq!(t.motions(), vec![plain(false)]);
    assert_eq!(
        t.states(),
        (u(state::TRANSITIONING.into()), u(state::CLOSED.into()))
    );
    assert_eq!(t.rd(attr::OPEN_DURATION), Value::Null);
    assert_eq!(t.rd(attr::REMAINING_DURATION), Value::Null);
    assert!(t.rep(attr::CURRENT_STATE, u(state::CLOSED.into())));
    // Close drops the duration.
    assert_eq!(t.open(Some(u(100)), None), StatusIB::SUCCESS);
    assert!(t.rep(attr::CURRENT_STATE, u(state::OPEN.into())));
    assert_eq!(t.close(), StatusIB::SUCCESS);
    assert_eq!(t.rd(attr::OPEN_DURATION), Value::Null);
    assert_eq!(t.rd(attr::REMAINING_DURATION), Value::Null);
    // A valve closed at the valve itself has no duration left either.
    assert!(t.rep(attr::CURRENT_STATE, u(state::CLOSED.into())));
    assert_eq!(t.open(Some(u(100)), None), StatusIB::SUCCESS);
    assert!(t.rep(attr::CURRENT_STATE, u(state::OPEN.into())));
    t.events();
    assert!(t.rep(attr::CURRENT_STATE, u(state::CLOSED.into())));
    assert_eq!(t.rd(attr::OPEN_DURATION), Value::Null);
    assert_eq!(t.rd(attr::REMAINING_DURATION), Value::Null);
    assert_eq!(t.events(), vec![state_event(state::CLOSED, None)]);
    t.motions();
    t.w.advance(Duration::from_secs(200));
    assert!(t.motions().is_empty());
}

// RemainingDuration is reported when it goes to or from null and when the
// closing time moves, not as it counts down.
// req: APP-4.6.7.4-003, APP-4.6.7.4-006
#[test]
fn remaining_duration_reporting() {
    let mut c = Config::new();
    c.current_state = Some(state::CLOSED);
    let mut t = setup(valve(c));
    t.subscribe(&[attr::REMAINING_DURATION]);
    assert_eq!(t.open(Some(u(100)), None), StatusIB::SUCCESS);
    assert_eq!(t.reported(), vec![(attr::REMAINING_DURATION, u(100))]);
    t.w.advance(Duration::from_secs(10));
    assert_eq!(t.reported(), vec![]);
    // Longer: an increase.
    assert_eq!(t.open(Some(u(200)), None), StatusIB::SUCCESS);
    assert_eq!(t.reported(), vec![(attr::REMAINING_DURATION, u(200))]);
    t.w.advance(Duration::from_secs(10));
    // Shorter: the closing time moved.
    assert_eq!(t.open(Some(u(20)), None), StatusIB::SUCCESS);
    assert_eq!(t.reported(), vec![(attr::REMAINING_DURATION, u(20))]);
    t.w.advance(Duration::from_secs(19));
    assert_eq!(t.reported(), vec![]);
    t.w.advance(Duration::from_secs(1));
    assert_eq!(t.reported(), vec![(attr::REMAINING_DURATION, Value::Null)]);
}

// TimeSync: AutoCloseTime is UTC at the closing time while the clock is
// synchronized, null otherwise and once closed, and follows a corrected
// clock.
// req: APP-4.6.4.1-001, APP-4.6.7.3-001, APP-4.6.7.3-002, APP-4.6.7.3-003, APP-4.6.7.3-004, APP-4.6.7.3-005, APP-4.6.8.1.3-006, APP-4.6.8.1.3-008, APP-4.6.8.1.3-019
#[test]
fn auto_close_time() {
    let mut c = Config::new();
    c.time_sync = true;
    c.current_state = Some(state::CLOSED);
    let mut t = setup(valve(c));
    assert_eq!(t.rd(FEATURE_MAP), u(feature::TS.into()));
    assert_eq!(t.rd(attr::AUTO_CLOSE_TIME), Value::Null);
    // No synchronized time: null.
    assert_eq!(t.open(Some(u(60)), None), StatusIB::SUCCESS);
    assert_eq!(t.rd(attr::AUTO_CLOSE_TIME), Value::Null);
    assert_eq!(t.close(), StatusIB::SUCCESS);
    assert!(t.rep(attr::CURRENT_STATE, u(state::CLOSED.into())));
    t.clock(UNIX_UTC);
    let us = |s: u64| u((UNIX_UTC - MATTER_EPOCH + s) * 1_000_000);
    assert_eq!(t.open(Some(u(60)), None), StatusIB::SUCCESS);
    assert_eq!(t.rd(attr::AUTO_CLOSE_TIME), us(60));
    // No duration: null.
    assert_eq!(t.open(Some(Value::Null), None), StatusIB::SUCCESS);
    assert_eq!(t.rd(attr::AUTO_CLOSE_TIME), Value::Null);
    assert_eq!(t.open(Some(u(60)), None), StatusIB::SUCCESS);
    t.subscribe(&[attr::AUTO_CLOSE_TIME]);
    t.w.advance(Duration::from_secs(20));
    assert_eq!(t.rd(attr::AUTO_CLOSE_TIME), us(60));
    // The time is corrected 1000 s ahead: the new time plus what remains.
    t.clock(UNIX_UTC + 1020);
    assert_eq!(t.rd(attr::AUTO_CLOSE_TIME), us(1060));
    assert_eq!(t.reported(), vec![(attr::AUTO_CLOSE_TIME, us(1060))]);
    // Lost: null; back: set again.
    let now = t.w.now;
    t.w.node.set_wall_clock(None, now).unwrap();
    assert_eq!(t.rd(attr::AUTO_CLOSE_TIME), Value::Null);
    t.clock(UNIX_UTC + 20);
    assert_eq!(t.rd(attr::AUTO_CLOSE_TIME), us(60));
    t.motions();
    t.w.advance(Duration::from_secs(40));
    assert_eq!(t.motions(), vec![plain(false)]);
    assert_eq!(t.rd(attr::AUTO_CLOSE_TIME), Value::Null);
    // Closed by command: null.
    assert_eq!(t.open(Some(u(60)), None), StatusIB::SUCCESS);
    assert_eq!(t.rd(attr::AUTO_CLOSE_TIME), us(120));
    assert_eq!(t.close(), StatusIB::SUCCESS);
    assert_eq!(t.rd(attr::AUTO_CLOSE_TIME), Value::Null);
    // Closed at the valve: null.
    assert!(t.rep(attr::CURRENT_STATE, u(state::CLOSED.into())));
    assert_eq!(t.open(Some(u(60)), None), StatusIB::SUCCESS);
    assert!(t.rep(attr::CURRENT_STATE, u(state::OPEN.into())));
    assert!(t.rep(attr::CURRENT_STATE, u(state::CLOSED.into())));
    assert_eq!(t.rd(attr::AUTO_CLOSE_TIME), Value::Null);
}

fn level_config() -> Config {
    let mut c = Config::with_level(15);
    c.default_open_level = Some(90);
    c.current_state = Some(state::CLOSED);
    c.current_level = Some(0);
    c
}

// Level: TargetLevel from the field, else DefaultOpenLevel; both on a
// LevelStep; the level reaching the target completes the movement.
// req: APP-4.6.4.2-001, APP-4.6.7.7-001, APP-4.6.7.7-002, APP-4.6.7.7-003, APP-4.6.7.7-004, APP-4.6.7.8-001, APP-4.6.7.8-002, APP-4.6.7.9-001, APP-4.6.7.9-002, APP-4.6.7.9-003, APP-4.6.7.11-001, APP-4.6.7.11-002, APP-4.6.8.1.2-001, APP-4.6.8.1.3-009, APP-4.6.8.1.3-010, APP-4.6.8.1.3-011, APP-4.6.8.1.3-012, APP-4.6.8.1.3-015, APP-4.6.8.1.3-016, APP-4.6.8.1.3-021, APP-4.6.8.1.3-023, APP-4.6.8.1.3-024, APP-4.6.9.1-001, APP-4.6.9.1.2-001
#[test]
fn levels() {
    let mut t = setup(valve(level_config()));
    assert_eq!(t.rd(FEATURE_MAP), u(feature::LVL.into()));
    assert_eq!(
        ids(&t.rd(ATTRIBUTE_LIST)),
        vec![
            0, 1, 3, 4, 5, 6, 7, 8, 9, 10, 0xFFF8, 0xFFF9, 0xFFFB, 0xFFFC, 0xFFFD
        ]
    );
    assert_eq!(t.rd(attr::LEVEL_STEP), u(15));
    assert_eq!(t.rd(attr::CURRENT_LEVEL), u(0));
    assert_eq!(t.rd(attr::TARGET_LEVEL), Value::Null);
    assert_eq!(t.rd(attr::DEFAULT_OPEN_LEVEL), u(90));
    // DefaultOpenLevel: 100 or a multiple of the step.
    assert_eq!(
        t.wr(attr::DEFAULT_OPEN_LEVEL, u(50)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.wr(attr::DEFAULT_OPEN_LEVEL, u(0)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(t.wr(attr::DEFAULT_OPEN_LEVEL, u(100)), Status::SUCCESS);
    assert_eq!(t.wr(attr::DEFAULT_OPEN_LEVEL, u(45)), Status::SUCCESS);
    assert_eq!(t.rd(attr::DEFAULT_OPEN_LEVEL), u(45));
    // The field: on the step too.
    assert_eq!(t.open(None, Some(50)).status, Status::CONSTRAINT_ERROR);
    assert_eq!(t.rd(attr::TARGET_STATE), Value::Null);
    assert_eq!(t.open(None, Some(30)), StatusIB::SUCCESS);
    assert_eq!(t.rd(attr::TARGET_LEVEL), u(30));
    assert_eq!(
        t.motions(),
        vec![Motion {
            open: true,
            level: Some(30),
            duration_s: None,
        }]
    );
    // On its way: the level as the valve reports it.
    assert!(t.rep(attr::CURRENT_LEVEL, u(15)));
    assert_eq!(t.rd(attr::CURRENT_LEVEL), u(15));
    assert_eq!(
        t.states(),
        (u(state::TRANSITIONING.into()), u(state::OPEN.into()))
    );
    assert!(t.events().is_empty());
    assert!(t.rep(attr::CURRENT_LEVEL, u(30)));
    assert_eq!(t.states(), (u(state::OPEN.into()), Value::Null));
    assert_eq!(t.rd(attr::TARGET_LEVEL), Value::Null);
    assert_eq!(t.events(), vec![state_event(state::OPEN, Some(30))]);
    // No field: DefaultOpenLevel; an open valve moving to another level.
    assert_eq!(t.open(None, None), StatusIB::SUCCESS);
    assert_eq!(t.rd(attr::TARGET_LEVEL), u(45));
    assert_eq!(
        t.states(),
        (u(state::TRANSITIONING.into()), u(state::OPEN.into()))
    );
    assert!(t.rep(attr::CURRENT_LEVEL, u(45)));
    assert_eq!(t.events(), vec![state_event(state::OPEN, Some(45))]);
    assert_eq!(t.open(None, Some(100)), StatusIB::SUCCESS);
    assert!(t.rep(attr::CURRENT_LEVEL, u(100)));
    assert_eq!(t.events(), vec![state_event(state::OPEN, Some(100))]);
    // Close: TargetLevel 0.
    t.motions();
    assert_eq!(t.close(), StatusIB::SUCCESS);
    assert_eq!(t.rd(attr::TARGET_LEVEL), u(0));
    assert_eq!(
        t.motions(),
        vec![Motion {
            open: false,
            level: Some(0),
            duration_s: None,
        }]
    );
    assert!(t.rep(attr::CURRENT_LEVEL, u(40)));
    assert_eq!(t.rd(attr::CURRENT_STATE), u(state::TRANSITIONING.into()));
    assert!(t.rep(attr::CURRENT_LEVEL, u(0)));
    assert_eq!(t.states(), (u(state::CLOSED.into()), Value::Null));
    assert_eq!(t.events(), vec![state_event(state::CLOSED, Some(0))]);
    // Turned at the valve itself.
    assert!(t.rep(attr::CURRENT_LEVEL, u(60)));
    assert_eq!(t.states(), (u(state::OPEN.into()), Value::Null));
    assert_eq!(t.events(), vec![state_event(state::OPEN, Some(60))]);
    assert!(!t.rep(attr::CURRENT_LEVEL, u(101)));
    // Unknown level.
    assert!(t.rep(attr::CURRENT_LEVEL, Value::Null));
    assert_eq!(t.rd(attr::CURRENT_LEVEL), Value::Null);
}

// With Level the event always carries the new level: a state reported
// while the level is not known gives no event, the level that follows
// gives one with both.
// req: APP-4.6.9.1-001, APP-4.6.9.1.1-001, APP-4.6.9.1.2-001
#[test]
fn state_event_waits_for_a_known_level() {
    let mut c = Config::with_level(10);
    c.current_state = Some(state::CLOSED);
    let mut t = setup(valve(c));
    assert_eq!(t.rd(attr::CURRENT_LEVEL), Value::Null);
    assert!(t.rep(attr::CURRENT_STATE, u(state::OPEN.into())));
    assert_eq!(t.rd(attr::CURRENT_STATE), u(state::OPEN.into()));
    assert!(t.events().is_empty());
    assert!(t.rep(attr::CURRENT_LEVEL, u(70)));
    assert_eq!(t.events(), vec![state_event(state::OPEN, Some(70))]);
}

// Level without DefaultOpenLevel or LevelStep: the target is 100 and any
// level from 1 is supported.
// req: APP-4.6.8.1.3-011, APP-4.6.8.1.3-013, APP-4.6.7.7-005
#[test]
fn level_without_defaults() {
    let mut c = Config::new();
    c.level = true;
    let mut t = setup(valve(c));
    assert_eq!(
        t.read(attr::DEFAULT_OPEN_LEVEL),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    assert_eq!(t.read(attr::LEVEL_STEP), Err(Status::UNSUPPORTED_ATTRIBUTE));
    assert_eq!(t.rd(attr::CURRENT_LEVEL), Value::Null);
    assert_eq!(t.open(None, None), StatusIB::SUCCESS);
    assert_eq!(t.rd(attr::TARGET_LEVEL), u(100));
    assert_eq!(t.open(None, Some(37)), StatusIB::SUCCESS);
    assert_eq!(t.rd(attr::TARGET_LEVEL), u(37));
    assert_eq!(t.open(None, Some(0)).status, Status::CONSTRAINT_ERROR);
    assert!(t.rep(attr::CURRENT_LEVEL, u(37)));
    assert_eq!(t.states(), (u(state::OPEN.into()), Value::Null));
}

// Faults: ValveFault and its event as faults come and go; a fault that
// keeps the valve from moving fails Open and Close with
// FailureDueToFault, and changes nothing.
// req: APP-4.6.7.10-001, APP-4.6.8.1.3-001, APP-4.6.8.1.3-017, APP-4.6.9.1.2-002, APP-4.6.9.1.2-003
#[test]
fn faults() {
    let mut c = Config::new();
    c.current_state = Some(state::OPEN);
    let mut t = setup(valve(c));
    assert!(t.rep(attr::VALVE_FAULT, u(fault::BLOCKED.into())));
    assert_eq!(t.rd(attr::VALVE_FAULT), u(fault::BLOCKED.into()));
    assert_eq!(t.events(), vec![fault_event(fault::BLOCKED)]);
    let refused = StatusIB::cluster(vc::FAILURE_DUE_TO_FAULT);
    assert_eq!(t.open(Some(u(10)), None), refused);
    assert_eq!(t.close(), refused);
    assert_eq!(t.states(), (u(state::OPEN.into()), Value::Null));
    assert_eq!(t.rd(attr::OPEN_DURATION), Value::Null);
    assert!(t.motions().is_empty());
    // A leak alone does not stop it.
    let leak = fault::LEAKING;
    assert!(t.rep(attr::VALVE_FAULT, u(leak.into())));
    assert_eq!(t.events(), vec![fault_event(leak)]);
    assert_eq!(t.close(), StatusIB::SUCCESS);
    // Unchanged: no event.
    assert!(t.rep(attr::VALVE_FAULT, u(leak.into())));
    assert!(t.events().is_empty());
    assert!(t.rep(attr::VALVE_FAULT, u(0)));
    assert_eq!(t.events(), vec![fault_event(0)]);
    assert!(!t.rep(attr::VALVE_FAULT, u(0x40)));
}

// Without the optional elements: no ValveFault attribute and no events,
// yet a fault still stops the valve.
// req: APP-4.6.8.1.3-001
#[test]
fn without_optional_elements() {
    let mut c = Config::new();
    c.valve_fault = false;
    c.state_changed_event = false;
    c.fault_event = false;
    let mut t = setup(valve(c));
    assert_eq!(
        t.read(attr::VALVE_FAULT),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    assert!(t.rep(attr::VALVE_FAULT, u(fault::NOT_CONNECTED.into())));
    assert_eq!(
        t.open(None, None),
        StatusIB::cluster(vc::FAILURE_DUE_TO_FAULT)
    );
    assert!(t.rep(attr::VALVE_FAULT, u(0)));
    assert_eq!(t.open(None, None), StatusIB::SUCCESS);
    assert!(t.rep(attr::CURRENT_STATE, u(state::OPEN.into())));
    assert!(t.events().is_empty());
}

// On a device that follows its thing's reports, Open goes to the thing
// and is answered once it acted; the valve's state is what it reports.
// req: APP-4.6.8.1.3-016, CORE-9.12.4.1-001, CORE-9.12.4.2-001
#[test]
fn a_following_device_reports_its_valve() {
    let mut c = Config::new();
    c.current_state = Some(state::CLOSED);
    let mut t = setup(valve(c).following_reports());
    let (a, cs, n) = (t.a, t.c, t.n);
    let f = Value::Structure(open_fields(Some(u(600)), None));
    let i = t.w.start_invoke_at(a, cs, n, vc::ID, cmd::OPEN, f, None);
    let cmds = t.w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    let command = &cmds[0].1;
    assert_eq!(
        command.effects,
        vec![Effect::Valve(Motion {
            open: true,
            level: None,
            duration_s: Some(600),
        })]
    );
    assert!(t.rep(attr::CURRENT_STATE, u(state::OPEN.into())));
    let now = t.w.now;
    assert!(
        t.w.node
            .complete_command(command.ticket, Ok(()), now)
            .unwrap()
    );
    let done = t.w.events_of(a, i).into_iter().any(|e| {
        matches!(e, weft_im::engine::client::ClientEvent::InvokeResponse(_, r)
            if support::status(&r).status == Status::SUCCESS)
    });
    assert!(done);
    assert_eq!(t.states(), (u(state::OPEN.into()), Value::Null));
    assert_eq!(t.rd(attr::OPEN_DURATION), u(600));
    // The thing keeps its default duration itself.
    assert!(t.rep(attr::DEFAULT_OPEN_DURATION, u(120)));
    assert_eq!(t.rd(attr::DEFAULT_OPEN_DURATION), u(120));
    // A fault is refused at once, without the thing.
    assert!(t.rep(attr::VALVE_FAULT, u(fault::SHORT_CIRCUIT.into())));
    assert_eq!(t.close(), StatusIB::cluster(vc::FAILURE_DUE_TO_FAULT));
    assert!(t.w.node.take_commands().is_empty());
}

// DefaultOpenDuration and DefaultOpenLevel are kept across a restart.
// req: APP-4.6.7.2-001, APP-4.6.7.9-001
#[test]
fn defaults_survive_a_restart() {
    let mut t = setup(valve(level_config()));
    assert_eq!(t.wr(attr::DEFAULT_OPEN_DURATION, u(900)), Status::SUCCESS);
    assert_eq!(t.wr(attr::DEFAULT_OPEN_LEVEL, u(60)), Status::SUCCESS);
    let T { w, .. } = t;
    let mut w = w.restart();
    let n = endpoint(&mut w, valve(level_config()));
    let now = w.now;
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = support::drbg();
    w.admins[a].join_fabric(&mut d);
    let s = w.case(a, NODE).expect("case");
    let mut t = T {
        w,
        a,
        c: s,
        n,
        seen: 0,
    };
    assert_eq!(t.rd(attr::DEFAULT_OPEN_DURATION), u(900));
    assert_eq!(t.rd(attr::DEFAULT_OPEN_LEVEL), u(60));
}

// Configurations the cluster cannot have are refused.
// req: APP-4.6.7.11-001, APP-4.6.7.9-002
#[test]
fn bad_valve_configs() {
    let w = World::new(CommissioningFlow::Standard);
    let bad = |c: Config| w.node.device(Device::new().with_valve(c)).is_err();
    assert!(!bad(Config::new()));
    assert!(!bad(Config::with_level(50)));
    assert!(bad(Config::with_level(51)));
    assert!(bad(Config::with_level(0)));
    let mut c = Config::with_level(15);
    c.default_open_level = Some(50);
    assert!(bad(c));
    let mut c = Config::new();
    c.level_step = Some(10);
    assert!(bad(c));
    let mut c = Config::new();
    c.default_open_duration = Some(0);
    assert!(bad(c));
    let mut c = Config::new();
    c.blocking_faults = 0x80;
    assert!(bad(c));
}

/// Exposes `d` as a Water Valve, with these client clusters: what the
/// node says.
fn violations(w: &mut World, d: Device, clients: &[u32]) -> Vec<Violation> {
    let (_, mut clusters) = w.node.device(d).unwrap();
    if !clients.is_empty() {
        let server = BindingServer::new(
            BindingTable::default(),
            clients.iter().copied().collect(),
            3,
            9,
        );
        let b = weft_node::clusters::cluster(&binding::DEF, &InstanceConfig::default(), server)
            .unwrap();
        clusters.push((binding::ID, b));
    }
    let mut e = Endpoint {
        device_types: vec![(WATER_VALVE, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    e.client_clusters.extend(clients.iter().copied());
    let now = w.now;
    match w.node.expose(b"thing", e, now) {
        Ok(_) => {
            w.node.withdraw(b"thing", now).unwrap();
            Vec::new()
        }
        Err(ExposeError::DeviceType(v)) => v,
        Err(e) => panic!("{e:?}"),
    }
}

fn missing(cluster: u32) -> Violation {
    Violation::Cluster {
        device_type: WATER_VALVE,
        cluster,
        server: true,
    }
}

// The Water Valve: Identify and the valve cluster, with Flow Measurement
// optional as server and client.
// req: DEV-5.6.4-001, DEV-5.6.4-T001, DEV-5.6.4-T002, DEV-5.6.4-T003, DEV-5.6.4-T004
#[test]
fn water_valve_device_type() {
    let mut w = World::new(CommissioningFlow::Standard);
    assert_eq!(violations(&mut w, valve(Config::new()), &[]), vec![]);
    assert_eq!(
        violations(&mut w, Device::new().with_valve(Config::new()), &[]),
        vec![missing(0x0003)]
    );
    assert_eq!(
        violations(&mut w, Device::new().with_identify(identify()), &[]),
        vec![missing(vc::ID)]
    );
    let flow = valve(Config::with_level(10)).with_measurement(msr::Config::new(
        Measure::Flow,
        Some(0),
        Some(1000),
    ));
    assert_eq!(violations(&mut w, flow, &[FLOW]), vec![]);
}

// The flow through the valve, on its endpoint.
// req: DEV-5.6.4.3-001
#[test]
fn flow_through_the_valve() {
    let mut t = setup(valve(Config::new()).with_measurement(msr::Config::new(
        Measure::Flow,
        Some(0),
        Some(1000),
    )));
    assert!(t.report(FLOW, 0, u(42)));
    let (a, c, n) = (t.a, t.c, t.n);
    assert_eq!(t.w.read_at(a, c, n, FLOW, 0), Ok(u(42)));
}
