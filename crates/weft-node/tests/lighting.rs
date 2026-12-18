//! Identify, On/Off and Level Control on an application endpoint (App
//! 1.2, 1.5, 1.6) end to end.

mod support;

use std::time::Duration;

use support::wire::*;
use support::*;
use weft_im::engine::model::Endpoint;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::identify::{self as idf, IdentifyType};
use weft_node::app::level::{self as lvl, options};
use weft_node::app::on_off::{self as oo, feature as oof};
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ACCEPTED_COMMAND_LIST: u32 = 0xFFF9;

fn lamp_device() -> Device {
    Device::new()
        .with_identify(idf::Config {
            identify_type: IdentifyType::LightOutput,
            trigger_effect: true,
        })
        .with_on_off(oo::Config {
            features: oof::LT,
            on: false,
        })
        .with_level(lvl::Config::light())
        // A Dimmable Light (Device Library 4.2).
        .with_groups(true)
        .with_scenes(Default::default())
}

fn expose(w: &mut World, key: &[u8], d: Device) -> u16 {
    expose_as(w, key, d, (0x0101, 4))
}

/// Exposed with a device type of its own, so that endpoints differ.
fn expose_as(w: &mut World, key: &[u8], d: Device, device_type: (u32, u16)) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![device_type],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(key, e, now).unwrap()
}

fn setup_with(d: Device) -> (World, usize, SessionHandle, u16) {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let n = expose(&mut w, b"lamp", d);
    w.node.take_effects();
    (w, a, c, n)
}

fn setup() -> (World, usize, SessionHandle, u16) {
    setup_with(lamp_device())
}

/// An endpoint that is no light: a test vendor's device type.
fn setup_other(d: Device) -> (World, usize, SessionHandle, u16) {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let n = expose_as(&mut w, b"lamp", d, (0xFFF1_0001, 1));
    w.node.take_effects();
    (w, a, c, n)
}

fn cmd(w: &mut World, a: usize, c: SessionHandle, n: u16, cl: u32, id: u32, f: Value) -> Status {
    status(&w.invoke_at(a, c, n, cl, id, f, None).expect("a response")).status
}

fn rd(w: &mut World, a: usize, c: SessionHandle, n: u16, cl: u32, at: u32) -> Value {
    w.read_at(a, c, n, cl, at).expect("readable")
}

fn wr(w: &mut World, a: usize, c: SessionHandle, n: u16, cl: u32, at: u32, v: Value) -> Status {
    w.write(a, c, AttributePath::new(n, cl, at), v).unwrap()[0]
}

fn num(v: &Value) -> u64 {
    match v {
        Value::Unsigned(n) => *n,
        v => panic!("unsigned: {v:?}"),
    }
}

fn effects(w: &mut World) -> Vec<Effect> {
    w.node.take_effects().into_iter().map(|(_, e)| e).collect()
}

/// The attributes of `cluster` in subscription reports since the last
/// call.
fn reported(w: &mut World, a: usize, cluster: u32) -> Vec<(u32, Value)> {
    w.take_attribute_reports(a)
        .into_iter()
        .flatten()
        .filter(|(p, _)| p.cluster == Some(cluster))
        .map(|(p, v)| (p.attribute.unwrap(), v))
        .collect()
}

fn subscribe(w: &mut World, a: usize, c: SessionHandle, n: u16, cl: u32, attrs: &[u32]) {
    let paths = attrs
        .iter()
        .map(|at| AttributePath::new(n, cl, *at))
        .collect();
    w.subscribe_attributes(a, c, paths, 3600)
        .expect("subscribed");
    w.take_attribute_reports(a);
}

fn level_fields(level: u64, tenths: Option<u64>) -> Value {
    fields(&[
        (0, u(level)),
        (1, tenths.map_or(Value::Null, u)),
        (2, u(0)),
        (3, u(0)),
    ])
}

fn on(w: &mut World, a: usize, c: SessionHandle, n: u16) -> bool {
    rd(w, a, c, n, oo::ID, oo::attr::ON_OFF) == Value::Bool(true)
}

fn level(w: &mut World, a: usize, c: SessionHandle, n: u16) -> u64 {
    num(&rd(w, a, c, n, lvl::ID, lvl::attr::CURRENT_LEVEL))
}

// ----- Identify -----------------------------------------------------------

// IdentifyTime counts down a second at a time; only a client's change and
// reaching 0 are reported.
// req: APP-1.2.1-001, APP-1.2.5.1-001, APP-1.2.5.1-002, APP-1.2.5.1-004, APP-1.2.5.1-005, APP-1.2.5.1-006, APP-1.2.5.2-001, APP-1.2.5.2-002, APP-1.2.6.1-001, APP-1.2.6.1.1-001, CORE-7.7.8-002
#[test]
fn identify_counts_down_and_reports_quietly() {
    let (mut w, a, c, n) = setup();
    assert_eq!(rd(&mut w, a, c, n, idf::ID, CLUSTER_REVISION), u(6));
    assert_eq!(rd(&mut w, a, c, n, idf::ID, idf::attr::IDENTIFY_TYPE), u(1));
    subscribe(&mut w, a, c, n, idf::ID, &[idf::attr::IDENTIFY_TIME]);
    let st = wr(&mut w, a, c, n, idf::ID, idf::attr::IDENTIFY_TIME, u(5));
    assert_eq!(st, Status::SUCCESS);
    assert!(effects(&mut w).contains(&Effect::Identify { time: 5 }));
    w.advance(Duration::from_millis(100));
    assert_eq!(reported(&mut w, a, idf::ID), vec![(0, u(5))]);
    w.advance(Duration::from_millis(2000));
    assert_eq!(rd(&mut w, a, c, n, idf::ID, idf::attr::IDENTIFY_TIME), u(3));
    assert!(w.node.core().groups.endpoints.contains(&n));
    // The countdown itself is not reported.
    assert_eq!(reported(&mut w, a, idf::ID), vec![]);
    w.advance(Duration::from_millis(3000));
    assert_eq!(rd(&mut w, a, c, n, idf::ID, idf::attr::IDENTIFY_TIME), u(0));
    assert_eq!(reported(&mut w, a, idf::ID), vec![(0, u(0))]);
    assert!(effects(&mut w).contains(&Effect::Identify { time: 0 }));
    // The Identify command sets it, and 0 stops identifying.
    let f = fields(&[(0, u(60))]);
    assert_eq!(
        cmd(&mut w, a, c, n, idf::ID, idf::cmd::IDENTIFY, f),
        Status::SUCCESS
    );
    assert_eq!(
        rd(&mut w, a, c, n, idf::ID, idf::attr::IDENTIFY_TIME),
        u(60)
    );
    let f = fields(&[(0, u(0))]);
    assert_eq!(
        cmd(&mut w, a, c, n, idf::ID, idf::cmd::IDENTIFY, f),
        Status::SUCCESS
    );
    assert_eq!(rd(&mut w, a, c, n, idf::ID, idf::attr::IDENTIFY_TIME), u(0));
    assert_eq!(
        effects(&mut w),
        vec![Effect::Identify { time: 60 }, Effect::Identify { time: 0 }]
    );
}

// TriggerEffect runs every effect, with the default for a variant the
// device does not have.
// req: APP-1.2.6.1.1-002, APP-1.2.6.1.1-003, APP-1.2.6.1.1-004, APP-1.2.6.1.1-006, APP-1.2.6.1.1-007, APP-1.2.6.1.1-008, APP-1.2.6.1.1-009, APP-1.2.6.1.1-010, CORE-7.19.2.19-008
#[test]
fn trigger_effect_runs_the_effect() {
    let (mut w, a, c, n) = setup();
    for e in [0x00, 0x01, 0x02, 0x0B, 0xFE, 0xFF] {
        let f = fields(&[(0, u(e)), (1, u(0))]);
        let st = cmd(&mut w, a, c, n, idf::ID, idf::cmd::TRIGGER_EFFECT, f);
        assert_eq!(st, Status::SUCCESS);
        assert_eq!(
            effects(&mut w),
            vec![Effect::TriggerEffect {
                effect: e as u8,
                variant: 0
            }]
        );
    }
    let f = fields(&[(0, u(0x02)), (1, u(7))]);
    assert_eq!(
        cmd(&mut w, a, c, n, idf::ID, idf::cmd::TRIGGER_EFFECT, f),
        Status::SUCCESS
    );
    assert_eq!(
        effects(&mut w),
        vec![Effect::TriggerEffect {
            effect: 2,
            variant: 0
        }]
    );
    // A reserved effect is no effect at all.
    let f = fields(&[(0, u(0x05)), (1, u(0))]);
    assert_eq!(
        cmd(&mut w, a, c, n, idf::ID, idf::cmd::TRIGGER_EFFECT, f),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(effects(&mut w), vec![]);
}

// ----- On/Off -------------------------------------------------------------

// Off, On and Toggle.
// req: APP-1.5.1-001, APP-1.5.4-001, APP-1.5.7.1.1-001, APP-1.5.7.1.1-002, APP-1.5.7.1.1-004, APP-1.5.7.1.1-005, APP-1.5.7.1.1-007, APP-1.5.7.1.1-008, APP-1.5.7.1.1-009, CORE-9.12.4.1-001
#[test]
fn on_off_and_toggle() {
    let (mut w, a, c, n) = setup();
    assert_eq!(rd(&mut w, a, c, n, oo::ID, CLUSTER_REVISION), u(6));
    assert_eq!(rd(&mut w, a, c, n, oo::ID, FEATURE_MAP), u(1));
    assert!(!on(&mut w, a, c, n));
    assert_eq!(
        cmd(&mut w, a, c, n, oo::ID, oo::cmd::ON, fields(&[])),
        Status::SUCCESS
    );
    assert!(on(&mut w, a, c, n));
    assert!(effects(&mut w).contains(&Effect::OnOff {
        on: true,
        transition_ms: 0
    }));
    // On with OnTime 0 clears OffWaitTime.
    wr(&mut w, a, c, n, oo::ID, oo::attr::OFF_WAIT_TIME, u(30));
    assert_eq!(
        cmd(&mut w, a, c, n, oo::ID, oo::cmd::ON, fields(&[])),
        Status::SUCCESS
    );
    assert_eq!(rd(&mut w, a, c, n, oo::ID, oo::attr::OFF_WAIT_TIME), u(0));
    // Off clears OnTime.
    wr(&mut w, a, c, n, oo::ID, oo::attr::ON_TIME, u(30));
    assert_eq!(
        cmd(&mut w, a, c, n, oo::ID, oo::cmd::OFF, fields(&[])),
        Status::SUCCESS
    );
    assert!(!on(&mut w, a, c, n));
    assert_eq!(rd(&mut w, a, c, n, oo::ID, oo::attr::ON_TIME), u(0));
    // Toggle: on, clearing OffWaitTime as OnTime is 0; then off, clearing
    // OnTime.
    wr(&mut w, a, c, n, oo::ID, oo::attr::OFF_WAIT_TIME, u(30));
    assert_eq!(
        cmd(&mut w, a, c, n, oo::ID, oo::cmd::TOGGLE, fields(&[])),
        Status::SUCCESS
    );
    assert!(on(&mut w, a, c, n));
    assert_eq!(rd(&mut w, a, c, n, oo::ID, oo::attr::OFF_WAIT_TIME), u(0));
    wr(&mut w, a, c, n, oo::ID, oo::attr::ON_TIME, u(30));
    assert_eq!(
        cmd(&mut w, a, c, n, oo::ID, oo::cmd::TOGGLE, fields(&[])),
        Status::SUCCESS
    );
    assert!(!on(&mut w, a, c, n));
    assert_eq!(rd(&mut w, a, c, n, oo::ID, oo::attr::ON_TIME), u(0));
}

// OffOnly: Off only.
// req: APP-1.5.4.3-001, APP-1.5.7.1.1-003, APP-1.5.7.1.1-006
#[test]
fn off_only_has_no_on() {
    let d = Device::new().with_on_off(oo::Config {
        features: oof::OFFONLY,
        on: true,
    });
    let (mut w, a, c, n) = setup_other(d);
    let accepted = rd(&mut w, a, c, n, oo::ID, ACCEPTED_COMMAND_LIST);
    assert_eq!(
        accepted,
        Value::Array(vec![weft_tlv::Element::anonymous(u(0))])
    );
    for id in [oo::cmd::ON, oo::cmd::TOGGLE] {
        assert_eq!(
            cmd(&mut w, a, c, n, oo::ID, id, fields(&[])),
            Status::UNSUPPORTED_COMMAND
        );
    }
    assert!(on(&mut w, a, c, n));
    assert_eq!(
        cmd(&mut w, a, c, n, oo::ID, oo::cmd::OFF, fields(&[])),
        Status::SUCCESS
    );
    assert!(!on(&mut w, a, c, n));
}

fn timed(
    w: &mut World,
    a: usize,
    c: SessionHandle,
    n: u16,
    only_when_on: bool,
    t: u64,
    wait: u64,
) -> Status {
    let f = fields(&[(0, u(only_when_on.into())), (1, u(t)), (2, u(wait))]);
    cmd(w, a, c, n, oo::ID, oo::cmd::ON_WITH_TIMED_OFF, f)
}

// OnWithTimedOff: the Timed On and Delayed Off states.
// req: APP-1.5.6.4-001, APP-1.5.6.4-002, APP-1.5.6.5-001, APP-1.5.6.5-002, APP-1.5.7.1.1-022, APP-1.5.7.1.1-023, APP-1.5.7.1.1-024, APP-1.5.7.1.1-025, APP-1.5.7.1.1-026, APP-1.5.7.1.1-027, APP-1.5.7.1.1-028, APP-1.5.7.1.1-029, APP-1.5.7.1.1-030, APP-1.5.7.1.1-031, APP-1.5.7.1.1-032, APP-1.5.7.1.1-033
#[test]
fn on_with_timed_off_counts_down() {
    let (mut w, a, c, n) = setup();
    let get = |w: &mut World, at| num(&rd(w, a, c, n, oo::ID, at));
    // AcceptOnlyWhenOn while off: discarded.
    assert_eq!(timed(&mut w, a, c, n, true, 30, 20), Status::SUCCESS);
    assert!(!on(&mut w, a, c, n));
    assert_eq!(get(&mut w, oo::attr::ON_TIME), 0);
    // Timed On: on for 3 s, counting down in tenths.
    assert_eq!(timed(&mut w, a, c, n, false, 30, 20), Status::SUCCESS);
    assert!(on(&mut w, a, c, n));
    assert_eq!(get(&mut w, oo::attr::OFF_WAIT_TIME), 20);
    w.advance(Duration::from_millis(1000));
    assert_eq!(get(&mut w, oo::attr::ON_TIME), 20);
    // A shorter OnTime does not cut it short; a longer one extends it.
    assert_eq!(timed(&mut w, a, c, n, true, 5, 20), Status::SUCCESS);
    assert_eq!(get(&mut w, oo::attr::ON_TIME), 20);
    assert_eq!(timed(&mut w, a, c, n, true, 25, 20), Status::SUCCESS);
    assert_eq!(get(&mut w, oo::attr::ON_TIME), 25);
    w.advance(Duration::from_millis(2600));
    // OnTime reached 0: off, and OffWaitTime 0.
    assert!(!on(&mut w, a, c, n));
    assert_eq!(get(&mut w, oo::attr::ON_TIME), 0);
    assert_eq!(get(&mut w, oo::attr::OFF_WAIT_TIME), 0);
    // Delayed Off: Off during Timed On guards the off state.
    assert_eq!(timed(&mut w, a, c, n, false, 30, 20), Status::SUCCESS);
    assert_eq!(
        cmd(&mut w, a, c, n, oo::ID, oo::cmd::OFF, fields(&[])),
        Status::SUCCESS
    );
    w.advance(Duration::from_millis(500));
    assert_eq!(get(&mut w, oo::attr::OFF_WAIT_TIME), 15);
    // An OnWithTimedOff now only shortens the guard, and stays off.
    assert_eq!(timed(&mut w, a, c, n, false, 30, 40), Status::SUCCESS);
    assert!(!on(&mut w, a, c, n));
    assert_eq!(get(&mut w, oo::attr::OFF_WAIT_TIME), 15);
    assert_eq!(timed(&mut w, a, c, n, false, 30, 10), Status::SUCCESS);
    assert_eq!(get(&mut w, oo::attr::OFF_WAIT_TIME), 10);
    w.advance(Duration::from_millis(1500));
    assert_eq!(get(&mut w, oo::attr::OFF_WAIT_TIME), 0);
    // The guard is over: the next one turns on.
    assert_eq!(timed(&mut w, a, c, n, false, 30, 10), Status::SUCCESS);
    assert!(on(&mut w, a, c, n));
    // 0xFFFF in either: no countdown.
    assert_eq!(
        cmd(&mut w, a, c, n, oo::ID, oo::cmd::OFF, fields(&[])),
        Status::SUCCESS
    );
    w.advance(Duration::from_millis(2000));
    assert_eq!(get(&mut w, oo::attr::OFF_WAIT_TIME), 0);
    cmd(&mut w, a, c, n, oo::ID, oo::cmd::ON, fields(&[]));
    wr(&mut w, a, c, n, oo::ID, oo::attr::ON_TIME, u(0xFFFF));
    assert_eq!(timed(&mut w, a, c, n, false, 10, 10), Status::SUCCESS);
    w.advance(Duration::from_millis(2000));
    assert_eq!(get(&mut w, oo::attr::ON_TIME), 0xFFFF);
    assert!(on(&mut w, a, c, n));
    // Writes take effect while counting down: a written OnTime counts on.
    assert_eq!(
        cmd(&mut w, a, c, n, oo::ID, oo::cmd::OFF, fields(&[])),
        Status::SUCCESS
    );
    assert_eq!(timed(&mut w, a, c, n, false, 50, 10), Status::SUCCESS);
    wr(&mut w, a, c, n, oo::ID, oo::attr::ON_TIME, u(5));
    w.advance(Duration::from_millis(600));
    assert!(!on(&mut w, a, c, n));
}

// OffWithEffect stores the global scene once; OnWithRecallGlobalScene
// brings it back once.
// req: APP-1.5.6.3-001, APP-1.5.7.1.1-010, APP-1.5.7.1.1-011, APP-1.5.7.1.1-012, APP-1.5.7.1.1-013, APP-1.5.7.1.1-014, APP-1.5.7.1.1-015, APP-1.5.7.1.1-016, APP-1.5.7.1.1-017, APP-1.5.7.1.1-018, APP-1.5.7.1.1-019, APP-1.5.7.1.1-020, APP-1.5.7.1.1-021
#[test]
fn off_with_effect_keeps_the_global_scene() {
    let (mut w, a, c, n) = setup();
    let gsc = |w: &mut World| rd(w, a, c, n, oo::ID, oo::attr::GLOBAL_SCENE_CONTROL);
    assert_eq!(
        cmd(&mut w, a, c, n, oo::ID, oo::cmd::ON, fields(&[])),
        Status::SUCCESS
    );
    let st = cmd(
        &mut w,
        a,
        c,
        n,
        lvl::ID,
        lvl::cmd::MOVE_TO_LEVEL,
        level_fields(100, Some(0)),
    );
    assert_eq!(st, Status::SUCCESS);
    assert_eq!(gsc(&mut w), Value::Bool(true));
    effects(&mut w);
    // DyingLight has no variant 2: the default runs.
    let f = fields(&[(0, u(1)), (1, u(2))]);
    assert_eq!(
        cmd(&mut w, a, c, n, oo::ID, oo::cmd::OFF_WITH_EFFECT, f),
        Status::SUCCESS
    );
    assert_eq!(
        effects(&mut w),
        vec![Effect::OffWithEffect {
            effect: 1,
            variant: 0
        }]
    );
    assert!(!on(&mut w, a, c, n));
    assert_eq!(gsc(&mut w), Value::Bool(false));
    // Changed while off; a second OffWithEffect does not store again.
    let f = fields(&[(0, u(20)), (1, u(0)), (2, u(1)), (3, u(1))]);
    assert_eq!(
        cmd(&mut w, a, c, n, lvl::ID, lvl::cmd::MOVE_TO_LEVEL, f),
        Status::SUCCESS
    );
    assert_eq!(level(&mut w, a, c, n), 20);
    let f = fields(&[(0, u(0)), (1, u(1))]);
    assert_eq!(
        cmd(&mut w, a, c, n, oo::ID, oo::cmd::OFF_WITH_EFFECT, f),
        Status::SUCCESS
    );
    let recall = oo::cmd::ON_WITH_RECALL_GLOBAL_SCENE;
    wr(&mut w, a, c, n, oo::ID, oo::attr::OFF_WAIT_TIME, u(30));
    assert_eq!(
        cmd(&mut w, a, c, n, oo::ID, recall, fields(&[])),
        Status::SUCCESS
    );
    assert!(on(&mut w, a, c, n));
    assert_eq!(level(&mut w, a, c, n), 100);
    assert_eq!(gsc(&mut w), Value::Bool(true));
    assert_eq!(rd(&mut w, a, c, n, oo::ID, oo::attr::OFF_WAIT_TIME), u(0));
    // With GlobalSceneControl TRUE the command is discarded.
    let st = cmd(
        &mut w,
        a,
        c,
        n,
        lvl::ID,
        lvl::cmd::MOVE_TO_LEVEL,
        level_fields(50, Some(0)),
    );
    assert_eq!(st, Status::SUCCESS);
    assert_eq!(
        cmd(&mut w, a, c, n, oo::ID, recall, fields(&[])),
        Status::SUCCESS
    );
    assert_eq!(level(&mut w, a, c, n), 50);
}

// A level command with On/Off that turns the light on sets
// GlobalSceneControl and clears OffWaitTime; one that turns it off clears
// OnTime.
// req: APP-1.5.4.1-001, APP-1.5.4.1-002, APP-1.6.4.1.4-001, APP-1.6.7.1.1-034, APP-1.6.7.1.1-035, APP-1.6.4.1.2-001
#[test]
fn level_with_on_off_switches() {
    let (mut w, a, c, n) = setup();
    let f = fields(&[(0, u(0)), (1, u(1))]);
    cmd(&mut w, a, c, n, oo::ID, oo::cmd::ON, fields(&[]));
    cmd(&mut w, a, c, n, oo::ID, oo::cmd::OFF_WITH_EFFECT, f);
    wr(&mut w, a, c, n, oo::ID, oo::attr::OFF_WAIT_TIME, u(30));
    // Without On/Off: no change to OnOff (Options allow it while off).
    let f = fields(&[(0, u(80)), (1, u(0)), (2, u(1)), (3, u(1))]);
    cmd(&mut w, a, c, n, lvl::ID, lvl::cmd::MOVE_TO_LEVEL, f);
    assert!(!on(&mut w, a, c, n));
    let with = lvl::cmd::MOVE_TO_LEVEL_WITH_ON_OFF;
    assert_eq!(
        cmd(&mut w, a, c, n, lvl::ID, with, level_fields(120, Some(0))),
        Status::SUCCESS
    );
    assert!(on(&mut w, a, c, n));
    assert_eq!(
        rd(&mut w, a, c, n, oo::ID, oo::attr::GLOBAL_SCENE_CONTROL),
        Value::Bool(true)
    );
    assert_eq!(rd(&mut w, a, c, n, oo::ID, oo::attr::OFF_WAIT_TIME), u(0));
    wr(&mut w, a, c, n, oo::ID, oo::attr::ON_TIME, u(30));
    // To the minimum with On/Off: off at the end, OnTime cleared.
    let mv = fields(&[(0, u(1)), (1, u(254)), (2, u(0)), (3, u(0))]);
    assert_eq!(
        cmd(&mut w, a, c, n, lvl::ID, lvl::cmd::MOVE_WITH_ON_OFF, mv),
        Status::SUCCESS
    );
    assert!(on(&mut w, a, c, n));
    w.advance(Duration::from_millis(600));
    assert_eq!(level(&mut w, a, c, n), 1);
    assert!(!on(&mut w, a, c, n));
    assert_eq!(rd(&mut w, a, c, n, oo::ID, oo::attr::ON_TIME), u(0));
}

// ----- Level Control ------------------------------------------------------

// MoveToLevel over a transition, clipped to the device's range; null takes
// OnOffTransitionTime.
// req: APP-1.6.1-001, APP-1.6.4-001, APP-1.6.6.2-001, APP-1.6.6.3-001, APP-1.6.6.4-001, APP-1.6.6.4-002, APP-1.6.6.5-001, APP-1.6.6.5-002, APP-1.6.7.1.1-006, APP-1.6.7.1.1-007, APP-1.6.7.1.1-008, APP-1.6.7.1.1-009, APP-1.6.7.1.1-010, APP-1.6.4.1.4-002, APP-1.6.4.1.4-003, APP-1.6.4.1.4-004, APP-1.6.4.1.4-005
#[test]
fn move_to_level_over_time() {
    let (mut w, a, c, n) = setup();
    assert_eq!(rd(&mut w, a, c, n, lvl::ID, CLUSTER_REVISION), u(7));
    assert_eq!(rd(&mut w, a, c, n, lvl::ID, FEATURE_MAP), u(3));
    assert_eq!(rd(&mut w, a, c, n, lvl::ID, lvl::attr::MIN_LEVEL), u(1));
    assert_eq!(rd(&mut w, a, c, n, lvl::ID, lvl::attr::MAX_LEVEL), u(254));
    cmd(&mut w, a, c, n, oo::ID, oo::cmd::ON, fields(&[]));
    assert_eq!(level(&mut w, a, c, n), 254);
    effects(&mut w);
    let st = cmd(
        &mut w,
        a,
        c,
        n,
        lvl::ID,
        lvl::cmd::MOVE_TO_LEVEL,
        level_fields(54, Some(20)),
    );
    assert_eq!(st, Status::SUCCESS);
    assert_eq!(
        effects(&mut w),
        vec![Effect::Level {
            level: 54,
            transition_ms: 2000
        }]
    );
    assert_eq!(
        rd(&mut w, a, c, n, lvl::ID, lvl::attr::REMAINING_TIME),
        u(20)
    );
    w.advance(Duration::from_millis(1000));
    assert_eq!(level(&mut w, a, c, n), 154);
    assert_eq!(
        rd(&mut w, a, c, n, lvl::ID, lvl::attr::REMAINING_TIME),
        u(10)
    );
    w.advance(Duration::from_millis(1000));
    assert_eq!(level(&mut w, a, c, n), 54);
    assert_eq!(
        rd(&mut w, a, c, n, lvl::ID, lvl::attr::REMAINING_TIME),
        u(0)
    );
    // Null transition: OnOffTransitionTime.
    wr(
        &mut w,
        a,
        c,
        n,
        lvl::ID,
        lvl::attr::ON_OFF_TRANSITION_TIME,
        u(10),
    );
    cmd(
        &mut w,
        a,
        c,
        n,
        lvl::ID,
        lvl::cmd::MOVE_TO_LEVEL,
        level_fields(154, None),
    );
    assert_eq!(
        rd(&mut w, a, c, n, lvl::ID, lvl::attr::REMAINING_TIME),
        u(10)
    );
    w.advance(Duration::from_millis(1000));
    assert_eq!(level(&mut w, a, c, n), 154);
    // Clipped to MinLevel; never 0 with Lighting.
    cmd(
        &mut w,
        a,
        c,
        n,
        lvl::ID,
        lvl::cmd::MOVE_TO_LEVEL,
        level_fields(0, Some(0)),
    );
    assert_eq!(level(&mut w, a, c, n), 1);
    // Without OnOffTransitionTime, null is as fast as able.
    let d = Device::new().with_level(lvl::Config {
        features: 0,
        min: 10,
        max: 200,
        level: Some(100),
        transitions: false,
    });
    let n2 = expose_as(&mut w, b"pump", d, (0xFFF1_0001, 1));
    assert_eq!(
        w.read_at(a, c, n2, lvl::ID, lvl::attr::ON_OFF_TRANSITION_TIME),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    cmd(
        &mut w,
        a,
        c,
        n2,
        lvl::ID,
        lvl::cmd::MOVE_TO_LEVEL,
        level_fields(250, None),
    );
    assert_eq!(level(&mut w, a, c, n2), 200);
    cmd(
        &mut w,
        a,
        c,
        n2,
        lvl::ID,
        lvl::cmd::MOVE_TO_LEVEL,
        level_fields(3, Some(0)),
    );
    assert_eq!(level(&mut w, a, c, n2), 10);
}

// Move at a rate, Step by a size, Stop where it is.
// req: APP-1.6.7.1.1-011, APP-1.6.7.1.1-012, APP-1.6.7.1.1-014, APP-1.6.7.1.1-015, APP-1.6.7.1.1-016, APP-1.6.7.1.1-017, APP-1.6.7.1.1-018, APP-1.6.7.1.1-019, APP-1.6.7.1.1-020, APP-1.6.7.1.1-021, APP-1.6.7.1.1-023, APP-1.6.7.1.1-024, APP-1.6.7.1.1-025, APP-1.6.7.1.1-026, APP-1.6.7.1.1-027, APP-1.6.7.1.1-028, APP-1.6.7.1.1-029, APP-1.6.7.1.1-030, APP-1.6.7.1.1-031, APP-1.6.6.9.2-012
#[test]
fn move_step_and_stop() {
    let (mut w, a, c, n) = setup();
    cmd(&mut w, a, c, n, oo::ID, oo::cmd::ON, fields(&[]));
    cmd(
        &mut w,
        a,
        c,
        n,
        lvl::ID,
        lvl::cmd::MOVE_TO_LEVEL,
        level_fields(54, Some(0)),
    );
    let mv = |mode: u64, rate: Value| fields(&[(0, u(mode)), (1, rate), (2, u(0)), (3, u(0))]);
    assert_eq!(
        cmd(&mut w, a, c, n, lvl::ID, lvl::cmd::MOVE, mv(0, u(0))),
        Status::INVALID_COMMAND
    );
    assert_eq!(
        cmd(&mut w, a, c, n, lvl::ID, lvl::cmd::MOVE, mv(0, u(100))),
        Status::SUCCESS
    );
    w.advance(Duration::from_millis(1000));
    assert_eq!(level(&mut w, a, c, n), 154);
    let stop = fields(&[(0, u(0)), (1, u(0))]);
    assert_eq!(
        cmd(&mut w, a, c, n, lvl::ID, lvl::cmd::STOP, stop.clone()),
        Status::SUCCESS
    );
    assert_eq!(
        rd(&mut w, a, c, n, lvl::ID, lvl::attr::REMAINING_TIME),
        u(0)
    );
    w.advance(Duration::from_millis(1000));
    assert_eq!(level(&mut w, a, c, n), 154);
    // Null rate: DefaultMoveRate.
    wr(
        &mut w,
        a,
        c,
        n,
        lvl::ID,
        lvl::attr::DEFAULT_MOVE_RATE,
        u(50),
    );
    cmd(&mut w, a, c, n, lvl::ID, lvl::cmd::MOVE, mv(1, Value::Null));
    w.advance(Duration::from_millis(1000));
    assert_eq!(level(&mut w, a, c, n), 104);
    cmd(&mut w, a, c, n, lvl::ID, lvl::cmd::STOP_WITH_ON_OFF, stop);
    // Null rate and no DefaultMoveRate: at once.
    wr(
        &mut w,
        a,
        c,
        n,
        lvl::ID,
        lvl::attr::DEFAULT_MOVE_RATE,
        Value::Null,
    );
    cmd(&mut w, a, c, n, lvl::ID, lvl::cmd::MOVE, mv(0, Value::Null));
    assert_eq!(level(&mut w, a, c, n), 254);
    let step = |mode: u64, size: u64, t: Value| {
        fields(&[(0, u(mode)), (1, u(size)), (2, t), (3, u(0)), (4, u(0))])
    };
    assert_eq!(
        cmd(&mut w, a, c, n, lvl::ID, lvl::cmd::STEP, step(1, 0, u(10))),
        Status::INVALID_COMMAND
    );
    assert_eq!(
        cmd(
            &mut w,
            a,
            c,
            n,
            lvl::ID,
            lvl::cmd::STEP,
            step(1, 100, u(10))
        ),
        Status::SUCCESS
    );
    w.advance(Duration::from_millis(1000));
    assert_eq!(level(&mut w, a, c, n), 154);
    cmd(
        &mut w,
        a,
        c,
        n,
        lvl::ID,
        lvl::cmd::MOVE_TO_LEVEL,
        level_fields(41, Some(0)),
    );
    // Stopped by the minimum: 40 of 80 units, so half the time.
    effects(&mut w);
    cmd(&mut w, a, c, n, lvl::ID, lvl::cmd::STEP, step(1, 80, u(20)));
    assert_eq!(
        effects(&mut w),
        vec![Effect::Level {
            level: 1,
            transition_ms: 1000
        }]
    );
    w.advance(Duration::from_millis(1000));
    assert_eq!(level(&mut w, a, c, n), 1);
    // Null step time: at once.
    cmd(
        &mut w,
        a,
        c,
        n,
        lvl::ID,
        lvl::cmd::STEP,
        step(0, 10, Value::Null),
    );
    assert_eq!(level(&mut w, a, c, n), 11);
}

// While off, commands without On/Off stop at Options processing unless
// ExecuteIfOff, from the attribute or the command's override.
// req: APP-1.6.6.9-001, APP-1.6.6.9-002, APP-1.6.6.9-003, APP-1.6.7.1.1-001, APP-1.6.7.1.1-002, APP-1.6.7.1.1-003, APP-1.6.7.1.1-004, APP-1.6.7.1.1-005, APP-1.6.6.9.2-002
#[test]
fn options_hold_level_commands_while_off() {
    let (mut w, a, c, n) = setup();
    cmd(
        &mut w,
        a,
        c,
        n,
        lvl::ID,
        lvl::cmd::MOVE_TO_LEVEL,
        level_fields(100, Some(0)),
    );
    assert_eq!(level(&mut w, a, c, n), 254);
    // Override sets ExecuteIfOff for this command only.
    let f = fields(&[(0, u(100)), (1, u(0)), (2, u(1)), (3, u(1))]);
    cmd(&mut w, a, c, n, lvl::ID, lvl::cmd::MOVE_TO_LEVEL, f);
    assert_eq!(level(&mut w, a, c, n), 100);
    assert!(!on(&mut w, a, c, n));
    let st = wr(
        &mut w,
        a,
        c,
        n,
        lvl::ID,
        lvl::attr::OPTIONS,
        u(options::EXECUTE_IF_OFF.into()),
    );
    assert_eq!(st, Status::SUCCESS);
    cmd(
        &mut w,
        a,
        c,
        n,
        lvl::ID,
        lvl::cmd::MOVE_TO_LEVEL,
        level_fields(90, Some(0)),
    );
    assert_eq!(level(&mut w, a, c, n), 90);
    // And the mask can clear it again.
    let f = fields(&[(0, u(80)), (1, u(0)), (2, u(1)), (3, u(0))]);
    cmd(&mut w, a, c, n, lvl::ID, lvl::cmd::MOVE_TO_LEVEL, f);
    assert_eq!(level(&mut w, a, c, n), 90);
    // Without Lighting, CoupleColorTempToLevel is zero and ignored.
    let d = Device::new().with_level(lvl::Config {
        features: lvl::feature::OO,
        min: 0,
        max: 254,
        level: Some(0),
        transitions: true,
    });
    let n2 = expose_as(&mut w, b"fan", d, (0xFFF1_0002, 1));
    wr(&mut w, a, c, n2, lvl::ID, lvl::attr::OPTIONS, u(3));
    assert_eq!(rd(&mut w, a, c, n2, lvl::ID, lvl::attr::OPTIONS), u(1));
}

// On and Off fade the level and bring back the level from before, or
// OnLevel; a fade interrupted keeps the level first stored.
// req: APP-1.6.4.1.1-001, APP-1.6.4.1.1-002, APP-1.6.6.9.2-003, APP-1.6.6.9.2-006, APP-1.6.6.9.2-008, APP-1.6.6.9.2-009, APP-1.6.6.9.2-010, APP-1.6.6.9.2-011
#[test]
fn on_and_off_fade_the_level() {
    let (mut w, a, c, n) = setup();
    cmd(&mut w, a, c, n, oo::ID, oo::cmd::ON, fields(&[]));
    cmd(
        &mut w,
        a,
        c,
        n,
        lvl::ID,
        lvl::cmd::MOVE_TO_LEVEL,
        level_fields(201, Some(0)),
    );
    wr(
        &mut w,
        a,
        c,
        n,
        lvl::ID,
        lvl::attr::ON_OFF_TRANSITION_TIME,
        u(20),
    );
    effects(&mut w);
    cmd(&mut w, a, c, n, oo::ID, oo::cmd::OFF, fields(&[]));
    assert_eq!(
        effects(&mut w),
        vec![Effect::OnOff {
            on: false,
            transition_ms: 2000
        }]
    );
    w.advance(Duration::from_millis(1000));
    assert_eq!(level(&mut w, a, c, n), 101);
    // On before the fade ends: back up to the level first stored.
    cmd(&mut w, a, c, n, oo::ID, oo::cmd::ON, fields(&[]));
    assert_eq!(level(&mut w, a, c, n), 1);
    w.advance(Duration::from_millis(1000));
    assert_eq!(level(&mut w, a, c, n), 101);
    w.advance(Duration::from_millis(1000));
    assert_eq!(level(&mut w, a, c, n), 201);
    // A fade to off ends back at the stored level, without OnLevel.
    cmd(&mut w, a, c, n, oo::ID, oo::cmd::OFF, fields(&[]));
    w.advance(Duration::from_millis(2000));
    assert_eq!(level(&mut w, a, c, n), 201);
    // OnLevel, OnTransitionTime and OffTransitionTime.
    wr(&mut w, a, c, n, lvl::ID, lvl::attr::ON_LEVEL, u(51));
    wr(
        &mut w,
        a,
        c,
        n,
        lvl::ID,
        lvl::attr::ON_TRANSITION_TIME,
        u(10),
    );
    wr(
        &mut w,
        a,
        c,
        n,
        lvl::ID,
        lvl::attr::OFF_TRANSITION_TIME,
        u(5),
    );
    cmd(&mut w, a, c, n, oo::ID, oo::cmd::ON, fields(&[]));
    w.advance(Duration::from_millis(500));
    assert_eq!(level(&mut w, a, c, n), 26);
    w.advance(Duration::from_millis(500));
    assert_eq!(level(&mut w, a, c, n), 51);
    cmd(&mut w, a, c, n, oo::ID, oo::cmd::OFF, fields(&[]));
    w.advance(Duration::from_millis(500));
    // With OnLevel the fade leaves the level at the minimum.
    assert_eq!(level(&mut w, a, c, n), 1);
    // OnLevel outside MinLevel to MaxLevel.
    assert_eq!(
        wr(&mut w, a, c, n, lvl::ID, lvl::attr::ON_LEVEL, u(0)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        wr(&mut w, a, c, n, lvl::ID, lvl::attr::ON_LEVEL, Value::Null),
        Status::SUCCESS
    );
}

// CurrentLevel is reported at most once a second while it moves and at
// the end; RemainingTime when it starts above a second and at 0.
// req: APP-1.6.6.2-002, APP-1.6.6.3-002, APP-1.6.6.3-003, CORE-7.7.8-002
#[test]
fn level_reports_quietly() {
    let (mut w, a, c, n) = setup();
    cmd(&mut w, a, c, n, oo::ID, oo::cmd::ON, fields(&[]));
    subscribe(
        &mut w,
        a,
        c,
        n,
        lvl::ID,
        &[lvl::attr::CURRENT_LEVEL, lvl::attr::REMAINING_TIME],
    );
    cmd(
        &mut w,
        a,
        c,
        n,
        lvl::ID,
        lvl::cmd::MOVE_TO_LEVEL,
        level_fields(4, Some(50)),
    );
    w.advance(Duration::from_millis(5100));
    let r = reported(&mut w, a, lvl::ID);
    let levels: Vec<_> = r
        .iter()
        .filter(|(at, _)| *at == 0)
        .map(|(_, v)| num(v))
        .collect();
    let times: Vec<_> = r
        .iter()
        .filter(|(at, _)| *at == 1)
        .map(|(_, v)| num(v))
        .collect();
    // Once a second along the way, then the end.
    assert_eq!(levels, vec![204, 154, 104, 54, 4]);
    assert_eq!(times, vec![50, 0]);
    // Under a second: RemainingTime is not reported at all.
    cmd(
        &mut w,
        a,
        c,
        n,
        lvl::ID,
        lvl::cmd::MOVE_TO_LEVEL,
        level_fields(54, Some(5)),
    );
    w.advance(Duration::from_millis(600));
    let r = reported(&mut w, a, lvl::ID);
    assert!(r.iter().all(|(at, _)| *at == 0), "{r:?}");
    assert_eq!(r.last(), Some(&(0, u(54))));
}

// The state comes back after a restart, or as StartUpOnOff and
// StartUpCurrentLevel say; the thing is put in that state.
// req: APP-1.5.6.6-001, APP-1.5.6.6-002, APP-1.6.6.9.2-013, APP-1.6.6.9.2-014, CORE-7.12.1-002, CORE-7.12.1-003
#[test]
fn state_comes_back_after_a_restart() {
    let (mut w, a, c, n) = setup();
    cmd(&mut w, a, c, n, oo::ID, oo::cmd::ON, fields(&[]));
    cmd(
        &mut w,
        a,
        c,
        n,
        lvl::ID,
        lvl::cmd::MOVE_TO_LEVEL,
        level_fields(77, Some(0)),
    );
    let restart = |w: World| -> (World, usize, SessionHandle, Vec<Effect>) {
        let mut w = w.restart();
        let n = expose(&mut w, b"lamp", lamp_device());
        let now = w.now;
        w.node.exposure_restored(now).unwrap();
        let fx = effects(&mut w);
        let a = w.admin();
        let mut d = drbg();
        w.admins[a].join_fabric(&mut d);
        let c = w.case(a, NODE).expect("CASE");
        assert_eq!(n, 1);
        (w, a, c, fx)
    };
    let (mut w, a, c, fx) = restart(w);
    assert!(on(&mut w, a, c, n));
    assert_eq!(level(&mut w, a, c, n), 77);
    assert!(fx.contains(&Effect::OnOff {
        on: true,
        transition_ms: 0
    }));
    assert!(fx.contains(&Effect::Level {
        level: 77,
        transition_ms: 0
    }));
    // StartUpOnOff Toggle and StartUpCurrentLevel 0 (the minimum).
    let st = wr(&mut w, a, c, n, oo::ID, oo::attr::START_UP_ON_OFF, u(2));
    assert_eq!(st, Status::SUCCESS);
    let st = wr(
        &mut w,
        a,
        c,
        n,
        lvl::ID,
        lvl::attr::START_UP_CURRENT_LEVEL,
        u(0),
    );
    assert_eq!(st, Status::SUCCESS);
    let (mut w, a, c, _) = restart(w);
    assert!(!on(&mut w, a, c, n));
    assert_eq!(level(&mut w, a, c, n), 1);
    assert_eq!(rd(&mut w, a, c, n, oo::ID, oo::attr::START_UP_ON_OFF), u(2));
    let (mut w, a, c, _) = restart(w);
    assert!(on(&mut w, a, c, n));
    // StartUpCurrentLevel another value; StartUpOnOff null keeps the state.
    wr(
        &mut w,
        a,
        c,
        n,
        lvl::ID,
        lvl::attr::START_UP_CURRENT_LEVEL,
        u(200),
    );
    wr(
        &mut w,
        a,
        c,
        n,
        oo::ID,
        oo::attr::START_UP_ON_OFF,
        Value::Null,
    );
    let (mut w, a, c, _) = restart(w);
    assert!(on(&mut w, a, c, n));
    assert_eq!(level(&mut w, a, c, n), 200);
}

// A thing with power of its own starts up when the application says so.
// req: APP-1.5.6.6-001
#[test]
fn a_bridged_thing_starts_up_on_its_own() {
    let d = lamp_device().powered_by_application();
    let (mut w, a, c, n) = setup_with(d);
    wr(&mut w, a, c, n, oo::ID, oo::attr::START_UP_ON_OFF, u(1));
    assert!(!on(&mut w, a, c, n));
    let now = w.now;
    w.node.powered_up(b"lamp", now).unwrap();
    assert!(on(&mut w, a, c, n));
}

// What the application learns of the thing is reported like a native
// device's state.
// req: CORE-9.12.4.2-001, CORE-9.12.4.2-002
#[test]
fn reports_from_the_thing() {
    let (mut w, a, c, n) = setup();
    subscribe(&mut w, a, c, n, oo::ID, &[oo::attr::ON_OFF]);
    let now = w.now;
    w.node
        .report_attribute(b"lamp", oo::ID, oo::attr::ON_OFF, Value::Bool(true), now)
        .unwrap();
    w.advance(Duration::from_millis(10));
    assert_eq!(reported(&mut w, a, oo::ID), vec![(0, Value::Bool(true))]);
    assert!(on(&mut w, a, c, n));
    let now = w.now;
    w.node
        .report_attribute(b"lamp", lvl::ID, lvl::attr::CURRENT_LEVEL, u(33), now)
        .unwrap();
    assert_eq!(level(&mut w, a, c, n), 33);
    // Outside the range: refused.
    let now = w.now;
    assert!(
        w.node
            .report_attribute(b"lamp", lvl::ID, lvl::attr::CURRENT_LEVEL, u(255), now)
            .is_err()
    );
}

// DeadFrontBehavior: reports go on while off.
// req: APP-1.5.4.2-003, APP-1.5.4.2-004, APP-1.5.4.2-005, APP-1.5.4.2-006, APP-1.5.4.2-007
#[test]
fn dead_front_keeps_reporting() {
    let d = Device::new()
        .with_on_off(oo::Config {
            features: oof::DF,
            on: true,
        })
        .with_level(lvl::Config {
            features: 0,
            min: 0,
            max: 254,
            level: Some(10),
            transitions: false,
        });
    let (mut w, a, c, n) = setup_other(d);
    assert_eq!(rd(&mut w, a, c, n, oo::ID, FEATURE_MAP), u(2));
    cmd(&mut w, a, c, n, oo::ID, oo::cmd::OFF, fields(&[]));
    subscribe(&mut w, a, c, n, lvl::ID, &[lvl::attr::CURRENT_LEVEL]);
    let now = w.now;
    w.node
        .report_attribute(b"lamp", lvl::ID, lvl::attr::CURRENT_LEVEL, u(20), now)
        .unwrap();
    w.advance(Duration::from_millis(10));
    assert_eq!(reported(&mut w, a, lvl::ID), vec![(0, u(20))]);
}
