//! Alarm Base (App 1.15) through its derived clusters, Dishwasher Alarm
//! (App 8.4) and Refrigerator Alarm (App 8.8), end to end.

mod support;

use support::NODE;
use support::wire::*;
use weft_im::ib::Priority;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::alarm::{Action, Config, attr, cmd, dishwasher, event, feature, refrigerator};
use weft_node::app::operational_state as os;
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;
const ACCEPTED: u32 = 0xFFF9;

const DOOR: u64 = dishwasher::alarm::DOOR_ERROR as u64;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
    cl: u32,
}

fn endpoint(w: &mut World, d: Device, dt: u32) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(dt, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(b"thing", e, now).unwrap()
}

fn setup_as(d: Device, dt: u32, cl: u32) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, s) = w.commission(a, NODE);
    let n = endpoint(&mut w, d, dt);
    w.node.take_effects();
    T { w, a, c: s, n, cl }
}

fn dishwasher(c: Config) -> Device {
    Device::new()
        .with_operational_state(os::Config::new())
        .with_dishwasher_alarm(c)
}

fn setup(c: Config) -> T {
    setup_as(dishwasher(c), 0x0075, dishwasher::ID)
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

fn get(v: &Value, tag: u8) -> Option<&Value> {
    support::field(v, tag)
}

impl T {
    fn rd(&mut self, at: u32) -> Value {
        let (a, c, n, cl) = (self.a, self.c, self.n, self.cl);
        self.w.read_at(a, c, n, cl, at).expect("readable")
    }

    fn try_rd(&mut self, at: u32) -> Result<Value, Status> {
        let (a, c, n, cl) = (self.a, self.c, self.n, self.cl);
        self.w.read_at(a, c, n, cl, at)
    }

    fn invoke(&mut self, command: u32, bits: u64) -> Status {
        let (a, c, n, cl) = (self.a, self.c, self.n, self.cl);
        let r = self
            .w
            .invoke_at(
                a,
                c,
                n,
                cl,
                command,
                Value::Structure(vec![Element::new(Tag::Context(0), u(bits))]),
                None,
            )
            .expect("response");
        support::status(&r).status
    }

    fn report(&mut self, at: u32, bits: u64) -> bool {
        let now = self.w.now;
        let r = self
            .w
            .node
            .report_attribute(b"thing", self.cl, at, u(bits), now);
        self.w.pump();
        r.is_ok()
    }

    /// The Notify events so far: (Active, Inactive, State, Mask).
    fn notified(&self) -> Vec<(u64, u64, u64, u64)> {
        self.w
            .node
            .engine
            .events
            .records()
            .filter(|r| r.endpoint == self.n && r.cluster == self.cl)
            .map(|r| {
                assert_eq!((r.event, r.priority), (event::NOTIFY, Priority::Info));
                let f = |t| match get(&r.data, t) {
                    Some(Value::Unsigned(n)) => *n,
                    v => panic!("{v:?}"),
                };
                (f(0), f(1), f(2), f(3))
            })
            .collect()
    }

    fn actions(&mut self) -> Vec<Action> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::Alarm { action, .. } => Some(action),
                _ => None,
            })
            .collect()
    }
}

// The dishwasher's alarms: what is supported, enabled and active, each
// alarm at the same bit in every attribute; the condition the thing
// reports makes the alarm active and raises Notify with what became
// active or inactive, the new State and Mask.
// req: APP-1.15-001, APP-1.15.4-001, APP-1.15.5.1-001, APP-1.15.5.1-002, APP-1.15.6.1-001, APP-1.15.6.3-001, APP-1.15.6.4-001, APP-1.15.8.1-001, APP-1.15.8.1.1-001, APP-1.15.8.1.2-001, APP-1.15.8.1.3-001, APP-1.15.8.1.4-001, APP-1.15.8.1.4-002, APP-8.4.1-001
#[test]
fn dishwasher_alarms() {
    let mut t = setup(Config::dishwasher());
    assert_eq!(t.rd(CLUSTER_REVISION), u(1));
    assert_eq!(t.rd(FEATURE_MAP), u(u64::from(feature::RESET)));
    assert_eq!(t.rd(attr::SUPPORTED), u(DOOR));
    assert_eq!(t.rd(attr::MASK), u(DOOR));
    assert_eq!(t.rd(attr::LATCH), u(0));
    assert_eq!(t.rd(attr::STATE), u(0));
    assert!(t.notified().is_empty());
    assert!(t.report(attr::STATE, DOOR));
    assert_eq!(t.rd(attr::STATE), u(DOOR));
    assert_eq!(t.notified(), vec![(DOOR, 0, DOOR, DOOR)]);
    // The same again changes nothing.
    assert!(t.report(attr::STATE, DOOR));
    assert_eq!(t.notified().len(), 1);
    assert!(t.report(attr::STATE, 0));
    assert_eq!(t.rd(attr::STATE), u(0));
    assert_eq!(t.notified()[1], (0, DOOR, 0, DOOR));
    // A condition the dishwasher does not support is no report.
    assert!(!t.report(attr::STATE, 1));
    assert!(!t.report(attr::MASK, 1 << 7));
}

// A latched alarm stays active after its condition goes until a Reset;
// Reset answers SUCCESS when the alarms named are inactive after it, and
// FAILURE while a condition keeps one active.
// req: APP-1.15.6.2-001, APP-1.15.7.1-001, APP-1.15.7.1.1-001, APP-1.15.7.1.1-002, APP-1.15.8.1.2-001
#[test]
fn latched_alarm_and_reset() {
    let mut c = Config::dishwasher();
    c.latch = dishwasher::alarm::DOOR_ERROR;
    let mut t = setup(c);
    assert_eq!(t.rd(attr::LATCH), u(DOOR));
    assert!(t.report(attr::STATE, DOOR));
    assert!(t.report(attr::STATE, 0));
    assert_eq!(t.rd(attr::STATE), u(DOOR));
    assert_eq!(t.notified().len(), 1);
    assert_eq!(t.invoke(cmd::RESET, DOOR), Status::SUCCESS);
    assert_eq!(t.rd(attr::STATE), u(0));
    // The event shows the state after the command.
    assert_eq!(t.notified()[1], (0, DOOR, 0, DOOR));
    assert_eq!(t.actions(), vec![Action::Reset(DOOR as u32)]);
    // The condition still there: the alarm stays.
    assert!(t.report(attr::STATE, DOOR));
    assert_eq!(t.invoke(cmd::RESET, DOOR), Status::FAILURE);
    assert_eq!(t.rd(attr::STATE), u(DOOR));
    // Resetting an inactive alarm is no failure.
    assert!(t.report(attr::STATE, 0));
    assert_eq!(t.invoke(cmd::RESET, DOOR), Status::SUCCESS);
    assert_eq!(t.invoke(cmd::RESET, 0), Status::SUCCESS);
}

// ModifyEnabledAlarms: bits for alarms the cluster does not know or the
// dishwasher does not support are an INVALID_COMMAND; one it cannot
// change a FAILURE; otherwise Mask takes the field and State follows.
// req: APP-1.15.7.1.1-003, APP-1.15.7.1.1-004, APP-1.15.7.1.1-005, APP-1.15.7.1.1-006, APP-1.15.7.1.1-007, APP-1.15.7.1.1-008, APP-1.15.7.1.1-009, APP-1.15.6.1-001, APP-1.15.8.1.3-001
#[test]
fn modify_enabled_alarms() {
    let mut t = setup(Config::dishwasher());
    assert!(t.report(attr::STATE, DOOR));
    assert_eq!(
        t.invoke(cmd::MODIFY_ENABLED_ALARMS, 1 << 12),
        Status::INVALID_COMMAND
    );
    // InflowError is known (provisional, and not supported here).
    assert_eq!(
        t.invoke(cmd::MODIFY_ENABLED_ALARMS, 1),
        Status::INVALID_COMMAND
    );
    assert_eq!(t.rd(attr::MASK), u(DOOR));
    t.actions();
    assert_eq!(t.invoke(cmd::MODIFY_ENABLED_ALARMS, 0), Status::SUCCESS);
    assert_eq!(t.rd(attr::MASK), u(0));
    assert_eq!(t.rd(attr::STATE), u(0));
    assert_eq!(t.actions(), vec![Action::Enable(0)]);
    assert_eq!(t.notified()[1], (0, DOOR, 0, 0));
    // Enabled again with the condition still there: active again.
    assert_eq!(t.invoke(cmd::MODIFY_ENABLED_ALARMS, DOOR), Status::SUCCESS);
    assert_eq!(t.rd(attr::STATE), u(DOOR));
    assert_eq!(t.notified()[2], (DOOR, 0, DOOR, DOOR));
    // An alarm whose enablement the dishwasher cannot change.
    let mut c = Config::dishwasher();
    c.adjustable = 0;
    let mut t = setup(c);
    assert_eq!(t.invoke(cmd::MODIFY_ENABLED_ALARMS, 0), Status::FAILURE);
    assert_eq!(t.invoke(cmd::MODIFY_ENABLED_ALARMS, DOOR), Status::SUCCESS);
    assert_eq!(t.rd(attr::MASK), u(DOOR));
}

// Without RESET: no Latch and no Reset; without ModifyEnabledAlarms the
// command is not accepted.
// req: APP-1.15.4-001, APP-1.15.6.2-001
#[test]
fn optional_elements() {
    let mut c = Config::dishwasher();
    c.reset = false;
    c.modify_enabled = false;
    let mut t = setup(c);
    assert_eq!(t.rd(FEATURE_MAP), u(0));
    assert!(t.try_rd(attr::LATCH).is_err());
    assert_eq!(t.rd(ACCEPTED), Value::Array(vec![]));
    assert_eq!(t.invoke(cmd::RESET, DOOR), Status::UNSUPPORTED_COMMAND);
}

// Configurations the clusters cannot have: alarms the cluster does not
// define (or leaves out as provisional), Mask or Latch beyond Supported,
// Latch without RESET, RESET or ModifyEnabledAlarms on a refrigerator.
// req: APP-1.15-001, APP-1.15.6.4-002, APP-8.8.1-001
#[test]
fn bad_configs() {
    let w = World::new(CommissioningFlow::Standard);
    let bad = |c: Config| w.node.device(dishwasher(c)).is_err();
    assert!(!bad(Config::dishwasher()));
    let mut c = Config::dishwasher();
    c.supported |= dishwasher::alarm::INFLOW_ERROR;
    assert!(bad(c));
    let mut c = Config::dishwasher();
    c.supported = 0;
    c.mask = 0;
    c.adjustable = 0;
    assert!(bad(c));
    let mut c = Config::dishwasher();
    c.mask = 1 << 5;
    assert!(bad(c));
    let mut c = Config::dishwasher();
    c.latch = 1;
    assert!(bad(c));
    let mut c = Config::dishwasher();
    c.reset = false;
    c.latch = dishwasher::alarm::DOOR_ERROR;
    assert!(bad(c));
    let fridge = |c: Config| {
        w.node
            .device(Device::new().with_refrigerator_alarm(c))
            .is_err()
    };
    assert!(!fridge(Config::refrigerator()));
    let mut c = Config::refrigerator();
    c.reset = true;
    assert!(fridge(c));
    let mut c = Config::refrigerator();
    c.modify_enabled = true;
    assert!(fridge(c));
}

// The refrigerator's door alarm: enabled unless suppressed at the
// refrigerator itself, which reports Mask; no reset and no
// ModifyEnabledAlarms, so only closing the door clears it.
// req: APP-8.8.1-001, APP-8.8.6.1-001, APP-8.8.6.1-002, APP-8.8.6.1-003, APP-8.8.6.1-004, APP-1.15.8.1-001
#[test]
fn refrigerator_door_alarm() {
    let mut t = setup_as(
        Device::new().with_refrigerator_alarm(Config::refrigerator()),
        0xFFF1_0001,
        refrigerator::ID,
    );
    assert_eq!(t.rd(CLUSTER_REVISION), u(1));
    assert_eq!(t.rd(FEATURE_MAP), u(0));
    assert_eq!(t.rd(attr::MASK), u(1));
    assert_eq!(t.rd(attr::SUPPORTED), u(1));
    assert_eq!(t.rd(ACCEPTED), Value::Array(vec![]));
    let Value::Array(attrs) = t.rd(ATTRIBUTE_LIST) else {
        panic!()
    };
    assert!(!attrs.iter().any(|e| e.value == u(u64::from(attr::LATCH))));
    assert!(t.report(attr::STATE, 1));
    assert_eq!(t.rd(attr::STATE), u(1));
    assert_eq!(t.invoke(cmd::RESET, 1), Status::UNSUPPORTED_COMMAND);
    assert_eq!(
        t.invoke(cmd::MODIFY_ENABLED_ALARMS, 0),
        Status::UNSUPPORTED_COMMAND
    );
    assert_eq!(t.rd(attr::STATE), u(1));
    // Suppressed at the refrigerator: Mask 0, and the alarm with it.
    assert!(t.report(attr::MASK, 0));
    assert_eq!(t.rd(attr::MASK), u(0));
    assert_eq!(t.rd(attr::STATE), u(0));
    assert!(t.report(attr::MASK, 1));
    assert_eq!(t.rd(attr::MASK), u(1));
    assert_eq!(t.rd(attr::STATE), u(1));
    // The door closed.
    assert!(t.report(attr::STATE, 0));
    assert_eq!(t.rd(attr::STATE), u(0));
    assert_eq!(t.notified().len(), 4);
}

// On a device that follows its thing, Reset goes to the thing; if it
// fails, the alarm it cleared is active again.
// req: APP-1.15.7.1.1-001
#[test]
fn a_following_device_undoes_a_failed_reset() {
    let mut c = Config::dishwasher();
    c.latch = dishwasher::alarm::DOOR_ERROR;
    let mut t = setup_as(dishwasher(c).following_reports(), 0x0075, dishwasher::ID);
    assert!(t.report(attr::STATE, DOOR));
    assert!(t.report(attr::STATE, 0));
    let (a, c, n) = (t.a, t.c, t.n);
    let _ = t.w.start_invoke_at(
        a,
        c,
        n,
        dishwasher::ID,
        cmd::RESET,
        Value::Structure(vec![Element::new(Tag::Context(0), u(DOOR))]),
        None,
    );
    let cmds = t.w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    let command = cmds[0].1.clone();
    assert_eq!(
        command.effects,
        vec![Effect::Alarm {
            cluster: dishwasher::ID,
            action: Action::Reset(DOOR as u32)
        }]
    );
    let now = t.w.now;
    t.w.node
        .complete_command(command.ticket, Err(Status::FAILURE), now)
        .unwrap();
    t.w.pump();
    assert_eq!(t.rd(attr::STATE), u(DOOR));
}

// Mask, the conditions and the held alarms are kept across a restart.
// req: APP-1.15.6.2-001
#[test]
fn kept_across_a_restart() {
    let mut c = Config::dishwasher();
    c.latch = dishwasher::alarm::DOOR_ERROR;
    let dev = || dishwasher(c.clone());
    let mut t = setup(c.clone());
    assert!(t.report(attr::STATE, DOOR));
    assert!(t.report(attr::STATE, 0));
    let T { w, .. } = t;
    let mut w = w.restart();
    let n = endpoint(&mut w, dev(), 0x0075);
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
        cl: dishwasher::ID,
    };
    assert_eq!(t.rd(attr::STATE), u(DOOR));
    assert_eq!(t.invoke(cmd::RESET, DOOR), Status::SUCCESS);
    assert_eq!(t.rd(attr::STATE), u(0));
}
