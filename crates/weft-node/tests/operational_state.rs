//! Operational State (App 1.14) on an application endpoint, end to end.

mod support;

use std::time::Duration;

use support::NODE;
use support::wire::*;
use weft_im::ib::Priority;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::operational_state::{
    self as os, Command, Config, ErrorState, StateOption, attr, cmd, error, event, state,
};
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;
const ACCEPTED: u32 = 0xFFF9;
const GENERATED: u32 = 0xFFF8;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn endpoint(w: &mut World, d: Device) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        // A manufacturer's device type: the Laundry Washer device type
        // would ask for OperationCompletion, which a test here leaves out.
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(b"thing", e, now).unwrap()
}

fn setup(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, s) = w.commission(a, NODE);
    let n = endpoint(&mut w, d);
    w.node.take_effects();
    T { w, a, c: s, n }
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

fn list(v: Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a.into_iter().map(|e| e.value).collect(),
        v => panic!("not a list: {v:?}"),
    }
}

fn get(v: &Value, tag: u8) -> Option<&Value> {
    support::field(v, tag)
}

/// The ErrorStateID of an ErrorStateStruct.
fn error_id(v: &Value) -> u64 {
    match get(v, 0) {
        Some(Value::Unsigned(n)) => *n,
        _ => panic!("no ErrorStateID in {v:?}"),
    }
}

fn err(id: u8) -> Value {
    ErrorState::new(id).to_value()
}

impl T {
    fn rd(&mut self, at: u32) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, os::ID, at).expect("readable")
    }

    fn state(&mut self) -> u64 {
        match self.rd(attr::OPERATIONAL_STATE) {
            Value::Unsigned(n) => n,
            v => panic!("{v:?}"),
        }
    }

    /// The command's OperationalCommandResponse ErrorStateID, or the
    /// status it was refused with.
    fn invoke(&mut self, command: u32) -> Result<u64, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self
            .w
            .invoke_at(
                a,
                c,
                n,
                os::ID,
                command,
                Value::Structure(vec![]),
                Some(cmd::OPERATIONAL_COMMAND_RESPONSE),
            )
            .expect("response");
        let (id, fields) = support::response(&r).map_err(|s| s.status)?;
        assert_eq!(id, cmd::OPERATIONAL_COMMAND_RESPONSE);
        Ok(error_id(get(&fields, 0).expect("CommandResponseState")))
    }

    fn report(&mut self, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"thing", os::ID, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    fn operations(&mut self) -> Vec<(Command, u8)> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::Operation {
                    cluster,
                    command,
                    state,
                } if cluster == os::ID => Some((command, state)),
                _ => None,
            })
            .collect()
    }

    fn events(&self) -> Vec<(u32, Priority, Value)> {
        self.w
            .node
            .engine
            .events
            .records()
            .filter(|r| r.endpoint == self.n && r.cluster == os::ID)
            .map(|r| (r.event, r.priority, r.data.clone()))
            .collect()
    }

    fn subscribe(&mut self, attrs: &[u32]) {
        let paths = attrs
            .iter()
            .map(|at| AttributePath::new(self.n, os::ID, *at))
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
            .filter(|(p, _)| p.cluster == Some(os::ID))
            .map(|(p, v)| (p.attribute.unwrap(), v))
            .collect()
    }
}

// The attributes at first start, the commands it accepts and generates,
// and the general states in OperationalStateList.
// req: APP-1.14.1-001, APP-1.14.4.1-001, APP-1.14.4.2.1-001, APP-1.14.5.1-002, APP-1.14.5.2-003, APP-1.14.5.4-001, APP-1.14.5.5-001, APP-1.14.5.6-002, APP-1.14.6-001, APP-1.14.6.5-001
#[test]
fn attributes_and_command_lists() {
    let mut t = setup(Device::new().with_operational_state(Config::new()));
    assert_eq!(t.rd(CLUSTER_REVISION), u(3));
    assert_eq!(t.rd(FEATURE_MAP), u(0));
    assert_eq!(t.rd(attr::PHASE_LIST), Value::Null);
    assert_eq!(t.rd(attr::CURRENT_PHASE), Value::Null);
    assert_eq!(t.rd(attr::COUNTDOWN_TIME), Value::Null);
    let states: Vec<u64> = list(t.rd(attr::OPERATIONAL_STATE_LIST))
        .iter()
        .map(|s| {
            assert!(get(s, 1).is_none(), "a general state has no label");
            match get(s, 0) {
                Some(Value::Unsigned(n)) => *n,
                _ => panic!(),
            }
        })
        .collect();
    assert_eq!(states, vec![0, 1, 2, 3]);
    assert_eq!(t.state(), u64::from(state::STOPPED));
    let e = t.rd(attr::OPERATIONAL_ERROR);
    assert_eq!(error_id(&e), u64::from(error::NO_ERROR));
    assert_eq!(list(t.rd(ACCEPTED)), vec![u(0), u(1), u(2), u(3)]);
    assert_eq!(list(t.rd(GENERATED)), vec![u(4)]);
    assert!(list(t.rd(ATTRIBUTE_LIST)).contains(&u(2)));

    // Without commands: none accepted, no response generated, and no
    // CountdownTime when it is not served.
    let mut c = Config::read_only();
    c.countdown = false;
    let mut t = setup(Device::new().with_operational_state(c));
    assert!(list(t.rd(ACCEPTED)).is_empty());
    assert!(list(t.rd(GENERATED)).is_empty());
    assert!(!list(t.rd(ATTRIBUTE_LIST)).contains(&u(2)));
    assert_eq!(t.invoke(cmd::START), Err(Status::UNSUPPORTED_COMMAND));
    assert_eq!(t.invoke(cmd::PAUSE), Err(Status::UNSUPPORTED_COMMAND));

    // Stop alone, as a device that can be stopped but not started remotely.
    let mut c = Config::read_only();
    c.stop = true;
    let mut t = setup(Device::new().with_operational_state(c));
    assert_eq!(list(t.rd(ACCEPTED)), vec![u(1)]);
    assert_eq!(list(t.rd(GENERATED)), vec![u(4)]);
    assert_eq!(t.invoke(cmd::START), Err(Status::UNSUPPORTED_COMMAND));
}

// Start, Pause, Resume and Stop on a device whose state the node keeps:
// each sets OperationalState, tells the application, and answers NoError;
// repeated, each answers NoError and does nothing more.
// req: APP-1.14.6.1-003, APP-1.14.6.1-004, APP-1.14.6.1-007, APP-1.14.6.1-008, APP-1.14.6.2-002, APP-1.14.6.2-004, APP-1.14.6.2-006, APP-1.14.6.2-007, APP-1.14.6.3-003, APP-1.14.6.3-005, APP-1.14.6.3-007, APP-1.14.6.3-008, APP-1.14.6.4-003, APP-1.14.6.4-004, APP-1.14.6.4-007, APP-1.14.6.4-008, APP-1.14.6.5-003, APP-1.14.6.5-004, APP-1.14.6.5.1-001, APP-1.14.6.5.1-002
#[test]
fn commands_drive_the_state() {
    let mut t = setup(Device::new().with_operational_state(Config::new()));
    let ok = Ok(u64::from(error::NO_ERROR));
    assert_eq!(t.invoke(cmd::START), ok);
    assert_eq!(t.state(), u64::from(state::RUNNING));
    assert_eq!(t.operations(), vec![(Command::Start, state::RUNNING)]);
    assert_eq!(t.invoke(cmd::START), ok);
    assert!(t.operations().is_empty());
    assert_eq!(t.invoke(cmd::RESUME), ok);
    assert!(t.operations().is_empty());
    assert_eq!(t.invoke(cmd::PAUSE), ok);
    assert_eq!(t.state(), u64::from(state::PAUSED));
    assert_eq!(t.operations(), vec![(Command::Pause, state::PAUSED)]);
    assert_eq!(t.invoke(cmd::PAUSE), ok);
    assert!(t.operations().is_empty());
    assert_eq!(t.invoke(cmd::RESUME), ok);
    assert_eq!(t.state(), u64::from(state::RUNNING));
    assert_eq!(t.operations(), vec![(Command::Resume, state::RUNNING)]);
    assert_eq!(t.invoke(cmd::STOP), ok);
    assert_eq!(t.state(), u64::from(state::STOPPED));
    assert_eq!(t.operations(), vec![(Command::Stop, state::STOPPED)]);
    assert_eq!(t.invoke(cmd::STOP), ok);
    assert!(t.operations().is_empty());
    // Paused at the thing, then stopped from Paused.
    assert!(t.report(attr::OPERATIONAL_STATE, u(1)));
    assert!(t.report(attr::OPERATIONAL_STATE, u(2)));
    assert_eq!(t.invoke(cmd::STOP), ok);
    assert_eq!(t.state(), u64::from(state::STOPPED));
}

// Pause and Resume where the state does not allow them, and Start where
// the state cannot start: refused in the response, nothing done.
// req: APP-1.14.6.1-005, APP-1.14.6.3-006, APP-1.14.6.4-005
#[test]
fn commands_refused_in_state() {
    let mut t = setup(Device::new().with_operational_state(Config::new()));
    let invalid = Ok(u64::from(error::COMMAND_INVALID_IN_STATE));
    // Stopped is neither Pause- nor Resume-compatible.
    assert_eq!(t.invoke(cmd::PAUSE), invalid);
    assert_eq!(t.invoke(cmd::RESUME), invalid);
    assert_eq!(t.state(), u64::from(state::STOPPED));
    // Nor is Error, and Start cannot start from it.
    assert!(t.report(
        attr::OPERATIONAL_ERROR,
        err(error::UNABLE_TO_COMPLETE_OPERATION)
    ));
    assert_eq!(t.state(), u64::from(state::ERROR));
    assert_eq!(t.invoke(cmd::PAUSE), invalid);
    assert_eq!(t.invoke(cmd::RESUME), invalid);
    assert_eq!(
        t.invoke(cmd::START),
        Ok(u64::from(error::UNABLE_TO_START_OR_RESUME))
    );
    assert_eq!(t.state(), u64::from(state::ERROR));
    assert!(t.operations().is_empty());
    // Stop leaves Error, and the error goes with it.
    assert_eq!(t.invoke(cmd::STOP), Ok(0));
    assert_eq!(t.state(), u64::from(state::STOPPED));
    assert_eq!(error_id(&t.rd(attr::OPERATIONAL_ERROR)), 0);
    // A state from which the manufacturer does not allow a remote start
    // (here Stopped itself).
    let mut c = Config::new();
    c.states[0].startable = false;
    let mut t = setup(Device::new().with_operational_state(c));
    assert_eq!(
        t.invoke(cmd::START),
        Ok(u64::from(error::UNABLE_TO_START_OR_RESUME))
    );
    assert_eq!(t.state(), u64::from(state::STOPPED));
}

// A manufacturer state carries its label; whether it is Pause- or
// Resume-compatible is the manufacturer's to say, and Resume goes back to
// the last state before Paused other than Error.
// req: APP-1.14.4.2.2-001, APP-1.14.4.2.1-001, APP-1.14.6.4-007, APP-1.14.6.1-005, APP-1.14.5.5-001
#[test]
fn manufacturer_states() {
    let mut c = Config::new();
    c.states
        .push(StateOption::manufacturer(0x80, "Preheating", true, true));
    c.states
        .push(StateOption::manufacturer(0x81, "Draining", false, false));
    let mut t = setup(Device::new().with_operational_state(c));
    let l = list(t.rd(attr::OPERATIONAL_STATE_LIST));
    assert_eq!(get(&l[4], 0), Some(&u(0x80)));
    assert_eq!(get(&l[4], 1), Some(&Value::Utf8("Preheating".into())));
    assert!(t.report(attr::OPERATIONAL_STATE, u(0x80)));
    assert_eq!(t.invoke(cmd::PAUSE), Ok(0));
    // An error while paused does not change where Resume goes back to.
    assert!(t.report(
        attr::OPERATIONAL_ERROR,
        err(error::UNABLE_TO_COMPLETE_OPERATION)
    ));
    assert!(t.report(attr::OPERATIONAL_STATE, u(2)));
    t.operations();
    assert_eq!(t.invoke(cmd::RESUME), Ok(0));
    assert_eq!(t.state(), 0x80);
    assert_eq!(t.operations(), vec![(Command::Resume, 0x80)]);
    // A state that is not compatible.
    assert!(t.report(attr::OPERATIONAL_STATE, u(0x81)));
    assert_eq!(
        t.invoke(cmd::PAUSE),
        Ok(u64::from(error::COMMAND_INVALID_IN_STATE))
    );
    assert_eq!(
        t.invoke(cmd::RESUME),
        Ok(u64::from(error::COMMAND_INVALID_IN_STATE))
    );
    // A state not in the list is refused.
    assert!(!t.report(attr::OPERATIONAL_STATE, u(0x82)));
    assert_eq!(t.state(), 0x81);
}

// An error the thing reports puts the state in Error, shows in
// OperationalError and raises the critical OperationalError event; a
// manufacturer error has its label, details are kept, and the base cluster
// has no derived errors.
// req: APP-1.14.4.2.2-002, APP-1.14.4.2.2-003, APP-1.14.4.2.2-007, APP-1.14.4.2.2-008, APP-1.14.4.2.2-009, APP-1.14.5.6-001, APP-1.14.5.6-002, APP-1.14.7.1-001, APP-1.14.7.1-002
#[test]
fn errors_and_their_event() {
    let mut t = setup(Device::new().with_operational_state(Config::new()));
    assert!(t.report(attr::OPERATIONAL_STATE, u(1)));
    let e = ErrorState {
        id: 0x80,
        label: Some("Door open".into()),
        details: Some("Latch not engaged".into()),
    };
    assert!(t.report(attr::OPERATIONAL_ERROR, e.to_value()));
    assert_eq!(t.state(), u64::from(state::ERROR));
    let shown = t.rd(attr::OPERATIONAL_ERROR);
    assert_eq!(error_id(&shown), 0x80);
    assert_eq!(get(&shown, 1), Some(&Value::Utf8("Door open".into())));
    assert_eq!(
        get(&shown, 2),
        Some(&Value::Utf8("Latch not engaged".into()))
    );
    let ev = t.events();
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].0, event::OPERATIONAL_ERROR);
    assert_eq!(ev[0].1, Priority::Critical);
    assert_eq!(error_id(get(&ev[0].2, 0).unwrap()), 0x80);
    // The same error again is no new condition.
    assert!(t.report(attr::OPERATIONAL_ERROR, e.to_value()));
    assert_eq!(t.events().len(), 1);
    // A manufacturer error without its label, a general one with a label,
    // a derived or reserved value: refused.
    let bad = [
        ErrorState::new(0x81).to_value(),
        ErrorState {
            id: 1,
            label: Some("x".into()),
            details: None,
        }
        .to_value(),
        err(0x40),
        err(0x04),
        err(0xC0),
        ErrorState {
            id: 2,
            label: None,
            details: Some("x".repeat(65)),
        }
        .to_value(),
    ];
    for v in bad {
        assert!(!t.report(attr::OPERATIONAL_ERROR, v));
    }
    // The thing reports Error only with its error.
    assert!(t.report(attr::OPERATIONAL_STATE, u(1)));
    assert_eq!(error_id(&t.rd(attr::OPERATIONAL_ERROR)), 0);
    assert!(!t.report(attr::OPERATIONAL_STATE, u(3)));
    assert_eq!(t.state(), 1);
    // A general error with details.
    let e = ErrorState {
        id: error::UNABLE_TO_COMPLETE_OPERATION,
        label: None,
        details: Some("Drain blocked".into()),
    };
    assert!(t.report(attr::OPERATIONAL_ERROR, e.to_value()));
    assert_eq!(t.events().len(), 2);
    assert_eq!(t.state(), 3);
    // NoError while the state still shows Error would leave Error without
    // its details: refused. The thing leaves Error by its new state, which
    // clears the error; NoError is then accepted as it stands.
    assert!(!t.report(attr::OPERATIONAL_ERROR, err(0)));
    assert_eq!(error_id(&t.rd(attr::OPERATIONAL_ERROR)), 2);
    assert_eq!(t.state(), 3);
    assert!(t.report(attr::OPERATIONAL_STATE, u(0)));
    assert_eq!(error_id(&t.rd(attr::OPERATIONAL_ERROR)), 0);
    assert!(t.report(attr::OPERATIONAL_ERROR, err(0)));
    assert_eq!(
        t.events()
            .iter()
            .filter(|e| e.0 == event::OPERATIONAL_ERROR)
            .count(),
        2
    );
}

// OperationCompletion when an operation ends: its total time, paused time
// included, and the paused time; the error that ended it, or NoError.
// req: APP-1.14.7.2-001, APP-1.14.7.2-002, APP-1.14.7.2-003, APP-1.14.7.2.1-001
#[test]
fn operation_completion() {
    let mut t = setup(Device::new().with_operational_state(Config::new()));
    assert_eq!(t.invoke(cmd::START), Ok(0));
    t.w.advance(Duration::from_secs(10));
    assert_eq!(t.invoke(cmd::PAUSE), Ok(0));
    t.w.advance(Duration::from_secs(5));
    assert_eq!(t.invoke(cmd::RESUME), Ok(0));
    t.w.advance(Duration::from_secs(3));
    assert!(t.events().is_empty());
    assert_eq!(t.invoke(cmd::STOP), Ok(0));
    let ev = t.events();
    assert_eq!(ev.len(), 1);
    let (id, p, data) = &ev[0];
    assert_eq!((*id, *p), (event::OPERATION_COMPLETION, Priority::Info));
    assert_eq!(get(data, 0), Some(&u(0)));
    assert_eq!(get(data, 1), Some(&u(18)));
    assert_eq!(get(data, 2), Some(&u(5)));
    // Ended by an error: the thing goes from Error to Stopped.
    assert!(t.report(attr::OPERATIONAL_STATE, u(1)));
    t.w.advance(Duration::from_secs(4));
    assert!(t.report(
        attr::OPERATIONAL_ERROR,
        err(error::UNABLE_TO_COMPLETE_OPERATION)
    ));
    assert!(t.report(attr::OPERATIONAL_STATE, u(0)));
    let ev = t.events();
    let (id, _, data) = ev.last().unwrap();
    assert_eq!(*id, event::OPERATION_COMPLETION);
    assert_eq!(get(data, 0), Some(&u(2)));
    assert_eq!(get(data, 1), Some(&u(4)));
    assert_eq!(get(data, 2), Some(&u(0)));
    // An error the operation recovered from ends in success.
    let n = t.events().len();
    assert!(t.report(attr::OPERATIONAL_STATE, u(1)));
    assert!(t.report(
        attr::OPERATIONAL_ERROR,
        err(error::UNABLE_TO_START_OR_RESUME)
    ));
    assert!(t.report(attr::OPERATIONAL_STATE, u(1)));
    assert!(t.report(attr::OPERATIONAL_STATE, u(0)));
    let ev = t.events();
    assert_eq!(ev.len(), n + 2);
    assert_eq!(get(&ev[n + 1].2, 0), Some(&u(0)));

    // Without the event.
    let mut c = Config::new();
    c.completion_event = false;
    let mut t = setup(Device::new().with_operational_state(c));
    assert_eq!(t.invoke(cmd::START), Ok(0));
    assert_eq!(t.invoke(cmd::STOP), Ok(0));
    assert!(t.events().is_empty());
}

// PhaseList and CurrentPhase as the thing reports them: an index into the
// list, null with no list or an empty one.
// req: APP-1.14.5.1-001, APP-1.14.5.1-002, APP-1.14.5.2-001, APP-1.14.5.2-002, APP-1.14.5.2-003
#[test]
fn phases() {
    let mut c = Config::new();
    c.phases = Some(vec!["Pre-soak".into(), "Rinse".into(), "Spin".into()]);
    c.phase = Some(0);
    let mut t = setup(Device::new().with_operational_state(c));
    assert_eq!(
        list(t.rd(attr::PHASE_LIST)),
        vec![
            Value::Utf8("Pre-soak".into()),
            Value::Utf8("Rinse".into()),
            Value::Utf8("Spin".into())
        ]
    );
    assert_eq!(t.rd(attr::CURRENT_PHASE), u(0));
    assert!(t.report(attr::CURRENT_PHASE, u(2)));
    assert_eq!(t.rd(attr::CURRENT_PHASE), u(2));
    assert!(!t.report(attr::CURRENT_PHASE, u(3)));
    assert_eq!(t.rd(attr::CURRENT_PHASE), u(2));
    // A shorter list leaves no phase past its end.
    let two = Value::Array(vec![
        Element::anonymous(Value::Utf8("Wash".into())),
        Element::anonymous(Value::Utf8("Dry".into())),
    ]);
    assert!(t.report(attr::PHASE_LIST, two));
    assert_eq!(t.rd(attr::CURRENT_PHASE), Value::Null);
    assert!(t.report(attr::CURRENT_PHASE, u(1)));
    // No phases: CurrentPhase null, and only null.
    assert!(t.report(attr::PHASE_LIST, Value::Null));
    assert_eq!(t.rd(attr::PHASE_LIST), Value::Null);
    assert_eq!(t.rd(attr::CURRENT_PHASE), Value::Null);
    assert!(!t.report(attr::CURRENT_PHASE, u(0)));
    assert!(t.report(attr::PHASE_LIST, Value::Array(vec![])));
    assert_eq!(t.rd(attr::CURRENT_PHASE), Value::Null);
    assert!(!t.report(attr::CURRENT_PHASE, u(0)));
    assert!(t.report(attr::CURRENT_PHASE, Value::Null));
    // Too many phases, or a name too long.
    let many = Value::Array(
        (0..33)
            .map(|i| Element::anonymous(Value::Utf8(format!("P{i}"))))
            .collect(),
    );
    assert!(!t.report(attr::PHASE_LIST, many));
    let long = Value::Array(vec![Element::anonymous(Value::Utf8("x".repeat(65)))]);
    assert!(!t.report(attr::PHASE_LIST, long));
}

// CountdownTime runs down between the thing's reports and is reported
// only on the changes its quieter reporting allows: to or from null or
// zero, an increase, a step off its course, a change of state or phase.
// req: APP-1.14.5.3-001, APP-1.14.5.3-002, APP-1.14.5.3-003
#[test]
fn countdown_quieter_reporting() {
    let mut c = Config::new();
    c.phases = Some(vec!["Wash".into(), "Spin".into()]);
    c.phase = Some(0);
    let mut t = setup(Device::new().with_operational_state(c));
    t.subscribe(&[attr::COUNTDOWN_TIME]);
    assert_eq!(t.invoke(cmd::START), Ok(0));
    t.reported();
    // Null to a value.
    assert!(t.report(attr::COUNTDOWN_TIME, u(600)));
    assert_eq!(t.reported(), vec![(attr::COUNTDOWN_TIME, u(600))]);
    // The passage of time: read lower, never reported.
    t.w.advance(Duration::from_secs(10));
    assert_eq!(t.rd(attr::COUNTDOWN_TIME), u(590));
    assert!(t.reported().is_empty());
    // The thing agrees, within a second: nothing to report.
    assert!(t.report(attr::COUNTDOWN_TIME, u(589)));
    assert!(t.reported().is_empty());
    // New insight: a step down.
    assert!(t.report(attr::COUNTDOWN_TIME, u(400)));
    assert_eq!(t.reported(), vec![(attr::COUNTDOWN_TIME, u(400))]);
    // An increase.
    assert!(t.report(attr::COUNTDOWN_TIME, u(401)));
    assert_eq!(t.reported(), vec![(attr::COUNTDOWN_TIME, u(401))]);
    // A faster course than a second a second shows once it has drifted
    // from the one reported.
    t.w.advance(Duration::from_secs(1));
    assert!(t.report(attr::COUNTDOWN_TIME, u(399)));
    assert!(t.reported().is_empty());
    t.w.advance(Duration::from_secs(1));
    assert!(t.report(attr::COUNTDOWN_TIME, u(397)));
    assert_eq!(t.reported(), vec![(attr::COUNTDOWN_TIME, u(397))]);
    // Paused: the countdown stops, reported with the change of state.
    t.w.advance(Duration::from_secs(1));
    assert_eq!(t.invoke(cmd::PAUSE), Ok(0));
    assert_eq!(t.reported(), vec![(attr::COUNTDOWN_TIME, u(396))]);
    t.w.advance(Duration::from_secs(30));
    assert_eq!(t.rd(attr::COUNTDOWN_TIME), u(396));
    assert_eq!(t.invoke(cmd::RESUME), Ok(0));
    assert!(t.reported().is_empty());
    // A change of phase.
    t.w.advance(Duration::from_secs(96));
    assert!(t.report(attr::CURRENT_PHASE, u(1)));
    assert_eq!(t.reported(), vec![(attr::COUNTDOWN_TIME, u(300))]);
    // Run down to zero: reported as it reaches it.
    t.w.advance(Duration::from_secs(299));
    assert!(t.reported().is_empty());
    t.w.advance(Duration::from_secs(1));
    assert_eq!(t.reported(), vec![(attr::COUNTDOWN_TIME, u(0))]);
    assert_eq!(t.rd(attr::COUNTDOWN_TIME), u(0));
    // Zero to null.
    assert!(t.report(attr::COUNTDOWN_TIME, Value::Null));
    assert_eq!(t.reported(), vec![(attr::COUNTDOWN_TIME, Value::Null)]);
    // Above three days: refused.
    assert!(!t.report(attr::COUNTDOWN_TIME, u(259_201)));
    assert!(t.report(attr::COUNTDOWN_TIME, u(259_200)));
}

// On a device that follows its thing's reports, a command the state
// allows goes to the thing, the state waits for its report, and the
// application may answer with the thing's own error.
// req: CORE-9.12.4.1-001, CORE-9.12.4.2-001, APP-1.14.6.3-004, APP-1.14.6.3-006, APP-1.14.6.2-005, APP-1.14.6.1-005
#[test]
fn a_following_device() {
    let mut t = setup(
        Device::new()
            .with_operational_state(Config::new())
            .following_reports(),
    );
    let (a, c, n) = (t.a, t.c, t.n);
    let i = t.w.start_invoke_at(
        a,
        c,
        n,
        os::ID,
        cmd::START,
        Value::Structure(vec![]),
        Some(cmd::OPERATIONAL_COMMAND_RESPONSE),
    );
    let cmds = t.w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    let command = cmds[0].1.clone();
    assert_eq!(
        command.effects,
        vec![Effect::Operation {
            cluster: os::ID,
            command: Command::Start,
            state: state::RUNNING
        }]
    );
    assert_eq!(t.state(), 0);
    assert!(t.report(attr::OPERATIONAL_STATE, u(1)));
    let now = t.w.now;
    assert!(
        t.w.node
            .complete_command(command.ticket, Ok(()), now)
            .unwrap()
    );
    let answer = |t: &mut T, i| {
        t.w.events_of(a, i).into_iter().find_map(|e| match e {
            weft_im::engine::client::ClientEvent::InvokeResponse(_, r) => {
                let (id, f) = support::response(&r).expect("a response");
                assert_eq!(id, cmd::OPERATIONAL_COMMAND_RESPONSE);
                Some(error_id(get(&f, 0).unwrap()))
            }
            _ => None,
        })
    };
    assert_eq!(answer(&mut t, i), Some(0));
    assert_eq!(t.state(), 1);
    // Stop: the thing could not, it says; nothing changes.
    let i = t.w.start_invoke_at(
        a,
        c,
        n,
        os::ID,
        cmd::STOP,
        Value::Structure(vec![]),
        Some(cmd::OPERATIONAL_COMMAND_RESPONSE),
    );
    let command = t.w.node.take_commands().remove(0).1;
    let now = t.w.now;
    let refused = os::response_fields(&ErrorState::new(error::COMMAND_INVALID_IN_STATE));
    assert!(
        t.w.node
            .complete_command_response(command.ticket, refused, now)
            .unwrap()
    );
    assert_eq!(answer(&mut t, i), Some(3));
    assert_eq!(t.state(), 1);
    // A no-op and a refusal are answered at once, without the thing.
    assert_eq!(t.invoke(cmd::START), Ok(0));
    assert!(t.report(attr::OPERATIONAL_STATE, u(0)));
    assert_eq!(t.invoke(cmd::PAUSE), Ok(3));
    assert!(t.w.node.take_commands().is_empty());
    // A Start the thing cannot take before someone acts at the device.
    let i = t.w.start_invoke_at(
        a,
        c,
        n,
        os::ID,
        cmd::START,
        Value::Structure(vec![]),
        Some(cmd::OPERATIONAL_COMMAND_RESPONSE),
    );
    let command = t.w.node.take_commands().remove(0).1;
    let now = t.w.now;
    let f = os::response_fields(&ErrorState::new(error::COMMAND_INVALID_IN_STATE));
    t.w.node
        .complete_command_response(command.ticket, f, now)
        .unwrap();
    assert_eq!(answer(&mut t, i), Some(3));
    // Another: the thing failed to start.
    let i = t.w.start_invoke_at(
        a,
        c,
        n,
        os::ID,
        cmd::START,
        Value::Structure(vec![]),
        Some(cmd::OPERATIONAL_COMMAND_RESPONSE),
    );
    let command = t.w.node.take_commands().remove(0).1;
    let now = t.w.now;
    let f = os::response_fields(&ErrorState::new(error::UNABLE_TO_START_OR_RESUME));
    t.w.node
        .complete_command_response(command.ticket, f, now)
        .unwrap();
    assert_eq!(answer(&mut t, i), Some(1));
    assert_eq!(t.state(), 0);
}

// OperationalState, the phases and the error are kept across a restart
// of the node.
// req: APP-1.14.5.5-001, APP-1.14.5.6-001
#[test]
fn kept_across_a_restart() {
    let mut c = Config::new();
    c.phases = Some(vec!["Wash".into(), "Spin".into()]);
    let dev = || Device::new().with_operational_state(c.clone());
    let mut t = setup(dev());
    assert!(t.report(attr::OPERATIONAL_STATE, u(1)));
    assert!(t.report(attr::CURRENT_PHASE, u(1)));
    assert!(t.report(attr::OPERATIONAL_ERROR, err(2)));
    let T { w, .. } = t;
    let mut w = w.restart();
    let n = endpoint(&mut w, dev());
    let now = w.now;
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = support::drbg();
    w.admins[a].join_fabric(&mut d);
    let s = w.case(a, NODE).expect("case");
    let mut t = T { w, a, c: s, n };
    assert_eq!(t.state(), 3);
    assert_eq!(t.rd(attr::CURRENT_PHASE), u(1));
    assert_eq!(error_id(&t.rd(attr::OPERATIONAL_ERROR)), 2);
    // The operation began before the restart: its times are unknown.
    assert!(t.report(attr::OPERATIONAL_STATE, u(0)));
    let ev = t.events();
    let (_, _, data) = ev
        .iter()
        .rev()
        .find(|e| e.0 == event::OPERATION_COMPLETION)
        .unwrap();
    assert_eq!(get(data, 0), Some(&u(2)));
    assert_eq!(get(data, 1), Some(&Value::Null));
    assert_eq!(get(data, 2), Some(&Value::Null));
}

// Configurations the cluster cannot have are refused: commands without
// the states they lead to or without their partner, states outside the
// base cluster's ranges, labels where they do not belong, phases beyond
// their limits.
// req: APP-1.14.4.1-001, APP-1.14.4.1-002, APP-1.14.4.2.2-001, APP-1.14.5.4-001, APP-1.14.6.1-001, APP-1.14.6.1-002, APP-1.14.6.2-001, APP-1.14.6.3-001, APP-1.14.6.3-002, APP-1.14.6.4-001, APP-1.14.6.4-002, APP-1.14.5.2-002
#[test]
fn bad_configs() {
    let w = World::new(CommissioningFlow::Standard);
    let bad = |c: Config| {
        w.node
            .device(Device::new().with_operational_state(c))
            .is_err()
    };
    assert!(!bad(Config::new()));
    assert!(!bad(Config::read_only()));
    // No Error state.
    let mut c = Config::read_only();
    c.states.retain(|s| s.id != state::ERROR);
    assert!(bad(c));
    // Pause and Resume without Paused.
    let mut c = Config::new();
    c.states.retain(|s| s.id != state::PAUSED);
    assert!(bad(c));
    // Start without Stop.
    let mut c = Config::new();
    c.stop = false;
    assert!(bad(c));
    // Stop without Stopped.
    let mut c = Config::read_only();
    c.stop = true;
    c.state = state::RUNNING;
    c.states.retain(|s| s.id != state::STOPPED);
    assert!(bad(c));
    // A derived, reserved or repeated state; a label on a general state; a
    // manufacturer state without one.
    for id in [0x40, 0x04, 0xC0, 0x01] {
        let mut c = Config::new();
        c.states.push(StateOption::general(id));
        assert!(bad(c), "{id:#x}");
    }
    let mut c = Config::new();
    c.states[1].label = Some("Going".into());
    assert!(bad(c));
    let mut c = Config::new();
    let mut m = StateOption::manufacturer(0x90, "x", false, false);
    m.label = None;
    c.states.push(m);
    assert!(bad(c));
    let mut c = Config::new();
    c.states.push(StateOption::manufacturer(
        0x90,
        &"x".repeat(65),
        false,
        false,
    ));
    assert!(bad(c));
    // The initial state: listed, and not Error.
    let mut c = Config::new();
    c.state = state::ERROR;
    assert!(bad(c));
    let mut c = Config::new();
    c.state = 0x80;
    assert!(bad(c));
    // Phases.
    let mut c = Config::new();
    c.phase = Some(0);
    assert!(bad(c));
    let mut c = Config::new();
    c.phases = Some(vec!["a".into()]);
    c.phase = Some(1);
    assert!(bad(c));
    let mut c = Config::new();
    c.phases = Some((0..33).map(|i| format!("{i}")).collect());
    assert!(bad(c));
}

// OperationalCommandResponse is generated only, never accepted.
// req: APP-1.14.6-001
#[test]
fn the_response_is_not_a_request() {
    let mut t = setup(Device::new().with_operational_state(Config::new()));
    let (a, c, n) = (t.a, t.c, t.n);
    let r =
        t.w.invoke_at(
            a,
            c,
            n,
            os::ID,
            cmd::OPERATIONAL_COMMAND_RESPONSE,
            Value::Structure(vec![Element::new(Tag::Context(0), err(0))]),
            None,
        )
        .expect("response");
    assert_ne!(support::status(&r).status, Status::SUCCESS);
}

// Resume from a manufacturer state the manufacturer marks Resume-compatible,
// other than Paused: the operation goes on running, it is not a no-op.
// req: APP-1.14.6.4-003, APP-1.14.6.4-008, APP-1.14.6.1-006
#[test]
fn resume_from_a_compatible_manufacturer_state() {
    let mut c = Config::new();
    c.states
        .push(StateOption::manufacturer(0x80, "Door open", true, true));
    let mut t = setup(Device::new().with_operational_state(c));
    assert_eq!(t.invoke(cmd::START), Ok(0));
    assert!(t.report(attr::OPERATIONAL_STATE, u(0x80)));
    t.operations();
    assert_eq!(t.invoke(cmd::RESUME), Ok(0));
    assert_eq!(t.state(), u64::from(state::RUNNING));
    assert_eq!(t.operations(), vec![(Command::Resume, state::RUNNING)]);
}

// After a remote Stop, a remote Start waits for someone to act at the
// device (the thing reporting a state other than Stopped): until then it
// is answered CommandInvalidInState and does nothing. The hold survives a
// restart of the node, and an integrator whose device type and
// jurisdiction allow it can turn it off.
// req: APP-1.14.6.2-003, APP-1.14.6.3-004
#[test]
fn restart_after_stop_needs_attendance() {
    let dev = |c: Config| Device::new().with_operational_state(c);
    let mut t = setup(dev(Config::new()));
    let invalid = Ok(u64::from(error::COMMAND_INVALID_IN_STATE));
    // A Start from Stopped with no remote Stop before it is fine.
    assert_eq!(t.invoke(cmd::START), Ok(0));
    assert_eq!(t.invoke(cmd::STOP), Ok(0));
    t.operations();
    assert_eq!(t.invoke(cmd::START), invalid);
    assert_eq!(t.state(), u64::from(state::STOPPED));
    assert!(t.operations().is_empty());
    // The thing saying Stopped again shows no one acted.
    assert!(t.report(attr::OPERATIONAL_STATE, u(0)));
    assert_eq!(t.invoke(cmd::START), invalid);
    // Kept across a restart.
    let T { w, .. } = t;
    let mut w = w.restart();
    let n = endpoint(&mut w, dev(Config::new()));
    let now = w.now;
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = support::drbg();
    w.admins[a].join_fabric(&mut d);
    let s = w.case(a, NODE).expect("case");
    let mut t = T { w, a, c: s, n };
    assert_eq!(t.invoke(cmd::START), invalid);
    // Run at the device and stopped there: remote Start is allowed again.
    assert!(t.report(attr::OPERATIONAL_STATE, u(1)));
    assert!(t.report(attr::OPERATIONAL_STATE, u(0)));
    assert_eq!(t.invoke(cmd::START), Ok(0));
    assert_eq!(t.state(), u64::from(state::RUNNING));

    // Where a remote restart is allowed.
    let mut c = Config::new();
    c.remote_restart = true;
    let mut t = setup(dev(c));
    assert_eq!(t.invoke(cmd::START), Ok(0));
    assert_eq!(t.invoke(cmd::STOP), Ok(0));
    assert_eq!(t.invoke(cmd::START), Ok(0));
    assert_eq!(t.state(), u64::from(state::RUNNING));
}

// The zero rule of CountdownTime goes by the value, not by the course
// subscribers were last told: a value of one second, reported after the
// told course has already reached zero, is no change to or from zero.
// req: APP-1.14.5.3-002, APP-1.14.5.3-003
#[test]
fn countdown_zero_goes_by_the_value() {
    let mut t = setup(Device::new().with_operational_state(Config::new()));
    t.subscribe(&[attr::COUNTDOWN_TIME]);
    assert_eq!(t.invoke(cmd::START), Ok(0));
    t.reported();
    assert!(t.report(attr::COUNTDOWN_TIME, u(10)));
    assert_eq!(t.reported(), vec![(attr::COUNTDOWN_TIME, u(10))]);
    t.w.advance(Duration::from_millis(9500));
    // Half a second behind the course: the same whole second, not
    // reported.
    assert!(t.report(attr::COUNTDOWN_TIME, u(1)));
    assert!(t.reported().is_empty());
    // The told course is at zero now; the value is still one.
    t.w.advance(Duration::from_millis(500));
    assert_eq!(t.rd(attr::COUNTDOWN_TIME), u(1));
    assert!(t.report(attr::COUNTDOWN_TIME, u(1)));
    assert!(t.reported().is_empty());
    // Reaching zero is reported.
    t.w.advance(Duration::from_secs(1));
    assert_eq!(t.reported(), vec![(attr::COUNTDOWN_TIME, u(0))]);
}

// On a following device, the thing that cannot honour a Pause answers
// CommandInvalidInState, and one that cannot resume answers
// UnableToStartOrResume; nothing changes either time.
// req: APP-1.14.6.1-006, APP-1.14.6.4-006
#[test]
fn a_following_thing_refuses_pause_and_resume() {
    let mut t = setup(
        Device::new()
            .with_operational_state(Config::new())
            .following_reports(),
    );
    let (a, c, n) = (t.a, t.c, t.n);
    let refused = |t: &mut T, command: u32, answer: u8| {
        let i = t.w.start_invoke_at(
            a,
            c,
            n,
            os::ID,
            command,
            Value::Structure(vec![]),
            Some(cmd::OPERATIONAL_COMMAND_RESPONSE),
        );
        let d = t.w.node.take_commands().remove(0).1;
        let now = t.w.now;
        let f = os::response_fields(&ErrorState::new(answer));
        assert!(
            t.w.node
                .complete_command_response(d.ticket, f, now)
                .unwrap()
        );
        t.w.events_of(a, i)
            .into_iter()
            .find_map(|e| match e {
                weft_im::engine::client::ClientEvent::InvokeResponse(_, r) => {
                    let (_, f) = support::response(&r).expect("a response");
                    Some(error_id(get(&f, 0).unwrap()))
                }
                _ => None,
            })
            .expect("answered")
    };
    assert!(t.report(attr::OPERATIONAL_STATE, u(1)));
    assert_eq!(
        refused(&mut t, cmd::PAUSE, error::COMMAND_INVALID_IN_STATE),
        3
    );
    assert_eq!(t.state(), 1);
    assert!(t.report(attr::OPERATIONAL_STATE, u(2)));
    assert_eq!(
        refused(&mut t, cmd::RESUME, error::UNABLE_TO_START_OR_RESUME),
        1
    );
    assert_eq!(t.state(), 2);
}
