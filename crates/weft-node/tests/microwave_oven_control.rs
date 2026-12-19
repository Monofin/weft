//! Microwave Oven Control (App 8.13) with its Operational State cluster,
//! end to end; the last tests add the Microwave Oven Mode cluster.

mod support;

use std::time::Duration;

use support::NODE;
use support::wire::*;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::microwave_oven_control::{
    self as mw, Action, Config, Power, attr, cmd, feature,
};
use weft_node::app::operational_state::{self as os, state};
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn setup(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, s) = w.commission(a, NODE);
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"thing", e, now).unwrap();
    w.node.take_effects();
    T { w, a, c: s, n }
}

fn oven(c: Config) -> Device {
    Device::new()
        .with_operational_state(os::Config::new())
        .with_microwave_oven_control(c)
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

fn field(tag: u8, v: Value) -> Element {
    Element::new(Tag::Context(tag), v)
}

impl T {
    fn rd(&mut self, cl: u32, at: u32) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, cl, at).expect("readable")
    }

    fn mw(&mut self, at: u32) -> Value {
        self.rd(mw::ID, at)
    }

    fn invoke(&mut self, command: u32, f: Vec<Element>) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self
            .w
            .invoke_at(a, c, n, mw::ID, command, Value::Structure(f), None)
            .expect("response");
        support::status(&r).status
    }

    fn set(&mut self, f: Vec<Element>) -> Status {
        self.invoke(cmd::SET_COOKING_PARAMETERS, f)
    }

    fn add(&mut self, secs: u64) -> Status {
        self.invoke(cmd::ADD_MORE_TIME, vec![field(0, u(secs))])
    }

    fn report(&mut self, cl: u32, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"thing", cl, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    fn actions(&mut self) -> Vec<Action> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::MicrowaveOven(a) => Some(a),
                _ => None,
            })
            .collect()
    }

    fn op_state(&mut self) -> Value {
        self.rd(os::ID, os::attr::OPERATIONAL_STATE)
    }
}

// The attributes at first start: the cook time, its maximum, the power
// as a percentage in tens, the rating.
// req: APP-8.13.1-001, APP-8.13.4-001, APP-8.13.5.1-001, APP-8.13.5.2-001, APP-8.13.5.3-001, APP-8.13.5.3-005, APP-8.13.5.9-001
#[test]
fn attributes() {
    let mut c = Config::new(3600);
    c.watt_rating = Some(900);
    let mut t = setup(oven(c));
    assert_eq!(t.mw(CLUSTER_REVISION), u(1));
    assert_eq!(t.mw(FEATURE_MAP), u(u64::from(feature::PWRNUM)));
    assert_eq!(t.mw(attr::COOK_TIME), u(30));
    assert_eq!(t.mw(attr::MAX_COOK_TIME), u(3600));
    assert_eq!(t.mw(attr::POWER_SETTING), u(100));
    assert_eq!(t.mw(attr::WATT_RATING), u(900));
    let (a, c, n) = (t.a, t.c, t.n);
    assert!(t.w.read_at(a, c, n, mw::ID, attr::MIN_POWER).is_err());
}

// SetCookingParameters sets the fields given, and the defaults for those
// missing: 30 seconds, full power. CountdownTime follows the cook time.
// Values beyond the attributes' constraints are a CONSTRAINT_ERROR and
// change nothing.
// req: APP-8.13.5.3-002, APP-8.13.5.3-003, APP-8.13.5.3-004, APP-8.13.6.2.2-001, APP-8.13.6.2.2-002, APP-8.13.6.2.2-003, APP-8.13.6.2.3-001, APP-8.13.6.2.3-002, APP-8.13.6.2.3-003, APP-8.13.6.2.3-004, APP-8.13.6.2.6-002, APP-8.13.6.2.6-004, APP-8.13.6.2.6-005
#[test]
fn set_cooking_parameters() {
    let mut t = setup(oven(Config::new(3600)));
    assert_eq!(
        t.set(vec![field(1, u(90)), field(2, u(50))]),
        Status::SUCCESS
    );
    assert_eq!(t.mw(attr::COOK_TIME), u(90));
    assert_eq!(t.mw(attr::POWER_SETTING), u(50));
    assert_eq!(t.rd(os::ID, os::attr::COUNTDOWN_TIME), u(90));
    assert_eq!(
        t.actions(),
        vec![Action::Set {
            cook_time: 90,
            power: 50
        }]
    );
    // The power missing: full power.
    assert_eq!(t.set(vec![field(1, u(120))]), Status::SUCCESS);
    assert_eq!(t.mw(attr::POWER_SETTING), u(100));
    // The cook time missing: 30 seconds.
    assert_eq!(t.set(vec![field(2, u(10))]), Status::SUCCESS);
    assert_eq!(t.mw(attr::COOK_TIME), u(30));
    assert_eq!(t.mw(attr::POWER_SETTING), u(10));
    t.actions();
    for bad in [
        vec![field(1, u(0))],
        vec![field(1, u(3601))],
        vec![field(2, u(5))],
        vec![field(2, u(0))],
        vec![field(2, u(110))],
        vec![field(1, u(60)), field(2, u(55))],
    ] {
        assert_eq!(t.set(bad.clone()), Status::CONSTRAINT_ERROR, "{bad:?}");
    }
    assert_eq!(t.mw(attr::COOK_TIME), u(30));
    assert_eq!(t.mw(attr::POWER_SETTING), u(10));
    assert!(t.actions().is_empty());
    // No setting at all.
    assert_eq!(
        t.set(vec![field(4, Value::Bool(false))]),
        Status::INVALID_COMMAND
    );
}

// The mode: without a Microwave Oven Mode cluster no mode is supported,
// so any CookMode is out of its constraint.
// req: APP-8.13.6.2.1-002
#[test]
fn cook_mode_needs_a_supported_mode() {
    let mut t = setup(oven(Config::new(600)));
    assert_eq!(t.set(vec![field(0, u(0))]), Status::CONSTRAINT_ERROR);
}

// StartAfterSetting starts the operation through Operational State when
// true, and does not when false; without Start on the endpoint it is an
// INVALID_COMMAND. While running the oven takes no new parameters.
// req: APP-8.13-001, APP-8.13.6.2.5-001, APP-8.13.6.2.6-001, APP-8.13.6.2.6-003, APP-8.13.6.2.6-006, APP-8.13.6.2.6-007, APP-8.13.5.1-002
#[test]
fn start_after_setting() {
    let mut t = setup(oven(Config::new(600)));
    assert_eq!(
        t.set(vec![field(1, u(60)), field(4, Value::Bool(false))]),
        Status::SUCCESS
    );
    assert_eq!(t.op_state(), u(u64::from(state::STOPPED)));
    assert_eq!(
        t.set(vec![field(1, u(60)), field(4, Value::Bool(true))]),
        Status::SUCCESS
    );
    assert_eq!(t.op_state(), u(u64::from(state::RUNNING)));
    let effects = t.w.node.take_effects();
    assert!(effects.iter().any(|(_, e)| matches!(
        e,
        Effect::Operation {
            command: os::Command::Start,
            ..
        }
    )));
    // Running: the cook time stays while the countdown runs down.
    t.w.advance(Duration::from_secs(10));
    assert_eq!(t.mw(attr::COOK_TIME), u(60));
    assert_eq!(t.rd(os::ID, os::attr::COUNTDOWN_TIME), u(50));
    assert_eq!(t.set(vec![field(1, u(30))]), Status::INVALID_IN_STATE);
    assert_eq!(t.mw(attr::COOK_TIME), u(60));

    // An Operational State cluster without Start.
    let mut c = os::Config::read_only();
    c.states.push(os::StateOption::general(state::PAUSED));
    let mut t = setup(
        Device::new()
            .with_operational_state(c)
            .with_microwave_oven_control(Config::new(600)),
    );
    assert_eq!(
        t.set(vec![field(1, u(60)), field(4, Value::Bool(true))]),
        Status::INVALID_COMMAND
    );
    assert_eq!(t.mw(attr::COOK_TIME), u(30));
    // The cluster needs its Operational State cluster on the endpoint.
    let w = World::new(CommissioningFlow::Standard);
    assert!(
        w.node
            .device(Device::new().with_microwave_oven_control(Config::new(600)))
            .is_err()
    );
}

// A start the oven refuses (here a Start after a remote Stop, which waits
// for someone at the oven) fails the whole command: the cook time, power
// and countdown stay as they were.
// req: APP-8.13.6.2.6-001, APP-8.13.6.2.6-006
#[test]
fn a_refused_start_changes_nothing() {
    let mut t = setup(oven(Config::new(600)));
    assert_eq!(
        t.set(vec![field(1, u(60)), field(4, Value::Bool(true))]),
        Status::SUCCESS
    );
    let (a, c, n) = (t.a, t.c, t.n);
    let r = t.w.invoke_at(
        a,
        c,
        n,
        os::ID,
        os::cmd::STOP,
        Value::Structure(vec![]),
        Some(os::cmd::OPERATIONAL_COMMAND_RESPONSE),
    );
    assert!(r.is_some());
    assert_eq!(t.op_state(), u(u64::from(state::STOPPED)));
    t.w.node.take_effects();
    let cook = t.mw(attr::COOK_TIME);
    let power = t.mw(attr::POWER_SETTING);
    let countdown = t.rd(os::ID, os::attr::COUNTDOWN_TIME);
    assert_eq!(
        t.set(vec![
            field(1, u(200)),
            field(2, u(50)),
            field(4, Value::Bool(true))
        ]),
        Status::INVALID_IN_STATE
    );
    assert_eq!(t.op_state(), u(u64::from(state::STOPPED)));
    assert_eq!(t.mw(attr::COOK_TIME), cook);
    assert_eq!(t.mw(attr::POWER_SETTING), power);
    assert_eq!(t.rd(os::ID, os::attr::COUNTDOWN_TIME), countdown);
    assert_eq!(t.actions(), vec![]);
}

// With PowerNumberLimits: the limits, a power on their grid, full power
// meaning MaxPower; limits that do not fit together are refused.
// req: APP-8.13.4-001, APP-8.13.5.3-006, APP-8.13.5.3-007, APP-8.13.5.4-001, APP-8.13.5.5-001, APP-8.13.5.6-001, APP-8.13.5.6-002, APP-8.13.5.6-003, APP-8.13.6.2.3-004
#[test]
fn power_limits() {
    let mut c = Config::new(600);
    c.power = Power::Limits {
        min: 2,
        max: 12,
        step: 2,
    };
    c.power_setting = 6;
    let mut t = setup(oven(c.clone()));
    assert_eq!(
        t.mw(FEATURE_MAP),
        u(u64::from(feature::PWRNUM | feature::PWRLMTS))
    );
    assert_eq!(t.mw(attr::MIN_POWER), u(2));
    assert_eq!(t.mw(attr::MAX_POWER), u(12));
    assert_eq!(t.mw(attr::POWER_STEP), u(2));
    assert_eq!(t.mw(attr::POWER_SETTING), u(6));
    assert_eq!(t.set(vec![field(2, u(12))]), Status::SUCCESS);
    assert_eq!(t.set(vec![field(2, u(2))]), Status::SUCCESS);
    for bad in [1, 3, 13, 14] {
        assert_eq!(t.set(vec![field(2, u(bad))]), Status::CONSTRAINT_ERROR);
    }
    assert_eq!(t.set(vec![field(1, u(40))]), Status::SUCCESS);
    assert_eq!(t.mw(attr::POWER_SETTING), u(12));
    let w = World::new(CommissioningFlow::Standard);
    let bad = |min, max, step, setting| {
        let mut c = c.clone();
        c.power = Power::Limits { min, max, step };
        c.power_setting = setting;
        w.node.device(oven(c)).is_err()
    };
    assert!(!bad(1, 10, 1, 5));
    assert!(bad(2, 12, 4, 6));
    assert!(bad(2, 12, 13, 2));
    assert!(bad(0, 10, 1, 5));
    assert!(bad(10, 10, 1, 10));
    assert!(bad(1, 101, 1, 5));
    assert!(bad(2, 12, 2, 7));
}

// AddMoreTime adds to CookTime and to CountdownTime, within MaxCookTime;
// in a state that does not allow it, INVALID_IN_STATE.
// req: APP-8.13.6.2.6-008, APP-8.13.6.2.6-009, APP-8.13.6.2.6-010, APP-8.13.6.2.6-011
#[test]
fn add_more_time() {
    let mut t = setup(oven(Config::new(300)));
    assert_eq!(
        t.set(vec![field(1, u(100)), field(4, Value::Bool(true))]),
        Status::SUCCESS
    );
    t.w.advance(Duration::from_secs(40));
    t.actions();
    assert_eq!(t.add(60), Status::SUCCESS);
    assert_eq!(t.mw(attr::COOK_TIME), u(160));
    assert_eq!(t.rd(os::ID, os::attr::COUNTDOWN_TIME), u(120));
    assert_eq!(t.actions(), vec![Action::AddTime { seconds: 60 }]);
    assert_eq!(t.add(141), Status::CONSTRAINT_ERROR);
    assert_eq!(t.add(0), Status::CONSTRAINT_ERROR);
    assert_eq!(t.mw(attr::COOK_TIME), u(160));
    assert_eq!(t.add(140), Status::SUCCESS);
    assert_eq!(t.mw(attr::COOK_TIME), u(300));
    // An oven that takes more time only while running.
    let mut c = Config::new(300);
    c.add_time_in = vec![state::RUNNING];
    let mut t2 = setup(oven(c));
    assert_eq!(t2.add(10), Status::INVALID_IN_STATE);
    assert_eq!(t2.mw(attr::COOK_TIME), u(30));
}

// When the oven stops, CookTime and PowerSetting go back to their
// defaults.
// req: DEV-13.11.8.3-001
#[test]
fn defaults_when_stopped() {
    let mut t = setup(oven(Config::new(600)));
    assert_eq!(
        t.set(vec![
            field(1, u(200)),
            field(2, u(40)),
            field(4, Value::Bool(true))
        ]),
        Status::SUCCESS
    );
    assert!(t.report(os::ID, os::attr::OPERATIONAL_STATE, u(0)));
    assert_eq!(t.mw(attr::COOK_TIME), u(30));
    assert_eq!(t.mw(attr::POWER_SETTING), u(100));
}

// On a device that follows its thing, the parameters go to the thing and
// CookTime waits for its report.
// req: APP-8.13.5.1-001, APP-8.13.6.2.6-004
#[test]
fn a_following_device() {
    let mut t = setup(oven(Config::new(600)).following_reports());
    let (a, c, n) = (t.a, t.c, t.n);
    let _ = t.w.start_invoke_at(
        a,
        c,
        n,
        mw::ID,
        cmd::SET_COOKING_PARAMETERS,
        Value::Structure(vec![field(1, u(45))]),
        None,
    );
    let cmds = t.w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    let command = cmds[0].1.clone();
    assert_eq!(
        command.effects,
        vec![Effect::MicrowaveOven(Action::Set {
            cook_time: 45,
            power: 100
        })]
    );
    assert_eq!(t.mw(attr::COOK_TIME), u(30));
    assert!(t.report(mw::ID, attr::COOK_TIME, u(45)));
    let now = t.w.now;
    t.w.node
        .complete_command(command.ticket, Ok(()), now)
        .unwrap();
    assert_eq!(t.mw(attr::COOK_TIME), u(45));
    assert!(!t.report(mw::ID, attr::COOK_TIME, u(601)));
    assert!(!t.report(mw::ID, attr::POWER_SETTING, u(15)));
}

/// An oven with its Microwave Oven Mode cluster: Normal (1) and Defrost
/// (2).
fn oven_with_modes(c: Config) -> Device {
    use weft_node::app::mode_base::{self as mb, ModeOption, microwave_oven::tag};
    let modes = mb::Config::new(vec![
        ModeOption::new("Normal", 1, &[tag::NORMAL]),
        ModeOption::new("Defrost", 2, &[tag::DEFROST]),
    ]);
    oven(c).with_mode(&mb::MICROWAVE_OVEN, modes)
}

const MODE: u32 = 0x005E;
const CURRENT_MODE: u32 = 0x0001;

// Microwave Oven Mode has no ChangeToMode, so SetCookingParameters puts
// CookMode into its CurrentMode itself; without CookMode, the Normal
// mode. A mode not in SupportedModes is a CONSTRAINT_ERROR.
// req: APP-8.13.6.2.1-001, APP-8.13.6.2.1-002, APP-8.13.6.2.1-003, APP-8.13.6.2.6-004, APP-8.13.6.2.6-005
#[test]
fn cook_mode_sets_the_microwave_oven_mode() {
    let mut t = setup(oven_with_modes(Config::new(3600)));
    assert_eq!(t.rd(MODE, CURRENT_MODE), u(1));
    assert_eq!(t.set(vec![field(0, u(2))]), Status::SUCCESS);
    assert_eq!(t.rd(MODE, CURRENT_MODE), u(2));
    let effects: Vec<Effect> =
        t.w.node
            .take_effects()
            .into_iter()
            .map(|(_, e)| e)
            .collect();
    assert!(effects.contains(&Effect::Mode {
        cluster: MODE,
        mode: 2
    }));
    assert_eq!(t.set(vec![field(0, u(7))]), Status::CONSTRAINT_ERROR);
    assert_eq!(t.rd(MODE, CURRENT_MODE), u(2));
    assert_eq!(t.set(vec![field(1, u(60))]), Status::SUCCESS);
    assert_eq!(t.rd(MODE, CURRENT_MODE), u(1));
    assert_eq!(t.mw(attr::COOK_TIME), u(60));
}

// On a device that follows its thing the mode, like the other settings,
// goes to the thing and changes once the thing reports it.
// req: APP-8.13.6.2.1-001
#[test]
fn cook_mode_on_a_following_device() {
    let mut t = setup(oven_with_modes(Config::new(3600)).following_reports());
    let (a, c, n) = (t.a, t.c, t.n);
    let _ = t.w.start_invoke_at(
        a,
        c,
        n,
        mw::ID,
        cmd::SET_COOKING_PARAMETERS,
        Value::Structure(vec![field(0, u(2))]),
        None,
    );
    let cmds = t.w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    let command = cmds[0].1.clone();
    assert!(command.effects.contains(&Effect::Mode {
        cluster: MODE,
        mode: 2
    }));
    assert_eq!(t.rd(MODE, CURRENT_MODE), u(1));
    assert!(t.report(MODE, CURRENT_MODE, u(2)));
    let now = t.w.now;
    t.w.node
        .complete_command(command.ticket, Ok(()), now)
        .unwrap();
    assert_eq!(t.rd(MODE, CURRENT_MODE), u(2));
}
