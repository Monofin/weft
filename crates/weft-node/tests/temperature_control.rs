//! Temperature Control (App 8.2) on an application endpoint, end to end.

mod support;

use support::NODE;
use support::wire::*;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::appliance::Interlock;
use weft_node::app::operational_state as os;
use weft_node::app::temperature_control::{
    self as tc, Config, Control, Target, attr, cmd, feature,
};
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn endpoint(w: &mut World, d: Device) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0x0073, 2)],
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

/// A washer with the cluster: Operational State is mandatory there.
fn washer(c: Config) -> Device {
    Device::new()
        .with_operational_state(os::Config::new())
        .with_temperature_control(c)
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

fn i(n: i64) -> Value {
    Value::Signed(n)
}

fn list(v: Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a.into_iter().map(|e| e.value).collect(),
        v => panic!("not a list: {v:?}"),
    }
}

impl T {
    fn rd(&mut self, at: u32) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, tc::ID, at).expect("readable")
    }

    fn try_rd(&mut self, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, tc::ID, at)
    }

    fn set(&mut self, f: Vec<Element>) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self
            .w
            .invoke_at(
                a,
                c,
                n,
                tc::ID,
                cmd::SET_TEMPERATURE,
                Value::Structure(f),
                None,
            )
            .expect("response");
        support::status(&r).status
    }

    fn set_temperature(&mut self, v: i64) -> Status {
        self.set(vec![Element::new(Tag::Context(0), i(v))])
    }

    fn set_level(&mut self, l: u64) -> Status {
        self.set(vec![Element::new(Tag::Context(1), u(l))])
    }

    fn report(&mut self, cl: u32, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"thing", cl, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    fn targets(&mut self) -> Vec<Target> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::TemperatureControl(t) => Some(t),
                _ => None,
            })
            .collect()
    }
}

fn stepped() -> Config {
    Config {
        control: Control::Number {
            min: 3000,
            max: 9000,
            step: Some(500),
            setpoint: 4000,
        },
        interlock: None,
    }
}

// A setpoint given as a temperature with a step: the limits, and
// SetTemperature that sets a temperature within them on the grid, or
// answers CONSTRAINT_ERROR and leaves it.
// req: APP-8.2.1-001, APP-8.2.4-001, APP-8.2.4.1-001, APP-8.2.5.1-001, APP-8.2.5.2-001, APP-8.2.5.3-001, APP-8.2.5.4-001, APP-8.2.6.1.1-001, APP-8.2.6.1.1-002, APP-8.2.6.1.1-003, APP-8.2.6.1.3-002, APP-8.2.6.1.3-003
#[test]
fn temperature_number_with_step() {
    let mut t = setup(washer(stepped()));
    assert_eq!(t.rd(CLUSTER_REVISION), u(1));
    assert_eq!(t.rd(FEATURE_MAP), u(u64::from(feature::TN | feature::STEP)));
    assert_eq!(t.rd(attr::TEMPERATURE_SETPOINT), i(4000));
    assert_eq!(t.rd(attr::MIN_TEMPERATURE), i(3000));
    assert_eq!(t.rd(attr::MAX_TEMPERATURE), i(9000));
    assert_eq!(t.rd(attr::STEP), i(500));
    assert!(t.try_rd(attr::SELECTED_TEMPERATURE_LEVEL).is_err());
    assert!(t.try_rd(attr::SUPPORTED_TEMPERATURE_LEVELS).is_err());

    assert_eq!(t.set_temperature(6000), Status::SUCCESS);
    assert_eq!(t.rd(attr::TEMPERATURE_SETPOINT), i(6000));
    assert_eq!(t.targets(), vec![Target::Temperature(6000)]);
    // The limits themselves are allowed.
    assert_eq!(t.set_temperature(9000), Status::SUCCESS);
    assert_eq!(t.set_temperature(3000), Status::SUCCESS);
    t.targets();
    // Off the grid, or outside the limits.
    for bad in [3100, 2500, 9500, 8999] {
        assert_eq!(t.set_temperature(bad), Status::CONSTRAINT_ERROR, "{bad}");
    }
    assert_eq!(t.rd(attr::TEMPERATURE_SETPOINT), i(3000));
    assert!(t.targets().is_empty());
    // The level field is not the one this feature takes.
    assert_eq!(t.set_level(1), Status::INVALID_COMMAND);
}

// Without a step any temperature within the limits is taken.
// req: APP-8.2.6.1.1-002, APP-8.2.6.1.3-003, APP-8.2.4-001
#[test]
fn temperature_number_without_step() {
    let mut t = setup(washer(Config::number(-1800, -1500, -1700)));
    assert_eq!(t.rd(FEATURE_MAP), u(u64::from(feature::TN)));
    let Value::Array(attrs) = t.rd(ATTRIBUTE_LIST) else {
        panic!()
    };
    assert!(!attrs.iter().any(|e| e.value == u(u64::from(attr::STEP))));
    assert_eq!(t.set_temperature(-1601), Status::SUCCESS);
    assert_eq!(t.rd(attr::TEMPERATURE_SETPOINT), i(-1601));
    assert_eq!(t.set_temperature(-1801), Status::CONSTRAINT_ERROR);
    assert_eq!(t.set_temperature(-1499), Status::CONSTRAINT_ERROR);
}

// A setpoint given as one of the manufacturer's levels: the list, the
// selected index, and SetTemperature that selects a level by its index
// or answers CONSTRAINT_ERROR and leaves it.
// req: APP-8.2.4-001, APP-8.2.4.2-001, APP-8.2.5.5-001, APP-8.2.5.5-002, APP-8.2.5.6-001, APP-8.2.6.1.2-001, APP-8.2.6.1.2-002, APP-8.2.6.1.3-004, APP-8.2.6.1.3-005
#[test]
fn temperature_levels() {
    let mut t = setup(washer(Config::levels(&["Cold", "Warm", "Hot"])));
    assert_eq!(t.rd(FEATURE_MAP), u(u64::from(feature::TL)));
    assert_eq!(
        list(t.rd(attr::SUPPORTED_TEMPERATURE_LEVELS)),
        vec![
            Value::Utf8("Cold".into()),
            Value::Utf8("Warm".into()),
            Value::Utf8("Hot".into())
        ]
    );
    assert_eq!(t.rd(attr::SELECTED_TEMPERATURE_LEVEL), u(0));
    assert!(t.try_rd(attr::TEMPERATURE_SETPOINT).is_err());
    assert_eq!(t.set_level(2), Status::SUCCESS);
    assert_eq!(t.rd(attr::SELECTED_TEMPERATURE_LEVEL), u(2));
    assert_eq!(t.targets(), vec![Target::Level(2)]);
    assert_eq!(t.set_level(3), Status::CONSTRAINT_ERROR);
    assert_eq!(t.rd(attr::SELECTED_TEMPERATURE_LEVEL), u(2));
    assert!(t.targets().is_empty());
    assert_eq!(t.set_temperature(2000), Status::INVALID_COMMAND);
    // The thing offers other levels: the selection stays within them.
    assert!(t.report(
        tc::ID,
        attr::SUPPORTED_TEMPERATURE_LEVELS,
        Value::Array(vec![
            Element::anonymous(Value::Utf8("Low".into())),
            Element::anonymous(Value::Utf8("High".into())),
        ])
    ));
    assert_eq!(t.rd(attr::SELECTED_TEMPERATURE_LEVEL), u(0));
    assert!(t.report(tc::ID, attr::SELECTED_TEMPERATURE_LEVEL, u(1)));
    assert_eq!(t.rd(attr::SELECTED_TEMPERATURE_LEVEL), u(1));
    assert!(!t.report(tc::ID, attr::SELECTED_TEMPERATURE_LEVEL, u(2)));
    // Two levels of one name are not levels.
    assert!(!t.report(
        tc::ID,
        attr::SUPPORTED_TEMPERATURE_LEVELS,
        Value::Array(vec![
            Element::anonymous(Value::Utf8("Low".into())),
            Element::anonymous(Value::Utf8("Low".into())),
        ])
    ));
}

// Configurations the cluster cannot have: limits not apart, a step that
// does not divide them, a setpoint off them, levels repeated, too many or
// too long, a minimum below absolute zero.
// req: APP-8.2.5.3-002, APP-8.2.5.3-003, APP-8.2.5.6-002, APP-8.2.5.6-003, APP-2.1.5.1-005
#[test]
fn bad_configs() {
    let w = World::new(CommissioningFlow::Standard);
    let bad = |c: Config| w.node.device(washer(c)).is_err();
    assert!(!bad(stepped()));
    assert!(bad(Config::number(100, 100, 100)));
    assert!(bad(Config::number(200, 100, 150)));
    assert!(bad(Config::number(100, 200, 250)));
    // Below absolute zero.
    assert!(bad(Config::number(-27316, 100, 0)));
    assert!(!bad(Config::number(-27315, 100, 0)));
    let step = |min, max, step, setpoint| Config {
        control: Control::Number {
            min,
            max,
            step: Some(step),
            setpoint,
        },
        interlock: None,
    };
    assert!(bad(step(0, 1000, 300, 0)));
    assert!(bad(step(0, 1000, 0, 0)));
    assert!(bad(step(0, 1000, 2000, 0)));
    assert!(bad(step(0, 1000, 250, 100)));
    assert!(!bad(step(0, 1000, 250, 750)));
    assert!(!bad(step(0, 1000, 1000, 1000)));
    assert!(bad(Config::levels(&["A", "B", "A"])));
    assert!(bad(Config::levels(&[])));
    assert!(bad(Config::levels(&["a name far longer than sixteen"])));
    let many: Vec<String> = (0..33).map(|n| format!("L{n}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    assert!(bad(Config::levels(&many)));
    assert!(!bad(Config::levels(&many[..32])));
    let mut c = Config::levels(&["A", "B"]);
    c.control = Control::Level {
        levels: vec!["A".into(), "B".into()],
        selected: 2,
    };
    assert!(bad(c));
    // An interlock needs its Operational State cluster.
    let mut c = stepped();
    c.interlock = Some(Interlock::during_operation());
    assert!(
        w.node
            .device(Device::new().with_temperature_control(c))
            .is_err()
    );
}

// While the operation is under way the washer cannot take a new
// setpoint: a valid one is refused with INVALID_IN_STATE, an invalid one
// still with CONSTRAINT_ERROR.
// req: APP-8.2.6.1.3-001
#[test]
fn refused_during_operation() {
    let mut c = Config::levels(&["Cold", "Hot"]);
    c.interlock = Some(Interlock::during_operation());
    let mut t = setup(washer(c));
    assert_eq!(t.set_level(1), Status::SUCCESS);
    assert!(t.report(os::ID, os::attr::OPERATIONAL_STATE, u(1)));
    assert_eq!(t.set_level(0), Status::INVALID_IN_STATE);
    assert_eq!(t.set_level(5), Status::CONSTRAINT_ERROR);
    assert_eq!(t.rd(attr::SELECTED_TEMPERATURE_LEVEL), u(1));
    assert!(t.report(os::ID, os::attr::OPERATIONAL_STATE, u(0)));
    assert_eq!(t.set_level(0), Status::SUCCESS);
}

// On a device that follows its thing, SetTemperature goes to the thing
// and the setpoint waits for its report.
// req: APP-8.2.5.1-001, APP-8.2.6.1.3-003
#[test]
fn a_following_device() {
    let mut t = setup(washer(stepped()).following_reports());
    let (a, c, n) = (t.a, t.c, t.n);
    let _ = t.w.start_invoke_at(
        a,
        c,
        n,
        tc::ID,
        cmd::SET_TEMPERATURE,
        Value::Structure(vec![Element::new(Tag::Context(0), i(5000))]),
        None,
    );
    let cmds = t.w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    let command = cmds[0].1.clone();
    assert_eq!(
        command.effects,
        vec![Effect::TemperatureControl(Target::Temperature(5000))]
    );
    assert_eq!(t.rd(attr::TEMPERATURE_SETPOINT), i(4000));
    assert!(t.report(tc::ID, attr::TEMPERATURE_SETPOINT, i(5000)));
    let now = t.w.now;
    t.w.node
        .complete_command(command.ticket, Ok(()), now)
        .unwrap();
    assert_eq!(t.rd(attr::TEMPERATURE_SETPOINT), i(5000));
    // The thing's setpoint is held to the limits too.
    assert!(!t.report(tc::ID, attr::TEMPERATURE_SETPOINT, i(5100)));
    assert!(!t.report(tc::ID, attr::MIN_TEMPERATURE, i(0)));
}

// The setpoint is kept across a restart.
// req: APP-8.2.5.1-001
#[test]
fn kept_across_a_restart() {
    let dev = || washer(stepped());
    let mut t = setup(dev());
    assert_eq!(t.set_temperature(8500), Status::SUCCESS);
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
    assert_eq!(t.rd(attr::TEMPERATURE_SETPOINT), i(8500));
}
