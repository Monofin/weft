//! Pump Configuration and Control (App 4.2) on an application endpoint,
//! end to end, and the Pump and Pump Controller device types (DEV 5.5,
//! 6.5).

mod support;

use std::time::Duration;

use support::NODE;
use support::wire::*;
use weft_im::engine::model::Endpoint;
use weft_im::ib::{EventReport, Priority};
use weft_im::model::cluster::InstanceConfig;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::identify::{self as idf, IdentifyType};
use weft_node::app::level as lvl;
use weft_node::app::measurement::{self as ms, Measure};
use weft_node::app::on_off::{self as oo};
use weft_node::app::pump::{
    self as pc, Config, Range, attr, control_mode as cm, event, feature as pf,
    operation_mode as om, status as ps,
};
use weft_node::app::scenes as sc;
use weft_node::app::{Device, Effect};
use weft_node::clusters::binding::{self, BindingServer, BindingTable};
use weft_node::device_types::Violation;
use weft_node::runtime::ExposeError;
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

fn setup(c: Config) -> T {
    setup_device(Device::new().with_pump(c))
}

fn setup_device(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, s) = w.commission(a, NODE);
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"pump", e, now).unwrap();
    w.node.take_effects();
    T { w, a, c: s, n }
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

fn i(n: i64) -> Value {
    Value::Signed(n)
}

impl T {
    fn read(&mut self, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, pc::ID, at)
    }

    fn rd(&mut self, at: u32) -> Value {
        self.read(at).expect("readable")
    }

    fn wr(&mut self, at: u32, v: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .write(a, c, AttributePath::new(n, pc::ID, at), v)
            .unwrap()[0]
    }

    fn report(&mut self, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"pump", pc::ID, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    fn written(&mut self) -> Vec<(u32, Value)> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::Written {
                    cluster: pc::ID,
                    attribute,
                    value,
                } => Some((attribute, value)),
                _ => None,
            })
            .collect()
    }

    /// EffectiveOperationMode and EffectiveControlMode.
    fn effective(&mut self) -> (Value, Value) {
        (
            self.rd(attr::EFFECTIVE_OPERATION_MODE),
            self.rd(attr::EFFECTIVE_CONTROL_MODE),
        )
    }
}

fn eff(op: u8, control: u8) -> (Value, Value) {
    (u(op.into()), u(control.into()))
}

/// Every feature, every optional attribute, the ranges known.
fn full() -> Config {
    Config {
        max_pressure: Some(1000),
        max_speed: Some(3000),
        max_flow: Some(120),
        const_pressure: Some(Range::new(-50, 900)),
        comp_pressure: Some(Range::new(100, 800)),
        const_speed: Some(Range::new(500, 2800)),
        const_flow: Some(Range::new(5, 110)),
        const_temp: Some(Range::new(-1000, 9000)),
        pump_status: true,
        speed: true,
        lifetime_running_hours: true,
        power: true,
        lifetime_energy_consumed: true,
        events: vec![event::DRY_RUNNING, event::LEAKAGE],
        ..Config::new(pf::ALL)
    }
}

fn ids(v: Value) -> Vec<u64> {
    let Value::Array(list) = v else { panic!() };
    list.iter()
        .filter_map(|e| match e.value {
            Value::Unsigned(n) if n < 0xF000 => Some(n),
            _ => None,
        })
        .collect()
}

// The cluster with every feature: its revision, features, attributes and
// limits; a plain pump has only the mandatory ones and its own range.
// The configuration is refused when no way of regulating is chosen, a
// regulating feature lacks its range or (without Automatic) a range lacks
// its feature, MaxConstTemp is below MinConstTemp, or a mode or event is
// one the pump cannot have.
// req: APP-4.2.1-001, APP-4.2.4-001, APP-4.2.7.13-001
#[test]
fn every_feature() {
    let mut t = setup(full());
    assert_eq!(t.rd(CLUSTER_REVISION), u(5));
    assert_eq!(t.rd(FEATURE_MAP), u(0x7F));
    let mut want: Vec<u64> = (0..=0x0C).collect();
    want.extend(0x10..=0x17);
    want.extend([0x20, 0x21]);
    assert_eq!(ids(t.rd(ATTRIBUTE_LIST)), want);
    for (a, v) in [
        (attr::MAX_PRESSURE, i(1000)),
        (attr::MAX_SPEED, u(3000)),
        (attr::MAX_FLOW, u(120)),
        (attr::MIN_CONST_PRESSURE, i(-50)),
        (attr::MAX_CONST_PRESSURE, i(900)),
        (attr::MIN_COMP_PRESSURE, i(100)),
        (attr::MAX_COMP_PRESSURE, i(800)),
        (attr::MIN_CONST_SPEED, u(500)),
        (attr::MAX_CONST_SPEED, u(2800)),
        (attr::MIN_CONST_FLOW, u(5)),
        (attr::MAX_CONST_FLOW, u(110)),
        (attr::MIN_CONST_TEMP, i(-1000)),
        (attr::MAX_CONST_TEMP, i(9000)),
        (attr::PUMP_STATUS, u(0)),
        (attr::OPERATION_MODE, u(om::NORMAL.into())),
        (attr::CONTROL_MODE, u(cm::CONSTANT_SPEED.into())),
        (attr::LIFETIME_RUNNING_HOURS, u(0)),
        (attr::LIFETIME_ENERGY_CONSUMED, u(0)),
        (attr::CAPACITY, Value::Null),
        (attr::SPEED, Value::Null),
        (attr::POWER, Value::Null),
    ] {
        assert_eq!(t.rd(a), v, "{a:#x}");
    }
    assert_eq!(t.effective(), eff(om::NORMAL, cm::CONSTANT_SPEED));
    // AlarmMask is deprecated and absent.
    assert!(t.read(0x0022).is_err());
    // A constant-flow pump: the mandatory attributes and its range.
    let mut t = setup(Config::new(pf::FLW));
    assert_eq!(t.rd(FEATURE_MAP), u(pf::FLW.into()));
    assert_eq!(
        ids(t.rd(ATTRIBUTE_LIST)),
        vec![0, 1, 2, 9, 10, 0x11, 0x12, 0x13, 0x20, 0x21]
    );
    assert_eq!(t.rd(attr::CONTROL_MODE), u(cm::CONSTANT_FLOW.into()));
    assert!(t.read(attr::MIN_CONST_SPEED).is_err());
    assert!(t.read(attr::PUMP_STATUS).is_err());
    // Automatic lets a range be served without its feature.
    let mut t = setup(Config {
        const_speed: Some(Range::new(1, 2)),
        ..Config::new(pf::FLW | pf::AUTO)
    });
    assert_eq!(t.rd(attr::MAX_CONST_SPEED), u(2));
    let w = World::new(CommissioningFlow::Standard);
    for bad in [
        Config::new(pf::AUTO | pf::LOCAL),
        Config::new(1 << 7 | pf::SPD),
        Config {
            const_flow: None,
            ..Config::new(pf::FLW)
        },
        Config {
            const_speed: Some(Range::default()),
            ..Config::new(pf::FLW)
        },
        Config {
            const_temp: Some(Range::new(500, 499)),
            ..Config::new(pf::TEMP)
        },
        Config {
            const_temp: Some(Range::new(-27316, 0)),
            ..Config::new(pf::TEMP)
        },
        Config {
            operation_mode: om::MAXIMUM,
            ..Config::new(pf::FLW)
        },
        Config {
            control_mode: Some(cm::AUTOMATIC),
            ..Config::new(pf::FLW)
        },
        Config {
            own_control_mode: cm::CONSTANT_SPEED,
            ..Config::new(pf::FLW)
        },
        Config {
            events: vec![0x11],
            ..Config::new(pf::FLW)
        },
    ] {
        assert!(
            w.node.device(Device::new().with_pump(bad.clone())).is_err(),
            "{bad:?}"
        );
    }
    // MaxConstTemp equal to MinConstTemp is fine.
    let t = Config {
        const_temp: Some(Range::new(500, 500)),
        ..Config::new(pf::TEMP)
    };
    assert!(w.node.device(Device::new().with_pump(t)).is_ok());
}

// A limit the pump does not know reads null.
// req: APP-4.2.7.1-001, APP-4.2.7.2-001, APP-4.2.7.3-001, APP-4.2.7.4-001, APP-4.2.7.5-001, APP-4.2.7.6-001, APP-4.2.7.7-001, APP-4.2.7.8-001, APP-4.2.7.9-001, APP-4.2.7.10-001, APP-4.2.7.11-001, APP-4.2.7.12-001, APP-4.2.7.13-002
#[test]
fn unknown_limits_are_null() {
    let mut t = setup(Config::new(pf::ALL));
    for a in (attr::MAX_PRESSURE..=attr::MAX_CONST_TEMP).collect::<Vec<_>>() {
        assert_eq!(t.rd(a), Value::Null, "{a:#x}");
    }
    let mut t = setup(Config {
        const_temp: Some(Range {
            min: Some(-200),
            max: None,
        }),
        ..Config::new(pf::TEMP)
    });
    assert_eq!(t.rd(attr::MIN_CONST_TEMP), i(-200));
    assert_eq!(t.rd(attr::MAX_CONST_TEMP), Value::Null);
    // A limit outside its valid range (the null value of its type, or a
    // temperature below absolute zero) is refused; the ends are fine.
    let w = World::new(CommissioningFlow::Standard);
    let ok = |c: Config| w.node.device(Device::new().with_pump(c)).is_ok();
    let all = || Config::new(pf::ALL);
    assert!(ok(Config {
        max_pressure: Some(-32767),
        max_speed: Some(65534),
        max_flow: Some(65534),
        const_pressure: Some(Range::new(-32767, 32767)),
        comp_pressure: Some(Range::new(-32767, 32767)),
        const_speed: Some(Range::new(0, 65534)),
        const_flow: Some(Range::new(0, 65534)),
        const_temp: Some(Range::new(-27315, 32767)),
        ..all()
    }));
    for bad in [
        Config {
            max_pressure: Some(i16::MIN),
            ..all()
        },
        Config {
            max_speed: Some(u16::MAX),
            ..all()
        },
        Config {
            max_flow: Some(u16::MAX),
            ..all()
        },
        Config {
            const_pressure: Some(Range::new(i16::MIN, 0)),
            ..all()
        },
        Config {
            comp_pressure: Some(Range::new(0, i16::MIN)),
            ..all()
        },
        Config {
            const_speed: Some(Range::new(0, u16::MAX)),
            ..all()
        },
        Config {
            const_flow: Some(Range::new(u16::MAX, 0)),
            ..all()
        },
        Config {
            const_temp: Some(Range::new(0, -27316)),
            ..all()
        },
    ] {
        assert!(!ok(bad.clone()), "{bad:?}");
    }
}

// OperationMode: Normal always, Minimum and Maximum with constant speed,
// Local with local operation; anything else is refused and changes
// nothing. A change goes to the pump and shows as the effective mode.
// req: APP-4.2.7.22-001, CORE-7.19.2.19-006
#[test]
fn operation_modes() {
    let mut t = setup(Config::new(pf::PRSCONST));
    for m in [om::MINIMUM, om::MAXIMUM, om::LOCAL, 4] {
        assert_eq!(
            t.wr(attr::OPERATION_MODE, u(m.into())),
            Status::CONSTRAINT_ERROR,
            "{m}"
        );
    }
    assert_eq!(t.rd(attr::OPERATION_MODE), u(0));
    assert!(t.written().is_empty());
    let mut t = setup(Config::new(pf::SPD | pf::LOCAL));
    for m in [om::MINIMUM, om::MAXIMUM, om::LOCAL, om::NORMAL] {
        assert_eq!(t.wr(attr::OPERATION_MODE, u(m.into())), Status::SUCCESS);
        assert_eq!(t.rd(attr::OPERATION_MODE), u(m.into()));
        assert_eq!(t.effective(), eff(m, cm::CONSTANT_SPEED));
        assert_eq!(t.written(), vec![(attr::OPERATION_MODE, u(m.into()))]);
    }
    assert_eq!(t.wr(attr::OPERATION_MODE, u(4)), Status::CONSTRAINT_ERROR);
    // A mode changed at the pump itself.
    assert!(t.report(attr::OPERATION_MODE, u(om::MAXIMUM.into())));
    assert_eq!(t.rd(attr::OPERATION_MODE), u(om::MAXIMUM.into()));
    assert!(t.written().is_empty());
    assert!(!t.report(attr::OPERATION_MODE, u(9)));
}

// ControlMode: only the modes of the pump's features; anything else is
// refused and changes nothing. A change goes to the pump and shows as
// the effective mode.
// req: APP-4.2.7.23-001, CORE-7.19.2.19-006
#[test]
fn control_modes() {
    let mut t = setup(Config::new(pf::PRSCONST | pf::FLW));
    assert_eq!(t.rd(attr::CONTROL_MODE), u(cm::CONSTANT_PRESSURE.into()));
    for m in [0, 2, 4, 5, 6, 7, 8] {
        assert_eq!(
            t.wr(attr::CONTROL_MODE, u(m)),
            Status::CONSTRAINT_ERROR,
            "{m}"
        );
    }
    assert_eq!(t.rd(attr::CONTROL_MODE), u(cm::CONSTANT_PRESSURE.into()));
    assert_eq!(
        t.wr(attr::CONTROL_MODE, u(cm::CONSTANT_FLOW.into())),
        Status::SUCCESS
    );
    assert_eq!(t.rd(attr::CONTROL_MODE), u(cm::CONSTANT_FLOW.into()));
    assert_eq!(t.effective(), eff(om::NORMAL, cm::CONSTANT_FLOW));
    assert_eq!(
        t.written(),
        vec![(attr::CONTROL_MODE, u(cm::CONSTANT_FLOW.into()))]
    );
    let mut t = setup(Config::new(pf::ALL));
    for m in [0, 1, 2, 3, 5, 7] {
        assert_eq!(t.wr(attr::CONTROL_MODE, u(m)), Status::SUCCESS, "{m}");
    }
}

// LocalOverride: the effective mode is Local, a client cannot change
// OperationMode (FAILURE) while it lasts, and the pump goes back to the
// mode set when it ends. A pump set by hand to its local settings runs in
// Local too.
// req: APP-4.2.6.1.3-001, APP-4.2.6.1.3-002
#[test]
fn local_override() {
    let mut t = setup(Config {
        pump_status: true,
        ..Config::new(pf::SPD | pf::LOCAL)
    });
    assert_eq!(
        t.wr(attr::OPERATION_MODE, u(om::MAXIMUM.into())),
        Status::SUCCESS
    );
    assert!(t.report(attr::PUMP_STATUS, u(ps::LOCAL_OVERRIDE.into())));
    assert_eq!(t.rd(attr::PUMP_STATUS), u(ps::LOCAL_OVERRIDE.into()));
    assert_eq!(t.effective(), eff(om::LOCAL, cm::CONSTANT_SPEED));
    for m in [om::MINIMUM, om::NORMAL, om::MAXIMUM] {
        assert_eq!(
            t.wr(attr::OPERATION_MODE, u(m.into())),
            Status::FAILURE,
            "{m}"
        );
    }
    assert_eq!(t.rd(attr::OPERATION_MODE), u(om::MAXIMUM.into()));
    t.written();
    // Cleared at the pump: back to Maximum, and writable again.
    assert!(t.report(attr::PUMP_STATUS, u(ps::RUNNING.into())));
    assert_eq!(t.effective(), eff(om::MAXIMUM, cm::CONSTANT_SPEED));
    assert_eq!(
        t.wr(attr::OPERATION_MODE, u(om::MINIMUM.into())),
        Status::SUCCESS
    );
    // Set by hand to its local settings, then back.
    assert!(t.report(attr::EFFECTIVE_OPERATION_MODE, u(om::LOCAL.into())));
    assert_eq!(t.effective(), eff(om::LOCAL, cm::CONSTANT_SPEED));
    assert!(!t.report(attr::EFFECTIVE_OPERATION_MODE, u(om::MAXIMUM.into())));
    assert!(t.report(attr::EFFECTIVE_OPERATION_MODE, u(om::MINIMUM.into())));
    assert_eq!(t.effective(), eff(om::MINIMUM, cm::CONSTANT_SPEED));
}

// PumpStatus shows the bits the pump reports, each set while its function
// is active and clear when not; a remote sensor sets the effective control
// mode to its kind whatever ControlMode is.
// req: APP-4.2.7.14-001, APP-4.2.7.14-002
#[test]
fn pump_status_and_remote_sensors() {
    let mut t = setup(Config {
        pump_status: true,
        ..Config::new(pf::SPD | pf::PRSCONST | pf::FLW | pf::TEMP)
    });
    for b in [
        ps::DEVICE_FAULT,
        ps::SUPPLY_FAULT,
        ps::SPEED_LOW,
        ps::SPEED_HIGH,
        ps::RUNNING,
    ] {
        assert!(t.report(attr::PUMP_STATUS, u(b.into())));
        assert_eq!(t.rd(attr::PUMP_STATUS), u(b.into()));
    }
    assert!(t.report(attr::PUMP_STATUS, u(0)));
    assert_eq!(t.rd(attr::PUMP_STATUS), u(0));
    for (b, m) in [
        (ps::REMOTE_PRESSURE, cm::CONSTANT_PRESSURE),
        (ps::REMOTE_FLOW, cm::CONSTANT_FLOW),
        (ps::REMOTE_TEMPERATURE, cm::CONSTANT_TEMPERATURE),
    ] {
        assert!(t.report(attr::PUMP_STATUS, u((b | ps::RUNNING).into())));
        assert_eq!(t.effective(), eff(om::NORMAL, m));
        assert_eq!(t.rd(attr::CONTROL_MODE), u(cm::CONSTANT_SPEED.into()));
    }
    assert!(t.report(attr::PUMP_STATUS, u(ps::RUNNING.into())));
    assert_eq!(t.effective(), eff(om::NORMAL, cm::CONSTANT_SPEED));
    // Bits the bitmap does not define.
    assert!(!t.report(attr::PUMP_STATUS, u(1 << 9)));
    // A remote sensor of a kind the pump cannot regulate by.
    let mut t = setup(Config {
        pump_status: true,
        ..Config::new(pf::SPD)
    });
    assert!(!t.report(attr::PUMP_STATUS, u(ps::REMOTE_FLOW.into())));
    assert_eq!(t.rd(attr::PUMP_STATUS), u(0));
    // Without the attribute there is nothing to report.
    let mut t = setup(Config::new(pf::SPD));
    assert!(!t.report(attr::PUMP_STATUS, u(0)));
}

// ControlMode Automatic: the effective mode is what the pump does, as it
// reports it. Without ControlMode, the effective mode is the pump's own.
// req: APP-4.2.7.16-001, APP-4.2.7.16-002
#[test]
fn effective_control_mode() {
    let mut t = setup(Config::new(pf::SPD | pf::PRSCONST | pf::AUTO));
    assert_eq!(
        t.wr(attr::CONTROL_MODE, u(cm::AUTOMATIC.into())),
        Status::SUCCESS
    );
    assert_eq!(t.effective(), eff(om::NORMAL, cm::AUTOMATIC));
    assert!(t.report(
        attr::EFFECTIVE_CONTROL_MODE,
        u(cm::CONSTANT_PRESSURE.into())
    ));
    assert_eq!(t.effective(), eff(om::NORMAL, cm::CONSTANT_PRESSURE));
    assert_eq!(t.rd(attr::CONTROL_MODE), u(cm::AUTOMATIC.into()));
    // A mode the pump lacks.
    assert!(!t.report(attr::EFFECTIVE_CONTROL_MODE, u(cm::CONSTANT_FLOW.into())));
    // A fixed ControlMode is the effective one.
    assert_eq!(
        t.wr(attr::CONTROL_MODE, u(cm::CONSTANT_SPEED.into())),
        Status::SUCCESS
    );
    assert_eq!(t.effective(), eff(om::NORMAL, cm::CONSTANT_SPEED));
    // No ControlMode: the pump's own behaviour.
    let mut t = setup(Config {
        control_mode: None,
        own_control_mode: cm::CONSTANT_FLOW,
        ..Config::new(pf::FLW | pf::TEMP)
    });
    assert!(t.read(attr::CONTROL_MODE).is_err());
    assert_eq!(t.effective(), eff(om::NORMAL, cm::CONSTANT_FLOW));
    assert!(t.report(
        attr::EFFECTIVE_CONTROL_MODE,
        u(cm::CONSTANT_TEMPERATURE.into())
    ));
    assert_eq!(t.effective(), eff(om::NORMAL, cm::CONSTANT_TEMPERATURE));
}

// Capacity, Speed and Power as the pump reports them, null when it cannot
// tell; the lifetime counters reported, written after maintenance within
// their range, and null when unknown.
// req: APP-4.2.7.21-001
#[test]
fn readings_and_counters() {
    let mut t = setup(full());
    assert!(t.report(attr::CAPACITY, i(12000)));
    assert_eq!(t.rd(attr::CAPACITY), i(12000));
    assert!(t.report(attr::CAPACITY, Value::Null));
    assert_eq!(t.rd(attr::CAPACITY), Value::Null);
    assert!(!t.report(attr::CAPACITY, i(40000)));
    assert!(t.report(attr::SPEED, u(1450)));
    assert_eq!(t.rd(attr::SPEED), u(1450));
    assert!(!t.report(attr::SPEED, u(0xFFFF)));
    assert!(t.report(attr::POWER, u(16_777_214)));
    assert_eq!(t.rd(attr::POWER), u(16_777_214));
    assert!(!t.report(attr::POWER, u(16_777_215)));
    // Counters: reported, written, null when unknown.
    assert!(t.report(attr::LIFETIME_RUNNING_HOURS, u(812)));
    assert_eq!(t.rd(attr::LIFETIME_RUNNING_HOURS), u(812));
    assert_eq!(t.wr(attr::LIFETIME_RUNNING_HOURS, u(0)), Status::SUCCESS);
    assert_eq!(t.rd(attr::LIFETIME_RUNNING_HOURS), u(0));
    assert_eq!(
        t.wr(attr::LIFETIME_RUNNING_HOURS, u(16_777_215)),
        Status::CONSTRAINT_ERROR
    );
    assert!(t.report(attr::LIFETIME_ENERGY_CONSUMED, Value::Null));
    assert_eq!(t.rd(attr::LIFETIME_ENERGY_CONSUMED), Value::Null);
    assert_eq!(
        t.wr(attr::LIFETIME_ENERGY_CONSUMED, u(4_294_967_294)),
        Status::SUCCESS
    );
    assert_eq!(t.rd(attr::LIFETIME_ENERGY_CONSUMED), u(4_294_967_294));
    assert_eq!(
        t.written(),
        vec![
            (attr::LIFETIME_RUNNING_HOURS, u(0)),
            (attr::LIFETIME_ENERGY_CONSUMED, u(4_294_967_294)),
        ]
    );
    // The limits and readings are not a client's to write.
    for a in [
        attr::MAX_SPEED,
        attr::CAPACITY,
        attr::PUMP_STATUS,
        attr::POWER,
    ] {
        assert_eq!(t.wr(a, u(1)), Status::UNSUPPORTED_WRITE, "{a:#x}");
    }
    // Nor are the fixed limits the pump's to report.
    assert!(!t.report(attr::MAX_SPEED, u(1)));
}

// The pump's alarms are its events, each with its priority and no
// payload; a subscriber that marks them urgent hears of one at once.
// req: CORE-10.6.9.3-002
#[test]
fn alarm_events() {
    let mut t = setup(full());
    assert_eq!(
        event::priority(event::DRY_RUNNING),
        Some(Priority::Critical)
    );
    assert_eq!(event::priority(event::LEAKAGE), Some(Priority::Info));
    assert_eq!(event::priority(0x11), None);
    let (a, c, n) = (t.a, t.c, t.n);
    let path = EventPath {
        node: None,
        endpoint: Some(n),
        cluster: Some(pc::ID),
        event: Some(event::DRY_RUNNING),
        is_urgent: Some(true),
    };
    t.w.subscribe_event_paths(a, c, vec![path], 3600)
        .expect("subscribed");
    t.w.take_event_reports(a);
    let now = t.w.now;
    t.w.node
        .emit_event(
            b"pump",
            pc::ID,
            event::DRY_RUNNING,
            Priority::Critical,
            Value::Structure(vec![]),
            now,
        )
        .unwrap();
    t.w.advance(Duration::ZERO);
    let got: Vec<_> =
        t.w.take_event_reports(a)
            .into_iter()
            .filter_map(|r| match r {
                EventReport::Data(d) => Some((d.path.event, d.priority, d.data)),
                _ => None,
            })
            .collect();
    assert_eq!(
        got,
        vec![(
            Some(event::DRY_RUNNING),
            Priority::Critical,
            Value::Structure(vec![])
        )]
    );
}

// OperationMode, ControlMode, the pump's own control mode and the
// lifetime counters are kept across a restart.
// req: CORE-7.12.1-002
#[test]
fn settings_survive_a_restart() {
    let config = || Config {
        lifetime_running_hours: true,
        ..Config::new(pf::SPD | pf::AUTO)
    };
    let mut t = setup(config());
    assert_eq!(
        t.wr(attr::OPERATION_MODE, u(om::MAXIMUM.into())),
        Status::SUCCESS
    );
    assert_eq!(
        t.wr(attr::CONTROL_MODE, u(cm::AUTOMATIC.into())),
        Status::SUCCESS
    );
    assert!(t.report(attr::EFFECTIVE_CONTROL_MODE, u(cm::CONSTANT_SPEED.into())));
    assert_eq!(t.wr(attr::LIFETIME_RUNNING_HOURS, u(77)), Status::SUCCESS);
    let T { w, .. } = t;
    let mut w = w.restart();
    let (_, clusters) = w.node.device(Device::new().with_pump(config())).unwrap();
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"pump", e, now).unwrap();
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = support::drbg();
    w.admins[a].join_fabric(&mut d);
    let s = w.case(a, NODE).expect("case");
    let mut t = T { w, a, c: s, n };
    assert_eq!(t.rd(attr::OPERATION_MODE), u(om::MAXIMUM.into()));
    assert_eq!(t.rd(attr::CONTROL_MODE), u(cm::AUTOMATIC.into()));
    assert_eq!(t.effective(), eff(om::MAXIMUM, cm::CONSTANT_SPEED));
    assert_eq!(t.rd(attr::LIFETIME_RUNNING_HOURS), u(77));
}

// ----- device types --------------------------------------------------------

fn identified() -> Device {
    Device::new().with_identify(idf::Config {
        identify_type: IdentifyType::Actuator,
        trigger_effect: false,
    })
}

fn pump_level() -> lvl::Config {
    lvl::Config {
        features: lvl::feature::OO,
        min: 1,
        max: 254,
        level: None,
        transitions: false,
    }
}

/// Exposes `d` as `types` with `clients`: what the node says.
fn violations(d: Device, types: &[u32], clients: &[u32]) -> Vec<Violation> {
    let mut w = World::new(CommissioningFlow::Standard);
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
        device_types: types.iter().map(|&t| (t, 1)).collect(),
        ..Default::default()
    };
    e.clusters.extend(clusters);
    e.client_clusters.extend(clients.iter().copied());
    let now = w.now;
    match w.node.expose(b"thing", e, now) {
        Ok(_) => Vec::new(),
        Err(ExposeError::DeviceType(v)) => v,
        Err(e) => panic!("{e:?}"),
    }
}

fn missing(device_type: u32, cluster: u32, server: bool) -> Violation {
    Violation::Cluster {
        device_type,
        cluster,
        server,
    }
}

// The pump: Identify, On/Off and Pump Configuration and Control; Groups,
// Level Control, Scenes Management, the measurement servers and clients
// and an Occupancy Sensing client may be there too.
// req: DEV-5.5.5-001, DEV-5.5.5-T001, DEV-5.5.5-T002, DEV-5.5.5-T003, DEV-5.5.5-T004, DEV-5.5.5-T005, DEV-5.5.5-T006, DEV-5.5.5-T007, DEV-5.5.5-T008, DEV-5.5.5-T009, DEV-5.5.5-T010, DEV-5.5.5-T011, DEV-5.5.5-T012, DEV-5.5.5-T013
#[test]
fn pump_device_type() {
    let on_off = || oo::Config {
        features: oo::feature::LT,
        on: false,
    };
    let minimal = identified()
        .with_on_off(on_off())
        .with_pump(Config::new(pf::SPD));
    assert_eq!(violations(minimal, &[0x0303], &[]), vec![]);
    assert_eq!(
        violations(Device::new(), &[0x0303], &[]),
        vec![
            missing(0x0303, 0x0003, true),
            missing(0x0303, 0x0006, true),
            missing(0x0303, 0x0200, true),
        ]
    );
    let everything = identified()
        .with_groups(false)
        .with_on_off(on_off())
        .with_level(pump_level())
        .with_scenes(sc::Config::default())
        .with_pump(full())
        .with_measurement(ms::Config::new(Measure::Temperature, None, None))
        .with_measurement(ms::Config::new(Measure::Pressure, None, None))
        .with_measurement(ms::Config::new(Measure::Flow, None, None));
    assert_eq!(
        violations(everything, &[0x0303], &[0x0402, 0x0403, 0x0404, 0x0406]),
        vec![]
    );
}

// The pump controller is a client: Identify server, On/Off and Pump
// Configuration and Control clients; the other clients optional.
// req: DEV-6.5.5-001, DEV-6.5.5-T001, DEV-6.5.5-T002, DEV-6.5.5-T003, DEV-6.5.5-T004, DEV-6.5.5-T005, DEV-6.5.5-T006, DEV-6.5.5-T007, DEV-6.5.5-T008, DEV-6.5.5-T009, DEV-6.5.5-T010
#[test]
fn pump_controller_device_type() {
    assert_eq!(
        violations(identified(), &[0x0304], &[0x0006, 0x0200]),
        vec![]
    );
    assert_eq!(
        violations(
            identified(),
            &[0x0304],
            &[
                0x0003, 0x0004, 0x0006, 0x0008, 0x0062, 0x0200, 0x0402, 0x0403, 0x0404
            ]
        ),
        vec![]
    );
    assert_eq!(
        violations(identified(), &[0x0304], &[0x0006]),
        vec![missing(0x0304, 0x0200, false)]
    );
    assert_eq!(
        violations(Device::new(), &[0x0304], &[0x0006, 0x0200]),
        vec![missing(0x0304, 0x0003, true)]
    );
}

// Level Control sets the pump's setpoint, at once whatever transition
// time a command gives; Off and On keep the setpoint, and an On with none
// stored runs at the maximum.
// req: DEV-5.5.6.2-001
#[test]
fn level_sets_the_setpoint() {
    let d = identified()
        .with_on_off(oo::Config {
            features: 0,
            on: false,
        })
        .with_level(pump_level())
        .with_pump(Config::new(pf::SPD));
    let mut t = setup_device(d);
    let (a, c, n) = (t.a, t.c, t.n);
    let invoke = |t: &mut T, cl: u32, cmd: u32, f: Vec<Element>| {
        let r =
            t.w.invoke_at(a, c, n, cl, cmd, Value::Structure(f), None)
                .expect("response");
        assert_eq!(support::status(&r).status, Status::SUCCESS);
    };
    let level = |t: &mut T| {
        t.w.read_at(a, c, n, lvl::ID, lvl::attr::CURRENT_LEVEL)
            .unwrap()
    };
    // On with no setpoint stored: the maximum.
    invoke(&mut t, oo::ID, oo::cmd::ON, vec![]);
    assert_eq!(level(&mut t), u(254));
    t.w.node.take_effects();
    let f = |l: u64, tt: u64| {
        vec![
            Element::new(Tag::Context(0), u(l)),
            Element::new(Tag::Context(1), u(tt)),
            Element::new(Tag::Context(2), u(0)),
            Element::new(Tag::Context(3), u(0)),
        ]
    };
    invoke(&mut t, lvl::ID, lvl::cmd::MOVE_TO_LEVEL, f(100, 50));
    assert_eq!(level(&mut t), u(100));
    let effects: Vec<_> =
        t.w.node
            .take_effects()
            .into_iter()
            .map(|(_, e)| e)
            .collect();
    assert!(
        effects.contains(&Effect::Level {
            level: 100,
            transition_ms: 0
        }),
        "{effects:?}"
    );
    // A step with a transition time is at once too.
    let step = vec![
        Element::new(Tag::Context(0), u(0)),
        Element::new(Tag::Context(1), u(20)),
        Element::new(Tag::Context(2), u(30)),
        Element::new(Tag::Context(3), u(0)),
        Element::new(Tag::Context(4), u(0)),
    ];
    invoke(&mut t, lvl::ID, lvl::cmd::STEP, step);
    assert_eq!(level(&mut t), u(120));
    // Off and On again: back to the setpoint.
    invoke(&mut t, oo::ID, oo::cmd::OFF, vec![]);
    invoke(&mut t, oo::ID, oo::cmd::ON, vec![]);
    t.w.advance(Duration::from_millis(10));
    assert_eq!(level(&mut t), u(120));
}

// Even with transition times configured on its Level Control, a pump's
// setpoint changes at once: On and Off, a MoveToLevel that falls back on
// OnOffTransitionTime, and a recalled scene's level.
// req: DEV-5.5.6.2-001
#[test]
fn level_transitions_ignored_on_a_pump() {
    let d = identified()
        .with_on_off(oo::Config {
            features: 0,
            on: false,
        })
        .with_level(lvl::Config {
            transitions: true,
            ..pump_level()
        })
        .with_groups(false)
        .with_scenes(sc::Config::default())
        .with_pump(Config::new(pf::SPD));
    let mut t = setup_device(d);
    let (a, c, n) = (t.a, t.c, t.n);
    let path = AttributePath::new(n, lvl::ID, lvl::attr::ON_OFF_TRANSITION_TIME);
    assert_eq!(t.w.write(a, c, path, u(50)).unwrap()[0], Status::SUCCESS);
    let invoke = |t: &mut T, cl: u32, cmd: u32, f: Vec<Element>, resp: Option<u32>| {
        t.w.invoke_at(a, c, n, cl, cmd, Value::Structure(f), resp)
            .expect("response");
    };
    let effects = |t: &mut T| -> Vec<Effect> {
        t.w.node
            .take_effects()
            .into_iter()
            .map(|(_, e)| e)
            .collect()
    };
    effects(&mut t);
    invoke(&mut t, oo::ID, oo::cmd::ON, vec![], None);
    let e = effects(&mut t);
    assert!(
        e.contains(&Effect::OnOff {
            on: true,
            transition_ms: 0
        }),
        "{e:?}"
    );
    let to = vec![
        Element::new(Tag::Context(0), u(100)),
        Element::new(Tag::Context(1), Value::Null),
        Element::new(Tag::Context(2), u(0)),
        Element::new(Tag::Context(3), u(0)),
    ];
    invoke(&mut t, lvl::ID, lvl::cmd::MOVE_TO_LEVEL, to, None);
    let e = effects(&mut t);
    assert!(
        e.contains(&Effect::Level {
            level: 100,
            transition_ms: 0
        }),
        "{e:?}"
    );
    assert_eq!(
        t.w.read_at(a, c, n, lvl::ID, lvl::attr::CURRENT_LEVEL)
            .unwrap(),
        u(100)
    );
    // A scene with a five-second transition, recalled.
    let pair = Value::Structure(vec![
        Element::new(Tag::Context(0), u(0)),
        Element::new(Tag::Context(1), u(60)),
    ]);
    let set = Value::Structure(vec![
        Element::new(Tag::Context(0), u(lvl::ID.into())),
        Element::new(
            Tag::Context(1),
            Value::Array(vec![Element::anonymous(pair)]),
        ),
    ]);
    let add = vec![
        Element::new(Tag::Context(0), u(0)),
        Element::new(Tag::Context(1), u(1)),
        Element::new(Tag::Context(2), u(5000)),
        Element::new(Tag::Context(3), Value::Utf8("s".into())),
        Element::new(Tag::Context(4), Value::Array(vec![Element::anonymous(set)])),
    ];
    invoke(
        &mut t,
        sc::ID,
        sc::cmd::ADD_SCENE,
        add,
        Some(sc::cmd::ADD_SCENE),
    );
    effects(&mut t);
    let recall = vec![
        Element::new(Tag::Context(0), u(0)),
        Element::new(Tag::Context(1), u(1)),
    ];
    invoke(&mut t, sc::ID, sc::cmd::RECALL_SCENE, recall, None);
    let e = effects(&mut t);
    assert!(
        e.contains(&Effect::Level {
            level: 60,
            transition_ms: 0
        }),
        "{e:?}"
    );
    invoke(&mut t, oo::ID, oo::cmd::OFF, vec![], None);
    let e = effects(&mut t);
    assert!(
        e.contains(&Effect::OnOff {
            on: false,
            transition_ms: 0
        }),
        "{e:?}"
    );
}

// Readings the pump reports (status, capacity, speed, power) are not
// kept across a restart, so they do not make the node write its store;
// a changed setting does.
// req: APP-4.2.7.14-001
#[test]
fn readings_are_not_stored() {
    let mut t = setup(full());
    t.w.advance(Duration::from_millis(10));
    let stored = |t: &T| t.w.store.0.lock().unwrap().is_some();
    t.w.store.0.lock().unwrap().take();
    assert!(t.report(attr::PUMP_STATUS, u(ps::RUNNING.into())));
    assert_eq!(t.rd(attr::PUMP_STATUS), u(ps::RUNNING.into()));
    assert!(t.report(attr::CAPACITY, i(5000)));
    assert!(t.report(attr::SPEED, u(1200)));
    assert!(t.report(attr::POWER, u(80)));
    t.w.advance(Duration::from_millis(10));
    assert!(!stored(&t));
    assert!(t.report(attr::LIFETIME_RUNNING_HOURS, u(3)));
    t.w.advance(Duration::from_millis(10));
    assert!(stored(&t));
}
