//! The Temperature Alarm cluster (App 2.17, provisional), end to end:
//! thresholds, alarms from the measured temperature and from the thing,
//! SetTemperatureAlarmThresholds, and a following device.

#![cfg(feature = "provisional")]

mod support;

use support::NODE;
use support::wire::*;
use weft_im::engine::model::Endpoint;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::alarm;
use weft_node::app::measurement::{self as ms, Measure};
use weft_node::app::temperature_alarm::{Config, ID, Thresholds, alarm_bit, attr, cmd, feature};
use weft_node::app::temperature_control as tc;
use weft_node::app::{Device, Effect};
use weft_node::device_types as dt;
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;
const ACCEPTED: u32 = 0xFFF9;
const TEMPERATURE: u32 = 0x0402;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn all() -> Thresholds {
    Thresholds {
        critical_over: Some(1000),
        major_over: Some(800),
        minor_over: Some(600),
        minor_under: Some(200),
        major_under: Some(0),
        critical_under: Some(-2000),
    }
}

fn device(c: Config) -> Device {
    Device::new()
        .with_measurement(ms::Config::new(Measure::Temperature, None, None))
        .with_temperature_alarm(c)
}

fn setup(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"thing", e, now).unwrap();
    w.node.take_effects();
    T { w, a, c, n }
}

fn i(n: i64) -> Value {
    Value::Signed(n)
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

fn fields(f: &[(u8, i64)]) -> Value {
    Value::Structure(
        f.iter()
            .map(|(t, v)| Element::new(Tag::Context(*t), i(*v)))
            .collect(),
    )
}

fn ids(v: &Value) -> Vec<u64> {
    match v {
        Value::Array(a) => a
            .iter()
            .map(|e| match e.value {
                Value::Unsigned(n) => n,
                _ => panic!(),
            })
            .collect(),
        _ => panic!("{v:?}"),
    }
}

impl T {
    fn rd(&mut self, cl: u32, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, cl, at)
    }

    fn state(&mut self) -> u64 {
        match self.rd(ID, alarm::attr::STATE).unwrap() {
            Value::Unsigned(n) => n,
            v => panic!("{v:?}"),
        }
    }

    fn set(&mut self, f: &[(u8, i64)]) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self
            .w
            .invoke_at(
                a,
                c,
                n,
                ID,
                cmd::SET_TEMPERATURE_ALARM_THRESHOLDS,
                fields(f),
                None,
            )
            .expect("response");
        support::status(&r).status
    }

    fn report(&mut self, cl: u32, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"thing", cl, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    fn temperature(&mut self, t: i64) {
        assert!(self.report(TEMPERATURE, 0, i(t)));
    }

    fn notified(&self) -> usize {
        self.w
            .node
            .engine
            .events
            .records()
            .filter(|r| r.endpoint == self.n && r.cluster == ID)
            .count()
    }
}

// The cluster with every threshold: its revision, its features from the
// thresholds present, the six threshold attributes and the command.
// req: APP-2.17.1-001, APP-2.17.6.1-001, APP-2.17.6.2-001, APP-2.17.6.3-001, APP-2.17.6.4-001, APP-2.17.6.5-001, APP-2.17.6.6-001
#[test]
fn every_threshold() {
    let mut t = setup(device(Config::new(all())));
    assert_eq!(t.rd(ID, CLUSTER_REVISION), Ok(u(1)));
    let fm = feature::OVER | feature::UNDER | feature::MAJOR | feature::MINOR | feature::ADJUSTABLE;
    assert_eq!(t.rd(ID, FEATURE_MAP), Ok(u(fm.into())));
    let list = ids(&t.rd(ID, ATTRIBUTE_LIST).unwrap());
    for a in 0x80..=0x85 {
        assert!(list.contains(&a), "{a:#x}");
    }
    assert_eq!(
        ids(&t.rd(ID, ACCEPTED).unwrap()),
        vec![
            u64::from(alarm::cmd::MODIFY_ENABLED_ALARMS),
            u64::from(cmd::SET_TEMPERATURE_ALARM_THRESHOLDS)
        ]
    );
    assert_eq!(
        t.rd(ID, attr::CRITICAL_OVER_TEMPERATURE_THRESHOLD),
        Ok(i(1000))
    );
    assert_eq!(t.rd(ID, attr::MAJOR_OVER_TEMPERATURE_THRESHOLD), Ok(i(800)));
    assert_eq!(t.rd(ID, attr::MINOR_OVER_TEMPERATURE_THRESHOLD), Ok(i(600)));
    assert_eq!(
        t.rd(ID, attr::MINOR_UNDER_TEMPERATURE_THRESHOLD),
        Ok(i(200))
    );
    assert_eq!(t.rd(ID, attr::MAJOR_UNDER_TEMPERATURE_THRESHOLD), Ok(i(0)));
    assert_eq!(
        t.rd(ID, attr::CRITICAL_UNDER_TEMPERATURE_THRESHOLD),
        Ok(i(-2000))
    );
    assert_eq!(t.rd(ID, alarm::attr::SUPPORTED), Ok(u(0x3F)));
}

// Over alarms only, critical and not adjustable: no under or major
// thresholds, no command.
// req: APP-2.17.6.1-001
#[test]
fn over_only() {
    let th = Thresholds {
        critical_over: Some(500),
        ..Default::default()
    };
    let mut c = Config::new(th);
    c.adjustable = 0;
    let mut t = setup(device(c));
    assert_eq!(t.rd(ID, FEATURE_MAP), Ok(u(feature::OVER.into())));
    assert_eq!(
        t.rd(ID, attr::MAJOR_OVER_TEMPERATURE_THRESHOLD),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    assert_eq!(ids(&t.rd(ID, ACCEPTED).unwrap()), vec![1]);
    assert_eq!(t.set(&[(0, 600)]), Status::UNSUPPORTED_COMMAND);
    t.temperature(501);
    assert_eq!(t.state(), alarm_bit::CRITICAL_OVER.into());
}

// The measured temperature against each threshold: over a threshold its
// over alarm is active, under one its under alarm; Notify tells each
// change.
// req: APP-2.17.6.1-001, APP-2.17.6.2-001, APP-2.17.6.3-001, APP-2.17.6.4-001, APP-2.17.6.5-001, APP-2.17.6.6-001
#[test]
fn alarms_follow_the_temperature() {
    let mut t = setup(device(Config::new(all())));
    t.temperature(400);
    assert_eq!(t.state(), 0);
    let before = t.notified();
    t.temperature(700);
    assert_eq!(t.state(), alarm_bit::MINOR_OVER.into());
    t.temperature(900);
    assert_eq!(
        t.state(),
        (alarm_bit::MINOR_OVER | alarm_bit::MAJOR_OVER).into()
    );
    t.temperature(1001);
    assert_eq!(
        t.state(),
        (alarm_bit::MINOR_OVER | alarm_bit::MAJOR_OVER | alarm_bit::CRITICAL_OVER).into()
    );
    // At a threshold is not over it.
    t.temperature(1000);
    assert_eq!(
        t.state(),
        (alarm_bit::MINOR_OVER | alarm_bit::MAJOR_OVER).into()
    );
    t.temperature(100);
    assert_eq!(t.state(), alarm_bit::MINOR_UNDER.into());
    t.temperature(-1);
    assert_eq!(
        t.state(),
        (alarm_bit::MINOR_UNDER | alarm_bit::MAJOR_UNDER).into()
    );
    t.temperature(-2500);
    assert_eq!(
        t.state(),
        (alarm_bit::MINOR_UNDER | alarm_bit::MAJOR_UNDER | alarm_bit::CRITICAL_UNDER).into()
    );
    assert_eq!(t.notified() - before, 7);
    // The thing's own conditions join those of the measurement.
    assert!(t.report(ID, alarm::attr::STATE, u(alarm_bit::CRITICAL_OVER.into())));
    assert_eq!(
        t.state(),
        (alarm_bit::MINOR_UNDER
            | alarm_bit::MAJOR_UNDER
            | alarm_bit::CRITICAL_UNDER
            | alarm_bit::CRITICAL_OVER)
            .into()
    );
}

// SetTemperatureAlarmThresholds sets the thresholds given, leaves the
// others, tells the application, and the alarms are evaluated again by
// the new thresholds.
// req: APP-2.17.7.1.1-001, APP-2.17.7.1.2-001, APP-2.17.7.1.3-001, APP-2.17.7.1.4-001, APP-2.17.7.1.5-001, APP-2.17.7.1.6-001, APP-2.17.7.1.7-001, APP-2.17.7.1.7-002
#[test]
fn set_thresholds() {
    let mut t = setup(device(Config::new(all())));
    t.temperature(650);
    assert_eq!(t.state(), alarm_bit::MINOR_OVER.into());
    assert_eq!(t.set(&[(2, 700), (1, 750)]), Status::SUCCESS);
    assert_eq!(t.rd(ID, attr::MINOR_OVER_TEMPERATURE_THRESHOLD), Ok(i(700)));
    assert_eq!(t.rd(ID, attr::MAJOR_OVER_TEMPERATURE_THRESHOLD), Ok(i(750)));
    assert_eq!(
        t.rd(ID, attr::CRITICAL_OVER_TEMPERATURE_THRESHOLD),
        Ok(i(1000))
    );
    // 6.5 °C is now under the minor over threshold.
    assert_eq!(t.state(), 0);
    let effects: Vec<_> =
        t.w.node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::TemperatureAlarm(th) => Some(th),
                _ => None,
            })
            .collect();
    assert_eq!(
        effects,
        vec![Thresholds {
            minor_over: Some(700),
            major_over: Some(750),
            ..all()
        }]
    );
    for (f, under) in [(3, 50), (4, -100), (5, -2100)] {
        assert_eq!(t.set(&[(f, under)]), Status::SUCCESS);
    }
    assert_eq!(t.set(&[(0, 1200)]), Status::SUCCESS);
    assert_eq!(t.rd(ID, attr::MINOR_UNDER_TEMPERATURE_THRESHOLD), Ok(i(50)));
    assert_eq!(
        t.rd(ID, attr::MAJOR_UNDER_TEMPERATURE_THRESHOLD),
        Ok(i(-100))
    );
    assert_eq!(
        t.rd(ID, attr::CRITICAL_UNDER_TEMPERATURE_THRESHOLD),
        Ok(i(-2100))
    );
    assert_eq!(
        t.rd(ID, attr::CRITICAL_OVER_TEMPERATURE_THRESHOLD),
        Ok(i(1200))
    );
}

// The thresholds keep their order, critical under below major under
// below minor under below minor over below major over below critical
// over: a command breaking it fails and changes nothing. A command with
// no threshold, or one for a threshold not adjustable, is refused.
// req: APP-2.17.7.1-001, APP-2.17.7.1.7-001
#[test]
fn thresholds_keep_their_order() {
    let mut c = Config::new(all());
    c.adjustable &= !feature::UCRIADJ;
    let mut t = setup(device(c));
    for f in [
        vec![(2, 800)],
        vec![(1, 1000)],
        vec![(3, 600)],
        vec![(4, 200)],
        vec![(2, 150), (3, 160)],
        vec![(0, 32768)],
    ] {
        assert_eq!(t.set(&f), Status::CONSTRAINT_ERROR, "{f:?}");
    }
    assert_eq!(t.set(&[]), Status::INVALID_COMMAND);
    assert_eq!(t.set(&[(5, -2500)]), Status::INVALID_COMMAND);
    assert_eq!(t.rd(ID, attr::MINOR_OVER_TEMPERATURE_THRESHOLD), Ok(i(600)));
    // Swapping minor and major at once is fine when the result is in
    // order.
    assert_eq!(t.set(&[(2, 850), (1, 900)]), Status::SUCCESS);
    // Bad configurations: out of order, or a threshold without its set.
    let w = World::new(CommissioningFlow::Standard);
    let bad = |th: Thresholds| w.node.device(device(Config::new(th))).is_err();
    assert!(bad(Thresholds {
        major_over: Some(1100),
        ..all()
    }));
    assert!(bad(Thresholds {
        major_under: None,
        ..all()
    }));
    assert!(bad(Thresholds::default()));
}

// On a device that follows its thing's reports, the command goes to the
// thing and nothing changes until the thing reports the thresholds it
// applied; the alarms then follow.
// req: APP-2.17.7.1.7-001, APP-2.17.7.1.7-002, CORE-9.12.4.1-001
#[test]
fn a_following_device_waits_for_the_thing() {
    let mut t = setup(device(Config::new(all())).following_reports());
    t.temperature(650);
    assert_eq!(t.state(), alarm_bit::MINOR_OVER.into());
    let (a, c, n) = (t.a, t.c, t.n);
    let i_ = t.w.start_invoke_at(
        a,
        c,
        n,
        ID,
        cmd::SET_TEMPERATURE_ALARM_THRESHOLDS,
        fields(&[(2, 700)]),
        None,
    );
    let cmds = t.w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    let command = cmds[0].1.clone();
    assert_eq!(
        command.effects,
        vec![Effect::TemperatureAlarm(Thresholds {
            minor_over: Some(700),
            ..all()
        })]
    );
    assert_eq!(t.rd(ID, attr::MINOR_OVER_TEMPERATURE_THRESHOLD), Ok(i(600)));
    assert_eq!(t.state(), alarm_bit::MINOR_OVER.into());
    // A report out of order is refused.
    assert!(!t.report(ID, attr::MINOR_OVER_TEMPERATURE_THRESHOLD, i(900)));
    assert!(t.report(ID, attr::MINOR_OVER_TEMPERATURE_THRESHOLD, i(700)));
    let now = t.w.now;
    assert!(
        t.w.node
            .complete_command(command.ticket, Ok(()), now)
            .unwrap()
    );
    let done = t.w.events_of(a, i_).into_iter().any(|e| {
        matches!(e, weft_im::engine::client::ClientEvent::InvokeResponse(_, r)
            if support::status(&r).status == Status::SUCCESS)
    });
    assert!(done);
    assert_eq!(t.rd(ID, attr::MINOR_OVER_TEMPERATURE_THRESHOLD), Ok(i(700)));
    assert_eq!(t.state(), 0);
}

// A thing that measures nothing the node sees reports its alarms itself;
// thresholds persist across a restart.
// req: APP-2.17.6.3-001, APP-2.17.7.1.3-001
#[test]
fn thresholds_persist() {
    let mut c = Config::new(all());
    c.measured = false;
    let mut t = setup(Device::new().with_temperature_alarm(c.clone()));
    assert_eq!(t.set(&[(2, 700)]), Status::SUCCESS);
    assert!(t.report(ID, alarm::attr::STATE, u(alarm_bit::MAJOR_OVER.into())));
    assert_eq!(t.state(), alarm_bit::MAJOR_OVER.into());
    let T { w, .. } = t;
    let mut w = w.restart();
    let (_, clusters) = w
        .node
        .device(Device::new().with_temperature_alarm(c))
        .unwrap();
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"thing", e, now).unwrap();
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = support::drbg();
    w.admins[a].join_fabric(&mut d);
    let s = w.case(a, NODE).expect("case");
    let mut t = T { w, a, c: s, n };
    assert_eq!(t.rd(ID, attr::MINOR_OVER_TEMPERATURE_THRESHOLD), Ok(i(700)));
    assert_eq!(t.state(), u64::from(alarm_bit::MAJOR_OVER));
}

// A Temperature Controlled Cabinet may carry a Temperature Alarm.
// req: DEV-13.4.4-T006
#[test]
fn a_cabinet_with_a_temperature_alarm() {
    let mut w = World::new(CommissioningFlow::Standard);
    let expose = |w: &mut World, key: &[u8], d: Device, ty: u32, parent: u16, cond: &[&str]| {
        let (_, clusters) = w.node.device(d).unwrap();
        let mut e = Endpoint {
            device_types: vec![(ty, dt::lookup(ty).unwrap().revision)],
            parent,
            ..Default::default()
        };
        e.conditions = cond.iter().map(|c| c.to_string()).collect();
        e.clusters.extend(clusters);
        let now = w.now;
        w.node.expose(key, e, now)
    };
    let fridge = Device::new()
        .with_identify(weft_node::app::identify::Config {
            identify_type: weft_node::app::identify::IdentifyType::VisibleIndicator,
            trigger_effect: false,
        })
        .with_refrigerator_alarm(alarm::Config::refrigerator());
    let f = expose(&mut w, b"fridge", fridge, 0x0070, 0, &[]).unwrap();
    let cabinet = Device::new()
        .with_temperature_control(tc::Config::number(-2000, 1000, 400))
        .with_measurement(ms::Config::new(Measure::Temperature, None, None))
        .with_temperature_alarm(Config::new(all()));
    let c = expose(&mut w, b"cabinet", cabinet, 0x0071, f, &["Cooler"]);
    assert!(c.is_ok(), "{c:?}");
}
