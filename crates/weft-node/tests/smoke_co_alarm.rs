//! The Smoke CO Alarm cluster (App 2.11) on an application endpoint, end
//! to end, and the Smoke CO Alarm device type (DEV 7.9).

mod support;

use std::time::{Duration, UNIX_EPOCH};

use support::NODE;
use support::wire::*;
use weft_im::engine::model::Endpoint;
use weft_im::ib::Priority;
use weft_im::model::cluster::InstanceConfig;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::smoke_co_alarm::{
    self as sc, Action, Config, Sensitivity, alarm, attr, cmd, contamination, end_of_service,
    event, expressed, feature, inoperative, mute, sensitivity,
};
use weft_node::app::{Device, Effect, identify};
use weft_node::clusters::power_source as ps;
use weft_node::device_types::Violation;
use weft_node::runtime::ExposeError;
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;
const ACCEPTED_COMMANDS: u32 = 0xFFF9;

const SMOKE_CO: (u32, u16) = (0x0076, 2);
const POWER_SOURCE: (u32, u16) = (0x0011, 1);

/// The Matter epoch in Unix seconds.
const MATTER_EPOCH: u64 = 946_684_800;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
    /// Events already looked at.
    seen: usize,
}

fn identify() -> identify::Config {
    identify::Config {
        identify_type: identify::IdentifyType::None,
        trigger_effect: false,
    }
}

/// A battery Power Source cluster.
fn battery(e: &mut Endpoint) {
    let ic = InstanceConfig {
        feature_map: ps::feature::BAT,
        ..Default::default()
    };
    e.clusters.insert(ps::ID, ps::cluster(&ic).unwrap());
}

fn endpoint(w: &World, d: Device, power: bool) -> Endpoint {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![SMOKE_CO],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    if power {
        e.device_types.push(POWER_SOURCE);
        battery(&mut e);
    }
    e
}

fn setup(c: Config) -> T {
    setup_device(
        Device::new()
            .with_identify(identify())
            .with_smoke_co_alarm(c),
    )
}

fn setup_device(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, s) = w.commission(a, NODE);
    let e = endpoint(&w, d, true);
    let now = w.now;
    let n = w.node.expose(b"alarm", e, now).unwrap();
    w.node.take_effects();
    let seen = w.node.engine.events.records().count();
    T {
        w,
        a,
        c: s,
        n,
        seen,
    }
}

fn u(n: impl Into<u64>) -> Value {
    Value::Unsigned(n.into())
}

impl T {
    fn read(&mut self, cl: u32, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, cl, at)
    }

    fn rd(&mut self, at: u32) -> Value {
        self.read(sc::ID, at).expect("readable")
    }

    fn expressed(&mut self) -> u8 {
        match self.rd(attr::EXPRESSED_STATE) {
            Value::Unsigned(n) => n as u8,
            v => panic!("{v:?}"),
        }
    }

    fn report(&mut self, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"alarm", sc::ID, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    fn wr(&mut self, at: u32, v: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .write(a, c, AttributePath::new(n, sc::ID, at), v)
            .unwrap()[0]
    }

    fn self_test(&mut self) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self
            .w
            .invoke_at(
                a,
                c,
                n,
                sc::ID,
                cmd::SELF_TEST_REQUEST,
                Value::Structure(vec![]),
                None,
            )
            .expect("response");
        support::status(&r).status
    }

    fn list(&mut self, at: u32) -> Vec<u64> {
        match self.rd(at) {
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

    /// The events of the cluster since the last call: (event, priority,
    /// AlarmSeverityLevel if any).
    fn events(&mut self) -> Vec<(u32, Priority, Option<u64>)> {
        let n = self.n;
        let all: Vec<_> = self.w.node.engine.events.records().cloned().collect();
        let new = all[self.seen..]
            .iter()
            .filter(|r| r.endpoint == n && r.cluster == sc::ID)
            .map(|r| {
                let severity = match &r.data {
                    Value::Structure(m) => m.first().map(|e| match e.value {
                        Value::Unsigned(v) => v,
                        ref v => panic!("{v:?}"),
                    }),
                    v => panic!("{v:?}"),
                };
                (r.event, r.priority, severity)
            })
            .collect();
        self.seen = all.len();
        new
    }

    fn effects(&mut self) -> Vec<Effect> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .map(|(_, e)| e)
            .collect()
    }
}

const CRIT: Priority = Priority::Critical;
const INFO: Priority = Priority::Info;

// The cluster's revision, features and the elements each configuration
// carries; ExpiryDate is the configured date.
// req: APP-2.11.1-001, APP-2.11.4-001, APP-2.11.6.13-001
#[test]
fn smoke_co_alarm_elements() {
    let mut t = setup(Config::new(true, false));
    assert_eq!(t.rd(CLUSTER_REVISION), u(2u8));
    assert_eq!(t.rd(FEATURE_MAP), u(feature::SMOKE));
    let mut attrs = t.list(ATTRIBUTE_LIST);
    attrs.retain(|a| *a < 0xF000);
    assert_eq!(attrs, vec![0, 1, 3, 5, 6, 7]);
    assert!(t.list(ACCEPTED_COMMANDS).is_empty());
    assert_eq!(
        t.read(sc::ID, attr::CO_STATE),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    let mut c = Config::all();
    c.expiry_date = Some(900_000_000);
    let mut t = setup(c);
    assert_eq!(t.rd(FEATURE_MAP), u(feature::SMOKE | feature::CO));
    let mut attrs = t.list(ATTRIBUTE_LIST);
    attrs.retain(|a| *a < 0xF000);
    assert_eq!(attrs, (0..=0x0D).collect::<Vec<u64>>());
    assert_eq!(t.list(ACCEPTED_COMMANDS), vec![0]);
    assert_eq!(t.rd(attr::EXPIRY_DATE), u(900_000_000u32));
    assert_eq!(t.rd(attr::UNMOUNTED), Value::Bool(false));
    assert_eq!(t.rd(attr::CONTAMINATION_STATE), u(contamination::NORMAL));
    assert_eq!(
        t.rd(attr::SMOKE_SENSITIVITY_LEVEL),
        u(sensitivity::STANDARD)
    );
    assert_eq!(t.rd(attr::DEVICE_MUTED), u(mute::NOT_MUTED));
    assert_eq!(t.rd(attr::END_OF_SERVICE_ALERT), u(end_of_service::NORMAL));
    // CO only: no smoke sensor elements.
    let mut t = setup(Config::new(false, true));
    assert_eq!(t.rd(FEATURE_MAP), u(feature::CO));
    let mut attrs = t.list(ATTRIBUTE_LIST);
    attrs.retain(|a| *a < 0xF000);
    assert_eq!(attrs, vec![0, 2, 3, 5, 6, 7]);
}

// Configurations the cluster cannot have are refused: no feature, smoke
// sensor elements without SMOKE, an initial sensitivity that is not a
// setting, an incomplete or repeated priority order, an order that puts
// an alert ahead of Testing or Inoperative, and Unmounted as a cause
// without the attribute.
// req: APP-2.11.4-001, APP-2.11.5.1.3-020, APP-2.11.6.1-003, APP-2.11.7.1-004
#[test]
fn bad_smoke_co_configs() {
    let w = World::new(CommissioningFlow::Standard);
    let bad = |c: Config| w.node.device(Device::new().with_smoke_co_alarm(c)).is_err();
    assert!(!bad(Config::all()));
    assert!(bad(Config::new(false, false)));
    assert!(bad(Config {
        contamination: true,
        ..Config::new(false, true)
    }));
    assert!(bad(Config {
        sensitivity: Some(Sensitivity::all()),
        ..Config::new(false, true)
    }));
    assert!(bad(Config {
        sensitivity: Some(Sensitivity {
            high: false,
            low: true,
            initial: sensitivity::HIGH,
        }),
        ..Config::new(true, false)
    }));
    let base = Config::new(true, true);
    let order = base.default_priority();
    assert!(!bad(Config {
        priority: order.clone(),
        ..base.clone()
    }));
    let mut short = order.clone();
    short.pop();
    assert!(bad(Config {
        priority: short,
        ..base.clone()
    }));
    let mut twice = order.clone();
    twice.push(expressed::SMOKE_ALARM);
    assert!(bad(Config {
        priority: twice,
        ..base.clone()
    }));
    // InterconnectSmoke is not a value of this instance.
    let mut extra = order.clone();
    extra.push(expressed::INTERCONNECT_SMOKE);
    assert!(bad(Config {
        priority: extra,
        ..base.clone()
    }));
    use expressed::*;
    assert!(bad(Config {
        priority: vec![
            SMOKE_ALARM,
            CO_ALARM,
            HARDWARE_FAULT,
            TESTING,
            BATTERY_ALERT,
            END_OF_SERVICE
        ],
        ..base.clone()
    }));
    let all = Config::all();
    let mut o = all.default_priority();
    o.retain(|v| *v != INOPERATIVE);
    o.push(INOPERATIVE);
    assert!(bad(Config {
        priority: o,
        ..all.clone()
    }));
    assert!(bad(Config {
        unmounted: false,
        ..all
    }));
}

// Smoke and CO states as the thing senses them: each move to Warning or
// Critical is a critical-priority alarm event with the new severity, the
// ExpressedState shows the alarm, and its return to Normal is AllClear.
// req: APP-2.11.5.1.1-001, APP-2.11.5.1.2-001, APP-2.11.5.1.3-001, APP-2.11.5.1.3-003, APP-2.11.5.1.3-004, APP-2.11.5.1.3-006, APP-2.11.6.1-001, APP-2.11.6.1-002, APP-2.11.6.1-004, APP-2.11.6.2-001, APP-2.11.6.3-001, APP-2.11.8.1-001, APP-2.11.8.1-002, APP-2.11.8.1.1-001, APP-2.11.8.1.1-002, APP-2.11.8.1.1-003, APP-2.11.8.1.1-004, APP-2.11.8.10.1-002, CORE-9.12.4.2-001
#[test]
fn smoke_and_co_alarms() {
    let mut t = setup(Config::new(true, true));
    assert_eq!(t.expressed(), expressed::NORMAL);
    assert!(t.report(attr::SMOKE_STATE, u(alarm::WARNING)));
    assert_eq!(t.rd(attr::SMOKE_STATE), u(alarm::WARNING));
    assert_eq!(t.expressed(), expressed::SMOKE_ALARM);
    assert_eq!(t.events(), vec![(event::SMOKE_ALARM, CRIT, Some(1))]);
    assert!(t.report(attr::SMOKE_STATE, u(alarm::CRITICAL)));
    assert_eq!(t.events(), vec![(event::SMOKE_ALARM, CRIT, Some(2))]);
    // The same state again is no change.
    assert!(t.report(attr::SMOKE_STATE, u(alarm::CRITICAL)));
    assert!(t.events().is_empty());
    // Down to Warning is still an alarm at its new severity.
    assert!(t.report(attr::SMOKE_STATE, u(alarm::WARNING)));
    assert_eq!(t.events(), vec![(event::SMOKE_ALARM, CRIT, Some(1))]);
    assert!(t.report(attr::SMOKE_STATE, u(alarm::NORMAL)));
    assert_eq!(t.expressed(), expressed::NORMAL);
    assert_eq!(t.events(), vec![(event::ALL_CLEAR, INFO, None)]);
    assert!(t.report(attr::CO_STATE, u(alarm::CRITICAL)));
    assert_eq!(t.rd(attr::CO_STATE), u(alarm::CRITICAL));
    assert_eq!(t.expressed(), expressed::CO_ALARM);
    assert_eq!(t.events(), vec![(event::CO_ALARM, CRIT, Some(2))]);
    // Both: the smoke alarm comes first by default; clearing it leaves
    // the CO alarm expressed, with no AllClear.
    assert!(t.report(attr::SMOKE_STATE, u(alarm::WARNING)));
    assert_eq!(t.expressed(), expressed::SMOKE_ALARM);
    assert!(t.report(attr::SMOKE_STATE, u(alarm::NORMAL)));
    assert_eq!(t.expressed(), expressed::CO_ALARM);
    assert_eq!(t.events(), vec![(event::SMOKE_ALARM, CRIT, Some(1))]);
    assert!(t.report(attr::CO_STATE, u(alarm::NORMAL)));
    assert_eq!(t.events(), vec![(event::ALL_CLEAR, INFO, None)]);
    // Values beyond the enumeration, wrong types and the derived
    // ExpressedState are refused.
    assert!(!t.report(attr::SMOKE_STATE, u(3u8)));
    assert!(!t.report(attr::SMOKE_STATE, Value::Bool(true)));
    assert!(!t.report(attr::EXPRESSED_STATE, u(1u8)));
    assert!(!t.report(attr::DEVICE_MUTED, u(1u8)));
    // A smoke-only alarm has no CO state.
    let mut t = setup(Config::new(true, false));
    assert!(!t.report(attr::CO_STATE, u(alarm::WARNING)));
}

// The alerts of the alarm itself: battery, hardware fault, end of
// service, each with its event and ExpressedState; a critically
// contaminated smoke sensor is a hardware fault.
// req: APP-2.11.5.1.3-008, APP-2.11.5.1.3-011, APP-2.11.5.1.3-013, APP-2.11.5.1.3-023, APP-2.11.5.1.3-024, APP-2.11.5.1.3-025, APP-2.11.5.1.3-026, APP-2.11.5.1.3-027, APP-2.11.5.1.3-028, APP-2.11.5.1.3-029, APP-2.11.5.1.3-030, APP-2.11.6.1-002, APP-2.11.6.4-001, APP-2.11.6.4-002, APP-2.11.6.7-001, APP-2.11.6.7-002, APP-2.11.6.8-001, APP-2.11.6.8-002, APP-2.11.6.11-001, APP-2.11.8.1.1-005, APP-2.11.8.1.1-006, APP-2.11.8.1.1-007, APP-2.11.8.1.1-008, APP-2.11.8.1.1-009, APP-2.11.8.10.1-002
#[test]
fn alerts_of_the_alarm() {
    let mut t = setup(Config {
        contamination: true,
        ..Config::new(true, false)
    });
    assert!(t.report(attr::BATTERY_ALERT, u(alarm::WARNING)));
    assert_eq!(t.rd(attr::BATTERY_ALERT), u(alarm::WARNING));
    assert_eq!(t.expressed(), expressed::BATTERY_ALERT);
    assert_eq!(t.events(), vec![(event::LOW_BATTERY, INFO, Some(1))]);
    assert!(t.report(attr::BATTERY_ALERT, u(alarm::CRITICAL)));
    assert_eq!(t.events(), vec![(event::LOW_BATTERY, INFO, Some(2))]);
    assert!(t.report(attr::HARDWARE_FAULT_ALERT, Value::Bool(true)));
    assert_eq!(t.rd(attr::HARDWARE_FAULT_ALERT), Value::Bool(true));
    // A hardware fault comes before the battery by default.
    assert_eq!(t.expressed(), expressed::HARDWARE_FAULT);
    assert_eq!(t.events(), vec![(event::HARDWARE_FAULT, INFO, None)]);
    assert!(t.report(attr::END_OF_SERVICE_ALERT, u(end_of_service::EXPIRED)));
    assert_eq!(t.rd(attr::END_OF_SERVICE_ALERT), u(end_of_service::EXPIRED));
    assert_eq!(t.events(), vec![(event::END_OF_SERVICE, INFO, None)]);
    assert!(t.report(attr::HARDWARE_FAULT_ALERT, Value::Bool(false)));
    assert!(t.report(attr::BATTERY_ALERT, u(alarm::NORMAL)));
    assert_eq!(t.expressed(), expressed::END_OF_SERVICE);
    assert!(t.events().is_empty());
    assert!(t.report(attr::END_OF_SERVICE_ALERT, u(end_of_service::NORMAL)));
    assert_eq!(t.events(), vec![(event::ALL_CLEAR, INFO, None)]);
    // Contamination: Low and Warning are only shown; Critical is a
    // hardware fault as well.
    for c in [contamination::LOW, contamination::WARNING] {
        assert!(t.report(attr::CONTAMINATION_STATE, u(c)));
        assert_eq!(t.rd(attr::CONTAMINATION_STATE), u(c));
        assert_eq!(t.rd(attr::HARDWARE_FAULT_ALERT), Value::Bool(false));
        assert_eq!(t.expressed(), expressed::NORMAL);
    }
    assert!(t.report(attr::CONTAMINATION_STATE, u(contamination::CRITICAL)));
    assert_eq!(t.rd(attr::HARDWARE_FAULT_ALERT), Value::Bool(true));
    assert_eq!(t.expressed(), expressed::HARDWARE_FAULT);
    assert_eq!(t.events(), vec![(event::HARDWARE_FAULT, INFO, None)]);
    assert!(!t.report(attr::CONTAMINATION_STATE, u(4u8)));
    assert!(t.report(attr::CONTAMINATION_STATE, u(contamination::NORMAL)));
    assert_eq!(t.rd(attr::HARDWARE_FAULT_ALERT), Value::Bool(false));
    assert_eq!(t.events(), vec![(event::ALL_CLEAR, INFO, None)]);
}

// Inoperative: when a cause the manufacturer names (critical battery, a
// hardware fault, unmounted) leaves the sensor unable to detect, ahead of
// the alerts; not on causes the configuration leaves out.
// req: APP-2.11.5.1.3-019, APP-2.11.5.1.3-020, APP-2.11.6.1-002, APP-2.11.6.4-004, APP-2.11.6.7-003, APP-2.11.6.13.1-001, APP-2.11.6.13.1-002
#[test]
fn inoperative() {
    let mut t = setup(Config::all());
    assert!(t.report(attr::UNMOUNTED, Value::Bool(true)));
    assert_eq!(t.rd(attr::UNMOUNTED), Value::Bool(true));
    assert_eq!(t.expressed(), expressed::INOPERATIVE);
    assert!(t.report(attr::UNMOUNTED, Value::Bool(false)));
    assert_eq!(t.expressed(), expressed::NORMAL);
    assert!(t.report(attr::BATTERY_ALERT, u(alarm::WARNING)));
    assert_eq!(t.expressed(), expressed::BATTERY_ALERT);
    assert!(t.report(attr::BATTERY_ALERT, u(alarm::CRITICAL)));
    assert_eq!(t.expressed(), expressed::INOPERATIVE);
    assert!(t.report(attr::BATTERY_ALERT, u(alarm::NORMAL)));
    assert!(t.report(attr::HARDWARE_FAULT_ALERT, Value::Bool(true)));
    assert_eq!(t.expressed(), expressed::INOPERATIVE);
    // A smoke alarm from an interconnected alarm still comes first.
    assert!(t.report(attr::INTERCONNECT_SMOKE_ALARM, u(alarm::WARNING)));
    assert_eq!(t.expressed(), expressed::INTERCONNECT_SMOKE);
    // Only the battery stops this one.
    let mut t = setup(Config {
        inoperative: inoperative::BATTERY,
        ..Config::new(true, false)
    });
    assert!(t.report(attr::HARDWARE_FAULT_ALERT, Value::Bool(true)));
    assert_eq!(t.expressed(), expressed::HARDWARE_FAULT);
    assert!(t.report(attr::BATTERY_ALERT, u(alarm::CRITICAL)));
    assert_eq!(t.expressed(), expressed::INOPERATIVE);
    // Without causes, never.
    let mut t = setup(Config::new(true, false));
    assert!(t.report(attr::BATTERY_ALERT, u(alarm::CRITICAL)));
    assert_eq!(t.expressed(), expressed::BATTERY_ALERT);
    assert!(!t.report(attr::UNMOUNTED, Value::Bool(true)));
}

// The manufacturer's priority order decides what is expressed when
// several conditions hold.
// req: APP-2.11.6.1-002, APP-2.11.6.1-003
#[test]
fn manufacturer_priority() {
    use expressed::*;
    let mut t = setup(Config {
        priority: vec![
            CO_ALARM,
            SMOKE_ALARM,
            TESTING,
            BATTERY_ALERT,
            END_OF_SERVICE,
            HARDWARE_FAULT,
        ],
        ..Config::new(true, true)
    });
    assert!(t.report(attr::SMOKE_STATE, u(alarm::WARNING)));
    assert!(t.report(attr::CO_STATE, u(alarm::WARNING)));
    assert_eq!(t.expressed(), CO_ALARM);
    assert!(t.report(attr::CO_STATE, u(alarm::NORMAL)));
    assert!(t.report(attr::SMOKE_STATE, u(alarm::NORMAL)));
    assert!(t.report(attr::HARDWARE_FAULT_ALERT, Value::Bool(true)));
    assert!(t.report(attr::BATTERY_ALERT, u(alarm::WARNING)));
    assert_eq!(t.expressed(), BATTERY_ALERT);
}

// Interconnected alarms: their states, the critical events when another
// alarm triggers, and their place in the ExpressedState.
// req: APP-2.11.5.1.3-015, APP-2.11.5.1.3-017, APP-2.11.6.9-001, APP-2.11.6.9-002, APP-2.11.6.10-001, APP-2.11.6.10-002, APP-2.11.8.1.1-013, APP-2.11.8.1.1-014, APP-2.11.8.1.1-015, APP-2.11.8.1.1-016, APP-2.11.8.1.1-017, APP-2.11.8.10.1-001, APP-2.11.8.10.1-002
#[test]
fn interconnected_alarms() {
    let mut t = setup(Config::all());
    assert!(t.report(attr::INTERCONNECT_SMOKE_ALARM, u(alarm::CRITICAL)));
    assert_eq!(t.rd(attr::INTERCONNECT_SMOKE_ALARM), u(alarm::CRITICAL));
    assert_eq!(t.expressed(), expressed::INTERCONNECT_SMOKE);
    assert_eq!(
        t.events(),
        vec![(event::INTERCONNECT_SMOKE_ALARM, CRIT, Some(2))]
    );
    assert!(t.report(attr::INTERCONNECT_CO_ALARM, u(alarm::WARNING)));
    assert_eq!(t.rd(attr::INTERCONNECT_CO_ALARM), u(alarm::WARNING));
    assert_eq!(
        t.events(),
        vec![(event::INTERCONNECT_CO_ALARM, CRIT, Some(1))]
    );
    assert_eq!(t.expressed(), expressed::INTERCONNECT_SMOKE);
    assert!(t.report(attr::INTERCONNECT_SMOKE_ALARM, u(alarm::NORMAL)));
    assert_eq!(t.expressed(), expressed::INTERCONNECT_CO);
    // The thing's own sensor comes before an interconnected one.
    assert!(t.report(attr::SMOKE_STATE, u(alarm::WARNING)));
    assert_eq!(t.expressed(), expressed::SMOKE_ALARM);
    assert!(t.report(attr::SMOKE_STATE, u(alarm::NORMAL)));
    assert!(t.report(attr::INTERCONNECT_CO_ALARM, u(alarm::NORMAL)));
    let got = t.events();
    assert_eq!(got.last(), Some(&(event::ALL_CLEAR, INFO, None)));
    // Without the attributes there is nothing to report.
    let mut t = setup(Config::new(true, true));
    assert!(!t.report(attr::INTERCONNECT_SMOKE_ALARM, u(alarm::WARNING)));
    assert!(!t.report(attr::INTERCONNECT_CO_ALARM, u(alarm::WARNING)));
}

// Muting: DeviceMuted as the thing reports it, with AlarmMuted and
// MuteEnded; a critical alarm cannot be muted, and one that becomes
// critical ends the mute.
// req: APP-2.11.5.1.2-002, APP-2.11.5.1.3-002, APP-2.11.5.1.3-005, APP-2.11.5.1.3-007, APP-2.11.5.1.3-009, APP-2.11.5.1.3-012, APP-2.11.5.1.3-014, APP-2.11.5.1.3-016, APP-2.11.5.1.3-018, APP-2.11.5.1.3-021, APP-2.11.5.1.3-022, APP-2.11.6.1-006, APP-2.11.6.5-001, APP-2.11.8.1.1-011, APP-2.11.8.1.1-012
#[test]
fn muting() {
    let mut t = setup(Config::all());
    assert!(t.report(attr::SMOKE_STATE, u(alarm::WARNING)));
    t.events();
    assert!(t.report(attr::DEVICE_MUTED, u(mute::MUTED)));
    assert_eq!(t.rd(attr::DEVICE_MUTED), u(mute::MUTED));
    // Muted, the alarm is still expressed (visibly).
    assert_eq!(t.expressed(), expressed::SMOKE_ALARM);
    assert_eq!(t.events(), vec![(event::ALARM_MUTED, INFO, None)]);
    assert!(t.report(attr::SMOKE_STATE, u(alarm::CRITICAL)));
    assert_eq!(t.rd(attr::DEVICE_MUTED), u(mute::NOT_MUTED));
    assert_eq!(
        t.events(),
        vec![
            (event::SMOKE_ALARM, CRIT, Some(2)),
            (event::MUTE_ENDED, INFO, None)
        ]
    );
    assert!(!t.report(attr::DEVICE_MUTED, u(mute::MUTED)));
    assert_eq!(t.rd(attr::DEVICE_MUTED), u(mute::NOT_MUTED));
    assert!(!t.report(attr::DEVICE_MUTED, u(2u8)));
    assert!(t.report(attr::SMOKE_STATE, u(alarm::NORMAL)));
    t.events();
    // A muted battery alert, and its end.
    assert!(t.report(attr::BATTERY_ALERT, u(alarm::WARNING)));
    assert!(t.report(attr::DEVICE_MUTED, u(mute::MUTED)));
    assert!(t.report(attr::DEVICE_MUTED, u(mute::NOT_MUTED)));
    assert_eq!(
        t.events(),
        vec![
            (event::LOW_BATTERY, INFO, Some(1)),
            (event::ALARM_MUTED, INFO, None),
            (event::MUTE_ENDED, INFO, None)
        ]
    );
    // Every condition with an audible expression that muting silences:
    // the mute is taken and the condition stays expressed (visibly).
    let mut t = setup(Config {
        inoperative: 0,
        ..Config::all()
    });
    let w = || u(alarm::WARNING);
    let n = || u(alarm::NORMAL);
    for (a, on, off, shown) in [
        (attr::SMOKE_STATE, w(), n(), expressed::SMOKE_ALARM),
        (attr::CO_STATE, w(), n(), expressed::CO_ALARM),
        (attr::BATTERY_ALERT, w(), n(), expressed::BATTERY_ALERT),
        (
            attr::HARDWARE_FAULT_ALERT,
            Value::Bool(true),
            Value::Bool(false),
            expressed::HARDWARE_FAULT,
        ),
        (
            attr::END_OF_SERVICE_ALERT,
            u(end_of_service::EXPIRED),
            u(end_of_service::NORMAL),
            expressed::END_OF_SERVICE,
        ),
        (
            attr::INTERCONNECT_SMOKE_ALARM,
            w(),
            n(),
            expressed::INTERCONNECT_SMOKE,
        ),
        (
            attr::INTERCONNECT_CO_ALARM,
            w(),
            n(),
            expressed::INTERCONNECT_CO,
        ),
    ] {
        assert!(t.report(a, on));
        assert_eq!(t.expressed(), shown, "{a}");
        assert!(t.report(attr::DEVICE_MUTED, u(mute::MUTED)), "{a}");
        assert_eq!(t.rd(attr::DEVICE_MUTED), u(mute::MUTED), "{a}");
        assert_eq!(t.expressed(), shown, "{a}");
        assert!(t.report(attr::DEVICE_MUTED, u(mute::NOT_MUTED)));
        assert!(t.report(a, off));
        assert_eq!(t.expressed(), expressed::NORMAL, "{a}");
    }
    // A critical CO alarm is not muted either.
    assert!(t.report(attr::CO_STATE, u(alarm::CRITICAL)));
    assert!(!t.report(attr::DEVICE_MUTED, u(mute::MUTED)));
    assert_eq!(t.rd(attr::DEVICE_MUTED), u(mute::NOT_MUTED));
}

// SelfTestRequest: refused with BUSY while an alarm or a test is
// expressed; accepted, it sets TestInProgress and Testing (over any
// alert) and asks the application to run the test; its end is
// SelfTestComplete and the ExpressedState of the alarm's state.
// req: APP-2.11.5.1.3-010, APP-2.11.6.6-001, APP-2.11.6.6-002, APP-2.11.7.1-001, APP-2.11.7.1-002, APP-2.11.7.1-003, APP-2.11.7.1-004, APP-2.11.7.1-005, APP-2.11.7.1-006, APP-2.11.8.1.1-010, APP-2.11.8.10.1-002
#[test]
fn self_test() {
    let mut t = setup(Config::all());
    assert!(t.report(attr::BATTERY_ALERT, u(alarm::WARNING)));
    t.events();
    assert_eq!(t.self_test(), Status::SUCCESS);
    assert_eq!(t.rd(attr::TEST_IN_PROGRESS), Value::Bool(true));
    assert_eq!(t.expressed(), expressed::TESTING);
    assert_eq!(t.effects(), vec![Effect::SmokeCoAlarm(Action::SelfTest)]);
    // One at a time.
    assert_eq!(t.self_test(), Status::BUSY);
    assert!(t.effects().is_empty());
    // A fault found by the test shows in its attribute and event.
    assert!(t.report(attr::HARDWARE_FAULT_ALERT, Value::Bool(true)));
    assert_eq!(t.events(), vec![(event::HARDWARE_FAULT, INFO, None)]);
    assert_eq!(t.expressed(), expressed::TESTING);
    assert!(t.report(attr::TEST_IN_PROGRESS, Value::Bool(false)));
    assert_eq!(t.rd(attr::TEST_IN_PROGRESS), Value::Bool(false));
    assert_eq!(t.events(), vec![(event::SELF_TEST_COMPLETE, INFO, None)]);
    assert_eq!(t.expressed(), expressed::INOPERATIVE);
    assert!(t.report(attr::HARDWARE_FAULT_ALERT, Value::Bool(false)));
    assert_eq!(t.expressed(), expressed::BATTERY_ALERT);
    // Alarms make it BUSY, the thing's own or interconnected.
    for (a, v) in [
        (attr::SMOKE_STATE, alarm::WARNING),
        (attr::CO_STATE, alarm::CRITICAL),
        (attr::INTERCONNECT_SMOKE_ALARM, alarm::WARNING),
        (attr::INTERCONNECT_CO_ALARM, alarm::WARNING),
    ] {
        assert!(t.report(a, u(v)));
        assert_eq!(t.self_test(), Status::BUSY, "{a}");
        assert!(t.report(a, u(alarm::NORMAL)));
    }
    assert!(t.effects().is_empty());
    // A test started at the thing itself.
    assert!(t.report(attr::TEST_IN_PROGRESS, Value::Bool(true)));
    assert_eq!(t.expressed(), expressed::TESTING);
    assert_eq!(t.self_test(), Status::BUSY);
    assert!(t.report(attr::TEST_IN_PROGRESS, Value::Bool(false)));
    t.events();
    assert!(t.report(attr::BATTERY_ALERT, u(alarm::NORMAL)));
    assert_eq!(t.events(), vec![(event::ALL_CLEAR, INFO, None)]);
    // Without SelfTestRequest.
    let mut t = setup(Config::new(true, false));
    assert_eq!(t.self_test(), Status::UNSUPPORTED_COMMAND);
}

// On a device that follows its thing's reports, SelfTestRequest goes to
// the thing and waits for it; the thing reports the test running, and no
// second test starts meanwhile.
// req: APP-2.11.7.1-001, APP-2.11.7.1-002, APP-2.11.7.1-004, APP-2.11.7.1-006, CORE-9.12.4.1-001
#[test]
fn a_following_alarm_runs_its_own_test() {
    let mut t = setup_device(
        Device::new()
            .with_identify(identify())
            .with_smoke_co_alarm(Config::all())
            .following_reports(),
    );
    let (a, c, n) = (t.a, t.c, t.n);
    let i = t.w.start_invoke_at(
        a,
        c,
        n,
        sc::ID,
        cmd::SELF_TEST_REQUEST,
        Value::Structure(vec![]),
        None,
    );
    let cmds = t.w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    let command = cmds[0].1.clone();
    assert_eq!(
        command.effects,
        vec![Effect::SmokeCoAlarm(Action::SelfTest)]
    );
    assert_eq!(t.rd(attr::TEST_IN_PROGRESS), Value::Bool(false));
    assert_eq!(t.self_test(), Status::BUSY);
    assert!(t.report(attr::TEST_IN_PROGRESS, Value::Bool(true)));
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
    assert_eq!(t.expressed(), expressed::TESTING);
    assert!(t.report(attr::TEST_IN_PROGRESS, Value::Bool(false)));
    assert_eq!(
        t.events(),
        vec![
            (event::SELF_TEST_COMPLETE, INFO, None),
            (event::ALL_CLEAR, INFO, None)
        ]
    );
}

// SmokeSensitivityLevel: written by a manager to one of the thing's
// settings, handed to the application, or changed at the thing.
// req: APP-2.11.6.12-001
#[test]
fn smoke_sensitivity() {
    let mut t = setup(Config {
        sensitivity: Some(Sensitivity {
            high: true,
            low: false,
            initial: sensitivity::STANDARD,
        }),
        ..Config::new(true, false)
    });
    assert_eq!(
        t.wr(attr::SMOKE_SENSITIVITY_LEVEL, u(sensitivity::HIGH)),
        Status::SUCCESS
    );
    assert_eq!(t.rd(attr::SMOKE_SENSITIVITY_LEVEL), u(sensitivity::HIGH));
    assert_eq!(
        t.effects(),
        vec![Effect::Written {
            cluster: sc::ID,
            attribute: attr::SMOKE_SENSITIVITY_LEVEL,
            value: u(sensitivity::HIGH),
        }]
    );
    assert_eq!(
        t.wr(attr::SMOKE_SENSITIVITY_LEVEL, u(sensitivity::LOW)),
        Status::CONSTRAINT_ERROR
    );
    assert_ne!(t.wr(attr::SMOKE_SENSITIVITY_LEVEL, u(3u8)), Status::SUCCESS);
    assert_eq!(t.rd(attr::SMOKE_SENSITIVITY_LEVEL), u(sensitivity::HIGH));
    assert!(t.report(attr::SMOKE_SENSITIVITY_LEVEL, u(sensitivity::STANDARD)));
    assert_eq!(
        t.rd(attr::SMOKE_SENSITIVITY_LEVEL),
        u(sensitivity::STANDARD)
    );
    assert!(!t.report(attr::SMOKE_SENSITIVITY_LEVEL, u(sensitivity::LOW)));
    // Other attributes are read-only.
    assert_eq!(
        t.wr(attr::SMOKE_STATE, u(alarm::WARNING)),
        Status::UNSUPPORTED_WRITE
    );
}

// The non-volatile states and the sensitivity setting come back after a
// restart of the node, with ExpressedState derived from them.
// req: APP-2.11.6.1-001, APP-2.11.6.3-001, APP-2.11.6.4-001, APP-2.11.6.5-001, APP-2.11.6.12-001
#[test]
fn kept_across_a_restart() {
    let mut t = setup(Config::all());
    assert!(t.report(attr::CO_STATE, u(alarm::WARNING)));
    assert!(t.report(attr::DEVICE_MUTED, u(mute::MUTED)));
    assert!(t.report(attr::BATTERY_ALERT, u(alarm::WARNING)));
    assert_eq!(
        t.wr(attr::SMOKE_SENSITIVITY_LEVEL, u(sensitivity::LOW)),
        Status::SUCCESS
    );
    // Not kept: the test and the interconnected alarm.
    assert!(t.report(attr::INTERCONNECT_SMOKE_ALARM, u(alarm::WARNING)));
    let T { w, .. } = t;
    let mut w = w.restart();
    let e = endpoint(
        &w,
        Device::new()
            .with_identify(identify())
            .with_smoke_co_alarm(Config::all()),
        true,
    );
    let now = w.now;
    let n = w.node.expose(b"alarm", e, now).unwrap();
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
    assert_eq!(t.rd(attr::CO_STATE), u(alarm::WARNING));
    assert_eq!(t.rd(attr::DEVICE_MUTED), u(mute::MUTED));
    assert_eq!(t.rd(attr::BATTERY_ALERT), u(alarm::WARNING));
    assert_eq!(t.rd(attr::SMOKE_SENSITIVITY_LEVEL), u(sensitivity::LOW));
    assert_eq!(t.rd(attr::INTERCONNECT_SMOKE_ALARM), u(alarm::NORMAL));
    assert_eq!(t.expressed(), expressed::CO_ALARM);
}

// With an ExpiryDate and the wall clock, EndOfServiceAlert turns Expired
// once the date has passed, with its event; not before.
// req: APP-2.11.6.8-002, APP-2.11.6.13-001, APP-2.11.6.13-002, APP-2.11.8.1.1-009
#[test]
fn end_of_service_by_date() {
    // 2026-01-01 in epoch-s, an hour ahead of the clock.
    let utc_unix = 1_767_225_600u64;
    let expiry = (utc_unix - MATTER_EPOCH + 3600) as u32;
    let mut t = setup(Config {
        expiry_date: Some(expiry),
        ..Config::new(true, false)
    });
    // No clock: no date.
    t.w.advance(Duration::from_secs(7200));
    assert_eq!(t.rd(attr::END_OF_SERVICE_ALERT), u(end_of_service::NORMAL));
    let now = t.w.now;
    t.w.node
        .set_wall_clock(Some((UNIX_EPOCH + Duration::from_secs(utc_unix), 0)), now)
        .unwrap();
    t.w.advance(Duration::from_secs(3599));
    assert_eq!(t.rd(attr::END_OF_SERVICE_ALERT), u(end_of_service::NORMAL));
    t.w.advance(Duration::from_secs(2));
    assert_eq!(t.rd(attr::END_OF_SERVICE_ALERT), u(end_of_service::EXPIRED));
    assert_eq!(t.expressed(), expressed::END_OF_SERVICE);
    assert_eq!(t.events(), vec![(event::END_OF_SERVICE, INFO, None)]);
    // A date already past when the clock is set.
    let mut t = setup(Config {
        expiry_date: Some(expiry - 7200),
        ..Config::new(true, false)
    });
    let now = t.w.now;
    t.w.node
        .set_wall_clock(Some((UNIX_EPOCH + Duration::from_secs(utc_unix), 0)), now)
        .unwrap();
    assert_eq!(t.rd(attr::END_OF_SERVICE_ALERT), u(end_of_service::EXPIRED));
}

// The alarm's events reach a subscriber at once, without waiting for
// the subscription's interval.
// req: APP-2.11.8.1-001, APP-2.11.8.1.1-005
#[test]
fn alarm_events_go_out_at_once() {
    let mut t = setup(Config::new(true, true));
    let (a, c, n) = (t.a, t.c, t.n);
    t.w.subscribe_events_at(a, c, n, sc::ID, 3600)
        .expect("subscribed");
    t.w.take_event_reports(a);
    assert!(t.report(attr::SMOKE_STATE, u(alarm::CRITICAL)));
    t.w.advance(Duration::ZERO);
    assert!(!t.w.take_event_reports(a).is_empty(), "no report");
    assert!(t.report(attr::BATTERY_ALERT, u(alarm::WARNING)));
    t.w.advance(Duration::ZERO);
    assert!(!t.w.take_event_reports(a).is_empty(), "no report");
}

// BatteryAlert shows in BatChargeLevel of the endpoint's battery Power
// Source too.
// req: APP-2.11.6.4-003
#[test]
fn battery_alert_in_the_power_source() {
    let mut t = setup(Config::new(true, false));
    let level = |t: &mut T| t.read(ps::ID, ps::attr::BAT_CHARGE_LEVEL).unwrap();
    assert!(t.report(attr::BATTERY_ALERT, u(alarm::CRITICAL)));
    assert_eq!(level(&mut t), u(2u8));
    assert!(t.report(attr::BATTERY_ALERT, u(alarm::WARNING)));
    assert_eq!(level(&mut t), u(1u8));
    assert!(t.report(attr::BATTERY_ALERT, u(alarm::NORMAL)));
    assert_eq!(level(&mut t), u(0u8));
}

// The Smoke CO Alarm device type: Identify and Smoke CO Alarm, with
// Groups and the measurement clusters optional, and a Power Source device
// type on some endpoint of the node.
// req: DEV-7.9.4-001, DEV-7.9.6-001, DEV-7.9.6-T001, DEV-7.9.6-T002, DEV-7.9.6-T003, DEV-7.9.6-T004, DEV-7.9.6-T005, DEV-7.9.6-T006
#[test]
fn a_smoke_co_alarm_device() {
    use weft_node::app::concentration::{self as conc, Numeric, unit};
    use weft_node::app::measurement::{self as ms, Measure};
    let mut w = World::new(CommissioningFlow::Standard);
    let full = Device::new()
        .with_identify(identify())
        .with_groups(false)
        .with_smoke_co_alarm(Config::all())
        .with_measurement(ms::Config::new(Measure::Temperature, None, None))
        .with_measurement(ms::Config::new(Measure::RelativeHumidity, None, None))
        .with_concentration(conc::Config::numeric(
            conc::substance::CARBON_MONOXIDE,
            Numeric::new(unit::PPM, 0.0, 1000.0),
        ));
    let e = endpoint(&w, full, true);
    let now = w.now;
    w.node.expose(b"full", e, now).unwrap();
    // No Power Source device type anywhere.
    let mut w = World::new(CommissioningFlow::Standard);
    let d = || {
        Device::new()
            .with_identify(identify())
            .with_smoke_co_alarm(Config::new(true, false))
    };
    let e = endpoint(&w, d(), false);
    let now = w.now;
    match w.node.expose(b"alarm", e, now) {
        Err(ExposeError::DeviceType(v)) => assert_eq!(
            v,
            vec![Violation::DeviceType {
                device_type: 0x0076,
                needs: 0x0011,
            }]
        ),
        r => panic!("{r:?}"),
    }
    // A Power Source on another endpoint serves.
    let mut p = Endpoint {
        device_types: vec![POWER_SOURCE, (0xFFF1_0001, 1)],
        ..Default::default()
    };
    battery(&mut p);
    w.node.expose(b"battery", p, now).unwrap();
    let e = endpoint(&w, d(), false);
    w.node.expose(b"alarm", e, now).unwrap();
    // Without the Smoke CO Alarm or Identify cluster, refused.
    let (_, clusters) = w
        .node
        .device(Device::new().with_identify(identify()))
        .unwrap();
    let mut e = Endpoint {
        device_types: vec![SMOKE_CO],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    assert!(w.node.expose(b"bare", e, now).is_err());
    let (_, clusters) = w
        .node
        .device(Device::new().with_smoke_co_alarm(Config::new(true, false)))
        .unwrap();
    let mut e = Endpoint {
        device_types: vec![SMOKE_CO],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    assert!(w.node.expose(b"bare", e, now).is_err());
}
