//! Boolean State Configuration (App 1.8) on application endpoints, end to
//! end: alarms tied to the Boolean State or Occupancy Sensing cluster
//! beside it, their suppression, sensitivity levels and sensor faults;
//! and the sensor device types that carry it (DEV 7.1, 7.3, 7.11 to 7.13).

mod support;

use support::NODE;
use support::wire::*;
use weft_im::engine::model::Endpoint;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::boolean_state as bs;
use weft_node::app::boolean_state_configuration::{
    self as bsc, Alarms, Config, Sensitivity, Trigger, attr, cmd, event, feature, mode,
};
use weft_node::app::identify::{self as idf, IdentifyType};
use weft_node::app::occupancy as oc;
use weft_node::app::{Device, DeviceError, Effect};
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

fn expose(w: &mut World, d: Device) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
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
    let (_, c) = w.commission(a, NODE);
    let n = expose(&mut w, d);
    w.node.take_effects();
    T { w, a, c, n }
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

fn num(v: &Value) -> u64 {
    match v {
        Value::Unsigned(n) => *n,
        Value::Bool(b) => (*b).into(),
        v => panic!("number: {v:?}"),
    }
}

impl T {
    fn read(&mut self, cl: u32, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, cl, at)
    }

    fn rd(&mut self, at: u32) -> Value {
        self.read(bsc::ID, at).expect("readable")
    }

    fn wr(&mut self, at: u32, v: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .write(a, c, AttributePath::new(n, bsc::ID, at), v)
            .unwrap()[0]
    }

    fn invoke(&mut self, command: u32, modes: u8) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        let f = Value::Structure(vec![Element::new(Tag::Context(0), u(modes.into()))]);
        let r = self
            .w
            .invoke_at(a, c, n, bsc::ID, command, f, None)
            .expect("response");
        support::status(&r).status
    }

    fn suppress(&mut self, modes: u8) -> Status {
        self.invoke(cmd::SUPPRESS_ALARM, modes)
    }

    fn enable(&mut self, modes: u8) -> Status {
        self.invoke(cmd::ENABLE_DISABLE_ALARM, modes)
    }

    fn report(&mut self, cl: u32, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"thing", cl, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    fn sensor(&mut self, state: bool) {
        assert!(self.report(bs::ID, bs::attr::STATE_VALUE, Value::Bool(state)));
    }

    /// (AlarmsEnabled, AlarmsActive, AlarmsSuppressed) as read.
    fn modes(&mut self) -> (u64, u64, u64) {
        (
            num(&self.rd(attr::ALARMS_ENABLED)),
            num(&self.rd(attr::ALARMS_ACTIVE)),
            num(&self.rd(attr::ALARMS_SUPPRESSED)),
        )
    }

    fn alarms(&mut self) -> Vec<Alarms> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::Alarms(a) => Some(a),
                _ => None,
            })
            .collect()
    }

    /// The cluster's events so far, as (event, fields).
    fn events(&self) -> Vec<(u32, Vec<u64>)> {
        self.w
            .node
            .engine
            .events
            .records()
            .filter(|r| r.endpoint == self.n && r.cluster == bsc::ID)
            .map(|r| {
                let f = match &r.data {
                    Value::Structure(m) => m.iter().map(|e| num(&e.value)).collect(),
                    v => panic!("{v:?}"),
                };
                (r.event, f)
            })
            .collect()
    }

    fn attributes(&mut self) -> Vec<u64> {
        match self.rd(ATTRIBUTE_LIST) {
            Value::Array(a) => a.iter().map(|e| num(&e.value)).collect(),
            v => panic!("{v:?}"),
        }
    }
}

fn leak(c: Config) -> Device {
    Device::new()
        .with_boolean_state(bs::Config {
            change_event: true,
            state: false,
        })
        .with_boolean_state_configuration(c)
}

fn both() -> Config {
    Config::alarms(Trigger::StateValue(true), mode::ALL)
}

fn alarms(enabled: u8, active: u8, suppressed: u8) -> Alarms {
    Alarms {
        enabled,
        active,
        suppressed,
    }
}

const ASC: u32 = event::ALARMS_STATE_CHANGED;

// Visual and audible alarms go active as the leak sensor triggers, one
// event each time; SuppressAlarm suppresses active modes, leaving those
// already suppressed as they are; all go inactive and unsuppressed when
// the sensor stops.
// req: APP-1.8.1-001, APP-1.8.4-001, APP-1.8.4.1-001, APP-1.8.6.4-001, APP-1.8.6.4-002, APP-1.8.6.4-004, APP-1.8.6.5-001, APP-1.8.6.5-002, APP-1.8.6.5-004, APP-1.8.6.6-001, APP-1.8.6.6-003, APP-1.8.6.7-001, APP-1.8.6.7-002, APP-1.8.7.1.1-001, APP-1.8.7.1.2-003, APP-1.8.7.1.2-004, APP-1.8.8.1-001, APP-1.8.8.1.1-001, APP-1.8.8.1.2-001
#[test]
fn alarms_follow_the_sensor() {
    let mut t = setup(leak(both()));
    assert_eq!(t.rd(CLUSTER_REVISION), u(2));
    assert_eq!(
        t.rd(FEATURE_MAP),
        u((feature::VIS | feature::AUD | feature::SPRS).into())
    );
    assert_eq!(
        t.attributes()
            .into_iter()
            .filter(|a| *a < 0xF000)
            .collect::<Vec<_>>(),
        vec![3, 4, 5, 6]
    );
    assert_eq!(t.rd(attr::ALARMS_SUPPORTED), u(3));
    assert_eq!(t.modes(), (3, 0, 0));
    // Nothing active: nothing to suppress.
    assert_eq!(t.suppress(mode::VISUAL), Status::INVALID_IN_STATE);
    t.sensor(true);
    assert_eq!(t.modes(), (3, 3, 0));
    assert_eq!(t.alarms(), vec![alarms(3, 3, 0)]);
    assert_eq!(t.suppress(mode::VISUAL), Status::SUCCESS);
    assert_eq!(t.modes(), (3, 3, 1));
    assert_eq!(t.alarms(), vec![alarms(3, 3, 1)]);
    // Visual is suppressed already; audible joins it.
    assert_eq!(t.suppress(mode::ALL), Status::SUCCESS);
    assert_eq!(t.modes(), (3, 3, 3));
    // Nothing new: no event.
    assert_eq!(t.suppress(mode::AUDIBLE), Status::SUCCESS);
    // A suppressed alarm is still active.
    assert_eq!(t.rd(attr::ALARMS_ACTIVE), u(3));
    t.sensor(false);
    assert_eq!(t.modes(), (3, 0, 0));
    assert_eq!(t.alarms(), vec![alarms(3, 3, 3), alarms(3, 0, 0)]);
    assert_eq!(
        t.events(),
        vec![
            (ASC, vec![3, 0]),
            (ASC, vec![3, 1]),
            (ASC, vec![3, 3]),
            (ASC, vec![0, 0]),
        ]
    );
}

// SuppressAlarm: a mode the sensor lacks is a CONSTRAINT_ERROR, a mode not
// active (sensor quiet, or the mode disabled) an INVALID_IN_STATE, and
// neither changes anything. The bits of a mode the sensor lacks stay 0.
// Without AlarmSuppress there is no SuppressAlarm.
// req: APP-1.8.6.4-003, APP-1.8.6.5-003, APP-1.8.6.6-002, APP-1.8.7.1.2-001, APP-1.8.7.1.2-002
#[test]
fn suppress_alarm_refusals() {
    let mut t = setup(leak(Config::alarms(
        Trigger::StateValue(true),
        mode::VISUAL,
    )));
    assert_eq!(t.rd(FEATURE_MAP), u((feature::VIS | feature::SPRS).into()));
    assert_eq!(t.rd(attr::ALARMS_SUPPORTED), u(1));
    t.sensor(true);
    assert_eq!(t.suppress(mode::AUDIBLE), Status::CONSTRAINT_ERROR);
    assert_eq!(t.suppress(mode::ALL), Status::CONSTRAINT_ERROR);
    assert_eq!(t.modes(), (1, 1, 0));
    assert_eq!(t.enable(0), Status::SUCCESS);
    assert_eq!(t.suppress(mode::VISUAL), Status::INVALID_IN_STATE);
    assert_eq!(t.modes(), (0, 0, 0));
    assert_eq!(t.enable(mode::VISUAL), Status::SUCCESS);
    assert_eq!(t.suppress(mode::VISUAL), Status::SUCCESS);
    assert_eq!(t.modes(), (1, 1, 1));
    assert_eq!(t.enable(mode::ALL), Status::CONSTRAINT_ERROR);
    assert_eq!(t.modes(), (1, 1, 1));

    // Two modes, one disabled: suppressing both is refused whole.
    let mut t = setup(leak(both()));
    t.sensor(true);
    assert_eq!(t.enable(mode::VISUAL), Status::SUCCESS);
    assert_eq!(t.suppress(mode::ALL), Status::INVALID_IN_STATE);
    assert_eq!(t.modes(), (1, 1, 0));

    let mut c = both();
    c.suppress = false;
    let mut t = setup(leak(c));
    assert_eq!(t.rd(FEATURE_MAP), u((feature::VIS | feature::AUD).into()));
    t.sensor(true);
    assert_eq!(t.suppress(mode::VISUAL), Status::UNSUPPORTED_COMMAND);
    assert_eq!(
        t.read(bsc::ID, attr::ALARMS_SUPPRESSED),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    // Without AlarmSuppress the event has no AlarmsSuppressed field.
    assert_eq!(t.events(), vec![(ASC, vec![3])]);
}

// EnableDisableAlarm sets AlarmsEnabled to its field: a mode enabled while
// the sensor is triggered goes active at once; a mode disabled goes
// inactive and unsuppressed; a disabled mode stays inactive when the
// sensor triggers. AlarmsEnabled is kept across a restart.
// req: APP-1.8.6.6-001, APP-1.8.7.1.2-005, APP-1.8.7.1.2-006, APP-1.8.7.1.2-007, APP-1.8.7.1.2-008, APP-1.8.7.1.2-009, APP-1.8.8.1-001
#[test]
fn enable_disable_alarm() {
    let mut t = setup(leak(both()));
    assert_eq!(t.enable(mode::VISUAL), Status::SUCCESS);
    assert_eq!(t.modes(), (1, 0, 0));
    assert_eq!(t.alarms(), vec![alarms(1, 0, 0)]);
    assert!(t.events().is_empty());
    t.sensor(true);
    assert_eq!(t.modes(), (1, 1, 0));
    assert_eq!(t.suppress(mode::VISUAL), Status::SUCCESS);
    assert_eq!(t.enable(mode::ALL), Status::SUCCESS);
    assert_eq!(t.modes(), (3, 3, 1));
    assert_eq!(t.enable(mode::AUDIBLE), Status::SUCCESS);
    assert_eq!(t.modes(), (2, 2, 0));
    assert_eq!(
        t.events(),
        vec![
            (ASC, vec![1, 0]),
            (ASC, vec![1, 1]),
            (ASC, vec![3, 1]),
            (ASC, vec![2, 0]),
        ]
    );
    // A bit outside the bitmap is refused.
    assert_eq!(t.enable(0x04), Status::CONSTRAINT_ERROR);
    assert_eq!(t.modes(), (2, 2, 0));

    // Kept across a restart.
    t.sensor(false);
    let T { w, .. } = t;
    let mut w = w.restart();
    let n = expose(&mut w, leak(both()));
    let now = w.now;
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = support::drbg();
    w.admins[a].join_fabric(&mut d);
    let s = w.case(a, NODE).expect("case");
    let mut t = T { w, a, c: s, n };
    assert_eq!(t.modes(), (2, 0, 0));
    t.sensor(true);
    assert_eq!(t.modes(), (2, 2, 0));
}

// The sensor already triggered at start: the enabled modes are active
// from the first read. A contact sensor alarms while open.
// req: APP-1.8.6.4-001, APP-1.8.6.6-001
#[test]
fn contact_sensor_alarms_while_open() {
    let c = Config::alarms(Trigger::StateValue(false), mode::AUDIBLE);
    let mut t = setup(
        Device::new()
            .with_boolean_state(bs::Config::default())
            .with_boolean_state_configuration(c),
    );
    assert_eq!(t.modes(), (2, 2, 0));
    t.sensor(true);
    assert_eq!(t.modes(), (2, 0, 0));
    t.sensor(false);
    assert_eq!(t.modes(), (2, 2, 0));
}

// On an occupancy sensor the cluster follows Occupancy Sensing: its
// alarms while occupied, and its sensitivity.
// req: APP-1.8.6.4-001, APP-1.8.6.4-002
#[test]
fn occupancy_sensor_alarms_while_occupied() {
    let mut c = Config::alarms(Trigger::Occupied, mode::VISUAL);
    c.sensitivity = Some(Sensitivity {
        levels: 4,
        default: 2,
        serve_default: false,
    });
    let mut t = setup(
        Device::new()
            .with_occupancy(oc::Config::new(oc::feature::PIR))
            .with_boolean_state_configuration(c),
    );
    assert_eq!(t.modes(), (1, 0, 0));
    assert!(t.report(oc::ID, oc::attr::OCCUPANCY, u(1)));
    assert_eq!(t.modes(), (1, 1, 0));
    assert_eq!(t.suppress(mode::VISUAL), Status::SUCCESS);
    assert!(t.report(oc::ID, oc::attr::OCCUPANCY, u(0)));
    assert_eq!(t.modes(), (1, 0, 0));
    assert_eq!(t.rd(attr::CURRENT_SENSITIVITY_LEVEL), u(2));
}

// SensitivityLevel: the levels, the default, the current level written
// within them (else CONSTRAINT_ERROR) and handed to the thing, set at the
// thing too, kept across a restart.
// req: APP-1.8.4-001, APP-1.8.6.1-001, APP-1.8.6.1-002, APP-1.8.6.2-001, APP-1.8.6.2-002, APP-1.8.6.3-001, CORE-9.12.4.2-001
#[test]
fn sensitivity_levels() {
    let c = Config::sensitivity(Trigger::StateValue(true), 3, 1);
    let mut t = setup(leak(c));
    assert_eq!(t.rd(FEATURE_MAP), u(feature::SENSLVL.into()));
    assert_eq!(
        t.attributes()
            .into_iter()
            .filter(|a| *a < 0xF000)
            .collect::<Vec<_>>(),
        vec![0, 1, 2]
    );
    assert_eq!(t.rd(attr::SUPPORTED_SENSITIVITY_LEVELS), u(3));
    assert_eq!(t.rd(attr::DEFAULT_SENSITIVITY_LEVEL), u(1));
    assert_eq!(t.rd(attr::CURRENT_SENSITIVITY_LEVEL), u(1));
    assert_eq!(
        t.wr(attr::CURRENT_SENSITIVITY_LEVEL, u(3)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.wr(attr::CURRENT_SENSITIVITY_LEVEL, u(300)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(t.rd(attr::CURRENT_SENSITIVITY_LEVEL), u(1));
    assert_eq!(t.wr(attr::CURRENT_SENSITIVITY_LEVEL, u(2)), Status::SUCCESS);
    assert_eq!(t.rd(attr::CURRENT_SENSITIVITY_LEVEL), u(2));
    let written: Vec<_> =
        t.w.node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::Written {
                    cluster: bsc::ID,
                    attribute,
                    value,
                } => Some((attribute, value)),
                _ => None,
            })
            .collect();
    assert_eq!(written, vec![(attr::CURRENT_SENSITIVITY_LEVEL, u(2))]);
    assert_eq!(
        t.wr(attr::SUPPORTED_SENSITIVITY_LEVELS, u(5)),
        Status::UNSUPPORTED_WRITE
    );
    // Without alarms there are no alarm attributes or commands.
    assert_eq!(
        t.read(bsc::ID, attr::ALARMS_ACTIVE),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    assert_eq!(t.enable(0), Status::UNSUPPORTED_COMMAND);
    // Set at the thing: 0, the least sensitive.
    assert!(!t.report(bsc::ID, attr::CURRENT_SENSITIVITY_LEVEL, u(3)));
    assert!(t.report(bsc::ID, attr::CURRENT_SENSITIVITY_LEVEL, u(0)));
    assert_eq!(t.rd(attr::CURRENT_SENSITIVITY_LEVEL), u(0));
    let T { w, .. } = t;
    let mut w = w.restart();
    let n = expose(&mut w, leak(c));
    let now = w.now;
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = support::drbg();
    w.admins[a].join_fabric(&mut d);
    let s = w.case(a, NODE).expect("case");
    let mut t = T { w, a, c: s, n };
    assert_eq!(t.rd(attr::CURRENT_SENSITIVITY_LEVEL), u(0));
}

// SensorFault as the thing registers and clears faults, with a
// SensorFault event for each under FaultEvents.
// req: APP-1.8.4.2-001, APP-1.8.4.2-002, APP-1.8.6.8-001, APP-1.8.8.1.2-002, APP-1.8.8.1.2-003, CORE-9.12.4.2-001
#[test]
fn sensor_faults() {
    let mut c = both();
    c.sensor_fault = true;
    c.fault_events = true;
    let mut t = setup(leak(c));
    assert_eq!(
        t.rd(FEATURE_MAP),
        u((feature::VIS | feature::AUD | feature::SPRS | feature::FAULTEV).into())
    );
    assert_eq!(t.rd(attr::SENSOR_FAULT), u(0));
    assert!(t.report(bsc::ID, attr::SENSOR_FAULT, u(bsc::fault::GENERAL.into())));
    assert!(t.report(bsc::ID, attr::SENSOR_FAULT, u(1)));
    assert_eq!(t.rd(attr::SENSOR_FAULT), u(1));
    assert!(!t.report(bsc::ID, attr::SENSOR_FAULT, u(2)));
    assert!(t.report(bsc::ID, attr::SENSOR_FAULT, u(0)));
    assert_eq!(
        t.events(),
        vec![
            (event::SENSOR_FAULT, vec![1]),
            (event::SENSOR_FAULT, vec![0])
        ]
    );
    // SensorFault without FaultEvents: the attribute alone.
    let mut c = both();
    c.sensor_fault = true;
    let mut t = setup(leak(c));
    assert!(t.report(bsc::ID, attr::SENSOR_FAULT, u(1)));
    assert_eq!(t.rd(attr::SENSOR_FAULT), u(1));
    assert!(t.events().is_empty());
}

// On a device that follows its thing's reports the alarm commands go to
// the thing, which reports the modes it took.
// req: APP-1.8.7.1.2-004, APP-1.8.6.5-001, CORE-9.12.4.1-001, CORE-9.12.4.2-001
#[test]
fn a_following_device_reports_its_alarms() {
    let mut t = setup(leak(both()).following_reports());
    assert!(t.report(bsc::ID, attr::ALARMS_ACTIVE, u(3)));
    assert_eq!(t.modes(), (3, 3, 0));
    let (a, c, n) = (t.a, t.c, t.n);
    let f = Value::Structure(vec![Element::new(Tag::Context(0), u(1))]);
    let i =
        t.w.start_invoke_at(a, c, n, bsc::ID, cmd::SUPPRESS_ALARM, f, None);
    let cmds = t.w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    let command = &cmds[0].1;
    assert_eq!(command.effects, vec![Effect::Alarms(alarms(3, 3, 1))]);
    assert_eq!(t.modes(), (3, 3, 0));
    assert!(t.report(bsc::ID, attr::ALARMS_SUPPRESSED, u(1)));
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
    assert_eq!(t.modes(), (3, 3, 1));
    // Refused at once, without the thing.
    assert_eq!(t.suppress(0x04), Status::CONSTRAINT_ERROR);
    assert!(t.w.node.take_commands().is_empty());
    // The thing stops sounding, then alarming; only an active mode is
    // suppressed.
    assert!(t.report(bsc::ID, attr::ALARMS_ACTIVE, u(1)));
    assert!(!t.report(bsc::ID, attr::ALARMS_SUPPRESSED, u(2)));
    assert!(!t.report(bsc::ID, attr::ALARMS_ACTIVE, u(4)));
    assert!(t.report(bsc::ID, attr::ALARMS_ACTIVE, u(0)));
    assert_eq!(t.modes(), (3, 0, 0));
    assert_eq!(
        t.events(),
        vec![
            (ASC, vec![3, 0]),
            (ASC, vec![3, 1]),
            (ASC, vec![1, 1]),
            (ASC, vec![0, 0])
        ]
    );
}

// Configurations the cluster cannot have are refused, as is a trigger
// whose cluster the endpoint lacks.
// req: APP-1.8.4-001, APP-1.8.6.2-002
#[test]
fn bad_configs() {
    let w = World::new(CommissioningFlow::Standard);
    let bad = |c: Config| matches!(w.node.device(leak(c)), Err(DeviceError::Setting(bsc::ID)));
    assert!(!bad(both()));
    assert!(bad(Config::alarms(Trigger::StateValue(true), 0x04)));
    let c = Config {
        suppress: true,
        ..Config::default()
    };
    assert!(bad(c));
    let mut c = Config::alarms(Trigger::StateValue(true), mode::VISUAL);
    c.enabled = Some(mode::ALL);
    assert!(bad(c));
    for (levels, default) in [(1, 0), (11, 0), (3, 3)] {
        assert!(bad(Config::sensitivity(
            Trigger::StateValue(true),
            levels,
            default
        )));
    }
    assert!(!bad(Config::sensitivity(Trigger::StateValue(true), 10, 9)));
    let c = Config {
        fault_events: true,
        ..Config::default()
    };
    assert!(bad(c));
    let lone = |c: Config| {
        w.node
            .device(Device::new().with_boolean_state_configuration(c))
    };
    assert!(matches!(
        lone(Config::alarms(Trigger::Occupied, mode::VISUAL)),
        Err(DeviceError::Setting(bsc::ID))
    ));
    assert!(lone(Config::alarms(Trigger::Nothing, mode::VISUAL)).is_ok());
}

fn identified(state: bool) -> Device {
    Device::new()
        .with_identify(idf::Config {
            identify_type: IdentifyType::VisibleIndicator,
            trigger_effect: false,
        })
        .with_boolean_state(bs::Config {
            change_event: state,
            state: false,
        })
}

fn violations(w: &mut World, d: Device, dt: (u32, u16)) -> Vec<Violation> {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![dt],
        ..Default::default()
    };
    e.clusters.extend(clusters);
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

// The sensor device types that may carry the cluster: contact, occupancy,
// water freeze, water leak and rain. The freeze and rain sensors need
// Identify and Boolean State with its StateChange event.
// req: DEV-7.1.4-T003, DEV-7.3.4-T002, DEV-7.11.4-001, DEV-7.11.4-T001, DEV-7.11.4-T002, DEV-7.11.4-T003, DEV-7.11.5-T001, DEV-7.11.5-T002, DEV-7.12.4-T003, DEV-7.13.4-001, DEV-7.13.4-T001, DEV-7.13.4-T002, DEV-7.13.4-T003, DEV-7.13.5-T001, DEV-7.13.5-T002
#[test]
fn sensor_device_types_with_the_cluster() {
    let mut w = World::new(CommissioningFlow::Standard);
    let cfg = || Config::alarms(Trigger::StateValue(true), mode::ALL);
    for dt in [0x0015, 0x0041, 0x0043, 0x0044] {
        assert_eq!(
            violations(
                &mut w,
                identified(true).with_boolean_state_configuration(cfg()),
                (dt, 2)
            ),
            vec![],
            "{dt:#x}"
        );
        // The cluster is optional.
        assert_eq!(violations(&mut w, identified(true), (dt, 2)), vec![]);
    }
    let occupancy = Device::new()
        .with_identify(idf::Config {
            identify_type: IdentifyType::VisibleIndicator,
            trigger_effect: false,
        })
        .with_occupancy(oc::Config::new(oc::feature::PIR))
        .with_boolean_state_configuration(Config::sensitivity(Trigger::Occupied, 3, 1));
    assert_eq!(violations(&mut w, occupancy, (0x0107, 4)), vec![]);
    for dt in [0x0041, 0x0044] {
        let lacking = Device::new().with_boolean_state(bs::Config {
            change_event: true,
            state: false,
        });
        assert_eq!(
            violations(&mut w, lacking, (dt, 2)),
            vec![Violation::Cluster {
                device_type: dt,
                cluster: 0x0003,
                server: true
            }],
            "{dt:#x}"
        );
        assert_eq!(
            violations(&mut w, identified(false), (dt, 2)),
            vec![
                Violation::Element {
                    device_type: dt,
                    cluster: 0x0045,
                    name: "StateChange"
                },
                Violation::Element {
                    device_type: dt,
                    cluster: 0x0045,
                    name: "ChangeEvent"
                }
            ],
            "{dt:#x}"
        );
        // At revision 1 the ChangeEvent feature was not yet required.
        assert_eq!(
            violations(&mut w, identified(false), (dt, 1)),
            vec![Violation::Element {
                device_type: dt,
                cluster: 0x0045,
                name: "StateChange"
            }],
            "{dt:#x}"
        );
        let mut d = Device::new().with_identify(idf::Config {
            identify_type: IdentifyType::VisibleIndicator,
            trigger_effect: false,
        });
        d = d.with_boolean_state_configuration(Config::alarms(Trigger::Nothing, mode::VISUAL));
        assert_eq!(
            violations(&mut w, d, (dt, 2)),
            vec![Violation::Cluster {
                device_type: dt,
                cluster: 0x0045,
                server: true
            }],
            "{dt:#x}"
        );
    }
}

// A sensor already triggered at start: the thing is told at once to show
// or sound the enabled modes, with no event; after a restart it is told
// again, with the enabled modes kept.
// req: APP-1.8.6.4-001, APP-1.8.6.6-001
#[test]
fn the_thing_is_told_the_alarms_at_start() {
    let c = Config::alarms(Trigger::StateValue(false), mode::ALL);
    let contact = move || {
        Device::new()
            .with_boolean_state(bs::Config::default())
            .with_boolean_state_configuration(c)
    };
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, s) = w.commission(a, NODE);
    let n = expose(&mut w, contact());
    let mut t = T { w, a, c: s, n };
    assert_eq!(t.alarms(), vec![alarms(3, 3, 0)]);
    assert_eq!(t.modes(), (3, 3, 0));
    assert!(t.events().is_empty());
    assert_eq!(t.enable(mode::VISUAL), Status::SUCCESS);
    assert_eq!(t.alarms(), vec![alarms(1, 1, 0)]);

    let T { w, .. } = t;
    let mut w = w.restart();
    let n = expose(&mut w, contact());
    let now = w.now;
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = support::drbg();
    w.admins[a].join_fabric(&mut d);
    let s = w.case(a, NODE).expect("case");
    let mut t = T { w, a, c: s, n };
    assert_eq!(t.alarms().last(), Some(&alarms(1, 1, 0)));
    assert_eq!(t.modes(), (1, 1, 0));
}

// On a device that follows its thing's reports, the modes the thing
// reports are not handed back to it; and when the sensor stops, the modes
// go inactive and unsuppressed even if the thing does not say so.
// req: APP-1.8.6.4-002, APP-1.8.6.5-002, APP-1.8.8.1-001
#[test]
fn a_following_device_clears_its_alarms_when_the_sensor_stops() {
    let mut t = setup(leak(both()).following_reports());
    t.sensor(true);
    assert!(t.report(bsc::ID, attr::ALARMS_ACTIVE, u(3)));
    assert!(t.report(bsc::ID, attr::ALARMS_SUPPRESSED, u(2)));
    assert_eq!(t.modes(), (3, 3, 2));
    assert!(t.alarms().is_empty());
    t.sensor(false);
    assert_eq!(t.modes(), (3, 0, 0));
    assert!(t.alarms().is_empty());
    assert_eq!(
        t.events(),
        vec![(ASC, vec![3, 0]), (ASC, vec![3, 2]), (ASC, vec![0, 0])]
    );
    // The thing confirming it changes nothing more.
    assert!(t.report(bsc::ID, attr::ALARMS_ACTIVE, u(0)));
    assert_eq!(t.events().len(), 3);
}

// The SensorFault event without FaultEvents, where it is optional: the
// feature is not claimed, the event comes all the same; it needs the
// attribute.
// req: APP-1.8.6.8-001, APP-1.8.8.1.2-002, APP-1.8.8.1.2-003
#[test]
fn sensor_fault_event_without_fault_events() {
    let mut c = both();
    c.sensor_fault = true;
    c.fault_event = true;
    let mut t = setup(leak(c));
    assert_eq!(
        t.rd(FEATURE_MAP),
        u((feature::VIS | feature::AUD | feature::SPRS).into())
    );
    assert!(t.report(bsc::ID, attr::SENSOR_FAULT, u(1)));
    assert!(t.report(bsc::ID, attr::SENSOR_FAULT, u(0)));
    assert_eq!(
        t.events(),
        vec![
            (event::SENSOR_FAULT, vec![1]),
            (event::SENSOR_FAULT, vec![0])
        ]
    );
    let w = World::new(CommissioningFlow::Standard);
    let c = Config {
        fault_event: true,
        ..Config::default()
    };
    assert!(matches!(
        w.node.device(leak(c)),
        Err(DeviceError::Setting(bsc::ID))
    ));
}
