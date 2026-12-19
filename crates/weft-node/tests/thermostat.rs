//! Thermostat (App 4.3) and Thermostat User Interface Configuration (App
//! 4.5) on a thermostat endpoint, end to end, with the atomic writes of
//! Presets and Schedules (Core 7.15).

mod support;

use std::time::{Duration, UNIX_EPOCH};

use support::wire::*;
use support::*;
use weft_im::engine::model::Endpoint;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::identify::{self as idf, IdentifyType};
use weft_node::app::thermostat::{
    self as th, Preset, PresetType, ScheduleType, ThermostatEffect, attr, cmd, feature as thf,
    mode, preset_features as pf, scenario, schedule_features as sf, sequence,
};
use weft_node::app::ui_configuration as ui;
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;
const ACCEPTED_COMMAND_LIST: u32 = 0xFFF9;
const GENERATED_COMMAND_LIST: u32 = 0xFFF8;
const ATOMIC_REQUEST: u32 = 0xFE;
const ATOMIC_RESPONSE: u32 = 0xFD;
const BEGIN: u64 = 0;
const COMMIT: u64 = 1;
const ROLLBACK: u64 = 2;

/// 2026-01-01 05:59:30 local time, a Thursday, an hour ahead of UTC.
const UNIX_UTC: u64 = 1_767_225_600 + 5 * 3600 + 59 * 60 + 30 - 3600;
const OFFSET: i32 = 3600;
/// The same instant in epoch-s.
const UTC: u64 = UNIX_UTC - 946_684_800;
const THURSDAY: u64 = 1 << 4;

fn expose(w: &mut World, d: Device) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(0x0301, 4)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(b"thermostat", e, now).unwrap()
}

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

/// A Thermostat (Device Library 9.1): Identify and, the node being
/// Active, Groups.
fn device(c: th::Config) -> Device {
    Device::new()
        .with_identify(idf::Config {
            identify_type: IdentifyType::Display,
            trigger_effect: false,
        })
        .with_groups(false)
        .with_thermostat(c)
        .with_ui_configuration(ui::Config::default())
}

fn setup_with(c: th::Config) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c0) = w.commission(a, NODE);
    let n = expose(&mut w, device(c));
    w.node.take_effects();
    T { w, a, c: c0, n }
}

fn setup() -> T {
    setup_with(limits(th::Config::heat_cool()))
}

fn limits(mut c: th::Config) -> th::Config {
    c.attributes.extend([
        attr::ABS_MIN_HEAT_SETPOINT_LIMIT,
        attr::ABS_MAX_HEAT_SETPOINT_LIMIT,
        attr::ABS_MIN_COOL_SETPOINT_LIMIT,
        attr::ABS_MAX_COOL_SETPOINT_LIMIT,
        attr::MIN_HEAT_SETPOINT_LIMIT,
        attr::MAX_HEAT_SETPOINT_LIMIT,
        attr::MIN_COOL_SETPOINT_LIMIT,
        attr::MAX_COOL_SETPOINT_LIMIT,
        attr::SETPOINT_CHANGE_SOURCE,
        attr::SETPOINT_CHANGE_AMOUNT,
        attr::SETPOINT_CHANGE_SOURCE_TIMESTAMP,
    ]);
    c
}

const A1: &[u8] = &[0xA1];
const A2: &[u8] = &[0xA2];

/// Presets: Occupied (named, two) and Unoccupied (one) and UserDefined.
fn with_presets(mut c: th::Config) -> th::Config {
    c.features |= thf::PRES;
    c.presets = Some(th::Presets {
        types: vec![
            PresetType {
                scenario: scenario::OCCUPIED,
                number: 2,
                features: pf::SUPPORTS_NAMES,
            },
            PresetType {
                scenario: scenario::UNOCCUPIED,
                number: 1,
                features: 0,
            },
            PresetType {
                scenario: scenario::USER_DEFINED,
                number: 2,
                features: pf::SUPPORTS_NAMES,
            },
        ],
        number: 4,
        presets: vec![
            Preset {
                handle: Some(A1.to_vec()),
                scenario: scenario::OCCUPIED,
                name: None,
                cooling: Some(2500),
                heating: Some(2100),
                built_in: true,
            },
            Preset {
                handle: Some(A2.to_vec()),
                scenario: scenario::UNOCCUPIED,
                name: None,
                cooling: Some(2800),
                heating: Some(1700),
                built_in: false,
            },
        ],
    });
    c
}

fn with_schedules(mut c: th::Config) -> th::Config {
    c.features |= thf::MSCH;
    c.schedules = Some(th::Schedules {
        types: vec![
            ScheduleType {
                system_mode: mode::HEAT,
                number: 2,
                features: sf::SUPPORTS_PRESETS | sf::SUPPORTS_SETPOINTS | sf::SUPPORTS_NAMES,
            },
            ScheduleType {
                system_mode: mode::COOL,
                number: 1,
                features: sf::SUPPORTS_SETPOINTS,
            },
        ],
        number: 2,
        transitions: 4,
        per_day: Some(2),
        schedules: Vec::new(),
    });
    c
}

fn s(v: i64) -> Value {
    Value::Signed(v)
}

fn int(v: &Value) -> i64 {
    match v {
        Value::Signed(n) => *n,
        Value::Unsigned(n) => *n as i64,
        v => panic!("integer: {v:?}"),
    }
}

fn arr(v: Vec<Value>) -> Value {
    Value::Array(v.into_iter().map(Element::anonymous).collect())
}

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

fn entries(v: &Value) -> Vec<Value> {
    match v {
        Value::Array(m) => m.iter().map(|e| e.value.clone()).collect(),
        v => panic!("list: {v:?}"),
    }
}

/// A PresetStruct as a client writes it.
fn preset(
    handle: Option<&[u8]>,
    sc: u8,
    name: Option<&str>,
    cool: i64,
    heat: i64,
    built_in: Option<bool>,
) -> Value {
    Value::Structure(vec![
        ctx(0, handle.map_or(Value::Null, b)),
        ctx(1, u(sc.into())),
        ctx(2, name.map_or(Value::Null, |n| Value::Utf8(n.into()))),
        ctx(3, s(cool)),
        ctx(4, s(heat)),
        ctx(5, built_in.map_or(Value::Null, Value::Bool)),
    ])
}

fn a1() -> Value {
    preset(Some(A1), scenario::OCCUPIED, None, 2500, 2100, None)
}

fn a2() -> Value {
    preset(Some(A2), scenario::UNOCCUPIED, None, 2800, 1700, None)
}

/// A ScheduleTransitionStruct with a heating setpoint.
fn heat_at(days: u64, time: u64, heat: i64) -> Value {
    Value::Structure(vec![ctx(0, u(days)), ctx(1, u(time)), ctx(5, s(heat))])
}

fn schedule(handle: Option<&[u8]>, m: u8, transitions: Vec<Value>, extra: Vec<Element>) -> Value {
    let mut v = vec![ctx(0, handle.map_or(Value::Null, b)), ctx(1, u(m.into()))];
    v.extend(extra);
    v.push(ctx(4, arr(transitions)));
    v.push(ctx(5, Value::Null));
    Value::Structure(v)
}

impl T {
    fn read(&mut self, at: u32) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, th::ID, at).expect("readable")
    }

    fn read_as(&mut self, a: usize, c: SessionHandle, at: u32) -> Value {
        let n = self.n;
        self.w.read_at(a, c, n, th::ID, at).expect("readable")
    }

    fn get(&mut self, at: u32) -> i64 {
        int(&self.read(at))
    }

    fn write(&mut self, at: u32, v: Value) -> Status {
        let (a, c) = (self.a, self.c);
        self.write_as(a, c, at, v)
    }

    fn write_as(&mut self, a: usize, c: SessionHandle, at: u32, v: Value) -> Status {
        let n = self.n;
        self.w
            .write(a, c, AttributePath::new(n, th::ID, at), v)
            .unwrap()[0]
    }

    fn invoke_as(
        &mut self,
        a: usize,
        c: SessionHandle,
        id: u32,
        f: Value,
    ) -> Result<(u32, Value), StatusIB> {
        let n = self.n;
        let answer = match id {
            ATOMIC_REQUEST => Some(ATOMIC_RESPONSE),
            cmd::ADD_THERMOSTAT_SUGGESTION => Some(cmd::ADD_THERMOSTAT_SUGGESTION_RESPONSE),
            _ => None,
        };
        let r = self
            .w
            .invoke_at(a, c, n, th::ID, id, f, answer)
            .expect("a response");
        response(&r)
    }

    fn invoke(&mut self, id: u32, f: Value) -> Status {
        let (a, c) = (self.a, self.c);
        match self.invoke_as(a, c, id, f) {
            Ok(_) => Status::SUCCESS,
            Err(s) => s.status,
        }
    }

    /// AtomicRequest: the AtomicResponse's status, statuses and timeout,
    /// or the status of a failed invoke.
    fn atomic_as(
        &mut self,
        a: usize,
        c: SessionHandle,
        kind: u64,
        attrs: &[u32],
        timeout: Option<u64>,
    ) -> Result<Answer, Status> {
        let mut f = vec![
            (0, u(kind)),
            (1, arr(attrs.iter().map(|&a| u(a.into())).collect())),
        ];
        if let Some(t) = timeout {
            f.push((2, u(t)));
        }
        let (id, v) = self
            .invoke_as(a, c, ATOMIC_REQUEST, fields(&f))
            .map_err(|s| s.status)?;
        assert_eq!(id, ATOMIC_RESPONSE);
        let st = int(field(&v, 0).unwrap()) as u8;
        let list = entries(field(&v, 1).unwrap())
            .iter()
            .map(|e| {
                (
                    int(field(e, 0).unwrap()) as u32,
                    int(field(e, 1).unwrap()) as u8,
                )
            })
            .collect();
        Ok((st, list, field(&v, 2).map(|t| int(t) as u64)))
    }

    fn atomic(&mut self, kind: u64, attrs: &[u32], timeout: Option<u64>) -> Result<Answer, Status> {
        let (a, c) = (self.a, self.c);
        self.atomic_as(a, c, kind, attrs, timeout)
    }

    fn begin(&mut self, attrs: &[u32]) {
        assert_eq!(self.atomic(BEGIN, attrs, Some(10_000)).unwrap().0, 0);
    }

    fn commit(&mut self, attrs: &[u32]) -> (u8, Vec<(u32, u8)>) {
        let (st, l, _) = self.atomic(COMMIT, attrs, None).unwrap();
        (st, l)
    }

    /// Writes the presets in one atomic write; the commit's status.
    fn set_presets(&mut self, p: Vec<Value>) -> u8 {
        self.begin(&[attr::PRESETS]);
        assert_eq!(self.write(attr::PRESETS, arr(p)), Status::SUCCESS);
        self.commit(&[attr::PRESETS]).0
    }

    fn ms(&mut self, ms: u64) {
        self.w.advance(Duration::from_millis(ms));
    }

    fn report(&mut self, at: u32, v: Value) {
        let now = self.w.now;
        self.w
            .node
            .report_attribute(b"thermostat", th::ID, at, v, now)
            .unwrap();
    }

    fn clock(&mut self) {
        let now = self.w.now;
        let utc = UNIX_EPOCH + Duration::from_secs(UNIX_UTC);
        self.w
            .node
            .set_wall_clock(Some((utc, OFFSET)), now)
            .unwrap();
    }

    fn effects(&mut self) -> Vec<ThermostatEffect> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::Thermostat(t) => Some(t),
                _ => None,
            })
            .collect()
    }

    fn heat(&mut self) -> i64 {
        self.get(attr::OCCUPIED_HEATING_SETPOINT)
    }

    fn cool(&mut self) -> i64 {
        self.get(attr::OCCUPIED_COOLING_SETPOINT)
    }

    /// A second client on the fabric, with a privilege on the node.
    fn client(&mut self, privilege: u64, others: &[(u64, u64)]) -> (usize, SessionHandle) {
        let b = self.w.admin();
        let mut d = drbg();
        self.w.admins[b].join_fabric(&mut d);
        let node = self.w.admins[b].node_id;
        let entry = |p: u64, n: u64| {
            Value::Structure(vec![
                ctx(1, u(p)),
                ctx(2, u(2)),
                ctx(3, arr(vec![u(n)])),
                ctx(4, Value::Null),
            ])
        };
        let mut acl = vec![entry(5, ADMIN), entry(privilege, node)];
        acl.extend(others.iter().map(|&(p, n)| entry(p, n)));
        let (a, c) = (self.a, self.c);
        let st = self
            .w
            .write(a, c, AttributePath::new(0, 0x001F, 0), arr(acl))
            .unwrap();
        assert!(st.iter().all(|s| *s == Status::SUCCESS), "{st:?}");
        let cb = self.w.case(b, NODE).expect("CASE");
        (b, cb)
    }
}

/// An AtomicResponse: its status, the attribute statuses and the timeout.
type Answer = (u8, Vec<(u32, u8)>, Option<u64>);

fn has(list: &Value, id: u32) -> bool {
    entries(list).iter().any(|v| int(v) == i64::from(id))
}

// The cluster as configured: its revision, features, attributes,
// commands and fallbacks.
// req: APP-4.3.1-001, APP-4.3.4-001, APP-4.3.11.5-001, APP-4.3.11.6-001, APP-4.3.11.7-001, APP-4.3.11.8-001, APP-4.3.11.19-001, APP-4.3.11.21-001, APP-4.3.11.22-001, APP-4.3.11.44-001, APP-4.3.11.42-001, APP-4.3.11.42-002, APP-4.3.11.42-003, APP-4.3.11.42-004, CORE-7.13.4-004, CORE-7.13.5-004, CORE-7.13.7-001, CORE-7.13.8-001, CORE-7.7.11-001
#[test]
fn the_cluster_as_configured() {
    let mut t = setup_with(with_presets(limits(th::Config::heat_cool())));
    assert_eq!(t.get(CLUSTER_REVISION), 11);
    assert_eq!(
        t.get(FEATURE_MAP),
        i64::from(thf::HEAT | thf::COOL | thf::AUTO | thf::OCC | thf::PRES)
    );
    let list = t.read(ATTRIBUTE_LIST);
    for a in [
        attr::LOCAL_TEMPERATURE,
        attr::OCCUPANCY,
        attr::OCCUPIED_HEATING_SETPOINT,
        attr::UNOCCUPIED_COOLING_SETPOINT,
        attr::MIN_SETPOINT_DEAD_BAND,
        attr::PRESETS,
        attr::ACTIVE_PRESET_HANDLE,
    ] {
        assert!(has(&list, a), "{a:#x}");
    }
    for a in [
        attr::SCHEDULES,
        attr::OUTDOOR_TEMPERATURE,
        attr::THERMOSTAT_SUGGESTIONS,
    ] {
        assert!(!has(&list, a), "{a:#x}");
    }
    let accepted = t.read(ACCEPTED_COMMAND_LIST);
    for c in [
        cmd::SETPOINT_RAISE_LOWER,
        cmd::SET_ACTIVE_PRESET_REQUEST,
        ATOMIC_REQUEST,
    ] {
        assert!(has(&accepted, c));
    }
    assert!(!has(&accepted, cmd::SET_ACTIVE_SCHEDULE_REQUEST));
    assert!(has(&t.read(GENERATED_COMMAND_LIST), ATOMIC_RESPONSE));
    assert_eq!(t.get(attr::ABS_MIN_HEAT_SETPOINT_LIMIT), 700);
    assert_eq!(t.get(attr::ABS_MAX_HEAT_SETPOINT_LIMIT), 3000);
    assert_eq!(t.get(attr::ABS_MIN_COOL_SETPOINT_LIMIT), 1600);
    assert_eq!(t.get(attr::ABS_MAX_COOL_SETPOINT_LIMIT), 3200);
    assert_eq!(t.get(attr::MIN_HEAT_SETPOINT_LIMIT), 700);
    assert_eq!(t.heat(), 2000);
    assert_eq!(t.cool(), 2600);
    assert_eq!(t.get(attr::MIN_SETPOINT_DEAD_BAND), 20);
    assert_eq!(
        t.get(attr::CONTROL_SEQUENCE_OF_OPERATION),
        i64::from(sequence::COOLING_AND_HEATING)
    );
    assert_eq!(t.get(attr::SYSTEM_MODE), i64::from(mode::AUTO));
    assert_eq!(t.get(attr::NUMBER_OF_PRESETS), 4);
    let types = entries(&t.read(attr::PRESET_TYPES));
    assert_eq!(types.len(), 3);
    assert_eq!(int(field(&types[0], 0).unwrap()), 1);
    assert_eq!(int(field(&types[0], 2).unwrap()), 2);
    assert_eq!(t.read(attr::ACTIVE_PRESET_HANDLE), Value::Null);
}

// The configurations App 4.3 refuses.
// req: APP-4.3.6-003, APP-4.3.11.42-002, APP-4.3.11.43-002, APP-4.3.11.43-004
#[test]
fn configurations_out_of_bounds() {
    let w = World::new(CommissioningFlow::Standard);
    let bad = |c: th::Config| w.node.device(Device::new().with_thermostat(c)).is_err();
    let mut c = th::Config::heat_cool();
    c.features &= !thf::HEAT;
    assert!(bad(c), "AUTO needs HEAT");
    let mut c = th::Config::heat_cool();
    c.abs_heat = (700, 3100);
    assert!(bad(c), "the deadband between the absolute limits");
    let mut c = th::Config::heat_cool();
    c.features |= thf::TEVT;
    // Events is provisional: only with the cargo feature.
    assert_eq!(bad(c), !cfg!(feature = "provisional"));
    let mut c = with_presets(th::Config::heat_cool());
    c.presets.as_mut().unwrap().types.clear();
    assert!(bad(c));
    let mut c = with_schedules(th::Config::heat_cool());
    let s = c.schedules.as_mut().unwrap();
    s.types.push(s.types[0]);
    assert!(bad(c));
    let mut c = th::Config::heating();
    c.system_mode = mode::COOL;
    assert!(bad(c));
    assert!(!bad(th::Config::heating()));
}

// A thing that applies the calibration itself reports the Calculated
// Local Temperature: it is shown as reported, a write goes to the thing,
// and the calibration it applied is reported back.
// req: CORE-9.12.4.1-001, CORE-9.12.4.2-001, APP-4.3.11.10-001
#[test]
fn calibration_kept_by_the_thing() {
    let mut c = th::Config::heat_cool();
    c.attributes.insert(attr::LOCAL_TEMPERATURE_CALIBRATION);
    c.calibration = (-25, 25);
    c.calibrated_by_thing = true;
    let mut t = setup_with(c);
    t.report(attr::LOCAL_TEMPERATURE, s(2100));
    assert_eq!(
        t.write(attr::LOCAL_TEMPERATURE_CALIBRATION, s(15)),
        Status::SUCCESS
    );
    assert!(t.w.node.take_effects().iter().any(|(_, e)| matches!(
        e,
        Effect::Written {
            cluster: th::ID,
            attribute: attr::LOCAL_TEMPERATURE_CALIBRATION,
            value: Value::Signed(15),
        }
    )));
    assert_eq!(t.get(attr::LOCAL_TEMPERATURE), 2100);
    // The thing applied 10 and now reports 22.0 °C.
    t.report(attr::LOCAL_TEMPERATURE_CALIBRATION, s(10));
    t.report(attr::LOCAL_TEMPERATURE, s(2200));
    assert_eq!(t.get(attr::LOCAL_TEMPERATURE_CALIBRATION), 10);
    assert_eq!(t.get(attr::LOCAL_TEMPERATURE), 2200);
    let now = t.w.now;
    assert!(
        t.w.node
            .report_attribute(
                b"thermostat",
                th::ID,
                attr::LOCAL_TEMPERATURE_CALIBRATION,
                s(30),
                now
            )
            .is_err()
    );
    assert_eq!(t.get(attr::LOCAL_TEMPERATURE_CALIBRATION), 10);
}

// LocalTemperature is the measured temperature with the calibration, or
// null; with LTNE always null.
// req: APP-4.3.11.1-001, APP-4.3.11.1-002, APP-4.3.11.1-003, APP-4.3.11.2-001, APP-4.3.11.2-002, APP-4.3.11.2-003, APP-4.3.11.2-004, APP-4.3.11.10-001, APP-4.3.11.10-002, APP-4.3.11.3-001, APP-4.3.11.20-001, APP-4.3.11.20-002, APP-4.3.11.20-003, APP-4.3.5-001, APP-4.3.5-003
#[test]
fn local_temperature() {
    let mut c = th::Config::heat_cool();
    c.attributes.extend([
        attr::LOCAL_TEMPERATURE_CALIBRATION,
        attr::OUTDOOR_TEMPERATURE,
        attr::REMOTE_SENSING,
    ]);
    c.calibration = (-25, 25);
    let mut t = setup_with(c);
    assert_eq!(t.read(attr::LOCAL_TEMPERATURE), Value::Null);
    t.report(attr::LOCAL_TEMPERATURE, s(2100));
    assert_eq!(t.get(attr::LOCAL_TEMPERATURE), 2100);
    assert_eq!(
        t.write(attr::LOCAL_TEMPERATURE_CALIBRATION, s(15)),
        Status::SUCCESS
    );
    assert_eq!(t.get(attr::LOCAL_TEMPERATURE), 2250);
    // Beyond what the thermostat supports: the limit, with SUCCESS.
    assert_eq!(
        t.write(attr::LOCAL_TEMPERATURE_CALIBRATION, s(-60)),
        Status::SUCCESS
    );
    assert_eq!(t.get(attr::LOCAL_TEMPERATURE_CALIBRATION), -25);
    assert_eq!(t.get(attr::LOCAL_TEMPERATURE), 1850);
    t.report(attr::LOCAL_TEMPERATURE, Value::Null);
    assert_eq!(t.read(attr::LOCAL_TEMPERATURE), Value::Null);
    t.report(attr::OUTDOOR_TEMPERATURE, s(-350));
    assert_eq!(t.get(attr::OUTDOOR_TEMPERATURE), -350);
    assert_eq!(t.write(attr::REMOTE_SENSING, u(3)), Status::SUCCESS);
    assert_eq!(t.get(attr::REMOTE_SENSING), 3);

    let mut c = th::Config::heat_cool();
    c.features |= thf::LTNE;
    c.attributes
        .extend([attr::REMOTE_SENSING, attr::LOCAL_TEMPERATURE_CALIBRATION]);
    assert!(
        World::new(CommissioningFlow::Standard)
            .node
            .device(Device::new().with_thermostat(c.clone()))
            .is_err(),
        "no calibration with LTNE"
    );
    c.attributes.remove(&attr::LOCAL_TEMPERATURE_CALIBRATION);
    let mut t = setup_with(c);
    t.report(attr::LOCAL_TEMPERATURE, s(2100));
    assert_eq!(t.read(attr::LOCAL_TEMPERATURE), Value::Null);
    assert_eq!(
        t.write(attr::REMOTE_SENSING, u(1)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(t.write(attr::REMOTE_SENSING, u(4)), Status::SUCCESS);
    assert_eq!(t.get(attr::REMOTE_SENSING), 4);
}

// Setpoints keep within the limits and the deadband; a limit moves the
// setpoints by the least amount or is refused.
// req: APP-4.3.6-001, APP-4.3.6-002, APP-4.3.6-003, APP-4.3.6-004, APP-4.3.6-005, APP-4.3.11.11-001, APP-4.3.11.11-002, APP-4.3.11.11-003, APP-4.3.11.12-001, APP-4.3.11.12-002, APP-4.3.11.12-003, APP-4.3.11.13-001, APP-4.3.11.13-002, APP-4.3.11.13-003, APP-4.3.11.14-001, APP-4.3.11.14-002, APP-4.3.11.14-003, APP-4.3.11.15-001, APP-4.3.11.15-002, APP-4.3.11.15-003, APP-4.3.11.16-001, APP-4.3.11.16-002, APP-4.3.11.16-003, APP-4.3.11.17-001, APP-4.3.11.17-002, APP-4.3.11.17-003, APP-4.3.11.18-001, APP-4.3.11.18-002, APP-4.3.11.18-003, APP-4.3.11.19-002, APP-4.3.11.21-002, CORE-13.6.11-003
#[test]
fn setpoint_limits_and_deadband() {
    let mut t = setup();
    assert_eq!(
        t.write(attr::OCCUPIED_COOLING_SETPOINT, s(3300)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.write(attr::OCCUPIED_HEATING_SETPOINT, s(600)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.write(attr::OCCUPIED_HEATING_SETPOINT, s(2500)),
        Status::SUCCESS
    );
    assert_eq!((t.heat(), t.cool()), (2500, 2700));
    assert_eq!(
        t.write(attr::OCCUPIED_COOLING_SETPOINT, s(2200)),
        Status::SUCCESS
    );
    assert_eq!((t.heat(), t.cool()), (2000, 2200));
    assert_eq!(
        t.write(attr::UNOCCUPIED_HEATING_SETPOINT, s(2600)),
        Status::SUCCESS
    );
    assert_eq!(t.get(attr::UNOCCUPIED_COOLING_SETPOINT), 2800);
    assert_eq!(
        t.write(attr::UNOCCUPIED_COOLING_SETPOINT, s(1700)),
        Status::SUCCESS
    );
    assert_eq!(t.get(attr::UNOCCUPIED_HEATING_SETPOINT), 1500);
    // The deadband is in tenths of a degree: 2.0 °C. A limit that breaks
    // it is refused.
    assert_eq!(
        t.write(attr::MIN_HEAT_SETPOINT_LIMIT, s(1500)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.write(attr::MIN_HEAT_SETPOINT_LIMIT, s(1400)),
        Status::SUCCESS
    );
    assert_eq!(
        t.write(attr::OCCUPIED_COOLING_SETPOINT, s(1600)),
        Status::SUCCESS
    );
    assert_eq!((t.heat(), t.cool()), (1400, 1600));
    assert_eq!(
        t.write(attr::OCCUPIED_COOLING_SETPOINT, s(1500)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.write(attr::OCCUPIED_HEATING_SETPOINT, s(3000)),
        Status::SUCCESS
    );
    assert_eq!((t.heat(), t.cool()), (3000, 3200));
    // A limit that conflicts with the setpoints moves them; one the other
    // limits refuse is a constraint error.
    assert_eq!(
        t.write(attr::MAX_COOL_SETPOINT_LIMIT, s(3100)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.write(attr::MAX_HEAT_SETPOINT_LIMIT, s(2800)),
        Status::SUCCESS
    );
    assert_eq!(t.heat(), 2800);
    assert_eq!(
        t.write(attr::MAX_COOL_SETPOINT_LIMIT, s(3000)),
        Status::SUCCESS
    );
    assert_eq!((t.heat(), t.cool()), (2800, 3000));
    assert_eq!(
        t.write(attr::MIN_COOL_SETPOINT_LIMIT, s(3100)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.write(attr::MIN_HEAT_SETPOINT_LIMIT, s(600)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.write(attr::MIN_HEAT_SETPOINT_LIMIT, s(2000)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.write(attr::MIN_COOL_SETPOINT_LIMIT, s(2300)),
        Status::SUCCESS
    );
    assert_eq!(t.get(attr::UNOCCUPIED_COOLING_SETPOINT), 2300);
    assert_eq!(
        t.write(attr::MIN_HEAT_SETPOINT_LIMIT, s(2000)),
        Status::SUCCESS
    );
    assert_eq!(t.get(attr::UNOCCUPIED_HEATING_SETPOINT), 2000);
    assert_eq!(t.get(attr::UNOCCUPIED_COOLING_SETPOINT), 2300);
    // MinSetpointDeadBand and ControlSequenceOfOperation ignore writes.
    assert_eq!(
        t.write(attr::MIN_SETPOINT_DEAD_BAND, s(50)),
        Status::SUCCESS
    );
    assert_eq!(t.get(attr::MIN_SETPOINT_DEAD_BAND), 20);
    assert_eq!(
        t.write(attr::CONTROL_SEQUENCE_OF_OPERATION, u(2)),
        Status::SUCCESS
    );
    assert_eq!(t.get(attr::CONTROL_SEQUENCE_OF_OPERATION), 4);
    // Without AUTO there is no deadband.
    let mut c = limits(th::Config::heat_cool());
    c.features &= !thf::AUTO;
    c.system_mode = mode::HEAT;
    let mut t = setup_with(c);
    assert_eq!(
        t.write(attr::OCCUPIED_HEATING_SETPOINT, s(2600)),
        Status::SUCCESS
    );
    assert_eq!((t.heat(), t.cool()), (2600, 2600));
}

// The setpoints and SystemMode go to the application, whatever changed
// them but the application itself; a change records its source.
// req: APP-4.3.11.30-001, APP-4.3.11.31-001, APP-4.3.11.31-002, APP-4.3.11.32-001, APP-4.3.11.11-004, APP-4.3.11.12-004
#[test]
fn setpoints_go_to_the_thing() {
    let mut t = setup();
    t.clock();
    assert_eq!(
        t.write(attr::OCCUPIED_HEATING_SETPOINT, s(2100)),
        Status::SUCCESS
    );
    let e = t.effects();
    assert_eq!(
        e,
        [ThermostatEffect {
            system_mode: mode::AUTO,
            occupied_heating: Some(2100),
            occupied_cooling: Some(2600),
            unoccupied_heating: Some(2000),
            unoccupied_cooling: Some(2600),
        }]
    );
    assert_eq!(t.get(attr::SETPOINT_CHANGE_SOURCE), 2);
    assert_eq!(t.get(attr::SETPOINT_CHANGE_AMOUNT), 100);
    assert_eq!(t.get(attr::SETPOINT_CHANGE_SOURCE_TIMESTAMP), UTC as i64);
    // Changed at the thermostat: Manual, and not told back.
    t.report(attr::OCCUPIED_COOLING_SETPOINT, s(2400));
    assert!(t.effects().is_empty());
    assert_eq!(t.cool(), 2400);
    assert_eq!(t.get(attr::SETPOINT_CHANGE_SOURCE), 0);
    assert_eq!(t.get(attr::SETPOINT_CHANGE_AMOUNT), -200);
    // Writes the thing should keep reach it as they are.
    assert_eq!(
        t.write(attr::SYSTEM_MODE, u(mode::COOL.into())),
        Status::SUCCESS
    );
    let e = t.effects();
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].system_mode, mode::COOL);
}

// SystemMode is limited by the features and ControlSequenceOfOperation.
// req: APP-4.3.11.22-001, APP-4.3.11.22-002, APP-4.3.10.1.4-007, APP-4.3.10.1.4-008, APP-4.3.11.23-001
#[test]
fn system_mode() {
    let mut c = th::Config::heat_cool();
    c.attributes.insert(attr::THERMOSTAT_RUNNING_MODE);
    let mut t = setup_with(c);
    for m in [
        mode::OFF,
        mode::COOL,
        mode::HEAT,
        mode::EMERGENCY_HEAT,
        mode::FAN_ONLY,
    ] {
        assert_eq!(t.write(attr::SYSTEM_MODE, u(m.into())), Status::SUCCESS);
        assert_eq!(t.get(attr::SYSTEM_MODE), i64::from(m));
    }
    assert_eq!(t.write(attr::SYSTEM_MODE, u(2)), Status::CONSTRAINT_ERROR);
    t.report(attr::THERMOSTAT_RUNNING_MODE, u(3));
    assert_eq!(t.get(attr::THERMOSTAT_RUNNING_MODE), 3);

    let mut t = setup_with(th::Config::heating());
    assert_eq!(
        t.write(attr::SYSTEM_MODE, u(mode::COOL.into())),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.write(attr::SYSTEM_MODE, u(mode::AUTO.into())),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.write(attr::SYSTEM_MODE, u(mode::OFF.into())),
        Status::SUCCESS
    );

    let mut c = th::Config::heat_cool();
    c.features &= !thf::AUTO;
    c.control_sequence = sequence::COOLING_ONLY;
    c.system_mode = mode::COOL;
    let mut t = setup_with(c);
    assert_eq!(
        t.write(attr::SYSTEM_MODE, u(mode::HEAT.into())),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.write(attr::SYSTEM_MODE, u(mode::EMERGENCY_HEAT.into())),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.write(attr::SYSTEM_MODE, u(mode::PRECOOLING.into())),
        Status::SUCCESS
    );
}

// SetpointRaiseLower moves the setpoints in use, clamped to the limits,
// keeping the deadband.
// req: APP-4.3.12.1.1-001, APP-4.3.12.1.1.1-001, APP-4.3.12.1.1.1-002, APP-4.3.12.1.1.2-001, APP-4.3.12.1.1.2-002, APP-4.3.12.1.1.3-001, APP-4.3.12.1.1.3-002, APP-4.3.12.1.1.3-003, APP-4.3.12.1.1.3-004, APP-4.3.11.4-001, APP-4.3.11.13-004, APP-4.3.11.14-004, APP-4.3.10.1.4-002
#[test]
fn setpoint_raise_lower() {
    let mut t = setup();
    let rl = |t: &mut T, m: u64, a: i64| {
        t.invoke(cmd::SETPOINT_RAISE_LOWER, fields(&[(0, u(m)), (1, s(a))]))
    };
    assert_eq!(rl(&mut t, 0, 5), Status::SUCCESS);
    assert_eq!(t.heat(), 2050);
    assert_eq!(rl(&mut t, 0, 40), Status::SUCCESS);
    assert_eq!((t.heat(), t.cool()), (2450, 2650));
    assert_eq!(rl(&mut t, 1, -20), Status::SUCCESS);
    assert_eq!((t.heat(), t.cool()), (2250, 2450));
    assert_eq!(rl(&mut t, 2, 100), Status::SUCCESS);
    assert_eq!((t.heat(), t.cool()), (3000, 3200));
    assert_eq!(rl(&mut t, 2, -127), Status::SUCCESS);
    assert_eq!((t.heat(), t.cool()), (1730, 1930));
    // Unoccupied: the unoccupied setpoints.
    t.report(attr::OCCUPANCY, u(0));
    assert_eq!(t.get(attr::OCCUPANCY), 0);
    assert_eq!(rl(&mut t, 0, -10), Status::SUCCESS);
    assert_eq!(t.get(attr::UNOCCUPIED_HEATING_SETPOINT), 1900);
    assert_eq!(t.heat(), 1730);

    let mut t = setup_with(th::Config::heating());
    assert_eq!(rl(&mut t, 1, 10), Status::INVALID_COMMAND);
    assert_eq!(rl(&mut t, 2, 10), Status::SUCCESS);
    assert_eq!(t.heat(), 2100);
    let mut c = th::Config::heat_cool();
    c.features = thf::COOL;
    c.control_sequence = sequence::COOLING_ONLY;
    c.system_mode = mode::COOL;
    let mut t = setup_with(c);
    assert_eq!(rl(&mut t, 0, 10), Status::INVALID_COMMAND);
    assert_eq!(rl(&mut t, 2, 10), Status::SUCCESS);
    assert_eq!(t.cool(), 2700);
}

// EmergencyHeatDelta turns Heat to EmergencyHeat until the setpoint is
// reached.
// req: APP-4.3.11.33-001, APP-4.3.11.33-002
#[test]
fn emergency_heat() {
    let mut c = th::Config::heating();
    c.attributes.insert(attr::EMERGENCY_HEAT_DELTA);
    let mut t = setup_with(c);
    assert_eq!(t.get(attr::EMERGENCY_HEAT_DELTA), 255);
    assert_eq!(t.write(attr::EMERGENCY_HEAT_DELTA, u(20)), Status::SUCCESS);
    t.report(attr::LOCAL_TEMPERATURE, s(1900));
    assert_eq!(t.get(attr::SYSTEM_MODE), i64::from(mode::HEAT));
    t.w.node.take_effects();
    t.report(attr::LOCAL_TEMPERATURE, s(1700));
    assert_eq!(t.get(attr::SYSTEM_MODE), i64::from(mode::EMERGENCY_HEAT));
    assert_eq!(t.effects()[0].system_mode, mode::EMERGENCY_HEAT);
    t.report(attr::LOCAL_TEMPERATURE, s(1950));
    assert_eq!(t.get(attr::SYSTEM_MODE), i64::from(mode::EMERGENCY_HEAT));
    t.report(attr::LOCAL_TEMPERATURE, s(2000));
    assert_eq!(t.get(attr::SYSTEM_MODE), i64::from(mode::HEAT));
    assert_eq!(t.effects()[0].system_mode, mode::HEAT);
}

// The running state and the AC attributes.
// req: APP-4.3.11.29-001, APP-4.3.11.29-002, APP-4.3.11.34-001, APP-4.3.11.35-001, APP-4.3.11.36-001, APP-4.3.11.37-001, APP-4.3.11.38-001, APP-4.3.11.39-001, APP-4.3.11.40-001, APP-4.3.11.41-001
#[test]
fn running_state_and_ac() {
    let mut c = th::Config::heat_cool();
    c.attributes.extend([
        attr::THERMOSTAT_RUNNING_STATE,
        attr::AC_TYPE,
        attr::AC_CAPACITY,
        attr::AC_REFRIGERANT_TYPE,
        attr::AC_COMPRESSOR_TYPE,
        attr::AC_ERROR_CODE,
        attr::AC_LOUVER_POSITION,
        attr::AC_COIL_TEMPERATURE,
        attr::AC_CAPACITY_FORMAT,
    ]);
    let mut t = setup_with(c);
    assert_eq!(t.get(attr::THERMOSTAT_RUNNING_STATE), 0);
    t.report(attr::THERMOSTAT_RUNNING_STATE, u(0b101));
    assert_eq!(t.get(attr::THERMOSTAT_RUNNING_STATE), 5);
    assert_eq!(t.write(attr::AC_TYPE, u(4)), Status::SUCCESS);
    assert_eq!(t.write(attr::AC_TYPE, u(5)), Status::CONSTRAINT_ERROR);
    assert_eq!(t.write(attr::AC_CAPACITY, u(12000)), Status::SUCCESS);
    assert_eq!(t.write(attr::AC_REFRIGERANT_TYPE, u(2)), Status::SUCCESS);
    assert_eq!(t.write(attr::AC_COMPRESSOR_TYPE, u(3)), Status::SUCCESS);
    assert_eq!(
        t.write(attr::AC_LOUVER_POSITION, u(0)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(t.write(attr::AC_LOUVER_POSITION, u(4)), Status::SUCCESS);
    assert_eq!(t.write(attr::AC_CAPACITY_FORMAT, u(0)), Status::SUCCESS);
    assert_eq!(t.write(attr::AC_ERROR_CODE, u(0b11)), Status::SUCCESS);
    assert_eq!(
        t.write(attr::AC_ERROR_CODE, u(1 << 5)),
        Status::CONSTRAINT_ERROR
    );
    t.report(attr::AC_ERROR_CODE, u(0b10000));
    t.report(attr::AC_COIL_TEMPERATURE, s(950));
    assert_eq!(
        [
            attr::AC_TYPE,
            attr::AC_CAPACITY,
            attr::AC_REFRIGERANT_TYPE,
            attr::AC_COMPRESSOR_TYPE,
            attr::AC_ERROR_CODE,
            attr::AC_LOUVER_POSITION,
            attr::AC_COIL_TEMPERATURE,
            attr::AC_CAPACITY_FORMAT,
        ]
        .map(|a| t.get(a)),
        [4, 12000, 2, 3, 16, 4, 950, 0]
    );
}

// Presets are written atomically: pended for the writer, checked against
// the pending list, applied at once on commit.
// req: CORE-7.15.3-001, CORE-7.15.3-002, CORE-7.15.3-003, CORE-7.15.6.4-006, CORE-7.15.6.4-009, CORE-7.15.6.4-010, CORE-7.15.6.4-015, CORE-7.15.6.4-020, CORE-7.15.6.4-021, CORE-7.15.6.4-022, CORE-7.15.6.4-024, CORE-7.15.6.4-026, CORE-7.15.6.4-032, CORE-7.15.6.1-001, CORE-7.15.6.2-001, CORE-7.15.6.3-001, CORE-7.15.6.3-002, CORE-7.15.5.1-001, CORE-7.15.5.2-001, CORE-7.15.7.1-001, CORE-7.15.7.2-001, CORE-7.15.7.3-001, CORE-7.15.7.3-002, CORE-7.15.2-001, APP-4.3.11.50-001, APP-4.3.11.50-002, APP-4.3.11.50-004, APP-4.3.11.50-013, APP-4.3.11.50-014, APP-4.3.11.50-015, APP-4.3.10.17.8-002, APP-4.3.10.17.8-003, APP-4.3.10.17.8-004, APP-4.3.10.17.8-005, APP-4.3.10.17.8-006, APP-4.3.10.17.8-007, APP-4.3.10.17.8-009, APP-4.3.10.17.8-010, APP-4.3.10.17.8-011
#[test]
fn presets_are_written_atomically() {
    let mut t = setup_with(with_presets(th::Config::heat_cool()));
    let added = preset(None, scenario::USER_DEFINED, Some("Away"), 2700, 1800, None);
    assert_eq!(
        t.write(attr::PRESETS, arr(vec![a1(), a2()])),
        Status::INVALID_IN_STATE
    );
    let (st, list, timeout) = t.atomic(BEGIN, &[attr::PRESETS], Some(5000)).unwrap();
    assert_eq!(
        (st, list, timeout),
        (0, vec![(attr::PRESETS, 0)], Some(5000))
    );
    assert_eq!(
        t.atomic(BEGIN, &[attr::PRESETS], Some(5000)),
        Err(Status::INVALID_IN_STATE)
    );
    assert_eq!(
        t.write(attr::PRESETS, arr(vec![a1(), a2(), added.clone()])),
        Status::SUCCESS
    );
    // The writer reads its pending list back; it acts on nothing yet.
    let pending = entries(&t.read(attr::PRESETS));
    assert_eq!(pending.len(), 3);
    assert_eq!(field(&pending[2], 0), Some(&Value::Null));
    assert_eq!(field(&pending[2], 5), Some(&Value::Bool(false)));
    assert_eq!(field(&pending[0], 5), Some(&Value::Bool(true)));
    // Checked against the pending list: one more UserDefined fits, a
    // third would not.
    assert_eq!(
        t.write(
            attr::PRESETS,
            arr(vec![
                a1(),
                a2(),
                added.clone(),
                preset(None, scenario::USER_DEFINED, Some("Late"), 2700, 1800, None),
            ])
        ),
        Status::SUCCESS
    );
    assert_eq!(t.commit(&[attr::PRESETS]), (0, vec![]));
    let p = entries(&t.read(attr::PRESETS));
    assert_eq!(p.len(), 4);
    let h = |v: &Value| match field(v, 0) {
        Some(Value::Bytes(b)) => b.clone(),
        v => panic!("handle: {v:?}"),
    };
    assert_eq!(h(&p[0]), A1);
    assert_eq!(h(&p[2]).len(), 8);
    assert_ne!(h(&p[2]), h(&p[3]));
    assert_eq!(field(&p[2], 2), Some(&Value::Utf8("Away".into())));
    assert_eq!(field(&p[3], 5), Some(&Value::Bool(false)));
    // Handles are not reused: a preset removed and another added.
    let first = h(&p[2]);
    let kept = p[3].clone();
    assert_eq!(
        t.set_presets(vec![
            a1(),
            a2(),
            kept,
            preset(None, scenario::USER_DEFINED, Some("Away"), 2700, 1800, None)
        ]),
        0
    );
    let p = entries(&t.read(attr::PRESETS));
    assert!(p.iter().all(|v| h(v) != first));
}

// Each preset written is checked as it is pended.
// req: APP-4.3.11.50-003, APP-4.3.11.50-005, APP-4.3.11.50-006, APP-4.3.11.50-007, APP-4.3.11.50-008, APP-4.3.11.50-009, APP-4.3.11.50-010, APP-4.3.11.50-011, APP-4.3.11.50-012, APP-4.3.10.17.8-001, APP-4.3.10.17.8-008, APP-4.3.10.17.8-012, APP-4.3.10.17.8-013, APP-4.3.10.17.8-014, CORE-7.15.3-003, APP-4.3.10.17.1-001
#[test]
fn preset_writes_are_checked() {
    let mut t = setup_with(with_presets(th::Config::heat_cool()));
    t.begin(&[attr::PRESETS]);
    let mut try_ = |p: Vec<Value>| t.write(attr::PRESETS, arr(p));
    let user = |name: Option<&str>| preset(None, scenario::USER_DEFINED, name, 2700, 1800, None);
    use Status as S;
    let cases = [
        (
            vec![
                a1(),
                preset(None, scenario::OCCUPIED, Some("x"), 2500, 2100, Some(true)),
            ],
            S::CONSTRAINT_ERROR,
        ),
        (
            vec![preset(
                Some(&[0xEE]),
                scenario::OCCUPIED,
                None,
                2500,
                2100,
                None,
            )],
            S::NOT_FOUND,
        ),
        (vec![a1(), a1()], S::CONSTRAINT_ERROR),
        (
            vec![preset(
                Some(A1),
                scenario::OCCUPIED,
                None,
                2500,
                2100,
                Some(false),
            )],
            S::CONSTRAINT_ERROR,
        ),
        (
            vec![preset(
                Some(A2),
                scenario::UNOCCUPIED,
                None,
                2800,
                1700,
                Some(true),
            )],
            S::CONSTRAINT_ERROR,
        ),
        (
            vec![preset(None, scenario::VACATION, None, 2800, 1700, None)],
            S::CONSTRAINT_ERROR,
        ),
        (
            vec![preset(None, 0, None, 2800, 1700, None)],
            S::CONSTRAINT_ERROR,
        ),
        (
            vec![preset(
                Some(A2),
                scenario::UNOCCUPIED,
                Some("n"),
                2800,
                1700,
                None,
            )],
            S::CONSTRAINT_ERROR,
        ),
        (
            vec![
                a1(),
                a2(),
                user(Some("1")),
                user(Some("2")),
                preset(None, scenario::OCCUPIED, Some("o"), 2500, 2100, None),
            ],
            S::RESOURCE_EXHAUSTED,
        ),
        (
            vec![
                a2(),
                preset(None, scenario::UNOCCUPIED, None, 2800, 1700, None),
            ],
            S::RESOURCE_EXHAUSTED,
        ),
        (vec![user(None)], S::CONSTRAINT_ERROR),
        (vec![user(Some("1")), user(Some("1"))], S::CONSTRAINT_ERROR),
        (
            vec![preset(
                None,
                scenario::OCCUPIED,
                Some("hot"),
                2500,
                3500,
                None,
            )],
            S::CONSTRAINT_ERROR,
        ),
        (
            vec![preset(
                None,
                scenario::OCCUPIED,
                Some("tight"),
                2200,
                2100,
                None,
            )],
            S::CONSTRAINT_ERROR,
        ),
        (vec![a1(), a2(), user(Some("1"))], S::SUCCESS),
    ];
    for (i, (p, want)) in cases.into_iter().enumerate() {
        assert_eq!(try_(p), want, "case {i}");
    }
    // A failed write leaves the pending list as it was.
    assert_eq!(entries(&t.read(attr::PRESETS)).len(), 3);
}

// A commit checks removals; a rollback or the timeout discards the
// pending list.
// req: APP-4.3.11.50-016, APP-4.3.11.50-017, APP-4.3.11.50-018, APP-4.3.11.50-020, APP-4.3.11.50-021, CORE-7.15.6.4-023, CORE-7.15.6.4-025, CORE-7.15.6.4-027, CORE-7.15.6.4-028, CORE-7.15.6.4-029, CORE-7.15.6.4-030, CORE-7.15.6.4-033, CORE-7.15.6.4-034, CORE-7.15.6.4-035, CORE-7.15.7.2-002, CORE-7.15.6.4-017
#[test]
fn preset_commits() {
    let mut t = setup_with(with_presets(th::Config::heat_cool()));
    // The built-in preset cannot go.
    t.begin(&[attr::PRESETS]);
    assert_eq!(t.write(attr::PRESETS, arr(vec![a2()])), Status::SUCCESS);
    assert_eq!(
        t.commit(&[attr::PRESETS]),
        (
            Status::FAILURE.0,
            vec![(attr::PRESETS, Status::CONSTRAINT_ERROR.0)]
        )
    );
    assert_eq!(
        t.atomic(COMMIT, &[attr::PRESETS], None),
        Err(Status::INVALID_IN_STATE)
    );
    assert_eq!(entries(&t.read(attr::PRESETS)).len(), 2);
    // Nor the active one.
    assert_eq!(
        t.invoke(cmd::SET_ACTIVE_PRESET_REQUEST, fields(&[(0, b(A2))])),
        Status::SUCCESS
    );
    t.begin(&[attr::PRESETS]);
    assert_eq!(t.write(attr::PRESETS, arr(vec![a1()])), Status::SUCCESS);
    assert_eq!(
        t.commit(&[attr::PRESETS]),
        (
            Status::FAILURE.0,
            vec![(attr::PRESETS, Status::INVALID_IN_STATE.0)]
        )
    );
    // Rolled back.
    t.begin(&[attr::PRESETS]);
    assert_eq!(
        t.write(
            attr::PRESETS,
            arr(vec![
                a1(),
                a2(),
                preset(None, 254, Some("r"), 2700, 1800, None)
            ])
        ),
        Status::SUCCESS
    );
    assert_eq!(
        t.atomic(ROLLBACK, &[attr::PRESETS], None).unwrap(),
        (0, vec![(attr::PRESETS, 0)], None)
    );
    assert_eq!(entries(&t.read(attr::PRESETS)).len(), 2);
    assert_eq!(
        t.atomic(ROLLBACK, &[attr::PRESETS], None),
        Err(Status::INVALID_IN_STATE)
    );
    // Timed out.
    assert_eq!(t.atomic(BEGIN, &[attr::PRESETS], Some(1000)).unwrap().0, 0);
    t.ms(1500);
    assert_eq!(
        t.write(attr::PRESETS, arr(vec![a1(), a2()])),
        Status::INVALID_IN_STATE
    );
    assert_eq!(
        t.atomic(COMMIT, &[attr::PRESETS], None),
        Err(Status::INVALID_IN_STATE)
    );
}

// AtomicRequest's own checks.
// req: CORE-7.15.6.4-003, CORE-7.15.6.4-004, CORE-7.15.6.4-005, CORE-7.15.6.4-007, CORE-7.15.6.4-008, CORE-7.15.6.4-012, CORE-7.15.6.4-018, CORE-7.15.6.4-019
#[test]
fn atomic_request_checks() {
    let mut t = setup_with(with_presets(th::Config::heat_cool()));
    assert_eq!(
        t.atomic(BEGIN, &[], Some(1000)),
        Err(Status::INVALID_COMMAND)
    );
    assert_eq!(
        t.atomic(BEGIN, &[attr::PRESETS, attr::PRESETS], Some(1000)),
        Err(Status::INVALID_COMMAND)
    );
    assert_eq!(
        t.atomic(BEGIN, &[attr::SCHEDULES], Some(1000)),
        Err(Status::INVALID_COMMAND)
    );
    assert_eq!(
        t.atomic(BEGIN, &[attr::PRESETS], None),
        Err(Status::INVALID_COMMAND)
    );
    assert_eq!(
        t.atomic(BEGIN, &[attr::PRESETS, attr::SYSTEM_MODE], Some(1000))
            .unwrap(),
        (
            Status::FAILURE.0,
            vec![
                (attr::PRESETS, 0),
                (attr::SYSTEM_MODE, Status::INVALID_COMMAND.0)
            ],
            Some(1000)
        )
    );
    // No state was made.
    assert_eq!(
        t.write(attr::PRESETS, arr(vec![a1(), a2()])),
        Status::INVALID_IN_STATE
    );
    t.begin(&[attr::PRESETS]);
    assert_eq!(
        t.atomic(COMMIT, &[attr::PRESETS, attr::SYSTEM_MODE], None),
        Err(Status::INVALID_IN_STATE)
    );
    assert_eq!(
        t.atomic(3, &[attr::PRESETS], None),
        Err(Status::CONSTRAINT_ERROR)
    );
}

// Another client sees the current value, cannot write, and finds the
// attribute busy; a client without Manage cannot write it at all.
// req: CORE-7.15.3-004, CORE-7.15.6.4-011, CORE-7.15.6.4-013, CORE-7.15.2-001
#[test]
fn atomic_writes_belong_to_their_writer() {
    let mut t = setup_with(with_presets(th::Config::heat_cool()));
    let (op, op_s) = t.client(3, &[]);
    let op_node = t.w.admins[op].node_id;
    let (m, m_s) = t.client(4, &[(3, op_node)]);
    assert_eq!(
        t.atomic_as(op, op_s, BEGIN, &[attr::PRESETS], Some(5000))
            .unwrap(),
        (
            Status::FAILURE.0,
            vec![(attr::PRESETS, Status::UNSUPPORTED_ACCESS.0)],
            Some(5000)
        )
    );
    t.begin(&[attr::PRESETS]);
    assert_eq!(t.write(attr::PRESETS, arr(vec![a1()])), Status::SUCCESS);
    assert_eq!(entries(&t.read_as(m, m_s, attr::PRESETS)).len(), 2);
    assert_eq!(
        t.write_as(m, m_s, attr::PRESETS, arr(vec![a1(), a2()])),
        Status::INVALID_IN_STATE
    );
    assert_eq!(
        t.atomic_as(m, m_s, BEGIN, &[attr::PRESETS], Some(5000))
            .unwrap(),
        (
            Status::FAILURE.0,
            vec![(attr::PRESETS, Status::BUSY.0)],
            Some(5000)
        )
    );
    assert_eq!(
        t.atomic_as(m, m_s, COMMIT, &[attr::PRESETS], None),
        Err(Status::INVALID_IN_STATE)
    );
    assert_eq!(t.atomic(ROLLBACK, &[attr::PRESETS], None).unwrap().0, 0);
    assert_eq!(
        t.atomic_as(m, m_s, BEGIN, &[attr::PRESETS], Some(5000))
            .unwrap()
            .0,
        0
    );
}

// SetActivePresetRequest sets the setpoints in use from the preset; a
// client's change of those setpoints ends the preset.
// req: APP-4.3.12.1.1.3-008, APP-4.3.12.1.1.3-009, APP-4.3.12.1.1.3-010, APP-4.3.12.1.1.3-011, APP-4.3.12.1.1.3-012, APP-4.3.12.1.1.3-013, APP-4.3.12.1.1.3-014, APP-4.3.12.1.1.3-015, APP-4.3.11.48-001, APP-4.3.11.11-005, APP-4.3.11.12-005, APP-4.3.11.13-005, APP-4.3.11.14-005, APP-4.3.11.50-019, APP-4.3.10.17.3-001
#[test]
fn active_preset() {
    let mut t = setup_with(with_presets(th::Config::heat_cool()));
    let set = |t: &mut T, h: Value| t.invoke(cmd::SET_ACTIVE_PRESET_REQUEST, fields(&[(0, h)]));
    assert_eq!(set(&mut t, b(&[0xEE])), Status::INVALID_COMMAND);
    assert_eq!(set(&mut t, b(A2)), Status::SUCCESS);
    assert_eq!(t.read(attr::ACTIVE_PRESET_HANDLE), b(A2));
    assert_eq!((t.heat(), t.cool()), (1700, 2800));
    assert_eq!(set(&mut t, Value::Null), Status::SUCCESS);
    assert_eq!(t.read(attr::ACTIVE_PRESET_HANDLE), Value::Null);
    assert_eq!((t.heat(), t.cool()), (1700, 2800));
    assert_eq!(set(&mut t, b(A1)), Status::SUCCESS);
    assert_eq!(
        t.write(attr::UNOCCUPIED_HEATING_SETPOINT, s(1600)),
        Status::SUCCESS
    );
    assert_eq!(t.read(attr::ACTIVE_PRESET_HANDLE), b(A1));
    assert_eq!(
        t.write(attr::OCCUPIED_COOLING_SETPOINT, s(2400)),
        Status::SUCCESS
    );
    assert_eq!(t.read(attr::ACTIVE_PRESET_HANDLE), Value::Null);
    // Unoccupied: the unoccupied setpoints.
    t.report(attr::OCCUPANCY, u(0));
    assert_eq!(set(&mut t, b(A1)), Status::SUCCESS);
    assert_eq!(t.get(attr::UNOCCUPIED_HEATING_SETPOINT), 2100);
    assert_eq!(t.get(attr::UNOCCUPIED_COOLING_SETPOINT), 2500);
    assert_eq!(t.heat(), 2100);
    assert_eq!(
        t.write(attr::OCCUPIED_HEATING_SETPOINT, s(1900)),
        Status::SUCCESS
    );
    assert_eq!(t.read(attr::ACTIVE_PRESET_HANDLE), b(A1));
    assert_eq!(
        t.write(attr::UNOCCUPIED_COOLING_SETPOINT, s(2600)),
        Status::SUCCESS
    );
    assert_eq!(t.read(attr::ACTIVE_PRESET_HANDLE), Value::Null);
}

fn msch() -> th::Config {
    let mut c = with_schedules(with_presets(limits(th::Config::heat_cool())));
    c.attributes.extend([attr::TEMPERATURE_SETPOINT_HOLD]);
    c
}

// Each schedule written is checked as it is pended.
// req: APP-4.3.11.51-001, APP-4.3.11.51-002, APP-4.3.11.51-003, APP-4.3.11.51-004, APP-4.3.11.51-005, APP-4.3.11.51-008, APP-4.3.11.51-009, APP-4.3.11.51-010, APP-4.3.11.51-011, APP-4.3.11.51-012, APP-4.3.11.51-013, APP-4.3.11.51-014, APP-4.3.11.51-015, APP-4.3.11.51-016, APP-4.3.11.51-017, APP-4.3.11.51-018, APP-4.3.11.51-019, APP-4.3.11.51-020, APP-4.3.11.51-021, APP-4.3.11.51-022, APP-4.3.11.51-024, APP-4.3.11.43-001, APP-4.3.11.43-003, APP-4.3.11.45-001, APP-4.3.11.46-001, APP-4.3.11.47-001, APP-4.3.10.17.8-018, APP-4.3.10.17.8-020, APP-4.3.10.17.8-021, APP-4.3.10.17.8-022, APP-4.3.10.17.8-023, APP-4.3.10.17.8-024, APP-4.3.10.17.8-025, APP-4.3.10.17.8-026, APP-4.3.10.17.8-027, APP-4.3.10.17.8-044, APP-4.3.10.17.8-045, APP-4.3.10.17.8-046, APP-4.3.10.17.8-047, APP-4.3.10.17.8-048, APP-4.3.10.17.8-050, APP-4.3.10.17.8-051, APP-4.3.10.17.8-052, APP-4.3.10.17.8-053, APP-4.3.10.17.8-055, APP-4.3.10.17.8-057, APP-4.3.10.17.8-058, APP-4.3.10.17.8-059, APP-4.3.10.17.8-060, APP-4.3.10.17.8-061, APP-4.3.10.17.8-062, APP-4.3.10.1.4-003, APP-4.3.10.1.4-004, APP-4.3.10.1.4-005, APP-4.3.10.1.4-006
#[test]
fn schedule_writes_are_checked() {
    let mut t = setup_with(msch());
    assert_eq!(t.get(attr::NUMBER_OF_SCHEDULES), 2);
    assert_eq!(t.get(attr::NUMBER_OF_SCHEDULE_TRANSITIONS), 4);
    assert_eq!(t.get(attr::NUMBER_OF_SCHEDULE_TRANSITION_PER_DAY), 2);
    assert_eq!(entries(&t.read(attr::SCHEDULE_TYPES)).len(), 2);
    t.begin(&[attr::SCHEDULES]);
    let ok = heat_at(THURSDAY, 360, 2100);
    let name = |n: &str| vec![ctx(2, Value::Utf8(n.into()))];
    let with = |extra: Vec<Element>| {
        Value::Structure([vec![ctx(0, u(THURSDAY)), ctx(1, u(360))], extra].concat())
    };
    use Status as S;
    let cases = [
        (
            schedule(None, mode::AUTO, vec![ok.clone()], vec![]),
            S::CONSTRAINT_ERROR,
        ),
        (
            schedule(None, mode::OFF, vec![ok.clone()], vec![]),
            S::CONSTRAINT_ERROR,
        ),
        (
            schedule(Some(&[9]), mode::HEAT, vec![ok.clone()], vec![]),
            S::NOT_FOUND,
        ),
        (
            Value::Structure(vec![
                ctx(0, Value::Null),
                ctx(1, u(mode::HEAT.into())),
                ctx(4, arr(vec![ok.clone()])),
                ctx(5, Value::Bool(true)),
            ]),
            S::CONSTRAINT_ERROR,
        ),
        (
            schedule(
                None,
                mode::HEAT,
                (0..5).map(|i| heat_at(1 << i, 360, 2100)).collect(),
                vec![],
            ),
            S::RESOURCE_EXHAUSTED,
        ),
        (
            schedule(
                None,
                mode::HEAT,
                (0..3).map(|i| heat_at(THURSDAY, 60 * i, 2100)).collect(),
                vec![],
            ),
            S::RESOURCE_EXHAUSTED,
        ),
        (
            schedule(
                None,
                mode::COOL,
                vec![with(vec![ctx(4, s(2500))])],
                vec![ctx(3, b(A1))],
            ),
            S::CONSTRAINT_ERROR,
        ),
        (
            schedule(None, mode::HEAT, vec![ok.clone()], vec![ctx(3, b(&[0xEE]))]),
            S::CONSTRAINT_ERROR,
        ),
        (
            schedule(
                None,
                mode::COOL,
                vec![with(vec![ctx(4, s(2500))])],
                name("c"),
            ),
            S::CONSTRAINT_ERROR,
        ),
        (
            schedule(None, mode::COOL, vec![with(vec![ctx(2, b(A1))])], vec![]),
            S::CONSTRAINT_ERROR,
        ),
        (
            schedule(
                None,
                mode::HEAT,
                vec![with(vec![ctx(2, b(&[0xEE]))])],
                vec![],
            ),
            S::CONSTRAINT_ERROR,
        ),
        (
            schedule(None, mode::HEAT, vec![with(vec![ctx(3, u(0))])], vec![]),
            S::CONSTRAINT_ERROR,
        ),
        (
            schedule(
                None,
                mode::HEAT,
                vec![with(vec![ctx(3, u(mode::DRY.into())), ctx(5, s(2000))])],
                vec![],
            ),
            S::CONSTRAINT_ERROR,
        ),
        (
            schedule(None, mode::HEAT, vec![with(vec![])], vec![]),
            S::CONSTRAINT_ERROR,
        ),
        (
            schedule(
                None,
                mode::HEAT,
                vec![with(vec![ctx(2, b(A1)), ctx(5, s(2000))])],
                vec![],
            ),
            S::CONSTRAINT_ERROR,
        ),
        (
            schedule(
                None,
                mode::HEAT,
                vec![heat_at(THURSDAY | 0x80, 360, 2100)],
                vec![],
            ),
            S::CONSTRAINT_ERROR,
        ),
        (
            schedule(
                None,
                mode::HEAT,
                vec![ok.clone(), heat_at(THURSDAY | 1, 360, 1900)],
                vec![],
            ),
            S::CONSTRAINT_ERROR,
        ),
        (
            schedule(None, mode::HEAT, vec![heat_at(THURSDAY, 360, 3500)], vec![]),
            S::CONSTRAINT_ERROR,
        ),
        (
            schedule(
                None,
                mode::HEAT,
                vec![with(vec![ctx(2, b(A1))])],
                name("Week"),
            ),
            S::SUCCESS,
        ),
        (
            schedule(None, mode::HEAT, vec![ok.clone()], vec![ctx(3, b(A2))]),
            S::SUCCESS,
        ),
    ];
    let mut pended = Vec::new();
    for (i, (v, want)) in cases.into_iter().enumerate() {
        let mut list = pended.clone();
        list.push(v.clone());
        assert_eq!(t.write(attr::SCHEDULES, arr(list)), want, "case {i}");
        if want == S::SUCCESS {
            pended.push(v);
        }
    }
    // Two Heat schedules is the limit for Heat.
    let mut list = pended.clone();
    list.push(schedule(
        None,
        mode::COOL,
        vec![with(vec![ctx(4, s(2500))])],
        vec![],
    ));
    assert_eq!(t.write(attr::SCHEDULES, arr(list)), S::RESOURCE_EXHAUSTED);
    assert_eq!(t.commit(&[attr::SCHEDULES]), (0, vec![]));
    let sch = entries(&t.read(attr::SCHEDULES));
    assert_eq!(sch.len(), 2);
    assert_eq!(field(&sch[0], 2), Some(&Value::Utf8("Week".into())));
    assert_eq!(field(&sch[0], 5), Some(&Value::Bool(false)));
}

// The active schedule's transitions set the setpoints at the local times
// they name; a hold keeps the setpoints.
// req: APP-4.3.4.2-001, APP-4.3.11.49-001, APP-4.3.12.1.1.3-005, APP-4.3.12.1.1.3-006, APP-4.3.12.1.1.3-007, APP-4.3.10.17.8-015, APP-4.3.10.17.8-016, APP-4.3.10.17.8-017, APP-4.3.10.17.8-028, APP-4.3.10.17.8-029, APP-4.3.10.17.8-030, APP-4.3.10.17.8-031, APP-4.3.10.17.8-033, APP-4.3.10.17.8-034, APP-4.3.10.17.8-035, APP-4.3.10.17.8-036, APP-4.3.10.17.8-037, APP-4.3.10.17.8-038, APP-4.3.10.17.8-039, APP-4.3.10.17.8-040, APP-4.3.10.17.8-041, APP-4.3.10.17.8-042, APP-4.3.10.17.8-043, APP-4.3.10.17.8-049, APP-4.3.10.17.8-054, APP-4.3.10.17.8-056, APP-4.3.11.27-001, APP-4.3.11.27-002, APP-4.3.11.27-003, APP-4.3.11.51-028, APP-4.3.11.51-029, APP-4.3.11.51-025, APP-4.3.11.51-026, APP-4.3.11.50-019
#[test]
fn schedules_run_on_local_time() {
    let mut t = setup_with(msch());
    let thursday = schedule(
        None,
        mode::HEAT,
        vec![heat_at(THURSDAY, 360, 2200), heat_at(THURSDAY, 1320, 1800)],
        vec![ctx(3, b(A1))],
    );
    let friday = schedule(
        None,
        mode::HEAT,
        vec![Value::Structure(vec![ctx(0, u(1 << 5)), ctx(1, u(420))])],
        vec![ctx(3, b(A1))],
    );
    t.begin(&[attr::SCHEDULES]);
    assert_eq!(
        t.write(attr::SCHEDULES, arr(vec![thursday, friday])),
        Status::SUCCESS
    );
    assert_eq!(t.commit(&[attr::SCHEDULES]), (0, vec![]));
    let handles: Vec<Vec<u8>> = entries(&t.read(attr::SCHEDULES))
        .iter()
        .map(|e| match field(e, 0) {
            Some(Value::Bytes(b)) => b.clone(),
            v => panic!("{v:?}"),
        })
        .collect();
    let set =
        |t: &mut T, h: &[u8]| t.invoke(cmd::SET_ACTIVE_SCHEDULE_REQUEST, fields(&[(0, b(h))]));
    assert_eq!(set(&mut t, &[0xEE]), Status::INVALID_COMMAND);
    // Without the time, the schedule waits.
    assert_eq!(set(&mut t, &handles[0]), Status::SUCCESS);
    assert_eq!(t.read(attr::ACTIVE_SCHEDULE_HANDLE), b(&handles[0]));
    assert_eq!(t.heat(), 2000);
    // 05:59:30 on Thursday: no transition earlier in the week, so the
    // latest of the day.
    t.clock();
    assert_eq!(t.heat(), 1800);
    assert_eq!(t.get(attr::SYSTEM_MODE), i64::from(mode::HEAT));
    assert_eq!(t.get(attr::SETPOINT_CHANGE_SOURCE), 1);
    t.ms(29_000);
    assert_eq!(t.heat(), 1800);
    t.ms(1_000);
    assert_eq!(t.heat(), 2200);
    // Unoccupied, the transition sets the unoccupied setpoint.
    t.report(attr::OCCUPANCY, u(0));
    t.ms(16 * 3600 * 1000);
    assert_eq!(t.get(attr::UNOCCUPIED_HEATING_SETPOINT), 1800);
    assert_eq!(t.heat(), 2200);
    t.report(attr::OCCUPANCY, u(1));
    // Thursday 22:00 under the Friday schedule: last Friday's 07:00,
    // which has no setpoint, so the schedule's preset.
    assert_eq!(set(&mut t, &handles[1]), Status::SUCCESS);
    assert_eq!(t.read(attr::ACTIVE_PRESET_HANDLE), b(A1));
    assert_eq!((t.heat(), t.cool()), (2100, 2500));
    // A hold keeps the setpoints through transitions.
    assert_eq!(
        t.write(attr::TEMPERATURE_SETPOINT_HOLD, u(1)),
        Status::SUCCESS
    );
    assert_eq!(
        t.write(attr::OCCUPIED_HEATING_SETPOINT, s(2300)),
        Status::SUCCESS
    );
    t.ms(7 * 24 * 3600 * 1000);
    assert_eq!(t.heat(), 2300);
    // Off, it follows the schedule again: the active transition.
    assert_eq!(
        t.write(attr::TEMPERATURE_SETPOINT_HOLD, u(0)),
        Status::SUCCESS
    );
    assert_eq!(t.heat(), 2100);
    // The active schedule and the presets it uses cannot go.
    t.begin(&[attr::SCHEDULES]);
    assert_eq!(t.write(attr::SCHEDULES, arr(vec![])), Status::SUCCESS);
    assert_eq!(
        t.commit(&[attr::SCHEDULES]),
        (
            Status::FAILURE.0,
            vec![(attr::SCHEDULES, Status::INVALID_IN_STATE.0)]
        )
    );
    assert_eq!(
        t.invoke(cmd::SET_ACTIVE_PRESET_REQUEST, fields(&[(0, Value::Null)])),
        Status::SUCCESS
    );
    t.begin(&[attr::PRESETS, attr::SCHEDULES]);
    assert_eq!(t.write(attr::PRESETS, arr(vec![a2()])), Status::SUCCESS);
    assert_eq!(
        t.commit(&[attr::SCHEDULES, attr::PRESETS]),
        (
            Status::FAILURE.0,
            // In the order of the request.
            vec![
                (attr::SCHEDULES, 0),
                (attr::PRESETS, Status::CONSTRAINT_ERROR.0)
            ]
        )
    );
}

// TemperatureSetpointHoldDuration ends a hold; the expiry is shown in
// UTC.
// req: APP-4.3.11.27-004, APP-4.3.11.27-005, APP-4.3.11.27-006, APP-4.3.11.27-007, APP-4.3.11.28-001, APP-4.3.11.28-002, APP-4.3.11.28-003, APP-4.3.11.28-004, APP-4.3.11.52-001, APP-4.3.11.52-002, APP-4.3.11.52-003, APP-4.3.11.52-004
#[test]
fn hold() {
    let mut c = th::Config::heat_cool();
    c.attributes.extend([
        attr::TEMPERATURE_SETPOINT_HOLD,
        attr::TEMPERATURE_SETPOINT_HOLD_DURATION,
        attr::SETPOINT_HOLD_EXPIRY_TIMESTAMP,
    ]);
    let mut t = setup_with(c);
    t.clock();
    assert_eq!(
        t.read(attr::TEMPERATURE_SETPOINT_HOLD_DURATION),
        Value::Null
    );
    assert_eq!(
        t.write(attr::TEMPERATURE_SETPOINT_HOLD, u(1)),
        Status::SUCCESS
    );
    assert_eq!(t.read(attr::SETPOINT_HOLD_EXPIRY_TIMESTAMP), Value::Null);
    assert_eq!(
        t.write(attr::TEMPERATURE_SETPOINT_HOLD_DURATION, u(10)),
        Status::SUCCESS
    );
    assert_eq!(
        t.get(attr::SETPOINT_HOLD_EXPIRY_TIMESTAMP),
        UTC as i64 + 600
    );
    assert_eq!(
        t.write(attr::TEMPERATURE_SETPOINT_HOLD_DURATION, u(1441)),
        Status::CONSTRAINT_ERROR
    );
    t.ms(300_000);
    assert_eq!(t.get(attr::TEMPERATURE_SETPOINT_HOLD), 1);
    t.ms(300_000);
    assert_eq!(t.get(attr::TEMPERATURE_SETPOINT_HOLD), 0);
    assert_eq!(t.read(attr::SETPOINT_HOLD_EXPIRY_TIMESTAMP), Value::Null);
    assert_eq!(
        t.write(attr::TEMPERATURE_SETPOINT_HOLD, u(1)),
        Status::SUCCESS
    );
    assert_eq!(
        t.get(attr::SETPOINT_HOLD_EXPIRY_TIMESTAMP),
        UTC as i64 + 1200
    );
    assert_eq!(
        t.write(attr::TEMPERATURE_SETPOINT_HOLD_DURATION, Value::Null),
        Status::SUCCESS
    );
    assert_eq!(t.read(attr::SETPOINT_HOLD_EXPIRY_TIMESTAMP), Value::Null);
    assert_eq!(
        t.write(attr::TEMPERATURE_SETPOINT_HOLD_DURATION, u(5)),
        Status::SUCCESS
    );
    assert_eq!(
        t.write(attr::TEMPERATURE_SETPOINT_HOLD, u(0)),
        Status::SUCCESS
    );
    assert_eq!(t.read(attr::SETPOINT_HOLD_EXPIRY_TIMESTAMP), Value::Null);
}

fn suggesting() -> th::Config {
    let mut c = with_presets(th::Config::heat_cool());
    c.features |= thf::TSUGGEST;
    c.attributes.insert(attr::TEMPERATURE_SETPOINT_HOLD);
    c
}

// Suggestions need the time; the current one is chosen, followed and
// timed out.
// req: APP-4.3.4.3-001, APP-4.3.7-001, APP-4.3.7-002, APP-4.3.7-003, APP-4.3.7-004, APP-4.3.7-005, APP-4.3.7-006, APP-4.3.7-007, APP-4.3.7-008, APP-4.3.7-009, APP-4.3.8-001, APP-4.3.8-002, APP-4.3.8-003, APP-4.3.8-004, APP-4.3.8-005, APP-4.3.8-006, APP-4.3.11.53-001, APP-4.3.11.54-001, APP-4.3.11.54-002, APP-4.3.11.55-001, APP-4.3.11.55-002, APP-4.3.11.55-003, APP-4.3.11.55-004, APP-4.3.11.55-005, APP-4.3.11.55-006, APP-4.3.11.56-001, APP-4.3.11.56-002, APP-4.3.11.56-003, APP-4.3.11.56-004, APP-4.3.10.17.8-063, APP-4.3.10.17.8-064, APP-4.3.10.17.8-065, APP-4.3.10.17.8-066, APP-4.3.12.1.1.3-016, APP-4.3.12.1.1.3-017, APP-4.3.12.1.1.3-018, APP-4.3.12.1.1.3-019, APP-4.3.12.1.1.3-020, APP-4.3.12.1.1.3-021, APP-4.3.12.1.1.3-022, APP-4.3.12.1.1.3-023, APP-4.3.12.1.1.3-024, APP-4.3.12.1.1.3-025, APP-4.3.12.1.1.3-026, APP-4.3.12.1.1.3-027, APP-4.3.12.1.1.3-028, APP-4.3.12.1.1.3-029, APP-4.3.12.1.1.3-030, APP-4.3.12.1.1.3-031, APP-4.3.12.1.1.3-032, APP-4.3.12.1.1.3-033, APP-4.3.12.1.1.3-034, APP-4.3.12.1.1.3-035, APP-4.3.12.1.1.3-036
#[test]
fn suggestions() {
    let mut t = setup_with(suggesting());
    let (a, c) = (t.a, t.c);
    let add = |t: &mut T, h: &[u8], at: Option<u64>, minutes: u64| {
        t.invoke_as(
            a,
            c,
            cmd::ADD_THERMOSTAT_SUGGESTION,
            fields(&[(0, b(h)), (1, at.map_or(Value::Null, u)), (2, u(minutes))]),
        )
    };
    let code = |r: Result<(u32, Value), StatusIB>| r.err().map(|s| s.status);
    assert_eq!(t.get(attr::MAX_THERMOSTAT_SUGGESTIONS), 5);
    assert_eq!(
        code(add(&mut t, A2, None, 30)),
        Some(Status::INVALID_IN_STATE)
    );
    t.clock();
    assert_eq!(
        code(add(&mut t, &[0xEE], None, 30)),
        Some(Status::NOT_FOUND)
    );
    assert_eq!(
        code(add(&mut t, A2, Some(UTC + 86_401), 30)),
        Some(Status::INVALID_COMMAND)
    );
    assert_eq!(
        code(add(&mut t, A2, None, 29)),
        Some(Status::CONSTRAINT_ERROR)
    );
    let (id, v) = add(&mut t, A2, None, 30).unwrap();
    assert_eq!(id, cmd::ADD_THERMOSTAT_SUGGESTION_RESPONSE);
    let first = int(field(&v, 0).unwrap());
    let cur = t.read(attr::CURRENT_THERMOSTAT_SUGGESTION);
    assert_eq!(int(field(&cur, 0).unwrap()), first);
    assert_eq!(int(field(&cur, 2).unwrap()), UTC as i64);
    assert_eq!(int(field(&cur, 3).unwrap()), UTC as i64 + 1800);
    assert_eq!(t.read(attr::ACTIVE_PRESET_HANDLE), b(A2));
    assert_eq!((t.heat(), t.cool()), (1700, 2800));
    assert_eq!(
        t.read(attr::THERMOSTAT_SUGGESTION_NOT_FOLLOWING_REASON),
        Value::Null
    );
    // A later one for a user at home wins once it is effective.
    let (_, v) = add(&mut t, A1, Some(UTC + 600), 60).unwrap();
    let second = int(field(&v, 0).unwrap());
    assert_ne!(first, second);
    assert_eq!(entries(&t.read(attr::THERMOSTAT_SUGGESTIONS)).len(), 2);
    t.ms(599_000);
    assert_eq!(
        int(field(&t.read(attr::CURRENT_THERMOSTAT_SUGGESTION), 0).unwrap()),
        first
    );
    t.ms(1_000);
    assert_eq!(
        int(field(&t.read(attr::CURRENT_THERMOSTAT_SUGGESTION), 0).unwrap()),
        second
    );
    assert_eq!(t.read(attr::ACTIVE_PRESET_HANDLE), b(A1));
    // The first expires and goes.
    t.ms(1_200_000);
    assert_eq!(entries(&t.read(attr::THERMOSTAT_SUGGESTIONS)).len(), 1);
    // A hold: not followed.
    assert_eq!(
        t.write(attr::TEMPERATURE_SETPOINT_HOLD, u(1)),
        Status::SUCCESS
    );
    assert_eq!(t.get(attr::THERMOSTAT_SUGGESTION_NOT_FOLLOWING_REASON), 2);
    assert_eq!(
        t.write(attr::TEMPERATURE_SETPOINT_HOLD, u(0)),
        Status::SUCCESS
    );
    assert_eq!(
        t.read(attr::THERMOSTAT_SUGGESTION_NOT_FOLLOWING_REASON),
        Value::Null
    );
    // Removed.
    let rm = |t: &mut T, id: i64| {
        t.invoke(
            cmd::REMOVE_THERMOSTAT_SUGGESTION,
            fields(&[(0, u(id as u64))]),
        )
    };
    assert_eq!(rm(&mut t, second), Status::SUCCESS);
    assert_eq!(rm(&mut t, second), Status::NOT_FOUND);
    assert_eq!(t.read(attr::CURRENT_THERMOSTAT_SUGGESTION), Value::Null);
    assert_eq!(
        t.read(attr::THERMOSTAT_SUGGESTION_NOT_FOLLOWING_REASON),
        Value::Null
    );
    // Full.
    for _ in 0..5 {
        assert!(add(&mut t, A1, Some(UTC + 7200), 30).is_ok());
    }
    assert_eq!(
        code(add(&mut t, A1, None, 30)),
        Some(Status::RESOURCE_EXHAUSTED)
    );
    let ids: Vec<i64> = entries(&t.read(attr::THERMOSTAT_SUGGESTIONS))
        .iter()
        .map(|e| int(field(e, 0).unwrap()))
        .collect();
    let mut unique = ids.clone();
    unique.dedup();
    assert_eq!(unique.len(), 5);
    // A preset that goes takes its suggestions with it.
    t.begin(&[attr::PRESETS]);
    assert_eq!(t.write(attr::PRESETS, arr(vec![a1()])), Status::SUCCESS);
    assert_eq!(t.commit(&[attr::PRESETS]).0, 0);
    assert_eq!(entries(&t.read(attr::THERMOSTAT_SUGGESTIONS)).len(), 5);
    t.ms(1_000);
    assert_eq!(code(add(&mut t, A2, None, 30)), Some(Status::NOT_FOUND));
    // Losing the time loses the current suggestion.
    let now = t.w.now;
    t.w.node.set_wall_clock(None, now).unwrap();
    assert_eq!(t.read(attr::CURRENT_THERMOSTAT_SUGGESTION), Value::Null);
}

// A removed preset's suggestions go with it.
// req: APP-4.3.11.50-022, APP-4.3.11.50-023, APP-4.3.11.50-024
#[test]
fn removed_presets_take_their_suggestions() {
    let mut t = setup_with(suggesting());
    t.clock();
    let (a, c) = (t.a, t.c);
    let r = t.invoke_as(
        a,
        c,
        cmd::ADD_THERMOSTAT_SUGGESTION,
        fields(&[(0, b(A2)), (1, Value::Null), (2, u(30))]),
    );
    assert!(r.is_ok());
    assert_eq!(t.read(attr::ACTIVE_PRESET_HANDLE), b(A2));
    assert_eq!(
        t.invoke(cmd::SET_ACTIVE_PRESET_REQUEST, fields(&[(0, b(A1))])),
        Status::SUCCESS
    );
    assert_eq!(t.set_presets(vec![a1()]), 0);
    assert_eq!(entries(&t.read(attr::THERMOSTAT_SUGGESTIONS)).len(), 0);
    assert_eq!(t.read(attr::CURRENT_THERMOSTAT_SUGGESTION), Value::Null);
}

// The settings, presets and schedules survive a restart, and handles
// are still not reused.
// req: CORE-7.12.1-002, APP-4.3.10.17.8-003, APP-4.3.10.17.8-019
#[test]
fn thermostat_survives_a_restart() {
    let mut t = setup_with(msch());
    assert_eq!(
        t.write(attr::OCCUPIED_HEATING_SETPOINT, s(2200)),
        Status::SUCCESS
    );
    assert_eq!(
        t.write(attr::SYSTEM_MODE, u(mode::HEAT.into())),
        Status::SUCCESS
    );
    assert_eq!(
        t.set_presets(vec![
            a1(),
            a2(),
            preset(None, scenario::USER_DEFINED, Some("Away"), 2700, 1800, None)
        ]),
        0
    );
    let before = t.read(attr::PRESETS);
    assert_eq!(
        t.invoke(cmd::SET_ACTIVE_PRESET_REQUEST, fields(&[(0, b(A1))])),
        Status::SUCCESS
    );
    let mut w = t.w.restart();
    let n = expose(&mut w, device(msch()));
    let a = w.admin();
    let mut d = drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).expect("CASE");
    let mut t = T { w, a, c, n };
    assert_eq!(t.read(attr::PRESETS), before);
    assert_eq!(t.heat(), 2100);
    assert_eq!(t.get(attr::SYSTEM_MODE), i64::from(mode::HEAT));
    assert_eq!(t.read(attr::ACTIVE_PRESET_HANDLE), b(A1));
    assert_eq!(
        t.set_presets(vec![
            a1(),
            a2(),
            preset(None, scenario::USER_DEFINED, Some("Late"), 2700, 1800, None)
        ]),
        0
    );
    let old: Vec<Value> = entries(&before)
        .iter()
        .map(|e| field(e, 0).unwrap().clone())
        .collect();
    let new = field(&entries(&t.read(attr::PRESETS))[2], 0)
        .unwrap()
        .clone();
    assert!(!old.contains(&new));
}

// Thermostat User Interface Configuration.
// req: APP-4.5.1-001, APP-4.5.6.1-001, APP-4.5.6.2-001, APP-4.5.6.3-001
#[test]
fn ui_configuration() {
    let mut t = setup();
    let (a, c, n) = (t.a, t.c, t.n);
    let rd = |t: &mut T, at| t.w.read_at(a, c, n, ui::ID, at);
    let wr = |t: &mut T, at, v| {
        t.w.write(a, c, AttributePath::new(n, ui::ID, at), v)
            .unwrap()[0]
    };
    assert_eq!(rd(&mut t, CLUSTER_REVISION), Ok(u(2)));
    assert_eq!(rd(&mut t, ui::attr::TEMPERATURE_DISPLAY_MODE), Ok(u(0)));
    assert_eq!(
        rd(&mut t, ui::attr::SCHEDULE_PROGRAMMING_VISIBILITY),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    assert_eq!(
        wr(&mut t, ui::attr::TEMPERATURE_DISPLAY_MODE, u(1)),
        Status::SUCCESS
    );
    assert_eq!(
        wr(&mut t, ui::attr::TEMPERATURE_DISPLAY_MODE, u(2)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(wr(&mut t, ui::attr::KEYPAD_LOCKOUT, u(5)), Status::SUCCESS);
    assert_eq!(
        wr(&mut t, ui::attr::KEYPAD_LOCKOUT, u(6)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(rd(&mut t, ui::attr::KEYPAD_LOCKOUT), Ok(u(5)));
    assert!(t.w.node.take_effects().iter().any(|(_, e)| matches!(
        e,
        Effect::Written {
            cluster: ui::ID,
            attribute: 1,
            ..
        }
    )));

    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let d = Device::new()
        .with_identify(idf::Config {
            identify_type: IdentifyType::Display,
            trigger_effect: false,
        })
        .with_groups(false)
        .with_thermostat(th::Config::heating())
        .with_ui_configuration(ui::Config {
            display_mode: 1,
            keypad_lockout: 0,
            schedule_visibility: Some(1),
            ..Default::default()
        });
    let n = expose(&mut w, d);
    let at = ui::attr::SCHEDULE_PROGRAMMING_VISIBILITY;
    assert_eq!(w.read_at(a, c, n, ui::ID, at), Ok(u(1)));
    assert_eq!(
        w.write(a, c, AttributePath::new(n, ui::ID, at), u(0))
            .unwrap()[0],
        Status::SUCCESS
    );
    assert_eq!(w.read_at(a, c, n, ui::ID, 0), Ok(u(1)));
}

// Suggestions for different presets that the guidelines cannot tell
// apart are not followed.
// req: APP-4.3.8-007
#[test]
fn conflicting_suggestions() {
    let mut t = setup_with(suggesting());
    let o2 = preset(None, scenario::OCCUPIED, Some("o2"), 2400, 2000, None);
    assert_eq!(t.set_presets(vec![a1(), a2(), o2]), 0);
    let o2 = match field(&entries(&t.read(attr::PRESETS))[2], 0) {
        Some(Value::Bytes(h)) => h.clone(),
        v => panic!("{v:?}"),
    };
    t.clock();
    let (a, c) = (t.a, t.c);
    let add = |t: &mut T, h: &[u8]| {
        t.invoke_as(
            a,
            c,
            cmd::ADD_THERMOSTAT_SUGGESTION,
            fields(&[(0, b(h)), (1, u(UTC + 60)), (2, u(30))]),
        )
        .map(|(_, v)| int(field(&v, 0).unwrap()))
        .unwrap()
    };
    add(&mut t, A1);
    add(&mut t, &o2);
    t.ms(60_000);
    assert_eq!(t.read(attr::CURRENT_THERMOSTAT_SUGGESTION), Value::Null);
    assert_eq!(
        t.get(attr::THERMOSTAT_SUGGESTION_NOT_FOLLOWING_REASON),
        1 << 7
    );
    assert_eq!(t.read(attr::ACTIVE_PRESET_HANDLE), Value::Null);
    // A second for the one preset decides it.
    let id = add(&mut t, A1);
    let cur = t.read(attr::CURRENT_THERMOSTAT_SUGGESTION);
    assert_eq!(int(field(&cur, 0).unwrap()), id);
    assert_eq!(t.read(attr::ACTIVE_PRESET_HANDLE), b(A1));
    assert_eq!(
        t.read(attr::THERMOSTAT_SUGGESTION_NOT_FOLLOWING_REASON),
        Value::Null
    );
}

// Built-in schedules keep their BuiltIn field and cannot be removed.
// req: APP-4.3.11.51-006, APP-4.3.11.51-007, APP-4.3.11.51-023, APP-4.3.11.51-027, APP-4.3.10.17.8-032
#[test]
fn built_in_schedules() {
    let mut c = msch();
    let tr = th::Transition {
        days: THURSDAY as u8,
        time: 360,
        preset: None,
        system_mode: None,
        cooling: None,
        heating: Some(2100),
    };
    let one = |h: u8, built_in| th::Schedule {
        handle: Some(vec![h]),
        system_mode: mode::HEAT,
        name: None,
        preset: None,
        transitions: vec![tr.clone()],
        built_in,
    };
    c.schedules.as_mut().unwrap().schedules = vec![one(0xB1, true), one(0xB2, false)];
    let mut t = setup_with(c);
    let sch = |h: u8, built_in: Value, heat| {
        Value::Structure(vec![
            ctx(0, b(&[h])),
            ctx(1, u(mode::HEAT.into())),
            ctx(4, arr(vec![heat_at(THURSDAY, 360, heat)])),
            ctx(5, built_in),
        ])
    };
    t.begin(&[attr::SCHEDULES]);
    let w = |t: &mut T, l: Vec<Value>| t.write(attr::SCHEDULES, arr(l));
    assert_eq!(
        w(&mut t, vec![sch(0xB2, Value::Bool(true), 2100)]),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        w(&mut t, vec![sch(0xB1, Value::Bool(false), 2100)]),
        Status::CONSTRAINT_ERROR
    );
    // A built-in schedule can be changed.
    assert_eq!(
        w(
            &mut t,
            vec![sch(0xB1, Value::Null, 2200), sch(0xB2, Value::Null, 2100)]
        ),
        Status::SUCCESS
    );
    let p = entries(&t.read(attr::SCHEDULES));
    assert_eq!(field(&p[0], 5), Some(&Value::Bool(true)));
    assert_eq!(field(&p[1], 5), Some(&Value::Bool(false)));
    assert_eq!(t.commit(&[attr::SCHEDULES]), (0, vec![]));
    let p = entries(&t.read(attr::SCHEDULES));
    let tr = &entries(field(&p[0], 4).unwrap())[0];
    assert_eq!(field(tr, 5).map(int), Some(2200));
    // But not removed.
    t.begin(&[attr::SCHEDULES]);
    assert_eq!(
        w(&mut t, vec![sch(0xB2, Value::Null, 2100)]),
        Status::SUCCESS
    );
    assert_eq!(
        t.commit(&[attr::SCHEDULES]),
        (
            Status::FAILURE.0,
            vec![(attr::SCHEDULES, Status::CONSTRAINT_ERROR.0)]
        )
    );
}

// Occupied, Sleep, Wake and GoingToSleep mean a user is at home: their
// suggestions come before others, however many those are.
// req: APP-4.3.10.17.2-001, APP-4.3.10.17.4-001, APP-4.3.10.17.5-001, APP-4.3.10.17.6-001, APP-4.3.10.17.7-001
#[test]
fn home_scenarios() {
    for home in [
        scenario::OCCUPIED,
        scenario::SLEEP,
        scenario::WAKE,
        scenario::GOING_TO_SLEEP,
    ] {
        let mut c = th::Config::heat_cool();
        c.features |= thf::PRES | thf::TSUGGEST;
        let p = |h: u8, sc| Preset {
            handle: Some(vec![h]),
            scenario: sc,
            name: None,
            cooling: Some(2600),
            heating: Some(2000),
            built_in: false,
        };
        c.presets = Some(th::Presets {
            types: [scenario::VACATION, home]
                .map(|scenario| PresetType {
                    scenario,
                    number: 1,
                    features: 0,
                })
                .to_vec(),
            number: 2,
            presets: vec![p(0xC1, scenario::VACATION), p(0xC2, home)],
        });
        let mut t = setup_with(c);
        t.clock();
        let (a, c) = (t.a, t.c);
        for h in [0xC1, 0xC1, 0xC2] {
            let r = t.invoke_as(
                a,
                c,
                cmd::ADD_THERMOSTAT_SUGGESTION,
                fields(&[(0, b(&[h])), (1, Value::Null), (2, u(30))]),
            );
            assert!(r.is_ok());
        }
        assert_eq!(t.read(attr::ACTIVE_PRESET_HANDLE), b(&[0xC2]), "{home}");
    }
}

// A schedule's own PresetHandle must name a preset after the commit: a
// collective constraint. A transition's must too, and the removal says so.
// req: CORE-7.15.6.4-031, APP-4.3.11.50-017
#[test]
fn commits_check_presets_collectively() {
    let mut t = setup_with(msch());
    let away = preset(None, scenario::USER_DEFINED, Some("Away"), 2700, 1800, None);
    assert_eq!(t.set_presets(vec![a1(), a2(), away]), 0);
    let h = match field(&entries(&t.read(attr::PRESETS))[2], 0) {
        Some(Value::Bytes(h)) => h.clone(),
        v => panic!("{v:?}"),
    };
    let both = [attr::SCHEDULES, attr::PRESETS];
    t.begin(&both);
    let own = schedule(
        None,
        mode::HEAT,
        vec![heat_at(THURSDAY, 360, 2100)],
        vec![ctx(3, b(&h))],
    );
    assert_eq!(t.write(attr::SCHEDULES, arr(vec![own])), Status::SUCCESS);
    assert_eq!(
        t.write(attr::PRESETS, arr(vec![a1(), a2()])),
        Status::SUCCESS
    );
    assert_eq!(
        t.commit(&both),
        (
            Status::CONSTRAINT_ERROR.0,
            vec![(attr::SCHEDULES, 0), (attr::PRESETS, 0)]
        )
    );
    // Discarded.
    assert_eq!(t.atomic(COMMIT, &both, None), Err(Status::INVALID_IN_STATE));
    assert_eq!(entries(&t.read(attr::PRESETS)).len(), 3);
    assert_eq!(entries(&t.read(attr::SCHEDULES)).len(), 0);
    t.begin(&both);
    let by_transition = schedule(
        None,
        mode::HEAT,
        vec![Value::Structure(vec![
            ctx(0, u(THURSDAY)),
            ctx(1, u(360)),
            ctx(2, b(&h)),
        ])],
        vec![],
    );
    assert_eq!(
        t.write(attr::SCHEDULES, arr(vec![by_transition])),
        Status::SUCCESS
    );
    assert_eq!(
        t.write(attr::PRESETS, arr(vec![a1(), a2()])),
        Status::SUCCESS
    );
    assert_eq!(
        t.commit(&both),
        (
            Status::FAILURE.0,
            vec![
                (attr::SCHEDULES, 0),
                (attr::PRESETS, Status::INVALID_IN_STATE.0)
            ]
        )
    );
}

// A command acts at once while an atomic write is open; the commit then
// finds what it did.
// req: CORE-7.15.3-005
#[test]
fn commands_act_during_an_atomic_write() {
    let mut t = setup_with(with_presets(th::Config::heat_cool()));
    t.begin(&[attr::PRESETS]);
    assert_eq!(t.write(attr::PRESETS, arr(vec![a1()])), Status::SUCCESS);
    assert_eq!(
        t.invoke(cmd::SET_ACTIVE_PRESET_REQUEST, fields(&[(0, b(A2))])),
        Status::SUCCESS
    );
    assert_eq!(t.read(attr::ACTIVE_PRESET_HANDLE), b(A2));
    assert_eq!(
        t.commit(&[attr::PRESETS]),
        (
            Status::FAILURE.0,
            vec![(attr::PRESETS, Status::INVALID_IN_STATE.0)]
        )
    );
}
