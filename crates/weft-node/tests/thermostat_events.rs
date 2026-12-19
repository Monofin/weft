//! The provisional Events feature of the Thermostat cluster (App 4.3.13).

#![cfg(feature = "provisional")]

mod support;

use std::time::Duration;

use support::wire::*;
use support::*;
use weft_im::engine::model::Endpoint;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::thermostat::{
    self as th, Preset, PresetType, Schedule, ScheduleType, Transition, attr, cmd, feature as thf,
    mode, scenario, schedule_features as sf,
};
use weft_node::app::thermostat_events::{LOCAL_TEMPERATURE_STEP, event};
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;

fn expose(w: &mut World, d: Device) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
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
    /// The first event number not yet looked at.
    seen: u64,
}

fn device(c: th::Config) -> Device {
    Device::new().with_thermostat(c)
}

fn setup_device(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let n = expose(&mut w, d);
    w.node.take_effects();
    T {
        w,
        a,
        c,
        n,
        seen: 0,
    }
}

const A1: &[u8] = &[0xA1];
const A2: &[u8] = &[0xA2];
const S1: &[u8] = &[0x51];
const S2: &[u8] = &[0x52];

/// Heat and cool, Auto, occupancy, Events, the running state, presets
/// and two built-in schedules.
fn config() -> th::Config {
    let mut c = th::Config::heat_cool();
    c.features |= thf::TEVT | thf::PRES | thf::MSCH;
    c.attributes.insert(attr::THERMOSTAT_RUNNING_STATE);
    let preset = |h: &[u8], sc, cooling, heating| Preset {
        handle: Some(h.to_vec()),
        scenario: sc,
        name: None,
        cooling: Some(cooling),
        heating: Some(heating),
        built_in: true,
    };
    c.presets = Some(th::Presets {
        types: vec![
            PresetType {
                scenario: scenario::OCCUPIED,
                number: 1,
                features: 0,
            },
            PresetType {
                scenario: scenario::UNOCCUPIED,
                number: 1,
                features: 0,
            },
        ],
        number: 2,
        presets: vec![
            preset(A1, scenario::OCCUPIED, 2500, 2100),
            preset(A2, scenario::UNOCCUPIED, 2800, 1700),
        ],
    });
    let schedule = |h: &[u8], heating| Schedule {
        handle: Some(h.to_vec()),
        system_mode: mode::HEAT,
        name: None,
        preset: None,
        transitions: vec![Transition {
            days: 0x7F,
            time: 0,
            preset: None,
            system_mode: None,
            cooling: None,
            heating: Some(heating),
        }],
        built_in: true,
    };
    c.schedules = Some(th::Schedules {
        types: vec![ScheduleType {
            system_mode: mode::HEAT,
            number: 2,
            features: sf::SUPPORTS_SETPOINTS,
        }],
        number: 2,
        transitions: 2,
        per_day: Some(1),
        schedules: vec![schedule(S1, 2000), schedule(S2, 1800)],
    });
    c
}

fn setup() -> T {
    setup_device(device(config()))
}

fn s(v: i64) -> Value {
    Value::Signed(v)
}

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

fn st(f: Vec<(u8, Value)>) -> Value {
    Value::Structure(f.into_iter().map(|(n, v)| ctx(n, v)).collect())
}

impl T {
    fn read(&mut self, at: u32) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, th::ID, at).expect("readable")
    }

    fn write(&mut self, at: u32, v: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .write(a, c, AttributePath::new(n, th::ID, at), v)
            .unwrap()[0]
    }

    fn invoke(&mut self, id: u32, f: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self
            .w
            .invoke_at(a, c, n, th::ID, id, f, None)
            .expect("a response");
        status(&r).status
    }

    fn report(&mut self, at: u32, v: Value) {
        let now = self.w.now;
        self.w
            .node
            .report_attribute(b"thermostat", th::ID, at, v, now)
            .unwrap();
        self.w.pump();
    }

    /// The thermostat's events since the last call: ID and fields.
    fn events(&mut self) -> Vec<(u32, Value)> {
        let n = self.n;
        let all: Vec<(u64, u32, Value)> = self
            .w
            .node
            .engine
            .events
            .records()
            .filter(|r| r.endpoint == n && r.cluster == th::ID)
            .map(|r| (r.number, r.event, r.data.clone()))
            .collect();
        let seen = self.seen;
        if let Some((no, _, _)) = all.last() {
            self.seen = no + 1;
        }
        all.into_iter()
            .filter(|(no, _, _)| *no >= seen)
            .map(|(_, e, v)| (e, v))
            .collect()
    }
}

// SystemModeChange: the previous and the current SystemMode.
// req: APP-4.3.13.1-001, APP-4.3.13.1.1-001, APP-4.3.13.1.2-001
#[test]
fn system_mode_change() {
    let mut t = setup();
    t.events();
    assert_eq!(
        t.write(attr::SYSTEM_MODE, u(mode::HEAT.into())),
        Status::SUCCESS
    );
    assert_eq!(
        t.events(),
        vec![(
            event::SYSTEM_MODE_CHANGE,
            st(vec![(0, u(mode::AUTO.into())), (1, u(mode::HEAT.into()))])
        )]
    );
    // The same mode again: no change, no event.
    assert_eq!(
        t.write(attr::SYSTEM_MODE, u(mode::HEAT.into())),
        Status::SUCCESS
    );
    assert!(t.events().is_empty());
}

// SetpointChange: the mode and occupancy each setpoint is for, its
// previous and its current value.
// req: APP-4.3.13.1.2-009, APP-4.3.13.1.2-010, APP-4.3.13.1.2-011, APP-4.3.13.1.2-012, APP-4.3.13.1.2-013, APP-4.3.13.1.2-014, APP-4.3.13.1.2-015, APP-4.3.13.1.2-016, APP-4.3.13.1.2-018
#[test]
fn setpoint_change() {
    let mut t = setup();
    t.events();
    let before = t.read(attr::OCCUPIED_HEATING_SETPOINT);
    assert_eq!(
        t.write(attr::OCCUPIED_HEATING_SETPOINT, s(1900)),
        Status::SUCCESS
    );
    let heat = u(mode::HEAT.into());
    let cool = u(mode::COOL.into());
    assert_eq!(
        t.events(),
        vec![(
            event::SETPOINT_CHANGE,
            st(vec![
                (0, heat.clone()),
                (1, u(1)),
                (2, before),
                (3, s(1900))
            ])
        )]
    );
    for (a, m, occupied, v) in [
        (attr::UNOCCUPIED_HEATING_SETPOINT, &heat, 0, 1500),
        (attr::OCCUPIED_COOLING_SETPOINT, &cool, 1, 2700),
        (attr::UNOCCUPIED_COOLING_SETPOINT, &cool, 0, 2900),
    ] {
        let before = t.read(a);
        assert_eq!(t.write(a, s(v)), Status::SUCCESS);
        let ev = t.events();
        let last = ev.last().unwrap();
        assert_eq!(
            last,
            &(
                event::SETPOINT_CHANGE,
                st(vec![
                    (0, m.clone()),
                    (1, u(occupied)),
                    (2, before),
                    (3, s(v))
                ])
            )
        );
    }
}

// Without Occupancy, SetpointChange has no Occupancy field.
// req: APP-4.3.13.1.2-013
#[test]
fn setpoint_change_without_occupancy() {
    let mut c = th::Config::heating();
    c.features |= thf::TEVT;
    let mut t = setup_device(device(c));
    t.events();
    let before = t.read(attr::OCCUPIED_HEATING_SETPOINT);
    assert_eq!(
        t.write(attr::OCCUPIED_HEATING_SETPOINT, s(1900)),
        Status::SUCCESS
    );
    assert_eq!(
        t.events(),
        vec![(
            event::SETPOINT_CHANGE,
            st(vec![(0, u(mode::HEAT.into())), (2, before), (3, s(1900))])
        )]
    );
}

// OccupancyChange, RunningStateChange and RunningModeChange follow the
// thing's reports.
// req: APP-4.3.13.1.2-005, APP-4.3.13.1.2-006, APP-4.3.13.1.2-008, APP-4.3.13.1.2-019, APP-4.3.13.1.2-020, APP-4.3.13.1.2-022, APP-4.3.13.1.2-023, APP-4.3.13.1.2-024, APP-4.3.13.1.2-026
#[test]
fn reported_changes() {
    let mut t = setup();
    t.events();
    t.report(attr::OCCUPANCY, u(0));
    let ev = t.events();
    assert_eq!(
        ev.first(),
        Some(&(event::OCCUPANCY_CHANGE, st(vec![(0, u(1)), (1, u(0))])))
    );
    t.report(attr::THERMOSTAT_RUNNING_STATE, u(0b101));
    assert_eq!(
        t.events(),
        vec![(
            event::RUNNING_STATE_CHANGE,
            st(vec![(0, u(0)), (1, u(0b101))])
        )]
    );
    let before = t.read(attr::THERMOSTAT_RUNNING_MODE);
    t.report(attr::THERMOSTAT_RUNNING_MODE, u(mode::COOL.into()));
    assert_eq!(
        t.events(),
        vec![(
            event::RUNNING_MODE_CHANGE,
            st(vec![(0, before), (1, u(mode::COOL.into()))])
        )]
    );
}

// LocalTemperatureChange: on a change to or from null, or of half a
// degree at least, at most once a minute; a change held back by that is
// told when the minute is up.
// req: APP-4.3.13.1.2-002, APP-4.3.13.1.2-003, APP-4.3.13.1.2-004
#[test]
fn local_temperature_change() {
    let mut t = setup();
    t.events();
    let change = |v: Value| (event::LOCAL_TEMPERATURE_CHANGE, st(vec![(0, v)]));
    t.report(attr::LOCAL_TEMPERATURE, s(2000));
    assert_eq!(t.events(), vec![change(s(2000))]);
    t.w.advance(Duration::from_secs(61));
    t.report(
        attr::LOCAL_TEMPERATURE,
        s(2000 + LOCAL_TEMPERATURE_STEP - 1),
    );
    assert!(t.events().is_empty());
    t.report(attr::LOCAL_TEMPERATURE, s(2100));
    assert_eq!(t.events(), vec![change(s(2100))]);
    // Within the minute: held back, then told.
    t.w.advance(Duration::from_secs(10));
    t.report(attr::LOCAL_TEMPERATURE, s(2200));
    assert!(t.events().is_empty());
    t.w.advance(Duration::from_secs(51));
    assert_eq!(t.events(), vec![change(s(2200))]);
    // A held change that is undone before the minute is up is not told.
    t.w.advance(Duration::from_secs(10));
    t.report(attr::LOCAL_TEMPERATURE, s(2400));
    t.w.advance(Duration::from_secs(10));
    t.report(attr::LOCAL_TEMPERATURE, s(2210));
    t.w.advance(Duration::from_secs(60));
    assert!(t.events().is_empty());
    // To null.
    t.report(attr::LOCAL_TEMPERATURE, Value::Null);
    assert_eq!(t.events(), vec![change(Value::Null)]);
}

// ActivePresetChange and ActiveScheduleChange: the previous and the
// current handle.
// req: APP-4.3.13.1.2-027, APP-4.3.13.1.2-028, APP-4.3.13.1.2-030, APP-4.3.13.1.2-031, APP-4.3.13.1.2-032, APP-4.3.13.1.2-034
#[test]
fn active_preset_and_schedule_change() {
    let mut t = setup();
    t.events();
    let set = |t: &mut T, h: &[u8]| t.invoke(cmd::SET_ACTIVE_PRESET_REQUEST, fields(&[(0, b(h))]));
    assert_eq!(set(&mut t, A2), Status::SUCCESS);
    let ev = t.events();
    assert!(ev.contains(&(
        event::ACTIVE_PRESET_CHANGE,
        st(vec![(0, Value::Null), (1, b(A2))])
    )));
    assert_eq!(set(&mut t, A1), Status::SUCCESS);
    assert!(t.events().contains(&(
        event::ACTIVE_PRESET_CHANGE,
        st(vec![(0, b(A2)), (1, b(A1))])
    )));
    let set =
        |t: &mut T, h: &[u8]| t.invoke(cmd::SET_ACTIVE_SCHEDULE_REQUEST, fields(&[(0, b(h))]));
    assert_eq!(set(&mut t, S1), Status::SUCCESS);
    assert!(t.events().contains(&(
        event::ACTIVE_SCHEDULE_CHANGE,
        st(vec![(0, Value::Null), (1, b(S1))])
    )));
    assert_eq!(set(&mut t, S2), Status::SUCCESS);
    assert!(t.events().contains(&(
        event::ACTIVE_SCHEDULE_CHANGE,
        st(vec![(0, b(S1)), (1, b(S2))])
    )));
}

// The feature is in the FeatureMap; without it, no events.
// req: APP-4.3.13.1-001
#[test]
fn only_with_the_feature() {
    let mut t = setup();
    let fm = t.read(FEATURE_MAP);
    assert!(matches!(fm, Value::Unsigned(m) if m & u64::from(thf::TEVT) != 0));
    let mut t = setup_device(device(th::Config::heat_cool()));
    t.events();
    assert_eq!(
        t.write(attr::SYSTEM_MODE, u(mode::HEAT.into())),
        Status::SUCCESS
    );
    t.report(attr::LOCAL_TEMPERATURE, s(2000));
    assert!(t.events().is_empty());
}

// On a device that follows its thing, a write changes nothing until the
// thing reports, and the event comes with the report.
// req: APP-4.3.13.1-001, APP-4.3.13.1.2-009
#[test]
fn a_following_device_tells_what_the_thing_reports() {
    let mut t = setup_device(device(config()).following_reports());
    t.events();
    assert_eq!(
        t.write(attr::SYSTEM_MODE, u(mode::HEAT.into())),
        Status::SUCCESS
    );
    assert!(t.events().is_empty());
    assert!(
        t.w.node
            .take_effects()
            .iter()
            .any(|(_, e)| matches!(e, Effect::Written { .. }))
    );
    t.report(attr::SYSTEM_MODE, u(mode::HEAT.into()));
    assert_eq!(
        t.events(),
        vec![(
            event::SYSTEM_MODE_CHANGE,
            st(vec![(0, u(mode::AUTO.into())), (1, u(mode::HEAT.into()))])
        )]
    );
}

// A thermostat acting on what an Ambient Context Sensing server tells it
// makes a Thermostat Suggestion of its own, weighed with the clients'.
// req: DEV-9.1.6-001
#[test]
fn a_suggestion_of_the_thermostat_s_own() {
    let mut c = config();
    c.features |= thf::TSUGGEST;
    c.attributes.insert(attr::TEMPERATURE_SETPOINT_HOLD);
    let mut t = setup_device(device(c));
    let now = t.w.now;
    let utc = std::time::UNIX_EPOCH + Duration::from_secs(1_767_225_600);
    t.w.node.set_wall_clock(Some((utc, 0)), now).unwrap();
    let now = t.w.now;
    let r =
        t.w.node
            .suggest_thermostat(b"thermostat", A2, None, 29, now);
    assert_eq!(r.unwrap(), Err(Status::CONSTRAINT_ERROR));
    let r =
        t.w.node
            .suggest_thermostat(b"thermostat", &[0xEE], None, 30, now);
    assert_eq!(r.unwrap(), Err(Status::NOT_FOUND));
    let id =
        t.w.node
            .suggest_thermostat(b"thermostat", A2, None, 30, now)
            .unwrap()
            .unwrap();
    let cur = t.read(attr::CURRENT_THERMOSTAT_SUGGESTION);
    assert_eq!(field(&cur, 0), Some(&u(id.into())));
    assert_eq!(t.read(attr::ACTIVE_PRESET_HANDLE), b(A2));
    match t.read(attr::THERMOSTAT_SUGGESTIONS) {
        Value::Array(a) => assert_eq!(a.len(), 1),
        v => panic!("{v:?}"),
    }
}
