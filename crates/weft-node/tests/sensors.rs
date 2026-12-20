//! Sensors and switches on application endpoints: Boolean State (App 1.7),
//! Switch (1.13), the measurement clusters (2.2 to 2.6) and Occupancy
//! Sensing (2.7), end to end.

mod support;

use std::time::Duration;

use support::wire::*;
use support::*;
use weft_im::engine::model::Endpoint;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::boolean_state as bs;
use weft_node::app::measurement::{self as ms, Measure};
use weft_node::app::occupancy::{self as occ, HoldLimits, feature as of};
use weft_node::app::switch::{self as sw, event as se, feature as sf};
use weft_node::app::{Device, DeviceError, Effect};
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

fn setup(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let n = expose(&mut w, b"thing", d);
    T { w, a, c, n }
}

fn expose(w: &mut World, key: &[u8], d: Device) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(key, e, now).unwrap()
}

fn num(v: &Value) -> i64 {
    match v {
        Value::Unsigned(n) => *n as i64,
        Value::Signed(n) => *n,
        Value::Bool(b) => (*b).into(),
        v => panic!("number: {v:?}"),
    }
}

impl T {
    fn read(&mut self, cl: u32, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, cl, at)
    }

    fn rd(&mut self, cl: u32, at: u32) -> Value {
        self.read(cl, at).expect("readable")
    }

    fn write(&mut self, cl: u32, at: u32, v: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .write(a, c, AttributePath::new(n, cl, at), v)
            .unwrap()[0]
    }

    fn report(&mut self, cl: u32, at: u32, v: Value) -> Result<(), ExposeError> {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"thing", cl, at, v, now);
        self.w.pump();
        r
    }

    fn attributes(&mut self, cl: u32) -> Vec<i64> {
        match self.rd(cl, ATTRIBUTE_LIST) {
            Value::Array(a) => a.iter().map(|e| num(&e.value)).collect(),
            v => panic!("{v:?}"),
        }
    }

    /// The events of `cluster` on the endpoint so far, as (event, fields).
    fn events(&self, cluster: u32) -> Vec<(u32, Vec<i64>)> {
        self.w
            .node
            .engine
            .events
            .records()
            .filter(|r| r.endpoint == self.n && r.cluster == cluster)
            .map(|r| {
                let f = match &r.data {
                    Value::Structure(m) => m.iter().map(|e| num(&e.value)).collect(),
                    v => panic!("{v:?}"),
                };
                (r.event, f)
            })
            .collect()
    }
}

// StateValue as the thing reports it, with a StateChange event for each
// change when ChangeEvent is on.
// req: APP-1.7.1-001, APP-1.7.4-001, APP-1.7.4.1-001, APP-1.7.6.1-001, APP-1.7.6.1.1-001, CORE-9.12.4.2-001
#[test]
fn boolean_state_follows_the_thing() {
    let mut t = setup(Device::new().with_boolean_state(bs::Config {
        change_event: true,
        state: false,
    }));
    assert_eq!(t.rd(bs::ID, CLUSTER_REVISION), Value::Unsigned(3));
    assert_eq!(t.rd(bs::ID, FEATURE_MAP), Value::Unsigned(1));
    assert_eq!(t.rd(bs::ID, bs::attr::STATE_VALUE), Value::Bool(false));
    t.report(bs::ID, bs::attr::STATE_VALUE, Value::Bool(true))
        .unwrap();
    t.report(bs::ID, bs::attr::STATE_VALUE, Value::Bool(true))
        .unwrap();
    assert_eq!(t.rd(bs::ID, bs::attr::STATE_VALUE), Value::Bool(true));
    t.report(bs::ID, bs::attr::STATE_VALUE, Value::Bool(false))
        .unwrap();
    assert_eq!(
        t.events(bs::ID),
        vec![
            (bs::event::STATE_CHANGE, vec![1]),
            (bs::event::STATE_CHANGE, vec![0])
        ]
    );
    assert!(
        t.report(bs::ID, bs::attr::STATE_VALUE, Value::Unsigned(1))
            .is_err()
    );
    // Without the feature, no events.
    let mut t = setup(Device::new().with_boolean_state(bs::Config::default()));
    assert_eq!(t.rd(bs::ID, FEATURE_MAP), Value::Unsigned(0));
    t.report(bs::ID, bs::attr::STATE_VALUE, Value::Bool(true))
        .unwrap();
    assert!(t.events(bs::ID).is_empty());
}

// The five measurement clusters: their revisions, limits and readings;
// a reading outside the limits is refused; null is unknown.
// req: APP-2.2.1-001, APP-2.2.5.1-001, APP-2.2.5.2-001, APP-2.2.5.3-001, APP-2.2.5.5-001, APP-2.2.5.5-002, APP-2.3.1-001, APP-2.3.4.1-001, APP-2.3.4.2-001, APP-2.4.1-001, APP-2.4.4-001, APP-2.4.5.1-001, APP-2.4.5.2-001, APP-2.4.5.3-001, APP-2.4.5.5-001, APP-2.4.5.6-001, APP-2.4.5.7-001, APP-2.4.5.8-001, APP-2.4.5.9-001, APP-2.5.1-001, APP-2.5.4.1-001, APP-2.5.4.1-002, APP-2.5.4.2-001, APP-2.5.4.3-001, APP-2.6.1-001, APP-2.6.4.1-001
#[test]
fn measurements_are_reported_within_their_limits() {
    use ms::attr::*;
    // Illuminance, with the sensor type and 0 for too dark.
    let mut c = ms::Config::new(Measure::Illuminance, Some(1), Some(40001));
    c.light_sensor_type = Some(Some(1));
    c.tolerance = Some(20);
    let mut t = setup(Device::new().with_measurement(c));
    let id = ms::id::ILLUMINANCE;
    assert_eq!(t.rd(id, CLUSTER_REVISION), Value::Unsigned(5));
    assert_eq!(t.rd(id, MEASURED_VALUE), Value::Null);
    assert_eq!(t.rd(id, MIN_MEASURED_VALUE), Value::Unsigned(1));
    assert_eq!(t.rd(id, MAX_MEASURED_VALUE), Value::Unsigned(40001));
    assert_eq!(t.rd(id, TOLERANCE), Value::Unsigned(20));
    assert_eq!(t.rd(id, LIGHT_SENSOR_TYPE), Value::Unsigned(1));
    t.report(id, MEASURED_VALUE, Value::Unsigned(30001))
        .unwrap();
    assert_eq!(t.rd(id, MEASURED_VALUE), Value::Unsigned(30001));
    t.report(id, MEASURED_VALUE, Value::Unsigned(0)).unwrap();
    assert_eq!(t.rd(id, MEASURED_VALUE), Value::Unsigned(0));
    assert!(
        t.report(id, MEASURED_VALUE, Value::Unsigned(40002))
            .is_err()
    );
    t.report(id, MEASURED_VALUE, Value::Null).unwrap();
    assert_eq!(t.rd(id, MEASURED_VALUE), Value::Null);
    // A reserved sensor type is refused.
    let mut bad = ms::Config::new(Measure::Illuminance, None, None);
    bad.light_sensor_type = Some(Some(2));
    assert!(matches!(
        t.w.node.device(Device::new().with_measurement(bad)),
        Err(DeviceError::Setting(ms::id::ILLUMINANCE))
    ));
    // Temperature, with unknown limits.
    let mut t =
        setup(Device::new().with_measurement(ms::Config::new(Measure::Temperature, None, None)));
    let id = ms::id::TEMPERATURE;
    assert_eq!(t.rd(id, CLUSTER_REVISION), Value::Unsigned(6));
    assert_eq!(t.rd(id, MIN_MEASURED_VALUE), Value::Null);
    assert_eq!(t.read(id, TOLERANCE), Err(Status::UNSUPPORTED_ATTRIBUTE));
    t.report(id, MEASURED_VALUE, Value::Signed(-1250)).unwrap();
    assert_eq!(num(&t.rd(id, MEASURED_VALUE)), -1250);
    assert!(t.report(id, MEASURED_VALUE, Value::Signed(-27316)).is_err());
    // Pressure, extended.
    let mut c = ms::Config::new(Measure::Pressure, Some(300), Some(1100));
    c.scaled = Some(ms::Scaled {
        range: ms::Range {
            min: Some(3000),
            max: Some(11000),
        },
        tolerance: Some(5),
        scale: -1,
    });
    let mut t = setup(Device::new().with_measurement(c));
    let id = ms::id::PRESSURE;
    assert_eq!(t.rd(id, FEATURE_MAP), Value::Unsigned(1));
    assert_eq!(num(&t.rd(id, SCALE)), -1);
    assert_eq!(t.rd(id, SCALED_TOLERANCE), Value::Unsigned(5));
    t.report(id, MEASURED_VALUE, Value::Unsigned(1013)).unwrap();
    t.report(id, SCALED_VALUE, Value::Unsigned(10132)).unwrap();
    assert_eq!(t.rd(id, SCALED_VALUE), Value::Signed(10132));
    assert!(t.report(id, SCALED_VALUE, Value::Unsigned(2000)).is_err());
    // Without EXT there is no scaled value.
    let mut t =
        setup(Device::new().with_measurement(ms::Config::new(Measure::Pressure, None, None)));
    assert_eq!(t.read(id, SCALED_VALUE), Err(Status::UNSUPPORTED_ATTRIBUTE));
    assert!(t.report(id, SCALED_VALUE, Value::Unsigned(1)).is_err());
    // Flow and humidity.
    let mut t =
        setup(Device::new().with_measurement(ms::Config::new(Measure::Flow, Some(0), Some(500))));
    assert_eq!(t.rd(ms::id::FLOW, CLUSTER_REVISION), Value::Unsigned(5));
    t.report(ms::id::FLOW, MEASURED_VALUE, Value::Unsigned(125))
        .unwrap();
    assert_eq!(t.rd(ms::id::FLOW, MEASURED_VALUE), Value::Unsigned(125));
    let mut t = setup(Device::new().with_measurement(ms::Config::new(
        Measure::RelativeHumidity,
        Some(0),
        Some(10000),
    )));
    let id = ms::id::RELATIVE_HUMIDITY;
    assert_eq!(t.rd(id, CLUSTER_REVISION), Value::Unsigned(5));
    t.report(id, MEASURED_VALUE, Value::Unsigned(4550)).unwrap();
    assert_eq!(t.rd(id, MEASURED_VALUE), Value::Unsigned(4550));
    assert!(
        t.report(id, MEASURED_VALUE, Value::Unsigned(10001))
            .is_err()
    );
}

// A latching switch: each move to a new position is a SwitchLatched
// event with that position; the position is kept across a restart.
// req: APP-1.13.1-001, APP-1.13.4-001, APP-1.13.5.1-001, APP-1.13.5.2-001, APP-1.13.5.2-002, APP-1.13.6.1-001, APP-1.13.6.1-002, APP-1.13.6.1.1-001, APP-1.13.10-001, APP-1.13.10-002, APP-1.13.10.1-001
#[test]
fn a_latching_switch() {
    let mut t = setup(Device::new().with_switch(sw::Config::latching(3)));
    assert_eq!(t.rd(sw::ID, CLUSTER_REVISION), Value::Unsigned(2));
    assert_eq!(t.rd(sw::ID, FEATURE_MAP), Value::Unsigned(1));
    assert_eq!(
        t.rd(sw::ID, sw::attr::NUMBER_OF_POSITIONS),
        Value::Unsigned(3)
    );
    assert_eq!(t.rd(sw::ID, sw::attr::CURRENT_POSITION), Value::Unsigned(0));
    for p in [1, 2, 2, 1] {
        t.report(sw::ID, sw::attr::CURRENT_POSITION, Value::Unsigned(p))
            .unwrap();
    }
    assert!(
        t.report(sw::ID, sw::attr::CURRENT_POSITION, Value::Unsigned(3))
            .is_err()
    );
    assert_eq!(t.rd(sw::ID, sw::attr::CURRENT_POSITION), Value::Unsigned(1));
    assert_eq!(
        t.events(sw::ID),
        vec![
            (se::SWITCH_LATCHED, vec![1]),
            (se::SWITCH_LATCHED, vec![2]),
            (se::SWITCH_LATCHED, vec![1]),
        ]
    );
    let mut w = t.w.restart();
    let n = expose(
        &mut w,
        b"thing",
        Device::new().with_switch(sw::Config::latching(3)),
    );
    let a = w.admin();
    let mut d = drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).unwrap();
    assert_eq!(
        w.read_at(a, c, n, sw::ID, sw::attr::CURRENT_POSITION),
        Ok(Value::Unsigned(1))
    );
    // Fewer than two positions is not a switch.
    assert!(
        w.node
            .device(Device::new().with_switch(sw::Config::latching(1)))
            .is_err()
    );
}

fn press(t: &mut T, p: u64, hold_ms: u64) {
    t.report(sw::ID, sw::attr::CURRENT_POSITION, Value::Unsigned(p))
        .unwrap();
    t.w.advance(Duration::from_millis(hold_ms));
    t.report(sw::ID, sw::attr::CURRENT_POSITION, Value::Unsigned(0))
        .unwrap();
}

fn idle(t: &mut T, ms: u64) {
    t.w.advance(Duration::from_millis(ms));
}

// MS only: one InitialPress per press, however long.
// req: APP-1.13.6.1.1-002, APP-1.13.6.1.1-003, APP-1.13.6.1.1-004, APP-1.13.7.3-001, APP-1.13.7.3-002, APP-1.13.7.2-001, APP-1.13.7.2-002
#[test]
fn a_plain_push_button() {
    let mut t = setup(Device::new().with_switch(sw::Config::momentary(0)));
    assert_eq!(t.rd(sw::ID, FEATURE_MAP), Value::Unsigned(sf::MS.into()));
    press(&mut t, 1, 100);
    press(&mut t, 1, 5000);
    assert_eq!(
        t.events(sw::ID),
        vec![(se::INITIAL_PRESS, vec![1]), (se::INITIAL_PRESS, vec![1])]
    );
    // MSR without MSL: ShortRelease even after a long press.
    let mut t = setup(Device::new().with_switch(sw::Config::momentary(sf::MSR)));
    press(&mut t, 1, 5000);
    assert_eq!(
        t.events(sw::ID),
        vec![(se::INITIAL_PRESS, vec![1]), (se::SHORT_RELEASE, vec![1])]
    );
}

// MSR and MSL: short presses end on ShortRelease, long ones on a single
// LongPress and a LongRelease.
// req: APP-1.13.6.1.1-005, APP-1.13.6.1.1-011, APP-1.13.6.1.1-012, APP-1.13.6.1.1-014, APP-1.13.6.1.1-015, APP-1.13.6.1.1-016, APP-1.13.6.1.1-017, APP-1.13.6.1.1-018, APP-1.13.6.1.1-019, APP-1.13.6.1.1-020, APP-1.13.6.1.1-021, APP-1.13.7.1-001, APP-1.13.7.1-002, APP-1.13.10-003
#[test]
fn long_presses() {
    let mut t = setup(Device::new().with_switch(sw::Config::momentary(sf::MSR | sf::MSL)));
    press(&mut t, 1, 200);
    press(&mut t, 1, 4000);
    assert_eq!(
        t.events(sw::ID),
        vec![
            (se::INITIAL_PRESS, vec![1]),
            (se::SHORT_RELEASE, vec![1]),
            (se::INITIAL_PRESS, vec![1]),
            (se::LONG_PRESS, vec![1]),
            (se::LONG_RELEASE, vec![1]),
        ]
    );
}

// MSM without AS: every press its InitialPress (and ShortRelease with
// MSR), MultiPressOngoing from the second, MultiPressComplete at the end;
// a long first press is a long-press cycle; long presses within a
// sequence count as presses; beyond MultiPressMax the count is 0.
// req: APP-1.13.5.3-001, APP-1.13.5.3-003, APP-1.13.6.1.1-006, APP-1.13.6.1.1-007, APP-1.13.6.1.1-008, APP-1.13.6.1.1-009, APP-1.13.6.1.1-010, APP-1.13.6.1.1-023, APP-1.13.6.1.1-024, APP-1.13.6.1.1-025, APP-1.13.6.1.1-026, APP-1.13.6.1.1-027, APP-1.13.6.1.1-028, APP-1.13.6.1.1-029, APP-1.13.6.1.1-030, APP-1.13.8-001, APP-1.13.8-002, APP-1.13.8-003, APP-1.13.8-004, APP-1.13.8.1-001, APP-1.13.8.1-002, APP-1.13.8.1-003, APP-1.13.8.1-004, APP-1.13.8.1-005, APP-1.13.8.1-006, APP-1.13.8.1-007, APP-1.13.8.1-008, APP-1.13.8.1-009, APP-1.13.8.1-010, APP-1.13.8.1-011, APP-1.13.8.1-012, APP-1.13.8.1-013, APP-1.13.8.1-014, APP-1.13.8.1-015, APP-1.13.8.1-016, APP-1.13.8.1-017, APP-1.13.8.1-018, APP-1.13.8.1-019, APP-1.13.8.1-020, APP-1.13.8.1-021, APP-1.13.8.1-022
#[test]
fn multi_presses() {
    let mut c = sw::Config::momentary(sf::MSR | sf::MSL | sf::MSM);
    c.multi_press_max = 3;
    let mut t = setup(Device::new().with_switch(c));
    assert_eq!(t.rd(sw::ID, sw::attr::MULTI_PRESS_MAX), Value::Unsigned(3));
    let (ip, sr, mo, mc) = (
        se::INITIAL_PRESS,
        se::SHORT_RELEASE,
        se::MULTI_PRESS_ONGOING,
        se::MULTI_PRESS_COMPLETE,
    );
    // Single.
    press(&mut t, 1, 100);
    idle(&mut t, 1000);
    // Double, the second press long.
    press(&mut t, 1, 100);
    idle(&mut t, 200);
    press(&mut t, 1, 3000);
    idle(&mut t, 1000);
    // A long press, then a triple.
    press(&mut t, 1, 3000);
    for _ in 0..3 {
        idle(&mut t, 200);
        press(&mut t, 1, 100);
    }
    idle(&mut t, 1000);
    // Four presses: aborted.
    for _ in 0..4 {
        press(&mut t, 1, 100);
        idle(&mut t, 200);
    }
    idle(&mut t, 1000);
    assert_eq!(
        t.events(sw::ID),
        vec![
            (ip, vec![1]),
            (sr, vec![1]),
            (mc, vec![1, 1]),
            (ip, vec![1]),
            (sr, vec![1]),
            (ip, vec![1]),
            (mo, vec![1, 2]),
            (sr, vec![1]),
            (mc, vec![1, 2]),
            (ip, vec![1]),
            (se::LONG_PRESS, vec![1]),
            (se::LONG_RELEASE, vec![1]),
            (ip, vec![1]),
            (sr, vec![1]),
            (ip, vec![1]),
            (mo, vec![1, 2]),
            (sr, vec![1]),
            (ip, vec![1]),
            (mo, vec![1, 3]),
            (sr, vec![1]),
            (mc, vec![1, 3]),
            (ip, vec![1]),
            (sr, vec![1]),
            (ip, vec![1]),
            (mo, vec![1, 2]),
            (sr, vec![1]),
            (ip, vec![1]),
            (mo, vec![1, 3]),
            (sr, vec![1]),
            (sr, vec![1]),
            (mc, vec![1, 0]),
        ]
    );
}

// AS: one InitialPress per cycle, no ShortRelease or MultiPressOngoing.
// req: APP-1.13.6.1.1-013, APP-1.13.6.1.1-022, APP-1.13.8.2-001, APP-1.13.8.2-002, APP-1.13.8.2-003
#[test]
fn an_action_switch() {
    let mut t = setup(Device::new().with_switch(sw::Config::momentary(sf::AS | sf::MSM | sf::MSL)));
    press(&mut t, 1, 100);
    idle(&mut t, 200);
    press(&mut t, 1, 100);
    idle(&mut t, 1000);
    press(&mut t, 1, 3000);
    assert_eq!(
        t.events(sw::ID),
        vec![
            (se::INITIAL_PRESS, vec![1]),
            (se::MULTI_PRESS_COMPLETE, vec![1, 2]),
            (se::INITIAL_PRESS, vec![1]),
            (se::LONG_PRESS, vec![1]),
            (se::LONG_RELEASE, vec![1]),
        ]
    );
}

// Several pressed positions: the events name them.
// req: APP-1.13.10-002, APP-1.13.10-003
#[test]
fn a_joystick() {
    let mut c = sw::Config::momentary(sf::MSR);
    c.positions = 9;
    let mut t = setup(Device::new().with_switch(c));
    let pos = |t: &mut T, p| {
        t.report(sw::ID, sw::attr::CURRENT_POSITION, Value::Unsigned(p))
            .unwrap()
    };
    pos(&mut t, 3);
    pos(&mut t, 0);
    pos(&mut t, 6);
    pos(&mut t, 5);
    pos(&mut t, 0);
    assert_eq!(
        t.events(sw::ID),
        vec![
            (se::INITIAL_PRESS, vec![3]),
            (se::SHORT_RELEASE, vec![3]),
            (se::INITIAL_PRESS, vec![6]),
            (se::INITIAL_PRESS, vec![5]),
            (se::SHORT_RELEASE, vec![5]),
        ]
    );
}

// Occupancy as the thing processes it, the legacy sensor type from the
// features, OccupancyChanged events.
// req: APP-2.7.1-001, APP-2.7.1.1-001, APP-2.7.1.1-002, APP-2.7.4-001, APP-2.7.5.1.1-001, APP-2.7.5.1.1-002, APP-2.7.5.1.1-003, APP-2.7.6.1-001, APP-2.7.6.2-001, APP-2.7.6.2-002, APP-2.7.7.1-001, APP-2.7.7.1.1-001
#[test]
fn occupancy_from_the_thing() {
    let mut t = setup(Device::new().with_occupancy(occ::Config::new(of::RAD | of::OCCEVENT)));
    assert_eq!(t.rd(occ::ID, CLUSTER_REVISION), Value::Unsigned(7));
    assert_eq!(
        t.rd(occ::ID, FEATURE_MAP),
        Value::Unsigned((of::RAD | of::OCCEVENT).into())
    );
    // No PIR, US or PHY: shown as PIR.
    assert_eq!(
        t.rd(occ::ID, occ::attr::OCCUPANCY_SENSOR_TYPE),
        Value::Unsigned(0)
    );
    assert_eq!(
        t.rd(occ::ID, occ::attr::OCCUPANCY_SENSOR_TYPE_BITMAP),
        Value::Unsigned(1)
    );
    assert_eq!(
        t.read(occ::ID, occ::attr::HOLD_TIME),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    t.report(occ::ID, occ::attr::OCCUPANCY, Value::Unsigned(1))
        .unwrap();
    assert_eq!(t.rd(occ::ID, occ::attr::OCCUPANCY), Value::Unsigned(1));
    t.report(occ::ID, occ::attr::OCCUPANCY, Value::Unsigned(0))
        .unwrap();
    assert_eq!(
        t.events(occ::ID),
        vec![
            (occ::event::OCCUPANCY_CHANGED, vec![1]),
            (occ::event::OCCUPANCY_CHANGED, vec![0]),
        ]
    );
    assert!(
        t.report(occ::ID, occ::attr::OCCUPANCY, Value::Unsigned(2))
            .is_err()
    );
    // The mapping of App 2.7.6.2.
    for (f, bitmap, ty) in [
        (of::PIR, 1, 0),
        (of::US, 2, 1),
        (of::PIR | of::US, 3, 2),
        (of::PHY, 4, 3),
        (of::PIR | of::PHY, 5, 0),
        (of::US | of::PHY, 6, 1),
        (of::PIR | of::US | of::PHY, 7, 2),
    ] {
        let mut t = setup(Device::new().with_occupancy(occ::Config::new(f)));
        assert_eq!(
            t.rd(occ::ID, occ::attr::OCCUPANCY_SENSOR_TYPE_BITMAP),
            Value::Unsigned(bitmap)
        );
        assert_eq!(
            t.rd(occ::ID, occ::attr::OCCUPANCY_SENSOR_TYPE),
            Value::Unsigned(ty)
        );
        assert!(t.events(occ::ID).is_empty());
    }
}

fn holding(features: u32, legacy: bool) -> occ::Config {
    occ::Config {
        features,
        hold: Some(HoldLimits {
            min: 5,
            max: 600,
            default: 30,
        }),
        legacy,
        hold_by_node: true,
    }
}

// HoldTime within its limits, written by a client; the legacy delays
// follow it both ways, only for the modalities that allow them; the
// node holds occupancy for HoldTime after the last detection.
// req: APP-2.7.5.1.1-004, APP-2.7.5.1.1-005, APP-2.7.5.1.1-006, APP-2.7.6.3-001, APP-2.7.6.3-003, APP-2.7.6.4-001, APP-2.7.6.5-001, APP-2.7.6.5-002, APP-2.7.6.5-003, APP-2.7.6.5-004, APP-2.7.6.5-005, APP-2.7.6.5-006, APP-2.7.6.5-007, APP-2.7.6.6-001, APP-2.7.6.9-001, APP-2.7.6.12-001, CORE-7.18.3.2-001
#[test]
fn hold_time() {
    let mut t = setup(Device::new().with_occupancy(holding(of::PIR, true)));
    let limits = t.rd(occ::ID, occ::attr::HOLD_TIME_LIMITS);
    assert_eq!(field(&limits, 0), Some(&Value::Unsigned(5)));
    assert_eq!(field(&limits, 1), Some(&Value::Unsigned(600)));
    assert_eq!(field(&limits, 2), Some(&Value::Unsigned(30)));
    assert_eq!(t.rd(occ::ID, occ::attr::HOLD_TIME), Value::Unsigned(30));
    let attrs = t.attributes(occ::ID);
    for a in [0x10, 0x11, 0x12] {
        assert!(attrs.contains(&a), "{a:#x}");
    }
    for a in [0x20, 0x21, 0x22, 0x30, 0x31, 0x32] {
        assert!(!attrs.contains(&a), "{a:#x}");
    }
    assert_eq!(
        t.write(occ::ID, occ::attr::HOLD_TIME, Value::Unsigned(0)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.write(occ::ID, occ::attr::HOLD_TIME, Value::Unsigned(601)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.write(occ::ID, occ::attr::HOLD_TIME, Value::Unsigned(10)),
        Status::SUCCESS
    );
    assert_eq!(
        t.rd(occ::ID, occ::attr::PIR_OCCUPIED_TO_UNOCCUPIED_DELAY),
        Value::Unsigned(10)
    );
    assert_eq!(
        t.write(
            occ::ID,
            occ::attr::PIR_OCCUPIED_TO_UNOCCUPIED_DELAY,
            Value::Unsigned(20)
        ),
        Status::SUCCESS
    );
    assert_eq!(t.rd(occ::ID, occ::attr::HOLD_TIME), Value::Unsigned(20));
    assert!(t.w.node.take_effects().iter().any(|(_, e)| matches!(
        e,
        Effect::Written {
            cluster: occ::ID,
            attribute: occ::attr::HOLD_TIME,
            ..
        }
    )));
    // Detections: occupied at the first, unoccupied 20 s after the last
    // ends.
    t.report(occ::ID, occ::attr::OCCUPANCY, Value::Unsigned(1))
        .unwrap();
    assert_eq!(t.rd(occ::ID, occ::attr::OCCUPANCY), Value::Unsigned(1));
    t.report(occ::ID, occ::attr::OCCUPANCY, Value::Unsigned(0))
        .unwrap();
    idle(&mut t, 15_000);
    t.report(occ::ID, occ::attr::OCCUPANCY, Value::Unsigned(1))
        .unwrap();
    t.report(occ::ID, occ::attr::OCCUPANCY, Value::Unsigned(0))
        .unwrap();
    idle(&mut t, 15_000);
    assert_eq!(t.rd(occ::ID, occ::attr::OCCUPANCY), Value::Unsigned(1));
    idle(&mut t, 5_000);
    assert_eq!(t.rd(occ::ID, occ::attr::OCCUPANCY), Value::Unsigned(0));
    // Ultrasonic and physical contact sets for those modalities.
    let mut t = setup(Device::new().with_occupancy(holding(of::US | of::PHY, true)));
    let attrs = t.attributes(occ::ID);
    for a in [0x20, 0x21, 0x22, 0x30, 0x31, 0x32] {
        assert!(attrs.contains(&a), "{a:#x}");
    }
    assert!(!attrs.contains(&0x10));
    assert_eq!(
        t.write(occ::ID, occ::attr::HOLD_TIME, Value::Unsigned(40)),
        Status::SUCCESS
    );
    assert_eq!(
        t.rd(occ::ID, occ::attr::ULTRASONIC_OCCUPIED_TO_UNOCCUPIED_DELAY),
        Value::Unsigned(40)
    );
    assert_eq!(
        t.rd(
            occ::ID,
            occ::attr::PHYSICAL_CONTACT_OCCUPIED_TO_UNOCCUPIED_DELAY
        ),
        Value::Unsigned(40)
    );
    // Legacy attributes without HoldTime, or limits that break the rules,
    // are refused.
    let mut bad = holding(of::PIR, true);
    bad.hold = None;
    assert!(t.w.node.device(Device::new().with_occupancy(bad)).is_err());
    let mut bad = holding(of::PIR, false);
    bad.hold = Some(HoldLimits {
        min: 1,
        max: 9,
        default: 5,
    });
    assert!(t.w.node.device(Device::new().with_occupancy(bad)).is_err());
}

// A sensor that keeps its own hold time reports the value it applied:
// a write changes nothing until then, the legacy delays follow, and a
// value outside HoldTimeLimits is refused as a write would be.
// req: CORE-9.12.4.2-001, APP-2.7.6.3-001
#[test]
fn hold_time_as_the_sensor_applied_it() {
    let mut t = setup(
        Device::new()
            .with_occupancy(holding(of::PIR, true))
            .following_reports(),
    );
    let was = t.rd(occ::ID, occ::attr::HOLD_TIME);
    assert_ne!(was, Value::Unsigned(60));
    assert_eq!(
        t.write(occ::ID, occ::attr::HOLD_TIME, Value::Unsigned(60)),
        Status::SUCCESS
    );
    assert_eq!(t.rd(occ::ID, occ::attr::HOLD_TIME), was);
    // The sensor kept 45.
    t.report(occ::ID, occ::attr::HOLD_TIME, Value::Unsigned(45))
        .unwrap();
    assert_eq!(t.rd(occ::ID, occ::attr::HOLD_TIME), Value::Unsigned(45));
    assert_eq!(
        t.rd(occ::ID, occ::attr::PIR_OCCUPIED_TO_UNOCCUPIED_DELAY),
        Value::Unsigned(45)
    );
    t.report(
        occ::ID,
        occ::attr::PIR_OCCUPIED_TO_UNOCCUPIED_DELAY,
        Value::Unsigned(50),
    )
    .unwrap();
    assert_eq!(t.rd(occ::ID, occ::attr::HOLD_TIME), Value::Unsigned(50));
    assert!(
        t.report(occ::ID, occ::attr::HOLD_TIME, Value::Unsigned(601))
            .is_err()
    );
    assert_eq!(t.rd(occ::ID, occ::attr::HOLD_TIME), Value::Unsigned(50));
    assert!(
        t.report(occ::ID, occ::attr::HOLD_TIME_LIMITS, Value::Unsigned(1))
            .is_err()
    );
}

// The UnoccupiedToOccupied delay and threshold, applied by the node: the
// threshold of detections within the delay after the first.
// req: APP-2.7.6.7-001, APP-2.7.6.8-001, APP-2.7.6.10-001, APP-2.7.6.11-001, APP-2.7.6.13-001, APP-2.7.6.14-001
#[test]
fn unoccupied_to_occupied() {
    let mut t = setup(Device::new().with_occupancy(holding(of::PIR, true)));
    assert_eq!(
        t.rd(occ::ID, occ::attr::PIR_UNOCCUPIED_TO_OCCUPIED_THRESHOLD),
        Value::Unsigned(1)
    );
    assert_eq!(
        t.write(
            occ::ID,
            occ::attr::PIR_UNOCCUPIED_TO_OCCUPIED_THRESHOLD,
            Value::Unsigned(0)
        ),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.write(
            occ::ID,
            occ::attr::PIR_UNOCCUPIED_TO_OCCUPIED_DELAY,
            Value::Unsigned(3)
        ),
        Status::SUCCESS
    );
    assert_eq!(
        t.write(
            occ::ID,
            occ::attr::PIR_UNOCCUPIED_TO_OCCUPIED_THRESHOLD,
            Value::Unsigned(2)
        ),
        Status::SUCCESS
    );
    let detect = |t: &mut T| {
        t.report(occ::ID, occ::attr::OCCUPANCY, Value::Unsigned(1))
            .unwrap();
        t.report(occ::ID, occ::attr::OCCUPANCY, Value::Unsigned(0))
            .unwrap();
    };
    // One detection in 3 s: not occupied.
    detect(&mut t);
    idle(&mut t, 3000);
    assert_eq!(t.rd(occ::ID, occ::attr::OCCUPANCY), Value::Unsigned(0));
    // Two: occupied when the 3 s are up, and held 30 s from the last.
    detect(&mut t);
    idle(&mut t, 1000);
    detect(&mut t);
    assert_eq!(t.rd(occ::ID, occ::attr::OCCUPANCY), Value::Unsigned(0));
    idle(&mut t, 2000);
    assert_eq!(t.rd(occ::ID, occ::attr::OCCUPANCY), Value::Unsigned(1));
    idle(&mut t, 27_500);
    assert_eq!(t.rd(occ::ID, occ::attr::OCCUPANCY), Value::Unsigned(1));
    idle(&mut t, 1_000);
    assert_eq!(t.rd(occ::ID, occ::attr::OCCUPANCY), Value::Unsigned(0));
    // The settings are kept across a restart.
    let mut w = t.w.restart();
    let n = expose(
        &mut w,
        b"thing",
        Device::new().with_occupancy(holding(of::PIR, true)),
    );
    let a = w.admin();
    let mut d = drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).unwrap();
    assert_eq!(
        w.read_at(
            a,
            c,
            n,
            occ::ID,
            occ::attr::PIR_UNOCCUPIED_TO_OCCUPIED_THRESHOLD
        ),
        Ok(Value::Unsigned(2))
    );
}

fn gesture(t: &mut T, g: sw::Gesture) -> Result<(), ExposeError> {
    let now = t.w.now;
    let r = t.w.node.switch_gesture(b"thing", g, now);
    t.w.pump();
    r
}

// A thing that classifies its presses gives them whole: the events come
// at once, in the order presses of the same kind give them.
// req: APP-1.13.6.1.1-006, APP-1.13.6.1.1-014, APP-1.13.7.1-001, APP-1.13.8-001, APP-1.13.8.1-001
#[test]
fn classified_presses() {
    use sw::Gesture as G;
    let mut c = sw::Config::momentary(sf::MSR | sf::MSL | sf::MSM);
    c.multi_press_max = 3;
    let mut t = setup(Device::new().with_switch(c));
    let (ip, sr, mo, mc) = (
        se::INITIAL_PRESS,
        se::SHORT_RELEASE,
        se::MULTI_PRESS_ONGOING,
        se::MULTI_PRESS_COMPLETE,
    );
    gesture(
        &mut t,
        G::Presses {
            position: 1,
            count: 1,
        },
    )
    .unwrap();
    gesture(
        &mut t,
        G::Presses {
            position: 1,
            count: 2,
        },
    )
    .unwrap();
    gesture(&mut t, G::LongPress { position: 1 }).unwrap();
    assert_eq!(t.rd(sw::ID, sw::attr::CURRENT_POSITION), Value::Unsigned(1));
    gesture(&mut t, G::LongRelease).unwrap();
    assert_eq!(t.rd(sw::ID, sw::attr::CURRENT_POSITION), Value::Unsigned(0));
    // More than MultiPressMax: the count is 0.
    gesture(
        &mut t,
        G::Presses {
            position: 1,
            count: 4,
        },
    )
    .unwrap();
    assert_eq!(
        t.events(sw::ID),
        vec![
            (ip, vec![1]),
            (sr, vec![1]),
            (mc, vec![1, 1]),
            (ip, vec![1]),
            (sr, vec![1]),
            (ip, vec![1]),
            (mo, vec![1, 2]),
            (sr, vec![1]),
            (mc, vec![1, 2]),
            (ip, vec![1]),
            (se::LONG_PRESS, vec![1]),
            (se::LONG_RELEASE, vec![1]),
            (ip, vec![1]),
            (sr, vec![1]),
            (ip, vec![1]),
            (mo, vec![1, 2]),
            (sr, vec![1]),
            (ip, vec![1]),
            (mo, vec![1, 3]),
            (sr, vec![1]),
            (sr, vec![1]),
            (mc, vec![1, 0]),
        ]
    );
    // A LongRelease with no long press, a position the switch lacks, or
    // a count of 0 is refused.
    assert!(gesture(&mut t, G::LongRelease).is_err());
    assert!(
        gesture(
            &mut t,
            G::Presses {
                position: 2,
                count: 1
            }
        )
        .is_err()
    );
    assert!(
        gesture(
            &mut t,
            G::Presses {
                position: 1,
                count: 0
            }
        )
        .is_err()
    );
    // Without MSM a press is a press and a release, and a double is
    // refused; without MSL a long press is.
    let mut t = setup(Device::new().with_switch(sw::Config::momentary(sf::MSR)));
    gesture(
        &mut t,
        G::Presses {
            position: 1,
            count: 1,
        },
    )
    .unwrap();
    assert!(
        gesture(
            &mut t,
            G::Presses {
                position: 1,
                count: 2
            }
        )
        .is_err()
    );
    assert!(gesture(&mut t, G::LongPress { position: 1 }).is_err());
    assert_eq!(t.events(sw::ID), vec![(ip, vec![1]), (sr, vec![1])]);
    // A latching switch takes no gestures.
    let mut t = setup(Device::new().with_switch(sw::Config::latching(2)));
    assert!(
        gesture(
            &mut t,
            G::Presses {
                position: 1,
                count: 1
            }
        )
        .is_err()
    );
}

// Soil Measurement: the limits are a single range over the whole
// measurement range with PercentMax only; readings keep within them and
// may be unknown.
// req: APP-2.15.1-001, APP-2.15.4.1-001, APP-2.15.4.1-002, APP-2.15.4.1-003, APP-2.15.4.1-004, APP-2.15.4.1-005, APP-2.15.4.1-006, APP-2.15.4.1-007, APP-2.15.4.2-001, APP-2.1.3.2.1-001, APP-2.1.3.2.2-001, APP-2.1.3.2.3-001, APP-2.1.3.2.8-002, APP-2.1.3.2.8-003, APP-2.1.3.2.8-004, APP-2.1.3.2.8-005, APP-2.1.3.2.8-006
#[test]
fn soil_moisture() {
    use weft_node::app::soil;
    let mut t = setup(Device::new().with_soil_measurement(soil::Config {
        min: 5,
        max: 95,
        percent_max: 500,
        measured: true,
    }));
    assert_eq!(t.rd(soil::ID, CLUSTER_REVISION), Value::Unsigned(1));
    let limits = t.rd(soil::ID, soil::attr::SOIL_MOISTURE_MEASUREMENT_LIMITS);
    let range = Value::Structure(vec![
        Element::new(Tag::Context(0), Value::Signed(5)),
        Element::new(Tag::Context(1), Value::Signed(95)),
        Element::new(Tag::Context(2), Value::Unsigned(500)),
    ]);
    assert_eq!(
        limits,
        Value::Structure(vec![
            Element::new(Tag::Context(0), Value::Unsigned(17)),
            Element::new(Tag::Context(1), Value::Bool(true)),
            Element::new(Tag::Context(2), Value::Signed(5)),
            Element::new(Tag::Context(3), Value::Signed(95)),
            Element::new(
                Tag::Context(4),
                Value::Array(vec![Element::anonymous(range)])
            ),
        ])
    );
    let v = soil::attr::SOIL_MOISTURE_MEASURED_VALUE;
    assert_eq!(t.rd(soil::ID, v), Value::Null);
    t.report(soil::ID, v, Value::Unsigned(40)).unwrap();
    assert_eq!(t.rd(soil::ID, v), Value::Unsigned(40));
    assert!(t.report(soil::ID, v, Value::Unsigned(96)).is_err());
    assert!(t.report(soil::ID, v, Value::Unsigned(4)).is_err());
    t.report(soil::ID, v, Value::Null).unwrap();
    assert_eq!(t.rd(soil::ID, v), Value::Null);
    // Limits outside 0 to 100, an empty range, or an accuracy over 10%.
    for c in [
        soil::Config {
            min: 100,
            max: 100,
            ..Default::default()
        },
        soil::Config {
            min: 50,
            max: 40,
            ..Default::default()
        },
        soil::Config {
            max: 101,
            ..Default::default()
        },
        soil::Config {
            percent_max: 1001,
            ..Default::default()
        },
    ] {
        assert!(
            t.w.node
                .device(Device::new().with_soil_measurement(c))
                .is_err(),
            "{c:?}"
        );
    }
}

// The accuracy struct keeps to its rules: ranges from MinMeasuredValue
// upwards without gaps, within the limits, each with PercentMax or
// FixedMax and Min ≤ Typical ≤ Max.
// req: APP-2.1.3.2-001, APP-2.1.3.2.1-002, APP-2.1.3.2.1-003, APP-2.1.3.2.2-002, APP-2.1.3.2.2-003, APP-2.1.3.2.2-004, APP-2.1.3.2.4-001, APP-2.1.3.2.5-001, APP-2.1.3.2.6-001, APP-2.1.3.2.7-001, APP-2.1.3.2.8-001, APP-2.1.3.2.8-007, APP-2.1.3.2.8-008, APP-2.1.3.2.8-009
#[test]
fn measurement_accuracy() {
    use weft_node::app::accuracy::{Accuracy, AccuracyRange, measurement_type as mt};
    let a = |ranges: Vec<AccuracyRange>| Accuracy {
        measurement_type: mt::ACTIVE_POWER,
        measured: true,
        min: -1000,
        max: 1000,
        ranges,
    };
    let ok = a(vec![
        AccuracyRange::percent(-1000, -1, 200),
        AccuracyRange::fixed(0, 1000, 5),
    ]);
    assert!(ok.valid());
    // Not starting at MinMeasuredValue; a gap; beyond MaxMeasuredValue;
    // none at all; an empty range.
    assert!(!a(vec![AccuracyRange::percent(-999, 1000, 200)]).valid());
    assert!(
        !a(vec![
            AccuracyRange::percent(-1000, -1, 200),
            AccuracyRange::percent(1, 1000, 200),
        ])
        .valid()
    );
    assert!(!a(vec![AccuracyRange::percent(-1000, 1001, 200)]).valid());
    assert!(!a(vec![]).valid());
    assert!(!a(vec![AccuracyRange::percent(-1000, -1000, 200)]).valid());
    // Neither PercentMax nor FixedMax; Min above Max; Typical without Min.
    let mut r = AccuracyRange::percent(-1000, 1000, 200);
    r.percent = [None; 3];
    assert!(!a(vec![r]).valid());
    r.percent = [Some(200), Some(300), None];
    assert!(!a(vec![r]).valid());
    r.percent = [Some(200), None, Some(100)];
    assert!(!a(vec![r]).valid());
    r.percent = [Some(200), Some(50), Some(100)];
    assert!(a(vec![r]).valid());
    // Beyond 2^62.
    let mut big = a(vec![AccuracyRange::fixed(-1000, 1 << 62, 1)]);
    big.max = (1 << 62) + 1;
    assert!(!big.valid());
}

// A Generic Switch sends its events to subscribers without delay: a press
// is reported at once, not at the next maximum interval.
// req: DEV-6.6.4.1-001, DEV-6.6.5-001
#[test]
fn switch_events_go_out_at_once() {
    let mut t = setup(Device::new().with_switch(sw::Config::momentary(sf::MSR)));
    let (a, c, n) = (t.a, t.c, t.n);
    t.w.subscribe_events_at(a, c, n, sw::ID, 3600)
        .expect("subscribed");
    t.w.take_event_reports(a);
    gesture(
        &mut t,
        sw::Gesture::Presses {
            position: 1,
            count: 1,
        },
    )
    .unwrap();
    t.w.advance(Duration::ZERO);
    let got = t.w.take_event_reports(a);
    assert!(!got.is_empty(), "no report");
}

// MaxMeasuredValue above MinMeasuredValue when both are known, and each
// reading within them and within the physical range: a temperature not
// below absolute zero.
// req: APP-2.1.4.1-001, APP-2.1.4.1-002, APP-2.1.4.1-003, APP-2.1.4.1-004, APP-2.1.5.1-001, APP-2.1.5.1-004, APP-2.1.5.1-005
#[test]
fn measurement_limits() {
    let w = World::new(CommissioningFlow::Standard);
    for (min, max) in [(Some(10), Some(10)), (Some(20), Some(10))] {
        let c = ms::Config::new(Measure::Temperature, min, max);
        assert!(w.node.device(Device::new().with_measurement(c)).is_err());
    }
    let mut c = ms::Config::new(Measure::Temperature, Some(-1000), Some(5000));
    c.tolerance = Some(50);
    let mut t = setup(Device::new().with_measurement(c));
    let id = ms::id::TEMPERATURE;
    assert_eq!(t.rd(id, ms::attr::TOLERANCE), Value::Unsigned(50));
    t.report(id, ms::attr::MEASURED_VALUE, Value::Signed(-1000))
        .unwrap();
    t.report(id, ms::attr::MEASURED_VALUE, Value::Unsigned(5000))
        .unwrap();
    assert!(
        t.report(id, ms::attr::MEASURED_VALUE, Value::Signed(-1001))
            .is_err()
    );
    assert!(
        t.report(id, ms::attr::MEASURED_VALUE, Value::Unsigned(5001))
            .is_err()
    );
    // Unknown limits: the physical range still holds.
    let mut t =
        setup(Device::new().with_measurement(ms::Config::new(Measure::Temperature, None, None)));
    t.report(id, ms::attr::MEASURED_VALUE, Value::Signed(-27315))
        .unwrap();
    assert!(
        t.report(id, ms::attr::MEASURED_VALUE, Value::Signed(-27316))
            .is_err()
    );
}

// A positive temperature goes out as a TLV signed integer, read or
// reported to a subscriber, whichever integer form the thing gave it:
// MeasuredValue is int16, and a strict reader (a radiator valve following
// a room sensor) drops an unsigned one (App 2.3.4.1, Core A.7).
// req: APP-2.3.4.1-001
#[test]
fn a_positive_temperature_goes_out_signed() {
    use ms::attr::*;
    let mut t = setup(Device::new().with_measurement(ms::Config::new(
        Measure::Temperature,
        Some(-500),
        Some(5000),
    )));
    let id = ms::id::TEMPERATURE;
    assert_eq!(t.rd(id, MIN_MEASURED_VALUE), Value::Signed(-500));
    assert_eq!(t.rd(id, MAX_MEASURED_VALUE), Value::Signed(5000));
    let (a, c, n) = (t.a, t.c, t.n);
    let path = AttributePath::new(n, id, MEASURED_VALUE);
    t.w.subscribe_attributes(a, c, vec![path], 3600).unwrap();
    t.w.take_attribute_reports(a);
    t.report(id, MEASURED_VALUE, Value::Unsigned(1990)).unwrap();
    t.w.advance(std::time::Duration::from_millis(1));
    assert_eq!(
        t.w.take_attribute_reports(a),
        vec![vec![(path, Value::Signed(1990))]]
    );
    assert_eq!(t.rd(id, MEASURED_VALUE), Value::Signed(1990));
}
