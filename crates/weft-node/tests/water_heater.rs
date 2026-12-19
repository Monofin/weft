//! Water Heater Management (App 9.5) on an application endpoint beside
//! its Thermostat, end to end, and the Water Heater device type (DEV
//! 14.2).

mod support;

use std::time::Duration;

use support::NODE;
use support::wire::*;
use weft_im::engine::model::{Cluster, DataModel, Endpoint};
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, ClusterInstance, FeatureDef, InstanceConfig,
};
use weft_im::model::common::SemanticTag;
use weft_im::model::types::t;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::thermostat::{self as th, Config as ThermostatConfig};
use weft_node::app::water_heater::{
    self as wh, BoostInfo, Config, WaterHeaterEffect, attr, boost_state, cmd, event, feature,
    source,
};
use weft_node::app::{Device, Effect};
use weft_node::device_types::{self as dt, Violation};
use weft_node::runtime::ExposeError;
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;
const WATER_HEATER: u32 = 0x050F;
/// A test vendor's device type, which the tables do not hold, to try the
/// cluster without the Water Heater Mode cluster beside it.
const TEST_TYPE: u32 = 0xFFF1_0001;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
    seen: usize,
}

/// A hot water thermostat: 10 to 80 °C, its limits served.
fn hot_water() -> ThermostatConfig {
    let mut t = ThermostatConfig::heating();
    t.abs_heat = (1000, 8000);
    t.attributes.extend([
        th::attr::ABS_MIN_HEAT_SETPOINT_LIMIT,
        th::attr::ABS_MAX_HEAT_SETPOINT_LIMIT,
        th::attr::MIN_HEAT_SETPOINT_LIMIT,
        th::attr::MAX_HEAT_SETPOINT_LIMIT,
    ]);
    t
}

fn heater(c: Config) -> Device {
    Device::new()
        .with_thermostat(hot_water())
        .with_water_heater(c)
}

fn setup(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, s) = w.commission(a, NODE);
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(TEST_TYPE, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"tank", e, now).unwrap();
    w.node.take_effects();
    T {
        w,
        a,
        c: s,
        n,
        seen: 0,
    }
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

fn ids(v: &Value) -> Vec<u64> {
    match v {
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

fn info(duration: u64, extra: Vec<Element>) -> Value {
    let mut m = vec![ctx(0, u(duration))];
    m.extend(extra);
    Value::Structure(m)
}

impl T {
    fn read(&mut self, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, wh::ID, at)
    }

    fn rd(&mut self, at: u32) -> Value {
        self.read(at).expect("readable")
    }

    fn boost(&mut self, info: Value) -> StatusIB {
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self
            .w
            .invoke_at(
                a,
                c,
                n,
                wh::ID,
                cmd::BOOST,
                Value::Structure(vec![ctx(0, info)]),
                None,
            )
            .expect("response");
        support::status(&r)
    }

    fn cancel(&mut self) -> StatusIB {
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self
            .w
            .invoke_at(
                a,
                c,
                n,
                wh::ID,
                cmd::CANCEL_BOOST,
                Value::Structure(vec![]),
                None,
            )
            .expect("response");
        support::status(&r)
    }

    fn report(&mut self, cl: u32, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"tank", cl, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    fn effects(&mut self) -> Vec<WaterHeaterEffect> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::WaterHeater(x) => Some(x),
                _ => None,
            })
            .collect()
    }

    fn events(&mut self) -> Vec<(u32, Value)> {
        let all: Vec<(u32, Value)> = self
            .w
            .node
            .engine
            .events
            .records()
            .filter(|r| r.endpoint == self.n && r.cluster == wh::ID)
            .map(|r| (r.event, r.data.clone()))
            .collect();
        let new = all[self.seen..].to_vec();
        self.seen = all.len();
        new
    }

    fn state(&mut self) -> Value {
        self.rd(attr::BOOST_STATE)
    }
}

fn ended() -> (u32, Value) {
    (event::BOOST_ENDED, Value::Structure(vec![]))
}

// The cluster's identity, its attributes by feature, and what the tank
// reports: the heat sources heating (only those it has), its volume, the
// heat it still needs and the share of hot water.
// req: APP-9.5.1-001, APP-9.5.4-001, APP-9.5.7.1-001, APP-9.5.7.2-001, APP-9.5.7.3-001, APP-9.5.7.4-001, APP-9.5.7.5-001, APP-9.5.7.6-001, CORE-9.12.4.2-001
#[test]
fn attributes_and_reports() {
    let mut t = setup(heater(Config::new(
        source::IMMERSION_ELEMENT_1 | source::HEAT_PUMP,
    )));
    assert_eq!(t.rd(CLUSTER_REVISION), u(2));
    assert_eq!(t.rd(FEATURE_MAP), u(0));
    assert_eq!(
        ids(&t.rd(ATTRIBUTE_LIST)),
        vec![0, 1, 5, 0xFFF8, 0xFFF9, 0xFFFB, 0xFFFC, 0xFFFD]
    );
    assert_eq!(t.rd(attr::HEATER_TYPES), u(0b101));
    assert_eq!(t.rd(attr::HEAT_DEMAND), u(0));
    assert_eq!(t.state(), u(boost_state::INACTIVE.into()));
    assert!(t.report(wh::ID, attr::HEAT_DEMAND, u(source::HEAT_PUMP.into())));
    assert_eq!(t.rd(attr::HEAT_DEMAND), u(4));
    // A source the tank does not have.
    assert!(!t.report(wh::ID, attr::HEAT_DEMAND, u(source::BOILER.into())));
    assert!(!t.report(wh::ID, attr::TANK_PERCENTAGE, u(50)));
    assert_eq!(
        t.read(attr::TANK_VOLUME),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );

    let mut c = Config::new(source::ALL);
    c.tank_volume = Some(100);
    c.tank_percent = true;
    let mut t = setup(heater(c));
    assert_eq!(t.rd(FEATURE_MAP), u((feature::EM | feature::TP).into()));
    assert_eq!(
        ids(&t.rd(ATTRIBUTE_LIST)),
        vec![0, 1, 2, 3, 4, 5, 0xFFF8, 0xFFF9, 0xFFFB, 0xFFFC, 0xFFFD]
    );
    assert_eq!(t.rd(attr::TANK_VOLUME), u(100));
    // 100 litres from 20 to 60 °C: about 4.65 kWh.
    assert!(t.report(
        wh::ID,
        attr::ESTIMATED_HEAT_REQUIRED,
        Value::Signed(4_647_000)
    ));
    assert_eq!(
        t.rd(attr::ESTIMATED_HEAT_REQUIRED),
        Value::Signed(4_647_000)
    );
    assert!(!t.report(wh::ID, attr::ESTIMATED_HEAT_REQUIRED, Value::Signed(-1)));
    assert!(t.report(wh::ID, attr::TANK_PERCENTAGE, u(50)));
    assert_eq!(t.rd(attr::TANK_PERCENTAGE), u(50));
    assert!(!t.report(wh::ID, attr::TANK_PERCENTAGE, u(101)));
    assert!(t.report(wh::ID, attr::TANK_VOLUME, u(150)));
    assert_eq!(t.rd(attr::TANK_VOLUME), u(150));
}

// Boost: BoostState Active, a BoostStarted event with the command's
// fields, the boost handed to the heater; when its Duration runs out the
// boost ends with BoostEnded. A boost on top of another replaces it with
// a new BoostStarted and no end between; CancelBoost ends it, and when
// none is active only succeeds.
// req: APP-9.5.6.3.1-001, APP-9.5.6.3.3-001, APP-9.5.7.6-001, APP-9.5.8.1.1-001, APP-9.5.8.1.1-003, APP-9.5.8.1.1-006, APP-9.5.8.1.1-007, APP-9.5.8.1.1-008, APP-9.5.8.1.1-009, APP-9.5.9.1-001, APP-9.5.9.2-001
#[test]
fn boost_and_cancel() {
    let mut t = setup(heater(Config::new(source::IMMERSION_ELEMENT_1)));
    assert_eq!(t.cancel(), StatusIB::SUCCESS);
    assert!(t.events().is_empty());
    assert!(t.effects().is_empty());
    let first = info(600, vec![ctx(2, Value::Bool(true))]);
    assert_eq!(t.boost(first.clone()), StatusIB::SUCCESS);
    assert_eq!(t.state(), u(boost_state::ACTIVE.into()));
    assert_eq!(
        t.events(),
        vec![(event::BOOST_STARTED, Value::Structure(vec![ctx(0, first)]))]
    );
    let b = BoostInfo {
        duration_s: 600,
        one_shot: None,
        emergency: Some(true),
        temporary_setpoint: None,
        target_percentage: None,
        target_reheat: None,
    };
    assert_eq!(t.effects(), vec![WaterHeaterEffect::Boost(b)]);
    t.w.advance(Duration::from_secs(599));
    assert_eq!(t.state(), u(1));
    t.w.advance(Duration::from_secs(1));
    assert_eq!(t.state(), u(0));
    assert_eq!(t.events(), vec![ended()]);
    assert_eq!(t.effects(), vec![WaterHeaterEffect::EndBoost]);

    // A second boost while one runs: its own fields from then on.
    assert_eq!(t.boost(info(600, vec![])), StatusIB::SUCCESS);
    t.w.advance(Duration::from_secs(500));
    let second = info(300, vec![ctx(3, Value::Signed(2500))]);
    assert_eq!(t.boost(second.clone()), StatusIB::SUCCESS);
    let ev = t.events();
    assert_eq!(ev.len(), 2);
    assert_eq!(
        ev[1],
        (event::BOOST_STARTED, Value::Structure(vec![ctx(0, second)]))
    );
    // The first's 600 s would end it now; the second's 300 s do not.
    t.w.advance(Duration::from_secs(100));
    assert_eq!(t.state(), u(1));
    assert_eq!(t.cancel(), StatusIB::SUCCESS);
    assert_eq!(t.state(), u(0));
    assert_eq!(t.events(), vec![ended()]);
    assert_eq!(t.effects().last(), Some(&WaterHeaterEffect::EndBoost));
    // The heater ended it itself.
    assert_eq!(t.boost(info(600, vec![])), StatusIB::SUCCESS);
    t.events();
    assert!(t.report(wh::ID, attr::BOOST_STATE, u(0)));
    assert_eq!(t.state(), u(0));
    assert_eq!(t.events(), vec![ended()]);
}

// A boost shorter than the heater can take on is refused.
// req: APP-9.5.8.1.1-002
#[test]
fn boost_too_short() {
    let mut c = Config::new(source::HEAT_PUMP);
    c.min_boost_s = 300;
    let mut t = setup(heater(c));
    assert_eq!(
        t.boost(info(299, vec![])),
        StatusIB::new(Status::INVALID_IN_STATE)
    );
    assert_eq!(t.state(), u(0));
    assert!(t.events().is_empty());
    assert_eq!(t.boost(info(300, vec![])), StatusIB::SUCCESS);
    // Duration is at least a second.
    assert_eq!(
        t.boost(info(0, vec![])),
        StatusIB::new(Status::CONSTRAINT_ERROR)
    );
}

// A one-shot boost ends once the water reaches the setpoint in force: the
// boost's TemporarySetpoint, else the Thermostat's; or with TP once the
// tank holds the TargetPercentage. Without OneShot the boost runs on.
// req: APP-9.5.6.3.2-001, APP-9.5.6.3.4-001, APP-9.5.6.3.4-002, APP-9.5.6.3.5-001, APP-9.5.8.1.1-004, APP-9.5.8.1.1-005
#[test]
fn one_shot_boosts() {
    let mut c = Config::new(source::IMMERSION_ELEMENT_1);
    c.tank_percent = true;
    let mut t = setup(heater(c));
    let local = |t: &mut T, v: i64| {
        assert!(t.report(th::ID, th::attr::LOCAL_TEMPERATURE, Value::Signed(v)));
    };
    local(&mut t, 4000);
    // To 55 °C.
    let b = info(
        3600,
        vec![ctx(1, Value::Bool(true)), ctx(3, Value::Signed(5500))],
    );
    assert_eq!(t.boost(b), StatusIB::SUCCESS);
    t.events();
    local(&mut t, 5000);
    assert_eq!(t.state(), u(1));
    local(&mut t, 5500);
    assert_eq!(t.state(), u(0));
    assert_eq!(t.events(), vec![ended()]);
    // To the Thermostat's setpoint.
    let sp =
        t.w.read_at(t.a, t.c, t.n, th::ID, th::attr::OCCUPIED_HEATING_SETPOINT)
            .unwrap();
    let Value::Signed(sp) = sp else { panic!() };
    local(&mut t, sp - 100);
    assert_eq!(
        t.boost(info(3600, vec![ctx(1, Value::Bool(true))])),
        StatusIB::SUCCESS
    );
    local(&mut t, sp);
    assert_eq!(t.state(), u(0));
    // To a share of hot water.
    let b = info(3600, vec![ctx(1, Value::Bool(true)), ctx(4, u(80))]);
    local(&mut t, 1000);
    assert_eq!(t.boost(b), StatusIB::SUCCESS);
    assert!(t.report(wh::ID, attr::TANK_PERCENTAGE, u(79)));
    assert_eq!(t.state(), u(1));
    assert!(t.report(wh::ID, attr::TANK_PERCENTAGE, u(80)));
    assert_eq!(t.state(), u(0));
    // Not one-shot: hot water does not end it.
    assert_eq!(
        t.boost(info(3600, vec![ctx(4, u(80)), ctx(5, u(40))])),
        StatusIB::SUCCESS
    );
    assert!(t.report(wh::ID, attr::TANK_PERCENTAGE, u(90)));
    local(&mut t, 7000);
    assert_eq!(t.state(), u(1));
    assert_eq!(t.cancel(), StatusIB::SUCCESS);
    // One-shot to water already that hot: started and ended at once.
    t.events();
    t.effects();
    let b = info(
        3600,
        vec![ctx(1, Value::Bool(true)), ctx(3, Value::Signed(6000))],
    );
    assert_eq!(t.boost(b.clone()), StatusIB::SUCCESS);
    assert_eq!(t.state(), u(0));
    assert_eq!(
        t.events(),
        vec![
            (event::BOOST_STARTED, Value::Structure(vec![ctx(0, b)])),
            ended()
        ]
    );
    assert_eq!(t.effects().last(), Some(&WaterHeaterEffect::EndBoost));
}

// The fields' rules: TemporarySetpoint within the Thermostat's heat
// setpoint limits, TargetReheat at most TargetPercentage and not with
// OneShot, the TP fields only with TP.
// req: APP-9.5.6.3.4-003, APP-9.5.6.3.6-001, APP-9.5.6.3.6-002
#[test]
fn boost_field_rules() {
    let mut c = Config::new(source::BOILER);
    c.tank_percent = true;
    let mut t = setup(heater(c));
    let lim = |t: &mut T, a| {
        let (aa, c, n) = (t.a, t.c, t.n);
        match t.w.read_at(aa, c, n, th::ID, a).unwrap() {
            Value::Signed(v) => v,
            v => panic!("{v:?}"),
        }
    };
    let (lo, hi) = (
        lim(&mut t, th::attr::MIN_HEAT_SETPOINT_LIMIT),
        lim(&mut t, th::attr::MAX_HEAT_SETPOINT_LIMIT),
    );
    assert_eq!((lo, hi), (1000, 8000));
    let ce = StatusIB::new(Status::CONSTRAINT_ERROR);
    assert_eq!(t.boost(info(60, vec![ctx(3, Value::Signed(hi + 1))])), ce);
    assert_eq!(t.boost(info(60, vec![ctx(3, Value::Signed(lo - 1))])), ce);
    assert_eq!(
        t.boost(info(60, vec![ctx(3, Value::Signed(hi))])),
        StatusIB::SUCCESS
    );
    assert_eq!(t.boost(info(60, vec![ctx(4, u(40)), ctx(5, u(50))])), ce);
    assert_eq!(
        t.boost(info(60, vec![ctx(4, u(50)), ctx(5, u(50))])),
        StatusIB::SUCCESS
    );
    assert_ne!(
        t.boost(info(
            60,
            vec![ctx(1, Value::Bool(true)), ctx(4, u(50)), ctx(5, u(40))]
        )),
        StatusIB::SUCCESS
    );
    // Without TP.
    let mut t = setup(heater(Config::new(source::BOILER)));
    assert_ne!(t.boost(info(60, vec![ctx(4, u(50))])), StatusIB::SUCCESS);
    // A thermostat that serves no limits: their defaults, 7 to 30 °C.
    let d = Device::new()
        .with_thermostat(ThermostatConfig::heating())
        .with_water_heater(Config::new(source::BOILER));
    let mut t = setup(d);
    assert_eq!(t.boost(info(60, vec![ctx(3, Value::Signed(3001))])), ce);
    assert_eq!(
        t.boost(info(60, vec![ctx(3, Value::Signed(3000))])),
        StatusIB::SUCCESS
    );
}

// The cluster needs a Thermostat cluster on its endpoint, and known heat
// sources.
// req: APP-9.5.5-001
#[test]
fn needs_a_thermostat() {
    let w = World::new(CommissioningFlow::Standard);
    assert!(
        w.node
            .device(Device::new().with_water_heater(Config::new(source::OTHER)))
            .is_err()
    );
    assert!(w.node.device(heater(Config::new(0x20))).is_err());
    assert!(w.node.device(heater(Config::new(source::OTHER))).is_ok());
}

static U8: weft_im::model::types::DataType = t::UINT8;

/// A made-up cluster definition with optional features at bits 0, 1, …
fn def(id: u32, features: &[&'static str]) -> &'static ClusterDef {
    let features: Vec<FeatureDef> = features
        .iter()
        .enumerate()
        .map(|(i, &name)| FeatureDef {
            bit: i as u8,
            code: name,
            name,
            conformance: "O",
        })
        .collect();
    static ATTRS: [AttributeDef; 1] = [AttributeDef::ro(0, "A", &U8, "O")];
    Box::leak(Box::new(ClusterDef {
        id,
        name: "Test",
        revision: 1,
        classification: Classification::Utility,
        quality: 0,
        features: Box::leak(features.into_boxed_slice()),
        attributes: &ATTRS,
        commands: &[],
        events: &[],
    }))
}

fn plain(id: u32, features: &[&'static str], map: u32) -> Cluster {
    let config = InstanceConfig {
        feature_map: map,
        ..Default::default()
    };
    Cluster {
        instance: ClusterInstance::new(def(id, features), &config, 0).unwrap(),
        server: None,
    }
}

fn part(types: &[u32], clusters: Vec<(u32, Cluster)>, parent: u16) -> Endpoint {
    let mut e = Endpoint {
        device_types: types.iter().map(|t| (*t, 1)).collect(),
        parent,
        ..Default::default()
    };
    e.clusters.insert(0x001D, plain(0x001D, &[], 0));
    e.clusters.extend(clusters);
    e
}

// The Water Heater device type: the Water Heater Management, Water
// Heater Mode and Thermostat clusters, Identify optional, the Thermostat
// with Heating. Exposed without the mode cluster it is refused for that
// alone; a thermostat without Heating cannot go with it.
// req: DEV-14.2.5-001, DEV-14.2.5-T001, DEV-14.2.5-T002, DEV-14.2.5-T003, DEV-14.2.5-T004, DEV-14.2.6-T001
#[test]
fn water_heater_device_type() {
    let mut w = World::new(CommissioningFlow::Standard);
    let (_, clusters) = w.node.device(heater(Config::new(source::OTHER))).unwrap();
    let mut e = Endpoint {
        device_types: vec![(WATER_HEATER, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    match w.node.expose(b"tank", e, now) {
        Err(ExposeError::DeviceType(v)) => assert_eq!(
            v,
            vec![Violation::Cluster {
                device_type: WATER_HEATER,
                cluster: 0x009E,
                server: true
            }]
        ),
        r => panic!("{r:?}"),
    }
    let d = dt::lookup(WATER_HEATER).unwrap();
    assert_eq!(d.revision, 1);
    let ids: Vec<(u32, &str)> = d.clusters.iter().map(|c| (c.id, c.conformance)).collect();
    assert_eq!(
        ids,
        vec![(0x0003, "O"), (0x0094, "M"), (0x009E, "M"), (0x0201, "M")]
    );
    // A cooling-only thermostat has no Heating.
    let mut model = DataModel::default();
    let mut e = part(
        &[WATER_HEATER],
        vec![
            (0x0094, plain(0x0094, &["EM", "TP"], 0)),
            (0x009E, plain(0x009E, &[], 0)),
            (0x0201, plain(0x0201, &["Heating", "Cooling"], 0b10)),
        ],
        0,
    );
    let node = dt::node_conditions(&model, &[]);
    assert_eq!(
        dt::check(&model, 1, &e, &node),
        vec![Violation::Element {
            device_type: WATER_HEATER,
            cluster: 0x0201,
            name: "Heating"
        }]
    );
    e.clusters
        .insert(0x0201, plain(0x0201, &["Heating", "Cooling"], 0b01));
    assert!(dt::check(&model, 1, &e, &node).is_empty());
    model.endpoints.insert(1, e);
    assert!(dt::check_composition(&model).is_empty());
}

// The Water Heater's composition: a Device Energy Management device in
// it brings an Electrical Sensor with both measurement clusters, the
// EnergyManagement feature of the tank, and PowerForecastReporting of
// the Device Energy Management cluster.
// req: DEV-14.2.6-001, DEV-14.2.7-001, DEV-14.2.7.1-001, DEV-14.2.7.2-001, DEV-14.2.7.2-T001, DEV-14.2.7.2-T002, DEV-14.2.7.3-001, DEV-14.2.7.3-T001
#[test]
fn water_heater_composition() {
    let heater_ep = |em: bool| {
        part(
            &[WATER_HEATER],
            vec![
                (0x0094, plain(0x0094, &["EM", "TP"], u32::from(em))),
                (0x009E, plain(0x009E, &[], 0)),
                (0x0201, plain(0x0201, &["Heating"], 1)),
            ],
            0,
        )
    };
    let dem = |pfr: bool| {
        part(
            &[0x050D],
            vec![(
                0x0098,
                plain(
                    0x0098,
                    &["PowerAdjustment", "PowerForecastReporting"],
                    if pfr { 0b10 } else { 0 },
                ),
            )],
            1,
        )
    };
    let sensor = |both: bool| {
        let mut c = vec![(0x0091, plain(0x0091, &[], 0))];
        if both {
            c.push((0x0090, plain(0x0090, &[], 0)));
        }
        part(&[0x0510], c, 1)
    };
    let model = |parts: Vec<Endpoint>| {
        let mut m = DataModel::default();
        for (i, p) in parts.into_iter().enumerate() {
            m.endpoints.insert(i as u16 + 1, p);
        }
        m
    };
    // Alone, or with only a Power Source and a temperature sensor.
    assert!(dt::check_composition(&model(vec![heater_ep(false)])).is_empty());
    assert!(
        dt::check_composition(&model(vec![
            heater_ep(false),
            part(&[0x0011], vec![], 1),
            part(&[0x0302], vec![], 1)
        ]))
        .is_empty()
    );
    // A Device Energy Management device without the rest.
    assert_eq!(
        dt::check_composition(&model(vec![heater_ep(false), dem(false)])),
        vec![
            Violation::DeviceType {
                device_type: WATER_HEATER,
                needs: 0x0510
            },
            Violation::Element {
                device_type: WATER_HEATER,
                cluster: 0x0098,
                name: "PowerForecastReporting"
            },
            Violation::Element {
                device_type: WATER_HEATER,
                cluster: 0x0094,
                name: "EnergyManagement"
            },
            // App 9.2.5: no power measured anywhere in the device.
            Violation::ClusterDependency {
                cluster: 0x0098,
                needs: 0x0090
            },
        ]
    );
    assert_eq!(
        dt::check_composition(&model(vec![heater_ep(true), dem(true), sensor(false)])),
        vec![
            Violation::Cluster {
                device_type: WATER_HEATER,
                cluster: 0x0090,
                server: true
            },
            Violation::ClusterDependency {
                cluster: 0x0098,
                needs: 0x0090
            }
        ]
    );
    assert!(
        dt::check_composition(&model(vec![heater_ep(true), dem(true), sensor(true)])).is_empty()
    );
    // A Device Energy Management device elsewhere on the node is not
    // part of it.
    let mut m = model(vec![heater_ep(false)]);
    m.endpoints.insert(5, part(&[0x050D], vec![], 0));
    assert!(dt::check_composition(&m).is_empty());
}

// Temperature sensors of a water heater: each its own endpoint, and when
// there are several, each tagged with its place in the tank.
// req: DEV-14.2.1-001, DEV-14.2.1-002, DEV-14.2.1-003
#[test]
fn tank_temperature_sensors() {
    let mut m = DataModel::default();
    m.endpoints.insert(
        1,
        part(
            &[WATER_HEATER],
            vec![
                (0x0094, plain(0x0094, &["EM", "TP"], 0)),
                (0x009E, plain(0x009E, &[], 0)),
                (0x0201, plain(0x0201, &["Heating"], 1)),
            ],
            0,
        ),
    );
    let sensor = |pos: Option<u8>| {
        let mut e = part(&[0x0302], vec![(0x0402, plain(0x0402, &[], 0))], 1);
        e.tags.extend(pos.map(|tag| SemanticTag {
            mfg_code: None,
            namespace: 0x08,
            tag,
            label: None,
        }));
        e
    };
    // One needs no tag.
    m.endpoints.insert(2, sensor(None));
    assert!(dt::check_composition(&m).is_empty());
    m.endpoints.insert(3, sensor(Some(0x02)));
    assert_eq!(
        dt::check_composition(&m),
        vec![Violation::NamespaceTags {
            device_type: WATER_HEATER,
            namespace: 0x08
        }]
    );
    m.endpoints.insert(2, sensor(Some(0x03)));
    assert!(dt::check_composition(&m).is_empty());
}
