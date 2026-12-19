//! Energy EVSE (App 9.3) on an application endpoint, end to end, and the
//! EVSE device type (DEV 14.1).

mod support;

use std::time::{Duration, UNIX_EPOCH};

use support::NODE;
use support::wire::*;
use weft_im::engine::model::{Cluster, DataModel, Endpoint};
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, ClusterInstance, FeatureDef, InstanceConfig,
};
use weft_im::model::common::SemanticTag;
use weft_im::model::types::t;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::energy_evse::{
    self as evse, Config, EvseEffect, Supply, attr, cmd, event, fault, feature, input, reason,
    state, supply,
};
use weft_node::app::{Device, Effect};
use weft_node::device_types::{self as dt, Violation};
use weft_node::runtime::ExposeError;
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;
const ACCEPTED: u32 = 0xFFF9;
const GENERATED: u32 = 0xFFF8;
const EVSE_TYPE: u32 = 0x050C;
/// A test vendor's device type, which the tables do not hold, to try the
/// cluster without the Energy EVSE Mode cluster beside it.
const TEST_TYPE: u32 = 0xFFF1_0001;
/// 2026-12-18 00:00:00 UTC (a Friday), in Unix seconds.
const UNIX_UTC: u64 = 1_797_552_000;
/// The Matter epoch in Unix seconds.
const MATTER_EPOCH: u64 = 946_684_800;
/// That midnight in epoch-s.
const MIDNIGHT: u64 = UNIX_UTC - MATTER_EPOCH;
const FRIDAY: u64 = 1 << 5;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
    seen: usize,
}

fn expose(w: &mut World, d: Device) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(TEST_TYPE, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(b"evse", e, now).unwrap()
}

fn setup(c: Config, clock: bool) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, s) = w.commission(a, NODE);
    if clock {
        let now = w.now;
        let utc = UNIX_EPOCH + Duration::from_secs(UNIX_UTC);
        w.node.set_wall_clock(Some((utc, 0)), now).unwrap();
    }
    let n = expose(&mut w, Device::new().with_energy_evse(c));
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

fn i(n: i64) -> Value {
    Value::Signed(n)
}

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

fn st(m: Vec<Element>) -> Value {
    Value::Structure(m)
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

fn target(minute: u64, soc: Option<u64>, energy: Option<i64>) -> Element {
    let mut m = vec![ctx(0, u(minute))];
    if let Some(s) = soc {
        m.push(ctx(1, u(s)));
    }
    if let Some(e) = energy {
        m.push(ctx(2, i(e)));
    }
    Element::anonymous(st(m))
}

fn schedule(days: u64, targets: Vec<Element>) -> Element {
    Element::anonymous(st(vec![ctx(0, u(days)), ctx(1, Value::Array(targets))]))
}

impl T {
    fn read(&mut self, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, evse::ID, at)
    }

    fn rd(&mut self, at: u32) -> Value {
        self.read(at).expect("readable")
    }

    fn wr(&mut self, at: u32, v: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .write(a, c, AttributePath::new(n, evse::ID, at), v)
            .unwrap()[0]
    }

    fn call(&mut self, command: u32, fields: Vec<Element>) -> Result<(u32, Value), StatusIB> {
        let (a, c, n) = (self.a, self.c, self.n);
        let response = (command == cmd::GET_TARGETS).then_some(cmd::GET_TARGETS_RESPONSE);
        let r = self
            .w
            .invoke_timed_at(a, c, n, evse::ID, command, st(fields), response)
            .expect("response");
        support::response(&r)
    }

    fn invoke(&mut self, command: u32, fields: Vec<Element>) -> StatusIB {
        match self.call(command, fields) {
            Ok(_) => StatusIB::SUCCESS,
            Err(s) => s,
        }
    }

    fn enable(&mut self, until: Value, min: i64, max: i64) -> StatusIB {
        self.invoke(
            cmd::ENABLE_CHARGING,
            vec![ctx(0, until), ctx(1, i(min)), ctx(2, i(max))],
        )
    }

    fn enable_discharging(&mut self, until: Value, max: i64) -> StatusIB {
        self.invoke(cmd::ENABLE_DISCHARGING, vec![ctx(0, until), ctx(1, i(max))])
    }

    fn disable(&mut self) -> StatusIB {
        self.invoke(cmd::DISABLE, vec![])
    }

    fn set_targets(&mut self, s: Vec<Element>) -> StatusIB {
        self.invoke(cmd::SET_TARGETS, vec![ctx(0, Value::Array(s))])
    }

    fn get_targets(&mut self) -> Value {
        let (id, v) = self.call(cmd::GET_TARGETS, vec![]).expect("response");
        assert_eq!(id, cmd::GET_TARGETS_RESPONSE);
        support::field(&v, 0).cloned().expect("schedules")
    }

    fn report(&mut self, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"evse", evse::ID, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    fn plug(&mut self, s: u8) {
        assert!(self.report(attr::STATE, u(s.into())));
    }

    fn supplies(&mut self) -> Vec<Supply> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::Evse(EvseEffect::Supply(s)) => Some(s),
                _ => None,
            })
            .collect()
    }

    fn evse_effects(&mut self) -> Vec<EvseEffect> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::Evse(x) => Some(x),
                _ => None,
            })
            .collect()
    }

    fn events_with_priority(&mut self) -> Vec<(u32, Priority, Value)> {
        let all: Vec<(u32, Priority, Value)> = self
            .w
            .node
            .engine
            .events
            .records()
            .filter(|r| r.endpoint == self.n && r.cluster == evse::ID)
            .map(|r| (r.event, r.priority, r.data.clone()))
            .collect();
        let new = all[self.seen..].to_vec();
        self.seen = all.len();
        new
    }

    fn events(&mut self) -> Vec<(u32, Value)> {
        self.events_with_priority()
            .into_iter()
            .map(|(e, _, v)| (e, v))
            .collect()
    }

    fn supply_state(&mut self) -> Value {
        self.rd(attr::SUPPLY_STATE)
    }

    fn subscribe(&mut self, attrs: &[u32]) {
        let paths = attrs
            .iter()
            .map(|at| AttributePath::new(self.n, evse::ID, *at))
            .collect();
        let (a, c) = (self.a, self.c);
        self.w
            .subscribe_attributes(a, c, paths, 3600)
            .expect("subscribed");
        self.w.take_attribute_reports(a);
    }

    fn reported(&mut self) -> Vec<(u32, Value)> {
        self.w.advance(Duration::ZERO);
        let a = self.a;
        self.w
            .take_attribute_reports(a)
            .into_iter()
            .flatten()
            .filter(|(p, _)| p.cluster == Some(evse::ID))
            .map(|(p, v)| (p.attribute.unwrap(), v))
            .collect()
    }
}

fn offer(charge: i64, min: i64, discharge: i64) -> Supply {
    Supply {
        charge_ma: charge,
        minimum_charge_ma: min,
        discharge_ma: discharge,
    }
}

// The cluster's identity and elements, by feature; the state at first
// start; the commands need a timed interaction.
// req: APP-9.3.1-001, APP-9.3.4-001, APP-9.3.8.1-001, APP-9.3.8.2-001, APP-9.3.8.3-001, APP-9.3.8.6-001, APP-9.3.8.10-003, APP-9.3.8.11-003, APP-9.3.8.20.1-001, APP-9.3.8.20.2-001, APP-9.3.8.20.3-001
#[test]
fn identity_and_first_state() {
    let mut t = setup(Config::new(32_000), true);
    assert_eq!(t.rd(CLUSTER_REVISION), u(4));
    assert_eq!(t.rd(FEATURE_MAP), u(feature::PREF.into()));
    assert_eq!(
        ids(&t.rd(ATTRIBUTE_LIST)),
        vec![
            0, 1, 2, 3, 5, 6, 7, 9, 10, 0x23, 0x24, 0x25, 0x26, 0x27, 0x40, 0x41, 0x42, 0xFFF8,
            0xFFF9, 0xFFFB, 0xFFFC, 0xFFFD
        ]
    );
    assert_eq!(ids(&t.rd(ACCEPTED)), vec![1, 2, 4, 5, 6, 7]);
    assert_eq!(ids(&t.rd(GENERATED)), vec![0]);
    assert_eq!(t.rd(attr::STATE), u(state::NOT_PLUGGED_IN.into()));
    assert_eq!(t.supply_state(), u(supply::DISABLED.into()));
    assert_eq!(t.rd(attr::FAULT_STATE), u(fault::NO_ERROR.into()));
    assert_eq!(t.rd(attr::CHARGING_ENABLED_UNTIL), u(0));
    assert_eq!(t.rd(attr::CIRCUIT_CAPACITY), i(32_000));
    assert_eq!(t.rd(attr::MINIMUM_CHARGE_CURRENT), i(6000));
    assert_eq!(t.rd(attr::MAXIMUM_CHARGE_CURRENT), i(32_000));
    // The user's limit starts at the circuit's capacity.
    assert_eq!(t.rd(attr::USER_MAXIMUM_CHARGE_CURRENT), i(32_000));
    assert_eq!(t.rd(attr::RANDOMIZATION_DELAY_WINDOW), u(600));
    assert_eq!(t.rd(attr::APPROXIMATE_EV_EFFICIENCY), Value::Null);
    for a in [
        attr::NEXT_CHARGE_START_TIME,
        attr::NEXT_CHARGE_TARGET_TIME,
        attr::NEXT_CHARGE_REQUIRED_ENERGY,
        attr::NEXT_CHARGE_TARGET_SOC,
        attr::SESSION_ID,
        attr::SESSION_DURATION,
        attr::SESSION_ENERGY_CHARGED,
    ] {
        assert_eq!(t.rd(a), Value::Null, "{a:#x}");
    }
    for a in [
        attr::DISCHARGING_ENABLED_UNTIL,
        attr::MAXIMUM_DISCHARGE_CURRENT,
        attr::STATE_OF_CHARGE,
        attr::VEHICLE_ID,
        attr::SESSION_ENERGY_DISCHARGED,
    ] {
        assert_eq!(t.read(a), Err(Status::UNSUPPORTED_ATTRIBUTE), "{a:#x}");
    }
    // Not timed.
    let (a, c, n) = (t.a, t.c, t.n);
    let r =
        t.w.invoke_at(a, c, n, evse::ID, cmd::DISABLE, st(vec![]), None)
            .unwrap();
    assert_eq!(
        support::status(&r),
        StatusIB::new(Status::NEEDS_TIMED_INTERACTION)
    );

    let mut t = setup(Config::full(32_000), true);
    assert_eq!(t.rd(FEATURE_MAP), u(0x1F));
    assert_eq!(
        ids(&t.rd(ATTRIBUTE_LIST)),
        vec![
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0x23, 0x24, 0x25, 0x26, 0x27, 0x30, 0x31, 0x32, 0x40,
            0x41, 0x42, 0x43, 0xFFF8, 0xFFF9, 0xFFFB, 0xFFFC, 0xFFFD
        ]
    );
    assert_eq!(ids(&t.rd(ACCEPTED)), vec![1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(t.rd(attr::DISCHARGING_ENABLED_UNTIL), u(0));
    assert_eq!(t.rd(attr::STATE_OF_CHARGE), Value::Null);
    assert_eq!(t.rd(attr::VEHICLE_ID), Value::Null);
}

// EnableCharging and Disable: the supply follows, ChargingEnabledUntil
// and the minimum take the fields, the maximum is the least of the
// limits; Disable when already disabled changes nothing.
// req: APP-9.3.8.2-001, APP-9.3.8.4-001, APP-9.3.8.4-002, APP-9.3.8.7-001, APP-9.3.8.8-001, APP-9.3.8.8-002, APP-9.3.8.8-003, APP-9.3.9.1.1-002, APP-9.3.9.1.1-003, APP-9.3.9.1.1-005, APP-9.3.9.1.1-006, APP-9.3.9.1.1-007, APP-9.3.9.1.1-008, APP-9.3.9.1.1-009, APP-9.3.9.1.1-010, APP-9.3.9.1.1-011, APP-9.3.9.1.1-013, APP-9.3.9.1.1-014, APP-9.3.9.1.1-015
#[test]
fn enable_and_disable_charging() {
    let mut t = setup(Config::new(32_000), true);
    assert_eq!(t.disable(), StatusIB::SUCCESS);
    assert!(t.supplies().is_empty());
    assert_eq!(t.enable(Value::Null, 8000, 16_000), StatusIB::SUCCESS);
    assert_eq!(t.supply_state(), u(supply::CHARGING_ENABLED.into()));
    assert_eq!(t.rd(attr::CHARGING_ENABLED_UNTIL), Value::Null);
    assert_eq!(t.rd(attr::MINIMUM_CHARGE_CURRENT), i(8000));
    assert_eq!(t.rd(attr::MAXIMUM_CHARGE_CURRENT), i(16_000));
    assert_eq!(t.supplies(), vec![offer(16_000, 8000, 0)]);
    // Above the circuit: the circuit is the limit.
    assert_eq!(t.enable(Value::Null, 6000, 40_000), StatusIB::SUCCESS);
    assert_eq!(t.rd(attr::MAXIMUM_CHARGE_CURRENT), i(32_000));
    // The cable plugged in is a limit too.
    assert!(t.report(input::CABLE_CURRENT_LIMIT, i(20_000)));
    assert_eq!(t.rd(attr::MAXIMUM_CHARGE_CURRENT), i(20_000));
    assert!(t.report(input::CABLE_CURRENT_LIMIT, Value::Null));
    assert_eq!(t.rd(attr::MAXIMUM_CHARGE_CURRENT), i(32_000));
    t.supplies();
    assert_eq!(t.disable(), StatusIB::SUCCESS);
    assert_eq!(t.supply_state(), u(supply::DISABLED.into()));
    assert_eq!(t.rd(attr::CHARGING_ENABLED_UNTIL), u(0));
    assert_eq!(t.supplies(), vec![offer(0, 6000, 0)]);
    // A minimum above the maximum, or a negative current.
    assert_eq!(
        t.enable(Value::Null, 10_000, 8000),
        StatusIB::new(Status::CONSTRAINT_ERROR)
    );
    assert_eq!(
        t.enable(Value::Null, -1, 8000),
        StatusIB::new(Status::CONSTRAINT_ERROR)
    );
    assert_eq!(t.supply_state(), u(supply::DISABLED.into()));
}

// The enabled times run out: charging stops at ChargingEnabledUntil, and
// with V2X discharging at DischargingEnabledUntil, the supply moving
// between Enabled, ChargingEnabled, DischargingEnabled and Disabled. A
// time in the past disables at once. Without a clock a time cannot be
// told from the past, so a command giving one fails.
// req: APP-9.3.5-001, APP-9.3.8.5-001, APP-9.3.8.5-002, APP-9.3.8.9-001, APP-9.3.8.9-002, APP-9.3.9.1.1-016, APP-9.3.9.1.1-017, APP-9.3.9.1.1-018, APP-9.3.9.1.1-019, APP-9.3.9.1.1-020, APP-9.3.9.1.1-022, APP-9.3.9.1.1-024, APP-9.3.9.1.1-025, APP-9.3.9.1.1-026, APP-9.3.9.1.1-027
#[test]
fn enabled_times_run_out() {
    let mut t = setup(Config::full(32_000), true);
    let hour = MIDNIGHT + 3600;
    assert_eq!(t.enable(u(hour), 6000, 16_000), StatusIB::SUCCESS);
    assert_eq!(t.rd(attr::CHARGING_ENABLED_UNTIL), u(hour));
    assert_eq!(
        t.enable_discharging(u(hour + 3600), 10_000),
        StatusIB::SUCCESS
    );
    assert_eq!(t.supply_state(), u(supply::ENABLED.into()));
    assert_eq!(t.rd(attr::MAXIMUM_DISCHARGE_CURRENT), i(10_000));
    t.supplies();
    t.w.advance(Duration::from_secs(3599));
    assert_eq!(t.supply_state(), u(supply::ENABLED.into()));
    t.w.advance(Duration::from_secs(1));
    assert_eq!(t.supply_state(), u(supply::DISCHARGING_ENABLED.into()));
    assert_eq!(t.supplies(), vec![offer(0, 6000, 10_000)]);
    // ChargingEnabled from DischargingEnabled is Enabled.
    assert_eq!(t.enable(Value::Null, 6000, 16_000), StatusIB::SUCCESS);
    assert_eq!(t.supply_state(), u(supply::ENABLED.into()));
    t.w.advance(Duration::from_secs(3600));
    assert_eq!(t.supply_state(), u(supply::CHARGING_ENABLED.into()));
    // A time in the past.
    assert_eq!(t.enable(u(MIDNIGHT), 6000, 16_000), StatusIB::SUCCESS);
    assert_eq!(t.supply_state(), u(supply::DISABLED.into()));
    assert_eq!(t.enable_discharging(Value::Null, 50_000), StatusIB::SUCCESS);
    assert_eq!(t.supply_state(), u(supply::DISCHARGING_ENABLED.into()));
    // The least of the field and the circuit.
    assert_eq!(t.rd(attr::MAXIMUM_DISCHARGE_CURRENT), i(32_000));
    assert_eq!(t.disable(), StatusIB::SUCCESS);
    assert_eq!(t.rd(attr::DISCHARGING_ENABLED_UNTIL), u(0));
    assert_eq!(t.supply_state(), u(supply::DISABLED.into()));

    let mut t = setup(Config::new(32_000), false);
    assert_eq!(
        t.enable(u(MIDNIGHT + 60), 6000, 16_000),
        StatusIB::new(Status::FAILURE)
    );
    assert_eq!(t.enable(Value::Null, 6000, 16_000), StatusIB::SUCCESS);
    assert_eq!(t.supply_state(), u(supply::CHARGING_ENABLED.into()));
}

// A session: plugging in opens it (SessionID up, its counts from zero,
// EVConnected), charging starts and stops with the transfer events and
// the energy since the start, unplugging closes it (EVNotDetected) and
// the attributes keep the last session's values until the next.
// req: APP-9.3.8.1-002, APP-9.3.8.20-001, APP-9.3.8.20-002, APP-9.3.8.20.1-001, APP-9.3.8.20.1-002, APP-9.3.8.20.2-001, APP-9.3.8.20.3-001, APP-9.3.8.20.4-001, APP-9.3.10.1-001, APP-9.3.10.1.1-001, APP-9.3.10.1.1-002, APP-9.3.10.1.1-003, APP-9.3.10.1.1-004, APP-9.3.10.1.1-005, APP-9.3.10.1.1-006, APP-9.3.10.1.1-007, APP-9.3.10.1.1-008, APP-9.3.10.1.1-009, APP-9.3.10.1.1-010, APP-9.3.10.1.1-011, APP-9.3.10.1.1-012, APP-9.3.10.1.1-013, APP-9.3.10.1.1-014, APP-9.3.10.1.1-015, APP-9.3.10.1.1-016, APP-9.3.10.1.1-017, APP-9.3.10.1.1-018, APP-9.3.10.1.1-019
#[test]
fn sessions_and_transfers() {
    let mut t = setup(Config::full(32_000), true);
    assert!(t.report(input::METER_CHARGED, i(1_000_000)));
    assert!(t.report(input::METER_DISCHARGED, i(50_000)));
    assert_eq!(t.enable(Value::Null, 6000, 16_000), StatusIB::SUCCESS);
    assert_eq!(t.enable_discharging(Value::Null, 8000), StatusIB::SUCCESS);
    t.plug(state::PLUGGED_IN_NO_DEMAND);
    assert_eq!(t.rd(attr::SESSION_ID), u(0));
    assert_eq!(t.rd(attr::SESSION_DURATION), u(0));
    assert_eq!(t.rd(attr::SESSION_ENERGY_CHARGED), i(0));
    assert_eq!(t.rd(attr::SESSION_ENERGY_DISCHARGED), i(0));
    assert_eq!(
        t.events(),
        vec![(event::EV_CONNECTED, st(vec![ctx(0, u(0))]))]
    );
    t.w.advance(Duration::from_secs(60));
    t.plug(state::PLUGGED_IN_CHARGING);
    assert_eq!(
        t.events(),
        vec![(
            event::ENERGY_TRANSFER_STARTED,
            st(vec![
                ctx(0, u(0)),
                ctx(1, u(state::PLUGGED_IN_CHARGING.into())),
                ctx(2, i(16_000)),
                ctx(3, i(8000))
            ])
        )]
    );
    assert!(t.report(input::METER_CHARGED, i(1_500_000)));
    assert_eq!(t.rd(attr::SESSION_ENERGY_CHARGED), i(500_000));
    t.w.advance(Duration::from_secs(60));
    // The vehicle is full.
    t.plug(state::PLUGGED_IN_NO_DEMAND);
    assert_eq!(
        t.events(),
        vec![(
            event::ENERGY_TRANSFER_STOPPED,
            st(vec![
                ctx(0, u(0)),
                ctx(1, u(state::PLUGGED_IN_CHARGING.into())),
                ctx(2, u(reason::EV_STOPPED.into())),
                ctx(4, i(500_000)),
                ctx(5, i(0))
            ])
        )]
    );
    // Discharging: its own energy.
    t.plug(state::PLUGGED_IN_DISCHARGING);
    t.events();
    assert!(t.report(input::METER_DISCHARGED, i(250_000)));
    assert_eq!(t.rd(attr::SESSION_ENERGY_DISCHARGED), i(200_000));
    t.plug(state::PLUGGED_IN_NO_DEMAND);
    let ev = t.events();
    assert_eq!(support::field(&ev[0].1, 4), Some(&i(0)));
    assert_eq!(support::field(&ev[0].1, 5), Some(&i(200_000)));
    t.w.advance(Duration::from_secs(30));
    t.plug(state::SESSION_ENDING);
    t.plug(state::NOT_PLUGGED_IN);
    assert_eq!(
        t.events(),
        vec![(
            event::EV_NOT_DETECTED,
            st(vec![
                ctx(0, u(0)),
                ctx(1, u(state::SESSION_ENDING.into())),
                ctx(2, u(150)),
                ctx(3, i(500_000)),
                ctx(4, i(200_000))
            ])
        )]
    );
    // The last session's values stay.
    t.w.advance(Duration::from_secs(600));
    assert_eq!(t.rd(attr::SESSION_ID), u(0));
    assert_eq!(t.rd(attr::SESSION_DURATION), u(150));
    assert_eq!(t.rd(attr::SESSION_ENERGY_CHARGED), i(500_000));
    // A new session.
    t.plug(state::PLUGGED_IN_DEMAND);
    assert_eq!(t.rd(attr::SESSION_ID), u(1));
    assert_eq!(t.rd(attr::SESSION_DURATION), u(0));
    assert_eq!(t.rd(attr::SESSION_ENERGY_CHARGED), i(0));
    assert_eq!(t.rd(attr::SESSION_ENERGY_DISCHARGED), i(0));
    assert_eq!(
        t.events(),
        vec![(event::EV_CONNECTED, st(vec![ctx(0, u(1))]))]
    );
    t.w.advance(Duration::from_secs(5));
    assert_eq!(t.rd(attr::SESSION_DURATION), u(5));
}

// Disable while energy flows stops it: the node notes the stop, by the
// EVSE, and the vehicle is left demanding. So does a charging time that
// runs out.
// req: APP-9.3.9.1.1-004, APP-9.3.9.1.1-016, APP-9.3.10.1.1-014, APP-9.3.10.1.1-017
#[test]
fn the_evse_stops_a_transfer() {
    let mut t = setup(Config::new(32_000), true);
    assert_eq!(t.enable(Value::Null, 6000, 16_000), StatusIB::SUCCESS);
    t.plug(state::PLUGGED_IN_CHARGING);
    t.events();
    assert_eq!(t.disable(), StatusIB::SUCCESS);
    let ev = t.events();
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].0, event::ENERGY_TRANSFER_STOPPED);
    assert_eq!(
        support::field(&ev[0].1, 2),
        Some(&u(reason::EVSE_STOPPED.into()))
    );
    assert_eq!(t.rd(attr::STATE), u(state::PLUGGED_IN_DEMAND.into()));
    assert_eq!(t.enable(u(MIDNIGHT + 60), 6000, 16_000), StatusIB::SUCCESS);
    t.plug(state::PLUGGED_IN_CHARGING);
    let ev = t.events();
    assert_eq!(ev[0].0, event::ENERGY_TRANSFER_STARTED);
    t.w.advance(Duration::from_secs(60));
    assert_eq!(t.rd(attr::STATE), u(state::PLUGGED_IN_DEMAND.into()));
    assert_eq!(t.supply_state(), u(supply::DISABLED.into()));
    let ev = t.events();
    assert_eq!(ev[0].0, event::ENERGY_TRANSFER_STOPPED);
    assert_eq!(
        support::field(&ev[0].1, 2),
        Some(&u(reason::EVSE_STOPPED.into()))
    );
}

// A fault: a critical Fault event on each change, SupplyState
// DisabledError and State Fault while it lasts (FaultState NoError
// otherwise), no enabling meanwhile, and the supply and state back once
// it clears.
// req: APP-9.3.8.1-003, APP-9.3.8.3-001, APP-9.3.8.3-002, APP-9.3.9.1.1-001, APP-9.3.9.1.1-012, APP-9.3.9.1.1-023, APP-9.3.10.1.1-020, APP-9.3.10.1.1-021, APP-9.3.10.1.1-022, APP-9.3.10.1.1-023, APP-9.3.10.1.1-024, APP-9.3.10.1.1-025, APP-9.3.10.1.1-026, APP-9.3.10.1.1-027
#[test]
fn faults() {
    let mut t = setup(Config::full(32_000), true);
    // Before any session the session is null.
    assert!(t.report(attr::FAULT_STATE, u(fault::GROUND_FAULT.into())));
    assert_eq!(
        t.events_with_priority(),
        vec![(
            event::FAULT,
            Priority::Critical,
            st(vec![
                ctx(0, Value::Null),
                ctx(1, u(state::NOT_PLUGGED_IN.into())),
                ctx(2, u(fault::NO_ERROR.into())),
                ctx(4, u(fault::GROUND_FAULT.into()))
            ])
        )]
    );
    assert_eq!(t.supply_state(), u(supply::DISABLED_ERROR.into()));
    assert_eq!(t.rd(attr::STATE), u(state::FAULT.into()));
    assert_eq!(
        t.enable(Value::Null, 6000, 16_000),
        StatusIB::new(Status::FAILURE)
    );
    assert_eq!(
        t.enable_discharging(Value::Null, 6000),
        StatusIB::new(Status::FAILURE)
    );
    assert!(t.report(attr::FAULT_STATE, u(fault::NO_ERROR.into())));
    let ev = t.events();
    assert_eq!(support::field(&ev[0].1, 2), Some(&u(7)));
    assert_eq!(support::field(&ev[0].1, 4), Some(&u(0)));
    assert_eq!(t.rd(attr::STATE), u(state::NOT_PLUGGED_IN.into()));
    assert_eq!(t.supply_state(), u(supply::DISABLED.into()));
    // While charging: the transfer stops, and the supply comes back.
    assert_eq!(t.enable(Value::Null, 6000, 16_000), StatusIB::SUCCESS);
    t.plug(state::PLUGGED_IN_CHARGING);
    t.events();
    t.supplies();
    assert!(t.report(attr::FAULT_STATE, u(fault::OVER_TEMPERATURE.into())));
    let ev = t.events();
    let names: Vec<u32> = ev.iter().map(|e| e.0).collect();
    assert_eq!(names, vec![event::FAULT, event::ENERGY_TRANSFER_STOPPED]);
    assert_eq!(support::field(&ev[0].1, 0), Some(&u(0)));
    assert_eq!(
        support::field(&ev[0].1, 1),
        Some(&u(state::PLUGGED_IN_CHARGING.into()))
    );
    assert_eq!(t.supplies(), vec![offer(0, 6000, 0)]);
    // A state the charger reports meanwhile waits for the fault to clear.
    t.plug(state::PLUGGED_IN_DEMAND);
    assert_eq!(t.rd(attr::STATE), u(state::FAULT.into()));
    assert!(t.report(attr::FAULT_STATE, u(fault::OTHER.into())));
    assert_eq!(t.events().len(), 1);
    assert!(t.report(attr::FAULT_STATE, u(fault::NO_ERROR.into())));
    assert_eq!(t.supply_state(), u(supply::CHARGING_ENABLED.into()));
    assert_eq!(t.rd(attr::STATE), u(state::PLUGGED_IN_DEMAND.into()));
    assert_eq!(t.rd(attr::FAULT_STATE), u(0));
    assert!(!t.report(attr::FAULT_STATE, u(16)));
    // A state that cannot be told.
    t.plug(state::PLUGGED_IN_NO_DEMAND);
    assert!(t.report(attr::STATE, Value::Null));
    assert_eq!(t.rd(attr::STATE), Value::Null);
}

// Self-diagnostics: only from Disabled, SupplyState DisabledDiagnostics
// while they run (no enabling meanwhile), Disabled once the charger says
// they are over.
// req: APP-9.3.9.1.1-012, APP-9.3.9.1.1-028, APP-9.3.9.1.1-029, APP-9.3.9.1.1-030, APP-9.3.9.1.1-031
#[test]
fn diagnostics() {
    let mut t = setup(Config::new(32_000), true);
    assert_eq!(t.enable(Value::Null, 6000, 16_000), StatusIB::SUCCESS);
    assert_eq!(
        t.invoke(cmd::START_DIAGNOSTICS, vec![]),
        StatusIB::new(Status::FAILURE)
    );
    assert_eq!(t.disable(), StatusIB::SUCCESS);
    t.evse_effects();
    assert_eq!(t.invoke(cmd::START_DIAGNOSTICS, vec![]), StatusIB::SUCCESS);
    assert_eq!(t.supply_state(), u(supply::DISABLED_DIAGNOSTICS.into()));
    assert_eq!(t.evse_effects(), vec![EvseEffect::StartDiagnostics]);
    assert_eq!(
        t.enable(Value::Null, 6000, 16_000),
        StatusIB::new(Status::FAILURE)
    );
    assert!(t.report(attr::SUPPLY_STATE, u(supply::DISABLED.into())));
    assert_eq!(t.supply_state(), u(supply::DISABLED.into()));
    assert!(!t.report(attr::SUPPLY_STATE, u(supply::DISABLED.into())));
    // Without the command.
    let mut c = Config::new(32_000);
    c.diagnostics = false;
    let mut t = setup(c, true);
    assert_eq!(
        t.invoke(cmd::START_DIAGNOSTICS, vec![]),
        StatusIB::new(Status::UNSUPPORTED_COMMAND)
    );
}

// The user's limit stays within the last EnableCharging's minimum and
// maximum and lowers MaximumChargeCurrent; the circuit's capacity, the
// randomization window and the vehicle efficiency are settings.
// req: APP-9.3.8.6-001, APP-9.3.8.8-003, APP-9.3.8.10-001, APP-9.3.8.10-002, APP-9.3.8.10-003, APP-9.3.8.11-001, APP-9.3.8.16-001
#[test]
fn limits_and_settings() {
    let mut t = setup(Config::new(32_000), true);
    // Until the user sets it, the user's limit is the circuit's capacity,
    // whatever the installer later makes that.
    assert!(t.report(attr::CIRCUIT_CAPACITY, i(40_000)));
    assert_eq!(t.enable(Value::Null, 6000, 40_000), StatusIB::SUCCESS);
    assert_eq!(t.rd(attr::USER_MAXIMUM_CHARGE_CURRENT), i(40_000));
    assert_eq!(t.rd(attr::MAXIMUM_CHARGE_CURRENT), i(40_000));
    assert!(t.report(attr::CIRCUIT_CAPACITY, i(32_000)));
    assert_eq!(t.enable(Value::Null, 6000, 16_000), StatusIB::SUCCESS);
    assert_eq!(t.rd(attr::USER_MAXIMUM_CHARGE_CURRENT), i(16_000));
    assert_eq!(
        t.wr(attr::USER_MAXIMUM_CHARGE_CURRENT, i(10_000)),
        Status::SUCCESS
    );
    assert_eq!(t.rd(attr::MAXIMUM_CHARGE_CURRENT), i(10_000));
    t.supplies();
    assert_eq!(
        t.wr(attr::USER_MAXIMUM_CHARGE_CURRENT, i(1000)),
        Status::SUCCESS
    );
    assert_eq!(t.rd(attr::USER_MAXIMUM_CHARGE_CURRENT), i(6000));
    assert_eq!(t.supplies(), vec![offer(6000, 6000, 0)]);
    assert_eq!(
        t.wr(attr::USER_MAXIMUM_CHARGE_CURRENT, i(20_000)),
        Status::SUCCESS
    );
    assert_eq!(t.rd(attr::USER_MAXIMUM_CHARGE_CURRENT), i(16_000));
    assert_eq!(t.rd(attr::MAXIMUM_CHARGE_CURRENT), i(16_000));
    // The circuit as the installer sets it.
    assert!(t.report(attr::CIRCUIT_CAPACITY, i(12_000)));
    assert_eq!(t.rd(attr::CIRCUIT_CAPACITY), i(12_000));
    assert_eq!(t.rd(attr::MAXIMUM_CHARGE_CURRENT), i(12_000));
    assert!(!t.report(attr::CIRCUIT_CAPACITY, i(-1)));
    assert_eq!(
        t.wr(attr::RANDOMIZATION_DELAY_WINDOW, u(86_400)),
        Status::SUCCESS
    );
    assert_eq!(
        t.wr(attr::RANDOMIZATION_DELAY_WINDOW, u(86_401)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(t.rd(attr::RANDOMIZATION_DELAY_WINDOW), u(86_400));
    assert_eq!(
        t.wr(attr::APPROXIMATE_EV_EFFICIENCY, u(4800)),
        Status::SUCCESS
    );
    assert_eq!(t.rd(attr::APPROXIMATE_EV_EFFICIENCY), u(4800));
    assert_eq!(
        t.wr(attr::APPROXIMATE_EV_EFFICIENCY, Value::Null),
        Status::SUCCESS
    );
    assert_eq!(t.rd(attr::APPROXIMATE_EV_EFFICIENCY), Value::Null);
    assert_eq!(
        t.wr(attr::CIRCUIT_CAPACITY, i(1)),
        Status::UNSUPPORTED_WRITE
    );
}

// What the vehicle tells (with SOC its state of charge and battery, with
// PNC its ID) holds while it is plugged in; with RFID a card read is an
// event.
// req: APP-9.3.8.17-001, APP-9.3.8.17-002, APP-9.3.8.18-001, APP-9.3.8.19-001, APP-9.3.8.19-002, APP-9.3.10.1.1-028
#[test]
fn vehicle_and_card() {
    let mut t = setup(Config::full(32_000), true);
    t.plug(state::PLUGGED_IN_NO_DEMAND);
    assert!(t.report(attr::STATE_OF_CHARGE, u(42)));
    assert!(t.report(attr::BATTERY_CAPACITY, i(70_000_000)));
    assert!(t.report(attr::VEHICLE_ID, Value::Utf8("EMAID-1".into())));
    assert_eq!(t.rd(attr::STATE_OF_CHARGE), u(42));
    assert_eq!(t.rd(attr::BATTERY_CAPACITY), i(70_000_000));
    assert_eq!(t.rd(attr::VEHICLE_ID), Value::Utf8("EMAID-1".into()));
    assert!(!t.report(attr::STATE_OF_CHARGE, u(101)));
    assert!(!t.report(attr::VEHICLE_ID, Value::Utf8("x".repeat(33))));
    assert!(t.report(attr::STATE_OF_CHARGE, Value::Null));
    assert_eq!(t.rd(attr::STATE_OF_CHARGE), Value::Null);
    assert!(t.report(attr::STATE_OF_CHARGE, u(43)));
    t.plug(state::NOT_PLUGGED_IN);
    assert_eq!(t.rd(attr::STATE_OF_CHARGE), Value::Null);
    assert_eq!(t.rd(attr::BATTERY_CAPACITY), Value::Null);
    assert_eq!(t.rd(attr::VEHICLE_ID), Value::Null);
    t.events();
    assert!(t.report(input::RFID_UID, Value::Bytes(vec![1, 2, 3, 4])));
    assert_eq!(
        t.events(),
        vec![(
            event::RFID,
            st(vec![ctx(0, Value::Bytes(vec![1, 2, 3, 4]))])
        )]
    );
    assert!(!t.report(input::RFID_UID, Value::Bytes(vec![1, 2, 3])));
    // Without the features.
    let mut t = setup(Config::new(32_000), true);
    assert!(!t.report(input::RFID_UID, Value::Bytes(vec![1, 2, 3, 4])));
    assert!(!t.report(attr::STATE_OF_CHARGE, u(42)));
    assert!(t.events().is_empty());
}

// SetTargets keeps targets by day, each day in one schedule at most, a
// schedule replacing the days it names and an empty one clearing them;
// more targets than the charger keeps are refused. GetTargets gives them
// back; ClearTargets clears them all.
// req: APP-9.3.7.6.2-005, APP-9.3.7.6.3-004, APP-9.3.7.6.3-005, APP-9.3.9.1.1-032, APP-9.3.9.1.1-033, APP-9.3.9.1.1-034, APP-9.3.9.1.1-035, APP-9.3.9.1.1-036, APP-9.3.9.1.1-037, APP-9.3.9.1.1-044, APP-9.3.9.1.1-045, APP-9.3.9.1.1-046
#[test]
fn charging_targets() {
    let mut c = Config::new(32_000);
    c.target_capacity = 14;
    let mut t = setup(c, true);
    assert_eq!(t.get_targets(), Value::Array(vec![]));
    let weekdays = 0b0011_1110;
    let two = || {
        vec![
            target(420, None, Some(20_000_000)),
            target(1020, Some(100), None),
        ]
    };
    assert_eq!(
        t.set_targets(vec![schedule(0x7F, two())]),
        StatusIB::SUCCESS
    );
    assert_eq!(t.get_targets(), Value::Array(vec![schedule(0x7F, two())]));
    // Saturday alone is replaced.
    let sat = vec![target(600, None, Some(5_000_000))];
    assert_eq!(
        t.set_targets(vec![schedule(0x40, sat.clone())]),
        StatusIB::SUCCESS
    );
    assert_eq!(
        t.get_targets(),
        Value::Array(vec![schedule(0x3F, two()), schedule(0x40, sat.clone())])
    );
    // Sunday cleared.
    assert_eq!(
        t.set_targets(vec![schedule(0x01, vec![])]),
        StatusIB::SUCCESS
    );
    assert_eq!(
        t.get_targets(),
        Value::Array(vec![schedule(weekdays, two()), schedule(0x40, sat)])
    );
    // A day in two schedules.
    assert_eq!(
        t.set_targets(vec![schedule(0x03, two()), schedule(0x02, vec![])]),
        StatusIB::new(Status::CONSTRAINT_ERROR)
    );
    // Too many: 15 over the week.
    assert_eq!(
        t.set_targets(vec![schedule(0x7F, two()), schedule(0, vec![])]),
        StatusIB::SUCCESS
    );
    let three = vec![
        target(1, None, Some(1)),
        target(2, None, Some(1)),
        target(3, None, Some(1)),
    ];
    assert_eq!(
        t.set_targets(vec![schedule(0x01, three)]),
        StatusIB::new(Status::RESOURCE_EXHAUSTED)
    );
    // Out of range: a minute past the day, and without SOC a SoC other
    // than 100%.
    assert_eq!(
        t.set_targets(vec![schedule(0x01, vec![target(1440, None, Some(1))])]),
        StatusIB::new(Status::CONSTRAINT_ERROR)
    );
    assert_eq!(
        t.set_targets(vec![schedule(0x01, vec![target(60, Some(80), None)])]),
        StatusIB::new(Status::CONSTRAINT_ERROR)
    );
    assert_ne!(
        t.set_targets(vec![schedule(0x01, vec![target(60, None, None)])]),
        StatusIB::SUCCESS
    );
    assert_eq!(t.get_targets(), Value::Array(vec![schedule(0x7F, two())]));
    assert_eq!(t.invoke(cmd::CLEAR_TARGETS, vec![]), StatusIB::SUCCESS);
    assert_eq!(t.get_targets(), Value::Array(vec![]));
}

// The next target, planned while a vehicle is plugged in and charging is
// enabled: its time, the energy or SoC to reach, and the start that
// leaves the charging time at the maximum current (here 3.68 kW, an hour
// for 3.68 kWh). Until the start the charger is offered no current. With
// SOC and a known state of charge the SoC is what counts; a target met
// is passed over. ClearTargets stops charging toward a target.
// req: APP-9.3.7.6.1-001, APP-9.3.7.6.1-004, APP-9.3.7.6.2-001, APP-9.3.7.6.2-002, APP-9.3.7.6.2-003, APP-9.3.7.6.3-001, APP-9.3.8.12-001, APP-9.3.8.13-001, APP-9.3.8.14-001, APP-9.3.8.15-001, APP-9.3.9.1.1-038, APP-9.3.9.1.1-039, APP-9.3.9.1.1-042, APP-9.3.9.1.1-043, APP-9.3.9.1.1-047
#[test]
fn planned_charging() {
    let mut t = setup(Config::full(32_000), true);
    assert_eq!(
        t.wr(attr::RANDOMIZATION_DELAY_WINDOW, u(0)),
        Status::SUCCESS
    );
    assert_eq!(
        t.set_targets(vec![schedule(
            FRIDAY,
            vec![target(480, Some(80), Some(3_680_000))]
        )]),
        StatusIB::SUCCESS
    );
    // Not plugged in yet.
    assert_eq!(t.rd(attr::NEXT_CHARGE_TARGET_TIME), Value::Null);
    assert_eq!(t.enable(Value::Null, 6000, 16_000), StatusIB::SUCCESS);
    // With targets stored, still no current until a planned start.
    assert!(t.supplies().iter().all(|s| s.charge_ma == 0));
    t.plug(state::PLUGGED_IN_DEMAND);
    let at = MIDNIGHT + 8 * 3600;
    assert_eq!(t.rd(attr::NEXT_CHARGE_TARGET_TIME), u(at));
    // An hour, and 10% more to be safe.
    assert_eq!(t.rd(attr::NEXT_CHARGE_START_TIME), u(at - 3960));
    assert_eq!(t.rd(attr::NEXT_CHARGE_REQUIRED_ENERGY), i(3_680_000));
    assert_eq!(t.rd(attr::NEXT_CHARGE_TARGET_SOC), Value::Null);
    assert!(t.supplies().is_empty());
    t.w.advance(Duration::from_secs(8 * 3600 - 3960 - 1));
    assert!(t.supplies().is_empty());
    t.w.advance(Duration::from_secs(1));
    assert_eq!(t.supplies(), vec![offer(16_000, 6000, 0)]);
    t.plug(state::PLUGGED_IN_CHARGING);
    // Met: no target is left for this session's energy.
    assert!(t.report(input::METER_CHARGED, i(0)));
    assert!(t.report(input::METER_CHARGED, i(1_000_000)));
    assert_eq!(t.rd(attr::NEXT_CHARGE_TARGET_TIME), u(at));
    // Charging goes on while the energy comes in.
    assert!(t.supplies().is_empty());
    assert!(t.report(input::METER_CHARGED, i(3_680_000)));
    assert_eq!(t.rd(attr::NEXT_CHARGE_TARGET_TIME), Value::Null);
    // Met, and no other target to charge toward: the current stops.
    assert_eq!(t.supplies(), vec![offer(0, 6000, 0)]);
    // The vehicle's SoC counts once known: from 60% to 80% of 50 kWh.
    assert!(t.report(attr::BATTERY_CAPACITY, i(50_000_000)));
    assert!(t.report(attr::STATE_OF_CHARGE, u(60)));
    assert_eq!(t.rd(attr::NEXT_CHARGE_TARGET_TIME), u(at));
    assert_eq!(t.rd(attr::NEXT_CHARGE_TARGET_SOC), u(80));
    assert_eq!(t.rd(attr::NEXT_CHARGE_REQUIRED_ENERGY), Value::Null);
    // 10 kWh at 3.68 kW: 9782 s, and 10% more.
    assert_eq!(t.rd(attr::NEXT_CHARGE_START_TIME), u(at - 10_760));
    assert_eq!(t.supplies(), vec![offer(16_000, 6000, 0)]);
    // Charging toward it: ClearTargets stops it, the energy transfer
    // ending by the EVSE, but leaves charging enabled as it was.
    t.events();
    assert_eq!(t.invoke(cmd::CLEAR_TARGETS, vec![]), StatusIB::SUCCESS);
    assert_eq!(t.supplies(), vec![offer(0, 6000, 0)]);
    assert_eq!(t.rd(attr::STATE), u(state::PLUGGED_IN_DEMAND.into()));
    let ev = t.events();
    assert_eq!(ev[0].0, event::ENERGY_TRANSFER_STOPPED);
    assert_eq!(
        support::field(&ev[0].1, 2),
        Some(&u(reason::EVSE_STOPPED.into()))
    );
    assert_eq!(t.supply_state(), u(supply::CHARGING_ENABLED.into()));
    assert_eq!(t.rd(attr::CHARGING_ENABLED_UNTIL), Value::Null);
    assert_eq!(t.rd(attr::NEXT_CHARGE_TARGET_TIME), Value::Null);
    // Enabled again, it charges as asked.
    assert_eq!(t.enable(Value::Null, 6000, 16_000), StatusIB::SUCCESS);
    assert_eq!(t.supplies(), vec![offer(16_000, 6000, 0)]);
}

// The randomization window delays the planned start by up to its length,
// never past the target.
// req: APP-9.3.8.11-001, APP-9.3.8.11-002
#[test]
fn randomized_start() {
    let mut t = setup(Config::new(32_000), true);
    assert_eq!(
        t.set_targets(vec![schedule(
            FRIDAY,
            vec![target(480, None, Some(3_680_000))]
        )]),
        StatusIB::SUCCESS
    );
    assert_eq!(t.enable(Value::Null, 6000, 16_000), StatusIB::SUCCESS);
    t.plug(state::PLUGGED_IN_DEMAND);
    let at = MIDNIGHT + 8 * 3600;
    let Value::Unsigned(start) = t.rd(attr::NEXT_CHARGE_START_TIME) else {
        panic!()
    };
    assert!((at - 3960..at - 3360).contains(&start), "{start}");
    assert_eq!(
        t.wr(attr::RANDOMIZATION_DELAY_WINDOW, u(86_400)),
        Status::SUCCESS
    );
    let Value::Unsigned(start) = t.rd(attr::NEXT_CHARGE_START_TIME) else {
        panic!()
    };
    assert!((at - 3960..=at).contains(&start), "{start}");
}

// Attribute reports of the session's duration and energy come at most
// once in 10 s, but at once when a session starts.
// req: APP-9.3.8.20.2-003, APP-9.3.8.20.3-003, APP-9.3.8.20.4-003
#[test]
fn quieter_session_reports() {
    let mut t = setup(Config::full(32_000), true);
    t.subscribe(&[
        attr::SESSION_DURATION,
        attr::SESSION_ENERGY_CHARGED,
        attr::SESSION_ENERGY_DISCHARGED,
    ]);
    assert!(t.report(input::METER_CHARGED, i(0)));
    t.plug(state::PLUGGED_IN_CHARGING);
    let r = t.reported();
    assert!(r.contains(&(attr::SESSION_DURATION, u(0))));
    assert!(r.contains(&(attr::SESSION_ENERGY_CHARGED, i(0))));
    assert!(r.contains(&(attr::SESSION_ENERGY_DISCHARGED, i(0))));
    let mut charged = Vec::new();
    let mut durations = Vec::new();
    for s in 1..=25 {
        t.w.advance(Duration::from_secs(1));
        assert!(t.report(input::METER_CHARGED, i(s * 1000)));
        for (a, v) in t.reported() {
            if a == attr::SESSION_ENERGY_CHARGED {
                charged.push(v);
            } else if a == attr::SESSION_DURATION {
                durations.push(v);
            }
        }
    }
    assert_eq!(charged, vec![i(10_000), i(20_000)]);
    assert_eq!(durations, vec![u(10), u(20)]);
}

// What the cluster keeps across a restart: the enabled times, the
// limits, the targets and the session, whose duration counts on.
// req: APP-9.3.8.4-003, APP-9.3.8.5-003, APP-9.3.8.10-004, APP-9.3.8.20.2-002, APP-9.3.8.20.3-002, APP-9.3.8.20.4-002, APP-9.3.9.1.1-021
#[test]
fn kept_across_a_restart() {
    let mut t = setup(Config::full(32_000), true);
    assert_eq!(t.enable(Value::Null, 6000, 16_000), StatusIB::SUCCESS);
    assert_eq!(
        t.enable_discharging(u(MIDNIGHT + 86_400), 9000),
        StatusIB::SUCCESS
    );
    assert_eq!(
        t.wr(attr::USER_MAXIMUM_CHARGE_CURRENT, i(12_000)),
        Status::SUCCESS
    );
    assert_eq!(
        t.set_targets(vec![schedule(0x02, vec![target(60, Some(100), None)])]),
        StatusIB::SUCCESS
    );
    assert!(t.report(input::METER_CHARGED, i(0)));
    assert!(t.report(input::METER_DISCHARGED, i(0)));
    t.plug(state::PLUGGED_IN_CHARGING);
    t.w.advance(Duration::from_secs(100));
    assert!(t.report(input::METER_CHARGED, i(7000)));
    assert!(t.report(input::METER_DISCHARGED, i(3000)));
    let T { w, .. } = t;
    // The node comes back a minute later.
    let mut w = w.restart();
    let now = w.now;
    let utc = UNIX_EPOCH + Duration::from_secs(UNIX_UTC + 160);
    w.node.set_wall_clock(Some((utc, 0)), now).unwrap();
    let n = expose(&mut w, Device::new().with_energy_evse(Config::full(32_000)));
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
    assert_eq!(t.rd(attr::CHARGING_ENABLED_UNTIL), Value::Null);
    assert_eq!(t.rd(attr::DISCHARGING_ENABLED_UNTIL), u(MIDNIGHT + 86_400));
    assert_eq!(t.rd(attr::MAXIMUM_DISCHARGE_CURRENT), i(9000));
    assert_eq!(t.rd(attr::USER_MAXIMUM_CHARGE_CURRENT), i(12_000));
    assert_eq!(t.rd(attr::MAXIMUM_CHARGE_CURRENT), i(12_000));
    assert_eq!(t.supply_state(), u(supply::ENABLED.into()));
    assert_eq!(
        t.get_targets(),
        Value::Array(vec![schedule(0x02, vec![target(60, Some(100), None)])])
    );
    assert_eq!(t.rd(attr::SESSION_ID), u(0));
    assert_eq!(t.rd(attr::SESSION_DURATION), u(160));
    assert_eq!(t.rd(attr::SESSION_ENERGY_CHARGED), i(7000));
    assert_eq!(t.rd(attr::SESSION_ENERGY_DISCHARGED), i(3000));
    // The meters count on from where they were.
    assert!(t.report(input::METER_CHARGED, i(9000)));
    assert_eq!(t.rd(attr::SESSION_ENERGY_CHARGED), i(9000));
}

static U8: weft_im::model::types::DataType = t::UINT8;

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

// The EVSE device type: the Energy EVSE and Energy EVSE Mode clusters,
// Identify and Temperature Measurement optional. Exposed without the mode
// cluster it is refused for that alone.
// req: DEV-14.1.5-001, DEV-14.1.5-T001, DEV-14.1.5-T002, DEV-14.1.5-T003, DEV-14.1.5-T004
#[test]
fn evse_device_type() {
    let mut w = World::new(CommissioningFlow::Standard);
    let (_, clusters) = w
        .node
        .device(Device::new().with_energy_evse(Config::new(32_000)))
        .unwrap();
    let mut e = Endpoint {
        device_types: vec![(EVSE_TYPE, 2)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    match w.node.expose(b"evse", e, now) {
        Err(ExposeError::DeviceType(v)) => assert_eq!(
            v,
            vec![Violation::Cluster {
                device_type: EVSE_TYPE,
                cluster: 0x009D,
                server: true
            }]
        ),
        r => panic!("{r:?}"),
    }
    let d = dt::lookup(EVSE_TYPE).unwrap();
    assert_eq!(d.revision, 2);
    let ids: Vec<(u32, &str)> = d.clusters.iter().map(|c| (c.id, c.conformance)).collect();
    assert_eq!(
        ids,
        vec![(0x0003, "O"), (0x0099, "M"), (0x009D, "M"), (0x0402, "O")]
    );
    let model = DataModel::default();
    let node = dt::node_conditions(&model, &[]);
    let e = part(
        &[EVSE_TYPE],
        vec![
            (0x0099, plain(0x0099, &[], 0)),
            (0x009D, plain(0x009D, &[], 0)),
        ],
        0,
    );
    assert!(dt::check(&model, 1, &e, &node).is_empty());
}

// The EVSE's composition: a Power Source, a Device Energy Management
// device whose cluster reports a power forecast (and adjusts power for a
// bidirectional EVSE), and an Electrical Sensor with both measurement
// clusters, on its endpoint or those below it.
// req: DEV-14.1.6-001, DEV-14.1.6.1-001, DEV-14.1.6.1-T001, DEV-14.1.6.1-T002, DEV-14.1.6.2-001, DEV-14.1.6.2-003, DEV-14.1.6.2-T001, DEV-14.1.6.2-T002
#[test]
fn evse_composition() {
    let evse_ep = |v2x: bool| {
        part(
            &[EVSE_TYPE],
            vec![
                (
                    0x0099,
                    plain(
                        0x0099,
                        &["PREF", "SOC", "PNC", "RFID", "V2X"],
                        if v2x { 0x11 } else { 0x01 },
                    ),
                ),
                (0x009D, plain(0x009D, &[], 0)),
            ],
            0,
        )
    };
    let dem = |map: u32| {
        part(
            &[0x050D],
            vec![(
                0x0098,
                plain(0x0098, &["PowerAdjustment", "PowerForecastReporting"], map),
            )],
            1,
        )
    };
    let sensor = |both: bool| {
        let mut c = vec![(0x0090, plain(0x0090, &[], 0))];
        if both {
            c.push((0x0091, plain(0x0091, &[], 0)));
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
    let needs = |t: u32| Violation::DeviceType {
        device_type: EVSE_TYPE,
        needs: t,
    };
    assert_eq!(
        dt::check_composition(&model(vec![evse_ep(false)])),
        vec![needs(0x0011), needs(0x050D), needs(0x0510)]
    );
    let power = || part(&[0x0011], vec![], 1);
    assert!(
        dt::check_composition(&model(vec![
            evse_ep(false),
            power(),
            dem(0b10),
            sensor(true)
        ]))
        .is_empty()
    );
    assert_eq!(
        dt::check_composition(&model(vec![evse_ep(false), power(), dem(0), sensor(false)])),
        vec![
            Violation::Element {
                device_type: EVSE_TYPE,
                cluster: 0x0098,
                name: "PowerForecastReporting"
            },
            Violation::Cluster {
                device_type: EVSE_TYPE,
                cluster: 0x0091,
                server: true
            },
        ]
    );
    // Bidirectional: power adjustment too.
    assert_eq!(
        dt::check_composition(&model(vec![
            evse_ep(true),
            power(),
            dem(0b10),
            sensor(true)
        ])),
        vec![Violation::Element {
            device_type: EVSE_TYPE,
            cluster: 0x0098,
            name: "PowerAdjustment"
        }]
    );
    assert!(
        dt::check_composition(&model(vec![
            evse_ep(true),
            power(),
            dem(0b11),
            sensor(true)
        ]))
        .is_empty()
    );
    // All on the EVSE's own endpoint.
    let mut e = evse_ep(false);
    e.device_types
        .extend([(0x0011, 1), (0x050D, 3), (0x0510, 1)]);
    e.clusters.insert(
        0x0098,
        plain(0x0098, &["PowerAdjustment", "PowerForecastReporting"], 0b10),
    );
    e.clusters.insert(0x0090, plain(0x0090, &[], 0));
    e.clusters.insert(0x0091, plain(0x0091, &[], 0));
    assert!(dt::check_composition(&model(vec![e])).is_empty());
    // Two levels down still counts; a sibling device does not.
    let mut m = model(vec![evse_ep(false), power(), dem(0b10)]);
    m.endpoints.insert(4, part(&[0x0510], vec![], 3));
    m.endpoints.get_mut(&4).unwrap().clusters.extend([
        (0x0090, plain(0x0090, &[], 0)),
        (0x0091, plain(0x0091, &[], 0)),
    ]);
    assert!(dt::check_composition(&m).is_empty());
    m.endpoints.get_mut(&4).unwrap().parent = 0;
    assert_eq!(
        dt::check_composition(&m),
        vec![
            needs(0x0510),
            // App 9.2.5: nor is its power measurement the EVSE's.
            Violation::ClusterDependency {
                cluster: 0x0098,
                needs: 0x0090
            }
        ]
    );
}

// A three-phase EVSE: an Electrical Sensor endpoint for each phase below
// it besides the one for the whole, each tagged with its phase.
// req: DEV-14.1.6.2-002
#[test]
fn three_phase_evse() {
    let tag = |t: u8| SemanticTag {
        mfg_code: None,
        namespace: 0x0A,
        tag: t,
        label: None,
    };
    let sensor = |parent: u16, phase: Option<u8>| {
        let mut e = part(
            &[0x0510],
            vec![
                (0x0090, plain(0x0090, &[], 0)),
                (0x0091, plain(0x0091, &[], 0)),
            ],
            parent,
        );
        e.tags.extend(phase.map(tag));
        e
    };
    let mut m = DataModel::default();
    let mut e = part(
        &[EVSE_TYPE, 0x0011, 0x050D],
        vec![
            (0x0099, plain(0x0099, &["PREF"], 1)),
            (0x009D, plain(0x009D, &[], 0)),
            (
                0x0098,
                plain(0x0098, &["PowerAdjustment", "PowerForecastReporting"], 0b10),
            ),
        ],
        0,
    );
    e.device_types.push((0x0510, 1));
    e.clusters.insert(0x0090, plain(0x0090, &[], 0));
    e.clusters.insert(0x0091, plain(0x0091, &[], 0));
    m.endpoints.insert(1, e);
    assert!(dt::check_composition(&m).is_empty());
    let bad = vec![Violation::NamespaceTags {
        device_type: EVSE_TYPE,
        namespace: 0x0A,
    }];
    // One phase sensor alone, or one untagged beside the whole.
    m.endpoints.insert(2, sensor(1, Some(1)));
    assert_eq!(dt::check_composition(&m), bad);
    m.endpoints.insert(2, sensor(1, None));
    assert_eq!(dt::check_composition(&m), bad);
    m.endpoints.insert(2, sensor(1, Some(1)));
    m.endpoints.insert(3, sensor(1, Some(2)));
    m.endpoints.insert(4, sensor(1, Some(3)));
    assert!(dt::check_composition(&m).is_empty());
}

// The local time of a target follows the wall clock's time zone and
// daylight saving time: a new offset moves the plan.
// req: APP-9.3.7.6.1-002
#[test]
fn targets_follow_local_time() {
    let mut t = setup(Config::new(32_000), true);
    assert_eq!(
        t.wr(attr::RANDOMIZATION_DELAY_WINDOW, u(0)),
        Status::SUCCESS
    );
    assert_eq!(
        t.set_targets(vec![schedule(0x7F, vec![target(480, None, Some(1000))])]),
        StatusIB::SUCCESS
    );
    assert_eq!(t.enable(Value::Null, 6000, 16_000), StatusIB::SUCCESS);
    t.plug(state::PLUGGED_IN_DEMAND);
    assert_eq!(t.rd(attr::NEXT_CHARGE_TARGET_TIME), u(MIDNIGHT + 8 * 3600));
    // An hour ahead of UTC: 08:00 local is 07:00 UTC.
    let now = t.w.now;
    let utc = UNIX_EPOCH + Duration::from_secs(UNIX_UTC);
    t.w.node.set_wall_clock(Some((utc, 3600)), now).unwrap();
    assert_eq!(t.rd(attr::NEXT_CHARGE_TARGET_TIME), u(MIDNIGHT + 7 * 3600));
    // The clock lost: nothing can be planned.
    t.w.node.set_wall_clock(None, now).unwrap();
    assert_eq!(t.rd(attr::NEXT_CHARGE_TARGET_TIME), Value::Null);
}

// A target with no energy (without SOC, TargetSoC 100% alone): the
// vehicle is taken as empty, so charging starts at once and goes on
// until the vehicle stops, past the target time. A target's energy is
// kept as given, even above the vehicle's battery.
// req: APP-9.3.7.6.1-003, APP-9.3.7.6.2-004, APP-9.3.7.6.2-006, APP-9.3.7.6.3-003
#[test]
fn targets_without_energy() {
    let mut t = setup(Config::new(32_000), true);
    assert_eq!(
        t.wr(attr::RANDOMIZATION_DELAY_WINDOW, u(0)),
        Status::SUCCESS
    );
    assert_eq!(
        t.set_targets(vec![schedule(FRIDAY, vec![target(480, Some(100), None)])]),
        StatusIB::SUCCESS
    );
    assert_eq!(t.enable(Value::Null, 6000, 16_000), StatusIB::SUCCESS);
    t.w.advance(Duration::from_secs(600));
    t.supplies();
    t.plug(state::PLUGGED_IN_DEMAND);
    assert_eq!(t.rd(attr::NEXT_CHARGE_START_TIME), u(MIDNIGHT + 600));
    assert_eq!(t.rd(attr::NEXT_CHARGE_REQUIRED_ENERGY), Value::Null);
    assert_eq!(t.rd(attr::NEXT_CHARGE_TARGET_SOC), u(100));
    // The full current from now.
    assert_eq!(t.supplies(), vec![offer(16_000, 6000, 0)]);
    assert_eq!(t.rd(attr::MAXIMUM_CHARGE_CURRENT), i(16_000));
    t.plug(state::PLUGGED_IN_CHARGING);
    t.w.advance(Duration::from_secs(9 * 3600));
    assert_eq!(t.rd(attr::STATE), u(state::PLUGGED_IN_CHARGING.into()));
    assert!(t.supplies().iter().all(|s| s.charge_ma == 16_000));

    let mut t = setup(Config::full(32_000), true);
    assert_eq!(
        t.set_targets(vec![schedule(
            FRIDAY,
            vec![target(480, Some(100), Some(500_000_000))]
        )]),
        StatusIB::SUCCESS
    );
    assert_eq!(t.enable(Value::Null, 6000, 16_000), StatusIB::SUCCESS);
    t.plug(state::PLUGGED_IN_DEMAND);
    assert!(t.report(attr::BATTERY_CAPACITY, i(60_000_000)));
    assert_eq!(t.rd(attr::NEXT_CHARGE_REQUIRED_ENERGY), i(500_000_000));
}

// A vehicle unplugged during a fault ends its session at once (State
// stays Fault, so the event gives Fault as the State before), and one
// plugged in meanwhile starts a new one. The charger cannot report State
// Fault by itself: that comes with a FaultState.
// req: APP-9.3.8.20.1-002, APP-9.3.10.1-001, APP-9.3.10.1.1-001, APP-9.3.10.1.1-003
#[test]
fn unplugged_during_a_fault() {
    let mut t = setup(Config::new(32_000), true);
    assert!(!t.report(attr::STATE, u(state::FAULT.into())));
    assert_eq!(t.rd(attr::STATE), u(state::NOT_PLUGGED_IN.into()));
    t.plug(state::PLUGGED_IN_NO_DEMAND);
    assert!(t.report(attr::FAULT_STATE, u(fault::PILOT_SHORT_CIRCUIT.into())));
    t.events();
    t.plug(state::NOT_PLUGGED_IN);
    let ev = t.events();
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].0, event::EV_NOT_DETECTED);
    assert_eq!(support::field(&ev[0].1, 0), Some(&u(0)));
    assert_eq!(support::field(&ev[0].1, 1), Some(&u(state::FAULT.into())));
    assert_eq!(t.rd(attr::STATE), u(state::FAULT.into()));
    // A State of Fault meanwhile changes nothing.
    assert!(t.report(attr::STATE, u(state::FAULT.into())));
    assert!(t.events().is_empty());
    // Plugged in again: a new session, still in the fault.
    t.plug(state::PLUGGED_IN_NO_DEMAND);
    assert_eq!(
        t.events(),
        vec![(event::EV_CONNECTED, st(vec![ctx(0, u(1))]))]
    );
    assert_eq!(t.rd(attr::SESSION_ID), u(1));
    assert_eq!(t.rd(attr::STATE), u(state::FAULT.into()));
    // The fault clears: the state reported last, and no second session.
    assert!(t.report(attr::FAULT_STATE, u(fault::NO_ERROR.into())));
    let ev = t.events();
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].0, event::FAULT);
    assert_eq!(t.rd(attr::STATE), u(state::PLUGGED_IN_NO_DEMAND.into()));
    assert_eq!(t.rd(attr::SESSION_ID), u(1));
}
