//! Device Energy Management (App 9.2) on an application endpoint, end to
//! end, and the Device Energy Management device type (DEV 2.7).

mod support;

use std::time::{Duration, UNIX_EPOCH};

use support::NODE;
use support::wire::*;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::device_energy::{
    self as dem, Action, Config, Cost, Forecast, PowerAdjust, Reporting, Slot, SlotAdjustment,
    adjust_reason, adjustment_cause as ac, attr, cause, cmd, esa_state, esa_type, event, feature,
    opt_out, update_reason,
};
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;
const ACCEPTED: u32 = 0xFFF9;

/// UTC when the wall clock is set, in epoch-s.
const UTC0: u32 = 1_000_000;
/// The Matter epoch in Unix seconds.
const MATTER_EPOCH: u64 = 946_684_800;
/// A vendor device type, which the node's tables do not check, for an
/// endpoint whose ESA is controllable without a DEM Mode cluster.
const VENDOR: (u32, u16) = (0xFFF1_0001, 1);
const DEM: (u32, u16) = (0x050D, 3);

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
    seen: usize,
}

fn setup_as(d: Device, dt: (u32, u16)) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, s) = w.commission(a, NODE);
    let now = w.now;
    w.node
        .set_wall_clock(
            Some((
                UNIX_EPOCH + Duration::from_secs(MATTER_EPOCH + u64::from(UTC0)),
                0,
            )),
            now,
        )
        .unwrap();
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![dt],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let n = w.node.expose(b"esa", e, now).unwrap();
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

fn setup(c: Config) -> T {
    setup_as(Device::new().with_device_energy(c), VENDOR)
}

fn u(n: impl Into<u64>) -> Value {
    Value::Unsigned(n.into())
}

fn i(n: i64) -> Value {
    Value::Signed(n)
}

fn s(fields: &[(u8, Value)]) -> Value {
    Value::Structure(
        fields
            .iter()
            .map(|(t, v)| Element::new(Tag::Context(*t), v.clone()))
            .collect(),
    )
}

fn list(v: Vec<Value>) -> Value {
    Value::Array(v.into_iter().map(Element::anonymous).collect())
}

fn field(v: &Value, tag: u8) -> Value {
    match v {
        Value::Structure(m) => m
            .iter()
            .find(|e| e.tag == Tag::Context(tag))
            .map(|e| e.value.clone())
            .unwrap_or_else(|| panic!("no field {tag} in {v:?}")),
        v => panic!("{v:?}"),
    }
}

fn has_field(v: &Value, tag: u8) -> bool {
    matches!(v, Value::Structure(m) if m.iter().any(|e| e.tag == Tag::Context(tag)))
}

fn ids(v: &Value) -> Vec<u64> {
    match v {
        Value::Array(a) => a
            .iter()
            .filter_map(|e| match e.value {
                Value::Unsigned(n) if n < 0xF000 => Some(n),
                _ => None,
            })
            .collect(),
        v => panic!("{v:?}"),
    }
}

impl T {
    fn rd(&mut self, at: u32) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, dem::ID, at).expect("readable")
    }

    fn state(&mut self) -> Value {
        self.rd(attr::ESA_STATE)
    }

    fn invoke(&mut self, command: u32, fields: Vec<(u8, Value)>) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self
            .w
            .invoke_at(a, c, n, dem::ID, command, s(&fields), None)
            .expect("response");
        support::status(&r).status
    }

    fn report(&mut self, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"esa", dem::ID, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    fn capability(&mut self, l: &[PowerAdjust]) {
        assert!(self.report(
            attr::POWER_ADJUSTMENT_CAPABILITY,
            dem::capability_value(Some(l))
        ));
    }

    fn adjust(&mut self, power: i64, duration: u32, cause: u8) -> Status {
        self.invoke(
            cmd::POWER_ADJUST_REQUEST,
            vec![(0, i(power)), (1, u(duration)), (2, u(cause))],
        )
    }

    fn forecast(&mut self, f: &Forecast) -> bool {
        self.report(attr::FORECAST, f.value())
    }

    /// The events of the cluster since the last call.
    fn events(&mut self) -> Vec<(u32, Value)> {
        let n = self.n;
        let all: Vec<_> = self.w.node.engine.events.records().cloned().collect();
        let new = all[self.seen..]
            .iter()
            .filter(|r| r.endpoint == n && r.cluster == dem::ID)
            .map(|r| (r.event, r.data.clone()))
            .collect();
        self.seen = all.len();
        new
    }

    fn actions(&mut self) -> Vec<Action> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::DeviceEnergy(a) => Some(a),
                _ => None,
            })
            .collect()
    }

    fn advance(&mut self, secs: u64) {
        self.w.advance(Duration::from_secs(secs));
    }

    fn subscribe(&mut self, attrs: &[u32]) {
        let paths = attrs
            .iter()
            .map(|at| AttributePath::new(self.n, dem::ID, *at))
            .collect();
        let (a, c) = (self.a, self.c);
        self.w
            .subscribe_attributes(a, c, paths, 3600)
            .expect("subscribed");
        self.w.take_attribute_reports(a);
    }

    fn reported(&mut self) -> Vec<u32> {
        self.w.advance(Duration::ZERO);
        let a = self.a;
        self.w
            .take_attribute_reports(a)
            .into_iter()
            .flatten()
            .filter(|(p, _)| p.cluster == Some(dem::ID))
            .map(|(p, _)| p.attribute.unwrap())
            .collect()
    }
}

/// Every feature: power adjustment with power forecasts, and all the
/// adjustments.
fn full() -> Config {
    Config {
        power_adjustment: true,
        reporting: Some(Reporting::Power),
        start_time_adjustment: true,
        pausable: true,
        forecast_adjustment: true,
        constraint_based: true,
        ..Config::new(esa_type::EVSE, 0, 7_400_000)
    }
}

/// A slot with every member the full configuration calls for.
fn slot(default: u32, power: i64) -> Slot {
    Slot {
        min_duration: default / 2,
        max_duration: default * 2,
        default_duration: default,
        elapsed: 0,
        remaining: default,
        pausable: Some(true),
        min_pause: Some(10),
        max_pause: Some(60),
        manufacturer_state: None,
        nominal_power: Some(power),
        min_power: Some(0),
        max_power: Some(power),
        nominal_energy: Some(power * i64::from(default) / 3600),
        costs: None,
        min_power_adjustment: Some(1_000_000),
        max_power_adjustment: Some(7_000_000),
        min_duration_adjustment: Some(default / 2),
        max_duration_adjustment: Some(default * 2),
    }
}

/// A forecast of three slots of 600 s, starting `start` s from UTC0.
fn plan(start: i64, active: Option<u16>) -> Forecast {
    let start = (i64::from(UTC0) + start) as u32;
    Forecast {
        id: 0,
        active_slot: active,
        start,
        end: start + 1800,
        earliest_start: Some(None),
        latest_end: Some(start + 7200),
        is_pausable: true,
        slots: vec![
            slot(600, 2_000_000),
            slot(600, 3_000_000),
            slot(600, 1_000_000),
        ],
        reason: update_reason::INTERNAL_OPTIMIZATION,
    }
}

fn adjustable() -> PowerAdjust {
    PowerAdjust {
        min_power: 1_000_000,
        max_power: 7_000_000,
        min_duration: 60,
        max_duration: 3600,
    }
}

// The cluster as configured: revision, features, the ESA's description,
// state and limits, and the elements each feature brings.
// req: APP-9.2-001, APP-9.2.1-001, APP-9.2.4-001, APP-9.2.8.1-001, APP-9.2.8.2-001, APP-9.2.8.3-001, APP-9.2.8.4-001, APP-9.2.8.5-001, APP-9.2.8.8-001
#[test]
fn attributes_and_features() {
    let mut c = full();
    c.esa_type = esa_type::BATTERY_STORAGE;
    c.can_generate = true;
    c.abs_min_power = -3_000_000;
    c.abs_max_power = 2_000_000;
    let mut t = setup(c);
    assert_eq!(t.rd(CLUSTER_REVISION), u(4u8));
    assert_eq!(t.rd(FEATURE_MAP), u(0b111_1011u8));
    assert_eq!(t.rd(attr::ESA_TYPE), u(esa_type::BATTERY_STORAGE));
    assert_eq!(t.rd(attr::ESA_CAN_GENERATE), Value::Bool(true));
    assert_eq!(t.state(), u(esa_state::ONLINE));
    assert_eq!(t.rd(attr::ABS_MIN_POWER), i(-3_000_000));
    assert_eq!(t.rd(attr::ABS_MAX_POWER), i(2_000_000));
    assert_eq!(t.rd(attr::POWER_ADJUSTMENT_CAPABILITY), Value::Null);
    assert_eq!(t.rd(attr::FORECAST), Value::Null);
    assert_eq!(t.rd(attr::OPT_OUT_STATE), u(opt_out::NO_OPT_OUT));
    assert_eq!(ids(&t.rd(ATTRIBUTE_LIST)), vec![0, 1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(ids(&t.rd(ACCEPTED)), vec![0, 1, 2, 3, 4, 5, 6, 7]);
    // The thing's own limits change.
    assert!(t.report(attr::ABS_MAX_POWER, i(3_000_000)));
    assert_eq!(t.rd(attr::ABS_MAX_POWER), i(3_000_000));
    assert!(!t.report(attr::ABS_MIN_POWER, i(4_000_000)));
    assert!(t.report(attr::ESA_STATE, u(esa_state::FAULT)));
    assert_eq!(t.state(), u(esa_state::FAULT));
    // The node runs PowerAdjustActive and Paused itself.
    assert!(!t.report(attr::ESA_STATE, u(esa_state::PAUSED)));

    // State forecasts only: no OptOutState, no power adjustment.
    let mut t = setup_as(
        Device::new().with_device_energy(Config {
            reporting: Some(Reporting::State),
            ..Config::new(esa_type::SPACE_HEATING, 0, 3_000_000)
        }),
        DEM,
    );
    assert_eq!(t.rd(FEATURE_MAP), u(feature::SFR));
    assert_eq!(ids(&t.rd(ATTRIBUTE_LIST)), vec![0, 1, 2, 3, 4, 6]);
    assert!(ids(&t.rd(ACCEPTED)).is_empty());

    // Power adjustment alone.
    let mut t = setup(Config {
        power_adjustment: true,
        ..Config::new(esa_type::SOLAR_PV, -5_000_000, 0)
    });
    assert_eq!(t.rd(FEATURE_MAP), u(feature::PA));
    assert_eq!(ids(&t.rd(ATTRIBUTE_LIST)), vec![0, 1, 2, 3, 4, 5, 7]);
    assert_eq!(ids(&t.rd(ACCEPTED)), vec![0, 1]);
}

// The feature rules: at least one, at most one way of reporting a
// forecast, an adjustment needs one, and no state forecasts with power
// adjustment; a home battery is a generator.
// req: APP-9.2.4-001, APP-9.2.4-002, APP-9.2.4-003, APP-9.2.4-004, APP-9.2.4-005, APP-9.2.8.2-002
#[test]
fn feature_rules() {
    let w = World::new(CommissioningFlow::Standard);
    let base = Config::new(esa_type::OTHER, 0, 1000);
    let bad = [
        base.clone(),
        Config {
            pausable: true,
            ..base.clone()
        },
        Config {
            constraint_based: true,
            ..base.clone()
        },
        Config {
            power_adjustment: true,
            reporting: Some(Reporting::State),
            ..base.clone()
        },
        Config {
            reporting: Some(Reporting::Power),
            abs_min_power: 2000,
            ..base.clone()
        },
        // A home battery that does not say it can generate.
        Config {
            reporting: Some(Reporting::Power),
            esa_type: esa_type::BATTERY_STORAGE,
            ..base.clone()
        },
    ];
    for c in bad {
        assert!(w.node.device(Device::new().with_device_energy(c)).is_err());
    }
    let good = [
        Config {
            reporting: Some(Reporting::Power),
            ..base.clone()
        },
        Config {
            reporting: Some(Reporting::State),
            start_time_adjustment: true,
            ..base.clone()
        },
        Config {
            power_adjustment: true,
            reporting: Some(Reporting::Power),
            pausable: true,
            ..base.clone()
        },
        full(),
    ];
    for c in good {
        assert!(w.node.device(Device::new().with_device_energy(c)).is_ok());
    }
}

// PowerAdjustRequest within the capability: PowerAdjustActive, the
// Cause in the capability, the start event; a further request replaces
// it; when its duration is up the session ends with an event telling how
// long it ran and what energy it used.
// req: APP-9.2.7.10.1-001, APP-9.2.7.10.2-001, APP-9.2.7.10.3-001, APP-9.2.7.10.4-001, APP-9.2.7.10.4-002, APP-9.2.7.10.4-004, APP-9.2.8.6-001, APP-9.2.9.1.1-001, APP-9.2.9.1.1-002, APP-9.2.9.1.2-001, APP-9.2.9.1.2-002, APP-9.2.9.1.3-001, APP-9.2.9.1.4-001, APP-9.2.9.1.4-002, APP-9.2.9.1.4-003, APP-9.2.9.1.4-004, APP-9.2.9.1.4-005, APP-9.2.9.1.4-006, APP-9.2.9.1.4-011, APP-9.2.9.1.4-013, APP-9.2.9.1.4-014, APP-9.2.10.1-001, APP-9.2.10.2-001, APP-9.2.10.2.1-001, APP-9.2.10.2.2-001, APP-9.2.10.2.3-001
#[test]
fn power_adjustment() {
    let mut t = setup(full());
    // No capability: nothing is possible.
    assert_eq!(
        t.adjust(2_000_000, 120, ac::LOCAL_OPTIMIZATION),
        Status::CONSTRAINT_ERROR
    );
    t.capability(&[adjustable()]);
    let cap = t.rd(attr::POWER_ADJUSTMENT_CAPABILITY);
    assert_eq!(field(&cap, 1), u(adjust_reason::NO_ADJUSTMENT));
    assert_eq!(
        field(&cap, 0),
        list(vec![s(&[
            (0, i(1_000_000)),
            (1, i(7_000_000)),
            (2, u(60u8)),
            (3, u(3600u16))
        ])])
    );
    // Outside the power or the duration offered.
    assert_eq!(
        t.adjust(500_000, 120, ac::LOCAL_OPTIMIZATION),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.adjust(2_000_000, 30, ac::LOCAL_OPTIMIZATION),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.adjust(2_000_000, 3601, ac::LOCAL_OPTIMIZATION),
        Status::CONSTRAINT_ERROR
    );
    assert!(t.events().is_empty());
    assert_eq!(
        t.adjust(2_000_000, 120, ac::GRID_OPTIMIZATION),
        Status::SUCCESS
    );
    assert_eq!(t.state(), u(esa_state::POWER_ADJUST_ACTIVE));
    assert_eq!(
        field(&t.rd(attr::POWER_ADJUSTMENT_CAPABILITY), 1),
        u(adjust_reason::GRID_OPTIMIZATION_ADJUSTMENT)
    );
    assert_eq!(t.events(), vec![(event::POWER_ADJUST_START, s(&[]))]);
    assert_eq!(
        t.actions(),
        vec![Action::PowerAdjust {
            power: 2_000_000,
            duration: 120,
            cause: ac::GRID_OPTIMIZATION
        }]
    );
    // 60 s in, a new request replaces the first: no new events.
    t.advance(60);
    assert_eq!(
        t.adjust(4_000_000, 90, ac::LOCAL_OPTIMIZATION),
        Status::SUCCESS
    );
    assert!(t.events().is_empty());
    assert_eq!(
        field(&t.rd(attr::POWER_ADJUSTMENT_CAPABILITY), 1),
        u(adjust_reason::LOCAL_OPTIMIZATION_ADJUSTMENT)
    );
    // The first request's end passes without an end.
    t.advance(60);
    assert!(t.events().is_empty());
    assert_eq!(t.state(), u(esa_state::POWER_ADJUST_ACTIVE));
    t.actions();
    t.advance(30);
    // 60 s at 2 kW and 90 s at 4 kW: 33.33 + 100 Wh.
    assert_eq!(
        t.events(),
        vec![(
            event::POWER_ADJUST_END,
            s(&[
                (0, u(cause::NORMAL_COMPLETION)),
                (1, u(150u8)),
                (2, i(133_333))
            ])
        )]
    );
    assert_eq!(t.state(), u(esa_state::ONLINE));
    assert_eq!(
        field(&t.rd(attr::POWER_ADJUSTMENT_CAPABILITY), 1),
        u(adjust_reason::NO_ADJUSTMENT)
    );
    assert_eq!(
        t.actions(),
        vec![Action::EndPowerAdjust {
            cause: cause::NORMAL_COMPLETION
        }]
    );
}

// CancelPowerAdjustRequest: INVALID_IN_STATE without a session, else the
// session ends, Cancelled. An ESA that keeps its session answers BUSY to
// a further request; a switched-off load used no energy.
// req: APP-9.2.9.1.4-012, APP-9.2.9.1.4-015, APP-9.2.9.1.4-016, APP-9.2.9.1.4-017, APP-9.2.10.2.3-002
#[test]
fn cancel_power_adjustment() {
    let mut t = setup(Config {
        replace_adjustment: false,
        ..full()
    });
    t.capability(&[PowerAdjust {
        min_power: 0,
        ..adjustable()
    }]);
    assert_eq!(
        t.invoke(cmd::CANCEL_POWER_ADJUST_REQUEST, vec![]),
        Status::INVALID_IN_STATE
    );
    assert_eq!(t.adjust(0, 600, ac::LOCAL_OPTIMIZATION), Status::SUCCESS);
    assert_eq!(
        t.adjust(1_000_000, 600, ac::LOCAL_OPTIMIZATION),
        Status::BUSY
    );
    t.events();
    t.actions();
    t.advance(100);
    assert_eq!(
        t.invoke(cmd::CANCEL_POWER_ADJUST_REQUEST, vec![]),
        Status::SUCCESS
    );
    assert_eq!(
        t.events(),
        vec![(
            event::POWER_ADJUST_END,
            s(&[(0, u(cause::CANCELLED)), (1, u(100u8)), (2, i(0))])
        )]
    );
    assert_eq!(t.state(), u(esa_state::ONLINE));
    assert_eq!(
        t.actions(),
        vec![Action::EndPowerAdjust {
            cause: cause::CANCELLED
        }]
    );
    // Nothing goes on after.
    t.advance(600);
    assert!(t.events().is_empty());
}

// A session ends when the thing's capability no longer allows it, when
// the ESA goes offline or faults, and when the user opts out of its
// cause; an opted-out cause is refused with CONSTRAINT_ERROR, and an
// ESA offline answers FAILURE.
// req: APP-9.2.7.10.4-003, APP-9.2.8.8-002, APP-9.2.8.8-003, APP-9.2.8.8-006, APP-9.2.9.1.4-001, APP-9.2.9.1.4-003, APP-9.2.9.1.4-007, APP-9.2.9.1.4-008, APP-9.2.9.1.4-009, APP-9.2.9.1.4-010
#[test]
fn adjustment_interrupted() {
    let mut t = setup(full());
    t.capability(&[adjustable()]);
    assert_eq!(
        t.adjust(2_000_000, 600, ac::LOCAL_OPTIMIZATION),
        Status::SUCCESS
    );
    t.events();
    // Still allowed: no end.
    t.capability(&[
        adjustable(),
        PowerAdjust {
            min_power: 0,
            ..adjustable()
        },
    ]);
    assert!(t.events().is_empty());
    // An empty list: no adjustment is possible now.
    t.capability(&[]);
    assert_eq!(
        field(&t.rd(attr::POWER_ADJUSTMENT_CAPABILITY), 0),
        list(vec![])
    );
    let ev = t.events();
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].0, event::POWER_ADJUST_END);
    assert_eq!(field(&ev[0].1, 0), u(cause::CANCELLED));
    assert_eq!(t.state(), u(esa_state::ONLINE));
    assert_eq!(
        field(&t.rd(attr::POWER_ADJUSTMENT_CAPABILITY), 1),
        u(adjust_reason::NO_ADJUSTMENT)
    );
    assert_eq!(
        t.adjust(2_000_000, 600, ac::LOCAL_OPTIMIZATION),
        Status::CONSTRAINT_ERROR
    );

    // A fault ends it, Fault, and the ESA cannot be adjusted.
    t.capability(&[adjustable()]);
    assert_eq!(
        t.adjust(2_000_000, 600, ac::LOCAL_OPTIMIZATION),
        Status::SUCCESS
    );
    t.events();
    assert!(t.report(attr::ESA_STATE, u(esa_state::FAULT)));
    let ev = t.events();
    assert_eq!(field(&ev[0].1, 0), u(cause::FAULT));
    assert_eq!(t.state(), u(esa_state::FAULT));
    assert_eq!(
        t.adjust(2_000_000, 600, ac::LOCAL_OPTIMIZATION),
        Status::FAILURE
    );
    assert!(t.report(attr::ESA_STATE, u(esa_state::OFFLINE)));
    assert_eq!(
        t.adjust(2_000_000, 600, ac::LOCAL_OPTIMIZATION),
        Status::FAILURE
    );
    assert!(t.report(attr::ESA_STATE, u(esa_state::ONLINE)));
    assert_eq!(
        t.adjust(2_000_000, 600, ac::LOCAL_OPTIMIZATION),
        Status::SUCCESS
    );
    t.events();
    assert!(t.report(attr::ESA_STATE, u(esa_state::OFFLINE)));
    assert_eq!(field(&t.events()[0].1, 0), u(cause::OFFLINE));
    assert!(t.report(attr::ESA_STATE, u(esa_state::ONLINE)));

    // The user opts out of grid optimization: a grid session ends, and
    // grid requests are refused; local ones still go.
    assert_eq!(
        t.adjust(2_000_000, 600, ac::GRID_OPTIMIZATION),
        Status::SUCCESS
    );
    t.events();
    t.actions();
    assert!(t.report(attr::OPT_OUT_STATE, u(opt_out::GRID_OPT_OUT)));
    assert_eq!(t.rd(attr::OPT_OUT_STATE), u(opt_out::GRID_OPT_OUT));
    assert_eq!(field(&t.events()[0].1, 0), u(cause::USER_OPT_OUT));
    assert_eq!(
        t.actions(),
        vec![Action::EndPowerAdjust {
            cause: cause::USER_OPT_OUT
        }]
    );
    assert_eq!(
        t.adjust(2_000_000, 600, ac::GRID_OPTIMIZATION),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.adjust(2_000_000, 600, ac::LOCAL_OPTIMIZATION),
        Status::SUCCESS
    );
    // Local opt-out too.
    assert!(t.report(attr::OPT_OUT_STATE, u(opt_out::OPT_OUT)));
    assert_eq!(t.state(), u(esa_state::ONLINE));
    assert_eq!(
        t.adjust(2_000_000, 600, ac::LOCAL_OPTIMIZATION),
        Status::CONSTRAINT_ERROR
    );
    assert!(t.report(attr::OPT_OUT_STATE, u(opt_out::LOCAL_OPT_OUT)));
    assert_eq!(
        t.adjust(2_000_000, 600, ac::LOCAL_OPTIMIZATION),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.adjust(2_000_000, 600, ac::GRID_OPTIMIZATION),
        Status::SUCCESS
    );
    assert!(!t.report(attr::OPT_OUT_STATE, u(4u8)));
    // A null capability: none possible nor active.
    t.events();
    assert!(t.report(attr::POWER_ADJUSTMENT_CAPABILITY, Value::Null));
    assert_eq!(t.rd(attr::POWER_ADJUSTMENT_CAPABILITY), Value::Null);
    assert_eq!(t.events().len(), 1);
}

// The Forecast the thing reports: the node numbers it, a later forecast
// gets a higher ForecastID, the active slot's times run on between
// reports without marking it, and a forecast outside the struct's
// constraints is refused.
// req: APP-9.2.7.1.1-001, APP-9.2.7.1.2-001, APP-9.2.7.1.3-001, APP-9.2.7.1.4-001, APP-9.2.7.1.4-002, APP-9.2.7.1.4-003, APP-9.2.7.1.4-004, APP-9.2.7.1.4-005, APP-9.2.7.1.4-006, APP-9.2.7.10.4-005, APP-9.2.7.10.4-006, APP-9.2.7.10.4-008, APP-9.2.7.10.4-009, APP-9.2.7.10.4-010, APP-9.2.7.10.4-011, APP-9.2.7.10.4-012, APP-9.2.7.10.4-013, APP-9.2.7.10.4-014, APP-9.2.7.10.4-015, APP-9.2.7.10.4-016, APP-9.2.7.10.4-017, APP-9.2.7.10.4-018, APP-9.2.7.10.4-019, APP-9.2.7.10.4-020, APP-9.2.7.10.4-021, APP-9.2.7.10.4-022, APP-9.2.7.10.4-023, APP-9.2.7.10.4-024, APP-9.2.7.10.4-025, APP-9.2.7.10.4-027, APP-9.2.7.10.4-028, APP-9.2.7.10.4-029, APP-9.2.7.10.4-030, APP-9.2.7.10.4-033, APP-9.2.7.10.4-034, APP-9.2.7.10.4-035, APP-9.2.7.10.4-036, APP-9.2.7.10.4-037, APP-9.2.7.10.4-038, APP-9.2.7.10.4-039, APP-9.2.7.10.4-040, APP-9.2.7.10.4-041, APP-9.2.8.7-001
#[test]
fn forecast() {
    let mut t = setup(full());
    let mut f = plan(0, Some(0));
    f.slots[0].costs = Some(vec![
        Cost {
            cost_type: dem::cost_type::FINANCIAL,
            value: 102,
            decimal_points: 2,
            currency: Some(826),
        },
        Cost {
            cost_type: dem::cost_type::GHG_EMISSIONS,
            value: 250,
            decimal_points: 0,
            currency: None,
        },
        Cost {
            cost_type: dem::cost_type::COMFORT,
            value: -3,
            decimal_points: 0,
            currency: None,
        },
        Cost {
            cost_type: dem::cost_type::TEMPERATURE,
            value: 15,
            decimal_points: 1,
            currency: None,
        },
    ]);
    t.subscribe(&[attr::FORECAST]);
    assert!(t.forecast(&f));
    // Null to a forecast: marked at once.
    assert_eq!(t.reported(), vec![attr::FORECAST]);
    let v = t.rd(attr::FORECAST);
    assert_eq!(field(&v, 0), u(1u8));
    assert_eq!(field(&v, 1), u(0u8));
    assert_eq!(field(&v, 2), u(UTC0));
    assert_eq!(field(&v, 3), u(UTC0 + 1800));
    assert_eq!(field(&v, 4), Value::Null);
    assert_eq!(field(&v, 5), u(UTC0 + 7200));
    assert_eq!(field(&v, 6), Value::Bool(true));
    assert_eq!(field(&v, 8), u(update_reason::INTERNAL_OPTIMIZATION));
    let Value::Array(slots) = field(&v, 7) else {
        panic!()
    };
    assert_eq!(slots.len(), 3);
    let s0 = &slots[0].value;
    for (tag, want) in [
        (0, u(300u16)),
        (1, u(1200u16)),
        (2, u(600u16)),
        (3, u(0u8)),
        (4, u(600u16)),
        (5, Value::Bool(true)),
        (6, u(10u8)),
        (7, u(60u8)),
        (9, i(2_000_000)),
        (10, i(0)),
        (11, i(2_000_000)),
        (12, i(333_333)),
        (14, i(1_000_000)),
        (15, i(7_000_000)),
        (16, u(300u16)),
        (17, u(1200u16)),
    ] {
        assert_eq!(field(s0, tag), want, "slot field {tag}");
    }
    assert!(!has_field(s0, 8));
    let costs = field(s0, 13);
    let Value::Array(costs) = costs else { panic!() };
    assert_eq!(costs.len(), 4);
    assert_eq!(field(&costs[0].value, 3), u(826u16));
    assert_eq!(field(&costs[2].value, 1), i(-3));
    // Time runs on in the active slot; read, the times are up to date,
    // but they are not reported.
    t.advance(30);
    let v = t.rd(attr::FORECAST);
    let Value::Array(slots) = field(&v, 7) else {
        panic!()
    };
    assert_eq!(field(&slots[0].value, 3), u(30u8));
    assert_eq!(field(&slots[0].value, 4), u(570u16));
    assert_eq!(field(&slots[1].value, 3), u(0u8));
    assert_eq!(field(&slots[1].value, 4), u(600u16));
    assert!(t.reported().is_empty());
    // A report that only moves the times on is not a new forecast.
    f.slots[0].elapsed = 40;
    f.slots[0].remaining = 560;
    assert!(t.forecast(&f));
    assert!(t.reported().is_empty());
    assert_eq!(field(&t.rd(attr::FORECAST), 0), u(1u8));
    // A changed forecast: a higher ForecastID, marked at most once in ten
    // seconds.
    f.active_slot = Some(1);
    assert!(t.forecast(&f));
    assert_eq!(field(&t.rd(attr::FORECAST), 0), u(2u8));
    assert_eq!(t.reported(), vec![attr::FORECAST]);
    t.advance(5);
    f.slots[2].default_duration = 700;
    assert!(t.forecast(&f));
    assert!(t.reported().is_empty());
    t.advance(4);
    assert!(t.reported().is_empty());
    t.advance(1);
    assert_eq!(t.reported(), vec![attr::FORECAST]);
    assert_eq!(field(&t.rd(attr::FORECAST), 0), u(3u8));
    // To null, at once.
    t.advance(1);
    assert!(t.report(attr::FORECAST, Value::Null));
    assert_eq!(t.reported(), vec![attr::FORECAST]);
    assert_eq!(t.rd(attr::FORECAST), Value::Null);

    // What the struct's constraints refuse.
    let mut bad = Vec::new();
    let mut x = plan(0, None);
    x.slots.clear();
    bad.push(x);
    let mut x = plan(0, None);
    x.slots = vec![slot(600, 1); 11];
    bad.push(x);
    let mut x = plan(0, Some(3));
    x.is_pausable = true;
    bad.push(x);
    let mut x = plan(0, None);
    x.is_pausable = false;
    bad.push(x);
    let mut x = plan(0, None);
    x.slots[0].nominal_power = None;
    bad.push(x);
    let mut x = plan(0, None);
    x.slots[0].manufacturer_state = Some(3);
    bad.push(x);
    let mut x = plan(0, None);
    x.slots[0].costs = Some(vec![Cost {
        cost_type: dem::cost_type::FINANCIAL,
        value: 1,
        decimal_points: 0,
        currency: None,
    }]);
    bad.push(x);
    let mut x = plan(0, None);
    x.slots[0].costs = Some(vec![
        Cost {
            cost_type: dem::cost_type::COMFORT,
            value: 1,
            decimal_points: 0,
            currency: None,
        };
        6
    ]);
    bad.push(x);
    let mut x = plan(0, None);
    x.end = x.start - 1;
    bad.push(x);
    for x in bad {
        assert!(!t.forecast(&x), "{x:?}");
    }
    assert_eq!(t.rd(attr::FORECAST), Value::Null);
}

// State forecasts: each slot carries the manufacturer's state, and no
// power members.
// req: APP-9.2.4.3-001, APP-9.2.7.10.4-031
#[test]
fn state_forecast() {
    let mut t = setup_as(
        Device::new().with_device_energy(Config {
            reporting: Some(Reporting::State),
            ..Config::new(esa_type::SPACE_HEATING, 0, 3_000_000)
        }),
        DEM,
    );
    let st = |m: u16| Slot {
        min_duration: 60,
        max_duration: 600,
        default_duration: 300,
        remaining: 300,
        manufacturer_state: Some(m),
        ..Slot::default()
    };
    let f = Forecast {
        id: 0,
        active_slot: None,
        start: UTC0 + 60,
        end: UTC0 + 660,
        earliest_start: None,
        latest_end: None,
        is_pausable: false,
        slots: vec![st(7), st(42)],
        reason: update_reason::INTERNAL_OPTIMIZATION,
    };
    assert!(t.forecast(&f));
    let v = t.rd(attr::FORECAST);
    assert!(!has_field(&v, 4) && !has_field(&v, 5));
    let Value::Array(slots) = field(&v, 7) else {
        panic!()
    };
    assert_eq!(field(&slots[1].value, 8), u(42u8));
    assert!(!has_field(&slots[1].value, 9));
    // Powers are not the state forecast's.
    let mut x = f.clone();
    x.slots[0].nominal_power = Some(1);
    assert!(!t.forecast(&x));
    let mut x = f.clone();
    x.slots[0].manufacturer_state = None;
    assert!(!t.forecast(&x));
    // Nor are the start time adjustment's limits, without it.
    let mut x = f;
    x.latest_end = Some(UTC0 + 9000);
    assert!(!t.forecast(&x));
}

// StartTimeAdjustRequest: within EarliestStartTime and LatestEndTime and
// in the future, the forecast moves with a new ForecastID and the cause
// as its reason; CancelRequest puts back the forecast as planned.
// req: APP-9.2.9.1.4-018, APP-9.2.9.1.4-019, APP-9.2.9.1.4-020, APP-9.2.9.1.4-021, APP-9.2.9.1.4-022, APP-9.2.9.1.4-023, APP-9.2.9.1.4-024, APP-9.2.9.1.4-025, APP-9.2.9.1.4-026, APP-9.2.9.1.4-070, APP-9.2.9.1.4-071, APP-9.2.9.1.4-072, APP-9.2.9.1.4-073
#[test]
fn start_time_adjustment() {
    let mut t = setup(full());
    let start = |t: &mut T, at: u32, cause: u8| {
        t.invoke(
            cmd::START_TIME_ADJUST_REQUEST,
            vec![(0, u(at)), (1, u(cause))],
        )
    };
    // No forecast yet.
    assert_eq!(
        start(&mut t, UTC0 + 600, ac::LOCAL_OPTIMIZATION),
        Status::FAILURE
    );
    let mut f = plan(300, None);
    f.earliest_start = Some(Some(UTC0 + 200));
    assert!(t.forecast(&f));
    t.subscribe(&[attr::FORECAST]);
    // Before the earliest start, in the past, ending after the latest end.
    for at in [UTC0 + 100, UTC0 - 10, UTC0 + 300 + 7200 - 1799] {
        assert_eq!(
            start(&mut t, at, ac::LOCAL_OPTIMIZATION),
            Status::CONSTRAINT_ERROR
        );
    }
    assert_eq!(
        t.invoke(cmd::CANCEL_REQUEST, vec![]),
        Status::INVALID_IN_STATE
    );
    assert_eq!(
        start(&mut t, UTC0 + 3600, ac::GRID_OPTIMIZATION),
        Status::SUCCESS
    );
    // A command's change is marked at once.
    assert_eq!(t.reported(), vec![attr::FORECAST]);
    let v = t.rd(attr::FORECAST);
    assert_eq!(field(&v, 0), u(2u8));
    assert_eq!(field(&v, 2), u(UTC0 + 3600));
    assert_eq!(field(&v, 3), u(UTC0 + 5400));
    assert_eq!(field(&v, 8), u(update_reason::GRID_OPTIMIZATION));
    assert_eq!(
        t.actions(),
        vec![Action::StartTime {
            start: UTC0 + 3600,
            cause: ac::GRID_OPTIMIZATION
        }]
    );
    // A further request, then CancelRequest: back to the plan.
    assert_eq!(
        start(&mut t, UTC0 + 4000, ac::LOCAL_OPTIMIZATION),
        Status::SUCCESS
    );
    t.actions();
    assert_eq!(t.invoke(cmd::CANCEL_REQUEST, vec![]), Status::SUCCESS);
    let v = t.rd(attr::FORECAST);
    assert_eq!(field(&v, 0), u(4u8));
    assert_eq!(field(&v, 2), u(UTC0 + 300));
    assert_eq!(field(&v, 8), u(update_reason::INTERNAL_OPTIMIZATION));
    assert_eq!(t.actions(), vec![Action::CancelRequests]);
    assert_eq!(
        t.invoke(cmd::CANCEL_REQUEST, vec![]),
        Status::INVALID_IN_STATE
    );
    // Once started, the start cannot move.
    assert!(t.forecast(&plan(0, Some(0))));
    assert_eq!(
        start(&mut t, UTC0 + 3600, ac::LOCAL_OPTIMIZATION),
        Status::FAILURE
    );
}

// PauseRequest on a pausable slot, for a duration within its limits:
// Paused, with its event; the slot's times stop; a further request
// extends the pause; ResumeRequest ends it early, and the timer at its
// end, each with a Resumed event and the forecast's reason back to
// InternalOptimization.
// req: APP-9.2.7.10.4-026, APP-9.2.9.1.4-027, APP-9.2.9.1.4-028, APP-9.2.9.1.4-029, APP-9.2.9.1.4-030, APP-9.2.9.1.4-031, APP-9.2.9.1.4-032, APP-9.2.9.1.4-033, APP-9.2.9.1.4-034, APP-9.2.9.1.4-035, APP-9.2.9.1.4-036, APP-9.2.9.1.4-037, APP-9.2.9.1.4-038, APP-9.2.9.1.4-040, APP-9.2.9.1.4-041, APP-9.2.9.1.4-042, APP-9.2.9.1.4-043, APP-9.2.9.1.4-044, APP-9.2.9.1.4-045, APP-9.2.9.1.4-049, APP-9.2.9.1.4-050, APP-9.2.9.1.4-051, APP-9.2.9.1.4-052, APP-9.2.10.2.3-003, APP-9.2.10.2.3-004, APP-9.2.10.2.3-005
#[test]
fn pause_and_resume() {
    let mut t = setup(full());
    let pause =
        |t: &mut T, d: u32, cause: u8| t.invoke(cmd::PAUSE_REQUEST, vec![(0, u(d)), (1, u(cause))]);
    assert_eq!(pause(&mut t, 30, ac::LOCAL_OPTIMIZATION), Status::FAILURE);
    assert_eq!(
        t.invoke(cmd::RESUME_REQUEST, vec![]),
        Status::INVALID_IN_STATE
    );
    let mut f = plan(0, Some(0));
    f.slots[1].pausable = Some(false);
    assert!(t.forecast(&f));
    for d in [5, 61] {
        assert_eq!(
            pause(&mut t, d, ac::LOCAL_OPTIMIZATION),
            Status::CONSTRAINT_ERROR
        );
    }
    assert!(t.report(attr::OPT_OUT_STATE, u(opt_out::LOCAL_OPT_OUT)));
    assert_eq!(
        pause(&mut t, 30, ac::LOCAL_OPTIMIZATION),
        Status::CONSTRAINT_ERROR
    );
    assert!(t.report(attr::OPT_OUT_STATE, u(opt_out::NO_OPT_OUT)));
    t.advance(20);
    assert_eq!(pause(&mut t, 30, ac::LOCAL_OPTIMIZATION), Status::SUCCESS);
    assert_eq!(t.state(), u(esa_state::PAUSED));
    assert_eq!(t.events(), vec![(event::PAUSED, s(&[]))]);
    assert_eq!(
        t.actions(),
        vec![Action::Pause {
            duration: 30,
            cause: ac::LOCAL_OPTIMIZATION
        }]
    );
    let v = t.rd(attr::FORECAST);
    assert_eq!(field(&v, 0), u(2u8));
    assert_eq!(field(&v, 3), u(UTC0 + 1830));
    assert_eq!(field(&v, 8), u(update_reason::LOCAL_OPTIMIZATION));
    // The slot's times stand still while paused.
    t.advance(10);
    let Value::Array(slots) = field(&t.rd(attr::FORECAST), 7) else {
        panic!()
    };
    assert_eq!(field(&slots[0].value, 3), u(20u8));
    assert_eq!(field(&slots[0].value, 4), u(580u16));
    // A further pause, checked again, extends it.
    assert_eq!(
        pause(&mut t, 70, ac::GRID_OPTIMIZATION),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(pause(&mut t, 15, ac::GRID_OPTIMIZATION), Status::SUCCESS);
    assert!(t.events().is_empty());
    assert_eq!(
        field(&t.rd(attr::FORECAST), 8),
        u(update_reason::GRID_OPTIMIZATION)
    );
    t.actions();
    t.advance(30);
    assert_eq!(t.state(), u(esa_state::PAUSED));
    // Resumed early by a client.
    assert_eq!(t.invoke(cmd::RESUME_REQUEST, vec![]), Status::SUCCESS);
    assert_eq!(
        t.events(),
        vec![(event::RESUMED, s(&[(0, u(cause::CANCELLED))]))]
    );
    assert_eq!(t.state(), u(esa_state::ONLINE));
    let v = t.rd(attr::FORECAST);
    assert_eq!(field(&v, 8), u(update_reason::INTERNAL_OPTIMIZATION));
    // 45 s asked for, 40 s taken.
    assert_eq!(field(&v, 3), u(UTC0 + 1840));
    assert_eq!(
        t.actions(),
        vec![Action::Resume {
            cause: cause::CANCELLED
        }]
    );
    t.advance(5);
    let Value::Array(slots) = field(&t.rd(attr::FORECAST), 7) else {
        panic!()
    };
    assert_eq!(field(&slots[0].value, 3), u(25u8));
    // Paused again, it resumes by itself when the time is up.
    assert_eq!(pause(&mut t, 10, ac::LOCAL_OPTIMIZATION), Status::SUCCESS);
    t.events();
    t.actions();
    t.advance(10);
    assert_eq!(
        t.events(),
        vec![(event::RESUMED, s(&[(0, u(cause::NORMAL_COMPLETION))]))]
    );
    assert_eq!(t.state(), u(esa_state::ONLINE));
    assert_eq!(
        t.actions(),
        vec![Action::Resume {
            cause: cause::NORMAL_COMPLETION
        }]
    );
    // A slot that cannot be paused.
    f.active_slot = Some(1);
    assert!(t.forecast(&f));
    assert_eq!(pause(&mut t, 30, ac::LOCAL_OPTIMIZATION), Status::FAILURE);
}

// Paused while a power adjustment runs: back to PowerAdjustActive after;
// a fault while paused ends the pause (Resumed, Fault) and the state is
// Fault; an opt-out of the pause's cause resumes it; an ESA that holds a
// pause for its minimum refuses to resume before.
// req: APP-9.2.8.8-005, APP-9.2.9.1.4-030, APP-9.2.9.1.4-041, APP-9.2.9.1.4-046, APP-9.2.9.1.4-047, APP-9.2.9.1.4-048, APP-9.2.9.1.4-051
#[test]
fn pause_ends_otherwise() {
    let mut t = setup(Config {
        early_resume: false,
        ..full()
    });
    t.capability(&[adjustable()]);
    assert!(t.forecast(&plan(0, Some(0))));
    assert_eq!(
        t.adjust(2_000_000, 600, ac::GRID_OPTIMIZATION),
        Status::SUCCESS
    );
    let pause =
        |t: &mut T, d: u32, cause: u8| t.invoke(cmd::PAUSE_REQUEST, vec![(0, u(d)), (1, u(cause))]);
    assert_eq!(pause(&mut t, 30, ac::LOCAL_OPTIMIZATION), Status::SUCCESS);
    assert_eq!(t.state(), u(esa_state::PAUSED));
    // Not before MinPauseDuration (10 s).
    t.advance(5);
    assert_eq!(t.invoke(cmd::RESUME_REQUEST, vec![]), Status::FAILURE);
    t.advance(5);
    assert_eq!(t.invoke(cmd::RESUME_REQUEST, vec![]), Status::SUCCESS);
    assert_eq!(t.state(), u(esa_state::POWER_ADJUST_ACTIVE));
    t.events();
    // A fault while paused.
    assert_eq!(pause(&mut t, 30, ac::LOCAL_OPTIMIZATION), Status::SUCCESS);
    t.events();
    assert!(t.report(attr::ESA_STATE, u(esa_state::FAULT)));
    let ev = t.events();
    assert_eq!(ev[0], (event::RESUMED, s(&[(0, u(cause::FAULT))])));
    assert_eq!(ev[1].0, event::POWER_ADJUST_END);
    assert_eq!(t.state(), u(esa_state::FAULT));
    assert_eq!(pause(&mut t, 30, ac::LOCAL_OPTIMIZATION), Status::FAILURE);
    assert!(t.report(attr::ESA_STATE, u(esa_state::ONLINE)));
    // The user opts out of the pause's cause.
    assert_eq!(pause(&mut t, 30, ac::LOCAL_OPTIMIZATION), Status::SUCCESS);
    t.events();
    t.actions();
    assert!(t.report(attr::OPT_OUT_STATE, u(opt_out::GRID_OPT_OUT)));
    assert_eq!(t.state(), u(esa_state::PAUSED));
    assert!(t.report(attr::OPT_OUT_STATE, u(opt_out::LOCAL_OPT_OUT)));
    assert_eq!(
        t.events(),
        vec![(event::RESUMED, s(&[(0, u(cause::USER_OPT_OUT))]))]
    );
    assert_eq!(t.state(), u(esa_state::ONLINE));
    assert!(t.actions().contains(&Action::Resume {
        cause: cause::USER_OPT_OUT
    }));
}

// ModifyForecastRequest: the ForecastID in force, slots not yet run, each
// within its adjustment limits and the ESA's power limits; the forecast
// then shows the change with a new ForecastID and the cause as reason.
// req: APP-9.2.7.10.4-042, APP-9.2.7.10.4-043, APP-9.2.7.10.4-044, APP-9.2.7.10.4-045, APP-9.2.7.10.4-047, APP-9.2.7.10.4-048, APP-9.2.9.1.4-053, APP-9.2.9.1.4-054, APP-9.2.9.1.4-055, APP-9.2.9.1.4-056, APP-9.2.9.1.4-057, APP-9.2.9.1.4-058, APP-9.2.9.1.4-059, APP-9.2.9.1.4-060, APP-9.2.9.1.4-061
#[test]
fn modify_forecast() {
    let mut t = setup(full());
    let modify = |t: &mut T, id: u32, adj: &[(u8, i64, u32)], cause: u8| {
        let l = adj
            .iter()
            .map(|(n, p, d)| s(&[(0, u(*n)), (1, i(*p)), (2, u(*d))]))
            .collect();
        t.invoke(
            cmd::MODIFY_FORECAST_REQUEST,
            vec![(0, u(id)), (1, list(l)), (2, u(cause))],
        )
    };
    assert_eq!(
        modify(&mut t, 1, &[(1, 2_000_000, 600)], 0),
        Status::FAILURE
    );
    assert!(t.forecast(&plan(0, Some(1))));
    let lc = ac::LOCAL_OPTIMIZATION;
    // Another ForecastID.
    assert_eq!(
        modify(&mut t, 7, &[(1, 2_000_000, 600)], lc),
        Status::FAILURE
    );
    // A slot already run.
    assert_eq!(
        modify(&mut t, 1, &[(0, 2_000_000, 600)], lc),
        Status::FAILURE
    );
    // Beyond the list, the adjustment limits, the ESA's limits; twice.
    for adj in [
        vec![(3, 2_000_000, 600)],
        vec![(1, 2_000_000, 299)],
        vec![(1, 2_000_000, 1201)],
        vec![(1, 500_000, 600)],
        vec![(1, 7_100_000, 600)],
        vec![(2, 2_000_000, 600), (2, 3_000_000, 600)],
        vec![(2, 2_000_000, 600), (1, 2_000_000, 100)],
    ] {
        assert_eq!(
            modify(&mut t, 1, &adj, lc),
            Status::CONSTRAINT_ERROR,
            "{adj:?}"
        );
    }
    // Missing the power, with PowerForecastReporting.
    assert_eq!(
        t.invoke(
            cmd::MODIFY_FORECAST_REQUEST,
            vec![
                (0, u(1u8)),
                (1, list(vec![s(&[(0, u(1u8)), (2, u(600u16))])])),
                (2, u(lc))
            ],
        ),
        Status::INVALID_COMMAND
    );
    assert!(t.actions().is_empty());
    assert!(t.report(attr::OPT_OUT_STATE, u(opt_out::LOCAL_OPT_OUT)));
    assert_eq!(
        modify(&mut t, 1, &[(2, 2_000_000, 900)], lc),
        Status::CONSTRAINT_ERROR
    );
    assert!(t.report(attr::OPT_OUT_STATE, u(opt_out::NO_OPT_OUT)));
    t.advance(100);
    assert_eq!(
        modify(&mut t, 1, &[(1, 6_000_000, 300), (2, 2_000_000, 900)], lc),
        Status::SUCCESS
    );
    let v = t.rd(attr::FORECAST);
    assert_eq!(field(&v, 0), u(2u8));
    assert_eq!(field(&v, 8), u(update_reason::LOCAL_OPTIMIZATION));
    assert_eq!(field(&v, 3), u(UTC0 + 1800 - 300 + 300));
    let Value::Array(slots) = field(&v, 7) else {
        panic!()
    };
    let (s1, s2) = (&slots[1].value, &slots[2].value);
    assert_eq!(field(s1, 2), u(300u16));
    assert_eq!(field(s1, 3), u(100u8));
    assert_eq!(field(s1, 4), u(200u8));
    assert_eq!(field(s1, 9), i(6_000_000));
    assert_eq!(field(s2, 2), u(900u16));
    assert_eq!(field(s2, 9), i(2_000_000));
    assert_eq!(field(s2, 12), i(500_000));
    assert_eq!(
        t.actions(),
        vec![Action::ModifyForecast {
            forecast_id: 1,
            adjustments: vec![
                SlotAdjustment {
                    slot_index: 1,
                    nominal_power: Some(6_000_000),
                    duration: 300
                },
                SlotAdjustment {
                    slot_index: 2,
                    nominal_power: Some(2_000_000),
                    duration: 900
                }
            ],
            cause: lc
        }]
    );
    // The old ID is no longer valid.
    assert_eq!(
        modify(&mut t, 1, &[(2, 2_000_000, 600)], lc),
        Status::FAILURE
    );
}

// Without PowerForecastReporting the power of a slot adjustment is not
// asked for, and ignored when given.
// req: APP-9.2.7.10.4-046
#[test]
fn modify_state_forecast() {
    let mut t = setup(Config {
        reporting: Some(Reporting::State),
        forecast_adjustment: true,
        ..Config::new(esa_type::SPACE_HEATING, 0, 3_000_000)
    });
    let st = Slot {
        min_duration: 60,
        max_duration: 600,
        default_duration: 300,
        remaining: 300,
        manufacturer_state: Some(1),
        min_duration_adjustment: Some(60),
        max_duration_adjustment: Some(900),
        ..Slot::default()
    };
    let f = Forecast {
        id: 0,
        active_slot: None,
        start: UTC0 + 60,
        end: UTC0 + 360,
        earliest_start: None,
        latest_end: None,
        is_pausable: false,
        slots: vec![st],
        reason: update_reason::INTERNAL_OPTIMIZATION,
    };
    assert!(t.forecast(&f));
    let r = t.invoke(
        cmd::MODIFY_FORECAST_REQUEST,
        vec![
            (0, u(1u8)),
            (
                1,
                list(vec![s(&[(0, u(0u8)), (1, i(99_000_000)), (2, u(900u16))])]),
            ),
            (2, u(ac::GRID_OPTIMIZATION)),
        ],
    );
    assert_eq!(r, Status::SUCCESS);
    assert_eq!(
        t.actions(),
        vec![Action::ModifyForecast {
            forecast_id: 1,
            adjustments: vec![SlotAdjustment {
                slot_index: 0,
                nominal_power: None,
                duration: 900
            }],
            cause: ac::GRID_OPTIMIZATION
        }]
    );
    let Value::Array(slots) = field(&t.rd(attr::FORECAST), 7) else {
        panic!()
    };
    assert_eq!(field(&slots[0].value, 2), u(900u16));
    assert!(!has_field(&slots[0].value, 9));
}

// RequestConstraintBasedForecast: periods in the future, in order, not
// overlapping, at most a day each, powers within the ESA's limits; a
// forecast under way then starts now without the slots done, with a new
// ForecastID and the cause as reason; the ESA plans anew from them.
// req: APP-9.2.4.7-001, APP-9.2.8.8-004, APP-9.2.7.10.4-049, APP-9.2.7.10.4-050, APP-9.2.7.10.4-051, APP-9.2.7.10.4-052, APP-9.2.7.10.4-053, APP-9.2.7.10.4-054, APP-9.2.9.1.4-062, APP-9.2.9.1.4-063, APP-9.2.9.1.4-064, APP-9.2.9.1.4-066, APP-9.2.9.1.4-067, APP-9.2.9.1.4-068, APP-9.2.9.1.4-069
#[test]
fn constraint_based_forecast() {
    let mut t = setup(full());
    let req = |t: &mut T, c: &[(u32, u32, i64, i64)], cause: u8| {
        let l = c
            .iter()
            .map(|(st, d, p, e)| s(&[(0, u(*st)), (1, u(*d)), (2, i(*p)), (3, i(*e))]))
            .collect();
        t.invoke(
            cmd::REQUEST_CONSTRAINT_BASED_FORECAST,
            vec![(0, list(l)), (1, u(cause))],
        )
    };
    let gc = ac::GRID_OPTIMIZATION;
    let ok = [
        (UTC0 + 3600, 7200, 20_000, 40_000),
        (UTC0 + 3600 + 7200, 21_600, 7_000_000, 42_000_000),
    ];
    // No forecast to recompute.
    assert_eq!(req(&mut t, &ok, gc), Status::FAILURE);
    assert!(t.forecast(&plan(-1200, Some(2))));
    for bad in [
        vec![(UTC0, 60, 0, 0)],
        vec![(UTC0 + 100, 86_401, 0, 0)],
        vec![(UTC0 + 100, 600, 8_000_000, 0)],
        vec![(UTC0 + 1000, 600, 0, 0), (UTC0 + 500, 60, 0, 0)],
        vec![(UTC0 + 1000, 600, 0, 0), (UTC0 + 1599, 60, 0, 0)],
    ] {
        assert_eq!(req(&mut t, &bad, gc), Status::CONSTRAINT_ERROR, "{bad:?}");
    }
    assert!(t.report(attr::OPT_OUT_STATE, u(opt_out::GRID_OPT_OUT)));
    assert_eq!(req(&mut t, &ok, gc), Status::CONSTRAINT_ERROR);
    assert!(t.report(attr::OPT_OUT_STATE, u(opt_out::NO_OPT_OUT)));
    assert!(t.actions().is_empty());
    t.advance(10);
    assert_eq!(req(&mut t, &ok, gc), Status::SUCCESS);
    let v = t.rd(attr::FORECAST);
    assert_eq!(field(&v, 0), u(2u8));
    assert_eq!(field(&v, 1), u(0u8));
    assert_eq!(field(&v, 2), u(UTC0 + 10));
    assert_eq!(field(&v, 8), u(update_reason::GRID_OPTIMIZATION));
    let Value::Array(slots) = field(&v, 7) else {
        panic!()
    };
    assert_eq!(slots.len(), 1);
    assert_eq!(field(&slots[0].value, 3), u(10u8));
    let a = t.actions();
    let [Action::Constraints { constraints, cause }] = &a[..] else {
        panic!("{a:?}")
    };
    assert_eq!(*cause, gc);
    assert_eq!(constraints.len(), 2);
    assert_eq!(constraints[1].nominal_power, Some(7_000_000));
    assert_eq!(constraints[1].maximum_energy, Some(42_000_000));
    assert_eq!(constraints[0].load_control, None);
    // The thing reports its new plan, for the same reason.
    let mut f = plan(10, Some(0));
    f.reason = update_reason::GRID_OPTIMIZATION;
    assert!(t.forecast(&f));
    assert_eq!(
        field(&t.rd(attr::FORECAST), 8),
        u(update_reason::GRID_OPTIMIZATION)
    );
    // An opt-out of the grid now cancels it.
    assert!(t.report(attr::OPT_OUT_STATE, u(opt_out::OPT_OUT)));
    assert_eq!(
        field(&t.rd(attr::FORECAST), 8),
        u(update_reason::INTERNAL_OPTIMIZATION)
    );
    assert_eq!(t.actions(), vec![Action::CancelRequests]);
}

// With state forecasts, constraints carry LoadControl.
// req: APP-9.2.7.10.4-055
#[test]
fn constraint_load_control() {
    let mut t = setup(Config {
        reporting: Some(Reporting::State),
        constraint_based: true,
        ..Config::new(esa_type::SPACE_HEATING, 0, 3_000_000)
    });
    let st = Slot {
        min_duration: 60,
        max_duration: 600,
        default_duration: 300,
        remaining: 300,
        manufacturer_state: Some(1),
        ..Slot::default()
    };
    assert!(t.forecast(&Forecast {
        id: 0,
        active_slot: None,
        start: UTC0 + 60,
        end: UTC0 + 360,
        earliest_start: None,
        latest_end: None,
        is_pausable: false,
        slots: vec![st],
        reason: update_reason::INTERNAL_OPTIMIZATION,
    }));
    let req = |t: &mut T, lc: i64| {
        t.invoke(
            cmd::REQUEST_CONSTRAINT_BASED_FORECAST,
            vec![
                (
                    0,
                    list(vec![s(&[(0, u(UTC0 + 600)), (1, u(3600u16)), (4, i(lc))])]),
                ),
                (1, u(ac::LOCAL_OPTIMIZATION)),
            ],
        )
    };
    assert_eq!(req(&mut t, -101), Status::CONSTRAINT_ERROR);
    assert_eq!(req(&mut t, -100), Status::SUCCESS);
    let a = t.actions();
    let [Action::Constraints { constraints, .. }] = &a[..] else {
        panic!("{a:?}")
    };
    assert_eq!(constraints[0].load_control, Some(-100));
    assert_eq!(constraints[0].nominal_power, None);
}

// A battery that can generate: negative powers discharge it, and the
// energy of a discharge is negative.
// req: APP-9.2.8.2-001, APP-9.2.8.2-003, APP-9.2.10.2.3-001
#[test]
fn battery_discharge() {
    let mut t = setup(Config {
        power_adjustment: true,
        can_generate: true,
        ..Config::new(esa_type::BATTERY_STORAGE, -3_000_000, 2_000_000)
    });
    t.capability(&[
        PowerAdjust {
            min_power: 0,
            max_power: 2_000_000,
            min_duration: 60,
            max_duration: 3600,
        },
        PowerAdjust {
            min_power: -2_000_000,
            max_power: 0,
            min_duration: 60,
            max_duration: 14_400,
        },
    ]);
    assert_eq!(
        t.adjust(-2_000_000, 7200, ac::LOCAL_OPTIMIZATION),
        Status::SUCCESS
    );
    t.events();
    t.advance(7200);
    assert_eq!(
        t.events(),
        vec![(
            event::POWER_ADJUST_END,
            s(&[
                (0, u(cause::NORMAL_COMPLETION)),
                (1, u(7200u16)),
                (2, i(-4_000_000))
            ])
        )]
    );
}

// The capability is marked at most once in ten seconds, except between
// null and a value.
// req: APP-9.2.8.6-002, APP-9.2.8.6-003
#[test]
fn quieter_capability() {
    let mut t = setup(full());
    t.subscribe(&[attr::POWER_ADJUSTMENT_CAPABILITY]);
    t.capability(&[adjustable()]);
    assert_eq!(t.reported(), vec![attr::POWER_ADJUSTMENT_CAPABILITY]);
    t.advance(1);
    t.capability(&[PowerAdjust {
        max_duration: 100,
        ..adjustable()
    }]);
    assert!(t.reported().is_empty());
    t.advance(4);
    t.capability(&[PowerAdjust {
        max_duration: 200,
        ..adjustable()
    }]);
    assert!(t.reported().is_empty());
    t.advance(5);
    assert_eq!(t.reported(), vec![attr::POWER_ADJUSTMENT_CAPABILITY]);
    t.advance(1);
    assert!(t.report(attr::POWER_ADJUSTMENT_CAPABILITY, Value::Null));
    assert_eq!(t.reported(), vec![attr::POWER_ADJUSTMENT_CAPABILITY]);
}

// On a device that follows its thing's reports, a request is checked and
// handed to the thing, and nothing the clients see moves (no attribute,
// no data version, no event) until the thing reports what it did; the
// session and the pause then begin and end by its ESAState reports, with
// the causes of the requests that led there.
// req: APP-9.2.9.1.4-002, APP-9.2.9.1.4-009, APP-9.2.10.1-001, CORE-9.12.4.1-001
#[test]
fn a_following_device() {
    let mut t = setup_as(
        Device::new().with_device_energy(full()).following_reports(),
        VENDOR,
    );
    t.capability(&[adjustable()]);
    assert!(t.forecast(&plan(0, Some(0))));
    t.advance(20);
    t.subscribe(&[
        attr::ESA_STATE,
        attr::POWER_ADJUSTMENT_CAPABILITY,
        attr::FORECAST,
    ]);
    t.events();
    let (a, c, n) = (t.a, t.c, t.n);
    let send = |t: &mut T, command: u32, fields: Vec<(u8, Value)>| {
        let _ =
            t.w.start_invoke_at(a, c, n, dem::ID, command, s(&fields), None);
        let mut cmds = t.w.node.take_commands();
        assert_eq!(cmds.len(), 1);
        cmds.remove(0).1
    };
    let quiet = |t: &mut T| {
        assert_eq!(t.reported(), Vec::<u32>::new());
        assert_eq!(t.events(), vec![]);
    };
    let complete = |t: &mut T, ticket: u32, r: Result<(), Status>| {
        let now = t.w.now;
        assert!(t.w.node.complete_command(ticket, r, now).unwrap());
        t.w.pump();
    };

    // A power adjustment: handed over, then nothing until the report.
    let command = send(
        &mut t,
        cmd::POWER_ADJUST_REQUEST,
        vec![
            (0, i(2_000_000)),
            (1, u(600u16)),
            (2, u(ac::GRID_OPTIMIZATION)),
        ],
    );
    assert_eq!(
        command.effects,
        vec![Effect::DeviceEnergy(Action::PowerAdjust {
            power: 2_000_000,
            duration: 600,
            cause: ac::GRID_OPTIMIZATION
        })]
    );
    assert_eq!(t.state(), u(esa_state::ONLINE));
    quiet(&mut t);
    complete(&mut t, command.ticket, Ok(()));
    assert_eq!(t.state(), u(esa_state::ONLINE));
    quiet(&mut t);
    assert!(t.report(attr::ESA_STATE, u(esa_state::POWER_ADJUST_ACTIVE)));
    assert_eq!(t.state(), u(esa_state::POWER_ADJUST_ACTIVE));
    assert_eq!(t.events(), vec![(event::POWER_ADJUST_START, s(&[]))]);
    assert_eq!(t.reported(), vec![attr::ESA_STATE]);
    // The thing reports the capability's Cause itself.
    let mut v = dem::capability_value(Some(&[adjustable()]));
    if let Value::Structure(m) = &mut v {
        m[1].value = u(adjust_reason::GRID_OPTIMIZATION_ADJUSTMENT);
    }
    assert!(t.report(attr::POWER_ADJUSTMENT_CAPABILITY, v));
    assert_eq!(
        field(&t.rd(attr::POWER_ADJUSTMENT_CAPABILITY), 1),
        u(adjust_reason::GRID_OPTIMIZATION_ADJUSTMENT)
    );
    t.reported();

    // Cancelled: the end waits for the thing too, and carries Cancelled.
    t.advance(30);
    let command = send(&mut t, cmd::CANCEL_POWER_ADJUST_REQUEST, vec![]);
    assert_eq!(
        command.effects,
        vec![Effect::DeviceEnergy(Action::EndPowerAdjust {
            cause: cause::CANCELLED
        })]
    );
    complete(&mut t, command.ticket, Ok(()));
    assert_eq!(t.state(), u(esa_state::POWER_ADJUST_ACTIVE));
    quiet(&mut t);
    assert!(t.report(attr::ESA_STATE, u(esa_state::ONLINE)));
    assert_eq!(
        t.events(),
        vec![(
            event::POWER_ADJUST_END,
            s(&[
                (0, u(cause::CANCELLED)),
                (1, u(30u8)),
                (2, i(2_000_000 * 30 / 3600))
            ])
        )]
    );
    assert_eq!(t.reported(), vec![attr::ESA_STATE]);

    // A request the thing fails leaves no trace.
    let command = send(
        &mut t,
        cmd::PAUSE_REQUEST,
        vec![(0, u(30u8)), (1, u(ac::LOCAL_OPTIMIZATION))],
    );
    assert_eq!(t.state(), u(esa_state::ONLINE));
    complete(&mut t, command.ticket, Err(Status::FAILURE));
    assert_eq!(t.state(), u(esa_state::ONLINE));
    quiet(&mut t);

    // A pause and a resume, each shown when the thing reports it; the
    // forecast stays as the thing last reported it.
    let id = field(&t.rd(attr::FORECAST), 0);
    let command = send(
        &mut t,
        cmd::PAUSE_REQUEST,
        vec![(0, u(30u8)), (1, u(ac::LOCAL_OPTIMIZATION))],
    );
    complete(&mut t, command.ticket, Ok(()));
    assert_eq!(t.state(), u(esa_state::ONLINE));
    assert_eq!(field(&t.rd(attr::FORECAST), 0), id);
    quiet(&mut t);
    assert!(t.report(attr::ESA_STATE, u(esa_state::PAUSED)));
    assert_eq!(t.events(), vec![(event::PAUSED, s(&[]))]);
    let command = send(&mut t, cmd::RESUME_REQUEST, vec![]);
    complete(&mut t, command.ticket, Ok(()));
    assert_eq!(t.state(), u(esa_state::PAUSED));
    t.reported();
    quiet(&mut t);
    // No timer of the node's own ends it.
    t.advance(120);
    assert_eq!(t.state(), u(esa_state::PAUSED));
    quiet(&mut t);
    assert!(t.report(attr::ESA_STATE, u(esa_state::ONLINE)));
    assert_eq!(
        t.events(),
        vec![(event::RESUMED, s(&[(0, u(cause::CANCELLED))]))]
    );
    t.reported();

    // A forecast request: the forecast moves only by the thing's report,
    // which is then marked at once as the request's outcome.
    let command = send(
        &mut t,
        cmd::MODIFY_FORECAST_REQUEST,
        vec![
            (0, id.clone()),
            (
                1,
                list(vec![s(&[(0, u(1u8)), (1, i(2_000_000)), (2, u(700u16))])]),
            ),
            (2, u(ac::LOCAL_OPTIMIZATION)),
        ],
    );
    complete(&mut t, command.ticket, Ok(()));
    assert_eq!(field(&t.rd(attr::FORECAST), 0), id);
    quiet(&mut t);
    let mut f = plan(0, Some(0));
    f.slots[1].default_duration = 700;
    f.reason = update_reason::LOCAL_OPTIMIZATION;
    assert!(t.forecast(&f));
    assert_eq!(t.reported(), vec![attr::FORECAST]);
    assert_ne!(field(&t.rd(attr::FORECAST), 0), id);
    assert_eq!(
        field(&t.rd(attr::FORECAST), 8),
        u(update_reason::LOCAL_OPTIMIZATION)
    );

    t.reported();

    // An opt-out: the thing is told to stop what it no longer allows, and
    // the end comes with its report, cause UserOptOut.
    let command = send(
        &mut t,
        cmd::POWER_ADJUST_REQUEST,
        vec![
            (0, i(2_000_000)),
            (1, u(600u16)),
            (2, u(ac::LOCAL_OPTIMIZATION)),
        ],
    );
    complete(&mut t, command.ticket, Ok(()));
    assert!(t.report(attr::ESA_STATE, u(esa_state::POWER_ADJUST_ACTIVE)));
    t.events();
    t.reported();
    t.actions();
    assert!(t.report(attr::OPT_OUT_STATE, u(opt_out::LOCAL_OPT_OUT)));
    assert_eq!(
        t.actions(),
        vec![
            Action::EndPowerAdjust {
                cause: cause::USER_OPT_OUT
            },
            Action::CancelRequests
        ]
    );
    assert_eq!(t.state(), u(esa_state::POWER_ADJUST_ACTIVE));
    assert_eq!(t.events(), vec![]);
    assert!(t.report(attr::ESA_STATE, u(esa_state::ONLINE)));
    let ev = t.events();
    assert_eq!(ev.len(), 1);
    assert_eq!(field(&ev[0].1, 0), u(cause::USER_OPT_OUT));
}

// The device type: a Device Energy Management cluster; one that takes
// adjustment requests is a ControllableESA, which needs the DEM Mode
// cluster beside it.
// req: DEV-2.7.4-001, DEV-2.7.4-T001, DEV-2.7.4-T002, DEV-2.7.5-T001, DEV-2.7.5-T002
#[test]
fn device_type() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    w.commission(a, NODE);
    let expose = |w: &mut World, c: Config, key: &[u8]| {
        let (_, clusters) = w.node.device(Device::new().with_device_energy(c)).unwrap();
        let mut e = weft_im::engine::model::Endpoint {
            device_types: vec![DEM],
            ..Default::default()
        };
        e.clusters.extend(clusters);
        let now = w.now;
        w.node.expose(key, e, now)
    };
    // Forecasts only: not controllable.
    assert!(
        expose(
            &mut w,
            Config {
                reporting: Some(Reporting::Power),
                ..Config::new(esa_type::DISHWASHER, 0, 2_000_000)
            },
            b"one"
        )
        .is_ok()
    );
    // Adjustable: controllable, so DEM Mode is missing.
    let r = expose(
        &mut w,
        Config {
            power_adjustment: true,
            ..Config::new(esa_type::EVSE, 0, 7_000_000)
        },
        b"two",
    );
    let Err(weft_node::runtime::ExposeError::DeviceType(v)) = r else {
        panic!("{r:?}")
    };
    assert!(v.contains(&weft_node::device_types::Violation::Cluster {
        device_type: 0x050D,
        cluster: 0x009F,
        server: true
    }));
}

// A paused ESA draws no significant power, so the time a pause takes out
// of a power adjustment adds nothing to the session's EnergyUse; the
// session's Duration still counts it.
// req: APP-9.2.10.2.2-001, APP-9.2.10.2.3-001, APP-9.2.9.1.4-041
#[test]
fn no_energy_while_paused() {
    let mut t = setup(full());
    t.capability(&[adjustable()]);
    assert!(t.forecast(&plan(0, Some(0))));
    assert_eq!(
        t.adjust(3_600_000, 120, ac::LOCAL_OPTIMIZATION),
        Status::SUCCESS
    );
    t.advance(30);
    assert_eq!(
        t.invoke(
            cmd::PAUSE_REQUEST,
            vec![(0, u(40u8)), (1, u(ac::LOCAL_OPTIMIZATION))]
        ),
        Status::SUCCESS
    );
    // The pause runs out by itself after 40 s; back to the adjustment.
    t.advance(40);
    assert_eq!(t.state(), u(esa_state::POWER_ADJUST_ACTIVE));
    t.events();
    // The session ends 120 s after it began: 80 s at 3600 W.
    t.advance(50);
    let ev = t.events();
    let end: Vec<_> = ev
        .iter()
        .filter(|(e, _)| *e == event::POWER_ADJUST_END)
        .collect();
    assert_eq!(
        end,
        vec![&(
            event::POWER_ADJUST_END,
            s(&[
                (0, u(cause::NORMAL_COMPLETION)),
                (1, u(120u8)),
                (2, i(80_000))
            ])
        )]
    );
}

// A reported forecast may show time elapsed only in slots that have
// begun: the active one and those before it.
// req: APP-9.2.7.10.4-020, APP-9.2.7.10.4-021
#[test]
fn unstarted_slots_have_no_elapsed_time() {
    let mut t = setup(full());
    let mut f = plan(60, None);
    f.slots[0].elapsed = 5;
    assert!(!t.forecast(&f));
    let mut f = plan(0, Some(1));
    f.slots[2].elapsed = 5;
    assert!(!t.forecast(&f));
    assert_eq!(t.rd(attr::FORECAST), Value::Null);
    // Slots run and the active one may show it.
    let mut f = plan(0, Some(1));
    f.slots[0].elapsed = 600;
    f.slots[1].elapsed = 5;
    assert!(t.forecast(&f));
}

// ModifyForecastRequest naming a ForecastID no longer in force fails
// (FAILURE) whatever its slot adjustments, since the limits they would be
// checked against are those of a forecast the ESA no longer has.
// req: APP-9.2.9.1.4-053, APP-9.2.9.1.4-061
#[test]
fn modify_stale_forecast() {
    let mut t = setup(full());
    assert!(t.forecast(&plan(0, Some(0))));
    let modify = |t: &mut T, id: u32, slot: u8, d: u32| {
        t.invoke(
            cmd::MODIFY_FORECAST_REQUEST,
            vec![
                (0, u(id)),
                (
                    1,
                    list(vec![s(&[(0, u(slot)), (1, i(2_000_000)), (2, u(d))])]),
                ),
                (2, u(ac::LOCAL_OPTIMIZATION)),
            ],
        )
    };
    assert_eq!(modify(&mut t, 9, 5, 600), Status::FAILURE);
    assert_eq!(modify(&mut t, 9, 1, 1), Status::FAILURE);
    // With the ID in force the same requests break the slots' limits.
    assert_eq!(modify(&mut t, 1, 5, 600), Status::CONSTRAINT_ERROR);
    assert_eq!(modify(&mut t, 1, 1, 1), Status::CONSTRAINT_ERROR);
    assert!(t.actions().is_empty());
}
