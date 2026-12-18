//! Electrical Grid Conditions (App 9.13) on an application endpoint, end
//! to end.

mod support;

use support::NODE;
use support::wire::*;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::electrical_grid_conditions::{
    self as egc, Config, GridConditions, attr, event, level,
};
use weft_node::app::{Device, Effect};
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

fn expose(w: &mut World, config: Config) -> u16 {
    let (_, clusters) = w
        .node
        .device(Device::new().with_electrical_grid_conditions(config))
        .unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(b"thing", e, now).unwrap()
}

fn setup(config: Config) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let n = expose(&mut w, config);
    T { w, a, c, n }
}

impl T {
    fn read(&mut self, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, egc::ID, at)
    }

    fn rd(&mut self, at: u32) -> Value {
        self.read(at).expect("readable")
    }

    fn wr(&mut self, at: u32, v: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .write(a, c, AttributePath::new(n, egc::ID, at), v)
            .unwrap()[0]
    }

    fn report(&mut self, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"thing", egc::ID, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    fn events(&self) -> Vec<(u32, Priority, Value)> {
        self.w
            .node
            .engine
            .events
            .records()
            .filter(|r| r.endpoint == self.n && r.cluster == egc::ID)
            .map(|r| (r.event, r.priority, r.data.clone()))
            .collect()
    }
}

fn period(start: u32, end: Option<u32>, grid: i16, local: i16) -> GridConditions {
    let l = |g: i16| match g {
        ..=100 => level::LOW,
        101..=300 => level::MEDIUM,
        _ => level::HIGH,
    };
    GridConditions {
        period_start: start,
        period_end: end,
        grid_carbon_intensity: grid,
        grid_carbon_level: l(grid),
        local_carbon_intensity: local,
        local_carbon_level: l(local),
    }
}

fn list(f: &[GridConditions]) -> Value {
    Value::Array(
        f.iter()
            .map(|c| Element::new(Tag::Anonymous, c.value()))
            .collect(),
    )
}

// The cluster with Forecasting and the event; everything unknown at the
// start; the current conditions as the source tells them, the grid's
// and the premises' supply apart; a malformed period refused.
// req: APP-9.13.1-001, APP-9.13.4-001, APP-9.13.5.2.1-001, APP-9.13.5.2.2-001, APP-9.13.5.2.2-002, APP-9.13.5.2.3-001, APP-9.13.5.2.4-001, APP-9.13.5.2.5-001, APP-9.13.5.2.5-002, APP-9.13.5.2.6-001, APP-9.13.5.2.6-002, APP-9.13.6.1-002, APP-9.13.6.2-001, APP-9.13.6.2-002, APP-9.13.6.3-002
#[test]
fn current_conditions() {
    let mut t = setup(Config::all());
    assert_eq!(t.rd(CLUSTER_REVISION), Value::Unsigned(1));
    assert_eq!(t.rd(FEATURE_MAP), Value::Unsigned(1));
    let Value::Array(attrs) = t.rd(ATTRIBUTE_LIST) else {
        panic!()
    };
    for a in 0..=2u64 {
        assert!(attrs.iter().any(|e| e.value == Value::Unsigned(a)), "{a}");
    }
    assert_eq!(t.rd(attr::LOCAL_GENERATION_AVAILABLE), Value::Null);
    assert_eq!(t.rd(attr::CURRENT_CONDITIONS), Value::Null);
    assert_eq!(t.rd(attr::FORECAST_CONDITIONS), Value::Array(vec![]));
    // Solar PV exporting: nothing local.
    let now = period(1000, Some(2800), 250, 0);
    assert!(t.report(attr::CURRENT_CONDITIONS, now.value()));
    let v = t.rd(attr::CURRENT_CONDITIONS);
    assert_eq!(GridConditions::parse(&v), Some(now));
    assert_eq!(support::field(&v, 4), Some(&Value::Signed(0)));
    assert_eq!(
        support::field(&v, 3),
        Some(&Value::Unsigned(level::MEDIUM.into()))
    );
    let open = period(2800, None, 400, 400);
    assert!(t.report(attr::CURRENT_CONDITIONS, open.value()));
    assert_eq!(
        support::field(&t.rd(attr::CURRENT_CONDITIONS), 1),
        Some(&Value::Null)
    );
    for bad in [
        period(1000, Some(1000), 1, 1).value(),
        Value::Structure(vec![Element::new(Tag::Context(0), Value::Unsigned(1))]),
        {
            let mut p = period(1, None, 1, 1);
            p.grid_carbon_level = 3;
            p.value()
        },
    ] {
        assert!(!t.report(attr::CURRENT_CONDITIONS, bad));
    }
    assert!(t.report(attr::CURRENT_CONDITIONS, Value::Null));
    assert_eq!(t.rd(attr::CURRENT_CONDITIONS), Value::Null);

    // Without Forecasting nor the event.
    let mut t = setup(Config::default());
    assert_eq!(t.rd(FEATURE_MAP), Value::Unsigned(0));
    assert_eq!(
        t.read(attr::FORECAST_CONDITIONS),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    assert!(!t.report(attr::FORECAST_CONDITIONS, list(&[])));
    assert!(t.report(attr::CURRENT_CONDITIONS, now.value()));
    assert!(t.events().is_empty());
}

// The forecast in time order: every entry but the last ending, each
// starting after the one before ends, at most 56.
// req: APP-9.13.6.3-001, APP-9.13.6.3-003, APP-9.13.6.3-004, APP-9.13.6.3-005
#[test]
fn forecast_conditions() {
    let mut t = setup(Config::all());
    let f = [
        period(1000, Some(1800), 300, 300),
        period(1801, Some(3600), 120, 20),
        period(3601, None, 80, 80),
    ];
    assert!(t.report(attr::FORECAST_CONDITIONS, list(&f)));
    assert_eq!(t.rd(attr::FORECAST_CONDITIONS), list(&f));
    for bad in [
        vec![f[1], f[0]],
        vec![f[0], period(1800, Some(2000), 1, 1)],
        vec![f[2], period(4000, None, 1, 1)],
    ] {
        assert!(!t.report(attr::FORECAST_CONDITIONS, list(&bad)));
    }
    let many: Vec<_> = (0..57)
        .map(|i| period(10 * i + 1, Some(10 * i + 5), 1, 1))
        .collect();
    assert!(!t.report(attr::FORECAST_CONDITIONS, list(&many)));
    assert!(t.report(attr::FORECAST_CONDITIONS, list(&many[..56])));
    assert!(t.report(attr::FORECAST_CONDITIONS, list(&[])));
    assert_eq!(t.rd(attr::FORECAST_CONDITIONS), list(&[]));
}

// LocalGenerationAvailable: written by a client or told by the source;
// with no local generation the premises' supply is the grid's in every
// period held; the setting is kept across a restart.
// req: APP-9.13.6.1-001, APP-9.13.6.1-002, APP-9.13.5.2.5-002, APP-9.13.5.2.5-003, APP-9.13.5.2.6-002, APP-9.13.5.2.6-003, CORE-7.12.1-002
#[test]
fn local_generation() {
    let mut t = setup(Config::all());
    let now = period(1000, Some(1800), 250, 0);
    let next = period(1801, None, 90, 10);
    assert!(t.report(attr::CURRENT_CONDITIONS, now.value()));
    assert!(t.report(attr::FORECAST_CONDITIONS, list(&[next])));
    assert_eq!(
        t.wr(attr::LOCAL_GENERATION_AVAILABLE, Value::Unsigned(1)),
        Status::INVALID_DATA_TYPE
    );
    assert_eq!(
        t.wr(attr::LOCAL_GENERATION_AVAILABLE, Value::Bool(false)),
        Status::SUCCESS
    );
    assert_eq!(t.rd(attr::LOCAL_GENERATION_AVAILABLE), Value::Bool(false));
    assert!(t.w.node.take_effects().into_iter().any(|(_, e)| e
        == Effect::Written {
            cluster: egc::ID,
            attribute: attr::LOCAL_GENERATION_AVAILABLE,
            value: Value::Bool(false),
        }));
    let local = |c: GridConditions| GridConditions {
        local_carbon_intensity: c.grid_carbon_intensity,
        local_carbon_level: c.grid_carbon_level,
        ..c
    };
    assert_eq!(t.rd(attr::CURRENT_CONDITIONS), local(now).value());
    assert_eq!(t.rd(attr::FORECAST_CONDITIONS), list(&[local(next)]));
    // What the source tells meanwhile follows the same rule.
    let later = period(1801, Some(2400), 90, 10);
    assert!(t.report(attr::CURRENT_CONDITIONS, later.value()));
    assert_eq!(t.rd(attr::CURRENT_CONDITIONS), local(later).value());
    // Local generation known again: what the source told comes back
    // without being told again.
    assert!(t.report(attr::LOCAL_GENERATION_AVAILABLE, Value::Bool(true)));
    assert_eq!(t.rd(attr::CURRENT_CONDITIONS), later.value());
    assert_eq!(t.rd(attr::FORECAST_CONDITIONS), list(&[next]));
    // And when it is unknown again.
    assert!(t.report(attr::LOCAL_GENERATION_AVAILABLE, Value::Bool(false)));
    assert_eq!(t.rd(attr::CURRENT_CONDITIONS), local(later).value());
    assert!(t.report(attr::LOCAL_GENERATION_AVAILABLE, Value::Null));
    assert_eq!(t.rd(attr::CURRENT_CONDITIONS), later.value());
    assert_eq!(t.rd(attr::FORECAST_CONDITIONS), list(&[next]));
    assert!(t.report(attr::LOCAL_GENERATION_AVAILABLE, Value::Bool(true)));
    assert_eq!(
        t.wr(attr::LOCAL_GENERATION_AVAILABLE, Value::Null),
        Status::SUCCESS
    );
    assert_eq!(t.rd(attr::LOCAL_GENERATION_AVAILABLE), Value::Null);
    assert_eq!(
        t.wr(attr::CURRENT_CONDITIONS, Value::Null),
        Status::UNSUPPORTED_WRITE
    );
    assert_eq!(
        t.wr(attr::LOCAL_GENERATION_AVAILABLE, Value::Bool(true)),
        Status::SUCCESS
    );

    let T { w, .. } = t;
    let mut w = w.restart();
    let n = expose(&mut w, Config::all());
    let now = w.now;
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = support::drbg();
    w.admins[a].join_fabric(&mut d);
    let s = w.case(a, NODE).expect("case");
    let mut t = T { w, a, c: s, n };
    assert_eq!(t.rd(attr::LOCAL_GENERATION_AVAILABLE), Value::Bool(true));
}

// CurrentConditionsChanged each time CurrentConditions changes, with its
// new value.
// req: APP-9.13.7.1-001, APP-9.13.7.1.1-001
#[test]
fn conditions_changed() {
    let mut t = setup(Config::all());
    let p = period(1000, Some(1800), 250, 0);
    let ev = |v: Value| {
        (
            event::CURRENT_CONDITIONS_CHANGED,
            Priority::Info,
            Value::Structure(vec![Element::new(Tag::Context(0), v)]),
        )
    };
    assert!(t.report(attr::CURRENT_CONDITIONS, p.value()));
    assert!(t.report(attr::CURRENT_CONDITIONS, p.value()));
    assert_eq!(t.events(), vec![ev(p.value())]);
    // The premises turn out to have no generation: the local values
    // change, and so the attribute.
    assert!(t.report(attr::LOCAL_GENERATION_AVAILABLE, Value::Bool(false)));
    let q = GridConditions {
        local_carbon_intensity: 250,
        local_carbon_level: p.grid_carbon_level,
        ..p
    };
    assert!(t.report(attr::CURRENT_CONDITIONS, Value::Null));
    assert_eq!(
        t.events(),
        vec![ev(p.value()), ev(q.value()), ev(Value::Null)]
    );
}
