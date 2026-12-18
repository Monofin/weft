//! Commodity Price (App 9.9) on an application endpoint, end to end, with
//! the energy types it shares (App 9.1).

mod support;

use support::NODE;
use support::wire::*;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::Device;
use weft_node::app::commodity_price::{
    self as cp, CommodityPrice, Config, PriceComponent, attr, cmd, detail, event,
};
use weft_node::app::energy_types::{tariff_price_type as source, tariff_unit};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;
const ACCEPTED: u32 = 0xFFF9;
const GENERATED: u32 = 0xFFF8;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn setup(config: Config) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let (_, clusters) = w
        .node
        .device(Device::new().with_commodity_price(config))
        .unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"thing", e, now).unwrap();
    T { w, a, c, n }
}

fn ids(v: Value) -> Vec<u64> {
    match v {
        Value::Array(a) => a
            .into_iter()
            .map(|e| match e.value {
                Value::Unsigned(n) => n,
                v => panic!("{v:?}"),
            })
            .collect(),
        v => panic!("{v:?}"),
    }
}

impl T {
    fn read(&mut self, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, cp::ID, at)
    }

    fn rd(&mut self, at: u32) -> Value {
        self.read(at).expect("readable")
    }

    fn report(&mut self, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"thing", cp::ID, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    fn ask(&mut self, command: u32, details: u16) -> Result<(u32, Value), StatusIB> {
        let (a, c, n) = (self.a, self.c, self.n);
        let f = Value::Structure(vec![Element::new(
            Tag::Context(0),
            Value::Unsigned(details.into()),
        )]);
        let r = self
            .w
            .invoke_at(a, c, n, cp::ID, command, f, Some(command + 1))
            .expect("response");
        support::response(&r)
    }

    /// The events of the cluster logged so far, with their priority.
    fn events(&mut self) -> Vec<(u32, Priority, Value)> {
        self.w
            .node
            .engine
            .events
            .records()
            .filter(|r| r.endpoint == self.n && r.cluster == cp::ID)
            .map(|r| (r.event, r.priority, r.data.clone()))
            .collect()
    }
}

fn component(price: i64, src: u8, desc: Option<&str>, id: Option<u32>) -> PriceComponent {
    PriceComponent {
        price,
        source: src,
        description: desc.map(String::from),
        tariff_component_id: id,
    }
}

/// A peak price of 0.3150 a kWh, a standard part and a critical peak
/// surcharge.
fn peak(start: u32, end: Option<u32>) -> CommodityPrice {
    CommodityPrice {
        period_start: start,
        period_end: end,
        price: Some(3150),
        price_level: Some(3),
        description: Some("Peak".into()),
        components: vec![
            component(2650, source::STANDARD, Some("Energy"), Some(11)),
            component(500, source::CRITICAL, None, None),
        ],
    }
}

fn level_only(start: u32, end: Option<u32>, level: i16) -> CommodityPrice {
    CommodityPrice {
        period_start: start,
        period_end: end,
        price: None,
        price_level: Some(level),
        description: Some("Off peak".into()),
        components: vec![],
    }
}

fn field(v: &Value, tag: u8) -> Option<&Value> {
    support::field(v, tag)
}

fn gbp() -> Value {
    weft_im::model::money::Currency::new(826, 4)
        .unwrap()
        .to_value()
}

// The cluster with every element: revision, Forecasting, the commands
// and the event; TariffUnit from the configuration, and Currency and
// CurrentPrice null until the supplier tells them.
// req: APP-9.9.1-001, APP-9.9.4-001, APP-9.9.6.1-001, APP-9.9.6.2-001, APP-9.9.6.2-002, APP-9.9.6.3-002, APP-9.9.6.4-002
#[test]
fn elements_and_start() {
    let mut t = setup(Config::all(tariff_unit::KWH));
    assert_eq!(t.rd(CLUSTER_REVISION), Value::Unsigned(4));
    assert_eq!(t.rd(FEATURE_MAP), Value::Unsigned(1));
    let attrs = ids(t.rd(ATTRIBUTE_LIST));
    for a in 0..=3 {
        assert!(attrs.contains(&a), "{a}");
    }
    assert_eq!(ids(t.rd(ACCEPTED)), vec![0, 2]);
    assert_eq!(ids(t.rd(GENERATED)), vec![1, 3]);
    assert_eq!(t.rd(attr::TARIFF_UNIT), Value::Unsigned(0));
    assert_eq!(t.rd(attr::CURRENCY), Value::Null);
    assert_eq!(t.rd(attr::CURRENT_PRICE), Value::Null);
    assert_eq!(t.rd(attr::PRICE_FORECAST), Value::Array(vec![]));
    // The unit and currency as the supplier tells them; a currency
    // that is no ISO 4217 code is refused.
    assert!(t.report(attr::TARIFF_UNIT, Value::Unsigned(tariff_unit::KVAH.into())));
    assert_eq!(t.rd(attr::TARIFF_UNIT), Value::Unsigned(1));
    assert!(!t.report(attr::TARIFF_UNIT, Value::Unsigned(2)));
    assert!(t.report(attr::CURRENCY, gbp()));
    assert_eq!(t.rd(attr::CURRENCY), gbp());
    let bad = weft_im::model::money::Currency {
        currency: 1,
        decimal_points: 2,
    };
    assert!(!t.report(attr::CURRENCY, bad.to_value()));
    assert!(t.report(attr::CURRENCY, Value::Null));
    assert_eq!(t.rd(attr::CURRENCY), Value::Null);

    // Only the mandatory elements.
    let mut t = setup(Config::basic(tariff_unit::KVAH));
    assert_eq!(t.rd(FEATURE_MAP), Value::Unsigned(0));
    assert_eq!(t.rd(attr::TARIFF_UNIT), Value::Unsigned(1));
    assert_eq!(
        t.read(attr::PRICE_FORECAST),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    assert_eq!(ids(t.rd(ACCEPTED)), Vec::<u64>::new());
    assert_eq!(
        t.ask(cmd::GET_DETAILED_PRICE_REQUEST, 0)
            .unwrap_err()
            .status,
        Status::UNSUPPORTED_COMMAND
    );
    assert!(!t.report(attr::PRICE_FORECAST, Value::Array(vec![])));
}

// CurrentPrice holds the price without its description and components;
// the price, the level or both; components summing to the price, with
// their sources; a malformed price is refused.
// req: APP-9.9.6.3-001, APP-9.9.6.3-003, APP-9.9.5.2.1-001, APP-9.9.5.2.3-001, APP-9.9.5.2.4-001, APP-9.9.5.2.5-001, APP-9.9.5.2.5-002, APP-9.9.5.2.5-003, APP-9.9.5.2.5-004, APP-9.9.5.2.5-005, APP-9.9.5.2.5-006, APP-9.9.5.2.5-007, APP-9.9.5.2.5-008, APP-9.9.5.2.5-009, APP-9.1.5.1-001, APP-9.1.5.2-001, APP-9.1.5.3-001, APP-9.1.5.4-001, APP-9.1.5.5-001
#[test]
fn current_price() {
    let mut t = setup(Config::all(tariff_unit::KWH));
    let p = peak(1000, Some(2000));
    assert!(t.report(
        attr::CURRENT_PRICE,
        p.value(detail::DESCRIPTION | detail::COMPONENTS)
    ));
    let v = t.rd(attr::CURRENT_PRICE);
    assert_eq!(v, p.value(0));
    assert_eq!(field(&v, 0), Some(&Value::Unsigned(1000)));
    assert_eq!(field(&v, 1), Some(&Value::Unsigned(2000)));
    assert_eq!(field(&v, 2), Some(&Value::Signed(3150)));
    assert_eq!(field(&v, 3), Some(&Value::Signed(3)));
    assert_eq!(field(&v, 4), None);
    assert_eq!(field(&v, 5), None);
    // A level alone, with no end.
    let l = level_only(2000, None, -1);
    assert!(t.report(attr::CURRENT_PRICE, l.value(detail::DESCRIPTION)));
    let v = t.rd(attr::CURRENT_PRICE);
    assert_eq!(field(&v, 1), Some(&Value::Null));
    assert_eq!(field(&v, 2), None);
    assert_eq!(field(&v, 3), Some(&Value::Signed(-1)));
    // Every source of a component.
    for s in 0..=4u8 {
        let mut p = peak(1000, Some(2000));
        p.components[1].source = s;
        assert!(
            t.report(attr::CURRENT_PRICE, p.value(detail::COMPONENTS)),
            "{s}"
        );
    }
    let broken = [
        // Components that do not sum to the price.
        {
            let mut p = peak(1000, Some(2000));
            p.components[0].price += 1;
            p
        },
        // An unknown source.
        {
            let mut p = peak(1000, Some(2000));
            p.components[1].source = 5;
            p
        },
        // Neither price nor level.
        CommodityPrice {
            period_start: 1,
            period_end: None,
            ..Default::default()
        },
        // An end not after the start.
        peak(1000, Some(1000)),
        // A description too long.
        {
            let mut p = peak(1000, Some(2000));
            p.description = Some("x".repeat(33));
            p
        },
        // Too many components.
        {
            let mut p = peak(1000, Some(2000));
            p.price = Some(11);
            p.components = (0..11).map(|_| component(1, 0, None, None)).collect();
            p
        },
    ];
    for b in broken {
        assert!(!t.report(attr::CURRENT_PRICE, b.value(3)), "{b:?}");
    }
    // Components without a price.
    let Value::Structure(mut m) = peak(1000, Some(2000)).value(3) else {
        panic!()
    };
    m.retain(|e| e.tag != Tag::Context(2));
    assert!(!t.report(attr::CURRENT_PRICE, Value::Structure(m)));
    assert!(t.report(attr::CURRENT_PRICE, Value::Null));
    assert_eq!(t.rd(attr::CURRENT_PRICE), Value::Null);
}

// GetDetailedPriceRequest: the current price with the description and
// components the Details field asks for, or null when unknown.
// req: APP-9.9.7.1-001, APP-9.9.7.1.1-001, APP-9.9.7.1.1-002, APP-9.9.7.1.1-003, APP-9.9.7.1.1-004, APP-9.9.7.1.1-005
#[test]
fn detailed_price() {
    let mut t = setup(Config::all(tariff_unit::KWH));
    let (id, v) = t.ask(cmd::GET_DETAILED_PRICE_REQUEST, 3).unwrap();
    assert_eq!(id, cmd::GET_DETAILED_PRICE_RESPONSE);
    assert_eq!(field(&v, 0), Some(&Value::Null));
    let p = peak(1000, Some(2000));
    assert!(t.report(attr::CURRENT_PRICE, p.value(3)));
    for d in 0..4u16 {
        let (_, v) = t.ask(cmd::GET_DETAILED_PRICE_REQUEST, d).unwrap();
        let got = field(&v, 0).unwrap();
        assert_eq!(got, &p.value(d), "{d}");
        assert_eq!(field(got, 4).is_some(), d & detail::DESCRIPTION != 0);
        assert_eq!(field(got, 5).is_some(), d & detail::COMPONENTS != 0);
    }
    let (_, v) = t.ask(cmd::GET_DETAILED_PRICE_REQUEST, 3).unwrap();
    assert_eq!(CommodityPrice::parse(field(&v, 0).unwrap()), Some(p));
}

// PriceForecast: in time order, every entry but the last ending, each
// starting after the one before ends; without descriptions and
// components; at most 56; empty while the current price has no end.
// req: APP-9.9.6.4-001, APP-9.9.6.4-003, APP-9.9.6.4-004, APP-9.9.6.4-005, APP-9.9.6.4-006, APP-9.9.6.4-007
#[test]
fn price_forecast() {
    let mut t = setup(Config::all(tariff_unit::KWH));
    assert!(t.report(attr::CURRENT_PRICE, peak(1000, Some(2000)).value(3)));
    let f = vec![
        level_only(2000, Some(3000), 1),
        peak(3001, Some(4000)),
        level_only(4001, None, 2),
    ];
    assert!(t.report(attr::PRICE_FORECAST, CommodityPrice::list(&f, 3)));
    assert_eq!(t.rd(attr::PRICE_FORECAST), CommodityPrice::list(&f, 0));
    // Out of order, overlapping, an open entry before the last.
    for bad in [
        vec![peak(3001, Some(4000)), level_only(2000, Some(3000), 1)],
        vec![level_only(2000, Some(3001), 1), peak(3001, Some(4000))],
        vec![level_only(2000, None, 1), peak(3001, Some(4000))],
    ] {
        assert!(!t.report(attr::PRICE_FORECAST, CommodityPrice::list(&bad, 0)));
    }
    let too_many: Vec<_> = (0..57)
        .map(|i| level_only(10 * i + 1, Some(10 * i + 5), 0))
        .collect();
    assert!(!t.report(attr::PRICE_FORECAST, CommodityPrice::list(&too_many, 0)));
    assert!(t.report(
        attr::PRICE_FORECAST,
        CommodityPrice::list(&too_many[..56], 0)
    ));
    // A current price without an end leaves no forecast, and none is
    // taken.
    assert!(t.report(attr::CURRENT_PRICE, peak(1000, None).value(0)));
    assert_eq!(t.rd(attr::PRICE_FORECAST), Value::Array(vec![]));
    assert!(!t.report(attr::PRICE_FORECAST, CommodityPrice::list(&f, 0)));
    assert!(t.report(attr::PRICE_FORECAST, Value::Array(vec![])));
}

// GetDetailedForecastRequest has the Large Message quality: over the
// node's UDP transport it is refused.
// req: CORE-8.8.2.3-017
#[test]
fn detailed_forecast_needs_a_large_transport() {
    let mut t = setup(Config::all(tariff_unit::KWH));
    assert_eq!(
        t.ask(cmd::GET_DETAILED_FORECAST_REQUEST, 3)
            .unwrap_err()
            .status,
        Status::INVALID_TRANSPORT_TYPE
    );
}

// PriceChange each time CurrentPrice changes, with its new value; none
// when only the details change, and none without the event.
// req: APP-9.9.8.1-001, APP-9.9.8.1.1-001
#[test]
fn price_change() {
    let mut t = setup(Config::all(tariff_unit::KWH));
    let p = peak(1000, Some(2000));
    assert!(t.report(attr::CURRENT_PRICE, p.value(3)));
    let first = (
        event::PRICE_CHANGE,
        Priority::Info,
        Value::Structure(vec![Element::new(Tag::Context(0), p.value(0))]),
    );
    assert_eq!(t.events(), vec![first.clone()]);
    // The same price, another description: the attribute is unchanged.
    let mut q = p.clone();
    q.description = Some("Evening".into());
    assert!(t.report(attr::CURRENT_PRICE, q.value(3)));
    assert_eq!(t.events().len(), 1);
    assert!(t.report(attr::CURRENT_PRICE, Value::Null));
    assert_eq!(
        t.events(),
        vec![
            first,
            (
                event::PRICE_CHANGE,
                Priority::Info,
                Value::Structure(vec![Element::new(Tag::Context(0), Value::Null)])
            )
        ]
    );

    let mut config = Config::all(tariff_unit::KWH);
    config.price_change = false;
    let mut t = setup(config);
    assert!(t.report(attr::CURRENT_PRICE, p.value(3)));
    assert_eq!(t.events(), vec![]);
}
