//! Commodity Metering (App 9.11) on an application endpoint, end to end.

mod support;

use support::NODE;
use support::wire::*;
use weft_message::SessionHandle;
use weft_node::app::Device;
use weft_node::app::commodity_metering::{self as cm, MeteredQuantity, attr};
use weft_node::app::energy_types::tariff_unit;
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

fn setup() -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let (_, clusters) = w
        .node
        .device(Device::new().with_commodity_metering())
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

impl T {
    fn rd(&mut self, at: u32) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, cm::ID, at).expect("readable")
    }

    fn report(&mut self, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"thing", cm::ID, at, v, now);
        self.w.pump();
        r.is_ok()
    }
}

fn q(ids: &[u32], quantity: i64) -> MeteredQuantity {
    MeteredQuantity {
        tariff_component_ids: ids.to_vec(),
        quantity,
    }
}

// The cluster's revision and attributes, all null while the meter has
// no data; the unit of the quantities; the time of the last reading.
// req: APP-9.11.1-001, APP-9.11.5.3-001
#[test]
fn readings() {
    let mut t = setup();
    assert_eq!(t.rd(CLUSTER_REVISION), Value::Unsigned(1));
    assert_eq!(t.rd(FEATURE_MAP), Value::Unsigned(0));
    let Value::Array(attrs) = t.rd(ATTRIBUTE_LIST) else {
        panic!()
    };
    for a in 0..=3u64 {
        assert!(attrs.iter().any(|e| e.value == Value::Unsigned(a)), "{a}");
        assert_eq!(t.rd(a as u32), Value::Null);
    }
    for u in [tariff_unit::KWH, tariff_unit::KVAH] {
        assert!(t.report(attr::TARIFF_UNIT, Value::Unsigned(u.into())));
        assert_eq!(t.rd(attr::TARIFF_UNIT), Value::Unsigned(u.into()));
    }
    assert!(!t.report(attr::TARIFF_UNIT, Value::Unsigned(2)));
    assert!(t.report(
        attr::METERED_QUANTITY_TIMESTAMP,
        Value::Unsigned(851_000_000)
    ));
    assert_eq!(
        t.rd(attr::METERED_QUANTITY_TIMESTAMP),
        Value::Unsigned(851_000_000)
    );
    assert!(!t.report(attr::METERED_QUANTITY_TIMESTAMP, Value::Unsigned(1 << 32)));
    for a in [attr::TARIFF_UNIT, attr::METERED_QUANTITY_TIMESTAMP] {
        assert!(t.report(a, Value::Null));
        assert_eq!(t.rd(a), Value::Null);
    }
}

// MeteredQuantity holds no more entries than MaximumMeteredQuantities,
// which is at least 1, and each entry at most 128 tariff components.
// req: APP-9.11.5.4-001
#[test]
fn quantities_within_the_maximum() {
    let mut t = setup();
    let list = |qs: &[MeteredQuantity]| MeteredQuantity::list(qs);
    // No list before the maximum is known.
    assert!(!t.report(attr::METERED_QUANTITY, list(&[q(&[1], 5)])));
    assert!(t.report(attr::METERED_QUANTITY, list(&[])));
    assert!(!t.report(attr::MAXIMUM_METERED_QUANTITIES, Value::Unsigned(0)));
    assert!(t.report(attr::MAXIMUM_METERED_QUANTITIES, Value::Unsigned(2)));
    assert_eq!(t.rd(attr::MAXIMUM_METERED_QUANTITIES), Value::Unsigned(2));
    let two = [q(&[1, 2], 123_456), q(&[3], -42)];
    assert!(t.report(attr::METERED_QUANTITY, list(&two)));
    assert_eq!(t.rd(attr::METERED_QUANTITY), list(&two));
    assert!(!t.report(
        attr::METERED_QUANTITY,
        list(&[q(&[1], 1), q(&[2], 2), q(&[3], 3)])
    ));
    // The maximum cannot drop below the entries held, nor go null.
    assert!(!t.report(attr::MAXIMUM_METERED_QUANTITIES, Value::Unsigned(1)));
    assert!(!t.report(attr::MAXIMUM_METERED_QUANTITIES, Value::Null));
    let ids: Vec<u32> = (0..128).collect();
    assert!(t.report(attr::METERED_QUANTITY, list(&[q(&ids, 1)])));
    let ids: Vec<u32> = (0..129).collect();
    assert!(!t.report(attr::METERED_QUANTITY, list(&[q(&ids, 1)])));
    // A malformed entry.
    let bad = Value::Array(vec![Element::new(
        Tag::Anonymous,
        Value::Structure(vec![Element::new(Tag::Context(1), Value::Signed(1))]),
    )]);
    assert!(!t.report(attr::METERED_QUANTITY, bad));
    // No data any more.
    assert!(t.report(attr::METERED_QUANTITY, Value::Null));
    assert!(t.report(attr::MAXIMUM_METERED_QUANTITIES, Value::Null));
    assert_eq!(t.rd(attr::METERED_QUANTITY), Value::Null);
    assert_eq!(t.rd(attr::MAXIMUM_METERED_QUANTITIES), Value::Null);
}
