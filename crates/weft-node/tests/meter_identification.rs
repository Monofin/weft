//! Meter Identification (App 9.10) on an application endpoint, end to
//! end, with the power threshold type it shares (App 9.1.6).

mod support;

use support::NODE;
use support::wire::*;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::Device;
use weft_node::app::energy_types::{PowerThreshold, Threshold, power_threshold_source as src};
use weft_node::app::meter_identification::{self as mi, Config, attr, meter_type};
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

fn setup(config: Config) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let (_, clusters) = w
        .node
        .device(Device::new().with_meter_identification(config))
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
    fn read(&mut self, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, mi::ID, at)
    }

    fn rd(&mut self, at: u32) -> Value {
        self.read(at).expect("readable")
    }

    fn report(&mut self, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"thing", mi::ID, at, v, now);
        self.w.pump();
        r.is_ok()
    }
}

fn attributes(v: Value) -> Vec<u64> {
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

fn text(s: &str) -> Value {
    Value::Utf8(s.into())
}

// The cluster as configured; every attribute null until the meter
// tells it, and null again when the meter cannot.
// req: APP-9.10.1-001, APP-9.10.4-001, APP-9.10.6.1-001, APP-9.10.6.1-002, APP-9.10.6.2-001, APP-9.10.6.2-002, APP-9.10.6.3-001, APP-9.10.6.3-002, APP-9.10.6.4-001, APP-9.10.6.4-002
#[test]
fn identification() {
    let mut t = setup(Config::all());
    assert_eq!(t.rd(CLUSTER_REVISION), Value::Unsigned(1));
    assert_eq!(t.rd(FEATURE_MAP), Value::Unsigned(1));
    let attrs = attributes(t.rd(ATTRIBUTE_LIST));
    for a in 0..=4 {
        assert!(attrs.contains(&a), "{a}");
        assert_eq!(t.rd(a as u32), Value::Null);
    }
    for m in [
        meter_type::UTILITY,
        meter_type::PRIVATE,
        meter_type::GENERIC,
    ] {
        assert!(t.report(attr::METER_TYPE, Value::Unsigned(m.into())));
        assert_eq!(t.rd(attr::METER_TYPE), Value::Unsigned(m.into()));
    }
    assert!(!t.report(attr::METER_TYPE, Value::Unsigned(3)));
    for a in [
        attr::POINT_OF_DELIVERY,
        attr::METER_SERIAL_NUMBER,
        attr::PROTOCOL_VERSION,
    ] {
        assert!(t.report(a, text("FR 12345 678901")));
        assert_eq!(t.rd(a), text("FR 12345 678901"));
        assert!(t.report(a, text(&"9".repeat(64))));
        assert!(!t.report(a, text(&"9".repeat(65))));
        assert!(!t.report(a, Value::Unsigned(1)));
        assert!(t.report(a, Value::Null));
        assert_eq!(t.rd(a), Value::Null);
    }
    assert!(t.report(attr::METER_TYPE, Value::Null));
    assert_eq!(t.rd(attr::METER_TYPE), Value::Null);

    // Without the options.
    let mut t = setup(Config::default());
    assert_eq!(t.rd(FEATURE_MAP), Value::Unsigned(0));
    let attrs = attributes(t.rd(ATTRIBUTE_LIST));
    for a in [3, 4] {
        assert!(!attrs.contains(&a), "{a}");
        assert_eq!(t.read(a as u32), Err(Status::UNSUPPORTED_ATTRIBUTE));
        assert!(!t.report(a as u32, Value::Null));
    }
}

// PowerThreshold: one threshold, real or apparent power, and its source
// or null; null when the meter cannot tell.
// req: APP-9.10.6.4.1-001, APP-9.10.6.4.1-002, APP-9.1.6.1-001, APP-9.1.6.2-001, APP-9.1.6.3-001, APP-9.1.6.3-002
#[test]
fn power_threshold() {
    let mut t = setup(Config::all());
    let thresholds = [
        PowerThreshold {
            threshold: Threshold::Power(9_000_000),
            source: Some(src::CONTRACT),
        },
        PowerThreshold {
            threshold: Threshold::Apparent(12_000_000),
            source: Some(src::REGULATOR),
        },
        PowerThreshold {
            threshold: Threshold::Power(6_000_000),
            source: Some(src::EQUIPMENT),
        },
        PowerThreshold {
            threshold: Threshold::Apparent(3_000_000),
            source: None,
        },
    ];
    for p in thresholds {
        assert!(t.report(attr::POWER_THRESHOLD, p.value()));
        let v = t.rd(attr::POWER_THRESHOLD);
        assert_eq!(v, p.value());
        assert_eq!(PowerThreshold::parse(&v), Some(p));
    }
    let v = t.rd(attr::POWER_THRESHOLD);
    assert_eq!(support::field(&v, 2), Some(&Value::Null));
    let s = |f: &[(u8, Value)]| {
        Value::Structure(
            f.iter()
                .map(|(t, v)| Element::new(Tag::Context(*t), v.clone()))
                .collect(),
        )
    };
    for bad in [
        // Both thresholds, or neither.
        s(&[
            (0, Value::Signed(1)),
            (1, Value::Signed(1)),
            (2, Value::Null),
        ]),
        s(&[(2, Value::Null)]),
        // No source field.
        s(&[(0, Value::Signed(1))]),
        // A source outside the enum.
        s(&[(0, Value::Signed(1)), (2, Value::Unsigned(3))]),
    ] {
        assert!(!t.report(attr::POWER_THRESHOLD, bad));
    }
    assert!(t.report(attr::POWER_THRESHOLD, Value::Null));
    assert_eq!(t.rd(attr::POWER_THRESHOLD), Value::Null);
}
