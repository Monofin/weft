//! Air quality on application endpoints: Air Quality (App 2.9) and the
//! Concentration Measurement clusters (2.10), end to end.

mod support;

use std::time::Duration;

use support::wire::*;
use support::*;
use weft_im::engine::model::Endpoint;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::Device;
use weft_node::app::air_quality::{self as aq, feature as af, quality};
use weft_node::app::concentration::{
    self as conc, Levels, Numeric, Window, attr, feature as cf, level, medium, substance, unit,
};
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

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
    setup_as(d, (0xFFF1_0001, 1))
}

fn setup_as(d: Device, device_type: (u32, u16)) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![device_type],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"thing", e, now).unwrap();
    T { w, a, c, n }
}

impl T {
    fn read(&mut self, cl: u32, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, cl, at)
    }

    fn rd(&mut self, cl: u32, at: u32) -> Value {
        self.read(cl, at).expect("readable")
    }

    fn report(&mut self, cl: u32, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"thing", cl, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    fn attributes(&mut self, cl: u32) -> Vec<u64> {
        match self.rd(cl, ATTRIBUTE_LIST) {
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

    fn idle(&mut self, ms: u64) {
        self.w.advance(Duration::from_millis(ms));
    }
}

fn f(v: f32) -> Value {
    Value::F32(v)
}

// The air quality level as the thing classifies it, limited to the
// levels its features support.
// req: APP-2.9.1-001, APP-2.9.4-001, APP-2.9.6.1-001, CORE-9.12.4.2-001
#[test]
fn air_quality_levels() {
    let mut t = setup(Device::new().with_air_quality(aq::Config {
        features: af::FAIR | af::MOD,
    }));
    assert_eq!(t.rd(aq::ID, CLUSTER_REVISION), Value::Unsigned(1));
    assert_eq!(t.rd(aq::ID, FEATURE_MAP), Value::Unsigned(0b11));
    assert_eq!(
        t.rd(aq::ID, aq::attr::AIR_QUALITY),
        Value::Unsigned(quality::UNKNOWN.into())
    );
    for q in [
        quality::GOOD,
        quality::FAIR,
        quality::MODERATE,
        quality::POOR,
    ] {
        assert!(t.report(aq::ID, aq::attr::AIR_QUALITY, Value::Unsigned(q.into())));
        assert_eq!(
            t.rd(aq::ID, aq::attr::AIR_QUALITY),
            Value::Unsigned(q.into())
        );
    }
    for q in [quality::VERY_POOR, quality::EXTREMELY_POOR, 7] {
        assert!(!t.report(aq::ID, aq::attr::AIR_QUALITY, Value::Unsigned(q.into())));
    }
    assert_eq!(
        t.rd(aq::ID, aq::attr::AIR_QUALITY),
        Value::Unsigned(quality::POOR.into())
    );
    let mut t = setup(Device::new().with_air_quality(aq::Config::all()));
    assert!(t.report(
        aq::ID,
        aq::attr::AIR_QUALITY,
        Value::Unsigned(quality::EXTREMELY_POOR.into())
    ));
}

// A numeric measurement: the unit, medium, range and uncertainty, and
// readings null or within the range.
// req: APP-2.10-001, APP-2.10.1-001, APP-2.10.4-001, APP-2.10.6.1-001, APP-2.10.6.2-001, APP-2.10.6.3-001, APP-2.10.6.8-001, APP-2.10.6.8-002, APP-2.10.6.9-001, APP-2.10.6.10-001
#[test]
fn numeric_concentration() {
    let mut n = Numeric::new(unit::PPM, 0.0, 5000.0);
    n.uncertainty = Some(50.0);
    let mut t = setup(
        Device::new()
            .with_air_quality(aq::Config::default())
            .with_concentration(conc::Config::numeric(substance::CARBON_DIOXIDE, n)),
    );
    let cl = substance::CARBON_DIOXIDE;
    assert_eq!(t.rd(cl, CLUSTER_REVISION), Value::Unsigned(5));
    assert_eq!(t.rd(cl, FEATURE_MAP), Value::Unsigned(cf::MEA.into()));
    let attrs = t.attributes(cl);
    for a in [0, 1, 2, 7, 8, 9] {
        assert!(attrs.contains(&a), "{a}");
    }
    for a in [3, 4, 5, 6, 10] {
        assert!(!attrs.contains(&a), "{a}");
    }
    assert_eq!(t.rd(cl, attr::MEASURED_VALUE), Value::Null);
    assert_eq!(t.rd(cl, attr::MIN_MEASURED_VALUE), f(0.0));
    assert_eq!(t.rd(cl, attr::MAX_MEASURED_VALUE), f(5000.0));
    assert_eq!(t.rd(cl, attr::UNCERTAINTY), f(50.0));
    assert_eq!(
        t.rd(cl, attr::MEASUREMENT_UNIT),
        Value::Unsigned(unit::PPM.into())
    );
    assert_eq!(
        t.rd(cl, attr::MEASUREMENT_MEDIUM),
        Value::Unsigned(medium::AIR.into())
    );
    assert!(t.report(cl, attr::MEASURED_VALUE, f(612.5)));
    assert_eq!(t.rd(cl, attr::MEASURED_VALUE), f(612.5));
    assert!(t.report(cl, attr::MEASURED_VALUE, Value::Unsigned(700)));
    assert_eq!(t.rd(cl, attr::MEASURED_VALUE), f(700.0));
    assert!(!t.report(cl, attr::MEASURED_VALUE, f(5000.5)));
    assert!(!t.report(cl, attr::MEASURED_VALUE, f(-1.0)));
    assert!(!t.report(cl, attr::LEVEL_VALUE, Value::Unsigned(1)));
    assert!(t.report(cl, attr::MEASURED_VALUE, Value::Null));
    assert_eq!(t.rd(cl, attr::MEASURED_VALUE), Value::Null);
    // Without a defined range, any reading.
    let mut n = Numeric::new(unit::BQM3, 0.0, 0.0);
    (n.min, n.max) = (None, None);
    let mut c = conc::Config::numeric(substance::RADON, n);
    c.medium = medium::WATER;
    let mut t = setup(Device::new().with_concentration(c));
    assert_eq!(
        t.rd(substance::RADON, attr::MIN_MEASURED_VALUE),
        Value::Null
    );
    assert!(t.report(substance::RADON, attr::MEASURED_VALUE, f(1e6)));
    assert_eq!(
        t.rd(substance::RADON, attr::MEASUREMENT_MEDIUM),
        Value::Unsigned(medium::WATER.into())
    );
}

// Level indication: Low and High always, Medium and Critical with their
// features.
// req: APP-2.10.4-001, APP-2.10.6.11-001, APP-2.10.6.10-001
#[test]
fn concentration_levels() {
    let cl = substance::TVOC;
    let mut t = setup(Device::new().with_concentration(conc::Config::levels(
        cl,
        Levels {
            medium: true,
            critical: false,
        },
    )));
    assert_eq!(
        t.rd(cl, FEATURE_MAP),
        Value::Unsigned((cf::LEV | cf::MED).into())
    );
    assert_eq!(t.attributes(cl).iter().filter(|a| **a < 0xF000).count(), 2);
    assert_eq!(
        t.read(cl, attr::MEASURED_VALUE),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    assert_eq!(
        t.rd(cl, attr::LEVEL_VALUE),
        Value::Unsigned(level::UNKNOWN.into())
    );
    for l in [level::LOW, level::MEDIUM, level::HIGH, level::UNKNOWN] {
        assert!(t.report(cl, attr::LEVEL_VALUE, Value::Unsigned(l.into())));
        assert_eq!(t.rd(cl, attr::LEVEL_VALUE), Value::Unsigned(l.into()));
    }
    assert!(!t.report(
        cl,
        attr::LEVEL_VALUE,
        Value::Unsigned(level::CRITICAL.into())
    ));
    assert!(!t.report(cl, attr::MEASURED_VALUE, f(1.0)));
}

// Peak and average over their windows, worked out by the node from the
// readings (time-weighted) or reported by the thing.
// req: APP-2.10.6.4-001, APP-2.10.6.4-002, APP-2.10.6.5-001, APP-2.10.6.6-001, APP-2.10.6.6-002, APP-2.10.6.7-001
#[test]
fn peak_and_average() {
    let cl = substance::PM2_5;
    let mut n = Numeric::new(unit::UGM3, 0.0, 1000.0);
    n.peak = Some(Window {
        seconds: 60,
        by_node: true,
    });
    n.average = Some(Window {
        seconds: 100,
        by_node: true,
    });
    let mut t = setup(Device::new().with_concentration(conc::Config::numeric(cl, n)));
    assert_eq!(
        t.rd(cl, FEATURE_MAP),
        Value::Unsigned((cf::MEA | cf::PEA | cf::AVG).into())
    );
    assert_eq!(
        t.rd(cl, attr::PEAK_MEASURED_VALUE_WINDOW),
        Value::Unsigned(60)
    );
    assert_eq!(
        t.rd(cl, attr::AVERAGE_MEASURED_VALUE_WINDOW),
        Value::Unsigned(100)
    );
    assert_eq!(t.rd(cl, attr::PEAK_MEASURED_VALUE), Value::Null);
    assert!(t.report(cl, attr::MEASURED_VALUE, f(10.0)));
    assert_eq!(t.rd(cl, attr::PEAK_MEASURED_VALUE), f(10.0));
    assert_eq!(t.rd(cl, attr::AVERAGE_MEASURED_VALUE), f(10.0));
    t.idle(20_000);
    assert!(t.report(cl, attr::MEASURED_VALUE, f(40.0)));
    t.idle(20_000);
    assert!(t.report(cl, attr::MEASURED_VALUE, f(20.0)));
    assert_eq!(t.rd(cl, attr::PEAK_MEASURED_VALUE), f(40.0));
    // 10 for 20 s, 40 for 20 s: 25.
    assert_eq!(t.rd(cl, attr::AVERAGE_MEASURED_VALUE), f(25.0));
    // The 40 ended at 40 s, so it leaves the 60 s peak window at 100 s,
    // which the node notices on its own.
    t.idle(59_000);
    assert_eq!(t.rd(cl, attr::PEAK_MEASURED_VALUE), f(40.0));
    t.idle(1_000);
    assert_eq!(t.rd(cl, attr::PEAK_MEASURED_VALUE), f(20.0));
    // The average over 0 to 100 s, worked out at that moment:
    // (10×20 + 40×20 + 20×60) / 100.
    assert_eq!(t.rd(cl, attr::AVERAGE_MEASURED_VALUE), f(22.0));
    // The thing's own figures.
    n.peak = Some(Window {
        seconds: 3600,
        by_node: false,
    });
    n.average = Some(Window {
        seconds: conc::MAX_WINDOW,
        by_node: false,
    });
    let mut t = setup(Device::new().with_concentration(conc::Config::numeric(cl, n)));
    assert!(t.report(cl, attr::PEAK_MEASURED_VALUE, f(80.0)));
    assert!(t.report(cl, attr::AVERAGE_MEASURED_VALUE, f(12.0)));
    assert!(!t.report(cl, attr::PEAK_MEASURED_VALUE, f(1001.0)));
    assert_eq!(t.rd(cl, attr::PEAK_MEASURED_VALUE), f(80.0));
    assert_eq!(t.rd(cl, attr::AVERAGE_MEASURED_VALUE), f(12.0));
    assert!(t.report(cl, attr::MEASURED_VALUE, f(5.0)));
    assert_eq!(t.rd(cl, attr::PEAK_MEASURED_VALUE), f(80.0));
}

// Configurations the cluster cannot have are refused: neither feature,
// an inverted range, a window over a week, an unknown alias.
// req: APP-2.10.4-001, APP-2.10.6.3-001, APP-2.10.6.5-001
#[test]
fn bad_concentration_configs() {
    let w = World::new(CommissioningFlow::Standard);
    let bad = |c: conc::Config| w.node.device(Device::new().with_concentration(c)).is_err();
    let ok = conc::Config::numeric(substance::OZONE, Numeric::new(unit::PPB, 0.0, 500.0));
    assert!(!bad(ok));
    assert!(bad(conc::Config {
        numeric: None,
        ..ok
    }));
    assert!(bad(conc::Config::numeric(
        substance::OZONE,
        Numeric::new(unit::PPB, 10.0, 5.0)
    )));
    let mut n = Numeric::new(unit::PPB, 0.0, 500.0);
    n.average = Some(Window {
        seconds: conc::MAX_WINDOW + 1,
        by_node: true,
    });
    assert!(bad(conc::Config::numeric(substance::OZONE, n)));
    assert!(bad(conc::Config {
        substance: 0x0402,
        ..ok
    }));
    assert!(bad(conc::Config { medium: 3, ..ok }));
}

// An Air Quality Sensor: Identify and Air Quality, with any of the
// measurement clusters.
// req: DEV-7.10.4-001, DEV-7.10.4-T001, DEV-7.10.4-T002, DEV-7.10.4-T003, DEV-7.10.4-T004, DEV-7.10.4-T005, DEV-7.10.4-T006, DEV-7.10.4-T007, DEV-7.10.4-T008, DEV-7.10.4-T009, DEV-7.10.4-T010, DEV-7.10.4-T011, DEV-7.10.4-T012, DEV-7.10.4-T013, DEV-7.10.4-T014
#[test]
fn an_air_quality_sensor() {
    let identify = || weft_node::app::identify::Config {
        identify_type: weft_node::app::identify::IdentifyType::None,
        trigger_effect: false,
    };
    let mut d = Device::new()
        .with_identify(identify())
        .with_air_quality(aq::Config::all());
    for s in conc::DEFS.iter().map(|d| d.id) {
        d = d.with_concentration(conc::Config::numeric(
            s,
            Numeric::new(unit::PPM, 0.0, 1000.0),
        ));
    }
    let mut t = setup_as(d, (0x002C, 1));
    for s in conc::DEFS.iter().map(|d| d.id) {
        assert!(t.report(s, attr::MEASURED_VALUE, f(1.0)), "{s:#x}");
    }
    // Without Air Quality the endpoint is refused.
    let mut w = World::new(CommissioningFlow::Standard);
    let (_, clusters) = w
        .node
        .device(Device::new().with_identify(identify()))
        .unwrap();
    let mut e = Endpoint {
        device_types: vec![(0x002C, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    assert!(w.node.expose(b"thing", e, now).is_err());
}
