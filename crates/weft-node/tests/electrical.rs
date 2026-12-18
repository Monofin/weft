//! Electrical Power Measurement (App 2.13) and Electrical Energy
//! Measurement (App 2.12) on an application endpoint, end to end, with the
//! measurement accuracy types they share.

mod support;

use std::time::Duration;

use support::NODE;
use support::wire::*;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::Device;
use weft_node::app::accuracy::{Accuracy, AccuracyRange, measurement_type as mt};
use weft_node::app::electrical_energy::{self as eem, Energy};
use weft_node::app::electrical_power::{self as epm, power_mode};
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
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"thing", e, now).unwrap();
    T { w, a, c, n }
}

fn refused(d: Device) -> bool {
    World::new(CommissioningFlow::Standard)
        .node
        .device(d)
        .is_err()
}

fn s(fields: &[(u8, Value)]) -> Value {
    Value::Structure(
        fields
            .iter()
            .map(|(t, v)| Element::new(Tag::Context(*t), v.clone()))
            .collect(),
    )
}

fn list(items: Vec<Value>) -> Value {
    Value::Array(items.into_iter().map(Element::anonymous).collect())
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

fn i(n: i64) -> Value {
    Value::Signed(n)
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

    fn subscribe(&mut self, cl: u32, attrs: &[u32]) {
        let paths = attrs
            .iter()
            .map(|at| AttributePath::new(self.n, cl, *at))
            .collect();
        let (a, c) = (self.a, self.c);
        self.w
            .subscribe_attributes(a, c, paths, 3600)
            .expect("subscribed");
        self.w.take_attribute_reports(a);
    }

    fn reported(&mut self, cl: u32) -> Vec<(u32, Value)> {
        self.w.advance(Duration::ZERO);
        let a = self.a;
        self.w
            .take_attribute_reports(a)
            .into_iter()
            .flatten()
            .filter(|(p, _)| p.cluster == Some(cl))
            .map(|(p, v)| (p.attribute.unwrap(), v))
            .collect()
    }

    fn events(&self, cl: u32) -> Vec<(u32, Value)> {
        self.w
            .node
            .engine
            .events
            .records()
            .filter(|r| r.endpoint == self.n && r.cluster == cl)
            .map(|r| (r.event, r.data.clone()))
            .collect()
    }
}

fn energy_config() -> eem::Config {
    eem::Config {
        imported: true,
        exported: true,
        cumulative: true,
        periodic: true,
        reset: true,
        ..eem::Config::imported(1 << 40, 100)
    }
}

// The cluster as configured: its revision, features, accuracy, the
// readings for each direction and kind, null until the thing reports.
// req: APP-2.12.1-001, APP-2.12.4-001, APP-2.12.5.1.1-001, APP-2.12.5.1.1.3-001, APP-2.12.5.1.1.8-002, APP-2.12.5.1.1.8-003, APP-2.12.5.1.1.8-004, APP-2.12.5.1.1.8-005, APP-2.12.5.1.1.8-006, APP-2.12.6.1-001, APP-2.12.6.1-002, APP-2.12.6.2-001, APP-2.12.6.2-005, APP-2.12.6.3-001, APP-2.12.6.3-005, APP-2.12.6.4-001, APP-2.12.6.4-005, APP-2.12.6.5-001, APP-2.12.6.5-005, APP-2.12.6.6-001, APP-2.12.7-001
#[test]
fn energy_attributes() {
    let mut t = setup(Device::new().with_electrical_energy(energy_config()));
    assert_eq!(t.rd(eem::ID, CLUSTER_REVISION), u(2));
    assert_eq!(t.rd(eem::ID, FEATURE_MAP), u(0b1111));
    assert_eq!(
        t.rd(eem::ID, eem::attr::ACCURACY),
        s(&[
            (0, u(mt::ELECTRICAL_ENERGY.into())),
            (1, Value::Bool(true)),
            (2, i(0)),
            (3, i(1 << 40)),
            (4, list(vec![s(&[(0, i(0)), (1, i(1 << 40)), (2, u(100))])])),
        ])
    );
    let mut attrs = ids(&t.rd(eem::ID, ATTRIBUTE_LIST));
    attrs.retain(|a| *a < 0xF000);
    assert_eq!(attrs, vec![0, 1, 2, 3, 4, 5]);
    for a in 1..=5 {
        assert_eq!(t.rd(eem::ID, a), Value::Null);
    }
    // Imported and cumulative only: the rest are not there.
    let mut t = setup(Device::new().with_electrical_energy(eem::Config::imported(1000, 50)));
    assert_eq!(t.rd(eem::ID, FEATURE_MAP), u(0b0101));
    let mut attrs = ids(&t.rd(eem::ID, ATTRIBUTE_LIST));
    attrs.retain(|a| *a < 0xF000);
    assert_eq!(attrs, vec![0, 1]);
    assert!(
        !t.report(
            eem::ID,
            eem::attr::CUMULATIVE_ENERGY_EXPORTED,
            Energy {
                energy: 1,
                end_systime: Some(1),
                ..Default::default()
            }
            .value()
        )
    );
}

// A configuration the cluster does not allow is refused: no direction, no
// kind, a reset without cumulative energy, an accuracy of another type
// or with gaps.
// req: APP-2.12.4-001, APP-2.12.6.1-002, APP-2.12.5.1.1.1-002, APP-2.12.5.1.1.1-003, APP-2.12.5.1.1.2-002, APP-2.12.5.1.1.2-003, APP-2.12.5.1.1.2-004, APP-2.12.5.1.1.8-007, APP-2.12.5.1.1.8-008, APP-2.12.5.1.1.8-009
#[test]
fn energy_configuration() {
    let c = energy_config();
    let gap = Accuracy {
        ranges: vec![
            AccuracyRange::percent(0, 10, 100),
            AccuracyRange::percent(12, 1 << 40, 100),
        ],
        ..c.accuracy.clone()
    };
    for bad in [
        eem::Config {
            imported: false,
            exported: false,
            ..c.clone()
        },
        eem::Config {
            cumulative: false,
            periodic: false,
            ..c.clone()
        },
        eem::Config {
            cumulative: false,
            reset: true,
            ..c.clone()
        },
        eem::Config {
            accuracy: Accuracy {
                measurement_type: mt::ACTIVE_POWER,
                ..c.accuracy.clone()
            },
            ..c.clone()
        },
        eem::Config {
            accuracy: gap,
            ..c.clone()
        },
    ] {
        assert!(
            refused(Device::new().with_electrical_energy(bad.clone())),
            "{bad:?}"
        );
    }
}

// Readings keep to EnergyMeasurementStruct: cumulative energy has no
// start; an end in UTC or since boot; a periodic start likewise, and the
// end after it; energy from 0 to 2^62; no apparent or reactive energy (a
// provisional feature). CumulativeEnergyReset has its directions' fields.
// req: APP-2.12.4.4-001, APP-2.12.5.1.1.8-010, APP-2.12.5.1.1.8-011, APP-2.12.5.1.1.8-012, APP-2.12.5.1.1.8-013, APP-2.12.5.1.1.8-014, APP-2.12.5.1.1.8-015, APP-2.12.5.1.1.8-016, APP-2.12.5.1.1.8-017, APP-2.12.5.1.1.8-018, APP-2.12.5.1.1.8-019, APP-2.12.5.1.1.8-020, APP-2.12.5.1.1.8-021, APP-2.12.5.1.1.8-022, APP-2.12.5.1.1.8-023, APP-2.12.5.1.1.8-024, APP-2.12.5.1.1.8-025, APP-2.12.5.1.1.8-026, APP-2.12.5.1.1.8-027, APP-2.12.5.1.1.8-028, APP-2.12.5.1.1.8-029, APP-2.12.5.1.1.8-030, APP-2.12.5.1.1.8-037, APP-2.12.5.1.1.8-038, APP-2.12.5.1.1.8-039, APP-2.12.5.1.1.8-040, APP-2.12.5.1.1.8-041, APP-2.12.5.1.1.8-042, APP-2.12.5.1.1.8-043, APP-2.12.5.1.1.8-044, APP-2.12.5.1.1.8-045, APP-2.12.5.1.1.8-046, APP-2.12.5.1.1.8-047, APP-2.12.5.1.1.8-048, APP-2.12.5.1.1.8-049, APP-2.12.5.1.1.8-050, APP-2.12.5.1.1.8-051, APP-2.12.6.6-001
#[test]
fn energy_readings() {
    let mut t = setup(Device::new().with_electrical_energy(energy_config()));
    let cum = eem::attr::CUMULATIVE_ENERGY_IMPORTED;
    let per = eem::attr::PERIODIC_ENERGY_EXPORTED;
    let lifetime = Energy {
        energy: 12_345,
        end_timestamp: Some(800_000_000),
        end_systime: Some(90_000),
        ..Default::default()
    };
    assert!(t.report(eem::ID, cum, lifetime.value()));
    assert_eq!(
        t.rd(eem::ID, cum),
        s(&[(0, i(12_345)), (2, u(800_000_000)), (4, u(90_000))])
    );
    let period = Energy {
        energy: 20,
        start_systime: Some(1000),
        end_systime: Some(61_000),
        ..Default::default()
    };
    assert!(t.report(eem::ID, per, period.value()));
    assert_eq!(t.rd(eem::ID, per), period.value());
    // UTC learnt during the period: the start since boot, the end in UTC.
    let learnt = Energy {
        start_systime: Some(61_000),
        end_timestamp: Some(800_000_100),
        end_systime: None,
        ..period
    };
    assert!(t.report(eem::ID, per, learnt.value()));
    for (at, bad) in [
        // A cumulative reading with a start.
        (
            cum,
            Energy {
                start_systime: Some(1),
                ..lifetime
            },
        ),
        // No end.
        (
            cum,
            Energy {
                end_timestamp: None,
                end_systime: None,
                ..lifetime
            },
        ),
        (
            cum,
            Energy {
                energy: -1,
                ..lifetime
            },
        ),
        (
            cum,
            Energy {
                energy: (1 << 62) + 1,
                ..lifetime
            },
        ),
        // A period with no start, or ending before it starts.
        (
            per,
            Energy {
                start_systime: None,
                ..period
            },
        ),
        (
            per,
            Energy {
                end_systime: Some(1000),
                ..period
            },
        ),
        // A start in UTC and an end without.
        (
            per,
            Energy {
                start_timestamp: Some(5),
                ..period
            },
        ),
    ] {
        assert!(!t.report(eem::ID, at, bad.value()), "{bad:?}");
    }
    let apparent = s(&[(0, i(1)), (4, u(5)), (5, i(1))]);
    assert!(!t.report(eem::ID, cum, apparent));
    assert_eq!(t.rd(eem::ID, cum), lifetime.value());
    // Unknown again.
    assert!(t.report(eem::ID, cum, Value::Null));
    assert_eq!(t.rd(eem::ID, cum), Value::Null);
    // When the cumulative energy was last zero.
    let reset = s(&[(0, u(700_000_000)), (2, u(5)), (3, Value::Null)]);
    assert!(t.report(eem::ID, eem::attr::CUMULATIVE_ENERGY_RESET, reset.clone()));
    assert_eq!(t.rd(eem::ID, eem::attr::CUMULATIVE_ENERGY_RESET), reset);
    assert!(!t.report(eem::ID, eem::attr::CUMULATIVE_ENERGY_RESET, s(&[(4, u(1))])));
    assert!(!t.report(
        eem::ID,
        eem::attr::CUMULATIVE_ENERGY_RESET,
        s(&[(0, u(1 << 40))])
    ));
    let mut t = setup(Device::new().with_electrical_energy(eem::Config {
        reset: true,
        ..eem::Config::imported(1000, 50)
    }));
    assert!(!t.report(eem::ID, eem::attr::CUMULATIVE_ENERGY_RESET, s(&[(1, u(1))])));
}

// A reading is marked for report at most once a second, a held one at the
// end of that second; each mark is a snapshot, with its event holding
// both directions' values.
// req: APP-2.12.6.2-002, APP-2.12.6.2-003, APP-2.12.6.2-004, APP-2.12.6.3-002, APP-2.12.6.3-003, APP-2.12.6.3-004, APP-2.12.6.4-002, APP-2.12.6.4-003, APP-2.12.6.4-004, APP-2.12.6.5-002, APP-2.12.6.5-003, APP-2.12.6.5-004, APP-2.12.7.1-001, APP-2.12.7.1-002, APP-2.12.7.1.1-001, APP-2.12.7.1.2-001, APP-2.12.7.1.2-002, APP-2.12.7.1.2-003, APP-2.12.7.1.2-004, APP-2.12.7.1.2-005
#[test]
fn energy_reports_quietly() {
    let mut t = setup(Device::new().with_electrical_energy(energy_config()));
    let imp = eem::attr::CUMULATIVE_ENERGY_IMPORTED;
    let exp = eem::attr::CUMULATIVE_ENERGY_EXPORTED;
    t.subscribe(eem::ID, &[imp, exp]);
    let at = |e: i64, ms: u64| Energy {
        energy: e,
        end_systime: Some(ms),
        ..Default::default()
    };
    assert!(t.report(eem::ID, imp, at(100, 1000).value()));
    assert_eq!(t.reported(eem::ID), vec![(imp, at(100, 1000).value())]);
    t.w.advance(Duration::from_millis(300));
    assert!(t.report(eem::ID, imp, at(110, 1300).value()));
    assert!(t.report(eem::ID, exp, at(7, 1300).value()));
    // The export is a first mark; the import waits.
    assert_eq!(t.reported(eem::ID), vec![(exp, at(7, 1300).value())]);
    t.w.advance(Duration::from_millis(400));
    assert!(t.report(eem::ID, imp, at(120, 1700).value()));
    assert!(t.reported(eem::ID).is_empty());
    t.w.advance(Duration::from_millis(300));
    assert_eq!(t.reported(eem::ID), vec![(imp, at(120, 1700).value())]);
    let ev = eem::event::CUMULATIVE_ENERGY_MEASURED;
    assert_eq!(
        t.events(eem::ID),
        vec![
            (ev, s(&[(0, at(100, 1000).value())])),
            (
                ev,
                s(&[(0, at(110, 1300).value()), (1, at(7, 1300).value())])
            ),
            (
                ev,
                s(&[(0, at(120, 1700).value()), (1, at(7, 1300).value())])
            ),
        ]
    );
    // The same reading again is no change.
    t.w.advance(Duration::from_secs(5));
    assert!(t.report(eem::ID, imp, at(120, 1700).value()));
    assert!(t.reported(eem::ID).is_empty());
    assert_eq!(t.events(eem::ID).len(), 3);
    // A period's end.
    let per = Energy {
        energy: 3,
        start_systime: Some(1000),
        end_systime: Some(2000),
        ..Default::default()
    };
    assert!(t.report(eem::ID, eem::attr::PERIODIC_ENERGY_IMPORTED, per.value()));
    assert_eq!(
        t.events(eem::ID).last(),
        Some(&(eem::event::PERIODIC_ENERGY_MEASURED, s(&[(0, per.value())])))
    );
}

fn plug() -> epm::Config {
    epm::Config {
        ranges: true,
        ..epm::Config::ac(
            &[
                (mt::ACTIVE_POWER, -4_000_000, 4_000_000),
                (mt::VOLTAGE, 0, 300_000),
                (mt::RMS_CURRENT, 0, 16_000),
                (mt::FREQUENCY, 45_000, 65_000),
                (mt::POWER_FACTOR, -10_000, 10_000),
            ],
            200,
        )
    }
}

// The cluster as configured: its features, the mode, an accuracy for each
// measurement type and the attribute each brings, null until the thing
// reports; readings within their ranges.
// req: APP-2.13.1-001, APP-2.13.4-001, APP-2.13.5.2.1-001, APP-2.13.5.2.1.3-001, APP-2.13.5.2.1.8-002, APP-2.13.5.2.1.8-003, APP-2.13.5.2.1.8-004, APP-2.13.5.2.1.8-005, APP-2.13.5.2.1.8-006, APP-2.13.6.1-001, APP-2.13.6.2-001, APP-2.13.6.3-001, APP-2.13.6.3-002, APP-2.13.6.5-001, APP-2.13.6.5-005, APP-2.13.6.9-001, APP-2.13.6.9-002, APP-2.13.6.13-001, APP-2.13.6.13-005, APP-2.13.6.15-001, APP-2.13.6.15-005, APP-2.13.6.18-001, APP-2.13.7-001
#[test]
fn power_attributes() {
    let mut t = setup(Device::new().with_electrical_power(plug()));
    assert_eq!(t.rd(epm::ID, CLUSTER_REVISION), u(3));
    assert_eq!(t.rd(epm::ID, FEATURE_MAP), u(epm::feature::ALTC.into()));
    let mut attrs = ids(&t.rd(epm::ID, ATTRIBUTE_LIST));
    attrs.retain(|a| *a < 0xF000);
    assert_eq!(attrs, vec![0, 1, 2, 3, 4, 8, 0x0C, 0x0E, 0x11]);
    assert_eq!(
        t.rd(epm::ID, epm::attr::POWER_MODE),
        u(power_mode::AC.into())
    );
    assert_eq!(t.rd(epm::ID, epm::attr::NUMBER_OF_MEASUREMENT_TYPES), u(5));
    let Value::Array(acc) = t.rd(epm::ID, epm::attr::ACCURACY) else {
        panic!()
    };
    assert_eq!(acc.len(), 5);
    assert_eq!(
        acc[0].value,
        s(&[
            (0, u(mt::ACTIVE_POWER.into())),
            (1, Value::Bool(true)),
            (2, i(-4_000_000)),
            (3, i(4_000_000)),
            (
                4,
                list(vec![s(&[
                    (0, i(-4_000_000)),
                    (1, i(4_000_000)),
                    (2, u(200))
                ])])
            ),
        ])
    );
    assert_eq!(t.rd(epm::ID, epm::attr::RANGES), list(vec![]));
    for a in [
        epm::attr::ACTIVE_POWER,
        epm::attr::VOLTAGE,
        epm::attr::RMS_CURRENT,
        epm::attr::FREQUENCY,
        epm::attr::POWER_FACTOR,
    ] {
        assert_eq!(t.rd(epm::ID, a), Value::Null);
    }
    assert!(t.report(epm::ID, epm::attr::ACTIVE_POWER, i(-1500)));
    assert_eq!(t.rd(epm::ID, epm::attr::ACTIVE_POWER), i(-1500));
    assert!(t.report(epm::ID, epm::attr::VOLTAGE, u(230_100)));
    assert_eq!(t.rd(epm::ID, epm::attr::VOLTAGE), i(230_100));
    assert!(t.report(epm::ID, epm::attr::FREQUENCY, i(50_010)));
    assert!(t.report(epm::ID, epm::attr::POWER_FACTOR, i(-9_500)));
    assert!(!t.report(epm::ID, epm::attr::FREQUENCY, i(1_000_001)));
    assert!(!t.report(epm::ID, epm::attr::FREQUENCY, i(-1)));
    assert!(!t.report(epm::ID, epm::attr::POWER_FACTOR, i(10_001)));
    assert!(!t.report(epm::ID, epm::attr::ACTIVE_POWER, i((1 << 62) + 1)));
    assert!(!t.report(epm::ID, epm::attr::ACTIVE_POWER, Value::Bool(true)));
    // Not measured, so not there.
    assert!(!t.report(epm::ID, epm::attr::ACTIVE_CURRENT, i(1)));
    assert!(t.read(epm::ID, epm::attr::ACTIVE_CURRENT).is_err());
    assert!(!t.report(epm::ID, epm::attr::ACCURACY, list(vec![])));
    // Cannot measure.
    assert!(t.report(epm::ID, epm::attr::ACTIVE_POWER, Value::Null));
    assert_eq!(t.rd(epm::ID, epm::attr::ACTIVE_POWER), Value::Null);
    assert!(t.report(epm::ID, epm::attr::POWER_MODE, u(power_mode::DC.into())));
    assert_eq!(
        t.rd(epm::ID, epm::attr::POWER_MODE),
        u(power_mode::DC.into())
    );
    assert!(!t.report(epm::ID, epm::attr::POWER_MODE, u(3)));
}

// The measurement types are refused without ActivePower, twice, without
// the feature their attribute needs, or with no attribute at all; the
// features need AC or DC, the AC ones AC.
// req: APP-2.13.4-001, APP-2.13.6.2-001, APP-2.13.6.3-002, APP-2.13.5.2.1.1-002, APP-2.13.5.2.1.1-003, APP-2.13.5.2.1.2-002, APP-2.13.5.2.1.2-003, APP-2.13.5.2.1.2-004, APP-2.13.5.2.1.8-007, APP-2.13.5.2.1.8-008, APP-2.13.5.2.1.8-009
#[test]
fn power_configuration() {
    let p = plug();
    let with = |types: &[(u16, i64, i64)]| epm::Config::ac(types, 100);
    let dc = epm::Config {
        direct: true,
        alternating: false,
        ..with(&[(mt::ACTIVE_POWER, 0, 100), (mt::VOLTAGE, 0, 100)])
    };
    assert!(!refused(Device::new().with_electrical_power(dc.clone())));
    for bad in [
        with(&[(mt::VOLTAGE, 0, 100)]),
        with(&[(mt::ACTIVE_POWER, 0, 100), (mt::ACTIVE_POWER, 0, 10)]),
        with(&[(mt::ACTIVE_POWER, 0, 100), (mt::NEUTRAL_CURRENT, 0, 10)]),
        with(&[(mt::ACTIVE_POWER, 0, 100), (mt::ELECTRICAL_ENERGY, 0, 10)]),
        with(&[(mt::ACTIVE_POWER, 100, 0)]),
        epm::Config {
            direct: true,
            alternating: false,
            ..with(&[(mt::ACTIVE_POWER, 0, 100), (mt::RMS_VOLTAGE, 0, 100)])
        },
        epm::Config {
            alternating: false,
            ..p.clone()
        },
        epm::Config {
            harmonics: true,
            ..dc.clone()
        },
        epm::Config {
            accuracy: vec![Accuracy {
                ranges: vec![
                    AccuracyRange::percent(0, 10, 100),
                    AccuracyRange::percent(12, 100, 100),
                ],
                ..p.accuracy[0].clone()
            }],
            ..p.clone()
        },
    ] {
        assert!(
            refused(Device::new().with_electrical_power(bad.clone())),
            "{bad:?}"
        );
    }
    // Polyphase brings NeutralCurrent.
    let mut t = setup(Device::new().with_electrical_power(epm::Config {
        polyphase: true,
        ..with(&[(mt::ACTIVE_POWER, 0, 100), (mt::NEUTRAL_CURRENT, 0, 10)])
    }));
    assert!(t.report(epm::ID, epm::attr::NEUTRAL_CURRENT, i(3)));
    assert_eq!(t.rd(epm::ID, epm::attr::NEUTRAL_CURRENT), i(3));
}

// Each reading is marked for report at most once a second, a held one at
// the end of that second.
// req: APP-2.13.6.5-002, APP-2.13.6.5-003, APP-2.13.6.5-004, APP-2.13.6.9-003, APP-2.13.6.9-004, APP-2.13.6.9-005, APP-2.13.6.13-002, APP-2.13.6.13-003, APP-2.13.6.13-004, APP-2.13.6.15-002, APP-2.13.6.15-003, APP-2.13.6.15-004, APP-2.13.6.18-002, APP-2.13.6.18-003, APP-2.13.6.18-004
#[test]
fn power_reports_quietly() {
    let mut t = setup(Device::new().with_electrical_power(plug()));
    let ap = epm::attr::ACTIVE_POWER;
    let v = epm::attr::VOLTAGE;
    t.subscribe(epm::ID, &[ap, v]);
    assert!(t.report(epm::ID, ap, i(100)));
    assert_eq!(t.reported(epm::ID), vec![(ap, i(100))]);
    for (ms, w) in [(200, 110), (200, 120), (200, 130)] {
        t.w.advance(Duration::from_millis(ms));
        assert!(t.report(epm::ID, ap, i(w)));
    }
    assert!(t.report(epm::ID, v, i(230_000)));
    assert_eq!(t.reported(epm::ID), vec![(v, i(230_000))]);
    t.w.advance(Duration::from_millis(399));
    assert!(t.reported(epm::ID).is_empty());
    t.w.advance(Duration::from_millis(1));
    assert_eq!(t.reported(epm::ID), vec![(ap, i(130))]);
    // A second later, at once.
    t.w.advance(Duration::from_secs(1));
    assert!(t.report(epm::ID, ap, i(140)));
    assert_eq!(t.reported(epm::ID), vec![(ap, i(140))]);
}

fn range(ty: u16, min: i64, max: i64, sys: [u64; 4]) -> Value {
    s(&[
        (0, u(ty.into())),
        (1, i(min)),
        (2, i(max)),
        (7, u(sys[0])),
        (8, u(sys[1])),
        (9, u(sys[2])),
        (10, u(sys[3])),
    ])
}

// Ranges hold at most one entry per measurement type measured, each with
// its period in UTC or since boot and the times of its minimum and
// maximum within it; reporting them ends a period, with its event.
// req: APP-2.13.5.2.1.8-010, APP-2.13.5.2.1.8-011, APP-2.13.5.2.1.8-012, APP-2.13.5.2.1.8-013, APP-2.13.5.2.1.8-014, APP-2.13.5.2.1.8-015, APP-2.13.5.2.1.8-016, APP-2.13.5.2.1.8-017, APP-2.13.5.2.1.8-018, APP-2.13.5.2.1.8-019, APP-2.13.5.2.1.8-020, APP-2.13.5.2.1.8-021, APP-2.13.5.2.1.8-022, APP-2.13.5.2.1.8-023, APP-2.13.5.2.1.8-024, APP-2.13.5.2.1.8-025, APP-2.13.5.2.1.8-026, APP-2.13.5.2.1.8-027, APP-2.13.5.2.1.8-028, APP-2.13.5.2.1.8-029, APP-2.13.5.2.1.8-030, APP-2.13.5.2.1.8-031, APP-2.13.5.2.1.8-032, APP-2.13.5.2.1.8-033, APP-2.13.6.4-001, APP-2.13.6.4-002, APP-2.13.6.4-003, APP-2.13.6.4-004, APP-2.13.6.4-005, APP-2.13.7.1-001, APP-2.13.7.1-002, APP-2.13.7.1-003, APP-2.13.7.1.1-001
#[test]
fn power_ranges() {
    let mut t = setup(Device::new().with_electrical_power(plug()));
    let ranges = epm::attr::RANGES;
    let power = range(mt::ACTIVE_POWER, 10, 2000, [0, 60_000, 5_000, 30_000]);
    let utc = s(&[
        (0, u(mt::VOLTAGE.into())),
        (1, i(229_000)),
        (2, i(231_000)),
        (3, u(800_000_000)),
        (4, u(800_000_060)),
        (5, u(800_000_010)),
        (6, u(800_000_020)),
    ]);
    let both = list(vec![power.clone(), utc.clone()]);
    assert!(t.report(epm::ID, ranges, both.clone()));
    assert_eq!(t.rd(epm::ID, ranges), both);
    assert_eq!(
        t.events(epm::ID),
        vec![(
            epm::event::MEASUREMENT_PERIOD_RANGES,
            s(&[(0, both.clone())])
        )]
    );
    // The same ranges over the next period: another event.
    t.w.advance(Duration::from_secs(2));
    assert!(t.report(epm::ID, ranges, both));
    assert_eq!(t.events(epm::ID).len(), 2);
    let ap = mt::ACTIVE_POWER;
    for bad in [
        // Twice the same type; a type not measured.
        list(vec![power.clone(), power.clone()]),
        list(vec![range(mt::REACTIVE_POWER, 0, 1, [0, 10, 1, 2])]),
        // Min above Max; no period; an end not after the start; the
        // maximum's time not after the minimum's; a time outside the
        // period.
        list(vec![range(ap, 5, 4, [0, 10, 1, 2])]),
        list(vec![s(&[(0, u(ap.into())), (1, i(0)), (2, i(1))])]),
        list(vec![range(ap, 0, 1, [10, 10, 10, 10])]),
        list(vec![range(ap, 0, 1, [0, 10, 5, 5])]),
        list(vec![range(ap, 0, 1, [0, 10, 5, 11])]),
        // A set of times without its end.
        list(vec![s(&[
            (0, u(ap.into())),
            (1, i(0)),
            (2, i(1)),
            (7, u(0)),
            (9, u(1)),
            (10, u(2)),
        ])]),
    ] {
        assert!(!t.report(epm::ID, ranges, bad.clone()), "{bad:?}");
    }
    assert_eq!(t.events(epm::ID).len(), 2);
    // An empty list ends no period.
    assert!(t.report(epm::ID, ranges, list(vec![])));
    assert_eq!(t.events(epm::ID).len(), 2);
}

// HarmonicCurrents and HarmonicPhases with their features: null until
// reported, up to 25 orders, each from 1, its measurement null when not
// available.
// req: APP-2.13.5.2.1.8-034, APP-2.13.5.2.1.8-035, APP-2.13.5.2.1.8-036, APP-2.13.6.16-001, APP-2.13.6.16-002, APP-2.13.6.16-003, APP-2.13.6.16-004, APP-2.13.6.17-001, APP-2.13.6.17-002, APP-2.13.6.17-003, APP-2.13.6.17-004
#[test]
fn power_harmonics() {
    let mut t = setup(Device::new().with_electrical_power(epm::Config {
        harmonics: true,
        power_quality: true,
        ..plug()
    }));
    assert_eq!(t.rd(epm::ID, FEATURE_MAP), u(0b11010));
    let hc = epm::attr::HARMONIC_CURRENTS;
    let hp = epm::attr::HARMONIC_PHASES;
    assert_eq!(t.rd(epm::ID, hc), Value::Null);
    let h = |order: u64, m: Value| s(&[(0, u(order)), (1, m)]);
    let currents = list(vec![h(1, i(5000)), h(3, i(-120)), h(5, Value::Null)]);
    assert!(t.report(epm::ID, hc, currents.clone()));
    assert_eq!(t.rd(epm::ID, hc), currents);
    assert!(t.report(epm::ID, hp, list(vec![h(1, i(-30_000))])));
    assert!(!t.report(epm::ID, hc, list(vec![h(0, i(1))])));
    assert!(!t.report(epm::ID, hc, list((1..=26).map(|o| h(o, i(1))).collect())));
    assert!(t.report(epm::ID, hc, Value::Null));
    // Without the features, not there.
    let mut t = setup(Device::new().with_electrical_power(plug()));
    assert!(t.read(epm::ID, hc).is_err());
    assert!(!t.report(epm::ID, hp, list(vec![])));
}

// Every reading of a polyphase AC meter: each type brings its attribute,
// null until the thing reports, then the reading, marked for report at
// most once a second. The accuracy may give a fixed amount and the
// minimum and typical figures too.
// req: APP-2.13.6.6-001, APP-2.13.6.6-002, APP-2.13.6.6-003, APP-2.13.6.6-004, APP-2.13.6.6-005, APP-2.13.6.7-001, APP-2.13.6.7-002, APP-2.13.6.7-003, APP-2.13.6.7-004, APP-2.13.6.7-005, APP-2.13.6.8-001, APP-2.13.6.8-002, APP-2.13.6.8-003, APP-2.13.6.8-004, APP-2.13.6.8-005, APP-2.13.6.10-001, APP-2.13.6.10-002, APP-2.13.6.10-003, APP-2.13.6.10-004, APP-2.13.6.10-005, APP-2.13.6.11-001, APP-2.13.6.11-002, APP-2.13.6.11-003, APP-2.13.6.11-004, APP-2.13.6.11-005, APP-2.13.6.12-001, APP-2.13.6.12-002, APP-2.13.6.12-003, APP-2.13.6.12-004, APP-2.13.6.12-005, APP-2.13.6.14-001, APP-2.13.6.14-002, APP-2.13.6.14-003, APP-2.13.6.14-004, APP-2.13.6.14-005, APP-2.13.6.19-001, APP-2.13.6.19-002, APP-2.13.6.19-003, APP-2.13.6.19-004, APP-2.13.6.19-005, APP-2.13.5.2.1.1-001, APP-2.13.5.2.1.2-001, APP-2.13.5.2.1.4-001, APP-2.13.5.2.1.5-001, APP-2.13.5.2.1.6-001, APP-2.13.5.2.1.7-001, APP-2.13.5.2.1.8-001, APP-2.12.5.1.1.1-001, APP-2.12.5.1.1.2-001, APP-2.12.5.1.1.4-001, APP-2.12.5.1.1.5-001, APP-2.12.5.1.1.6-001, APP-2.12.5.1.1.7-001, APP-2.12.5.1.1.8-001
#[test]
fn every_reading() {
    let types = [
        (mt::VOLTAGE, epm::attr::VOLTAGE),
        (mt::ACTIVE_CURRENT, epm::attr::ACTIVE_CURRENT),
        (mt::REACTIVE_CURRENT, epm::attr::REACTIVE_CURRENT),
        (mt::APPARENT_CURRENT, epm::attr::APPARENT_CURRENT),
        (mt::ACTIVE_POWER, epm::attr::ACTIVE_POWER),
        (mt::REACTIVE_POWER, epm::attr::REACTIVE_POWER),
        (mt::APPARENT_POWER, epm::attr::APPARENT_POWER),
        (mt::RMS_VOLTAGE, epm::attr::RMS_VOLTAGE),
        (mt::RMS_CURRENT, epm::attr::RMS_CURRENT),
        (mt::RMS_POWER, epm::attr::RMS_POWER),
        (mt::FREQUENCY, epm::attr::FREQUENCY),
        (mt::POWER_FACTOR, epm::attr::POWER_FACTOR),
        (mt::NEUTRAL_CURRENT, epm::attr::NEUTRAL_CURRENT),
    ];
    let full = AccuracyRange {
        min: 0,
        max: 1000,
        percent: [Some(100), Some(10), Some(50)],
        fixed: [Some(20), Some(1), Some(5)],
    };
    let mut c = epm::Config {
        polyphase: true,
        ..epm::Config::ac(&types.map(|(ty, _)| (ty, 0, 1000)), 100)
    };
    c.accuracy[0].ranges = vec![full];
    let mut t = setup(Device::new().with_electrical_power(c));
    assert_eq!(t.rd(epm::ID, epm::attr::NUMBER_OF_MEASUREMENT_TYPES), u(13));
    let Value::Array(acc) = t.rd(epm::ID, epm::attr::ACCURACY) else {
        panic!()
    };
    assert_eq!(
        acc[0].value,
        s(&[
            (0, u(mt::VOLTAGE.into())),
            (1, Value::Bool(true)),
            (2, i(0)),
            (3, i(1000)),
            (
                4,
                list(vec![s(&[
                    (0, i(0)),
                    (1, i(1000)),
                    (2, u(100)),
                    (3, u(10)),
                    (4, u(50)),
                    (5, u(20)),
                    (6, u(1)),
                    (7, u(5)),
                ])])
            ),
        ])
    );
    let attrs: Vec<u32> = types.iter().map(|(_, a)| *a).collect();
    t.subscribe(epm::ID, &attrs);
    for a in &attrs {
        assert_eq!(t.rd(epm::ID, *a), Value::Null);
        assert!(t.report(epm::ID, *a, i(500)));
        assert!(t.report(epm::ID, *a, i(600)));
        assert_eq!(t.rd(epm::ID, *a), i(600));
    }
    // Marked at the first change; the report carries the value then.
    let first = t.reported(epm::ID);
    assert_eq!(first.len(), attrs.len());
    assert!(first.iter().all(|(_, v)| *v == i(600)));
    t.w.advance(Duration::from_secs(1));
    let held = t.reported(epm::ID);
    assert_eq!(held.len(), attrs.len());
    assert!(held.iter().all(|(_, v)| *v == i(600)));
    for a in &attrs {
        assert!(t.report(epm::ID, *a, Value::Null));
        assert_eq!(t.rd(epm::ID, *a), Value::Null);
    }
    // Typical outside Min to Max.
    let mut bad = plug();
    bad.accuracy[0].ranges[0].percent = [Some(100), Some(60), Some(50)];
    assert!(refused(Device::new().with_electrical_power(bad)));
}
