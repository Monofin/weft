//! Energy Preference (App 9.7) on an application endpoint, end to end.

mod support;

use support::NODE;
use support::wire::*;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::energy_preference::{
    self as ep, Balance, Config, EnergyBalance, LowPower, attr, feature, priority,
};
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;
/// A device type the node's tables do not check.
const DT: (u32, u16) = (0xFFF1_0001, 1);

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn endpoint(w: &mut World, c: Config) -> u16 {
    let (_, clusters) = w
        .node
        .device(Device::new().with_energy_preference(c))
        .unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![DT],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(b"thing", e, now).unwrap()
}

fn setup(c: Config) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, s) = w.commission(a, NODE);
    let n = endpoint(&mut w, c);
    w.node.take_effects();
    T { w, a, c: s, n }
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

fn st(fields: &[(u8, Value)]) -> Value {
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

fn steps(l: &[(u8, Option<&str>)]) -> Value {
    list(
        l.iter()
            .map(|(s, label)| {
                let mut f = vec![(0, u((*s).into()))];
                if let Some(l) = label {
                    f.push((1, Value::Utf8((*l).into())));
                }
                st(&f)
            })
            .collect(),
    )
}

impl T {
    fn rd(&mut self, at: u32) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, ep::ID, at).expect("readable")
    }

    fn wr(&mut self, at: u32, v: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .write(a, c, AttributePath::new(n, ep::ID, at), v)
            .unwrap()[0]
    }

    fn report(&mut self, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"thing", ep::ID, at, v, now);
        self.w.pump();
        r.is_ok()
    }
}

fn balance() -> EnergyBalance {
    EnergyBalance {
        balances: vec![
            Balance::new(0, "Most comfortable"),
            Balance {
                step: 40,
                label: None,
            },
            Balance::new(70, "Saver"),
            Balance::new(100, "Most efficient"),
        ],
        priorities: [priority::COMFORT, priority::EFFICIENCY],
        current: 1,
    }
}

fn low_power() -> LowPower {
    LowPower {
        sensitivities: vec![
            Balance::new(10, "1 minute"),
            Balance::new(50, "5 minutes"),
            Balance::new(90, "30 minutes"),
        ],
        current: 2,
    }
}

fn both() -> Config {
    Config {
        energy_balance: Some(balance()),
        low_power: Some(low_power()),
    }
}

// The cluster as configured: revision, features, the scales, the two
// priorities and the user's choices.
// req: APP-9.7-001, APP-9.7.1-001, APP-9.7.4-001, APP-9.7.5.1.1-001, APP-9.7.5.1.2-001, APP-9.7.5.1.3-001, APP-9.7.5.1.4-001, APP-9.7.5.1.4-002, APP-9.7.5.1.4-003, APP-9.7.6.1-001, APP-9.7.6.2-001, APP-9.7.6.3-001, APP-9.7.6.4-001, APP-9.7.6.5-001
#[test]
fn attributes() {
    let mut t = setup(both());
    assert_eq!(t.rd(CLUSTER_REVISION), u(1));
    assert_eq!(t.rd(FEATURE_MAP), u((feature::BALA | feature::LPMS).into()));
    assert_eq!(
        t.rd(attr::ENERGY_BALANCES),
        steps(&[
            (0, Some("Most comfortable")),
            (40, None),
            (70, Some("Saver")),
            (100, Some("Most efficient"))
        ])
    );
    assert_eq!(t.rd(attr::CURRENT_ENERGY_BALANCE), u(1));
    assert_eq!(t.rd(attr::ENERGY_PRIORITIES), list(vec![u(0), u(2)]));
    assert_eq!(
        t.rd(attr::LOW_POWER_MODE_SENSITIVITIES),
        steps(&[
            (10, Some("1 minute")),
            (50, Some("5 minutes")),
            (90, Some("30 minutes"))
        ])
    );
    assert_eq!(t.rd(attr::CURRENT_LOW_POWER_MODE_SENSITIVITY), u(2));
    // Every priority can be named.
    for p in [
        [priority::SPEED, priority::WATER_CONSUMPTION],
        [priority::WATER_CONSUMPTION, priority::COMFORT],
    ] {
        assert!(t.report(
            attr::ENERGY_PRIORITIES,
            list(vec![u(p[0].into()), u(p[1].into())])
        ));
        assert_eq!(
            t.rd(attr::ENERGY_PRIORITIES),
            list(vec![u(p[0].into()), u(p[1].into())])
        );
    }
    // One feature each.
    let mut t = setup(Config {
        energy_balance: Some(balance()),
        low_power: None,
    });
    assert_eq!(t.rd(FEATURE_MAP), u(feature::BALA.into()));
    let Value::Array(a) = t.rd(ATTRIBUTE_LIST) else {
        panic!()
    };
    let ids: Vec<_> = a
        .iter()
        .filter_map(|e| match e.value {
            Value::Unsigned(n) if n < 0xF000 => Some(n),
            _ => None,
        })
        .collect();
    assert_eq!(ids, vec![0, 1, 2]);
    let mut t = setup(Config {
        energy_balance: None,
        low_power: Some(low_power()),
    });
    assert_eq!(t.rd(FEATURE_MAP), u(feature::LPMS.into()));
    let a = t.a;
    let (c, n) = (t.c, t.n);
    assert!(t.w.read_at(a, c, n, ep::ID, attr::ENERGY_BALANCES).is_err());
}

// A scale is 2 to 10 rising steps, the energy balance from 0 to 100;
// the priorities are two different ones; at least one feature.
// req: APP-9.7.4-001, APP-9.7.6.1-004, APP-9.7.6.1-005, APP-9.7.6.1-006, APP-9.7.6.3-002, APP-9.7.6.4-002, APP-9.7.6.4-003
#[test]
fn configurations() {
    let w = World::new(CommissioningFlow::Standard);
    let ok = |c: Config| {
        w.node
            .device(Device::new().with_energy_preference(c))
            .is_ok()
    };
    assert!(ok(both()));
    assert!(!ok(Config::default()));
    let mut b = balance();
    b.balances.remove(0);
    assert!(!ok(Config {
        energy_balance: Some(b),
        low_power: None
    }));
    let mut b = balance();
    b.balances.pop();
    assert!(!ok(Config {
        energy_balance: Some(b),
        low_power: None
    }));
    let mut b = balance();
    b.balances.swap(1, 2);
    assert!(!ok(Config {
        energy_balance: Some(b),
        low_power: None
    }));
    let mut b = balance();
    b.balances.truncate(1);
    assert!(!ok(Config {
        energy_balance: Some(b),
        low_power: None
    }));
    let mut b = balance();
    b.priorities = [priority::SPEED, priority::SPEED];
    assert!(!ok(Config {
        energy_balance: Some(b),
        low_power: None
    }));
    let mut l = low_power();
    l.sensitivities = vec![Balance::new(10, "x"); 2];
    assert!(!ok(Config {
        energy_balance: None,
        low_power: Some(l)
    }));
    let mut l = low_power();
    l.sensitivities = (0..11).map(|i| Balance::new(i * 9, "x")).collect();
    assert!(!ok(Config {
        energy_balance: None,
        low_power: Some(l)
    }));
    // The thing's reports keep to the same rules.
    let mut t = setup(both());
    for bad in [
        steps(&[(0, None)]),
        steps(&[(10, None), (100, None)]),
        steps(&[(0, None), (90, None)]),
        steps(&[(0, None), (60, None), (50, None), (100, None)]),
    ] {
        assert!(!t.report(attr::ENERGY_BALANCES, bad));
    }
    assert!(!t.report(attr::ENERGY_PRIORITIES, list(vec![u(1), u(1)])));
    assert!(!t.report(attr::ENERGY_PRIORITIES, list(vec![u(1)])));
    assert!(!t.report(attr::ENERGY_PRIORITIES, list(vec![u(1), u(4)])));
    assert!(!t.report(
        attr::LOW_POWER_MODE_SENSITIVITIES,
        steps(&[(30, None), (30, None)])
    ));
    assert_eq!(t.rd(attr::ENERGY_PRIORITIES), list(vec![u(0), u(2)]));
}

// The user's choices: any index of the scale, else CONSTRAINT_ERROR;
// handed to the application, and kept across a restart.
// req: APP-9.7.6.2-001, APP-9.7.6.2-002, APP-9.7.6.5-001, APP-9.7.6.5-002
#[test]
fn choices() {
    let mut t = setup(both());
    assert_eq!(
        t.wr(attr::CURRENT_ENERGY_BALANCE, u(4)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.wr(attr::CURRENT_LOW_POWER_MODE_SENSITIVITY, u(3)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(t.wr(attr::CURRENT_ENERGY_BALANCE, u(3)), Status::SUCCESS);
    assert_eq!(
        t.wr(attr::CURRENT_LOW_POWER_MODE_SENSITIVITY, u(0)),
        Status::SUCCESS
    );
    let effects: Vec<_> =
        t.w.node
            .take_effects()
            .into_iter()
            .map(|(_, e)| e)
            .collect();
    assert_eq!(
        effects,
        vec![
            Effect::Written {
                cluster: ep::ID,
                attribute: attr::CURRENT_ENERGY_BALANCE,
                value: u(3)
            },
            Effect::Written {
                cluster: ep::ID,
                attribute: attr::CURRENT_LOW_POWER_MODE_SENSITIVITY,
                value: u(0)
            }
        ]
    );
    assert_eq!(t.rd(attr::CURRENT_ENERGY_BALANCE), u(3));
    // Lists are not written.
    assert_eq!(
        t.wr(attr::ENERGY_BALANCES, steps(&[(0, None), (100, None)])),
        Status::UNSUPPORTED_WRITE
    );
    // Chosen at the thing.
    assert!(t.report(attr::CURRENT_ENERGY_BALANCE, u(2)));
    assert!(!t.report(attr::CURRENT_ENERGY_BALANCE, u(9)));
    let T { w, .. } = t;
    let mut w = w.restart();
    let n = endpoint(&mut w, both());
    let now = w.now;
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = support::drbg();
    w.admins[a].join_fabric(&mut d);
    let s = w.case(a, NODE).expect("case");
    let mut t = T { w, a, c: s, n };
    assert_eq!(t.rd(attr::CURRENT_ENERGY_BALANCE), u(2));
    assert_eq!(t.rd(attr::CURRENT_LOW_POWER_MODE_SENSITIVITY), u(0));
}

// New scales after an update move the choice to the nearest step; a
// choice at either end of the energy balance stays at that end; new
// priorities put the balance back to its default.
// req: APP-9.7.6.2-003, APP-9.7.6.2-004, APP-9.7.6.2-005, APP-9.7.6.3-003, APP-9.7.6.5-003
#[test]
fn scales_change() {
    let mut t = setup(both());
    // From index 1 (step 40) to the nearest step of the new scale.
    assert!(t.report(
        attr::ENERGY_BALANCES,
        steps(&[(0, None), (30, None), (45, None), (100, None)])
    ));
    assert_eq!(t.rd(attr::CURRENT_ENERGY_BALANCE), u(2));
    // The far end stays the far end.
    assert_eq!(t.wr(attr::CURRENT_ENERGY_BALANCE, u(3)), Status::SUCCESS);
    assert!(t.report(
        attr::ENERGY_BALANCES,
        steps(&[(0, None), (50, None), (95, None), (99, None), (100, None)])
    ));
    assert_eq!(t.rd(attr::CURRENT_ENERGY_BALANCE), u(4));
    assert!(t.report(attr::ENERGY_BALANCES, steps(&[(0, None), (100, None)])));
    assert_eq!(t.rd(attr::CURRENT_ENERGY_BALANCE), u(1));
    // And so does the near end.
    assert_eq!(t.wr(attr::CURRENT_ENERGY_BALANCE, u(0)), Status::SUCCESS);
    assert!(t.report(
        attr::ENERGY_BALANCES,
        steps(&[(0, None), (1, None), (100, None)])
    ));
    assert_eq!(t.rd(attr::CURRENT_ENERGY_BALANCE), u(0));
    // New priorities: back to the default (index 1).
    assert!(t.report(
        attr::ENERGY_PRIORITIES,
        list(vec![
            u(priority::SPEED.into()),
            u(priority::WATER_CONSUMPTION.into())
        ])
    ));
    assert_eq!(t.rd(attr::CURRENT_ENERGY_BALANCE), u(1));
    // Low power: the nearest step to the old one (90).
    assert!(t.report(
        attr::LOW_POWER_MODE_SENSITIVITIES,
        steps(&[(0, None), (20, None), (80, None), (100, None)])
    ));
    assert_eq!(t.rd(attr::CURRENT_LOW_POWER_MODE_SENSITIVITY), u(2));
}
