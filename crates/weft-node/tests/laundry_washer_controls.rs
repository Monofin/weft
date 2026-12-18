//! Laundry Washer Controls (App 8.6) on an application endpoint, end to
//! end.

mod support;

use support::NODE;
use support::wire::*;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::appliance::Interlock;
use weft_node::app::laundry_washer_controls::{
    self as lw, Config, Rinse, Spin, attr, feature, rinses,
};
use weft_node::app::operational_state as os;
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn endpoint(w: &mut World, d: Device) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0x0073, 2)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(b"thing", e, now).unwrap()
}

fn setup(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, s) = w.commission(a, NODE);
    let n = endpoint(&mut w, d);
    w.node.take_effects();
    T { w, a, c: s, n }
}

fn washer(c: Config) -> Device {
    Device::new()
        .with_operational_state(os::Config::new())
        .with_laundry_washer_controls(c)
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

fn strings(s: &[&str]) -> Value {
    Value::Array(
        s.iter()
            .map(|s| Element::anonymous(Value::Utf8(s.to_string())))
            .collect(),
    )
}

fn enums(v: &[u8]) -> Value {
    Value::Array(
        v.iter()
            .map(|n| Element::anonymous(u((*n).into())))
            .collect(),
    )
}

fn both() -> Config {
    Config {
        spin: Some(Spin {
            speeds: vec!["Off".into(), "400".into(), "800".into(), "1200".into()],
            current: Some(2),
        }),
        rinse: Some(Rinse {
            supported: vec![rinses::NONE, rinses::NORMAL, rinses::EXTRA],
            current: rinses::NORMAL,
        }),
        interlock: None,
    }
}

impl T {
    fn rd(&mut self, at: u32) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, lw::ID, at).expect("readable")
    }

    fn try_rd(&mut self, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, lw::ID, at)
    }

    fn wr(&mut self, at: u32, v: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .write(a, c, AttributePath::new(n, lw::ID, at), v)
            .unwrap()[0]
    }

    fn report(&mut self, cl: u32, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"thing", cl, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    fn written(&mut self) -> Vec<(u32, Value)> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::Written {
                    cluster,
                    attribute,
                    value,
                } if cluster == lw::ID => Some((attribute, value)),
                _ => None,
            })
            .collect()
    }
}

// Both features: the spin speeds and the selected one, written as an
// index into the list or null; an index beyond the list is a
// CONSTRAINT_ERROR.
// req: APP-8.6.1-001, APP-8.6.4-001, APP-8.6.6.1-001, APP-8.6.6.2-001, APP-8.6.6.2-002, APP-8.6.6.2-003
#[test]
fn spin_speeds() {
    let mut t = setup(washer(both()));
    assert_eq!(t.rd(CLUSTER_REVISION), u(2));
    assert_eq!(
        t.rd(FEATURE_MAP),
        u(u64::from(feature::SPIN | feature::RINSE))
    );
    assert_eq!(
        t.rd(attr::SPIN_SPEEDS),
        strings(&["Off", "400", "800", "1200"])
    );
    assert_eq!(t.rd(attr::SPIN_SPEED_CURRENT), u(2));
    assert_eq!(t.wr(attr::SPIN_SPEED_CURRENT, u(3)), Status::SUCCESS);
    assert_eq!(t.rd(attr::SPIN_SPEED_CURRENT), u(3));
    assert_eq!(t.written(), vec![(attr::SPIN_SPEED_CURRENT, u(3))]);
    assert_eq!(t.wr(attr::SPIN_SPEED_CURRENT, Value::Null), Status::SUCCESS);
    assert_eq!(t.rd(attr::SPIN_SPEED_CURRENT), Value::Null);
    // Beyond the list, and beyond the attribute's own range.
    assert_eq!(
        t.wr(attr::SPIN_SPEED_CURRENT, u(4)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.wr(attr::SPIN_SPEED_CURRENT, u(16)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(t.rd(attr::SPIN_SPEED_CURRENT), Value::Null);
}

// The speeds change with the mode, as the thing reports; a selection no
// longer on the list goes to null. The list has one speed at least.
// req: APP-8.6.6.1-001, APP-8.6.6.1-002, APP-8.6.6.2-001
#[test]
fn spin_speeds_follow_the_mode() {
    let mut t = setup(washer(both()));
    assert!(t.report(lw::ID, attr::SPIN_SPEEDS, strings(&["Off", "400"])));
    assert_eq!(t.rd(attr::SPIN_SPEEDS), strings(&["Off", "400"]));
    assert_eq!(t.rd(attr::SPIN_SPEED_CURRENT), Value::Null);
    assert!(t.report(lw::ID, attr::SPIN_SPEED_CURRENT, u(1)));
    assert_eq!(t.rd(attr::SPIN_SPEED_CURRENT), u(1));
    assert!(!t.report(lw::ID, attr::SPIN_SPEEDS, strings(&[])));
    let many: Vec<String> = (0..17).map(|n| n.to_string()).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    assert!(!t.report(lw::ID, attr::SPIN_SPEEDS, strings(&many)));
    assert!(!t.report(lw::ID, attr::SPIN_SPEED_CURRENT, u(2)));
    let w = World::new(CommissioningFlow::Standard);
    let mut c = both();
    c.spin.as_mut().unwrap().speeds.clear();
    c.spin.as_mut().unwrap().current = None;
    assert!(w.node.device(washer(c)).is_err());
}

// The rinses: the number of rinses written among those the mode
// supports, None meaning no rinse; the supported ones distinct and
// changing with the mode.
// req: APP-8.6.6.3-001, APP-8.6.6.3-002, APP-8.6.6.4-001, APP-8.6.6.4-002, APP-8.6.6.4-003
#[test]
fn rinses() {
    let mut t = setup(washer(both()));
    assert_eq!(t.rd(attr::SUPPORTED_RINSES), enums(&[0, 1, 2]));
    assert_eq!(t.rd(attr::NUMBER_OF_RINSES), u(1));
    assert_eq!(t.wr(attr::NUMBER_OF_RINSES, u(0)), Status::SUCCESS);
    assert_eq!(t.rd(attr::NUMBER_OF_RINSES), u(0));
    assert_eq!(t.written(), vec![(attr::NUMBER_OF_RINSES, u(0))]);
    // Max is a value of the enumeration the mode does not offer.
    assert_eq!(t.wr(attr::NUMBER_OF_RINSES, u(3)), Status::CONSTRAINT_ERROR);
    assert_ne!(t.wr(attr::NUMBER_OF_RINSES, u(4)), Status::SUCCESS);
    assert_eq!(t.rd(attr::NUMBER_OF_RINSES), u(0));
    // Another mode: its rinses; the setting moves to one of them.
    assert!(t.report(lw::ID, attr::SUPPORTED_RINSES, enums(&[1, 3])));
    assert_eq!(t.rd(attr::SUPPORTED_RINSES), enums(&[1, 3]));
    assert_eq!(t.rd(attr::NUMBER_OF_RINSES), u(1));
    assert!(!t.report(lw::ID, attr::SUPPORTED_RINSES, enums(&[1, 1])));
    assert!(!t.report(lw::ID, attr::SUPPORTED_RINSES, enums(&[0, 1, 2, 3, 0])));
    let w = World::new(CommissioningFlow::Standard);
    let mut c = both();
    c.rinse.as_mut().unwrap().supported = vec![1, 1];
    assert!(w.node.device(washer(c)).is_err());
}

// One feature alone, and neither: the attributes of the other are not
// there, and a cluster with no feature is refused.
// req: APP-8.6.4-001
#[test]
fn one_feature() {
    let mut c = both();
    c.rinse = None;
    let mut t = setup(washer(c));
    assert_eq!(t.rd(FEATURE_MAP), u(u64::from(feature::SPIN)));
    assert!(t.try_rd(attr::NUMBER_OF_RINSES).is_err());
    assert!(t.try_rd(attr::SUPPORTED_RINSES).is_err());
    let mut c = both();
    c.spin = None;
    let mut t = setup(washer(c));
    assert_eq!(t.rd(FEATURE_MAP), u(u64::from(feature::RINSE)));
    assert!(t.try_rd(attr::SPIN_SPEEDS).is_err());
    let w = World::new(CommissioningFlow::Standard);
    let none = Config {
        spin: None,
        rinse: None,
        interlock: None,
    };
    assert!(w.node.device(washer(none)).is_err());
}

// While a cycle runs the washer takes no new setting: INVALID_IN_STATE.
// req: APP-8.6.6.3-003
#[test]
fn refused_during_operation() {
    let mut c = both();
    c.interlock = Some(Interlock::during_operation());
    let mut t = setup(washer(c));
    assert!(t.report(os::ID, os::attr::OPERATIONAL_STATE, u(1)));
    assert_eq!(t.wr(attr::NUMBER_OF_RINSES, u(2)), Status::INVALID_IN_STATE);
    assert_eq!(
        t.wr(attr::SPIN_SPEED_CURRENT, u(0)),
        Status::INVALID_IN_STATE
    );
    assert_eq!(t.rd(attr::NUMBER_OF_RINSES), u(1));
    assert!(t.report(os::ID, os::attr::OPERATIONAL_STATE, u(0)));
    assert_eq!(t.wr(attr::NUMBER_OF_RINSES, u(2)), Status::SUCCESS);
}

// The settings and the choices are kept across a restart.
// req: APP-8.6.6.2-001, APP-8.6.6.3-001
#[test]
fn kept_across_a_restart() {
    let dev = || washer(both());
    let mut t = setup(dev());
    assert_eq!(t.wr(attr::SPIN_SPEED_CURRENT, u(0)), Status::SUCCESS);
    assert!(t.report(lw::ID, attr::SUPPORTED_RINSES, enums(&[2, 3])));
    let T { w, .. } = t;
    let mut w = w.restart();
    let n = endpoint(&mut w, dev());
    let now = w.now;
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = support::drbg();
    w.admins[a].join_fabric(&mut d);
    let s = w.case(a, NODE).expect("case");
    let mut t = T { w, a, c: s, n };
    assert_eq!(t.rd(attr::SPIN_SPEED_CURRENT), u(0));
    assert_eq!(t.rd(attr::SUPPORTED_RINSES), enums(&[2, 3]));
    assert_eq!(t.rd(attr::NUMBER_OF_RINSES), u(2));
}
