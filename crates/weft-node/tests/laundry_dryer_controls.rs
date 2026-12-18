//! Laundry Dryer Controls (App 8.9) on an application endpoint, end to
//! end.

mod support;

use support::NODE;
use support::wire::*;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::appliance::Interlock;
use weft_node::app::laundry_dryer_controls::{self as ld, Config, attr, dryness};
use weft_node::app::operational_state as os;
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Value};

const CLUSTER_REVISION: u32 = 0xFFFD;
const FEATURE_MAP: u32 = 0xFFFC;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn endpoint(w: &mut World, d: Device) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0x007C, 2)],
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

fn dryer(c: Config) -> Device {
    Device::new()
        .with_operational_state(os::Config::new())
        .with_laundry_dryer_controls(c)
}

fn config() -> Config {
    Config {
        supported: vec![dryness::LOW, dryness::NORMAL, dryness::EXTRA],
        selected: Some(dryness::NORMAL),
        interlock: None,
    }
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

fn enums(v: &[u8]) -> Value {
    Value::Array(
        v.iter()
            .map(|n| Element::anonymous(u((*n).into())))
            .collect(),
    )
}

impl T {
    fn rd(&mut self, at: u32) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, ld::ID, at).expect("readable")
    }

    fn wr(&mut self, v: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .write(
                a,
                c,
                AttributePath::new(n, ld::ID, attr::SELECTED_DRYNESS_LEVEL),
                v,
            )
            .unwrap()[0]
    }

    fn report(&mut self, cl: u32, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"thing", cl, at, v, now);
        self.w.pump();
        r.is_ok()
    }
}

// The supported levels, and the selected one written as one of them or
// null; any other is a CONSTRAINT_ERROR.
// req: APP-8.9.1-001, APP-8.9.5.1-001, APP-8.9.5.2-001, APP-8.9.5.2-002, APP-8.9.5.2-004
#[test]
fn dryness_levels() {
    let mut t = setup(dryer(config()));
    assert_eq!(t.rd(CLUSTER_REVISION), u(1));
    assert_eq!(t.rd(FEATURE_MAP), u(0));
    assert_eq!(t.rd(attr::SUPPORTED_DRYNESS_LEVELS), enums(&[0, 1, 2]));
    assert_eq!(t.rd(attr::SELECTED_DRYNESS_LEVEL), u(1));
    assert_eq!(t.wr(u(2)), Status::SUCCESS);
    assert_eq!(t.rd(attr::SELECTED_DRYNESS_LEVEL), u(2));
    let written: Vec<_> =
        t.w.node
            .take_effects()
            .into_iter()
            .filter(|(_, e)| matches!(e, Effect::Written { cluster, .. } if *cluster == ld::ID))
            .collect();
    assert_eq!(written.len(), 1);
    assert_eq!(t.wr(Value::Null), Status::SUCCESS);
    assert_eq!(t.rd(attr::SELECTED_DRYNESS_LEVEL), Value::Null);
    // Max is not offered here; 4 is no level at all.
    assert_eq!(t.wr(u(3)), Status::CONSTRAINT_ERROR);
    assert_ne!(t.wr(u(4)), Status::SUCCESS);
    assert_eq!(t.rd(attr::SELECTED_DRYNESS_LEVEL), Value::Null);
}

// The levels change with the mode as the thing reports, one to four
// distinct ones; a selection no longer offered becomes null.
// req: APP-8.9.5.1-001, APP-8.9.5.1-002, APP-8.9.5.2-001
#[test]
fn levels_follow_the_mode() {
    let mut t = setup(dryer(config()));
    assert!(t.report(ld::ID, attr::SUPPORTED_DRYNESS_LEVELS, enums(&[2, 3])));
    assert_eq!(t.rd(attr::SUPPORTED_DRYNESS_LEVELS), enums(&[2, 3]));
    assert_eq!(t.rd(attr::SELECTED_DRYNESS_LEVEL), Value::Null);
    assert!(t.report(ld::ID, attr::SELECTED_DRYNESS_LEVEL, u(3)));
    assert_eq!(t.rd(attr::SELECTED_DRYNESS_LEVEL), u(3));
    assert!(!t.report(ld::ID, attr::SUPPORTED_DRYNESS_LEVELS, enums(&[])));
    assert!(!t.report(ld::ID, attr::SUPPORTED_DRYNESS_LEVELS, enums(&[1, 1])));
    assert!(!t.report(ld::ID, attr::SELECTED_DRYNESS_LEVEL, u(0)));
    let w = World::new(CommissioningFlow::Standard);
    let bad = |c: Config| w.node.device(dryer(c)).is_err();
    let mut c = config();
    c.supported.clear();
    c.selected = None;
    assert!(bad(c));
    let mut c = config();
    c.selected = Some(dryness::MAX);
    assert!(bad(c));
    let mut c = config();
    c.supported = vec![0, 1, 2, 3, 1];
    assert!(bad(c));
}

// While the dryer runs it takes no new level: INVALID_IN_STATE.
// req: APP-8.9.5.2-003
#[test]
fn refused_during_operation() {
    let mut c = config();
    c.interlock = Some(Interlock::during_operation());
    let mut t = setup(dryer(c));
    assert!(t.report(os::ID, os::attr::OPERATIONAL_STATE, u(1)));
    assert_eq!(t.wr(u(0)), Status::INVALID_IN_STATE);
    assert_eq!(t.wr(u(3)), Status::CONSTRAINT_ERROR);
    assert_eq!(t.rd(attr::SELECTED_DRYNESS_LEVEL), u(1));
    assert!(t.report(os::ID, os::attr::OPERATIONAL_STATE, u(0)));
    assert_eq!(t.wr(u(0)), Status::SUCCESS);
}

// The level and the levels are kept across a restart.
// req: APP-8.9.5.2-001
#[test]
fn kept_across_a_restart() {
    let dev = || dryer(config());
    let mut t = setup(dev());
    assert_eq!(t.wr(u(0)), Status::SUCCESS);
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
    assert_eq!(t.rd(attr::SELECTED_DRYNESS_LEVEL), u(0));
}
