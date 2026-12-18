//! Oven Cavity Operational State (App 8.10) on an application endpoint,
//! end to end.

mod support;

use support::NODE;
use support::wire::*;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::operational_state::{Command, Config, attr, cmd, state};
use weft_node::app::oven_cavity_operational_state::{self as oc, PHASES};
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Value};

const CLUSTER_REVISION: u32 = 0xFFFD;
const ACCEPTED: u32 = 0xFFF9;
const GENERATED: u32 = 0xFFF8;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn setup(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, s) = w.commission(a, NODE);
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"thing", e, now).unwrap();
    w.node.take_effects();
    T { w, a, c: s, n }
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

impl T {
    fn rd(&mut self, at: u32) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, oc::ID, at).expect("readable")
    }

    fn invoke(&mut self, command: u32) -> Result<(), Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self
            .w
            .invoke_at(
                a,
                c,
                n,
                oc::ID,
                command,
                Value::Structure(vec![]),
                Some(cmd::OPERATIONAL_COMMAND_RESPONSE),
            )
            .expect("response");
        support::response(&r).map(|_| ()).map_err(|s| s.status)
    }

    fn report(&mut self, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"thing", oc::ID, at, v, now);
        self.w.pump();
        r.is_ok()
    }
}

// The derived cluster: its own ID and revision, Start and Stop but no
// Pause or Resume (which a cabinet may not have either), and the base
// cluster's behaviour under its own name.
// req: APP-8.10.1-001, DEV-13.4.5-T005, DEV-13.4.5-T006
#[test]
fn start_and_stop_without_pause() {
    let mut t = setup(Device::new().with_oven_cavity_operational_state(Config::oven_cavity()));
    assert_eq!(t.rd(CLUSTER_REVISION), u(2));
    assert_eq!(
        t.rd(ACCEPTED),
        Value::Array(vec![
            Element::anonymous(u(u64::from(cmd::STOP))),
            Element::anonymous(u(u64::from(cmd::START))),
        ])
    );
    assert_eq!(
        t.rd(GENERATED),
        Value::Array(vec![Element::anonymous(u(u64::from(
            cmd::OPERATIONAL_COMMAND_RESPONSE
        )))])
    );
    assert_eq!(t.invoke(cmd::PAUSE), Err(Status::UNSUPPORTED_COMMAND));
    assert_eq!(t.invoke(cmd::START), Ok(()));
    assert_eq!(t.rd(attr::OPERATIONAL_STATE), u(u64::from(state::RUNNING)));
    let effects = t.w.node.take_effects();
    assert!(effects.iter().any(|(_, e)| *e
        == Effect::Operation {
            cluster: oc::ID,
            command: Command::Start,
            state: state::RUNNING,
        }));
    assert_eq!(t.invoke(cmd::STOP), Ok(()));
    assert_eq!(t.rd(attr::OPERATIONAL_STATE), u(u64::from(state::STOPPED)));
    // Pause and Resume cannot be configured.
    let w = World::new(CommissioningFlow::Standard);
    assert!(
        w.node
            .device(Device::new().with_oven_cavity_operational_state(Config::new()))
            .is_err()
    );
}

// Only the three phase names of the cluster: in the configuration and in
// the thing's reports. A null PhaseList makes CurrentPhase null.
// req: APP-8.10.4.1-001, APP-8.10.4.1-002
#[test]
fn phases() {
    let mut c = Config::oven_cavity();
    c.phases = Some(PHASES.iter().map(|p| p.to_string()).collect());
    c.phase = Some(0);
    let mut t = setup(Device::new().with_oven_cavity_operational_state(c.clone()));
    assert_eq!(
        t.rd(attr::PHASE_LIST),
        strings(&["pre-heating", "pre-heated", "cooling down"])
    );
    assert!(t.report(attr::CURRENT_PHASE, u(1)));
    assert!(!t.report(attr::PHASE_LIST, strings(&["pre-heating", "baking"])));
    assert!(t.report(attr::PHASE_LIST, strings(&["cooling down"])));
    assert!(t.report(attr::PHASE_LIST, Value::Null));
    assert_eq!(t.rd(attr::CURRENT_PHASE), Value::Null);
    let w = World::new(CommissioningFlow::Standard);
    let mut bad = c;
    bad.phases = Some(vec!["Preheat".into()]);
    assert!(
        w.node
            .device(Device::new().with_oven_cavity_operational_state(bad))
            .is_err()
    );
}
