//! Cluster inheritance on one endpoint (Core 7.10.6): a derived cluster
//! beside its base is one instance with it, and clusters whose base has
//! no ID of its own are separate instances; and the physical range of a
//! concentration (App 2.1.5.1).

mod support;

use support::NODE;
use support::wire::*;
use weft_im::engine::model::Endpoint;
use weft_message::SessionHandle;
use weft_node::app::Device;
use weft_node::app::concentration::{self as conc, Numeric, substance, unit};
use weft_node::app::mode_base::{self as mb, ModeOption as Mode};
use weft_node::app::operational_state as os;
use weft_node::app::oven_cavity_operational_state as oc;
use weft_node::app::resource_monitoring as rm;
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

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
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"thing", e, now).unwrap();
    w.node.take_effects();
    T { w, a, c, n }
}

impl T {
    fn rd(&mut self, cl: u32, at: u32) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, cl, at).expect("readable")
    }

    fn report(&mut self, cl: u32, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"thing", cl, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    fn invoke(&mut self, cl: u32, command: u32) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self
            .w
            .invoke_at(
                a,
                c,
                n,
                cl,
                command,
                Value::Structure(vec![]),
                Some(os::cmd::OPERATIONAL_COMMAND_RESPONSE),
            )
            .expect("a response");
        support::response(&r).expect("a response command").1
    }
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

// Operational State and Oven Cavity Operational State on one endpoint
// are one state machine: what the thing reports through either, and what
// a command through either does, shows in both.
// req: CORE-7.10.6-010, CORE-7.10.6-011
#[test]
fn a_derived_cluster_beside_its_base_is_one_instance() {
    for following in [false, true] {
        let mut d = Device::new()
            .with_operational_state(os::Config::new())
            .with_oven_cavity_operational_state(os::Config::oven_cavity());
        if following {
            d = d.following_reports();
        }
        let mut t = setup(d);
        let state = os::attr::OPERATIONAL_STATE;
        assert!(t.report(oc::ID, state, u(1)));
        assert_eq!(t.rd(oc::ID, state), u(1));
        assert_eq!(t.rd(os::ID, state), u(1));
        assert!(t.report(os::ID, os::attr::COUNTDOWN_TIME, u(300)));
        assert_eq!(t.rd(oc::ID, os::attr::COUNTDOWN_TIME), u(300));
        let phases = Value::Array(vec![weft_tlv::Element::anonymous(Value::Utf8(
            "pre-heating".into(),
        ))]);
        assert!(t.report(oc::ID, os::attr::PHASE_LIST, phases.clone()));
        assert_eq!(t.rd(os::ID, os::attr::PHASE_LIST), phases);
        if !following {
            // Stop through the base stops the cavity too.
            t.invoke(os::ID, os::cmd::STOP);
            assert_eq!(t.rd(os::ID, state), u(0));
            assert_eq!(t.rd(oc::ID, state), u(0));
            // Start through the derived cluster starts the base.
            t.invoke(oc::ID, os::cmd::START);
            assert_eq!(t.rd(os::ID, state), u(1));
        }
        // An error through one is the error of both.
        let error = Value::Structure(vec![weft_tlv::Element::new(
            weft_tlv::Tag::Context(0),
            u(os::error::UNABLE_TO_COMPLETE_OPERATION.into()),
        )]);
        assert!(t.report(oc::ID, os::attr::OPERATIONAL_ERROR, error.clone()));
        assert_eq!(t.rd(os::ID, state), u(os::state::ERROR.into()));
        assert_eq!(t.rd(os::ID, os::attr::OPERATIONAL_ERROR), error);
    }
}

// Clusters derived from a base with no cluster ID of its own (Resource
// Monitoring, Mode Base) are separate instances on one endpoint.
// req: CORE-7.10.6-012
#[test]
fn derived_clusters_without_a_base_id_are_separate() {
    let mut t = setup(
        Device::new()
            .with_resource_monitoring(rm::Config::all(rm::Resource::HepaFilter, Vec::new()))
            .with_resource_monitoring(rm::Config::all(
                rm::Resource::ActivatedCarbonFilter,
                Vec::new(),
            ))
            .with_mode(
                &mb::DISHWASHER,
                mb::Config::new(vec![
                    Mode::new("Normal", 0, &[mb::dishwasher::tag::NORMAL]),
                    Mode::new("Heavy", 1, &[mb::dishwasher::tag::HEAVY]),
                ]),
            )
            .with_mode(
                &mb::LAUNDRY_WASHER,
                mb::Config::new(vec![
                    Mode::new("Normal", 0, &[mb::laundry_washer::tag::NORMAL]),
                    Mode::new("Heavy", 1, &[mb::laundry_washer::tag::HEAVY]),
                ]),
            ),
    );
    let (hepa, carbon) = (rm::HEPA_FILTER, rm::ACTIVATED_CARBON_FILTER);
    assert!(t.report(hepa, rm::attr::CONDITION, u(40)));
    assert_eq!(t.rd(hepa, rm::attr::CONDITION), u(40));
    assert_eq!(t.rd(carbon, rm::attr::CONDITION), u(100));
    assert!(t.report(mb::dishwasher::ID, mb::attr::CURRENT_MODE, u(1)));
    assert_eq!(t.rd(mb::dishwasher::ID, mb::attr::CURRENT_MODE), u(1));
    assert_eq!(t.rd(mb::laundry_washer::ID, mb::attr::CURRENT_MODE), u(0));
    // An Operational State alone is an instance of its own.
    let mut t = setup(Device::new().with_operational_state(os::Config::new()));
    assert!(t.report(os::ID, os::attr::OPERATIONAL_STATE, u(1)));
    assert_eq!(t.rd(os::ID, os::attr::OPERATIONAL_STATE), u(1));
}

// A concentration is never negative: neither a reading nor the range.
// req: APP-2.1.5.1-001, APP-2.1.5.1-004, APP-2.1.5.1-006
#[test]
fn a_concentration_is_not_negative() {
    let mut n = Numeric::new(unit::PPM, 0.0, 0.0);
    (n.min, n.max) = (None, None);
    let mut t = setup(
        Device::new().with_concentration(conc::Config::numeric(substance::CARBON_DIOXIDE, n)),
    );
    let cl = substance::CARBON_DIOXIDE;
    assert!(t.report(cl, conc::attr::MEASURED_VALUE, Value::F32(0.0)));
    assert!(!t.report(cl, conc::attr::MEASURED_VALUE, Value::F32(-0.5)));
    assert!(!t.report(cl, conc::attr::MEASURED_VALUE, Value::Signed(-1)));
    assert_eq!(t.rd(cl, conc::attr::MEASURED_VALUE), Value::F32(0.0));
    let w = World::new(CommissioningFlow::Standard);
    let bad = Numeric::new(unit::PPM, -10.0, 100.0);
    assert!(
        w.node
            .device(Device::new().with_concentration(conc::Config::numeric(substance::OZONE, bad)))
            .is_err()
    );
}
