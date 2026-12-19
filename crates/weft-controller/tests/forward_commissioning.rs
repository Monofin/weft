//! Forward commissioning between Fabric Synchronizing Administrators
//! (Core 12.6.3.1, 12.6.8.4): a Weft commissioner takes the Manual Pairing
//! Code another ecosystem's Aggregator gives and commissions it onto its
//! own fabric with the concurrent connection flow.

mod support;

use std::time::Duration;

use support::fake::{Fake, Side};
use support::*;
use weft_controller::commissioner::{Event, Target};
use weft_controller::commissioning::{Commissioning, Input, Output, Reason, Step};
use weft_controller::discovery::Filter;
use weft_controller::guide::{Pasted, paste};
use weft_controller::ids::general_commissioning as gc;
use weft_im::engine::model::Endpoint;
use weft_node::clusters::commissioner_control::Config as CcConfig;
use weft_onboarding::{
    Capabilities, CommissioningFlow, Discriminator, Extensions, Passcode, Payload,
};
use weft_tlv::Value;

/// The node's onboarding payload, as its own interface would show it.
fn payload() -> Payload {
    Payload {
        vendor_id: 0xFFF1,
        product_id: 0x8000,
        flow: CommissioningFlow::Standard,
        capabilities: Capabilities::ON_NETWORK,
        discriminator: Discriminator::new(DISCRIMINATOR).unwrap(),
        passcode: Passcode::new(PASSCODE).unwrap(),
        extensions: Extensions::default(),
    }
}

// The other ecosystem's Aggregator (a Weft node with the Fabric
// Synchronization condition and Commissioner Control) hands over its
// Manual Pairing Code; the commissioner takes it as the user pasted it,
// asks for the concurrent connection flow only, and commissions the
// Aggregator onto its own fabric.
// req: CORE-12.6.8.4-005, CORE-12.6.8.4-006, CORE-12.6.3.1-001
#[test]
fn an_aggregator_is_commissioned_from_its_pairing_code() {
    let mut w = World::new();
    let now = w.now;
    let mut e = Endpoint {
        device_types: vec![(0x000E, 2)],
        full_family: true,
        ..Default::default()
    };
    e.conditions.insert("FabricSynchronization".into());
    let cc = w.node.commissioner_control(CcConfig::default()).unwrap();
    e.clusters
        .insert(weft_node::clusters::commissioner_control::ID, cc);
    w.node.expose(b"agg", e, now).unwrap();

    let code = weft_onboarding::ManualCode::from_payload(&payload()).encode();
    let shown = format!("{}-{}-{}", &code[..4], &code[4..7], &code[7..]);
    let Ok(Pasted::Manual(m)) = paste(&shown) else {
        panic!("not a code")
    };
    let mut p = w.c().params(ADMIN_VENDOR);
    p.concurrent_only = true;
    let passcode = m.passcode.value();
    assert!(
        w.c()
            .commission(Target::Discover(Filter::from_manual(&m)), passcode, p, now)
    );
    let Some(Event::Done(r)) = w.until(0, Duration::from_secs(120), is_done) else {
        panic!("no outcome")
    };
    let c = (*r).expect("commissioned");
    assert!(c.concurrent, "the concurrent connection flow");
    let fabric = w.c().fabric_id();
    assert_eq!(c.fabric_id, fabric);
    assert!(
        w.node.core().fabrics.iter().any(|f| f.fabric_id == fabric),
        "on the commissioner's own fabric"
    );
}

// A commissionee without concurrent connection is refused when only that
// flow will do, before any credentials go in.
// req: CORE-12.6.8.4-006
#[test]
fn only_the_concurrent_flow_when_asked() {
    let mut s = Side::new();
    let mut dev = Fake::new();
    dev.set(
        0,
        gc::ID,
        gc::SUPPORTS_CONCURRENT_CONNECTION,
        Value::Bool(false),
    );
    let mut p = s.params();
    p.concurrent_only = true;
    let mut f = Commissioning::new(p);
    let Output::Done(r) = s.run(&mut f, &mut dev, Input::Start) else {
        panic!()
    };
    let fail = (*r).unwrap_err();
    assert_eq!(
        (fail.step, fail.reason),
        (Step::ReadInfo, Reason::NotConcurrent)
    );
    assert!(
        !dev.commands()
            .iter()
            .any(|c| c.2 == weft_controller::ids::operational_credentials::ADD_NOC),
        "no credentials installed"
    );
}
