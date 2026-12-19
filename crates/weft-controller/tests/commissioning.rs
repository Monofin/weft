//! Commissioning a Weft node end to end, in process.

mod support;

use std::time::Duration;

use support::*;
use weft_controller::commissioner::{Event, Target};
use weft_controller::discovery::{Discriminator, Filter};

fn filter() -> Filter {
    Filter {
        discriminator: Discriminator::Long(DISCRIMINATOR),
        vendor_product: Some((0xFFF1, 0x8000)),
    }
}

// req: CORE-5.5-017, CORE-5.4.1.4-001, CORE-5.4.3-005, CORE-5.4.3.3-001, CORE-6.2.3-001, CORE-6.2.3-003, CORE-6.2.3-005, CORE-6.4.6.1-002, CORE-5.7.1-001
#[test]
fn commissions_a_discovered_node() {
    let mut w = World::new();
    let now = w.now;
    let p = w.c().params(ADMIN_VENDOR);
    assert!(
        w.c()
            .commission(Target::Discover(filter()), PASSCODE, p, now)
    );
    let e = w.until(0, Duration::from_secs(120), is_done).expect("done");
    let Event::Done(r) = e else { panic!() };
    let c = match *r {
        Ok(c) => c,
        Err(f) => panic!("failed: {f:?}"),
    };
    assert_eq!(c.fabric_id, w.admins[0].fabric_id());
    assert!(c.attestation.attested());
}

/// Commissions the node in `w` by discovery and returns the outcome.
fn commission(
    w: &mut World,
    p: weft_controller::commissioning::Params,
) -> weft_controller::commissioning::Commissioned {
    let now = w.now;
    assert!(
        w.c()
            .commission(Target::Discover(filter()), PASSCODE, p, now)
    );
    let Some(Event::Done(r)) = w.until(0, Duration::from_secs(120), is_done) else {
        panic!("no outcome")
    };
    match *r {
        Ok(c) => c,
        Err(f) => panic!("failed: {f:?}"),
    }
}

// req: CORE-5.5-037, CORE-6.4.3-004, CORE-5.5-048
#[test]
fn the_node_ends_up_on_the_fabric_with_an_administrator() {
    let mut w = World::new();
    let p = w.c().params(ADMIN_VENDOR);
    let c = commission(&mut w, p);
    let admin = w.admins[0].node_id();
    let core = w.node.core();
    let f = core.fabrics.get(c.fabric_index).expect("fabric");
    assert_eq!(f.fabric_id, c.fabric_id);
    assert_eq!(f.node_id, c.node_id);
    assert_eq!(f.vendor_id, ADMIN_VENDOR);
    assert!(!core.fail_safe_armed());
    assert_ne!(admin, c.node_id);
}

// req: CORE-5.5-046, CORE-5.5-047
#[test]
fn reaches_the_node_again_by_operational_discovery() {
    use weft_controller::commissioning::{Reply, Request};
    use weft_im::{AttributePath, AttributeReport};
    let mut w = World::new();
    let p = w.c().params(ADMIN_VENDOR);
    let c = commission(&mut w, p);
    let now = w.now;
    w.c().connect(c.node_id, now);
    let Some(Event::Connected { node_id, session }) = w.until(0, Duration::from_secs(30), |e| {
        matches!(e, Event::Connected { .. } | Event::ConnectFailed { .. })
    }) else {
        panic!("not connected")
    };
    assert_eq!(node_id, c.node_id);
    let now = w.now;
    // Basic Information VendorID.
    let i = w
        .c()
        .request(
            session,
            Request::Read(vec![AttributePath::new(0, 0x0028, 2)]),
            now,
        )
        .unwrap();
    let Some(Event::Reply(j, Reply::Read(r))) = w.until(0, Duration::from_secs(30), |e| {
        matches!(e, Event::Reply(..))
    }) else {
        panic!("no reply")
    };
    assert_eq!(i, j);
    let [AttributeReport::Data(d)] = &r[..] else {
        panic!("{r:?}")
    };
    assert_eq!(d.data, weft_tlv::Value::Unsigned(0xFFF1));
}

// req: CORE-5.5.1-004
#[test]
fn a_silent_commissionee_gets_thirty_seconds() {
    let mut w = World::new();
    let now = w.now;
    let p = w.c().params(ADMIN_VENDOR);
    assert!(
        w.c()
            .commission(Target::Discover(filter()), PASSCODE, p, now)
    );
    // Nothing reaches the node once its fail-safe is armed.
    w.cut_when_armed = true;
    while !w.cut_to_node {
        w.advance(Duration::from_millis(1));
    }
    let cut = w.now;
    let Some(Event::Done(r)) = w.until(0, Duration::from_secs(120), is_done) else {
        panic!("no outcome")
    };
    assert!(r.is_err());
    let waited = w.now - cut;
    assert!(
        waited >= Duration::from_secs(30),
        "gave up after {waited:?}: {:?}",
        r.as_ref().as_ref().err()
    );
}
