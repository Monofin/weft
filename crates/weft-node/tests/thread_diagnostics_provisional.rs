//! The provisional ExtAddress and Rloc16 attributes of Thread Network
//! Diagnostics (Core 11.14.6.64, 11.14.6.65).

#![cfg(feature = "provisional")]

mod support;

use support::wire::*;
use support::{NODE, u};
use weft_message::SessionHandle;
use weft_node::app::Device;
use weft_node::app::thread_network_diagnostics::{self as diag, Config, attr};
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

fn setup() -> (World, usize, SessionHandle, u16) {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let d = Device::new().with_thread_network_diagnostics(Config::default());
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"radio", e, now).unwrap();
    (w, a, c, n)
}

// Both attributes are null until the radio knows them; the radio's
// values show as they are reported, a null again means unknown or
// detached, and values outside the types are refused.
// req: CORE-11.14.6.64-001, CORE-11.14.6.64-002, CORE-11.14.6.65-001, CORE-11.14.6.65-002
#[test]
fn ext_address_and_rloc16_follow_the_radio() {
    let (mut w, a, c, n) = setup();
    let rd = |w: &mut World, id| w.read_at(a, c, n, diag::ID, id).unwrap();
    let list = rd(&mut w, 0xFFFB);
    let Value::Array(l) = list else { panic!() };
    let ids: Vec<_> = l.into_iter().map(|e| e.value).collect();
    assert!(ids.contains(&u(0x3F)) && ids.contains(&u(0x40)));
    assert_eq!(rd(&mut w, attr::EXT_ADDRESS), Value::Null);
    assert_eq!(rd(&mut w, attr::RLOC16), Value::Null);
    let rep = |w: &mut World, id, v| {
        let now = w.now;
        w.node
            .report_attribute(b"radio", diag::ID, id, v, now)
            .is_ok()
    };
    assert!(rep(&mut w, attr::EXT_ADDRESS, u(0x0011_2233_AABB_CCDD)));
    assert!(rep(&mut w, attr::RLOC16, u(0x44AA)));
    assert_eq!(rd(&mut w, attr::EXT_ADDRESS), u(0x0011_2233_AABB_CCDD));
    assert_eq!(rd(&mut w, attr::RLOC16), u(0x44AA));
    assert!(!rep(&mut w, attr::RLOC16, u(0x1_0000)));
    assert!(!rep(&mut w, attr::EXT_ADDRESS, Value::Signed(-1)));
    assert!(rep(&mut w, attr::RLOC16, Value::Null));
    assert_eq!(rd(&mut w, attr::RLOC16), Value::Null);
    assert_eq!(rd(&mut w, attr::EXT_ADDRESS), u(0x0011_2233_AABB_CCDD));
}
