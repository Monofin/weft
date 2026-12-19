//! Sender testing of the Groupcast cluster (Core 11.27.7.6,
//! EnableSenderTesting), which is provisional: each groupcast message the
//! node prepares for the fabric under test is reported once the
//! application has tried to send it.

#![cfg(feature = "provisional")]

mod support;

use std::net::Ipv6Addr;
use std::time::Duration;

use support::wire::*;
use support::*;
use weft_im::*;
use weft_message::SessionHandle;
use weft_message::group::per_group_multicast;
use weft_node::clusters::groupcast as gc;
use weft_node::runtime::{Config as NodeConfig, GroupCommand, MemoryStore};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Value};

const KEY: [u8; 16] = [0x5A; 16];
const GROUP: u16 = 0x0101;
const SET: u16 = 0x01A1;

fn world(sender: bool) -> (World, usize, u8, SessionHandle) {
    let mut cfg = NodeConfig::new("eth0");
    cfg.groupcast_sender = sender;
    let mut w = World::configured(
        CommissioningFlow::Standard,
        cfg,
        MemoryStore::default(),
        std::time::Instant::now(),
    );
    let a = w.admin();
    let (fi, c) = w.commission(a, NODE);
    (w, a, fi, c)
}

fn st(r: Option<InvokeResponse>) -> Status {
    status(&r.expect("a response")).status
}

fn testing(w: &mut World, a: usize, c: SessionHandle, op: u64, secs: u64) -> Status {
    let f = fields(&[(0, u(op)), (1, u(secs))]);
    st(w.invoke(a, c, gc::ID, gc::cmd::GROUPCAST_TESTING, f, None))
}

fn events(w: &World) -> Vec<Value> {
    w.node
        .engine
        .events
        .records()
        .filter(|r| r.cluster == gc::ID && r.event == gc::event::GROUPCAST_TESTING)
        .map(|r| r.data.clone())
        .collect()
}

fn command(fabric: u8) -> GroupCommand {
    GroupCommand {
        fabric,
        group: GROUP,
        cluster: 0x0006,
        command: 0x02,
        fields: fields(&[]),
    }
}

// EnableSenderTesting reports each prepared groupcast message of the
// fabric under test once its transmission is known: source and group
// addresses, the GroupID, and Success or SendFailure. Nothing is reported
// once testing is disabled or has run its time.
// req: CORE-11.27.7.6-010, CORE-11.27.7.6-011, CORE-11.27.7.6-004, CORE-11.27.7.6-005, CORE-11.27.8.1-001
#[test]
fn sender_testing_reports_sent_messages() {
    let (mut w, a, fi, c) = world(true);
    let join = fields(&[
        (0, u(GROUP.into())),
        (1, Value::Array(Vec::<Element>::new())),
        (2, u(SET.into())),
        (3, b(&KEY)),
        (6, u(1)),
    ]);
    assert_eq!(
        st(w.invoke(a, c, gc::ID, gc::cmd::JOIN_GROUP, join, None)),
        Status::SUCCESS
    );
    assert_eq!(testing(&mut w, a, c, 2, 30), Status::SUCCESS);
    assert_eq!(w.node.core().fabric_under_test(), fi);
    assert_eq!(w.node.core().sender_under_test(), fi);
    assert_eq!(w.node.core().listener_under_test(), 0);
    let fabric_id = w.node.core().fabrics.get(fi).unwrap().fabric_id;
    let dest = per_group_multicast(fabric_id, GROUP);
    let src: Ipv6Addr = "fd00::10".parse().unwrap();

    w.node.send_group_command(&command(fi), w.now).unwrap();
    let t = w.node.poll_transmit().unwrap();
    assert!(events(&w).is_empty(), "reported once sent");
    w.node.group_transmit_done(&t, Some(src), true, w.now);
    // Reported once only.
    w.node.group_transmit_done(&t, Some(src), true, w.now);
    let ev = events(&w);
    assert_eq!(ev.len(), 1, "{ev:?}");
    let e = &ev[0];
    assert_eq!(field(e, 0), Some(&b(&src.octets())));
    assert_eq!(field(e, 1), Some(&b(&dest.octets())));
    assert_eq!(field(e, 2), Some(&u(GROUP.into())));
    assert_eq!(field(e, 3), None);
    assert_eq!(field(e, 7), Some(&u(0)), "Success");

    w.node.send_group_command(&command(fi), w.now).unwrap();
    let t = w.node.poll_transmit().unwrap();
    w.node.group_transmit_done(&t, None, false, w.now);
    let ev = events(&w);
    assert_eq!(ev.len(), 2);
    assert_eq!(field(&ev[1], 0), None);
    assert_eq!(field(&ev[1], 7), Some(&u(5)), "SendFailure");

    // DisableTesting from the same fabric ends it.
    assert_eq!(testing(&mut w, a, c, 0, 30), Status::SUCCESS);
    assert_eq!(w.node.core().fabric_under_test(), 0);
    w.node.send_group_command(&command(fi), w.now).unwrap();
    let t = w.node.poll_transmit().unwrap();
    w.node.group_transmit_done(&t, Some(src), true, w.now);
    assert_eq!(events(&w).len(), 2);

    // Testing ends when its time has run, with a message still pending.
    assert_eq!(testing(&mut w, a, c, 2, 10), Status::SUCCESS);
    w.node.send_group_command(&command(fi), w.now).unwrap();
    let t = w.node.poll_transmit().unwrap();
    w.advance(Duration::from_secs(11));
    assert_eq!(w.node.core().fabric_under_test(), 0);
    w.node.group_transmit_done(&t, Some(src), true, w.now);
    assert_eq!(events(&w).len(), 2);
}

// Sender testing belongs to a Sender: a node that only listens refuses
// the value, and listener testing does not report sent messages.
// req: CORE-11.27.7.6-003, CORE-11.27.7.6-010
#[test]
fn sender_testing_needs_a_sender() {
    let (mut w, a, _, c) = world(false);
    assert_eq!(testing(&mut w, a, c, 2, 30), Status::CONSTRAINT_ERROR);
    assert_eq!(w.node.core().fabric_under_test(), 0);
    let (mut w, a, fi, c) = world(true);
    let join = fields(&[
        (0, u(GROUP.into())),
        (1, Value::Array(Vec::<Element>::new())),
        (2, u(SET.into())),
        (3, b(&KEY)),
    ]);
    assert_eq!(
        st(w.invoke(a, c, gc::ID, gc::cmd::JOIN_GROUP, join, None)),
        Status::SUCCESS
    );
    assert_eq!(testing(&mut w, a, c, 1, 30), Status::SUCCESS);
    w.node.send_group_command(&command(fi), w.now).unwrap();
    let t = w.node.poll_transmit().unwrap();
    w.node.group_transmit_done(&t, None, true, w.now);
    assert!(events(&w).is_empty());
}
