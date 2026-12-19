//! The Sender feature of the Groupcast cluster (Core 11.27.4.2): groups
//! joined for sending only, and commands the node sends to its groups as
//! group messages (Core 4.16.2).

mod support;

use std::net::{IpAddr, SocketAddr};

use support::wire::*;
use support::*;
use weft_im::*;
use weft_message::Event;
use weft_message::SessionHandle;
use weft_message::group::{GroupKey, per_group_multicast};
use weft_node::clusters::groupcast as gc;
use weft_node::runtime::{Config as NodeConfig, GroupCommand, GroupSendError, MemoryStore};
use weft_onboarding::CommissioningFlow;
use weft_session::SessionEvent;

use weft_tlv::{Element, Value};

const KEY: [u8; 16] = [0x5A; 16];
const GROUP: u16 = 0x0101;
const SET: u16 = 0x01A1;
const FEATURE_MAP: u32 = 0xFFFC;
const ON_OFF: u32 = 0x0006;
const TOGGLE: u32 = 0x02;

fn sender_world(sender: bool) -> (World, usize, u8, SessionHandle) {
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

fn list(items: impl IntoIterator<Item = Value>) -> Value {
    Value::Array(items.into_iter().map(Element::anonymous).collect())
}

fn st(r: Option<InvokeResponse>) -> Status {
    status(&r.expect("a response")).status
}

/// JoinGroup with no endpoints, a new key and the PerGroup address.
fn join_for_sending(w: &mut World, a: usize, c: SessionHandle) -> Status {
    let f = fields(&[
        (0, u(GROUP.into())),
        (1, list([])),
        (2, u(SET.into())),
        (3, b(&KEY)),
        (6, u(1)),
    ]);
    st(w.invoke(a, c, gc::ID, gc::cmd::JOIN_GROUP, f, None))
}

fn toggle(fabric: u8) -> GroupCommand {
    GroupCommand {
        fabric,
        group: GROUP,
        cluster: ON_OFF,
        command: TOGGLE,
        fields: fields(&[]),
    }
}

/// What the admin, holding the group's key, makes of a datagram.
fn admin_receives(w: &mut World, a: usize, fi: u8, t: &weft_message::Transmit) -> Vec<Event> {
    let cfid = w
        .node
        .core()
        .fabrics
        .get(fi)
        .unwrap()
        .compressed_fabric_id();
    let gk = GroupKey::derive(fi, SET, &KEY, &cfid, vec![GROUP]);
    let now = w.now;
    let ad = &mut w.admins[a];
    while ad.sm.poll_event().is_some() {}
    ad.sm.layer().set_group_keys(vec![gk]);
    let from: SocketAddr = "[fe80::1]:5540".parse().unwrap();
    ad.sm.receive_at(&t.data, from, Some(t.to.ip()), now);
    let mut out = Vec::new();
    while let Some(e) = ad.sm.poll_event() {
        if let SessionEvent::Layer(e) = e {
            out.push(e);
        }
    }
    out
}

// A Sender offers the feature, joins a group with no endpoints, keeps the
// membership when no endpoint is left, and does not listen for it; its
// commands go to the group's address, sealed with the group's key and a
// data counter that goes up and survives a restart.
// req: CORE-11.27.4-001, CORE-11.27.7.1-008, CORE-11.27.5.4-003, CORE-11.27.5.4-010, CORE-11.27.7.2-013, CORE-11.27.7.2-014, CORE-4.16.2-001, CORE-4.16.2-003, CORE-4.16.2-004, CORE-4.16.2-005, CORE-4.16.2-006
#[test]
fn a_sender_sends_to_its_groups() {
    let (mut w, a, fi, c) = sender_world(true);
    let fm = w.read(a, c, gc::ID, FEATURE_MAP).unwrap();
    assert_eq!(
        fm,
        u(u64::from(
            gc::feature::LISTENER | gc::feature::SENDER | gc::feature::PER_GROUP
        ))
    );
    // Not a member yet.
    assert_eq!(
        w.node.send_group_command(&toggle(fi), w.now),
        Err(GroupSendError::NotMember)
    );
    assert_eq!(join_for_sending(&mut w, a, c), Status::SUCCESS);
    let m = w.read(a, c, gc::ID, gc::attr::MEMBERSHIP).unwrap();
    let Value::Array(entries) = &m else {
        panic!("{m:?}")
    };
    assert_eq!(entries.len(), 1);
    assert_eq!(field(&entries[0].value, 1), Some(&list([])));
    assert!(w.node.multicast_addresses().is_empty(), "not listening");
    // Taking away an endpoint it never had leaves the membership.
    let leave = fields(&[(0, u(GROUP.into())), (1, list([u(5)]))]);
    let r = w.invoke(a, c, gc::ID, gc::cmd::LEAVE_GROUP, leave, Some(0x01));
    assert!(r.is_some());
    let m = w.read(a, c, gc::ID, gc::attr::MEMBERSHIP).unwrap();
    assert!(matches!(&m, Value::Array(e) if e.len() == 1), "{m:?}");

    let fabric_id = w.node.core().fabrics.get(fi).unwrap().fabric_id;
    let to = w.node.send_group_command(&toggle(fi), w.now).unwrap();
    let group_addr = per_group_multicast(fabric_id, GROUP);
    assert_eq!(to, SocketAddr::new(IpAddr::V6(group_addr), 5540));
    let t = w.node.poll_transmit().expect("a datagram");
    assert_eq!(t.to, to);
    let first = w.node.core().group_data_counter.expect("a counter");
    let ev = admin_receives(&mut w, a, fi, &t);
    let g = ev
        .iter()
        .find_map(|e| match e {
            Event::GroupMessage(g) => Some(g.clone()),
            _ => None,
        })
        .expect("the admin decrypts it");
    assert_eq!(g.source_node_id, NODE);
    assert_eq!(g.group_id, GROUP);
    assert_eq!(g.key_set_id, SET);
    assert!(!g.control);
    let Message::InvokeRequest(req) = Message::decode(Opcode::InvokeRequest, &g.payload).unwrap()
    else {
        panic!("an InvokeRequest")
    };
    assert!(req.suppress_response);
    assert_eq!(req.invoke_requests.len(), 1);
    let p = &req.invoke_requests[0].path;
    assert_eq!(
        (p.endpoint, p.cluster, p.command),
        (None, Some(ON_OFF), Some(TOGGLE))
    );
    // The next message has the next counter value.
    w.node.send_group_command(&toggle(fi), w.now).unwrap();
    let _ = w.node.poll_transmit().unwrap();
    assert_eq!(
        w.node.core().group_data_counter,
        Some(first.wrapping_add(1))
    );
    w.pump();
    let w = w.restart();
    assert_eq!(
        w.node.core().group_data_counter,
        Some(first.wrapping_add(1))
    );
}

// A node that does not send has no Sender feature, refuses a membership
// with no endpoints and sends nothing.
// req: CORE-11.27.4-001, CORE-11.27.7.1-022
#[test]
fn a_listener_only_does_not_send() {
    let (mut w, a, fi, c) = sender_world(false);
    let fm = w.read(a, c, gc::ID, FEATURE_MAP).unwrap();
    assert_eq!(fm, u(u64::from(gc::FEATURE_MAP)));
    assert_eq!(join_for_sending(&mut w, a, c), Status::CONSTRAINT_ERROR);
    assert_eq!(
        w.node.send_group_command(&toggle(fi), w.now),
        Err(GroupSendError::NotSender)
    );
}
