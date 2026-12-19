//! The provisional parts of Group Key Management (Core 11.2): the
//! GroupcastAdoption attribute and what it changes, and the CacheAndSync
//! security policy with message counter synchronization (Core 4.18).

#![cfg(feature = "provisional")]

mod support;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use support::wire::*;
use support::*;
use weft_im::engine::model::{Cluster, ClusterServer, Endpoint, Invoked, Request};
use weft_im::model::cluster::{
    Classification, ClusterDef, ClusterInstance, CommandDef, InstanceConfig, Response,
};
use weft_im::*;
use weft_message::group::{GroupKey, IANA_MULTICAST};
use weft_message::{Outgoing, ProtocolId, SessionHandle};
use weft_node::clusters::administrator_commissioning as adc;
use weft_node::clusters::group_key_management as gkm;
use weft_node::clusters::groupcast as gc;
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Value};

const COUNTER: u32 = 0xFFF1_FC00;
const KEY: [u8; 16] = [0x5A; 16];
const GROUP: u16 = 0x0101;
const SET: u16 = 0x01A1;
const FEATURE_MAP: u32 = 0xFFFC;
const ATTRIBUTE_LIST: u32 = 0xFFFB;

static BUMP: [CommandDef; 1] = [CommandDef::request(0, "Bump", Response::Status, &[], "M")];
static COUNTER_DEF: ClusterDef = ClusterDef {
    id: COUNTER,
    name: "Counter",
    revision: 1,
    classification: Classification::Application,
    quality: 0,
    features: &[],
    attributes: &[],
    commands: &BUMP,
    events: &[],
};

struct Counter(Arc<AtomicU32>);

impl ClusterServer for Counter {
    fn read(&self, _req: &Request<'_>, _attribute: u32) -> Result<Value, Status> {
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    }

    fn invoke(&mut self, _req: &mut Request<'_>, _command: u32, _fields: &Value) -> Invoked {
        self.0.fetch_add(1, Ordering::SeqCst);
        Invoked::Status(StatusIB::SUCCESS)
    }
}

fn counter_endpoint(w: &mut World) -> (u16, Arc<AtomicU32>) {
    let count = Arc::new(AtomicU32::new(0));
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.insert(
        COUNTER,
        Cluster {
            instance: ClusterInstance::new(&COUNTER_DEF, &InstanceConfig::default(), 0).unwrap(),
            server: Some(Box::new(Counter(count.clone()))),
        },
    );
    let now = w.now;
    (w.node.expose(b"counter", e, now).unwrap(), count)
}

fn list(items: impl IntoIterator<Item = Value>) -> Value {
    Value::Array(items.into_iter().map(Element::anonymous).collect())
}

fn items(v: &Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a.iter().map(|e| e.value.clone()).collect(),
        v => panic!("list: {v:?}"),
    }
}

fn st(r: Option<InvokeResponse>) -> Status {
    status(&r.expect("a response")).status
}

/// A GroupKeySetStruct with one epoch and the given policy.
fn key_set(id: u16, policy: u64, key: [u8; 16]) -> Value {
    fields(&[(
        0,
        fields(&[
            (0, u(id.into())),
            (1, u(policy)),
            (2, b(&key)),
            (3, u(10)),
            (4, Value::Null),
            (5, Value::Null),
            (6, Value::Null),
            (7, Value::Null),
        ]),
    )])
}

fn join(w: &mut World, a: usize, s: SessionHandle, endpoint: u16) -> Status {
    let f = fields(&[
        (0, u(GROUP.into())),
        (1, list([u(endpoint.into())])),
        (2, u(SET.into())),
        // An auxiliary ACL entry lets the group's commands in.
        (4, Value::Bool(true)),
    ]);
    st(w.invoke(a, s, gc::ID, gc::cmd::JOIN_GROUP, f, None))
}

fn adoption(w: &mut World, a: usize, s: SessionHandle) -> Vec<(bool, u64)> {
    let v = w
        .read(a, s, gkm::ID, gkm::attr::GROUPCAST_ADOPTION)
        .unwrap();
    items(&v)
        .iter()
        .map(|e| {
            let adopted = matches!(field(e, 0), Some(Value::Bool(true)));
            let fi = match field(e, 0xFE) {
                Some(Value::Unsigned(n)) => *n,
                _ => panic!("{e:?}"),
            };
            (adopted, fi)
        })
        .collect()
}

fn write_adoption(w: &mut World, a: usize, s: SessionHandle, v: Value) -> Vec<Status> {
    w.write(
        a,
        s,
        AttributePath::new(0, gkm::ID, gkm::attr::GROUPCAST_ADOPTION),
        v,
    )
    .unwrap()
}

fn adopted(on: bool) -> Value {
    list([fields(&[(0, Value::Bool(on))])])
}

fn write_key_map(w: &mut World, a: usize, s: SessionHandle, map: &[(u16, u16)]) -> Vec<Status> {
    let v = list(
        map.iter()
            .map(|(g, k)| fields(&[(1, u((*g).into())), (2, u((*k).into()))])),
    );
    w.write(
        a,
        s,
        AttributePath::new(0, gkm::ID, gkm::attr::GROUP_KEY_MAP),
        v,
    )
    .unwrap()
}

fn len(w: &mut World, a: usize, s: SessionHandle, attribute: u32) -> usize {
    items(&w.read(a, s, gkm::ID, attribute).unwrap()).len()
}

// With the feature the root's Group Key Management has CacheAndSync and
// GroupcastAdoption. A fabric that wrote no entry has none in the list
// and counts as not adopted: GroupKeyMap and GroupTable show its
// memberships. Once it writes GroupcastAdopted true both are empty for
// it, and GroupKeyMap writes fail with INVALID_IN_STATE; another fabric
// is not affected. One entry per fabric at most; the entry survives a
// restart.
// req: CORE-11.2.5.6-001, CORE-11.2.6.1-001, CORE-11.2.6.1-002, CORE-11.2.6.2-001, CORE-11.2.6.5-001, CORE-11.2.6.5-002, CORE-11.2.6.5-003
#[test]
fn groupcast_adoption_hides_the_legacy_views() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (fi, c) = w.commission(a, NODE);
    let (ep, _) = counter_endpoint(&mut w);
    let fm = match w.read(a, c, gkm::ID, FEATURE_MAP).unwrap() {
        Value::Unsigned(n) => n,
        v => panic!("{v:?}"),
    };
    assert_eq!(
        fm,
        u64::from(gkm::feature::GROUPCAST | gkm::feature::CACHE_AND_SYNC)
    );
    let attrs = items(&w.read(a, c, gkm::ID, ATTRIBUTE_LIST).unwrap());
    assert!(attrs.contains(&u(gkm::attr::GROUPCAST_ADOPTION.into())));
    assert_eq!(
        st(w.invoke(
            a,
            c,
            gkm::ID,
            gkm::cmd::KEY_SET_WRITE,
            key_set(SET, 0, KEY),
            None
        )),
        Status::SUCCESS
    );
    assert_eq!(join(&mut w, a, c, ep), Status::SUCCESS);
    // No entry yet: not adopted.
    assert!(adoption(&mut w, a, c).is_empty());
    assert_eq!(len(&mut w, a, c, gkm::attr::GROUP_KEY_MAP), 1);
    assert_eq!(len(&mut w, a, c, gkm::attr::GROUP_TABLE), 1);
    // An explicit false is the same.
    assert_eq!(
        write_adoption(&mut w, a, c, adopted(false)),
        vec![Status::SUCCESS]
    );
    assert_eq!(adoption(&mut w, a, c), vec![(false, u64::from(fi))]);
    assert_eq!(len(&mut w, a, c, gkm::attr::GROUP_KEY_MAP), 1);
    // More than one entry for the fabric is refused.
    let two = list([
        fields(&[(0, Value::Bool(true))]),
        fields(&[(0, Value::Bool(true))]),
    ]);
    let s = write_adoption(&mut w, a, c, two);
    assert!(s.iter().any(|s| *s != Status::SUCCESS), "{s:?}");
    assert_eq!(adoption(&mut w, a, c).len(), 1);
    // Adopted: the legacy views are empty and the map is read-only.
    assert_eq!(
        write_adoption(&mut w, a, c, adopted(true)),
        vec![Status::SUCCESS]
    );
    assert_eq!(adoption(&mut w, a, c), vec![(true, u64::from(fi))]);
    assert_eq!(len(&mut w, a, c, gkm::attr::GROUP_KEY_MAP), 0);
    assert_eq!(len(&mut w, a, c, gkm::attr::GROUP_TABLE), 0);
    assert_eq!(
        write_key_map(&mut w, a, c, &[(GROUP, SET)]),
        vec![Status::INVALID_IN_STATE]
    );
    // The membership itself is untouched.
    let m = items(&w.read(a, c, gc::ID, gc::attr::MEMBERSHIP).unwrap());
    assert_eq!(m.len(), 1);
    // A second fabric has its own entry, or none.
    let r = w
        .invoke_timed(
            a,
            c,
            adc::ID,
            adc::cmd::OPEN_COMMISSIONING_WINDOW,
            ocw_fields(180, 34567890, 1234),
        )
        .unwrap();
    assert_eq!(status(&r), StatusIB::SUCCESS);
    let b2 = w.admin();
    let p = w.pase(b2, 34567890).unwrap();
    let root = OtherRoot::new(&mut w.drbg);
    let f2 = w.add_noc_other(b2, p, &root, NODE + 1);
    assert_ne!(f2, fi);
    assert!(adoption(&mut w, b2, p).is_empty());
    assert_eq!(
        write_key_map(&mut w, b2, p, &[(GROUP, 0x0222)]),
        vec![Status::SUCCESS]
    );
    assert_eq!(len(&mut w, b2, p, gkm::attr::GROUP_KEY_MAP), 1);
    // The entry is kept across a restart.
    let mut w = w.restart();
    assert!(w.node.core().groups.groupcast_adopted(fi));
    // Clearing the entry brings the views back.
    let a = w.admin();
    let mut d = drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).unwrap();
    assert_eq!(
        write_adoption(&mut w, a, c, list([])),
        vec![Status::SUCCESS]
    );
    assert!(adoption(&mut w, a, c).is_empty());
    assert_eq!(len(&mut w, a, c, gkm::attr::GROUP_KEY_MAP), 1);
}

/// Sends an InvokeRequest to the group from admin `a` under `key` with
/// data counter `counter`, as a multicast to the IANA address.
fn groupcast(w: &mut World, a: usize, key: &GroupKey, counter: u32) {
    let req = InvokeRequest {
        suppress_response: true,
        timed_request: false,
        invoke_requests: vec![CommandData {
            path: CommandPath {
                endpoint: None,
                cluster: Some(COUNTER),
                command: Some(0),
            },
            fields: Some(fields(&[])),
            command_ref: None,
        }],
    };
    let payload = req.encode();
    let to = IpAddr::V6(IANA_MULTICAST);
    let ad = &mut w.admins[a];
    let src = ad.node_id;
    ad.sm
        .layer()
        .send_group(
            key,
            src,
            GROUP,
            counter,
            Outgoing {
                protocol: ProtocolId::INTERACTION_MODEL,
                opcode: Opcode::InvokeRequest as u8,
                payload: &payload,
                reliable: false,
            },
            SocketAddr::new(to, 5540),
        )
        .unwrap();
    let from = ad.addr;
    let mut sent = Vec::new();
    while let Some(t) = w.admins[a].sm.poll_transmit() {
        sent.push(t);
    }
    let now = w.now;
    for t in sent {
        w.node.receive_at(&t.data, from, Some(to), now).unwrap();
    }
}

// A key set written with CacheAndSync reads back with it. A group
// command under it from a sender the node has not heard is held: the
// node asks the sender for its counter (MsgCounterSyncReq from the
// node's Node ID, with its Global Group Encrypted Control Message
// Counter, which it keeps across a restart) and runs the command once
// the answer comes. The next command from that sender runs at once.
// req: CORE-11.2.5.4-002, CORE-4.18.4-003, CORE-4.18.5-009, CORE-4.18.5-018
#[test]
fn cache_and_sync_keys_wait_for_the_senders_counter() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (fi, c) = w.commission(a, NODE);
    let (ep, count) = counter_endpoint(&mut w);
    assert_eq!(
        st(w.invoke(
            a,
            c,
            gkm::ID,
            gkm::cmd::KEY_SET_WRITE,
            key_set(SET, 1, KEY),
            None
        )),
        Status::SUCCESS
    );
    let r = w
        .invoke(
            a,
            c,
            gkm::ID,
            gkm::cmd::KEY_SET_READ,
            fields(&[(0, u(SET.into()))]),
            Some(gkm::cmd::KEY_SET_READ_RESPONSE),
        )
        .unwrap();
    let (_, f) = response(&r).unwrap();
    assert_eq!(field(field(&f, 0).unwrap(), 1), Some(&u(1)));
    assert_eq!(join(&mut w, a, c, ep), Status::SUCCESS);
    let cfid = w
        .node
        .core()
        .fabrics
        .get(fi)
        .unwrap()
        .compressed_fabric_id();
    let gk = GroupKey::derive(fi, SET, &KEY, &cfid, vec![GROUP]);
    // The admin sends group messages and answers MCSP for them.
    let admin_id = w.admins[a].node_id;
    {
        let l = w.admins[a].sm.layer();
        l.set_group_keys(vec![gk.clone()]);
        l.set_group_node_ids([(fi, admin_id)]);
        l.set_group_data_counter(Some(0));
    }
    groupcast(&mut w, a, &gk, 700);
    assert_eq!(count.load(Ordering::SeqCst), 0, "held for MCSP");
    // The request goes out within the jitter; the answer releases it.
    w.advance(Duration::from_millis(500));
    assert_eq!(count.load(Ordering::SeqCst), 1);
    let used = w.node.core().group_control_counter.expect("kept");
    groupcast(&mut w, a, &gk, 701);
    assert_eq!(count.load(Ordering::SeqCst), 2, "synchronized");
    // The control counter carries on after a restart.
    w.pump();
    let mut w = w.restart();
    assert_eq!(w.node.core().group_control_counter, Some(used));
    let a = w.admin();
    let mut d = drbg();
    w.admins[a].join_fabric(&mut d);
    let _ = w.case(a, NODE).unwrap();
    let (_, count) = counter_endpoint(&mut w);
    let admin_id = w.admins[a].node_id;
    {
        let l = w.admins[a].sm.layer();
        l.set_group_keys(vec![gk.clone()]);
        l.set_group_node_ids([(fi, admin_id)]);
        l.set_group_data_counter(Some(702));
    }
    // The counter table is not kept, so the sender is unknown again.
    groupcast(&mut w, a, &gk, 703);
    assert_eq!(count.load(Ordering::SeqCst), 0);
    w.advance(Duration::from_millis(500));
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert!(w.node.core().group_control_counter.unwrap() > used);
}

// A factory reset draws a new random Global Group Encrypted Control
// Message Counter, which the message layer then uses and the node keeps.
// req: CORE-4.6.1.3-001
#[test]
fn factory_reset_draws_a_new_group_control_counter() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let _ = w.commission(a, NODE);
    w.pump();
    let before = w.node.sessions().layer().group_control_counter();
    let now = w.now;
    w.node.factory_reset(now).unwrap();
    let after = w.node.sessions().layer().group_control_counter();
    assert_ne!(after, before);
    assert_eq!(w.node.core().group_control_counter, Some(after));
    // Kept across a restart.
    w.pump();
    let w = w.restart();
    assert_eq!(w.node.core().group_control_counter, Some(after));
}
