//! Groups end to end: Group Key Management (Core 11.2), Groupcast
//! (Core 11.27), the Groups cluster (App 1.3), group messages (Core 4.16
//! to 4.18) and the AuxiliaryACL entries Groupcast generates (Core
//! 9.10.4.3, 11.27.10).

mod support;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use support::wire::*;
use support::*;
use weft_im::clusters::{access_control as ac, descriptor};
use weft_im::engine::model::{Cluster, ClusterServer, Endpoint, Invoked, Request};
use weft_im::model::cluster::{
    Classification, ClusterDef, ClusterInstance, CommandDef, InstanceConfig, Response,
};
use weft_im::*;
use weft_message::group::{GroupKey, IANA_MULTICAST, per_group_multicast};
use weft_message::{Outgoing, ProtocolId, SessionHandle};
use weft_node::clusters::administrator_commissioning as adc;
use weft_node::clusters::group_key_management as gkm;
use weft_node::clusters::groupcast as gc;
use weft_node::clusters::groups as gr;
use weft_node::clusters::operational_credentials as oc;
use weft_node::groups::{GroupLimits, MAX_START_TIME};
use weft_node::runtime::{Config as NodeConfig, ExposeError, Node};
use weft_onboarding::CommissioningFlow;
use weft_session::fabric::operational_group_key;
use weft_tlv::{Element, Value};

/// A device type of its own for each endpoint, so siblings need no tags.
fn device() -> (u32, u16) {
    static NEXT: AtomicU32 = AtomicU32::new(0xFFF1_0001);
    (NEXT.fetch_add(1, Ordering::SeqCst), 1)
}
const IDENTIFY: u32 = 0x0003;
const COUNTER: u32 = 0xFFF1_FC00;
const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const KEY: [u8; 16] = [0x5A; 16];
const KEY2: [u8; 16] = [0x3C; 16];
const GROUP: u16 = 0x0101;
const SET: u16 = 0x01A1;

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
static IDENTIFY_DEF: ClusterDef = ClusterDef {
    id: IDENTIFY,
    name: "Identify",
    revision: 6,
    classification: Classification::Utility,
    quality: 0,
    features: &[],
    attributes: &[],
    commands: &[],
    events: &[],
};

/// Counts the commands it is sent.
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

fn plain(def: &'static ClusterDef) -> Cluster {
    Cluster {
        instance: ClusterInstance::new(def, &InstanceConfig::default(), 0).unwrap(),
        server: None,
    }
}

/// An endpoint with Identify, Groups (with names) and the counter.
struct Light {
    endpoint: u16,
    count: Arc<AtomicU32>,
    identifying: Arc<AtomicBool>,
}

fn light(w: &mut World, key: &[u8], groups: bool) -> Result<Light, ExposeError> {
    let count = Arc::new(AtomicU32::new(0));
    let identifying = Arc::new(AtomicBool::new(false));
    let mut e = Endpoint {
        device_types: vec![device()],
        ..Default::default()
    };
    e.clusters.insert(IDENTIFY, plain(&IDENTIFY_DEF));
    e.clusters.insert(
        COUNTER,
        Cluster {
            instance: ClusterInstance::new(&COUNTER_DEF, &InstanceConfig::default(), 0).unwrap(),
            server: Some(Box::new(Counter(count.clone()))),
        },
    );
    if groups {
        let i = identifying.clone();
        e.clusters.insert(
            gr::ID,
            w.node
                .groups_cluster(true, Arc::new(move || i.load(Ordering::SeqCst))),
        );
    }
    let now = w.now;
    let endpoint = w.node.expose(key, e, now)?;
    Ok(Light {
        endpoint,
        count,
        identifying,
    })
}

fn setup() -> (World, usize, u8, SessionHandle, Light) {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (fi, c) = w.commission(a, NODE);
    let l = light(&mut w, b"lamp", true).unwrap();
    (w, a, fi, c, l)
}

fn list(items: impl IntoIterator<Item = Value>) -> Value {
    Value::Array(items.into_iter().map(Element::anonymous).collect())
}

fn ids(v: &[u16]) -> Value {
    list(v.iter().map(|x| u(u64::from(*x))))
}

fn items(v: &Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a.iter().map(|e| e.value.clone()).collect(),
        v => panic!("list: {v:?}"),
    }
}

fn uint(v: Option<&Value>) -> u64 {
    match v {
        Some(Value::Unsigned(n)) => *n,
        v => panic!("unsigned: {v:?}"),
    }
}

fn st(r: Option<InvokeResponse>) -> Status {
    status(&r.expect("a response")).status
}

/// A GroupKeySetStruct.
fn key_set(id: u16, epochs: &[(Option<[u8; 16]>, Option<u64>)]) -> Value {
    let mut m = vec![(0, u(id.into())), (1, u(0))];
    for i in 0..3u8 {
        let (k, t) = epochs.get(usize::from(i)).copied().unwrap_or((None, None));
        m.push((2 + 2 * i, k.map_or(Value::Null, |k| b(&k))));
        m.push((3 + 2 * i, t.map_or(Value::Null, u)));
    }
    fields(&[(0, fields(&m))])
}

fn key_set_write(w: &mut World, a: usize, s: SessionHandle, v: Value) -> Status {
    st(w.invoke(a, s, gkm::ID, gkm::cmd::KEY_SET_WRITE, v, None))
}

#[allow(clippy::too_many_arguments)]
fn join(
    w: &mut World,
    a: usize,
    s: SessionHandle,
    group: u16,
    endpoints: &[u16],
    set: u16,
    key: Option<[u8; 16]>,
    aux: Option<bool>,
    mcast: Option<u64>,
) -> Status {
    let mut f = vec![
        (0, u(group.into())),
        (1, ids(endpoints)),
        (2, u(set.into())),
    ];
    if let Some(k) = key {
        f.push((3, b(&k)));
    }
    if let Some(x) = aux {
        f.push((4, Value::Bool(x)));
    }
    if let Some(p) = mcast {
        f.push((6, u(p)));
    }
    st(w.invoke(a, s, gc::ID, gc::cmd::JOIN_GROUP, fields(&f), None))
}

fn groups_cmd(
    w: &mut World,
    a: usize,
    s: SessionHandle,
    ep: u16,
    cmd: u32,
    f: Value,
    resp: Option<u32>,
) -> (Status, Value) {
    let r = w.invoke_at(a, s, ep, gr::ID, cmd, f, resp).unwrap();
    match response(&r) {
        Ok((_, v)) => {
            let s = field(&v, 0).map_or(Status::SUCCESS, |x| Status(uint(Some(x)) as u8));
            (s, v)
        }
        Err(s) => (s.status, Value::Null),
    }
}

fn add_group(w: &mut World, a: usize, s: SessionHandle, ep: u16, g: u16, name: &str) -> Status {
    let (s, v) = groups_cmd(
        w,
        a,
        s,
        ep,
        gr::cmd::ADD_GROUP,
        fields(&[(0, u(g.into())), (1, Value::Utf8(name.into()))]),
        Some(gr::cmd::ADD_GROUP_RESPONSE),
    );
    assert_eq!(uint(field(&v, 1)), u64::from(g));
    s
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

/// The fabric's (GroupID, Endpoints, KeySetID, HasAuxiliaryACL,
/// McastAddrPolicy) memberships, as read.
fn memberships(w: &mut World, a: usize, s: SessionHandle) -> Vec<(u16, Vec<u16>, u16, bool, u64)> {
    let v = w.read(a, s, gc::ID, gc::attr::MEMBERSHIP).unwrap();
    items(&v)
        .iter()
        .map(|m| {
            let eps = field(m, 1)
                .map(|e| items(e).iter().map(|x| uint(Some(x)) as u16).collect())
                .unwrap_or_default();
            let aux = matches!(field(m, 3), Some(Value::Bool(true)));
            (
                uint(field(m, 0)) as u16,
                eps,
                uint(field(m, 2)) as u16,
                aux,
                uint(field(m, 4)),
            )
        })
        .collect()
}

/// The fabric's GroupTable as (GroupId, Endpoints, GroupName).
fn group_table(w: &mut World, a: usize, s: SessionHandle) -> Vec<(u16, Vec<u16>, String)> {
    let v = w.read(a, s, gkm::ID, gkm::attr::GROUP_TABLE).unwrap();
    items(&v)
        .iter()
        .map(|m| {
            let eps = items(field(m, 2).unwrap())
                .iter()
                .map(|x| uint(Some(x)) as u16)
                .collect();
            let name = match field(m, 3) {
                Some(Value::Utf8(n)) => n.clone(),
                _ => String::new(),
            };
            (uint(field(m, 1)) as u16, eps, name)
        })
        .collect()
}

fn key_map(w: &mut World, a: usize, s: SessionHandle) -> Vec<(u16, u16)> {
    let v = w.read(a, s, gkm::ID, gkm::attr::GROUP_KEY_MAP).unwrap();
    items(&v)
        .iter()
        .map(|m| (uint(field(m, 1)) as u16, uint(field(m, 2)) as u16))
        .collect()
}

/// The records of one event of the root endpoint.
fn events(w: &World, cluster: u32, event: u32) -> Vec<Value> {
    w.node
        .engine
        .events
        .records()
        .filter(|r| r.cluster == cluster && r.event == event)
        .map(|r| r.data.clone())
        .collect()
}

fn cfid(w: &World, fi: u8) -> [u8; 8] {
    w.node
        .core()
        .fabrics
        .get(fi)
        .unwrap()
        .compressed_fabric_id()
}

/// An InvokeRequest to every endpoint of the group, sent by admin `a` as
/// a group message under `key` with message counter `counter`, delivered
/// to the node as sent to `to`. What the node sends back.
#[allow(clippy::too_many_arguments)]
fn groupcast(
    w: &mut World,
    a: usize,
    key: &GroupKey,
    group: u16,
    counter: u32,
    cluster: u32,
    command: u32,
    f: Value,
    to: IpAddr,
) -> Vec<weft_message::Transmit> {
    let req = InvokeRequest {
        suppress_response: true,
        timed_request: false,
        invoke_requests: vec![CommandData {
            path: CommandPath {
                endpoint: None,
                cluster: Some(cluster),
                command: Some(command),
            },
            fields: Some(f),
            command_ref: None,
        }],
    };
    let payload = req.encode();
    let ad = &mut w.admins[a];
    let src = ad.node_id;
    ad.sm
        .layer()
        .send_group(
            key,
            src,
            group,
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
    let mut back = Vec::new();
    while let Some(t) = w.node.poll_transmit() {
        back.push(t);
    }
    back
}

fn iana() -> IpAddr {
    IpAddr::V6(IANA_MULTICAST)
}

// The root endpoint carries Group Key Management with the Groupcast
// feature, Groupcast as a Listener with PerGroup addresses, and Access
// Control with auxiliary entries; the limits meet the minima.
// req: DEV-2.1.5-T019, CORE-11.2.1-001, CORE-11.2.4-001, CORE-11.2.4.2-001, CORE-11.2.6.3-001, CORE-11.2.6.3-002, CORE-2.12.2-003, CORE-11.2.6.4-002, CORE-2.11.1.2-001, CORE-2.11.1.2-004, CORE-2.11.1.2-008, CORE-2.11.1.2-011, CORE-11.27.1-001, CORE-11.27.4-001, CORE-11.27.6.2-001, CORE-11.27.6.3-001, CORE-11.27.6.3-003, CORE-11.27.6.3-004, CORE-11.27.6.5-003, APP-1.3.1-001, APP-1.3.4-001, APP-1.3.6.1-001, APP-1.3.6.1-002, CORE-2.12.1-002, APP-1.3-002
#[test]
fn the_root_offers_groups() {
    let (mut w, a, _, c, l) = setup();
    let servers = items(
        &w.read(a, c, descriptor::ID, descriptor::attr::SERVER_LIST)
            .unwrap(),
    );
    assert!(servers.contains(&u(gkm::ID.into())));
    assert!(servers.contains(&u(gc::ID.into())));
    let r = |w: &mut World, cl, at| uint(Some(&w.read(a, c, cl, at).unwrap()));
    assert_eq!(r(&mut w, gkm::ID, CLUSTER_REVISION), 4);
    // With the provisional feature, CacheAndSync too.
    let cs = if cfg!(feature = "provisional") {
        gkm::feature::CACHE_AND_SYNC
    } else {
        0
    };
    assert_eq!(
        r(&mut w, gkm::ID, FEATURE_MAP),
        u64::from(gkm::feature::GROUPCAST | cs)
    );
    assert_eq!(r(&mut w, gkm::ID, gkm::attr::MAX_GROUPS_PER_FABRIC), 0);
    let keys = r(&mut w, gkm::ID, gkm::attr::MAX_GROUP_KEYS_PER_FABRIC);
    assert!(keys >= 4, "{keys}");
    assert_eq!(r(&mut w, gc::ID, CLUSTER_REVISION), 1);
    assert_eq!(
        r(&mut w, gc::ID, FEATURE_MAP),
        u64::from(gc::feature::LISTENER | gc::feature::PER_GROUP)
    );
    let max = r(&mut w, gc::ID, gc::attr::MAX_MEMBERSHIP_COUNT);
    let mcast = r(&mut w, gc::ID, gc::attr::MAX_MCAST_ADDR_COUNT);
    assert!(max >= 10);
    assert_eq!(mcast, max, "MaxMcastAddrCount = MaxMembershipCount");
    assert_eq!(r(&mut w, gc::ID, gc::attr::USED_MCAST_ADDR_COUNT), 0);
    assert_eq!(r(&mut w, gc::ID, gc::attr::FABRIC_UNDER_TEST), 0);
    assert_ne!(
        r(&mut w, ac::ID, FEATURE_MAP) & u64::from(ac::feature::AUXILIARY),
        0
    );
    // The Groups cluster of the light.
    let ep = l.endpoint;
    let r = |w: &mut World, at| uint(Some(&w.read_at(a, c, ep, gr::ID, at).unwrap()));
    assert_eq!(r(&mut w, CLUSTER_REVISION), 4);
    assert_eq!(r(&mut w, FEATURE_MAP), u64::from(gr::feature::GROUP_NAMES));
    assert_eq!(r(&mut w, gr::attr::NAME_SUPPORT), 0x80);
    // Without names, NameSupport is 0.
    assert_eq!(gr::Groups::feature_map(false), 0);
    // Limits below the minima do not start.
    for bad in [
        GroupLimits {
            key_sets_per_fabric: 3,
            ..Default::default()
        },
        GroupLimits {
            memberships: 9,
            ..Default::default()
        },
        GroupLimits {
            mcast_addrs: 3,
            ..Default::default()
        },
    ] {
        let mut cfg = NodeConfig::new("eth0");
        cfg.group_limits = bad;
        assert!(
            Node::new(
                factory(CommissioningFlow::Standard),
                cfg,
                weft_node::runtime::MemoryStore::default(),
                None,
                w.now,
            )
            .is_err()
        );
    }
}

// KeySetWrite checks the set in the order 11.2.7.1 gives; sets are read
// back without their keys; set 0 is the IPK, which stays.
// req: CORE-11.2.7-001, CORE-11.2.7.1-001, CORE-11.2.7.1-021, CORE-11.2.7.1-024, CORE-11.2.5.4-006, CORE-11.2.5.4-007, CORE-11.2.5.4-008, CORE-11.2.5.4-010, CORE-11.2.5.4-011, CORE-11.2.5.4-015, CORE-11.2.5.4-016, CORE-11.2.5.4-017, CORE-11.2.7.2-001, CORE-11.2.7.2-002, CORE-11.2.7.3-001, CORE-11.2.7.3-002, CORE-11.2.7.5-001, CORE-11.2.7.6-001, CORE-4.17-001, CORE-4.17-002, CORE-4.17.3-001, CORE-4.17.3.2-002, CORE-4.17.3.2-003, CORE-4.17.3.2-004, CORE-4.17.3.5-001, CORE-4.17.3.5-002, CORE-4.17.3.1-003
#[test]
fn key_sets_are_written_read_and_removed() {
    let (mut w, a, fi, c, _) = setup();
    let ok = key_set(SET, &[(Some(KEY), Some(10)), (Some(KEY2), Some(20))]);
    assert_eq!(key_set_write(&mut w, a, c, ok), Status::SUCCESS);
    // Read back: the start times, no keys.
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
    let (id, f) = response(&r).unwrap();
    assert_eq!(id, gkm::cmd::KEY_SET_READ_RESPONSE);
    let s = field(&f, 0).unwrap();
    assert_eq!(uint(field(s, 0)), u64::from(SET));
    for k in [2, 4, 6, 7] {
        assert_eq!(field(s, k), Some(&Value::Null), "field {k}");
    }
    assert_eq!((uint(field(s, 3)), uint(field(s, 5))), (10, 20));
    // A rewrite replaces every epoch.
    let one = key_set(SET, &[(Some(KEY2), Some(30))]);
    assert_eq!(key_set_write(&mut w, a, c, one), Status::SUCCESS);
    let set = w.node.core().groups.key_set(fi, SET).unwrap().clone();
    assert_eq!(set.epochs.len(), 1);
    assert_eq!(
        set.epochs[0].key,
        operational_group_key(&KEY2, &cfid(&w, fi)),
        "the operational key is kept"
    );
    // Refused: in 11.2.7.1's order.
    let mut bad = vec![
        // CacheAndSync without the feature.
        (
            fields(&[(
                0,
                fields(&[
                    (0, u(5)),
                    (1, u(1)),
                    (2, b(&KEY)),
                    (3, u(1)),
                    (4, Value::Null),
                    (5, Value::Null),
                    (6, Value::Null),
                    (7, Value::Null),
                ]),
            )]),
            Status::INVALID_COMMAND,
        ),
        // No EpochKey0.
        (key_set(5, &[(None, Some(1))]), Status::INVALID_COMMAND),
        // EpochKey0 without its start time.
        (key_set(5, &[(Some(KEY), None)]), Status::INVALID_COMMAND),
        // A start time of 0.
        (key_set(5, &[(Some(KEY), Some(0))]), Status::INVALID_COMMAND),
        // EpochKey1 without a later start.
        (
            key_set(5, &[(Some(KEY), Some(10)), (Some(KEY2), Some(10))]),
            Status::INVALID_COMMAND,
        ),
        (
            key_set(5, &[(Some(KEY), Some(10)), (Some(KEY2), None)]),
            Status::INVALID_COMMAND,
        ),
        // EpochKey2 with Groupcast, on a set other than 0.
        (
            key_set(
                5,
                &[
                    (Some(KEY), Some(10)),
                    (Some(KEY2), Some(20)),
                    (Some(KEY), Some(30)),
                ],
            ),
            Status::INVALID_COMMAND,
        ),
        (
            key_set(5, &[(Some(KEY), Some(10)), (None, None), (None, Some(30))]),
            Status::INVALID_COMMAND,
        ),
    ];
    if cfg!(feature = "provisional") {
        // CacheAndSync is accepted with the feature.
        bad.remove(0);
    }
    for (v, want) in bad {
        assert_eq!(key_set_write(&mut w, a, c, v.clone()), want, "{v:?}");
    }
    // A key that is not 128 bits.
    let mut short = key_set(5, &[(Some(KEY), Some(10))]);
    if let Value::Structure(m) = &mut short
        && let Value::Structure(s) = &mut m[0].value
    {
        s[2].value = b(&[1; 15]);
    }
    assert_eq!(key_set_write(&mut w, a, c, short), Status::CONSTRAINT_ERROR);
    assert!(w.node.core().groups.key_set(fi, 5).is_none());
    // A start time of the maximum disables the slot.
    let disabled = key_set(
        6,
        &[(Some(KEY), Some(10)), (Some(KEY2), Some(MAX_START_TIME))],
    );
    assert_eq!(key_set_write(&mut w, a, c, disabled), Status::SUCCESS);
    assert_eq!(w.node.core().groups.key_set(fi, 6).unwrap().epochs.len(), 1);
    // The IPK's set takes three epochs and changes the fabric's IPK.
    let ipk = key_set(
        0,
        &[
            (Some(KEY), Some(10)),
            (Some(KEY2), Some(20)),
            (Some([9; 16]), Some(30)),
        ],
    );
    assert_eq!(key_set_write(&mut w, a, c, ipk), Status::SUCCESS);
    let cf = cfid(&w, fi);
    assert_eq!(
        w.node.core().fabrics.get(fi).unwrap().ipks,
        vec![
            (10, operational_group_key(&KEY, &cf)),
            (20, operational_group_key(&KEY2, &cf)),
            (30, operational_group_key(&[9; 16], &cf)),
        ]
    );
    // Not every slot of the IPK may be disabled; it cannot be removed.
    let gone = key_set(0, &[(Some(KEY), Some(MAX_START_TIME))]);
    assert_eq!(key_set_write(&mut w, a, c, gone), Status::INVALID_COMMAND);
    let r = w.invoke(
        a,
        c,
        gkm::ID,
        gkm::cmd::KEY_SET_REMOVE,
        fields(&[(0, u(0))]),
        None,
    );
    assert_eq!(st(r), Status::INVALID_COMMAND);
    // Every set of the fabric, 0 included.
    let r = w
        .invoke(
            a,
            c,
            gkm::ID,
            gkm::cmd::KEY_SET_READ_ALL_INDICES,
            fields(&[]),
            Some(gkm::cmd::KEY_SET_READ_ALL_INDICES_RESPONSE),
        )
        .unwrap();
    let (_, f) = response(&r).unwrap();
    let mut got: Vec<u64> = items(field(&f, 0).unwrap())
        .iter()
        .map(|x| uint(Some(x)))
        .collect();
    got.sort();
    assert_eq!(got, vec![0, 6, u64::from(SET)]);
    let r = w.invoke(
        a,
        c,
        gkm::ID,
        gkm::cmd::KEY_SET_REMOVE,
        fields(&[(0, u(6))]),
        None,
    );
    assert_eq!(st(r), Status::SUCCESS);
    let r = w.invoke(
        a,
        c,
        gkm::ID,
        gkm::cmd::KEY_SET_READ,
        fields(&[(0, u(6))]),
        Some(gkm::cmd::KEY_SET_READ_RESPONSE),
    );
    assert_eq!(st(r), Status::NOT_FOUND);
    // The IPK's set reads back too.
    let r = w
        .invoke(
            a,
            c,
            gkm::ID,
            gkm::cmd::KEY_SET_READ,
            fields(&[(0, u(0))]),
            Some(gkm::cmd::KEY_SET_READ_RESPONSE),
        )
        .unwrap();
    let (_, f) = response(&r).unwrap();
    assert_eq!(uint(field(field(&f, 0).unwrap(), 7)), 30);
}

// Group keys are held only as operational keys: neither an epoch key, a
// JoinGroup Key nor the IPK given at AddNOC is stored.
// req: CORE-11.2.5.4-005, CORE-11.2.5.4-009, CORE-11.2.5.4-014, CORE-11.2.7.1-020, CORE-11.27.7.1-029, CORE-11.27.7.1-030, CORE-11.27.7.1-031, CORE-11.27.7.4-007, CORE-11.27.7.4-013, CORE-4.17.2.1-002
#[test]
fn input_keys_are_not_stored() {
    let (mut w, a, fi, c, l) = setup();
    let ok = key_set(SET, &[(Some(KEY), Some(10))]);
    assert_eq!(key_set_write(&mut w, a, c, ok), Status::SUCCESS);
    let s = join(&mut w, a, c, 7, &[l.endpoint], 0x77, Some(KEY2), None, None);
    assert_eq!(s, Status::SUCCESS);
    let r = w.invoke(
        a,
        c,
        gc::ID,
        gc::cmd::UPDATE_GROUP_KEY,
        fields(&[(0, u(7)), (1, u(0x78)), (2, b(&[0x11; 16]))]),
        None,
    );
    assert_eq!(st(r), Status::SUCCESS);
    w.pump();
    let saved = w.store.0.lock().unwrap().clone().unwrap();
    let has = |k: &[u8]| saved.windows(k.len()).any(|x| x == k);
    let cf = cfid(&w, fi);
    for k in [KEY, KEY2, [0x11; 16], IPK] {
        assert!(!has(&k), "input key {k:?} stored");
    }
    for k in [KEY, KEY2, [0x11; 16], IPK] {
        assert!(
            has(&operational_group_key(&k, &cf)),
            "operational key of {k:?}"
        );
    }
}

// GroupKeyMap and the Groups cluster: legacy groups show in Membership
// and the GroupTable; names are the last written; a group needs a key.
// req: CORE-11.2.6.1-003, CORE-11.2.6.1-005, CORE-11.2.6.2-002, CORE-11.2.6.2-004, CORE-11.2.5.5-001, CORE-11.2.5.5-002, CORE-2.11.1.2-002, CORE-2.12.1-001, CORE-2.12.1-003, CORE-2.12.2-001, CORE-2.12.2-002, CORE-11.27.9-002, APP-1.3-003, APP-1.3.7.1.1-001, APP-1.3.7.1.3-001, APP-1.3.7.1.3-002, APP-1.3.7.1.3-003, APP-1.3.7.1.3-004, APP-1.3.7.1.3-005, APP-1.3.7.1.3-006, APP-1.3.7.1.3-007, APP-1.3.7.1.3-008, APP-1.3.7.1.3-009, APP-1.3.7.1.3-011, APP-1.3.7.1.3-012, APP-1.3.7.1.3-013, APP-1.3.7.1.3-014, APP-1.3.7.1.3-015, APP-1.3.7.1.3-017, APP-1.3.7.1.3-018, APP-1.3.7.1.3-019, APP-1.3.7.1.3-020, APP-1.3.7.1.3-021, APP-1.3.7.1.3-022, APP-1.3.7.1.3-023, APP-1.3.7.1.3-024, APP-1.3.7.1.3-025, APP-1.3.7.1.3-026, APP-1.3.7.1.3-029, APP-1.3.7.1.3-030, APP-1.3.7.1.3-045, APP-1.3.7.1.3-046, APP-1.3.7.1.3-047, APP-1.3.7.1.3-048
#[test]
fn legacy_groups_show_in_groupcast() {
    let (mut w, a, _, c, l) = setup();
    let ep = l.endpoint;
    let other = light(&mut w, b"other", true).unwrap().endpoint;
    // No key for the group yet.
    assert_eq!(
        add_group(&mut w, a, c, ep, 5, "hall"),
        Status::UNSUPPORTED_ACCESS
    );
    assert_eq!(add_group(&mut w, a, c, ep, 0, ""), Status::CONSTRAINT_ERROR);
    assert_eq!(
        add_group(&mut w, a, c, ep, 5, "seventeen chars!!"),
        Status::CONSTRAINT_ERROR
    );
    let ok = key_set(SET, &[(Some(KEY), Some(10))]);
    assert_eq!(key_set_write(&mut w, a, c, ok), Status::SUCCESS);
    assert_eq!(
        write_key_map(&mut w, a, c, &[(5, SET), (6, SET)]),
        vec![Status::SUCCESS]
    );
    // Written entries read back, whether or not the group is joined.
    assert_eq!(key_map(&mut w, a, c), vec![(5, SET), (6, SET)]);
    assert_eq!(add_group(&mut w, a, c, ep, 5, "hall"), Status::SUCCESS);
    assert_eq!(
        add_group(&mut w, a, c, other, 5, "landing"),
        Status::SUCCESS
    );
    // Again: a member already; the name is updated.
    assert_eq!(add_group(&mut w, a, c, ep, 5, "stairs"), Status::SUCCESS);
    assert_eq!(add_group(&mut w, a, c, ep, 6, ""), Status::SUCCESS);
    assert_eq!(
        memberships(&mut w, a, c),
        vec![
            (5, vec![ep, other], SET, false, 1),
            (6, vec![ep], SET, false, 1)
        ]
    );
    assert_eq!(
        group_table(&mut w, a, c),
        vec![
            (5, vec![ep, other], "stairs".into()),
            (6, vec![ep], String::new())
        ]
    );
    // ViewGroup.
    let view = |w: &mut World, g: u16| {
        groups_cmd(
            w,
            a,
            c,
            ep,
            gr::cmd::VIEW_GROUP,
            fields(&[(0, u(g.into()))]),
            Some(gr::cmd::VIEW_GROUP_RESPONSE),
        )
    };
    let (s, v) = view(&mut w, 5);
    assert_eq!(s, Status::SUCCESS);
    assert_eq!(field(&v, 2), Some(&Value::Utf8("stairs".into())));
    assert_eq!(view(&mut w, 9).0, Status::NOT_FOUND);
    assert_eq!(view(&mut w, 0).0, Status::CONSTRAINT_ERROR);
    // GetGroupMembership: all, some, none.
    let get = |w: &mut World, list: &[u16]| {
        let (_, v) = groups_cmd(
            w,
            a,
            c,
            ep,
            gr::cmd::GET_GROUP_MEMBERSHIP,
            fields(&[(0, ids(list))]),
            Some(gr::cmd::GET_GROUP_MEMBERSHIP_RESPONSE),
        );
        let groups: Vec<u64> = items(field(&v, 1).unwrap())
            .iter()
            .map(|x| uint(Some(x)))
            .collect();
        (uint(field(&v, 0)), groups)
    };
    let (capacity, all) = get(&mut w, &[]);
    assert_eq!(all, vec![5, 6]);
    let limits = w.node.core().groups.limits;
    assert_eq!(capacity, limits.per_fabric() as u64 - 2);
    assert_eq!(get(&mut w, &[6, 9]).1, vec![6]);
    assert_eq!(get(&mut w, &[9]).1, Vec::<u64>::new());
    // RemoveGroup.
    let remove = |w: &mut World, g: u16| {
        groups_cmd(
            w,
            a,
            c,
            ep,
            gr::cmd::REMOVE_GROUP,
            fields(&[(0, u(g.into()))]),
            Some(gr::cmd::REMOVE_GROUP_RESPONSE),
        )
        .0
    };
    assert_eq!(remove(&mut w, 0), Status::CONSTRAINT_ERROR);
    assert_eq!(remove(&mut w, 9), Status::NOT_FOUND);
    assert_eq!(remove(&mut w, 6), Status::SUCCESS);
    // The last endpoint gone: the group's entries go.
    assert_eq!(
        group_table(&mut w, a, c),
        vec![(5, vec![ep, other], "stairs".into())]
    );
    assert_eq!(memberships(&mut w, a, c).len(), 1);
    // RemoveAllGroups on one endpoint leaves the other's.
    let r = w
        .invoke_at(
            a,
            c,
            ep,
            gr::ID,
            gr::cmd::REMOVE_ALL_GROUPS,
            fields(&[]),
            None,
        )
        .unwrap();
    assert_eq!(status(&r), StatusIB::SUCCESS);
    assert_eq!(
        group_table(&mut w, a, c),
        vec![(5, vec![other], "stairs".into())]
    );
    // A key map entry removed: the membership keeps the placeholder.
    assert_eq!(write_key_map(&mut w, a, c, &[]), vec![Status::SUCCESS]);
    assert_eq!(
        memberships(&mut w, a, c),
        vec![(5, vec![other], 0xFFFF, false, 1)]
    );
    assert!(key_map(&mut w, a, c).is_empty());
    // No room: RESOURCE_EXHAUSTED.
    let many: Vec<(u16, u16)> = (100..100 + limits.per_fabric() as u16)
        .map(|g| (g, SET))
        .collect();
    assert_eq!(write_key_map(&mut w, a, c, &many), vec![Status::SUCCESS]);
    let mut last = Status::SUCCESS;
    for (g, _) in &many {
        last = add_group(&mut w, a, c, ep, *g, "");
        if last != Status::SUCCESS {
            break;
        }
    }
    assert_eq!(last, Status::RESOURCE_EXHAUSTED);
}

// AddGroupIfIdentifying adds only while the endpoint identifies.
// req: APP-1.3.7.1.3-032, APP-1.3.7.1.3-033, APP-1.3.7.1.3-035, APP-1.3.7.1.3-036, APP-1.3.7.1.3-037, APP-1.3.7.1.3-038, APP-1.3.7.1.3-039, APP-1.3.7.1.3-040, APP-1.3.7.1.3-041, APP-1.3.7.1.3-042, APP-1.3.7.1.3-043, APP-1.3.7.1.3-044
#[test]
fn add_group_if_identifying() {
    let (mut w, a, fi, c, l) = setup();
    let ep = l.endpoint;
    let add = |w: &mut World, g: u16, name: &str| {
        let r = w
            .invoke_at(
                a,
                c,
                ep,
                gr::ID,
                gr::cmd::ADD_GROUP_IF_IDENTIFYING,
                fields(&[(0, u(g.into())), (1, Value::Utf8(name.into()))]),
                None,
            )
            .unwrap();
        status(&r).status
    };
    let ok = key_set(SET, &[(Some(KEY), Some(10))]);
    assert_eq!(key_set_write(&mut w, a, c, ok), Status::SUCCESS);
    assert_eq!(
        write_key_map(&mut w, a, c, &[(5, SET)]),
        vec![Status::SUCCESS]
    );
    // Not identifying: SUCCESS, nothing added, nothing checked.
    assert_eq!(add(&mut w, 5, "hall"), Status::SUCCESS);
    assert_eq!(add(&mut w, 0, ""), Status::SUCCESS);
    assert!(w.node.core().groups.groups_of(fi, ep).is_empty());
    l.identifying.store(true, Ordering::SeqCst);
    assert_eq!(add(&mut w, 0, ""), Status::CONSTRAINT_ERROR);
    assert_eq!(add(&mut w, 6, ""), Status::UNSUPPORTED_ACCESS);
    assert_eq!(add(&mut w, 5, "hall"), Status::SUCCESS);
    assert_eq!(add(&mut w, 5, "porch"), Status::SUCCESS);
    assert_eq!(w.node.core().groups.groups_of(fi, ep), vec![5]);
    assert_eq!(w.node.core().groups.name_of(fi, 5), Some("porch"));
    // An endpoint with Groups and no Identify is refused.
    let mut e = Endpoint {
        device_types: vec![device()],
        ..Default::default()
    };
    e.clusters
        .insert(gr::ID, w.node.groups_cluster(false, Arc::new(|| false)));
    let now = w.now;
    assert!(matches!(
        w.node.expose(b"bare", e, now),
        Err(ExposeError::GroupsWithoutIdentify)
    ));
}

// Each Groups endpoint is promised four groups per fabric: endpoints
// beyond what the limits give are refused.
// req: CORE-2.11.1.2-003, CORE-2.11.1.2-005, CORE-2.11.1.2-007, CORE-2.12.4-001, CORE-4.18.2-002
#[test]
fn groups_endpoints_are_bounded_by_the_limits() {
    let (mut w, _, _, _, _) = setup();
    let per_fabric = w.node.core().groups.limits.per_fabric();
    // One exposed by setup.
    for i in 1..per_fabric / 4 {
        light(&mut w, format!("l{i}").as_bytes(), true).unwrap();
    }
    assert!(matches!(
        light(&mut w, b"one more", true),
        Err(ExposeError::GroupCapacity)
    ));
    // Without Groups it fits.
    light(&mut w, b"plain", false).unwrap();
    let n = per_fabric / 4;
    assert!(weft_message::group::PeerLimits::for_groups_clusters(n).data_per_fabric >= 5 * n);
    assert!(weft_message::group::PeerLimits::for_groups_clusters(100).data_per_fabric >= 500);
}

// JoinGroup, LeaveGroup, UpdateGroupKey and ConfigureAuxiliaryACL.
// req: CORE-11.27.7.1-001, CORE-11.27.7.1-002, CORE-11.27.7.1-004, CORE-11.27.7.1-005, CORE-11.27.7.1-006, CORE-11.27.7.1-007, CORE-11.27.7.1-009, CORE-11.27.7.1-010, CORE-11.27.7.1-011, CORE-11.27.7.1-026, CORE-11.27.7.1-027, CORE-11.27.7.1-028, CORE-11.27.7.1-032, CORE-11.27.7.1-033, CORE-11.27.7.1-034, CORE-11.27.7.1-035, CORE-11.27.7.1-036, CORE-11.27.7.1-037, CORE-11.27.7.1-040, CORE-11.27.7.1-041, CORE-11.27.7.1-042, CORE-11.27.5.4-001, CORE-11.27.5.4-003, CORE-11.27.5.4-005, CORE-11.27.5.4-006, CORE-11.27.5.4-007, CORE-11.27.5.4-010, CORE-11.27.7.2-001, CORE-11.27.7.2-002, CORE-11.27.7.2-013, CORE-11.27.7.2-014, CORE-11.27.7.2-015, CORE-11.27.7.2-017, CORE-11.27.7.2-018, CORE-11.27.7.2-019, CORE-11.27.7.2-020, CORE-11.27.7.3-001, CORE-11.27.7.3-005, CORE-11.27.7.3-006, CORE-11.27.7.3-007, CORE-11.27.7.4-008, CORE-11.27.7.4-009, CORE-11.27.7.4-010, CORE-11.27.7.4-011, CORE-11.27.7.4-012, CORE-11.27.7.4-014, CORE-11.27.7.4-015, CORE-11.27.7.4-016, CORE-11.27.7.4-017, CORE-11.27.6.1-002, CORE-11.27.6.1-003, CORE-11.27.6.4-002, CORE-11.27.6.4-003, CORE-11.27.6.4-004, CORE-2.11.1.2-009, CORE-11.27.5.1-001, CORE-11.27.5.1-003, CORE-11.27.5.1-004, CORE-2.5.6.2-002, CORE-4.16.2-006, CORE-4.16.3-001, CORE-2.11.1.2-006
#[test]
fn groups_are_joined_and_left() {
    let (mut w, a, fi, c, l) = setup();
    let ep = l.endpoint;
    let ep2 = light(&mut w, b"two", true).unwrap().endpoint;
    // A new key set needs the Key; an existing one must not be given one.
    assert_eq!(
        join(&mut w, a, c, GROUP, &[ep], SET, None, None, None),
        Status::NOT_FOUND
    );
    assert_eq!(
        join(&mut w, a, c, GROUP, &[], SET, Some(KEY), None, None),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        join(&mut w, a, c, GROUP, &[0], SET, Some(KEY), None, None),
        Status::UNSUPPORTED_ENDPOINT
    );
    assert_eq!(
        join(&mut w, a, c, GROUP, &[99], SET, Some(KEY), None, None),
        Status::UNSUPPORTED_ENDPOINT
    );
    // 0xFFFF is no endpoint number (7.19.2.27): invalid, so the command's
    // own status (7.18.3.8).
    assert_eq!(
        join(&mut w, a, c, GROUP, &[0xFFFF], SET, Some(KEY), None, None),
        Status::UNSUPPORTED_ENDPOINT
    );
    let many: Vec<u16> = (1..=21).collect();
    assert_eq!(
        join(&mut w, a, c, GROUP, &many, SET, Some(KEY), None, None),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        join(&mut w, a, c, GROUP, &[ep], SET, Some(KEY), None, None),
        Status::SUCCESS
    );
    assert_eq!(
        join(&mut w, a, c, 0x0102, &[ep], SET, Some(KEY2), None, None),
        Status::ALREADY_EXISTS
    );
    // Another group on the same set, appended endpoints, PerGroup.
    assert_eq!(
        join(&mut w, a, c, 0x0102, &[ep2], SET, None, None, Some(1)),
        Status::SUCCESS
    );
    assert_eq!(
        join(&mut w, a, c, 0x0102, &[ep, ep2], SET, None, None, Some(1)),
        Status::SUCCESS
    );
    assert_eq!(
        memberships(&mut w, a, c),
        vec![
            (GROUP, vec![ep], SET, false, 0),
            (0x0102, vec![ep, ep2], SET, false, 1)
        ]
    );
    // Created through Groupcast, visible in GroupKeyMap.
    assert_eq!(key_map(&mut w, a, c), vec![(GROUP, SET), (0x0102, SET)]);
    // The multicast addresses: the IANA one and the group's own.
    assert_eq!(
        w.node.multicast_addresses(),
        vec![IANA_MULTICAST, per_group_multicast(FABRIC_ID, 0x0102)]
    );
    assert_eq!(
        uint(Some(
            &w.read(a, c, gc::ID, gc::attr::USED_MCAST_ADDR_COUNT)
                .unwrap()
        )),
        2
    );
    // ReplaceEndpoints.
    let r = w.invoke(
        a,
        c,
        gc::ID,
        gc::cmd::JOIN_GROUP,
        fields(&[
            (0, u(0x0102)),
            (1, ids(&[ep2])),
            (2, u(SET.into())),
            (5, Value::Bool(true)),
            (6, u(1)),
        ]),
        None,
    );
    assert_eq!(st(r), Status::SUCCESS);
    assert_eq!(memberships(&mut w, a, c)[1].1, vec![ep2]);
    // UpdateGroupKey.
    let update = |w: &mut World, g: u16, set: u16, key: Option<[u8; 16]>| {
        let mut f = vec![(0, u(g.into())), (1, u(set.into()))];
        if let Some(k) = key {
            f.push((2, b(&k)));
        }
        st(w.invoke(a, c, gc::ID, gc::cmd::UPDATE_GROUP_KEY, fields(&f), None))
    };
    assert_eq!(update(&mut w, 0x0999, SET, None), Status::NOT_FOUND);
    assert_eq!(
        update(&mut w, GROUP, SET, Some(KEY)),
        Status::ALREADY_EXISTS
    );
    assert_eq!(update(&mut w, GROUP, 0x0222, None), Status::NOT_FOUND);
    assert_eq!(update(&mut w, GROUP, 0x0222, Some(KEY2)), Status::SUCCESS);
    assert_eq!(memberships(&mut w, a, c)[0].2, 0x0222);
    // Key sets run out: RESOURCE_EXHAUSTED.
    let mut last = Status::SUCCESS;
    for set in 0x0300..0x0310 {
        last = update(&mut w, GROUP, set, Some(KEY2));
        if last != Status::SUCCESS {
            break;
        }
    }
    assert_eq!(last, Status::RESOURCE_EXHAUSTED);
    // LeaveGroup of some endpoints: those that were members come back.
    let leave = |w: &mut World, g: u16, eps: Option<&[u16]>| {
        let mut f = vec![(0, u(g.into()))];
        if let Some(e) = eps {
            f.push((1, ids(e)));
        }
        let r = w
            .invoke(
                a,
                c,
                gc::ID,
                gc::cmd::LEAVE_GROUP,
                fields(&f),
                Some(gc::cmd::LEAVE_GROUP_RESPONSE),
            )
            .unwrap();
        response(&r).map(|(_, v)| {
            assert_eq!(uint(field(&v, 0)), u64::from(g));
            items(field(&v, 1).unwrap())
                .iter()
                .map(|x| uint(Some(x)) as u16)
                .collect::<Vec<u16>>()
        })
    };
    assert_eq!(leave(&mut w, 0x0102, Some(&[ep, ep2])), Ok(vec![ep2]));
    assert_eq!(memberships(&mut w, a, c).len(), 1);
    assert_eq!(w.node.multicast_addresses(), vec![IANA_MULTICAST]);
    assert!(leave(&mut w, 0x0999, None).is_err());
    // The whole group: its keys go when no other group uses them.
    let set = memberships(&mut w, a, c)[0].2;
    assert!(w.node.core().groups.key_set(fi, set).is_some());
    assert_eq!(leave(&mut w, GROUP, None), Ok(vec![ep]));
    assert!(w.node.core().groups.key_set(fi, set).is_none());
    assert!(memberships(&mut w, a, c).is_empty());
    assert!(w.node.multicast_addresses().is_empty());
    // GroupID 0: every group, and an empty list back.
    join(&mut w, a, c, 1, &[ep], 0x0401, Some(KEY), None, None);
    join(&mut w, a, c, 2, &[ep2], 0x0401, None, None, None);
    assert_eq!(leave(&mut w, 0, None), Ok(vec![]));
    assert!(memberships(&mut w, a, c).is_empty());
    // The per-fabric limit: half of MaxMembershipCount.
    let per = w.node.core().groups.limits.per_fabric() as u16;
    join(&mut w, a, c, 1, &[ep], 0x0401, Some(KEY), None, None);
    for g in 2..=per {
        assert_eq!(
            join(&mut w, a, c, g, &[ep], 0x0401, None, None, None),
            Status::SUCCESS
        );
    }
    assert_eq!(
        join(&mut w, a, c, per + 1, &[ep], 0x0401, None, None, None),
        Status::RESOURCE_EXHAUSTED
    );
}

// UseAuxiliaryACL needs Administer, and generates one AuxiliaryACL entry
// per endpoint, removed with the group or on request.
// req: CORE-11.27.7.1-038, CORE-11.27.7.1-039, CORE-11.27.5.4-008, CORE-11.27.5.4-009, CORE-11.27.7.5-004, CORE-11.27.7.5-005, CORE-11.27.7.5-006, CORE-11.27.7.5-007, CORE-11.27.7.5-008, CORE-11.27.7.5-009, CORE-11.27.7.5-010, CORE-11.27.7.5-011, CORE-11.27.7.5-012, CORE-11.27.7.2-016, CORE-11.27.10-001, CORE-11.27.10-002, CORE-11.27.10-003, CORE-11.27.10-004, CORE-11.27.10-005, CORE-9.10.6.10-003
#[test]
fn auxiliary_acl_entries_follow_memberships() {
    let (mut w, a, _, c, l) = setup();
    let ep = l.endpoint;
    let ep2 = light(&mut w, b"two", true).unwrap().endpoint;
    let aux = |w: &mut World| items(&w.read(a, c, ac::ID, ac::attr::AUXILIARY_ACL).unwrap());
    let updated = |w: &World| events(w, ac::ID, ac::event::AUXILIARY_ACCESS_UPDATED);
    assert_eq!(
        join(
            &mut w,
            a,
            c,
            GROUP,
            &[ep, ep2],
            SET,
            Some(KEY),
            Some(true),
            None
        ),
        Status::SUCCESS
    );
    let e = aux(&mut w);
    assert_eq!(e.len(), 1, "{e:?}");
    assert_eq!(uint(field(&e[0], 1)), 3, "Operate");
    assert_eq!(uint(field(&e[0], 2)), 3, "Group");
    assert_eq!(items(field(&e[0], 3).unwrap()), vec![u(GROUP.into())]);
    let targets: Vec<u64> = items(field(&e[0], 4).unwrap())
        .iter()
        .map(|t| {
            assert_eq!(field(t, 0), Some(&Value::Null));
            uint(field(t, 1))
        })
        .collect();
    assert_eq!(targets, vec![u64::from(ep), u64::from(ep2)]);
    assert_eq!(uint(field(&e[0], 5)), 1, "Groupcast");
    assert!(memberships(&mut w, a, c)[0].3);
    let ev = updated(&w);
    assert_eq!(ev.len(), 1);
    assert_eq!(field(&ev[0], 0), Some(&u(ADMIN)), "the requester");
    // Off, then on again, through ConfigureAuxiliaryACL.
    let configure = |w: &mut World, g: u16, on: bool| {
        st(w.invoke(
            a,
            c,
            gc::ID,
            gc::cmd::CONFIGURE_AUXILIARY_ACL,
            fields(&[(0, u(g.into())), (1, Value::Bool(on))]),
            None,
        ))
    };
    assert_eq!(configure(&mut w, 0x0999, true), Status::NOT_FOUND);
    assert_eq!(configure(&mut w, GROUP, false), Status::SUCCESS);
    assert!(aux(&mut w).is_empty());
    assert!(!memberships(&mut w, a, c)[0].3);
    assert_eq!(configure(&mut w, GROUP, true), Status::SUCCESS);
    assert_eq!(aux(&mut w).len(), 1);
    // An endpoint left: its target goes.
    let r = w.invoke(
        a,
        c,
        gc::ID,
        gc::cmd::LEAVE_GROUP,
        fields(&[(0, u(GROUP.into())), (1, ids(&[ep2]))]),
        Some(gc::cmd::LEAVE_GROUP_RESPONSE),
    );
    assert!(response(&r.unwrap()).is_ok());
    let e = aux(&mut w);
    assert_eq!(items(field(&e[0], 4).unwrap()).len(), 1);
    // An endpoint withdrawn by the application: its target goes too.
    let now = w.now;
    w.node.withdraw(b"lamp", now).unwrap();
    w.node.forget(b"lamp", now).unwrap();
    assert!(aux(&mut w).is_empty());
    assert!(memberships(&mut w, a, c).is_empty());
    // Without Administer, UseAuxiliaryACL and Key are refused.
    let acl = list([
        fields(&[
            (1, u(5)),
            (2, u(2)),
            (3, list([u(ADMIN)])),
            (4, Value::Null),
        ]),
        fields(&[
            (1, u(4)),
            (2, u(2)),
            (3, list([u(ADMIN + 1)])),
            (4, Value::Null),
        ]),
    ]);
    assert!(
        w.write(a, c, AttributePath::new(0, ac::ID, ac::attr::ACL), acl)
            .unwrap()
            .iter()
            .all(|s| *s == Status::SUCCESS)
    );
    let m = w.admin();
    let mut d = drbg();
    w.admins[m].join_fabric(&mut d);
    let mc = w.case(m, NODE).unwrap();
    assert_eq!(
        join(&mut w, m, mc, 7, &[ep2], 0x0501, Some(KEY2), None, None),
        Status::UNSUPPORTED_ACCESS
    );
    assert_eq!(
        join(&mut w, a, c, 7, &[ep2], 0x0501, Some(KEY2), None, None),
        Status::SUCCESS
    );
    assert_eq!(
        join(&mut w, m, mc, 7, &[ep2], 0x0501, None, Some(true), None),
        Status::UNSUPPORTED_ACCESS
    );
    assert_eq!(
        join(&mut w, m, mc, 7, &[ep2], 0x0501, None, None, None),
        Status::SUCCESS
    );
    let r = w.invoke(
        m,
        mc,
        gc::ID,
        gc::cmd::UPDATE_GROUP_KEY,
        fields(&[(0, u(7)), (1, u(0x0502)), (2, b(&KEY))]),
        None,
    );
    assert_eq!(st(r), Status::UNSUPPORTED_ACCESS);
}

// A group Invoke reaches every endpoint of the group with the cluster, as
// access control allows, and is never answered; while testing, each
// outcome is an event of the fabric under test.
// req: CORE-11.2.5.4-001, CORE-11.27.6.5-001, CORE-11.27.6.5-002, CORE-11.27.7.6-002, CORE-11.27.7.6-003, CORE-11.27.7.6-004, CORE-11.27.7.6-005, CORE-11.27.7.6-006, CORE-11.27.7.6-007, CORE-11.27.7.6-008, CORE-11.27.7.6-009, CORE-11.27.8.1-001, CORE-11.27.8.1-002, CORE-11.27.8.1-003, CORE-11.27.8.1-004, CORE-11.27.8.1-005, CORE-11.27.8.1-006, CORE-11.27.8.1-007, CORE-11.27.8.1-008, CORE-11.27.8.1-009, CORE-11.27.8.1-010, CORE-11.27.8.1-011, CORE-11.27.8.1-012, CORE-11.27.7.6-001, APP-1.3.7.1.3-010, APP-1.3.7.1.3-016, APP-1.3.7.1.3-027, CORE-4.16.2-002
#[test]
fn group_invokes_are_delivered_and_tested() {
    let (mut w, a, fi, c, l) = setup();
    let ep = l.endpoint;
    let other = light(&mut w, b"other", true).unwrap();
    assert_eq!(
        join(
            &mut w,
            a,
            c,
            GROUP,
            &[ep, other.endpoint],
            SET,
            Some(KEY),
            Some(true),
            None
        ),
        Status::SUCCESS
    );
    let gk = GroupKey::derive(fi, SET, &KEY, &cfid(&w, fi), vec![GROUP]);
    let enable = |w: &mut World, s: Option<u64>| {
        let mut f = vec![(0, u(1))];
        if let Some(s) = s {
            f.push((1, u(s)));
        }
        st(w.invoke(a, c, gc::ID, gc::cmd::GROUPCAST_TESTING, fields(&f), None))
    };
    assert_eq!(enable(&mut w, Some(9)), Status::CONSTRAINT_ERROR);
    assert_eq!(enable(&mut w, Some(30)), Status::SUCCESS);
    assert_eq!(
        uint(Some(
            &w.read(a, c, gc::ID, gc::attr::FABRIC_UNDER_TEST).unwrap()
        )),
        u64::from(fi)
    );
    // Both endpoints count; nothing is sent back.
    let back = groupcast(&mut w, a, &gk, GROUP, 1, COUNTER, 0, fields(&[]), iana());
    assert!(back.is_empty(), "{back:?}");
    assert_eq!(l.count.load(Ordering::SeqCst), 1);
    assert_eq!(other.count.load(Ordering::SeqCst), 1);
    let tests = |w: &World| events(w, gc::ID, gc::event::GROUPCAST_TESTING);
    let ev = tests(&w);
    assert_eq!(ev.len(), 2, "{ev:?}");
    let src = match w.admins[a].addr.ip() {
        IpAddr::V6(v) => v.octets().to_vec(),
        _ => unreachable!(),
    };
    for (e, endpoint) in ev.iter().zip([ep, other.endpoint]) {
        assert_eq!(field(e, 0), Some(&b(&src)));
        assert_eq!(field(e, 1), Some(&b(&IANA_MULTICAST.octets())));
        assert_eq!(uint(field(e, 2)), u64::from(GROUP));
        assert_eq!(uint(field(e, 3)), u64::from(endpoint));
        assert_eq!(uint(field(e, 4)), u64::from(COUNTER));
        assert_eq!(uint(field(e, 5)), 0);
        assert_eq!(field(e, 6), Some(&Value::Bool(true)));
        assert_eq!(uint(field(e, 7)), 0, "Success");
    }
    // AddGroup needs Manage, which the auxiliary entry does not give: not
    // allowed, and no response either way.
    let add = fields(&[(0, u(0x0202)), (1, Value::Utf8("g".into()))]);
    let back = groupcast(
        &mut w,
        a,
        &gk,
        GROUP,
        2,
        gr::ID,
        gr::cmd::ADD_GROUP,
        add.clone(),
        iana(),
    );
    assert!(back.is_empty());
    let ev = tests(&w);
    assert_eq!(ev.len(), 4);
    assert_eq!(field(&ev[3], 6), Some(&Value::Bool(false)));
    // Allowed by an ACL entry for the group, it adds the endpoints, and
    // still nothing is answered.
    let acl = list([
        fields(&[
            (1, u(5)),
            (2, u(2)),
            (3, list([u(ADMIN)])),
            (4, Value::Null),
        ]),
        fields(&[
            (1, u(4)),
            (2, u(3)),
            (3, list([u(GROUP.into())])),
            (4, Value::Null),
        ]),
    ]);
    w.write(a, c, AttributePath::new(0, ac::ID, ac::attr::ACL), acl)
        .unwrap();
    write_key_map(&mut w, a, c, &[(GROUP, SET), (0x0202, SET)]);
    let back = groupcast(
        &mut w,
        a,
        &gk,
        GROUP,
        3,
        gr::ID,
        gr::cmd::ADD_GROUP,
        add,
        iana(),
    );
    assert!(back.is_empty());
    assert_eq!(w.node.core().groups.groups_of(fi, ep), vec![GROUP, 0x0202]);
    let view = fields(&[(0, u(0x0202))]);
    let back = groupcast(
        &mut w,
        a,
        &gk,
        GROUP,
        4,
        gr::ID,
        gr::cmd::VIEW_GROUP,
        view,
        iana(),
    );
    assert!(back.is_empty());
    let remove = fields(&[(0, u(0x0202))]);
    let back = groupcast(
        &mut w,
        a,
        &gk,
        GROUP,
        5,
        gr::ID,
        gr::cmd::REMOVE_GROUP,
        remove,
        iana(),
    );
    assert!(back.is_empty());
    assert_eq!(w.node.core().groups.groups_of(fi, ep), vec![GROUP]);
    // Failures: a replay, then a key the node does not have.
    let before = tests(&w).len();
    groupcast(&mut w, a, &gk, GROUP, 5, COUNTER, 0, fields(&[]), iana());
    let ev = tests(&w);
    assert_eq!(ev.len(), before + 1);
    assert_eq!(uint(field(&ev[before], 7)), 2, "MessageReplay");
    assert_eq!(uint(field(&ev[before], 2)), u64::from(GROUP));
    let unknown = GroupKey::derive(fi, 0x0999, &[0x77; 16], &cfid(&w, fi), vec![GROUP]);
    groupcast(
        &mut w,
        a,
        &unknown,
        GROUP,
        6,
        COUNTER,
        0,
        fields(&[]),
        iana(),
    );
    let ev = tests(&w);
    assert_eq!(uint(field(&ev[before + 1], 7)), 4, "NoAvailableKey");
    assert_eq!(field(&ev[before + 1], 2), None);
    assert_eq!(l.count.load(Ordering::SeqCst), 1);
    // After the duration: no more events, FabricUnderTest 0.
    w.advance(Duration::from_secs(31));
    assert_eq!(
        uint(Some(
            &w.read(a, c, gc::ID, gc::attr::FABRIC_UNDER_TEST).unwrap()
        )),
        0
    );
    let before = tests(&w).len();
    groupcast(&mut w, a, &gk, GROUP, 7, COUNTER, 0, fields(&[]), iana());
    assert_eq!(l.count.load(Ordering::SeqCst), 2);
    assert_eq!(tests(&w).len(), before);
    // DisableTesting ends it at once; DurationSeconds defaults to 60.
    assert_eq!(enable(&mut w, None), Status::SUCCESS);
    w.advance(Duration::from_secs(59));
    assert_eq!(
        uint(Some(
            &w.read(a, c, gc::ID, gc::attr::FABRIC_UNDER_TEST).unwrap()
        )),
        u64::from(fi)
    );
    let r = w.invoke(
        a,
        c,
        gc::ID,
        gc::cmd::GROUPCAST_TESTING,
        fields(&[(0, u(0))]),
        None,
    );
    assert_eq!(st(r), Status::SUCCESS);
    assert_eq!(
        uint(Some(
            &w.read(a, c, gc::ID, gc::attr::FABRIC_UNDER_TEST).unwrap()
        )),
        0
    );
}

// Testing belongs to the last fabric that enabled it; another fabric's
// DisableTesting does not end it.
// req: CORE-11.27.7.6-005, CORE-11.27.6.5-002
#[test]
fn testing_belongs_to_the_last_fabric() {
    let (mut w, a, fi, c, _) = setup();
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
    let testing = |w: &mut World, who: usize, s: SessionHandle, op: u64| {
        st(w.invoke(
            who,
            s,
            gc::ID,
            gc::cmd::GROUPCAST_TESTING,
            fields(&[(0, u(op))]),
            None,
        ))
    };
    assert_eq!(testing(&mut w, a, c, 1), Status::SUCCESS);
    assert_eq!(w.node.core().fabric_under_test(), fi);
    assert_eq!(testing(&mut w, b2, p, 0), Status::SUCCESS);
    assert_eq!(w.node.core().fabric_under_test(), fi);
    assert_eq!(testing(&mut w, b2, p, 1), Status::SUCCESS);
    assert_eq!(w.node.core().fabric_under_test(), f2);
    assert_eq!(testing(&mut w, a, c, 0), Status::SUCCESS);
    assert_eq!(w.node.core().fabric_under_test(), f2);
    assert_eq!(testing(&mut w, b2, p, 0), Status::SUCCESS);
    assert_eq!(w.node.core().fabric_under_test(), 0);
}

// Group state survives a restart; testing does not.
// req: CORE-2.11.1.2-010, CORE-11.27.6.5-004
#[test]
fn group_state_survives_a_restart() {
    let (mut w, a, fi, c, l) = setup();
    let ep = l.endpoint;
    let ok = key_set(SET, &[(Some(KEY), Some(10))]);
    assert_eq!(key_set_write(&mut w, a, c, ok), Status::SUCCESS);
    assert_eq!(
        join(&mut w, a, c, GROUP, &[ep], SET, None, Some(true), Some(1)),
        Status::SUCCESS
    );
    let r = w.invoke(
        a,
        c,
        gc::ID,
        gc::cmd::GROUPCAST_TESTING,
        fields(&[(0, u(1))]),
        None,
    );
    assert_eq!(st(r), Status::SUCCESS);
    let before = w.node.core().groups.to_value();
    let mut w = w.restart();
    let a = w.admin();
    let mut d = drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).unwrap();
    assert_eq!(w.node.core().groups.to_value(), before);
    assert_eq!(w.node.core().fabric_under_test(), 0);
    assert_eq!(
        w.node.multicast_addresses(),
        vec![per_group_multicast(FABRIC_ID, GROUP)]
    );
    let l = light(&mut w, b"lamp", true).unwrap();
    assert_eq!(l.endpoint, ep);
    assert_eq!(
        memberships(&mut w, a, c),
        vec![(GROUP, vec![ep], SET, true, 1)]
    );
    assert_eq!(
        items(&w.read(a, c, ac::ID, ac::attr::AUXILIARY_ACL).unwrap()).len(),
        1
    );
    // And group messages are received again.
    let gk = GroupKey::derive(fi, SET, &KEY, &cfid(&w, fi), vec![GROUP]);
    let to = IpAddr::V6(per_group_multicast(FABRIC_ID, GROUP));
    groupcast(&mut w, a, &gk, GROUP, 1, COUNTER, 0, fields(&[]), to);
    assert_eq!(l.count.load(Ordering::SeqCst), 1);
}

// RemoveFabric takes the fabric's group state with it.
// req: CORE-4.17.2.1-002
#[test]
fn removing_the_fabric_clears_its_groups() {
    let (mut w, a, fi, c, l) = setup();
    assert_eq!(
        join(
            &mut w,
            a,
            c,
            GROUP,
            &[l.endpoint],
            SET,
            Some(KEY),
            Some(true),
            None
        ),
        Status::SUCCESS
    );
    assert!(!w.node.engine.access_control.state.auxiliary.is_empty());
    let r = w.invoke(
        a,
        c,
        oc::ID,
        oc::cmd::REMOVE_FABRIC,
        fields(&[(0, u(fi.into()))]),
        Some(oc::cmd::NOC_RESPONSE),
    );
    let _ = r;
    w.pump();
    assert!(w.node.core().groups.fabric(fi).is_none());
    assert!(w.node.multicast_addresses().is_empty());
    assert!(w.node.engine.access_control.state.auxiliary.is_empty());
}

// A group with more than 255 endpoints is split over consecutive entries,
// alike but for disjoint endpoints, as few as can hold them.
// req: CORE-11.27.6.1-004, CORE-11.27.6.1-005, CORE-11.27.6.1-006, CORE-11.27.6.1-007, CORE-11.27.6.1-008, CORE-11.27.6.1-009
#[test]
fn large_groups_are_split_at_255_endpoints() {
    let (mut w, a, fi, c, _) = setup();
    let cf = cfid(&w, fi);
    {
        let mut core = w.node.core();
        let g = &mut core.groups;
        let write = weft_node::groups::KeySetWrite {
            id: SET,
            policy: 0,
            slots: [(Some(KEY.to_vec()), Some(10)), (None, None), (None, None)],
        };
        assert_eq!(g.key_set_write(fi, &cf, &write), Status::SUCCESS);
        assert_eq!(g.set_key_map(fi, &[(9, SET), (10, SET)]), Status::SUCCESS);
        for ep in 1..=300 {
            assert_eq!(g.add_group(fi, ep, 9, "big"), Status::SUCCESS);
        }
        assert_eq!(g.add_group(fi, 7, 10, ""), Status::SUCCESS);
    }
    let m = memberships(&mut w, a, c);
    assert_eq!(m.len(), 3);
    assert_eq!((m[0].0, m[1].0, m[2].0), (9, 9, 10));
    assert_eq!(m[0].1, (1..=255).collect::<Vec<u16>>());
    assert_eq!(m[1].1, (256..=300).collect::<Vec<u16>>());
    assert_eq!((m[0].2, m[0].3, m[0].4), (m[1].2, m[1].3, m[1].4));
    let t = group_table(&mut w, a, c);
    assert_eq!(t.len(), 3);
    assert_eq!(t[0].1.len() + t[1].1.len(), 300);
    assert_eq!((t[0].2.as_str(), t[1].2.as_str()), ("big", "big"));
}

// With Groupcast, MaxGroupsPerFabric is 0; GroupKeyMap is bounded by the
// GroupIDs a fabric may use instead (the development notes).
// req: CORE-11.2.6.3-003, CORE-11.2.6.3-004
#[test]
fn the_group_key_map_is_bounded() {
    let (mut w, a, _, c, _) = setup();
    let per = w.node.core().groups.limits.per_fabric() as u16;
    let fits: Vec<(u16, u16)> = (1..=per).map(|g| (g, SET)).collect();
    assert_eq!(write_key_map(&mut w, a, c, &fits), vec![Status::SUCCESS]);
    let over: Vec<(u16, u16)> = (1..=per + 1).map(|g| (g, SET)).collect();
    let st = write_key_map(&mut w, a, c, &over);
    assert_eq!(st, vec![Status::RESOURCE_EXHAUSTED]);
    assert_eq!(key_map(&mut w, a, c).len(), usize::from(per));
}

// A group command to a device that follows its thing's reports comes to
// the application as a command with its group and fields, ticket 0, and
// no one waits for it.
// req: CORE-8.3.1.2-002
#[test]
fn a_group_command_to_a_following_device_names_its_group() {
    use weft_node::app::Device;
    use weft_node::app::identify::{self as idf, IdentifyType};
    use weft_node::app::on_off::{self as oo, feature as oof};
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (fi, c) = w.commission(a, NODE);
    let d = Device::new()
        .with_identify(idf::Config {
            identify_type: IdentifyType::LightOutput,
            trigger_effect: false,
        })
        .with_on_off(oo::Config {
            features: oof::LT,
            on: false,
        })
        .with_groups(true)
        .following_reports();
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![device()],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let ep = w.node.expose(b"lamp", e, now).unwrap();
    assert_eq!(
        join(&mut w, a, c, GROUP, &[ep], SET, Some(KEY), Some(true), None),
        Status::SUCCESS
    );
    let gk = GroupKey::derive(fi, SET, &KEY, &cfid(&w, fi), vec![GROUP]);
    let back = groupcast(
        &mut w,
        a,
        &gk,
        GROUP,
        1,
        oo::ID,
        oo::cmd::ON,
        fields(&[]),
        iana(),
    );
    assert!(back.is_empty(), "{back:?}");
    let cmds = w.node.take_commands();
    assert_eq!(cmds.len(), 1, "{cmds:?}");
    let (n, cmd) = &cmds[0];
    assert_eq!(*n, ep);
    assert_eq!((cmd.ticket, cmd.group), (0, Some(GROUP)));
    assert_eq!((cmd.cluster, cmd.command), (oo::ID, oo::cmd::ON));
    assert_eq!(cmd.fields, fields(&[]));
    // Completing it does nothing: no one waits.
    let now = w.now;
    assert!(!w.node.complete_command(0, Ok(()), now).unwrap());
    assert!(
        w.node
            .take_effects()
            .iter()
            .all(|(_, e)| !matches!(e, weft_node::app::Effect::OnOff { .. }))
    );
}
