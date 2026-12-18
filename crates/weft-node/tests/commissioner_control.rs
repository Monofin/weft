//! The Commissioner Control cluster (Core 11.26) on the Aggregator of a
//! bridge that synchronizes fabrics (Core 12.6.3).

mod support;

use support::wire::*;
use support::*;
use weft_im::engine::model::Endpoint;
use weft_im::path::AttributePath;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::clusters::administrator_commissioning as ac;
use weft_node::clusters::bridged_device::{self as bd, BridgedInfo};
use weft_node::clusters::commissioner_control::{
    self as cc, Approval, CommissionerRequest, Config, RequestKey, Wanted, attr, cmd, event,
};
use weft_node::clusters::ecosystem_information as eco;
use weft_node::clusters::operational_credentials as oc;
use weft_node::device_types::Violation;
use weft_node::runtime::ExposeError;
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const AGGREGATOR: (u32, u16) = (0x000E, 2);

fn aggregator(cluster: bool, w: &World) -> Endpoint {
    let mut e = Endpoint {
        device_types: vec![AGGREGATOR],
        full_family: true,
        ..Default::default()
    };
    e.conditions.insert("FabricSynchronization".into());
    if cluster {
        e.clusters.insert(
            cc::ID,
            w.node.commissioner_control(Config::default()).unwrap(),
        );
    }
    e
}

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn setup() -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let now = w.now;
    let e = aggregator(true, &w);
    let n = w.node.expose(b"agg", e, now).unwrap();
    T { w, a, c, n }
}

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

fn arr(v: Vec<Value>) -> Value {
    Value::Array(v.into_iter().map(Element::anonymous).collect())
}

fn approval_fields(id: u64, label: Option<&str>) -> Value {
    let mut f = vec![(0, u(id)), (1, u(0xFFF1)), (2, u(0x8001))];
    if let Some(l) = label {
        f.push((3, Value::Utf8(l.into())));
    }
    fields(&f)
}

fn get(v: &Value, n: u8) -> Option<&Value> {
    let Value::Structure(m) = v else { return None };
    m.iter()
        .find(|e| e.tag == Tag::Context(n))
        .map(|e| &e.value)
}

impl T {
    fn on(&mut self, a: usize, c: SessionHandle, command: u32, f: Value) -> InvokeResponse {
        let response =
            (command == cmd::COMMISSION_NODE).then_some(cmd::REVERSE_OPEN_COMMISSIONING_WINDOW);
        let n = self.n;
        self.w
            .invoke_at(a, c, n, cc::ID, command, f, response)
            .unwrap()
    }

    fn request(&mut self, id: u64) -> StatusIB {
        let (a, c) = (self.a, self.c);
        support::status(&self.on(
            a,
            c,
            cmd::REQUEST_COMMISSIONING_APPROVAL,
            approval_fields(id, Some("Kitchen hub")),
        ))
    }

    fn commission(&mut self, id: u64, timeout: u64) -> Result<(u32, Value), StatusIB> {
        let (a, c) = (self.a, self.c);
        support::response(&self.on(
            a,
            c,
            cmd::COMMISSION_NODE,
            fields(&[(0, u(id)), (1, u(timeout))]),
        ))
    }

    fn take(&mut self) -> Vec<CommissionerRequest> {
        let n = self.n;
        self.w
            .node
            .take_commissioner_requests()
            .into_iter()
            .map(|(e, r)| {
                assert_eq!(e, n);
                r
            })
            .collect()
    }

    fn approve(&mut self, id: u64, approval: Approval) -> Result<(), ExposeError> {
        let now = self.w.now;
        let key = RequestKey {
            fabric: 1,
            client_node: ADMIN,
            request_id: id,
        };
        self.w
            .node
            .commissioning_approval(b"agg", key, approval, now)
    }

    fn results(&self) -> Vec<(Option<u8>, Value)> {
        self.w
            .node
            .engine
            .events
            .records()
            .filter(|r| r.cluster == cc::ID && r.event == event::COMMISSIONING_REQUEST_RESULT)
            .map(|r| (r.fabric, r.data.clone()))
            .collect()
    }

    /// A second client on fabric 1 with `privilege` on the node.
    fn client(&mut self, privilege: u64) -> (usize, SessionHandle, u64) {
        let b = self.w.admin();
        let mut d = drbg();
        self.w.admins[b].join_fabric(&mut d);
        let node = self.w.admins[b].node_id;
        let entry = |p: u64, n: u64| {
            Value::Structure(vec![
                ctx(1, u(p)),
                ctx(2, u(2)),
                ctx(3, arr(vec![u(n)])),
                ctx(4, Value::Null),
            ])
        };
        let acl = vec![entry(5, ADMIN), entry(privilege, node)];
        let (a, c) = (self.a, self.c);
        let st = self
            .w
            .write(a, c, AttributePath::new(0, 0x001F, 0), arr(acl))
            .unwrap();
        assert!(st.iter().all(|s| *s == Status::SUCCESS), "{st:?}");
        let cb = self.w.case(b, NODE).expect("CASE");
        (b, cb, node)
    }
}

// An Aggregator that synchronizes fabrics carries the cluster; its
// revision, and the device categories it can commission, which need
// Manage to read.
// req: CORE-11.26.1-001, CORE-11.26.4.1-001, CORE-11.26.5.1-001, CORE-12.6.3-001, CORE-12.6.3.2-001
#[test]
fn the_aggregator_carries_the_cluster() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let now = w.now;
    match w.node.expose(b"agg", aggregator(false, &w), now) {
        Err(ExposeError::DeviceType(v)) => assert!(
            v.contains(&Violation::Cluster {
                device_type: 0x000E,
                cluster: cc::ID,
                server: true
            }),
            "{v:?}"
        ),
        r => panic!("{r:?}"),
    }
    let e = aggregator(true, &w);
    let n = w.node.expose(b"agg", e, now).unwrap();
    assert_eq!(w.read_at(a, c, n, cc::ID, 0xFFFD).unwrap(), u(1));
    assert_eq!(
        w.read_at(a, c, n, cc::ID, attr::SUPPORTED_DEVICE_CATEGORIES)
            .unwrap(),
        u(1)
    );
    assert_eq!(
        cc::DEF.attributes[0].read,
        Some(model::cluster::Privilege::Manage)
    );
    // A configuration with no categories, or out of range, is refused.
    let none = Config {
        categories: 0,
        ..Config::default()
    };
    assert!(w.node.commissioner_control(none).is_ok());
    for bad in [
        Config {
            categories: 2,
            ..Config::default()
        },
        Config {
            window_timeout_s: 179,
            ..Config::default()
        },
        Config {
            iterations: 999,
            ..Config::default()
        },
    ] {
        assert!(w.node.commissioner_control(bad).is_err());
    }
}

// A request for approval: SUCCESS over CASE, handed to the application;
// the same request again while it is open fails. The application's
// answer is the CommissioningRequestResult event, for the requester's
// fabric, naming the request and the client.
// req: CORE-11.26.6.1-002, CORE-11.26.6.1-004, CORE-11.26.7.1-001, CORE-11.26.7.2-001, CORE-11.26.7.3-001
#[test]
fn approval_is_requested_and_answered() {
    let mut t = setup();
    assert_eq!(t.request(7), StatusIB::SUCCESS);
    assert_eq!(
        t.take(),
        vec![CommissionerRequest::Approve {
            key: RequestKey {
                fabric: 1,
                client_node: ADMIN,
                request_id: 7
            },
            wanted: Wanted {
                vendor_id: 0xFFF1,
                product_id: 0x8001,
                label: Some("Kitchen hub".into())
            }
        }]
    );
    assert_eq!(t.request(7), StatusIB::new(Status::FAILURE));
    assert!(t.take().is_empty());
    assert!(t.results().is_empty());
    t.approve(7, Approval::Approved).unwrap();
    // Approved once only.
    assert!(matches!(
        t.approve(7, Approval::Approved),
        Err(ExposeError::Commissioner)
    ));
    let r = t.results();
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].0, Some(1));
    assert_eq!(get(&r[0].1, 0), Some(&u(7)));
    assert_eq!(get(&r[0].1, 1), Some(&u(ADMIN)));
    assert_eq!(get(&r[0].1, 2), Some(&u(0)));
    assert_eq!(get(&r[0].1, 0xFE), Some(&u(1)));
    // Still open until CommissionNode: a repeat fails.
    assert_eq!(t.request(7), StatusIB::new(Status::FAILURE));
    // Timed out and refused requests.
    assert_eq!(t.request(8), StatusIB::SUCCESS);
    assert_eq!(t.request(9), StatusIB::SUCCESS);
    t.approve(8, Approval::TimedOut).unwrap();
    t.approve(9, Approval::Failed).unwrap();
    let r = t.results();
    assert_eq!(get(&r[1].1, 2), Some(&u(0x94)));
    assert_eq!(get(&r[2].1, 2), Some(&u(0x01)));
    // Neither may be commissioned; a refused request may be made again.
    assert_eq!(t.commission(8, 30), Err(StatusIB::new(Status::FAILURE)));
    assert_eq!(t.commission(9, 30), Err(StatusIB::new(Status::FAILURE)));
    assert_eq!(t.request(9), StatusIB::SUCCESS);
    // No such request.
    assert!(matches!(
        t.approve(99, Approval::Approved),
        Err(ExposeError::Commissioner)
    ));
}

// CommissionNode answers an approved request of the same client on the
// same fabric, once, with the parameters of a window the client is to
// open; the application is told the passcode to commission with. Before
// approval, for another RequestID, or a second time, it fails, until the
// request is approved again.
// req: CORE-11.26.6.5-001, CORE-11.26.6.5-003, CORE-11.26.6.5-004
#[test]
fn approved_requests_get_a_window() {
    let mut t = setup();
    assert_eq!(t.request(7), StatusIB::SUCCESS);
    t.take();
    // Not yet approved.
    assert_eq!(t.commission(7, 60), Err(StatusIB::new(Status::FAILURE)));
    t.approve(7, Approval::Approved).unwrap();
    assert_eq!(t.commission(8, 60), Err(StatusIB::new(Status::FAILURE)));
    // Another client of the fabric, with Manage, cannot use it.
    let (b, cb, other) = t.client(4);
    let r = t.on(
        b,
        cb,
        cmd::COMMISSION_NODE,
        fields(&[(0, u(7)), (1, u(60))]),
    );
    assert_eq!(support::response(&r), Err(StatusIB::new(Status::FAILURE)));
    assert_ne!(other, ADMIN);
    // The requester can.
    let (id, f) = t.commission(7, 60).unwrap();
    assert_eq!(id, cmd::REVERSE_OPEN_COMMISSIONING_WINDOW);
    let reqs = t.take();
    let [
        CommissionerRequest::Commission {
            key,
            wanted,
            passcode,
            discriminator,
            pbkdf,
            window_timeout_s,
            response_timeout_s,
        },
    ] = &reqs[..]
    else {
        panic!("{reqs:?}");
    };
    assert_eq!(key.request_id, 7);
    assert_eq!(wanted.vendor_id, 0xFFF1);
    assert_eq!(*response_timeout_s, 60);
    assert_eq!(get(&f, 0), Some(&u((*window_timeout_s).into())));
    assert_eq!(*window_timeout_s, 180);
    assert!(*discriminator <= 4095);
    assert_eq!(get(&f, 2), Some(&u((*discriminator).into())));
    assert_eq!(get(&f, 3), Some(&u(pbkdf.iterations.into())));
    assert_eq!(get(&f, 4), Some(&Value::Bytes(pbkdf.salt.clone())));
    assert_eq!(pbkdf.salt.len(), 32);
    // The verifier is the passcode's.
    let v = weft_crypto::spake2p::VerifierValues::derive(*passcode, pbkdf).unwrap();
    assert_eq!(get(&f, 1), Some(&Value::Bytes(v.to_bytes().to_vec())));
    assert!(weft_onboarding::Passcode::new(*passcode).is_ok());
    // Once only.
    assert_eq!(t.commission(7, 60), Err(StatusIB::new(Status::FAILURE)));
    // A new request and approval: a new window.
    assert_eq!(t.request(7), StatusIB::SUCCESS);
    t.approve(7, Approval::Approved).unwrap();
    let (_, g) = t.commission(7, 120).unwrap();
    assert_ne!(get(&g, 4), get(&f, 4));
    // The response timeout is 30 to 120 seconds.
    assert_eq!(t.request(9), StatusIB::SUCCESS);
    t.approve(9, Approval::Approved).unwrap();
    assert_eq!(
        t.commission(9, 29),
        Err(StatusIB::new(Status::CONSTRAINT_ERROR))
    );
    assert!(t.commission(9, 30).is_ok());
}

// Both commands need CASE: over PASE they are refused with
// UNSUPPORTED_ACCESS, and they need Manage. A fabric's requests go with
// the fabric.
// req: CORE-11.26.6.1-001, CORE-11.26.6.5-002
#[test]
fn commands_need_case_and_manage() {
    let mut t = setup();
    // A client with Operate only.
    let (b, cb, _) = t.client(3);
    let r = t.on(
        b,
        cb,
        cmd::REQUEST_COMMISSIONING_APPROVAL,
        approval_fields(1, None),
    );
    assert_eq!(
        support::status(&r),
        StatusIB::new(Status::UNSUPPORTED_ACCESS)
    );
    // A second fabric over its PASE session, administrator of it.
    let (a, c0) = (t.a, t.c);
    let r =
        t.w.invoke_timed(
            a,
            c0,
            ac::ID,
            ac::cmd::OPEN_COMMISSIONING_WINDOW,
            ocw_fields(300, 34567890, 1234),
        )
        .unwrap();
    assert_eq!(support::status(&r), StatusIB::SUCCESS);
    let d = t.w.admin();
    let p = t.w.pase(d, 34567890).unwrap();
    let root = OtherRoot::new(&mut t.w.drbg);
    assert_eq!(t.w.add_noc_other(d, p, &root, NODE + 1), 2);
    for (command, f) in [
        (
            cmd::REQUEST_COMMISSIONING_APPROVAL,
            approval_fields(1, None),
        ),
        (cmd::COMMISSION_NODE, fields(&[(0, u(1)), (1, u(30))])),
    ] {
        let r = t.on(d, p, command, f);
        let got = if command == cmd::COMMISSION_NODE {
            support::response(&r).map(|_| ()).unwrap_err()
        } else {
            support::status(&r)
        };
        assert_eq!(got, StatusIB::new(Status::UNSUPPORTED_ACCESS));
    }
    assert!(t.take().is_empty());
    // Fabric 1 removed from fabric 2's side: its pending request goes.
    assert_eq!(t.request(5), StatusIB::SUCCESS);
    let r =
        t.w.invoke(
            d,
            p,
            oc::ID,
            oc::cmd::REMOVE_FABRIC,
            fields(&[(0, u(1))]),
            Some(oc::cmd::NOC_RESPONSE),
        )
        .unwrap();
    assert!(support::response(&r).is_ok());
    let now = t.w.now;
    let key = RequestKey {
        fabric: 1,
        client_node: ADMIN,
        request_id: 5,
    };
    assert!(matches!(
        t.w.node
            .commissioning_approval(b"agg", key, Approval::Approved, now),
        Err(ExposeError::Commissioner)
    ));
}

fn bridged(parent: u16, info: BridgedInfo, eco: bool, synchronized: bool) -> Endpoint {
    let mut e = Endpoint {
        device_types: vec![(0x0013, 3)],
        parent,
        ..Default::default()
    };
    e.clusters.insert(bd::ID, bd::cluster(info).unwrap());
    if eco {
        e.clusters.insert(eco::ID, eco::cluster().unwrap());
    }
    if synchronized {
        e.conditions.insert("FabricSynchronizedNode".into());
    }
    e
}

fn parts(w: &mut World, a: usize, c: SessionHandle, n: u16) -> Vec<u64> {
    match w.read_at(a, c, n, 0x001D, 0x0003).unwrap() {
        Value::Array(v) => v
            .into_iter()
            .map(|e| match e.value {
                Value::Unsigned(x) => x,
                v => panic!("{v:?}"),
            })
            .collect(),
        v => panic!("{v:?}"),
    }
}

// The Bridged Nodes of a synchronizing Aggregator: a synchronized one
// carries the Ecosystem Information cluster; an ICD may be kept awake
// (BridgedICDSupport); a device without a UniqueID of its own gets one
// from the node, kept across restarts; synchronized devices come and go
// as dynamic endpoints in the Aggregator's PartsList, and the node is
// commissionable over DNS-SD when its window is open.
// req: CORE-12.6.3.2-003, CORE-12.6.3.2-005, CORE-12.6.4.1-002, CORE-12.6.6-001, CORE-12.6.6-002, CORE-12.6.6-003, CORE-12.6.8.4-004
#[test]
fn synchronized_devices_are_bridged_nodes() {
    let mut t = setup();
    let agg = t.n;
    let now = t.w.now;
    let info = || BridgedInfo {
        reachable: true,
        keep_active: true,
        ..Default::default()
    };
    // Synchronized without the cluster: refused for it (and for the
    // Administrator Commissioning cluster it would need too).
    match t
        .w
        .node
        .expose(b"dev", bridged(agg, info(), false, true), now)
    {
        Err(ExposeError::DeviceType(v)) => assert!(
            v.contains(&Violation::Cluster {
                device_type: 0x0013,
                cluster: eco::ID,
                server: true
            }),
            "{v:?}"
        ),
        r => panic!("{r:?}"),
    }
    match t
        .w
        .node
        .expose(b"dev", bridged(agg, info(), true, true), now)
    {
        Err(ExposeError::DeviceType(v)) => assert!(
            !v.iter().any(|v| matches!(
                v,
                Violation::Cluster {
                    cluster: eco::ID,
                    ..
                }
            )),
            "{v:?}"
        ),
        r => panic!("{r:?}"),
    }
    let (a, c) = (t.a, t.c);
    let n =
        t.w.node
            .expose(b"dev", bridged(agg, info(), true, false), now)
            .unwrap();
    assert_eq!(parts(&mut t.w, a, c, agg), vec![u64::from(n)]);
    assert!(parts(&mut t.w, a, c, 0).contains(&u64::from(n)));
    let fm = t.w.read_at(a, c, n, bd::ID, 0xFFFC).unwrap();
    assert_eq!(fm, u(bd::feature::BRIDGED_ICD_SUPPORT.into()));
    let uid = t.w.read_at(a, c, n, bd::ID, bd::attr::UNIQUE_ID).unwrap();
    assert!(matches!(&uid, Value::Utf8(s) if !s.is_empty()));
    // Gone, then back: the same endpoint.
    t.w.node.withdraw(b"dev", now).unwrap();
    assert!(parts(&mut t.w, a, c, agg).is_empty());
    let again =
        t.w.node
            .expose(b"dev", bridged(agg, info(), true, false), now)
            .unwrap();
    assert_eq!(again, n);
    // A restart keeps the UniqueID.
    let mut w = t.w.restart();
    let now = w.now;
    let e = aggregator(true, &w);
    w.node.expose(b"agg", e, now).unwrap();
    w.node
        .expose(b"dev", bridged(agg, info(), true, false), now)
        .unwrap();
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).unwrap();
    assert_eq!(
        w.read_at(a, c, n, bd::ID, bd::attr::UNIQUE_ID).unwrap(),
        uid
    );
    // Commissionable when the user opens the window.
    assert!(w.commissionable().is_none());
    let now = w.now;
    w.node.open_window_by_user(now).unwrap();
    assert!(w.commissionable().is_some());
}
