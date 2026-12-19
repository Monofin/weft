//! Thread Network Diagnostics (Core 11.14) for a Thread interface the
//! application runs, on an application endpoint, end to end.

mod support;

use std::time::Duration;

use support::wire::*;
use support::{NODE, b, field, fields, u};
use weft_im::ib::EventReport;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::thread_border_router as tbr;
use weft_node::app::thread_dataset::{encode, tlv};
use weft_node::app::thread_network_diagnostics::{self as diag, Config, attr, event, fault, role};
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const CLUSTER_REVISION: u32 = 0xFFFD;
const FEATURE_MAP: u32 = 0xFFFC;
const ATTRIBUTE_LIST: u32 = 0xFFFB;
const ACCEPTED_COMMANDS: u32 = 0xFFF9;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn expose(w: &mut World, d: Device) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(b"radio", e, now).unwrap()
}

fn setup(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let n = expose(&mut w, d);
    T { w, a, c, n }
}

impl T {
    fn rd(&mut self, attribute: u32) -> Value {
        self.w
            .read_at(self.a, self.c, self.n, diag::ID, attribute)
            .unwrap()
    }

    fn rep(&mut self, attribute: u32, v: Value) -> bool {
        let now = self.w.now;
        self.w
            .node
            .report_attribute(b"radio", diag::ID, attribute, v, now)
            .is_ok()
    }

    fn reset(&mut self) -> Status {
        let r = self
            .w
            .invoke_at(
                self.a,
                self.c,
                self.n,
                diag::ID,
                diag::cmd::RESET_COUNTS,
                fields(&[]),
                None,
            )
            .unwrap();
        support::status(&r).status
    }

    fn events(&mut self) -> Vec<(u32, Value)> {
        self.w.advance(Duration::ZERO);
        self.w
            .take_event_reports(self.a)
            .into_iter()
            .filter_map(|r| match r {
                EventReport::Data(d) => Some((d.path.event.unwrap_or(0), d.data)),
                _ => None,
            })
            .collect()
    }
}

fn list(items: Vec<Value>) -> Value {
    Value::Array(
        items
            .into_iter()
            .map(|v| Element::new(Tag::Anonymous, v))
            .collect(),
    )
}

fn ids(v: Value) -> Vec<u64> {
    let Value::Array(l) = v else { panic!() };
    l.into_iter()
        .map(|e| match e.value {
            Value::Unsigned(n) => n,
            _ => panic!(),
        })
        .collect()
}

fn neighbor(rssi: Value, error_rate: u64) -> Value {
    fields(&[
        (0, u(0x0011_2233_AABB_CCDD)),
        (1, u(12)),
        (2, u(0x44AA)),
        (3, u(1000)),
        (4, u(20)),
        (5, u(200)),
        (6, rssi.clone()),
        (7, rssi),
        (8, u(error_rate)),
        (9, u(0)),
        (10, Value::Bool(true)),
        (11, Value::Bool(true)),
        (12, Value::Bool(true)),
        (13, Value::Bool(false)),
    ])
}

fn route() -> Value {
    fields(&[
        (0, u(0x0011_2233_AABB_CCDD)),
        (1, u(0x4400)),
        (2, u(17)),
        (3, u(17)),
        (4, u(1)),
        (5, u(3)),
        (6, u(3)),
        (7, u(5)),
        (8, Value::Bool(true)),
        (9, Value::Bool(true)),
    ])
}

// The revision, the features configured, and the elements they bring;
// with nothing reported the network values are null, the tables and the
// fault list empty and the counters 0.
// req: CORE-11.14.1-001, CORE-11.14.4-001, CORE-11.14.6.1-002, CORE-11.14.6.2-002, CORE-11.14.6.3-002, CORE-11.14.6.4-002, CORE-11.14.6.5-002, CORE-11.14.6.6-002, CORE-11.14.6.10-002, CORE-11.14.6.11-002, CORE-11.14.6.12-002, CORE-11.14.6.13-002, CORE-11.14.6.14-002, CORE-11.14.6.57-001, CORE-11.14.6.58-001, CORE-11.14.6.59-001, CORE-11.14.6.60-002, CORE-11.14.6.61-002, CORE-11.14.6.63-005, CORE-11.14.5.6-002, CORE-11.14.5.6-004
#[test]
fn diagnostics_start_empty() {
    let mut t = setup(Device::new().with_thread_network_diagnostics(Config::full()));
    assert_eq!(t.rd(CLUSTER_REVISION), u(3));
    assert_eq!(t.rd(FEATURE_MAP), u(0x0F));
    let list_ = ids(t.rd(ATTRIBUTE_LIST));
    for id in 0x00..=0x3E {
        assert!(list_.contains(&id), "{id:#x}");
    }
    // ExtAddress and Rloc16 are provisional: there only with the feature.
    let provisional = cfg!(feature = "provisional");
    assert_eq!(list_.contains(&0x3F), provisional);
    assert_eq!(list_.contains(&0x40), provisional);
    assert_eq!(ids(t.rd(ACCEPTED_COMMANDS)), vec![0]);
    for a in [
        attr::CHANNEL,
        attr::ROUTING_ROLE,
        attr::NETWORK_NAME,
        attr::PAN_ID,
        attr::EXTENDED_PAN_ID,
        attr::MESH_LOCAL_PREFIX,
        attr::PARTITION_ID,
        attr::WEIGHTING,
        attr::DATA_VERSION,
        attr::STABLE_DATA_VERSION,
        attr::LEADER_ROUTER_ID,
        attr::ACTIVE_TIMESTAMP,
        attr::PENDING_TIMESTAMP,
        attr::DELAY,
        attr::SECURITY_POLICY,
        attr::CHANNEL_PAGE0_MASK,
        attr::OPERATIONAL_DATASET_COMPONENTS,
    ] {
        assert_eq!(t.rd(a), Value::Null, "{a:#x}");
    }
    assert_eq!(t.rd(attr::NEIGHBOR_TABLE), list(vec![]));
    assert_eq!(t.rd(attr::ROUTE_TABLE), list(vec![]));
    assert_eq!(t.rd(attr::ACTIVE_NETWORK_FAULTS_LIST), list(vec![]));
    for a in [attr::OVERRUN_COUNT, 0x0E, 0x15, 0x16, 0x37] {
        assert_eq!(t.rd(a), u(0), "{a:#x}");
    }
}

// Without the features the counters and ResetCounts are not there.
// req: CORE-11.14.4-001
#[test]
fn diagnostics_without_features() {
    let mut t = setup(Device::new().with_thread_network_diagnostics(Config::default()));
    assert_eq!(t.rd(FEATURE_MAP), u(0));
    let list_ = ids(t.rd(ATTRIBUTE_LIST));
    for id in [attr::OVERRUN_COUNT, 0x0E, 0x16, 0x37, 0x38, 0x39, 0x3A] {
        assert!(!list_.contains(&u64::from(id)), "{id:#x}");
    }
    assert!(ids(t.rd(ACCEPTED_COMMANDS)).is_empty());
}

// What the radio reports shows, once checked against each attribute's
// type: role, partition, leader data, tables and counters.
// req: CORE-11.14.6.2-001, CORE-11.14.6.8-001, CORE-11.14.6.9-001, CORE-11.14.6.10-001, CORE-11.14.6.11-001, CORE-11.14.6.12-001, CORE-11.14.6.13-001, CORE-11.14.6.14-001, CORE-11.14.5.4-001, CORE-11.14.5.4-002, CORE-11.14.5.4-003, CORE-11.14.5.4-004, CORE-11.14.5.4-006, CORE-11.14.5.4-008, CORE-11.14.5.4-009, CORE-11.14.5.4-010, CORE-11.14.5.4-011, CORE-11.14.5.4-012, CORE-11.14.5.4-013, CORE-11.14.5.4-014, CORE-11.14.5.4-015, CORE-11.14.5.4-016, CORE-11.14.5.4-017, CORE-11.14.5.4-018, CORE-11.14.5.4-019, CORE-11.14.5.4-020, CORE-11.14.5.5-001, CORE-11.14.5.5-002, CORE-11.14.5.5-003, CORE-11.14.5.5-004, CORE-11.14.5.5-005, CORE-11.14.5.5-006, CORE-11.14.5.5-007, CORE-11.14.5.5-008, CORE-11.14.5.5-009, CORE-11.14.5.5-010, CORE-11.14.6.15-001, CORE-11.14.6.16-001, CORE-11.14.6.17-001, CORE-11.14.6.18-001, CORE-11.14.6.19-001, CORE-11.14.6.20-001, CORE-11.14.6.21-001, CORE-11.14.6.22-001, CORE-11.14.6.23-001, CORE-11.14.6.24-001, CORE-11.14.6.25-001, CORE-11.14.6.26-001, CORE-11.14.6.27-001, CORE-11.14.6.28-001, CORE-11.14.6.29-001, CORE-11.14.6.30-001, CORE-11.14.6.31-001, CORE-11.14.6.32-001, CORE-11.14.6.33-001, CORE-11.14.6.34-001, CORE-11.14.6.35-001, CORE-11.14.6.36-001, CORE-11.14.6.37-001, CORE-11.14.6.38-001, CORE-11.14.6.39-001, CORE-11.14.6.40-001, CORE-11.14.6.41-001, CORE-11.14.6.42-001, CORE-11.14.6.43-001, CORE-11.14.6.44-001, CORE-11.14.6.45-001, CORE-11.14.6.46-001, CORE-11.14.6.47-001, CORE-11.14.6.48-001, CORE-11.14.6.49-001, CORE-11.14.6.50-001, CORE-11.14.6.51-001, CORE-11.14.6.52-001, CORE-11.14.6.53-001, CORE-11.14.6.54-001, CORE-11.14.6.55-001, CORE-11.14.6.56-001
#[test]
fn diagnostics_show_what_the_radio_reports() {
    let mut t = setup(Device::new().with_thread_network_diagnostics(Config::full()));
    assert!(t.rep(attr::ROUTING_ROLE, u(role::LEADER.into())));
    assert_eq!(t.rd(attr::ROUTING_ROLE), u(6));
    assert!(!t.rep(attr::ROUTING_ROLE, u(7)));
    assert!(t.rep(attr::PARTITION_ID, u(0xDEAD_BEEF)));
    assert!(t.rep(attr::WEIGHTING, u(64)));
    assert!(!t.rep(attr::WEIGHTING, u(256)));
    assert!(t.rep(attr::DATA_VERSION, u(3)));
    assert!(t.rep(attr::STABLE_DATA_VERSION, u(2)));
    assert!(t.rep(attr::LEADER_ROUTER_ID, u(62)));
    assert!(!t.rep(attr::LEADER_ROUTER_ID, u(63)));
    assert_eq!(t.rd(attr::PARTITION_ID), u(0xDEAD_BEEF));
    assert_eq!(t.rd(attr::LEADER_ROUTER_ID), u(62));
    // A neighbour with no frames yet has null RSSIs.
    let table = list(vec![
        neighbor(Value::Signed(-60), 4),
        neighbor(Value::Null, 0),
    ]);
    assert!(t.rep(attr::NEIGHBOR_TABLE, table.clone()));
    assert_eq!(t.rd(attr::NEIGHBOR_TABLE), table);
    // Above 0 dBm, or above 100 %, is refused.
    assert!(!t.rep(
        attr::NEIGHBOR_TABLE,
        list(vec![neighbor(Value::Signed(1), 4)])
    ));
    assert!(!t.rep(attr::NEIGHBOR_TABLE, list(vec![neighbor(Value::Null, 101)])));
    let routes = list(vec![route()]);
    assert!(t.rep(attr::ROUTE_TABLE, routes.clone()));
    assert_eq!(t.rd(attr::ROUTE_TABLE), routes);
    // Every MLE and MAC counter.
    for id in 0x0E..=0x37u32 {
        assert!(t.rep(id, u(u64::from(id) + 1000)));
        assert_eq!(t.rd(id), u(u64::from(id) + 1000));
    }
    assert!(t.rep(0x0E, u(2)));
    assert!(t.rep(0x16, u(1000)));
    assert!(t.rep(0x37, u(9)));
    assert_eq!(t.rd(0x0E), u(2));
    assert_eq!(t.rd(0x16), u(1000));
    assert_eq!(t.rd(0x37), u(9));
    assert!(!t.rep(0x0E, u(0x1_0000)));
}

fn dataset(ts: u64) -> Vec<u8> {
    encode(&[
        (tlv::ACTIVE_TIMESTAMP, &ts.to_be_bytes()),
        (tlv::CHANNEL, &[0, 0, 15]),
        (tlv::CHANNEL_MASK, &[0, 4, 0x80, 0x20, 0x00, 0x00]),
        (
            tlv::EXTENDED_PAN_ID,
            &[0xDE, 0xAD, 0, 0xBE, 0xEF, 0, 0xCA, 0xFE],
        ),
        (tlv::NETWORK_KEY, &[0x11; 16]),
        (tlv::MESH_LOCAL_PREFIX, &[0xFD, 0x11, 0x22, 0, 0, 0, 0, 0]),
        (tlv::NETWORK_NAME, b"Home"),
        (tlv::PAN_ID, &[0x12, 0x34]),
        (tlv::PSKC, &[0x22; 16]),
        (tlv::SECURITY_POLICY, &[0x02, 0xA0, 0xF7, 0xF8]),
    ])
}

fn tbr_config() -> tbr::Config {
    tbr::Config {
        pan_change: true,
        border_router_name: "Router._meshcop._udp".into(),
        border_agent_id: [1; 16],
        thread_version: 4,
        interface_enabled: true,
        active_dataset: None,
        pending_dataset: None,
    }
}

// Beside a border router the network values come from its datasets:
// the diagnostics describe the router's own Thread interface.
// req: CORE-11.14.6.1-001, CORE-11.14.6.1-002, CORE-11.14.6.3-001, CORE-11.14.6.4-001, CORE-11.14.6.5-001, CORE-11.14.6.6-001, CORE-11.14.6.57-001, CORE-11.14.6.58-001, CORE-11.14.6.59-001, CORE-11.14.6.60-001, CORE-11.14.6.61-001, CORE-11.14.6.62-001, CORE-11.14.5.6-001, CORE-11.14.5.6-003, CORE-11.14.5.7-001, CORE-11.14.5.7-002, CORE-11.14.5.7-003, CORE-11.14.5.7-004, CORE-11.14.5.7-005, CORE-11.14.5.7-006, CORE-11.14.5.7-007, CORE-11.14.5.7-008, CORE-11.14.5.7-009, CORE-11.14.5.7-010, CORE-11.14.5.7-011, CORE-11.14.5.7-012, DEV-15.3.6.3-004
#[test]
fn diagnostics_follow_the_border_routers_datasets() {
    let d = Device::new()
        .with_thread_border_router_management(tbr_config())
        .with_thread_network_diagnostics(Config::full());
    let mut t = setup(d);
    assert_eq!(t.rd(attr::CHANNEL), Value::Null);
    let now = t.w.now;
    t.w.node
        .report_attribute(
            b"radio",
            tbr::ID,
            tbr::attr::ACTIVE_DATASET_TIMESTAMP,
            b(&dataset(0x100)),
            now,
        )
        .unwrap();
    assert_eq!(t.rd(attr::CHANNEL), u(15));
    assert_eq!(t.rd(attr::NETWORK_NAME), Value::Utf8("Home".into()));
    assert_eq!(t.rd(attr::PAN_ID), u(0x1234));
    assert_eq!(t.rd(attr::EXTENDED_PAN_ID), u(0xDEAD_00BE_EF00_CAFE));
    assert_eq!(
        t.rd(attr::MESH_LOCAL_PREFIX),
        b(&[64, 0xFD, 0x11, 0x22, 0, 0, 0, 0, 0])
    );
    assert_eq!(t.rd(attr::ACTIVE_TIMESTAMP), u(0x100));
    assert_eq!(t.rd(attr::PENDING_TIMESTAMP), Value::Null);
    assert_eq!(t.rd(attr::DELAY), Value::Null);
    let policy = t.rd(attr::SECURITY_POLICY);
    assert_eq!(field(&policy, 0), Some(&u(0x02A0)));
    assert_eq!(field(&policy, 1), Some(&u(0xF7F8)));
    assert_eq!(t.rd(attr::CHANNEL_PAGE0_MASK), b(&[0x80, 0x20, 0, 0]));
    let c = t.rd(attr::OPERATIONAL_DATASET_COMPONENTS);
    let flags: Vec<bool> = (0..12)
        .map(|i| field(&c, i) == Some(&Value::Bool(true)))
        .collect();
    assert_eq!(
        flags,
        vec![
            true, false, true, true, true, true, false, true, true, true, true, true
        ]
    );
    // A pending dataset adds its timestamp and delay.
    let mut pending = dataset(0x101);
    pending.extend(encode(&[
        (tlv::PENDING_TIMESTAMP, &0x200u64.to_be_bytes()),
        (tlv::DELAY_TIMER, &30_000u32.to_be_bytes()),
    ]));
    let now = t.w.now;
    t.w.node
        .report_attribute(
            b"radio",
            tbr::ID,
            tbr::attr::PENDING_DATASET_TIMESTAMP,
            b(&pending),
            now,
        )
        .unwrap();
    assert_eq!(t.rd(attr::PENDING_TIMESTAMP), u(0x200));
    assert_eq!(t.rd(attr::DELAY), u(30_000));
    let c = t.rd(attr::OPERATIONAL_DATASET_COMPONENTS);
    assert_eq!(field(&c, 1), Some(&Value::Bool(true)));
    assert_eq!(field(&c, 6), Some(&Value::Bool(true)));
    // The router leaves its network: back to null.
    let now = t.w.now;
    t.w.node
        .report_attribute(
            b"radio",
            tbr::ID,
            tbr::attr::ACTIVE_DATASET_TIMESTAMP,
            Value::Null,
            now,
        )
        .unwrap();
    for a in [
        attr::CHANNEL,
        attr::NETWORK_NAME,
        attr::PAN_ID,
        attr::EXTENDED_PAN_ID,
        attr::MESH_LOCAL_PREFIX,
        attr::SECURITY_POLICY,
        attr::CHANNEL_PAGE0_MASK,
        attr::OPERATIONAL_DATASET_COMPONENTS,
    ] {
        assert_eq!(t.rd(a), Value::Null, "{a:#x}");
    }
}

// Faults come and go as the radio reports them, each at most once, with
// a NetworkFaultChange event carrying the new and the old set; the
// ConnectionStatus event comes from the radio.
// req: CORE-11.14.6.63-001, CORE-11.14.6.63-002, CORE-11.14.6.63-003, CORE-11.14.6.63-004, CORE-11.14.6.63-005, CORE-11.14.6.63-006, CORE-11.14.8.1-001, CORE-11.14.8.1-002, CORE-11.14.8.1-003, CORE-11.14.8.2-001
#[test]
fn diagnostics_faults_and_events() {
    let mut t = setup(Device::new().with_thread_network_diagnostics(Config::full()));
    let (a, c, n) = (t.a, t.c, t.n);
    // Urgent, so each event is reported as it happens.
    let path = EventPath {
        node: None,
        endpoint: Some(n),
        cluster: Some(diag::ID),
        event: None,
        is_urgent: Some(true),
    };
    t.w.subscribe_event_paths(a, c, vec![path], 60).unwrap();
    t.events();
    let f = |v: &[u8]| list(v.iter().map(|x| u((*x).into())).collect());
    let faults = attr::ACTIVE_NETWORK_FAULTS_LIST;
    assert!(t.rep(faults, f(&[fault::LINK_DOWN])));
    assert_eq!(t.rd(faults), f(&[fault::LINK_DOWN]));
    let ev = t.events();
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].0, event::NETWORK_FAULT_CHANGE);
    assert_eq!(field(&ev[0].1, 0), Some(&f(&[fault::LINK_DOWN])));
    assert_eq!(field(&ev[0].1, 1), Some(&f(&[])));
    // Twice the same fault, or a fifth, is no fault list.
    assert!(!t.rep(faults, f(&[1, 1])));
    assert!(!t.rep(faults, f(&[0, 1, 2, 3, 0])));
    assert!(!t.rep(faults, f(&[4])));
    // The same set in another order is no change.
    assert!(t.rep(faults, f(&[fault::NETWORK_JAMMED, fault::LINK_DOWN])));
    t.events();
    assert!(t.rep(faults, f(&[fault::LINK_DOWN, fault::NETWORK_JAMMED])));
    assert!(t.events().is_empty());
    // Cleared.
    assert!(t.rep(faults, f(&[])));
    let ev = t.events();
    assert_eq!(field(&ev[0].1, 0), Some(&f(&[])));
    assert_eq!(field(&ev[0].1, 1), Some(&f(&[3, 1])));
    let now = t.w.now;
    t.w.node
        .report_event(
            b"radio",
            diag::ID,
            event::CONNECTION_STATUS,
            fields(&[(0, u(1))]),
            now,
        )
        .unwrap();
    let ev = t.events();
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].0, event::CONNECTION_STATUS);
    assert_eq!(field(&ev[0].1, 0), Some(&u(1)));
    let now = t.w.now;
    assert!(
        t.w.node
            .report_event(
                b"radio",
                diag::ID,
                event::CONNECTION_STATUS,
                fields(&[(0, u(2))]),
                now
            )
            .is_err()
    );
}

// ResetCounts sets OverrunCount to 0 and tells the radio, which counts
// it from 0 again; the other counters are left alone.
// req: CORE-11.14.6.7-001, CORE-11.14.7.1-001, CORE-11.14.7.1-002, CORE-11.14.6.15-002, CORE-11.14.6.23-003
#[test]
fn reset_counts() {
    let mut t = setup(Device::new().with_thread_network_diagnostics(Config::full()));
    assert!(t.rep(attr::OVERRUN_COUNT, u(40)));
    assert!(t.rep(0x0E, u(3)));
    assert!(t.rep(0x16, u(500)));
    assert_eq!(t.rd(attr::OVERRUN_COUNT), u(40));
    t.w.node.take_effects();
    assert_eq!(t.reset(), Status::SUCCESS);
    assert_eq!(
        t.w.node.take_effects(),
        vec![(t.n, Effect::ResetCounts { cluster: diag::ID })]
    );
    assert_eq!(t.rd(attr::OVERRUN_COUNT), u(0));
    assert_eq!(t.rd(0x0E), u(3));
    assert_eq!(t.rd(0x16), u(500));
    // The radio's count from its reset shows as it is.
    assert!(t.rep(attr::OVERRUN_COUNT, u(45)));
    assert_eq!(t.rd(attr::OVERRUN_COUNT), u(45));
    assert!(t.rep(attr::OVERRUN_COUNT, u(46)));
    assert_eq!(t.rd(attr::OVERRUN_COUNT), u(46));
}

// On a following device ResetCounts goes to the radio, and the count
// changes when it reports.
// req: CORE-11.14.7.1-002
#[test]
fn reset_counts_on_a_following_device() {
    let d = Device::new()
        .with_thread_network_diagnostics(Config::full())
        .following_reports();
    let mut t = setup(d);
    assert!(t.rep(attr::OVERRUN_COUNT, u(40)));
    let i = t.w.start_invoke_at(
        t.a,
        t.c,
        t.n,
        diag::ID,
        diag::cmd::RESET_COUNTS,
        fields(&[]),
        None,
    );
    let (_, cmd) = t.w.node.take_commands().remove(0);
    assert_eq!(cmd.effects, vec![Effect::ResetCounts { cluster: diag::ID }]);
    assert_eq!(t.rd(attr::OVERRUN_COUNT), u(40));
    assert!(t.rep(attr::OVERRUN_COUNT, u(0)));
    let now = t.w.now;
    t.w.node.complete_command(cmd.ticket, Ok(()), now).unwrap();
    let done = t.w.events_of(t.a, i).into_iter().any(|e| {
        matches!(e, weft_im::engine::client::ClientEvent::InvokeResponse(_, r)
            if support::status(&r).status == Status::SUCCESS)
    });
    assert!(done);
    assert_eq!(t.rd(attr::OVERRUN_COUNT), u(0));
}

// The counters start from 0 again when the node restarts.
// req: CORE-11.14.6.7-002, CORE-11.14.5.4-005, CORE-11.14.5.4-007, CORE-11.14.6.15-002, CORE-11.14.6.16-002, CORE-11.14.6.17-002, CORE-11.14.6.18-002, CORE-11.14.6.19-002, CORE-11.14.6.20-002, CORE-11.14.6.21-002, CORE-11.14.6.22-002, CORE-11.14.6.23-003, CORE-11.14.6.24-003, CORE-11.14.6.25-003, CORE-11.14.6.26-003, CORE-11.14.6.27-003, CORE-11.14.6.29-003, CORE-11.14.6.30-003, CORE-11.14.6.32-003, CORE-11.14.6.33-003, CORE-11.14.6.34-003, CORE-11.14.6.35-003, CORE-11.14.6.36-003, CORE-11.14.6.37-003, CORE-11.14.6.40-002, CORE-11.14.6.41-002, CORE-11.14.6.42-002, CORE-11.14.6.43-002, CORE-11.14.6.44-002, CORE-11.14.6.45-002, CORE-11.14.6.46-002, CORE-11.14.6.47-002, CORE-11.14.6.48-002, CORE-11.14.6.49-002, CORE-11.14.6.50-002, CORE-11.14.6.51-002, CORE-11.14.6.52-002, CORE-11.14.6.53-002, CORE-11.14.6.54-002, CORE-11.14.6.55-002, CORE-11.14.6.56-002
#[test]
fn counters_restart_from_zero() {
    let mut t = setup(Device::new().with_thread_network_diagnostics(Config::full()));
    assert!(t.rep(attr::OVERRUN_COUNT, u(40)));
    for id in 0x0E..=0x37u32 {
        assert!(t.rep(id, u(5)));
    }
    assert!(t.rep(attr::NEIGHBOR_TABLE, list(vec![neighbor(Value::Null, 0)])));
    let T { w, .. } = t;
    let mut w = w.restart();
    let n = expose(
        &mut w,
        Device::new().with_thread_network_diagnostics(Config::full()),
    );
    let now = w.now;
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = support::drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).expect("case");
    let mut t = T { w, a, c, n };
    assert_eq!(t.rd(attr::OVERRUN_COUNT), u(0));
    for id in 0x0E..=0x37u32 {
        assert_eq!(t.rd(id), u(0), "{id:#x}");
    }
    // Neighbours and their frame counters are learnt afresh.
    assert_eq!(t.rd(attr::NEIGHBOR_TABLE), list(vec![]));
}

// The cluster has the Diagnostics quality: a wildcard read that skips
// diagnostics clusters leaves it out, one that does not includes it.
// req: CORE-7.7.4-001
#[test]
fn diagnostics_quality_skips_the_cluster() {
    let mut t = setup(Device::new().with_thread_network_diagnostics(Config::full()));
    let path = |flags: Option<u32>| AttributePath {
        endpoint: Some(t.n),
        wildcard_path_flags: flags,
        ..Default::default()
    };
    let clusters = |r: Vec<weft_im::ib::AttributeReport>| -> Vec<u32> {
        r.into_iter()
            .filter_map(|r| match r {
                weft_im::ib::AttributeReport::Data(d) => d.path.cluster,
                _ => None,
            })
            .collect()
    };
    let all = path(None);
    let r = t.w.read_paths(t.a, t.c, vec![all]);
    assert!(clusters(r).contains(&diag::ID));
    let skip = path(Some(
        weft_im::path::wildcard_flags::SKIP_DIAGNOSTICS_CLUSTERS,
    ));
    let r = t.w.read_paths(t.a, t.c, vec![skip]);
    let seen = clusters(r);
    assert!(!seen.is_empty() && !seen.contains(&diag::ID), "{seen:?}");
}
