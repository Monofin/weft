//! The root's diagnostics and localization clusters (Core 11.3 to 11.5,
//! 11.12, 11.13, 11.16) and the power clusters (Core 11.6 to 11.8, 9.12.2.3)
//! end to end.

mod support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use support::wire::*;
use support::*;
use weft_im::engine::model::Endpoint;
use weft_im::model::cluster::InstanceConfig;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::clusters::bridged_device::{self as bd, BridgedInfo};
use weft_node::clusters::ethernet_diagnostics as eth;
use weft_node::clusters::general_diagnostics as gd;
use weft_node::clusters::localization as loc;
use weft_node::clusters::power_source as ps;
use weft_node::clusters::power_topology as pt;
use weft_node::clusters::software_diagnostics as sw;
use weft_node::diagnostics::*;
use weft_node::runtime::{Config as NodeConfig, ExposeError, MemoryStore};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Value};

const ATTRIBUTE_LIST: u32 = 0xFFFB;
const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;

/// A platform whose readings the test sets.
#[derive(Clone, Default)]
struct Fake(Arc<Mutex<FakeState>>);

#[derive(Default)]
struct FakeState {
    interfaces: Vec<NetworkInterface>,
    ethernet: EthernetStats,
    software: SoftwareMetrics,
}

impl Platform for Fake {
    fn network_interfaces(&mut self) -> Vec<NetworkInterface> {
        self.0.lock().unwrap().interfaces.clone()
    }
    fn ethernet(&mut self) -> EthernetStats {
        self.0.lock().unwrap().ethernet.clone()
    }
    fn software(&mut self) -> SoftwareMetrics {
        self.0.lock().unwrap().software.clone()
    }
}

fn world(cfg: NodeConfig) -> World {
    World::configured(
        CommissioningFlow::Standard,
        cfg,
        MemoryStore::default(),
        std::time::Instant::now(),
    )
}

fn commissioned(cfg: NodeConfig) -> (World, usize, SessionHandle) {
    let mut w = world(cfg);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    (w, a, c)
}

/// After a restart: an administrator of the same fabric, over CASE.
fn reconnect(w: &mut World) -> (usize, SessionHandle) {
    let a = w.admin();
    let mut d = drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).expect("CASE");
    (a, c)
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

fn uints(v: &Value) -> Vec<u64> {
    items(v).iter().map(num).collect()
}

fn num(v: &Value) -> u64 {
    match v {
        Value::Unsigned(n) => *n,
        v => panic!("unsigned: {v:?}"),
    }
}

fn st(r: Option<InvokeResponse>) -> Status {
    status(&r.expect("a response")).status
}

fn events(w: &World, cluster: u32, event: u32) -> Vec<Value> {
    w.node
        .engine
        .events
        .records()
        .filter(|r| r.cluster == cluster && r.event == event)
        .map(|r| r.data.clone())
        .collect()
}

fn read(w: &mut World, a: usize, c: SessionHandle, cl: u32, at: u32) -> Value {
    w.read(a, c, cl, at).expect("readable")
}

fn eth0(up: bool) -> NetworkInterface {
    NetworkInterface {
        name: "eth0".into(),
        up,
        off_premise_ipv4: None,
        off_premise_ipv6: Some(true),
        hardware_address: vec![0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        ipv4: vec![[192, 168, 1, 20]],
        ipv6: vec![
            [
                0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x22, 0xFF, 0xFE, 0x33, 0x44, 0x55,
            ],
            [0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFB],
        ],
        kind: InterfaceType::Ethernet,
    }
}

// The root has General Diagnostics at revision 3, with every optional
// attribute and event, and DataModelTest only with MaxPathsPerInvoke above
// 1.
// req: DEV-2.1.5-T010, CORE-11.12.1-001, CORE-11.12.6-001, CORE-11.12.4.1-001, CORE-11.12.6.10-001
#[test]
fn general_diagnostics_is_on_the_root() {
    let (mut w, a, c) = commissioned(NodeConfig::new("eth0"));
    assert_eq!(read(&mut w, a, c, gd::ID, CLUSTER_REVISION), u(3));
    assert_eq!(read(&mut w, a, c, gd::ID, FEATURE_MAP), u(0));
    let attrs = uints(&read(&mut w, a, c, gd::ID, ATTRIBUTE_LIST));
    for at in 0..=8u64 {
        assert!(attrs.contains(&at), "attribute {at}");
    }
    assert!(attrs.contains(&0x0A));
    assert!(!attrs.contains(&0x09));
    let gd_events = &w
        .node
        .engine
        .model
        .cluster(0, gd::ID)
        .unwrap()
        .instance
        .events;
    assert_eq!(gd_events, &vec![0, 1, 2, 3]);
    let mut cfg = NodeConfig::new("eth0");
    cfg.root.max_paths_per_invoke = 2;
    cfg.engine.max_paths_per_invoke = 2;
    let (mut w, a, c) = commissioned(cfg);
    assert_eq!(read(&mut w, a, c, gd::ID, FEATURE_MAP), u(1));
}

// RebootCount counts the starts after the first, UpTime the seconds of
// this run on the events' clock, TotalOperationalHours the hours of all
// runs; a factory reset sets the counts to 0, not UpTime.
// req: CORE-11.12.6.2-001, CORE-11.12.6.2-002, CORE-11.12.6.2-004, CORE-11.12.6.3-001, CORE-11.12.6.3-003, CORE-11.12.6.3-004, CORE-11.12.6.4-001, CORE-11.12.6.4-003
#[test]
fn reboots_and_operational_time_are_counted() {
    let (mut w, a, c) = commissioned(NodeConfig::new("eth0"));
    assert_eq!(read(&mut w, a, c, gd::ID, gd::attr::REBOOT_COUNT), u(0));
    w.advance(Duration::from_secs(7_300));
    let up = num(&read(&mut w, a, c, gd::ID, gd::attr::UP_TIME));
    assert!((7_300..7_400).contains(&up), "{up}");
    assert_eq!(
        read(&mut w, a, c, gd::ID, gd::attr::TOTAL_OPERATIONAL_HOURS),
        u(2)
    );
    let mut w = w.restart();
    let (a, c) = reconnect(&mut w);
    assert_eq!(read(&mut w, a, c, gd::ID, gd::attr::REBOOT_COUNT), u(1));
    assert!(num(&read(&mut w, a, c, gd::ID, gd::attr::UP_TIME)) < 60);
    assert_eq!(
        read(&mut w, a, c, gd::ID, gd::attr::TOTAL_OPERATIONAL_HOURS),
        u(2)
    );
    let mut w = w.restart();
    let (a, c) = reconnect(&mut w);
    assert_eq!(read(&mut w, a, c, gd::ID, gd::attr::REBOOT_COUNT), u(2));
    w.advance(Duration::from_secs(600));
    let now = w.now;
    w.node.factory_reset(now).unwrap();
    let core = w.node.core();
    assert_eq!(core.diagnostics.reboot_count, 0);
    assert_eq!(core.diagnostics.operational_hours(now), 0);
    assert!(core.diagnostics.up_time(now) >= 600);
}

// The hours are saved as each one passes, so a start after a crash keeps
// them.
// req: CORE-11.12.6.4-001
#[test]
fn operational_hours_are_saved_as_they_pass() {
    let (mut w, _, _) = commissioned(NodeConfig::new("eth0"));
    w.advance(Duration::from_secs(3 * 3600 + 5));
    // The store as it is, without a shutdown.
    let saved = w.store.0.lock().unwrap().clone().unwrap();
    let x = world(NodeConfig::new("eth0"));
    *x.store.0.lock().unwrap() = Some(saved);
    let x = x.restart();
    assert_eq!(x.node.core().diagnostics.operational_hours(x.now), 3);
}

// BootReason is the configured reason, as attribute and as event.
// req: CORE-11.12.6.5-001, CORE-11.12.8.4-001, CORE-11.12.8.4-002, CORE-11.12.8.4-003
#[test]
fn the_boot_reason_is_reported() {
    let mut cfg = NodeConfig::new("eth0");
    cfg.root.diagnostics.boot_reason = BootReason::SoftwareUpdateCompleted;
    let (mut w, a, c) = commissioned(cfg);
    assert_eq!(read(&mut w, a, c, gd::ID, gd::attr::BOOT_REASON), u(5));
    let ev = events(&w, gd::ID, gd::event::BOOT_REASON);
    assert_eq!(ev.len(), 1);
    assert_eq!(field(&ev[0], 0), Some(&u(5)));
}

// Faults: each value once, values outside the enumeration dropped, an
// event with the current and previous sets on each change, none when the
// set stays as it was, and an empty list once cleared.
// req: CORE-11.12.6.6-001, CORE-11.12.6.6-002, CORE-11.12.6.6-003, CORE-11.12.6.6-004, CORE-11.12.6.6-005, CORE-11.12.6.6-006, CORE-11.12.6.7-001, CORE-11.12.6.7-002, CORE-11.12.6.7-003, CORE-11.12.6.7-004, CORE-11.12.6.7-005, CORE-11.12.6.7-006, CORE-11.12.6.8-001, CORE-11.12.6.8-002, CORE-11.12.6.8-003, CORE-11.12.6.8-004, CORE-11.12.6.8-005, CORE-11.12.6.8-006, CORE-11.12.8.1-001, CORE-11.12.8.1-002, CORE-11.12.8.1-003, CORE-11.12.8.1-004, CORE-11.12.8.2-001, CORE-11.12.8.2-002, CORE-11.12.8.2-003, CORE-11.12.8.2-004, CORE-11.12.8.3-001, CORE-11.12.8.3-002, CORE-11.12.8.3-003, CORE-11.12.8.3-004
#[test]
fn faults_are_sets_with_change_events() {
    let (mut w, a, c) = commissioned(NodeConfig::new("eth0"));
    for (kind, at, ev, max) in [
        (
            FaultKind::Hardware,
            gd::attr::ACTIVE_HARDWARE_FAULTS,
            gd::event::HARDWARE_FAULT_CHANGE,
            10u8,
        ),
        (
            FaultKind::Radio,
            gd::attr::ACTIVE_RADIO_FAULTS,
            gd::event::RADIO_FAULT_CHANGE,
            6,
        ),
        (
            FaultKind::Network,
            gd::attr::ACTIVE_NETWORK_FAULTS,
            gd::event::NETWORK_FAULT_CHANGE,
            3,
        ),
    ] {
        assert_eq!(uints(&read(&mut w, a, c, gd::ID, at)), Vec::<u64>::new());
        let now = w.now;
        w.node.set_faults(kind, &[1, 1, max + 1, max], now).unwrap();
        assert_eq!(
            uints(&read(&mut w, a, c, gd::ID, at)),
            vec![1, u64::from(max)]
        );
        // The same set in another order is no change.
        w.node.set_faults(kind, &[max, 1], now).unwrap();
        w.node.set_faults(kind, &[max], now).unwrap();
        w.node.set_faults(kind, &[], now).unwrap();
        assert_eq!(uints(&read(&mut w, a, c, gd::ID, at)), Vec::<u64>::new());
        let e = events(&w, gd::ID, ev);
        let pairs: Vec<(Vec<u64>, Vec<u64>)> = e
            .iter()
            .map(|d| (uints(field(d, 0).unwrap()), uints(field(d, 1).unwrap())))
            .collect();
        let m = u64::from(max);
        assert_eq!(
            pairs,
            vec![
                (vec![1, m], vec![]),
                (vec![m], vec![1, m]),
                (vec![], vec![m]),
            ]
        );
        let r = w
            .node
            .engine
            .events
            .records()
            .find(|r| r.cluster == gd::ID && r.event == ev)
            .unwrap()
            .clone();
        assert_eq!(r.priority, Priority::Critical);
    }
}

// NetworkInterfaces: each interface once; operational when it is up,
// advertised on and the node commissioned; a 48-bit address after two
// zero bytes; no multicast address; null where reachability is unknown;
// a change is reported.
// req: CORE-11.12.5.6-001, CORE-11.12.5.6-002, CORE-11.12.5.6-003, CORE-11.12.5.6-004, CORE-11.12.5.6-005, CORE-11.12.5.6-006, CORE-11.12.5.6-007, CORE-11.12.5.6-008, CORE-11.12.5.6-009, CORE-11.12.5.6-010, CORE-11.12.5.6-011, CORE-11.12.5.6-012, CORE-11.12.5.6-013, CORE-11.12.5.6-014, CORE-11.12.6.1-001, CORE-11.12.6.1-002
#[test]
fn network_interfaces_come_from_the_platform() {
    let fake = Fake::default();
    let mut wlan = eth0(true);
    wlan.name = "wlan0".into();
    wlan.kind = InterfaceType::WiFi;
    wlan.hardware_address = vec![1, 2, 3, 4, 5, 6, 7, 8];
    fake.0.lock().unwrap().interfaces = vec![eth0(true), wlan];
    let mut w = world(NodeConfig::new("eth0"));
    let now = w.now;
    w.node.set_platform(Box::new(fake.clone()), now).unwrap();
    let a = w.admin();
    let p = w.pase(a, 20202021).expect("PASE");
    let v = w.read(a, p, gd::ID, gd::attr::NETWORK_INTERFACES).unwrap();
    // Not operational yet: no fabric to be operational in.
    assert_eq!(field(&items(&v)[0], 1), Some(&Value::Bool(false)));
    w.add_noc(a, p, NODE);
    let mut d = drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).expect("CASE");
    assert_eq!(w.complete(a, c), 0);
    let v = items(&read(&mut w, a, c, gd::ID, gd::attr::NETWORK_INTERFACES));
    assert_eq!(v.len(), 2);
    let e = &v[0];
    assert_eq!(field(e, 0), Some(&Value::Utf8("eth0".into())));
    assert_eq!(field(e, 1), Some(&Value::Bool(true)));
    assert_eq!(field(e, 2), Some(&Value::Null));
    assert_eq!(field(e, 3), Some(&Value::Bool(true)));
    assert_eq!(
        field(e, 4),
        Some(&b(&[0, 0, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55]))
    );
    assert_eq!(items(field(e, 5).unwrap()), vec![b(&[192, 168, 1, 20])]);
    let v6 = items(field(e, 6).unwrap());
    assert_eq!(v6.len(), 1, "no multicast group");
    assert_eq!(field(e, 7), Some(&u(2)));
    // Not the interface the node advertises on.
    assert_eq!(field(&v[1], 1), Some(&Value::Bool(false)));
    assert_eq!(field(&v[1], 4), Some(&b(&[1, 2, 3, 4, 5, 6, 7, 8])));
    assert_eq!(field(&v[1], 7), Some(&u(1)));

    let path = AttributePath::new(0, gd::ID, gd::attr::NETWORK_INTERFACES);
    w.subscribe_attributes(a, c, vec![path], 60).expect("sub");
    w.take_attribute_reports(a);
    fake.0.lock().unwrap().interfaces = vec![eth0(false)];
    let now = w.now;
    w.node.network_interfaces_changed(now).unwrap();
    w.advance(Duration::from_secs(1));
    let r = w.take_attribute_reports(a);
    assert!(
        r.iter()
            .flatten()
            .any(|(p, v)| p.attribute == Some(gd::attr::NETWORK_INTERFACES) && items(v).len() == 1),
        "{r:?}"
    );
}

// DeviceLoadStatus counts subscriptions, those of the reader's fabric,
// subscriptions established and IM messages each way.
// req: CORE-11.12.5.7-001, CORE-11.12.5.7-002, CORE-11.12.5.7-003, CORE-11.12.5.7-004, CORE-11.12.5.7-005, CORE-11.12.5.7-006, CORE-11.12.5.7-007
#[test]
fn device_load_is_counted() {
    let (mut w, a, c) = commissioned(NodeConfig::new("eth0"));
    let load = |w: &mut World, a, c| {
        let v = w.read(a, c, gd::ID, gd::attr::DEVICE_LOAD_STATUS).unwrap();
        (0..5)
            .map(|n| num(field(&v, n).unwrap()))
            .collect::<Vec<_>>()
    };
    let l0 = load(&mut w, a, c);
    assert_eq!(&l0[..3], &[0, 0, 0]);
    assert!(l0[3] > 0 && l0[4] > 0);
    let l1 = load(&mut w, a, c);
    // One read since: one request in, one report out.
    assert_eq!(l1[4], l0[4] + 1);
    assert_eq!(l1[3], l0[3] + 1);
    let path = AttributePath::new(0, gd::ID, gd::attr::REBOOT_COUNT);
    w.subscribe_attributes(a, c, vec![path], 60).expect("sub");
    w.subscribe_attributes(a, c, vec![path], 60).expect("sub");
    let l2 = load(&mut w, a, c);
    assert_eq!(&l2[..3], &[2, 2, 2]);
    // Over PASE there is no fabric: none for the accessing fabric.
    let b2 = w.admin();
    let now = w.now;
    let ocw = ocw_fields(180, 20202021, 0xF00);
    let _ = now;
    assert_eq!(st(w.invoke_timed(a, c, 0x003C, 0x00, ocw)), Status::SUCCESS);
    let p = w.pase(b2, 20202021).expect("PASE");
    let v = w.read(b2, p, gd::ID, gd::attr::DEVICE_LOAD_STATUS).unwrap();
    assert_eq!(field(&v, 0), Some(&u(2)));
    assert_eq!(field(&v, 1), Some(&u(0)));
}

fn trigger(key: [u8; 16], t: u64) -> Value {
    fields(&[(0, b(&key)), (1, u(t))])
}

// TestEventTrigger: off by default; all zeroes or a key that does not
// match is CONSTRAINT_ERROR; an unsupported trigger INVALID_COMMAND; a
// supported one goes to the application.
// req: CORE-11.12.6.9-001, CORE-11.12.7.1-001, CORE-11.12.7.1-003, CORE-11.12.7.1-006, CORE-11.12.7.1-007, CORE-11.12.7.1-008, CORE-11.12.7.1-009
#[test]
fn test_event_triggers_need_the_key() {
    let (mut w, a, c) = commissioned(NodeConfig::new("eth0"));
    assert_eq!(
        read(&mut w, a, c, gd::ID, gd::attr::TEST_EVENT_TRIGGERS_ENABLED),
        Value::Bool(false)
    );
    let r = w.invoke(
        a,
        c,
        gd::ID,
        gd::cmd::TEST_EVENT_TRIGGER,
        trigger([0; 16], 1),
        None,
    );
    assert_eq!(st(r), Status::CONSTRAINT_ERROR);

    let key = [0x42; 16];
    let mut cfg = NodeConfig::new("eth0");
    cfg.root.diagnostics.test_enable_key = key;
    cfg.root.diagnostics.test_triggers = [0xFFFF_FFFF_0000_0001].into_iter().collect();
    let (mut w, a, c) = commissioned(cfg);
    assert_eq!(
        read(&mut w, a, c, gd::ID, gd::attr::TEST_EVENT_TRIGGERS_ENABLED),
        Value::Bool(true)
    );
    let mut cases = vec![
        ([0; 16], 0xFFFF_FFFF_0000_0001, Status::CONSTRAINT_ERROR),
        ([0x41; 16], 0xFFFF_FFFF_0000_0001, Status::CONSTRAINT_ERROR),
        (key, 7, Status::INVALID_COMMAND),
        (key, 0xFFFF_FFFF_0000_0001, Status::SUCCESS),
    ];
    for (k, t, want) in cases.drain(..) {
        let r = w.invoke(
            a,
            c,
            gd::ID,
            gd::cmd::TEST_EVENT_TRIGGER,
            trigger(k, t),
            None,
        );
        assert_eq!(st(r), want, "{t:#x}");
    }
    assert_eq!(w.node.take_test_triggers(), vec![0xFFFF_FFFF_0000_0001]);
    assert!(w.node.take_test_triggers().is_empty());
}

// TimeSnapshot: System Time on the events' clock; no Time
// Synchronization, so PosixTimeMs is null.
// req: CORE-11.12.7.2-001, CORE-11.12.7.3-001, CORE-11.12.7.3-003, CORE-11.12.7.3-002, CORE-11.12.7.3-004, CORE-11.12.7.3-005, CORE-11.12.7.3-006, CORE-11.12.7.3-007
#[test]
fn time_snapshot_gives_system_time() {
    let (mut w, a, c) = commissioned(NodeConfig::new("eth0"));
    w.advance(Duration::from_secs(5));
    let r = w
        .invoke(
            a,
            c,
            gd::ID,
            gd::cmd::TIME_SNAPSHOT,
            fields(&[]),
            Some(gd::cmd::TIME_SNAPSHOT_RESPONSE),
        )
        .unwrap();
    let (id, f) = response(&r).unwrap();
    assert_eq!(id, gd::cmd::TIME_SNAPSHOT_RESPONSE);
    let expect = match w.node.engine.timestamp(w.now) {
        weft_im::model::event::Timestamp::System(ms) => ms,
        t => panic!("{t:?}"),
    };
    assert_eq!(field(&f, 0), Some(&u(expect)));
    assert_eq!(field(&f, 1), Some(&Value::Null));
}

fn payload(key: [u8; 16], value: u8, count: u16) -> Value {
    fields(&[(0, b(&key)), (1, u(value.into())), (2, u(count.into()))])
}

// PayloadTestRequest: the key as for TestEventTrigger; Count repeats of
// Value; RESOURCE_EXHAUSTED when the response cannot be sent.
// req: CORE-11.12.7.4-001, CORE-11.12.7.4-002, CORE-11.12.7.4-003, CORE-11.12.7.4-004, CORE-11.12.7.4-005, CORE-11.12.7.4-006, CORE-11.12.7.4-007, CORE-11.12.7.5-001, CORE-11.12.7.5-002
#[test]
fn payload_test_builds_the_response() {
    let key = [0x42; 16];
    let mut cfg = NodeConfig::new("eth0");
    cfg.root.max_paths_per_invoke = 2;
    cfg.engine.max_paths_per_invoke = 2;
    let (mut w, a, c) = commissioned(cfg.clone());
    let r = w.invoke(
        a,
        c,
        gd::ID,
        gd::cmd::PAYLOAD_TEST_REQUEST,
        payload(key, 1, 1),
        None,
    );
    assert_eq!(st(r), Status::CONSTRAINT_ERROR, "triggers not enabled");

    cfg.root.diagnostics.test_enable_key = key;
    let (mut w, a, c) = commissioned(cfg);
    let call = |w: &mut World, k, v, n| {
        w.invoke(
            a,
            c,
            gd::ID,
            gd::cmd::PAYLOAD_TEST_REQUEST,
            payload(k, v, n),
            Some(gd::cmd::PAYLOAD_TEST_RESPONSE),
        )
    };
    assert_eq!(st(call(&mut w, [1; 16], 1, 1)), Status::CONSTRAINT_ERROR);
    let r = call(&mut w, key, 0xA5, 10).unwrap();
    assert_eq!(response(&r).unwrap().1, fields(&[(0, b(&[0xA5; 10]))]));
    let r = call(&mut w, key, 0x55, 0).unwrap();
    assert_eq!(response(&r).unwrap().1, fields(&[(0, b(&[]))]));
    assert_eq!(
        st(call(&mut w, key, 0x55, 2048)),
        Status::RESOURCE_EXHAUSTED
    );
}

fn software_cfg(features: SoftwareFeatures) -> NodeConfig {
    let mut cfg = NodeConfig::new("eth0");
    cfg.root.diagnostics.software = Some(features);
    cfg
}

fn threads(free: &[(u64, u32)]) -> Vec<ThreadMetrics> {
    free.iter()
        .map(|(id, f)| ThreadMetrics {
            id: *id,
            name: Some("worker-thread".into()),
            stack_free_current: Some(*f),
            stack_size: Some(8192),
        })
        .collect()
}

// Software Diagnostics: the platform's threads and heap, with the
// watermarks the node keeps until ResetWatermarks; SoftwareFault events.
// req: CORE-11.13.1-001, CORE-11.13.4-001, CORE-11.13.5.1-001, CORE-11.13.5.1-003, CORE-11.13.5.1-004, CORE-11.13.5.1-005, CORE-11.13.5.1-006, CORE-11.13.5.1-007, CORE-11.13.6.1-001, CORE-11.13.6.1-002, CORE-11.13.6.2-001, CORE-11.13.6.3-001, CORE-11.13.6.4-001, CORE-11.13.6.4-002, CORE-11.13.7.1-001, CORE-11.13.7.1-002, CORE-11.13.7.1-003, CORE-11.13.7.1-004, CORE-11.13.8.1-001, CORE-11.13.8.1-002, CORE-11.13.8.1-003, CORE-11.13.8.1-004
#[test]
fn software_metrics_and_watermarks() {
    let all = SoftwareFeatures {
        threads: true,
        heap_free: true,
        heap_used: true,
        watermarks: true,
    };
    let (mut w, a, c) = commissioned(software_cfg(all));
    let fake = Fake::default();
    let now = w.now;
    w.node.set_platform(Box::new(fake.clone()), now).unwrap();
    assert_eq!(read(&mut w, a, c, sw::ID, CLUSTER_REVISION), u(1));
    assert_eq!(read(&mut w, a, c, sw::ID, FEATURE_MAP), u(1));
    let set = |used: u64, free: &[(u64, u32)]| {
        fake.0.lock().unwrap().software = SoftwareMetrics {
            threads: threads(free),
            heap_free: 1000 - used,
            heap_used: used,
        };
    };
    set(300, &[(7, 4000), (9, 5000)]);
    assert_eq!(
        read(&mut w, a, c, sw::ID, sw::attr::CURRENT_HEAP_USED),
        u(300)
    );
    set(600, &[(7, 1000), (9, 6000)]);
    assert_eq!(
        read(&mut w, a, c, sw::ID, sw::attr::CURRENT_HEAP_FREE),
        u(400)
    );
    set(200, &[(7, 3000), (9, 5500)]);
    assert_eq!(
        read(&mut w, a, c, sw::ID, sw::attr::CURRENT_HEAP_HIGH_WATERMARK),
        u(600)
    );
    let t = items(&read(&mut w, a, c, sw::ID, sw::attr::THREAD_METRICS));
    assert_eq!(t.len(), 2);
    assert_eq!(field(&t[0], 0), Some(&u(7)));
    assert_eq!(field(&t[0], 1), Some(&Value::Utf8("worker-t".into())));
    assert_eq!(field(&t[0], 2), Some(&u(3000)));
    assert_eq!(field(&t[0], 3), Some(&u(1000)));
    assert_eq!(field(&t[0], 4), Some(&u(8192)));
    assert_eq!(field(&t[1], 3), Some(&u(5000)));
    let r = w.invoke(a, c, sw::ID, sw::cmd::RESET_WATERMARKS, fields(&[]), None);
    assert_eq!(st(r), Status::SUCCESS);
    assert_eq!(
        read(&mut w, a, c, sw::ID, sw::attr::CURRENT_HEAP_HIGH_WATERMARK),
        u(200)
    );
    let t = items(&read(&mut w, a, c, sw::ID, sw::attr::THREAD_METRICS));
    assert_eq!(field(&t[0], 3), Some(&u(3000)));
    assert_eq!(field(&t[1], 3), Some(&u(5500)));

    let now = w.now;
    let n = w
        .node
        .software_fault(
            &sw::SoftwareFault {
                id: 7,
                name: Some("worker-thread".into()),
                recording: Some(vec![0xEE; 2000]),
            },
            now,
        )
        .unwrap();
    assert!(n.is_some());
    let e = events(&w, sw::ID, sw::event::SOFTWARE_FAULT);
    assert_eq!(field(&e[0], 0), Some(&u(7)));
    assert_eq!(field(&e[0], 1), Some(&Value::Utf8("worker-t".into())));
    assert_eq!(field(&e[0], 2), Some(&b(&[0xEE; 1024])));

    // Without the feature: no watermarks, no command.
    let (mut w, a, c) = commissioned(software_cfg(SoftwareFeatures {
        threads: true,
        ..Default::default()
    }));
    assert_eq!(read(&mut w, a, c, sw::ID, FEATURE_MAP), u(0));
    let r = w.invoke(a, c, sw::ID, sw::cmd::RESET_WATERMARKS, fields(&[]), None);
    assert_eq!(st(r), Status::UNSUPPORTED_COMMAND);
}

fn ethernet_cfg() -> NodeConfig {
    let mut cfg = NodeConfig::new("eth0");
    cfg.root.diagnostics.ethernet = Some(EthernetFeatures {
        packet_counts: true,
        error_counts: true,
        phy_rate: true,
        full_duplex: true,
        carrier_detect: true,
        time_since_reset: true,
    });
    cfg
}

fn stats(n: u64, carrier: Option<bool>, changes: u64) -> EthernetStats {
    EthernetStats {
        phy_rate: carrier.filter(|c| *c).and(phy_rate(1000)),
        full_duplex: carrier.filter(|c| *c).map(|_| true),
        carrier,
        rx: 100 + n,
        tx: 200 + 2 * n,
        tx_errors: 3 + n,
        collisions: 4 + n,
        overruns: 5 + n,
        carrier_changes: changes,
    }
}

// Ethernet Network Diagnostics: counts from 0 at start-up and at
// ResetCounts; null while the interface is down; minutes since the
// interface last reset.
// req: CORE-11.16.1-001, CORE-11.16.4-001, CORE-11.16.6.1-001, CORE-11.16.6.1-002, CORE-11.16.6.2-001, CORE-11.16.6.2-002, CORE-11.16.6.3-001, CORE-11.16.6.3-002, CORE-11.16.6.4-001, CORE-11.16.6.4-002, CORE-11.16.6.5-001, CORE-11.16.6.5-002, CORE-11.16.6.6-001, CORE-11.16.6.6-002, CORE-11.16.6.7-001, CORE-11.16.6.7-002, CORE-11.16.6.8-001, CORE-11.16.6.8-002, CORE-11.16.6.9-001, CORE-11.16.7.1-001
#[test]
fn ethernet_counts_from_start_up() {
    let fake = Fake::default();
    fake.0.lock().unwrap().ethernet = stats(0, Some(true), 1);
    let mut w = world(ethernet_cfg());
    let now = w.now;
    w.node.set_platform(Box::new(fake.clone()), now).unwrap();
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    assert_eq!(read(&mut w, a, c, eth::ID, CLUSTER_REVISION), u(1));
    assert_eq!(read(&mut w, a, c, eth::ID, FEATURE_MAP), u(3));
    // The baseline is the first reading.
    assert_eq!(
        read(&mut w, a, c, eth::ID, eth::attr::PACKET_RX_COUNT),
        u(0)
    );
    fake.0.lock().unwrap().ethernet = stats(10, Some(true), 1);
    let counts = |w: &mut World| {
        (2..=6)
            .map(|at| num(&read(w, a, c, eth::ID, at)))
            .collect::<Vec<_>>()
    };
    assert_eq!(counts(&mut w), vec![10, 20, 10, 10, 10]);
    assert_eq!(read(&mut w, a, c, eth::ID, eth::attr::PHY_RATE), u(2));
    assert_eq!(
        read(&mut w, a, c, eth::ID, eth::attr::FULL_DUPLEX),
        Value::Bool(true)
    );
    assert_eq!(
        read(&mut w, a, c, eth::ID, eth::attr::CARRIER_DETECT),
        Value::Bool(true)
    );
    let r = w.invoke(a, c, eth::ID, eth::cmd::RESET_COUNTS, fields(&[]), None);
    assert_eq!(st(r), Status::SUCCESS);
    assert_eq!(counts(&mut w), vec![0, 0, 0, 0, 0]);
    fake.0.lock().unwrap().ethernet = stats(15, Some(true), 1);
    assert_eq!(counts(&mut w), vec![5, 10, 5, 5, 5]);
    w.advance(Duration::from_secs(150));
    assert_eq!(
        read(&mut w, a, c, eth::ID, eth::attr::TIME_SINCE_RESET),
        u(2)
    );
    // The link goes down and up: a reset of the interface.
    fake.0.lock().unwrap().ethernet = stats(15, None, 2);
    assert_eq!(
        read(&mut w, a, c, eth::ID, eth::attr::PHY_RATE),
        Value::Null
    );
    assert_eq!(
        read(&mut w, a, c, eth::ID, eth::attr::FULL_DUPLEX),
        Value::Null
    );
    assert_eq!(
        read(&mut w, a, c, eth::ID, eth::attr::CARRIER_DETECT),
        Value::Null
    );
    w.advance(Duration::from_secs(60));
    assert_eq!(
        read(&mut w, a, c, eth::ID, eth::attr::TIME_SINCE_RESET),
        u(1)
    );
    // After a reboot the counts start at 0 again.
    let mut w = w.restart();
    let now = w.now;
    w.node.set_platform(Box::new(fake.clone()), now).unwrap();
    let (a, c) = reconnect(&mut w);
    let counts = (2..=6)
        .map(|at| num(&w.read(a, c, eth::ID, at).unwrap()))
        .collect::<Vec<_>>();
    assert_eq!(counts, vec![0, 0, 0, 0, 0]);
}

fn localized() -> NodeConfig {
    let mut cfg = NodeConfig::new("eth0");
    cfg.root.localization = LocalizationConfig {
        locales: Some((vec!["en-US".into(), "de-DE".into()], "en-US".into())),
        time_format: Some(TimeFormatConfig {
            hour_format: 1,
            calendars: Some((vec![4, 7, 255], 4)),
        }),
        units: Some(Some((vec![0, 1], 1))),
    };
    cfg
}

fn write(w: &mut World, a: usize, c: SessionHandle, cl: u32, at: u32, v: Value) -> Status {
    w.write(a, c, AttributePath::new(0, cl, at), v).unwrap()[0]
}

// Localization: the vendor's defaults; a value not supported is
// CONSTRAINT_ERROR; what is written is kept across a restart and goes back
// to the defaults on a factory reset.
// req: CORE-9.10.9.3-004, CORE-11.3-002, CORE-11.3.1-001, CORE-11.3.4.1-001, CORE-11.3.4.1-002, CORE-11.3.4.1-003, CORE-11.3.4.1-004, CORE-11.3.4.2-001, CORE-11.3.4.2-002, CORE-11.3.4.2-003, CORE-11.4-002, CORE-11.4.1-001, CORE-11.4.4-001, CORE-11.4.6.1-001, CORE-11.4.6.1-002, CORE-11.4.6.2-001, CORE-11.4.6.2-002, CORE-11.4.6.3-001, CORE-11.4.6.3-002, CORE-11.4.6.3-003, CORE-11.4.6.3-004, CORE-11.5-002, CORE-11.5.1-001, CORE-11.5.4-001, CORE-11.5.6.1-001, CORE-11.5.6.1-002, CORE-11.5.6.1-003, CORE-11.5.6.2-001, CORE-11.5.6.2-002
#[test]
fn localization_is_written_and_kept() {
    let (mut w, a, c) = commissioned(localized());
    use loc::{
        LOCALIZATION_CONFIGURATION as L, TIME_FORMAT_LOCALIZATION as T, UNIT_LOCALIZATION as U,
    };
    assert_eq!(read(&mut w, a, c, L, CLUSTER_REVISION), u(1));
    assert_eq!(read(&mut w, a, c, T, CLUSTER_REVISION), u(1));
    assert_eq!(read(&mut w, a, c, U, CLUSTER_REVISION), u(2));
    assert_eq!(read(&mut w, a, c, T, FEATURE_MAP), u(1));
    assert_eq!(read(&mut w, a, c, U, FEATURE_MAP), u(1));
    assert_eq!(
        read(&mut w, a, c, L, loc::attr::ACTIVE_LOCALE),
        Value::Utf8("en-US".into())
    );
    assert_eq!(
        items(&read(&mut w, a, c, L, loc::attr::SUPPORTED_LOCALES)).len(),
        2
    );
    assert_eq!(read(&mut w, a, c, T, loc::attr::HOUR_FORMAT), u(1));
    assert_eq!(read(&mut w, a, c, T, loc::attr::ACTIVE_CALENDAR_TYPE), u(4));
    assert_eq!(
        uints(&read(&mut w, a, c, T, loc::attr::SUPPORTED_CALENDAR_TYPES)),
        vec![4, 7, 255]
    );
    assert_eq!(read(&mut w, a, c, U, loc::attr::TEMPERATURE_UNIT), u(1));
    assert_eq!(
        uints(&read(
            &mut w,
            a,
            c,
            U,
            loc::attr::SUPPORTED_TEMPERATURE_UNITS
        )),
        vec![0, 1]
    );
    let bad = [
        (L, loc::attr::ACTIVE_LOCALE, Value::Utf8("fr-FR".into())),
        (T, loc::attr::HOUR_FORMAT, u(2)),
        (T, loc::attr::ACTIVE_CALENDAR_TYPE, u(1)),
        (U, loc::attr::TEMPERATURE_UNIT, u(2)),
    ];
    for (cl, at, v) in bad {
        assert_eq!(write(&mut w, a, c, cl, at, v), Status::CONSTRAINT_ERROR);
    }
    let good = [
        (L, loc::attr::ACTIVE_LOCALE, Value::Utf8("de-DE".into())),
        (T, loc::attr::HOUR_FORMAT, u(0)),
        (T, loc::attr::ACTIVE_CALENDAR_TYPE, u(7)),
        (U, loc::attr::TEMPERATURE_UNIT, u(0)),
    ];
    for (cl, at, v) in good.clone() {
        assert_eq!(write(&mut w, a, c, cl, at, v), Status::SUCCESS);
    }
    let mut w = w.restart();
    let (a, c) = reconnect(&mut w);
    for (cl, at, v) in good {
        assert_eq!(read(&mut w, a, c, cl, at), v);
    }
    let now = w.now;
    w.node.factory_reset(now).unwrap();
    let l = w.node.core().localization.clone();
    assert_eq!(
        (
            l.active_locale.as_str(),
            l.hour_format,
            l.calendar,
            l.temperature_unit
        ),
        ("en-US", 1, 4, 1)
    );
}

// Localization settings that break the clusters' constraints stop the
// node from starting.
// req: CORE-11.3.4.1-003, CORE-11.3.4.2-002, CORE-11.4.6.3-002, CORE-11.5.6.2-002
#[test]
fn bad_localization_settings_are_refused() {
    let bad = [
        LocalizationConfig {
            locales: Some((vec!["en-US".into()], "de-DE".into())),
            ..Default::default()
        },
        LocalizationConfig {
            locales: Some((vec!["en-US".into(), "en-US".into()], "en-US".into())),
            ..Default::default()
        },
        LocalizationConfig {
            time_format: Some(TimeFormatConfig {
                hour_format: 0,
                calendars: Some((vec![4, 4], 4)),
            }),
            ..Default::default()
        },
        LocalizationConfig {
            units: Some(Some((vec![1, 1], 1))),
            ..Default::default()
        },
    ];
    for l in bad {
        let mut cfg = NodeConfig::new("eth0");
        cfg.root.localization = l;
        assert!(
            weft_node::runtime::Node::new(
                factory(CommissioningFlow::Standard),
                cfg,
                MemoryStore::default(),
                None,
                std::time::Instant::now(),
            )
            .is_err()
        );
    }
}

// ----- power -------------------------------------------------------------------

const POWER_SOURCE: (u32, u16) = (0x0011, 1);

fn battery() -> Endpoint {
    let mut e = Endpoint {
        device_types: vec![POWER_SOURCE],
        ..Default::default()
    };
    let ic = InstanceConfig {
        feature_map: ps::feature::BAT | ps::feature::RECHG,
        attributes: [
            ps::attr::BAT_PERCENT_REMAINING,
            ps::attr::BAT_PRESENT,
            ps::attr::ACTIVE_BAT_FAULTS,
            ps::attr::ACTIVE_BAT_CHARGE_FAULTS,
        ]
        .into_iter()
        .collect(),
        events: [
            ps::event::BAT_FAULT_CHANGE,
            ps::event::BAT_CHARGE_FAULT_CHANGE,
        ]
        .into_iter()
        .collect(),
        ..Default::default()
    };
    e.clusters.insert(ps::ID, ps::cluster(&ic).unwrap());
    e
}

fn ps_config() -> NodeConfig {
    let mut cfg = NodeConfig::new("eth0");
    cfg.root.power_source_configuration = true;
    cfg
}

// A power source sits on an endpoint with the Power Source device type;
// its values are checked, fault lists keep each value once and record
// change events; Power Source Configuration lists the sources by Order.
// req: CORE-9.12.2.3-005, CORE-11.7.5-001, CORE-11.7-001, CORE-11.7.1-001, CORE-11.7.4-001, CORE-11.7.7.1-001, CORE-11.7.7.2-001, CORE-11.7.7.3-001, CORE-11.7.7.13-001, CORE-11.7.7.13-002, CORE-11.7.7.18-001, CORE-11.7.7.19-001, CORE-11.7.7.19-002, CORE-11.7.7.19-003, CORE-11.7.7.19-004, CORE-11.7.7.19-005, CORE-11.7.7.19-006, CORE-11.7.7.31-001, CORE-11.7.7.31-002, CORE-11.7.7.31-003, CORE-11.7.7.31-004, CORE-11.7.7.31-005, CORE-11.7.7.31-006, CORE-11.7.8.2-001, CORE-11.7.8.2-002, CORE-11.7.8.2-003, CORE-11.7.8.2-004, CORE-11.7.8.3-001, CORE-11.7.8.3-002, CORE-11.7.8.3-003, CORE-11.7.8.3-004, CORE-11.6.1-001, CORE-11.6.4.1-001, CORE-11.6.4.1-002, CORE-11.6.4.1-003, CORE-11.6.4.1-004
#[test]
fn power_sources_report_what_the_application_knows() {
    let (mut w, a, c) = commissioned(ps_config());
    let now = w.now;
    let mut e = battery();
    e.device_types = vec![(0xFFF1_0001, 1)];
    assert!(matches!(
        w.node.expose(b"bad", e, now),
        Err(ExposeError::PowerSourceWithoutDeviceType)
    ));
    let n1 = w.node.expose(b"bat1", battery(), now).unwrap();
    let n2 = w.node.expose(b"bat2", battery(), now).unwrap();
    assert_eq!(w.read_at(a, c, n1, ps::ID, CLUSTER_REVISION), Ok(u(3)));
    assert_eq!(w.read_at(a, c, n1, ps::ID, FEATURE_MAP), Ok(u(6)));
    let set = |w: &mut World, key: &[u8], at, v| {
        let now = w.now;
        w.node.set_power_source(key, at, v, now)
    };
    // Order puts bat2 first.
    set(&mut w, b"bat1", ps::attr::ORDER, u(2)).unwrap();
    set(&mut w, b"bat2", ps::attr::ORDER, u(1)).unwrap();
    assert_eq!(
        uints(&read(&mut w, a, c, ps::CONFIGURATION_ID, 0)),
        vec![u64::from(n2), u64::from(n1)]
    );
    set(&mut w, b"bat1", ps::attr::STATUS, u(1)).unwrap();
    set(
        &mut w,
        b"bat1",
        ps::attr::DESCRIPTION,
        Value::Utf8("Primary Battery".into()),
    )
    .unwrap();
    set(&mut w, b"bat1", ps::attr::BAT_PRESENT, Value::Bool(true)).unwrap();
    set(&mut w, b"bat1", ps::attr::BAT_PERCENT_REMAINING, u(150)).unwrap();
    assert_eq!(w.read_at(a, c, n1, ps::ID, ps::attr::STATUS), Ok(u(1)));
    assert_eq!(
        w.read_at(a, c, n1, ps::ID, ps::attr::DESCRIPTION),
        Ok(Value::Utf8("Primary Battery".into()))
    );
    assert_eq!(
        w.read_at(a, c, n1, ps::ID, ps::attr::BAT_PERCENT_REMAINING),
        Ok(u(150))
    );
    for (at, v) in [
        (ps::attr::BAT_PERCENT_REMAINING, u(201)),
        (ps::attr::STATUS, u(4)),
        (ps::attr::BAT_PRESENT, u(1)),
    ] {
        assert!(matches!(
            set(&mut w, b"bat1", at, v),
            Err(ExposeError::InvalidValue)
        ));
    }
    // Not on this instance.
    assert!(matches!(
        set(&mut w, b"bat1", ps::attr::WIRED_PRESENT, Value::Bool(true)),
        Err(ExposeError::NoPowerSource)
    ));
    for (at, ev) in [
        (ps::attr::ACTIVE_BAT_FAULTS, ps::event::BAT_FAULT_CHANGE),
        (
            ps::attr::ACTIVE_BAT_CHARGE_FAULTS,
            ps::event::BAT_CHARGE_FAULT_CHANGE,
        ),
    ] {
        set(&mut w, b"bat1", at, list([u(1), u(1), u(2)])).unwrap();
        assert_eq!(uints(&w.read_at(a, c, n1, ps::ID, at).unwrap()), vec![1, 2]);
        set(&mut w, b"bat1", at, list([u(2), u(1)])).unwrap();
        set(&mut w, b"bat1", at, list([])).unwrap();
        assert!(uints(&w.read_at(a, c, n1, ps::ID, at).unwrap()).is_empty());
        let e = events(&w, ps::ID, ev);
        assert_eq!(e.len(), 2);
        assert_eq!(uints(field(&e[0], 0).unwrap()), vec![1, 2]);
        assert!(uints(field(&e[0], 1).unwrap()).is_empty());
        assert!(uints(field(&e[1], 0).unwrap()).is_empty());
        assert_eq!(uints(field(&e[1], 1).unwrap()), vec![1, 2]);
    }
}

// BatPercentRemaining is reported at most once every 10 seconds, but at
// once when it goes to or from null; the last value held back is reported
// when the 10 seconds end.
// req: CORE-11.7.7.13-003, CORE-11.7.7.13-004, CORE-11.7.7.14-003, CORE-11.7.7.28-003
#[test]
fn battery_levels_are_reported_quietly() {
    let (mut w, a, c) = commissioned(ps_config());
    let now = w.now;
    let n = w.node.expose(b"bat", battery(), now).unwrap();
    let path = AttributePath::new(n, ps::ID, ps::attr::BAT_PERCENT_REMAINING);
    w.subscribe_attributes(a, c, vec![path], 3600).expect("sub");
    w.take_attribute_reports(a);
    let mut seen = Vec::new();
    fn step(w: &mut World, a: usize, seen: &mut Vec<Value>, v: Value, wait: u64) {
        let now = w.now;
        w.node
            .set_power_source(b"bat", ps::attr::BAT_PERCENT_REMAINING, v, now)
            .unwrap();
        w.advance(Duration::from_secs(wait));
        for r in w.take_attribute_reports(a) {
            for (_, v) in r {
                seen.push(v);
            }
        }
    }
    // From null: at once.
    step(&mut w, a, &mut seen, u(200), 1);
    // Within 10 s of that: held back.
    step(&mut w, a, &mut seen, u(198), 1);
    step(&mut w, a, &mut seen, u(196), 1);
    assert_eq!(seen, vec![u(200)]);
    // To null: at once.
    step(&mut w, a, &mut seen, Value::Null, 1);
    assert_eq!(seen, vec![u(200), Value::Null]);
    step(&mut w, a, &mut seen, u(190), 0);
    step(&mut w, a, &mut seen, u(188), 12);
    // 190 came from null, at once; 188 at the end of the 10 seconds.
    assert_eq!(seen, vec![u(200), Value::Null, u(190), u(188)]);
}

// EndpointList: empty for the whole node, or holding the cluster's own
// endpoint; on a bridged device, the device's own endpoints and never
// empty.
// req: CORE-11.7.7.32-001, CORE-11.7.7.32-002, CORE-11.7.7.32-003, CORE-11.7.7.32-004, CORE-9.12.2.3-004
#[test]
fn endpoint_lists_name_the_powered_endpoints() {
    let (mut w, a, c) = commissioned(ps_config());
    let now = w.now;
    let n = w.node.expose(b"bat", battery(), now).unwrap();
    let set = |w: &mut World, key: &[u8], v: Vec<u16>| {
        let now = w.now;
        w.node.set_power_source(
            key,
            ps::attr::ENDPOINT_LIST,
            list(v.into_iter().map(|e| u(e.into()))),
            now,
        )
    };
    set(&mut w, b"bat", vec![]).unwrap();
    assert!(matches!(
        set(&mut w, b"bat", vec![0]),
        Err(ExposeError::EndpointList)
    ));
    set(&mut w, b"bat", vec![0, n]).unwrap();
    assert_eq!(
        uints(&w.read_at(a, c, n, ps::ID, ps::attr::ENDPOINT_LIST).unwrap()),
        vec![0, u64::from(n)]
    );

    // A bridged sensor with its own battery.
    let agg = w
        .node
        .expose(
            b"agg",
            Endpoint {
                device_types: vec![(0x000E, 2)],
                full_family: true,
                ..Default::default()
            },
            now,
        )
        .unwrap();
    // A bridged device whose only function here is its battery.
    let mut s = battery();
    s.parent = agg;
    s.device_types = vec![(0x0013, 3), POWER_SOURCE];
    s.clusters.insert(
        bd::ID,
        bd::cluster(BridgedInfo {
            reachable: true,
            ..Default::default()
        })
        .unwrap(),
    );
    let sensor = w.node.expose(b"sensor", s, now).unwrap();
    assert!(matches!(
        set(&mut w, b"sensor", vec![]),
        Err(ExposeError::EndpointList)
    ));
    assert!(matches!(
        set(&mut w, b"sensor", vec![sensor, n]),
        Err(ExposeError::EndpointList)
    ));
    set(&mut w, b"sensor", vec![sensor]).unwrap();
}

// Power Topology: ActiveEndpoints is a subset of AvailableEndpoints, and
// kept across a restart.
// req: CORE-11.8.1-001, CORE-11.8.4-001, CORE-11.8.5.1-001, CORE-11.8.5.2-001, CORE-11.8.5.2-002
#[test]
fn power_topology_names_the_endpoints_in_the_flow() {
    let (mut w, a, c) = commissioned(NodeConfig::new("eth0"));
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0101, 1)],
        ..Default::default()
    };
    e.clusters.insert(
        pt::ID,
        pt::cluster(pt::feature::SET | pt::feature::DYPF, vec![3, 4, 5]).unwrap(),
    );
    let now = w.now;
    let n = w.node.expose(b"inverter", e, now).unwrap();
    assert_eq!(w.read_at(a, c, n, pt::ID, CLUSTER_REVISION), Ok(u(1)));
    assert_eq!(w.read_at(a, c, n, pt::ID, FEATURE_MAP), Ok(u(12)));
    assert_eq!(
        uints(
            &w.read_at(a, c, n, pt::ID, pt::attr::AVAILABLE_ENDPOINTS)
                .unwrap()
        ),
        vec![3, 4, 5]
    );
    w.node
        .set_power_topology(b"inverter", vec![4], now)
        .unwrap();
    assert!(matches!(
        w.node.set_power_topology(b"inverter", vec![4, 6], now),
        Err(ExposeError::PowerTopology(Some(
            pt::TopologyError::NotAvailable
        )))
    ));
    assert_eq!(
        uints(
            &w.read_at(a, c, n, pt::ID, pt::attr::ACTIVE_ENDPOINTS)
                .unwrap()
        ),
        vec![4]
    );
    assert!(pt::cluster(pt::feature::SET, vec![1, 1]).is_err());
}

// Every attribute of a wired source and of a rechargeable, replaceable
// battery holds what the application reports, null where it cannot assess
// the value; ActiveWiredFaults is a set with its change events.
// req: CORE-11.7.7.4-001, CORE-11.7.7.4-002, CORE-11.7.7.5-001, CORE-11.7.7.5-002, CORE-11.7.7.6-001, CORE-11.7.7.7-001, CORE-11.7.7.7-002, CORE-11.7.7.8-001, CORE-11.7.7.9-001, CORE-11.7.7.10-001, CORE-11.7.7.11-001, CORE-11.7.7.11-002, CORE-11.7.7.11-003, CORE-11.7.7.11-004, CORE-11.7.7.11-005, CORE-11.7.7.11-006, CORE-11.7.8.1-001, CORE-11.7.8.1-002, CORE-11.7.8.1-003, CORE-11.7.8.1-004, CORE-11.7.7.12-001, CORE-11.7.7.12-002, CORE-11.7.7.14-001, CORE-11.7.7.14-002, CORE-11.7.7.14-004, CORE-11.7.7.15-001, CORE-11.7.7.16-001, CORE-11.7.7.17-001, CORE-11.7.7.20-001, CORE-11.7.7.21-001, CORE-11.7.7.22-001, CORE-11.7.7.23-001, CORE-11.7.7.24-001, CORE-11.7.7.25-001, CORE-11.7.7.26-001, CORE-11.7.7.27-001, CORE-11.7.7.28-001, CORE-11.7.7.28-002, CORE-11.7.7.28-004, CORE-11.7.7.29-001, CORE-11.7.7.30-001, CORE-11.7.7.30-002
#[test]
fn every_power_source_attribute_is_reported() {
    let (mut w, a, c) = commissioned(NodeConfig::new("eth0"));
    let all = |fm: u32| {
        let mut e = Endpoint {
            device_types: vec![POWER_SOURCE],
            ..Default::default()
        };
        let ic = InstanceConfig {
            feature_map: fm,
            attributes: (0x03..=0x1E)
                .filter(|a| ![0x05, 0x0E, 0x0F, 0x10, 0x13, 0x19, 0x1A, 0x1C].contains(a))
                .filter(|a| {
                    if fm & ps::feature::WIRED != 0 {
                        *a <= 0x0A
                    } else {
                        *a > 0x0A
                    }
                })
                .collect(),
            events: [0, 1, 2]
                .into_iter()
                .filter(|e| (fm & ps::feature::WIRED != 0) == (*e == 0))
                .collect(),
            ..Default::default()
        };
        e.clusters.insert(ps::ID, ps::cluster(&ic).unwrap());
        e
    };
    let now = w.now;
    let mains = w
        .node
        .expose(b"mains", all(ps::feature::WIRED), now)
        .unwrap();
    let fm = ps::feature::BAT | ps::feature::RECHG | ps::feature::REPLC;
    let bat = w.node.expose(b"bat", all(fm), now).unwrap();
    let s = |t: &str| Value::Utf8(t.into());
    let cases: Vec<(&[u8], u16, u32, Value)> = vec![
        (b"mains", mains, 0x03, u(230_000)),
        (b"mains", mains, 0x03, Value::Null),
        (b"mains", mains, 0x04, u(50)),
        (b"mains", mains, 0x04, Value::Null),
        (b"mains", mains, 0x05, u(0)),
        (b"mains", mains, 0x06, u(120)),
        (b"mains", mains, 0x06, Value::Null),
        (b"mains", mains, 0x07, u(230_000)),
        (b"mains", mains, 0x08, u(16_000)),
        (b"mains", mains, 0x09, Value::Bool(true)),
        (b"bat", bat, 0x0B, u(3_700)),
        (b"bat", bat, 0x0B, Value::Null),
        (b"bat", bat, 0x0D, u(36_000)),
        (b"bat", bat, 0x0D, Value::Null),
        (b"bat", bat, 0x0E, u(1)),
        (b"bat", bat, 0x0F, Value::Bool(true)),
        (b"bat", bat, 0x10, u(2)),
        (b"bat", bat, 0x13, s("2x AA NiMH")),
        (b"bat", bat, 0x14, u(2)),
        (b"bat", bat, 0x15, s("15H")),
        (b"bat", bat, 0x16, s("HR6")),
        (b"bat", bat, 0x17, u(26)),
        (b"bat", bat, 0x18, u(2_000)),
        (b"bat", bat, 0x19, u(2)),
        (b"bat", bat, 0x1A, u(1)),
        (b"bat", bat, 0x1B, u(5_400)),
        (b"bat", bat, 0x1B, Value::Null),
        (b"bat", bat, 0x1C, Value::Bool(true)),
        (b"bat", bat, 0x1D, u(500)),
        (b"bat", bat, 0x1D, Value::Null),
    ];
    for (key, n, at, v) in cases {
        let now = w.now;
        w.node.set_power_source(key, at, v.clone(), now).unwrap();
        assert_eq!(w.read_at(a, c, n, ps::ID, at), Ok(v), "{at:#x}");
    }
    let set = |w: &mut World, v: Value| {
        let now = w.now;
        w.node
            .set_power_source(b"mains", ps::attr::ACTIVE_WIRED_FAULTS, v, now)
            .unwrap();
    };
    set(&mut w, list([u(1), u(1)]));
    assert_eq!(
        uints(
            &w.read_at(a, c, mains, ps::ID, ps::attr::ACTIVE_WIRED_FAULTS)
                .unwrap()
        ),
        vec![1]
    );
    set(&mut w, list([u(2), u(1)]));
    set(&mut w, list([u(1), u(2)]));
    set(&mut w, list([]));
    let e = events(&w, ps::ID, ps::event::WIRED_FAULT_CHANGE);
    let pairs: Vec<_> = e
        .iter()
        .map(|d| (uints(field(d, 0).unwrap()), uints(field(d, 1).unwrap())))
        .collect();
    assert_eq!(
        pairs,
        vec![
            (vec![1], vec![]),
            (vec![2, 1], vec![1]),
            (vec![], vec![2, 1]),
        ]
    );
}
