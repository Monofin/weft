//! A bridge's endpoints: the Aggregator and Bridged Node composition
//! rules (Core 9.12, 9.13; DEV 2.5, 11.2) and the Bridged Device Basic
//! Information cluster.

mod support;

use std::time::Duration;

use support::wire::*;
use support::*;
use weft_im::engine::model::Endpoint;
use weft_im::*;
use weft_node::bridge::BridgeError;
use weft_node::clusters::bridged_device::{self as bd, BridgedInfo, attr, cmd, event};
use weft_node::runtime::ExposeError;
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const AGGREGATOR: (u32, u16) = (0x000E, 2);
const BRIDGED_NODE: (u32, u16) = (0x0013, 3);
// Application device types of a test vendor: the bridge's rules hold
// whatever the bridged devices are; their own clusters are checked in
// device_types.rs.
const ON_OFF_LIGHT: (u32, u16) = (0xFFF1_0001, 1);
const PIR: (u32, u16) = (0xFFF1_0002, 1);

fn aggregator() -> Endpoint {
    Endpoint {
        device_types: vec![AGGREGATOR],
        full_family: true,
        ..Default::default()
    }
}

fn info() -> BridgedInfo {
    BridgedInfo {
        vendor_name: Some("Acme".into()),
        vendor_id: Some(0x1234),
        product_name: Some("Bulb".into()),
        node_label: Some("Kitchen".into()),
        configuration_version: true,
        reachable: true,
        ..Default::default()
    }
}

fn device(parent: u16, types: Vec<(u32, u16)>, info: BridgedInfo, full_family: bool) -> Endpoint {
    let mut e = Endpoint {
        device_types: types,
        parent,
        full_family,
        ..Default::default()
    };
    e.clusters.insert(bd::ID, bd::cluster(info).unwrap());
    e
}

fn light(parent: u16) -> Endpoint {
    device(parent, vec![BRIDGED_NODE, ON_OFF_LIGHT], info(), false)
}

fn bare(parent: u16, types: Vec<(u32, u16)>) -> Endpoint {
    Endpoint {
        device_types: types,
        parent,
        ..Default::default()
    }
}

/// After a restart: an administrator of the same fabric, over CASE.
fn reconnect(w: &mut World) -> (usize, weft_message::SessionHandle) {
    let a = w.admin();
    let mut d = drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).expect("CASE after restart");
    (a, c)
}

fn u(v: Value) -> u64 {
    match v {
        Value::Unsigned(n) => n,
        v => panic!("unsigned: {v:?}"),
    }
}

fn text(v: Value) -> String {
    match v {
        Value::Utf8(s) => s,
        v => panic!("string: {v:?}"),
    }
}

fn field(v: &Value, n: u8) -> Option<&Value> {
    let Value::Structure(m) = v else { return None };
    m.iter()
        .find(|e| e.tag == Tag::Context(n))
        .map(|e| &e.value)
}

fn records(w: &World, endpoint: u16, ev: u32) -> Vec<Value> {
    w.node
        .engine
        .events
        .records()
        .filter(|r| r.endpoint == endpoint && r.cluster == bd::ID && r.event == ev)
        .map(|r| r.data.clone())
        .collect()
}

// The composition a bridge may expose: an Aggregator lists every
// endpoint below it; a Bridged Node carries the cluster and sits below an
// Aggregator; the cluster tops a bridged device's endpoints; a Bridged
// Node with endpoints below it hosts no application device type and lists
// them all.
// req: DEV-11.2.5-001, DEV-2.5.4-001, DEV-2.5.5-001, DEV-2.5.5-T003, DEV-2.5.6-001, DEV-2.5.6-002, DEV-2.5.6-003, DEV-2.5.6-004, CORE-9.13-001, CORE-9.13-002, CORE-9.13-003, CORE-9.12.2.3-001, CORE-9.12.2.3-002, CORE-9.12.2.3-003
#[test]
fn the_bridge_composition_rules_hold() {
    let mut w = World::new(CommissioningFlow::Standard);
    let now = w.now;
    let flat = Endpoint {
        full_family: false,
        ..aggregator()
    };
    assert!(matches!(
        w.node.expose(b"agg", flat, now),
        Err(ExposeError::Bridge(BridgeError::AggregatorNotFullFamily))
    ));
    let agg = w.node.expose(b"agg", aggregator(), now).unwrap();
    // A Bridged Node needs the cluster, and an Aggregator above it.
    assert!(matches!(
        w.node.expose(b"x", bare(agg, vec![BRIDGED_NODE]), now),
        Err(ExposeError::Bridge(
            BridgeError::BridgedNodeWithoutInformation
        ))
    ));
    assert!(matches!(
        w.node.expose(b"x", light(0), now),
        Err(ExposeError::Bridge(BridgeError::NotAggregated))
    ));
    // The cluster's endpoint lists Bridged Node beside the device's types.
    assert!(matches!(
        w.node
            .expose(b"x", device(agg, vec![ON_OFF_LIGHT], info(), false), now),
        Err(ExposeError::Bridge(
            BridgeError::InformationWithoutBridgedNode
        ))
    ));
    // One Endpoint pattern: no endpoints below.
    let lamp = w.node.expose(b"lamp", light(agg), now).unwrap();
    assert!(matches!(
        w.node.expose(b"x", bare(lamp, vec![ON_OFF_LIGHT]), now),
        Err(ExposeError::Bridge(BridgeError::BridgedNodeHostsChildren))
    ));
    // Separate Endpoints: the Bridged Node lists its whole family.
    let tree = device(agg, vec![BRIDGED_NODE], info(), false);
    let n = w.node.expose(b"tree", tree, now).unwrap();
    assert!(matches!(
        w.node.expose(b"x", bare(n, vec![PIR]), now),
        Err(ExposeError::Bridge(BridgeError::BridgedNodeHostsChildren))
    ));
    let pir = device(agg, vec![BRIDGED_NODE], info(), true);
    let top = w.node.expose(b"pir", pir, now).unwrap();
    let motion = w
        .node
        .expose(b"pir/motion", bare(top, vec![PIR]), now)
        .unwrap();
    let deeper = w
        .node
        .expose(b"pir/motion/x", bare(motion, vec![PIR]), now)
        .unwrap();
    assert_eq!(
        w.node.engine.model.parts_list(top),
        vec![motion, deeper],
        "full family"
    );
    // Only at the top of the bridged device's endpoints.
    let inner = device(motion, vec![BRIDGED_NODE, PIR], info(), false);
    assert!(matches!(
        w.node.expose(b"x", inner, now),
        Err(ExposeError::Bridge(BridgeError::BelowBridgedDevice))
    ));
    // A bridge behind a bridged device: its own Aggregator starts again.
    let sub = Endpoint {
        parent: top,
        ..aggregator()
    };
    let sub = w.node.expose(b"pir/agg", sub, now).unwrap();
    w.node.expose(b"dali", light(sub), now).unwrap();
}

// What the bridge does not know is left out; what it knows reads back;
// the base cluster's X attributes are never there.
// req: CORE-9.13-004, CORE-9.13.1-001, CORE-9.13.5-001, CORE-9.13.5-002, CORE-9.13.5.1-001, CORE-9.13.5.1-002, CORE-9.13.5.1-003, CORE-9.13.5.1-004, CORE-9.13.5.1-005, CORE-9.13.5.2-002
#[test]
fn unknown_information_is_left_out() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let now = w.now;
    let agg = w.node.expose(b"agg", aggregator(), now).unwrap();
    let bare_info = BridgedInfo {
        reachable: true,
        ..Default::default()
    };
    let plain = w
        .node
        .expose(
            b"plain",
            device(agg, vec![BRIDGED_NODE], bare_info, false),
            now,
        )
        .unwrap();
    let lamp = w.node.expose(b"lamp", light(agg), now).unwrap();
    let list = |w: &mut World, e: u16| {
        let Value::Array(items) = w.read_at(a, c, e, bd::ID, 0xFFFB).unwrap() else {
            panic!()
        };
        items.into_iter().map(|i| u(i.value)).collect::<Vec<_>>()
    };
    let ids = list(&mut w, plain);
    for a in [attr::REACHABLE, attr::UNIQUE_ID] {
        assert!(ids.contains(&u64::from(a)), "{a:#x}");
    }
    for a in [
        attr::DATA_MODEL_REVISION,
        attr::VENDOR_NAME,
        attr::VENDOR_ID,
        attr::PRODUCT_ID,
        attr::LOCATION,
        attr::LOCAL_CONFIG_DISABLED,
        attr::CAPABILITY_MINIMA,
        attr::SPECIFICATION_VERSION,
        attr::MAX_PATHS_PER_INVOKE,
        attr::CONFIGURATION_VERSION,
    ] {
        assert!(!ids.contains(&u64::from(a)), "{a:#x}");
    }
    assert_eq!(
        w.read_at(a, c, plain, bd::ID, attr::VENDOR_NAME),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    assert_eq!(
        w.read_at(a, c, plain, bd::ID, attr::REACHABLE),
        Ok(Value::Bool(true))
    );
    let ids = list(&mut w, lamp);
    for a in [
        attr::VENDOR_NAME,
        attr::VENDOR_ID,
        attr::PRODUCT_NAME,
        attr::NODE_LABEL,
        attr::CONFIGURATION_VERSION,
    ] {
        assert!(ids.contains(&u64::from(a)), "{a:#x}");
    }
    assert_eq!(
        text(w.read_at(a, c, lamp, bd::ID, attr::VENDOR_NAME).unwrap()),
        "Acme"
    );
    assert_eq!(
        u(w.read_at(a, c, lamp, bd::ID, attr::VENDOR_ID).unwrap()),
        0x1234
    );
    assert_eq!(
        u(w.read_at(a, c, lamp, bd::ID, 0xFFFD).unwrap()),
        u64::from(bd::REVISION)
    );
    assert_eq!(bd::REVISION, 6);
}

// The node makes up a UniqueID for a device that has none: the same for
// the device across restarts, different between devices, and new after a
// factory reset. A device's own is kept.
// req: CORE-9.13.5.3-001, CORE-9.13.5.3-002
#[test]
fn unique_ids_are_generated_kept_and_replaced_on_factory_reset() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let now = w.now;
    let agg = w.node.expose(b"agg", aggregator(), now).unwrap();
    let lamp = w.node.expose(b"lamp", light(agg), now).unwrap();
    let other = w.node.expose(b"other", light(agg), now).unwrap();
    let own = BridgedInfo {
        unique_id: Some("own-id".into()),
        ..info()
    };
    let mine = w
        .node
        .expose(b"mine", device(agg, vec![BRIDGED_NODE], own, false), now)
        .unwrap();
    let uid = |w: &mut World, a: usize, c, e: u16| {
        text(w.read_at(a, c, e, bd::ID, attr::UNIQUE_ID).unwrap())
    };
    let id = uid(&mut w, a, c, lamp);
    assert_eq!(id.len(), 32);
    assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
    assert_ne!(id, uid(&mut w, a, c, other));
    assert_eq!(uid(&mut w, a, c, mine), "own-id");
    // Restart: the application exposes its entities again.
    let mut w = w.restart();
    let now = w.now;
    w.node.expose(b"agg", aggregator(), now).unwrap();
    assert_eq!(w.node.expose(b"lamp", light(agg), now).unwrap(), lamp);
    w.node.exposure_restored(now).unwrap();
    let (a, c) = reconnect(&mut w);
    assert_eq!(uid(&mut w, a, c, lamp), id);
    // Factory reset, and a new commissioner.
    let now = w.now;
    w.node.factory_reset(now).unwrap();
    w.node.open_window_by_user(now).unwrap();
    let b = w.admin();
    let (_, c) = w.commission(b, NODE);
    let after = uid(&mut w, b, c, lamp);
    assert_eq!(after.len(), 32);
    assert_ne!(after, id);
}

// Reachable follows the bridge's view, with a ReachableChanged event when
// it changes, and a report to subscribers.
// req: CORE-9.13.5.2-001, CORE-9.13.5.2-002, CORE-9.13.7.2-001, CORE-11.1.5.18-001, CORE-11.1.6.4-001, CORE-11.1.6.4-002, CORE-11.1.6.4-003
#[test]
fn reachability_changes_are_reported() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let now = w.now;
    let agg = w.node.expose(b"agg", aggregator(), now).unwrap();
    let lamp = w.node.expose(b"lamp", light(agg), now).unwrap();
    let path = AttributePath::new(lamp, bd::ID, attr::REACHABLE);
    w.subscribe_attributes(a, c, vec![path], 3600)
        .expect("subscription");
    w.take_attribute_reports(a);
    let now = w.now;
    w.node.set_reachable(b"lamp", false, now).unwrap();
    // Unchanged: no event.
    w.node.set_reachable(b"lamp", false, now).unwrap();
    w.advance(Duration::from_millis(1));
    let reports = w.take_attribute_reports(a);
    assert_eq!(reports.len(), 1, "{reports:?}");
    assert_eq!(reports[0], vec![(path, Value::Bool(false))]);
    let evs = records(&w, lamp, event::REACHABLE_CHANGED);
    assert_eq!(evs.len(), 1);
    assert_eq!(field(&evs[0], 0), Some(&Value::Bool(false)));
    assert!(matches!(
        w.node.set_reachable(b"agg", false, now),
        Err(ExposeError::NotBridged)
    ));
}

// NodeLabel: the bridge's name for the device, which a Manage client may
// change, kept across restarts.
// req: CORE-9.13.5-001, CORE-11.18.6.12-009, CORE-9.12.7-001, CORE-9.12.7-003
#[test]
fn the_node_label_is_writable_and_kept() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let now = w.now;
    let agg = w.node.expose(b"agg", aggregator(), now).unwrap();
    let lamp = w.node.expose(b"lamp", light(agg), now).unwrap();
    assert_eq!(
        text(w.read_at(a, c, lamp, bd::ID, attr::NODE_LABEL).unwrap()),
        "Kitchen"
    );
    let path = AttributePath::new(lamp, bd::ID, attr::NODE_LABEL);
    assert_eq!(
        w.write(a, c, path, Value::Utf8("Hall".into())),
        Ok(vec![Status::SUCCESS])
    );
    assert_eq!(
        w.write(a, c, path, Value::Utf8("x".repeat(33))),
        Ok(vec![Status::CONSTRAINT_ERROR])
    );
    let mut w = w.restart();
    let now = w.now;
    w.node.expose(b"agg", aggregator(), now).unwrap();
    w.node.expose(b"lamp", light(agg), now).unwrap();
    let (a, c) = reconnect(&mut w);
    assert_eq!(
        text(w.read_at(a, c, lamp, bd::ID, attr::NODE_LABEL).unwrap()),
        "Hall"
    );
    let now = w.now;
    w.node
        .set_bridged_node_label(b"lamp", "Porch", now)
        .unwrap();
    assert_eq!(
        text(w.read_at(a, c, lamp, bd::ID, attr::NODE_LABEL).unwrap()),
        "Porch"
    );
}

// The bridged device's ConfigurationVersion moves with the node's, only
// up, survives a restart, and moves when the device comes back with
// other endpoints.
// req: CORE-9.13.5.4-001, CORE-9.13.5.4-002, CORE-9.13.5.4-003, CORE-9.2.11-001, CORE-9.2.11-003, CORE-9.12.5-001, CORE-7.7.2-003
#[test]
fn a_bridged_configuration_change_moves_both_versions() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let now = w.now;
    let agg = w.node.expose(b"agg", aggregator(), now).unwrap();
    let lamp = w.node.expose(b"lamp", light(agg), now).unwrap();
    let read = |w: &mut World, a: usize, c| {
        u(w.read_at(a, c, lamp, bd::ID, attr::CONFIGURATION_VERSION)
            .unwrap())
    };
    let v1 = read(&mut w, a, c);
    assert_eq!(v1, 1);
    let node1 = w.node.engine.model.configuration_version;
    let now = w.now;
    w.node.bridged_configuration_changed(b"lamp", now).unwrap();
    assert_eq!(read(&mut w, a, c), 2);
    assert!(w.node.engine.model.configuration_version > node1);
    let mut w = w.restart();
    let now = w.now;
    w.node.expose(b"agg", aggregator(), now).unwrap();
    // Back with another device type: a new configuration.
    let changed = device(agg, vec![BRIDGED_NODE, (0xFFF1_0003, 1)], info(), false);
    w.node.expose(b"lamp", changed, now).unwrap();
    let (a, c) = reconnect(&mut w);
    assert_eq!(read(&mut w, a, c), 3);
}

// KeepActive with BridgedICDSupport: a pending request keeps the larger
// duration and the later expiry, is honoured once, with ActiveChanged,
// and lapses after TimeoutMs.
// req: CORE-9.13.4-001, CORE-9.13.6.1-001, CORE-9.13.6.1-003, CORE-9.13.6.1-004, CORE-9.13.6.1-005, CORE-9.13.6.1-006, CORE-9.13.6.1-007, CORE-9.13.6.1-008, CORE-9.13.7.3-001, CORE-9.13.7.3-002, CORE-9.13.7.3-003, CORE-9.13.7.3-004
#[test]
fn keep_active_is_pending_until_the_device_wakes() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let now = w.now;
    let agg = w.node.expose(b"agg", aggregator(), now).unwrap();
    let sensor = BridgedInfo {
        keep_active: true,
        ..info()
    };
    let s = w
        .node
        .expose(
            b"sensor",
            device(agg, vec![BRIDGED_NODE, PIR], sensor, false),
            now,
        )
        .unwrap();
    let lamp = w.node.expose(b"lamp", light(agg), now).unwrap();
    let fields = |stay: u64, timeout: u64| {
        Value::Structure(vec![
            Element::new(Tag::Context(0), Value::Unsigned(stay)),
            Element::new(Tag::Context(1), Value::Unsigned(timeout)),
        ])
    };
    let status = |r: Option<InvokeResponse>| match r.unwrap() {
        InvokeResponse::Status(s) => s.status.status,
        other => panic!("{other:?}"),
    };
    // Without the feature there is no command.
    let r = w.invoke_at(
        a,
        c,
        lamp,
        bd::ID,
        cmd::KEEP_ACTIVE,
        fields(1000, 30000),
        None,
    );
    assert_eq!(status(r), Status::UNSUPPORTED_COMMAND);
    let r = w.invoke_at(a, c, s, bd::ID, cmd::KEEP_ACTIVE, fields(1000, 29999), None);
    assert_eq!(status(r), Status::CONSTRAINT_ERROR);
    let r = w.invoke_at(a, c, s, bd::ID, cmd::KEEP_ACTIVE, fields(5000, 30000), None);
    assert_eq!(status(r), Status::SUCCESS);
    w.advance(Duration::from_secs(20));
    // A second request: the larger duration, the later expiry.
    let r = w.invoke_at(a, c, s, bd::ID, cmd::KEEP_ACTIVE, fields(2000, 30000), None);
    assert_eq!(status(r), Status::SUCCESS);
    w.advance(Duration::from_secs(20));
    let now = w.now;
    assert_eq!(
        w.node.keep_active_request(b"sensor", now).unwrap(),
        Some(5000)
    );
    assert!(w.node.bridged_active(b"sensor", 4000, now).unwrap());
    // Once per request.
    assert!(!w.node.bridged_active(b"sensor", 4000, now).unwrap());
    let evs = records(&w, s, event::ACTIVE_CHANGED);
    assert_eq!(evs.len(), 1);
    assert_eq!(field(&evs[0], 0), Some(&Value::Unsigned(4000)));
    // A request that lapses.
    let r = w.invoke_at(a, c, s, bd::ID, cmd::KEEP_ACTIVE, fields(5000, 30000), None);
    assert_eq!(status(r), Status::SUCCESS);
    w.advance(Duration::from_secs(31));
    let now = w.now;
    assert_eq!(w.node.keep_active_request(b"sensor", now).unwrap(), None);
    assert!(!w.node.bridged_active(b"sensor", 4000, now).unwrap());
    assert_eq!(records(&w, s, event::ACTIVE_CHANGED).len(), 1);
}

// A device that left its network: the Leave event, without fields.
// req: CORE-9.13.7.1-001, CORE-9.13.7.1-002, CORE-9.13.7.1-003
#[test]
fn a_device_that_leaves_generates_leave() {
    let mut w = World::new(CommissioningFlow::Standard);
    let now = w.now;
    let agg = w.node.expose(b"agg", aggregator(), now).unwrap();
    let lamp = w.node.expose(b"lamp", light(agg), now).unwrap();
    w.node.bridged_left(b"lamp", now).unwrap();
    let evs = records(&w, lamp, event::LEAVE);
    assert_eq!(evs, vec![Value::Structure(vec![])]);
}

// A bridge with two technologies has two Aggregators whose PartsLists do
// not overlap; a bridge behind a bridged device has its Aggregator, and
// all below it, inside the outer one's PartsList. Adding and removing a
// bridged device updates both PartsLists and ConfigurationVersion, and the
// device's endpoint keeps its address.
// req: DEV-11.2.5.1-001, DEV-11.2.5.1-002, CORE-9.12.2-001, CORE-9.12.2-002, CORE-9.12.6-001, CORE-9.12.6-003
#[test]
fn aggregators_nest_or_stay_apart_and_follow_the_bridged_devices() {
    let mut w = World::new(CommissioningFlow::Standard);
    let now = w.now;
    let parts = |w: &World, e: u16| w.node.engine.model.parts_list(e);
    // Sibling Aggregators tell themselves apart by TagList (Core 9.2.9).
    let tagged = |label: &str| Endpoint {
        tags: vec![weft_im::model::common::SemanticTag {
            mfg_code: Some(0xFFF1),
            namespace: 0,
            tag: 0,
            label: Some(Some(label.into())),
        }],
        ..aggregator()
    };
    let zigbee = w.node.expose(b"zigbee", tagged("Zigbee"), now).unwrap();
    let zwave = w.node.expose(b"zwave", tagged("Z-Wave"), now).unwrap();
    let lamp = w.node.expose(b"zigbee/lamp", light(zigbee), now).unwrap();
    let pir = device(zigbee, vec![BRIDGED_NODE], info(), true);
    let pir = w.node.expose(b"zigbee/dali", pir, now).unwrap();
    let dali = Endpoint {
        parent: pir,
        ..aggregator()
    };
    let dali = w.node.expose(b"zigbee/dali/agg", dali, now).unwrap();
    let tube = w.node.expose(b"zigbee/dali/1", light(dali), now).unwrap();
    let plug = w.node.expose(b"zwave/plug", light(zwave), now).unwrap();
    let a = parts(&w, zigbee);
    let b = parts(&w, zwave);
    assert!(a.iter().all(|e| !b.contains(e)), "no overlap: {a:?} {b:?}");
    let inner = parts(&w, dali);
    assert_eq!(inner, vec![tube]);
    assert!(
        a.contains(&dali) && inner.iter().all(|e| a.contains(e)),
        "strict subset"
    );
    // One path from the root to every endpoint.
    for e in [lamp, pir, dali, tube, plug] {
        assert!(parts(&w, 0).contains(&e));
    }
    assert_eq!(
        w.node.engine.model.ancestors(tube),
        vec![dali, pir, zigbee, 0]
    );
    // A device goes away, and comes back at the same address.
    let v = w.node.engine.model.configuration_version;
    let now = w.now;
    w.node.withdraw(b"zwave/plug", now).unwrap();
    assert!(!parts(&w, zwave).contains(&plug) && !parts(&w, 0).contains(&plug));
    let v2 = w.node.engine.model.configuration_version;
    assert!(v2 > v);
    assert_eq!(
        w.node.expose(b"zwave/plug", light(zwave), now).unwrap(),
        plug
    );
    assert!(parts(&w, zwave).contains(&plug) && parts(&w, 0).contains(&plug));
    assert!(w.node.engine.model.configuration_version > v2);
}

// A bridged device has the clusters its device types require.
// req: CORE-9.12.2.4-001
#[test]
fn bridged_devices_conform_to_their_device_types() {
    let mut w = World::new(CommissioningFlow::Standard);
    let now = w.now;
    let agg = w.node.expose(b"agg", aggregator(), now).unwrap();
    let real = device(agg, vec![BRIDGED_NODE, (0x0100, 4)], info(), false);
    match w.node.expose(b"lamp", real, now) {
        Err(ExposeError::DeviceType(v)) => assert!(
            v.contains(&weft_node::device_types::Violation::Cluster {
                device_type: 0x0100,
                cluster: 0x0006,
                server: true
            }),
            "{v:?}"
        ),
        r => panic!("{r:?}"),
    }
}

// A device bridged while a controller holds a wildcard-endpoint
// subscription (here */BridgedDeviceBasicInformation/Reachable) is reported
// to it with its current value, and its later changes are reported too.
// req: CORE-8.2.1.6-004, CORE-8.5-004, CORE-9.2.10-001
#[test]
fn a_new_bridged_device_joins_wildcard_subscriptions() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let now = w.now;
    let agg = w.node.expose(b"agg", aggregator(), now).unwrap();
    let lamp = w.node.expose(b"lamp", light(agg), now).unwrap();
    let path = AttributePath {
        endpoint: None,
        ..AttributePath::new(0, bd::ID, attr::REACHABLE)
    };
    w.subscribe_attributes(a, c, vec![path], 3600)
        .expect("subscription");
    w.take_attribute_reports(a);
    let now = w.now;
    let plug = w.node.expose(b"plug", light(agg), now).unwrap();
    assert_ne!(plug, lamp);
    w.advance(Duration::from_millis(1));
    let reports = w.take_attribute_reports(a);
    let at = AttributePath::new(plug, bd::ID, attr::REACHABLE);
    assert_eq!(reports, vec![vec![(at, Value::Bool(true))]]);
    let now = w.now;
    w.node.set_reachable(b"plug", false, now).unwrap();
    w.advance(Duration::from_millis(1));
    let reports = w.take_attribute_reports(a);
    assert_eq!(reports, vec![vec![(at, Value::Bool(false))]]);
}
