//! Endpoints the application exposes at run time (Core 9.2.10, 9.2.11):
//! addresses, the Descriptor, and ConfigurationVersion.

mod support;

use std::time::Duration;

use support::wire::*;
use support::*;
use weft_im::clusters::descriptor::{self, attr};
use weft_im::engine::model::Endpoint;
use weft_im::*;
use weft_node::clusters::basic_information as bi;
use weft_node::runtime::ExposeError;
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

const AGGREGATOR: (u32, u16) = (0x000E, 2);
const BRIDGED_NODE: (u32, u16) = (0x0013, 3);

fn aggregator() -> Endpoint {
    Endpoint {
        device_types: vec![AGGREGATOR],
        full_family: true,
        ..Default::default()
    }
}

fn bridged(parent: u16) -> Endpoint {
    let mut e = Endpoint {
        device_types: vec![BRIDGED_NODE],
        parent,
        ..Default::default()
    };
    e.clusters.insert(
        weft_node::clusters::bridged_device::ID,
        weft_node::clusters::bridged_device::cluster(Default::default()).unwrap(),
    );
    e
}

fn numbers(v: &Value) -> Vec<u64> {
    let Value::Array(items) = v else {
        panic!("list: {v:?}")
    };
    items
        .iter()
        .map(|e| match e.value {
            Value::Unsigned(n) => n,
            _ => panic!("number"),
        })
        .collect()
}

fn cv(w: &World) -> u32 {
    w.node.engine.model.configuration_version
}

fn parts(w: &World, endpoint: u16) -> Vec<u16> {
    w.node.engine.model.parts_list(endpoint)
}

// The root node endpoint has a Descriptor that lists every other
// endpoint; the node reads it to a commissioner over CASE.
// req: CORE-2.10-001, CORE-2.10-002, CORE-9.2.8-002, CORE-9.2.8-003
#[test]
fn the_root_descriptor_lists_every_endpoint() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let now = w.now;
    let agg = w.node.expose(b"aggregator", aggregator(), now).unwrap();
    let b1 = w.node.expose(b"lamp", bridged(agg), now).unwrap();
    let dt = w
        .read_at(a, c, 0, descriptor::ID, attr::DEVICE_TYPE_LIST)
        .unwrap();
    let Value::Array(items) = dt else { panic!() };
    assert_eq!(items.len(), 1);
    assert_eq!(field(&items[0].value, 0), Some(&Value::Unsigned(0x0016)));
    let root = w
        .read_at(a, c, 0, descriptor::ID, attr::PARTS_LIST)
        .unwrap();
    assert_eq!(numbers(&root), vec![agg.into(), b1.into()]);
    let p = w
        .read_at(a, c, agg, descriptor::ID, attr::PARTS_LIST)
        .unwrap();
    assert_eq!(numbers(&p), vec![u64::from(b1)]);
    let servers = w
        .read_at(a, c, b1, descriptor::ID, attr::SERVER_LIST)
        .unwrap();
    assert_eq!(
        numbers(&servers),
        vec![
            u64::from(descriptor::ID),
            u64::from(weft_node::clusters::bridged_device::ID)
        ]
    );
}

// Addresses go up from the highest ever used, stay with their entity,
// are not reused after a withdrawal, and survive a restart.
// req: CORE-9.2.10-001, CORE-9.2.10-002, CORE-9.2.10-003
#[test]
fn endpoint_addresses_are_allocated_once_and_kept() {
    let mut w = World::new(CommissioningFlow::Standard);
    let now = w.now;
    let agg = w.node.expose(b"aggregator", aggregator(), now).unwrap();
    assert_eq!(agg, 1);
    let lamp = w.node.expose(b"lamp", bridged(agg), now).unwrap();
    let plug = w.node.expose(b"plug", bridged(agg), now).unwrap();
    assert_eq!((lamp, plug), (2, 3));
    assert!(matches!(
        w.node.expose(b"plug", bridged(agg), now),
        Err(ExposeError::AlreadyExposed)
    ));
    // Withdrawn: the address stays the plug's; a new entity gets a new one.
    w.node.withdraw(b"plug", now).unwrap();
    assert_eq!(parts(&w, agg), vec![lamp]);
    let fan = w.node.expose(b"fan", bridged(agg), now).unwrap();
    assert_eq!(fan, 4);
    assert_eq!(w.node.expose(b"plug", bridged(agg), now).unwrap(), plug);
    // Forgotten: should it return, it is new, and the old address is not
    // reused.
    w.node.withdraw(b"plug", now).unwrap();
    w.node.forget(b"plug", now).unwrap();
    assert_eq!(w.node.expose(b"plug", bridged(agg), now).unwrap(), 5);
    // A parent goes after its children.
    assert!(matches!(
        w.node.withdraw(b"aggregator", now),
        Err(ExposeError::Composition(_))
    ));
    // After a restart the same entities get the same addresses, and a
    // new one still goes above every address used before.
    let mut w = w.restart();
    let now = w.now;
    assert_eq!(parts(&w, 0), Vec::<u16>::new());
    assert_eq!(
        w.node.expose(b"aggregator", aggregator(), now).unwrap(),
        agg
    );
    assert_eq!(w.node.expose(b"fan", bridged(agg), now).unwrap(), fan);
    assert_eq!(w.node.expose(b"lamp", bridged(agg), now).unwrap(), lamp);
    assert_eq!(w.node.expose(b"heater", bridged(agg), now).unwrap(), 6);
    assert_eq!(w.node.endpoint_of(b"plug"), Some(5));
}

// Exposing and withdrawing are Node Configuration Changes; entities that
// return unchanged after a restart are not, and those that do not return
// are.
// req: CORE-9.2.11-001, CORE-7.7.2-005, CORE-9.2.10-005
#[test]
fn exposure_changes_move_configuration_version() {
    let mut w = World::new(CommissioningFlow::Standard);
    let now = w.now;
    let v = cv(&w);
    let agg = w.node.expose(b"aggregator", aggregator(), now).unwrap();
    w.node.expose(b"lamp", bridged(agg), now).unwrap();
    w.node.expose(b"plug", bridged(agg), now).unwrap();
    assert_eq!(cv(&w), v + 3);
    w.node.withdraw(b"plug", now).unwrap();
    assert_eq!(cv(&w), v + 4);
    w.node.expose(b"plug", bridged(agg), now).unwrap();
    assert_eq!(cv(&w), v + 5);
    // The persisted version comes back; the same entities return quietly.
    let mut w = w.restart();
    let now = w.now;
    assert_eq!(cv(&w), v + 5);
    w.node.expose(b"aggregator", aggregator(), now).unwrap();
    w.node.expose(b"lamp", bridged(agg), now).unwrap();
    assert_eq!(cv(&w), v + 5);
    // One that returns changed (now with a unique ID) is a change.
    let mut plug = bridged(agg);
    plug.unique_id = Some("plug-1".into());
    w.node.expose(b"plug", plug, now).unwrap();
    assert_eq!(cv(&w), v + 6);
    w.node.exposure_restored(now).unwrap();
    assert_eq!(cv(&w), v + 6);
    // After the next restart the plug does not come back.
    let mut w = w.restart();
    let now = w.now;
    w.node.expose(b"aggregator", aggregator(), now).unwrap();
    w.node.expose(b"lamp", bridged(agg), now).unwrap();
    assert_eq!(cv(&w), v + 6);
    w.node.exposure_restored(now).unwrap();
    assert_eq!(cv(&w), v + 7);
    let w = w.restart();
    assert_eq!(cv(&w), v + 7);
}

// A subscriber to the root PartsList and ConfigurationVersion hears of an
// exposed entity in one report, with both.
// req: CORE-9.2.11-005, CORE-9.2.10-005
#[test]
fn parts_list_and_configuration_version_change_in_one_report() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let parts_path = AttributePath::new(0, descriptor::ID, attr::PARTS_LIST);
    let cv_path = AttributePath::new(0, bi::ID, bi::attr::CONFIGURATION_VERSION);
    w.subscribe_attributes(a, c, vec![parts_path, cv_path], 3600)
        .expect("subscription");
    w.take_attribute_reports(a);
    let now = w.now;
    let agg = w.node.expose(b"aggregator", aggregator(), now).unwrap();
    w.advance(Duration::from_millis(1));
    let reports = w.take_attribute_reports(a);
    assert_eq!(reports.len(), 1, "{reports:?}");
    let paths: Vec<AttributePath> = reports[0].iter().map(|(p, _)| *p).collect();
    assert!(paths.contains(&parts_path) && paths.contains(&cv_path));
    let (_, parts) = reports[0].iter().find(|(p, _)| *p == parts_path).unwrap();
    assert_eq!(numbers(parts), vec![u64::from(agg)]);
}

use weft_im::engine::model::Cluster;
use weft_im::model::cluster::InstanceConfig;
use weft_node::clusters::administrator_commissioning as ac;
use weft_node::clusters::binding::{self, Binding, BindingServer, BindingTable, Target};
use weft_node::clusters::labels::{self, FixedLabelServer, Label, UserLabelServer};
use weft_node::clusters::operational_credentials as oc;
use weft_tlv::{Element, Tag};

// A manufacturer's switch type: the bindings and labels here are not
// about the On/Off Light Switch's own requirements (Identify and so on).
const ON_OFF_SWITCH: (u32, u16) = (0xFFF1_0103, 1);
const ON_OFF: u32 = 0x0006;

/// A light switch endpoint with Binding, Fixed Label and User Label.
fn switch(table: &BindingTable) -> Endpoint {
    let mut e = Endpoint {
        device_types: vec![ON_OFF_SWITCH],
        client_clusters: [ON_OFF].into(),
        ..Default::default()
    };
    let cfg = InstanceConfig::default();
    let insert = |e: &mut Endpoint, c: Cluster| {
        e.clusters.insert(c.instance.def.id, c);
    };
    insert(
        &mut e,
        weft_node::clusters::cluster(
            &binding::DEF,
            &cfg,
            BindingServer::new(table.clone(), [ON_OFF].into(), 3, 9),
        )
        .unwrap(),
    );
    insert(
        &mut e,
        weft_node::clusters::cluster(
            &labels::FIXED_DEF,
            &cfg,
            FixedLabelServer(vec![Label {
                label: "room".into(),
                value: "hall".into(),
            }]),
        )
        .unwrap(),
    );
    insert(
        &mut e,
        weft_node::clusters::cluster(&labels::USER_DEF, &cfg, UserLabelServer::new(4)).unwrap(),
    );
    e
}

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

fn unicast(node: u64, endpoint: u64, cluster: Option<u64>) -> Element {
    let mut m = vec![ctx(1, u(node)), ctx(3, u(endpoint))];
    if let Some(c) = cluster {
        m.push(ctx(4, u(c)));
    }
    Element::anonymous(Value::Structure(m))
}

fn group(g: u64) -> Element {
    Element::anonymous(Value::Structure(vec![ctx(2, u(g))]))
}

fn label(l: &str, v: &str) -> Element {
    Element::anonymous(Value::Structure(vec![
        ctx(0, Value::Utf8(l.into())),
        ctx(1, Value::Utf8(v.into())),
    ]))
}

fn binding_path(e: u16) -> AttributePath {
    AttributePath::new(e, binding::ID, binding::attr::BINDING)
}

fn user_labels(e: u16) -> AttributePath {
    AttributePath::new(e, labels::USER_LABEL, labels::LABEL_LIST)
}

fn ok(r: Result<Vec<Status>, Status>) {
    let st = r.expect("write");
    assert!(st.iter().all(|s| *s == Status::SUCCESS), "{st:?}");
}

fn refused(r: Result<Vec<Status>, Status>) -> Status {
    let st = r.expect("write");
    *st.iter()
        .find(|s| **s != Status::SUCCESS)
        .unwrap_or_else(|| panic!("an error: {st:?}"))
}

// Bindings are created per fabric, checked against the TargetStruct
// rules and the endpoint's client clusters, limited, and kept across a
// restart; a fabric's bindings go with it. Removed bindings are handed to
// the application to end.
// req: CORE-9.6-001, CORE-9.6.1-001, CORE-9.6.1-002, CORE-9.6.1-003, CORE-9.6.1-004, CORE-9.6.1-005, CORE-9.6.2-001, CORE-9.6.5.1-001, CORE-9.6.5.1-002, CORE-9.6.5.1-003, CORE-9.6.5.1-004, CORE-9.6.5.1-005, CORE-9.6.6.1-001, CORE-11.18.6.12-012
#[test]
fn bindings_are_fabric_scoped_checked_and_kept() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let table = BindingTable::default();
    let now = w.now;
    let sw = w.node.expose(b"switch", switch(&table), now).unwrap();
    // A unicast binding for On/Off and a groupcast one.
    ok(w.write(
        a,
        c,
        binding_path(sw),
        Value::Array(vec![unicast(0x1234, 3, Some(ON_OFF.into())), group(7)]),
    ));
    assert_eq!(
        table.lock().clone(),
        vec![
            Binding {
                fabric: 1,
                target: Target::Unicast {
                    node: 0x1234,
                    endpoint: 3
                },
                cluster: Some(ON_OFF)
            },
            Binding {
                fabric: 1,
                target: Target::Group(7),
                cluster: None
            },
        ]
    );
    assert!(table.take_removed().is_empty());
    // A binding written away is handed to the application to end.
    ok(w.write(
        a,
        c,
        binding_path(sw),
        Value::Array(vec![unicast(0x1234, 3, Some(ON_OFF.into()))]),
    ));
    assert_eq!(
        table.take_removed(),
        vec![Binding {
            fabric: 1,
            target: Target::Group(7),
            cluster: None
        }]
    );
    ok(w.write(
        a,
        c,
        binding_path(sw),
        Value::Array(vec![unicast(0x1234, 3, Some(ON_OFF.into())), group(7)]),
    ));
    assert!(table.take_removed().is_empty());
    // A cluster with no client on this endpoint; Endpoint with Group;
    // group 0: constraint errors. Endpoint without the Node its
    // conformance requires: a missing field (8.9.2.8).
    for (bad, st) in [
        (unicast(0x1234, 3, Some(0x0008)), Status::CONSTRAINT_ERROR),
        (
            Element::anonymous(Value::Structure(vec![
                ctx(1, u(5)),
                ctx(2, u(7)),
                ctx(3, u(1)),
            ])),
            Status::CONSTRAINT_ERROR,
        ),
        (group(0), Status::CONSTRAINT_ERROR),
        (
            Element::anonymous(Value::Structure(vec![ctx(3, u(1))])),
            Status::INVALID_ACTION,
        ),
    ] {
        assert_eq!(
            refused(w.write(a, c, binding_path(sw), Value::Array(vec![bad]))),
            st
        );
    }
    // Nothing changed by the refused writes.
    assert_eq!(table.lock().len(), 2);
    // More than the fabric's share: none is created.
    assert_eq!(
        refused(w.write(
            a,
            c,
            binding_path(sw),
            Value::Array(vec![group(1), group(2), group(3), group(4)]),
        )),
        Status::RESOURCE_EXHAUSTED
    );
    assert_eq!(table.lock().len(), 2);
    // A second fabric sees and replaces only its own.
    let r = w
        .invoke_timed(
            a,
            c,
            ac::ID,
            ac::cmd::OPEN_COMMISSIONING_WINDOW,
            ocw_fields(300, 34567890, 1234),
        )
        .unwrap();
    assert_eq!(status(&r), StatusIB::SUCCESS);
    let b2 = w.admin();
    let p = w.pase(b2, 34567890).unwrap();
    let root = OtherRoot::new(&mut w.drbg);
    let f2 = w.add_noc_other(b2, p, &root, NODE + 1);
    ok(w.write(b2, p, binding_path(sw), Value::Array(vec![group(9)])));
    let Value::Array(seen) = w
        .read_at(b2, p, sw, binding::ID, binding::attr::BINDING)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(seen.len(), 1);
    assert_eq!(table.lock().len(), 3);
    // Kept across a restart, restored when the switch returns. Fabric 2
    // never completed commissioning, so its fail-safe expired with the
    // restart and the fabric went, with its binding.
    let _ = f2;
    let mut w2 = w.restart();
    let now = w2.now;
    let table2 = BindingTable::default();
    assert_eq!(w2.node.expose(b"switch", switch(&table2), now).unwrap(), sw);
    assert_eq!(table2.lock().len(), 2);
    assert!(table2.lock().iter().all(|b| b.fabric == 1));
    // A fabric's removal takes its bindings from an exposed endpoint.
    w2.node.engine.remove_fabric_data(1);
    assert!(table2.lock().is_empty());
    assert_eq!(table2.take_removed().len(), 2);
}

// User labels: at least 4 stored, more refused with RESOURCE_EXHAUSTED,
// any number written including none, kept across a restart; fixed labels
// are read-only.
// req: CORE-9.9.4.1-001, CORE-9.9.4.1-002, CORE-9.9.4.1-003, CORE-9.7.1-001, CORE-9.8.1-001, CORE-9.9.1-001
#[test]
fn user_labels_are_writable_and_fixed_labels_are_not() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let now = w.now;
    let sw = w
        .node
        .expose(b"switch", switch(&BindingTable::default()), now)
        .unwrap();
    let four = vec![
        label("room", "hall"),
        label("floor", "1"),
        label("zone", "north"),
        label("use", "night"),
    ];
    ok(w.write(a, c, user_labels(sw), Value::Array(four.clone())));
    let read = w
        .read_at(a, c, sw, labels::USER_LABEL, labels::LABEL_LIST)
        .unwrap();
    let Value::Array(got) = read else { panic!() };
    assert_eq!(got.len(), 4);
    let mut five = four.clone();
    five.push(label("x", "y"));
    assert_eq!(
        refused(w.write(a, c, user_labels(sw), Value::Array(five))),
        Status::RESOURCE_EXHAUSTED
    );
    assert_eq!(
        refused(w.write(
            a,
            c,
            user_labels(sw),
            Value::Array(vec![label("a-label-over-16-bytes", "v")])
        )),
        Status::CONSTRAINT_ERROR
    );
    ok(w.write(a, c, user_labels(sw), Value::Array(vec![])));
    ok(w.write(a, c, user_labels(sw), Value::Array(four)));
    // Fixed Label: read-only.
    let fixed = AttributePath::new(sw, labels::FIXED_LABEL, labels::LABEL_LIST);
    assert_eq!(
        refused(w.write(a, c, fixed, Value::Array(vec![]))),
        Status::UNSUPPORTED_WRITE
    );
    let Value::Array(f) = w
        .read_at(a, c, sw, labels::FIXED_LABEL, labels::LABEL_LIST)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(field(&f[0].value, 1), Some(&Value::Utf8("hall".into())));
    // Kept across a restart.
    let mut w = w.restart();
    let now = w.now;
    w.node
        .expose(b"switch", switch(&BindingTable::default()), now)
        .unwrap();
    let cl = w.node.engine.model.cluster(sw, labels::USER_LABEL).unwrap();
    let Some(Value::Array(saved)) = cl.server.as_deref().unwrap().save() else {
        panic!()
    };
    assert_eq!(saved.len(), 4);
}

// The last fabric's removal takes the data clients created: bindings and
// user labels.
// req: CORE-11.18.6.12-009, CORE-11.18.6.12-010
#[test]
fn removing_the_last_fabric_clears_client_data() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (f, c) = w.commission(a, NODE);
    let table = BindingTable::default();
    let now = w.now;
    let sw = w.node.expose(b"switch", switch(&table), now).unwrap();
    ok(w.write(a, c, binding_path(sw), Value::Array(vec![group(7)])));
    ok(w.write(
        a,
        c,
        user_labels(sw),
        Value::Array(vec![label("room", "hall")]),
    ));
    let _ = w.invoke(
        a,
        c,
        oc::ID,
        oc::cmd::REMOVE_FABRIC,
        fields(&[(0, u(f.into()))]),
        Some(oc::cmd::NOC_RESPONSE),
    );
    w.pump();
    assert!(table.lock().is_empty());
    let cl = w.node.engine.model.cluster(sw, labels::USER_LABEL).unwrap();
    assert_eq!(
        cl.server.as_deref().unwrap().save(),
        Some(Value::Array(vec![]))
    );
}

// An endpoint hidden from a fabric is not in the node as that fabric
// reads it; the set is kept across a restart, where giving it again is no
// configuration change, and it goes with the fabric.
// req: CORE-9.2.11-001, CORE-9.2-003
#[test]
fn hidden_endpoints_are_kept_per_fabric() {
    use std::collections::BTreeSet;
    use weft_node::runtime::HideError;
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (f, c) = w.commission(a, NODE);
    let now = w.now;
    let agg = w.node.expose(b"aggregator", aggregator(), now).unwrap();
    let lamp = w.node.expose(b"lamp", bridged(agg), now).unwrap();
    let plug = w.node.expose(b"plug", bridged(agg), now).unwrap();
    let v = cv(&w);
    assert!(matches!(
        w.node.set_hidden(f + 1, BTreeSet::from([lamp]), now),
        Err(HideError::NoFabric)
    ));
    assert!(matches!(
        w.node.set_hidden(f, BTreeSet::from([0]), now),
        Err(HideError::RootEndpoint)
    ));
    assert!(w.node.set_hidden(f, BTreeSet::from([lamp]), now).unwrap());
    assert_eq!(cv(&w), v + 1);
    let root = w
        .read_at(a, c, 0, descriptor::ID, attr::PARTS_LIST)
        .unwrap();
    assert_eq!(numbers(&root), vec![u64::from(agg), u64::from(plug)]);
    assert_eq!(
        w.read_at(a, c, lamp, descriptor::ID, attr::PARTS_LIST),
        Err(Status::UNSUPPORTED_ENDPOINT)
    );
    // The model still has it, for every other fabric.
    assert_eq!(parts(&w, agg), vec![lamp, plug]);
    let mut w = w.restart();
    let now = w.now;
    for (k, e) in [
        (&b"aggregator"[..], aggregator()),
        (b"lamp", bridged(agg)),
        (b"plug", bridged(agg)),
    ] {
        w.node.expose(k, e, now).unwrap();
    }
    w.node.exposure_restored(now).unwrap();
    assert_eq!(w.node.hidden().get(&f), Some(&BTreeSet::from([lamp])));
    assert!(!w.node.set_hidden(f, BTreeSet::from([lamp]), now).unwrap());
    assert_eq!(cv(&w), v + 1);
}

// req: CORE-11.18.6.12-012
#[test]
fn hidden_endpoints_go_with_their_fabric() {
    use std::collections::BTreeSet;
    use weft_node::clusters::operational_credentials as oc;
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (f, c) = w.commission(a, NODE);
    let now = w.now;
    let agg = w.node.expose(b"aggregator", aggregator(), now).unwrap();
    let lamp = w.node.expose(b"lamp", bridged(agg), now).unwrap();
    assert!(w.node.set_hidden(f, BTreeSet::from([lamp]), now).unwrap());
    let _ = w.invoke(
        a,
        c,
        oc::ID,
        oc::cmd::REMOVE_FABRIC,
        Value::Structure(vec![weft_tlv::Element::new(
            weft_tlv::Tag::Context(0),
            Value::Unsigned(f.into()),
        )]),
        Some(oc::cmd::NOC_RESPONSE),
    );
    w.pump();
    assert!(w.node.hidden().is_empty());
}
