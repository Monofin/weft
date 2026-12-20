//! The Descriptor cluster (9.5) and endpoint composition (9.2) as the
//! engine serves them.

mod support;

use std::collections::BTreeSet;

use support::*;
use weft_im::clusters::descriptor::{self, attr, feature};
use weft_im::engine::Notice;
use weft_im::engine::model::{CompositionError, Endpoint};
use weft_im::model::cluster::global;
use weft_im::model::common::SemanticTag;
use weft_im::*;
use weft_tlv::{Element, Value};

type Peer = weft_im::engine::Peer<u8>;

const ROOT_NODE: (u32, u16) = (0x0016, 5);
const AGGREGATOR: (u32, u16) = (0x000E, 2);
const BRIDGED_NODE: (u32, u16) = (0x0013, 3);
const LIGHT: (u32, u16) = (0x0100, 3);

fn endpoint(device_type: (u32, u16), parent: u16) -> Endpoint {
    Endpoint {
        device_types: vec![device_type],
        parent,
        ..Default::default()
    }
}

/// The support model (endpoints 0, 1, 2) with Descriptors, and a
/// composition below it:
///
/// - 0: Root Node (full family);
/// - 1: a light, tree pattern, with 5 below it;
/// - 2: an Aggregator (full family) with bridged node 3, and 4 below 3;
/// - 5: a light below 1, with two tags and a unique ID.
fn composed() -> Fx {
    let mut fx = Fx::new();
    let m = &mut fx.n.model;
    {
        let e0 = m.endpoints.get_mut(&0).unwrap();
        e0.device_types = vec![ROOT_NODE];
        e0.full_family = true;
    }
    {
        let e2 = m.endpoints.get_mut(&2).unwrap();
        e2.device_types = vec![AGGREGATOR];
        e2.full_family = true;
    }
    m.endpoints.get_mut(&1).unwrap().client_clusters = BTreeSet::from([0x0006, 0x0008]);
    m.endpoints.insert(3, endpoint(BRIDGED_NODE, 2));
    m.endpoints.insert(4, endpoint(LIGHT, 3));
    let mut e5 = endpoint(LIGHT, 1);
    e5.tags = vec![
        SemanticTag {
            mfg_code: None,
            namespace: 8,
            tag: 0,
            label: None,
        },
        SemanticTag {
            mfg_code: None,
            namespace: 7,
            tag: 1,
            label: Some(Some("Left".into())),
        },
    ];
    e5.unique_id = Some("light-5".into());
    m.endpoints.insert(5, e5);
    for e in m.endpoints.values_mut() {
        descriptor::install(e, 77).unwrap();
    }
    assert_eq!(m.check_composition(), Ok(()));
    fx
}

fn read_one(fx: &mut Fx, peer: &Peer, endpoint: u16, attribute: u32) -> Result<Value, Status> {
    fx.send(
        1,
        peer,
        &ReadRequest {
            attribute_requests: vec![AttributePath::new(endpoint, descriptor::ID, attribute)],
            fabric_filtered: true,
            ..Default::default()
        },
    );
    let r: ReportData = fx.net.only();
    match &r.attribute_reports[0] {
        AttributeReport::Data(d) => Ok(d.data.clone()),
        AttributeReport::Status(s) => Err(s.status.status),
    }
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

fn parts(fx: &mut Fx, endpoint: u16) -> Vec<u64> {
    numbers(&read_one(fx, &case(ADMIN, 1), endpoint, attr::PARTS_LIST).unwrap())
}

// Root Node lists every other endpoint, a full-family endpoint all its
// descendants, a tree-pattern endpoint its children only; never itself,
// never twice, never the root.
// req: CORE-9.2-001, CORE-9.2-003, CORE-9.5.6.4-001, CORE-9.2.7.2-002, CORE-9.2.8-003, CORE-9.2.8-004, CORE-9.2.7.3-001, CORE-9.2.7.3-005, CORE-9.2.7.1-002, CORE-9.2.7.1-003
#[test]
fn parts_lists_follow_each_endpoints_pattern() {
    let mut fx = composed();
    assert_eq!(parts(&mut fx, 0), vec![1, 2, 3, 4, 5]);
    assert_eq!(parts(&mut fx, 1), vec![5]);
    assert_eq!(parts(&mut fx, 2), vec![3, 4]);
    assert_eq!(parts(&mut fx, 3), vec![4]);
    assert_eq!(parts(&mut fx, 4), Vec::<u64>::new());
    assert_eq!(fx.n.model.ancestors(4), vec![3, 2, 0]);
}

// req: CORE-9.2-002, CORE-9.5.5.1-001, CORE-9.5.6.1-001, CORE-9.5.6.2-001, CORE-9.5.6.3-001, CORE-9.5.1-001, CORE-9.5.4-001
#[test]
fn device_types_and_cluster_lists() {
    let mut fx = composed();
    let peer = case(ADMIN, 1);
    let dt = read_one(&mut fx, &peer, 2, attr::DEVICE_TYPE_LIST).unwrap();
    let Value::Array(items) = dt else { panic!() };
    assert_eq!(items.len(), 1);
    assert_eq!(field(&items[0].value, 0), Some(&Value::Unsigned(0x000E)));
    assert_eq!(field(&items[0].value, 1), Some(&Value::Unsigned(2)));
    // The server clusters, the Descriptor itself included.
    let servers = numbers(&read_one(&mut fx, &peer, 1, attr::SERVER_LIST).unwrap());
    assert_eq!(servers, vec![descriptor::ID.into(), PROBE.into()]);
    let clients = numbers(&read_one(&mut fx, &peer, 1, attr::CLIENT_LIST).unwrap());
    assert_eq!(clients, vec![6, 8]);
    assert_eq!(
        read_one(&mut fx, &peer, 1, global::CLUSTER_REVISION),
        Ok(Value::Unsigned(3))
    );
    assert_eq!(
        read_one(&mut fx, &peer, 1, global::FEATURE_MAP),
        Ok(Value::Unsigned(0))
    );
}

// TagList and its feature appear only where there are tags; the
// EndpointUniqueID only where there is one.
// req: CORE-9.5.6.5-001, CORE-9.5.6.6-001
#[test]
fn tags_and_unique_id_where_the_endpoint_has_them() {
    let mut fx = composed();
    let peer = case(ADMIN, 1);
    assert_eq!(
        read_one(&mut fx, &peer, 5, global::FEATURE_MAP),
        Ok(Value::Unsigned(feature::TAG_LIST.into()))
    );
    let Value::Array(tags) = read_one(&mut fx, &peer, 5, attr::TAG_LIST).unwrap() else {
        panic!()
    };
    assert_eq!(tags.len(), 2);
    assert_eq!(field(&tags[1].value, 1), Some(&Value::Unsigned(7)));
    assert_eq!(field(&tags[1].value, 3), Some(&Value::Utf8("Left".into())));
    assert_eq!(
        read_one(&mut fx, &peer, 5, attr::ENDPOINT_UNIQUE_ID),
        Ok(Value::Utf8("light-5".into()))
    );
    assert_eq!(
        read_one(&mut fx, &peer, 4, attr::TAG_LIST),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    assert_eq!(
        read_one(&mut fx, &peer, 4, attr::ENDPOINT_UNIQUE_ID),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    let list = numbers(&read_one(&mut fx, &peer, 4, global::ATTRIBUTE_LIST).unwrap());
    assert!(list.contains(&attr::PARTS_LIST.into()));
    assert!(!list.contains(&attr::TAG_LIST.into()));
}

// req: CORE-9.2.7.3-002, CORE-9.2.7.3-003, CORE-9.2.7.3-004, CORE-9.5.6.1-001, CORE-2.10-001, CORE-9.2.8-001
#[test]
fn composition_rules_are_checked() {
    let mut fx = composed();
    let m = &mut fx.n.model;
    m.endpoints.get_mut(&3).unwrap().parent = 4;
    assert_eq!(m.check_composition(), Err(CompositionError::Cycle(3)));
    m.endpoints.get_mut(&3).unwrap().parent = 9;
    assert_eq!(
        m.check_composition(),
        Err(CompositionError::UnknownParent(3, 9))
    );
    m.endpoints.get_mut(&3).unwrap().parent = 2;
    m.endpoints.get_mut(&4).unwrap().device_types.clear();
    assert_eq!(
        m.check_composition(),
        Err(CompositionError::NoDeviceType(4))
    );
    m.endpoints.get_mut(&4).unwrap().device_types = vec![LIGHT];
    let root = m.endpoints.remove(&0).unwrap();
    assert_eq!(m.check_composition(), Err(CompositionError::NoRootEndpoint));
    m.endpoints.insert(0, root);
    assert_eq!(m.check_composition(), Ok(()));
}

// Adding and removing an endpoint changes the PartsLists that name it,
// and the node's configuration: ConfigurationVersion goes up once.
// req: CORE-9.2.11-001, CORE-9.2.10-001
#[test]
fn adding_and_removing_endpoints_is_a_configuration_change() {
    let mut fx = composed();
    fx.n.take_notices();
    let v = fx.n.model.configuration_version;
    let (p0, p2, p3, p1) = (
        fx.version(0, descriptor::ID),
        fx.version(2, descriptor::ID),
        fx.version(3, descriptor::ID),
        fx.version(1, descriptor::ID),
    );
    let mut e6 = endpoint(LIGHT, 3);
    descriptor::install(&mut e6, 5).unwrap();
    fx.n.add_endpoint(6, e6, true).unwrap();
    assert_eq!(parts(&mut fx, 0), vec![1, 2, 3, 4, 5, 6]);
    assert_eq!(parts(&mut fx, 2), vec![3, 4, 6]);
    assert_eq!(parts(&mut fx, 3), vec![4, 6]);
    assert_ne!(fx.version(0, descriptor::ID), p0);
    assert_ne!(fx.version(2, descriptor::ID), p2);
    assert_ne!(fx.version(3, descriptor::ID), p3);
    assert_eq!(fx.version(1, descriptor::ID), p1);
    assert_eq!(fx.n.model.configuration_version, v + 1);
    assert_eq!(
        fx.n.take_notices(),
        vec![Notice::ConfigurationVersion(v + 1)]
    );
    // A parent cannot go before its children; a bad parent is refused.
    assert_eq!(
        fx.n.remove_endpoint(3).err(),
        Some(CompositionError::HasChildren(3))
    );
    let mut bad = endpoint(LIGHT, 40);
    descriptor::install(&mut bad, 5).unwrap();
    assert_eq!(
        fx.n.add_endpoint(7, bad, true),
        Err(CompositionError::UnknownParent(7, 40))
    );
    assert!(!fx.n.model.endpoints.contains_key(&7));
    fx.n.remove_endpoint(6).unwrap();
    assert_eq!(parts(&mut fx, 3), vec![4]);
    assert_eq!(fx.n.model.configuration_version, v + 2);
    // An endpoint back unchanged after a restart: no configuration change.
    let mut e6 = endpoint(LIGHT, 3);
    descriptor::install(&mut e6, 5).unwrap();
    fx.n.add_endpoint(6, e6, false).unwrap();
    assert_eq!(fx.n.model.configuration_version, v + 2);
    assert_eq!(parts(&mut fx, 3), vec![4, 6]);
}

// The Descriptor is read-only: PartsList is R V.
// req: CORE-9.5.6.4-001
#[test]
fn the_descriptor_cannot_be_written() {
    let mut fx = composed();
    fx.send(
        1,
        &case(ADMIN, 1),
        &WriteRequest {
            write_requests: vec![AttributeData {
                data_version: None,
                path: AttributePath::new(1, descriptor::ID, attr::PARTS_LIST),
                data: Value::Array(vec![Element::anonymous(Value::Unsigned(2))]),
            }],
            ..Default::default()
        },
    );
    let r: WriteResponse = fx.net.only();
    assert_eq!(
        r.write_responses[0].status.status,
        Status::UNSUPPORTED_WRITE
    );
}

fn parts_on(fx: &mut Fx, peer: &Peer, endpoint: u16) -> Vec<u64> {
    numbers(&read_one(fx, peer, endpoint, attr::PARTS_LIST).unwrap())
}

// Endpoints hidden from one fabric do not exist for it, with everything
// below them: they leave its PartsLists and wildcard expansions, and a
// concrete path to one is an unsupported endpoint. Other fabrics, and a
// request with no fabric, still see the whole node. Hiding is one Node
// Configuration Change, and the same set again is none.
// req: CORE-9.2.11-001, CORE-9.2-003, CORE-8.2.1.6-004
#[test]
fn hidden_endpoints_leave_only_that_fabrics_view() {
    let mut fx = composed();
    fx.n.take_notices();
    let v = fx.n.model.configuration_version;
    let (p0, p2, p1) = (
        fx.version(0, descriptor::ID),
        fx.version(2, descriptor::ID),
        fx.version(1, descriptor::ID),
    );
    let mine = case(ADMIN, 1);
    let theirs = case(STRANGER, 2);
    assert!(fx.n.set_hidden(2, BTreeSet::from([3])));
    assert_eq!(fx.n.model.configuration_version, v + 1);
    assert_eq!(
        fx.n.take_notices(),
        vec![Notice::ConfigurationVersion(v + 1)]
    );
    assert_ne!(fx.version(0, descriptor::ID), p0);
    assert_ne!(fx.version(2, descriptor::ID), p2);
    assert_eq!(fx.version(1, descriptor::ID), p1);
    assert_eq!(parts_on(&mut fx, &theirs, 0), vec![1, 2, 5]);
    assert_eq!(parts_on(&mut fx, &theirs, 2), Vec::<u64>::new());
    assert_eq!(parts_on(&mut fx, &mine, 0), vec![1, 2, 3, 4, 5]);
    assert_eq!(parts_on(&mut fx, &mine, 2), vec![3, 4]);
    // 4 is below 3, so it goes with it.
    for e in [3, 4] {
        assert_eq!(
            read_one(&mut fx, &theirs, e, attr::DEVICE_TYPE_LIST),
            Err(Status::UNSUPPORTED_ENDPOINT)
        );
        assert!(read_one(&mut fx, &mine, e, attr::DEVICE_TYPE_LIST).is_ok());
    }
    // A wildcard read expands over the endpoints the fabric sees.
    let wild = |fx: &mut Fx, peer: &Peer| -> Vec<u16> {
        fx.send(
            2,
            peer,
            &ReadRequest {
                attribute_requests: vec![AttributePath {
                    endpoint: None,
                    ..AttributePath::new(0, descriptor::ID, attr::PARTS_LIST)
                }],
                fabric_filtered: true,
                ..Default::default()
            },
        );
        let r: ReportData = fx.net.only();
        r.attribute_reports
            .iter()
            .filter_map(|a| match a {
                AttributeReport::Data(d) => d.path.endpoint,
                AttributeReport::Status(_) => None,
            })
            .collect()
    };
    assert_eq!(wild(&mut fx, &theirs), vec![0, 1, 2, 5]);
    assert_eq!(wild(&mut fx, &mine), vec![0, 1, 2, 3, 4, 5]);
    // A PASE session has no fabric and sees every endpoint.
    assert!(fx.n.model.visible(3, 0));
    // The same set again changes nothing; the root cannot leave a view.
    assert!(!fx.n.set_hidden(2, BTreeSet::from([3])));
    assert_eq!(fx.n.model.configuration_version, v + 1);
    assert!(fx.n.model.visible(0, 2));
    // Naming only absent endpoints changes the set but not the node.
    assert!(fx.n.set_hidden(2, BTreeSet::from([3, 40])));
    assert_eq!(fx.n.model.configuration_version, v + 1);
    // Shown again: back in the fabric's PartsLists, one more change.
    assert!(fx.n.set_hidden(2, BTreeSet::new()));
    assert_eq!(fx.n.model.configuration_version, v + 2);
    assert_eq!(parts_on(&mut fx, &theirs, 0), vec![1, 2, 3, 4, 5]);
    assert!(fx.n.model.hidden.is_empty());
    // Fabric index 0 names no fabric.
    assert!(!fx.n.set_hidden(0, BTreeSet::from([3])));
}
