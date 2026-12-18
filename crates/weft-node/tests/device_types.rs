//! Device type conformance (Device Library 1, 2 and 11; Core 9.2, 9.5).

mod support;

use std::collections::BTreeSet;

use support::wire::*;
use weft_im::clusters::descriptor;
use weft_im::engine::model::{Cluster, DataModel, Endpoint};
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, ClusterInstance, FeatureDef, InstanceConfig,
};
use weft_im::model::common::SemanticTag;
use weft_im::model::types::t;
use weft_node::device_types::{self as dt, Violation};
use weft_node::runtime::{ExposeError, NODE_PROTOCOLS};
use weft_onboarding::CommissioningFlow;

static U8: weft_im::model::types::DataType = t::UINT8;

/// An application device type of a test vendor, which the tables do not
/// hold.
const APP: (u32, u16) = (0xFFF1_0001, 3);

/// A made-up definition of cluster `id` with optional features and
/// attributes of the given names (features at bits 0, 1, …; attributes
/// at IDs 0, 1, …).
fn def(id: u32, features: &[&'static str], attributes: &[&'static str]) -> &'static ClusterDef {
    let features: Vec<FeatureDef> = features
        .iter()
        .enumerate()
        .map(|(i, &name)| FeatureDef {
            bit: i as u8,
            code: name,
            name,
            conformance: "O",
        })
        .collect();
    let attributes: Vec<AttributeDef> = attributes
        .iter()
        .enumerate()
        .map(|(i, &name)| AttributeDef::ro(i as u32, name, &U8, "O"))
        .collect();
    Box::leak(Box::new(ClusterDef {
        id,
        name: "Test",
        revision: 1,
        classification: Classification::Utility,
        quality: 0,
        features: Box::leak(features.into_boxed_slice()),
        attributes: Box::leak(attributes.into_boxed_slice()),
        commands: &[],
        events: &[],
    }))
}

fn with(def: &'static ClusterDef, feature_map: u32, attributes: &[u32]) -> Cluster {
    let config = InstanceConfig {
        feature_map,
        attributes: attributes.iter().copied().collect(),
        ..Default::default()
    };
    Cluster {
        instance: ClusterInstance::new(def, &config, 0).unwrap(),
        server: None,
    }
}

fn plain(id: u32) -> Cluster {
    with(def(id, &[], &[]), 0, &[])
}

fn endpoint(types: &[(u32, u16)], clusters: &[u32]) -> Endpoint {
    let mut e = Endpoint {
        device_types: types.to_vec(),
        ..Default::default()
    };
    for &c in clusters {
        e.clusters.insert(c, plain(c));
    }
    descriptor::install(&mut e, 0).unwrap();
    e
}

fn check(e: &Endpoint, conds: &[&str]) -> Vec<Violation> {
    check_in(&DataModel::default(), 7, e, conds)
}

fn check_in(model: &DataModel, n: u16, e: &Endpoint, conds: &[&str]) -> Vec<Violation> {
    let mut node: BTreeSet<String> = NODE_PROTOCOLS.iter().map(|p| p.to_string()).collect();
    node.extend(conds.iter().map(|c| c.to_string()));
    dt::check(model, n, e, &node)
}

fn missing(device_type: u32, cluster: u32) -> Violation {
    Violation::Cluster {
        device_type,
        cluster,
        server: true,
    }
}

// Every endpoint has a Descriptor and at least one device type; a listed
// revision is 1 to the latest.
// req: DEV-1.1.7-001, DEV-1.1.7-002, DEV-1.1.7-T001, CORE-9.5.5.1-002, CORE-9.5.5.1-003, CORE-9.5.6.1-002, CORE-9.5.6.1-003, CORE-9.2.1-001
#[test]
fn every_endpoint_has_a_descriptor_and_a_device_type() {
    let bare = Endpoint {
        device_types: vec![(0x000E, 2)],
        ..Default::default()
    };
    assert_eq!(check(&bare, &[]), vec![missing(0, 0x001D)]);
    let none = endpoint(&[], &[]);
    assert_eq!(check(&none, &[]), vec![Violation::NoDeviceType]);
    for rev in [0, 3] {
        let e = endpoint(&[(0x000E, rev)], &[]);
        assert_eq!(
            check(&e, &[]),
            vec![Violation::Revision {
                device_type: 0x000E,
                revision: rev
            }]
        );
    }
    assert!(check(&endpoint(&[(0x000E, 1)], &[]), &[]).is_empty());
    // A device type the tables do not hold: its revision is its own.
    assert!(check(&endpoint(&[APP], &[]), &[]).is_empty());
}

// A simple endpoint with a client cluster has a Binding server; Fixed
// and User Label are optional.
// req: DEV-1.1.7-T002, DEV-1.1.7-T003, DEV-1.1.7-T004, CORE-7.16.3.3-001
#[test]
fn a_simple_client_endpoint_has_a_binding() {
    let mut e = endpoint(&[(0x000E, 2)], &[]);
    assert!(check(&e, &[]).is_empty());
    e.client_clusters.insert(0x0006);
    assert_eq!(check(&e, &[]), vec![missing(0, 0x001E)]);
    e.clusters.insert(0x001E, plain(0x001E));
    assert!(check(&e, &[]).is_empty());
    // A utility endpoint with a client cluster: not simple.
    let mut u = endpoint(&[(0x0012, 1)], &[0x002A]);
    u.client_clusters.insert(0x0029);
    assert!(check(&u, &[]).is_empty());
    let labels = endpoint(&[(0x000E, 2)], &[0x0040, 0x0041]);
    assert!(check(&labels, &[]).is_empty());
}

// Siblings that share an application device type carry a TagList, unless
// they are bridged devices below an Aggregator, which tell themselves
// apart by NodeLabel.
// req: DEV-1.1.8-T001, CORE-9.2.9-001, CORE-9.2.9-002, CORE-9.2.9-003, DEV-11.2.6-001
#[test]
fn duplicate_endpoints_carry_a_tag_list() {
    let mut model = DataModel::default();
    model.endpoints.insert(1, endpoint(&[APP], &[]));
    let twin = endpoint(&[APP], &[]);
    assert_eq!(
        check_in(&model, 2, &twin, &[]),
        vec![Violation::Element {
            device_type: 0,
            cluster: 0x001D,
            name: "TagList"
        }]
    );
    let mut tagged = Endpoint {
        device_types: vec![APP],
        tags: vec![SemanticTag {
            mfg_code: None,
            namespace: 8,
            tag: 2,
            label: None,
        }],
        ..Default::default()
    };
    descriptor::install(&mut tagged, 0).unwrap();
    assert!(check_in(&model, 2, &tagged, &[]).is_empty());
    // Not siblings: no Duplicate.
    let mut nested = endpoint(&[APP], &[]);
    nested.parent = 1;
    assert!(check_in(&model, 2, &nested, &[]).is_empty());
    // Bridged lights below an Aggregator.
    let mut model = DataModel::default();
    model.endpoints.insert(1, endpoint(&[(0x000E, 2)], &[]));
    let mut a = endpoint(&[(0x0013, 3), APP], &[0x0039]);
    a.parent = 1;
    model.endpoints.insert(2, a);
    let mut b = endpoint(&[(0x0013, 3), APP], &[0x0039]);
    b.parent = 1;
    assert!(check_in(&model, 3, &b, &[]).is_empty());
}

// The Root Node's tables: the clusters it always needs, those its
// conditions bring, and the element overrides.
// req: DEV-2.1.5-001, DEV-2.1.5-002, DEV-2.1.5-T003, DEV-2.1.5-T004, DEV-2.1.5-T005, DEV-2.1.5-T006, DEV-2.1.5-T008, DEV-2.1.5-T009, DEV-2.1.5-T011, DEV-2.1.5-T012, DEV-2.1.5-T013, DEV-2.1.5-T014, DEV-2.1.5-T015, DEV-2.1.5-T016, DEV-2.1.5-T020, DEV-2.1.5-T021, DEV-2.1.5-T022, DEV-2.1.5-T023, DEV-2.1.6-T001, DEV-2.1.6-T002, DEV-2.1.6-T003, DEV-2.1.6-T004, DEV-2.1.6-T005, DEV-2.1.6-T006, DEV-2.1.6-T007, DEV-2.1.6-T008, DEV-2.1.6-T009, DEV-2.1.6-T010
#[test]
fn the_root_node_tables_are_enforced() {
    const ROOT: (u32, u16) = (0x0016, 5);
    let always = [
        0x001F, 0x0028, 0x0030, 0x0031, 0x0033, 0x003C, 0x003E, 0x003F,
    ];
    let e = endpoint(&[ROOT], &always);
    assert!(check(&e, &[]).is_empty());
    let e = endpoint(&[ROOT], &[]);
    let v = check(&e, &[]);
    assert_eq!(
        v,
        always
            .iter()
            .map(|&c| missing(0x0016, c))
            .collect::<Vec<_>>()
    );
    // Network Commissioning is out with CustomNetworkConfig.
    let e = endpoint(&[ROOT], &always[..3]);
    let v = check(&e, &["CustomNetworkConfig"]);
    assert!(!v.contains(&missing(0x0016, 0x0031)));
    // Each condition brings its cluster.
    for (cond, cluster) in [
        ("LanguageLocale", 0x002B),
        ("TimeLocale", 0x002C),
        ("UnitLocale", 0x002D),
        ("TimeSyncCond", 0x0038),
        ("TLSClientCond", 0x0038),
        ("SIT", 0x0046),
        ("LIT", 0x0046),
        ("GroupcastSenderCond", 0x0065),
        ("TLSCertificatesCond", 0x0801),
        ("TLSClientCond", 0x0802),
    ] {
        let e = endpoint(&[ROOT], &always);
        assert!(
            check(&e, &[cond]).contains(&missing(0x0016, cluster)),
            "{cond}"
        );
    }
    let e = endpoint(&[ROOT], &always);
    assert!(
        check(&e, &["TimeSyncWithClientCond"]).contains(&Violation::Cluster {
            device_type: 0x0016,
            cluster: 0x0038,
            server: false
        })
    );
    // Optional and network-dependent ones are never required.
    for cond in ["Thread", "WiFi", "Ethernet"] {
        assert!(check(&endpoint(&[ROOT], &always), &[cond]).is_empty());
    }
    let mut all = always.to_vec();
    all.extend([0x002E, 0x0032, 0x0034, 0x0035, 0x0036, 0x0037]);
    assert!(check(&endpoint(&[ROOT], &all), &[]).is_empty());
    // Element overrides.
    let acl = def(
        0x001F,
        &["Extension", "ManagedDevice", "Auxiliary"],
        &["Extension"],
    );
    let gkm = def(0x003F, &["Groupcast"], &[]);
    let icd = def(0x0046, &["LongIdleTimeSupport"], &[]);
    let gc = def(0x0065, &["Listener", "Sender"], &[]);
    let ts = def(0x0038, &["TimeSyncClient", "NTPClient", "TimeZone"], &[]);
    let root = |acl_f: u32, acl_a: &[u32], gkm_f: u32, icd_f: u32, gc_f: u32, ts_f: u32| {
        let mut e = endpoint(&[ROOT], &always);
        e.clusters.insert(0x001F, with(acl, acl_f, acl_a));
        e.clusters.insert(0x003F, with(gkm, gkm_f, &[]));
        e.clusters.insert(0x0046, with(icd, icd_f, &[]));
        e.clusters.insert(0x0065, with(gc, gc_f, &[]));
        e.clusters.insert(0x0038, with(ts, ts_f, &[]));
        e
    };
    let el = |cluster, name| Violation::Element {
        device_type: 0x0016,
        cluster,
        name,
    };
    let bare = root(0, &[], 0, 0, 0, 0);
    assert!(check(&bare, &[]).is_empty());
    let v = check(&bare, &["GroupcastListenerCond"]);
    assert_eq!(
        v,
        vec![
            el(0x001F, "Auxiliary"),
            el(0x003F, "Groupcast"),
            el(0x0065, "Listener")
        ]
    );
    assert_eq!(
        check(&bare, &["GroupcastSenderCond"]),
        vec![el(0x003F, "Groupcast"), el(0x0065, "Sender")]
    );
    assert!(check(&root(0b100, &[], 1, 0, 0b01, 0), &["GroupcastListenerCond"]).is_empty());
    assert_eq!(
        check(&bare, &["ACLExtensionCond"]),
        vec![el(0x001F, "Extension")]
    );
    assert!(check(&root(0, &[0], 0, 0, 0, 0), &["ACLExtensionCond"]).is_empty());
    // ManagedDevice is never required.
    assert!(check(&bare, &["ManagedAclAllowed"]).is_empty());
    assert_eq!(
        check(&bare, &["LIT"]),
        vec![el(0x0046, "LongIdleTimeSupport")]
    );
    assert_eq!(
        check(&bare, &["TimeSyncWithClientCond"]),
        vec![
            Violation::Cluster {
                device_type: 0x0016,
                cluster: 0x0038,
                server: false
            },
            el(0x0038, "TimeSyncClient")
        ]
    );
    assert_eq!(
        check(&bare, &["TimeSyncWithNTPCCond"]),
        vec![el(0x0038, "NTPClient")]
    );
    assert_eq!(
        check(&bare, &["TimeSyncWithTZCond"]),
        vec![el(0x0038, "TimeZone")]
    );
    // TLS needs a time source: one of TimeSyncClient and NTPClient.
    assert_eq!(
        check(&bare, &["TLSClientCond"]),
        vec![
            missing(0x0016, 0x0802),
            Violation::ElementChoice {
                device_type: 0x0016,
                cluster: 0x0038,
                set: 'a'
            }
        ]
    );
    let mut ok = root(0, &[], 0, 0, 0, 0b010);
    ok.clusters.insert(0x0802, plain(0x0802));
    assert!(check(&ok, &["TLSClientCond"]).is_empty());
}

// Beside the Root Node only device types of Node scope; application
// device types have Endpoint scope.
// req: DEV-2.1-001, DEV-2.1-002, CORE-7.16.3.2-002, DEV-2.1.7-001
#[test]
fn the_root_node_endpoint_hosts_no_endpoint_scoped_device_type() {
    let always = [
        0x001F, 0x0028, 0x0030, 0x0031, 0x0033, 0x003C, 0x003E, 0x003F,
    ];
    let ok = endpoint(
        &[(0x0016, 5), (0x0011, 1)],
        &[&always[..], &[0x002F]].concat(),
    );
    assert!(check(&ok, &[]).is_empty());
    for t in [(0x0013, 3), APP] {
        let e = endpoint(&[(0x0016, 5), t], &[&always[..], &[0x0039]].concat());
        assert_eq!(check(&e, &[]), vec![Violation::EndpointScopeOnRoot(t.0)]);
    }
}

// The node's own root endpoint: the Root Node clusters Weft serves now.
// req: DEV-2.1.5-T001, DEV-2.1.5-T002, DEV-2.1.5-T007, DEV-2.1.5-T017, DEV-2.1.5-T018
#[test]
fn the_root_endpoint_carries_the_root_node_clusters() {
    let w = World::new(CommissioningFlow::Standard);
    let model = &w.node.engine.model;
    let node = dt::node_conditions(model, &NODE_PROTOCOLS);
    let v = dt::check(model, 0, &model.endpoints[&0], &node);
    for c in [0x001D, 0x001F, 0x0028, 0x0030, 0x0031, 0x003C, 0x003E] {
        assert!(!v.contains(&missing(0x0016, c)), "{c:#x}");
        assert!(!v.contains(&missing(0, c)), "{c:#x}");
    }
    assert!(!v.iter().any(|x| matches!(
        x,
        Violation::EndpointScopeOnRoot(_) | Violation::Revision { .. } | Violation::Element { .. }
    )));
}

// The utility device types.
// req: DEV-2.2.3-T001, DEV-2.5.5-T001, DEV-2.5.5-T002, DEV-2.5.5-T004, DEV-2.5.5-T005, DEV-2.6.3-001, DEV-2.6.3-002, DEV-2.6.3-T001, DEV-2.6.3-T002, DEV-2.6.3-T003, DEV-2.7.4-001, DEV-2.7.4-T001, DEV-2.7.4-T002, DEV-2.7.4-T003, DEV-2.7.5-T001, DEV-2.7.5-T002, DEV-2.7.5-T003, DEV-2.7.5-T004, DEV-2.7.5-T005, DEV-2.8-001, DEV-2.8.3-001, DEV-2.8.3-002, DEV-2.8.3-T001, DEV-2.8.3-T002, DEV-2.8.3-T003, DEV-2.8.3-T004, DEV-2.2.3-001
#[test]
fn the_utility_device_type_tables_are_enforced() {
    // Power Source.
    assert_eq!(
        check(&endpoint(&[(0x0011, 1)], &[]), &[]),
        vec![missing(0x0011, 0x002F)]
    );
    // OTA Requestor and Provider.
    assert_eq!(
        check(&endpoint(&[(0x0012, 1)], &[]), &[]),
        vec![
            Violation::Cluster {
                device_type: 0x0012,
                cluster: 0x0029,
                server: false
            },
            missing(0x0012, 0x002A)
        ]
    );
    assert_eq!(
        check(&endpoint(&[(0x0014, 1)], &[]), &[]),
        vec![missing(0x0014, 0x0029)]
    );
    // Bridged Node, with what its conditions bring.
    let bn = endpoint(&[(0x0013, 3)], &[0x0039]);
    assert!(check(&bn, &[]).is_empty());
    assert_eq!(
        check(&endpoint(&[(0x0013, 3)], &[]), &[]),
        vec![missing(0x0013, 0x0039)]
    );
    let mut power = bn.clone_shape();
    power.conditions.insert("BridgedPowerSourceInfo".into());
    assert_eq!(
        check(&power, &[]),
        vec![missing(0x0013, 0x002E), missing(0x0013, 0x002F)]
    );
    let mut sync = bn.clone_shape();
    sync.conditions.insert("FabricSynchronizedNode".into());
    assert_eq!(
        check(&sync, &[]),
        vec![missing(0x0013, 0x003C), missing(0x0013, 0x0750)]
    );
    // Electrical Sensor: Power Topology, and one or both measurements.
    assert_eq!(
        check(&endpoint(&[(0x0510, 1)], &[]), &[]),
        vec![
            missing(0x0510, 0x009C),
            Violation::ClusterChoice {
                device_type: 0x0510,
                set: 'a'
            }
        ]
    );
    assert!(check(&endpoint(&[(0x0510, 1)], &[0x009C, 0x0091]), &[]).is_empty());
    assert!(check(&endpoint(&[(0x0510, 1)], &[0x009C, 0x0090, 0x0091]), &[]).is_empty());
    // Device Energy Management: Mode and an adjustment when controllable.
    assert_eq!(
        check(&endpoint(&[(0x050D, 3)], &[]), &[]),
        vec![missing(0x050D, 0x0098)]
    );
    let dem = def(
        0x0098,
        &[
            "PowerAdjustment",
            "StartTimeAdjustment",
            "Pausable",
            "ForecastAdjustment",
            "ConstraintBasedAdjustment",
        ],
        &[],
    );
    for bit in 0..5 {
        let mut e = endpoint(&[(0x050D, 3)], &[0x009F]);
        e.clusters.insert(0x0098, with(dem, 1 << bit, &[]));
        e.conditions.insert("ControllableESA".into());
        assert!(check(&e, &[]).is_empty());
    }
    let mut e = endpoint(&[(0x050D, 3)], &[]);
    e.clusters.insert(0x0098, with(dem, 0, &[]));
    assert!(check(&e, &[]).is_empty());
    e.conditions.insert("ControllableESA".into());
    assert_eq!(
        check(&e, &[]),
        vec![
            missing(0x050D, 0x009F),
            Violation::ElementChoice {
                device_type: 0x050D,
                cluster: 0x0098,
                set: 'a'
            }
        ]
    );
    // Electrical Grid Conditions client: optional.
    let mut e = endpoint(&[(0x050D, 3)], &[0x0098]);
    e.client_clusters.insert(0x00A0);
    assert!(check(&e, &[]).is_empty());
    // Secondary Network Interface.
    assert_eq!(
        check(&endpoint(&[(0x0019, 1)], &[]), &["Thread"]),
        vec![missing(0x0019, 0x0031)]
    );
    assert!(check(&endpoint(&[(0x0019, 1)], &[0x0031, 0x0035]), &["Thread"]).is_empty());
}

// The generic device types, and the Aggregator's Commissioner Control.
// req: DEV-11.1.4-001, DEV-11.1.4-T001, DEV-11.2.4-001, DEV-11.2.4-002, DEV-11.2.4-T001, DEV-11.2.4-T002, DEV-11.2.4-T003, DEV-2.9.4-T001, DEV-2.9.4-T002
#[test]
fn the_generic_device_type_tables_are_enforced() {
    assert_eq!(
        check(&endpoint(&[(0x0027, 1)], &[]), &[]),
        vec![missing(0x0027, 0x0050)]
    );
    assert!(check(&endpoint(&[(0x000E, 2)], &[0x0025, 0x0003]), &[]).is_empty());
    let mut agg = endpoint(&[(0x000E, 2)], &[]);
    agg.conditions.insert("FabricSynchronization".into());
    assert_eq!(check(&agg, &[]), vec![missing(0x000E, 0x0751)]);
    assert_eq!(
        check(&endpoint(&[(0x0130, 1)], &[]), &[]),
        vec![missing(0x0130, 0x0752), missing(0x0130, 0x0753)]
    );
}

// The node refuses to expose an endpoint that does not conform.
// req: CORE-9.5.6.1-003, CORE-9.12.2-003
#[test]
fn exposing_a_nonconforming_endpoint_is_refused() {
    let mut w = World::new(CommissioningFlow::Standard);
    let now = w.now;
    let mut agg = Endpoint {
        device_types: vec![(0x000E, 2)],
        full_family: true,
        ..Default::default()
    };
    agg.conditions.insert("FabricSynchronization".into());
    assert!(matches!(
        w.node.expose(b"agg", agg, now),
        Err(ExposeError::DeviceType(v)) if v == vec![missing(0x000E, 0x0751)]
    ));
    let none = Endpoint::default();
    assert!(matches!(
        w.node.expose(b"x", none, now),
        Err(ExposeError::DeviceType(v)) if v == vec![Violation::NoDeviceType]
    ));
}

trait CloneShape {
    fn clone_shape(&self) -> Endpoint;
}

impl CloneShape for Endpoint {
    /// The same device types and conditions, with plain clusters of the
    /// same IDs.
    fn clone_shape(&self) -> Endpoint {
        let ids: Vec<u32> = self
            .clusters
            .keys()
            .copied()
            .filter(|&c| c != descriptor::ID)
            .collect();
        let mut e = endpoint(&self.device_types, &ids);
        e.conditions = self.conditions.clone();
        e.client_clusters = self.client_clusters.clone();
        e
    }
}

// A Groups server anywhere on the node brings GroupcastListenerCond, a
// Binding server GroupcastSenderCond; with them the Root Node needs the
// Groupcast cluster.
// req: DEV-2.1.3-001, DEV-2.1.3-002
#[test]
fn groups_and_binding_servers_bring_the_groupcast_conditions() {
    let mut model = DataModel::default();
    let base = dt::node_conditions(&model, &NODE_PROTOCOLS);
    assert!(!base.contains("GroupcastListenerCond") && !base.contains("GroupcastSenderCond"));
    model.endpoints.insert(1, endpoint(&[APP], &[0x0004]));
    let c = dt::node_conditions(&model, &NODE_PROTOCOLS);
    assert!(c.contains("GroupcastListenerCond") && !c.contains("GroupcastSenderCond"));
    model
        .endpoints
        .insert(2, endpoint(&[(0x0103, 3)], &[0x001E]));
    let c = dt::node_conditions(&model, &NODE_PROTOCOLS);
    assert!(c.contains("GroupcastListenerCond") && c.contains("GroupcastSenderCond"));
    let root = endpoint(
        &[(0x0016, 5)],
        &[
            0x001F, 0x0028, 0x0030, 0x0031, 0x0033, 0x003C, 0x003E, 0x003F,
        ],
    );
    assert!(dt::check(&model, 0, &root, &c).contains(&missing(0x0016, 0x0065)));
}

fn tagged(
    types: &[(u32, u16)],
    clusters: Vec<(u32, Cluster)>,
    tags: &[(u8, u8, Option<&str>)],
) -> Endpoint {
    let mut e = Endpoint {
        device_types: types.to_vec(),
        tags: tags
            .iter()
            .map(|&(namespace, tag, label)| SemanticTag {
                mfg_code: None,
                namespace,
                tag,
                label: label.map(|l| Some(l.to_string())),
            })
            .collect(),
        ..Default::default()
    };
    e.clusters.extend(clusters);
    descriptor::install(&mut e, 0).unwrap();
    e
}

// Device-specific namespaces, and those the namespaces restrict to a
// domain, are for that domain's device types only; the common ones and a
// manufacturer's are for any.
// req: NS-1-001, NS-10-001, NS-11-001, NS-12-001, NS-13-001, NS-14-001, NS-18-001, NS-19-001, NS-20-001, NS-21-001, NS-22-001, NS-23-001, NS-24-001, NS-25-001, NS-26-001
#[test]
fn restricted_namespaces_keep_to_their_domain() {
    let out = |namespace, tag| Violation::TagOutOfDomain { namespace, tag };
    let cases: [(u8, u32); 15] = [
        (0x0A, 0x0510),
        (0x0B, 0x0513),
        (0x0D, 0x0514),
        (0x0E, 0x0073),
        (0x0F, 0x0011),
        (0x13, 0x0513),
        (0x41, 0x0070),
        (0x42, 0x0072),
        (0x43, 0x000F),
        (0x44, 0x0230),
        (0x45, 0x0231),
        (0x46, 0x0230),
        (0x47, 0x0231),
        (0x48, 0x0230),
        (0x41, 0x0071),
    ];
    for (ns, t) in cases {
        let ok = tagged(&[(t, 1)], vec![], &[(ns, 0, None)]);
        let ok = check(&ok, &["Server"]);
        assert!(!ok.contains(&out(ns, 0)), "{ns:#x} on {t:#x}: {ok:?}");
        let e = tagged(&[APP], vec![], &[(ns, 0, None)]);
        assert_eq!(check(&e, &[]), vec![out(ns, 0)], "{ns:#x}");
    }
    // Closure Panel tags are for panels only.
    let e = tagged(&[(0x0230, 1)], vec![], &[(0x45, 0, None)]);
    assert!(check(&e, &[]).contains(&out(0x45, 0)));
    // Common namespaces, and a manufacturer's, go anywhere.
    for ns in [0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x10, 0x11, 0x12] {
        assert_eq!(
            check(&tagged(&[APP], vec![], &[(ns, 1, None)]), &[]),
            vec![]
        );
    }
    let mut mfg = tagged(&[APP], vec![], &[]);
    mfg.tags.push(SemanticTag {
        mfg_code: Some(0xFFF1),
        namespace: 0x43,
        tag: 0,
        label: None,
    });
    assert_eq!(check(&mfg, &[]), vec![]);
}

// Row and Column carry their number in the Label, from "1"; a custom
// switch tag carries its text.
// req: NS-9-003, NS-9-004, NS-9-005, NS-21.1-001
#[test]
fn tags_that_need_a_label() {
    let label = |namespace, tag| Violation::TagLabel { namespace, tag };
    for (tag, l, ok) in [
        (0x05, Some("1"), true),
        (0x06, Some("12"), true),
        (0x05, None, false),
        (0x05, Some("one"), false),
        (0x06, Some("0"), false),
        (0x06, Some("01"), false),
        (0x05, Some(""), false),
        (0x00, None, true),
    ] {
        let e = tagged(&[APP], vec![], &[(0x08, tag, l)]);
        let want = if ok { vec![] } else { vec![label(0x08, tag)] };
        assert_eq!(check(&e, &[]), want, "{tag} {l:?}");
    }
    let switch = |l| tagged(&[(0x000F, 1)], vec![], &[(0x43, 0x08, l)]);
    let v = check(&switch(Some("dining")), &["Server"]);
    assert!(!v.contains(&label(0x43, 0x08)), "{v:?}");
    for l in [None, Some(""), Some("  ")] {
        assert!(check(&switch(l), &["Server"]).contains(&label(0x43, 0x08)));
    }
}

// Power Source tags need the matching Power Source feature.
// req: NS-14.1-001, NS-14.2-001, NS-14.3-001, NS-14.4-001
#[test]
fn power_source_tags_need_their_feature() {
    let ps = |features: u32| {
        vec![(
            0x002F,
            with(def(0x002F, &["WIRED", "BAT"], &[]), features, &[]),
        )]
    };
    let need = |tag, feature| Violation::TagFeature { tag, feature };
    for (tag, feature, bit) in [
        (1, "WIRED", 1),
        (2, "WIRED", 1),
        (3, "BAT", 2),
        (4, "BAT", 2),
    ] {
        let e = tagged(&[(0x0011, 1)], ps(bit), &[(0x0F, tag, None)]);
        assert_eq!(check(&e, &[]), vec![], "{tag}");
        let other = if bit == 1 { 2 } else { 1 };
        let e = tagged(&[(0x0011, 1)], ps(other), &[(0x0F, tag, None)]);
        assert_eq!(check(&e, &[]), vec![need(tag, feature)], "{tag}");
    }
    let e = tagged(&[(0x0011, 1)], ps(1), &[(0x0F, 0, None)]);
    assert_eq!(check(&e, &[]), vec![]);
}

// The Generic Switch, Dimmable Plug-In Unit, Water Leak Detector, Soil
// Sensor and Window Covering tables are held and enforced.
// req: DEV-5.2.5-001, DEV-5.2.5-T001, DEV-5.2.5-T002, DEV-5.2.5-T003, DEV-5.2.5-T004, DEV-5.2.5-T005, DEV-5.2.5-T006, DEV-5.2.6-T001, DEV-5.2.6-T002, DEV-5.2.6-T003, DEV-5.2.6-T004, DEV-5.2.6-T005, DEV-5.2.6-T006, DEV-5.2.6-T007, DEV-5.2.6-T008, DEV-6.6.4-001, DEV-6.6.4-T001, DEV-6.6.4-T002, DEV-7.12.4-001, DEV-7.12.4-T001, DEV-7.12.4-T002, DEV-7.12.4-T003, DEV-7.12.5-T001, DEV-7.12.5-T002, DEV-7.14.4-001, DEV-7.14.4-T001, DEV-7.14.4-T002, DEV-7.14.4-T003, DEV-8.3.5-001, DEV-8.3.5-T001, DEV-8.3.5-T002, DEV-8.3.5-T003, DEV-9.2.4-001, DEV-9.2.6-001, DEV-9.2.6-T001, DEV-9.2.6-T002, DEV-9.2.6-T003, DEV-9.2.6-T004
#[test]
fn bridged_device_type_tables_are_enforced() {
    for (dt, rev, clusters) in [
        (0x000F, 3, &[0x0003, 0x003B][..]),
        (0x0045, 1, &[0x0003, 0x0430][..]),
        (0x0202, 7, &[0x0003, 0x0102][..]),
        (0x0043, 1, &[0x0003, 0x0045][..]),
        (0x010B, 6, &[0x0003, 0x0004, 0x0006, 0x0008, 0x0062][..]),
        (0x002B, 5, &[0x0003, 0x0004, 0x0202][..]),
    ] {
        let got = check(&endpoint(&[(dt, rev)], &[]), &[]);
        for c in clusters {
            assert!(got.contains(&missing(dt, *c)), "{dt:#x} {c:#x}: {got:?}");
        }
        let full = check(&endpoint(&[(dt, rev)], clusters), &[]);
        let element = |cluster, name| Violation::Element {
            device_type: dt,
            cluster,
            name,
        };
        let want = match dt {
            // Groups, as the node is an active one here.
            0x0202 => vec![missing(dt, 0x0004)],
            // The StateChange event, which the plain cluster lacks.
            0x0043 => vec![element(0x0045, "StateChange")],
            // The lighting elements, which the plain clusters lack.
            0x010B => vec![
                element(0x0003, "TriggerEffect"),
                element(0x0006, "Lighting"),
                element(0x0008, "OnOff"),
                element(0x0008, "Lighting"),
                element(0x0062, "CopyScene"),
            ],
            _ => vec![],
        };
        assert_eq!(full, want, "{dt:#x}");
    }
}

// A Window Covering endpoint holds no Closure Control or Closure
// Dimension cluster.
// req: DEV-8.3.5-002, DEV-8.3.5-T004, DEV-8.3.5-T005
#[test]
fn a_window_covering_has_no_closure_clusters() {
    let base = [0x0003, 0x0004, 0x0102];
    assert!(check(&endpoint(&[(0x0202, 7)], &base), &["Active"]).is_empty());
    for c in [0x0104, 0x0105] {
        let mut with = base.to_vec();
        with.push(c);
        assert_eq!(
            check(&endpoint(&[(0x0202, 7)], &with), &["Active"]),
            vec![Violation::DisallowedCluster {
                device_type: 0x0202,
                cluster: c,
                server: true
            }]
        );
    }
}

// Two Generic Switches side by side are told apart by their TagList.
// req: DEV-6.6.4.2-001
#[test]
fn twin_switches_carry_a_tag_list() {
    let mut model = DataModel::default();
    model
        .endpoints
        .insert(1, endpoint(&[(0x000F, 3)], &[0x0003, 0x003B]));
    let twin = endpoint(&[(0x000F, 3)], &[0x0003, 0x003B]);
    assert!(
        check_in(&model, 2, &twin, &[]).contains(&Violation::Element {
            device_type: 0,
            cluster: 0x001D,
            name: "TagList"
        })
    );
}

// The Door Lock: Identify and Door Lock servers, and neither Groups nor
// Scenes Management; the Door Lock Controller: a Door Lock client, with
// Groups and Scenes Management clients allowed.
// req: DEV-8.1.5-001, DEV-8.1.5-T001, DEV-8.1.5-T002, DEV-8.1.5-T003, DEV-8.1.5-T004, DEV-8.2.5-001, DEV-8.2.5-T001, DEV-8.2.5-T002, DEV-8.2.5-T003
#[test]
fn door_locks_and_their_controllers() {
    let lock = [0x0003, 0x0101];
    assert!(check(&endpoint(&[(0x000A, 4)], &lock), &[]).is_empty());
    assert_eq!(
        check(&endpoint(&[(0x000A, 5)], &lock), &[]),
        vec![Violation::Revision {
            device_type: 0x000A,
            revision: 5
        }]
    );
    assert_eq!(
        check(&endpoint(&[(0x000A, 4)], &[0x0101]), &[]),
        vec![missing(0x000A, 0x0003)]
    );
    assert_eq!(
        check(&endpoint(&[(0x000A, 4)], &[0x0003]), &[]),
        vec![missing(0x000A, 0x0101)]
    );
    for c in [0x0004, 0x0062] {
        let mut with = lock.to_vec();
        with.push(c);
        assert_eq!(
            check(&endpoint(&[(0x000A, 4)], &with), &[]),
            vec![Violation::DisallowedCluster {
                device_type: 0x000A,
                cluster: c,
                server: true
            }]
        );
    }
    let controller = |clients: &[u32]| {
        // Clients come with a Binding.
        let mut e = endpoint(&[(0x000B, 4)], &[0x001E]);
        e.client_clusters.extend(clients.iter().copied());
        e
    };
    assert_eq!(check(&controller(&[0x0101]), &[]), vec![]);
    assert!(check(&controller(&[0x0004, 0x0062, 0x0101]), &[]).is_empty());
    assert_eq!(
        check(&controller(&[0x0004]), &[]),
        vec![Violation::Cluster {
            device_type: 0x000B,
            cluster: 0x0101,
            server: false
        }]
    );
}
