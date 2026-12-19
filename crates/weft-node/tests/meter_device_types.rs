//! The metering device types (DEV 14.6 to 14.9): Meter Reference Point,
//! Electrical Energy Tariff, Electrical Meter and Electrical Utility
//! Meter.

mod support;

use std::collections::BTreeSet;

use support::NODE;
use support::wire::*;
use weft_im::clusters::descriptor;
use weft_im::engine::model::{Cluster, DataModel, Endpoint};
use weft_im::model::cluster::{Classification, ClusterDef, ClusterInstance, InstanceConfig};
use weft_im::model::common::SemanticTag;
use weft_node::app::accuracy::measurement_type as mt;
use weft_node::app::commodity_price as cp;
use weft_node::app::electrical_energy as eem;
use weft_node::app::electrical_grid_conditions as egc;
use weft_node::app::electrical_power as epm;
use weft_node::app::energy_types::tariff_unit;
use weft_node::app::meter_identification as mi;
use weft_node::app::{Device, identify};
use weft_node::clusters::power_topology;
use weft_node::device_types::{self as dt, Violation};
use weft_node::runtime::{ExposeError, NODE_PROTOCOLS};
use weft_onboarding::CommissioningFlow;

const IDENTIFY: u32 = 0x0003;
const TIME_SYNC: u32 = 0x0038;
const METER_REFERENCE_POINT: u32 = 0x0512;
const TARIFF: u32 = 0x0513;
const METER: u32 = 0x0514;
const UTILITY_METER: u32 = 0x0511;
const SENSOR: u32 = 0x0510;
/// Commodity Tariff Chronology, Commodity.
/// Commodity Metering: an Electrical Meter needs it with the provisional
/// cargo feature (DEV 14.8.4).
const METERING: u32 = 0x0B07;
const CHRONOLOGY: u8 = 0x0B;
const COMMODITY: u8 = 0x0D;

fn def(id: u32) -> &'static ClusterDef {
    Box::leak(Box::new(ClusterDef {
        id,
        name: "Test",
        revision: 1,
        classification: Classification::Application,
        quality: 0,
        features: &[],
        attributes: &[],
        commands: &[],
        events: &[],
    }))
}

/// An Electrical Meter's clusters beside its tariff's.
fn meter_clusters() -> Vec<u32> {
    let mut v = vec![cp::ID, epm::ID, eem::ID];
    if cfg!(feature = "provisional") {
        v.push(METERING);
    }
    v
}

fn plain(id: u32) -> Cluster {
    Cluster {
        instance: ClusterInstance::new(def(id), &InstanceConfig::default(), 0).unwrap(),
        server: None,
    }
}

fn tag(namespace: u8, tag: u8) -> SemanticTag {
    SemanticTag {
        mfg_code: None,
        namespace,
        tag,
        label: None,
    }
}

fn endpoint(types: &[u32], clusters: &[u32], tags: &[(u8, u8)]) -> Endpoint {
    let mut e = Endpoint {
        device_types: types.iter().map(|&t| (t, 1)).collect(),
        tags: tags.iter().map(|&(n, t)| tag(n, t)).collect(),
        ..Default::default()
    };
    for &c in clusters {
        e.clusters.insert(c, plain(c));
    }
    descriptor::install(&mut e, 0).unwrap();
    e
}

fn node() -> BTreeSet<String> {
    NODE_PROTOCOLS.iter().map(|p| p.to_string()).collect()
}

fn check_in(model: &DataModel, n: u16, e: &Endpoint) -> Vec<Violation> {
    dt::check(model, n, e, &node())
}

fn missing(device_type: u32, cluster: u32) -> Violation {
    Violation::Cluster {
        device_type,
        cluster,
        server: true,
    }
}

/// A model whose root node has, or has not, a Time Synchronization
/// server.
fn with_root(time_sync: bool) -> DataModel {
    let mut m = DataModel::default();
    let mut root = Endpoint {
        device_types: vec![(0x0016, 5)],
        ..Default::default()
    };
    if time_sync {
        root.clusters.insert(TIME_SYNC, plain(TIME_SYNC));
    }
    m.endpoints.insert(0, root);
    m
}

// A Meter Reference Point has an Identify cluster, and the root node
// a Time Synchronization cluster; so has an Electrical Utility Meter,
// with a Meter Identification cluster besides.
// req: DEV-14.6.5-001, DEV-14.6.5-T001, DEV-14.9.5-001, DEV-14.9.5-T001
#[test]
fn reference_points_and_utility_meters() {
    let model = with_root(true);
    let ok = endpoint(&[METER_REFERENCE_POINT], &[IDENTIFY], &[]);
    assert!(check_in(&model, 1, &ok).is_empty());
    let bare = endpoint(&[METER_REFERENCE_POINT], &[], &[]);
    assert_eq!(
        check_in(&model, 1, &bare),
        vec![missing(METER_REFERENCE_POINT, IDENTIFY)]
    );
    // No time synchronization on the root node.
    assert_eq!(
        check_in(&with_root(false), 1, &ok),
        vec![missing(0x0016, TIME_SYNC)]
    );
    let um = endpoint(
        &[UTILITY_METER, METER_REFERENCE_POINT],
        &[IDENTIFY, mi::ID],
        &[(COMMODITY, 0)],
    );
    assert!(check_in(&model, 1, &um).is_empty());
    let without = endpoint(&[UTILITY_METER], &[IDENTIFY], &[]);
    assert_eq!(
        check_in(&model, 1, &without),
        vec![missing(UTILITY_METER, mi::ID)]
    );
    assert_eq!(
        check_in(&with_root(false), 1, &without),
        vec![missing(UTILITY_METER, mi::ID), missing(0x0016, TIME_SYNC)]
    );
    // The utility meter is the Primary Device Type, not the reference
    // point it is a superset of.
    assert!(dt::check_primary(METER_REFERENCE_POINT, &um).is_some());
    assert!(dt::check_primary(UTILITY_METER, &um).is_none());
}

// An Electrical Energy Tariff has a Commodity Price cluster when it is
// the active tariff, else a Commodity Tariff; Electrical Grid Conditions
// may join it; it carries a TagList, tagged as electrical energy, and as
// current when active.
// req: DEV-14.7.4-001, DEV-14.7.4-T001, DEV-14.7.4-T002, DEV-14.7.4-T003, DEV-14.7.5-T001
#[test]
fn electrical_energy_tariffs() {
    let model = DataModel::default();
    let mut active = endpoint(
        &[TARIFF],
        &[cp::ID, egc::ID],
        &[(CHRONOLOGY, 0), (COMMODITY, 0)],
    );
    active.conditions.insert("ActiveTariff".into());
    assert!(check_in(&model, 1, &active).is_empty());
    // Commodity Price or Commodity Tariff, at least one.
    let mut none = endpoint(&[TARIFF], &[egc::ID], &[(CHRONOLOGY, 0), (COMMODITY, 0)]);
    none.conditions.insert("ActiveTariff".into());
    assert_eq!(
        check_in(&model, 1, &none),
        vec![Violation::ClusterChoice {
            device_type: TARIFF,
            set: 'a'
        }]
    );
    // Not the active tariff: Commodity Price does not count.
    let upcoming = endpoint(&[TARIFF], &[cp::ID], &[(COMMODITY, 0)]);
    assert_eq!(
        check_in(&model, 1, &upcoming),
        vec![Violation::ClusterChoice {
            device_type: TARIFF,
            set: 'a'
        }]
    );
    let upcoming = endpoint(&[TARIFF], &[0x0700], &[(COMMODITY, 0)]);
    assert!(check_in(&model, 1, &upcoming).is_empty());
    // The tags.
    let mut untagged = endpoint(&[TARIFF], &[cp::ID], &[]);
    untagged.conditions.insert("ActiveTariff".into());
    assert_eq!(
        check_in(&model, 1, &untagged),
        vec![
            Violation::Element {
                device_type: TARIFF,
                cluster: 0x001D,
                name: "TagList"
            },
            Violation::Tag {
                device_type: TARIFF,
                namespace: CHRONOLOGY,
                tag: 0
            },
            Violation::Tag {
                device_type: TARIFF,
                namespace: COMMODITY,
                tag: 0
            },
        ]
    );
}

// An Electrical Meter is a tariff with Electrical Power and Electrical
// Energy Measurement (Commodity Metering being provisional), and an
// Electrical Sensor on itself or below it.
// req: DEV-14.8.3-001, DEV-14.8.4-001, DEV-14.8.4-T002, DEV-14.8.4-T003
#[test]
fn electrical_meters() {
    let mut model = with_root(true);
    let tags = [(CHRONOLOGY, 0), (COMMODITY, 0)];
    let meter = || {
        let mut m = endpoint(&[METER, TARIFF], &meter_clusters(), &tags);
        m.conditions.insert("ActiveTariff".into());
        m
    };
    let meter = &meter;
    assert!(check_in(&model, 1, &meter()).is_empty());
    let mut bare = endpoint(&[METER], &[cp::ID], &tags);
    bare.conditions.insert("ActiveTariff".into());
    let mut lacking = vec![missing(METER, epm::ID), missing(METER, eem::ID)];
    if cfg!(feature = "provisional") {
        lacking.insert(0, missing(METER, METERING));
    }
    assert_eq!(check_in(&model, 1, &bare), lacking);
    // A superset of the tariff: the tariff's tags apply.
    let mut untagged = endpoint(&[METER], &meter_clusters(), &[(CHRONOLOGY, 0)]);
    untagged.conditions.insert("ActiveTariff".into());
    assert_eq!(
        check_in(&model, 1, &untagged),
        vec![Violation::Tag {
            device_type: TARIFF,
            namespace: COMMODITY,
            tag: 0
        }]
    );
    // The Electrical Sensor.
    model.endpoints.insert(1, meter());
    let lacking = Violation::Parts {
        device_type: METER,
        any_of: &[SENSOR],
    };
    assert_eq!(dt::check_parts(&model, 1, &node()), vec![lacking.clone()]);
    let mut sensor = endpoint(&[SENSOR], &[power_topology::ID, eem::ID], &[]);
    sensor.parent = 1;
    model.endpoints.insert(2, sensor);
    assert!(dt::check_parts(&model, 1, &node()).is_empty());
    // Elsewhere does not count.
    let mut model = with_root(true);
    model.endpoints.insert(1, meter());
    model
        .endpoints
        .insert(2, endpoint(&[SENSOR], &[power_topology::ID, eem::ID], &[]));
    assert_eq!(dt::check_parts(&model, 1, &node()), vec![lacking]);
    // On the meter's own endpoint.
    let mut model = with_root(true);
    let mut own = meter();
    own.device_types.push((SENSOR, 1));
    own.clusters
        .insert(power_topology::ID, plain(power_topology::ID));
    model.endpoints.insert(1, own);
    assert!(dt::check_parts(&model, 1, &node()).is_empty());
}

// A Meter Reference Point for electrical energy has an Electrical Energy
// Tariff or an Electrical Meter as a part; without the condition it
// needs none.
// req: DEV-14.6.5-001
#[test]
fn reference_point_parts() {
    let mut model = with_root(true);
    let rp = || endpoint(&[METER_REFERENCE_POINT], &[IDENTIFY], &[(COMMODITY, 0)]);
    // Its clusters are complete; only its parts are in question.
    assert!(check_in(&model, 1, &rp()).is_empty());
    model.endpoints.insert(1, rp());
    assert!(dt::check_parts(&model, 1, &node()).is_empty());
    let mut rp = rp();
    rp.conditions.insert("ElectricalEnergy".into());
    model.endpoints.insert(1, rp);
    assert_eq!(
        dt::check_parts(&model, 1, &node()),
        vec![Violation::Parts {
            device_type: METER_REFERENCE_POINT,
            any_of: &[TARIFF, METER],
        }]
    );
    let mut tariff = endpoint(&[TARIFF], &[0x0700], &[(COMMODITY, 0)]);
    tariff.parent = 1;
    model.endpoints.insert(2, tariff);
    assert!(dt::check_parts(&model, 1, &node()).is_empty());
}

// End to end: an active Electrical Meter with real clusters is exposed,
// and checked for its parts once its sensor is there; an Electrical
// Utility Meter is refused, the node having no Time Synchronization.
// req: DEV-14.8.3-001, DEV-14.8.4-001, DEV-14.7.4-T001, DEV-14.7.4-T002, DEV-14.9.5-001
#[test]
fn exposed_meters() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let _ = w.commission(a, NODE);
    let d = Device::new()
        .with_commodity_price(cp::Config::all(tariff_unit::KWH))
        .with_electrical_grid_conditions(egc::Config::all())
        .with_electrical_power(epm::Config::ac(
            &[(mt::ACTIVE_POWER, -4_000_000, 4_000_000)],
            100,
        ))
        .with_electrical_energy(eem::Config::imported(1 << 40, 100));
    #[cfg(feature = "provisional")]
    let d = d.with_commodity_metering();
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(METER, 1), (TARIFF, 1)],
        tags: vec![tag(CHRONOLOGY, 0), tag(COMMODITY, 0)],
        ..Default::default()
    };
    e.conditions.insert("ActiveTariff".into());
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"meter", e, now).unwrap();
    assert_eq!(
        w.node.check_parts(b"meter").unwrap(),
        vec![Violation::Parts {
            device_type: METER,
            any_of: &[SENSOR],
        }]
    );
    let mut s = Endpoint {
        device_types: vec![(SENSOR, 1)],
        parent: n,
        ..Default::default()
    };
    s.clusters.insert(
        power_topology::ID,
        power_topology::cluster(power_topology::feature::NODE, vec![]).unwrap(),
    );
    let (_, clusters) = w
        .node
        .device(Device::new().with_electrical_energy(eem::Config::imported(1 << 40, 100)))
        .unwrap();
    s.clusters.extend(clusters);
    w.node.expose(b"sensor", s, now).unwrap();
    assert!(w.node.check_parts(b"meter").unwrap().is_empty());

    let (_, clusters) = w
        .node
        .device(
            Device::new()
                .with_identify(identify::Config {
                    identify_type: identify::IdentifyType::Display,
                    trigger_effect: false,
                })
                .with_meter_identification(mi::Config::all()),
        )
        .unwrap();
    let mut u = Endpoint {
        device_types: vec![(UTILITY_METER, 1), (METER_REFERENCE_POINT, 1)],
        ..Default::default()
    };
    u.clusters.extend(clusters);
    match w.node.expose(b"utility", u, now) {
        Err(ExposeError::DeviceType(v)) => assert_eq!(v, vec![missing(0x0016, TIME_SYNC)]),
        r => panic!("{r:?}"),
    }
}

// The tags the metering topologies show are in their domains: a tariff
// tagged AC, Import, Current and ElectricalEnergy; a meter's phase
// sensor tagged ACPhase1 and Import; a reference point tagged
// ElectricalEnergy. Elsewhere they stay out of bounds.
// req: NS-10-001, NS-11-001, NS-12-001, NS-18-001
#[test]
fn topology_tags() {
    const MEASUREMENT: u8 = 0x0A;
    const FLOW: u8 = 0x13;
    let (ac, phase1, import) = ((MEASUREMENT, 0x01), (MEASUREMENT, 0x02), (FLOW, 0x00));
    let model = with_root(true);
    let out_of_domain = |v: &[Violation]| {
        v.iter()
            .any(|v| matches!(v, Violation::TagOutOfDomain { .. }))
    };
    let mut tariff = endpoint(
        &[TARIFF],
        &[cp::ID],
        &[ac, import, (CHRONOLOGY, 0), (COMMODITY, 0)],
    );
    tariff.conditions.insert("ActiveTariff".into());
    assert!(check_in(&model, 2, &tariff).is_empty());
    let mut meter = endpoint(
        &[METER, TARIFF, SENSOR],
        &[cp::ID, epm::ID, eem::ID, power_topology::ID],
        &[ac, import, (CHRONOLOGY, 0), (COMMODITY, 0)],
    );
    meter.conditions.insert("ActiveTariff".into());
    assert!(!out_of_domain(&check_in(&model, 2, &meter)));
    let sensor = endpoint(&[SENSOR], &[power_topology::ID, eem::ID], &[phase1, import]);
    assert!(!out_of_domain(&check_in(&model, 4, &sensor)));
    let rp = endpoint(&[METER_REFERENCE_POINT], &[IDENTIFY], &[(COMMODITY, 0)]);
    assert!(check_in(&model, 1, &rp).is_empty());
    // Not on an unrelated device type.
    for t in [ac, import, (CHRONOLOGY, 0), (COMMODITY, 0)] {
        let other = endpoint(&[0x0100], &[], &[t]);
        assert!(
            check_in(&model, 5, &other).contains(&Violation::TagOutOfDomain {
                namespace: t.0,
                tag: t.1
            }),
            "{t:?}"
        );
    }
}
