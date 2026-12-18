//! The Solar Power, Battery Storage and Heat Pump device types (DEV 14.3
//! to 14.5): their tables, and the compositions they are made of.

use weft_im::engine::model::{Cluster, DataModel, Endpoint};
use weft_im::model::cluster::{ClusterDef, ClusterInstance, InstanceConfig};
use weft_im::model::common::SemanticTag;
use weft_node::app::{device_energy, electrical_energy as eem, electrical_power as epm};
use weft_node::clusters::power_source as ps;
use weft_node::device_types::{self as dt, Violation};

const SOLAR: u32 = 0x0017;
const BATTERY: u32 = 0x0018;
const HEAT_PUMP: u32 = 0x0309;
const POWER_SOURCE: u32 = 0x0011;
const SENSOR: u32 = 0x0510;
const DEM: u32 = 0x050D;
const THERMOSTAT: u32 = 0x0301;
const TEMPERATURE: u32 = 0x0302;
const USER_LABEL: u32 = 0x0041;

fn inst(def: &'static ClusterDef, features: u32, attributes: &[u32]) -> Cluster {
    let config = InstanceConfig {
        feature_map: features,
        attributes: attributes.iter().copied().collect(),
        ..Default::default()
    };
    Cluster {
        instance: ClusterInstance::new(def, &config, 0).unwrap(),
        server: None,
    }
}

/// A cluster known by its ID alone, for the clusters whose content the
/// checks do not look into.
fn bare(id: u32) -> Cluster {
    use weft_im::model::cluster::{Classification, ClusterDef};
    let def: &'static ClusterDef = Box::leak(Box::new(ClusterDef {
        id,
        name: "Other",
        revision: 1,
        classification: Classification::Utility,
        quality: 0,
        features: &[],
        attributes: &[],
        commands: &[],
        events: &[],
    }));
    inst(def, 0, &[])
}

fn tag(namespace: u8, tag: u8) -> SemanticTag {
    SemanticTag {
        mfg_code: None,
        namespace,
        tag,
        label: None,
    }
}

fn mfg_tag(label: Option<&str>) -> SemanticTag {
    SemanticTag {
        mfg_code: Some(0xFFF1),
        namespace: 0x80,
        tag: 1,
        label: Some(label.map(String::from)),
    }
}

fn ep(types: &[u32], parent: u16, clusters: Vec<Cluster>, tags: Vec<SemanticTag>) -> Endpoint {
    let mut e = Endpoint {
        device_types: types.iter().map(|&t| (t, 1)).collect(),
        parent,
        tags,
        ..Default::default()
    };
    for c in clusters {
        e.clusters.insert(c.instance.def.id, c);
    }
    e
}

/// A wired Power Source.
fn wired(parent: u16, tags: Vec<SemanticTag>) -> Endpoint {
    ep(
        &[POWER_SOURCE],
        parent,
        vec![inst(&ps::DEF, ps::feature::WIRED, &[])],
        tags,
    )
}

/// A battery Power Source with what Battery Storage asks of it.
fn battery_source(parent: u16, recharge: bool, tags: Vec<SemanticTag>) -> Endpoint {
    use ps::attr::*;
    let mut attrs = vec![
        BAT_VOLTAGE,
        BAT_PERCENT_REMAINING,
        BAT_TIME_REMAINING,
        ACTIVE_BAT_FAULTS,
        BAT_CAPACITY,
    ];
    let mut features = ps::feature::BAT | ps::feature::REPLC;
    if recharge {
        features |= ps::feature::RECHG;
        attrs.extend([
            BAT_TIME_TO_FULL_CHARGE,
            BAT_CHARGING_CURRENT,
            ACTIVE_BAT_CHARGE_FAULTS,
        ]);
    }
    ep(
        &[POWER_SOURCE],
        parent,
        vec![inst(&ps::DEF, features, &attrs)],
        tags,
    )
}

/// An Electrical Sensor measuring AC or DC power with Voltage and
/// ActiveCurrent, and the energy features given.
fn sensor(parent: u16, power: u32, energy: u32, tags: Vec<SemanticTag>) -> Endpoint {
    ep(
        &[SENSOR],
        parent,
        vec![
            inst(
                &epm::DEF,
                power,
                &[epm::attr::VOLTAGE, epm::attr::ACTIVE_CURRENT],
            ),
            inst(&eem::DEF, energy, &[]),
        ],
        tags,
    )
}

const AC: u32 = epm::feature::ALTC;
const DC: u32 = epm::feature::DIRC;
const POLY: u32 = epm::feature::ALTC | epm::feature::POLY;
const EXPORT: u32 = eem::feature::EXPE | eem::feature::CUME;
const BOTH_WAYS: u32 = EXPORT | eem::feature::IMPE;

fn dem(parent: u16, power_adjustment: bool) -> Endpoint {
    let f = if power_adjustment {
        device_energy::feature::PA
    } else {
        device_energy::feature::PFR
    };
    ep(
        &[DEM],
        parent,
        vec![inst(&device_energy::DEF, f, &[])],
        vec![],
    )
}

fn model(eps: Vec<Endpoint>) -> DataModel {
    let mut m = DataModel::default();
    for (i, e) in eps.into_iter().enumerate() {
        m.endpoints.insert(i as u16 + 1, e);
    }
    m
}

fn cluster(device_type: u32, cluster: u32) -> Violation {
    Violation::Cluster {
        device_type,
        cluster,
        server: true,
    }
}

fn element(device_type: u32, cluster: u32, name: &'static str) -> Violation {
    Violation::Element {
        device_type,
        cluster,
        name,
    }
}

fn needs(device_type: u32, needs: u32) -> Violation {
    Violation::DeviceType { device_type, needs }
}

const GRID: (u8, u8) = (0x0F, 0x01);
const BAT: (u8, u8) = (0x0F, 0x03);

fn t(x: (u8, u8)) -> SemanticTag {
    tag(x.0, x.1)
}

// The three device types' own tables: Identify optional, and a Heat Pump
// may be a Thermostat client.
// req: DEV-14.3.5-001, DEV-14.3.5-T001, DEV-14.4.5-001, DEV-14.4.5-T001, DEV-14.5.5-001, DEV-14.5.5-T001, DEV-14.5.5-T002
#[test]
fn energy_device_type_tables() {
    for (id, revision, clusters) in [
        (SOLAR, 1, vec![(0x0003, true, "O")]),
        (BATTERY, 2, vec![(0x0003, true, "O")]),
        (
            HEAT_PUMP,
            1,
            vec![(0x0003, true, "O"), (0x0201, false, "O")],
        ),
    ] {
        let d = dt::lookup(id).unwrap();
        assert_eq!(d.revision, revision);
        let got: Vec<_> = d
            .clusters
            .iter()
            .map(|c| (c.id, c.server, c.conformance))
            .collect();
        assert_eq!(got, clusters);
        // The endpoint itself needs nothing more.
        let e = ep(&[id], 0, vec![bare(0x001D)], vec![]);
        let m = DataModel::default();
        let node = dt::node_conditions(&m, &[]);
        assert_eq!(dt::check(&m, 1, &e, &node), vec![], "{id:#x}");
    }
}

fn solar_parts(top: u16) -> Vec<Endpoint> {
    vec![
        wired(top, vec![t(GRID)]),
        sensor(top, AC, EXPORT, vec![]),
        dem(top, true),
    ]
}

// A Solar Power device: a wired Power Source, tagged Grid when it feeds
// AC wiring, an Electrical Sensor with both measurement clusters,
// Voltage, ActiveCurrent and ExportedEnergy, a Device Energy Management
// device able to adjust power, and tagged temperature sensors.
// req: DEV-14.3.6-001, DEV-14.3.6.2-T002, DEV-14.3.6.2-T003, DEV-14.3.6.3-001, DEV-14.3.6.3-T001, DEV-14.3.6.3-T002, DEV-14.3.6.3-T003, DEV-14.3.6.3-T004, DEV-14.3.6.3-T005, DEV-14.3.6.3-T006, DEV-14.3.6.3-T007, DEV-14.3.6.4-001, DEV-14.3.6.4-004
#[test]
fn solar_power_composition() {
    let eps = || {
        let mut eps = vec![ep(&[SOLAR], 0, vec![], vec![])];
        eps.extend(solar_parts(1));
        eps
    };
    assert_eq!(dt::check_composition(&model(eps())), vec![]);
    // Nothing below it.
    assert_eq!(
        dt::check_composition(&model(vec![ep(&[SOLAR], 0, vec![], vec![])])),
        vec![needs(SOLAR, POWER_SOURCE), needs(SOLAR, SENSOR)]
    );
    // A Power Source neither wired nor tagged, a sensor without the
    // energy cluster, a DEM without PowerAdjustment.
    let bad = vec![
        ep(&[SOLAR], 0, vec![], vec![]),
        battery_source(1, false, vec![]),
        ep(
            &[SENSOR],
            1,
            vec![inst(&epm::DEF, AC, &[epm::attr::VOLTAGE])],
            vec![],
        ),
        dem(1, false),
    ];
    let v = dt::check_composition(&model(bad));
    for want in [
        element(SOLAR, 0x0098, "PowerAdjustment"),
        cluster(SOLAR, 0x0091),
        element(SOLAR, 0x0090, "ActiveCurrent"),
        element(SOLAR, 0x002F, "Wired"),
        element(SOLAR, 0x001D, "TagList"),
        Violation::Tag {
            device_type: SOLAR,
            namespace: 0x0F,
            tag: 0x01,
        },
    ] {
        assert!(v.contains(&want), "{want:?} not in {v:?}");
    }
    // ExportedEnergy is needed of the energy cluster.
    let mut m = model(eps());
    m.endpoints.insert(
        3,
        sensor(1, AC, eem::feature::IMPE | eem::feature::CUME, vec![]),
    );
    assert_eq!(
        dt::check_composition(&m),
        vec![element(SOLAR, 0x0091, "ExportedEnergy")]
    );
    // DC output: no Grid tag needed.
    let mut m = model(eps());
    m.endpoints.insert(2, wired(1, vec![tag(0x0F, 0x02)]));
    m.endpoints.insert(3, sensor(1, DC, EXPORT, vec![]));
    assert_eq!(dt::check_composition(&m), vec![]);
    m.endpoints.insert(3, sensor(1, AC, EXPORT, vec![]));
    assert_eq!(
        dt::check_composition(&m),
        vec![Violation::Tag {
            device_type: SOLAR,
            namespace: 0x0F,
            tag: 0x01
        }]
    );
    // Temperature sensors carry tags, a manufacturer's with a label.
    let mut m = model(eps());
    m.endpoints.insert(9, ep(&[TEMPERATURE], 1, vec![], vec![]));
    assert_eq!(
        dt::check_composition(&m),
        vec![element(SOLAR, 0x001D, "TagList")]
    );
    m.endpoints
        .insert(9, ep(&[TEMPERATURE], 1, vec![], vec![mfg_tag(None)]));
    assert_eq!(
        dt::check_composition(&m),
        vec![Violation::TagLabel {
            namespace: 0x80,
            tag: 1
        }]
    );
    m.endpoints.insert(
        9,
        ep(&[TEMPERATURE], 1, vec![], vec![mfg_tag(Some("Inverter"))]),
    );
    assert_eq!(dt::check_composition(&m), vec![]);
}

// Further Electrical Sensors of a Solar Power device: one per AC phase,
// tagged with it, which makes the whole-device sensor polyphase; or one
// per panel or string, tagged from a Common namespace or by the
// manufacturer, with a User Label.
// req: DEV-14.3.6.2-001, DEV-14.3.6.2-T001, DEV-14.3.6.3-003, DEV-14.3.6.4-002, DEV-14.3.6.4-003
#[test]
fn solar_power_extra_sensors() {
    let base = || {
        let mut eps = vec![ep(&[SOLAR], 0, vec![], vec![])];
        eps.extend(solar_parts(1));
        model(eps)
    };
    // An untagged second sensor.
    let mut m = base();
    m.endpoints.insert(5, sensor(1, AC, EXPORT, vec![]));
    assert_eq!(
        dt::check_composition(&m),
        vec![Violation::NamespaceTags {
            device_type: SOLAR,
            namespace: 0x0A
        }]
    );
    // Per phase: the main sensor then needs PolyphasePower.
    for (n, phase) in [(5, 0x02), (6, 0x03), (7, 0x04)] {
        m.endpoints
            .insert(n, sensor(1, AC, EXPORT, vec![tag(0x0A, phase)]));
    }
    assert_eq!(
        dt::check_composition(&m),
        vec![element(SOLAR, 0x0090, "PolyphasePower")]
    );
    m.endpoints.insert(3, sensor(1, POLY, EXPORT, vec![]));
    assert_eq!(dt::check_composition(&m), vec![]);
    // Per panel: tagged, with a User Label.
    let mut m = base();
    m.endpoints
        .insert(5, sensor(1, DC, EXPORT, vec![tag(0x07, 0x01)]));
    assert_eq!(dt::check_composition(&m), vec![cluster(SOLAR, USER_LABEL)]);
    let mut panel = sensor(1, DC, EXPORT, vec![mfg_tag(Some("String A"))]);
    panel.clusters.insert(USER_LABEL, bare(USER_LABEL));
    m.endpoints.insert(5, panel);
    assert_eq!(dt::check_composition(&m), vec![]);
}

fn battery_parts(top: u16, recharge: bool) -> Vec<Endpoint> {
    vec![
        wired(top, vec![t(GRID)]),
        battery_source(top, recharge, vec![t(BAT)]),
        sensor(
            top,
            AC,
            if recharge { BOTH_WAYS } else { EXPORT },
            vec![t(GRID)],
        ),
        sensor(top, DC, EXPORT, vec![t(BAT)]),
        dem(top, true),
    ]
}

// A Battery Storage device: two Power Sources and two Electrical Sensors,
// one of each for the grid and for the battery, told apart by their
// tags, with the features and attributes each needs; a Device Energy
// Management device able to adjust power.
// req: DEV-14.4.6-001, DEV-14.4.6-002, DEV-14.4.6.1-T001, DEV-14.4.6.1-T002, DEV-14.4.6.1-T003, DEV-14.4.6.1-T004, DEV-14.4.6.2-001, DEV-14.4.6.2-002, DEV-14.4.6.2-T001, DEV-14.4.6.2-T002, DEV-14.4.6.2-T003, DEV-14.4.6.2-T004, DEV-14.4.6.2-T005, DEV-14.4.6.2-T006, DEV-14.4.6.2-T007, DEV-14.4.6.2-T008, DEV-14.4.6.2-T009, DEV-14.4.6.2-T010, DEV-14.4.6.2-T011, DEV-14.4.6.2-T012, DEV-14.4.6.2-T014, DEV-14.4.6.2-T015, DEV-14.4.6.2-T016, DEV-14.4.6.2-T017, DEV-14.4.6.2-T018, DEV-14.4.6.2-T019, DEV-14.4.6.2-T020, DEV-14.4.6.2-T021, DEV-14.4.6.2-T022, DEV-14.4.6.2-T023, DEV-14.4.6.2-T024
#[test]
fn battery_storage_composition() {
    let top = || ep(&[BATTERY], 0, vec![], vec![]);
    let mut eps = vec![top()];
    eps.extend(battery_parts(1, true));
    assert_eq!(dt::check_composition(&model(eps)), vec![]);
    // The table asks for the charging attributes: a battery that is not
    // rechargeable has none.
    let mut eps = vec![top()];
    eps.extend(battery_parts(1, false));
    assert_eq!(
        dt::check_composition(&model(eps)),
        vec![
            element(BATTERY, 0x002F, "BatTimeToFullCharge"),
            element(BATTERY, 0x002F, "BatChargingCurrent"),
            element(BATTERY, 0x002F, "ActiveBatChargeFaults"),
        ]
    );
    assert_eq!(
        dt::check_composition(&model(vec![top()])),
        vec![
            needs(BATTERY, POWER_SOURCE),
            needs(BATTERY, SENSOR),
            needs(BATTERY, DEM)
        ]
    );
    // One of each is too few.
    let one = model(vec![
        top(),
        wired(1, vec![t(GRID)]),
        sensor(1, AC, EXPORT, vec![t(GRID)]),
        dem(1, true),
    ]);
    let count = |part| Violation::PartCount {
        device_type: BATTERY,
        part,
        condition: None,
    };
    let v = dt::check_composition(&one);
    assert!(
        v.contains(&count(POWER_SOURCE)) && v.contains(&count(SENSOR)),
        "{v:?}"
    );
    let bat_tag = Violation::Tag {
        device_type: BATTERY,
        namespace: 0x0F,
        tag: 0x03,
    };
    assert!(v.contains(&bat_tag), "{v:?}");
    // The battery's Power Source without its attributes; the battery's
    // sensor on AC; the grid's on DC.
    let mut eps = vec![top()];
    eps.extend(battery_parts(1, true));
    let mut m = model(eps);
    m.endpoints.insert(
        3,
        ep(
            &[POWER_SOURCE],
            1,
            vec![inst(&ps::DEF, ps::feature::BAT, &[])],
            vec![t(BAT)],
        ),
    );
    m.endpoints
        .insert(4, sensor(1, DC, BOTH_WAYS, vec![t(GRID)]));
    m.endpoints.insert(5, sensor(1, AC, EXPORT, vec![t(BAT)]));
    let v = dt::check_composition(&m);
    for want in [
        element(BATTERY, 0x002F, "BatVoltage"),
        element(BATTERY, 0x002F, "BatPercentRemaining"),
        element(BATTERY, 0x002F, "BatTimeRemaining"),
        element(BATTERY, 0x002F, "ActiveBatFaults"),
        element(BATTERY, 0x002F, "BatCapacity"),
        element(BATTERY, 0x002F, "BatTimeToFullCharge"),
        element(BATTERY, 0x002F, "BatChargingCurrent"),
        element(BATTERY, 0x002F, "ActiveBatChargeFaults"),
        element(BATTERY, 0x0090, "AlternatingCurrent"),
        element(BATTERY, 0x0090, "DirectCurrent"),
    ] {
        assert!(v.contains(&want), "{want:?} not in {v:?}");
    }
    // The grid's Power Source wired, both sensors tagged.
    let mut eps = vec![top()];
    eps.extend(battery_parts(1, true));
    let mut m = model(eps);
    m.endpoints.insert(
        2,
        ep(
            &[POWER_SOURCE],
            1,
            vec![inst(&ps::DEF, ps::feature::BAT, &[])],
            vec![t(GRID)],
        ),
    );
    assert_eq!(
        dt::check_composition(&m),
        vec![element(BATTERY, 0x002F, "Wired")]
    );
    // The sensors' Power Source tags are in their domain, and need no
    // Power Source cluster on the sensor.
    let s = sensor(1, AC, EXPORT, vec![t(GRID)]);
    let node = dt::node_conditions(&m, &[]);
    let v = dt::check(&DataModel::default(), 9, &s, &node);
    assert!(
        !v.iter().any(|v| matches!(
            v,
            Violation::TagOutOfDomain { .. } | Violation::TagFeature { .. }
        )),
        "{v:?}"
    );
}

// Further sensors of a Battery Storage device: per phase, which makes the
// grid sensor polyphase, or per battery, tagged with a number or by the
// manufacturer; tagged temperature sensors. A Solar Power device inside
// it brings its own parts.
// req: DEV-14.4.6.2-004, DEV-14.4.6.2-006, DEV-14.4.6.2-007, DEV-14.4.6.2-008, DEV-14.4.6.2-T013
#[test]
fn battery_storage_extra_parts() {
    let base = || {
        let mut eps = vec![ep(&[BATTERY], 0, vec![], vec![])];
        eps.extend(battery_parts(1, true));
        model(eps)
    };
    let mut m = base();
    m.endpoints.insert(10, sensor(1, DC, EXPORT, vec![]));
    assert_eq!(
        dt::check_composition(&m),
        vec![Violation::NamespaceTags {
            device_type: BATTERY,
            namespace: 0x0A
        }]
    );
    m.endpoints
        .insert(10, sensor(1, DC, EXPORT, vec![tag(0x07, 0x02)]));
    assert_eq!(dt::check_composition(&m), vec![]);
    m.endpoints
        .insert(10, sensor(1, DC, EXPORT, vec![mfg_tag(Some("Pack 2"))]));
    assert_eq!(dt::check_composition(&m), vec![]);
    m.endpoints
        .insert(10, sensor(1, DC, EXPORT, vec![mfg_tag(None)]));
    assert_eq!(dt::check_composition(&m).len(), 1);
    // Phases.
    let mut m = base();
    m.endpoints
        .insert(10, sensor(1, AC, EXPORT, vec![tag(0x0A, 0x02)]));
    assert_eq!(
        dt::check_composition(&m),
        vec![element(BATTERY, 0x0090, "PolyphasePower")]
    );
    m.endpoints
        .insert(4, sensor(1, POLY, EXPORT, vec![t(GRID)]));
    assert_eq!(dt::check_composition(&m), vec![]);
    // Temperature sensors.
    let mut m = base();
    m.endpoints
        .insert(10, ep(&[TEMPERATURE], 1, vec![], vec![]));
    assert_eq!(
        dt::check_composition(&m),
        vec![element(BATTERY, 0x001D, "TagList")]
    );
    m.endpoints
        .insert(10, ep(&[TEMPERATURE], 1, vec![], vec![tag(0x08, 0x02)]));
    assert_eq!(dt::check_composition(&m), vec![]);
    // A Solar Power device inside, with parts of its own: the battery
    // does not count them, and they answer to the Solar Power device.
    let mut m = base();
    m.endpoints.insert(20, ep(&[SOLAR], 1, vec![], vec![]));
    for (i, p) in solar_parts(20).into_iter().enumerate() {
        m.endpoints.insert(21 + i as u16, p);
    }
    assert_eq!(dt::check_composition(&m), vec![]);
    m.endpoints.insert(23, dem(20, false));
    assert_eq!(
        dt::check_composition(&m),
        vec![element(SOLAR, 0x0098, "PowerAdjustment")]
    );
}

fn thermostat(parent: u16, tags: Vec<SemanticTag>, label: bool) -> Endpoint {
    let mut clusters = vec![bare(0x0201)];
    if label {
        clusters.push(bare(USER_LABEL));
    }
    ep(&[THERMOSTAT], parent, clusters, tags)
}

fn heat_pump_parts(top: u16) -> Vec<Endpoint> {
    vec![
        wired(top, vec![t(GRID)]),
        sensor(top, AC, BOTH_WAYS, vec![]),
        dem(top, true),
        thermostat(top, vec![tag(0x01, 0x00)], true),
    ]
}

// A Heat Pump device: a wired Power Source tagged Grid, an AC Electrical
// Sensor with both measurement clusters, Voltage and ActiveCurrent, a
// Device Energy Management device able to adjust power, and Thermostat
// devices, each tagged and with a User Label, or a Thermostat client.
// req: DEV-14.5.6-001, DEV-14.5.6-002, DEV-14.5.6.1-T001, DEV-14.5.6.1-T002, DEV-14.5.6.1-T003, DEV-14.5.6.2-006, DEV-14.5.6.2-007, DEV-14.5.6.2-T001, DEV-14.5.6.2-T002, DEV-14.5.6.2-T003, DEV-14.5.6.2-T005, DEV-14.5.6.2-T006, DEV-14.5.6.2-T007, DEV-14.5.6.2-T008
#[test]
fn heat_pump_composition() {
    let top = || ep(&[HEAT_PUMP], 0, vec![], vec![]);
    let base = || {
        let mut eps = vec![top()];
        eps.extend(heat_pump_parts(1));
        model(eps)
    };
    assert_eq!(dt::check_composition(&base()), vec![]);
    assert_eq!(
        dt::check_composition(&model(vec![top()])),
        vec![
            needs(HEAT_PUMP, POWER_SOURCE),
            needs(HEAT_PUMP, SENSOR),
            needs(HEAT_PUMP, DEM),
            needs(HEAT_PUMP, THERMOSTAT)
        ]
    );
    // No thermostat of its own: a client of others will do.
    let mut m = base();
    m.endpoints.remove(&5);
    assert_eq!(
        dt::check_composition(&m),
        vec![needs(HEAT_PUMP, THERMOSTAT)]
    );
    m.endpoints
        .get_mut(&1)
        .unwrap()
        .client_clusters
        .insert(0x0201);
    assert_eq!(dt::check_composition(&m), vec![]);
    // A thermostat untagged and unlabelled.
    let mut m = base();
    m.endpoints.insert(5, thermostat(1, vec![], false));
    assert_eq!(
        dt::check_composition(&m),
        vec![
            element(HEAT_PUMP, 0x001D, "TagList"),
            Violation::PartTag {
                device_type: HEAT_PUMP,
                part: THERMOSTAT
            },
            cluster(HEAT_PUMP, USER_LABEL),
        ]
    );
    m.endpoints
        .insert(5, thermostat(1, vec![mfg_tag(Some("Upstairs"))], true));
    assert_eq!(dt::check_composition(&m), vec![]);
    // A DC sensor, an untagged Power Source, a DEM that cannot adjust.
    let mut m = base();
    m.endpoints.insert(2, wired(1, vec![]));
    m.endpoints.insert(3, sensor(1, DC, BOTH_WAYS, vec![]));
    m.endpoints.insert(4, dem(1, false));
    assert_eq!(
        dt::check_composition(&m),
        vec![
            element(HEAT_PUMP, 0x0098, "PowerAdjustment"),
            element(HEAT_PUMP, 0x0090, "AlternatingCurrent"),
            element(HEAT_PUMP, 0x001D, "TagList"),
            Violation::Tag {
                device_type: HEAT_PUMP,
                namespace: 0x0F,
                tag: 0x01
            },
        ]
    );
}

// A Heat Pump's further sensors, one per phase and tagged, make the main
// sensor polyphase; its temperature sensors with manufacturer tags carry
// labels.
// req: DEV-14.5.6.2-001, DEV-14.5.6.2-003, DEV-14.5.6.2-005, DEV-14.5.6.2-T004
#[test]
fn heat_pump_extra_parts() {
    let mut eps = vec![ep(&[HEAT_PUMP], 0, vec![], vec![])];
    eps.extend(heat_pump_parts(1));
    let mut m = model(eps);
    m.endpoints.insert(10, sensor(1, AC, BOTH_WAYS, vec![]));
    assert_eq!(
        dt::check_composition(&m),
        vec![Violation::NamespaceTags {
            device_type: HEAT_PUMP,
            namespace: 0x0A
        }]
    );
    m.endpoints
        .insert(10, sensor(1, AC, BOTH_WAYS, vec![tag(0x0A, 0x03)]));
    assert_eq!(
        dt::check_composition(&m),
        vec![element(HEAT_PUMP, 0x0090, "PolyphasePower")]
    );
    m.endpoints.insert(3, sensor(1, POLY, BOTH_WAYS, vec![]));
    assert_eq!(dt::check_composition(&m), vec![]);
    m.endpoints
        .insert(11, ep(&[TEMPERATURE], 1, vec![], vec![mfg_tag(None)]));
    assert_eq!(
        dt::check_composition(&m),
        vec![Violation::TagLabel {
            namespace: 0x80,
            tag: 1
        }]
    );
    m.endpoints
        .insert(11, ep(&[TEMPERATURE], 1, vec![], vec![tag(0x08, 0x00)]));
    assert_eq!(dt::check_composition(&m), vec![]);
}

// A Solar Power device inside a Battery Storage device has an endpoint
// of its own and its own Device Energy Management device; on the
// battery's endpoint it is flagged, and the battery is still checked.
// req: DEV-14.4.6-002
#[test]
fn solar_inside_battery_stands_apart() {
    let base = || {
        let mut eps = vec![ep(&[BATTERY], 0, vec![], vec![])];
        eps.extend(battery_parts(1, true));
        model(eps)
    };
    // Nested, without a Device Energy Management device of its own.
    let mut m = base();
    m.endpoints.insert(20, ep(&[SOLAR], 1, vec![], vec![]));
    m.endpoints.insert(21, wired(20, vec![t(GRID)]));
    m.endpoints.insert(22, sensor(20, AC, EXPORT, vec![]));
    assert_eq!(dt::check_composition(&m), vec![needs(SOLAR, DEM)]);
    m.endpoints.insert(23, dem(20, true));
    assert_eq!(dt::check_composition(&m), vec![]);
    // Standing alone, a Solar Power device may go without one.
    let mut alone = model(vec![ep(&[SOLAR], 0, vec![], vec![])]);
    alone.endpoints.insert(2, wired(1, vec![t(GRID)]));
    alone.endpoints.insert(3, sensor(1, AC, EXPORT, vec![]));
    assert_eq!(dt::check_composition(&alone), vec![]);
    // Both on one endpoint: flagged, and the battery's own parts are
    // still checked (here it lacks its second Power Source).
    let mut m = base();
    let top = m.endpoints.get_mut(&1).unwrap();
    top.device_types.push((SOLAR, 1));
    let v = dt::check_composition(&m);
    assert!(
        v.contains(&Violation::SharedEndpoint {
            device_type: BATTERY,
            other: SOLAR
        }),
        "{v:?}"
    );
    let battery_source = m
        .endpoints
        .iter()
        .find(|(_, e)| {
            e.tags
                .iter()
                .any(|t| t.namespace == BAT.0 && t.tag == BAT.1)
                && e.device_types.iter().any(|d| d.0 == POWER_SOURCE)
        })
        .map(|(n, _)| *n)
        .unwrap();
    m.endpoints.remove(&battery_source);
    let v = dt::check_composition(&m);
    assert!(
        v.contains(&Violation::PartCount {
            device_type: BATTERY,
            part: POWER_SOURCE,
            condition: None
        }),
        "{v:?}"
    );
}
