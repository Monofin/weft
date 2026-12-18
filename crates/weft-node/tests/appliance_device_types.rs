//! The appliance device types of Device Library 13 on endpoints built
//! from the node's own clusters: their clusters and elements, and how
//! refrigerators, ovens and cooktops are composed.

mod support;

use support::wire::*;
use weft_im::engine::model::Endpoint;
use weft_im::model::common::SemanticTag;
use weft_node::app::Device;
use weft_node::app::alarm as al;
use weft_node::app::fan_control as fc;
use weft_node::app::identify::{self as idf, IdentifyType};
use weft_node::app::laundry_dryer_controls as ld;
use weft_node::app::laundry_washer_controls as lw;
use weft_node::app::measurement::{self as ms, Measure};
use weft_node::app::microwave_oven_control as mw;
use weft_node::app::on_off::{self as oo, feature as oof};
use weft_node::app::operational_state as os;
use weft_node::app::scenes as sc;
use weft_node::app::temperature_control as tc;
use weft_node::app::thermostat as th;
use weft_node::app::ui_configuration as ui;
use weft_node::device_types::{self as dt, Violation};
use weft_node::runtime::ExposeError;
use weft_onboarding::CommissioningFlow;

const LAUNDRY_WASHER: u32 = 0x0073;
const REFRIGERATOR: u32 = 0x0070;
const ROOM_AIR_CONDITIONER: u32 = 0x0072;
const CABINET: u32 = 0x0071;
const DISHWASHER: u32 = 0x0075;
const LAUNDRY_DRYER: u32 = 0x007C;
const COOK_SURFACE: u32 = 0x0077;
const COOKTOP: u32 = 0x0078;
const OVEN: u32 = 0x007B;
const EXTRACTOR_HOOD: u32 = 0x007A;
const MICROWAVE_OVEN: u32 = 0x0079;

fn world() -> World {
    World::new(CommissioningFlow::Standard)
}

/// What exposing `d` as `types` under `parent`, with `conditions` and
/// `tags`, comes to: the endpoint, or the violations.
fn expose(
    w: &mut World,
    key: &[u8],
    d: Device,
    types: &[u32],
    parent: u16,
    conditions: &[&str],
    tags: &[(u8, u8)],
) -> Result<u16, Vec<Violation>> {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: types
            .iter()
            .map(|&t| (t, dt::lookup(t).unwrap().revision))
            .collect(),
        parent,
        ..Default::default()
    };
    e.conditions = conditions.iter().map(|c| c.to_string()).collect();
    e.tags = tags
        .iter()
        .map(|&(namespace, tag)| SemanticTag {
            mfg_code: None,
            namespace,
            tag,
            label: None,
        })
        .collect();
    e.clusters.extend(clusters);
    let now = w.now;
    match w.node.expose(key, e, now) {
        Ok(n) => Ok(n),
        Err(ExposeError::DeviceType(v)) => Err(v),
        Err(e) => panic!("{e:?}"),
    }
}

fn violations(d: Device, types: &[u32]) -> Vec<Violation> {
    let mut w = world();
    expose(&mut w, b"thing", d, types, 0, &[], &[])
        .err()
        .unwrap_or_default()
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

fn disallowed(device_type: u32, cluster: u32, name: &'static str) -> Violation {
    Violation::DisallowedElement {
        device_type,
        cluster,
        name,
    }
}

fn identify() -> idf::Config {
    idf::Config {
        identify_type: IdentifyType::VisibleIndicator,
        trigger_effect: false,
    }
}

fn on_off(features: u32) -> oo::Config {
    oo::Config { features, on: true }
}

fn op_state() -> os::Config {
    os::Config::new()
}

fn no_completion() -> os::Config {
    os::Config {
        completion_event: false,
        ..os::Config::new()
    }
}

fn washer_controls() -> lw::Config {
    lw::Config {
        spin: Some(lw::Spin {
            speeds: vec!["Off".into(), "Fast".into()],
            current: None,
        }),
        rinse: None,
        interlock: None,
    }
}

fn dryer_controls() -> ld::Config {
    ld::Config {
        supported: vec![ld::dryness::NORMAL],
        selected: None,
        interlock: None,
    }
}

fn levels() -> tc::Config {
    tc::Config::levels(&["Low", "High"])
}

fn number() -> tc::Config {
    tc::Config::number(5000, 25000, 18000)
}

// A laundry washer: Operational State with its completion event, the
// optional clusters beside it, and On/Off with DeadFrontBehavior.
// req: DEV-13.1.4-001, DEV-13.1.4-T001, DEV-13.1.4-T002, DEV-13.1.4-T004, DEV-13.1.4-T005, DEV-13.1.4-T006, DEV-13.1.6-T001, DEV-13.1.6-T004
#[test]
fn laundry_washer() {
    let full = || {
        Device::new()
            .with_identify(identify())
            .with_operational_state(op_state())
            .with_laundry_washer_controls(washer_controls())
            .with_temperature_control(levels())
    };
    assert_eq!(
        violations(full().with_on_off(on_off(oof::DF)), &[LAUNDRY_WASHER]),
        vec![]
    );
    assert_eq!(
        violations(full().with_on_off(on_off(0)), &[LAUNDRY_WASHER]),
        vec![element(LAUNDRY_WASHER, 0x0006, "DeadFrontBehavior")]
    );
    assert_eq!(
        violations(
            Device::new().with_laundry_washer_controls(washer_controls()),
            &[LAUNDRY_WASHER]
        ),
        vec![cluster(LAUNDRY_WASHER, 0x0060)]
    );
    assert_eq!(
        violations(
            Device::new().with_operational_state(no_completion()),
            &[LAUNDRY_WASHER]
        ),
        vec![element(LAUNDRY_WASHER, 0x0060, "OperationCompletion")]
    );
}

// A laundry dryer, the same way.
// req: DEV-13.6.4-001, DEV-13.6.4-T001, DEV-13.6.4-T003, DEV-13.6.4-T004, DEV-13.6.4-T005, DEV-13.6.4-T006, DEV-13.6.6-T001, DEV-13.6.6-T004
#[test]
fn laundry_dryer() {
    let full = Device::new()
        .with_identify(identify())
        .with_on_off(on_off(oof::DF))
        .with_operational_state(op_state())
        .with_laundry_dryer_controls(dryer_controls())
        .with_temperature_control(number());
    assert_eq!(violations(full, &[LAUNDRY_DRYER]), vec![]);
    assert_eq!(
        violations(
            Device::new()
                .with_on_off(on_off(0))
                .with_operational_state(no_completion()),
            &[LAUNDRY_DRYER]
        ),
        vec![
            element(LAUNDRY_DRYER, 0x0006, "DeadFrontBehavior"),
            element(LAUNDRY_DRYER, 0x0060, "OperationCompletion"),
        ]
    );
    assert_eq!(
        violations(Device::new(), &[LAUNDRY_DRYER]),
        vec![cluster(LAUNDRY_DRYER, 0x0060)]
    );
}

// A dishwasher with its alarm, temperature and On/Off.
// req: DEV-13.5.4-001, DEV-13.5.4-T001, DEV-13.5.4-T002, DEV-13.5.4-T003, DEV-13.5.4-T005, DEV-13.5.4-T006, DEV-13.5.6-T001, DEV-13.5.6-T004
#[test]
fn dishwasher() {
    let full = Device::new()
        .with_identify(identify())
        .with_on_off(on_off(oof::DF))
        .with_operational_state(op_state())
        .with_temperature_control(levels())
        .with_dishwasher_alarm(al::Config::dishwasher());
    assert_eq!(violations(full, &[DISHWASHER]), vec![]);
    assert_eq!(
        violations(
            Device::new()
                .with_on_off(on_off(0))
                .with_operational_state(no_completion()),
            &[DISHWASHER]
        ),
        vec![
            element(DISHWASHER, 0x0006, "DeadFrontBehavior"),
            element(DISHWASHER, 0x0060, "OperationCompletion"),
        ]
    );
    assert_eq!(
        violations(
            Device::new().with_dishwasher_alarm(al::Config::dishwasher()),
            &[DISHWASHER]
        ),
        vec![cluster(DISHWASHER, 0x0060)]
    );
}

// A room air conditioner: Identify, On/Off with DeadFrontBehavior and a
// Thermostat, the fan, the sensors, groups, scenes and the thermostat's
// user interface beside them.
// req: DEV-13.3.7-001, DEV-13.3.7-T001, DEV-13.3.7-T002, DEV-13.3.7-T003, DEV-13.3.7-T004, DEV-13.3.7-T007, DEV-13.3.7-T008, DEV-13.3.7-T009, DEV-13.3.7-T010, DEV-13.3.7-T011, DEV-13.3.9-T001
#[test]
fn room_air_conditioner() {
    let full = || {
        Device::new()
            .with_identify(identify())
            .with_thermostat(th::Config::heat_cool())
            .with_fan_control(fc::Config::new(2))
            .with_measurement(ms::Config::new(Measure::Temperature, None, None))
    };
    assert_eq!(
        violations(full().with_on_off(on_off(oof::DF)), &[ROOM_AIR_CONDITIONER]),
        vec![]
    );
    let everything = full()
        .with_on_off(on_off(oof::DF))
        .with_groups(false)
        .with_scenes(sc::Config::default())
        .with_ui_configuration(ui::Config::default())
        .with_measurement(ms::Config::new(Measure::RelativeHumidity, None, None));
    assert_eq!(violations(everything, &[ROOM_AIR_CONDITIONER]), vec![]);
    assert_eq!(
        violations(full().with_on_off(on_off(0)), &[ROOM_AIR_CONDITIONER]),
        vec![element(ROOM_AIR_CONDITIONER, 0x0006, "DeadFrontBehavior")]
    );
    assert_eq!(
        violations(Device::new(), &[ROOM_AIR_CONDITIONER]),
        vec![
            cluster(ROOM_AIR_CONDITIONER, 0x0003),
            cluster(ROOM_AIR_CONDITIONER, 0x0006),
            cluster(ROOM_AIR_CONDITIONER, 0x0201),
        ]
    );
}

// An extractor hood: Fan Control, without rocking, wind or airflow
// direction.
// req: DEV-13.10.5-001, DEV-13.10.5-T001, DEV-13.10.5-T004, DEV-13.10.6-T001, DEV-13.10.6-T002, DEV-13.10.6-T003
#[test]
fn extractor_hood() {
    assert_eq!(
        violations(
            Device::new()
                .with_identify(identify())
                .with_fan_control(fc::Config::new(2)),
            &[EXTRACTOR_HOOD]
        ),
        vec![]
    );
    assert_eq!(
        violations(Device::new(), &[EXTRACTOR_HOOD]),
        vec![cluster(EXTRACTOR_HOOD, 0x0202)]
    );
    let fan = fc::Config {
        rock: Some(fc::rock::LEFT_RIGHT),
        wind: Some(fc::wind::SLEEP),
        airflow_direction: true,
        ..fc::Config::new(2)
    };
    assert_eq!(
        violations(Device::new().with_fan_control(fan), &[EXTRACTOR_HOOD]),
        vec![
            disallowed(EXTRACTOR_HOOD, 0x0202, "Rocking"),
            disallowed(EXTRACTOR_HOOD, 0x0202, "Wind"),
            disallowed(EXTRACTOR_HOOD, 0x0202, "AirflowDirection"),
        ]
    );
}

// A microwave oven: Operational State with CountdownTime and the
// completion event, Microwave Oven Control, and the Microwave Oven Mode
// cluster, which this endpoint lacks; Identify and a fan beside them, the
// fan without wind or airflow direction.
// req: DEV-13.11.6-001, DEV-13.11.6-T001, DEV-13.11.6-T002, DEV-13.11.6-T003, DEV-13.11.6-T004, DEV-13.11.6-T005, DEV-13.11.7-T001, DEV-13.11.7-T002, DEV-13.11.7-T003, DEV-13.11.7-T004
#[test]
fn microwave_oven() {
    let mut c = op_state();
    c.countdown = false;
    c.completion_event = false;
    let fan = fc::Config {
        wind: Some(fc::wind::SLEEP),
        ..fc::Config::new(2)
    };
    assert_eq!(
        violations(
            Device::new()
                .with_operational_state(c)
                .with_microwave_oven_control(mw::Config::new(600))
                .with_fan_control(fan),
            &[MICROWAVE_OVEN]
        ),
        vec![
            cluster(MICROWAVE_OVEN, 0x005E),
            element(MICROWAVE_OVEN, 0x0060, "CountdownTime"),
            element(MICROWAVE_OVEN, 0x0060, "OperationCompletion"),
            disallowed(MICROWAVE_OVEN, 0x0202, "Wind"),
        ]
    );
    // Everything else in order: only the mode cluster is missing.
    assert_eq!(
        violations(
            Device::new()
                .with_identify(identify())
                .with_operational_state(op_state())
                .with_microwave_oven_control(mw::Config::new(600))
                .with_fan_control(fc::Config::new(2)),
            &[MICROWAVE_OVEN]
        ),
        vec![cluster(MICROWAVE_OVEN, 0x005E)]
    );
    let fan = fc::Config {
        airflow_direction: true,
        ..fc::Config::new(2)
    };
    assert_eq!(
        violations(
            Device::new()
                .with_operational_state(op_state())
                .with_microwave_oven_control(mw::Config::new(600))
                .with_fan_control(fan),
            &[MICROWAVE_OVEN]
        ),
        vec![
            cluster(MICROWAVE_OVEN, 0x005E),
            disallowed(MICROWAVE_OVEN, 0x0202, "AirflowDirection"),
        ]
    );
    assert_eq!(
        violations(Device::new(), &[MICROWAVE_OVEN]),
        vec![
            cluster(MICROWAVE_OVEN, 0x0060),
            cluster(MICROWAVE_OVEN, 0x005E),
            cluster(MICROWAVE_OVEN, 0x005F),
        ]
    );
}

fn cabinet(tc: tc::Config) -> Device {
    Device::new()
        .with_temperature_control(tc)
        .with_measurement(ms::Config::new(Measure::Temperature, None, None))
}

fn oven_cabinet() -> Device {
    cabinet(number()).with_oven_cavity_operational_state(os::Config::oven_cavity())
}

// A refrigerator of cooling cabinets: each cabinet a Temperature
// Controlled Cabinet with temperatures in degrees, one condition at
// most, only below another device type; several of them tagged from the
// Common or Refrigerator namespaces; one cooling cabinet at least.
// req: DEV-13.2.6-001, DEV-13.2.6-002, DEV-13.2.6-003, DEV-13.2.7-T001, DEV-13.2.7-T003, DEV-13.4.3-001, DEV-13.4.3-002, DEV-13.4.4-001, DEV-13.4.4-T001, DEV-13.4.4-T002, DEV-13.4.5-T008, DEV-13.4.5-T009
#[test]
fn refrigerator() {
    let mut w = world();
    let fridge = Device::new()
        .with_identify(identify())
        .with_refrigerator_alarm(al::Config::refrigerator());
    let f = expose(&mut w, b"fridge", fridge, &[REFRIGERATOR], 0, &[], &[]).unwrap();
    // No cabinet yet.
    assert_eq!(
        dt::check_composition(&w.node.engine.model),
        vec![Violation::PartCount {
            device_type: REFRIGERATOR,
            part: CABINET,
            condition: Some("Cooler"),
        }]
    );
    // A cabinet not below another device type, with both conditions.
    assert_eq!(
        expose(
            &mut w,
            b"loose",
            cabinet(number()),
            &[CABINET],
            0,
            &["Cooler", "Heater"],
            &[]
        ),
        Err(vec![
            Violation::ExclusiveConditions {
                device_type: CABINET
            },
            Violation::NotComposed {
                device_type: CABINET
            },
        ])
        .map(|_: u16| 0)
    );
    // Levels are not for a cabinet.
    assert_eq!(
        expose(
            &mut w,
            b"levels",
            cabinet(levels()),
            &[CABINET],
            f,
            &["Cooler"],
            &[]
        ),
        Err(vec![
            element(CABINET, 0x0056, "TemperatureNumber"),
            disallowed(CABINET, 0x0056, "TemperatureLevel"),
        ])
        .map(|_: u16| 0)
    );
    let fridge_cabinet = expose(
        &mut w,
        b"fridge cabinet",
        cabinet(number()),
        &[CABINET],
        f,
        &["Cooler"],
        &[],
    );
    assert!(fridge_cabinet.is_ok());
    assert_eq!(dt::check_composition(&w.node.engine.model), vec![]);
    // A second cabinet: both need a tag to tell them apart, and the
    // first has none.
    let freezer = &[(0x41, 0x01)];
    assert_eq!(
        expose(
            &mut w,
            b"freezer",
            cabinet(number()),
            &[CABINET],
            f,
            &["Cooler"],
            freezer
        ),
        Err(vec![Violation::PartTag {
            device_type: REFRIGERATOR,
            part: CABINET
        }])
        .map(|_: u16| 0)
    );
}

// Two tagged cabinets in a refrigerator: the Refrigerator namespace and
// a Common one.
// req: DEV-13.2.6-002, DEV-13.2.6-003
#[test]
fn refrigerator_with_tagged_cabinets() {
    let mut w = world();
    let f = expose(
        &mut w,
        b"fridge",
        Device::new(),
        &[REFRIGERATOR],
        0,
        &[],
        &[],
    )
    .unwrap();
    for (key, tag) in [(&b"top"[..], (0x08, 0x02)), (b"freezer", (0x41, 0x01))] {
        assert!(
            expose(
                &mut w,
                key,
                cabinet(number()),
                &[CABINET],
                f,
                &["Cooler"],
                &[tag]
            )
            .is_ok()
        );
    }
    assert_eq!(dt::check_composition(&w.node.engine.model), vec![]);
}

// An oven of heating cabinets, each with Oven Cavity Operational State
// and its completion event; several cabinets tagged by position; one
// heating cabinet at least; one cooktop at most.
// req: DEV-13.9.6-001, DEV-13.9.6-002, DEV-13.9.6-003, DEV-13.9.7-T001, DEV-13.4.4-T005, DEV-13.4.5-T007
#[test]
fn oven() {
    let mut w = world();
    let o = expose(
        &mut w,
        b"oven",
        Device::new().with_identify(identify()),
        &[OVEN],
        0,
        &[],
        &[],
    )
    .unwrap();
    assert_eq!(
        dt::check_composition(&w.node.engine.model),
        vec![Violation::PartCount {
            device_type: OVEN,
            part: CABINET,
            condition: Some("Heater"),
        }]
    );
    let quiet = cabinet(number()).with_oven_cavity_operational_state(os::Config {
        completion_event: false,
        ..os::Config::oven_cavity()
    });
    assert_eq!(
        expose(&mut w, b"quiet", quiet, &[CABINET], o, &["Heater"], &[]),
        Err(vec![element(CABINET, 0x0048, "OperationCompletion")]).map(|_: u16| 0)
    );
    let top = [(0x08, 0x02)];
    let bottom = [(0x08, 0x03)];
    assert!(
        expose(
            &mut w,
            b"top",
            oven_cabinet(),
            &[CABINET],
            o,
            &["Heater"],
            &top
        )
        .is_ok()
    );
    assert_eq!(dt::check_composition(&w.node.engine.model), vec![]);
    // A second cabinet without a position tag (which also leaves the
    // duplicate without the TagList the base device type asks for).
    assert_eq!(
        expose(
            &mut w,
            b"bare",
            oven_cabinet(),
            &[CABINET],
            o,
            &["Heater"],
            &[]
        ),
        Err(vec![
            element(0, 0x001D, "TagList"),
            Violation::PartTag {
                device_type: OVEN,
                part: CABINET
            }
        ])
        .map(|_: u16| 0)
    );
    assert!(
        expose(
            &mut w,
            b"bottom",
            oven_cabinet(),
            &[CABINET],
            o,
            &["Heater"],
            &bottom
        )
        .is_ok()
    );
    // One cooktop, not two.
    let hob = || Device::new().with_on_off(on_off(oof::OFFONLY));
    assert!(expose(&mut w, b"hob", hob(), &[COOKTOP], o, &[], &[]).is_ok());
    assert_eq!(
        expose(&mut w, b"hob 2", hob(), &[COOKTOP], o, &[], &[]),
        Err(vec![
            element(0, 0x001D, "TagList"),
            Violation::PartCount {
                device_type: OVEN,
                part: COOKTOP,
                condition: None
            }
        ])
        .map(|_: u16| 0)
    );
}

// A cooktop with On/Off OffOnly, and its cook surfaces: each only below
// another device type, with temperature levels or a temperature sensor,
// On/Off OffOnly, and tags from the Common namespaces when several.
// req: DEV-13.7-001, DEV-13.7.4-001, DEV-13.7.4-T001, DEV-13.7.4-T002, DEV-13.7.4-T003, DEV-13.7.6-T001, DEV-13.7.6-T002, DEV-13.7.6-T003, DEV-13.8.4-001, DEV-13.8.4-002, DEV-13.8.4-003, DEV-13.8.5-001, DEV-13.8.5-T001, DEV-13.8.5-T002, DEV-13.8.7-T001
#[test]
fn cooktop_and_cook_surfaces() {
    let mut w = world();
    assert_eq!(
        expose(
            &mut w,
            b"plain",
            Device::new().with_on_off(on_off(0)),
            &[COOKTOP],
            0,
            &[],
            &[]
        ),
        Err(vec![element(COOKTOP, 0x0006, "OffOnly")]).map(|_: u16| 0)
    );
    assert_eq!(
        expose(&mut w, b"none", Device::new(), &[COOKTOP], 0, &[], &[]),
        Err(vec![cluster(COOKTOP, 0x0006)]).map(|_: u16| 0)
    );
    let top = expose(
        &mut w,
        b"cooktop",
        Device::new()
            .with_identify(identify())
            .with_on_off(on_off(oof::OFFONLY)),
        &[COOKTOP],
        0,
        &[],
        &[],
    )
    .unwrap();
    let surface = || {
        Device::new()
            .with_on_off(on_off(oof::OFFONLY))
            .with_temperature_control(levels())
    };
    // Not below another device type.
    assert_eq!(
        expose(&mut w, b"alone", surface(), &[COOK_SURFACE], 0, &[], &[]),
        Err(vec![Violation::NotComposed {
            device_type: COOK_SURFACE
        }])
        .map(|_: u16| 0)
    );
    // Neither temperature cluster; a temperature in degrees; On/Off
    // without OffOnly.
    assert_eq!(
        expose(
            &mut w,
            b"bare",
            Device::new().with_on_off(on_off(0)),
            &[COOK_SURFACE],
            top,
            &[],
            &[]
        ),
        Err(vec![
            Violation::ClusterChoice {
                device_type: COOK_SURFACE,
                set: 'a'
            },
            element(COOK_SURFACE, 0x0006, "OffOnly"),
        ])
        .map(|_: u16| 0)
    );
    assert_eq!(
        expose(
            &mut w,
            b"degrees",
            Device::new().with_temperature_control(number()),
            &[COOK_SURFACE],
            top,
            &[],
            &[]
        ),
        Err(vec![
            element(COOK_SURFACE, 0x0056, "TemperatureLevel"),
            disallowed(COOK_SURFACE, 0x0056, "TemperatureNumber"),
        ])
        .map(|_: u16| 0)
    );
    let left = [(0x08, 0x00)];
    let right = [(0x08, 0x01)];
    assert!(expose(&mut w, b"left", surface(), &[COOK_SURFACE], top, &[], &left).is_ok());
    let sensor = Device::new().with_measurement(ms::Config::new(Measure::Temperature, None, None));
    assert_eq!(
        expose(&mut w, b"untagged", sensor, &[COOK_SURFACE], top, &[], &[]),
        Err(vec![
            element(0, 0x001D, "TagList"),
            Violation::PartTag {
                device_type: COOKTOP,
                part: COOK_SURFACE
            }
        ])
        .map(|_: u16| 0)
    );
    assert!(
        expose(
            &mut w,
            b"right",
            surface(),
            &[COOK_SURFACE],
            top,
            &[],
            &right
        )
        .is_ok()
    );
}
