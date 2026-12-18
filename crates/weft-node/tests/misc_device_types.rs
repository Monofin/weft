//! The remaining device types of the Device Library: the mounted load
//! controls (DEV 5.3, 5.4), the irrigation system (DEV 5.7), the switches
//! and controllers that are clients only (DEV 6.1 to 6.4, 8.4, 9.4), the
//! parts of a closure and of the appliances that list a light (DEV 8.5.4,
//! 13.10.4, 13.11.5), and the appliance device types with their mode
//! clusters and "dead front" (DEV 13).

mod support;

use support::NODE;
use support::wire::*;
use weft_im::engine::model::Endpoint;
use weft_im::model::cluster::InstanceConfig;
use weft_im::model::common::SemanticTag;
use weft_node::app::Device;
use weft_node::app::fan_control as fc;
use weft_node::app::identify::{self as idf, IdentifyType};
use weft_node::app::laundry_dryer_controls as ld;
use weft_node::app::laundry_washer_controls as lw;
use weft_node::app::level as lvl;
use weft_node::app::measurement::{self as ms, Measure};
use weft_node::app::microwave_oven_control as mw;
use weft_node::app::mode_base::{self as mb, ModeOption as Mode};
use weft_node::app::on_off::{self as oo, feature as oof};
use weft_node::app::operational_state as os;
use weft_node::app::resource_monitoring as rm;
use weft_node::app::scenes as sc;
use weft_node::app::temperature_control as tc;
use weft_node::app::valve as vv;
use weft_node::clusters::binding::{self, BindingServer, BindingTable};
use weft_node::device_types::{self as dt, Violation};
use weft_node::runtime::ExposeError;
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

const ON_OFF_PLUG_IN_UNIT: u32 = 0x010A;
const DIMMABLE_PLUG_IN_UNIT: u32 = 0x010B;
const MOUNTED_ON_OFF: u32 = 0x010F;
const MOUNTED_DIMMABLE: u32 = 0x0110;
const IRRIGATION: u32 = 0x0040;
const WATER_VALVE: u32 = 0x0042;
const ON_OFF_LIGHT_SWITCH: u32 = 0x0103;
const DIMMER_SWITCH: u32 = 0x0104;
const COLOR_DIMMER_SWITCH: u32 = 0x0105;
const CONTROL_BRIDGE: u32 = 0x0840;
const WINDOW_COVERING_CONTROLLER: u32 = 0x0203;
const THERMOSTAT_CONTROLLER: u32 = 0x030A;
const ON_OFF_LIGHT: u32 = 0x0100;
const DIMMABLE_LIGHT: u32 = 0x0101;
const CLOSURE: u32 = 0x0230;
const DOOR_LOCK: u32 = 0x000A;
const LAUNDRY_WASHER: u32 = 0x0073;
const REFRIGERATOR: u32 = 0x0070;
const CABINET: u32 = 0x0071;
const DISHWASHER: u32 = 0x0075;
const LAUNDRY_DRYER: u32 = 0x007C;
const OVEN: u32 = 0x007B;
const COOK_SURFACE: u32 = 0x0077;
const COOKTOP: u32 = 0x0078;
const EXTRACTOR_HOOD: u32 = 0x007A;
const MICROWAVE_OVEN: u32 = 0x0079;

fn world() -> World {
    World::new(CommissioningFlow::Standard)
}

/// An endpoint to expose: its device types, parent, conditions, tags and
/// client clusters (with a Binding for them, Device Library 1.1.7).
#[derive(Default)]
struct Ep<'a> {
    types: &'a [u32],
    parent: u16,
    conditions: &'a [&'a str],
    tags: &'a [(u8, u8)],
    clients: &'a [u32],
}

fn expose(w: &mut World, key: &[u8], d: Device, ep: Ep<'_>) -> Result<u16, Vec<Violation>> {
    let (_, mut clusters) = w.node.device(d).unwrap();
    if !ep.clients.is_empty() {
        let server = BindingServer::new(
            BindingTable::default(),
            ep.clients.iter().copied().collect(),
            3,
            9,
        );
        let b = weft_node::clusters::cluster(&binding::DEF, &InstanceConfig::default(), server)
            .unwrap();
        clusters.push((binding::ID, b));
    }
    let mut e = Endpoint {
        device_types: ep
            .types
            .iter()
            .map(|&t| (t, dt::lookup(t).unwrap().revision))
            .collect(),
        parent: ep.parent,
        ..Default::default()
    };
    e.conditions = ep.conditions.iter().map(|c| c.to_string()).collect();
    e.tags = ep
        .tags
        .iter()
        .map(|&(namespace, tag)| SemanticTag {
            mfg_code: None,
            namespace,
            tag,
            label: None,
        })
        .collect();
    e.clusters.extend(clusters);
    e.client_clusters.extend(ep.clients.iter().copied());
    let now = w.now;
    match w.node.expose(key, e, now) {
        Ok(n) => Ok(n),
        Err(ExposeError::DeviceType(v)) => Err(v),
        Err(e) => panic!("{e:?}"),
    }
}

fn violations(d: Device, types: &[u32]) -> Vec<Violation> {
    violations_with(d, types, &[])
}

fn violations_with(d: Device, types: &[u32], clients: &[u32]) -> Vec<Violation> {
    let mut w = world();
    let ep = Ep {
        types,
        clients,
        ..Default::default()
    };
    expose(&mut w, b"thing", d, ep).err().unwrap_or_default()
}

fn cluster(device_type: u32, cluster: u32) -> Violation {
    Violation::Cluster {
        device_type,
        cluster,
        server: true,
    }
}

fn client(device_type: u32, cluster: u32) -> Violation {
    Violation::Cluster {
        device_type,
        cluster,
        server: false,
    }
}

fn element(device_type: u32, cluster: u32, name: &'static str) -> Violation {
    Violation::Element {
        device_type,
        cluster,
        name,
    }
}

fn constraint(device_type: u32, name: &'static str) -> Violation {
    Violation::Constraint {
        device_type,
        cluster: 0x0008,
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

fn identify(t: IdentifyType, trigger_effect: bool) -> idf::Config {
    idf::Config {
        identify_type: t,
        trigger_effect,
    }
}

/// A mounted on/off control: Identify with TriggerEffect, Groups, On/Off
/// with Lighting and Scenes Management.
fn mounted_on_off() -> Device {
    Device::new()
        .with_identify(identify(IdentifyType::LightOutput, true))
        .with_groups(true)
        .with_on_off(oo::Config {
            features: oof::LT,
            on: false,
        })
        .with_scenes(sc::Config::default())
}

// The mounted on/off control: the on/off plug's clusters and elements;
// Level Control optional, held to 1 to 254 with OnOff and Lighting. It
// may list the plug it is a superset of beside it, never the plug alone
// with the superset's requirements unmet.
// req: DEV-5.3-001, DEV-5.3.5-001, DEV-5.3.5-002, DEV-5.3.5-T001, DEV-5.3.5-T002, DEV-5.3.5-T003, DEV-5.3.5-T004, DEV-5.3.5-T005, DEV-5.3.5-T006, DEV-5.3.6-T001, DEV-5.3.6-T002, DEV-5.3.6-T003, DEV-5.3.6-T004, DEV-5.3.6-T005, DEV-5.3.6-T006, DEV-5.3.6-T007, DEV-5.3.6-T008
#[test]
fn mounted_on_off_control() {
    let t = MOUNTED_ON_OFF;
    assert_eq!(violations(mounted_on_off(), &[t]), vec![]);
    assert_eq!(
        violations(mounted_on_off(), &[t, ON_OFF_PLUG_IN_UNIT]),
        vec![]
    );
    assert_eq!(violations_with(mounted_on_off(), &[t], &[0x0406]), vec![]);
    assert!(dt::is_superset(t, ON_OFF_PLUG_IN_UNIT));
    let bare = Device::new()
        .with_identify(identify(IdentifyType::LightOutput, false))
        .with_on_off(oo::Config {
            features: 0,
            on: false,
        });
    assert_eq!(
        violations(bare, &[t]),
        vec![
            cluster(t, 0x0004),
            cluster(t, 0x0062),
            element(t, 0x0003, "TriggerEffect"),
            element(t, 0x0006, "Lighting"),
        ]
    );
    let no_copy = Device::new()
        .with_identify(identify(IdentifyType::LightOutput, true))
        .with_groups(true)
        .with_on_off(oo::Config {
            features: oof::LT,
            on: false,
        })
        .with_scenes(sc::Config {
            copy_scene: false,
            ..Default::default()
        });
    assert_eq!(
        violations(no_copy, &[t]),
        vec![element(t, 0x0062, "CopyScene")]
    );
    let level = |min, features| {
        mounted_on_off().with_level(lvl::Config {
            features,
            min,
            max: 254,
            level: Some(100),
            transitions: false,
        })
    };
    assert_eq!(
        violations(level(0, lvl::feature::OO), &[t]),
        vec![
            element(t, 0x0008, "Lighting"),
            constraint(t, "CurrentLevel"),
            constraint(t, "MinLevel"),
        ]
    );
    assert_eq!(
        violations(level(1, lvl::feature::OO | lvl::feature::LT), &[t]),
        vec![]
    );
    let narrow = mounted_on_off().with_level(lvl::Config {
        features: lvl::feature::OO,
        max: 200,
        level: Some(100),
        ..lvl::Config::light()
    });
    assert_eq!(
        violations(narrow, &[t]),
        vec![element(t, 0x0008, "Lighting"), constraint(t, "MaxLevel")]
    );
}

// The mounted dimmable load control needs Level Control, and may list
// the dimmable plug it is a superset of.
// req: DEV-5.4-001, DEV-5.4.5-001, DEV-5.4.5-T001, DEV-5.4.5-T002, DEV-5.4.5-T003, DEV-5.4.5-T004, DEV-5.4.5-T005, DEV-5.4.5-T006, DEV-5.4.6-T001, DEV-5.4.6-T002, DEV-5.4.6-T003, DEV-5.4.6-T004, DEV-5.4.6-T005, DEV-5.4.6-T006, DEV-5.4.6-T007, DEV-5.4.6-T008
#[test]
fn mounted_dimmable_load_control() {
    let t = MOUNTED_DIMMABLE;
    let dimmer = || mounted_on_off().with_level(lvl::Config::light());
    assert_eq!(violations(dimmer(), &[t]), vec![]);
    assert_eq!(violations(dimmer(), &[t, DIMMABLE_PLUG_IN_UNIT]), vec![]);
    assert_eq!(violations_with(dimmer(), &[t], &[0x0406]), vec![]);
    assert!(dt::is_superset(t, DIMMABLE_PLUG_IN_UNIT));
    assert_eq!(violations(mounted_on_off(), &[t]), vec![cluster(t, 0x0008)]);
    let bare = Device::new()
        .with_identify(identify(IdentifyType::LightOutput, false))
        .with_on_off(oo::Config {
            features: 0,
            on: false,
        })
        .with_level(lvl::Config {
            features: lvl::feature::OO,
            min: 0,
            max: 254,
            level: Some(100),
            transitions: false,
        });
    assert_eq!(
        violations(bare, &[t]),
        vec![
            cluster(t, 0x0004),
            cluster(t, 0x0062),
            element(t, 0x0003, "TriggerEffect"),
            element(t, 0x0006, "Lighting"),
            element(t, 0x0008, "Lighting"),
            constraint(t, "CurrentLevel"),
            constraint(t, "MinLevel"),
        ]
    );
}

// Level Control on a mounted on/off control: its commands are accepted
// and move CurrentLevel; the "with on/off" ones switch the load, the
// others leave it as it is.
// req: DEV-5.3.5-003, DEV-5.3.5-004
#[test]
fn level_commands_on_a_mounted_on_off_control() {
    use support::*;
    let mut w = world();
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let d = mounted_on_off().with_level(lvl::Config::light());
    let ep = Ep {
        types: &[MOUNTED_ON_OFF],
        ..Default::default()
    };
    let n = expose(&mut w, b"switch", d, ep).unwrap();
    let go = |level| fields(&[(0, u(level)), (1, u(0)), (2, u(0)), (3, u(0))]);
    let run = |w: &mut World, cl, command, f| {
        let r = w
            .invoke_at(a, c, n, cl, command, f, None)
            .expect("a response");
        assert_eq!(status(&r), weft_im::StatusIB::SUCCESS);
        w.advance(std::time::Duration::from_millis(10));
    };
    run(&mut w, oo::ID, oo::cmd::ON, fields(&[]));
    // A plain level command moves CurrentLevel and leaves the load on.
    run(&mut w, lvl::ID, lvl::cmd::MOVE_TO_LEVEL, go(50));
    assert_eq!(w.read_at(a, c, n, lvl::ID, 0), Ok(u(50)));
    assert_eq!(w.read_at(a, c, n, oo::ID, 0), Ok(Value::Bool(true)));
    run(&mut w, oo::ID, oo::cmd::OFF, fields(&[]));
    assert_eq!(w.read_at(a, c, n, oo::ID, 0), Ok(Value::Bool(false)));
    // A "with on/off" one switches it.
    run(&mut w, lvl::ID, lvl::cmd::MOVE_TO_LEVEL_WITH_ON_OFF, go(80));
    assert_eq!(w.read_at(a, c, n, lvl::ID, 0), Ok(u(80)));
    assert_eq!(w.read_at(a, c, n, oo::ID, 0), Ok(Value::Bool(true)));
}

fn valve() -> Device {
    Device::new()
        .with_identify(identify(IdentifyType::None, false))
        .with_valve(vv::Config::new())
}

// An irrigation system: Identify, Operational State and Flow Measurement
// optional, made of one Water Valve or more, each tagged from the Common
// namespaces when there are several. Its Operational State gives the
// time left of an open valve, and its flow the total through the system.
// req: DEV-5.7.5-001, DEV-5.7.5-002, DEV-5.7.6-001, DEV-5.7.6-T001, DEV-5.7.6-T002, DEV-5.7.6-T003, DEV-5.7.6-T004, DEV-5.7.6.2-001, DEV-5.7.6.3-001
#[test]
fn irrigation_system() {
    use support::*;
    let mut w = world();
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let system = Device::new()
        .with_identify(identify(IdentifyType::None, false))
        .with_operational_state(os::Config::new())
        .with_measurement(ms::Config::new(Measure::Flow, None, None));
    let ep = Ep {
        types: &[IRRIGATION],
        clients: &[0x0404],
        ..Default::default()
    };
    let s = expose(&mut w, b"system", system, ep).unwrap();
    let node = dt::node_conditions(&w.node.engine.model, &[]);
    assert_eq!(
        dt::check_parts(&w.node.engine.model, s, &node),
        vec![Violation::Parts {
            device_type: IRRIGATION,
            any_of: &[WATER_VALVE],
        }]
    );
    let zone = |tag| [(0x08, tag)];
    let front = zone(0x00);
    let ep = Ep {
        types: &[WATER_VALVE],
        parent: s,
        tags: &front,
        ..Default::default()
    };
    assert!(expose(&mut w, b"front", valve(), ep).is_ok());
    assert_eq!(dt::check_parts(&w.node.engine.model, s, &node), vec![]);
    // A second valve with no tag to tell the zones apart.
    let ep = Ep {
        types: &[WATER_VALVE],
        parent: s,
        ..Default::default()
    };
    let refused = expose(&mut w, b"back", valve(), ep).unwrap_err();
    assert!(refused.contains(&Violation::PartTag {
        device_type: IRRIGATION,
        part: WATER_VALVE
    }));
    let back = zone(0x01);
    let ep = Ep {
        types: &[WATER_VALVE],
        parent: s,
        tags: &back,
        ..Default::default()
    };
    assert!(expose(&mut w, b"back", valve(), ep).is_ok());
    // A bare system is still one.
    assert_eq!(violations(Device::new(), &[IRRIGATION]), vec![]);
    // The time left of the open valve, and the flow of the whole system.
    let now = w.now;
    w.node
        .report_attribute(b"system", os::ID, os::attr::OPERATIONAL_STATE, u(1), now)
        .unwrap();
    w.node
        .report_attribute(b"system", os::ID, os::attr::COUNTDOWN_TIME, u(600), now)
        .unwrap();
    w.node
        .report_attribute(
            b"system",
            ms::id::FLOW,
            ms::attr::MEASURED_VALUE,
            u(42),
            now,
        )
        .unwrap();
    w.pump();
    assert_eq!(
        w.read_at(a, c, s, os::ID, os::attr::COUNTDOWN_TIME),
        Ok(u(600))
    );
    assert_eq!(
        w.read_at(a, c, s, ms::id::FLOW, ms::attr::MEASURED_VALUE),
        Ok(u(42))
    );
}

fn identified() -> Device {
    Device::new().with_identify(identify(IdentifyType::VisibleIndicator, false))
}

// The light switches and the control bridge: Identify served and used,
// and the clients of the lights they control.
// req: DEV-6.1.5-001, DEV-6.1.5-T001, DEV-6.1.5-T002, DEV-6.1.5-T003, DEV-6.1.5-T004, DEV-6.1.5-T005, DEV-6.2.5-001, DEV-6.2.5-T001, DEV-6.2.5-T002, DEV-6.2.5-T003, DEV-6.2.5-T004, DEV-6.2.5-T005, DEV-6.2.5-T006, DEV-6.3.5-001, DEV-6.3.5-T001, DEV-6.3.5-T002, DEV-6.3.5-T003, DEV-6.3.5-T004, DEV-6.3.5-T005, DEV-6.3.5-T006, DEV-6.3.5-T007, DEV-6.4.5-001, DEV-6.4.5-T001, DEV-6.4.5-T002, DEV-6.4.5-T003, DEV-6.4.5-T004, DEV-6.4.5-T005, DEV-6.4.5-T006, DEV-6.4.5-T007, DEV-6.4.5-T008, DEV-6.4.5-T009
#[test]
fn switches_and_the_control_bridge() {
    let cases: [(u32, &[u32]); 4] = [
        (ON_OFF_LIGHT_SWITCH, &[0x0003, 0x0006]),
        (DIMMER_SWITCH, &[0x0003, 0x0006, 0x0008]),
        (COLOR_DIMMER_SWITCH, &[0x0003, 0x0006, 0x0008, 0x0300]),
        (
            CONTROL_BRIDGE,
            &[0x0003, 0x0004, 0x0006, 0x0008, 0x0062, 0x0300],
        ),
    ];
    for (t, needed) in cases {
        assert_eq!(
            violations_with(identified(), &[t], needed),
            vec![],
            "{t:#x}"
        );
        let mut all = needed.to_vec();
        all.extend([0x0004, 0x0062]);
        if t == CONTROL_BRIDGE {
            all.extend([0x0400, 0x0406]);
        }
        all.sort();
        all.dedup();
        assert_eq!(violations_with(identified(), &[t], &all), vec![], "{t:#x}");
        // Each client it needs, missing in turn.
        for &missing in needed {
            let some: Vec<u32> = needed.iter().copied().filter(|c| *c != missing).collect();
            assert_eq!(
                violations_with(identified(), &[t], &some),
                vec![client(t, missing)],
                "{t:#x} without {missing:#x}"
            );
        }
        // Without the Identify server.
        assert_eq!(
            violations_with(Device::new(), &[t], needed),
            vec![cluster(t, 0x0003)]
        );
    }
    // Each switch is a superset of the one before.
    assert!(dt::is_superset(DIMMER_SWITCH, ON_OFF_LIGHT_SWITCH));
    assert!(dt::is_superset(COLOR_DIMMER_SWITCH, ON_OFF_LIGHT_SWITCH));
    assert_eq!(
        violations_with(
            identified(),
            &[COLOR_DIMMER_SWITCH, DIMMER_SWITCH, ON_OFF_LIGHT_SWITCH],
            &[0x0003, 0x0006, 0x0008, 0x0300]
        ),
        vec![]
    );
}

// The window covering and thermostat controllers: clients of the
// cluster they control; the window covering controller of an always
// active node also uses Groups.
// req: DEV-8.4.5-001, DEV-8.4.5-T001, DEV-8.4.5-T002, DEV-8.4.5-T003, DEV-8.4.5-T004, DEV-9.4.5-001, DEV-9.4.5-T001, DEV-9.4.5-T002, DEV-9.4.5-T003, DEV-9.4.5-T004
#[test]
fn controllers() {
    let wc = WINDOW_COVERING_CONTROLLER;
    assert_eq!(
        violations_with(Device::new(), &[wc], &[0x0004, 0x0102]),
        vec![]
    );
    assert_eq!(
        violations_with(identified(), &[wc], &[0x0003, 0x0004, 0x0102]),
        vec![]
    );
    assert_eq!(
        violations_with(Device::new(), &[wc], &[0x0102]),
        vec![client(wc, 0x0004)]
    );
    assert_eq!(
        violations_with(Device::new(), &[wc], &[0x0004]),
        vec![client(wc, 0x0102)]
    );
    let th = THERMOSTAT_CONTROLLER;
    assert_eq!(violations_with(Device::new(), &[th], &[0x0201]), vec![]);
    assert_eq!(
        violations_with(Device::new(), &[th], &[0x0003, 0x0004, 0x0062, 0x0201]),
        vec![]
    );
    assert_eq!(
        violations_with(Device::new(), &[th], &[0x0003]),
        vec![client(th, 0x0201)]
    );
}

fn light(level: bool) -> Device {
    let d = mounted_on_off();
    if level {
        d.with_level(lvl::Config::light())
    } else {
        d
    }
}

// The parts of a closure: a door lock, lights (an On/Off Light or a
// superset of it) and panels; several lights of one kind need their
// tags, and each light stays within its own device type's rules. The
// extractor hood and the microwave oven take lights the same way.
// req: DEV-8.5.4-001, DEV-8.5.4-002, DEV-13.10.4-001, DEV-13.11.5-001
#[test]
fn lights_in_compositions() {
    use weft_node::app::closure_control as clc;
    let mut w = world();
    let closure = Device::new()
        .with_identify(identify(IdentifyType::None, false))
        .with_closure_control(clc::Config::new(clc::feature::PS));
    let window = [(0x44, 0x00)];
    let ep = Ep {
        types: &[CLOSURE],
        tags: &window,
        ..Default::default()
    };
    let c = expose(&mut w, b"window", closure, ep).unwrap();
    let ep = Ep {
        types: &[ON_OFF_LIGHT],
        parent: c,
        tags: &[(0x08, 0x00)],
        ..Default::default()
    };
    assert!(expose(&mut w, b"lamp", light(false), ep).is_ok());
    // A dimmable light is a superset of the On/Off Light; beside the
    // first light it is told apart by its tag.
    let ep = Ep {
        types: &[DIMMABLE_LIGHT, ON_OFF_LIGHT],
        parent: c,
        tags: &[(0x08, 0x01)],
        ..Default::default()
    };
    assert!(expose(&mut w, b"dimmer", light(true), ep).is_ok());
    assert_eq!(dt::check_composition(&w.node.engine.model), vec![]);
    // A third On/Off Light beside them must be told apart too.
    let ep = Ep {
        types: &[ON_OFF_LIGHT],
        parent: c,
        ..Default::default()
    };
    assert_eq!(
        expose(&mut w, b"lamp 2", light(false), ep),
        Err(vec![element(0, 0x001D, "TagList")])
    );
    // A light that claims a superset without its clusters.
    let ep = Ep {
        types: &[DIMMABLE_LIGHT],
        parent: c,
        tags: &[(0x08, 0x02)],
        ..Default::default()
    };
    assert_eq!(
        expose(&mut w, b"fake", light(false), ep),
        Err(vec![cluster(DIMMABLE_LIGHT, 0x0008)])
    );
    // Door lock parts are listed too.
    assert!(dt::lookup(DOOR_LOCK).is_some());
    for (key, t, d) in [
        (
            &b"hood"[..],
            EXTRACTOR_HOOD,
            Device::new().with_fan_control(fc::Config::new(2)),
        ),
        (
            &b"micro"[..],
            MICROWAVE_OVEN,
            Device::new()
                .with_operational_state(os::Config::new())
                .with_mode(
                    &mb::MICROWAVE_OVEN,
                    mb::Config::new(vec![
                        Mode::new("Normal", 0, &[mb::microwave_oven::tag::NORMAL]),
                        Mode::new("Defrost", 1, &[mb::microwave_oven::tag::DEFROST]),
                    ]),
                )
                .with_microwave_oven_control(mw::Config::new(600)),
        ),
    ] {
        let ep = Ep {
            types: &[t],
            ..Default::default()
        };
        let p = expose(&mut w, key, d, ep).unwrap();
        let ep = Ep {
            types: &[DIMMABLE_LIGHT, ON_OFF_LIGHT],
            parent: p,
            ..Default::default()
        };
        let mut lamp = key.to_vec();
        lamp.extend(b" lamp");
        assert!(expose(&mut w, &lamp, light(true), ep).is_ok());
    }
    assert_eq!(dt::check_composition(&w.node.engine.model), vec![]);
}

fn modes(kind: &'static mb::Kind) -> mb::Config {
    let normal = if std::ptr::eq(kind, &mb::DISHWASHER) {
        mb::dishwasher::tag::NORMAL
    } else if std::ptr::eq(kind, &mb::LAUNDRY_WASHER) {
        mb::laundry_washer::tag::NORMAL
    } else if std::ptr::eq(kind, &mb::REFRIGERATOR) {
        mb::tag::AUTO
    } else {
        mb::oven::tag::BAKE
    };
    mb::Config::new(vec![
        Mode::new("Normal", 0, &[normal]),
        Mode::new("Quick", 1, &[mb::tag::QUICK]),
    ])
}

fn on_off(features: u32) -> oo::Config {
    oo::Config { features, on: true }
}

// A cook surface's Temperature Control works in levels, never in
// degrees.
// req: DEV-13.7.6-001
#[test]
fn a_cook_surface_uses_temperature_levels() {
    let mut w = world();
    let top = Ep {
        types: &[COOKTOP],
        ..Default::default()
    };
    let top = expose(
        &mut w,
        b"cooktop",
        Device::new().with_on_off(on_off(oof::OFFONLY)),
        top,
    )
    .unwrap();
    let surface = |t: tc::Config| {
        Device::new()
            .with_on_off(on_off(oof::OFFONLY))
            .with_temperature_control(t)
    };
    let ep = || Ep {
        types: &[COOK_SURFACE],
        parent: top,
        ..Default::default()
    };
    assert_eq!(
        expose(
            &mut w,
            b"degrees",
            surface(tc::Config::number(5000, 25000, 18000)),
            ep()
        ),
        Err(vec![
            element(COOK_SURFACE, 0x0056, "TemperatureLevel"),
            disallowed(COOK_SURFACE, 0x0056, "TemperatureNumber"),
        ])
    );
    assert!(
        expose(
            &mut w,
            b"levels",
            surface(tc::Config::levels(&["Low", "High"])),
            ep()
        )
        .is_ok()
    );
}

// The appliances with their mode clusters, which never have the OnOff
// feature nor StartUpMode, and the filters of a refrigerator and an
// extractor hood.
// req: DEV-13.1-001, DEV-13.1.4-T003, DEV-13.1.6-T002, DEV-13.1.6-T003, DEV-13.2.7-T002, DEV-13.2.7-T004, DEV-13.2.8-T001, DEV-13.2.8-T002, DEV-13.4.4-T003, DEV-13.4.4-T004, DEV-13.4.5-T001, DEV-13.4.5-T002, DEV-13.4.5-T003, DEV-13.4.5-T004, DEV-13.5.4-T004, DEV-13.5.6-T002, DEV-13.5.6-T003, DEV-13.6.4-T002, DEV-13.6.6-T002, DEV-13.6.6-T003, DEV-13.10.5-T002, DEV-13.10.5-T003
#[test]
fn appliance_modes_and_filters() {
    let op = || os::Config::new();
    let washer = Device::new()
        .with_on_off(on_off(oof::DF))
        .with_operational_state(op())
        .with_mode(&mb::LAUNDRY_WASHER, modes(&mb::LAUNDRY_WASHER));
    assert_eq!(violations(washer, &[LAUNDRY_WASHER]), vec![]);
    let dryer = Device::new()
        .with_on_off(on_off(oof::DF))
        .with_operational_state(op())
        .with_mode(&mb::LAUNDRY_WASHER, modes(&mb::LAUNDRY_WASHER));
    assert_eq!(violations(dryer, &[LAUNDRY_DRYER]), vec![]);
    let dish = Device::new()
        .with_on_off(on_off(oof::DF))
        .with_operational_state(op())
        .with_mode(&mb::DISHWASHER, modes(&mb::DISHWASHER));
    assert_eq!(violations(dish, &[DISHWASHER]), vec![]);
    // No derived mode cluster takes StartUpMode or the OnOff feature.
    let w = world();
    for kind in [
        &mb::LAUNDRY_WASHER,
        &mb::DISHWASHER,
        &mb::REFRIGERATOR,
        &mb::OVEN,
    ] {
        let mut c = modes(kind);
        c.start_up = Some(Some(0));
        assert!(w.node.device(Device::new().with_mode(kind, c)).is_err());
        let mut c = modes(kind);
        c.on_mode = Some(None);
        let d = Device::new().with_on_off(on_off(0)).with_mode(kind, c);
        assert!(w.node.device(d).is_err());
    }
    // A refrigerator with its mode and both filters, and its cabinets:
    // a cooler with the refrigerator's mode, a heater with the oven's.
    let mut w = world();
    let fridge = Device::new()
        .with_mode(&mb::REFRIGERATOR, modes(&mb::REFRIGERATOR))
        .with_resource_monitoring(rm::Config::new(rm::Resource::ActivatedCarbonFilter));
    let ep = Ep {
        types: &[REFRIGERATOR],
        ..Default::default()
    };
    let f = expose(&mut w, b"fridge", fridge, ep).unwrap();
    let cooler = Device::new()
        .with_temperature_control(tc::Config::number(-2000, 800, 400))
        .with_mode(&mb::REFRIGERATOR, modes(&mb::REFRIGERATOR));
    let ep = Ep {
        types: &[CABINET],
        parent: f,
        conditions: &["Cooler"],
        ..Default::default()
    };
    assert!(expose(&mut w, b"cooler", cooler, ep).is_ok());
    let o = expose(
        &mut w,
        b"oven",
        Device::new(),
        Ep {
            types: &[OVEN],
            ..Default::default()
        },
    )
    .unwrap();
    let heater = Device::new()
        .with_temperature_control(tc::Config::number(5000, 25000, 18000))
        .with_oven_cavity_operational_state(os::Config::oven_cavity());
    let ep = Ep {
        types: &[CABINET],
        parent: o,
        conditions: &["Heater"],
        ..Default::default()
    };
    let with_mode = heater.with_mode(&mb::OVEN, modes(&mb::OVEN));
    assert!(expose(&mut w, b"cavity", with_mode, ep).is_ok());
    assert_eq!(dt::check_composition(&w.node.engine.model), vec![]);
    // The extractor hood's filters.
    let hood = Device::new()
        .with_fan_control(fc::Config::new(2))
        .with_resource_monitoring(rm::Config::new(rm::Resource::HepaFilter))
        .with_resource_monitoring(rm::Config::new(rm::Resource::ActivatedCarbonFilter));
    assert_eq!(violations(hood, &[EXTRACTOR_HOOD]), vec![]);
    // A cook surface's temperature is by level, never by number.
    let mut w = world();
    let top = expose(
        &mut w,
        b"top",
        Device::new().with_on_off(on_off(oof::OFFONLY)),
        Ep {
            types: &[COOKTOP],
            ..Default::default()
        },
    )
    .unwrap();
    let ep = Ep {
        types: &[COOK_SURFACE],
        parent: top,
        ..Default::default()
    };
    let by_number = Device::new()
        .with_on_off(on_off(oof::OFFONLY))
        .with_temperature_control(tc::Config::number(5000, 25000, 18000));
    assert_eq!(
        expose(&mut w, b"ring", by_number, ep),
        Err(vec![
            element(COOK_SURFACE, 0x0056, "TemperatureLevel"),
            disallowed(COOK_SURFACE, 0x0056, "TemperatureNumber"),
        ])
    );
}

/// An endpoint of `t` built from `d`, with a session to it.
fn exposed(d: Device, t: u32) -> (World, usize, weft_message::SessionHandle, u16) {
    let mut w = world();
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let ep = Ep {
        types: &[t],
        ..Default::default()
    };
    let n = expose(&mut w, b"appliance", d, ep).unwrap();
    (w, a, c, n)
}

// The "dead front" of a washer, a dryer and a dishwasher: Off puts the
// appliance there and On brings it out; there, the thing may give its
// best effort values: null phases, countdown and settings, Stopped and
// no error, the mode as it was.
// req: DEV-13.1.5.2-001, DEV-13.1.5.3-001, DEV-13.5.5.2-001, DEV-13.5.5.3-001, DEV-13.6.5.2-001, DEV-13.6.5.3-001
#[test]
fn dead_front() {
    use support::*;
    let washer = Device::new()
        .with_on_off(on_off(oof::DF))
        .with_operational_state(os::Config::new())
        .with_mode(&mb::LAUNDRY_WASHER, modes(&mb::LAUNDRY_WASHER))
        .with_laundry_washer_controls(lw::Config {
            spin: Some(lw::Spin {
                speeds: vec!["Off".into(), "Fast".into()],
                current: Some(1),
            }),
            rinse: None,
            interlock: None,
        });
    let dryer = Device::new()
        .with_on_off(on_off(oof::DF))
        .with_operational_state(os::Config::new())
        .with_mode(&mb::LAUNDRY_WASHER, modes(&mb::LAUNDRY_WASHER))
        .with_laundry_dryer_controls(ld::Config {
            supported: vec![ld::dryness::NORMAL, ld::dryness::LOW],
            selected: Some(ld::dryness::NORMAL),
            interlock: None,
        });
    let dish = Device::new()
        .with_on_off(on_off(oof::DF))
        .with_operational_state(os::Config::new())
        .with_mode(&mb::DISHWASHER, modes(&mb::DISHWASHER));
    let settings: [(u32, &[(u32, u32)]); 3] = [
        (LAUNDRY_WASHER, &[(lw::ID, lw::attr::SPIN_SPEED_CURRENT)]),
        (LAUNDRY_DRYER, &[(ld::ID, ld::attr::SELECTED_DRYNESS_LEVEL)]),
        (DISHWASHER, &[]),
    ];
    for (d, (t, nulls)) in [washer, dryer, dish].into_iter().zip(settings) {
        let mode = if t == DISHWASHER {
            mb::dishwasher::ID
        } else {
            mb::laundry_washer::ID
        };
        let (mut w, a, c, n) = exposed(d, t);
        let invoke = |w: &mut World, command| {
            let r = w
                .invoke_at(a, c, n, oo::ID, command, fields(&[]), None)
                .expect("a response");
            status(&r).status
        };
        let report = |w: &mut World, cl, at, v| {
            let now = w.now;
            let r = w.node.report_attribute(b"appliance", cl, at, v, now);
            w.pump();
            r.is_ok()
        };
        assert!(report(&mut w, os::ID, os::attr::OPERATIONAL_STATE, u(1)));
        assert_eq!(invoke(&mut w, oo::cmd::OFF), weft_im::Status::SUCCESS);
        assert_eq!(w.read_at(a, c, n, oo::ID, 0), Ok(Value::Bool(false)));
        for at in [
            os::attr::PHASE_LIST,
            os::attr::CURRENT_PHASE,
            os::attr::COUNTDOWN_TIME,
        ] {
            assert!(report(&mut w, os::ID, at, Value::Null));
            assert_eq!(w.read_at(a, c, n, os::ID, at), Ok(Value::Null));
        }
        assert!(report(&mut w, os::ID, os::attr::OPERATIONAL_STATE, u(0)));
        assert_eq!(
            w.read_at(a, c, n, os::ID, os::attr::OPERATIONAL_STATE),
            Ok(u(0))
        );
        assert_eq!(
            w.read_at(a, c, n, os::ID, os::attr::OPERATIONAL_ERROR),
            Ok(fields(&[(0, u(0))]))
        );
        for &(cl, at) in nulls {
            assert!(report(&mut w, cl, at, Value::Null));
            assert_eq!(w.read_at(a, c, n, cl, at), Ok(Value::Null));
        }
        assert_eq!(w.read_at(a, c, n, mode, mb::attr::CURRENT_MODE), Ok(u(0)));
        assert_eq!(invoke(&mut w, oo::cmd::ON), weft_im::Status::SUCCESS);
        assert_eq!(w.read_at(a, c, n, oo::ID, 0), Ok(Value::Bool(true)));
    }
}
