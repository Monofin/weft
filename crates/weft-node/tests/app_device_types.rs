//! The application device types of Device Library 4, 5.1, 7 and 9.1 on
//! endpoints built from the node's own clusters, and the superset rules
//! (Core 9.2.12).

mod support;

use std::time::Instant;

use support::wire::*;
use weft_im::engine::model::Endpoint;
use weft_im::model::cluster::InstanceConfig;
use weft_node::app::Device;
use weft_node::app::boolean_state as bs;
use weft_node::app::color as cc;
use weft_node::app::identify::{self as idf, IdentifyType};
use weft_node::app::level as lvl;
use weft_node::app::measurement::{self as ms, Measure};
use weft_node::app::occupancy as oc;
use weft_node::app::on_off::{self as oo, feature as oof};
use weft_node::app::scenes as sc;
use weft_node::app::thermostat as th;
use weft_node::app::ui_configuration as ui;
use weft_node::clusters::binding::{self, BindingServer, BindingTable};
use weft_node::device_types::Violation;
use weft_node::runtime::{Config as NodeConfig, ExposeError, MemoryStore};
use weft_onboarding::CommissioningFlow;

const ON_OFF_LIGHT: u32 = 0x0100;
const DIMMABLE_LIGHT: u32 = 0x0101;
const COLOR_TEMPERATURE_LIGHT: u32 = 0x010C;
const EXTENDED_COLOR_LIGHT: u32 = 0x010D;
const ON_OFF_PLUG_IN_UNIT: u32 = 0x010A;

fn identify(trigger_effect: bool) -> idf::Config {
    idf::Config {
        identify_type: IdentifyType::LightOutput,
        trigger_effect,
    }
}

/// An on/off light or plug: Identify, Groups, On/Off and Scenes.
fn on_off() -> Device {
    on_off_with(sc::Config::default())
}

fn on_off_with(scenes: sc::Config) -> Device {
    Device::new()
        .with_identify(identify(true))
        .with_groups(true)
        .with_on_off(oo::Config {
            features: oof::LT,
            on: false,
        })
        .with_scenes(scenes)
}

fn dimmable() -> Device {
    on_off().with_level(lvl::Config::light())
}

fn color(c: cc::Config) -> Device {
    dimmable().with_color(c)
}

fn temperature_only() -> cc::Config {
    let mut c = cc::Config::extended_color();
    c.features = cc::feature::CT;
    c
}

/// Exposes `d` as `types`: what the node says. With client clusters, the
/// endpoint has a Binding (Device Library 1.1.7).
fn try_expose(
    w: &mut World,
    d: Device,
    types: &[u32],
    clients: &[u32],
) -> Result<u16, ExposeError> {
    let (_, mut clusters) = w.node.device(d).unwrap();
    if !clients.is_empty() {
        let server = BindingServer::new(
            BindingTable::default(),
            clients.iter().copied().collect(),
            3,
            9,
        );
        let b = weft_node::clusters::cluster(&binding::DEF, &InstanceConfig::default(), server)
            .unwrap();
        clusters.push((binding::ID, b));
    }
    let mut e = Endpoint {
        device_types: types.iter().map(|&t| (t, 1)).collect(),
        ..Default::default()
    };
    e.clusters.extend(clusters);
    e.client_clusters.extend(clients.iter().copied());
    let now = w.now;
    let r = w.node.expose(b"thing", e, now);
    if r.is_ok() {
        w.node.withdraw(b"thing", now).unwrap();
    }
    r
}

fn violations(w: &mut World, d: Device, types: &[u32], clients: &[u32]) -> Vec<Violation> {
    match try_expose(w, d, types, clients) {
        Ok(_) => Vec::new(),
        Err(ExposeError::DeviceType(v)) => v,
        Err(e) => panic!("{e:?}"),
    }
}

fn world() -> World {
    World::new(CommissioningFlow::Standard)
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

fn constraint(device_type: u32, name: &'static str) -> Violation {
    Violation::Constraint {
        device_type,
        cluster: 0x0008,
        name,
    }
}

// The on/off light and plug: their clusters, TriggerEffect, the Lighting
// feature and CopyScene; Level Control optional, held to 1 to 254 with
// OnOff and Lighting when there.
// req: DEV-4.1.5-001, DEV-4.1.5-002, DEV-4.1.5-T001, DEV-4.1.5-T002, DEV-4.1.5-T003, DEV-4.1.5-T004, DEV-4.1.5-T005, DEV-4.1.5-T006, DEV-4.1.6-T001, DEV-4.1.6-T002, DEV-4.1.6-T003, DEV-4.1.6-T004, DEV-4.1.6-T005, DEV-4.1.6-T006, DEV-4.1.6-T007, DEV-4.1.6-T008, DEV-5.1.5-001, DEV-5.1.5-002, DEV-5.1.5-T001, DEV-5.1.5-T002, DEV-5.1.5-T003, DEV-5.1.5-T004, DEV-5.1.5-T005, DEV-5.1.5-T006, DEV-5.1.6-T001, DEV-5.1.6-T002, DEV-5.1.6-T003, DEV-5.1.6-T004, DEV-5.1.6-T005, DEV-5.1.6-T006, DEV-5.1.6-T007, DEV-5.1.6-T008, DEV-2.5.6-005
#[test]
fn on_off_lights_and_plugs() {
    let mut w = world();
    for t in [ON_OFF_LIGHT, ON_OFF_PLUG_IN_UNIT] {
        assert_eq!(violations(&mut w, on_off(), &[t], &[]), vec![]);
        assert_eq!(violations(&mut w, on_off(), &[t], &[0x0406]), vec![]);
        assert_eq!(violations(&mut w, dimmable(), &[t], &[]), vec![]);
        let bare = Device::new()
            .with_identify(identify(false))
            .with_on_off(oo::Config {
                features: 0,
                on: false,
            });
        assert_eq!(
            violations(&mut w, bare, &[t], &[]),
            vec![
                cluster(t, 0x0004),
                cluster(t, 0x0062),
                element(t, 0x0003, "TriggerEffect"),
                element(t, 0x0006, "Lighting"),
            ]
        );
        let no_copy = on_off_with(sc::Config {
            copy_scene: false,
            ..Default::default()
        });
        assert_eq!(
            violations(&mut w, no_copy, &[t], &[]),
            vec![element(t, 0x0062, "CopyScene")]
        );
        let level = |min, features| {
            on_off().with_level(lvl::Config {
                features,
                min,
                max: 254,
                level: Some(100),
                transitions: false,
            })
        };
        assert_eq!(
            violations(&mut w, level(0, lvl::feature::OO), &[t], &[]),
            vec![
                element(t, 0x0008, "Lighting"),
                constraint(t, "CurrentLevel"),
                constraint(t, "MinLevel"),
            ]
        );
        assert_eq!(
            violations(
                &mut w,
                level(1, lvl::feature::OO | lvl::feature::LT),
                &[t],
                &[]
            ),
            vec![]
        );
    }
}

// The dimmable light needs Level Control.
// req: DEV-4.2.5-001, DEV-4.2.5-T001, DEV-4.2.5-T002, DEV-4.2.5-T003, DEV-4.2.5-T004, DEV-4.2.5-T005, DEV-4.2.5-T006, DEV-4.2.6-T001, DEV-4.2.6-T002, DEV-4.2.6-T003, DEV-4.2.6-T004, DEV-4.2.6-T005, DEV-4.2.6-T006, DEV-4.2.6-T007, DEV-4.2.6-T008
#[test]
fn dimmable_lights() {
    let mut w = world();
    assert_eq!(
        violations(&mut w, dimmable(), &[DIMMABLE_LIGHT], &[]),
        vec![]
    );
    assert_eq!(
        violations(&mut w, on_off(), &[DIMMABLE_LIGHT], &[]),
        vec![cluster(DIMMABLE_LIGHT, 0x0008)]
    );
    let narrow = on_off().with_level(lvl::Config {
        features: lvl::feature::OO,
        max: 200,
        level: Some(100),
        ..lvl::Config::light()
    });
    assert_eq!(
        violations(&mut w, narrow, &[DIMMABLE_LIGHT], &[]),
        vec![
            element(DIMMABLE_LIGHT, 0x0008, "Lighting"),
            // CurrentLevel stays within 1 to 200, inside 1 to 254.
            constraint(DIMMABLE_LIGHT, "MaxLevel"),
        ]
    );
}

// Color lights need Color Control with ColorTemperature, and xy for the
// extended color light.
// req: DEV-4.3.5-001, DEV-4.3.5-T001, DEV-4.3.5-T002, DEV-4.3.5-T003, DEV-4.3.5-T004, DEV-4.3.5-T005, DEV-4.3.5-T006, DEV-4.3.5-T007, DEV-4.3.6-T001, DEV-4.3.6-T002, DEV-4.3.6-T003, DEV-4.3.6-T004, DEV-4.3.6-T005, DEV-4.3.6-T006, DEV-4.3.6-T007, DEV-4.3.6-T008, DEV-4.3.6-T009, DEV-4.3.6-T010, DEV-4.4.5-001, DEV-4.4.5-T001, DEV-4.4.5-T002, DEV-4.4.5-T003, DEV-4.4.5-T004, DEV-4.4.5-T005, DEV-4.4.5-T006, DEV-4.4.5-T007, DEV-4.4.6-T001, DEV-4.4.6-T002, DEV-4.4.6-T003, DEV-4.4.6-T004, DEV-4.4.6-T005, DEV-4.4.6-T006, DEV-4.4.6-T007, DEV-4.4.6-T008, DEV-4.4.6-T009, DEV-4.4.6-T010, DEV-4.4.6-T011, DEV-4.4.6-T012, DEV-4.4.6-T013, DEV-4.4.6-T014
#[test]
fn color_lights() {
    let mut w = world();
    let ct = COLOR_TEMPERATURE_LIGHT;
    let ext = EXTENDED_COLOR_LIGHT;
    assert_eq!(
        violations(&mut w, color(temperature_only()), &[ct], &[]),
        vec![]
    );
    assert_eq!(
        violations(&mut w, dimmable(), &[ct], &[]),
        vec![cluster(ct, 0x0300)]
    );
    let mut xy = cc::Config::extended_color();
    xy.features = cc::feature::XY;
    xy.temperatures = None;
    xy.mode = cc::mode::XY;
    assert_eq!(
        violations(&mut w, color(xy.clone()), &[ct], &[]),
        vec![element(ct, 0x0300, "ColorTemperature")]
    );
    assert_eq!(
        violations(&mut w, color(cc::Config::extended_color()), &[ext], &[]),
        vec![]
    );
    // HueSaturation, EnhancedHue and ColorLoop are optional.
    let mut plain = cc::Config::extended_color();
    plain.features = cc::feature::XY | cc::feature::CT;
    assert_eq!(violations(&mut w, color(plain), &[ext], &[0x0406]), vec![]);
    assert_eq!(
        violations(&mut w, color(temperature_only()), &[ext], &[]),
        vec![element(ext, 0x0300, "XY")]
    );
    assert_eq!(
        violations(&mut w, color(xy), &[ext], &[]),
        vec![element(ext, 0x0300, "ColorTemperature")]
    );
}

// A superset device type may list its subsets; a subset's endpoint may
// not list the superset, which brings the superset's requirements.
// req: CORE-9.2.12.2-001, CORE-9.2.12.2-002, CORE-9.2.12.2-003, CORE-9.2.12.2-004
#[test]
fn supersets_and_subsets() {
    let mut w = world();
    let full = || color(cc::Config::extended_color());
    for types in [
        &[EXTENDED_COLOR_LIGHT, DIMMABLE_LIGHT][..],
        &[
            EXTENDED_COLOR_LIGHT,
            COLOR_TEMPERATURE_LIGHT,
            DIMMABLE_LIGHT,
            ON_OFF_LIGHT,
        ],
    ] {
        assert_eq!(violations(&mut w, full(), types, &[]), vec![]);
    }
    assert_eq!(
        violations(
            &mut w,
            dimmable(),
            &[DIMMABLE_LIGHT, EXTENDED_COLOR_LIGHT],
            &[]
        ),
        vec![cluster(EXTENDED_COLOR_LIGHT, 0x0300)]
    );
    assert_eq!(
        violations(&mut w, on_off(), &[ON_OFF_LIGHT, DIMMABLE_LIGHT], &[]),
        vec![cluster(DIMMABLE_LIGHT, 0x0008)]
    );
}

// The Primary Device Type is the superset where the endpoint lists both.
// req: CORE-9.2.12.3-001
#[test]
fn the_primary_device_type_is_the_superset() {
    let with_primary = |p| {
        let mut config = NodeConfig::new("eth0");
        config.device_type = Some(p);
        World::configured(
            CommissioningFlow::Standard,
            config,
            MemoryStore::default(),
            Instant::now(),
        )
    };
    let full = || color(cc::Config::extended_color());
    let both = [EXTENDED_COLOR_LIGHT, DIMMABLE_LIGHT];
    let mut w = with_primary(DIMMABLE_LIGHT);
    assert_eq!(
        violations(&mut w, full(), &both, &[]),
        vec![Violation::PrimaryIsSubset {
            primary: DIMMABLE_LIGHT,
            superset: EXTENDED_COLOR_LIGHT
        }]
    );
    // Alone, the subset is the primary.
    assert_eq!(
        violations(&mut w, dimmable(), &[DIMMABLE_LIGHT], &[]),
        vec![]
    );
    let mut w = with_primary(EXTENDED_COLOR_LIGHT);
    assert_eq!(violations(&mut w, full(), &both, &[]), vec![]);
}

/// Adds a sensor's measuring cluster to a device.
type Build<'a> = dyn Fn(Device) -> Device + 'a;

fn identified() -> Device {
    Device::new().with_identify(idf::Config {
        identify_type: IdentifyType::VisibleIndicator,
        trigger_effect: false,
    })
}

// Each sensor: Identify and its measuring cluster.
// req: DEV-7.1.4-001, DEV-7.1.4-T001, DEV-7.1.4-T002, DEV-7.1.4-T003, DEV-7.2.4-001, DEV-7.2.4-T001, DEV-7.2.4-T002, DEV-7.3.4-001, DEV-7.3.4-T001, DEV-7.3.4-T002, DEV-7.3.4-T003, DEV-7.4.4-001, DEV-7.4.4-T001, DEV-7.4.4-T002, DEV-7.4.4-T003, DEV-7.4.5-T001, DEV-7.5.4-001, DEV-7.5.4-T001, DEV-7.5.4-T002, DEV-7.6.4-001, DEV-7.6.4-T001, DEV-7.6.4-T002, DEV-7.7.4-001, DEV-7.7.4-T001, DEV-7.7.4-T002
#[test]
fn sensors() {
    let mut w = world();
    let measure = |d: Device, m| d.with_measurement(ms::Config::new(m, None, None));
    let cases: [(u32, u32, &Build<'_>); 7] = [
        (0x0015, 0x0045, &|d| {
            d.with_boolean_state(bs::Config::default())
        }),
        (0x0106, 0x0400, &|d| measure(d, Measure::Illuminance)),
        (0x0107, 0x0406, &|d| {
            d.with_occupancy(oc::Config::new(oc::feature::PIR))
        }),
        (0x0302, 0x0402, &|d| measure(d, Measure::Temperature)),
        (0x0305, 0x0403, &|d| measure(d, Measure::Pressure)),
        (0x0306, 0x0404, &|d| measure(d, Measure::Flow)),
        (0x0307, 0x0405, &|d| measure(d, Measure::RelativeHumidity)),
    ];
    for (t, c, d) in cases {
        assert_eq!(
            violations(&mut w, d(identified()), &[t], &[]),
            vec![],
            "{t:#x}"
        );
        assert_eq!(
            violations(&mut w, d(Device::new()), &[t], &[]),
            vec![cluster(t, 0x0003)],
            "{t:#x}"
        );
        assert_eq!(
            violations(&mut w, identified(), &[t], &[]),
            vec![cluster(t, c)],
            "{t:#x}"
        );
    }
    // A temperature sensor may have a user interface configuration.
    let t =
        measure(identified(), Measure::Temperature).with_ui_configuration(ui::Config::default());
    assert_eq!(violations(&mut w, t, &[0x0302], &[]), vec![]);
}

// The on/off sensor is a client: Identify both ways and On/Off.
// req: DEV-7.8.5-001, DEV-7.8.5-T001, DEV-7.8.5-T002, DEV-7.8.5-T003, DEV-7.8.5-T004, DEV-7.8.5-T005, DEV-7.8.5-T006, DEV-7.8.5-T007
#[test]
fn on_off_sensors() {
    let mut w = world();
    assert_eq!(
        violations(&mut w, identified(), &[0x0850], &[0x0003, 0x0006]),
        vec![]
    );
    assert_eq!(
        violations(
            &mut w,
            identified(),
            &[0x0850],
            &[0x0003, 0x0004, 0x0006, 0x0008, 0x0062, 0x0300]
        ),
        vec![]
    );
    assert_eq!(
        violations(&mut w, identified(), &[0x0850], &[0x0006]),
        vec![Violation::Cluster {
            device_type: 0x0850,
            cluster: 0x0003,
            server: false
        }]
    );
}

// The thermostat: Identify, Thermostat and, the node being Active,
// Groups; the user interface configuration is optional.
// req: DEV-9.1.5-001, DEV-9.1.5-T001, DEV-9.1.5-T002, DEV-9.1.5-T003, DEV-9.1.5-T004, DEV-9.1.5-T005, DEV-9.1.5-T006, DEV-9.1.5-T007, DEV-9.1.5-T008, DEV-9.1.5-T009, DEV-9.1.5-T010
#[test]
fn thermostats() {
    let mut w = world();
    let t = || {
        Device::new()
            .with_identify(idf::Config {
                identify_type: IdentifyType::Display,
                trigger_effect: false,
            })
            .with_thermostat(th::Config::heating())
    };
    assert_eq!(
        violations(&mut w, t(), &[0x0301], &[]),
        vec![cluster(0x0301, 0x0004)]
    );
    assert_eq!(
        violations(
            &mut w,
            t().with_groups(false)
                .with_ui_configuration(ui::Config::default()),
            &[0x0301],
            &[0x0202, 0x0402, 0x0405, 0x0406]
        ),
        vec![]
    );
    assert_eq!(
        violations(
            &mut w,
            Device::new().with_thermostat(th::Config::heating()),
            &[0x0301],
            &[]
        ),
        vec![cluster(0x0301, 0x0003), cluster(0x0301, 0x0004)]
    );
}

// Level Control on an on/off light: its commands are processed, moving
// CurrentLevel, and the "with on/off" ones switch the light.
// req: DEV-4.1.5-004, DEV-5.1.5-004
#[test]
fn level_commands_on_an_on_off_light() {
    use support::*;
    use weft_tlv::Value;
    for t in [ON_OFF_LIGHT, ON_OFF_PLUG_IN_UNIT] {
        let mut w = world();
        let a = w.admin();
        let (_, c) = w.commission(a, NODE);
        let (_, clusters) = w.node.device(dimmable()).unwrap();
        let mut e = Endpoint {
            device_types: vec![(t, 4)],
            ..Default::default()
        };
        e.clusters.extend(clusters);
        let now = w.now;
        let n = w.node.expose(b"lamp", e, now).unwrap();
        let go = fields(&[(0, u(80)), (1, u(0)), (2, u(0)), (3, u(0))]);
        let r = w
            .invoke_at(
                a,
                c,
                n,
                lvl::ID,
                lvl::cmd::MOVE_TO_LEVEL_WITH_ON_OFF,
                go,
                None,
            )
            .expect("a response");
        assert_eq!(status(&r), weft_im::StatusIB::SUCCESS);
        w.advance(std::time::Duration::from_millis(10));
        assert_eq!(w.read_at(a, c, n, lvl::ID, 0), Ok(u(80)));
        assert_eq!(w.read_at(a, c, n, oo::ID, 0), Ok(Value::Bool(true)));
    }
}
