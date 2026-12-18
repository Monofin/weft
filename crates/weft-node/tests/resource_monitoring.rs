//! The Resource Monitoring clusters (App 2.8: HEPA Filter Monitoring,
//! Activated Carbon Filter Monitoring, Water Tank Level Monitoring) on an
//! application endpoint, end to end, and the device types that carry the
//! filter monitors: Air Purifier (DEV 9.3) and Room Air Conditioner (DEV
//! 13.3), with the latter's Thermostat User Interface Configuration
//! (App 4.5).

mod support;

use std::time::{Duration, UNIX_EPOCH};

use support::NODE;
use support::wire::*;
use weft_im::engine::model::Endpoint;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::fan_control as fan;
use weft_node::app::measurement::{self as ms, Measure};
use weft_node::app::on_off::{self as oo, feature as oof};
use weft_node::app::resource_monitoring::{
    self as rm, Config, Direction, ReplacementProduct, Resource, attr, change, cmd, feature,
    product,
};
use weft_node::app::thermostat as th;
use weft_node::app::ui_configuration as ui;
use weft_node::app::{Device, Effect, identify};
use weft_node::device_types::Violation;
use weft_node::runtime::ExposeError;
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;
const ACCEPTED_COMMANDS: u32 = 0xFFF9;

const HEPA: u32 = rm::HEPA_FILTER;
const CARBON: u32 = rm::ACTIVATED_CARBON_FILTER;
const TANK: u32 = rm::WATER_TANK_LEVEL;

const AIR_PURIFIER: (u32, u16) = (0x002D, 3);
const ROOM_AC: (u32, u16) = (0x0072, 4);
const THERMOSTAT: (u32, u16) = (0x0301, 7);

/// The Matter epoch in Unix seconds.
const MATTER_EPOCH: u64 = 946_684_800;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

fn identify() -> identify::Config {
    identify::Config {
        identify_type: identify::IdentifyType::None,
        trigger_effect: false,
    }
}

fn endpoint(w: &World, d: Device, dt: (u32, u16)) -> Endpoint {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![dt],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    e
}

fn setup_with(w: World, d: Device) -> T {
    let mut w = w;
    let a = w.admin();
    let (_, s) = w.commission(a, NODE);
    let e = endpoint(&w, d, (0xFFF1_0001, 1));
    let now = w.now;
    let n = w.node.expose(b"thing", e, now).unwrap();
    w.node.take_effects();
    T { w, a, c: s, n }
}

fn setup(d: Device) -> T {
    setup_with(World::new(CommissioningFlow::Standard), d)
}

fn products() -> Vec<ReplacementProduct> {
    vec![
        ReplacementProduct::new(product::UPC, "012345678905"),
        ReplacementProduct::new(product::GTIN_8, "96385074"),
        ReplacementProduct::new(product::EAN, "4006381333931"),
        ReplacementProduct::new(product::GTIN_14, "10012345678902"),
        ReplacementProduct::new(product::OEM, "HF-200-X"),
    ]
}

fn hepa() -> Config {
    Config::all(Resource::HepaFilter, products())
}

impl T {
    fn rd(&mut self, cl: u32, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, cl, at)
    }

    fn get(&mut self, cl: u32, at: u32) -> Value {
        self.rd(cl, at).expect("readable")
    }

    fn wr(&mut self, cl: u32, at: u32, v: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .write(a, c, AttributePath::new(n, cl, at), v)
            .unwrap()[0]
    }

    fn invoke(&mut self, cl: u32, command: u32) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self
            .w
            .invoke_at(a, c, n, cl, command, Value::Structure(vec![]), None)
            .expect("response");
        support::status(&r).status
    }

    /// The thing reports a value; `Err` when the node refuses it.
    fn report(&mut self, cl: u32, at: u32, v: Value) -> Result<(), ()> {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"thing", cl, at, v, now);
        self.w.pump();
        match r {
            Ok(()) => Ok(()),
            Err(ExposeError::InvalidValue) => Err(()),
            Err(e) => panic!("{e:?}"),
        }
    }

    fn resets(&mut self) -> Vec<u32> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::ResetCondition { cluster } => Some(cluster),
                _ => None,
            })
            .collect()
    }

    fn clock(&mut self, matter_s: u64) {
        let now = self.w.now;
        self.w
            .node
            .set_wall_clock(
                Some((UNIX_EPOCH + Duration::from_secs(MATTER_EPOCH + matter_s), 0)),
                now,
            )
            .unwrap();
    }
}

fn ids(v: Value) -> Vec<u64> {
    match v {
        Value::Array(a) => a
            .into_iter()
            .map(|e| match e.value {
                Value::Unsigned(n) => n,
                v => panic!("{v:?}"),
            })
            .collect(),
        v => panic!("{v:?}"),
    }
}

// Every feature: Condition with its direction, ChangeIndication, the
// resource in place, LastChangedTime and the replacement products, and
// what the thing reports of them.
// req: APP-2.8.1-001, APP-2.8.4-001, APP-2.8.6.1-001, APP-2.8.6.2-001, APP-2.8.6.3-001, APP-2.8.6.4-001, APP-2.8.6.4-002, APP-2.8.6.4-003, APP-2.8.6.5-001, APP-2.8.6.6-001
#[test]
fn a_hepa_filter_with_every_feature() {
    let mut t = setup(Device::new().with_resource_monitoring(hepa()));
    assert_eq!(t.get(HEPA, CLUSTER_REVISION), u(1));
    assert_eq!(
        t.get(HEPA, FEATURE_MAP),
        u((feature::CON | feature::WRN | feature::REP).into())
    );
    let list = ids(t.get(HEPA, ATTRIBUTE_LIST));
    for a in 0..=5 {
        assert!(list.contains(&a), "{a}");
    }
    assert_eq!(ids(t.get(HEPA, ACCEPTED_COMMANDS)), vec![0]);
    assert_eq!(t.get(HEPA, attr::CONDITION), u(100));
    assert_eq!(t.get(HEPA, attr::DEGRADATION_DIRECTION), u(1));
    assert_eq!(t.get(HEPA, attr::CHANGE_INDICATION), u(change::OK.into()));
    assert_eq!(t.get(HEPA, attr::IN_PLACE_INDICATOR), Value::Bool(true));
    assert_eq!(t.get(HEPA, attr::LAST_CHANGED_TIME), Value::Null);
    let Value::Array(p) = t.get(HEPA, attr::REPLACEMENT_PRODUCT_LIST) else {
        panic!()
    };
    assert_eq!(p.len(), 5);
    assert_eq!(
        p[0].value,
        Value::Structure(vec![
            Element::new(weft_tlv::Tag::Context(0), u(0)),
            Element::new(
                weft_tlv::Tag::Context(1),
                Value::Utf8("012345678905".into())
            ),
        ])
    );
    // The thing's readings.
    assert_eq!(t.report(HEPA, attr::CONDITION, u(35)), Ok(()));
    assert_eq!(t.get(HEPA, attr::CONDITION), u(35));
    assert_eq!(t.report(HEPA, attr::CONDITION, u(101)), Err(()));
    assert_eq!(
        t.report(HEPA, attr::CHANGE_INDICATION, u(change::WARNING.into())),
        Ok(())
    );
    assert_eq!(t.get(HEPA, attr::CHANGE_INDICATION), u(1));
    assert_eq!(t.report(HEPA, attr::CHANGE_INDICATION, u(3)), Err(()));
    assert_eq!(
        t.report(HEPA, attr::IN_PLACE_INDICATOR, Value::Bool(false)),
        Ok(())
    );
    assert_eq!(t.get(HEPA, attr::IN_PLACE_INDICATOR), Value::Bool(false));
    // Fixed: not for the thing to change.
    assert_eq!(t.report(HEPA, attr::DEGRADATION_DIRECTION, u(0)), Err(()));
    assert_eq!(
        t.wr(HEPA, attr::CONDITION, u(10)),
        Status::UNSUPPORTED_WRITE
    );
}

// ResetCondition: Condition back to full for its direction and
// ChangeIndication to OK, the reset handed to the application, and
// LastChangedTime from the wall clock once the node has one.
// req: APP-2.8.7.1-001, APP-2.8.6.5-001
#[test]
fn reset_condition() {
    let mut t = setup(Device::new().with_resource_monitoring(hepa()));
    t.report(HEPA, attr::CONDITION, u(3)).unwrap();
    t.report(HEPA, attr::CHANGE_INDICATION, u(change::CRITICAL.into()))
        .unwrap();
    assert_eq!(t.invoke(HEPA, cmd::RESET_CONDITION), Status::SUCCESS);
    assert_eq!(t.get(HEPA, attr::CONDITION), u(100));
    assert_eq!(t.get(HEPA, attr::CHANGE_INDICATION), u(0));
    assert_eq!(t.resets(), vec![HEPA]);
    // No wall clock: the time of the change is not known.
    assert_eq!(t.get(HEPA, attr::LAST_CHANGED_TIME), Value::Null);
    t.clock(800_000_000);
    t.report(HEPA, attr::CONDITION, u(50)).unwrap();
    assert_eq!(t.invoke(HEPA, cmd::RESET_CONDITION), Status::SUCCESS);
    assert_eq!(t.get(HEPA, attr::LAST_CHANGED_TIME), u(800_000_000));

    // Upward degradation: a fresh resource reads 0.
    let mut c = Config::all(Resource::ActivatedCarbonFilter, vec![]);
    c.condition = Some((80, Direction::Up));
    let mut t = setup(Device::new().with_resource_monitoring(c));
    assert_eq!(t.get(CARBON, attr::DEGRADATION_DIRECTION), u(0));
    assert_eq!(t.get(CARBON, attr::CONDITION), u(80));
    assert_eq!(t.invoke(CARBON, cmd::RESET_CONDITION), Status::SUCCESS);
    assert_eq!(t.get(CARBON, attr::CONDITION), u(0));
    assert_eq!(t.resets(), vec![CARBON]);
}

// The bare cluster: ChangeIndication alone, without Warning, and nothing
// optional.
// req: APP-2.8.4-001, APP-2.8.6.3-001
#[test]
fn change_indication_alone() {
    let mut t = setup(Device::new().with_resource_monitoring(Config::new(Resource::HepaFilter)));
    assert_eq!(t.get(HEPA, FEATURE_MAP), u(0));
    assert_eq!(t.get(HEPA, attr::CHANGE_INDICATION), u(0));
    for a in [
        attr::CONDITION,
        attr::DEGRADATION_DIRECTION,
        attr::IN_PLACE_INDICATOR,
        attr::LAST_CHANGED_TIME,
        attr::REPLACEMENT_PRODUCT_LIST,
    ] {
        assert_eq!(t.rd(HEPA, a), Err(Status::UNSUPPORTED_ATTRIBUTE), "{a}");
    }
    assert!(ids(t.get(HEPA, ACCEPTED_COMMANDS)).is_empty());
    assert_eq!(
        t.invoke(HEPA, cmd::RESET_CONDITION),
        Status::UNSUPPORTED_COMMAND
    );
    // Warning needs WRN.
    assert_eq!(
        t.report(HEPA, attr::CHANGE_INDICATION, u(change::WARNING.into())),
        Err(())
    );
    assert_eq!(
        t.report(HEPA, attr::CHANGE_INDICATION, u(change::CRITICAL.into())),
        Ok(())
    );
    assert_eq!(t.get(HEPA, attr::CHANGE_INDICATION), u(2));
    assert_eq!(t.report(HEPA, attr::CONDITION, u(10)), Err(()));
    // ResetCondition alone, without CON: ChangeIndication goes to OK.
    let mut c = Config::new(Resource::HepaFilter);
    c.reset_condition = true;
    let mut t = setup(Device::new().with_resource_monitoring(c));
    t.report(HEPA, attr::CHANGE_INDICATION, u(change::CRITICAL.into()))
        .unwrap();
    assert_eq!(t.invoke(HEPA, cmd::RESET_CONDITION), Status::SUCCESS);
    assert_eq!(t.get(HEPA, attr::CHANGE_INDICATION), u(0));
}

// LastChangedTime: written by a client (null or a time), reported by the
// thing, and kept over a restart.
// req: APP-2.8.6.5-001
#[test]
fn last_changed_time_is_kept() {
    let mut c = Config::new(Resource::WaterTankLevel);
    c.last_changed_time = true;
    let d = || Device::new().with_resource_monitoring(c.clone());
    let mut t = setup(d());
    assert_eq!(t.get(TANK, attr::LAST_CHANGED_TIME), Value::Null);
    assert_eq!(
        t.wr(TANK, attr::LAST_CHANGED_TIME, u(700_000_000)),
        Status::SUCCESS
    );
    assert!(t.w.node.take_effects().iter().any(|(_, e)| matches!(
        e,
        Effect::Written {
            cluster: TANK,
            attribute: attr::LAST_CHANGED_TIME,
            ..
        }
    )));
    assert_eq!(t.get(TANK, attr::LAST_CHANGED_TIME), u(700_000_000));
    assert_eq!(
        t.wr(TANK, attr::LAST_CHANGED_TIME, Value::Null),
        Status::SUCCESS
    );
    assert_eq!(t.get(TANK, attr::LAST_CHANGED_TIME), Value::Null);
    assert_eq!(
        t.report(TANK, attr::LAST_CHANGED_TIME, u(710_000_000)),
        Ok(())
    );
    assert_eq!(t.get(TANK, attr::LAST_CHANGED_TIME), u(710_000_000));
    let T { w, .. } = t;
    let mut w = w.restart();
    let e = endpoint(&w, d(), (0xFFF1_0001, 1));
    let now = w.now;
    let n = w.node.expose(b"thing", e, now).unwrap();
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut r = support::drbg();
    w.admins[a].join_fabric(&mut r);
    let s = w.case(a, NODE).expect("case");
    let mut t = T { w, a, c: s, n };
    assert_eq!(t.get(TANK, attr::LAST_CHANGED_TIME), u(710_000_000));
}

// The cluster only exists through its aliases, each its own cluster ID,
// side by side on one endpoint.
// req: APP-2.8-001, APP-2.8.1-001
#[test]
fn aliases_side_by_side() {
    let mut t = setup(
        Device::new()
            .with_resource_monitoring(Config::new(Resource::HepaFilter))
            .with_resource_monitoring(Config::new(Resource::ActivatedCarbonFilter))
            .with_resource_monitoring(Config::new(Resource::WaterTankLevel)),
    );
    t.report(CARBON, attr::CHANGE_INDICATION, u(2)).unwrap();
    assert_eq!(t.get(HEPA, attr::CHANGE_INDICATION), u(0));
    assert_eq!(t.get(CARBON, attr::CHANGE_INDICATION), u(2));
    assert_eq!(t.get(TANK, attr::CHANGE_INDICATION), u(0));
    for cl in [HEPA, CARBON, TANK] {
        assert_eq!(t.get(cl, CLUSTER_REVISION), u(1));
    }
}

// Configurations the cluster cannot have are refused: a Condition beyond
// 100 %, more than five replacement products, the same product twice, or
// an identifier that is not of its type.
// req: APP-2.8.6.1-001, APP-2.8.6.6-001
#[test]
fn bad_resource_configs() {
    let w = World::new(CommissioningFlow::Standard);
    let bad = |c: Config| {
        w.node
            .device(Device::new().with_resource_monitoring(c))
            .is_err()
    };
    assert!(!bad(hepa()));
    let mut c = hepa();
    c.condition = Some((101, Direction::Down));
    assert!(bad(c));
    let mut c = hepa();
    c.replacement_products
        .as_mut()
        .unwrap()
        .push(ReplacementProduct::new(product::OEM, "A"));
    assert!(bad(c));
    // Each product in the list is a different one.
    let twice = vec![
        ReplacementProduct::new(product::OEM, "HF-200-X"),
        ReplacementProduct::new(product::OEM, "HF-200-X"),
    ];
    assert!(bad(Config::all(Resource::HepaFilter, twice)));
    let same_value_other_kind = vec![
        ReplacementProduct::new(product::OEM, "96385074"),
        ReplacementProduct::new(product::GTIN_8, "96385074"),
    ];
    assert!(!bad(Config::all(
        Resource::HepaFilter,
        same_value_other_kind
    )));
    for (kind, value) in [
        (product::UPC, "01234567890"),
        (product::GTIN_8, "9638507A"),
        (product::EAN, "400638133393"),
        (product::GTIN_14, "1001234567890"),
        (product::OEM, ""),
        (product::OEM, "123456789012345678901"),
        (5, "1"),
    ] {
        let c = Config::all(
            Resource::HepaFilter,
            vec![ReplacementProduct::new(kind, value)],
        );
        assert!(bad(c), "{kind} {value}");
    }
}

// On a device that follows its thing's reports, ResetCondition goes to
// the thing and Condition and ChangeIndication are what it reports; the
// node stamps LastChangedTime once the thing has done the reset, and not
// for a reset the thing fails.
// req: APP-2.8.7.1-001, CORE-9.12.4.1-001, CORE-9.12.4.2-001
#[test]
fn a_following_device_resets_at_the_thing() {
    let mut t = setup(
        Device::new()
            .with_resource_monitoring(hepa())
            .following_reports(),
    );
    t.clock(900_000_000);
    t.report(HEPA, attr::CONDITION, u(10)).unwrap();
    let (a, c, n) = (t.a, t.c, t.n);
    let unset = t.get(HEPA, attr::LAST_CHANGED_TIME);
    let i = t.w.start_invoke_at(
        a,
        c,
        n,
        HEPA,
        cmd::RESET_CONDITION,
        Value::Structure(vec![]),
        None,
    );
    let cmds = t.w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    let command = cmds[0].1.clone();
    assert_eq!(
        command.effects,
        vec![Effect::ResetCondition { cluster: HEPA }]
    );
    assert_eq!(t.get(HEPA, attr::CONDITION), u(10));
    assert_eq!(t.get(HEPA, attr::LAST_CHANGED_TIME), unset);
    t.report(HEPA, attr::CONDITION, u(100)).unwrap();
    let now = t.w.now;
    assert!(
        t.w.node
            .complete_command(command.ticket, Ok(()), now)
            .unwrap()
    );
    let done = t.w.events_of(a, i).into_iter().any(|e| {
        matches!(e, weft_im::engine::client::ClientEvent::InvokeResponse(_, r)
            if support::status(&r).status == Status::SUCCESS)
    });
    assert!(done);
    assert_eq!(t.get(HEPA, attr::CONDITION), u(100));
    assert_eq!(t.get(HEPA, attr::LAST_CHANGED_TIME), u(900_000_000));
    // A failed reset leaves LastChangedTime as it was.
    t.clock(900_100_000);
    let i = t.w.start_invoke_at(
        a,
        c,
        n,
        HEPA,
        cmd::RESET_CONDITION,
        Value::Structure(vec![]),
        None,
    );
    let cmds = t.w.node.take_commands();
    assert_eq!(t.get(HEPA, attr::LAST_CHANGED_TIME), u(900_000_000));
    let now = t.w.now;
    assert!(
        t.w.node
            .complete_command(cmds[0].1.ticket, Err(Status::FAILURE), now)
            .unwrap()
    );
    let failed = t.w.events_of(a, i).into_iter().any(|e| {
        matches!(e, weft_im::engine::client::ClientEvent::InvokeResponse(_, r)
            if support::status(&r).status == Status::FAILURE)
    });
    assert!(failed);
    assert_eq!(t.get(HEPA, attr::LAST_CHANGED_TIME), u(900_000_000));
}

fn purifier() -> Device {
    Device::new()
        .with_identify(identify())
        .with_groups(false)
        .with_on_off(oo::Config {
            features: 0,
            on: true,
        })
        .with_fan_control(fan::Config::new(2))
        .with_resource_monitoring(hepa())
        .with_resource_monitoring(Config::all(Resource::ActivatedCarbonFilter, vec![]))
}

fn expose(w: &mut World, d: Device, dt: (u32, u16)) -> Result<u16, ExposeError> {
    let e = endpoint(w, d, dt);
    let now = w.now;
    w.node.expose(b"thing", e, now)
}

fn violations(r: Result<u16, ExposeError>) -> Vec<Violation> {
    match r {
        Err(ExposeError::DeviceType(v)) => v,
        r => panic!("{r:?}"),
    }
}

// The Air Purifier device type: Identify and Fan Control, with Groups,
// On/Off and the two filter monitors optional.
// req: DEV-9.3.6-001, DEV-9.3.6-T001, DEV-9.3.6-T002, DEV-9.3.6-T003, DEV-9.3.6-T004, DEV-9.3.6-T005, DEV-9.3.6-T006
#[test]
fn an_air_purifier() {
    let mut w = World::new(CommissioningFlow::Standard);
    let n = expose(&mut w, purifier(), AIR_PURIFIER).unwrap();
    assert!(n > 0);
    let mut w = World::new(CommissioningFlow::Standard);
    let bare = Device::new()
        .with_identify(identify())
        .with_fan_control(fan::Config::new(2));
    expose(&mut w, bare, AIR_PURIFIER).unwrap();
    // Fan Control and Identify are mandatory.
    let mut w = World::new(CommissioningFlow::Standard);
    let no_fan = Device::new()
        .with_identify(identify())
        .with_resource_monitoring(hepa());
    assert_eq!(
        violations(expose(&mut w, no_fan, AIR_PURIFIER)),
        vec![Violation::Cluster {
            device_type: 0x002D,
            cluster: 0x0202,
            server: true,
        }]
    );
    let no_identify = Device::new().with_fan_control(fan::Config::new(2));
    assert_eq!(
        violations(expose(&mut w, no_identify, AIR_PURIFIER)),
        vec![Violation::Cluster {
            device_type: 0x002D,
            cluster: 0x0003,
            server: true,
        }]
    );
    // Revision 3 is the latest.
    assert!(matches!(
        violations(expose(&mut w, purifier(), (0x002D, 4)))[..],
        [Violation::Revision { .. }]
    ));
}

fn room_ac(on_off: u32, lockout: bool) -> Device {
    Device::new()
        .with_identify(identify())
        .with_groups(false)
        .with_on_off(oo::Config {
            features: on_off,
            on: true,
        })
        .with_thermostat(th::Config::heating())
        .with_fan_control(fan::Config {
            speed_max: Some(10),
            ..fan::Config::new(2)
        })
        .with_ui_configuration(ui::Config {
            without_keypad_lockout: !lockout,
            ..Default::default()
        })
        .with_resource_monitoring(hepa())
        .with_resource_monitoring(Config::new(Resource::ActivatedCarbonFilter))
        .with_scenes(weft_node::app::scenes::Config::default())
        .with_measurement(ms::Config::new(Measure::Temperature, None, None))
        .with_measurement(ms::Config::new(Measure::RelativeHumidity, None, None))
}

// The Room Air Conditioner device type: Identify, On/Off with
// DeadFrontBehavior, and Thermostat; the filter monitors, fan, user
// interface and measurements optional; KeypadLockout optional too.
// req: DEV-13.3.7-001, DEV-13.3.7-T001, DEV-13.3.7-T002, DEV-13.3.7-T003, DEV-13.3.7-T004, DEV-13.3.7-T005, DEV-13.3.7-T006, DEV-13.3.7-T007, DEV-13.3.7-T008, DEV-13.3.7-T009, DEV-13.3.7-T010, DEV-13.3.7-T011, DEV-13.3.9-T001, DEV-13.3.9-T002
#[test]
fn a_room_air_conditioner() {
    let mut w = World::new(CommissioningFlow::Standard);
    expose(&mut w, room_ac(oof::DF, true), ROOM_AC).unwrap();
    let mut w = World::new(CommissioningFlow::Standard);
    expose(&mut w, room_ac(oof::DF, false), ROOM_AC).unwrap();
    // The bare minimum.
    let mut w = World::new(CommissioningFlow::Standard);
    let bare = Device::new()
        .with_identify(identify())
        .with_on_off(oo::Config {
            features: oof::DF,
            on: false,
        })
        .with_thermostat(th::Config::heating());
    expose(&mut w, bare, ROOM_AC).unwrap();
    // Without the dead front.
    let mut w = World::new(CommissioningFlow::Standard);
    assert_eq!(
        violations(expose(&mut w, room_ac(0, true), ROOM_AC)),
        vec![Violation::Element {
            device_type: 0x0072,
            cluster: 0x0006,
            name: "DeadFrontBehavior",
        }]
    );
    // Without the thermostat.
    let no_thermostat = Device::new()
        .with_identify(identify())
        .with_on_off(oo::Config {
            features: oof::DF,
            on: false,
        });
    assert_eq!(
        violations(expose(&mut w, no_thermostat, ROOM_AC)),
        vec![Violation::Cluster {
            device_type: 0x0072,
            cluster: 0x0201,
            server: true,
        }]
    );
    // Without On/Off.
    let no_on_off = Device::new()
        .with_identify(identify())
        .with_thermostat(th::Config::heating());
    assert!(
        violations(expose(&mut w, no_on_off, ROOM_AC)).contains(&Violation::Cluster {
            device_type: 0x0072,
            cluster: 0x0006,
            server: true,
        })
    );
}

// KeypadLockout is the cluster's own mandatory attribute everywhere but
// on a Room Air Conditioner or a Temperature Sensor, which may leave it
// out; another device type on the same endpoint that carries the cluster
// without relaxing it keeps it mandatory.
// req: APP-4.5.6.2-001, DEV-13.3.9-T002, DEV-7.4.5-T001
#[test]
fn keypad_lockout_is_optional_only_for_a_room_air_conditioner() {
    let mut w = World::new(CommissioningFlow::Standard);
    let thermostat = |lockout: bool| {
        Device::new()
            .with_identify(identify())
            .with_groups(false)
            .with_thermostat(th::Config::heating())
            .with_ui_configuration(ui::Config {
                without_keypad_lockout: !lockout,
                ..Default::default()
            })
    };
    assert_eq!(
        violations(expose(&mut w, thermostat(false), THERMOSTAT)),
        vec![Violation::Element {
            device_type: 0,
            cluster: ui::ID,
            name: "KeypadLockout",
        }]
    );
    expose(&mut w, thermostat(true), THERMOSTAT).unwrap();
    // A Temperature Sensor relaxes it too.
    let sensor = || {
        Device::new()
            .with_identify(identify())
            .with_measurement(ms::Config::new(Measure::Temperature, None, None))
            .with_ui_configuration(ui::Config {
                without_keypad_lockout: true,
                ..Default::default()
            })
    };
    let mut w = World::new(CommissioningFlow::Standard);
    expose(&mut w, sensor(), (0x0302, 3)).unwrap();
    // A Room Air Conditioner that is also a Thermostat: the Thermostat
    // keeps the cluster's own conformance.
    let mut w = World::new(CommissioningFlow::Standard);
    let mut both = endpoint(&w, room_ac(oof::DF, false), ROOM_AC);
    both.device_types.push(THERMOSTAT);
    let now = w.now;
    assert!(
        violations(w.node.expose(b"thing", both, now)).contains(&Violation::Element {
            device_type: 0,
            cluster: ui::ID,
            name: "KeypadLockout",
        })
    );
    // With a device type that does not carry the cluster at all, the Room
    // Air Conditioner's relaxation stands.
    let mut w = World::new(CommissioningFlow::Standard);
    let mut with_other = endpoint(&w, room_ac(oof::DF, false), ROOM_AC);
    with_other.device_types.push((0x0307, 3));
    let now = w.now;
    w.node.expose(b"thing", with_other, now).unwrap();
    let mut w2 = World::new(CommissioningFlow::Standard);
    let a2 = w2.admin();
    let (_, c2) = w2.commission(a2, NODE);
    let n = expose(&mut w2, room_ac(oof::DF, false), ROOM_AC).unwrap();
    assert_eq!(
        w2.read_at(a2, c2, n, ui::ID, ui::attr::KEYPAD_LOCKOUT),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    let list = ids(w2.read_at(a2, c2, n, ui::ID, ATTRIBUTE_LIST).unwrap());
    assert!(!list.contains(&1));
    assert!(list.contains(&0));
    assert_eq!(
        w2.write(
            a2,
            c2,
            AttributePath::new(n, ui::ID, ui::attr::TEMPERATURE_DISPLAY_MODE),
            u(1)
        )
        .unwrap()[0],
        Status::SUCCESS
    );
}

// A Room Air Conditioner's dead front: Off puts it there and On brings it
// back; while there, the thing may give its readings and fan settings as
// null.
// req: DEV-13.3.8.1-001, DEV-13.3.8.2-001
#[test]
fn a_room_air_conditioner_dead_front() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let n = expose(&mut w, room_ac(oof::DF, true), ROOM_AC).unwrap();
    let mut t = T { w, a, c, n };
    assert_eq!(t.invoke(oo::ID, oo::cmd::OFF), Status::SUCCESS);
    assert_eq!(t.get(oo::ID, oo::attr::ON_OFF), Value::Bool(false));
    assert_eq!(
        t.report(th::ID, th::attr::LOCAL_TEMPERATURE, Value::Null),
        Ok(())
    );
    assert_eq!(t.get(th::ID, th::attr::LOCAL_TEMPERATURE), Value::Null);
    assert_eq!(
        t.report(ms::id::TEMPERATURE, ms::attr::MEASURED_VALUE, Value::Null),
        Ok(())
    );
    assert_eq!(
        t.get(ms::id::TEMPERATURE, ms::attr::MEASURED_VALUE),
        Value::Null
    );
    assert_eq!(
        t.report(
            ms::id::RELATIVE_HUMIDITY,
            ms::attr::MEASURED_VALUE,
            Value::Null
        ),
        Ok(())
    );
    // The fan's settings, null while dead-fronted; a client's null
    // write still changes nothing.
    for a in [fan::attr::PERCENT_SETTING, fan::attr::SPEED_SETTING] {
        assert_ne!(t.get(fan::ID, a), Value::Null);
        assert_eq!(t.report(fan::ID, a, Value::Null), Ok(()));
        assert_eq!(t.get(fan::ID, a), Value::Null);
    }
    assert_eq!(t.invoke(oo::ID, oo::cmd::ON), Status::SUCCESS);
    assert_eq!(t.get(oo::ID, oo::attr::ON_OFF), Value::Bool(true));
    // Back from the dead front, the thing gives its settings again.
    assert_eq!(t.report(fan::ID, fan::attr::SPEED_SETTING, u(4)), Ok(()));
    assert_eq!(t.get(fan::ID, fan::attr::SPEED_SETTING), u(4));
    assert_eq!(t.get(fan::ID, fan::attr::PERCENT_SETTING), u(40));
    assert_eq!(
        t.wr(fan::ID, fan::attr::PERCENT_SETTING, Value::Null),
        Status::SUCCESS
    );
    assert_eq!(t.get(fan::ID, fan::attr::PERCENT_SETTING), u(40));
}

/// A Temperature Sensor endpoint below `parent`, with `tags`.
fn temperature_sensor(w: &World, parent: u16, tags: &[u8]) -> Endpoint {
    let d = Device::new()
        .with_identify(identify())
        .with_measurement(ms::Config::new(Measure::Temperature, None, None));
    let mut e = endpoint(w, d, (0x0302, 2));
    e.parent = parent;
    e.tags = tags
        .iter()
        .map(|&tag| weft_im::model::common::SemanticTag {
            mfg_code: None,
            namespace: 0x08,
            tag,
            label: None,
        })
        .collect();
    weft_im::clusters::descriptor::install(&mut e, 0).unwrap();
    e
}

// Composed devices: an Air Purifier or Room Air Conditioner with two
// Temperature Sensors below it tells them apart by their tags, as the
// System Model's disambiguation requires.
// req: DEV-9.3.4-001, DEV-13.3.5-001
#[test]
fn composed_sensors_are_told_apart() {
    for (d, dt) in [
        (purifier(), AIR_PURIFIER),
        (room_ac(oof::DF, true), ROOM_AC),
    ] {
        let w = World::new(CommissioningFlow::Standard);
        let mut model = weft_im::engine::model::DataModel::default();
        let mut parent = endpoint(&w, d, dt);
        weft_im::clusters::descriptor::install(&mut parent, 0).unwrap();
        model.endpoints.insert(1, parent);
        model.endpoints.insert(2, temperature_sensor(&w, 1, &[]));
        let node: std::collections::BTreeSet<String> = weft_node::runtime::NODE_PROTOCOLS
            .iter()
            .map(|p| p.to_string())
            .collect();
        let check = |m: &weft_im::engine::model::DataModel, n: u16, e: &Endpoint| {
            weft_node::device_types::check(m, n, e, &node)
        };
        assert_eq!(check(&model, 1, &model.endpoints[&1]), vec![]);
        let twin = temperature_sensor(&w, 1, &[]);
        assert!(check(&model, 3, &twin).contains(&Violation::Element {
            device_type: 0,
            cluster: 0x001D,
            name: "TagList",
        }));
        // Tagged apart (Position namespace), both pass.
        model.endpoints.insert(2, temperature_sensor(&w, 1, &[0]));
        let twin = temperature_sensor(&w, 1, &[1]);
        assert_eq!(check(&model, 3, &twin), vec![]);
        assert_eq!(check(&model, 2, &model.endpoints[&2]), vec![]);
    }
}
