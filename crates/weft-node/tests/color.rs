//! Color Control (App 3.2) on a light, end to end, with On/Off, Level
//! Control and Scenes Management beside it.

mod support;

use std::time::Duration;

use support::wire::*;
use support::*;
use weft_im::engine::model::Endpoint;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::color::{self as cc, ColorEffect, Point, Primary, attr, cmd, feature as ccf};
use weft_node::app::identify::{self as idf, IdentifyType};
use weft_node::app::level as lvl;
use weft_node::app::on_off::{self as oo, feature as oof};
use weft_node::app::scenes as sc;
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;
const ACCEPTED_COMMAND_LIST: u32 = 0xFFF9;

/// EnhancedCurrentHue units of one CurrentHue unit.
const HUE: f64 = 65535.0 / 254.0;

fn light(color: cc::Config) -> Device {
    Device::new()
        .with_identify(idf::Config {
            identify_type: IdentifyType::LightOutput,
            trigger_effect: true,
        })
        .with_on_off(oo::Config {
            features: oof::LT,
            on: true,
        })
        .with_level(lvl::Config::light())
        .with_color(color)
        .with_groups(true)
        .with_scenes(sc::Config::default())
}

fn expose(w: &mut World, d: Device) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    // An Extended Color Light with xy; otherwise a Color Temperature
    // Light (Device Library 4.3, 4.4).
    let xy = clusters
        .iter()
        .any(|(id, c)| *id == cc::ID && c.instance.feature_map & cc::feature::XY != 0);
    let mut e = Endpoint {
        device_types: vec![if xy { (0x010D, 4) } else { (0x010C, 4) }],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(b"lamp", e, now).unwrap()
}

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn setup_with(color: cc::Config) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let n = expose(&mut w, light(color));
    w.node.take_effects();
    T { w, a, c, n }
}

fn setup() -> T {
    setup_with(cc::Config::extended_color())
}

/// A command's fields, with OptionsMask and OptionsOverride of 0 after
/// them.
fn with_opts(f: &[Value]) -> Value {
    let mut v: Vec<(u8, Value)> = f
        .iter()
        .enumerate()
        .map(|(i, v)| (i as u8, v.clone()))
        .collect();
    let n = v.len() as u8;
    v.push((n, u(0)));
    v.push((n + 1, u(0)));
    fields(&v)
}

fn s(v: i64) -> Value {
    Value::Signed(v)
}

fn num(v: &Value) -> u64 {
    match v {
        Value::Unsigned(n) => *n,
        v => panic!("unsigned: {v:?}"),
    }
}

impl T {
    fn invoke(&mut self, cl: u32, id: u32, f: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        status(
            &self
                .w
                .invoke_at(a, c, n, cl, id, f, None)
                .expect("a response"),
        )
        .status
    }

    fn cc(&mut self, id: u32, f: &[Value]) -> Status {
        self.invoke(cc::ID, id, with_opts(f))
    }

    fn read(&mut self, cl: u32, at: u32) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, cl, at).expect("readable")
    }

    fn get(&mut self, at: u32) -> u64 {
        num(&self.read(cc::ID, at))
    }

    fn write(&mut self, cl: u32, at: u32, v: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .write(a, c, AttributePath::new(n, cl, at), v)
            .unwrap()[0]
    }

    fn ms(&mut self, ms: u64) {
        self.w.advance(Duration::from_millis(ms));
    }

    fn hue(&mut self) -> u64 {
        self.get(attr::CURRENT_HUE)
    }

    fn ehue(&mut self) -> u64 {
        self.get(attr::ENHANCED_CURRENT_HUE)
    }

    fn sat(&mut self) -> u64 {
        self.get(attr::CURRENT_SATURATION)
    }

    fn xy(&mut self) -> (u64, u64) {
        (self.get(attr::CURRENT_X), self.get(attr::CURRENT_Y))
    }

    fn mireds(&mut self) -> u64 {
        self.get(attr::COLOR_TEMPERATURE_MIREDS)
    }

    fn modes(&mut self) -> (u64, u64) {
        (
            self.get(attr::COLOR_MODE),
            self.get(attr::ENHANCED_COLOR_MODE),
        )
    }

    fn remaining(&mut self) -> u64 {
        self.get(attr::REMAINING_TIME)
    }

    fn effects(&mut self) -> Vec<ColorEffect> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::Color(c) => Some(c),
                _ => None,
            })
            .collect()
    }

    /// Hue and saturation at once.
    fn hs(&mut self, hue: u64, sat: u64) {
        let st = self.cc(cmd::MOVE_TO_HUE_AND_SATURATION, &[u(hue), u(sat), u(0)]);
        assert_eq!(st, Status::SUCCESS);
    }

    fn subscribe(&mut self, attrs: &[u32]) {
        let (a, c, n) = (self.a, self.c, self.n);
        let paths = attrs
            .iter()
            .map(|at| AttributePath::new(n, cc::ID, *at))
            .collect();
        self.w
            .subscribe_attributes(a, c, paths, 3600)
            .expect("subscribed");
        self.w.take_attribute_reports(a);
    }

    /// The Color Control attributes reported since the last call.
    fn reported(&mut self) -> Vec<u32> {
        let a = self.a;
        self.w
            .take_attribute_reports(a)
            .into_iter()
            .flatten()
            .filter(|(p, _)| p.cluster == Some(cc::ID))
            .map(|(p, _)| p.attribute.unwrap())
            .collect()
    }
}

fn near(v: u64, want: u64, by: u64) -> bool {
    v.abs_diff(want) <= by
}

// ----- the cluster -------------------------------------------------------

// The cluster as configured: revision, features and capabilities, the
// temperatures, primaries, white and color points and drift compensation.
// req: APP-3.2.1-001, APP-3.2.4-001, APP-3.2.7.7-001, APP-3.2.7.8-001, APP-3.2.7.9-004, APP-3.2.7.10-001, APP-3.2.7.11-001, APP-3.2.7.11.1-006, APP-3.2.7.11.1-020, APP-3.2.7.11.1-021, APP-3.2.7.11.1-022, APP-3.2.7.11.1-023, APP-3.2.7.11.1-024, APP-3.2.7.11.1-025, APP-3.2.7.11.1-027, APP-3.2.7.11.1-030, APP-3.2.7.11.1-031, APP-3.2.7.11.1-032, APP-3.2.7.11.1-033, APP-3.2.7.11.1-034, APP-3.2.7.11.1-035, APP-3.2.7.11.1-036, APP-3.2.7.11.1-037, APP-3.2.7.11.1-038, APP-3.2.7.11.1-039, APP-3.2.7.11.1-040, APP-3.2.7.11.1-041, APP-3.2.7.11.1-042, APP-3.2.7.11.1-043, APP-3.2.7.11.1-044, APP-3.2.7.11.1-045, APP-3.2.7.11.1-046, APP-3.2.7.11.1-047, APP-3.2.7.11.1-048, APP-3.2.7.11.1-049, APP-3.2.7.11.1-050, APP-3.2.7.11.1-051
#[test]
fn the_cluster_as_configured() {
    let p = |x, y, i| Primary {
        point: Point { x, y },
        intensity: i,
    };
    let mut config = cc::Config::extended_color();
    config.primaries = Some(vec![
        p(45000, 19000, Some(254)),
        p(11000, 46000, Some(200)),
        p(9000, 3000, None),
    ]);
    config.white_point = Some(Point { x: 20493, y: 21561 });
    config.color_points = Some([
        p(45000, 19000, Some(254)),
        p(11000, 46000, Some(180)),
        p(9000, 3000, None),
    ]);
    config.drift = Some((2, "thermal".into()));
    let mut t = setup_with(config);
    assert_eq!(t.read(cc::ID, CLUSTER_REVISION), u(9));
    assert_eq!(t.read(cc::ID, FEATURE_MAP), u(0x1F));
    assert_eq!(t.get(attr::COLOR_CAPABILITIES), 0x1F);
    assert_eq!(t.get(attr::COLOR_TEMP_PHYSICAL_MIN_MIREDS), 153);
    assert_eq!(t.get(attr::COLOR_TEMP_PHYSICAL_MAX_MIREDS), 500);
    assert_eq!(t.get(attr::COUPLE_COLOR_TEMP_TO_LEVEL_MIN_MIREDS), 153);
    assert_eq!(t.modes(), (2, 2));
    assert_eq!(t.mireds(), 370);
    assert_eq!(t.get(attr::NUMBER_OF_PRIMARIES), 3);
    assert_eq!(t.get(attr::primary_x(1)), 45000);
    assert_eq!(t.get(attr::primary_x(2) + 1), 46000);
    assert_eq!(t.get(attr::primary_x(2) + 2), 200);
    assert_eq!(t.read(cc::ID, attr::primary_x(3) + 2), Value::Null);
    assert_eq!(t.get(attr::WHITE_POINT_Y), 21561);
    assert_eq!(t.get(attr::COLOR_POINT_GX), 11000);
    assert_eq!(t.get(attr::COLOR_POINT_G_INTENSITY), 180);
    assert_eq!(t.read(cc::ID, attr::COLOR_POINT_B_INTENSITY), Value::Null);
    assert_eq!(t.get(attr::DRIFT_COMPENSATION), 2);
    assert_eq!(
        t.read(cc::ID, attr::COMPENSATION_TEXT),
        Value::Utf8("thermal".into())
    );
    // Primaries 1 to 3 without gaps, and none past them.
    let list = t.read(cc::ID, ATTRIBUTE_LIST);
    let Value::Array(items) = list else {
        panic!("list")
    };
    let ids: Vec<u64> = items.iter().map(|e| num(&e.value)).collect();
    for k in 1..=3 {
        let x = u64::from(attr::primary_x(k));
        assert!(ids.contains(&x) && ids.contains(&(x + 1)) && ids.contains(&(x + 2)));
    }
    assert!(!ids.contains(&u64::from(attr::primary_x(4))));
    for a in [attr::COLOR_MODE, attr::COLOR_TEMPERATURE_MIREDS] {
        assert!(ids.contains(&u64::from(a)));
    }

    // A temperature light: only CT, and so no hue, xy or loop.
    let mut t = setup_with(cc::Config::color_temperature(200, 454));
    assert_eq!(t.read(cc::ID, FEATURE_MAP), u(u64::from(ccf::CT)));
    assert_eq!(t.get(attr::COLOR_CAPABILITIES), u64::from(ccf::CT));
    assert_eq!(t.get(attr::NUMBER_OF_PRIMARIES), 0);
    let (a, c, n) = (t.a, t.c, t.n);
    assert!(t.w.read_at(a, c, n, cc::ID, attr::CURRENT_X).is_err());
    let Value::Array(cmds) = t.read(cc::ID, ACCEPTED_COMMAND_LIST) else {
        panic!("list")
    };
    let cmds: Vec<u64> = cmds.iter().map(|e| num(&e.value)).collect();
    assert_eq!(
        cmds,
        [
            cmd::MOVE_TO_COLOR_TEMPERATURE,
            cmd::STOP_MOVE_STEP,
            cmd::MOVE_COLOR_TEMPERATURE,
            cmd::STEP_COLOR_TEMPERATURE
        ]
        .map(u64::from)
    );

    // NumberOfPrimaries unknown is null.
    let mut config = cc::Config::extended_color();
    config.primaries = None;
    let mut t = setup_with(config);
    assert_eq!(t.read(cc::ID, attr::NUMBER_OF_PRIMARIES), Value::Null);
}

// Settings the cluster does not allow are refused when the endpoint is
// built.
// req: APP-3.2.7.11.1-027, APP-3.2.7.11.1-051
#[test]
fn settings_out_of_bounds() {
    let mut w = World::new(CommissioningFlow::Standard);
    let refused = |w: &mut World, c: cc::Config| w.node.device(light(c)).is_err();
    let mut c = cc::Config::extended_color();
    c.temperatures = Some(cc::Temperatures {
        physical_min: 153,
        physical_max: 500,
        couple_min: 100,
    });
    assert!(refused(&mut w, c));
    let mut c = cc::Config::extended_color();
    c.features = ccf::XY;
    assert!(refused(&mut w, c), "temperatures without CT");
    let mut c = cc::Config::extended_color();
    c.features &= !ccf::EHUE;
    assert!(refused(&mut w, c), "ColorLoop needs EnhancedHue");
    let mut c = cc::Config::extended_color();
    c.primaries = Some(vec![
        Primary {
            point: Point { x: 1, y: 1 },
            intensity: None
        };
        7
    ]);
    assert!(refused(&mut w, c));
}

// ----- hue and saturation --------------------------------------------------

// MoveToHue: continuous, over TransitionTime, in the direction asked; the
// shortest of two equal ways is up. CurrentHue follows the enhanced hue.
// req: APP-3.2-001, APP-3.2.7.2-001, APP-3.2.7.11.1-004, APP-3.2.8.4.1-001, APP-3.2.8.4.2-001, APP-3.2.8.4.3-001, APP-3.2.8.4.4-001, APP-3.2.8.4.5-001, APP-3.2.8.4.5-002, APP-3.2.8.4.5-003, APP-3.2.8.1-001, APP-3.2.8.1-002, APP-3.2.7.10-001
#[test]
fn move_to_hue() {
    let mut t = setup();
    t.hs(0, 200);
    assert_eq!(t.modes(), (0, 0));
    t.effects();
    // Shortest: up 100 rather than down 154.
    assert_eq!(
        t.cc(cmd::MOVE_TO_HUE, &[u(100), u(0), u(10)]),
        Status::SUCCESS
    );
    assert_eq!(
        t.effects(),
        [ColorEffect::HueSaturation {
            hue: Some((100.0 * HUE).round() as u16),
            saturation: None,
            transition_ms: 1000
        }]
    );
    t.ms(500);
    assert!(near(t.hue(), 50, 1), "{}", t.hue());
    t.ms(500);
    assert_eq!(t.hue(), 100);
    // Longest: up 204 rather than down 50.
    t.cc(cmd::MOVE_TO_HUE, &[u(50), u(1), u(10)]);
    t.ms(500);
    assert!(near(t.hue(), 202, 1), "{}", t.hue());
    t.ms(500);
    assert_eq!(t.hue(), 50);
    // Equal ways: up.
    t.hs(0, 200);
    t.cc(cmd::MOVE_TO_HUE, &[u(127), u(0), u(10)]);
    t.ms(500);
    assert!(near(t.hue(), 64, 1), "{}", t.hue());
    t.ms(500);
    // Down and Up.
    t.cc(cmd::MOVE_TO_HUE, &[u(100), u(3), u(10)]);
    t.ms(500);
    assert!(near(t.hue(), 113, 1), "{}", t.hue());
    t.ms(500);
    t.cc(cmd::MOVE_TO_HUE, &[u(90), u(2), u(10)]);
    t.ms(500);
    assert!(near(t.hue(), 222, 1), "{}", t.hue());
    t.ms(500);
    assert_eq!(t.hue(), 90);
    // The highest hue is kept as such.
    t.cc(cmd::MOVE_TO_HUE, &[u(254), u(0), u(0)]);
    assert_eq!(t.hue(), 254);
    assert_eq!(t.sat(), 200);
    // A field out of range.
    assert_eq!(
        t.cc(cmd::MOVE_TO_HUE, &[u(255), u(0), u(0)]),
        Status::CONSTRAINT_ERROR
    );
}

// A saturation command leaves a hue transition running, and a hue command
// a saturation one; a Stop of MoveHue or MoveSaturation stops both.
// req: APP-3.2.5.2-001, APP-3.2.5.2-002, APP-3.2.8.4.5-009, APP-3.2.8.4.5-010, APP-3.2.8.4.5-025, APP-3.2.8.4.5-026, APP-3.2.8.4.5-017, APP-3.2.8.4.5-018, APP-3.2.8.4.5-019, APP-3.2.7.3-001, APP-3.2.7.3-002
#[test]
fn hue_and_saturation_move_apart() {
    let mut t = setup();
    t.hs(0, 0);
    t.cc(cmd::MOVE_TO_HUE, &[u(100), u(0), u(20)]);
    t.ms(500);
    t.cc(cmd::MOVE_TO_SATURATION, &[u(100), u(10)]);
    t.ms(500);
    assert!(near(t.hue(), 50, 1));
    assert!(near(t.sat(), 50, 1));
    t.ms(1000);
    assert_eq!((t.hue(), t.sat()), (100, 100));
    // The other way round.
    t.cc(cmd::MOVE_TO_SATURATION, &[u(200), u(20)]);
    t.ms(500);
    t.cc(cmd::MOVE_TO_HUE, &[u(150), u(0), u(10)]);
    t.ms(1000);
    assert_eq!(t.hue(), 150);
    assert!(near(t.sat(), 175, 1), "{}", t.sat());
    t.ms(500);
    assert_eq!(t.sat(), 200);
    // MoveHue Stop stops both, ignoring the rate.
    t.cc(cmd::MOVE_TO_HUE, &[u(250), u(2), u(20)]);
    t.cc(cmd::MOVE_TO_SATURATION, &[u(0), u(20)]);
    t.ms(1000);
    assert_eq!(t.cc(cmd::MOVE_HUE, &[u(0), u(0)]), Status::SUCCESS);
    let (h, s) = (t.hue(), t.sat());
    assert!(near(h, 200, 1) && near(s, 100, 1), "{h} {s}");
    t.ms(2000);
    assert_eq!((t.hue(), t.sat()), (h, s));
    assert_eq!(t.remaining(), 0);
    // And MoveSaturation Stop.
    t.cc(cmd::MOVE_TO_HUE, &[u(0), u(2), u(20)]);
    t.cc(cmd::MOVE_TO_SATURATION, &[u(200), u(20)]);
    t.ms(1000);
    assert_eq!(t.cc(cmd::MOVE_SATURATION, &[u(0), u(7)]), Status::SUCCESS);
    let (h, s) = (t.hue(), t.sat());
    t.ms(2000);
    assert_eq!((t.hue(), t.sat()), (h, s));
    // A Stop with nothing moving is accepted and does nothing.
    assert_eq!(t.cc(cmd::MOVE_HUE, &[u(0), u(9)]), Status::SUCCESS);
}

// MoveHue goes round the circle until stopped; a zero rate is refused.
// req: APP-3.2.8.4.5-004, APP-3.2.8.4.5-005, APP-3.2.8.4.5-006, APP-3.2.8.4.5-007, APP-3.2.8.4.5-008, APP-3.2.7.4-001
#[test]
fn move_hue() {
    let mut t = setup();
    t.hs(240, 254);
    t.effects();
    assert_eq!(t.cc(cmd::MOVE_HUE, &[u(1), u(0)]), Status::INVALID_COMMAND);
    assert_eq!(t.cc(cmd::MOVE_HUE, &[u(3), u(0)]), Status::INVALID_COMMAND);
    assert_eq!(
        t.cc(cmd::MOVE_HUE, &[u(2), u(10)]),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(t.cc(cmd::MOVE_HUE, &[u(1), u(10)]), Status::SUCCESS);
    assert_eq!(
        t.effects(),
        [ColorEffect::HueMove {
            per_second: (10.0 * HUE).round() as i32
        }]
    );
    // A move without end.
    assert_eq!(t.remaining(), 65534);
    t.ms(3000);
    // Past the top, round from the bottom.
    assert!(near(t.hue(), 16, 1), "{}", t.hue());
    t.cc(cmd::MOVE_HUE, &[u(3), u(20)]);
    t.ms(1000);
    assert!(near(t.hue(), 250, 1), "{}", t.hue());
    t.cc(cmd::MOVE_HUE, &[u(0), u(0)]);
    assert_eq!(t.remaining(), 0);
    assert_eq!(t.modes(), (0, 0));
}

// StepHue wraps round; StepSaturation stops at the ends, taking
// proportionally less time; MoveSaturation stops at the ends; zero steps
// and rates are refused.
// req: APP-3.2.8.4.5-011, APP-3.2.8.4.5-012, APP-3.2.8.4.5-013, APP-3.2.8.4.5-014, APP-3.2.8.4.5-015, APP-3.2.8.4.5-016, APP-3.2.8.4.5-020, APP-3.2.8.4.5-021, APP-3.2.8.4.5-022, APP-3.2.8.4.5-023, APP-3.2.8.4.5-024, APP-3.2.8.4.5-027, APP-3.2.8.4.5-028, APP-3.2.8.4.5-029, APP-3.2.8.4.5-030, APP-3.2.8.4.5-031, APP-3.2.8.4.5-032
#[test]
fn steps_and_saturation_moves() {
    let mut t = setup();
    t.hs(250, 200);
    assert_eq!(
        t.cc(cmd::STEP_HUE, &[u(1), u(0), u(0)]),
        Status::INVALID_COMMAND
    );
    assert_eq!(t.cc(cmd::STEP_HUE, &[u(1), u(10), u(10)]), Status::SUCCESS);
    t.ms(500);
    assert!(near(t.hue(), 1, 1), "{}", t.hue());
    t.ms(500);
    assert_eq!(t.hue(), 6);
    t.cc(cmd::STEP_HUE, &[u(3), u(10), u(0)]);
    assert_eq!(t.hue(), 250);
    // Saturation: cut short at 254.
    assert_eq!(
        t.cc(cmd::STEP_SATURATION, &[u(1), u(0), u(0)]),
        Status::INVALID_COMMAND
    );
    t.cc(cmd::STEP_SATURATION, &[u(1), u(100), u(10)]);
    assert_eq!(t.remaining(), 6);
    t.ms(540);
    assert_eq!(t.sat(), 254);
    assert_eq!(t.remaining(), 0);
    t.cc(cmd::STEP_SATURATION, &[u(1), u(100), u(10)]);
    assert_eq!((t.sat(), t.remaining()), (254, 0));
    t.cc(cmd::STEP_SATURATION, &[u(3), u(4), u(0)]);
    assert_eq!(t.sat(), 250);
    // MoveSaturation to the ends.
    assert_eq!(
        t.cc(cmd::MOVE_SATURATION, &[u(3), u(0)]),
        Status::INVALID_COMMAND
    );
    t.cc(cmd::MOVE_SATURATION, &[u(3), u(100)]);
    t.ms(1000);
    assert!(near(t.sat(), 150, 1));
    t.ms(2000);
    assert_eq!(t.sat(), 0);
    t.cc(cmd::MOVE_SATURATION, &[u(1), u(254)]);
    t.ms(2000);
    assert_eq!(t.sat(), 254);
    assert_eq!(t.modes(), (0, 0));
}

// MoveToHueAndSaturation and the Enhanced commands: EnhancedColorMode 3,
// ColorMode 0; the enhanced hue to 16 bits.
// req: APP-3.2.8.4.5-033, APP-3.2.8.4.5-034, APP-3.2.8.4.5-035, APP-3.2.8.4.5-061, APP-3.2.8.4.5-062, APP-3.2.8.4.5-063, APP-3.2.8.4.5-064, APP-3.2.8.4.5-065, APP-3.2.8.4.5-066, APP-3.2.8.4.5-067, APP-3.2.8.4.5-068, APP-3.2.8.4.5-069, APP-3.2.8.4.5-070, APP-3.2.8.4.5-071, APP-3.2.8.4.5-072, APP-3.2.8.4.5-073, APP-3.2.8.4.5-074, APP-3.2.8.4.5-075, APP-3.2.8.4.5-076, APP-3.2.8.4.5-077, APP-3.2.8.4.5-078, APP-3.2.8.4.5-079, APP-3.2.8.4.5-080, APP-3.2.8.4.5-081, APP-3.2.8.4.5-082, APP-3.2.8.4.5-083, APP-3.2.8.4.5-084, APP-3.2.8.4.5-085, APP-3.2.8.4.5-086, APP-3.2.8.4.5-087, APP-3.2.8.4.5-088, APP-3.2.8.4.5-089, APP-3.2.7.11.1-001, APP-3.2.7.11.1-007, APP-3.2.7.11.1-008, APP-3.2.7.11.1-009
#[test]
fn enhanced_hue() {
    let mut t = setup();
    t.cc(cmd::MOVE_TO_HUE_AND_SATURATION, &[u(100), u(100), u(10)]);
    assert_eq!(t.modes(), (0, 0));
    t.ms(1000);
    assert_eq!((t.hue(), t.sat()), (100, 100));
    t.cc(cmd::ENHANCED_MOVE_TO_HUE, &[u(40000), u(0), u(10)]);
    assert_eq!(t.modes(), (0, 3));
    t.ms(1000);
    assert_eq!(t.ehue(), 40000);
    assert_eq!(t.hue(), 155);
    // A plain command keeps ColorMode 0, so EnhancedColorMode stays.
    t.cc(cmd::MOVE_TO_SATURATION, &[u(10), u(0)]);
    assert_eq!(t.modes(), (0, 3));
    t.cc(cmd::ENHANCED_MOVE_HUE, &[u(1), u(1000)]);
    t.ms(2000);
    assert!(near(t.ehue(), 42000, 2), "{}", t.ehue());
    assert_eq!(
        t.cc(cmd::ENHANCED_MOVE_HUE, &[u(1), u(0)]),
        Status::INVALID_COMMAND
    );
    t.cc(cmd::ENHANCED_MOVE_HUE, &[u(0), u(0)]);
    let e = t.ehue();
    t.ms(1000);
    assert_eq!(t.ehue(), e);
    assert_eq!(
        t.cc(cmd::ENHANCED_STEP_HUE, &[u(1), u(0), u(0)]),
        Status::INVALID_COMMAND
    );
    t.cc(cmd::ENHANCED_MOVE_TO_HUE, &[u(100), u(0), u(0)]);
    t.cc(cmd::ENHANCED_STEP_HUE, &[u(3), u(1000), u(10)]);
    t.ms(500);
    assert!(near(t.ehue(), 65135, 2), "{}", t.ehue());
    t.ms(500);
    assert!(near(t.ehue(), 64635, 1), "{}", t.ehue());
    t.cc(
        cmd::ENHANCED_MOVE_TO_HUE_AND_SATURATION,
        &[u(1000), u(254), u(10)],
    );
    t.ms(1000);
    assert_eq!((t.ehue(), t.sat()), (1000, 254));
    // From xy, a plain hue command copies ColorMode 0 into
    // EnhancedColorMode.
    t.cc(cmd::MOVE_TO_COLOR, &[u(20000), u(20000), u(0)]);
    assert_eq!(t.modes(), (1, 1));
    t.cc(cmd::MOVE_TO_HUE, &[u(10), u(0), u(0)]);
    assert_eq!(t.modes(), (0, 0));
}

// ----- xy --------------------------------------------------------------------

// MoveToColor, MoveColor until x or y can go no further, StepColor; a
// command from another mode starts from the color converted.
// req: APP-3.2.7.5-001, APP-3.2.7.5-002, APP-3.2.7.6-001, APP-3.2.7.6-002, APP-3.2.8.4.5-037, APP-3.2.8.4.5-038, APP-3.2.8.4.5-039, APP-3.2.8.4.5-040, APP-3.2.8.4.5-041, APP-3.2.8.4.5-042, APP-3.2.8.4.5-043, APP-3.2.8.4.5-044, APP-3.2.8.4.5-046, APP-3.2.8.4.5-047, APP-3.2.8.4.5-048, APP-3.2.8.4.5-049, APP-3.2.8.4.5-050, APP-3.2.8.4.5-051, APP-3.2.8.4.5-052, APP-3.2.8.4.5-053, APP-3.2.8.4.5-054
#[test]
fn xy() {
    let mut t = setup();
    // Red in hue and saturation is the sRGB red primary in xy.
    t.hs(0, 254);
    assert_eq!(
        t.cc(cmd::STEP_COLOR, &[s(0), s(0), u(0)]),
        Status::INVALID_COMMAND
    );
    t.cc(cmd::STEP_COLOR, &[s(1), s(1), u(0)]);
    assert_eq!(t.modes(), (1, 1));
    let (x, y) = t.xy();
    assert!(near(x, 41943, 150) && near(y, 21627, 150), "{x} {y}");
    t.effects();
    // A straight line.
    t.cc(cmd::MOVE_TO_COLOR, &[u(30000), u(20000), u(10)]);
    assert_eq!(
        t.effects(),
        [ColorEffect::Xy {
            point: Point { x: 30000, y: 20000 },
            transition_ms: 1000
        }]
    );
    t.ms(500);
    let (mx, my) = t.xy();
    assert!(near(mx, (x + 30000) / 2, 2) && near(my, (y + 20000) / 2, 2));
    t.ms(500);
    assert_eq!(t.xy(), (30000, 20000));
    // MoveColor: x reaches its end first, and the move stops there.
    t.cc(cmd::MOVE_COLOR, &[s(1000), s(-500)]);
    t.ms(10_000);
    assert_eq!(t.xy(), (40000, 15000));
    t.ms(30_000);
    let (x, y) = t.xy();
    assert_eq!(x, 65279);
    assert!(near(y, 2361, 1), "{y}");
    // Both zero: a stop and nothing more.
    t.cc(cmd::MOVE_COLOR, &[s(-1000), s(1000)]);
    t.ms(1000);
    assert_eq!(t.cc(cmd::MOVE_COLOR, &[s(0), s(0)]), Status::SUCCESS);
    let at = t.xy();
    t.ms(2000);
    assert_eq!(t.xy(), at);
    // StepColor, cut at the ends.
    t.cc(cmd::MOVE_TO_COLOR, &[u(30000), u(100), u(0)]);
    t.cc(cmd::STEP_COLOR, &[s(-1000), s(-1000), u(10)]);
    t.ms(500);
    t.ms(500);
    assert_eq!(t.xy(), (29000, 0));
    assert_eq!(
        t.cc(cmd::MOVE_TO_COLOR, &[u(65280), u(0), u(0)]),
        Status::CONSTRAINT_ERROR
    );
}

// ----- color temperature -------------------------------------------------

// MoveToColorTemperature is clipped at the physical limits; Move and Step
// stop at the bounds of their fields, a field of 0 being the physical
// limit; a temperature from xy is McCamy's.
// req: APP-3.2.7.9-001, APP-3.2.7.9-003, APP-3.2.8.1-003, APP-3.2.8.4.5-056, APP-3.2.8.4.5-057, APP-3.2.8.4.5-058, APP-3.2.8.4.5-059, APP-3.2.8.4.5-060, APP-3.2.8.4.5-111, APP-3.2.8.4.5-112, APP-3.2.8.4.5-113, APP-3.2.8.4.5-114, APP-3.2.8.4.5-115, APP-3.2.8.4.5-116, APP-3.2.8.4.5-117, APP-3.2.8.4.5-118, APP-3.2.8.4.5-119, APP-3.2.8.4.5-120, APP-3.2.8.4.5-121, APP-3.2.8.4.5-122, APP-3.2.8.4.5-123, APP-3.2.8.4.5-124, APP-3.2.8.4.5-125, APP-3.2.8.4.5-126, APP-3.2.8.4.5-127, APP-3.2.8.4.5-128, APP-3.2.8.4.5-129, APP-3.2.8.4.5-130, APP-3.2.8.4.5-131, APP-3.2.8.4.5-132, APP-3.2.8.4.5-133, APP-3.2.8.4.5-134, APP-3.2.8.4.5-135, APP-3.2.8.4.5-136, APP-3.2.8.4.5-137, APP-3.2.8.4.5-138, APP-3.2.8.4.5-139, APP-3.2.7.11.1-023, APP-3.2.7.11.1-024
#[test]
fn color_temperature() {
    let mut t = setup();
    // D65 in xy is 6504 K, 154 mireds.
    t.cc(cmd::MOVE_TO_COLOR, &[u(20493), u(21561), u(0)]);
    t.cc(
        cmd::STEP_COLOR_TEMPERATURE,
        &[u(1), u(10), u(0), u(0), u(0)],
    );
    assert_eq!(t.modes(), (2, 2));
    assert!(near(t.mireds(), 164, 2), "{}", t.mireds());
    t.effects();
    t.cc(cmd::MOVE_TO_COLOR_TEMPERATURE, &[u(100), u(10)]);
    assert_eq!(
        t.effects(),
        [ColorEffect::Temperature {
            mireds: 153,
            transition_ms: 1000
        }]
    );
    t.ms(1000);
    assert_eq!(t.mireds(), 153);
    t.cc(cmd::MOVE_TO_COLOR_TEMPERATURE, &[u(600), u(0)]);
    assert_eq!(t.mireds(), 500);
    t.cc(cmd::MOVE_TO_COLOR_TEMPERATURE, &[u(200), u(0)]);
    // Move up to a maximum of 300, and stop there.
    assert_eq!(
        t.cc(cmd::MOVE_COLOR_TEMPERATURE, &[u(1), u(0), u(0), u(300)]),
        Status::INVALID_COMMAND
    );
    t.cc(cmd::MOVE_COLOR_TEMPERATURE, &[u(1), u(10), u(0), u(300)]);
    assert_eq!(t.remaining(), 100);
    t.ms(5000);
    assert_eq!(t.mireds(), 250);
    t.ms(15_000);
    assert_eq!(t.mireds(), 300);
    // Down to the physical minimum: the field is 0.
    t.cc(cmd::MOVE_COLOR_TEMPERATURE, &[u(3), u(100), u(0), u(0)]);
    t.ms(3000);
    assert_eq!(t.mireds(), 153);
    // Stop.
    t.cc(cmd::MOVE_COLOR_TEMPERATURE, &[u(1), u(10), u(0), u(0)]);
    t.ms(1000);
    assert_eq!(
        t.cc(cmd::MOVE_COLOR_TEMPERATURE, &[u(0), u(0), u(0), u(0)]),
        Status::SUCCESS
    );
    let m = t.mireds();
    assert_eq!(m, 163);
    t.ms(2000);
    assert_eq!(t.mireds(), m);
    // Step up, stopped at the maximum field, in proportion of the time.
    assert_eq!(
        t.cc(
            cmd::STEP_COLOR_TEMPERATURE,
            &[u(1), u(0), u(10), u(0), u(0)]
        ),
        Status::INVALID_COMMAND
    );
    t.cc(
        cmd::STEP_COLOR_TEMPERATURE,
        &[u(1), u(100), u(10), u(0), u(200)],
    );
    t.ms(370);
    assert_eq!(t.mireds(), 200);
    assert_eq!(t.remaining(), 0);
    // Down past a minimum field: stopped there.
    t.cc(
        cmd::STEP_COLOR_TEMPERATURE,
        &[u(3), u(100), u(0), u(180), u(0)],
    );
    assert_eq!(t.mireds(), 180);
    // A minimum field above the temperature does not move it up.
    t.cc(
        cmd::STEP_COLOR_TEMPERATURE,
        &[u(3), u(10), u(0), u(250), u(0)],
    );
    assert_eq!(t.mireds(), 180);
}

// ----- the color loop --------------------------------------------------------

// ColorLoopSet: each attribute only with its UpdateFlags bit; activation
// from the start hue or the current one, storing the hue; direction and
// time take effect at once; deactivation restores the stored hue; only
// ColorLoopSet stops the loop, and hue commands wait for it.
// req: APP-3.2.6.2.1-002, APP-3.2.6.2.1-003, APP-3.2.6.2.1-004, APP-3.2.6.2.1-005, APP-3.2.6.2.1-006, APP-3.2.6.2.1-007, APP-3.2.6.2.1-008, APP-3.2.6.2.1-009, APP-3.2.6.2.1-010, APP-3.2.6.2.1-011, APP-3.2.6.2.1-012, APP-3.2.6.2.1-013, APP-3.2.7.11.1-010, APP-3.2.7.11.1-011, APP-3.2.7.11.1-012, APP-3.2.7.11.1-013, APP-3.2.7.11.1-014, APP-3.2.7.11.1-015, APP-3.2.7.11.1-016, APP-3.2.7.11.1-017, APP-3.2.7.11.1-018, APP-3.2.7.11.1-019, APP-3.2.8.1-004, APP-3.2.8.4.5-091, APP-3.2.8.4.5-092, APP-3.2.8.4.5-093, APP-3.2.8.4.5-094, APP-3.2.8.4.5-095, APP-3.2.8.4.5-096, APP-3.2.8.4.5-097, APP-3.2.8.4.5-098, APP-3.2.8.4.5-099, APP-3.2.8.4.5-100, APP-3.2.8.4.5-101, APP-3.2.8.4.5-102, APP-3.2.8.4.5-103, APP-3.2.8.4.5-104, APP-3.2.8.4.5-105, APP-3.2.8.4.5-106, APP-3.2.8.4.5-107
#[test]
fn color_loop() {
    let mut t = setup();
    t.cc(
        cmd::ENHANCED_MOVE_TO_HUE_AND_SATURATION,
        &[u(30000), u(254), u(0)],
    );
    let set = |t: &mut T, flags: u64, action: u64, dir: u64, time: u64, start: u64| {
        t.cc(
            cmd::COLOR_LOOP_SET,
            &[u(flags), u(action), u(dir), u(time), u(start)],
        )
    };
    // Flags clear: nothing is taken.
    assert_eq!(set(&mut t, 0, 1, 1, 10, 1000), Status::SUCCESS);
    assert_eq!(t.get(attr::COLOR_LOOP_ACTIVE), 0);
    assert_eq!(t.get(attr::COLOR_LOOP_TIME), 0);
    assert_eq!(t.get(attr::COLOR_LOOP_START_ENHANCED_HUE), 0);
    // Direction, time and start hue, without the action.
    set(&mut t, 0b1110, 1, 1, 10, 1000);
    assert_eq!(t.get(attr::COLOR_LOOP_DIRECTION), 1);
    assert_eq!(t.get(attr::COLOR_LOOP_TIME), 10);
    assert_eq!(t.get(attr::COLOR_LOOP_START_ENHANCED_HUE), 1000);
    assert_eq!(t.get(attr::COLOR_LOOP_ACTIVE), 0);
    assert_eq!(t.ehue(), 30000);
    // Activate from the start hue.
    t.effects();
    set(&mut t, 0b0001, 1, 0, 0, 0);
    assert_eq!(t.get(attr::COLOR_LOOP_ACTIVE), 1);
    assert_eq!(t.get(attr::COLOR_LOOP_STORED_ENHANCED_HUE), 30000);
    assert_eq!(
        t.effects(),
        [ColorEffect::Loop {
            active: true,
            increment: true,
            time_s: 10,
            hue: 1000
        }]
    );
    t.ms(2000);
    assert!(near(t.ehue(), 14107, 2), "{}", t.ehue());
    // The direction turns at once.
    set(&mut t, 0b0010, 0, 0, 0, 0);
    t.ms(1000);
    assert!(near(t.ehue(), 7554, 2), "{}", t.ehue());
    // A slower loop, at once.
    set(&mut t, 0b0100, 0, 0, 20, 0);
    t.ms(1000);
    assert!(near(t.ehue(), 4277, 2), "{}", t.ehue());
    // Stops other than ColorLoopSet do not stop it, and hue commands are
    // left aside; saturation ones are not.
    t.cc(cmd::STOP_MOVE_STEP, &[]);
    t.cc(cmd::ENHANCED_MOVE_HUE, &[u(0), u(0)]);
    t.cc(cmd::MOVE_TO_HUE, &[u(10), u(0), u(0)]);
    t.cc(cmd::MOVE_TO_SATURATION, &[u(100), u(0)]);
    assert_eq!(t.sat(), 100);
    t.ms(1000);
    assert!(near(t.ehue(), 1000, 2), "{}", t.ehue());
    // Round the bottom of the circle.
    t.ms(1000);
    assert!(near(t.ehue(), 63258, 2), "{}", t.ehue());
    // The action field without its flag is ignored.
    set(&mut t, 0, 0, 0, 0, 0);
    assert_eq!(t.get(attr::COLOR_LOOP_ACTIVE), 1);
    // Deactivate: back to the stored hue.
    set(&mut t, 0b0001, 0, 0, 0, 0);
    assert_eq!(t.get(attr::COLOR_LOOP_ACTIVE), 0);
    assert_eq!(t.ehue(), 30000);
    t.ms(1000);
    assert_eq!(t.ehue(), 30000);
    // Deactivating when inactive leaves the hue.
    t.cc(cmd::ENHANCED_MOVE_TO_HUE, &[u(5000), u(0), u(0)]);
    set(&mut t, 0b0001, 0, 0, 0, 0);
    assert_eq!(t.ehue(), 5000);
    // Activate from the current EnhancedCurrentHue, here from xy.
    t.cc(cmd::MOVE_TO_COLOR, &[u(20000), u(20000), u(0)]);
    set(&mut t, 0b0011, 2, 1, 0, 0);
    assert_eq!(t.get(attr::COLOR_LOOP_ACTIVE), 1);
    assert_eq!(t.modes(), (0, 3));
    assert_eq!(t.get(attr::COLOR_LOOP_STORED_ENHANCED_HUE), 5000);
    assert_eq!(t.ehue(), 5000);
    t.ms(1000);
    assert!(near(t.ehue(), 5000 + 3277, 2), "{}", t.ehue());
}

// StopMoveStep ends any MoveTo, Move or Step, leaving the values where
// they are and RemainingTime 0.
// req: APP-3.2.8.4.5-108, APP-3.2.8.4.5-109, APP-3.2.8.4.5-110
#[test]
fn stop_move_step() {
    let mut t = setup();
    t.hs(0, 0);
    t.cc(cmd::MOVE_TO_HUE_AND_SATURATION, &[u(100), u(200), u(40)]);
    t.ms(1000);
    assert_eq!(t.remaining(), 30);
    t.effects();
    assert_eq!(t.cc(cmd::STOP_MOVE_STEP, &[]), Status::SUCCESS);
    assert_eq!(t.remaining(), 0);
    let (h, s) = (t.hue(), t.sat());
    assert_eq!((h, s), (25, 50));
    assert_eq!(
        t.effects(),
        [ColorEffect::HueSaturation {
            hue: Some((25.0 * HUE).round() as u16),
            saturation: Some(50),
            transition_ms: 0
        }]
    );
    t.ms(3000);
    assert_eq!((t.hue(), t.sat()), (h, s));
    assert_eq!(
        t.get(attr::ENHANCED_CURRENT_HUE),
        (25.0 * HUE).round() as u64
    );
    // xy and temperature too.
    t.cc(cmd::MOVE_TO_COLOR, &[u(30000), u(30000), u(0)]);
    t.cc(cmd::MOVE_TO_COLOR, &[u(40000), u(20000), u(20)]);
    t.ms(1000);
    t.cc(cmd::STOP_MOVE_STEP, &[]);
    t.ms(1000);
    assert_eq!(t.xy(), (35000, 25000));
    t.cc(cmd::MOVE_TO_COLOR_TEMPERATURE, &[u(200), u(0)]);
    t.cc(cmd::MOVE_TO_COLOR_TEMPERATURE, &[u(400), u(20)]);
    t.ms(1000);
    t.cc(cmd::STOP_MOVE_STEP, &[]);
    t.ms(1000);
    assert_eq!(t.mireds(), 300);
}

// ----- Options ---------------------------------------------------------------

// While off, a command goes no further than its Options processing unless
// ExecuteIfOff is set, in the attribute or by the command's override.
// req: APP-3.2.6.2.1-001, APP-3.2.7.11-001, APP-3.2.7.11-002, APP-3.2.7.11-003, APP-3.2.8.3-001, APP-3.2.8.3-002, APP-3.2.8.3-003, APP-3.2.8.3-004, APP-3.2.8.3-005
#[test]
fn execute_if_off() {
    let mut t = setup();
    t.hs(10, 10);
    assert_eq!(t.invoke(oo::ID, oo::cmd::OFF, fields(&[])), Status::SUCCESS);
    let to = |hue: u64, mask: u64, over: u64| {
        fields(&[
            (0, u(hue)),
            (1, u(0)),
            (2, u(0)),
            (3, u(mask)),
            (4, u(over)),
        ])
    };
    assert_eq!(
        t.invoke(cc::ID, cmd::MOVE_TO_HUE, to(20, 0, 0)),
        Status::SUCCESS
    );
    assert_eq!(t.hue(), 10);
    // The override sets the bit for this command only.
    t.invoke(cc::ID, cmd::MOVE_TO_HUE, to(30, 1, 1));
    assert_eq!(t.hue(), 30);
    t.invoke(cc::ID, cmd::MOVE_TO_HUE, to(40, 0, 1));
    assert_eq!(t.hue(), 30);
    // The attribute.
    assert_eq!(t.write(cc::ID, attr::OPTIONS, u(1)), Status::SUCCESS);
    assert_eq!(t.get(attr::OPTIONS), 1);
    t.invoke(cc::ID, cmd::MOVE_TO_HUE, to(50, 0, 0));
    assert_eq!(t.hue(), 50);
    // Masked back out.
    t.invoke(cc::ID, cmd::MOVE_TO_HUE, to(60, 1, 0));
    assert_eq!(t.hue(), 50);
    // On: all run.
    t.write(cc::ID, attr::OPTIONS, u(0));
    t.invoke(oo::ID, oo::cmd::ON, fields(&[]));
    t.invoke(cc::ID, cmd::MOVE_TO_HUE, to(70, 1, 0));
    assert_eq!(t.hue(), 70);
}

// ----- reporting -------------------------------------------------------------

// The values are reportable at most once a second while they move and at
// the end; RemainingTime when it goes above a second, and back to 0, not
// for a transition under a second.
// req: APP-3.2.7.2-002, APP-3.2.7.3-003, APP-3.2.7.4-002, APP-3.2.7.4-003, APP-3.2.7.5-003, APP-3.2.7.6-003, APP-3.2.7.9-002, APP-3.2.7.11.1-005, CORE-7.7.8-002
#[test]
fn reporting_is_quiet() {
    let mut t = setup();
    t.cc(cmd::MOVE_TO_COLOR, &[u(10000), u(10000), u(0)]);
    t.ms(2000);
    t.subscribe(&[
        attr::CURRENT_X,
        attr::REMAINING_TIME,
        attr::CURRENT_HUE,
        attr::CURRENT_SATURATION,
        attr::ENHANCED_CURRENT_HUE,
        attr::COLOR_TEMPERATURE_MIREDS,
        attr::COLOR_MODE,
    ]);
    let count = |r: &[u32], a: u32| r.iter().filter(|x| **x == a).count();
    t.cc(cmd::MOVE_TO_COLOR, &[u(40000), u(10000), u(30)]);
    t.ms(10);
    let r = t.reported();
    assert_eq!(count(&r, attr::CURRENT_X), 1, "{r:?}");
    assert_eq!(count(&r, attr::REMAINING_TIME), 1);
    t.ms(490);
    assert_eq!(count(&t.reported(), attr::CURRENT_X), 0);
    t.ms(510);
    assert_eq!(count(&t.reported(), attr::CURRENT_X), 1);
    t.ms(1000);
    assert_eq!(count(&t.reported(), attr::CURRENT_X), 1);
    t.ms(1000);
    let r = t.reported();
    assert_eq!(count(&r, attr::CURRENT_X), 1);
    assert_eq!(count(&r, attr::REMAINING_TIME), 1);
    assert_eq!(t.remaining(), 0);
    t.ms(3000);
    assert!(t.reported().is_empty());
    // Under a second: RemainingTime is not reported.
    t.cc(cmd::MOVE_TO_COLOR, &[u(30000), u(10000), u(5)]);
    t.ms(1000);
    let r = t.reported();
    assert_eq!(count(&r, attr::REMAINING_TIME), 0);
    assert!(count(&r, attr::CURRENT_X) >= 1);
    // Hue, saturation and temperature alike.
    t.cc(cmd::MOVE_TO_HUE_AND_SATURATION, &[u(10), u(10), u(0)]);
    t.ms(2000);
    t.reported();
    t.cc(cmd::MOVE_TO_HUE_AND_SATURATION, &[u(100), u(100), u(20)]);
    t.ms(500);
    t.ms(1500);
    let r = t.reported();
    for a in [
        attr::CURRENT_HUE,
        attr::ENHANCED_CURRENT_HUE,
        attr::CURRENT_SATURATION,
    ] {
        assert!((2..=3).contains(&count(&r, a)), "{a:#x} {r:?}");
    }
    t.cc(cmd::MOVE_TO_COLOR_TEMPERATURE, &[u(200), u(0)]);
    t.ms(2000);
    t.reported();
    t.cc(cmd::MOVE_TO_COLOR_TEMPERATURE, &[u(400), u(20)]);
    t.ms(500);
    t.ms(1500);
    let r = t.reported();
    assert!((2..=3).contains(&count(&r, attr::COLOR_TEMPERATURE_MIREDS)));
}

// ----- coupling to the level ---------------------------------------------

// With CoupleColorTempToLevel set and the color a temperature, the level
// sets the temperature: the highest level CoupleColorTempToLevelMinMireds,
// lower levels warmer. Not the other way, and not with the bit clear.
// req: APP-3.2.5.1-001, APP-3.2.5.1-002, APP-3.2.5.1-003, APP-3.2.5.1-004, APP-3.2.5.1-005, APP-3.2.7.11.1-026, APP-1.6.6.9.2-001
#[test]
fn temperature_follows_level() {
    let mut config = cc::Config::extended_color();
    config.temperatures = Some(cc::Temperatures {
        physical_min: 153,
        physical_max: 500,
        couple_min: 200,
    });
    let mut t = setup_with(config);
    let level = |t: &mut T, l: u64, tenths: u64, mask: u64, over: u64| {
        let f = fields(&[(0, u(l)), (1, u(tenths)), (2, u(mask)), (3, u(over))]);
        assert_eq!(
            t.invoke(lvl::ID, lvl::cmd::MOVE_TO_LEVEL, f),
            Status::SUCCESS
        );
    };
    t.cc(cmd::MOVE_TO_COLOR_TEMPERATURE, &[u(300), u(0)]);
    // Bit clear: no link.
    level(&mut t, 254, 0, 0, 0);
    assert_eq!(t.mireds(), 300);
    assert_eq!(
        t.write(
            lvl::ID,
            lvl::attr::OPTIONS,
            u(lvl::options::COUPLE_COLOR_TEMP_TO_LEVEL.into())
        ),
        Status::SUCCESS
    );
    level(&mut t, 254, 0, 0, 0);
    assert_eq!(t.mireds(), 200);
    level(&mut t, 1, 0, 0, 0);
    assert_eq!(t.mireds(), 500);
    level(&mut t, 127, 0, 0, 0);
    assert_eq!(t.mireds(), 351);
    // Over the level's transition.
    level(&mut t, 254, 10, 0, 0);
    t.ms(500);
    assert!(near(t.mireds(), 275, 2), "{}", t.mireds());
    t.ms(500);
    assert_eq!(t.mireds(), 200);
    // One way only.
    t.cc(cmd::MOVE_TO_COLOR_TEMPERATURE, &[u(400), u(0)]);
    let l = num(&t.read(lvl::ID, lvl::attr::CURRENT_LEVEL));
    assert_eq!(l, 254);
    // A command's temporary bitmap counts: masked out here.
    level(&mut t, 1, 0, 2, 0);
    assert_eq!(t.mireds(), 400);
    // And in here, with the attribute clear.
    t.write(lvl::ID, lvl::attr::OPTIONS, u(0));
    level(&mut t, 254, 0, 2, 2);
    assert_eq!(t.mireds(), 200);
    // Not in another color mode.
    t.write(
        lvl::ID,
        lvl::attr::OPTIONS,
        u(lvl::options::COUPLE_COLOR_TEMP_TO_LEVEL.into()),
    );
    t.hs(10, 10);
    let xy = t.xy();
    level(&mut t, 1, 0, 0, 0);
    assert_eq!(t.modes(), (0, 0));
    assert_eq!(t.xy(), xy);
    // The On/Off fades of the level.
    t.cc(cmd::MOVE_TO_COLOR_TEMPERATURE, &[u(300), u(0)]);
    level(&mut t, 254, 0, 0, 0);
    assert_eq!(t.mireds(), 200);
    t.invoke(oo::ID, oo::cmd::OFF, fields(&[]));
    t.ms(100);
    assert_eq!(
        t.mireds(),
        200,
        "back with the level at the end of the fade"
    );
}

// ----- power and persistence ---------------------------------------------

// The color, its mode, the loop and StartUpColorTemperatureMireds come
// back after a restart; a StartUpColorTemperatureMireds sets the
// temperature and the mode.
// req: APP-3.2.7.11.1-028, APP-3.2.7.11.1-029
#[test]
fn power_up() {
    let mut t = setup();
    let restart = |t: T| -> (T, Vec<ColorEffect>) {
        let mut w = t.w.restart();
        let n = expose(&mut w, light(cc::Config::extended_color()));
        let now = w.now;
        w.node.exposure_restored(now).unwrap();
        let fx = w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::Color(c) => Some(c),
                _ => None,
            })
            .collect();
        let a = w.admin();
        let mut d = drbg();
        w.admins[a].join_fabric(&mut d);
        let c = w.case(a, NODE).expect("CASE");
        (T { w, a, c, n }, fx)
    };
    t.cc(cmd::MOVE_TO_COLOR, &[u(30000), u(25000), u(0)]);
    let (mut t, fx) = restart(t);
    assert_eq!(t.xy(), (30000, 25000));
    assert_eq!(t.modes(), (1, 1));
    assert!(fx.contains(&ColorEffect::Xy {
        point: Point { x: 30000, y: 25000 },
        transition_ms: 0
    }));
    assert_eq!(
        t.write(cc::ID, attr::START_UP_COLOR_TEMPERATURE_MIREDS, u(0)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.write(cc::ID, attr::START_UP_COLOR_TEMPERATURE_MIREDS, u(250)),
        Status::SUCCESS
    );
    let (mut t, _) = restart(t);
    assert_eq!(t.modes(), (2, 2));
    assert_eq!(t.mireds(), 250);
    assert_eq!(t.get(attr::START_UP_COLOR_TEMPERATURE_MIREDS), 250);
    // Null: the previous state stays, mode and all.
    t.write(cc::ID, attr::START_UP_COLOR_TEMPERATURE_MIREDS, Value::Null);
    t.cc(cmd::MOVE_TO_HUE_AND_SATURATION, &[u(100), u(150), u(0)]);
    t.cc(cmd::COLOR_LOOP_SET, &[u(0b0111), u(2), u(1), u(10), u(0)]);
    let (mut t, fx) = restart(t);
    assert_eq!(t.modes(), (0, 3));
    assert_eq!(t.sat(), 150);
    assert_eq!(t.get(attr::COLOR_LOOP_ACTIVE), 1);
    assert!(
        fx.iter()
            .any(|e| matches!(e, ColorEffect::Loop { active: true, .. }))
    );
    let h = t.ehue();
    t.ms(1000);
    assert!(near(t.ehue(), h + 6554, 2));
}

// ----- scenes ------------------------------------------------------------------

/// An ExtensionFieldSetStruct of Color Control with the attributes given.
fn color_set(pairs: &[(u32, u8, u64)]) -> Value {
    let pairs = pairs
        .iter()
        .map(|(a, tag, v)| Element::anonymous(fields(&[(0, u((*a).into())), (*tag, u(*v))])))
        .collect();
    fields(&[(0, u(cc::ID.into())), (1, Value::Array(pairs))])
}

fn full_set(x: u64, y: u64, ehue: u64, sat: u64, mireds: u64, m: u64) -> Vec<(u32, u8, u64)> {
    vec![
        (attr::CURRENT_X, 3, x),
        (attr::CURRENT_Y, 3, y),
        (attr::ENHANCED_CURRENT_HUE, 3, ehue),
        (attr::CURRENT_SATURATION, 1, sat),
        (attr::COLOR_LOOP_ACTIVE, 1, 0),
        (attr::COLOR_LOOP_DIRECTION, 1, 0),
        (attr::COLOR_LOOP_TIME, 1 + 2, 0),
        (attr::COLOR_TEMPERATURE_MIREDS, 3, mireds),
        (attr::ENHANCED_COLOR_MODE, 1, m),
    ]
}

impl T {
    fn scene(&mut self, id: u32, f: &[(u8, Value)], answered: bool) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self
            .w
            .invoke_at(a, c, n, sc::ID, id, fields(f), answered.then_some(id))
            .expect("a response");
        match response(&r) {
            Ok((_, v)) => match field(&v, 0) {
                Some(Value::Unsigned(s)) => Status(*s as u8),
                v => panic!("status: {v:?}"),
            },
            Err(s) => s.status,
        }
    }

    fn add_scene(&mut self, scene: u8, ms: u64, set: Value) -> Status {
        self.scene(
            sc::cmd::ADD_SCENE,
            &[
                (0, u(0)),
                (1, u(scene.into())),
                (2, u(ms)),
                (3, Value::Utf8(String::new())),
                (4, Value::Array(vec![Element::anonymous(set)])),
            ],
            true,
        )
    }

    fn recall(&mut self, scene: u8) -> Status {
        self.scene(
            sc::cmd::RECALL_SCENE,
            &[(0, u(0)), (1, u(scene.into()))],
            false,
        )
    }
}

// The color's field set: all nine attributes or the scene is not valid;
// recalled by its EnhancedColorMode; attributes of features not supported
// present but ignored.
// req: APP-3.2.7.1-001, APP-3.2.7.1-002, APP-3.2.7.1-003
#[test]
fn scenes() {
    let mut t = setup();
    // Not complete.
    let mut short = full_set(30000, 20000, 0, 0, 300, 1);
    short.pop();
    assert_eq!(
        t.add_scene(1, 0, color_set(&short)),
        Status::INVALID_COMMAND
    );
    // xy.
    let st = t.add_scene(1, 1000, color_set(&full_set(30000, 20000, 0, 0, 300, 1)));
    assert_eq!(st, Status::SUCCESS);
    // Temperature.
    t.add_scene(2, 0, color_set(&full_set(0, 0, 0, 0, 250, 2)));
    // Enhanced hue and saturation.
    t.add_scene(3, 0, color_set(&full_set(0, 0, 40000, 99, 0, 3)));
    t.hs(10, 10);
    assert_eq!(t.recall(1), Status::SUCCESS);
    assert_eq!(t.modes(), (1, 1));
    t.ms(500);
    t.ms(500);
    assert_eq!(t.xy(), (30000, 20000));
    t.recall(2);
    assert_eq!((t.modes(), t.mireds()), ((2, 2), 250));
    t.recall(3);
    assert_eq!(t.modes(), (0, 3));
    assert_eq!((t.ehue(), t.sat()), (40000, 99));
    // StoreScene keeps the state, the loop included, and brings it back.
    t.cc(cmd::COLOR_LOOP_SET, &[u(0b0111), u(2), u(1), u(10), u(0)]);
    assert_eq!(
        t.scene(sc::cmd::STORE_SCENE, &[(0, u(0)), (1, u(4))], true),
        Status::SUCCESS
    );
    t.cc(cmd::COLOR_LOOP_SET, &[u(1), u(0), u(0), u(0), u(0)]);
    t.cc(cmd::MOVE_TO_COLOR_TEMPERATURE, &[u(400), u(0)]);
    t.recall(4);
    assert_eq!(t.get(attr::COLOR_LOOP_ACTIVE), 1);
    assert_eq!(t.modes(), (0, 3));
    // A scene with the loop off stops it, back to the stored hue.
    t.recall(3);
    assert_eq!(t.get(attr::COLOR_LOOP_ACTIVE), 0);
    assert_eq!((t.ehue(), t.sat()), (40000, 99));

    // A temperature light keeps the attributes it does not support and
    // takes the temperature.
    let mut t = setup_with(cc::Config::color_temperature(153, 500));
    assert_eq!(
        t.add_scene(1, 0, color_set(&full_set(30000, 20000, 500, 9, 222, 2))),
        Status::SUCCESS
    );
    assert_eq!(
        t.add_scene(2, 0, color_set(&full_set(30000, 20000, 500, 9, 333, 1))),
        Status::SUCCESS
    );
    t.recall(1);
    assert_eq!(t.mireds(), 222);
    // xy is not supported: the temperature is taken instead.
    t.recall(2);
    assert_eq!((t.modes(), t.mireds()), ((2, 2), 333));
}
