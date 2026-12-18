//! Fan Control (App 4.4) on an application endpoint, end to end, and the
//! Fan device type (DEV 9.2).

mod support;

use support::NODE;
use support::wire::*;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::fan_control::{self as fc, Config, Fan, attr, fan_mode as fm, sequence};
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn setup(c: Config) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, s) = w.commission(a, NODE);
    let (_, clusters) = w.node.device(Device::new().with_fan_control(c)).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"fan", e, now).unwrap();
    w.node.take_effects();
    T { w, a, c: s, n }
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

impl T {
    fn read(&mut self, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, fc::ID, at)
    }

    fn rd(&mut self, at: u32) -> Value {
        self.read(at).expect("readable")
    }

    fn wr(&mut self, at: u32, v: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .write(a, c, AttributePath::new(n, fc::ID, at), v)
            .unwrap()[0]
    }

    fn step(&mut self, increase: bool, wrap: Option<bool>, lowest_off: Option<bool>) -> Status {
        let mut f = vec![Element::new(Tag::Context(0), u(u64::from(!increase)))];
        if let Some(w) = wrap {
            f.push(Element::new(Tag::Context(1), Value::Bool(w)));
        }
        if let Some(l) = lowest_off {
            f.push(Element::new(Tag::Context(2), Value::Bool(l)));
        }
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self
            .w
            .invoke_at(a, c, n, fc::ID, fc::cmd::STEP, Value::Structure(f), None)
            .expect("response");
        support::status(&r).status
    }

    /// FanMode, PercentSetting, SpeedSetting (or Null), PercentCurrent.
    fn state(&mut self) -> (Value, Value, Value, Value) {
        let speed = self.read(attr::SPEED_SETTING).unwrap_or(Value::Null);
        (
            self.rd(attr::FAN_MODE),
            self.rd(attr::PERCENT_SETTING),
            speed,
            self.rd(attr::PERCENT_CURRENT),
        )
    }

    fn report(&mut self, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"fan", fc::ID, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    fn fans(&mut self) -> Vec<Fan> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::Fan(f) => Some(f),
                _ => None,
            })
            .collect()
    }
}

fn st(
    mode: u8,
    percent: Option<u64>,
    speed: Option<u64>,
    current: u64,
) -> (Value, Value, Value, Value) {
    let o = |v: Option<u64>| v.map_or(Value::Null, u);
    (u(mode.into()), o(percent), o(speed), u(current))
}

// The cluster with every feature: its attributes, the fan off at first.
// req: APP-4.4.1-001, APP-4.4.4-001, APP-4.4.6.1-001, APP-4.4.6.1.4-002, APP-4.4.6.1.4-024, APP-4.4.6.1.4-046, APP-4.4.6.1.4-049
#[test]
fn every_feature() {
    let mut t = setup(Config {
        speed_max: Some(6),
        rock: Some(fc::rock::LEFT_RIGHT | fc::rock::UP_DOWN),
        wind: Some(fc::wind::SLEEP | fc::wind::NATURAL),
        step: true,
        airflow_direction: true,
        ..Config::new(sequence::OFF_LOW_MED_HIGH_AUTO)
    });
    assert_eq!(t.rd(CLUSTER_REVISION), u(6));
    assert_eq!(t.rd(FEATURE_MAP), u(0b111111));
    let Value::Array(list) = t.rd(ATTRIBUTE_LIST) else {
        panic!()
    };
    let ids: Vec<_> = list
        .iter()
        .filter_map(|e| match e.value {
            Value::Unsigned(n) if n < 0xF000 => Some(n),
            _ => None,
        })
        .collect();
    assert_eq!(ids, (0..=11).collect::<Vec<_>>());
    assert_eq!(t.rd(attr::FAN_MODE_SEQUENCE), u(2));
    assert_eq!(t.rd(attr::SPEED_MAX), u(6));
    assert_eq!(t.rd(attr::ROCK_SUPPORT), u(3));
    assert_eq!(t.rd(attr::WIND_SUPPORT), u(3));
    assert_eq!(t.state(), st(fm::OFF, Some(0), Some(0), 0));
    // A plain fan has none of the optional attributes.
    let mut t = setup(Config::new(sequence::OFF_HIGH));
    assert_eq!(t.rd(FEATURE_MAP), u(0));
    assert!(t.read(attr::SPEED_SETTING).is_err());
    assert!(t.read(attr::ROCK_SETTING).is_err());
    // Empty support bitmaps, a sequence that is no value, a SpeedMax of 0
    // or too small for the modes.
    let w = World::new(CommissioningFlow::Standard);
    for bad in [
        Config {
            rock: Some(0),
            ..Config::new(0)
        },
        Config {
            wind: Some(0b100),
            ..Config::new(0)
        },
        Config::new(6),
        Config {
            speed_max: Some(0),
            ..Config::new(0)
        },
        Config {
            speed_max: Some(2),
            ..Config::new(sequence::OFF_LOW_MED_HIGH)
        },
        Config {
            speed_max: Some(101),
            ..Config::new(0)
        },
    ] {
        assert!(
            w.node.device(Device::new().with_fan_control(bad)).is_err(),
            "{bad:?}"
        );
    }
}

// FanMode: the modes of the sequence, Low below 4, Medium for 0 and 2;
// writing one sets the settings within its range and the fan running so;
// Off is 0 everywhere; Auto leaves the settings null and the currents as
// the fan reports them; On is High; Smart is Auto, or High without it.
// req: APP-4.4.6.1-002, APP-4.4.6.1-003, APP-4.4.6.1-004, APP-4.4.6.1-006, APP-4.4.6.1-007, APP-4.4.6.1-008, APP-4.4.6.1.1-001, APP-4.4.6.1.2-001, APP-4.4.6.1.2-002, APP-4.4.6.1.3-001, APP-4.4.6.1.4-001, APP-4.4.6.1.4-004, APP-4.4.6.1.4-018, APP-4.4.6.1.4-026, APP-4.4.6.1.4-041, APP-4.4.6.1.4-023, APP-4.4.6.1.4-045
#[test]
fn fan_modes() {
    let mut t = setup(Config {
        speed_max: Some(6),
        ..Config::new(sequence::OFF_LOW_MED_HIGH_AUTO)
    });
    assert_eq!(t.wr(attr::FAN_MODE, u(fm::LOW.into())), Status::SUCCESS);
    assert_eq!(t.state(), st(fm::LOW, Some(33), Some(2), 33));
    assert_eq!(t.rd(attr::SPEED_CURRENT), u(2));
    assert_eq!(t.wr(attr::FAN_MODE, u(fm::MEDIUM.into())), Status::SUCCESS);
    assert_eq!(t.state(), st(fm::MEDIUM, Some(66), Some(4), 66));
    assert_eq!(t.wr(attr::FAN_MODE, u(fm::ON.into())), Status::SUCCESS);
    assert_eq!(t.state(), st(fm::HIGH, Some(100), Some(6), 100));
    assert_eq!(
        t.fans().last(),
        Some(&Fan {
            mode: fm::HIGH,
            percent: Some(100),
            speed: Some(6),
            ..Fan::default()
        })
    );
    assert_eq!(t.wr(attr::FAN_MODE, u(fm::SMART.into())), Status::SUCCESS);
    assert_eq!(t.state(), st(fm::AUTO, None, None, 100));
    // In Auto the currents follow the fan.
    assert!(t.report(attr::PERCENT_CURRENT, u(40)));
    assert_eq!(t.rd(attr::PERCENT_CURRENT), u(40));
    assert_eq!(t.rd(attr::SPEED_CURRENT), u(3));
    assert_eq!(t.wr(attr::FAN_MODE, u(fm::OFF.into())), Status::SUCCESS);
    assert_eq!(t.state(), st(fm::OFF, Some(0), Some(0), 0));
    assert_eq!(t.rd(attr::SPEED_CURRENT), u(0));
    assert_eq!(t.wr(attr::FAN_MODE, u(7)), Status::CONSTRAINT_ERROR);
    // Off, low, high: no Medium, no Auto; Smart is High.
    let mut t = setup(Config::new(sequence::OFF_LOW_HIGH));
    assert_eq!(
        t.wr(attr::FAN_MODE, u(fm::MEDIUM.into())),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.wr(attr::FAN_MODE, u(fm::AUTO.into())),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(t.wr(attr::FAN_MODE, u(fm::SMART.into())), Status::SUCCESS);
    assert_eq!(t.state(), st(fm::HIGH, Some(100), None, 100));
    assert_eq!(t.wr(attr::FAN_MODE, u(fm::LOW.into())), Status::SUCCESS);
    assert_eq!(t.state(), st(fm::LOW, Some(50), None, 50));
    // Off, high, auto: no Low.
    let mut t = setup(Config::new(sequence::OFF_HIGH_AUTO));
    assert_eq!(
        t.wr(attr::FAN_MODE, u(fm::LOW.into())),
        Status::CONSTRAINT_ERROR
    );
}

// PercentSetting maps to the modes in ascending ranges, 0 alone to Off,
// null to Auto; SpeedSetting likewise, with the formulas between them;
// null written changes nothing.
// req: APP-4.4.6.1.4-003, APP-4.4.6.1.4-005, APP-4.4.6.1.4-007, APP-4.4.6.1.4-008, APP-4.4.6.1.4-009, APP-4.4.6.1.4-010, APP-4.4.6.1.4-011, APP-4.4.6.1.4-012, APP-4.4.6.1.4-013, APP-4.4.6.1.4-014, APP-4.4.6.1.4-015, APP-4.4.6.1.4-016, APP-4.4.6.1.4-017, APP-4.4.6.1.4-019, APP-4.4.6.1.4-020, APP-4.4.6.1.4-021, APP-4.4.6.1.4-022, APP-4.4.6.1.4-025, APP-4.4.6.1.4-027, APP-4.4.6.1.4-028, APP-4.4.6.1.4-030, APP-4.4.6.1.4-031, APP-4.4.6.1.4-032, APP-4.4.6.1.4-033, APP-4.4.6.1.4-034, APP-4.4.6.1.4-035, APP-4.4.6.1.4-036, APP-4.4.6.1.4-037, APP-4.4.6.1.4-038, APP-4.4.6.1.4-039, APP-4.4.6.1.4-040, APP-4.4.6.1.4-042, APP-4.4.6.1.4-043, APP-4.4.6.1.4-044
#[test]
fn percent_and_speed() {
    let mut t = setup(Config::new(sequence::OFF_LOW_MED_HIGH_AUTO));
    let mut modes = vec![];
    for p in 0..=100 {
        assert_eq!(t.wr(attr::PERCENT_SETTING, u(p)), Status::SUCCESS);
        modes.push(t.rd(attr::FAN_MODE));
    }
    // Contiguous, ascending, 0 alone.
    assert_eq!(modes[0], u(0));
    assert!(modes[1..34].iter().all(|m| *m == u(1)));
    assert!(modes[34..67].iter().all(|m| *m == u(2)));
    assert!(modes[67..].iter().all(|m| *m == u(3)));
    assert_eq!(t.wr(attr::PERCENT_SETTING, Value::Null), Status::SUCCESS);
    assert_eq!(t.rd(attr::PERCENT_SETTING), u(100));
    assert_eq!(
        t.wr(attr::PERCENT_SETTING, u(101)),
        Status::CONSTRAINT_ERROR
    );
    // SpeedMax 42: percent 25 is speed 11; speed 11 is percent 26.
    let mut t = setup(Config {
        speed_max: Some(42),
        ..Config::new(sequence::OFF_LOW_MED_HIGH_AUTO)
    });
    assert_eq!(t.wr(attr::PERCENT_SETTING, u(25)), Status::SUCCESS);
    assert_eq!(t.state(), st(fm::LOW, Some(25), Some(11), 25));
    assert_eq!(t.rd(attr::SPEED_CURRENT), u(11));
    assert_eq!(t.wr(attr::SPEED_SETTING, u(11)), Status::SUCCESS);
    assert_eq!(t.state(), st(fm::LOW, Some(26), Some(11), 26));
    let mut modes = vec![];
    for s in 0..=42 {
        assert_eq!(t.wr(attr::SPEED_SETTING, u(s)), Status::SUCCESS);
        modes.push(t.rd(attr::FAN_MODE));
    }
    assert_eq!(modes[0], u(0));
    assert!(modes[1..15].iter().all(|m| *m == u(1)));
    assert!(modes[15..29].iter().all(|m| *m == u(2)));
    assert!(modes[29..].iter().all(|m| *m == u(3)));
    assert_eq!(t.wr(attr::SPEED_SETTING, u(0)), Status::SUCCESS);
    assert_eq!(t.state(), st(fm::OFF, Some(0), Some(0), 0));
    assert_eq!(t.wr(attr::SPEED_SETTING, u(43)), Status::CONSTRAINT_ERROR);
    assert_eq!(t.wr(attr::SPEED_SETTING, Value::Null), Status::SUCCESS);
    assert_eq!(t.rd(attr::SPEED_SETTING), u(0));
    // Each mode's setting maps back to it.
    for m in [fm::LOW, fm::MEDIUM, fm::HIGH] {
        assert_eq!(t.wr(attr::FAN_MODE, u(m.into())), Status::SUCCESS);
        let p = t.rd(attr::PERCENT_SETTING);
        assert_eq!(t.wr(attr::PERCENT_SETTING, p), Status::SUCCESS);
        assert_eq!(t.rd(attr::FAN_MODE), u(m.into()));
    }
}

// A fan the system needs running cannot be turned off by a client.
// req: APP-4.4.6.1-005, APP-4.4.6.1.4-006, APP-4.4.6.1.4-029
#[test]
fn a_fan_that_may_not_stop() {
    let mut t = setup(Config {
        speed_max: Some(3),
        off_allowed: false,
        ..Config::new(sequence::OFF_LOW_MED_HIGH)
    });
    assert_eq!(t.wr(attr::FAN_MODE, u(fm::HIGH.into())), Status::SUCCESS);
    for a in [attr::FAN_MODE, attr::PERCENT_SETTING, attr::SPEED_SETTING] {
        assert_eq!(t.wr(a, u(0)), Status::INVALID_IN_STATE);
    }
    assert_eq!(t.rd(attr::FAN_MODE), u(fm::HIGH.into()));
}

// Rocking and wind: only supported bits; a combination the fan cannot
// run keeps its lowest bit. AirflowDirection takes its enum's values.
// req: APP-4.4.6.1.4-047, APP-4.4.6.1.4-048, APP-4.4.6.1.4-050, APP-4.4.6.1.4-051, APP-4.4.6.1.4-052, APP-4.4.6.1.4-053
#[test]
fn rocking_wind_and_direction() {
    let mut t = setup(Config {
        rock: Some(fc::rock::UP_DOWN | fc::rock::ROUND),
        wind: Some(fc::wind::SLEEP | fc::wind::NATURAL),
        airflow_direction: true,
        ..Config::new(sequence::OFF_LOW_HIGH)
    });
    assert_eq!(t.wr(attr::ROCK_SETTING, u(0b110)), Status::SUCCESS);
    assert_eq!(t.rd(attr::ROCK_SETTING), u(0b010));
    assert_eq!(t.wr(attr::ROCK_SETTING, u(0b001)), Status::CONSTRAINT_ERROR);
    assert_eq!(t.wr(attr::WIND_SETTING, u(0b10)), Status::SUCCESS);
    assert_eq!(t.rd(attr::WIND_SETTING), u(0b10));
    assert_eq!(t.wr(attr::WIND_SETTING, u(0b11)), Status::SUCCESS);
    assert_eq!(t.rd(attr::WIND_SETTING), u(0b01));
    assert_eq!(t.wr(attr::WIND_SETTING, u(0b100)), Status::CONSTRAINT_ERROR);
    assert_eq!(t.wr(attr::AIRFLOW_DIRECTION, u(1)), Status::SUCCESS);
    assert_eq!(t.rd(attr::AIRFLOW_DIRECTION), u(1));
    assert_eq!(
        t.wr(attr::AIRFLOW_DIRECTION, u(2)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.fans().last().map(|f| (f.rock, f.wind, f.direction)),
        Some((2, 1, 1))
    );
    // A fan that runs several at once keeps them.
    let mut t = setup(Config {
        rock: Some(0b111),
        combined: true,
        ..Config::new(sequence::OFF_LOW_HIGH)
    });
    assert_eq!(t.wr(attr::ROCK_SETTING, u(0b101)), Status::SUCCESS);
    assert_eq!(t.rd(attr::ROCK_SETTING), u(0b101));
}

// Step: through the speeds, or the modes without MultiSpeed; Wrap and
// LowestOff as the fields say, from wherever the fan is.
// req: APP-4.4.7.1.1-001, APP-4.4.7.1.2-001, APP-4.4.7.1.3-001, APP-4.4.7.1.5-001, APP-4.4.7.1.5-002, APP-4.4.7.1.5-003, APP-4.4.7.1.5-004, APP-4.4.7.1.5-005, APP-4.4.7.1.5-006, APP-4.4.7.1.5-007, APP-4.4.7.1.5-008
#[test]
fn steps() {
    let mut t = setup(Config {
        step: true,
        ..Config::new(sequence::OFF_LOW_MED_HIGH)
    });
    let mode = |t: &mut T| t.rd(attr::FAN_MODE);
    assert_eq!(t.step(true, None, None), Status::SUCCESS);
    assert_eq!(mode(&mut t), u(1));
    t.step(true, None, None);
    t.step(true, None, None);
    assert_eq!(mode(&mut t), u(3));
    // At the top: stays, or wraps to Off.
    t.step(true, None, None);
    assert_eq!(mode(&mut t), u(3));
    t.step(true, Some(true), None);
    assert_eq!(mode(&mut t), u(0));
    // At the bottom: wraps to High; without LowestOff Low is the bottom.
    t.step(false, Some(true), None);
    assert_eq!(mode(&mut t), u(3));
    t.step(false, None, Some(false));
    t.step(false, None, Some(false));
    t.step(false, None, Some(false));
    assert_eq!(mode(&mut t), u(1));
    // From a value that is no step: 50% is Medium; down is Low.
    assert_eq!(t.wr(attr::PERCENT_SETTING, u(50)), Status::SUCCESS);
    t.step(false, None, None);
    assert_eq!(mode(&mut t), u(1));
    // Through the speeds.
    let mut t = setup(Config {
        step: true,
        speed_max: Some(4),
        ..Config::new(sequence::OFF_LOW_HIGH)
    });
    for want in [1, 2, 3, 4, 4] {
        t.step(true, None, None);
        assert_eq!(t.rd(attr::SPEED_SETTING), u(want));
    }
    t.step(true, Some(true), Some(false));
    assert_eq!(t.rd(attr::SPEED_SETTING), u(1));
    // Without the feature there is no Step.
    let mut t = setup(Config::new(sequence::OFF_HIGH));
    assert_eq!(t.step(true, None, None), Status::UNSUPPORTED_COMMAND);
}

// The settings are kept across a restart; FanMode is non-volatile.
// req: CORE-7.12.1-002
#[test]
fn settings_survive_a_restart() {
    let mut t = setup(Config {
        speed_max: Some(10),
        ..Config::new(sequence::OFF_LOW_MED_HIGH)
    });
    assert_eq!(t.wr(attr::SPEED_SETTING, u(7)), Status::SUCCESS);
    let T { w, .. } = t;
    let mut w = w.restart();
    let (_, clusters) = w
        .node
        .device(Device::new().with_fan_control(Config {
            speed_max: Some(10),
            ..Config::new(sequence::OFF_LOW_MED_HIGH)
        }))
        .unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"fan", e, now).unwrap();
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = support::drbg();
    w.admins[a].join_fabric(&mut d);
    let s = w.case(a, NODE).expect("case");
    let mut t = T { w, a, c: s, n };
    assert_eq!(t.rd(attr::SPEED_SETTING), u(7));
    assert_eq!(t.rd(attr::FAN_MODE), u(fm::MEDIUM.into()));
}
