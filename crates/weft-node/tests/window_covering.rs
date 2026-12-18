//! The Window Covering cluster (App 5.3) end to end: commands set the
//! targets and reach the application as motions, the thing reports its
//! positions, and OperationalStatus follows.

mod support;

use support::wire::*;
use support::*;
use weft_im::engine::model::Endpoint;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::window_covering::{
    self as wc, Config, Motion, config_status as cs, covering_type, end_product_type, feature, mode,
};
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;
const ACCEPTED_COMMAND_LIST: u32 = 0xFFF9;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn expose(w: &mut World, d: Device) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(b"blind", e, now).unwrap()
}

fn setup(c: Config) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c0) = w.commission(a, NODE);
    let n = expose(&mut w, Device::new().with_window_covering(c));
    w.node.take_effects();
    T { w, a, c: c0, n }
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

fn percent(v: u64) -> Value {
    Value::Structure(vec![Element::new(Tag::Context(0), u(v))])
}

fn ids(v: &Value) -> Vec<u64> {
    match v {
        Value::Array(a) => a
            .iter()
            .map(|e| match e.value {
                Value::Unsigned(n) => n,
                ref v => panic!("{v:?}"),
            })
            .collect(),
        v => panic!("{v:?}"),
    }
}

impl T {
    fn read(&mut self, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, wc::ID, at)
    }

    fn rd(&mut self, at: u32) -> Value {
        self.read(at).expect("readable")
    }

    fn invoke(&mut self, cmd: u32, f: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self.w.invoke_at(a, c, n, wc::ID, cmd, f, None).unwrap();
        status(&r).status
    }

    fn write_mode(&mut self, v: u64) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .write(a, c, AttributePath::new(n, wc::ID, wc::attr::MODE), u(v))
            .unwrap()[0]
    }

    fn report(&mut self, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"blind", wc::ID, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    fn motions(&mut self) -> Vec<Motion> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::WindowCovering(m) => Some(m),
                _ => None,
            })
            .collect()
    }
}

// A position-aware roller shade: its attributes, the targets commands
// set, the positions the thing reports and the movement that follows.
// req: APP-5.3.1-001, APP-5.3.4-001, APP-5.3.4-002, APP-5.3.4.3-001, APP-5.3.5.1.1-001, APP-5.3.5.1.3-001, APP-5.3.5.1.4-001, APP-5.3.5.1.6-006, APP-5.3.5.1.6-007, APP-5.3.5.1.6-008, APP-5.3.6.2-001, APP-5.3.6.5.4-001, APP-5.3.6.5.4-003, APP-5.3.6.5.4-005, APP-5.3.6.5.4-007, APP-5.3.7.1-001, APP-5.3.7.1-002, APP-5.3.7.1-004, APP-5.3.7.1-005, APP-5.3.7.1-006, APP-5.3.7.2-001, APP-5.3.7.2-002, APP-5.3.7.2-004, APP-5.3.7.2-005, APP-5.3.7.2-006, APP-5.3.7.3-001, APP-5.3.7.4-001
#[test]
fn a_position_aware_roller_shade() {
    let mut t = setup(Config::roller_shade());
    assert_eq!(t.rd(CLUSTER_REVISION), u(8));
    assert_eq!(t.rd(FEATURE_MAP), u((feature::LF | feature::PA_LF).into()));
    assert_eq!(t.rd(wc::attr::TYPE), u(covering_type::ROLLER_SHADE.into()));
    assert_eq!(
        t.rd(wc::attr::END_PRODUCT_TYPE),
        u(end_product_type::ROLLER_SHADE.into())
    );
    assert_eq!(
        t.rd(wc::attr::CONFIG_STATUS),
        u((cs::OPERATIONAL | cs::LIFT_POSITION_AWARE).into())
    );
    assert_eq!(t.rd(wc::attr::OPERATIONAL_STATUS), u(0));
    // Unknown until the thing reports, and no target yet.
    assert_eq!(
        t.rd(wc::attr::CURRENT_POSITION_LIFT_PERCENT100THS),
        Value::Null
    );
    assert_eq!(
        t.rd(wc::attr::TARGET_POSITION_LIFT_PERCENT100THS),
        Value::Null
    );
    // No tilt attributes, nor GoToTiltPercentage.
    assert_eq!(
        t.read(wc::attr::CURRENT_POSITION_TILT_PERCENT100THS),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    assert!(!ids(&t.rd(ACCEPTED_COMMAND_LIST)).contains(&wc::cmd::GO_TO_TILT_PERCENTAGE.into()));
    assert!(
        ids(&t.rd(ATTRIBUTE_LIST)).contains(&wc::attr::CURRENT_POSITION_LIFT_PERCENTAGE.into())
    );

    assert!(t.report(wc::attr::CURRENT_POSITION_LIFT_PERCENT100THS, u(10_000)));
    assert_eq!(t.rd(wc::attr::CURRENT_POSITION_LIFT_PERCENTAGE), u(100));
    // UpOrOpen: the target is 0 at once; the thing is told to open; the
    // shade is opening (lift and global bits) until it reports 0.
    assert_eq!(
        t.invoke(wc::cmd::UP_OR_OPEN, Value::Structure(vec![])),
        Status::SUCCESS
    );
    assert_eq!(t.motions(), vec![Motion::Open]);
    assert_eq!(t.rd(wc::attr::TARGET_POSITION_LIFT_PERCENT100THS), u(0));
    assert_eq!(t.rd(wc::attr::OPERATIONAL_STATUS), u(0b0101));
    assert!(t.report(wc::attr::CURRENT_POSITION_LIFT_PERCENT100THS, u(4000)));
    assert_eq!(t.rd(wc::attr::OPERATIONAL_STATUS), u(0b0101));
    // StopMotion: the target becomes the current position.
    assert_eq!(
        t.invoke(wc::cmd::STOP_MOTION, Value::Structure(vec![])),
        Status::SUCCESS
    );
    assert_eq!(t.motions(), vec![Motion::Stop]);
    assert_eq!(t.rd(wc::attr::TARGET_POSITION_LIFT_PERCENT100THS), u(4000));
    assert_eq!(t.rd(wc::attr::OPERATIONAL_STATUS), u(0));
    // GoToLiftPercentage: closing towards 75.00%.
    assert_eq!(
        t.invoke(wc::cmd::GO_TO_LIFT_PERCENTAGE, percent(7500)),
        Status::SUCCESS
    );
    assert_eq!(t.motions(), vec![Motion::Lift(7500)]);
    assert_eq!(t.rd(wc::attr::TARGET_POSITION_LIFT_PERCENT100THS), u(7500));
    assert_eq!(t.rd(wc::attr::OPERATIONAL_STATUS), u(0b1010));
    assert!(t.report(wc::attr::CURRENT_POSITION_LIFT_PERCENT100THS, u(7500)));
    assert_eq!(t.rd(wc::attr::OPERATIONAL_STATUS), u(0));
    assert_eq!(t.rd(wc::attr::CURRENT_POSITION_LIFT_PERCENTAGE), u(75));
    // DownOrClose: 100.00%; the thing may report whole percent.
    assert_eq!(
        t.invoke(wc::cmd::DOWN_OR_CLOSE, Value::Structure(vec![])),
        Status::SUCCESS
    );
    assert_eq!(t.motions(), vec![Motion::Close]);
    assert_eq!(
        t.rd(wc::attr::TARGET_POSITION_LIFT_PERCENT100THS),
        u(10_000)
    );
    assert!(t.report(wc::attr::CURRENT_POSITION_LIFT_PERCENTAGE, u(100)));
    assert_eq!(
        t.rd(wc::attr::CURRENT_POSITION_LIFT_PERCENT100THS),
        u(10_000)
    );
    // Beyond 100.00% is refused, in a command or a report.
    assert_eq!(
        t.invoke(wc::cmd::GO_TO_LIFT_PERCENTAGE, percent(10_001)),
        Status::CONSTRAINT_ERROR
    );
    assert!(!t.report(wc::attr::CURRENT_POSITION_LIFT_PERCENT100THS, u(10_001)));
    // The positions survive a restart; the target does not.
    let mut w = t.w.restart();
    let n = expose(&mut w, Device::new().with_window_covering(Config::lift()));
    let a = w.admin();
    let mut d = drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).unwrap();
    assert_eq!(
        w.read_at(
            a,
            c,
            n,
            wc::ID,
            wc::attr::CURRENT_POSITION_LIFT_PERCENT100THS
        ),
        Ok(u(10_000))
    );
    assert_eq!(
        w.read_at(
            a,
            c,
            n,
            wc::ID,
            wc::attr::TARGET_POSITION_LIFT_PERCENT100THS
        ),
        Ok(Value::Null)
    );
}

// Lift and tilt, both position aware: each axis has its own bits, Global
// follows lift while it moves, then tilt.
// req: APP-5.3.5.1.6-009, APP-5.3.6.5.4-002, APP-5.3.6.5.4-004, APP-5.3.6.5.4-006, APP-5.3.7.1-003, APP-5.3.7.1-007, APP-5.3.7.1-008, APP-5.3.7.2-003, APP-5.3.7.2-007, APP-5.3.7.2-008, APP-5.3.7.5-001
#[test]
fn lift_and_tilt() {
    let mut t = setup(Config {
        features: feature::LF | feature::TL | feature::PA_LF | feature::PA_TL,
        covering_type: covering_type::TILT_BLIND_LIFT_AND_TILT,
        end_product_type: end_product_type::INTERIOR_VENETIAN_BLIND,
        ..Config::lift()
    });
    assert_eq!(
        t.rd(wc::attr::CONFIG_STATUS),
        u((cs::OPERATIONAL | cs::LIFT_POSITION_AWARE | cs::TILT_POSITION_AWARE).into())
    );
    assert!(t.report(wc::attr::CURRENT_POSITION_LIFT_PERCENT100THS, u(0)));
    assert!(t.report(wc::attr::CURRENT_POSITION_TILT_PERCENT100THS, u(0)));
    assert_eq!(
        t.invoke(wc::cmd::DOWN_OR_CLOSE, Value::Structure(vec![])),
        Status::SUCCESS
    );
    assert_eq!(
        t.rd(wc::attr::TARGET_POSITION_TILT_PERCENT100THS),
        u(10_000)
    );
    // Both closing; Global is closing.
    assert_eq!(t.rd(wc::attr::OPERATIONAL_STATUS), u(0b10_10_10));
    assert!(t.report(wc::attr::CURRENT_POSITION_LIFT_PERCENT100THS, u(10_000)));
    assert_eq!(t.rd(wc::attr::OPERATIONAL_STATUS), u(0b10_00_10));
    assert!(t.report(wc::attr::CURRENT_POSITION_TILT_PERCENTAGE, u(100)));
    assert_eq!(t.rd(wc::attr::OPERATIONAL_STATUS), u(0));
    assert_eq!(t.rd(wc::attr::CURRENT_POSITION_TILT_PERCENTAGE), u(100));
    assert_eq!(
        t.invoke(wc::cmd::UP_OR_OPEN, Value::Structure(vec![])),
        Status::SUCCESS
    );
    assert_eq!(t.rd(wc::attr::TARGET_POSITION_TILT_PERCENT100THS), u(0));
    assert!(t.report(wc::attr::CURRENT_POSITION_TILT_PERCENT100THS, u(0)));
    assert_eq!(t.rd(wc::attr::CURRENT_POSITION_TILT_PERCENTAGE), u(0));
    t.motions();
    assert_eq!(
        t.invoke(wc::cmd::GO_TO_TILT_PERCENTAGE, percent(2500)),
        Status::SUCCESS
    );
    assert_eq!(t.motions(), vec![Motion::Tilt(2500)]);
    assert_eq!(t.rd(wc::attr::TARGET_POSITION_TILT_PERCENT100THS), u(2500));
}

// Without position awareness a GoTo of 0 opens and anything else closes;
// movement is what the thing reports; a tilt-only covering takes no
// GoToLiftPercentage.
// req: APP-5.3.7.4-004, APP-5.3.7.4-005, APP-5.3.7.5-004, APP-5.3.7.5-005
#[test]
fn without_position_awareness() {
    let mut t = setup(Config {
        features: feature::LF,
        covering_type: covering_type::DRAPERY,
        end_product_type: end_product_type::CENTRAL_CURTAIN,
        ..Config::lift()
    });
    assert_eq!(
        t.read(wc::attr::TARGET_POSITION_LIFT_PERCENT100THS),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    assert_eq!(
        t.invoke(wc::cmd::GO_TO_LIFT_PERCENTAGE, percent(0)),
        Status::SUCCESS
    );
    assert_eq!(
        t.invoke(wc::cmd::GO_TO_LIFT_PERCENTAGE, percent(3000)),
        Status::SUCCESS
    );
    assert_eq!(t.motions(), vec![Motion::Open, Motion::Close]);
    assert_eq!(t.rd(wc::attr::OPERATIONAL_STATUS), u(0));
    assert!(t.report(wc::attr::OPERATIONAL_STATUS, u(0b1000)));
    assert_eq!(t.rd(wc::attr::OPERATIONAL_STATUS), u(0b1010));
    // 11b is reserved.
    assert!(!t.report(wc::attr::OPERATIONAL_STATUS, u(0b1100)));
    assert!(!t.report(wc::attr::CURRENT_POSITION_LIFT_PERCENT100THS, u(0)));

    let mut t = setup(Config {
        features: feature::TL,
        covering_type: covering_type::TILT_BLIND_TILT_ONLY,
        end_product_type: end_product_type::TILT_ONLY_INTERIOR_BLIND,
        ..Config::lift()
    });
    assert_eq!(
        t.invoke(wc::cmd::GO_TO_LIFT_PERCENTAGE, percent(0)),
        Status::UNSUPPORTED_COMMAND
    );
    assert_eq!(
        t.invoke(wc::cmd::GO_TO_TILT_PERCENTAGE, percent(1)),
        Status::SUCCESS
    );
    assert_eq!(t.motions(), vec![Motion::Close]);
}

// Mode: only the supported bits; MotorDirectionReversed shows in
// ConfigStatus; maintenance freezes movement and clears Operational;
// calibration mode is left by calibrating, not by a write.
// req: APP-5.3.5.1.2-001, APP-5.3.5.1.6-002, APP-5.3.5.1.6-003, APP-5.3.5.1.6-004, APP-5.3.6.5-001, APP-5.3.6.5.4-011, APP-5.3.6.5.4-013, APP-5.3.6.5.4-014
#[test]
fn mode_settings() {
    let mut t = setup(Config {
        modes: mode::MOTOR_DIRECTION_REVERSED | mode::CALIBRATION_MODE | mode::MAINTENANCE_MODE,
        ..Config::lift()
    });
    assert_eq!(
        t.write_mode(mode::LED_FEEDBACK.into()),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(t.write_mode(16), Status::CONSTRAINT_ERROR);
    assert_eq!(
        t.write_mode(mode::MOTOR_DIRECTION_REVERSED.into()),
        Status::SUCCESS
    );
    assert_eq!(
        t.rd(wc::attr::CONFIG_STATUS),
        u((cs::OPERATIONAL | cs::LIFT_MOVEMENT_REVERSED | cs::LIFT_POSITION_AWARE).into())
    );
    assert!(t.w.node.take_effects().iter().any(|(_, e)| matches!(
        e,
        Effect::Written {
            attribute: wc::attr::MODE,
            ..
        }
    )));
    assert_eq!(t.write_mode(mode::MAINTENANCE_MODE.into()), Status::SUCCESS);
    assert_eq!(
        t.rd(wc::attr::CONFIG_STATUS),
        u(cs::LIFT_POSITION_AWARE.into())
    );
    assert_eq!(
        t.invoke(wc::cmd::UP_OR_OPEN, Value::Structure(vec![])),
        Status::BUSY
    );
    assert_eq!(
        t.invoke(wc::cmd::GO_TO_LIFT_PERCENTAGE, percent(10)),
        Status::BUSY
    );
    assert!(t.motions().is_empty());
    assert_eq!(t.write_mode(mode::CALIBRATION_MODE.into()), Status::SUCCESS);
    assert_eq!(t.write_mode(0), Status::FAILURE);
    // The thing finished calibrating.
    assert!(t.report(wc::attr::MODE, u(0)));
    assert_eq!(t.rd(wc::attr::MODE), u(0));
}

// Type and EndProductType keep to the values the features allow; the
// optional attributes come with their configuration.
// req: APP-5.3.6.2-002, APP-5.3.6.2-003, APP-5.3.6.5.4-009, APP-5.3.6.5.4-010, APP-5.3.6.3-001, APP-5.3.6.4-001, APP-5.3.5.1.5-001, APP-5.3.5.1.6-001
#[test]
fn configuration() {
    let w = World::new(CommissioningFlow::Standard);
    for (features, ty, end) in [
        // A lift-only covering is no tilt blind.
        (
            feature::LF,
            covering_type::TILT_BLIND_LIFT_AND_TILT,
            end_product_type::UNKNOWN,
        ),
        (
            feature::LF,
            covering_type::ROLLER_SHADE,
            end_product_type::INTERIOR_BLIND,
        ),
        (
            feature::LF,
            covering_type::TILT_BLIND_TILT_ONLY,
            end_product_type::UNKNOWN,
        ),
        // A curtain is no tilt-only product.
        (
            feature::TL,
            covering_type::SHUTTER,
            end_product_type::CENTRAL_CURTAIN,
        ),
        // PA_LF without LF.
        (
            feature::TL | feature::PA_LF,
            covering_type::UNKNOWN,
            end_product_type::UNKNOWN,
        ),
        // Neither axis.
        (0, covering_type::UNKNOWN, end_product_type::UNKNOWN),
    ] {
        let d = Device::new().with_window_covering(Config {
            features,
            covering_type: ty,
            end_product_type: end,
            ..Config::lift()
        });
        assert!(w.node.device(d).is_err(), "{features:#x} {ty} {end}");
    }
    let mut t = setup(Config {
        features: feature::LF | feature::TL | feature::PA_LF | feature::PA_TL,
        covering_type: covering_type::TILT_BLIND_LIFT_AND_TILT,
        end_product_type: end_product_type::SHEER_SHADE,
        actuations: true,
        safety_status: true,
        encoder: true,
        ..Config::lift()
    });
    assert_eq!(
        t.rd(wc::attr::END_PRODUCT_TYPE),
        u(end_product_type::SHEER_SHADE.into())
    );
    assert_eq!(
        t.rd(wc::attr::CONFIG_STATUS),
        u((cs::OPERATIONAL
            | cs::LIFT_POSITION_AWARE
            | cs::TILT_POSITION_AWARE
            | cs::LIFT_ENCODER_CONTROLLED
            | cs::TILT_ENCODER_CONTROLLED)
            .into())
    );
    assert_eq!(t.rd(wc::attr::NUMBER_OF_ACTUATIONS_LIFT), u(0));
    assert!(t.report(wc::attr::NUMBER_OF_ACTUATIONS_TILT, u(12)));
    assert_eq!(t.rd(wc::attr::NUMBER_OF_ACTUATIONS_TILT), u(12));
    assert!(t.report(wc::attr::SAFETY_STATUS, u(1 << 5)));
    assert_eq!(t.rd(wc::attr::SAFETY_STATUS), u(1 << 5));
    assert!(!t.report(wc::attr::SAFETY_STATUS, u(1 << 12)));
    // The thing says it is not operational.
    assert!(t.report(wc::attr::CONFIG_STATUS, u(0)));
    assert_eq!(
        t.rd(wc::attr::CONFIG_STATUS),
        u((cs::LIFT_POSITION_AWARE | cs::TILT_POSITION_AWARE).into())
    );
    // Without them, the optional attributes are absent.
    let mut t = setup(Config {
        percentages: false,
        ..Config::lift()
    });
    for a in [
        wc::attr::CURRENT_POSITION_LIFT_PERCENTAGE,
        wc::attr::NUMBER_OF_ACTUATIONS_LIFT,
        wc::attr::SAFETY_STATUS,
    ] {
        assert_eq!(t.read(a), Err(Status::UNSUPPORTED_ATTRIBUTE), "{a:#x}");
    }
}

// A bridged covering that follows its thing's reports: the command waits
// for the thing, with its fields and its motion, and the target is the
// one the thing reports it took.
// req: APP-5.3.4.3-001
#[test]
fn a_bridged_covering_waits_for_its_thing() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let d = Device::new()
        .with_window_covering(Config::lift())
        .following_reports();
    let n = expose(&mut w, d);
    let i = w.start_invoke_at(
        a,
        c,
        n,
        wc::ID,
        wc::cmd::GO_TO_LIFT_PERCENTAGE,
        percent(5000),
        None,
    );
    let cmds = w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    let cmd = &cmds[0].1;
    assert_eq!(cmd.fields, percent(5000));
    assert_eq!(
        cmd.effects,
        vec![Effect::WindowCovering(Motion::Lift(5000))]
    );
    assert_eq!(
        w.read_at(
            a,
            c,
            n,
            wc::ID,
            wc::attr::TARGET_POSITION_LIFT_PERCENT100THS
        ),
        Ok(Value::Null)
    );
    let now = w.now;
    w.node
        .report_attribute(
            b"blind",
            wc::ID,
            wc::attr::TARGET_POSITION_LIFT_PERCENT100THS,
            u(5000),
            now,
        )
        .unwrap();
    assert_eq!(
        w.read_at(
            a,
            c,
            n,
            wc::ID,
            wc::attr::TARGET_POSITION_LIFT_PERCENT100THS
        ),
        Ok(u(5000))
    );
    assert!(w.node.complete_command(cmd.ticket, Ok(()), now).unwrap());
    let done = w.events_of(a, i).into_iter().any(|e| {
        matches!(e, weft_im::engine::client::ClientEvent::InvokeResponse(_, ref r) if status(r).status == Status::SUCCESS)
    });
    assert!(done);
}
