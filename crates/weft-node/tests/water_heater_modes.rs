//! The Water Heater device type (DEV 14.2.6): its Thermostat's SystemMode
//! Off and its Water Heater Mode's Off modes go together, and one of its
//! modes is Timed.

mod support;

use support::NODE;
use support::wire::*;
use weft_im::engine::model::Endpoint;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::Device;
use weft_node::app::mode_base::{self as mb, ModeOption, water_heater::tag};
use weft_node::app::thermostat::{self as th, Config as ThermostatConfig};
use weft_node::app::water_heater::{Config, source};
use weft_node::device_types::Violation;
use weft_node::runtime::ExposeError;
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

const WATER_HEATER: u32 = 0x050F;
const OFF: u8 = 0;
const MANUAL: u8 = 1;
const TIMED: u8 = 2;

fn modes(timed: bool) -> mb::Config {
    let mut m = vec![
        ModeOption::new("Manual", MANUAL, &[tag::MANUAL]),
        ModeOption::new("Off", OFF, &[tag::OFF]),
    ];
    if timed {
        m.push(ModeOption::new("Timed", TIMED, &[tag::TIMED]));
    }
    mb::Config::new(m)
}

fn heater(timed: bool, follows: bool) -> Device {
    let d = Device::new()
        .with_thermostat(ThermostatConfig::heating())
        .with_water_heater(Config::new(source::OTHER))
        .with_mode(&mb::WATER_HEATER, modes(timed));
    if follows { d.following_reports() } else { d }
}

fn expose(w: &mut World, d: Device) -> Result<u16, ExposeError> {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(WATER_HEATER, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(b"tank", e, now)
}

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn setup(follows: bool) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let n = expose(&mut w, heater(true, follows)).unwrap();
    w.pump();
    T { w, a, c, n }
}

impl T {
    fn system_mode(&mut self) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .read_at(a, c, n, th::ID, th::attr::SYSTEM_MODE)
            .unwrap()
    }

    fn current_mode(&mut self) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .read_at(a, c, n, mb::water_heater::ID, mb::attr::CURRENT_MODE)
            .unwrap()
    }

    fn write_system_mode(&mut self, m: u8) {
        let (a, c, n) = (self.a, self.c, self.n);
        let path = AttributePath::new(n, th::ID, th::attr::SYSTEM_MODE);
        let r = self.w.write(a, c, path, Value::Unsigned(m.into())).unwrap();
        assert_eq!(r, vec![Status::SUCCESS]);
        self.w.pump();
    }

    fn change_to_mode(&mut self, m: u8) {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .invoke_at(
                a,
                c,
                n,
                mb::water_heater::ID,
                mb::cmd::CHANGE_TO_MODE,
                support::fields(&[(0, Value::Unsigned(m.into()))]),
                Some(mb::cmd::CHANGE_TO_MODE_RESPONSE),
            )
            .unwrap();
        self.w.pump();
    }

    fn thing_reports(&mut self, cluster: u32, attribute: u32, v: u8) {
        let now = self.w.now;
        self.w
            .node
            .report_attribute(b"tank", cluster, attribute, Value::Unsigned(v.into()), now)
            .unwrap();
        self.w.pump();
    }
}

fn u(n: u8) -> Value {
    Value::Unsigned(n.into())
}

// A client turning the Thermostat Off puts the mode cluster in its Off
// mode; a client choosing the Off mode turns the Thermostat Off. Leaving
// Off on one side leaves the other alone.
// req: DEV-14.2.6-002
#[test]
fn system_mode_off_and_the_off_mode_go_together() {
    let mut t = setup(false);
    assert_eq!(t.system_mode(), u(th::mode::HEAT));
    assert_eq!(t.current_mode(), u(MANUAL));
    t.write_system_mode(th::mode::OFF);
    assert_eq!(t.current_mode(), u(OFF));
    t.write_system_mode(th::mode::HEAT);
    assert_eq!(t.current_mode(), u(OFF));
    t.change_to_mode(TIMED);
    assert_eq!(t.system_mode(), u(th::mode::HEAT));
    t.change_to_mode(OFF);
    assert_eq!(t.system_mode(), u(th::mode::OFF));
    t.change_to_mode(MANUAL);
    assert_eq!(t.system_mode(), u(th::mode::OFF));
}

// On a device that follows its thing, the thing's reports of either side
// bring the other along.
// req: DEV-14.2.6-002
#[test]
fn reports_of_either_side_bring_the_other() {
    let mut t = setup(true);
    t.thing_reports(th::ID, th::attr::SYSTEM_MODE, th::mode::OFF);
    assert_eq!(t.current_mode(), u(OFF));
    t.thing_reports(mb::water_heater::ID, mb::attr::CURRENT_MODE, MANUAL);
    t.thing_reports(th::ID, th::attr::SYSTEM_MODE, th::mode::HEAT);
    assert_eq!(t.current_mode(), u(MANUAL));
    t.thing_reports(mb::water_heater::ID, mb::attr::CURRENT_MODE, OFF);
    assert_eq!(t.system_mode(), u(th::mode::OFF));
}

// A Water Heater whose modes have no Timed one is refused.
// req: DEV-14.2.6-003
#[test]
fn a_water_heater_has_a_timed_mode() {
    let mut w = World::new(CommissioningFlow::Standard);
    match expose(&mut w, heater(false, false)) {
        Err(ExposeError::DeviceType(v)) => assert_eq!(
            v,
            vec![Violation::Constraint {
                device_type: WATER_HEATER,
                cluster: mb::water_heater::ID,
                name: "SupportedModes",
            }]
        ),
        r => panic!("{r:?}"),
    }
    assert!(expose(&mut w, heater(true, false)).is_ok());
}

// On a device that follows its thing, a client's ChangeToMode to the Off
// mode or write of SystemMode Off moves neither side before the thing
// reports; only the command or write goes out.
// req: DEV-14.2.6-002
#[test]
fn a_client_change_moves_nothing_before_the_thing_reports() {
    let mut t = setup(true);
    let (a, c, n) = (t.a, t.c, t.n);
    t.w.start_invoke_at(
        a,
        c,
        n,
        mb::water_heater::ID,
        mb::cmd::CHANGE_TO_MODE,
        support::fields(&[(0, Value::Unsigned(OFF.into()))]),
        Some(mb::cmd::CHANGE_TO_MODE_RESPONSE),
    );
    t.w.pump();
    assert_eq!(t.w.node.take_commands().len(), 1);
    assert_eq!(t.current_mode(), u(MANUAL));
    assert_eq!(t.system_mode(), u(th::mode::HEAT));
    let path = AttributePath::new(n, th::ID, th::attr::SYSTEM_MODE);
    let r = t.w.write(a, c, path, u(th::mode::OFF)).unwrap();
    assert_eq!(r, vec![Status::SUCCESS]);
    t.w.pump();
    assert_eq!(t.current_mode(), u(MANUAL));
    assert_eq!(t.system_mode(), u(th::mode::HEAT));
    // The thing reports the mode it took: the Thermostat follows.
    t.thing_reports(mb::water_heater::ID, mb::attr::CURRENT_MODE, OFF);
    assert_eq!(t.system_mode(), u(th::mode::OFF));
}
