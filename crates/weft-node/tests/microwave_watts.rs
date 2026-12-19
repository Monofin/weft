//! The provisional PowerInWatts feature of Microwave Oven Control (App
//! 8.13): the power chosen among wattages.

#![cfg(feature = "provisional")]

mod support;

use support::NODE;
use support::wire::*;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::microwave_oven_control::{
    self as mw, Action, Config, Watts, attr, cmd, feature,
};
use weft_node::app::operational_state::{self as os, state};
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const ATTRIBUTE_LIST: u32 = 0xFFFB;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn setup(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, s) = w.commission(a, NODE);
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"thing", e, now).unwrap();
    w.node.take_effects();
    T { w, a, c: s, n }
}

/// 600, 900, 300 and 100 W; mode 2 cooks at 100 or 300 W.
fn watts() -> Config {
    let mut c = Config::new(3600);
    c.watts = Some(Watts {
        supported: vec![600, 900, 300, 100],
        selected: 0,
        by_mode: vec![(2, vec![2, 3])],
    });
    c
}

/// Without a Microwave Oven Mode cluster: the wattages for a mode are
/// tested in the module's own tests.
fn oven(c: Config) -> Device {
    Device::new()
        .with_operational_state(os::Config::new())
        .with_microwave_oven_control(c)
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

fn field(tag: u8, v: Value) -> Element {
    Element::new(Tag::Context(tag), v)
}

impl T {
    fn mw(&mut self, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, mw::ID, at)
    }

    fn set(&mut self, f: Vec<Element>) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self
            .w
            .invoke_at(
                a,
                c,
                n,
                mw::ID,
                cmd::SET_COOKING_PARAMETERS,
                Value::Structure(f),
                None,
            )
            .expect("response");
        support::status(&r).status
    }

    fn report(&mut self, cl: u32, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"thing", cl, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    fn actions(&mut self) -> Vec<Action> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::MicrowaveOven(a) => Some(a),
                _ => None,
            })
            .collect()
    }

    fn index(&mut self) -> Value {
        self.mw(attr::SELECTED_WATT_INDEX).unwrap()
    }
}

fn listed(v: &Value, id: u32) -> bool {
    matches!(v, Value::Array(a) if a.iter().any(|e| e.value == u(id.into())))
}

// With PowerInWatts the oven serves its wattages and the selected one in
// place of PowerSetting.
// req: APP-8.13.5.7-001, APP-8.13.5.8-001, APP-8.13.5.8-002
#[test]
fn attributes() {
    let mut t = setup(oven(watts()));
    assert_eq!(t.mw(FEATURE_MAP), Ok(u(feature::WATTS.into())));
    let list: Vec<Element> = [600, 900, 300, 100]
        .into_iter()
        .map(|w| Element::anonymous(u(w)))
        .collect();
    assert_eq!(t.mw(attr::SUPPORTED_WATTS), Ok(Value::Array(list)));
    assert_eq!(t.index(), u(0));
    let al = t.mw(ATTRIBUTE_LIST).unwrap();
    assert!(listed(&al, attr::SUPPORTED_WATTS));
    assert!(listed(&al, attr::SELECTED_WATT_INDEX));
    assert!(!listed(&al, attr::POWER_SETTING));
    assert!(t.mw(attr::POWER_SETTING).is_err());
    // The thing reports a choice made at the oven; an index past the
    // list is refused.
    assert!(t.report(mw::ID, attr::SELECTED_WATT_INDEX, u(3)));
    assert_eq!(t.index(), u(3));
    assert!(!t.report(mw::ID, attr::SELECTED_WATT_INDEX, u(4)));
    assert_eq!(t.index(), u(3));
}

// Without PowerInWatts none of it is there.
// req: APP-8.13.5.7-001
#[test]
fn not_without_the_feature() {
    let mut t = setup(oven(Config::new(3600)));
    assert_eq!(t.mw(FEATURE_MAP), Ok(u(feature::PWRNUM.into())));
    let al = t.mw(ATTRIBUTE_LIST).unwrap();
    assert!(!listed(&al, attr::SUPPORTED_WATTS));
    assert!(!listed(&al, attr::SELECTED_WATT_INDEX));
    assert!(t.mw(attr::SUPPORTED_WATTS).is_err());
}

// WattSettingIndex selects a wattage; past the list it is a
// CONSTRAINT_ERROR that changes nothing; without it the highest wattage
// of the chosen mode is selected.
// req: APP-8.13.6.2.4-001, APP-8.13.6.2.4-002, APP-8.13.6.2.4-003, APP-8.13.5.8-001
#[test]
fn watt_setting_index() {
    let mut t = setup(oven(watts()));
    assert_eq!(
        t.set(vec![field(1, u(60)), field(3, u(2))]),
        Status::SUCCESS
    );
    assert_eq!(t.index(), u(2));
    assert_eq!(
        t.actions(),
        vec![Action::SetWatts {
            cook_time: 60,
            watt_index: 2,
            watts: 300
        }]
    );
    assert_eq!(t.set(vec![field(3, u(4))]), Status::CONSTRAINT_ERROR);
    assert_eq!(t.index(), u(2));
    assert!(t.actions().is_empty());
    // No index: the highest of all, 900 W.
    assert_eq!(t.set(vec![field(1, u(90))]), Status::SUCCESS);
    assert_eq!(t.index(), u(1));
    assert_eq!(
        t.actions().last(),
        Some(&Action::SetWatts {
            cook_time: 90,
            watt_index: 1,
            watts: 900
        })
    );
    // The index alone is a setting.
    assert_eq!(t.set(vec![field(3, u(3))]), Status::SUCCESS);
    assert_eq!(t.index(), u(3));
}

// On a following device the index waits for the thing.
// req: APP-8.13.6.2.4-001
#[test]
fn a_following_device_waits_for_the_thing() {
    let mut t = setup(oven(watts()).following_reports());
    let (a, c, n) = (t.a, t.c, t.n);
    let _ = t.w.start_invoke_at(
        a,
        c,
        n,
        mw::ID,
        cmd::SET_COOKING_PARAMETERS,
        Value::Structure(vec![field(3, u(2))]),
        None,
    );
    let cmds = t.w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    let command = cmds[0].1.clone();
    assert_eq!(
        command.effects,
        vec![Effect::MicrowaveOven(Action::SetWatts {
            cook_time: 30,
            watt_index: 2,
            watts: 300
        })]
    );
    assert_eq!(t.index(), u(0));
    assert!(t.report(mw::ID, attr::SELECTED_WATT_INDEX, u(2)));
    let now = t.w.now;
    t.w.node
        .complete_command(command.ticket, Ok(()), now)
        .unwrap();
    assert_eq!(t.index(), u(2));
}

// Back to the highest wattage when the oven stops, as the other settings
// go back to their defaults.
// req: APP-8.13.5.8-001
#[test]
fn defaults_when_stopped() {
    let mut t = setup(oven(watts()));
    assert_eq!(t.set(vec![field(3, u(3))]), Status::SUCCESS);
    let opstate = os::attr::OPERATIONAL_STATE;
    assert!(t.report(os::ID, opstate, u(state::RUNNING.into())));
    assert_eq!(t.index(), u(3));
    assert!(t.report(os::ID, opstate, u(state::STOPPED.into())));
    assert_eq!(t.index(), u(1));
}

// With the Microwave Oven Mode cluster on the endpoint: no index picks
// the highest wattage of the mode CookMode chose, or of the Normal mode
// when CookMode is missing.
// req: APP-8.13.6.2.4-003, APP-8.13.6.2.1-003
#[test]
fn highest_wattage_of_the_mode() {
    use weft_node::app::mode_base::{self as mb, ModeOption, microwave_oven::tag};
    let modes = mb::Config::new(vec![
        ModeOption::new("Normal", 1, &[tag::NORMAL]),
        ModeOption::new("Defrost", 2, &[tag::DEFROST]),
    ]);
    let mut t = setup(oven(watts()).with_mode(&mb::MICROWAVE_OVEN, modes));
    // Defrost (2) cooks at 300 or 100 W: 300 W.
    assert_eq!(t.set(vec![field(0, u(2))]), Status::SUCCESS);
    assert_eq!(t.index(), u(2));
    // Normal may use any: 900 W.
    assert_eq!(t.set(vec![field(1, u(60))]), Status::SUCCESS);
    assert_eq!(t.index(), u(1));
}
