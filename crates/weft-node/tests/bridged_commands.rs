//! A bridged device whose state is what its thing reports: commands are
//! handed to the application and answered once the thing has acted.

mod support;

use support::wire::*;
use support::*;
use weft_im::engine::client::ClientEvent;
use weft_im::engine::model::Endpoint;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::level as lvl;
use weft_node::app::on_off::{self as oo, feature as oof};
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

fn setup() -> (World, usize, SessionHandle, u16) {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let d = Device::new()
        .with_on_off(oo::Config {
            features: oof::LT,
            on: false,
        })
        .with_level(lvl::Config::light())
        .following_reports();
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"lamp", e, now).unwrap();
    w.node.take_effects();
    (w, a, c, n)
}

fn responses(w: &mut World, a: usize, i: weft_im::engine::client::Interaction) -> Vec<Status> {
    w.events_of(a, i)
        .into_iter()
        .filter_map(|e| match e {
            ClientEvent::InvokeResponse(_, r) => Some(status(&r).status),
            _ => None,
        })
        .collect()
}

fn on_off(w: &mut World, a: usize, c: SessionHandle, n: u16) -> Value {
    w.read_at(a, c, n, oo::ID, oo::attr::ON_OFF).unwrap()
}

// req: CORE-9.12.4.1-001
#[test]
fn a_command_is_answered_after_the_thing_acts() {
    let (mut w, a, c, n) = setup();
    let i = w.start_invoke_at(a, c, n, oo::ID, oo::cmd::ON, Value::Structure(vec![]), None);
    // No answer yet, and the state is still what the thing last reported.
    assert!(responses(&mut w, a, i).is_empty());
    assert_eq!(on_off(&mut w, a, c, n), Value::Bool(false));
    let cmds = w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    let (ep, cmd) = &cmds[0];
    assert_eq!((*ep, cmd.cluster, cmd.command), (n, oo::ID, oo::cmd::ON));
    assert!(matches!(cmd.effects[..], [Effect::OnOff { on: true, .. }]));
    assert!(w.node.take_effects().is_empty());
    // The thing turned on and says so; then the command completes.
    let now = w.now;
    w.node
        .report_attribute(b"lamp", oo::ID, oo::attr::ON_OFF, Value::Bool(true), now)
        .unwrap();
    assert!(w.node.complete_command(cmd.ticket, Ok(()), now).unwrap());
    assert_eq!(responses(&mut w, a, i), vec![Status::SUCCESS]);
    assert_eq!(on_off(&mut w, a, c, n), Value::Bool(true));
    // A ticket completes once.
    assert!(!w.node.complete_command(cmd.ticket, Ok(()), now).unwrap());
}

#[test]
fn a_command_the_thing_could_not_carry_out_fails() {
    let (mut w, a, c, n) = setup();
    let f = Value::Structure(vec![
        Element::new(Tag::Context(0), Value::Unsigned(100)),
        Element::new(Tag::Context(1), Value::Unsigned(0)),
        Element::new(Tag::Context(2), Value::Unsigned(0)),
        Element::new(Tag::Context(3), Value::Unsigned(0)),
    ]);
    let before = w
        .read_at(a, c, n, lvl::ID, lvl::attr::CURRENT_LEVEL)
        .unwrap();
    let i = w.start_invoke_at(
        a,
        c,
        n,
        lvl::ID,
        lvl::cmd::MOVE_TO_LEVEL_WITH_ON_OFF,
        f,
        None,
    );
    let cmds = w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    assert!(
        cmds[0]
            .1
            .effects
            .iter()
            .any(|e| matches!(e, Effect::Level { level: 100, .. }))
    );
    let now = w.now;
    assert!(
        w.node
            .complete_command(cmds[0].1.ticket, Err(Status::TIMEOUT), now)
            .unwrap()
    );
    assert_eq!(responses(&mut w, a, i), vec![Status::TIMEOUT]);
    // Nothing moved: the thing never reported a change.
    assert_eq!(
        w.read_at(a, c, n, lvl::ID, lvl::attr::CURRENT_LEVEL)
            .unwrap(),
        before
    );
    assert_eq!(on_off(&mut w, a, c, n), Value::Bool(false));
}

#[test]
fn a_command_that_fails_its_checks_is_answered_at_once() {
    let (mut w, a, c, n) = setup();
    // MoveToLevel to 255 is outside the level's range.
    let f = Value::Structure(vec![
        Element::new(Tag::Context(0), Value::Unsigned(255)),
        Element::new(Tag::Context(1), Value::Unsigned(0)),
        Element::new(Tag::Context(2), Value::Unsigned(0)),
        Element::new(Tag::Context(3), Value::Unsigned(0)),
    ]);
    let i = w.start_invoke_at(a, c, n, lvl::ID, lvl::cmd::MOVE_TO_LEVEL, f, None);
    assert_eq!(responses(&mut w, a, i), vec![Status::CONSTRAINT_ERROR]);
    assert!(w.node.take_commands().is_empty());
}

// A command with no effect on the node's own state (a Stop, with no ramp
// of the node's own) is handed over all the same, with its fields, so the
// application can forward it.
// req: CORE-9.12.4.1-001
#[test]
fn a_command_comes_with_its_fields_even_without_effects() {
    let (mut w, a, c, n) = setup();
    let f = Value::Structure(vec![
        Element::new(Tag::Context(0), Value::Unsigned(0)),
        Element::new(Tag::Context(1), Value::Unsigned(0)),
    ]);
    let i = w.start_invoke_at(a, c, n, lvl::ID, lvl::cmd::STOP, f.clone(), None);
    assert!(responses(&mut w, a, i).is_empty());
    let cmds = w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    let cmd = &cmds[0].1;
    assert_eq!((cmd.cluster, cmd.command), (lvl::ID, lvl::cmd::STOP));
    assert_eq!(cmd.fields, f);
    assert_eq!(cmd.group, None);
    assert!(cmd.effects.is_empty());
    let now = w.now;
    assert!(w.node.complete_command(cmd.ticket, Ok(()), now).unwrap());
    assert_eq!(responses(&mut w, a, i), vec![Status::SUCCESS]);
}

// A scene recalled on such a device comes as a command of the Scenes
// Management cluster whose effects are the scene's targets.
// req: CORE-9.12.4.1-001
#[test]
fn a_scene_recalled_comes_with_its_targets() {
    use weft_node::app::identify::{self as idf, IdentifyType};
    use weft_node::app::scenes as sc;
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let d = Device::new()
        .with_identify(idf::Config {
            identify_type: IdentifyType::LightOutput,
            trigger_effect: true,
        })
        .with_on_off(oo::Config {
            features: oof::LT,
            on: false,
        })
        .with_level(lvl::Config::light())
        .with_groups(true)
        .with_scenes(sc::Config::default())
        .following_reports();
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"lamp", e, now).unwrap();
    let ids = Value::Structure(vec![
        Element::new(Tag::Context(0), Value::Unsigned(0)),
        Element::new(Tag::Context(1), Value::Unsigned(1)),
    ]);
    // Stored while off; answered at once, as it changes nothing.
    let r = w
        .invoke_at(
            a,
            c,
            n,
            sc::ID,
            sc::cmd::STORE_SCENE,
            ids.clone(),
            Some(sc::cmd::STORE_SCENE),
        )
        .unwrap();
    let weft_im::ib::InvokeResponse::Command(rsp) = r else {
        panic!("{r:?}")
    };
    let Some(Value::Structure(f)) = rsp.fields else {
        panic!()
    };
    assert_eq!(f[0].value, Value::Unsigned(0), "SUCCESS");
    assert!(w.node.take_commands().is_empty());
    // The thing turns on by itself; the scene is recalled.
    let now = w.now;
    w.node
        .report_attribute(b"lamp", oo::ID, oo::attr::ON_OFF, Value::Bool(true), now)
        .unwrap();
    let i = w.start_invoke_at(a, c, n, sc::ID, sc::cmd::RECALL_SCENE, ids.clone(), None);
    assert!(responses(&mut w, a, i).is_empty());
    let cmds = w.node.take_commands();
    assert_eq!(cmds.len(), 1, "{cmds:?}");
    let cmd = &cmds[0].1;
    assert_eq!((cmd.cluster, cmd.command), (sc::ID, sc::cmd::RECALL_SCENE));
    assert_eq!(cmd.fields, ids);
    assert!(
        cmd.effects
            .iter()
            .any(|e| matches!(e, Effect::OnOff { on: false, .. })),
        "{:?}",
        cmd.effects
    );
    assert_eq!(on_off(&mut w, a, c, n), Value::Bool(true));
    let now = w.now;
    assert!(w.node.complete_command(cmd.ticket, Ok(()), now).unwrap());
    assert_eq!(responses(&mut w, a, i), vec![Status::SUCCESS]);
}

// A device that follows its thing's reports takes the On/Off, Level
// Control and Color Control settings from the thing too, checked against
// their constraints, without telling the application of them as writes.
// req: CORE-9.12.4.2-001
#[test]
fn a_following_device_takes_its_settings_from_the_thing() {
    use std::time::Duration;
    use weft_node::app::color as cc;
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let d = Device::new()
        .with_on_off(oo::Config {
            features: oof::LT,
            on: false,
        })
        .with_level(lvl::Config::light())
        .with_color(cc::Config::extended_color())
        .following_reports();
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"lamp", e, now).unwrap();
    w.node.take_effects();
    let u = Value::Unsigned;
    let report = |w: &mut World, cl: u32, at: u32, v: Value| {
        let now = w.now;
        let r = w.node.report_attribute(b"lamp", cl, at, v, now);
        w.pump();
        r.is_ok()
    };
    let rd = |w: &mut World, cl: u32, at: u32| w.read_at(a, c, n, cl, at).unwrap();
    // On/Off.
    assert!(report(
        &mut w,
        oo::ID,
        oo::attr::GLOBAL_SCENE_CONTROL,
        Value::Bool(false)
    ));
    assert!(report(&mut w, oo::ID, oo::attr::ON_TIME, u(50)));
    assert!(report(&mut w, oo::ID, oo::attr::OFF_WAIT_TIME, u(20)));
    assert!(report(&mut w, oo::ID, oo::attr::START_UP_ON_OFF, u(2)));
    assert!(!report(&mut w, oo::ID, oo::attr::START_UP_ON_OFF, u(3)));
    assert_eq!(
        rd(&mut w, oo::ID, oo::attr::GLOBAL_SCENE_CONTROL),
        Value::Bool(false)
    );
    assert_eq!(rd(&mut w, oo::ID, oo::attr::ON_TIME), u(50));
    assert_eq!(rd(&mut w, oo::ID, oo::attr::OFF_WAIT_TIME), u(20));
    assert_eq!(rd(&mut w, oo::ID, oo::attr::START_UP_ON_OFF), u(2));
    assert!(report(
        &mut w,
        oo::ID,
        oo::attr::START_UP_ON_OFF,
        Value::Null
    ));
    assert_eq!(rd(&mut w, oo::ID, oo::attr::START_UP_ON_OFF), Value::Null);
    // Level Control: the thing's own transition counts down.
    assert!(report(&mut w, lvl::ID, lvl::attr::REMAINING_TIME, u(30)));
    assert_eq!(rd(&mut w, lvl::ID, lvl::attr::REMAINING_TIME), u(30));
    w.advance(Duration::from_secs(1));
    assert_eq!(rd(&mut w, lvl::ID, lvl::attr::REMAINING_TIME), u(20));
    assert!(report(&mut w, lvl::ID, lvl::attr::OPTIONS, u(1)));
    assert!(!report(&mut w, lvl::ID, lvl::attr::OPTIONS, u(4)));
    assert!(report(&mut w, lvl::ID, lvl::attr::ON_LEVEL, u(200)));
    assert!(!report(&mut w, lvl::ID, lvl::attr::ON_LEVEL, u(255)));
    assert!(report(
        &mut w,
        lvl::ID,
        lvl::attr::START_UP_CURRENT_LEVEL,
        Value::Null
    ));
    assert_eq!(rd(&mut w, lvl::ID, lvl::attr::OPTIONS), u(1));
    assert_eq!(rd(&mut w, lvl::ID, lvl::attr::ON_LEVEL), u(200));
    // Color Control.
    assert!(report(&mut w, cc::ID, cc::attr::REMAINING_TIME, u(10)));
    assert_eq!(rd(&mut w, cc::ID, cc::attr::REMAINING_TIME), u(10));
    assert!(report(&mut w, cc::ID, cc::attr::ENHANCED_COLOR_MODE, u(3)));
    assert_eq!(rd(&mut w, cc::ID, cc::attr::COLOR_MODE), u(0));
    assert!(report(&mut w, cc::ID, cc::attr::COLOR_MODE, u(1)));
    assert_eq!(rd(&mut w, cc::ID, cc::attr::ENHANCED_COLOR_MODE), u(1));
    assert!(!report(&mut w, cc::ID, cc::attr::COLOR_MODE, u(3)));
    assert!(report(&mut w, cc::ID, cc::attr::OPTIONS, u(1)));
    assert!(!report(&mut w, cc::ID, cc::attr::OPTIONS, u(2)));
    assert!(report(
        &mut w,
        cc::ID,
        cc::attr::COUPLE_COLOR_TEMP_TO_LEVEL_MIN_MIREDS,
        u(200)
    ));
    assert!(!report(
        &mut w,
        cc::ID,
        cc::attr::COUPLE_COLOR_TEMP_TO_LEVEL_MIN_MIREDS,
        u(100)
    ));
    assert!(report(
        &mut w,
        cc::ID,
        cc::attr::START_UP_COLOR_TEMPERATURE_MIREDS,
        u(300)
    ));
    assert!(!report(
        &mut w,
        cc::ID,
        cc::attr::START_UP_COLOR_TEMPERATURE_MIREDS,
        u(0)
    ));
    assert_eq!(
        rd(
            &mut w,
            cc::ID,
            cc::attr::COUPLE_COLOR_TEMP_TO_LEVEL_MIN_MIREDS
        ),
        u(200)
    );
    assert_eq!(
        rd(&mut w, cc::ID, cc::attr::START_UP_COLOR_TEMPERATURE_MIREDS),
        u(300)
    );
    // Reports are not writes: nothing comes back as Written.
    assert!(
        !w.node
            .take_effects()
            .iter()
            .any(|(_, e)| matches!(e, Effect::Written { .. }))
    );
    // A device that does not follow its thing refuses them.
    let (mut w2, _, _, _) = setup_plain();
    let now = w2.now;
    assert!(
        w2.node
            .report_attribute(b"lamp", oo::ID, oo::attr::ON_TIME, u(5), now)
            .is_err()
    );
}

fn setup_plain() -> (World, usize, SessionHandle, u16) {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let d = Device::new()
        .with_on_off(oo::Config {
            features: oof::LT,
            on: false,
        })
        .with_level(lvl::Config::light());
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"lamp", e, now).unwrap();
    (w, a, c, n)
}
