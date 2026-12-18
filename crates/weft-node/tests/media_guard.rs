//! The media clusters (App 6.2 to 6.12) on a device that follows its
//! thing's reports: what the node keeps itself and what waits for the
//! thing.

mod media_harness;
mod support;

use std::time::Duration;

use media_harness::*;
use weft_im::*;
use weft_node::app::media::Request;
use weft_node::app::media_input as mi;
use weft_node::app::{Device, Effect};
use weft_node::app::{account_login as al, audio_output as ao, keypad_input as kp};
use weft_tlv::Value;

fn temp(n: u8) -> Value {
    s(&format!("ABCDEF0123456789-{n:02}"))
}

// The rate limit counts the requests the node received, also on a
// following Content App whose commands run on a copy put back when they
// are handed over, and also when the app fails them: the eleventh
// distinct GetSetupPIN or Login in ten minutes fails with FAILURE and
// never reaches the app.
// req: APP-6.2.4.1-002, APP-6.2.4.1-003, CORE-9.12.4.1-001
#[test]
fn the_rate_limit_holds_on_a_following_content_app() {
    let mut t = setup(
        Device::new()
            .with_account_login(al::Config { logged_out: true })
            .following_reports(),
    );
    for (command, pin) in [
        (al::cmd::GET_SETUP_PIN, None),
        (al::cmd::LOGIN, Some(s("20202021"))),
    ] {
        let fields = |n: u8| {
            let mut f = vec![c(0, temp(n))];
            if let Some(p) = &pin {
                f.push(c(1, p.clone()));
            }
            f
        };
        for n in 0..10 {
            t.start_timed(al::ID, command, fields(n));
            let cmds = t.commands();
            assert_eq!(cmds.len(), 1, "request {n}");
            // Half of them the app turns down: they count all the same.
            if n % 2 == 0 {
                t.complete(cmds[0].ticket, Err(Status::FAILURE));
            } else if command == al::cmd::GET_SETUP_PIN {
                t.complete_with(cmds[0].ticket, al::setup_pin_response(None).unwrap());
            } else {
                t.complete(cmds[0].ticket, Ok(()));
            }
        }
        let r = t.call_timed(al::ID, command, fields(10));
        assert_eq!(support::status(&r).status, Status::FAILURE);
        assert!(t.commands().is_empty());
    }
}

// A key held on a following player: each SendKey goes to the thing as a
// command, the repeat within 200 ms marked held, and the key is let go
// 200 ms after the last repeat, as on a player that does not follow.
// req: APP-6.8.6.1-001, CORE-9.12.4.1-001
#[test]
fn a_key_is_held_on_a_following_player() {
    let mut t = setup(
        Device::new()
            .with_keypad_input(kp::Config { features: 0 })
            .following_reports(),
    );
    let key = |t: &mut T| {
        t.start(kp::ID, kp::cmd::SEND_KEY, vec![c(0, u(0x01))]);
        let cmds = t.commands();
        assert_eq!(cmds.len(), 1);
        t.complete(cmds[0].ticket, Ok(()));
        cmds[0].effects.clone()
    };
    assert_eq!(
        key(&mut t),
        [Effect::Media(Request::SendKey {
            code: 1,
            held: false
        })]
    );
    t.w.advance(Duration::from_millis(150));
    assert_eq!(
        key(&mut t),
        [Effect::Media(Request::SendKey {
            code: 1,
            held: true
        })]
    );
    t.w.advance(Duration::from_millis(150));
    assert!(t.effects().is_empty());
    t.w.advance(Duration::from_millis(100));
    assert_eq!(
        t.effects(),
        [Effect::Media(Request::KeyReleased { code: 1 })]
    );
}

// On a following player the node keeps nothing of a media command: a
// SelectInput or RenameOutput the thing completed changes nothing until
// the thing reports the input selected or the output's new name (the
// names are the device's, shown in its own settings menus).
// req: APP-6.9.7.1-001, APP-6.9.6.2-001, APP-6.5.7.1.1-002, APP-6.5.7.1.1-003, CORE-9.12.4.1-001, CORE-9.12.4.2-001
#[test]
fn media_state_waits_for_the_thing() {
    let mut t = setup(
        Device::new()
            .with_media_input(mi::Config {
                name_updates: false,
                inputs: vec![
                    mi::InputInfo::new(1, mi::input_type::HDMI, "HDMI 1"),
                    mi::InputInfo::new(2, mi::input_type::HDMI, "HDMI 2"),
                ],
                current: 1,
            })
            .with_audio_output({
                let mut c =
                    ao::Config::new(vec![ao::OutputInfo::new(1, ao::OutputType::Hdmi, "TV")]);
                c.name_updates = true;
                c.current = 1;
                c
            })
            .following_reports(),
    );
    let i = t.start(mi::ID, mi::cmd::SELECT_INPUT, vec![c(0, u(2))]);
    let cmds = t.commands();
    assert_eq!(cmds.len(), 1);
    t.complete(cmds[0].ticket, Ok(()));
    assert_eq!(
        support::status(&t.answer(i).unwrap()).status,
        Status::SUCCESS
    );
    assert_eq!(t.rd(mi::ID, mi::attr::CURRENT_INPUT), u(1));
    assert!(t.report(mi::ID, mi::attr::CURRENT_INPUT, u(2)));
    assert_eq!(t.rd(mi::ID, mi::attr::CURRENT_INPUT), u(2));

    let before = t.rd(ao::ID, ao::attr::OUTPUT_LIST);
    t.start(
        ao::ID,
        ao::cmd::RENAME_OUTPUT,
        vec![c(0, u(1)), c(1, s("Living room"))],
    );
    let cmds = t.commands();
    assert_eq!(cmds.len(), 1);
    t.complete(cmds[0].ticket, Ok(()));
    assert_eq!(t.rd(ao::ID, ao::attr::OUTPUT_LIST), before);
    let renamed = list(vec![st(vec![
        c(0, u(1)),
        c(1, u(ao::OutputType::Hdmi as u64)),
        c(2, s("Living room")),
    ])]);
    assert!(t.report(ao::ID, ao::attr::OUTPUT_LIST, renamed.clone()));
    assert_eq!(t.rd(ao::ID, ao::attr::OUTPUT_LIST), renamed);
}

// A following player that also has Scenes Management: when the thing
// completes a SendKey, the node runs the command again for the scenes'
// sake, but that run is not a second press. A single press completed at
// once is not taken for a key held, no release follows it, and the same
// key pressed again after a pause is a new press.
// req: APP-6.8.6.1-001, CORE-9.12.4.1-001
#[test]
fn a_completed_key_is_not_pressed_again() {
    use weft_node::app::identify::{self as idf, IdentifyType};
    use weft_node::app::on_off as oo;
    use weft_node::app::scenes as sc;
    let mut t = setup(
        Device::new()
            .with_identify(idf::Config {
                identify_type: IdentifyType::None,
                trigger_effect: false,
            })
            .with_on_off(oo::Config {
                features: 0,
                on: true,
            })
            .with_groups(false)
            .with_scenes(sc::Config::default())
            .with_keypad_input(kp::Config { features: 0 })
            .following_reports(),
    );
    let key = |t: &mut T| {
        t.start(kp::ID, kp::cmd::SEND_KEY, vec![c(0, u(0x01))]);
        let cmds = t.commands();
        assert_eq!(cmds.len(), 1);
        t.w.advance(Duration::from_millis(50));
        t.complete(cmds[0].ticket, Ok(()));
        cmds[0].effects.clone()
    };
    let press = |held| vec![Effect::Media(Request::SendKey { code: 1, held })];
    assert_eq!(key(&mut t), press(false));
    t.w.advance(Duration::from_millis(400));
    assert!(t.effects().is_empty());
    assert_eq!(key(&mut t), press(false));
}
