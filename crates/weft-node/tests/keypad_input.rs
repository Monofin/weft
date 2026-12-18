//! Keypad Input (App 6.8) on a video player endpoint, end to end.

mod media_common;
mod support;

use std::time::Duration;

use media_common::*;
use weft_im::Status;
use weft_node::app::Device;
use weft_node::app::keypad_input::{self as kp, cmd, feature, key_status};
use weft_node::app::media::Request;
use weft_node::app::media_playback as mp;

fn key(code: u64) -> weft_tlv::Value {
    fields(vec![(0, u(code))])
}

fn sent(t: &mut T, code: u64) -> u64 {
    let (id, f) = t
        .response(kp::ID, cmd::SEND_KEY, key(code), cmd::SEND_KEY_RESPONSE)
        .expect("a response");
    assert_eq!(id, cmd::SEND_KEY_RESPONSE);
    match get(&f, 0) {
        Some(weft_tlv::Value::Unsigned(s)) => *s,
        x => panic!("{x:?}"),
    }
}

// The revision and the key sets; SendKey answers with SendKeyResponse and
// hands the key to the thing; a key of no CecKeyCodeEnum value is refused.
// req: APP-6.8.1-001, APP-6.8.4-001, APP-6.8.6.1-001, APP-6.8.6.1.1-001, APP-6.8.6.1.1-002, APP-6.8.6.1.1-003, APP-6.8.6.1.1-004
#[test]
fn send_key() {
    let mut t = setup(
        Device::new()
            .with_on_off(on_off())
            .with_media_playback(mp::Config::new(0))
            .with_keypad_input(kp::Config {
                features: feature::NV | feature::LK | feature::NK,
            }),
    );
    assert_eq!(t.rd(kp::ID, CLUSTER_REVISION), u(1));
    assert_eq!(t.rd(kp::ID, FEATURE_MAP), u(7));
    let ids = |v: weft_tlv::Value| match v {
        weft_tlv::Value::Array(e) => e.into_iter().map(|e| e.value).collect::<Vec<_>>(),
        _ => panic!(),
    };
    assert_eq!(ids(t.rd(kp::ID, ACCEPTED_COMMANDS)), vec![u(0)]);
    assert_eq!(ids(t.rd(kp::ID, GENERATED_COMMANDS)), vec![u(1)]);
    // Select, then the setup menu, then a number key, then Data.
    for code in [0x00, 0x0A, 0x21, 0x76] {
        assert_eq!(sent(&mut t, code), u64::from(key_status::SUCCESS));
        t.w.advance(Duration::from_millis(500));
        assert_eq!(
            t.requests(),
            vec![(
                t.n,
                Request::SendKey {
                    code: code as u8,
                    held: false
                }
            )]
        );
    }
    // 0x0E is no key code.
    assert_eq!(
        t.response(kp::ID, cmd::SEND_KEY, key(0x0E), cmd::SEND_KEY_RESPONSE),
        Err(Status::CONSTRAINT_ERROR)
    );
    assert!(t.requests().is_empty());
}

// The same key again within 200 ms is a key held; with no repeat for 200
// ms it is let go. Another key in between lets the held one go.
// req: APP-6.8.6.1-001
#[test]
fn press_and_hold() {
    let mut t = setup(player());
    let n = t.n;
    sent(&mut t, 0x01);
    t.w.advance(Duration::from_millis(150));
    sent(&mut t, 0x01);
    t.w.advance(Duration::from_millis(150));
    sent(&mut t, 0x01);
    assert_eq!(
        t.requests(),
        vec![
            (
                n,
                Request::SendKey {
                    code: 1,
                    held: false
                }
            ),
            (
                n,
                Request::SendKey {
                    code: 1,
                    held: true
                }
            ),
            (
                n,
                Request::SendKey {
                    code: 1,
                    held: true
                }
            ),
        ]
    );
    t.w.advance(Duration::from_millis(150));
    assert!(t.requests().is_empty());
    t.w.advance(Duration::from_millis(100));
    assert_eq!(t.requests(), vec![(n, Request::KeyReleased { code: 1 })]);
    // Held, then another key: the first is let go before the second.
    sent(&mut t, 0x02);
    t.w.advance(Duration::from_millis(100));
    sent(&mut t, 0x02);
    t.w.advance(Duration::from_millis(100));
    sent(&mut t, 0x03);
    assert_eq!(
        t.requests(),
        vec![
            (
                n,
                Request::SendKey {
                    code: 2,
                    held: false
                }
            ),
            (
                n,
                Request::SendKey {
                    code: 2,
                    held: true
                }
            ),
            (n, Request::KeyReleased { code: 2 }),
            (
                n,
                Request::SendKey {
                    code: 3,
                    held: false
                }
            ),
        ]
    );
    // A single press is no hold, and nothing is let go after it.
    t.w.advance(Duration::from_secs(1));
    assert!(t.requests().is_empty());
}

// On a device that follows its thing, the thing answers: Success, or a key
// it does not know or cannot take now. Only the endpoint the key was sent
// to gets it.
// req: APP-6.8.6.1-002, APP-6.8.6.1-003, APP-6.8.6.1.1-002, APP-6.8.6.1.1-004
#[test]
fn the_thing_answers() {
    let mut t = setup(player().following_reports());
    let other = expose(
        &mut t.w,
        b"other",
        player().following_reports(),
        &[(OTHER_PLAYER, 1)],
        &[],
        &[],
    )
    .unwrap();
    for (answer, expect) in [
        (None, key_status::SUCCESS),
        (
            Some(key_status::UNSUPPORTED_KEY),
            key_status::UNSUPPORTED_KEY,
        ),
        (
            Some(key_status::INVALID_KEY_IN_CURRENT_STATE),
            key_status::INVALID_KEY_IN_CURRENT_STATE,
        ),
    ] {
        let (i, cmds) = t.start(
            kp::ID,
            cmd::SEND_KEY,
            key(0x44),
            Some(cmd::SEND_KEY_RESPONSE),
        );
        assert_eq!(cmds.len(), 1);
        let (n, c) = &cmds[0];
        assert_eq!(*n, t.n);
        assert_ne!(*n, other);
        assert_eq!(
            c.effects,
            vec![weft_node::app::Effect::Media(Request::SendKey {
                code: 0x44,
                held: false
            })]
        );
        assert!(t.answer(i).is_none());
        match answer {
            None => t.complete(c.ticket),
            Some(s) => t.complete_with(c.ticket, kp::response_fields(s)),
        }
        let r = t.answer(i).expect("answered");
        let (id, f) = support::response(&r).unwrap();
        assert_eq!(id, cmd::SEND_KEY_RESPONSE);
        assert_eq!(get(&f, 0), Some(&u(u64::from(expect))));
        t.w.advance(Duration::from_secs(1));
    }
    // A key for the other endpoint reaches that one only.
    let i = {
        let (a, c) = (t.a, t.c);
        t.w.start_invoke_at(
            a,
            c,
            other,
            kp::ID,
            cmd::SEND_KEY,
            key(0x45),
            Some(cmd::SEND_KEY_RESPONSE),
        )
    };
    let cmds = t.w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    assert_eq!(cmds[0].0, other);
    t.complete(cmds[0].1.ticket);
    assert!(t.answer(i).is_some());
}
