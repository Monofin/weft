//! Content App Observer (App 6.12) on a Casting Video Client endpoint, end
//! to end.

mod media_common;
mod support;

use media_common::*;
use weft_im::Status;
use weft_node::app::content_app_observer::{self as cao, cmd, message_status};
use weft_node::app::media::Request;
use weft_node::app::{Device, Effect};
use weft_tlv::Value;

/// The client clusters a Casting Video Client must have (DEV 10.6.4).
const CLIENTS: [u32; 4] = [0x0006, 0x0509, 0x050A, 0x050D];

fn client(d: Device) -> T {
    setup_as(d, &[(CASTING_VIDEO_CLIENT, 2)], &CLIENTS, &[])
}

fn message(data: &str, hint: Option<&str>) -> Value {
    let mut f = vec![(0, s(data))];
    if let Some(h) = hint {
        f.push((1, s(h)));
    }
    fields(f)
}

// A content app's message reaches the thing with its encoding hint and
// the sender's fabric and node, by which the thing knows whether it
// recognises the app (and else ignores the data), and is answered
// Success; data longer than 500 bytes or a hint longer than 100 is
// refused.
// req: APP-6.12-001, APP-6.12.1-001, APP-6.12.5.1.1-001, APP-6.12.5.1.2-001, APP-6.12.5.1.2-002, APP-6.12.5.1.2-003, DEV-10.6.4-T017
#[test]
fn message_to_the_observer() {
    let mut t = client(Device::new().with_content_app_observer());
    let n = t.n;
    assert_eq!(t.rd(cao::ID, CLUSTER_REVISION), u(1));
    let (id, f) = t
        .response(
            cao::ID,
            cmd::CONTENT_APP_MESSAGE,
            message("{\"play\":1}", Some("json")),
            cmd::CONTENT_APP_MESSAGE_RESPONSE,
        )
        .unwrap();
    assert_eq!(id, cmd::CONTENT_APP_MESSAGE_RESPONSE);
    assert_eq!(f, fields(vec![(0, u(0))]));
    assert_eq!(
        t.requests(),
        vec![(
            n,
            Request::ContentAppMessage {
                data: "{\"play\":1}".into(),
                encoding_hint: Some("json".into()),
                fabric: Some(1),
                node: Some(support::ADMIN),
            }
        )]
    );
    let long = "x".repeat(501);
    assert_eq!(
        t.response(
            cao::ID,
            cmd::CONTENT_APP_MESSAGE,
            message(&long, None),
            cmd::CONTENT_APP_MESSAGE_RESPONSE
        ),
        Err(Status::CONSTRAINT_ERROR)
    );
    let hint = "h".repeat(101);
    assert_eq!(
        t.response(
            cao::ID,
            cmd::CONTENT_APP_MESSAGE,
            message("x", Some(&hint)),
            cmd::CONTENT_APP_MESSAGE_RESPONSE
        ),
        Err(Status::CONSTRAINT_ERROR)
    );
    assert!(t.requests().is_empty());
}

// The observer's own answer: data it did not understand, or data and a
// hint of its own.
// req: APP-6.12.5.1.2-002, APP-6.12.5.1.2-003, APP-6.12.5.1.2-004, APP-6.12.5.1.2-005
#[test]
fn the_observer_answers() {
    let mut t = client(
        Device::new()
            .with_content_app_observer()
            .following_reports(),
    );
    for (st, data, hint) in [
        (message_status::UNEXPECTED_DATA, None, None),
        (message_status::SUCCESS, Some("ok"), Some("text")),
    ] {
        let (i, cmds) = t.start(
            cao::ID,
            cmd::CONTENT_APP_MESSAGE,
            message("hello", None),
            Some(cmd::CONTENT_APP_MESSAGE_RESPONSE),
        );
        assert_eq!(
            cmds[0].1.effects,
            vec![Effect::Media(Request::ContentAppMessage {
                data: "hello".into(),
                encoding_hint: None,
                fabric: Some(1),
                node: Some(support::ADMIN),
            })]
        );
        t.complete_with(cmds[0].1.ticket, cao::response_fields(st, data, hint));
        let r = t.answer(i).expect("answered");
        let (_, f) = support::response(&r).unwrap();
        assert_eq!(get(&f, 0), Some(&u(u64::from(st))));
        assert_eq!(get(&f, 1), data.map(s).as_ref());
        assert_eq!(get(&f, 2), hint.map(s).as_ref());
    }
}
