//! Account Login (App 6.2) on a Content App endpoint, end to end.

mod media_harness;
mod support;

use std::time::Duration;

use media_harness::*;
use weft_im::*;
use weft_node::app::Device;
use weft_node::app::account_login::{self as al, Config, cmd, event, setup_pin_response};
use weft_tlv::Value;

fn app() -> T {
    setup(Device::new().with_account_login(Config { logged_out: true }))
}

fn temp(n: u8) -> Value {
    s(&format!("ABCDEF0123456789-{n:02}"))
}

// GetSetupPIN goes to the app once checked and is answered with the PIN
// it gives, or an empty string when the accounts differ; the identifier
// is 16 to 100 characters, the commands need a timed invoke, and a PIN
// shorter than 8 characters is refused when the response is made.
// req: APP-6.2.1-001, APP-6.2.4.1.1-001, APP-6.2.4.1.1-002, APP-6.2.4.1.1-003
#[test]
fn get_setup_pin_is_answered_by_the_app() {
    let mut t = app();
    assert_eq!(t.rd(al::ID, CLUSTER_REVISION), u(2));
    assert_eq!(t.rd(al::ID, FEATURE_MAP), u(0));
    // Not timed.
    let r = t.call(al::ID, cmd::GET_SETUP_PIN, vec![c(0, temp(1))]);
    assert_eq!(support::status(&r).status, Status::NEEDS_TIMED_INTERACTION);
    // Too short an identifier never reaches the app.
    let r = t.call_timed(al::ID, cmd::GET_SETUP_PIN, vec![c(0, s("SHORT"))]);
    assert_eq!(support::status(&r).status, Status::CONSTRAINT_ERROR);
    assert!(t.commands().is_empty());

    let i = t.ask_timed(
        al::ID,
        cmd::GET_SETUP_PIN,
        cmd::GET_SETUP_PIN_RESPONSE,
        vec![c(0, temp(1))],
    );
    let cmds = t.commands();
    assert_eq!(cmds.len(), 1);
    assert_eq!(cmds[0].command, cmd::GET_SETUP_PIN);
    assert_eq!(get(&cmds[0].fields, 0), Some(&temp(1)));
    assert!(setup_pin_response(Some("1234567")).is_none());
    t.complete_with(
        cmds[0].ticket,
        setup_pin_response(Some("20202021")).unwrap(),
    );
    let (id, f) = support::response(&t.answer(i).unwrap()).unwrap();
    assert_eq!(id, cmd::GET_SETUP_PIN_RESPONSE);
    assert_eq!(get(&f, 0), Some(&s("20202021")));

    let i = t.ask_timed(
        al::ID,
        cmd::GET_SETUP_PIN,
        cmd::GET_SETUP_PIN_RESPONSE,
        vec![c(0, temp(2))],
    );
    let cmds = t.commands();
    t.complete_with(cmds[0].ticket, setup_pin_response(None).unwrap());
    let (_, f) = support::response(&t.answer(i).unwrap()).unwrap();
    assert_eq!(get(&f, 0), Some(&s("")));
}

// Login carries the identifier, a PIN of at least 8 characters and
// optionally the client's Node ID; Logout the Node ID alone. Both are the
// app's to complete, and fail as it fails them.
// req: APP-6.2.4.1.1-009, APP-6.2.4.1.1-010, APP-6.2.4.1.1-012, APP-6.2.4.1.1-014
#[test]
fn login_and_logout_reach_the_app() {
    let mut t = app();
    let r = t.call_timed(al::ID, cmd::LOGIN, vec![c(0, temp(1)), c(1, s("1234567"))]);
    assert_eq!(support::status(&r).status, Status::CONSTRAINT_ERROR);
    let r = t.call(al::ID, cmd::LOGOUT, vec![]);
    assert_eq!(support::status(&r).status, Status::NEEDS_TIMED_INTERACTION);

    let i = t.start_timed(
        al::ID,
        cmd::LOGIN,
        vec![c(0, temp(1)), c(1, s("20202021")), c(2, u(0x1234))],
    );
    let cmds = t.commands();
    assert_eq!(cmds.len(), 1);
    assert_eq!(get(&cmds[0].fields, 1), Some(&s("20202021")));
    assert_eq!(get(&cmds[0].fields, 2), Some(&u(0x1234)));
    t.complete(cmds[0].ticket, Ok(()));
    assert_eq!(support::status(&t.answer(i).unwrap()), StatusIB::SUCCESS);

    let i = t.start_timed(al::ID, cmd::LOGOUT, vec![c(0, u(0x1234))]);
    let cmds = t.commands();
    assert_eq!(cmds[0].command, cmd::LOGOUT);
    assert_eq!(get(&cmds[0].fields, 0), Some(&u(0x1234)));
    t.complete(cmds[0].ticket, Err(Status::FAILURE));
    assert_eq!(
        support::status(&t.answer(i).unwrap()).status,
        Status::FAILURE
    );
}

// At most ten distinct GetSetupPIN and ten distinct Login requests in any
// ten minutes: the eleventh fails with FAILURE without reaching the app,
// a repeat of one already seen does not count, and ten minutes on the
// window has room again.
// req: APP-6.2.4.1-002, APP-6.2.4.1-003, APP-6.2.4.1.1-006, APP-6.2.4.1.1-007
#[test]
fn brute_force_is_rate_limited() {
    let mut t = app();
    for (command, extra) in [
        (cmd::GET_SETUP_PIN, None),
        (cmd::LOGIN, Some(s("20202021"))),
    ] {
        let fields = |n: u8| {
            let mut f = vec![c(0, temp(n))];
            if let Some(p) = &extra {
                f.push(c(1, p.clone()));
            }
            f
        };
        for n in 0..10 {
            t.start_timed(al::ID, command, fields(n));
            let cmds = t.commands();
            assert_eq!(cmds.len(), 1, "request {n}");
            if command == cmd::GET_SETUP_PIN {
                t.complete_with(cmds[0].ticket, setup_pin_response(None).unwrap());
            } else {
                t.complete(cmds[0].ticket, Ok(()));
            }
        }
        let r = t.call_timed(al::ID, command, fields(10));
        assert_eq!(support::status(&r).status, Status::FAILURE);
        assert!(t.commands().is_empty());
        // The same request again is not a new one.
        t.start_timed(al::ID, command, fields(3));
        let cmds = t.commands();
        assert_eq!(cmds.len(), 1);
        t.complete(cmds[0].ticket, Err(Status::FAILURE));
    }
    t.w.advance(Duration::from_secs(10 * 60));
    let a = t.a;
    t.c = t.w.case(a, support::NODE).expect("case");
    t.start_timed(al::ID, cmd::GET_SETUP_PIN, vec![c(0, temp(11))]);
    assert_eq!(t.commands().len(), 1);
}

// The app reports its user logging out: a critical LoggedOut event with
// the Node when known and without it otherwise.
// req: APP-6.2.5.1-003, APP-6.2.5.1.1-001, APP-6.2.5.1.1-002
#[test]
fn logged_out_event() {
    let mut t = app();
    let (a, cs, n) = (t.a, t.c, t.n);
    let path = EventPath {
        node: None,
        endpoint: Some(n),
        cluster: Some(al::ID),
        event: None,
        is_urgent: Some(true),
    };
    t.w.subscribe_event_paths(a, cs, vec![path], 60).unwrap();
    t.w.take_event_reports(a);
    let now = t.w.now;
    t.w.node
        .report_event(KEY, al::ID, event::LOGGED_OUT, st(vec![c(0, u(0x77))]), now)
        .unwrap();
    t.w.node
        .report_event(KEY, al::ID, event::LOGGED_OUT, st(vec![]), now)
        .unwrap();
    assert!(
        t.w.node
            .report_event(KEY, al::ID, event::LOGGED_OUT, st(vec![c(0, s("x"))]), now)
            .is_err()
    );
    t.w.advance(Duration::ZERO);
    let got: Vec<_> =
        t.w.take_event_reports(a)
            .into_iter()
            .filter_map(|r| match r {
                EventReport::Data(d) => Some(d),
                _ => None,
            })
            .collect();
    assert_eq!(got.len(), 2);
    assert!(got.iter().all(|d| d.priority == ib::Priority::Critical));
    assert_eq!(get(&got[0].data, 0), Some(&u(0x77)));
    assert_eq!(get(&got[1].data, 0), None);
    // Without the event configured the app cannot report it.
    let mut t = setup(Device::new().with_account_login(Config::default()));
    let now = t.w.now;
    assert!(
        t.w.node
            .report_event(KEY, al::ID, event::LOGGED_OUT, st(vec![]), now)
            .is_err()
    );
}
