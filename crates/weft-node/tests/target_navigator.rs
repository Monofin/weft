//! Target Navigator (App 6.11) on a video player endpoint, end to end.

mod media_common;
mod support;

use media_common::*;
use weft_im::Status;
use weft_node::app::media::Request;
use weft_node::app::target_navigator::{
    self as tn, NONE, TargetInfo, attr, cmd, event, nav_status,
};
use weft_node::app::{Device, Effect};
use weft_tlv::{Element, Value};

fn targets(current: Option<u8>, events: bool) -> tn::Config {
    tn::Config {
        targets: vec![
            TargetInfo::new(1, "Home"),
            TargetInfo::new(2, "Settings"),
            TargetInfo::new(7, "Search"),
        ],
        current,
        target_updated: events,
    }
}

fn device(c: tn::Config) -> Device {
    player().with_target_navigator(c)
}

fn target(id: u64, name: &str) -> Value {
    fields(vec![(0, u(id)), (1, s(name))])
}

fn list(l: Vec<Value>) -> Value {
    Value::Array(l.into_iter().map(Element::anonymous).collect())
}

fn navigate(t: &mut T, id: u64, data: Option<&str>) -> (u64, Option<Value>) {
    let mut f = vec![(0, u(id))];
    if let Some(d) = data {
        f.push((1, s(d)));
    }
    let (r, f) = t
        .response(
            tn::ID,
            cmd::NAVIGATE_TARGET,
            fields(f),
            cmd::NAVIGATE_TARGET_RESPONSE,
        )
        .expect("a response");
    assert_eq!(r, cmd::NAVIGATE_TARGET_RESPONSE);
    let Some(Value::Unsigned(st)) = get(&f, 0) else {
        panic!()
    };
    (*st, get(&f, 1).cloned())
}

// The targets and the one in front; NavigateTarget to one of them goes
// there and tells the thing; to another identifier it answers
// TargetNotFound; TargetUpdated reports each change.
// req: APP-6.11.1-001, APP-6.11.4.2.1-001, APP-6.11.4.2.2-001, APP-6.11.5.1-001, APP-6.11.5.2-001, APP-6.11.5.2-002, APP-6.11.6.1-001, APP-6.11.6.1.1-001, APP-6.11.6.1.1-002, APP-6.11.6.1.2-001, APP-6.11.6.1.2-002, APP-6.11.6.1.2-003, APP-6.11.7.1-001, APP-6.11.7.1-002, APP-6.11.7.3-001, DEV-10.1.6.8-001
#[test]
fn navigate_to_a_target() {
    let mut t = setup(device(targets(Some(NONE), true)));
    let n = t.n;
    assert_eq!(t.rd(tn::ID, CLUSTER_REVISION), u(2));
    assert_eq!(
        t.rd(tn::ID, attr::TARGET_LIST),
        list(vec![
            target(1, "Home"),
            target(2, "Settings"),
            target(7, "Search")
        ])
    );
    assert_eq!(t.rd(tn::ID, attr::CURRENT_TARGET), u(0xFF));
    t.subscribe_events(tn::ID);
    assert_eq!(
        navigate(&mut t, 2, Some("from voice")),
        (u64::from(nav_status::SUCCESS), None)
    );
    assert_eq!(t.rd(tn::ID, attr::CURRENT_TARGET), u(2));
    assert_eq!(
        t.requests(),
        vec![(
            n,
            Request::NavigateTarget {
                target: 2,
                data: Some("from voice".into())
            }
        )]
    );
    assert_eq!(
        t.events(),
        vec![(event::TARGET_UPDATED, fields(vec![(1, u(2))]))]
    );
    assert_eq!(
        navigate(&mut t, 3, None),
        (u64::from(nav_status::TARGET_NOT_FOUND), None)
    );
    assert_eq!(t.rd(tn::ID, attr::CURRENT_TARGET), u(2));
    assert!(t.requests().is_empty());
    assert!(t.events().is_empty());
}

// The thing's list and current target: identifiers unique and up to 254,
// the current one in the list or 0xFF; a list without the current target
// leaves none in front. The event carries the list when it changed, and
// the thing's data when it raises the event itself.
// req: APP-6.11.5.1-001, APP-6.11.5.1-002, APP-6.11.5.2-001, APP-6.11.5.2-002, APP-6.11.7.1-001, APP-6.11.7.2-001, APP-6.11.7.3-001, APP-6.11.7.4-001
#[test]
fn the_thing_reports() {
    let mut t = setup(device(targets(Some(1), true)).following_reports());
    t.subscribe_events(tn::ID);
    assert!(!t.report(tn::ID, attr::CURRENT_TARGET, u(3)));
    assert!(t.report(tn::ID, attr::CURRENT_TARGET, u(7)));
    assert_eq!(t.rd(tn::ID, attr::CURRENT_TARGET), u(7));
    assert_eq!(
        t.events(),
        vec![(event::TARGET_UPDATED, fields(vec![(1, u(7))]))]
    );
    let twice = list(vec![target(1, "Home"), target(1, "Away")]);
    assert!(!t.report(tn::ID, attr::TARGET_LIST, twice));
    let high = list(vec![target(255, "Nowhere")]);
    assert!(!t.report(tn::ID, attr::TARGET_LIST, high));
    let l = list(vec![target(1, "Home"), target(4, "Guide")]);
    assert!(t.report(tn::ID, attr::TARGET_LIST, l.clone()));
    assert_eq!(t.rd(tn::ID, attr::TARGET_LIST), l);
    assert_eq!(t.rd(tn::ID, attr::CURRENT_TARGET), u(0xFF));
    assert_eq!(
        t.events(),
        vec![(event::TARGET_UPDATED, fields(vec![(0, l), (1, u(0xFF))]))]
    );
    assert!(t.report_event(
        tn::ID,
        event::TARGET_UPDATED,
        fields(vec![(2, Value::Bytes(vec![1, 2, 3]))])
    ));
    assert_eq!(
        t.events(),
        vec![(
            event::TARGET_UPDATED,
            fields(vec![(1, u(0xFF)), (2, Value::Bytes(vec![1, 2, 3]))])
        )]
    );
    assert!(!t.report_event(
        tn::ID,
        event::TARGET_UPDATED,
        fields(vec![(2, Value::Bytes(vec![0; 901]))])
    ));
}

// Following its thing: NavigateTarget waits for the thing, which may say
// NotAllowed with data of its own; CurrentTarget moves by its report only.
// req: APP-6.11.6.1-001, APP-6.11.6.1.2-002, APP-6.11.6.1.2-003, APP-6.11.6.1.2-004
#[test]
fn the_thing_answers() {
    let mut t = setup(device(targets(Some(1), false)).following_reports());
    let f = fields(vec![(0, u(2))]);
    let (i, cmds) = t.start(
        tn::ID,
        cmd::NAVIGATE_TARGET,
        f,
        Some(cmd::NAVIGATE_TARGET_RESPONSE),
    );
    assert_eq!(
        cmds[0].1.effects,
        vec![Effect::Media(Request::NavigateTarget {
            target: 2,
            data: None
        })]
    );
    assert_eq!(t.rd(tn::ID, attr::CURRENT_TARGET), u(1));
    t.complete_with(
        cmds[0].1.ticket,
        tn::response_fields(nav_status::NOT_ALLOWED, Some("locked")),
    );
    let r = t.answer(i).expect("answered");
    let (_, f) = support::response(&r).unwrap();
    assert_eq!(get(&f, 0), Some(&u(2)));
    assert_eq!(get(&f, 1), Some(&s("locked")));
    assert_eq!(t.rd(tn::ID, attr::CURRENT_TARGET), u(1));
}

// CurrentTarget and TargetUpdated are optional; a configuration with an
// identifier twice or a current target not in the list is refused; the
// list and current target are kept across a restart.
// req: APP-6.11.5.1-002, APP-6.11.5.2-002
#[test]
fn optional_elements_and_restart() {
    let mut t = setup(device(targets(None, false)));
    assert_eq!(
        t.try_rd(tn::ID, attr::CURRENT_TARGET),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    assert_eq!(navigate(&mut t, 7, None), (0, None));
    let w = support::wire::World::new(weft_onboarding::CommissioningFlow::Standard);
    assert!(w.node.device(device(targets(Some(3), false))).is_err());
    let mut c = targets(None, false);
    c.targets.push(TargetInfo::new(2, "Again"));
    assert!(w.node.device(device(c)).is_err());
    let mut t = setup(device(targets(Some(1), false)));
    navigate(&mut t, 7, None);
    let mut t = t.restart(device(targets(Some(1), false)), &[(BASIC_VIDEO_PLAYER, 2)]);
    assert_eq!(t.rd(tn::ID, attr::CURRENT_TARGET), u(7));
}
