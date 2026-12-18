//! Media Input (App 6.9) on a video player endpoint, end to end.

mod media_common;
mod support;

use media_common::*;
use weft_im::Status;
use weft_node::app::media::Request;
use weft_node::app::media_input::{self as mi, InputInfo, attr, cmd, input_type};
use weft_node::app::{Device, Effect};
use weft_tlv::{Element, Value};

fn inputs() -> mi::Config {
    let mut tv = InputInfo::new(1, input_type::HDMI, "HDMI 1");
    tv.description = "Living room console".into();
    mi::Config {
        name_updates: true,
        inputs: vec![
            InputInfo::new(0, input_type::INTERNAL, "Apps"),
            tv,
            InputInfo::new(5, input_type::USB, ""),
        ],
        current: 0,
    }
}

fn device(c: mi::Config) -> Device {
    player().with_media_input(c)
}

fn info(index: u64, ty: u64, name: &str, desc: &str) -> Value {
    fields(vec![(0, u(index)), (1, u(ty)), (2, s(name)), (3, s(desc))])
}

fn list(l: Vec<Value>) -> Value {
    Value::Array(l.into_iter().map(Element::anonymous).collect())
}

fn idx(i: u64) -> Value {
    fields(vec![(0, u(i))])
}

// The inputs with their index, type, name and description, and the one
// selected; SelectInput to one of them changes input and tells the thing;
// Show and Hide tell it too; an index not in the list is refused.
// req: APP-6.9.1-001, APP-6.9.4-001, APP-6.9.5.2.1-001, APP-6.9.5.2.2-001, APP-6.9.5.2.3-001, APP-6.9.5.2.3-002, APP-6.9.5.2.4-001, APP-6.9.5.2.4-002, APP-6.9.6.1-001, APP-6.9.6.2-001, APP-6.9.7.1-001, APP-6.9.7.1.1-001, APP-6.9.7.1.1-002, APP-6.9.7.1.1-003, DEV-10.1.6.5-001
#[test]
fn inputs_and_select() {
    let mut t = setup_as(
        device(inputs()),
        &[(BASIC_VIDEO_PLAYER, 2)],
        &[],
        &["PhysicalInputs"],
    );
    let n = t.n;
    assert_eq!(t.rd(mi::ID, CLUSTER_REVISION), u(1));
    assert_eq!(t.rd(mi::ID, FEATURE_MAP), u(1));
    assert_eq!(
        t.rd(mi::ID, attr::INPUT_LIST),
        list(vec![
            info(0, 0, "Apps", ""),
            info(1, 4, "HDMI 1", "Living room console"),
            info(5, 10, "", ""),
        ])
    );
    assert_eq!(t.rd(mi::ID, attr::CURRENT_INPUT), u(0));
    assert_eq!(t.status(mi::ID, cmd::SELECT_INPUT, idx(1)), Status::SUCCESS);
    assert_eq!(t.rd(mi::ID, attr::CURRENT_INPUT), u(1));
    assert_eq!(t.requests(), vec![(n, Request::SelectInput { index: 1 })]);
    assert_eq!(
        t.status(mi::ID, cmd::SELECT_INPUT, idx(2)),
        Status::INVALID_COMMAND
    );
    assert_eq!(t.rd(mi::ID, attr::CURRENT_INPUT), u(1));
    assert!(t.requests().is_empty());
    assert_eq!(
        t.status(mi::ID, cmd::SHOW_INPUT_STATUS, fields(vec![])),
        Status::SUCCESS
    );
    assert_eq!(
        t.status(mi::ID, cmd::HIDE_INPUT_STATUS, fields(vec![])),
        Status::SUCCESS
    );
    assert_eq!(
        t.requests(),
        vec![(n, Request::ShowInputStatus), (n, Request::HideInputStatus)]
    );
}

// RenameInput with NameUpdates: the name changes and the thing is told to
// show it in its menus; without NameUpdates there is no such command.
// RenameInput needs Manage privilege.
// req: APP-6.9.4-001, APP-6.9.7.1.1-004, APP-6.9.7.1.1-005
#[test]
fn rename() {
    let mut t = setup(device(inputs()));
    let n = t.n;
    let f = fields(vec![(0, u(1)), (1, s("Games"))]);
    assert_eq!(t.status(mi::ID, cmd::RENAME_INPUT, f), Status::SUCCESS);
    let Value::Array(l) = t.rd(mi::ID, attr::INPUT_LIST) else {
        panic!()
    };
    assert_eq!(l[1].value, info(1, 4, "Games", "Living room console"));
    assert_eq!(
        t.requests(),
        vec![(
            n,
            Request::RenameInput {
                index: 1,
                name: "Games".into()
            }
        )]
    );
    let f = fields(vec![(0, u(9)), (1, s("Nothing"))]);
    assert_eq!(
        t.status(mi::ID, cmd::RENAME_INPUT, f),
        Status::INVALID_COMMAND
    );
    let mut c = inputs();
    c.name_updates = false;
    let mut t = setup(device(c));
    assert_eq!(t.rd(mi::ID, FEATURE_MAP), u(0));
    let f = fields(vec![(0, u(1)), (1, s("Games"))]);
    assert_eq!(
        t.status(mi::ID, cmd::RENAME_INPUT, f),
        Status::UNSUPPORTED_COMMAND
    );
}

// The thing reports its inputs and the one selected: an index in the list,
// unique indices; following its reports, a command changes nothing until
// the thing reports it.
// req: APP-6.9.5.2.1-001, APP-6.9.6.1-001, APP-6.9.6.2-001, APP-6.9.7.1-001, CORE-9.12.4.2-001
#[test]
fn the_thing_reports() {
    let mut t = setup(device(inputs()).following_reports());
    let n = t.n;
    let (i, cmds) = t.start(mi::ID, cmd::SELECT_INPUT, idx(5), None);
    assert_eq!(cmds.len(), 1);
    assert_eq!(cmds[0].0, n);
    assert_eq!(
        cmds[0].1.effects,
        vec![Effect::Media(Request::SelectInput { index: 5 })]
    );
    assert_eq!(t.rd(mi::ID, attr::CURRENT_INPUT), u(0));
    assert!(t.report(mi::ID, attr::CURRENT_INPUT, u(5)));
    t.complete(cmds[0].1.ticket);
    assert!(t.answer(i).is_some());
    assert_eq!(t.rd(mi::ID, attr::CURRENT_INPUT), u(5));
    // A renaming waits for the thing too.
    let f = fields(vec![(0, u(1)), (1, s("Games"))]);
    let (_, cmds) = t.start(mi::ID, cmd::RENAME_INPUT, f, None);
    assert_eq!(cmds.len(), 1);
    let Value::Array(l) = t.rd(mi::ID, attr::INPUT_LIST) else {
        panic!()
    };
    assert_eq!(l[1].value, info(1, 4, "HDMI 1", "Living room console"));
    // A new list from the thing; an index twice, or an unknown type, is
    // refused, and so is a current input not in the list.
    let l = list(vec![info(0, 0, "Apps", ""), info(2, 4, "HDMI 2", "")]);
    assert!(t.report(mi::ID, attr::INPUT_LIST, l.clone()));
    assert_eq!(t.rd(mi::ID, attr::INPUT_LIST), l);
    let twice = list(vec![info(0, 0, "Apps", ""), info(0, 4, "HDMI 2", "")]);
    assert!(!t.report(mi::ID, attr::INPUT_LIST, twice));
    assert!(!t.report(mi::ID, attr::INPUT_LIST, list(vec![info(3, 12, "", "")])));
    assert!(!t.report(mi::ID, attr::CURRENT_INPUT, u(1)));
    assert!(t.report(mi::ID, attr::CURRENT_INPUT, u(2)));
    assert_eq!(t.rd(mi::ID, attr::CURRENT_INPUT), u(2));
}

// A configuration with an index twice or a current input not among them
// is refused; the inputs and the one selected are kept across a restart.
// req: APP-6.9.5.2.1-001, APP-6.9.6.2-001
#[test]
fn configuration_and_restart() {
    let w = support::wire::World::new(weft_onboarding::CommissioningFlow::Standard);
    let mut c = inputs();
    c.current = 4;
    assert!(w.node.device(device(c)).is_err());
    let mut c = inputs();
    c.inputs[2].index = 1;
    assert!(w.node.device(device(c)).is_err());
    let mut t = setup(device(inputs()));
    assert_eq!(t.status(mi::ID, cmd::SELECT_INPUT, idx(5)), Status::SUCCESS);
    let n = t.n;
    let mut t = t.restart(device(inputs()), &[(BASIC_VIDEO_PLAYER, 2)]);
    assert_eq!(n, t.n);
    assert_eq!(t.rd(mi::ID, attr::CURRENT_INPUT), u(5));
}
