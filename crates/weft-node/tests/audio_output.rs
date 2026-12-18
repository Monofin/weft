//! Audio Output (App 6.5) on a video player endpoint, end to end.

mod media_harness;
mod support;

use media_harness::*;
use weft_im::*;
use weft_node::app::audio_output::{
    self as ao, Action, Config, OutputInfo, OutputType, attr, cmd, feature,
};
use weft_node::app::{Device, Effect};

fn outputs() -> Config {
    Config {
        name_updates: true,
        ..Config::new(vec![
            OutputInfo::new(1, OutputType::Hdmi, "Soundbar"),
            OutputInfo::new(2, OutputType::Internal, "Speakers"),
            OutputInfo::new(5, OutputType::Bt, ""),
        ])
    }
}

fn names(t: &mut T) -> Vec<(u64, u64, String)> {
    let weft_tlv::Value::Array(l) = t.rd(ao::ID, attr::OUTPUT_LIST) else {
        panic!()
    };
    l.iter()
        .map(|e| {
            let v = &e.value;
            let (Some(weft_tlv::Value::Unsigned(i)), Some(weft_tlv::Value::Unsigned(k))) =
                (get(v, 0), get(v, 1))
            else {
                panic!()
            };
            let Some(weft_tlv::Value::Utf8(n)) = get(v, 2) else {
                panic!()
            };
            (*i, *k, n.clone())
        })
        .collect()
}

fn audio(t: &mut T) -> Vec<Action> {
    t.effects()
        .into_iter()
        .filter_map(|e| match e {
            Effect::AudioOutput(a) => Some(a),
            _ => None,
        })
        .collect()
}

// The outputs with their unique index, type and name; SelectOutput moves
// CurrentOutput to a listed index and tells the thing; RenameOutput
// (NameUpdates) renames one, in the thing's menus too; an index not in
// the list is NOT_FOUND. The names and the output in use survive a
// restart.
// req: APP-6.5.1-001, APP-6.5.4-001, APP-6.5.5.2.1-001, APP-6.5.5.2.2-001, APP-6.5.5.2.3-001, APP-6.5.7.1-001, APP-6.5.7.1.1-001, APP-6.5.7.1.1-002, APP-6.5.7.1.1-003
#[test]
fn select_and_rename() {
    let mut t = setup(Device::new().with_audio_output(outputs()));
    assert_eq!(t.rd(ao::ID, CLUSTER_REVISION), u(1));
    assert_eq!(t.rd(ao::ID, FEATURE_MAP), u(feature::NAME_UPDATES.into()));
    assert_eq!(
        names(&mut t),
        vec![
            (1, 0, "Soundbar".into()),
            (2, 4, "Speakers".into()),
            (5, 1, String::new())
        ]
    );
    assert_eq!(t.rd(ao::ID, attr::CURRENT_OUTPUT), u(1));
    assert_eq!(
        t.status(ao::ID, cmd::SELECT_OUTPUT, vec![c(0, u(5))]),
        Status::SUCCESS
    );
    assert_eq!(t.rd(ao::ID, attr::CURRENT_OUTPUT), u(5));
    assert_eq!(audio(&mut t), vec![Action::Select(5)]);
    assert_eq!(
        t.status(ao::ID, cmd::SELECT_OUTPUT, vec![c(0, u(3))]),
        Status::NOT_FOUND
    );
    assert_eq!(t.rd(ao::ID, attr::CURRENT_OUTPUT), u(5));

    assert_eq!(
        t.status(
            ao::ID,
            cmd::RENAME_OUTPUT,
            vec![c(0, u(5)), c(1, s("Headset"))]
        ),
        Status::SUCCESS
    );
    assert_eq!(names(&mut t)[2].2, "Headset");
    assert_eq!(
        audio(&mut t),
        vec![Action::Rename {
            index: 5,
            name: "Headset".into()
        }]
    );
    assert_eq!(
        t.status(
            ao::ID,
            cmd::RENAME_OUTPUT,
            vec![c(0, u(5)), c(1, s(&"n".repeat(33)))]
        ),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.status(ao::ID, cmd::RENAME_OUTPUT, vec![c(0, u(9)), c(1, s("X"))]),
        Status::NOT_FOUND
    );

    let mut t = t.restart(Device::new().with_audio_output(outputs()));
    assert_eq!(t.rd(ao::ID, attr::CURRENT_OUTPUT), u(5));
    assert_eq!(names(&mut t)[2].2, "Headset");
}

// Without NameUpdates there is no RenameOutput. The thing reports its
// outputs, even a set that no longer holds the one in use, and then the
// one in use, which must be in its list.
// req: APP-6.5.4-001, APP-6.5.5.2.1-001
#[test]
fn reports_and_no_renaming() {
    let mut t = setup(Device::new().with_audio_output(Config::new(vec![
        OutputInfo::new(0, OutputType::Internal, "TV"),
        OutputInfo::new(1, OutputType::Optical, "Amp"),
    ])));
    assert_eq!(t.rd(ao::ID, FEATURE_MAP), u(0));
    assert_eq!(
        t.status(ao::ID, cmd::RENAME_OUTPUT, vec![c(0, u(0)), c(1, s("X"))]),
        Status::UNSUPPORTED_COMMAND
    );
    assert!(t.report(ao::ID, attr::CURRENT_OUTPUT, u(1)));
    assert_eq!(t.rd(ao::ID, attr::CURRENT_OUTPUT), u(1));
    assert!(!t.report(ao::ID, attr::CURRENT_OUTPUT, u(7)));
    let one = |i: u64, k: u64, n: &str| st(vec![c(0, u(i)), c(1, u(k)), c(2, s(n))]);
    // Duplicate indices, or an empty list, are refused.
    assert!(!t.report(
        ao::ID,
        attr::OUTPUT_LIST,
        list(vec![one(1, 2, "A"), one(1, 3, "B")])
    ));
    assert!(!t.report(ao::ID, attr::OUTPUT_LIST, list(vec![])));
    assert!(t.report(
        ao::ID,
        attr::OUTPUT_LIST,
        list(vec![one(1, 2, "Amp"), one(3, 3, "Phones")])
    ));
    assert_eq!(names(&mut t).len(), 2);
    // A whole new set of outputs: the list comes first, then the output
    // in use, which must be one of the new list.
    assert!(t.report(
        ao::ID,
        attr::OUTPUT_LIST,
        list(vec![one(8, 0, "TV"), one(9, 1, "Buds")])
    ));
    assert!(!t.report(ao::ID, attr::CURRENT_OUTPUT, u(1)));
    assert!(t.report(ao::ID, attr::CURRENT_OUTPUT, u(9)));
    assert_eq!(t.rd(ao::ID, attr::CURRENT_OUTPUT), u(9));
    // A bad configuration fails the build.
    let w = support::wire::World::new(weft_onboarding::CommissioningFlow::Standard);
    let mut bad = Config::new(vec![OutputInfo::new(0, OutputType::Hdmi, "A")]);
    bad.current = 4;
    assert!(w.node.device(Device::new().with_audio_output(bad)).is_err());
}

// Following the thing's reports, SelectOutput and RenameOutput go to the
// thing and wait for it; nothing changes until it reports.
// req: APP-6.5.7.1-001
#[test]
fn following_the_thing() {
    let mut t = setup(
        Device::new()
            .with_audio_output(outputs())
            .following_reports(),
    );
    let i = t.start(ao::ID, cmd::SELECT_OUTPUT, vec![c(0, u(2))]);
    let cmds = t.commands();
    assert_eq!(cmds.len(), 1);
    assert_eq!(
        cmds[0].effects,
        vec![Effect::AudioOutput(Action::Select(2))]
    );
    assert_eq!(t.rd(ao::ID, attr::CURRENT_OUTPUT), u(1));
    t.complete(cmds[0].ticket, Ok(()));
    assert_eq!(support::status(&t.answer(i).unwrap()), StatusIB::SUCCESS);
    assert_eq!(t.rd(ao::ID, attr::CURRENT_OUTPUT), u(1));
    assert!(t.report(ao::ID, attr::CURRENT_OUTPUT, u(2)));
    assert_eq!(t.rd(ao::ID, attr::CURRENT_OUTPUT), u(2));

    let i = t.start(ao::ID, cmd::RENAME_OUTPUT, vec![c(0, u(1)), c(1, s("Bar"))]);
    let cmds = t.commands();
    assert_eq!(names(&mut t)[0].2, "Soundbar");
    t.complete(cmds[0].ticket, Err(Status::FAILURE));
    assert_eq!(
        support::status(&t.answer(i).unwrap()).status,
        Status::FAILURE
    );
    assert_eq!(names(&mut t)[0].2, "Soundbar");
}
