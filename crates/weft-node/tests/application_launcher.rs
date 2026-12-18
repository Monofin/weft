//! Application Launcher (App 6.4) on a video player endpoint, end to end.

mod media_harness;
mod support;

use media_harness::*;
use weft_im::*;
use weft_node::app::Device;
use weft_node::app::application_basic::{self as ab, Application, ApplicationStatus};
use weft_node::app::application_launcher::{
    self as al, ApplicationEp, Config, LauncherStatus, attr, cmd, feature, launcher_response,
};
use weft_tlv::Value;

fn app(catalog: u64, id: &str) -> Value {
    st(vec![c(0, u(catalog)), c(1, s(id))])
}

fn platform() -> T {
    setup(
        Device::new()
            .with_application_launcher(Config {
                catalogs: Some(vec![0, 0xFFF1]),
                current_app: Some(None),
            })
            .with_application_basic(ab::Config::new(
                "Acme Video",
                "1",
                Application::new(0xFFF1, "AcmeVideo"),
            )),
    )
}

// With ApplicationPlatform: the catalogs; LaunchApp, StopApp and HideApp
// name an app, which the platform launches, stops or hides and answers
// for with a LauncherResponse and its data; an app of a catalog not
// listed is not available, answered by the node. CurrentApp is null with
// nothing in focus and, like the apps' Status, moves as the platform
// reports, not by the command alone.
// req: APP-6.4.1-001, APP-6.4.4-001, APP-6.4.5.2.1-001, APP-6.4.5.2.1-002, APP-6.4.5.2.2-001, APP-6.4.6.1-001, APP-6.4.6.1-002, APP-6.4.6.2-001, APP-6.4.6.2-002, APP-6.4.7.1-001, APP-6.4.7.1-002, APP-6.4.7.1-003, APP-6.4.7.1-004, APP-6.4.7.1-006, APP-6.4.7.1.1-001, APP-6.4.7.1.2-001, APP-6.4.7.1.2-002, APP-6.4.7.1.2-003, APP-6.4.7.1.2-004, APP-6.4.7.1.2-006, APP-6.4.7.1.2-007, APP-6.4.7.1.2-008, APP-6.4.7.1.2-009, APP-6.4.7.1.2-011, APP-6.4.7.1.2-012, APP-6.4.7.1.2-013, APP-6.4.7.1.2-014
#[test]
fn platform_launches_any_app() {
    let mut t = platform();
    assert_eq!(t.rd(al::ID, CLUSTER_REVISION), u(2));
    assert_eq!(
        t.rd(al::ID, FEATURE_MAP),
        u(feature::APPLICATION_PLATFORM.into())
    );
    assert_eq!(
        t.rd(al::ID, attr::CATALOG_LIST),
        list(vec![u(0), u(0xFFF1)])
    );
    assert_eq!(t.rd(al::ID, attr::CURRENT_APP), Value::Null);

    // LaunchApp with data.
    let i = t.ask(
        al::ID,
        cmd::LAUNCH_APP,
        cmd::LAUNCHER_RESPONSE,
        vec![
            c(0, app(0xFFF1, "AcmeVideo")),
            c(1, Value::Bytes(b"deep".to_vec())),
        ],
    );
    let cmds = t.commands();
    assert_eq!(cmds.len(), 1);
    assert_eq!(cmds[0].command, cmd::LAUNCH_APP);
    assert_eq!(
        get(&cmds[0].fields, 1),
        Some(&Value::Bytes(b"deep".to_vec()))
    );
    assert_eq!(t.rd(al::ID, attr::CURRENT_APP), Value::Null);
    t.complete_with(
        cmds[0].ticket,
        launcher_response(LauncherStatus::Success, Some(b"ok")),
    );
    let (id, f) = support::response(&t.answer(i).unwrap()).unwrap();
    assert_eq!(id, cmd::LAUNCHER_RESPONSE);
    assert_eq!(get(&f, 0), Some(&u(0)));
    assert_eq!(get(&f, 1), Some(&Value::Bytes(b"ok".to_vec())));
    // The platform reports the app in focus and its status.
    let ep = st(vec![c(0, app(0xFFF1, "AcmeVideo")), c(1, u(t.n.into()))]);
    assert!(t.report(al::ID, attr::CURRENT_APP, ep.clone()));
    assert_eq!(t.rd(al::ID, attr::CURRENT_APP), ep);
    assert!(t.report(
        ab::ID,
        ab::attr::STATUS,
        u(ApplicationStatus::ActiveVisibleFocus as u64)
    ));
    assert_eq!(t.rd(ab::ID, ab::attr::STATUS), u(1));

    // HideApp and StopApp, answered with other statuses.
    for (command, outcome, status) in [
        (
            cmd::HIDE_APP,
            LauncherStatus::Success,
            ApplicationStatus::ActiveHidden,
        ),
        (
            cmd::STOP_APP,
            LauncherStatus::SystemBusy,
            ApplicationStatus::Stopped,
        ),
    ] {
        let i = t.ask(
            al::ID,
            command,
            cmd::LAUNCHER_RESPONSE,
            vec![c(0, app(0, "YouTube"))],
        );
        let cmds = t.commands();
        assert_eq!(cmds[0].command, command);
        t.complete_with(cmds[0].ticket, launcher_response(outcome, None));
        let (_, f) = support::response(&t.answer(i).unwrap()).unwrap();
        assert_eq!(get(&f, 0), Some(&u(outcome as u64)));
        assert!(t.report(ab::ID, ab::attr::STATUS, u(status as u64)));
    }
    assert!(t.report(al::ID, attr::CURRENT_APP, Value::Null));
    assert_eq!(t.rd(al::ID, attr::CURRENT_APP), Value::Null);

    // A catalog the platform lacks: not available, at once.
    let r = t.call_r(
        al::ID,
        cmd::LAUNCH_APP,
        cmd::LAUNCHER_RESPONSE,
        vec![c(0, app(0x1234, "Other"))],
    );
    let (_, f) = support::response(&r).unwrap();
    assert_eq!(get(&f, 0), Some(&u(LauncherStatus::AppNotAvailable as u64)));
    assert!(t.commands().is_empty());
    // The application is mandatory with the feature.
    let r = t.call_r(al::ID, cmd::STOP_APP, cmd::LAUNCHER_RESPONSE, vec![]);
    assert_eq!(support::status(&r).status, Status::INVALID_COMMAND);
    // The platform's catalogs may change.
    assert!(t.report(al::ID, attr::CATALOG_LIST, list(vec![u(0x1234)])));
    let i = t.ask(
        al::ID,
        cmd::LAUNCH_APP,
        cmd::LAUNCHER_RESPONSE,
        vec![c(0, app(0x1234, "Other"))],
    );
    assert_eq!(t.commands().len(), 1);
    let _ = i;
}

// Without ApplicationPlatform the commands act on the endpoint's own app
// and need no application; CatalogList and CurrentApp may be absent.
// req: APP-6.4.4-001, APP-6.4.7.1-002, APP-6.4.7.1.2-003, APP-6.4.7.1.2-008
#[test]
fn own_app_only() {
    let mut t = setup(Device::new().with_application_launcher(Config::default()));
    assert_eq!(t.rd(al::ID, FEATURE_MAP), u(0));
    assert!(!t.listed(al::ID, attr::CATALOG_LIST));
    assert!(!t.listed(al::ID, attr::CURRENT_APP));
    let i = t.ask(al::ID, cmd::LAUNCH_APP, cmd::LAUNCHER_RESPONSE, vec![]);
    let cmds = t.commands();
    assert_eq!(cmds.len(), 1);
    t.complete_with(
        cmds[0].ticket,
        launcher_response(LauncherStatus::Installing, None),
    );
    let (_, f) = support::response(&t.answer(i).unwrap()).unwrap();
    assert_eq!(get(&f, 0), Some(&u(5)));
    let _ = ApplicationEp {
        application: Application::new(0, "x"),
        endpoint: None,
    };
}

// The platform launching one app may change others: each app endpoint's
// Status follows what the platform reports for it, the launched app's to
// ActiveVisibleFocus and the one it displaced to ActiveHidden or
// Stopped, and CurrentApp names the new app and its endpoint.
// req: APP-6.4.7.1-004, APP-6.4.7.1-005, APP-6.4.7.1-006, APP-6.4.7.1.2-005, APP-6.4.7.1.2-010
#[test]
fn other_apps_follow_the_platform() {
    let mut t = platform();
    let mut ends = Vec::new();
    for (key, id, dt) in [
        (&b"app-a"[..], "A", 0xFFF1_0002),
        (&b"app-b"[..], "B", 0xFFF1_0003),
    ] {
        let d = Device::new().with_application_basic(ab::Config {
            status: ApplicationStatus::ActiveVisibleFocus,
            ..ab::Config::new(id, "1", Application::new(0xFFF1, id))
        });
        let (_, clusters) = t.w.node.device(d).unwrap();
        let mut e = weft_im::engine::model::Endpoint {
            device_types: vec![(dt, 1)],
            ..Default::default()
        };
        e.clusters.extend(clusters);
        let now = t.w.now;
        ends.push((key, t.w.node.expose(key, e, now).unwrap()));
    }
    let i = t.ask(
        al::ID,
        cmd::LAUNCH_APP,
        cmd::LAUNCHER_RESPONSE,
        vec![c(0, app(0xFFF1, "B"))],
    );
    let cmds = t.commands();
    t.complete_with(
        cmds[0].ticket,
        launcher_response(LauncherStatus::Success, None),
    );
    assert!(t.answer(i).is_some());
    let now = t.w.now;
    for ((key, _), status) in ends.iter().zip([2u64, 1]) {
        t.w.node
            .report_attribute(key, ab::ID, ab::attr::STATUS, u(status), now)
            .unwrap();
    }
    let ep = st(vec![c(0, app(0xFFF1, "B")), c(1, u(ends[1].1.into()))]);
    assert!(t.report(al::ID, attr::CURRENT_APP, ep.clone()));
    let (a, s) = (t.a, t.c);
    for ((_, n), status) in ends.iter().zip([2u64, 1]) {
        assert_eq!(
            t.w.read_at(a, s, *n, ab::ID, ab::attr::STATUS).unwrap(),
            u(status)
        );
    }
    assert_eq!(t.rd(al::ID, attr::CURRENT_APP), ep);
    // Stopping B: B stopped, A back in focus.
    let i = t.ask(
        al::ID,
        cmd::STOP_APP,
        cmd::LAUNCHER_RESPONSE,
        vec![c(0, app(0xFFF1, "B"))],
    );
    let cmds = t.commands();
    t.complete_with(
        cmds[0].ticket,
        launcher_response(LauncherStatus::Success, None),
    );
    assert!(t.answer(i).is_some());
    let now = t.w.now;
    for ((key, _), status) in ends.iter().zip([1u64, 0]) {
        t.w.node
            .report_attribute(key, ab::ID, ab::attr::STATUS, u(status), now)
            .unwrap();
    }
    t.w.pump();
    for ((_, n), status) in ends.iter().zip([1u64, 0]) {
        assert_eq!(
            t.w.read_at(a, s, *n, ab::ID, ab::attr::STATUS).unwrap(),
            u(status)
        );
    }
}
