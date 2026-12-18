//! A Casting Video Player's Content Apps (DEV 10.1, 10.5) as endpoints of
//! the node: allocated as the apps come and go, described by their own
//! Application Basic cluster, told apart by ApplicationName, and launched
//! for the commands sent to them.

mod media_common;
mod support;

use media_common::*;
use weft_im::clusters::descriptor::{self, attr as dattr};
use weft_node::app::application_basic::{self as ab, Application, ApplicationStatus};
use weft_node::app::media::Request;
use weft_node::app::{Device, Effect};
use weft_node::app::{
    account_login as al, application_launcher as la, keypad_input as kp, target_navigator as tn,
};
use weft_node::device_types::Violation;
use weft_node::runtime::ExposeError;
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

fn basic(name: &str, id: &str) -> ab::Config {
    let mut c = ab::Config::new(name, "1.0", Application::new(0x1234, id));
    c.vendor_id = Some(0xFFF1);
    c.vendor_name = Some("Studio".into());
    c.product_id = Some(0x8001);
    c.allowed_vendors = vec![0xFFF1, 0xFFF2];
    c
}

/// A Content App with the clusters it must have.
fn app(name: &str, id: &str) -> Device {
    Device::new()
        .with_keypad_input(kp::Config { features: 0 })
        .with_application_launcher(la::Config::default())
        .with_application_basic(basic(name, id))
}

/// The Casting Video Player the apps belong to.
fn platform() -> Device {
    player()
        .with_content_launcher(Default::default())
        .with_application_launcher(la::Config {
            catalogs: Some(vec![0x1234]),
            current_app: Some(None),
        })
}

fn numbers(v: &Value) -> Vec<u64> {
    let Value::Array(items) = v else {
        panic!("{v:?}")
    };
    items
        .iter()
        .map(|e| match e.value {
            Value::Unsigned(n) => n,
            _ => panic!(),
        })
        .collect()
}

const APP: (u32, u16) = (CONTENT_APP, 2);

// Each Content App is an endpoint of its own with the Content App device
// type, added and removed as apps come and go: a new app gets an address
// above every one used before, a removed app's address is not given to
// another, and an app keeps its address across a restart.
// req: DEV-10.1.3-001, DEV-10.1.3-002, DEV-10.5.6-001
#[test]
fn content_apps_come_and_go_as_endpoints() {
    let mut w = support::wire::World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, support::NODE);
    let tv = expose(
        &mut w,
        b"tv",
        platform(),
        &[(CASTING_VIDEO_PLAYER, 2)],
        &[],
        &["ContentAppPlatform"],
    )
    .unwrap();
    let films = expose(&mut w, b"films", app("Films", "films"), &[APP], &[], &[]).unwrap();
    let music = expose(&mut w, b"music", app("Music", "music"), &[APP], &[], &[]).unwrap();
    assert_eq!((tv, films, music), (1, 2, 3));
    let types = w
        .read_at(a, c, films, descriptor::ID, dattr::DEVICE_TYPE_LIST)
        .unwrap();
    let Value::Array(t) = types else { panic!() };
    assert_eq!(support::field(&t[0].value, 0), Some(&u(CONTENT_APP.into())));
    let root = w
        .read_at(a, c, 0, descriptor::ID, dattr::PARTS_LIST)
        .unwrap();
    assert_eq!(numbers(&root), vec![1, 2, 3]);
    // The music app is uninstalled; a new app comes.
    let now = w.now;
    w.node.withdraw(b"music", now).unwrap();
    w.node.forget(b"music", now).unwrap();
    let news = expose(&mut w, b"news", app("News", "news"), &[APP], &[], &[]).unwrap();
    assert_eq!(news, 4);
    let root = w
        .read_at(a, c, 0, descriptor::ID, dattr::PARTS_LIST)
        .unwrap();
    assert_eq!(numbers(&root), vec![1, 2, 4]);
    // After a restart each app is where it was.
    let mut w = w.restart();
    let platform_again = expose(
        &mut w,
        b"tv",
        platform(),
        &[(CASTING_VIDEO_PLAYER, 2)],
        &[],
        &["ContentAppPlatform"],
    )
    .unwrap();
    assert_eq!(platform_again, tv);
    assert_eq!(
        expose(&mut w, b"news", app("News", "news"), &[APP], &[], &[]).unwrap(),
        news
    );
    assert_eq!(
        expose(&mut w, b"films", app("Films", "films"), &[APP], &[], &[]).unwrap(),
        films
    );
    assert_eq!(
        expose(&mut w, b"music", app("Music", "music"), &[APP], &[], &[]).unwrap(),
        5
    );
}

// Each Content App brings its own clusters and its own Application Basic
// values, which its endpoint shows; a Content App endpoint has the
// Application Basic cluster.
// req: DEV-10.1.4-005, DEV-10.1.4-006, APP-6.3-001
#[test]
fn each_content_app_has_its_clusters_and_values() {
    let mut t = setup_as(app("Films", "films"), &[APP], &[], &[]);
    let (a, c) = (t.a, t.c);
    let music = expose(
        &mut t.w,
        b"music",
        app("Music", "music")
            .with_account_login(al::Config { logged_out: true })
            .with_target_navigator(tn::Config {
                targets: vec![tn::TargetInfo::new(1, "Home")],
                current: Some(1),
                target_updated: true,
            }),
        &[APP],
        &[],
        &[],
    )
    .unwrap();
    let servers = |t: &mut T, n: u16| {
        let v =
            t.w.read_at(a, c, n, descriptor::ID, dattr::SERVER_LIST)
                .unwrap();
        numbers(&v)
    };
    let films = t.n;
    assert!(!servers(&mut t, films).contains(&u64::from(al::ID)));
    assert!(servers(&mut t, music).contains(&u64::from(al::ID)));
    assert!(servers(&mut t, music).contains(&u64::from(tn::ID)));
    assert_eq!(t.rd(ab::ID, ab::attr::APPLICATION_NAME), s("Films"));
    assert_eq!(t.rd(ab::ID, ab::attr::VENDOR_ID), u(0xFFF1));
    assert_eq!(t.rd(ab::ID, ab::attr::VENDOR_NAME), s("Studio"));
    assert_eq!(t.rd(ab::ID, ab::attr::PRODUCT_ID), u(0x8001));
    assert_eq!(
        numbers(&t.rd(ab::ID, ab::attr::ALLOWED_VENDOR_LIST)),
        vec![0xFFF1, 0xFFF2]
    );
    assert_eq!(
        t.w.read_at(a, c, music, ab::ID, ab::attr::APPLICATION_NAME),
        Ok(s("Music"))
    );
    // Without Application Basic an endpoint is no Content App.
    let bare = Device::new()
        .with_keypad_input(kp::Config { features: 0 })
        .with_application_launcher(la::Config::default());
    let e = expose(&mut t.w, b"bare", bare, &[APP], &[], &[]).unwrap_err();
    let ExposeError::DeviceType(v) = e else {
        panic!("{e:?}")
    };
    assert!(v.contains(&Violation::Cluster {
        device_type: CONTENT_APP,
        cluster: ab::ID,
        server: true
    }));
}

// Sibling Content Apps are told apart by their ApplicationName, which
// must differ (a TagList is not needed for them); an app whose name a
// sibling has already is refused.
// req: DEV-10.5.7-001
#[test]
fn sibling_content_apps_have_unique_names() {
    let mut t = setup_as(app("Films", "films"), &[APP], &[], &[]);
    expose(&mut t.w, b"music", app("Music", "music"), &[APP], &[], &[]).unwrap();
    let e = expose(
        &mut t.w,
        b"films2",
        app("Films", "films2"),
        &[APP],
        &[],
        &[],
    )
    .unwrap_err();
    let ExposeError::DeviceType(v) = e else {
        panic!("{e:?}")
    };
    assert_eq!(
        v,
        vec![Violation::NotUnique {
            device_type: CONTENT_APP,
            cluster: ab::ID,
            name: "ApplicationName"
        }]
    );
    // Another name is fine.
    expose(
        &mut t.w,
        b"films2",
        app("Films 2", "films2"),
        &[APP],
        &[],
        &[],
    )
    .unwrap();
}

// A command for a Content App launches the app first when it is not in
// the foreground: the request to launch comes before the command's own,
// on a node that carries commands out itself and, with the command, on a
// following one. NavigateTarget on a Content App launches it too. The
// app's Status comes from the thing; once it is in the foreground no
// launch is asked.
// req: DEV-10.1.4-013, APP-6.11-001
#[test]
fn a_command_launches_the_content_app() {
    let d = || {
        app("Films", "films").with_target_navigator(tn::Config {
            targets: vec![tn::TargetInfo::new(1, "Home")],
            current: Some(1),
            target_updated: false,
        })
    };
    let launch = Effect::Media(Request::LaunchContentApp {
        application: Application::new(0x1234, "films"),
    });
    let mut t = setup_as(d(), &[APP], &[], &[]);
    let n = t.n;
    t.response(
        tn::ID,
        tn::cmd::NAVIGATE_TARGET,
        fields(vec![(0, u(1))]),
        tn::cmd::NAVIGATE_TARGET_RESPONSE,
    )
    .unwrap();
    let effects: Vec<_> = t.w.node.take_effects().into_iter().map(|e| e.1).collect();
    assert_eq!(
        effects,
        vec![
            launch.clone(),
            Effect::Media(Request::NavigateTarget {
                target: 1,
                data: None
            })
        ]
    );
    // A refused command launches nothing.
    assert!(
        t.response(
            tn::ID,
            tn::cmd::NAVIGATE_TARGET,
            fields(vec![(0, u(9))]),
            tn::cmd::NAVIGATE_TARGET_RESPONSE,
        )
        .is_ok()
    );
    assert!(
        !t.w.node
            .take_effects()
            .iter()
            .any(|e| e == &(n, launch.clone()))
    );
    // In the foreground: the key alone.
    assert!(t.report(
        ab::ID,
        ab::attr::STATUS,
        u(ApplicationStatus::ActiveVisibleFocus as u64)
    ));
    t.response(
        kp::ID,
        kp::cmd::SEND_KEY,
        fields(vec![(0, u(0x01))]),
        kp::cmd::SEND_KEY_RESPONSE,
    )
    .unwrap();
    assert_eq!(
        t.requests(),
        vec![(
            n,
            Request::SendKey {
                code: 1,
                held: false
            }
        )]
    );
    // Hidden: launched again.
    assert!(t.report(
        ab::ID,
        ab::attr::STATUS,
        u(ApplicationStatus::ActiveHidden as u64)
    ));
    t.w.advance(std::time::Duration::from_secs(1));
    t.response(
        kp::ID,
        kp::cmd::SEND_KEY,
        fields(vec![(0, u(0x02))]),
        kp::cmd::SEND_KEY_RESPONSE,
    )
    .unwrap();
    let effects: Vec<_> = t.w.node.take_effects().into_iter().map(|e| e.1).collect();
    assert_eq!(effects[0], launch);

    // A following Content App: the launch goes with the command, and
    // nothing changes before the thing reports.
    let mut t = setup_as(d().following_reports(), &[APP], &[], &[]);
    let (i, cmds) = t.start(
        tn::ID,
        tn::cmd::NAVIGATE_TARGET,
        fields(vec![(0, u(1))]),
        Some(tn::cmd::NAVIGATE_TARGET_RESPONSE),
    );
    assert_eq!(cmds.len(), 1);
    assert_eq!(cmds[0].1.effects[0], launch);
    assert_eq!(
        t.rd(ab::ID, ab::attr::STATUS),
        u(ApplicationStatus::Stopped as u64)
    );
    t.complete(cmds[0].1.ticket);
    assert!(t.answer(i).is_some());
    assert_eq!(
        t.rd(ab::ID, ab::attr::STATUS),
        u(ApplicationStatus::Stopped as u64)
    );
}
