//! The media device types of Device Library 10 on endpoints built from the
//! node's own clusters: their cluster requirements and conditions.

mod media_common;
mod support;

use media_common::*;
use weft_im::Status;
use weft_im::engine::model::{Cluster, ClusterServer, Request};
use weft_im::model::cluster::{Classification, ClusterDef, FeatureDef, InstanceConfig};
use weft_node::app::Device;
use weft_node::app::level as lvl;
use weft_node::app::media_input as mi;
use weft_node::app::media_playback as mp;
use weft_node::app::messages as msg;
use weft_node::device_types::Violation;
use weft_node::runtime::ExposeError;
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

/// A stand-in for a cluster built elsewhere: its ID and features only, as
/// the device type checks see them.
struct StandIn;

impl ClusterServer for StandIn {
    fn read(&self, _req: &Request<'_>, _attribute: u32) -> Result<Value, Status> {
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    }
}

const fn stand_in(id: u32, name: &'static str, features: &'static [FeatureDef]) -> ClusterDef {
    ClusterDef {
        id,
        name,
        revision: 1,
        classification: Classification::Application,
        quality: 0,
        features,
        attributes: &[],
        commands: &[],
        events: &[],
    }
}

static AP: [FeatureDef; 1] = [FeatureDef {
    bit: 0,
    code: "AP",
    name: "ApplicationPlatform",
    conformance: "O",
}];
static APPLICATION_LAUNCHER: ClusterDef = stand_in(0x050C, "Application Launcher", &AP);
static CONTENT_LAUNCHER: ClusterDef = stand_in(0x050A, "Content Launcher", &[]);
static APPLICATION_BASIC: ClusterDef = stand_in(0x050D, "Application Basic", &[]);

fn built(def: &'static ClusterDef, feature_map: u32) -> (u32, Cluster) {
    let c = InstanceConfig {
        feature_map,
        ..Default::default()
    };
    (
        def.id,
        weft_node::clusters::cluster(def, &c, StandIn).unwrap(),
    )
}

fn element(device_type: u32, cluster: u32, name: &'static str) -> Violation {
    Violation::Element {
        device_type,
        cluster,
        name,
    }
}

fn violations(d: Device, types: &[(u32, u16)], clients: &[u32], conds: &[&str]) -> Vec<Violation> {
    violations_with(d, Vec::new(), types, clients, conds)
}

fn violations_with(
    d: Device,
    extra: Vec<(u32, Cluster)>,
    types: &[(u32, u16)],
    clients: &[u32],
    conds: &[&str],
) -> Vec<Violation> {
    let mut w = support::wire::World::new(CommissioningFlow::Standard);
    match expose_with(&mut w, b"thing", d, extra, types, clients, conds) {
        Ok(_) => Vec::new(),
        Err(ExposeError::DeviceType(mut v)) => {
            v.sort_by_key(|v| match v {
                Violation::Cluster { cluster, .. } => *cluster,
                _ => u32::MAX,
            });
            v
        }
        Err(e) => panic!("{e:?}"),
    }
}

fn server(device_type: u32, cluster: u32) -> Violation {
    Violation::Cluster {
        device_type,
        cluster,
        server: true,
    }
}

fn client(device_type: u32, cluster: u32) -> Violation {
    Violation::Cluster {
        device_type,
        cluster,
        server: false,
    }
}

fn inputs() -> mi::Config {
    mi::Config {
        name_updates: false,
        inputs: vec![mi::InputInfo::new(0, mi::input_type::HDMI, "HDMI")],
        current: 0,
    }
}

// The Basic Video Player: On/Off, Media Playback and Keypad Input, Media
// Input with physical inputs, Messages allowed from revision 2; the optional
// media clusters may be there; Content Control, provisional, is never
// required.
// req: DEV-10.2.3-001, DEV-10.2.4-001, DEV-10.2.4-T001, DEV-10.2.4-T002, DEV-10.2.4-T003, DEV-10.2.4-T004, DEV-10.2.4-T005, DEV-10.2.4-T006, DEV-10.2.4-T007, DEV-10.2.4-T008, DEV-10.2.4-T009, DEV-10.2.4-T010, DEV-10.2.4-T011, DEV-10.1.4-001, DEV-10.1.6.1-001, DEV-10.1.6.3-001, DEV-10.1.6.9-001
#[test]
fn basic_video_player() {
    let t = BASIC_VIDEO_PLAYER;
    assert_eq!(violations(player(), &[(t, 1)], &[], &[]), vec![]);
    assert_eq!(violations(player(), &[(t, 2)], &[], &[]), vec![]);
    let with_messages = || player().with_messages(msg::Config::default());
    assert_eq!(violations(with_messages(), &[(t, 2)], &[], &[]), vec![]);
    assert_eq!(
        violations(with_messages(), &[(t, 2)], &[], &["PhysicalInputs"]),
        vec![server(t, 0x0507)]
    );
    let full = with_messages()
        .with_media_input(inputs())
        .with_low_power()
        .with_target_navigator(weft_node::app::target_navigator::Config {
            targets: vec![],
            current: None,
            target_updated: false,
        });
    assert_eq!(
        violations(full, &[(t, 2)], &[], &["PhysicalInputs"]),
        vec![]
    );
    let bare = Device::new().with_messages(msg::Config::default());
    assert_eq!(
        violations(bare, &[(t, 2)], &[], &[]),
        vec![server(t, 0x0006), server(t, 0x0506), server(t, 0x0509)]
    );
}

// The Casting Video Player: a Basic Video Player's clusters, a Content
// Launcher, and an Application Launcher with a content app platform.
// req: DEV-10.3.3-001, DEV-10.3.4-001, DEV-10.3.4-T001, DEV-10.3.4-T002, DEV-10.3.4-T003, DEV-10.3.4-T004, DEV-10.3.4-T005, DEV-10.3.4-T006, DEV-10.3.4-T007, DEV-10.3.4-T008, DEV-10.3.4-T009, DEV-10.3.4-T010, DEV-10.3.4-T011, DEV-10.3.4-T012, DEV-10.3.4-T013, DEV-10.3.4-T014, DEV-10.1.7.2-001
#[test]
fn casting_video_player() {
    let t = CASTING_VIDEO_PLAYER;
    let d = || player().with_messages(msg::Config::default());
    assert_eq!(
        violations(d(), &[(t, 2)], &[], &[]),
        vec![server(t, 0x050A)]
    );
    assert_eq!(
        violations(
            d(),
            &[(t, 2)],
            &[],
            &["ContentAppPlatform", "PhysicalInputs"]
        ),
        vec![server(t, 0x0507), server(t, 0x050A), server(t, 0x050C)]
    );
    assert_eq!(
        violations(Device::new(), &[(t, 1)], &[], &[]),
        vec![
            server(t, 0x0006),
            server(t, 0x0506),
            server(t, 0x0509),
            server(t, 0x050A)
        ]
    );
}

// The Speaker: On/Off for mute and Level Control for the volume.
// req: DEV-10.4-001, DEV-10.4-003, DEV-10.4.4-001, DEV-10.4.4-T001, DEV-10.4.4-T002, DEV-10.1.6.2-001
#[test]
fn speaker() {
    let t = SPEAKER;
    let d = Device::new()
        .with_on_off(on_off())
        .with_level(lvl::Config::light());
    assert_eq!(violations(d, &[(t, 1)], &[], &[]), vec![]);
    let d = Device::new().with_on_off(on_off());
    assert_eq!(violations(d, &[(t, 1)], &[], &[]), vec![server(t, 0x0008)]);
}

// The Content App: Keypad Input, Application Launcher and Application
// Basic, and the Content App Observer client with ObserverClient.
// req: DEV-10.5.4-001, DEV-10.5.4-T001, DEV-10.5.4-T002, DEV-10.5.4-T003, DEV-10.5.4-T004, DEV-10.5.4-T005, DEV-10.5.4-T006, DEV-10.5.4-T007, DEV-10.5.4-T008, DEV-10.5.4-T009
#[test]
fn content_app() {
    let t = CONTENT_APP;
    let d = || {
        Device::new()
            .with_keypad_input(Default::default())
            .with_media_playback(mp::Config::new(0))
    };
    assert_eq!(
        violations(d(), &[(t, 2)], &[], &[]),
        vec![server(t, 0x050C), server(t, 0x050D)]
    );
    assert_eq!(
        violations(d(), &[(t, 2)], &[], &["ObserverClient"]),
        vec![server(t, 0x050C), server(t, 0x050D), client(t, 0x0510)]
    );
    assert_eq!(
        violations(d(), &[(t, 2)], &[0x0510], &["ObserverClient"]),
        vec![server(t, 0x050C), server(t, 0x050D)]
    );
    assert_eq!(
        violations(Device::new(), &[(t, 1)], &[], &[]),
        vec![server(t, 0x0509), server(t, 0x050C), server(t, 0x050D)]
    );
}

// The Casting Video Client: the clients it must have, and the Content App
// Observer server it may have.
// req: DEV-10.6.4-001, DEV-10.6.4-T001, DEV-10.6.4-T002, DEV-10.6.4-T003, DEV-10.6.4-T004, DEV-10.6.4-T005, DEV-10.6.4-T006, DEV-10.6.4-T007, DEV-10.6.4-T008, DEV-10.6.4-T009, DEV-10.6.4-T010, DEV-10.6.4-T011, DEV-10.6.4-T012, DEV-10.6.4-T013, DEV-10.6.4-T014, DEV-10.6.4-T015, DEV-10.6.4-T016, DEV-10.6.4-T017
#[test]
fn casting_video_client() {
    let t = CASTING_VIDEO_CLIENT;
    let all = [
        0x0006, 0x0008, 0x0097, 0x0503, 0x0504, 0x0505, 0x0506, 0x0507, 0x0508, 0x0509, 0x050A,
        0x050B, 0x050C, 0x050D, 0x050E,
    ];
    let observer = || Device::new().with_content_app_observer();
    assert_eq!(violations(observer(), &[(t, 2)], &all, &[]), vec![]);
    assert_eq!(
        violations(
            Device::new(),
            &[(t, 2)],
            &[0x0006, 0x0509, 0x050A, 0x050D],
            &[]
        ),
        vec![]
    );
    assert_eq!(
        violations(observer(), &[(t, 2)], &[0x0008], &[]),
        vec![
            client(t, 0x0006),
            client(t, 0x0509),
            client(t, 0x050A),
            client(t, 0x050D)
        ]
    );
}

// The Video Remote Control: On/Off, Media Playback and Keypad Input
// clients, the others optional.
// req: DEV-10.7.4-001, DEV-10.7.4-T001, DEV-10.7.4-T002, DEV-10.7.4-T003, DEV-10.7.4-T004, DEV-10.7.4-T005, DEV-10.7.4-T006, DEV-10.7.4-T007, DEV-10.7.4-T008, DEV-10.7.4-T009, DEV-10.7.4-T010, DEV-10.7.4-T011, DEV-10.7.4-T012, DEV-10.7.4-T013, DEV-10.7.4-T014
#[test]
fn video_remote_control() {
    let t = VIDEO_REMOTE_CONTROL;
    assert_eq!(
        violations(Device::new(), &[(t, 2)], &[0x0006, 0x0506, 0x0509], &[]),
        vec![]
    );
    let all = [
        0x0006, 0x0008, 0x0503, 0x0504, 0x0505, 0x0506, 0x0507, 0x0508, 0x0509, 0x050A, 0x050B,
        0x050C, 0x050E,
    ];
    assert_eq!(violations(Device::new(), &[(t, 2)], &all, &[]), vec![]);
    assert_eq!(
        violations(Device::new(), &[(t, 2)], &[0x0008], &[]),
        vec![client(t, 0x0006), client(t, 0x0506), client(t, 0x0509)]
    );
}

// The Application Launcher of a Casting Video Player is a platform for
// content apps; a Content App's is not.
// req: DEV-10.3.5-T001, DEV-10.5.5-T001, DEV-10.1.7.1-001
#[test]
fn application_platform() {
    let t = CASTING_VIDEO_PLAYER;
    let cvp = |ap: u32| {
        violations_with(
            player(),
            vec![
                built(&CONTENT_LAUNCHER, 0),
                built(&APPLICATION_LAUNCHER, ap),
            ],
            &[(t, 2)],
            &[],
            &["ContentAppPlatform"],
        )
    };
    assert_eq!(cvp(1), vec![]);
    assert_eq!(cvp(0), vec![element(t, 0x050C, "ApplicationPlatform")]);
    let t = CONTENT_APP;
    let app = |ap: u32| {
        violations_with(
            Device::new().with_keypad_input(Default::default()),
            vec![
                built(&APPLICATION_BASIC, 0),
                built(&APPLICATION_LAUNCHER, ap),
            ],
            &[(t, 2)],
            &[],
            &[],
        )
    };
    assert_eq!(app(0), vec![]);
    assert_eq!(
        app(1),
        vec![Violation::DisallowedElement {
            device_type: t,
            cluster: 0x050C,
            name: "ApplicationPlatform"
        }]
    );
}

// A video player sleeps by its Low Power cluster and tells how to wake it
// by its Wake On LAN cluster.
// req: DEV-10.1.6.7-001, DEV-10.1.6.7-002
#[test]
fn sleep_and_wake() {
    use weft_node::app::wake_on_lan as wol;
    let d = player().with_low_power().with_wake_on_lan(wol::Config {
        mac_address: Some(wol::Config::mac([0x12, 0x34, 0x56, 0x78, 0xAB, 0xCD])),
        link_local_address: None,
    });
    let mut t = setup_as(d, &[(BASIC_VIDEO_PLAYER, 2)], &[], &[]);
    assert_eq!(
        t.rd(wol::ID, 0x0000),
        weft_tlv::Value::Utf8("12345678ABCD".into())
    );
    assert_eq!(t.status(0x0508, 0x00, fields(vec![])), Status::SUCCESS);
    let n = t.n;
    assert!(
        t.w.node
            .take_effects()
            .contains(&(n, weft_node::app::Effect::Sleep))
    );
}
