//! Content Launcher (App 6.7) on a video player endpoint, end to end.

mod media_harness;
mod support;

use media_harness::*;
use weft_im::*;
use weft_node::app::Device;
use weft_node::app::content_launcher::{
    self as cl, Config, LauncherStatus, UrlPlayback, attr, cmd, feature, launcher_response,
    protocols,
};
use weft_tlv::{Element, Value};

fn full() -> Config {
    Config {
        content_search: true,
        url_playback: Some(UrlPlayback {
            accept_header: vec!["video/mp4".into(), "application/dash+xml".into()],
            protocols: protocols::DASH | protocols::HLS,
        }),
        advanced_seek: true,
        text_tracks: true,
        audio_tracks: true,
    }
}

fn search(params: Vec<(u64, &str)>) -> Value {
    st(vec![c(
        0,
        list(
            params
                .into_iter()
                .map(|(t, v)| st(vec![c(0, u(t)), c(1, s(v))]))
                .collect(),
        ),
    )])
}

fn track(lang: &str, index: Option<Value>) -> Value {
    let mut f = vec![c(0, s(lang)), c(1, list(vec![u(8)]))];
    if let Some(i) = index {
        f.push(c(2, i));
    }
    st(f)
}

fn prefs(text: Value, audio: Value) -> Value {
    st(vec![c(0, u(90_000)), c(1, text), c(2, audio)])
}

/// Asks the player; the command it gets, answered with `status`.
fn launch(t: &mut T, command: u32, fields: Vec<Element>, status: LauncherStatus) -> (Value, Value) {
    let i = t.ask(cl::ID, command, cmd::LAUNCHER_RESPONSE, fields);
    let cmds = t.commands();
    assert_eq!(cmds.len(), 1, "deferred");
    assert_eq!(cmds[0].command, command);
    t.complete_with(
        cmds[0].ticket,
        launcher_response(status, Some("app data"), full().feature_map()).unwrap(),
    );
    let (id, f) = support::response(&t.answer(i).unwrap()).unwrap();
    assert_eq!(id, cmd::LAUNCHER_RESPONSE);
    (cmds[0].fields.clone(), f)
}

fn refused(t: &mut T, command: u32, fields: Vec<Element>) -> Status {
    let r = t.call_r(cl::ID, command, cmd::LAUNCHER_RESPONSE, fields);
    assert!(t.commands().is_empty());
    support::status(&r).status
}

// The features and the URL playback attributes; the thing may report
// new ones.
// req: APP-6.7.1-001, APP-6.7.4-001, APP-6.7.6.1-001, APP-6.7.6.2-001
#[test]
fn features_and_attributes() {
    let mut t = setup(Device::new().with_content_launcher(full()));
    assert_eq!(t.rd(cl::ID, CLUSTER_REVISION), u(2));
    assert_eq!(t.rd(cl::ID, FEATURE_MAP), u(0x1F));
    assert_eq!(
        t.rd(cl::ID, attr::ACCEPT_HEADER),
        list(vec![s("video/mp4"), s("application/dash+xml")])
    );
    assert_eq!(t.rd(cl::ID, attr::SUPPORTED_STREAMING_PROTOCOLS), u(3));
    assert!(t.report(cl::ID, attr::SUPPORTED_STREAMING_PROTOCOLS, u(2)));
    assert!(!t.report(cl::ID, attr::SUPPORTED_STREAMING_PROTOCOLS, u(4)));
    assert!(t.report(cl::ID, attr::ACCEPT_HEADER, list(vec![s("video/webm")])));
    let t = t.restart(Device::new().with_content_launcher(full()));
    let mut t = t;
    assert_eq!(t.rd(cl::ID, attr::SUPPORTED_STREAMING_PROTOCOLS), u(2));
    assert_eq!(
        t.rd(cl::ID, attr::ACCEPT_HEADER),
        list(vec![s("video/webm")])
    );

    let mut t = setup(Device::new().with_content_launcher(Config {
        content_search: true,
        ..Config::default()
    }));
    assert_eq!(t.rd(cl::ID, FEATURE_MAP), u(feature::CONTENT_SEARCH.into()));
    assert!(!t.listed(cl::ID, attr::ACCEPT_HEADER));
    assert!(!t.listed(cl::ID, attr::SUPPORTED_STREAMING_PROTOCOLS));
    let r = t.call_r(
        cl::ID,
        cmd::LAUNCH_URL,
        cmd::LAUNCHER_RESPONSE,
        vec![c(0, s("https://a/b"))],
    );
    assert_eq!(support::status(&r).status, Status::UNSUPPORTED_COMMAND);
    // Statuses of features the instance lacks cannot be sent.
    assert!(launcher_response(LauncherStatus::TextTrackNotAvailable, None, 0).is_none());
    assert!(launcher_response(LauncherStatus::AudioTrackNotAvailable, None, 0).is_none());
}

// LaunchContent: the search parameters, auto play, data, playback
// preferences and current-context flag reach the player, which answers;
// an unknown parameter type is refused.
// req: APP-6.7.5.3.1-001, APP-6.7.5.3.1-003, APP-6.7.5.3.1-004, APP-6.7.5.3.1-005, APP-6.7.5.3.1-006, APP-6.7.5.3.1-007, APP-6.7.5.3.1-008, APP-6.7.5.3.1-025, APP-6.7.5.3.1-028, APP-6.7.5.3.1-030, APP-6.7.5.3.1-032, APP-6.7.5.3.1-033, APP-6.7.7.1-001, APP-6.7.7.1.1-001, APP-6.7.7.1.2-001, APP-6.7.7.1.3-001, APP-6.7.7.1.4-001, APP-6.7.7.1.4-002, APP-6.7.7.1.5-001, APP-6.7.7.1.5-012, APP-6.7.7.1.5-013, APP-6.7.7.1.5-014
#[test]
fn launch_content() {
    let mut t = setup(Device::new().with_content_launcher(full()));
    let mut srch = search(vec![
        (0, "Tom Cruise"),
        (12, "Movie"),
        (6, "Action"),
        (16, "anything"),
    ]);
    if let Value::Structure(f) = &mut srch
        && let Value::Array(l) = &mut f[0].value
        && let Value::Structure(p) = &mut l[0].value
    {
        p.push(c(
            2,
            list(vec![st(vec![c(0, s("imdb")), c(1, s("nm0000129"))])]),
        ));
    }
    let p = prefs(
        track("en", None),
        list(vec![track("en", Some(u(1))), track("fr", Some(u(2)))]),
    );
    let (fields, resp) = launch(
        &mut t,
        cmd::LAUNCH_CONTENT,
        vec![
            c(0, srch.clone()),
            c(1, Value::Bool(true)),
            c(2, s("deep")),
            c(3, p.clone()),
            c(4, Value::Bool(false)),
        ],
        LauncherStatus::AudioTrackNotAvailable,
    );
    assert_eq!(get(&fields, 0), Some(&srch));
    assert_eq!(get(&fields, 3), Some(&p));
    assert_eq!(get(&fields, 4), Some(&Value::Bool(false)));
    assert_eq!(get(&resp, 0), Some(&u(4)));
    assert_eq!(get(&resp, 1), Some(&s("app data")));
    // A parameter type beyond the enumeration.
    assert_eq!(
        refused(
            &mut t,
            cmd::LAUNCH_CONTENT,
            vec![c(0, search(vec![(17, "x")])), c(1, Value::Bool(false))]
        ),
        Status::CONSTRAINT_ERROR
    );
}

// Track preferences: a text track names no audio output; each audio
// track names one, or null to leave it to the player when it is the only
// one; several audio tracks each their own. Null text and audio tracks
// leave the choice to the player.
// req: APP-6.7.5.3.1-027, APP-6.7.5.3.1-029, APP-6.7.5.3.1-031, APP-6.7.5.3.1-034, APP-6.7.5.3.1-035, APP-6.7.5.3.1-036, APP-6.7.5.3.1-037, APP-6.7.5.3.1-038
#[test]
fn track_preferences() {
    let mut t = setup(Device::new().with_content_launcher(full()));
    let go = |p: Value| {
        vec![
            c(0, search(vec![(13, "Film")])),
            c(1, Value::Bool(true)),
            c(3, p),
        ]
    };
    for bad in [
        prefs(track("en", Some(u(1))), Value::Null),
        prefs(Value::Null, list(vec![track("en", None)])),
        prefs(
            Value::Null,
            list(vec![track("en", Some(u(1))), track("fr", Some(u(1)))]),
        ),
        prefs(
            Value::Null,
            list(vec![
                track("en", Some(Value::Null)),
                track("fr", Some(u(1))),
            ]),
        ),
    ] {
        assert_eq!(
            refused(&mut t, cmd::LAUNCH_CONTENT, go(bad)),
            Status::INVALID_COMMAND
        );
    }
    for good in [
        prefs(Value::Null, Value::Null),
        prefs(Value::Null, list(vec![track("en", Some(Value::Null))])),
        st(vec![
            c(0, Value::Null),
            c(1, st(vec![c(0, s("de")), c(1, Value::Null)])),
            c(2, Value::Null),
        ]),
    ] {
        launch(
            &mut t,
            cmd::LAUNCH_CONTENT,
            go(good),
            LauncherStatus::Success,
        );
    }
}

// LaunchURL: an https URL with its display string, branding and
// preferences reaches the player; a URL, or a branding image, that is not
// https, or a color not in CSS hex form, is refused.
// req: APP-6.7.5.3.1-010, APP-6.7.5.3.1-011, APP-6.7.5.3.1-012, APP-6.7.5.3.1-013, APP-6.7.5.3.1-014, APP-6.7.5.3.1-015, APP-6.7.5.3.1-016, APP-6.7.5.3.1-017, APP-6.7.5.3.1-018, APP-6.7.5.3.1-019, APP-6.7.5.3.1-020, APP-6.7.5.3.1-021, APP-6.7.5.3.1-022, APP-6.7.5.3.1-024, APP-6.7.7.1.5-003, APP-6.7.7.1.5-004, APP-6.7.7.1.5-006, APP-6.7.7.1.5-007, APP-6.7.7.1.5-008, APP-6.7.7.1.5-009, APP-6.7.7.1.5-010, APP-6.7.7.1.5-011
#[test]
fn launch_url() {
    let mut t = setup(Device::new().with_content_launcher(full()));
    let style = |img: &str, color: &str| {
        st(vec![
            c(0, s(img)),
            c(1, s(color)),
            c(
                2,
                st(vec![
                    c(0, Value::F64(50.0)),
                    c(1, Value::F64(10.0)),
                    c(2, u(1)),
                ]),
            ),
        ])
    };
    let branding = |img: &str, color: &str| {
        let mut f = vec![c(0, s("Acme"))];
        for tag in 1..=5 {
            f.push(c(tag, style(img, color)));
        }
        st(f)
    };
    let ok = branding("https://acme.example/logo.png", "#76DE1980");
    let (fields, resp) = launch(
        &mut t,
        cmd::LAUNCH_URL,
        vec![
            c(0, s("HTTPS://media.example/v.mpd")),
            c(1, s("Holiday video")),
            c(2, ok.clone()),
            c(3, prefs(Value::Null, Value::Null)),
        ],
        LauncherStatus::Success,
    );
    assert_eq!(get(&fields, 2), Some(&ok));
    assert_eq!(get(&resp, 0), Some(&u(0)));
    let (_, resp) = launch(
        &mut t,
        cmd::LAUNCH_URL,
        vec![c(0, s("https://media.example/v.mpd"))],
        LauncherStatus::AuthFailed,
    );
    assert_eq!(get(&resp, 0), Some(&u(2)));
    let url = |u: &str| vec![c(0, s(u))];
    assert_eq!(
        refused(&mut t, cmd::LAUNCH_URL, url("http://media.example/v")),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        refused(&mut t, cmd::LAUNCH_URL, url("https://")),
        Status::CONSTRAINT_ERROR
    );
    for (img, color) in [
        ("http://acme.example/logo.png", "#76DE19"),
        ("https://acme.example/logo.png", "76DE19Z"),
        ("https://acme.example/logo.png", "#76DE1G"),
        ("https://acme.example/logo.png", "#76DE1"),
    ] {
        let f = vec![
            c(0, s("https://media.example/v")),
            c(2, branding(img, color)),
        ];
        assert_eq!(
            refused(&mut t, cmd::LAUNCH_URL, f),
            Status::CONSTRAINT_ERROR,
            "{img} {color}"
        );
    }
}
