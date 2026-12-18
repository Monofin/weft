//! Media Playback (App 6.10) on a video player endpoint, end to end.

mod media_common;
mod support;

use std::time::{Duration, UNIX_EPOCH};

use media_common::*;
use weft_im::Status;
use weft_node::app::media::{Playback, Request};
use weft_node::app::media_playback::{
    self as mp, PlaybackState, attr, cmd, event, feature, playback_status, state,
};
use weft_node::app::{Device, Effect};
use weft_tlv::{Element, Value};

const ALL: u32 = feature::AS | feature::VS | feature::TT | feature::AT | feature::AA;

fn device(c: mp::Config) -> Device {
    Device::new()
        .with_on_off(on_off())
        .with_media_playback(c)
        .with_keypad_input(Default::default())
}

fn none() -> Value {
    fields(vec![])
}

/// A PlaybackResponse's status and data, or the status sent instead.
fn playback(t: &mut T, command: u32, f: Value) -> Result<(u64, Option<Value>), Status> {
    let (id, f) = t.response(mp::ID, command, f, cmd::PLAYBACK_RESPONSE)?;
    assert_eq!(id, cmd::PLAYBACK_RESPONSE);
    let Some(Value::Unsigned(s)) = get(&f, 0) else {
        panic!()
    };
    Ok((*s, get(&f, 1).cloned()))
}

const OK: Result<(u64, Option<Value>), Status> = Ok((0, None));

fn list(l: Vec<Value>) -> Value {
    Value::Array(l.into_iter().map(Element::anonymous).collect())
}

fn ids(v: Value) -> Vec<u64> {
    match v {
        Value::Array(e) => e
            .into_iter()
            .map(|e| match e.value {
                Value::Unsigned(n) => n,
                _ => panic!(),
            })
            .collect(),
        _ => panic!(),
    }
}

/// The Matter epoch in Unix seconds.
const EPOCH: u64 = 946_684_800;
/// A UTC time, in Unix seconds, for the wall clock.
const UNIX_NOW: u64 = 1_800_000_000;
/// The same in microseconds since the Matter epoch.
const NOW_US: u64 = (UNIX_NOW - EPOCH) * 1_000_000;

fn set_clock(t: &mut T) {
    let now = t.w.now;
    let utc = UNIX_EPOCH + Duration::from_secs(UNIX_NOW);
    t.w.node.set_wall_clock(Some((utc, 0)), now).unwrap();
}

fn position(at: u64, p: Option<u64>) -> Value {
    fields(vec![(0, u(at)), (1, p.map_or(Value::Null, u))])
}

// The revision, features and commands; Play, Pause and Stop set the state
// and are handed to the thing, each answered with PlaybackResponse; the
// optional commands go to the thing as they are, and are absent when not
// served.
// req: APP-6.10.1-001, APP-6.10.4-001, APP-6.10.6.1-001, APP-6.10.7.1-001, APP-6.10.7.2-001, APP-6.10.7.3-001, APP-6.10.7.4-001, APP-6.10.7.5-001, APP-6.10.7.6-001, APP-6.10.7.7.1-008, APP-6.10.7.7.1-013, APP-6.10.7.7.1-022, APP-6.10.7.7.1-023, APP-6.10.7.7.1-024, DEV-10.1.6.3-001
#[test]
fn basic_playback() {
    let mut t = setup(device(mp::Config::new(0)));
    let n = t.n;
    assert_eq!(t.rd(mp::ID, CLUSTER_REVISION), u(2));
    assert_eq!(t.rd(mp::ID, FEATURE_MAP), u(0));
    assert_eq!(
        ids(t.rd(mp::ID, ACCEPTED_COMMANDS)),
        vec![0, 1, 2, 3, 4, 5, 8, 9]
    );
    assert_eq!(ids(t.rd(mp::ID, GENERATED_COMMANDS)), vec![0x0A]);
    assert_eq!(ids(t.rd(mp::ID, ATTRIBUTE_LIST))[0], 0);
    assert_eq!(
        t.try_rd(mp::ID, attr::PLAYBACK_SPEED),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    assert_eq!(t.rd(mp::ID, attr::CURRENT_STATE), u(2));
    for (c, st) in [
        (cmd::PLAY, state::PLAYING),
        (cmd::PAUSE, state::PAUSED),
        (cmd::STOP, state::NOT_PLAYING),
    ] {
        assert_eq!(playback(&mut t, c, none()), OK);
        assert_eq!(t.rd(mp::ID, attr::CURRENT_STATE), u(st.into()));
    }
    for c in [cmd::START_OVER, cmd::PREVIOUS, cmd::NEXT] {
        assert_eq!(playback(&mut t, c, none()), OK);
    }
    let d = fields(vec![(0, u(30_000))]);
    assert_eq!(playback(&mut t, cmd::SKIP_FORWARD, d.clone()), OK);
    assert_eq!(playback(&mut t, cmd::SKIP_BACKWARD, d), OK);
    let got: Vec<_> = t.requests().into_iter().map(|(_, r)| r).collect();
    assert_eq!(
        got,
        [
            Playback::Play,
            Playback::Pause,
            Playback::Stop,
            Playback::StartOver,
            Playback::Previous,
            Playback::Next,
            Playback::SkipForward(30_000),
            Playback::SkipBackward(30_000),
        ]
        .into_iter()
        .map(Request::Playback)
        .collect::<Vec<_>>()
    );
    assert_eq!(got.len(), 8);
    let _ = n;
    // Without the optional commands, or the features' commands.
    let mut c = mp::Config::new(0);
    c.commands = vec![cmd::NEXT];
    let mut t = setup(device(c));
    assert_eq!(ids(t.rd(mp::ID, ACCEPTED_COMMANDS)), vec![0, 1, 2, 5]);
    assert_eq!(
        playback(&mut t, cmd::SEEK, fields(vec![(0, u(0))])),
        Err(Status::UNSUPPORTED_COMMAND)
    );
}

// AdvancedSeek: the state as the thing reports it, held to the rules: no
// zero Duration, a position within the media and not beyond now for live
// media, no speed unless playing (a state other than Playing sets it to
// 0). StateChanged follows each change, with 0 for null values.
// req: APP-6.10.4-001, APP-6.10.5.4.1-001, APP-6.10.5.4.2-001, APP-6.10.5.4.2-002, APP-6.10.5.4.2-003, APP-6.10.5.4.2-004, APP-6.10.6.1-001, APP-6.10.6.1-002, APP-6.10.6.2-001, APP-6.10.6.3-001, APP-6.10.6.3-002, APP-6.10.6.4-001, APP-6.10.6.5-001, APP-6.10.6.5-002, APP-6.10.6.5-003, APP-6.10.6.5-004, APP-6.10.6.5-005, APP-6.10.6.5-006, APP-6.10.6.5-007, APP-6.10.6.5-008, APP-6.10.8.1-001, APP-6.10.8.1-002, APP-6.10.8.1.1-001, APP-6.10.8.1.2-001, APP-6.10.8.1.2-002, APP-6.10.8.1.3-001, APP-6.10.8.1.3-002, APP-6.10.8.1.4-001, APP-6.10.8.1.4-002, APP-6.10.8.1.5-001, APP-6.10.8.1.6-001, APP-6.10.8.1.6-002, APP-6.10.8.1.7-001, APP-6.10.8.1.7-002, CORE-9.12.4.2-001
#[test]
fn reported_state() {
    let mut t = setup(device(mp::Config::new(feature::AS)).following_reports());
    set_clock(&mut t);
    t.subscribe_events(mp::ID);
    for a in [
        attr::START_TIME,
        attr::DURATION,
        attr::SAMPLED_POSITION,
        attr::SEEK_RANGE_END,
        attr::SEEK_RANGE_START,
    ] {
        assert_eq!(t.rd(mp::ID, a), Value::Null);
    }
    assert_eq!(t.rd(mp::ID, attr::PLAYBACK_SPEED), Value::F32(0.0));
    let null_event = |st: u64, speed: f32| {
        fields(vec![
            (0, u(st)),
            (1, u(0)),
            (2, u(0)),
            (3, position(0, None)),
            (4, Value::F32(speed)),
            (5, u(0)),
            (6, u(0)),
        ])
    };
    // No speed while not playing.
    assert!(!t.report(mp::ID, attr::PLAYBACK_SPEED, Value::F32(1.0)));
    assert!(t.report(mp::ID, attr::CURRENT_STATE, u(0)));
    assert_eq!(t.events(), vec![(event::STATE_CHANGED, null_event(0, 0.0))]);
    assert!(t.report(mp::ID, attr::PLAYBACK_SPEED, Value::F32(2.0)));
    assert_eq!(t.events(), vec![(event::STATE_CHANGED, null_event(0, 2.0))]);
    // Pausing sets the speed to 0, in one event.
    assert!(t.report(mp::ID, attr::CURRENT_STATE, u(1)));
    assert_eq!(t.rd(mp::ID, attr::PLAYBACK_SPEED), Value::F32(0.0));
    assert_eq!(t.events(), vec![(event::STATE_CHANGED, null_event(1, 0.0))]);
    // Duration is never 0; a position beyond it is refused.
    assert!(!t.report(mp::ID, attr::DURATION, u(0)));
    assert!(t.report(mp::ID, attr::DURATION, u(60_000)));
    assert!(!t.report(
        mp::ID,
        attr::SAMPLED_POSITION,
        position(NOW_US, Some(60_001))
    ));
    assert!(t.report(
        mp::ID,
        attr::SAMPLED_POSITION,
        position(NOW_US, Some(60_000))
    ));
    assert!(t.report(mp::ID, attr::SAMPLED_POSITION, position(NOW_US, None)));
    assert_eq!(t.rd(mp::ID, attr::SAMPLED_POSITION), position(NOW_US, None));
    t.events();
    // Live media that started ten seconds ago: no position beyond now.
    assert!(t.report(mp::ID, attr::DURATION, Value::Null));
    assert!(t.report(mp::ID, attr::START_TIME, u(NOW_US - 10_000_000)));
    assert!(!t.report(
        mp::ID,
        attr::SAMPLED_POSITION,
        position(NOW_US, Some(10_500))
    ));
    assert!(t.report(
        mp::ID,
        attr::SAMPLED_POSITION,
        position(NOW_US, Some(9_000))
    ));
    assert!(t.report(mp::ID, attr::SEEK_RANGE_START, u(1_000)));
    assert_eq!(t.rd(mp::ID, attr::START_TIME), u(NOW_US - 10_000_000));
    assert_eq!(t.rd(mp::ID, attr::SEEK_RANGE_START), u(1_000));
    let last = t.events().pop().unwrap();
    assert_eq!(
        last,
        (
            event::STATE_CHANGED,
            fields(vec![
                (0, u(1)),
                (1, u(NOW_US - 10_000_000)),
                (2, u(0)),
                (3, position(NOW_US, Some(9_000))),
                (4, Value::F32(0.0)),
                (5, u(0)),
                (6, u(1_000)),
            ])
        )
    );
    // The same value again changes nothing and raises nothing.
    assert!(t.report(mp::ID, attr::SEEK_RANGE_START, u(1_000)));
    assert!(t.events().is_empty());
    assert!(!t.report(mp::ID, attr::CURRENT_STATE, u(4)));
}

// Seek within the seek range goes to the thing; outside it the node
// answers SeekOutOfRange and nothing moves. A null start allows no seek
// back, a null end no seek forward, except up to now for live media.
// req: APP-6.10.6.6-001, APP-6.10.6.6-002, APP-6.10.6.7-001, APP-6.10.6.7-002, APP-6.10.6.7-003, APP-6.10.7.7.1-018, APP-6.10.7.7.1-019, APP-6.10.7.7.1-021, APP-6.10.6.4-002
#[test]
fn seek() {
    let s = PlaybackState {
        current: state::PAUSED,
        duration: Some(100_000),
        sampled: Some(mp::Position {
            updated_at: NOW_US,
            position: Some(20_000),
        }),
        seek_start: Some(5_000),
        seek_end: Some(90_000),
        ..Default::default()
    };
    let mut c = mp::Config::new(feature::AS);
    c.state = s;
    let mut t = setup(device(c));
    set_clock(&mut t);
    let to = |p| fields(vec![(0, u(p))]);
    let out = Ok((u64::from(playback_status::SEEK_OUT_OF_RANGE), None));
    assert_eq!(playback(&mut t, cmd::SEEK, to(4_999)), out);
    assert_eq!(playback(&mut t, cmd::SEEK, to(90_001)), out);
    assert!(t.requests().is_empty());
    assert_eq!(playback(&mut t, cmd::SEEK, to(5_000)), OK);
    assert_eq!(playback(&mut t, cmd::SEEK, to(90_000)), OK);
    assert_eq!(
        t.requests().into_iter().map(|(_, r)| r).collect::<Vec<_>>(),
        vec![
            Request::Playback(Playback::Seek(5_000)),
            Request::Playback(Playback::Seek(90_000))
        ]
    );
    // The node moved the sampled position itself, at the time of the
    // seek.
    assert_eq!(
        t.rd(mp::ID, attr::SAMPLED_POSITION),
        position(NOW_US, Some(90_000))
    );
    // No seeking back or forward at all.
    assert!(t.report(mp::ID, attr::SEEK_RANGE_START, Value::Null));
    assert!(t.report(mp::ID, attr::SEEK_RANGE_END, Value::Null));
    assert_eq!(playback(&mut t, cmd::SEEK, to(89_999)), out);
    assert_eq!(playback(&mut t, cmd::SEEK, to(90_001)), out);
    assert_eq!(playback(&mut t, cmd::SEEK, to(90_000)), OK);
    // Live media from 50 s ago: forward up to now.
    assert!(t.report(mp::ID, attr::DURATION, Value::Null));
    assert!(t.report(mp::ID, attr::START_TIME, u(NOW_US - 50_000_000)));
    assert!(t.report(
        mp::ID,
        attr::SAMPLED_POSITION,
        position(NOW_US, Some(10_000))
    ));
    assert_eq!(playback(&mut t, cmd::SEEK, to(50_000)), OK);
    assert_eq!(playback(&mut t, cmd::SEEK, to(50_001)), out);
}

// VariableSpeed: FastForward and Rewind go to the thing with
// AudioAdvanceUnmuted when AA; the thing answers when it cannot go faster
// or not now. Following its thing, a command changes nothing until the
// thing reports.
// req: APP-6.10.4.5-001, APP-6.10.7.7-001, APP-6.10.7.7-002, APP-6.10.7.7-003, APP-6.10.7.7-004, APP-6.10.7.7-005, APP-6.10.7.7.1-001, APP-6.10.7.7.1-002, APP-6.10.7.7.1-003, APP-6.10.7.7.1-004, APP-6.10.7.7.1-005, APP-6.10.7.7.1-006, APP-6.10.7.7.1-007, APP-6.10.7.7.1-025, APP-6.10.7.1-002
#[test]
fn variable_speed() {
    let w = support::wire::World::new(weft_onboarding::CommissioningFlow::Standard);
    assert!(w.node.device(device(mp::Config::new(feature::AA))).is_err());
    let mut t =
        setup(device(mp::Config::new(feature::AS | feature::VS | feature::AA)).following_reports());
    assert_eq!(
        ids(t.rd(mp::ID, ACCEPTED_COMMANDS)),
        vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0x0B]
    );
    for (c, answer, req) in [
        (
            cmd::FAST_FORWARD,
            None,
            Playback::FastForward {
                audio_unmuted: Some(true),
            },
        ),
        (
            cmd::FAST_FORWARD,
            Some((playback_status::SPEED_OUT_OF_RANGE, None)),
            Playback::FastForward {
                audio_unmuted: Some(true),
            },
        ),
        (
            cmd::REWIND,
            Some((playback_status::NOT_ALLOWED, Some("advert"))),
            Playback::Rewind {
                audio_unmuted: Some(true),
            },
        ),
        (cmd::PLAY, None, Playback::Play),
    ] {
        let f = if c == cmd::PLAY {
            none()
        } else {
            fields(vec![(0, Value::Bool(true))])
        };
        let (i, cmds) = t.start(mp::ID, c, f, Some(cmd::PLAYBACK_RESPONSE));
        assert_eq!(
            cmds[0].1.effects,
            vec![Effect::Media(Request::Playback(req))]
        );
        // Nothing changes before the thing reports.
        assert_eq!(t.rd(mp::ID, attr::CURRENT_STATE), u(2));
        match answer {
            None => t.complete(cmds[0].1.ticket),
            Some((st, data)) => t.complete_with(cmds[0].1.ticket, mp::response_fields(st, data)),
        }
        let r = t.answer(i).expect("answered");
        let (_, f) = support::response(&r).unwrap();
        let (st, data) = answer.unwrap_or((0, None));
        assert_eq!(get(&f, 0), Some(&u(st.into())));
        assert_eq!(get(&f, 1), data.map(s).as_ref());
    }
    // The thing reports it plays at normal speed after Play.
    assert!(t.report(mp::ID, attr::CURRENT_STATE, u(0)));
    assert!(t.report(mp::ID, attr::PLAYBACK_SPEED, Value::F32(1.0)));
    assert_eq!(t.rd(mp::ID, attr::PLAYBACK_SPEED), Value::F32(1.0));
}

fn track(id: &str, lang: &str, chars: Option<Vec<u64>>, name: Option<&str>) -> Value {
    let chars = chars.map_or(Value::Null, |c| list(c.into_iter().map(u).collect()));
    fields(vec![
        (0, s(id)),
        (
            1,
            fields(vec![
                (0, s(lang)),
                (1, chars),
                (2, name.map_or(Value::Null, s)),
            ]),
        ),
    ])
}

// Audio and text tracks: the catalog and the active track as the thing
// reports them; activating a track of the catalog, with the audio output
// to play it on, or none when the media has no such track or none plays.
// req: APP-6.10.5.4.2-005, APP-6.10.5.4.2-006, APP-6.10.5.4.2-007, APP-6.10.5.4.2-008, APP-6.10.6.8-001, APP-6.10.6.8-002, APP-6.10.6.9-001, APP-6.10.6.9-002, APP-6.10.6.10-001, APP-6.10.6.10-002, APP-6.10.6.11-001, APP-6.10.6.11-002, APP-6.10.7.7.1-026, APP-6.10.7.7.1-027, APP-6.10.7.7.1-028, APP-6.10.7.7.1-029, APP-6.10.7.7.1-030, APP-6.10.7.7.1-031, APP-6.10.7.7.1-032, APP-6.10.7.7.1-033
#[test]
fn tracks() {
    let mut t = setup(device(mp::Config::new(feature::AT | feature::TT)));
    let n = t.n;
    for a in [
        attr::ACTIVE_AUDIO_TRACK,
        attr::AVAILABLE_AUDIO_TRACKS,
        attr::ACTIVE_TEXT_TRACK,
        attr::AVAILABLE_TEXT_TRACKS,
    ] {
        assert_eq!(t.rd(mp::ID, a), Value::Null);
    }
    let en = track("a1", "en", Some(vec![4, 5]), Some("English"));
    let fr = track("a2", "fr-CA", None, None);
    let audio = list(vec![en.clone(), fr.clone()]);
    assert!(t.report(mp::ID, attr::AVAILABLE_AUDIO_TRACKS, audio.clone()));
    assert_eq!(t.rd(mp::ID, attr::AVAILABLE_AUDIO_TRACKS), audio);
    assert!(t.report(mp::ID, attr::ACTIVE_AUDIO_TRACK, en.clone()));
    assert_eq!(t.rd(mp::ID, attr::ACTIVE_AUDIO_TRACK), en);
    // An ID twice, one too long, or an unknown characteristic.
    assert!(!t.report(
        mp::ID,
        attr::AVAILABLE_AUDIO_TRACKS,
        list(vec![en.clone(), en.clone()])
    ));
    let long = track(&"i".repeat(33), "en", None, None);
    assert!(!t.report(mp::ID, attr::AVAILABLE_AUDIO_TRACKS, list(vec![long])));
    let odd = track("a3", "en", Some(vec![18]), None);
    assert!(!t.report(mp::ID, attr::ACTIVE_AUDIO_TRACK, odd));
    let subs = track("t1", "en", Some(vec![8]), Some("Subtitles"));
    assert!(t.report(
        mp::ID,
        attr::AVAILABLE_TEXT_TRACKS,
        list(vec![subs.clone()])
    ));
    // Nothing plays: no track can be activated.
    let act = |id: &str| fields(vec![(0, s(id))]);
    assert_eq!(
        t.status(mp::ID, cmd::ACTIVATE_AUDIO_TRACK, act("a2")),
        Status::INVALID_COMMAND
    );
    assert!(t.report(mp::ID, attr::CURRENT_STATE, u(0)));
    assert_eq!(
        t.status(mp::ID, cmd::ACTIVATE_AUDIO_TRACK, act("a9")),
        Status::INVALID_COMMAND
    );
    // AudioOutputIndex is mandatory wherever the command is (AT).
    assert_eq!(
        t.status(mp::ID, cmd::ACTIVATE_AUDIO_TRACK, act("a2")),
        Status::INVALID_COMMAND
    );
    let f = fields(vec![(0, s("a2")), (1, u(3))]);
    assert_eq!(
        t.status(mp::ID, cmd::ACTIVATE_AUDIO_TRACK, f),
        Status::SUCCESS
    );
    assert_eq!(t.rd(mp::ID, attr::ACTIVE_AUDIO_TRACK), fr);
    let f = fields(vec![(0, s("a1")), (1, Value::Null)]);
    assert_eq!(
        t.status(mp::ID, cmd::ACTIVATE_AUDIO_TRACK, f),
        Status::SUCCESS
    );
    // The audio catalog is not the text one.
    assert_eq!(
        t.status(mp::ID, cmd::ACTIVATE_TEXT_TRACK, act("a1")),
        Status::INVALID_COMMAND
    );
    assert_eq!(
        t.status(mp::ID, cmd::ACTIVATE_TEXT_TRACK, act("t1")),
        Status::SUCCESS
    );
    assert_eq!(t.rd(mp::ID, attr::ACTIVE_TEXT_TRACK), subs);
    assert_eq!(
        t.status(mp::ID, cmd::DEACTIVATE_TEXT_TRACK, none()),
        Status::SUCCESS
    );
    assert_eq!(t.rd(mp::ID, attr::ACTIVE_TEXT_TRACK), Value::Null);
    let got: Vec<_> = t.requests().into_iter().map(|(_, r)| r).collect();
    assert_eq!(
        got,
        vec![
            Request::Playback(Playback::ActivateAudioTrack {
                track: "a2".into(),
                output: Some(Some(3))
            }),
            Request::Playback(Playback::ActivateAudioTrack {
                track: "a1".into(),
                output: Some(None)
            }),
            Request::Playback(Playback::ActivateTextTrack { track: "t1".into() }),
            Request::Playback(Playback::DeactivateTextTrack),
        ]
    );
    let _ = n;
}

// The thing raises StateChanged itself to add its data and whether audio
// plays while advancing; the node fills in the attributes.
// req: APP-6.10.8.1-001, APP-6.10.8.1.8-001, APP-6.10.8.1.9-001
#[test]
fn state_changed_with_data() {
    let mut t = setup(device(mp::Config::new(ALL)).following_reports());
    t.subscribe_events(mp::ID);
    assert!(t.report_event(
        mp::ID,
        event::STATE_CHANGED,
        fields(vec![(7, Value::Bytes(vec![9])), (8, Value::Bool(true))])
    ));
    let (id, f) = t.events().pop().unwrap();
    assert_eq!(id, event::STATE_CHANGED);
    assert_eq!(get(&f, 0), Some(&u(2)));
    assert_eq!(get(&f, 7), Some(&Value::Bytes(vec![9])));
    assert_eq!(get(&f, 8), Some(&Value::Bool(true)));
    // The flag stays until the thing says otherwise.
    assert!(t.report(mp::ID, attr::CURRENT_STATE, u(0)));
    let (_, f) = t.events().pop().unwrap();
    assert_eq!(get(&f, 7), None);
    assert_eq!(get(&f, 8), Some(&Value::Bool(true)));
    assert!(!t.report_event(
        mp::ID,
        event::STATE_CHANGED,
        fields(vec![(7, Value::Bytes(vec![0; 901]))])
    ));
    // Without the event, the thing cannot raise it.
    let mut c = mp::Config::new(feature::AS);
    c.state_changed = false;
    let mut t = setup(device(c));
    assert_eq!(playback(&mut t, cmd::PLAY, none()), OK);
    assert!(!t.report_event(mp::ID, event::STATE_CHANGED, none()));
}

// Skipping on a device that does not follow its thing: the position moves
// by the given time, no further than the seek range allows, and is sampled
// at the time of the skip.
// req: APP-6.10.7.7.1-008, APP-6.10.7.7.1-009, APP-6.10.7.7.1-011, APP-6.10.7.7.1-012, APP-6.10.7.7.1-013, APP-6.10.7.7.1-014, APP-6.10.7.7.1-016, APP-6.10.7.7.1-017, APP-6.10.6.4-002
#[test]
fn skip() {
    let s = PlaybackState {
        current: state::PAUSED,
        duration: Some(100_000),
        sampled: Some(mp::Position {
            updated_at: NOW_US,
            position: Some(20_000),
        }),
        seek_start: Some(5_000),
        seek_end: Some(90_000),
        ..Default::default()
    };
    let mut c = mp::Config::new(feature::AS);
    c.state = s;
    let mut t = setup(device(c));
    set_clock(&mut t);
    t.subscribe_events(mp::ID);
    let by = |ms| fields(vec![(0, u(ms))]);
    assert_eq!(playback(&mut t, cmd::SKIP_FORWARD, by(30_000)), OK);
    assert_eq!(
        t.rd(mp::ID, attr::SAMPLED_POSITION),
        position(NOW_US, Some(50_000))
    );
    assert_eq!(t.events().len(), 1);
    assert_eq!(playback(&mut t, cmd::SKIP_FORWARD, by(60_000)), OK);
    assert_eq!(
        t.rd(mp::ID, attr::SAMPLED_POSITION),
        position(NOW_US, Some(90_000))
    );
    t.w.advance(Duration::from_secs(2));
    assert_eq!(playback(&mut t, cmd::SKIP_BACKWARD, by(100_000)), OK);
    assert_eq!(
        t.rd(mp::ID, attr::SAMPLED_POSITION),
        position(NOW_US + 2_000_000, Some(5_000))
    );
    assert_eq!(
        t.requests().into_iter().map(|(_, r)| r).collect::<Vec<_>>(),
        vec![
            Request::Playback(Playback::SkipForward(30_000)),
            Request::Playback(Playback::SkipForward(60_000)),
            Request::Playback(Playback::SkipBackward(100_000)),
        ]
    );
}

// On a device that does not follow its thing, FastForward and Rewind are
// carried out by the node: the media plays, at the first fast speed when
// it was not already going that way and at the next one when it was; past
// the fastest the answer is SpeedOutOfRange and nothing changes, and a
// player with no fast speeds answers NotAllowed. With AA the command's
// AudioAdvanceUnmuted shows in StateChanged.
// req: APP-6.10.6.1-002, APP-6.10.6.5-002, APP-6.10.7.7-001, APP-6.10.7.7-002, APP-6.10.7.7-003, APP-6.10.7.7-004, APP-6.10.7.7-005, APP-6.10.7.7.1-002, APP-6.10.7.7.1-003, APP-6.10.7.7.1-004, APP-6.10.7.7.1-005, APP-6.10.7.7.1-006, APP-6.10.7.1-002, APP-6.10.8.1.9-001
#[test]
fn local_fast_forward_and_rewind() {
    let mut t = setup(device(mp::Config::new(
        feature::AS | feature::VS | feature::AA,
    )));
    t.subscribe_events(mp::ID);
    let speed = |t: &mut T| t.rd(mp::ID, attr::PLAYBACK_SPEED);
    let unmuted = |b: bool| fields(vec![(0, Value::Bool(b))]);
    // From not playing, forward at the first speed, then faster.
    assert_eq!(playback(&mut t, cmd::FAST_FORWARD, unmuted(true)), OK);
    assert_eq!(t.rd(mp::ID, attr::CURRENT_STATE), u(state::PLAYING.into()));
    assert_eq!(speed(&mut t), Value::F32(2.0));
    let ev = t.events();
    assert_eq!(ev.len(), 1);
    assert_eq!(get(&ev[0].1, 0), Some(&u(0)));
    assert_eq!(get(&ev[0].1, 4), Some(&Value::F32(2.0)));
    assert_eq!(get(&ev[0].1, 8), Some(&Value::Bool(true)));
    for v in [4.0, 8.0, 16.0, 32.0] {
        assert_eq!(playback(&mut t, cmd::FAST_FORWARD, unmuted(false)), OK);
        assert_eq!(speed(&mut t), Value::F32(v));
    }
    let ev = t.events();
    assert_eq!(get(&ev[ev.len() - 1].1, 8), Some(&Value::Bool(false)));
    // The fastest already: refused, nothing changes.
    assert_eq!(
        playback(&mut t, cmd::FAST_FORWARD, unmuted(false)),
        Ok((playback_status::SPEED_OUT_OF_RANGE.into(), None))
    );
    assert_eq!(speed(&mut t), Value::F32(32.0));
    assert!(t.events().is_empty());
    // Rewind turns the other way, at the first speed, then faster.
    assert_eq!(playback(&mut t, cmd::REWIND, unmuted(false)), OK);
    assert_eq!(speed(&mut t), Value::F32(-2.0));
    assert_eq!(playback(&mut t, cmd::REWIND, unmuted(false)), OK);
    assert_eq!(speed(&mut t), Value::F32(-4.0));
    // Play goes back to normal speed; from a pause Rewind plays backward.
    assert_eq!(playback(&mut t, cmd::PLAY, none()), OK);
    assert_eq!(speed(&mut t), Value::F32(1.0));
    assert_eq!(playback(&mut t, cmd::PAUSE, none()), OK);
    assert_eq!(speed(&mut t), Value::F32(0.0));
    assert_eq!(playback(&mut t, cmd::REWIND, unmuted(false)), OK);
    assert_eq!(t.rd(mp::ID, attr::CURRENT_STATE), u(state::PLAYING.into()));
    assert_eq!(speed(&mut t), Value::F32(-2.0));

    // Without AdvancedSeek there is no speed to read, but the steps hold.
    let mut c = mp::Config::new(feature::VS);
    c.fast_speeds = vec![2.0];
    let mut t = setup(device(c));
    assert_eq!(playback(&mut t, cmd::FAST_FORWARD, none()), OK);
    assert_eq!(t.rd(mp::ID, attr::CURRENT_STATE), u(state::PLAYING.into()));
    assert_eq!(
        playback(&mut t, cmd::FAST_FORWARD, none()),
        Ok((playback_status::SPEED_OUT_OF_RANGE.into(), None))
    );
    assert_eq!(playback(&mut t, cmd::REWIND, none()), OK);

    // A player that cannot change speed.
    let mut c = mp::Config::new(feature::AS | feature::VS);
    c.fast_speeds = vec![];
    let mut t = setup(device(c));
    assert_eq!(
        playback(&mut t, cmd::REWIND, none()),
        Ok((playback_status::NOT_ALLOWED.into(), None))
    );
    assert_eq!(
        t.rd(mp::ID, attr::CURRENT_STATE),
        u(state::NOT_PLAYING.into())
    );
    // Fast speeds must climb.
    let mut c = mp::Config::new(feature::VS);
    c.fast_speeds = vec![4.0, 2.0];
    let w = support::wire::World::new(weft_onboarding::CommissioningFlow::Standard);
    assert!(w.node.device(device(c)).is_err());
}
