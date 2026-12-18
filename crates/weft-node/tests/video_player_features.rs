//! The features of a video player and its speaker (DEV 10.1.6, 10.4)
//! carried by the clusters the Device Library names for them.

mod media_common;
mod support;

use media_common::*;
use weft_node::app::{Device, Effect};
use weft_node::app::{
    account_login as al, audio_output as ao, channel as ch, level as lvl, on_off as oo,
};

// A Basic Video Player changes channels with its Channel cluster and
// picks its audio output with its Audio Output cluster; the endpoint
// conforms with both.
// req: DEV-10.1.6.4-001, DEV-10.1.6.6-001
#[test]
fn channels_and_outputs_by_their_clusters() {
    let channels = vec![
        ch::ChannelInfo::number(1, 0).named("One"),
        ch::ChannelInfo::number(2, 0).named("Two"),
    ];
    let mut out = ao::Config::new(vec![
        ao::OutputInfo::new(1, ao::OutputType::Internal, "Speakers"),
        ao::OutputInfo::new(2, ao::OutputType::Hdmi, "Soundbar"),
    ]);
    out.current = 1;
    let d = player()
        .with_channel(ch::Config {
            current: Some(Some(channels[0].clone())),
            channels: Some(channels.clone()),
            lineup: None,
            guide: false,
            record: false,
        })
        .with_audio_output(out);
    let mut t = setup(d);
    let n = t.n;
    assert_eq!(
        t.response(
            ch::ID,
            ch::cmd::CHANGE_CHANNEL,
            fields(vec![(0, s("two"))]),
            ch::cmd::CHANGE_CHANNEL_RESPONSE
        )
        .map(|r| r.0),
        Ok(ch::cmd::CHANGE_CHANNEL_RESPONSE)
    );
    assert_eq!(
        t.rd(ch::ID, ch::attr::CURRENT_CHANNEL),
        channels[1].encode()
    );
    assert_eq!(
        t.status(ao::ID, ao::cmd::SELECT_OUTPUT, fields(vec![(0, u(2))])),
        weft_im::Status::SUCCESS
    );
    let effects = t.w.node.take_effects();
    assert!(effects.contains(&(n, Effect::Channel(ch::Action::Tune(channels[1].clone())))));
    assert!(effects.contains(&(n, Effect::AudioOutput(ao::Action::Select(2)))));
}

// A Casting Video Player with the Account Login cluster: the endpoint
// conforms, and GetSetupPIN reaches the app behind it.
// req: DEV-10.1.6.10-001
#[test]
fn account_login_by_its_cluster() {
    let d = player()
        .with_content_launcher(Default::default())
        .with_account_login(al::Config { logged_out: false });
    let mut t = setup_as(d, &[(CASTING_VIDEO_PLAYER, 2)], &[], &[]);
    let (a, c, n) = (t.a, t.c, t.n);
    t.w.start_invoke_timed_at(
        a,
        c,
        n,
        al::ID,
        al::cmd::GET_SETUP_PIN,
        fields(vec![(0, s("0123456789ABCDEF"))]),
        Some(al::cmd::GET_SETUP_PIN_RESPONSE),
    );
    let cmds = t.w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    assert_eq!(cmds[0].1.cluster, al::ID);
}

/// A speaker's volume: no coupling of the level to On/Off, so muting
/// leaves the volume as it is.
fn speaker(following: bool) -> T {
    let d = Device::new().with_on_off(on_off()).with_level(lvl::Config {
        features: 0,
        min: 0,
        max: 254,
        level: Some(120),
        transitions: false,
    });
    let d = if following { d.following_reports() } else { d };
    setup_as(d, &[(SPEAKER, 1)], &[], &[])
}

// On a Speaker, OnOff TRUE is the sound on and FALSE muted: Off asks the
// thing to mute, On to unmute, with the volume (CurrentLevel) kept; a
// speaker muted at the thing reports OnOff FALSE.
// req: DEV-10.4-002
#[test]
fn a_speaker_mutes_by_on_off() {
    let mut t = speaker(false);
    let n = t.n;
    assert_eq!(t.rd(oo::ID, oo::attr::ON_OFF), weft_tlv::Value::Bool(true));
    assert_eq!(
        t.status(oo::ID, oo::cmd::OFF, fields(vec![])),
        weft_im::Status::SUCCESS
    );
    assert_eq!(t.rd(oo::ID, oo::attr::ON_OFF), weft_tlv::Value::Bool(false));
    assert_eq!(t.rd(lvl::ID, lvl::attr::CURRENT_LEVEL), u(120));
    let effects = t.w.node.take_effects();
    assert!(effects.contains(&(
        n,
        Effect::OnOff {
            on: false,
            transition_ms: 0
        }
    )));
    assert_eq!(
        t.status(oo::ID, oo::cmd::ON, fields(vec![])),
        weft_im::Status::SUCCESS
    );
    assert_eq!(t.rd(oo::ID, oo::attr::ON_OFF), weft_tlv::Value::Bool(true));
    assert_eq!(t.rd(lvl::ID, lvl::attr::CURRENT_LEVEL), u(120));

    // Muted with the speaker's own button.
    let mut t = speaker(true);
    assert!(t.report(oo::ID, oo::attr::ON_OFF, weft_tlv::Value::Bool(false)));
    assert_eq!(t.rd(oo::ID, oo::attr::ON_OFF), weft_tlv::Value::Bool(false));
    assert_eq!(t.rd(lvl::ID, lvl::attr::CURRENT_LEVEL), u(120));
}
