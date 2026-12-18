//! Channel (App 6.6) on a video player endpoint, end to end.

mod media_harness;
mod support;

use media_harness::*;
use weft_im::*;
use weft_node::app::channel::{
    self as ch, Action, ChangeStatus, ChannelInfo, ChannelType, Config, LineupInfo, PageToken,
    Program, SeriesInfo, attr, change_channel_response, cmd, feature, program_guide_response,
    recording,
};
use weft_node::app::content_launcher::AdditionalInfo;
use weft_node::app::{Device, Effect};
use weft_tlv::Value;

fn lineup() -> Vec<ChannelInfo> {
    let mut pbs = ChannelInfo::number(13, 1).named("Public");
    pbs.call_sign = Some("PBS".into());
    pbs.affiliate_call_sign = Some("KCTS".into());
    let mut news = ChannelInfo::number(200, 0).named("News");
    news.identifier = Some("kcts".into());
    news.channel_type = Some(ChannelType::Cable);
    let mut ott = ChannelInfo::number(0, 0).named("Stream");
    ott.identifier = Some("ott-1".into());
    ott.channel_type = Some(ChannelType::Ott);
    vec![
        pbs,
        news,
        ChannelInfo::number(201, 0).named("Sports"),
        ChannelInfo::number(305, 1).named("Sports"),
        ott,
    ]
}

fn listed() -> Config {
    Config {
        channels: Some(lineup()),
        current: Some(None),
        ..Config::default()
    }
}

fn tuned(t: &mut T) -> Vec<ChannelInfo> {
    t.effects()
        .into_iter()
        .filter_map(|e| match e {
            Effect::Channel(Action::Tune(c)) => Some(c),
            _ => None,
        })
        .collect()
}

fn change(t: &mut T, m: &str) -> (u64, Vec<ChannelInfo>) {
    let r = t.call_r(
        ch::ID,
        cmd::CHANGE_CHANNEL,
        cmd::CHANGE_CHANNEL_RESPONSE,
        vec![c(0, s(m))],
    );
    let (id, f) = support::response(&r).unwrap();
    assert_eq!(id, cmd::CHANGE_CHANNEL_RESPONSE);
    let Some(Value::Unsigned(st)) = get(&f, 0) else {
        panic!()
    };
    (*st, tuned(t))
}

fn current(t: &mut T) -> Option<(u16, u16)> {
    match t.rd(ch::ID, attr::CURRENT_CHANNEL) {
        Value::Null => None,
        v => {
            let c = ChannelInfo::decode(&v).unwrap();
            Some((c.major, c.minor))
        }
    }
}

// ChannelList: the channels with their numbers, names, call signs,
// identifiers and types; ChangeChannel matches its string without regard
// to case, by Identifier, then AffiliateCallSign, CallSign, Name and the
// number as Major.Minor, answering NoMatches or MultipleMatches when it
// cannot pick one; on success CurrentChannel moves and the thing tunes.
// req: APP-6.6.1-001, APP-6.6.4-001, APP-6.6.5.5.1-001, APP-6.6.5.5.1-002, APP-6.6.5.5.2-001, APP-6.6.5.5.2-002, APP-6.6.5.5.3-001, APP-6.6.5.5.4-001, APP-6.6.5.5.5-001, APP-6.6.5.5.6-001, APP-6.6.5.5.7-001, APP-6.6.6.1-001, APP-6.6.6.3-001, APP-6.6.6.3-002, APP-6.6.7.1-001, APP-6.6.7.1-002, APP-6.6.7.1-003, APP-6.6.7.1-004, APP-6.6.7.1.1-001, APP-6.6.7.1.1-002, APP-6.6.7.1.1-003
#[test]
fn change_channel_by_match() {
    let mut t = setup(Device::new().with_channel(listed()));
    assert_eq!(t.rd(ch::ID, CLUSTER_REVISION), u(2));
    assert_eq!(t.rd(ch::ID, FEATURE_MAP), u(feature::CHANNEL_LIST.into()));
    let Value::Array(l) = t.rd(ch::ID, attr::CHANNEL_LIST) else {
        panic!()
    };
    let read: Vec<_> = l
        .iter()
        .map(|e| ChannelInfo::decode(&e.value).unwrap())
        .collect();
    assert_eq!(read, lineup());
    assert_eq!(current(&mut t), None);

    // An identifier wins over an affiliate call sign of another channel.
    let (st, tu) = change(&mut t, "KCTS");
    assert_eq!(st, ChangeStatus::Success as u64);
    assert_eq!(tu[0].major, 200);
    assert_eq!(current(&mut t), Some((200, 0)));
    // Call sign, any case.
    let (st, tu) = change(&mut t, "pbs");
    assert_eq!((st, tu[0].major), (0, 13));
    // Number, Major.Minor, or the major alone for minor 0.
    assert_eq!(change(&mut t, "305.1").1[0].major, 305);
    assert_eq!(change(&mut t, "201").1[0].major, 201);
    assert_eq!(current(&mut t), Some((201, 0)));
    // Identifier of a channel with no number.
    assert_eq!(change(&mut t, "OTT-1").1[0].major, 0);
    // Two channels named alike.
    let (st, tu) = change(&mut t, "sports");
    assert_eq!(st, ChangeStatus::MultipleMatches as u64);
    assert!(tu.is_empty());
    let (st, tu) = change(&mut t, "Nothing");
    assert_eq!(st, ChangeStatus::NoMatches as u64);
    assert!(tu.is_empty());
    assert_eq!(current(&mut t), Some((0, 0)));
}

// ChangeChannelByNumber tunes to a listed channel by its numbers;
// SkipChannel steps through the list, wrapping round at either end.
// req: APP-6.6.7.1.1-005, APP-6.6.7.1.1-006, APP-6.6.7.1.1-007, APP-6.6.7.1.1-008, APP-6.6.7.1.1-009, APP-6.6.7.1.1-010
#[test]
fn by_number_and_skip() {
    let mut t = setup(Device::new().with_channel(Config {
        channels: Some(vec![
            ChannelInfo::number(100, 0),
            ChannelInfo::number(200, 0),
            ChannelInfo::number(201, 0),
            ChannelInfo::number(305, 1),
        ]),
        current: Some(Some(ChannelInfo::number(100, 0))),
        ..Config::default()
    }));
    let skip =
        |t: &mut T, n: i64| t.status(ch::ID, cmd::SKIP_CHANNEL, vec![c(0, Value::Signed(n))]);
    assert_eq!(skip(&mut t, 2), Status::SUCCESS);
    assert_eq!(current(&mut t), Some((201, 0)));
    assert_eq!(tuned(&mut t)[0].major, 201);
    assert_eq!(skip(&mut t, 3), Status::SUCCESS);
    assert_eq!(current(&mut t), Some((200, 0)));
    assert_eq!(skip(&mut t, -1), Status::SUCCESS);
    assert_eq!(current(&mut t), Some((100, 0)));
    assert_eq!(skip(&mut t, -1), Status::SUCCESS);
    assert_eq!(current(&mut t), Some((305, 1)));
    assert_eq!(skip(&mut t, -9), Status::SUCCESS);
    assert_eq!(current(&mut t), Some((201, 0)));

    let by = |t: &mut T, a: u64, b: u64| {
        t.status(
            ch::ID,
            cmd::CHANGE_CHANNEL_BY_NUMBER,
            vec![c(0, u(a)), c(1, u(b))],
        )
    };
    assert_eq!(by(&mut t, 305, 1), Status::SUCCESS);
    assert_eq!(current(&mut t), Some((305, 1)));
    assert_eq!(by(&mut t, 305, 2), Status::NOT_FOUND);
    assert_eq!(current(&mut t), Some((305, 1)));
    // The list is served, the lineup is not.
    assert!(t.listed(ch::ID, attr::CHANNEL_LIST));
    assert!(!t.listed(ch::ID, attr::LINEUP));
}

// Following the thing's reports, a channel change goes to the thing and
// waits; CurrentChannel moves only when the thing reports it, to a
// channel or to null.
// req: APP-6.6.6.3-002, APP-6.6.7.1-004
#[test]
fn following_the_thing() {
    let mut t = setup(Device::new().with_channel(listed()).following_reports());
    let i = t.ask(
        ch::ID,
        cmd::CHANGE_CHANNEL,
        cmd::CHANGE_CHANNEL_RESPONSE,
        vec![c(0, s("PBS"))],
    );
    let cmds = t.commands();
    assert_eq!(cmds.len(), 1);
    assert!(matches!(&cmds[0].effects[..], [Effect::Channel(Action::Tune(c))] if c.major == 13));
    assert_eq!(current(&mut t), None);
    t.complete(cmds[0].ticket, Ok(()));
    let (_, f) = support::response(&t.answer(i).unwrap()).unwrap();
    assert_eq!(get(&f, 0), Some(&u(0)));
    assert_eq!(current(&mut t), None);
    assert!(t.report(
        ch::ID,
        attr::CURRENT_CHANNEL,
        ChannelInfo::number(13, 1).encode()
    ));
    assert_eq!(current(&mut t), Some((13, 1)));
    assert!(t.report(ch::ID, attr::CURRENT_CHANNEL, Value::Null));
    assert_eq!(current(&mut t), None);
}

// LineupInfo without a list: the lineup reference (operator, lineup name,
// postal code, MSO type) and channel commands the thing matches and
// answers itself.
// req: APP-6.6.4-001, APP-6.6.5.5.7-003, APP-6.6.5.5.7-004, APP-6.6.5.5.7-005, APP-6.6.5.5.7-007, APP-6.6.5.5.7-009, APP-6.6.6.2-001, APP-6.6.7.1.1-004
#[test]
fn lineup_without_a_list() {
    let lineup = LineupInfo {
        operator_name: "Comcast".into(),
        lineup_name: Some("Comcast King County".into()),
        postal_code: Some("98052".into()),
        lineup_info_type: 0,
    };
    let mut t = setup(Device::new().with_channel(Config {
        lineup: Some(Some(lineup)),
        ..Config::default()
    }));
    assert_eq!(t.rd(ch::ID, FEATURE_MAP), u(feature::LINEUP_INFO.into()));
    let l = t.rd(ch::ID, attr::LINEUP);
    assert_eq!(get(&l, 0), Some(&s("Comcast")));
    assert_eq!(get(&l, 1), Some(&s("Comcast King County")));
    assert_eq!(get(&l, 2), Some(&s("98052")));
    assert_eq!(get(&l, 3), Some(&u(0)));
    assert!(t.report(ch::ID, attr::LINEUP, Value::Null));
    assert_eq!(t.rd(ch::ID, attr::LINEUP), Value::Null);
    assert!(!t.report(ch::ID, attr::LINEUP, st(vec![c(0, s("X")), c(3, u(1))])));

    let i = t.ask(
        ch::ID,
        cmd::CHANGE_CHANNEL,
        cmd::CHANGE_CHANNEL_RESPONSE,
        vec![c(0, s("PBS"))],
    );
    let cmds = t.commands();
    assert_eq!(cmds.len(), 1);
    t.complete_with(
        cmds[0].ticket,
        change_channel_response(ChangeStatus::MultipleMatches, Some("two")),
    );
    let (_, f) = support::response(&t.answer(i).unwrap()).unwrap();
    assert_eq!(get(&f, 0), Some(&u(1)));
    assert_eq!(get(&f, 1), Some(&s("two")));
    for (command, fields) in [
        (cmd::CHANGE_CHANNEL_BY_NUMBER, vec![c(0, u(4)), c(1, u(0))]),
        (cmd::SKIP_CHANNEL, vec![c(0, Value::Signed(-2))]),
    ] {
        let i = t.start(ch::ID, command, fields);
        let cmds = t.commands();
        assert_eq!(cmds[0].command, command);
        t.complete(cmds[0].ticket, Ok(()));
        assert_eq!(support::status(&t.answer(i).unwrap()), StatusIB::SUCCESS);
    }
    // Neither feature: no ChangeChannel.
    let mut t = setup(Device::new().with_channel(Config::default()));
    let r = t.call_r(
        ch::ID,
        cmd::CHANGE_CHANNEL,
        cmd::CHANGE_CHANNEL_RESPONSE,
        vec![c(0, s("A"))],
    );
    assert_eq!(support::status(&r).status, Status::UNSUPPORTED_COMMAND);
}

fn program() -> Program {
    Program {
        identifier: "p-1".into(),
        channel: ChannelInfo::number(13, 1),
        start: 1000,
        end: 4600,
        title: "News at Ten".into(),
        subtitle: Some("Late".into()),
        description: Some("The day".into()),
        audio_languages: Some(vec!["en-US".into()]),
        ratings: Some(vec!["TV-PG".into()]),
        thumbnail_url: Some("https://example.com/t.png".into()),
        poster_art_url: Some("https://example.com/p.png".into()),
        dvbi_url: Some("https://example.com/d".into()),
        release_date: Some("2024-01-02".into()),
        parental_guidance_text: Some("Mild".into()),
        recording_flag: Some(recording::SCHEDULED | recording::RECORD_SERIES),
        series_info: Some(Some(SeriesInfo {
            season: "3".into(),
            episode: "7".into(),
        })),
        categories: Some(vec![("News".into(), Some("Local".into()))]),
        cast: Some(vec![("A. Anchor".into(), "Host".into())]),
        external_ids: Some(vec![AdditionalInfo {
            name: "musicbrainz".into(),
            value: "ST1".into(),
        }]),
    }
}

// ElectronicGuide: GetProgramGuide with a window whose end is not after
// its start is INVALID_ACTION; otherwise its filters go to the thing,
// which answers with the programs and paging tokens. A program that
// breaks its constraints cannot be sent.
// req: APP-6.6.5.5.7-011, APP-6.6.5.5.7-013, APP-6.6.5.5.7-014, APP-6.6.5.5.7-015, APP-6.6.5.5.7-016, APP-6.6.5.5.7-017, APP-6.6.5.5.7-018, APP-6.6.5.5.7-020, APP-6.6.5.5.7-022, APP-6.6.5.5.7-024, APP-6.6.5.5.7-026, APP-6.6.5.5.7-027, APP-6.6.5.5.7-028, APP-6.6.5.5.7-029, APP-6.6.5.5.7-030, APP-6.6.5.5.7-031, APP-6.6.5.5.7-032, APP-6.6.5.5.7-033, APP-6.6.5.5.7-034, APP-6.6.5.5.7-035, APP-6.6.5.5.7-036, APP-6.6.5.5.7-038, APP-6.6.5.5.7-040, APP-6.6.5.5.7-042, APP-6.6.5.5.7-043, APP-6.6.5.5.7-044, APP-6.6.5.5.7-045, APP-6.6.5.5.7-046, APP-6.6.5.5.7-047, APP-6.6.5.5.7-048, APP-6.6.5.5.7-049, APP-6.6.5.5.7-050, APP-6.6.5.5.7-051, APP-6.6.5.5.7-052, APP-6.6.5.5.7-053, APP-6.6.7.1.1-011, APP-6.6.7.1.1-012, APP-6.6.7.1.1-013, APP-6.6.7.1.1-014, APP-6.6.7.1.1-015, APP-6.6.7.1.1-016, APP-6.6.7.1.1-017, APP-6.6.7.1.1-018, APP-6.6.7.1.1-019, APP-6.6.7.1.1-020, APP-6.6.7.1.1-021, APP-6.6.7.1.1-022, APP-6.6.7.1.1-023
#[test]
fn program_guide() {
    let mut t = setup(Device::new().with_channel(Config {
        channels: Some(lineup()),
        guide: true,
        record: true,
        ..Config::default()
    }));
    assert_eq!(
        t.rd(ch::ID, FEATURE_MAP),
        u((feature::CHANNEL_LIST | feature::ELECTRONIC_GUIDE | feature::RECORD_PROGRAM).into())
    );
    for (a, b) in [(50, 40), (50, 50)] {
        let r = t.call_r(
            ch::ID,
            cmd::GET_PROGRAM_GUIDE,
            cmd::PROGRAM_GUIDE_RESPONSE,
            vec![c(0, u(a)), c(1, u(b))],
        );
        assert_eq!(support::status(&r).status, Status::INVALID_ACTION);
    }
    assert!(t.commands().is_empty());
    let token = st(vec![c(0, u(10)), c(1, s("cursor-9"))]);
    let i = t.ask(
        ch::ID,
        cmd::GET_PROGRAM_GUIDE,
        cmd::PROGRAM_GUIDE_RESPONSE,
        vec![
            c(0, u(0)),
            c(1, u(86_400)),
            c(2, list(vec![ChannelInfo::number(13, 1).encode()])),
            c(3, token.clone()),
            c(5, u(recording::SCHEDULED.into())),
            c(6, list(vec![st(vec![c(0, s("dvb")), c(1, s("x"))])])),
            c(7, Value::Bytes(vec![1, 2])),
        ],
    );
    let cmds = t.commands();
    assert_eq!(cmds.len(), 1);
    assert_eq!(get(&cmds[0].fields, 3), Some(&token));
    // Constraints of the programs sent.
    let mut bad = program();
    bad.end = bad.start;
    assert!(bad.encode().is_none());
    let mut bad = program();
    bad.thumbnail_url = Some("http://example.com/t.png".into());
    assert!(bad.encode().is_none());
    for date in ["01-02", "24-01-02", "2024x"] {
        let mut bad = program();
        bad.release_date = Some(date.into());
        assert_eq!(bad.encode().is_none(), date != "2024x", "{date}");
    }
    let next = PageToken {
        limit: Some(10),
        after: Some("cursor-19".into()),
        before: None,
    };
    let rp = feature::CHANNEL_LIST | feature::ELECTRONIC_GUIDE | feature::RECORD_PROGRAM;
    let fields = program_guide_response(None, Some(Some(next)), &[program()], rp).unwrap();
    t.complete_with(cmds[0].ticket, fields);
    let (id, f) = support::response(&t.answer(i).unwrap()).unwrap();
    assert_eq!(id, cmd::PROGRAM_GUIDE_RESPONSE);
    let paging = get(&f, 0).unwrap();
    assert_eq!(get(paging, 0), None);
    assert_eq!(get(get(paging, 1).unwrap(), 1), Some(&s("cursor-19")));
    let Some(Value::Array(programs)) = get(&f, 1) else {
        panic!()
    };
    let p = &programs[0].value;
    assert_eq!(get(p, 0), Some(&s("p-1")));
    assert_eq!(get(p, 3), Some(&u(4600)));
    assert_eq!(get(p, 14), Some(&u(3)));
    assert_eq!(get(get(p, 15).unwrap(), 1), Some(&s("7")));
}

// RecordProgram and CancelRecordProgram (RecordProgram with
// ElectronicGuide) go to the thing with the program, whether to record
// the series, external IDs and data.
// req: APP-6.6.7.1.1-024, APP-6.6.7.1.1-025, APP-6.6.7.1.1-027, APP-6.6.7.1.1-028, APP-6.6.7.1.1-029, APP-6.6.7.1.1-030, APP-6.6.7.1.1-032, APP-6.6.7.1.1-033
#[test]
fn recording_programs() {
    let mut t = setup(Device::new().with_channel(Config {
        guide: true,
        record: true,
        ..Config::default()
    }));
    for command in [cmd::RECORD_PROGRAM, cmd::CANCEL_RECORD_PROGRAM] {
        let i = t.start(
            ch::ID,
            command,
            vec![
                c(0, s("p-1")),
                c(1, Value::Bool(true)),
                c(2, list(vec![st(vec![c(0, s("dvb")), c(1, s("x"))])])),
                c(3, Value::Bytes(vec![7])),
            ],
        );
        let cmds = t.commands();
        assert_eq!(cmds[0].command, command);
        assert_eq!(get(&cmds[0].fields, 1), Some(&Value::Bool(true)));
        t.complete(cmds[0].ticket, Ok(()));
        assert_eq!(support::status(&t.answer(i).unwrap()), StatusIB::SUCCESS);
        let r = t.call(
            ch::ID,
            command,
            vec![c(0, s(&"p".repeat(256))), c(1, Value::Bool(false))],
        );
        assert_eq!(support::status(&r).status, Status::CONSTRAINT_ERROR);
    }
    // Without the guide there is neither.
    let mut t = setup(Device::new().with_channel(Config {
        record: true,
        ..Config::default()
    }));
    let r = t.call(
        ch::ID,
        cmd::RECORD_PROGRAM,
        vec![c(0, s("p")), c(1, Value::Bool(false))],
    );
    assert_eq!(support::status(&r).status, Status::UNSUPPORTED_COMMAND);
}

// The guide a thing answers with: with RecordProgram each program carries
// its RecordingFlag, without it none does, and no two programs share an
// identifier, whatever their channels.
// req: APP-6.6.5.5.7-011, APP-6.6.5.5.7-012, APP-6.6.5.5.7-035
#[test]
fn program_guide_response_rules() {
    let rp = feature::ELECTRONIC_GUIDE | feature::RECORD_PROGRAM;
    let eg = feature::ELECTRONIC_GUIDE;
    let mut plain = program();
    plain.recording_flag = None;
    assert!(program_guide_response(None, None, &[program()], rp).is_some());
    assert!(program_guide_response(None, None, &[plain.clone()], rp).is_none());
    assert!(program_guide_response(None, None, &[program()], eg).is_none());
    assert!(program_guide_response(None, None, &[plain.clone()], eg).is_some());
    let mut other = plain.clone();
    other.channel = ChannelInfo::number(200, 0);
    assert!(program_guide_response(None, None, &[plain.clone(), other.clone()], eg).is_none());
    other.identifier = "p-2".into();
    assert!(program_guide_response(None, None, &[plain, other], eg).is_some());
}

// Without CurrentChannel served the node still knows the channel it
// tuned to, or the one the thing reports, and SkipChannel steps from it.
// req: APP-6.6.7.1.1-007, APP-6.6.7.1.1-010
#[test]
fn skip_without_current_channel() {
    let channels = vec![
        ChannelInfo::number(100, 0),
        ChannelInfo::number(200, 0),
        ChannelInfo::number(201, 0),
        ChannelInfo::number(305, 1),
    ];
    let mut t = setup(Device::new().with_channel(Config {
        channels: Some(channels.clone()),
        ..Config::default()
    }));
    assert!(!t.listed(ch::ID, attr::CURRENT_CHANNEL));
    let skip =
        |t: &mut T, n: i64| t.status(ch::ID, cmd::SKIP_CHANNEL, vec![c(0, Value::Signed(n))]);
    assert_eq!(
        t.status(
            ch::ID,
            cmd::CHANGE_CHANNEL_BY_NUMBER,
            vec![c(0, u(100)), c(1, u(0))]
        ),
        Status::SUCCESS
    );
    assert_eq!(tuned(&mut t)[0].major, 100);
    assert_eq!(skip(&mut t, 2), Status::SUCCESS);
    assert_eq!(tuned(&mut t)[0].major, 201);
    assert_eq!(skip(&mut t, 1), Status::SUCCESS);
    assert_eq!(tuned(&mut t)[0], ChannelInfo::number(305, 1));
    assert_eq!(
        t.try_rd(ch::ID, attr::CURRENT_CHANNEL),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );

    // Following the thing: the channel it reports is where skips start.
    let mut t = setup(
        Device::new()
            .with_channel(Config {
                channels: Some(channels),
                ..Config::default()
            })
            .following_reports(),
    );
    assert!(t.report(
        ch::ID,
        attr::CURRENT_CHANNEL,
        ChannelInfo::number(200, 0).encode()
    ));
    let i = t.start(ch::ID, cmd::SKIP_CHANNEL, vec![c(0, Value::Signed(-1))]);
    let cmds = t.commands();
    assert_eq!(
        cmds[0].effects,
        vec![Effect::Channel(Action::Tune(ChannelInfo::number(100, 0)))]
    );
    t.complete(cmds[0].ticket, Ok(()));
    assert_eq!(support::status(&t.answer(i).unwrap()), StatusIB::SUCCESS);
}
