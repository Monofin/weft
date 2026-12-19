//! Content Control (App 6.13, provisional) on a media endpoint, end to
//! end: the PIN, screen time, ratings, blocked channels, applications and
//! time windows, the events, the refusals of other media commands, a
//! device that follows its thing's reports, and a restart.
#![cfg(feature = "provisional")]

mod support;

use std::time::{Duration, UNIX_EPOCH};

use support::NODE;
use support::wire::*;
use weft_im::engine::client::ClientEvent;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::content_control::{
    self as cc, Action, AppInfo, BlockChannel, Config, PinReset, RatingName, TimePeriod,
    TimeWindow, attr, cmd, days, event, feature, status_code,
};
use weft_node::app::{
    Device, Effect, application_launcher as al, channel as ch, media_playback as mp,
};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const ATTRIBUTE_LIST: u32 = 0xFFFB;
const ACCEPTED: u32 = 0xFFF9;
const GENERATED: u32 = 0xFFF8;
const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
/// The Matter epoch in Unix seconds.
const MATTER_EPOCH: u64 = 946_684_800;
/// 2024-01-01 00:00 UTC, a Monday, in Matter epoch seconds.
const MONDAY: u64 = 757_382_400;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

fn s(x: &str) -> Value {
    Value::Utf8(x.into())
}

fn arr(v: Vec<Value>) -> Value {
    Value::Array(v.into_iter().map(Element::anonymous).collect())
}

fn ids(v: &Value) -> Vec<u64> {
    match v {
        Value::Array(e) => e
            .iter()
            .filter_map(|e| match e.value {
                Value::Unsigned(n) => Some(n),
                _ => None,
            })
            .collect(),
        _ => panic!("{v:?}"),
    }
}

fn setup(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let n = expose(&mut w, d);
    w.node.take_effects();
    T { w, a, c, n }
}

fn expose(w: &mut World, d: Device) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(b"tv", e, now).unwrap()
}

fn full() -> Config {
    let mut c = Config::all("1234");
    c.enabled = true;
    c
}

/// What an invoke came back with: the status, and the response fields if
/// a response command came.
#[derive(Debug, PartialEq)]
enum R {
    Status(StatusIB),
    Response(u32, Value),
}

fn ok() -> R {
    R::Status(StatusIB::SUCCESS)
}

fn code(c: u8) -> R {
    R::Status(StatusIB::cluster(c))
}

fn st(s: Status) -> R {
    R::Status(StatusIB::new(s))
}

fn outcome(r: &InvokeResponse) -> R {
    match support::response(r) {
        Ok((id, v)) => R::Response(id, v),
        Err(s) => R::Status(s),
    }
}

impl T {
    fn rd(&mut self, at: u32) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, cc::ID, at).expect("readable")
    }

    fn call_as(
        &mut self,
        who: (usize, SessionHandle),
        cl: u32,
        command: u32,
        f: Vec<Element>,
        timed: bool,
    ) -> R {
        let n = self.n;
        let response = match (cl, command) {
            (cc::ID, cmd::RESET_PIN) => Some(cmd::RESET_PIN_RESPONSE),
            (mp::ID, _) => Some(mp::cmd::PLAYBACK_RESPONSE),
            (al::ID, _) => Some(al::cmd::LAUNCHER_RESPONSE),
            _ => None,
        };
        let r = if timed {
            self.w
                .invoke_timed_at(who.0, who.1, n, cl, command, Value::Structure(f), response)
        } else {
            self.w
                .invoke_at(who.0, who.1, n, cl, command, Value::Structure(f), response)
        };
        outcome(&r.expect("response"))
    }

    fn call(&mut self, command: u32, f: Vec<Element>) -> R {
        let who = (self.a, self.c);
        let timed = matches!(
            command,
            cmd::UPDATE_PIN | cmd::RESET_PIN | cmd::ENABLE | cmd::DISABLE
        );
        self.call_as(who, cc::ID, command, f, timed)
    }

    fn effects(&mut self) -> Vec<Action> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::ContentControl(a) => Some(a),
                _ => None,
            })
            .collect()
    }

    fn report(&mut self, at: u32, v: Value) -> bool {
        let now = self.w.now;
        self.w
            .node
            .report_attribute(b"tv", cc::ID, at, v, now)
            .is_ok()
    }

    fn events(&self, id: u32) -> usize {
        self.w
            .node
            .engine
            .events
            .records()
            .filter(|r| r.cluster == cc::ID && r.event == id)
            .count()
    }

    /// A second client on fabric 1 with `privilege` (3 Operate, 4
    /// Manage) on the node.
    fn client(&mut self, privilege: u64) -> (usize, SessionHandle) {
        let b = self.w.admin();
        let mut d = support::drbg();
        self.w.admins[b].join_fabric(&mut d);
        let node = self.w.admins[b].node_id;
        let entry = |p: u64, n: u64| {
            Value::Structure(vec![
                ctx(1, u(p)),
                ctx(2, u(2)),
                ctx(3, arr(vec![u(n)])),
                ctx(4, Value::Null),
            ])
        };
        let acl = vec![entry(5, support::ADMIN), entry(privilege, node)];
        let (a, c) = (self.a, self.c);
        let st = self
            .w
            .write(a, c, AttributePath::new(0, 0x001F, 0), arr(acl))
            .unwrap();
        assert!(st.iter().all(|s| *s == Status::SUCCESS), "{st:?}");
        let cb = self.w.case(b, NODE).expect("CASE");
        (b, cb)
    }

    /// Local time is UTC, `utc` seconds after the Matter epoch.
    fn set_clock(&mut self, utc: u64) {
        let now = self.w.now;
        let sys = UNIX_EPOCH + Duration::from_secs(MATTER_EPOCH + utc);
        self.w.node.set_wall_clock(Some((sys, 0)), now).unwrap();
    }
}

fn pin_fields(old: &str, new: &str) -> Vec<Element> {
    vec![ctx(0, s(old)), ctx(1, s(new))]
}

fn bonus(pin: Option<&str>, secs: u64) -> Vec<Element> {
    let mut f = Vec::new();
    if let Some(p) = pin {
        f.push(ctx(0, s(p)));
    }
    f.push(ctx(1, u(secs)));
    f
}

fn channels(c: &[BlockChannel]) -> Vec<Element> {
    vec![ctx(0, arr(c.iter().map(BlockChannel::encode).collect()))]
}

fn apps(a: &[AppInfo]) -> Vec<Element> {
    vec![ctx(0, arr(a.iter().map(AppInfo::encode).collect()))]
}

fn window(w: &TimeWindow) -> Vec<Element> {
    vec![ctx(0, w.encode())]
}

fn indexes(i: &[u64]) -> Vec<Element> {
    vec![ctx(0, arr(i.iter().map(|n| u(*n)).collect()))]
}

fn decode<X>(v: &Value, f: impl Fn(&Value) -> Option<X>) -> Vec<X> {
    match v {
        Value::Array(e) => e.iter().map(|e| f(&e.value).unwrap()).collect(),
        _ => panic!("{v:?}"),
    }
}

// The cluster's surface follows its features: revision 1, the eight
// features, every attribute, command and event of those enabled, and
// nothing of a feature left out.
// req: APP-6.13.1-001, APP-6.13.4-001, APP-6.13.4-002
#[test]
fn surface_follows_the_features() {
    let mut t = setup(Device::new().with_content_control(full()));
    assert_eq!(t.rd(CLUSTER_REVISION), u(1));
    assert_eq!(t.rd(FEATURE_MAP), u(0xFF));
    let attrs = ids(&t.rd(ATTRIBUTE_LIST));
    for a in 0..=0x0A {
        assert!(attrs.contains(&a), "{a}");
    }
    let accepted = ids(&t.rd(ACCEPTED));
    let want: Vec<u64> = (0..=0x10).filter(|c| *c != 2).collect();
    assert!(want.iter().all(|c| accepted.contains(c)), "{accepted:?}");
    assert_eq!(ids(&t.rd(GENERATED)), vec![2]);

    let mut t = setup(Device::new().with_content_control(Config::new(0)));
    assert_eq!(t.rd(FEATURE_MAP), u(0));
    let attrs = ids(&t.rd(ATTRIBUTE_LIST));
    assert!(attrs.contains(&0) && !attrs.iter().any(|a| (1..=0x0A).contains(a)));
    assert_eq!(ids(&t.rd(ACCEPTED)), vec![3, 4]);
    assert!(ids(&t.rd(GENERATED)).is_empty());
    assert_eq!(
        t.call(cmd::SET_SCREEN_DAILY_TIME, vec![ctx(0, u(10))]),
        st(Status::UNSUPPORTED_COMMAND)
    );
}

// Enable and Disable, timed and with Manage, turn Content Control on and
// off and tell the thing.
// req: APP-6.13.7.1-001, APP-6.13.8.1.2-006, APP-6.13.8.1.2-007
#[test]
fn enable_and_disable() {
    let mut t = setup(Device::new().with_content_control(Config::new(0)));
    assert_eq!(t.rd(attr::ENABLED), Value::Bool(false));
    let who = (t.a, t.c);
    assert_eq!(
        t.call_as(who, cc::ID, cmd::ENABLE, vec![], false),
        st(Status::NEEDS_TIMED_INTERACTION)
    );
    assert_eq!(t.call(cmd::ENABLE, vec![]), ok());
    assert_eq!(t.rd(attr::ENABLED), Value::Bool(true));
    assert_eq!(t.effects(), vec![Action::Enabled(true)]);
    let op = t.client(3);
    assert_eq!(
        t.call_as(op, cc::ID, cmd::DISABLE, vec![], true),
        st(Status::UNSUPPORTED_ACCESS)
    );
    assert_eq!(t.call(cmd::DISABLE, vec![]), ok());
    assert_eq!(t.rd(attr::ENABLED), Value::Bool(false));
    assert_eq!(t.effects(), vec![Action::Enabled(false)]);
}

// UpdatePIN takes the current PIN and sets the new one, after which the
// old one no longer works; a wrong old PIN is InvalidPINCode, a PIN that
// is not one to six digits a constraint error.
// req: APP-6.13.8.1-001, APP-6.13.8.1-002, APP-6.13.8.1-003, APP-6.13.8.1-004, APP-6.13.8.1.1-001, APP-6.13.8.1.1-002, APP-6.13.8.1.2-001
#[test]
fn update_pin() {
    let mut t = setup(Device::new().with_content_control(full()));
    assert_eq!(
        t.call(cmd::UPDATE_PIN, pin_fields("9999", "4321")),
        code(status_code::INVALID_PIN_CODE)
    );
    assert_eq!(
        t.call(cmd::UPDATE_PIN, pin_fields("1234", "12ab")),
        st(Status::CONSTRAINT_ERROR)
    );
    assert!(t.effects().is_empty());
    assert_eq!(t.call(cmd::UPDATE_PIN, pin_fields("1234", "4321")), ok());
    assert_eq!(t.effects(), vec![Action::Pin("4321".into())]);
    assert_eq!(
        t.call(cmd::UPDATE_PIN, pin_fields("1234", "5555")),
        code(status_code::INVALID_PIN_CODE)
    );
    assert_eq!(t.call(cmd::UPDATE_PIN, pin_fields("4321", "5555")), ok());
}

// ResetPIN, timed and with Administer, answers with the new PIN, which
// then works: the default PIN, or a random one of six digits.
// req: APP-6.13.8.1.2-002, APP-6.13.8.1.2-003, APP-6.13.8.1.2-004, APP-6.13.8.1.2-005
#[test]
fn reset_pin() {
    let mut t = setup(Device::new().with_content_control(full()));
    assert_eq!(t.call(cmd::UPDATE_PIN, pin_fields("1234", "777")), ok());
    let manager = t.client(4);
    assert_eq!(
        t.call_as(manager, cc::ID, cmd::RESET_PIN, vec![], true),
        st(Status::UNSUPPORTED_ACCESS)
    );
    assert_eq!(
        t.call(cmd::RESET_PIN, vec![]),
        R::Response(
            cmd::RESET_PIN_RESPONSE,
            Value::Structure(vec![ctx(0, s("1234"))])
        )
    );
    assert_eq!(t.call(cmd::UPDATE_PIN, pin_fields("1234", "1111")), ok());

    let mut c = full();
    c.pin_reset = PinReset::Random;
    let mut t = setup(Device::new().with_content_control(c));
    let R::Response(id, f) = t.call(cmd::RESET_PIN, vec![]) else {
        panic!()
    };
    assert_eq!(id, cmd::RESET_PIN_RESPONSE);
    let Some(Value::Utf8(pin)) = support::field(&f, 0).cloned() else {
        panic!("{f:?}")
    };
    assert!(pin.len() == 6 && pin.bytes().all(|b| b.is_ascii_digit()));
    t.effects();
    assert_eq!(t.call(cmd::UPDATE_PIN, pin_fields(&pin, "2468")), ok());
}

// AddBonusTime: a client with Operate gives the PIN, and a wrong or
// missing one is InvalidPINCode with no change; Manage needs none. The
// bonus raises RemainingScreenTime.
// req: APP-6.13.7.7-001, APP-6.13.7.7-003, APP-6.13.8.1.2-008, APP-6.13.8.1.2-009, APP-6.13.8.1.2-010, APP-6.13.8.1.2-011, APP-6.13.8.1.2-013, APP-6.13.8.1.2-014, APP-6.13.8.1.2-015, APP-6.13.8.1.2-016
#[test]
fn bonus_time_and_the_pin() {
    let mut c = full();
    c.remaining_screen_time = 600;
    let mut t = setup(Device::new().with_content_control(c));
    let op = t.client(3);
    assert_eq!(
        t.call_as(
            op,
            cc::ID,
            cmd::ADD_BONUS_TIME,
            bonus(Some("0000"), 60),
            false
        ),
        code(status_code::INVALID_PIN_CODE)
    );
    assert_eq!(
        t.call_as(op, cc::ID, cmd::ADD_BONUS_TIME, bonus(None, 60), false),
        code(status_code::INVALID_PIN_CODE)
    );
    assert_eq!(t.rd(attr::REMAINING_SCREEN_TIME), u(600));
    assert!(t.effects().is_empty());
    assert_eq!(
        t.call_as(
            op,
            cc::ID,
            cmd::ADD_BONUS_TIME,
            bonus(Some("1234"), 60),
            false
        ),
        ok()
    );
    assert_eq!(t.rd(attr::REMAINING_SCREEN_TIME), u(660));
    assert_eq!(t.effects(), vec![Action::AddBonusTime(60)]);
    let manager = t.client(4);
    assert_eq!(
        t.call_as(manager, cc::ID, cmd::ADD_BONUS_TIME, bonus(None, 40), false),
        ok()
    );
    assert_eq!(
        t.call_as(
            manager,
            cc::ID,
            cmd::ADD_BONUS_TIME,
            bonus(Some("0000"), 300),
            false
        ),
        ok()
    );
    assert_eq!(t.rd(attr::REMAINING_SCREEN_TIME), u(1000));
}

// Without PIN management, a client with Operate is refused unless the
// device was given a PIN out of band and the client gives it.
// req: APP-6.13.8.1.2-012
#[test]
fn bonus_time_without_pin_management() {
    let mut c = Config::new(feature::SCREEN_TIME);
    c.remaining_screen_time = 0;
    let mut t = setup(Device::new().with_content_control(c.clone()));
    let op = t.client(3);
    assert_eq!(
        t.call_as(
            op,
            cc::ID,
            cmd::ADD_BONUS_TIME,
            bonus(Some("1234"), 60),
            false
        ),
        code(status_code::INVALID_PIN_CODE)
    );
    c.pin = Some("2580".into());
    let mut t = setup(Device::new().with_content_control(c));
    let op = t.client(3);
    assert_eq!(
        t.call_as(
            op,
            cc::ID,
            cmd::ADD_BONUS_TIME,
            bonus(Some("1234"), 60),
            false
        ),
        code(status_code::INVALID_PIN_CODE)
    );
    assert_eq!(
        t.call_as(
            op,
            cc::ID,
            cmd::ADD_BONUS_TIME,
            bonus(Some("2580"), 60),
            false
        ),
        ok()
    );
    assert_eq!(t.rd(attr::REMAINING_SCREEN_TIME), u(60));
}

// With a wall clock, a bonus beyond what is left of the day is refused;
// so is one past a day in all.
// req: APP-6.13.8.1.2-017
#[test]
fn bonus_time_within_the_day() {
    let mut c = full();
    c.remaining_screen_time = 0;
    let mut t = setup(Device::new().with_content_control(c));
    // 23:00 local time: an hour left.
    t.set_clock(MONDAY + 23 * 3600);
    assert_eq!(
        t.call(cmd::ADD_BONUS_TIME, bonus(None, 3601)),
        st(Status::CONSTRAINT_ERROR)
    );
    assert_eq!(t.call(cmd::ADD_BONUS_TIME, bonus(None, 3600)), ok());
    assert_eq!(t.rd(attr::REMAINING_SCREEN_TIME), u(3600));
}

// SetScreenDailyTime sets the daily allowance, at most a day.
// req: APP-6.13.7.6-001, APP-6.13.8.1.2-018, APP-6.13.8.1.2-019
#[test]
fn screen_daily_time() {
    let mut t = setup(Device::new().with_content_control(full()));
    assert_eq!(t.rd(attr::SCREEN_DAILY_TIME), u(7200));
    assert_eq!(
        t.call(cmd::SET_SCREEN_DAILY_TIME, vec![ctx(0, u(86_401))]),
        st(Status::CONSTRAINT_ERROR)
    );
    assert_eq!(
        t.call(cmd::SET_SCREEN_DAILY_TIME, vec![ctx(0, u(3600))]),
        ok()
    );
    assert_eq!(t.rd(attr::SCREEN_DAILY_TIME), u(3600));
    assert_eq!(t.effects(), vec![Action::ScreenDailyTime(3600)]);
}

// BlockUnratedContent and UnblockUnratedContent set BlockUnrated.
// req: APP-6.13.7.8-001, APP-6.13.7.8-002, APP-6.13.7.8-004, APP-6.13.7.8-005, APP-6.13.8.1.2-020, APP-6.13.8.1.2-021
#[test]
fn unrated_content() {
    let mut t = setup(Device::new().with_content_control(full()));
    assert_eq!(t.rd(attr::BLOCK_UNRATED), Value::Bool(false));
    assert_eq!(t.call(cmd::BLOCK_UNRATED_CONTENT, vec![]), ok());
    assert_eq!(t.rd(attr::BLOCK_UNRATED), Value::Bool(true));
    assert_eq!(t.call(cmd::UNBLOCK_UNRATED_CONTENT, vec![]), ok());
    assert_eq!(t.rd(attr::BLOCK_UNRATED), Value::Bool(false));
    assert_eq!(
        t.effects(),
        vec![Action::BlockUnrated(true), Action::BlockUnrated(false)]
    );
}

// The rating systems, youngest viewers first and each name unique, and
// the thresholds, which only take a rating of their list; any other is
// InvalidRating. The thing hears of a new threshold, to tell the user
// what it covers.
// req: APP-6.13.5.2.1-001, APP-6.13.5.2.2-001, APP-6.13.7.2-001, APP-6.13.7.2-004, APP-6.13.7.2-005, APP-6.13.7.3-001, APP-6.13.7.3-003, APP-6.13.7.3-004, APP-6.13.7.3-005, APP-6.13.7.4-001, APP-6.13.7.4-004, APP-6.13.7.4-005, APP-6.13.7.5-001, APP-6.13.7.5-003, APP-6.13.7.5-004, APP-6.13.7.5-005, APP-6.13.8.1.2-022, APP-6.13.8.1.2-023, APP-6.13.8.10.1-001, APP-6.13.8.10.1-002, APP-6.13.8.10.1-003, APP-6.13.8.10.1-004
#[test]
fn ratings_and_thresholds() {
    let mut c = full();
    c.on_demand_ratings[0] = RatingName::described("G", "General audiences");
    let mut t = setup(Device::new().with_content_control(c.clone()));
    let od = decode(&t.rd(attr::ON_DEMAND_RATINGS), RatingName::decode);
    assert_eq!(od, c.on_demand_ratings);
    assert_eq!(od[0].description.as_deref(), Some("General audiences"));
    assert_eq!(t.rd(attr::ON_DEMAND_RATING_THRESHOLD), s("R"));
    let sc = decode(&t.rd(attr::SCHEDULED_CONTENT_RATINGS), RatingName::decode);
    assert_eq!(sc[0].name, "TV-Y");
    assert_eq!(t.rd(attr::SCHEDULED_CONTENT_RATING_THRESHOLD), s("TV-14"));
    assert_eq!(
        t.call(cmd::SET_ON_DEMAND_RATING_THRESHOLD, vec![ctx(0, s("TV-G"))]),
        code(status_code::INVALID_RATING)
    );
    assert_eq!(
        t.call(
            cmd::SET_ON_DEMAND_RATING_THRESHOLD,
            vec![ctx(0, s("PG-13"))]
        ),
        ok()
    );
    assert_eq!(t.rd(attr::ON_DEMAND_RATING_THRESHOLD), s("PG-13"));
    assert_eq!(
        t.call(
            cmd::SET_SCHEDULED_CONTENT_RATING_THRESHOLD,
            vec![ctx(0, s("PG"))]
        ),
        code(status_code::INVALID_RATING)
    );
    assert_eq!(
        t.call(
            cmd::SET_SCHEDULED_CONTENT_RATING_THRESHOLD,
            vec![ctx(0, s("TV-PG"))]
        ),
        ok()
    );
    assert_eq!(t.rd(attr::SCHEDULED_CONTENT_RATING_THRESHOLD), s("TV-PG"));
    assert_eq!(
        t.effects(),
        vec![
            Action::OnDemandRatingThreshold("PG-13".into()),
            Action::ScheduledContentRatingThreshold("TV-PG".into())
        ]
    );
    // A rating system with a name twice, or a threshold not among its
    // ratings, is not one the cluster can have.
    let w = World::new(CommissioningFlow::Standard);
    let bad = |c: Config| {
        w.node
            .device(Device::new().with_content_control(c))
            .is_err()
    };
    let mut twice = full();
    twice.scheduled_ratings.push(RatingName::new("TV-Y"));
    assert!(bad(twice));
    let mut off = full();
    off.on_demand_threshold = "X".into();
    assert!(bad(off));
    let mut no_pin = full();
    no_pin.pin = None;
    assert!(bad(no_pin));
    assert!(!bad(full()));
}

// AddBlockChannels: channels of the Channel cluster's list, index null,
// each new one given a unique index; all present already is
// ChannelAlreadyExist; one not on the list InvalidChannel; a channel
// with neither numbers nor identifier InvalidChannel too.
// RemoveBlockChannels by index; one unknown is ChannelNotExist and
// nothing is removed.
// req: APP-6.13.7.9-001, APP-6.13.5.2.2-002, APP-6.13.5.2.2-003, APP-6.13.5.2.2-004, APP-6.13.5.2.2-005, APP-6.13.5.2.2-006, APP-6.13.5.2.2-007, APP-6.13.5.2.2-008, APP-6.13.8.10.1-005, APP-6.13.8.10.1-006, APP-6.13.8.10.1-007, APP-6.13.8.10.1-008, APP-6.13.8.10.1-009, APP-6.13.8.10.1-010, APP-6.13.8.10.1-011, APP-6.13.8.10.1-012, APP-6.13.8.10.1-013, APP-6.13.8.10.1-014, APP-6.13.8.10.1-015
#[test]
fn blocked_channels() {
    use ch::ChannelInfo;
    let list = vec![
        ChannelInfo::number(13, 1).named("Thirteen"),
        ChannelInfo::number(256, 0).named("Big"),
        ChannelInfo {
            identifier: Some("ott-1".into()),
            ..ChannelInfo::number(0, 0).named("Stream")
        },
    ];
    let d = Device::new()
        .with_channel(ch::Config {
            current: Some(None),
            channels: Some(list),
            lineup: None,
            guide: false,
            record: false,
        })
        .with_content_control(full());
    let mut t = setup(d);
    assert_eq!(
        t.call(
            cmd::ADD_BLOCK_CHANNELS,
            channels(&[BlockChannel::numbered(13, 2)])
        ),
        code(status_code::INVALID_CHANNEL)
    );
    assert_eq!(
        t.call(
            cmd::ADD_BLOCK_CHANNELS,
            channels(&[BlockChannel::numbered(0, 0)])
        ),
        code(status_code::INVALID_CHANNEL)
    );
    let mut indexed = BlockChannel::numbered(13, 1);
    indexed.index = Some(4);
    assert_eq!(
        t.call(cmd::ADD_BLOCK_CHANNELS, channels(&[indexed])),
        st(Status::CONSTRAINT_ERROR)
    );
    assert_eq!(
        t.call(
            cmd::ADD_BLOCK_CHANNELS,
            channels(&[
                BlockChannel::numbered(13, 1),
                BlockChannel::identified("ott-1")
            ])
        ),
        ok()
    );
    let got = decode(&t.rd(attr::BLOCK_CHANNEL_LIST), BlockChannel::decode);
    assert_eq!(got.len(), 2);
    assert_eq!((got[0].major, got[0].minor), (13, 1));
    assert_eq!(got[1].identifier.as_deref(), Some("ott-1"));
    assert_eq!((got[1].major, got[1].minor), (0, 0));
    assert!(got[0].index.is_some() && got[0].index != got[1].index);
    assert_eq!(t.effects(), vec![Action::BlockChannels(got.clone())]);
    assert_eq!(
        t.call(
            cmd::ADD_BLOCK_CHANNELS,
            channels(&[BlockChannel::numbered(13, 1)])
        ),
        code(status_code::CHANNEL_ALREADY_EXIST)
    );
    assert_eq!(
        t.call(
            cmd::ADD_BLOCK_CHANNELS,
            channels(&[
                BlockChannel::numbered(13, 1),
                BlockChannel::numbered(256, 0)
            ])
        ),
        ok()
    );
    let got = decode(&t.rd(attr::BLOCK_CHANNEL_LIST), BlockChannel::decode);
    assert_eq!(got.len(), 3);
    let idx: Vec<u64> = got.iter().map(|c| c.index.unwrap().into()).collect();
    let mut unique = idx.clone();
    unique.dedup();
    assert_eq!(unique.len(), 3);
    assert_eq!(
        t.call(cmd::REMOVE_BLOCK_CHANNELS, indexes(&[idx[0], 999])),
        code(status_code::CHANNEL_NOT_EXIST)
    );
    assert_eq!(
        decode(&t.rd(attr::BLOCK_CHANNEL_LIST), BlockChannel::decode).len(),
        3
    );
    assert_eq!(
        t.call(cmd::REMOVE_BLOCK_CHANNELS, indexes(&[idx[0], idx[2]])),
        ok()
    );
    let left = decode(&t.rd(attr::BLOCK_CHANNEL_LIST), BlockChannel::decode);
    assert_eq!(left, vec![got[1].clone()]);
}

// AddBlockApplications adds the applications not blocked yet; all of
// them blocked already is ApplicationAlreadyExist; one the device does
// not have is UnidentifiableApplication. RemoveBlockApplications removes
// them, or none with ApplicationNotExist when one is not blocked.
// req: APP-6.13.7.10-001, APP-6.13.5.2.2-009, APP-6.13.5.2.2-010, APP-6.13.5.2.2-011, APP-6.13.5.2.2-012, APP-6.13.8.10.1-016, APP-6.13.8.10.1-017, APP-6.13.8.10.1-018, APP-6.13.8.10.1-019, APP-6.13.8.10.1-020, APP-6.13.8.10.1-021, APP-6.13.8.10.1-022
#[test]
fn blocked_applications() {
    let dial = AppInfo::new(0, "PruneVideo");
    let other = AppInfo::new(0x1234, "Company X");
    let mut c = full();
    c.installed_applications = Some(vec![dial.clone(), other.clone()]);
    let mut t = setup(Device::new().with_content_control(c));
    assert_eq!(
        t.call(
            cmd::ADD_BLOCK_APPLICATIONS,
            apps(&[AppInfo::new(0, "Nope")])
        ),
        code(status_code::UNIDENTIFIABLE_APPLICATION)
    );
    assert_eq!(
        t.call(
            cmd::ADD_BLOCK_APPLICATIONS,
            apps(std::slice::from_ref(&dial))
        ),
        ok()
    );
    assert_eq!(
        t.call(
            cmd::ADD_BLOCK_APPLICATIONS,
            apps(std::slice::from_ref(&dial))
        ),
        code(status_code::APPLICATION_ALREADY_EXIST)
    );
    assert_eq!(
        t.call(
            cmd::ADD_BLOCK_APPLICATIONS,
            apps(&[dial.clone(), other.clone()])
        ),
        ok()
    );
    assert_eq!(
        decode(&t.rd(attr::BLOCK_APPLICATION_LIST), AppInfo::decode),
        vec![dial.clone(), other.clone()]
    );
    assert_eq!(
        t.call(
            cmd::REMOVE_BLOCK_APPLICATIONS,
            apps(&[dial.clone(), AppInfo::new(0, "Nope")])
        ),
        code(status_code::APPLICATION_NOT_EXIST)
    );
    assert_eq!(
        t.call(
            cmd::REMOVE_BLOCK_APPLICATIONS,
            apps(std::slice::from_ref(&dial))
        ),
        ok()
    );
    assert_eq!(
        decode(&t.rd(attr::BLOCK_APPLICATION_LIST), AppInfo::decode),
        vec![other.clone()]
    );
    assert_eq!(
        t.effects().last(),
        Some(&Action::BlockApplications(vec![other]))
    );
}

// SetBlockContentTimeWindow with a null index adds a window under a new
// index, unless the same days and periods are there already; with an
// index it replaces that window, or is TimeWindowNotExist. Periods end
// after they start; a day is in one window at most.
// RemoveBlockContentTimeWindow by index, all or none.
// req: APP-6.13.5.2.2-013, APP-6.13.5.2.2-014, APP-6.13.5.2.2-015, APP-6.13.5.2.2-016, APP-6.13.5.2.2-017, APP-6.13.5.2.2-018, APP-6.13.5.2.2-019, APP-6.13.5.2.2-020, APP-6.13.5.2.2-021, APP-6.13.7.11-004, APP-6.13.8.10.1-023, APP-6.13.8.10.1-024, APP-6.13.8.10.1-025, APP-6.13.8.10.1-026, APP-6.13.8.10.1-027, APP-6.13.8.10.1-028, APP-6.13.8.10.1-029
#[test]
fn time_windows() {
    let mut t = setup(Device::new().with_content_control(full()));
    let evening = TimePeriod::new((20, 0), (22, 30));
    let weekdays = days::MONDAY | days::TUESDAY | days::WEDNESDAY | days::THURSDAY | days::FRIDAY;
    let w1 = TimeWindow::new(weekdays, vec![evening]);
    assert_eq!(
        t.call(cmd::SET_BLOCK_CONTENT_TIME_WINDOW, window(&w1)),
        ok()
    );
    assert_eq!(
        t.call(cmd::SET_BLOCK_CONTENT_TIME_WINDOW, window(&w1)),
        code(status_code::TIME_WINDOW_ALREADY_EXIST)
    );
    // Monday again, with another period: a day in two windows.
    let morning = TimePeriod::new((7, 0), (8, 0));
    assert_eq!(
        t.call(
            cmd::SET_BLOCK_CONTENT_TIME_WINDOW,
            window(&TimeWindow::new(days::MONDAY, vec![morning]))
        ),
        st(Status::CONSTRAINT_ERROR)
    );
    for bad in [
        TimePeriod::new((9, 0), (8, 30)),
        TimePeriod::new((9, 30), (9, 30)),
        TimePeriod::new((9, 30), (9, 10)),
    ] {
        assert_eq!(
            t.call(
                cmd::SET_BLOCK_CONTENT_TIME_WINDOW,
                window(&TimeWindow::new(days::SUNDAY, vec![bad]))
            ),
            st(Status::CONSTRAINT_ERROR),
            "{bad:?}"
        );
    }
    let w2 = TimeWindow::new(days::SATURDAY | days::SUNDAY, vec![morning, evening]);
    assert_eq!(
        t.call(cmd::SET_BLOCK_CONTENT_TIME_WINDOW, window(&w2)),
        ok()
    );
    let got = decode(&t.rd(attr::BLOCK_CONTENT_TIME_WINDOW), TimeWindow::decode);
    assert_eq!(got.len(), 2);
    assert_eq!((got[0].days, &got[0].periods), (weekdays, &vec![evening]));
    assert_eq!(got[1].periods, vec![morning, evening]);
    let (i1, i2) = (got[0].index.unwrap(), got[1].index.unwrap());
    assert_ne!(i1, i2);
    // Replace the weekday window: Mondays only, mornings.
    let mut w3 = TimeWindow::new(days::MONDAY, vec![morning]);
    w3.index = Some(i1);
    assert_eq!(
        t.call(cmd::SET_BLOCK_CONTENT_TIME_WINDOW, window(&w3)),
        ok()
    );
    let got = decode(&t.rd(attr::BLOCK_CONTENT_TIME_WINDOW), TimeWindow::decode);
    assert_eq!(got[0], w3);
    w3.index = Some(500);
    assert_eq!(
        t.call(cmd::SET_BLOCK_CONTENT_TIME_WINDOW, window(&w3)),
        code(status_code::TIME_WINDOW_NOT_EXIST)
    );
    assert_eq!(
        t.call(
            cmd::REMOVE_BLOCK_CONTENT_TIME_WINDOW,
            indexes(&[i1.into(), 500])
        ),
        code(status_code::TIME_WINDOW_NOT_EXIST)
    );
    assert_eq!(
        t.call(cmd::REMOVE_BLOCK_CONTENT_TIME_WINDOW, indexes(&[i1.into()])),
        ok()
    );
    let got = decode(&t.rd(attr::BLOCK_CONTENT_TIME_WINDOW), TimeWindow::decode);
    assert_eq!(
        got.iter().map(|w| w.index).collect::<Vec<_>>(),
        vec![Some(i2)]
    );
    assert_eq!(
        t.effects().last(),
        Some(&Action::BlockContentTimeWindow(got))
    );
}

// RemainingScreenTimeExpired comes when the remaining time the media
// device reports reaches 0, once, and the thing is told to end playback.
// req: APP-6.13.9.1-001, APP-6.13.7.7-002
#[test]
fn screen_time_expires() {
    let mut c = full();
    c.remaining_screen_time = 60;
    let mut t = setup(Device::new().with_content_control(c));
    assert!(t.report(attr::REMAINING_SCREEN_TIME, u(30)));
    assert_eq!(t.events(event::REMAINING_SCREEN_TIME_EXPIRED), 0);
    t.effects();
    assert!(t.report(attr::REMAINING_SCREEN_TIME, u(0)));
    assert!(t.report(attr::REMAINING_SCREEN_TIME, u(0)));
    assert_eq!(t.events(event::REMAINING_SCREEN_TIME_EXPIRED), 1);
    assert_eq!(t.effects(), vec![Action::ScreenTimeExpired]);
    assert!(!t.report(attr::REMAINING_SCREEN_TIME, u(86_401)));
}

// With a wall clock, entering a time window while Content Control is on
// raises EnteringBlockContentTimeWindow and tells the thing to block what
// is playing; while in the window, Play is refused NotAllowed. A window
// ending at 23:59 lasts to the end of the day. Off, nothing happens.
// req: APP-6.13.9.2-001, APP-6.13.7.11-001, APP-6.13.7.11-002, APP-6.13.7.11-003, APP-6.13.5.2.2-022
#[test]
fn entering_a_time_window() {
    let mut c = full();
    c.time_windows = vec![TimeWindow {
        index: Some(7),
        ..TimeWindow::new(
            days::MONDAY,
            vec![
                TimePeriod::new((0, 10), (0, 20)),
                TimePeriod::new((23, 0), (23, 59)),
            ],
        )
    }];
    let d = Device::new()
        .with_media_playback(mp::Config::new(0))
        .with_content_control(c);
    let mut t = setup(d);
    t.set_clock(MONDAY + 9 * 60);
    t.effects();
    let play = |t: &mut T| {
        let who = (t.a, t.c);
        t.call_as(who, mp::ID, mp::cmd::PLAY, vec![], false)
    };
    let not_allowed = R::Response(
        mp::cmd::PLAYBACK_RESPONSE,
        Value::Structure(vec![ctx(0, u(mp::playback_status::NOT_ALLOWED.into()))]),
    );
    assert_ne!(play(&mut t), not_allowed);
    t.w.advance(Duration::from_secs(60));
    assert_eq!(t.events(event::ENTERING_BLOCK_CONTENT_TIME_WINDOW), 1);
    assert!(
        t.effects()
            .contains(&Action::EnteringBlockContentTimeWindow { index: 7 })
    );
    assert_eq!(play(&mut t), not_allowed);
    // 23:59:30 is still in the last period.
    t.set_clock(MONDAY + 23 * 3600 + 59 * 60 + 30);
    assert_eq!(play(&mut t), not_allowed);
    // Off: no event, and playing is allowed.
    assert_eq!(t.call(cmd::DISABLE, vec![]), ok());
    assert_ne!(play(&mut t), not_allowed);
    t.set_clock(MONDAY + 7 * 86_400 + 9 * 60);
    t.w.advance(Duration::from_secs(120));
    assert_eq!(t.events(event::ENTERING_BLOCK_CONTENT_TIME_WINDOW), 1);
}

// While on, tuning to a blocked channel by number and launching a
// blocked application are refused.
// req: APP-6.13.7.9-001, APP-6.13.7.10-001
#[test]
fn blocked_channels_and_applications_are_refused() {
    use ch::ChannelInfo;
    let mut c = full();
    c.block_channels = vec![BlockChannel {
        index: Some(0),
        ..BlockChannel::numbered(2, 1)
    }];
    c.block_applications = vec![AppInfo::new(0x1234, "films")];
    let d = Device::new()
        .with_channel(ch::Config {
            current: Some(None),
            channels: Some(vec![
                ChannelInfo::number(1, 0).named("One"),
                ChannelInfo::number(2, 1).named("Two"),
            ]),
            lineup: None,
            guide: false,
            record: false,
        })
        .with_application_launcher(al::Config {
            catalogs: Some(vec![0x1234]),
            current_app: None,
        })
        .with_content_control(c);
    let mut t = setup(d);
    let who = (t.a, t.c);
    let by_number = |a: u64, b: u64| vec![ctx(0, u(a)), ctx(1, u(b))];
    assert_eq!(
        t.call_as(
            who,
            ch::ID,
            ch::cmd::CHANGE_CHANNEL_BY_NUMBER,
            by_number(2, 1),
            false
        ),
        st(Status::FAILURE)
    );
    assert_eq!(
        t.call_as(
            who,
            ch::ID,
            ch::cmd::CHANGE_CHANNEL_BY_NUMBER,
            by_number(1, 0),
            false
        ),
        ok()
    );
    let launch = |id: &str| vec![ctx(0, AppInfo::new(0x1234, id).encode())];
    assert_eq!(
        t.call_as(who, al::ID, al::cmd::LAUNCH_APP, launch("films"), false),
        st(Status::FAILURE)
    );
    // Another goes to the thing, which launches it.
    let (a, c, n) = (t.a, t.c, t.n);
    t.w.start_invoke_at(
        a,
        c,
        n,
        al::ID,
        al::cmd::LAUNCH_APP,
        Value::Structure(launch("music")),
        Some(al::cmd::LAUNCHER_RESPONSE),
    );
    assert_eq!(t.w.node.take_commands().len(), 1);
    // Off, the blocked channel may be tuned to.
    assert_eq!(t.call(cmd::DISABLE, vec![]), ok());
    assert_eq!(
        t.call_as(
            who,
            ch::ID,
            ch::cmd::CHANGE_CHANNEL_BY_NUMBER,
            by_number(2, 1),
            false
        ),
        ok()
    );
}

// On a device that follows its thing's reports, a command is handed to
// the thing and changes nothing before the thing reports; the thing's
// reports of each attribute are taken. The PIN is the node's: it changes
// when the thing completes the command, to the PIN the thing was given.
// req: APP-6.13.7.1-001, APP-6.13.8.1-003, APP-6.13.8.1.2-002
#[test]
fn following_the_thing() {
    let mut c = full();
    c.pin_reset = PinReset::Random;
    let mut t = setup(Device::new().with_content_control(c).following_reports());
    let (a, cs, n) = (t.a, t.c, t.n);
    let i =
        t.w.start_timed_invoke_at(a, cs, n, cc::ID, cmd::DISABLE, Value::Structure(vec![]));
    let cmds = t.w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    assert_eq!(
        cmds[0].1.effects,
        vec![Effect::ContentControl(Action::Enabled(false))]
    );
    assert_eq!(t.rd(attr::ENABLED), Value::Bool(true));
    let now = t.w.now;
    assert!(
        t.w.node
            .complete_command(cmds[0].1.ticket, Ok(()), now)
            .unwrap()
    );
    t.w.events_of(a, i);
    assert_eq!(t.rd(attr::ENABLED), Value::Bool(true));
    assert!(t.report(attr::ENABLED, Value::Bool(false)));
    assert_eq!(t.rd(attr::ENABLED), Value::Bool(false));
    // Reports of the lists, checked as the commands would be.
    let w = TimeWindow {
        index: Some(3),
        ..TimeWindow::new(days::FRIDAY, vec![TimePeriod::new((1, 0), (2, 0))])
    };
    assert!(t.report(attr::BLOCK_CONTENT_TIME_WINDOW, arr(vec![w.encode()])));
    let twice = TimeWindow {
        index: Some(4),
        ..w.clone()
    };
    assert!(!t.report(
        attr::BLOCK_CONTENT_TIME_WINDOW,
        arr(vec![w.encode(), twice.encode()])
    ));
    assert!(!t.report(attr::ON_DEMAND_RATING_THRESHOLD, s("XX")));
    assert!(t.report(attr::ON_DEMAND_RATING_THRESHOLD, s("G")));
    assert_eq!(t.rd(attr::ON_DEMAND_RATING_THRESHOLD), s("G"));

    // ResetPIN: the thing is given the new PIN; the client gets the same
    // once the thing completes, and it is then the PIN.
    let i = t.w.start_invoke_timed_at(
        a,
        cs,
        n,
        cc::ID,
        cmd::RESET_PIN,
        Value::Structure(vec![]),
        Some(cmd::RESET_PIN_RESPONSE),
    );
    let cmds = t.w.node.take_commands();
    let [Effect::ContentControl(Action::Pin(given))] = &cmds[0].1.effects[..] else {
        panic!("{:?}", cmds[0].1.effects)
    };
    let given = given.clone();
    let now = t.w.now;
    assert!(
        t.w.node
            .complete_command(cmds[0].1.ticket, Ok(()), now)
            .unwrap()
    );
    let answered = t.w.events_of(a, i).into_iter().find_map(|e| match e {
        ClientEvent::InvokeResponse(_, r) => Some(outcome(&r)),
        _ => None,
    });
    assert_eq!(
        answered,
        Some(R::Response(
            cmd::RESET_PIN_RESPONSE,
            Value::Structure(vec![ctx(0, s(&given))])
        ))
    );
    let i = t.w.start_timed_invoke_at(
        a,
        cs,
        n,
        cc::ID,
        cmd::UPDATE_PIN,
        Value::Structure(pin_fields(&given, "1357")),
    );
    let cmds = t.w.node.take_commands();
    assert_eq!(cmds.len(), 1, "the PIN given is the PIN");
    let now = t.w.now;
    assert!(
        t.w.node
            .complete_command(cmds[0].1.ticket, Ok(()), now)
            .unwrap()
    );
    t.w.events_of(a, i);
    // A wrong PIN is refused by the node, without the thing.
    let r = t.w.invoke_timed_at(
        a,
        cs,
        n,
        cc::ID,
        cmd::UPDATE_PIN,
        Value::Structure(pin_fields(&given, "2468")),
        None,
    );
    assert_eq!(outcome(&r.unwrap()), code(status_code::INVALID_PIN_CODE));
    assert!(t.w.node.take_commands().is_empty());
}

// The settings and the PIN are kept across a restart of the node.
// req: APP-6.13.7.1-001, APP-6.13.8.1-003
#[test]
fn kept_across_a_restart() {
    let mut t = setup(Device::new().with_content_control(full()));
    assert_eq!(t.call(cmd::UPDATE_PIN, pin_fields("1234", "8642")), ok());
    assert_eq!(t.call(cmd::DISABLE, vec![]), ok());
    assert_eq!(
        t.call(
            cmd::ADD_BLOCK_CHANNELS,
            channels(&[BlockChannel::numbered(9, 0)])
        ),
        ok()
    );
    let w1 = TimeWindow::new(days::SUNDAY, vec![TimePeriod::new((1, 0), (2, 0))]);
    assert_eq!(
        t.call(cmd::SET_BLOCK_CONTENT_TIME_WINDOW, window(&w1)),
        ok()
    );
    let channels_before = t.rd(attr::BLOCK_CHANNEL_LIST);
    let windows_before = t.rd(attr::BLOCK_CONTENT_TIME_WINDOW);
    let T { w, .. } = t;
    let mut w = w.restart();
    let n = expose(&mut w, Device::new().with_content_control(full()));
    let now = w.now;
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = support::drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).expect("case");
    let mut t = T { w, a, c, n };
    assert_eq!(t.rd(attr::ENABLED), Value::Bool(false));
    assert_eq!(t.rd(attr::BLOCK_CHANNEL_LIST), channels_before);
    assert_eq!(t.rd(attr::BLOCK_CONTENT_TIME_WINDOW), windows_before);
    assert_eq!(
        t.call(cmd::UPDATE_PIN, pin_fields("1234", "1111")),
        code(status_code::INVALID_PIN_CODE)
    );
    assert_eq!(t.call(cmd::UPDATE_PIN, pin_fields("8642", "1111")), ok());
    // A new channel gets an index not used before the restart.
    assert_eq!(
        t.call(
            cmd::ADD_BLOCK_CHANNELS,
            channels(&[BlockChannel::numbered(10, 0)])
        ),
        ok()
    );
    let got = decode(&t.rd(attr::BLOCK_CHANNEL_LIST), BlockChannel::decode);
    assert_ne!(got[0].index, got[1].index);
}

// With the provisional feature, the video players list Content Control as
// a server cluster they may have, and the video clients as a client one;
// a Basic Video Player carrying it breaks no rule of its device type.
// req: DEV-10.2.4-T011, DEV-10.3.4-T014, DEV-10.6.4-T016, DEV-10.7.4-T014
#[test]
fn media_device_types_list_it() {
    use weft_node::device_types::{
        BASIC_VIDEO_PLAYER, CASTING_VIDEO_CLIENT, CASTING_VIDEO_PLAYER, VIDEO_REMOTE_CONTROL,
    };
    for (d, server) in [
        (&BASIC_VIDEO_PLAYER, true),
        (&CASTING_VIDEO_PLAYER, true),
        (&CASTING_VIDEO_CLIENT, false),
        (&VIDEO_REMOTE_CONTROL, false),
    ] {
        assert!(
            d.clusters
                .iter()
                .any(|c| c.id == cc::ID && c.server == server && c.conformance.starts_with("P,")),
            "{}",
            d.name
        );
    }
    let mut w = World::new(CommissioningFlow::Standard);
    let d = Device::new()
        .with_on_off(weft_node::app::on_off::Config::default())
        .with_media_playback(mp::Config::new(0))
        .with_keypad_input(weft_node::app::keypad_input::Config { features: 0 })
        .with_content_control(full());
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(BASIC_VIDEO_PLAYER.id, 2)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    assert!(w.node.expose(b"tv", e, now).is_ok());
}

// Content at or above the threshold of its rating system is blocked, and
// below it allowed; unrated content (or rated in another system) is
// blocked only with BlockUnrated.
// req: APP-6.13.7.3-002, APP-6.13.7.5-002, APP-6.13.7.8-002, APP-6.13.7.8-003
#[test]
fn ratings_decide_what_is_blocked() {
    let c = full();
    let r = &c.on_demand_ratings;
    assert!(!cc::rating_blocked(r, "R", Some("PG-13"), false));
    assert!(cc::rating_blocked(r, "R", Some("R"), false));
    assert!(cc::rating_blocked(r, "R", Some("NC-17"), false));
    assert!(!cc::rating_blocked(r, "R", None, false));
    assert!(cc::rating_blocked(r, "R", None, true));
    assert!(cc::rating_blocked(r, "R", Some("TV-MA"), true));
    assert!(!cc::rating_blocked(r, "R", Some("TV-MA"), false));
    let s = &c.scheduled_ratings;
    assert!(cc::rating_blocked(s, "TV-14", Some("TV-MA"), false));
    assert!(!cc::rating_blocked(s, "TV-14", Some("TV-PG"), false));
}

// The media device works out the rating systems of its region and
// reports them; the node takes a list of unique ratings, and the
// thresholds then among them. A threshold the new system lacks falls to
// its strictest rating, and the thing hears of it, so the attribute is
// never left outside its list.
// req: APP-6.13.7.2-002, APP-6.13.7.2-003, APP-6.13.7.2-005, APP-6.13.7.4-002, APP-6.13.7.4-003, APP-6.13.7.4-005, APP-6.13.7.3-003, APP-6.13.7.5-003
#[test]
fn the_device_reports_its_rating_systems() {
    let mut t = setup(Device::new().with_content_control(full()));
    // Set up in the UK: the BBFC system.
    let bbfc: Vec<RatingName> = ["U", "PG", "12A", "15", "18"]
        .iter()
        .map(|r| RatingName::new(r))
        .collect();
    let list = arr(bbfc.iter().map(RatingName::encode).collect());
    assert!(t.report(attr::ON_DEMAND_RATINGS, list.clone()));
    assert!(t.report(attr::SCHEDULED_CONTENT_RATINGS, list));
    assert_eq!(
        decode(&t.rd(attr::ON_DEMAND_RATINGS), RatingName::decode),
        bbfc
    );
    assert_eq!(t.rd(attr::ON_DEMAND_RATING_THRESHOLD), s("U"));
    assert_eq!(t.rd(attr::SCHEDULED_CONTENT_RATING_THRESHOLD), s("U"));
    assert_eq!(
        t.effects(),
        vec![
            Action::OnDemandRatingThreshold("U".into()),
            Action::ScheduledContentRatingThreshold("U".into())
        ]
    );
    // A list that keeps the threshold leaves it alone.
    assert!(t.report(attr::ON_DEMAND_RATING_THRESHOLD, s("15")));
    let more = arr(bbfc
        .iter()
        .chain([RatingName::new("R18")].iter())
        .map(RatingName::encode)
        .collect());
    assert!(t.report(attr::ON_DEMAND_RATINGS, more));
    assert_eq!(t.rd(attr::ON_DEMAND_RATING_THRESHOLD), s("15"));
    assert!(t.effects().is_empty());
    let twice = arr(vec![
        RatingName::new("U").encode(),
        RatingName::new("U").encode(),
    ]);
    assert!(!t.report(attr::SCHEDULED_CONTENT_RATINGS, twice));
    assert_eq!(
        t.call(cmd::SET_ON_DEMAND_RATING_THRESHOLD, vec![ctx(0, s("12A"))]),
        ok()
    );
    assert_eq!(
        t.call(
            cmd::SET_SCHEDULED_CONTENT_RATING_THRESHOLD,
            vec![ctx(0, s("TV-14"))]
        ),
        code(status_code::INVALID_RATING)
    );
}

// A device exposed while the wall clock is known raises no event for a
// window that began before it was there; the next start raises one.
// req: APP-6.13.9.2-001
#[test]
fn no_event_for_a_window_begun_before() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let now = w.now;
    let sys = UNIX_EPOCH + Duration::from_secs(MATTER_EPOCH + MONDAY + 3600);
    w.node.set_wall_clock(Some((sys, 0)), now).unwrap();
    let mut cfg = full();
    cfg.time_windows = vec![TimeWindow {
        index: Some(1),
        ..TimeWindow::new(
            days::MONDAY,
            vec![
                TimePeriod::new((0, 10), (0, 20)),
                TimePeriod::new((1, 2), (1, 30)),
            ],
        )
    }];
    let n = expose(&mut w, Device::new().with_content_control(cfg));
    let mut t = T { w, a, c, n };
    t.w.advance(Duration::from_secs(60));
    assert_eq!(t.events(event::ENTERING_BLOCK_CONTENT_TIME_WINDOW), 0);
    t.w.advance(Duration::from_secs(61));
    assert_eq!(t.events(event::ENTERING_BLOCK_CONTENT_TIME_WINDOW), 1);
}

// A time window blocks applications as well as content: while one covers
// now, launching any application is refused, as it is with no screen
// time left; outside the window, or with Content Control off, the launch
// goes to the thing.
// req: APP-6.13.4-002, APP-6.13.7.11-001
#[test]
fn applications_are_refused_in_a_window() {
    let mut c = full();
    c.time_windows = vec![TimeWindow {
        index: Some(0),
        ..TimeWindow::new(days::MONDAY, vec![TimePeriod::new((20, 0), (21, 0))])
    }];
    let d = Device::new()
        .with_application_launcher(al::Config {
            catalogs: Some(vec![0x1234]),
            current_app: None,
        })
        .with_content_control(c);
    let mut t = setup(d);
    let (a, cs, n) = (t.a, t.c, t.n);
    let launch = || Value::Structure(vec![ctx(0, AppInfo::new(0x1234, "music").encode())]);
    let goes_to_thing = |t: &mut T| {
        t.w.start_invoke_at(
            a,
            cs,
            n,
            al::ID,
            al::cmd::LAUNCH_APP,
            launch(),
            Some(al::cmd::LAUNCHER_RESPONSE),
        );
        let sent = t.w.node.take_commands();
        let now = t.w.now;
        for (_, c) in &sent {
            assert!(t.w.node.complete_command(c.ticket, Ok(()), now).unwrap());
        }
        sent.len() == 1
    };
    t.set_clock(MONDAY + 19 * 3600);
    assert!(goes_to_thing(&mut t));
    t.set_clock(MONDAY + 20 * 3600 + 30 * 60);
    let who = (t.a, t.c);
    assert_eq!(
        t.call_as(
            who,
            al::ID,
            al::cmd::LAUNCH_APP,
            vec![ctx(0, AppInfo::new(0x1234, "music").encode())],
            false
        ),
        st(Status::FAILURE)
    );
    assert_eq!(t.call(cmd::DISABLE, vec![]), ok());
    assert!(goes_to_thing(&mut t));
    // No screen time left, outside any window: refused too.
    assert_eq!(t.call(cmd::ENABLE, vec![]), ok());
    t.set_clock(MONDAY + 22 * 3600);
    assert!(t.report(attr::REMAINING_SCREEN_TIME, u(0)));
    assert_eq!(
        t.call_as(
            who,
            al::ID,
            al::cmd::LAUNCH_APP,
            vec![ctx(0, AppInfo::new(0x1234, "music").encode())],
            false
        ),
        st(Status::FAILURE)
    );
}

// A channel is one channel however it is named: blocked by its numbers,
// the same numbers with its Identifier as well are ChannelAlreadyExist,
// not a second entry.
// req: APP-6.13.8.10.1-009, APP-6.13.5.2.2-007
#[test]
fn a_channel_is_blocked_once() {
    let mut t = setup(Device::new().with_content_control(full()));
    assert_eq!(
        t.call(
            cmd::ADD_BLOCK_CHANNELS,
            channels(&[BlockChannel::numbered(9, 0)])
        ),
        ok()
    );
    let named = BlockChannel {
        identifier: Some("nine".into()),
        ..BlockChannel::numbered(9, 0)
    };
    assert_eq!(
        t.call(cmd::ADD_BLOCK_CHANNELS, channels(&[named])),
        code(status_code::CHANNEL_ALREADY_EXIST)
    );
    assert_eq!(
        decode(&t.rd(attr::BLOCK_CHANNEL_LIST), BlockChannel::decode).len(),
        1
    );
}
