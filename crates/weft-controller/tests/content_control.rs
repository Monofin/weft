//! The client side of Content Control (App 6.13, provisional): requests
//! that keep the client's obligations, and the advice to replace a
//! default PIN.
#![cfg(feature = "provisional")]

use weft_controller::content_control::{self as cc, Channel, PinAdvice, RequestError};
use weft_tlv::{Element, Tag, Value};

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

fn arr(v: Vec<Value>) -> Value {
    Value::Array(v.into_iter().map(Element::anonymous).collect())
}

fn field(v: &Value, t: u8) -> Option<&Value> {
    match v {
        Value::Structure(m) => m
            .iter()
            .find(|e| e.tag == Tag::Context(t))
            .map(|e| &e.value),
        _ => None,
    }
}

fn fields(c: &weft_im::engine::client::Command) -> &Value {
    c.data.fields.as_ref().unwrap()
}

// A client encourages the user to choose a PIN of their own while the
// default one is in use: after ResetPIN, until UpdatePIN. Both go as
// Timed Invokes, and a new PIN is one to six digits.
// req: APP-6.13.8.1-005, APP-6.13.8.1.2-003
#[test]
fn a_default_pin_is_to_be_replaced() {
    let mut a = PinAdvice::default();
    assert!(!a.suggest_update());
    let response = Value::Structure(vec![ctx(0, Value::Utf8("123456".into()))]);
    assert_eq!(cc::reset_pin_response(&response).as_deref(), Some("123456"));
    a.default_pin();
    assert!(a.suggest_update());
    assert!(cc::needs_timed(cc::cmd::RESET_PIN) && cc::needs_timed(cc::cmd::UPDATE_PIN));
    assert!(!cc::needs_timed(cc::cmd::ADD_BONUS_TIME));
    assert_eq!(
        cc::update_pin(1, "123456", "12x4").err(),
        Some(RequestError::BadPin)
    );
    assert_eq!(
        cc::update_pin(1, "123456", "1234567").err(),
        Some(RequestError::BadPin)
    );
    let c = cc::update_pin(1, "123456", "2468").unwrap();
    assert_eq!(field(fields(&c), 1), Some(&Value::Utf8("2468".into())));
    a.updated();
    assert!(!a.suggest_update());
    assert_eq!(cc::reset_pin(1).response, Some(cc::cmd::RESET_PIN_RESPONSE));
}

// AddBonusTime: a client with Operate only must give the PIN; one with
// Manage may leave it out.
// req: APP-6.13.8.1.2-014
#[test]
fn bonus_time_needs_the_pin_below_manage() {
    assert_eq!(
        cc::add_bonus_time(1, None, 600, false).err(),
        Some(RequestError::PinNeeded)
    );
    let c = cc::add_bonus_time(1, Some("1234"), 600, false).unwrap();
    assert_eq!(field(fields(&c), 0), Some(&Value::Utf8("1234".into())));
    let c = cc::add_bonus_time(1, None, 600, true).unwrap();
    assert_eq!(field(fields(&c), 0), None);
    assert_eq!(field(fields(&c), 1), Some(&Value::Unsigned(600)));
}

// A threshold is set to one of the ratings the server lists.
// req: APP-6.13.7.3-003, APP-6.13.7.5-003, APP-6.13.8.10.1-001, APP-6.13.8.10.1-004
#[test]
fn thresholds_come_from_the_list() {
    let ratings = arr(["G", "PG", "R"]
        .iter()
        .map(|r| Value::Structure(vec![ctx(0, Value::Utf8((*r).into()))]))
        .collect());
    assert_eq!(cc::rating_names(&ratings), vec!["G", "PG", "R"]);
    assert_eq!(
        cc::set_threshold(1, "NC-17", &ratings, false).err(),
        Some(RequestError::UnknownRating)
    );
    let c = cc::set_threshold(1, "PG", &ratings, false).unwrap();
    assert_eq!(
        c.data.path.command,
        Some(cc::cmd::SET_ON_DEMAND_RATING_THRESHOLD)
    );
    let c = cc::set_threshold(1, "R", &ratings, true).unwrap();
    assert_eq!(
        c.data.path.command,
        Some(cc::cmd::SET_SCHEDULED_CONTENT_RATING_THRESHOLD)
    );
}

// Channels to block come from the Channel cluster's ChannelList and are
// sent with a null BlockChannelIndex.
// req: APP-6.13.8.10.1-011, APP-6.13.8.10.1-012
#[test]
fn channels_to_block() {
    let list = arr(vec![
        Value::Structure(vec![
            ctx(0, Value::Unsigned(13)),
            ctx(1, Value::Unsigned(1)),
        ]),
        Value::Structure(vec![
            ctx(0, Value::Unsigned(0)),
            ctx(1, Value::Unsigned(0)),
            ctx(5, Value::Utf8("ott".into())),
        ]),
    ]);
    let thirteen = Channel {
        major: 13,
        minor: 1,
        identifier: None,
    };
    let ott = Channel {
        major: 0,
        minor: 0,
        identifier: Some("ott".into()),
    };
    let other = Channel {
        major: 13,
        minor: 2,
        identifier: None,
    };
    assert_eq!(
        cc::add_block_channels(1, &[other], &list).err(),
        Some(RequestError::UnknownChannel)
    );
    let c = cc::add_block_channels(1, &[thirteen, ott], &list).unwrap();
    let Some(Value::Array(sent)) = field(fields(&c), 0) else {
        panic!()
    };
    assert_eq!(sent.len(), 2);
    assert!(
        sent.iter()
            .all(|e| field(&e.value, 0) == Some(&Value::Null))
    );
    assert_eq!(field(&sent[1].value, 3), Some(&Value::Utf8("ott".into())));
}

// A time window's periods end after they start, and a day already in
// another window is not put in a second one.
// req: APP-6.13.5.2.2-019, APP-6.13.5.2.2-021, APP-6.13.7.11-004
#[test]
fn time_windows_are_well_formed() {
    let current = arr(vec![Value::Structure(vec![
        ctx(0, Value::Unsigned(4)),
        ctx(1, Value::Unsigned(0b0000_0010)),
        ctx(2, arr(vec![])),
    ])]);
    let ok = ((20, 0), (22, 0));
    assert_eq!(
        cc::set_block_content_time_window(1, None, 0b10, &[ok], &current).err(),
        Some(RequestError::DayTaken)
    );
    // Changing window 4 itself may keep its day.
    assert!(cc::set_block_content_time_window(1, Some(4), 0b10, &[ok], &current).is_ok());
    for bad in [
        ((9, 0), (8, 0)),
        ((9, 30), (9, 30)),
        ((9, 30), (9, 0)),
        ((24, 0), (24, 5)),
    ] {
        assert_eq!(
            cc::set_block_content_time_window(1, None, 0b100, &[bad], &current).err(),
            Some(RequestError::BadPeriod)
        );
    }
    assert_eq!(
        cc::set_block_content_time_window(1, None, 0, &[ok], &current).err(),
        Some(RequestError::EmptyWindow)
    );
    let c = cc::set_block_content_time_window(1, None, 0b100, &[ok], &current).unwrap();
    let w = field(fields(&c), 0).unwrap();
    assert_eq!(field(w, 0), Some(&Value::Null));
    assert_eq!(field(w, 1), Some(&Value::Unsigned(0b100)));
}
