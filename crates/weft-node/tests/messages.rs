//! Messages (App 1.16) on an application endpoint, end to end.

mod support;

use std::time::{Duration, SystemTime};

use support::NODE;
use support::wire::*;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::messages::{
    self as msg, Config, Message, MessageEffect, attr, cmd, completion, control, event, preference,
    priority,
};
use weft_node::app::{Device, DeviceError, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const KEY: &[u8] = b"screen";

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn full() -> Config {
    Config {
        confirmation: true,
        response: true,
        reply: true,
        protected: true,
        capacity: 8,
    }
}

fn setup(cfg: Config) -> T {
    setup_device(Device::new().with_messages(cfg))
}

fn setup_device(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    // A Basic Video Player has On/Off, Media Playback and Keypad Input
    // besides (DEV 10.2.4).
    let d = d
        .with_on_off(weft_node::app::on_off::Config {
            features: 0,
            on: true,
        })
        .with_media_playback(weft_node::app::media_playback::Config::new(0))
        .with_keypad_input(Default::default());
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0x0028, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(KEY, e, now).unwrap();
    w.node.take_effects();
    T { w, a, c, n }
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

fn c(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

fn mid(n: u8) -> [u8; 16] {
    [n; 16]
}

fn get(v: &Value, tag: u8) -> Option<&Value> {
    support::field(v, tag)
}

/// The fields of a PresentMessagesRequest.
fn present_fields(
    id: [u8; 16],
    ctl: u16,
    start: Option<u32>,
    duration: Option<u64>,
    responses: Option<Vec<(u32, &str)>>,
) -> Value {
    let opt = |v: Option<u64>| v.map_or(Value::Null, Value::Unsigned);
    let mut f = vec![
        c(0, Value::Bytes(id.to_vec())),
        c(1, u(priority::HIGH.into())),
        c(2, u(ctl.into())),
        c(3, opt(start.map(u64::from))),
        c(4, opt(duration)),
        c(5, Value::Utf8("Bin day tomorrow".into())),
    ];
    // Responses is mandatory with ConfirmationResponse; an empty list
    // when the test gives none.
    {
        let r = responses.unwrap_or_default();
        f.push(c(
            6,
            Value::Array(
                r.into_iter()
                    .map(|(id, l)| {
                        Element::anonymous(Value::Structure(vec![
                            c(0, u(id.into())),
                            c(1, Value::Utf8(l.into())),
                        ]))
                    })
                    .collect(),
            ),
        ));
    }
    Value::Structure(f)
}

impl T {
    fn rd(&mut self, at: u32) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, msg::ID, at).expect("readable")
    }

    fn invoke(&mut self, command: u32, fields: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self
            .w
            .invoke_at(a, c, n, msg::ID, command, fields, None)
            .expect("response");
        support::status(&r).status
    }

    fn present(&mut self, fields: Value) -> Status {
        self.invoke(cmd::PRESENT_MESSAGES_REQUEST, fields)
    }

    fn cancel(&mut self, ids: &[[u8; 16]]) -> Status {
        let list = ids
            .iter()
            .map(|i| Element::anonymous(Value::Bytes(i.to_vec())))
            .collect();
        self.invoke(
            cmd::CANCEL_MESSAGES_REQUEST,
            Value::Structure(vec![c(0, Value::Array(list))]),
        )
    }

    fn subscribe(&mut self) {
        let (a, c, n) = (self.a, self.c, self.n);
        // Urgent, so each event is reported as it happens.
        let path = EventPath {
            node: None,
            endpoint: Some(n),
            cluster: Some(msg::ID),
            event: None,
            is_urgent: Some(true),
        };
        self.w.subscribe_event_paths(a, c, vec![path], 60).unwrap();
        self.w.take_event_reports(a);
    }

    /// The events reported since the last call: (event, fields).
    fn events(&mut self) -> Vec<(u32, Value)> {
        self.w.advance(Duration::ZERO);
        let a = self.a;
        self.w
            .take_event_reports(a)
            .into_iter()
            .filter_map(|r| match r {
                EventReport::Data(d) => Some((d.path.event.unwrap_or(u32::MAX), d.data)),
                _ => None,
            })
            .collect()
    }

    fn effects(&mut self) -> Vec<MessageEffect> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::Messages(m) => Some(m),
                _ => None,
            })
            .collect()
    }

    fn report_active(&mut self, ids: &[[u8; 16]]) -> bool {
        let list = ids
            .iter()
            .map(|i| Element::anonymous(Value::Bytes(i.to_vec())))
            .collect();
        let now = self.w.now;
        let r = self.w.node.report_attribute(
            KEY,
            msg::ID,
            attr::ACTIVE_MESSAGE_IDS,
            Value::Array(list),
            now,
        );
        self.w.pump();
        r.is_ok()
    }

    fn complete(&mut self, fields: Value) -> bool {
        let now = self.w.now;
        let r = self
            .w
            .node
            .report_event(KEY, msg::ID, event::MESSAGE_COMPLETE, fields, now);
        self.w.pump();
        r.is_ok()
    }

    fn messages(&mut self) -> Vec<Value> {
        match self.rd(attr::MESSAGES) {
            Value::Array(m) => m.into_iter().map(|e| e.value).collect(),
            v => panic!("{v:?}"),
        }
    }
}

fn ids(v: &Value) -> Vec<Vec<u8>> {
    let Value::Array(m) = v else { panic!() };
    m.iter()
        .map(|e| match &e.value {
            Value::Bytes(b) => b.clone(),
            _ => panic!(),
        })
        .collect()
}

// A queued message appears in Messages with every field the client sent
// and the client's fabric, a MessageQueued event names it to that fabric,
// and the thing is told to present it at once (no StartTime), with the
// node that sent it.
// req: APP-1.16.1-001, APP-1.16.4-001, APP-1.16.6.1-001, APP-1.16.7.1-001, APP-1.16.7.1-003, APP-1.16.8.1-001, APP-1.16.8.1.1-001, APP-1.16.7.1.1-001, APP-1.16.7.1.2-001, APP-1.16.7.1.3-001, APP-1.16.7.1.4-002, APP-1.16.7.1.5-002, APP-1.16.7.1.6-001, APP-1.16.5.2.5-004, APP-1.16.5.2.5-005, APP-1.16.5.2.5-006, APP-1.16.5.2.5-008, APP-1.16.5.2.5-010, APP-1.16.5.2.5-011
#[test]
fn a_message_is_queued_and_presented() {
    let mut t = setup(full());
    assert_eq!(t.rd(CLUSTER_REVISION), u(3));
    assert_eq!(t.rd(FEATURE_MAP), u(0b1111));
    t.subscribe();
    let ctl = control::CONFIRMATION_REQUIRED | control::RESPONSE_REQUIRED;
    let st = t.present(present_fields(
        mid(1),
        ctl,
        None,
        None,
        Some(vec![(1, "Yes"), (2, "No")]),
    ));
    assert_eq!(st, Status::SUCCESS);
    let m = t.messages();
    assert_eq!(m.len(), 1);
    assert_eq!(get(&m[0], 0), Some(&Value::Bytes(mid(1).to_vec())));
    assert_eq!(get(&m[0], 1), Some(&u(priority::HIGH.into())));
    assert_eq!(get(&m[0], 2), Some(&u(ctl.into())));
    assert_eq!(get(&m[0], 3), Some(&Value::Null));
    assert_eq!(get(&m[0], 4), Some(&Value::Null));
    assert_eq!(get(&m[0], 5), Some(&Value::Utf8("Bin day tomorrow".into())));
    let Some(Value::Array(r)) = get(&m[0], 6) else {
        panic!()
    };
    assert_eq!(r.len(), 2);
    assert_eq!(get(&m[0], 0xFE), Some(&u(1)));
    let ev = t.events();
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].0, event::MESSAGE_QUEUED);
    assert_eq!(get(&ev[0].1, 0), Some(&Value::Bytes(mid(1).to_vec())));
    assert_eq!(get(&ev[0].1, 0xFE), Some(&u(1)));
    let origin = t.w.admins[t.a].node_id;
    assert_eq!(
        t.effects(),
        vec![MessageEffect::Present(Message {
            id: mid(1),
            priority: priority::HIGH,
            control: ctl,
            start: None,
            duration: None,
            text: "Bin day tomorrow".into(),
            responses: vec![(1, "Yes".into()), (2, "No".into())],
            fabric: 1,
            origin: Some(origin),
        })]
    );
    // Nothing is on show until the thing says so.
    assert_eq!(t.rd(attr::ACTIVE_MESSAGE_IDS), Value::Array(vec![]));
}

// The thing reports what it shows: ActiveMessageIDs follows, with a
// MessagePresented for each message newly on show. The user's answer
// comes as a MessageComplete with the response picked, the reply and the
// preference; the message stays queued with MessageConfirmed set and
// leaves ActiveMessageIDs.
// req: APP-1.16.6.2-001, APP-1.16.8.1.1-002, APP-1.16.8.1.1-003, APP-1.16.8.1.1-004, APP-1.16.8.1.1-005, APP-1.16.8.1.1-006, APP-1.16.8.1.1-008, APP-1.16.8.1.1-010, APP-1.16.4.1-001, APP-1.16.4.2-001, APP-1.16.4.3-001, APP-1.16.5.2.1-001, APP-1.16.5.2.2-001, APP-1.16.5.2.3-001, APP-1.16.5.2.4-001, APP-1.16.5.2.5-016
#[test]
fn the_user_confirms_a_message() {
    let mut t = setup(full());
    let ctl = control::CONFIRMATION_REQUIRED | control::RESPONSE_REQUIRED | control::REPLY_MESSAGE;
    t.present(present_fields(
        mid(1),
        ctl,
        None,
        None,
        Some(vec![(7, "Yes"), (9, "No")]),
    ));
    t.subscribe();
    // An ID the node never handed over is not on show.
    assert!(!t.report_active(&[mid(5)]));
    assert!(t.report_active(&[mid(1)]));
    assert_eq!(ids(&t.rd(attr::ACTIVE_MESSAGE_IDS)), vec![mid(1).to_vec()]);
    let ev = t.events();
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].0, event::MESSAGE_PRESENTED);
    assert_eq!(get(&ev[0].1, 0), Some(&Value::Bytes(mid(1).to_vec())));
    // Shown again: no second event.
    assert!(t.report_active(&[mid(1)]));
    assert!(t.events().is_empty());
    // A response that is not one of the message's options.
    assert!(!t.complete(completion(mid(1), Some(8), None, None)));
    assert!(t.complete(completion(
        mid(1),
        Some(9),
        Some("put it out"),
        Some(preference::REDUCED)
    )));
    let ev = t.events();
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].0, event::MESSAGE_COMPLETE);
    let d = &ev[0].1;
    assert_eq!(get(d, 0), Some(&Value::Bytes(mid(1).to_vec())));
    assert_eq!(get(d, 1), Some(&u(9)));
    assert_eq!(get(d, 2), Some(&Value::Utf8("put it out".into())));
    assert_eq!(get(d, 3), Some(&u(preference::REDUCED.into())));
    assert_eq!(get(d, 0xFE), Some(&u(1)));
    let m = t.messages();
    assert_eq!(m.len(), 1);
    assert_eq!(
        get(&m[0], 2),
        Some(&u((ctl | control::MESSAGE_CONFIRMED).into()))
    );
    assert_eq!(t.rd(attr::ACTIVE_MESSAGE_IDS), Value::Array(vec![]));
    // Completed once only.
    assert!(!t.complete(completion(mid(1), None, None, None)));
}

// A reply goes into MessageComplete only for a message that asked for
// one; a response only for one that required a response; with no
// options offered, the generic acknowledgement completes with no ID. A
// message that needs no confirmation leaves the queue once complete.
// req: APP-1.16.8.1.1-009, APP-1.16.7.1.7-003, APP-1.16.5.2.5-014, APP-1.16.5.2.3-001
#[test]
fn replies_and_responses_only_when_asked_for() {
    let mut t = setup(full());
    t.present(present_fields(mid(2), 0, None, None, None));
    t.present(present_fields(
        mid(3),
        control::CONFIRMATION_REQUIRED | control::RESPONSE_REQUIRED,
        None,
        None,
        Some(vec![]),
    ));
    t.subscribe();
    assert!(t.complete(completion(mid(2), Some(4), Some("hi"), None)));
    let ev = t.events();
    assert_eq!(get(&ev[0].1, 1), Some(&Value::Null));
    assert_eq!(get(&ev[0].1, 2), Some(&Value::Null));
    assert_eq!(get(&ev[0].1, 3), Some(&Value::Null));
    assert_eq!(t.messages().len(), 1);
    // The plain "OK" of a message with no options.
    assert!(t.complete(completion(mid(3), None, None, Some(preference::ALLOWED))));
    let ev = t.events();
    assert_eq!(get(&ev[0].1, 1), Some(&Value::Null));
    assert_eq!(get(&ev[0].1, 3), Some(&u(0)));
}

// A message runs out when its Duration has passed since it started: it
// leaves the queue, the thing stops presenting it, and a MessageComplete
// with no response, reply or preference says so.
// req: APP-1.16.7.1.5-001, APP-1.16.5.2.5-009, APP-1.16.8.1.1-004, APP-1.16.8.1.1-007, APP-1.16.8.1.1-009, APP-1.16.8.1.1-011
#[test]
fn a_message_runs_out() {
    let mut t = setup(full());
    t.present(present_fields(
        mid(4),
        control::CONFIRMATION_REQUIRED | control::RESPONSE_REQUIRED | control::REPLY_MESSAGE,
        None,
        Some(5000),
        Some(vec![(1, "OK")]),
    ));
    assert!(t.report_active(&[mid(4)]));
    t.effects();
    t.subscribe();
    t.w.advance(Duration::from_millis(4900));
    assert_eq!(t.messages().len(), 1);
    t.w.advance(Duration::from_millis(100));
    assert!(t.messages().is_empty());
    assert_eq!(t.rd(attr::ACTIVE_MESSAGE_IDS), Value::Array(vec![]));
    assert_eq!(t.effects(), vec![MessageEffect::Withdraw(mid(4))]);
    let ev = t.events();
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].0, event::MESSAGE_COMPLETE);
    for tag in [1, 2, 3] {
        assert_eq!(get(&ev[0].1, tag), Some(&Value::Null), "field {tag}");
    }
}

// A message with a StartTime waits for it by the wall clock, and its
// Duration counts from it; without a clock it waits for one.
// req: APP-1.16.7.1.4-001, APP-1.16.5.2.5-007, APP-1.16.7.1.5-001
#[test]
fn a_message_waits_for_its_start() {
    let mut t = setup(full());
    // 2026-01-01 00:00:00 UTC, as epoch-s.
    let utc = SystemTime::UNIX_EPOCH + Duration::from_secs(1_767_225_600);
    let epoch_s = (1_767_225_600 - 946_684_800) as u32;
    t.present(present_fields(
        mid(5),
        0,
        Some(epoch_s + 10),
        Some(1000),
        None,
    ));
    t.w.advance(Duration::from_secs(20));
    assert!(t.effects().is_empty(), "no clock, no start");
    let now = t.w.now;
    t.w.node.set_wall_clock(Some((utc, 0)), now).unwrap();
    assert!(t.effects().is_empty());
    t.w.advance(Duration::from_millis(9999));
    assert!(t.effects().is_empty());
    t.w.advance(Duration::from_millis(1));
    assert!(matches!(&t.effects()[..], [MessageEffect::Present(m)] if m.id == mid(5)));
    t.w.advance(Duration::from_millis(1000));
    assert!(t.messages().is_empty());
}

// A full queue takes nothing more and answers RESOURCE_EXHAUSTED; a
// repeated MessageID is refused; response IDs must be unique.
// req: APP-1.16.7.1-002, APP-1.16.7.1.7-002, APP-1.16.5.2.5-013
#[test]
fn the_queue_has_a_capacity() {
    let mut t = setup(Config {
        capacity: 2,
        ..full()
    });
    assert_eq!(
        t.present(present_fields(mid(1), 0, None, None, None)),
        Status::SUCCESS
    );
    assert_eq!(
        t.present(present_fields(mid(1), 0, None, None, None)),
        Status::ALREADY_EXISTS
    );
    assert_eq!(
        t.present(present_fields(
            mid(2),
            control::RESPONSE_REQUIRED,
            None,
            None,
            Some(vec![(1, "A"), (1, "B")])
        )),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.present(present_fields(mid(2), 0, None, None, None)),
        Status::SUCCESS
    );
    assert_eq!(
        t.present(present_fields(mid(3), 0, None, None, None)),
        Status::RESOURCE_EXHAUSTED
    );
    assert_eq!(t.messages().len(), 2);
}

// The control bits and response options follow the features: without
// ConfirmationResponse there are no options and no ResponseRequired;
// without ProtectedMessages no MessageProtected; options of a message
// that requires no response are dropped. Priority and the enumerations
// take their defined values only.
// req: APP-1.16.4.4-001, APP-1.16.5.2.5-001, APP-1.16.7.1.7-004, APP-1.16.5.2.5-015, APP-1.16.5.2.5-012, APP-1.16.5.2.5-017, APP-1.16.7.1.7-001, APP-1.16.5.2.5-002
#[test]
fn features_shape_messages() {
    let mut t = setup(Config {
        confirmation: true,
        ..Config::default()
    });
    assert_eq!(t.rd(FEATURE_MAP), u(0b0001));
    for bit in [
        control::RESPONSE_REQUIRED,
        control::REPLY_MESSAGE,
        control::MESSAGE_PROTECTED,
    ] {
        assert_eq!(
            t.present(present_fields(mid(1), bit, None, None, None)),
            Status::CONSTRAINT_ERROR
        );
    }
    assert_eq!(
        t.present(present_fields(
            mid(1),
            control::CONFIRMATION_REQUIRED,
            None,
            None,
            Some(vec![(1, "A")])
        )),
        Status::SUCCESS
    );
    let m = t.messages();
    assert_eq!(get(&m[0], 6), None);
    // With the features, options without ResponseRequired are dropped.
    let mut t = setup(full());
    t.present(present_fields(
        mid(1),
        control::MESSAGE_PROTECTED,
        None,
        None,
        Some(vec![(1, "A")]),
    ));
    let m = t.messages();
    assert_eq!(get(&m[0], 6), Some(&Value::Array(vec![])));
    assert_eq!(get(&m[0], 2), Some(&u(control::MESSAGE_PROTECTED.into())));
    let mut f = present_fields(mid(2), 0, None, None, None);
    if let Value::Structure(m) = &mut f {
        m[1] = c(1, u(4));
    }
    assert_eq!(t.present(f), Status::CONSTRAINT_ERROR);
    // A preference outside FutureMessagePreferenceEnum.
    assert!(!t.complete(completion(mid(1), None, None, Some(5))));
    assert!(t.complete(completion(mid(1), None, None, Some(preference::BANNED))));
    // ConfirmationResponse needs ReceivedConfirmation.
    let w = World::new(CommissioningFlow::Standard);
    assert!(matches!(
        w.node.device(Device::new().with_messages(Config {
            response: true,
            ..Config::default()
        })),
        Err(DeviceError::Setting(msg::ID))
    ));
}

// Cancelling removes a fabric's own messages, stops their presentation
// and drops them from ActiveMessageIDs; another fabric's messages and
// unknown IDs are passed over. Each fabric reads its own messages, but
// ActiveMessageIDs shows every message on show. A fabric that leaves
// takes its messages with it.
// req: APP-1.16.7.1.7-005, APP-1.16.7.1.7-006, APP-1.16.7.1.7-007, APP-1.16.6.2-002, APP-1.16.6.1-002
#[test]
fn fabrics_cancel_their_own_messages() {
    let mut t = setup(full());
    t.present(present_fields(mid(1), 0, None, None, None));
    // A second fabric, over its PASE session.
    let (a, c0) = (t.a, t.c);
    let r =
        t.w.invoke_timed(
            a,
            c0,
            weft_node::clusters::administrator_commissioning::ID,
            weft_node::clusters::administrator_commissioning::cmd::OPEN_COMMISSIONING_WINDOW,
            ocw_fields(300, 34567890, 1234),
        )
        .unwrap();
    assert_eq!(support::status(&r), StatusIB::SUCCESS);
    let b = t.w.admin();
    let p = t.w.pase(b, 34567890).unwrap();
    let root = OtherRoot::new(&mut t.w.drbg);
    assert_eq!(t.w.add_noc_other(b, p, &root, NODE + 1), 2);
    t.a = b;
    t.c = p;
    assert_eq!(
        t.present(present_fields(mid(2), 0, None, None, None)),
        Status::SUCCESS
    );
    t.effects();
    assert!(t.report_active(&[mid(1), mid(2)]));
    // Fabric 2 sees its own message only, and both on show.
    let m = t.messages();
    assert_eq!(m.len(), 1);
    assert_eq!(get(&m[0], 0), Some(&Value::Bytes(mid(2).to_vec())));
    assert_eq!(ids(&t.rd(attr::ACTIVE_MESSAGE_IDS)).len(), 2);
    // Fabric 2 cannot cancel fabric 1's message, nor an unknown one.
    assert_eq!(t.cancel(&[mid(1), mid(9)]), Status::SUCCESS);
    assert!(t.effects().is_empty());
    assert_eq!(ids(&t.rd(attr::ACTIVE_MESSAGE_IDS)).len(), 2);
    assert_eq!(t.cancel(&[mid(2)]), Status::SUCCESS);
    assert_eq!(t.effects(), vec![MessageEffect::Withdraw(mid(2))]);
    assert_eq!(ids(&t.rd(attr::ACTIVE_MESSAGE_IDS)), vec![mid(1).to_vec()]);
    assert!(t.messages().is_empty());
    // Back on fabric 1: its message is still there; cancelling it ends
    // its presentation.
    t.a = a;
    t.c = c0;
    assert_eq!(t.messages().len(), 1);
    assert_eq!(t.cancel(&[mid(1)]), Status::SUCCESS);
    assert_eq!(t.effects(), vec![MessageEffect::Withdraw(mid(1))]);
    assert_eq!(t.rd(attr::ACTIVE_MESSAGE_IDS), Value::Array(vec![]));
}

// On a bridged device that follows its thing, the thing takes each new
// message before the client hears it was queued; a message the thing
// refuses leaves the queue again and the client hears the failure.
// req: APP-1.16.7.1-001
#[test]
fn a_followed_thing_takes_its_messages() {
    let mut t = setup_device(Device::new().with_messages(full()).following_reports());
    let (a, s, n) = (t.a, t.c, t.n);
    let i = t.w.start_invoke_at(
        a,
        s,
        n,
        msg::ID,
        cmd::PRESENT_MESSAGES_REQUEST,
        present_fields(mid(1), 0, None, None, None),
        None,
    );
    let cmds = t.w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    assert!(matches!(
        &cmds[0].1.effects[..],
        [Effect::Messages(MessageEffect::Present(m))] if m.id == mid(1)
    ));
    let now = t.w.now;
    t.w.node
        .complete_command(cmds[0].1.ticket, Err(Status::FAILURE), now)
        .unwrap();
    t.w.pump();
    let r =
        t.w.events_of(a, i)
            .into_iter()
            .find_map(|e| match e {
                weft_im::engine::client::ClientEvent::InvokeResponse(_, r) => Some(r),
                _ => None,
            })
            .unwrap();
    assert_eq!(support::status(&r).status, Status::FAILURE);
    assert!(t.messages().is_empty());
    // Taken: it stays.
    let i = t.w.start_invoke_at(
        a,
        s,
        n,
        msg::ID,
        cmd::PRESENT_MESSAGES_REQUEST,
        present_fields(mid(2), 0, None, None, None),
        None,
    );
    let cmds = t.w.node.take_commands();
    let now = t.w.now;
    t.w.node
        .complete_command(cmds[0].1.ticket, Ok(()), now)
        .unwrap();
    t.w.pump();
    assert!(!t.w.events_of(a, i).is_empty());
    assert_eq!(t.messages().len(), 1);
}

// Options of a message that requires no response are ignored as a
// whole: even repeated response IDs do not refuse the message.
// req: APP-1.16.7.1.7-004, APP-1.16.5.2.5-015
#[test]
fn options_without_response_required_are_ignored() {
    let mut t = setup(full());
    assert_eq!(
        t.present(present_fields(
            mid(1),
            0,
            None,
            None,
            Some(vec![(1, "A"), (1, "B")])
        )),
        Status::SUCCESS
    );
    let m = t.messages();
    assert_eq!(get(&m[0], 6), Some(&Value::Array(vec![])));
}

// A fabric that leaves takes its messages with it: they leave the queue
// and their presentation ends.
// req: CORE-11.10.7.2-020
#[test]
fn a_leaving_fabric_takes_its_messages() {
    let mut t = setup(full());
    let (a1, c1) = (t.a, t.c);
    let r =
        t.w.invoke_timed(
            a1,
            c1,
            weft_node::clusters::administrator_commissioning::ID,
            weft_node::clusters::administrator_commissioning::cmd::OPEN_COMMISSIONING_WINDOW,
            ocw_fields(300, 34567890, 1234),
        )
        .unwrap();
    assert_eq!(support::status(&r), StatusIB::SUCCESS);
    let b = t.w.admin();
    let p = t.w.pase(b, 34567890).unwrap();
    let root = OtherRoot::new(&mut t.w.drbg);
    assert_eq!(t.w.add_noc_other(b, p, &root, NODE + 1), 2);
    t.a = b;
    t.c = p;
    assert_eq!(
        t.present(present_fields(mid(2), 0, None, None, None)),
        Status::SUCCESS
    );
    t.effects();
    assert!(t.report_active(&[mid(2)]));
    t.a = a1;
    t.c = c1;
    let _ = t.w.invoke(
        a1,
        c1,
        weft_node::clusters::operational_credentials::ID,
        weft_node::clusters::operational_credentials::cmd::REMOVE_FABRIC,
        Value::Structure(vec![c(0, u(2))]),
        Some(weft_node::clusters::operational_credentials::cmd::NOC_RESPONSE),
    );
    t.w.pump();
    assert_eq!(t.effects(), vec![MessageEffect::Withdraw(mid(2))]);
    assert_eq!(t.rd(attr::ACTIVE_MESSAGE_IDS), Value::Array(vec![]));
    let (n,) = (t.n,);
    let Ok(Value::Array(all)) = t.w.read_unfiltered_at(a1, c1, n, msg::ID, attr::MESSAGES) else {
        panic!()
    };
    assert!(all.is_empty());
}
