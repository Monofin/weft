//! The initiator side: Read, Subscribe as subscriber, Write and Invoke
//! (8.3.1.3, 8.4.3.4, 8.5, 8.7, 8.8.3.3, 10.6.4.3.1, 10.7).

mod support;

use std::time::{Duration, Instant};

use support::*;
use weft_im::engine::client::{Client, ClientEvent, Command, list_write};
use weft_im::*;
use weft_tlv::{Element, Tag, Value};

type C = Client<u32, u8>;

fn feed<M: ActionMessage>(c: &mut C, net: &mut Net, x: u32, m: &M, now: Instant) {
    c.receive(net, x, &case(LOCAL, 1), M::OPCODE as u8, &m.encode(), now);
}

fn report(sub: Option<u32>, more: bool, suppress: bool) -> ReportData {
    ReportData {
        subscription_id: sub,
        attribute_reports: vec![AttributeReport::Data(AttributeData {
            data_version: Some(1),
            path: AttributePath::new(1, PROBE, attr::LIMIT),
            data: Value::Unsigned(3),
        })],
        more_chunked_messages: more,
        suppress_response: suppress,
        ..Default::default()
    }
}

// req: CORE-10.7.3-003, CORE-8.4.3.4-001, CORE-8.4.3.4-002, CORE-8.4.3.4-003, CORE-8.4.2.2-001, CORE-8.4.2.2-002
#[test]
fn a_read_acknowledges_each_chunk_unless_suppressed() {
    let mut c = C::new();
    let mut net = Net::default();
    let now = Instant::now();
    let i = c
        .read(
            &mut net,
            1,
            &ReadRequest {
                attribute_requests: vec![AttributePath::new(1, PROBE, attr::LIMIT)],
                fabric_filtered: true,
                ..Default::default()
            },
        )
        .unwrap();
    let x = net.opened[0].1;
    let _: ReadRequest = net.only();
    feed(&mut c, &mut net, x, &report(None, true, false), now);
    assert_eq!(net.status(), Status::SUCCESS);
    feed(&mut c, &mut net, x, &report(None, false, true), now);
    assert!(net.sent.is_empty());
    let ev = c.take_events();
    assert_eq!(ev.len(), 3);
    assert!(matches!(ev[0], ClientEvent::Report { interaction: Some(j), .. } if j == i));
    assert_eq!(ev[2], ClientEvent::ReadDone(i));
}

// req: CORE-8.5.3.3-001, CORE-8.5-012, CORE-8.5-013, CORE-8.5-016
#[test]
fn a_subscriber_tracks_its_subscription() {
    let mut c = C::new();
    let mut net = Net::default();
    let mut now = Instant::now();
    let r = SubscribeRequest {
        min_interval_floor: 0,
        max_interval_ceiling: 30,
        attribute_requests: vec![AttributePath::new(1, PROBE, attr::LIMIT)],
        fabric_filtered: true,
        ..Default::default()
    };
    let i = c.subscribe(&mut net, 1, Some(LOCAL), &r).unwrap();
    let x = net.opened[0].1;
    let _: SubscribeRequest = net.only();
    feed(&mut c, &mut net, x, &report(Some(77), false, false), now);
    assert_eq!(net.status(), Status::SUCCESS);
    feed(
        &mut c,
        &mut net,
        x,
        &SubscribeResponse {
            subscription_id: 77,
            max_interval: 30,
        },
        now,
    );
    assert!(c.take_events().contains(&ClientEvent::SubscriptionActive {
        interaction: i,
        id: 77,
        max_interval: 30
    }));
    // A report on a new exchange from the publisher.
    now += Duration::from_secs(20);
    feed(&mut c, &mut net, 500, &report(Some(77), false, false), now);
    assert_eq!(net.status(), Status::SUCCESS);
    // One for a subscription that is not active.
    feed(&mut c, &mut net, 501, &report(Some(78), false, false), now);
    assert_eq!(net.status(), Status::INVALID_SUBSCRIPTION);
    // Liveness: nothing within the max interval of the last report.
    assert_eq!(c.poll_timeout(), Some(now + Duration::from_secs(30)));
    c.handle_timeout(now + Duration::from_secs(29));
    assert_eq!(c.subscriptions(), vec![77]);
    c.handle_timeout(now + Duration::from_secs(30));
    assert!(c.subscriptions().is_empty());
    assert!(
        c.take_events()
            .contains(&ClientEvent::SubscriptionEnded(77))
    );
    // Its reports are refused from then on.
    feed(&mut c, &mut net, 502, &report(Some(77), false, false), now);
    assert_eq!(net.status(), Status::INVALID_SUBSCRIPTION);
}

fn items(n: u64) -> Vec<AttributeData> {
    (0..n)
        .map(|i| AttributeData {
            data_version: None,
            path: AttributePath::new(1, PROBE, attr::LIMIT),
            data: Value::Unsigned(i),
        })
        .collect()
}

// req: CORE-10.7.6.2-001, CORE-10.7.6.2-003, CORE-8.7.3.5-001, CORE-8.7.2.2-002
#[test]
fn a_large_write_is_chunked_and_paced_by_write_responses() {
    let mut c = C::new();
    let mut net = Net::default();
    let now = Instant::now();
    let i = c.write(&mut net, 1, items(20), None, false, 80).unwrap();
    let x = net.opened[0].1;
    let mut n = 0;
    loop {
        let m: WriteRequest = net.only();
        assert!(!m.timed_request);
        n += m.write_requests.len();
        if !m.more_chunked_messages {
            assert!(!m.suppress_response);
            break;
        }
        // Nothing more until the response.
        assert!(net.sent.is_empty());
        feed(
            &mut c,
            &mut net,
            x,
            &WriteResponse {
                write_responses: vec![],
            },
            now,
        );
    }
    assert_eq!(n, 20);
    feed(
        &mut c,
        &mut net,
        x,
        &WriteResponse {
            write_responses: vec![],
        },
        now,
    );
    assert!(c.take_events().contains(&ClientEvent::WriteDone(i)));
}

// req: CORE-10.7.6.2-004, CORE-8.7.4.2-001, CORE-8.7.4.2-002, CORE-8.7.2.2-001, CORE-8.7.2.2-002
#[test]
fn a_timed_write_sends_the_timed_request_first_and_is_never_chunked() {
    let mut c = C::new();
    let mut net = Net::default();
    let now = Instant::now();
    assert!(
        c.write(&mut net, 1, items(20), Some(500), false, 80)
            .is_err()
    );
    assert!(net.sent.is_empty());
    let _ = c
        .write(&mut net, 1, items(2), Some(500), false, 1024)
        .unwrap();
    let x = net.opened.last().unwrap().1;
    assert_eq!(net.only::<TimedRequest>().timeout_ms, 500);
    feed(
        &mut c,
        &mut net,
        x,
        &StatusResponse {
            status: Status::SUCCESS,
        },
        now,
    );
    let w: WriteRequest = net.only();
    assert!(w.timed_request && !w.more_chunked_messages);
}

// req: CORE-8.3.1.3-001, CORE-8.3.1.3-002, CORE-8.3.1.3-003
#[test]
fn an_error_status_ends_the_interaction_and_is_reported() {
    let mut c = C::new();
    let mut net = Net::default();
    let now = Instant::now();
    let i = c
        .invoke(&mut net, 1, vec![cmd_toggle(1, None)], Some(100), false)
        .unwrap();
    let x = net.opened[0].1;
    let _: TimedRequest = net.only();
    feed(
        &mut c,
        &mut net,
        x,
        &StatusResponse {
            status: Status::BUSY,
        },
        now,
    );
    assert!(net.sent.is_empty());
    assert_eq!(
        c.take_events(),
        vec![ClientEvent::Failed(i, Some(Status::BUSY))]
    );
    assert!(!c.owns(x));
}

fn cmd_toggle(e: u16, r: Option<u16>) -> Command {
    Command {
        data: CommandData {
            path: CommandPath::new(e, PROBE, cmd::TOGGLE),
            fields: Some(Value::Structure(vec![])),
            command_ref: r,
        },
        response: None,
    }
}

fn cmd_query(e: u16, r: Option<u16>) -> Command {
    Command {
        data: CommandData {
            path: CommandPath::new(e, PROBE, cmd::QUERY),
            fields: Some(Value::Structure(vec![Element::new(
                Tag::Context(0),
                Value::Unsigned(1),
            )])),
            command_ref: r,
        },
        response: Some(cmd::QUERY_RESPONSE),
    }
}

fn data(e: u16, cl: u32, c: u32, r: Option<u16>) -> InvokeResponse {
    InvokeResponse::Command(CommandData {
        path: CommandPath::new(e, cl, c),
        fields: Some(Value::Structure(vec![])),
        command_ref: r,
    })
}

// req: CORE-8.8.3.3-001, CORE-8.8.3.3-002, CORE-8.8.3.3-003, CORE-8.8.3.3-004, CORE-8.8.3.3-005, CORE-8.8.3.3-006, CORE-8.8.3.3-007, CORE-10.7.10.3-002, CORE-8.8.2.2-002
#[test]
fn invoke_responses_are_matched_checked_and_completed() {
    let mut c = C::new();
    let mut net = Net::default();
    let now = Instant::now();
    let i = c
        .invoke(
            &mut net,
            1,
            vec![
                cmd_query(1, Some(1)),
                cmd_toggle(2, Some(2)),
                cmd_query(2, Some(3)),
            ],
            None,
            false,
        )
        .unwrap();
    let x = net.opened[0].1;
    let r: InvokeRequest = net.only();
    assert!(!r.timed_request);
    // First chunk: a response from the wrong cluster, and the right one.
    let first = InvokeResponseMessage {
        invoke_responses: vec![
            data(1, 0x0006, cmd::QUERY_RESPONSE, Some(1)),
            data(1, PROBE, cmd::QUERY_RESPONSE, Some(1)),
        ],
        more_chunked_messages: true,
        ..Default::default()
    };
    feed(&mut c, &mut net, x, &first, now);
    assert_eq!(net.status(), Status::SUCCESS);
    // Last chunk: a status for 2, an unexpected command for 3.
    let status2 = InvokeResponse::Status(CommandStatus {
        path: CommandPath::new(2, PROBE, cmd::TOGGLE),
        status: StatusIB::new(Status::SUCCESS),
        command_ref: Some(2),
    });
    let last = InvokeResponseMessage {
        invoke_responses: vec![status2.clone(), data(2, PROBE, 0x77, Some(3))],
        ..Default::default()
    };
    feed(&mut c, &mut net, x, &last, now);
    assert!(net.sent.is_empty());
    let ev = c.take_events();
    assert_eq!(
        ev,
        vec![
            ClientEvent::InvokeResponse(i, data(1, PROBE, cmd::QUERY_RESPONSE, Some(1))),
            ClientEvent::InvokeResponse(i, status2),
            ClientEvent::InvokeResponse(
                i,
                InvokeResponse::Status(CommandStatus {
                    path: CommandPath::new(2, PROBE, cmd::QUERY),
                    status: StatusIB::new(Status::NO_COMMAND_RESPONSE),
                    command_ref: Some(3)
                })
            ),
            ClientEvent::InvokeDone(i),
        ]
    );
}

// req: CORE-8.8.2.2-004, CORE-8.9.4.3-001
#[test]
fn an_invalid_batch_is_not_sent() {
    let mut c = C::new();
    let mut net = Net::default();
    assert!(
        c.invoke(
            &mut net,
            1,
            vec![cmd_toggle(1, Some(1)), cmd_toggle(1, Some(2))],
            None,
            false
        )
        .is_err()
    );
    assert!(
        c.invoke(
            &mut net,
            1,
            vec![cmd_toggle(1, Some(1)), cmd_toggle(2, Some(1))],
            None,
            false
        )
        .is_err()
    );
    assert!(
        c.invoke(
            &mut net,
            1,
            vec![cmd_toggle(1, Some(1)), cmd_toggle(2, None)],
            None,
            false
        )
        .is_err()
    );
    assert!(net.sent.is_empty());
}

// req: CORE-10.6.4.3.1-005, CORE-10.6.4.3.1-006, CORE-10.6.4.3.1-008, CORE-10.6.4.3.1-009, CORE-10.6.4.3.1-011, CORE-8.9.2.8-001
#[test]
fn list_writes_follow_the_list_encoding_rules() {
    let p = AttributePath::new(0, 0x1F, 0);
    let entries: Vec<Value> = (0..30u8).map(|i| Value::Bytes(vec![i; 16])).collect();
    // ACL or Extension: whole when it fits.
    let whole = list_write(p, entries[..3].to_vec(), Some(4), 1024, true);
    assert_eq!(whole.len(), 1);
    assert!(!whole[0].path.list_append);
    // Not when it does not: a REPLACE with what fits, then ADDs.
    let split = list_write(p, entries.clone(), Some(4), 200, true);
    let Value::Array(head) = &split[0].data else {
        panic!()
    };
    assert!(!head.is_empty() && head.len() < 30);
    assert_eq!(split.len(), 1 + 30 - head.len());
    assert!(
        split[1..]
            .iter()
            .all(|d| d.path.list_append && d.data_version.is_none())
    );
    // Other lists: an empty REPLACE and an ADD per entry, always.
    let other = list_write(
        AttributePath::new(1, PROBE, attr::BIG),
        entries[..2].to_vec(),
        Some(9),
        1024,
        false,
    );
    assert_eq!(other.len(), 3);
    assert_eq!(other[0].data, Value::Array(vec![]));
    assert_eq!(other[0].data_version, Some(9));
    assert!(other[1].path.list_append && other[2].path.list_append);
    // No DataVersion on a wildcard path.
    let wild = list_write(
        AttributePath {
            endpoint: None,
            ..p
        },
        entries[..1].to_vec(),
        Some(4),
        1024,
        true,
    );
    assert_eq!(wild[0].data_version, None);
}

// req: CORE-8.2.5.2-002
#[test]
fn each_interaction_starts_its_own_transaction() {
    let mut c = C::new();
    let mut net = Net::default();
    let r = ReadRequest {
        attribute_requests: vec![AttributePath::new(1, PROBE, attr::LIMIT)],
        fabric_filtered: true,
        ..Default::default()
    };
    let a = c.read(&mut net, 1, &r).unwrap();
    let b = c.read(&mut net, 1, &r).unwrap();
    let w = c.write(&mut net, 1, items(1), None, false, 1024).unwrap();
    assert!(a != b && b != w && a != w);
    let xs: Vec<u32> = net.opened.iter().map(|(_, x)| *x).collect();
    assert_eq!(xs.len(), 3);
    assert!(xs[0] != xs[1] && xs[1] != xs[2] && xs[0] != xs[2]);
    let on: Vec<u32> = net.take().iter().map(|s| s.exchange).collect();
    assert_eq!(on, xs);
}

// req: CORE-8.2.1.7-004
#[test]
fn paths_a_server_did_not_filter_are_taken_as_reported() {
    // A server that pre-dates WildcardPathFlags reports the root node the
    // flags asked it to skip; the client takes the report as it is.
    let mut c = C::new();
    let mut net = Net::default();
    let now = Instant::now();
    let flagged = AttributePath {
        endpoint: None,
        wildcard_path_flags: Some(weft_im::path::wildcard_flags::SKIP_ROOT_NODE),
        wildcard_filter_configuration_version: Some(5),
        ..AttributePath::new(0, 0x1D, 0)
    };
    let i = c
        .read(
            &mut net,
            1,
            &ReadRequest {
                attribute_requests: vec![flagged],
                fabric_filtered: true,
                ..Default::default()
            },
        )
        .unwrap();
    let x = net.opened[0].1;
    net.take();
    let root = AttributeData {
        data_version: Some(1),
        path: AttributePath::new(0, 0x1D, 0),
        data: Value::Array(vec![]),
    };
    let one = AttributeData {
        path: AttributePath::new(1, 0x1D, 0),
        ..root.clone()
    };
    let rep = ReportData {
        attribute_reports: vec![AttributeReport::Data(root), AttributeReport::Data(one)],
        suppress_response: true,
        ..Default::default()
    };
    feed(&mut c, &mut net, x, &rep, now);
    assert!(net.sent.is_empty());
    let ev = c.take_events();
    assert!(
        matches!(&ev[0], ClientEvent::Report { attributes, .. } if attributes.len() == 2),
        "{ev:?}"
    );
    assert_eq!(ev.last(), Some(&ClientEvent::ReadDone(i)));
}

// req: CORE-10.6.4.3.1-010
#[test]
fn a_failed_list_write_reports_what_each_chunk_did() {
    let mut c = C::new();
    let mut net = Net::default();
    let now = Instant::now();
    let p = AttributePath::new(1, PROBE, attr::BIG);
    let entries: Vec<Value> = (0..6u8).map(|i| Value::Bytes(vec![i; 16])).collect();
    let i = c
        .write(
            &mut net,
            1,
            list_write(p, entries, None, 1024, false),
            None,
            false,
            60,
        )
        .unwrap();
    let x = net.opened[0].1;
    let first: WriteRequest = net.only();
    assert!(first.more_chunked_messages);
    let ok = |w: &WriteRequest, s: Status| WriteResponse {
        write_responses: w
            .write_requests
            .iter()
            .map(|d| AttributeStatus {
                path: d.path,
                status: StatusIB::new(s),
            })
            .collect(),
    };
    feed(&mut c, &mut net, x, &ok(&first, Status::SUCCESS), now);
    let second: WriteRequest = net.only();
    feed(
        &mut c,
        &mut net,
        x,
        &ok(&second, Status::RESOURCE_EXHAUSTED),
        now,
    );
    // The application sees the replace and the first entries succeed and
    // a later entry fail: the list is not unchanged.
    let ev = c.take_events();
    let statuses: Vec<Status> = ev
        .iter()
        .filter_map(|e| match e {
            ClientEvent::WriteStatuses(j, s) if *j == i => Some(s.iter().map(|a| a.status.status)),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(statuses.first(), Some(&Status::SUCCESS));
    assert!(statuses.contains(&Status::RESOURCE_EXHAUSTED));
}

// req: CORE-7.19.1.9-011, CORE-7.19.1.9-013
#[test]
fn fabric_index_is_left_for_the_server_to_set() {
    let mut c = C::new();
    let mut net = Net::default();
    let entry = Value::Structure(vec![
        Element::new(Tag::Context(1), Value::Unsigned(5)),
        Element::new(Tag::Context(0xFE), Value::Unsigned(1)),
    ]);
    let list = Value::Array(vec![Element::anonymous(entry.clone())]);
    c.write(
        &mut net,
        1,
        vec![AttributeData {
            data_version: None,
            path: AttributePath::new(1, PROBE, attr::NOTES),
            data: list,
        }],
        None,
        false,
        1024,
    )
    .unwrap();
    let w: WriteRequest = net.only();
    let Value::Array(items) = &w.write_requests[0].data else {
        panic!()
    };
    assert_eq!(
        items[0].value,
        Value::Structure(vec![Element::new(Tag::Context(1), Value::Unsigned(5))])
    );
    // In a command, nested fabric-scoped structs lose it too.
    let fields = Value::Structure(vec![Element::new(
        Tag::Context(0),
        Value::Array(vec![Element::anonymous(entry)]),
    )]);
    c.invoke(
        &mut net,
        1,
        vec![Command {
            data: CommandData {
                path: CommandPath::new(1, PROBE, cmd::TOGGLE),
                fields: Some(fields),
                command_ref: None,
            },
            response: None,
        }],
        None,
        false,
    )
    .unwrap();
    let r: InvokeRequest = net.only();
    let Some(Value::Structure(m)) = &r.invoke_requests[0].fields else {
        panic!()
    };
    let Value::Array(items) = &m[0].value else {
        panic!()
    };
    assert_eq!(
        items[0].value,
        Value::Structure(vec![Element::new(Tag::Context(1), Value::Unsigned(5))])
    );
}
