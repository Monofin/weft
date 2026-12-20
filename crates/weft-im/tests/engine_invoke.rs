//! The Invoke interaction on the server (8.8, 8.9.4, 8.9.5, 10.7.10).

mod support;

use std::time::Duration;

use support::*;
use weft_im::acl::{Restriction, RestrictionEntry, RestrictionType};
use weft_im::engine::Config;
use weft_im::*;
use weft_tlv::{Element, Tag, Value};

type Peer = weft_im::engine::Peer<u8>;

fn command(path: CommandPath, fields: Option<Value>, command_ref: Option<u16>) -> CommandData {
    CommandData {
        path,
        fields,
        command_ref,
    }
}

fn invoke(cmds: Vec<CommandData>) -> InvokeRequest {
    InvokeRequest {
        invoke_requests: cmds,
        ..Default::default()
    }
}

fn query(v: u64) -> Value {
    Value::Structure(vec![Element::new(Tag::Context(0), Value::Unsigned(v))])
}

fn one(fx: &mut Fx, peer: &Peer, path: CommandPath, fields: Option<Value>) -> InvokeResponse {
    fx.send(1, peer, &invoke(vec![command(path, fields, None)]));
    let r: InvokeResponseMessage = fx.net.only();
    assert!(!r.more_chunked_messages);
    assert_eq!(r.invoke_responses.len(), 1, "{r:?}");
    r.invoke_responses[0].clone()
}

fn status_of(r: &InvokeResponse) -> Status {
    match r {
        InvokeResponse::Status(s) => s.status.status,
        InvokeResponse::Command(_) => Status::SUCCESS,
    }
}

// req: CORE-8.8.1-001, CORE-8.8.2-001, CORE-8.8.2.2-001, CORE-8.8.2.3-005, CORE-8.8.2.3-007, CORE-8.8.2.3-024, CORE-8.8.2.3-025, CORE-8.8.2.3-029, CORE-8.8.3.2-001, CORE-8.8.3.2-002, CORE-8.8.3.2-003, CORE-8.8.3.2-004, CORE-8.8.3.2-005, CORE-8.9.4.4-001, CORE-8.9.4.4-002, CORE-8.9.5.1-001, CORE-8.9.5.2-001, CORE-8.9.5.3-001, CORE-8.8.2-006
#[test]
fn a_command_runs_and_its_status_comes_back() {
    let mut fx = Fx::new();
    let p = CommandPath::new(1, PROBE, cmd::TOGGLE);
    let before = fx.version(1, PROBE);
    fx.send(
        30,
        &case(OPERATOR, 1),
        &invoke(vec![command(p, None, None)]),
    );
    assert_eq!(fx.net.sent[0].exchange, 30);
    let r: InvokeResponseMessage = fx.net.only();
    assert_eq!(
        r.invoke_responses,
        vec![InvokeResponse::Status(CommandStatus {
            path: p,
            status: StatusIB::new(Status::SUCCESS),
            command_ref: None
        })]
    );
    assert_eq!(fx.probe(1).values[&attr::ON_OFF], Value::Bool(true));
    // What the command changed moved the data version, and its event was
    // logged.
    assert_ne!(fx.version(1, PROBE), before);
    assert_eq!(fx.n.events.records().count(), 1);
    assert_eq!(fx.net.closed, vec![30]);
}

// req: CORE-8.8.2.3-028
#[test]
fn a_command_with_a_response_command_returns_its_data() {
    let mut fx = Fx::new();
    let r = one(
        &mut fx,
        &case(OPERATOR, 1),
        CommandPath::new(2, PROBE, cmd::QUERY),
        Some(query(42)),
    );
    let InvokeResponse::Command(d) = r else {
        panic!("{r:?}")
    };
    assert_eq!(d.path, CommandPath::new(2, PROBE, cmd::QUERY_RESPONSE));
    assert_eq!(d.fields, Some(query(42)));
    assert_eq!(d.command_ref, None);
}

// req: CORE-8.8.2.3-026, CORE-8.8.2.3-027
#[test]
fn malformed_fields_are_an_invalid_command() {
    let mut fx = Fx::new();
    let p = CommandPath::new(1, PROBE, cmd::QUERY);
    let op = case(OPERATOR, 1);
    assert_eq!(
        status_of(&one(&mut fx, &op, p, None)),
        Status::INVALID_COMMAND
    );
    assert_eq!(
        status_of(&one(&mut fx, &op, p, Some(Value::Structure(vec![])))),
        Status::INVALID_COMMAND
    );
    let wrong = Value::Structure(vec![Element::new(Tag::Context(0), Value::Bool(true))]);
    assert_eq!(
        status_of(&one(&mut fx, &op, p, Some(wrong))),
        Status::INVALID_COMMAND
    );
    assert_eq!(
        status_of(&one(&mut fx, &op, p, Some(query(101)))),
        Status::CONSTRAINT_ERROR
    );
    assert!(fx.probe(1).invoked.is_empty());
}

// req: CORE-8.8.2.3-012, CORE-8.8.2.3-013, CORE-8.8.2.3-014, CORE-8.8.2.3-008
#[test]
fn a_concrete_path_to_no_command_reports_why() {
    let mut fx = Fx::new();
    let admin = case(ADMIN, 1);
    let r = one(
        &mut fx,
        &admin,
        CommandPath::new(9, PROBE, cmd::TOGGLE),
        None,
    );
    assert_eq!(
        r,
        InvokeResponse::Status(CommandStatus {
            path: CommandPath::new(9, PROBE, cmd::TOGGLE),
            status: StatusIB::new(Status::UNSUPPORTED_ENDPOINT),
            command_ref: None
        })
    );
    assert_eq!(
        status_of(&one(&mut fx, &admin, CommandPath::new(1, 0x0006, 0), None)),
        Status::UNSUPPORTED_CLUSTER
    );
    assert_eq!(
        status_of(&one(
            &mut fx,
            &admin,
            CommandPath::new(1, PROBE, 0x40),
            None
        )),
        Status::UNSUPPORTED_COMMAND
    );
    // A response command is not accepted.
    assert_eq!(
        status_of(&one(
            &mut fx,
            &admin,
            CommandPath::new(1, PROBE, cmd::QUERY_RESPONSE),
            None
        )),
        Status::UNSUPPORTED_COMMAND
    );
}

// req: CORE-8.8.2.3-009, CORE-8.8.2.3-015, CORE-8.8.2.3-010, CORE-8.8.2.3-016
#[test]
fn access_is_checked_at_operate_then_at_the_commands_privilege() {
    let mut fx = Fx::new();
    // View only: Operate fails before existence is considered.
    assert_eq!(
        status_of(&one(
            &mut fx,
            &case(VIEWER, 1),
            CommandPath::new(1, PROBE, 0x40),
            None
        )),
        Status::UNSUPPORTED_ACCESS
    );
    // Operate but not Administer.
    assert_eq!(
        status_of(&one(
            &mut fx,
            &case(OPERATOR, 1),
            CommandPath::new(1, PROBE, cmd::MANAGE),
            None
        )),
        Status::UNSUPPORTED_ACCESS
    );
    assert_eq!(
        status_of(&one(
            &mut fx,
            &case(ADMIN, 1),
            CommandPath::new(1, PROBE, cmd::MANAGE),
            None
        )),
        Status::SUCCESS
    );
    // ARL CommandForbidden.
    fx.n.model.restrictable.insert((1, PROBE));
    fx.n.access_control.set_arl(
        1,
        vec![RestrictionEntry {
            fabric_index: Some(1),
            endpoint: 1,
            cluster: PROBE,
            restrictions: vec![Restriction {
                kind: RestrictionType::CommandForbidden,
                id: Some(cmd::TOGGLE),
            }],
        }],
    );
    assert_eq!(
        status_of(&one(
            &mut fx,
            &case(ADMIN, 1),
            CommandPath::new(1, PROBE, cmd::TOGGLE),
            None
        )),
        Status::ACCESS_RESTRICTED
    );
}

// req: CORE-8.8.2.3-017, CORE-7.7.5-001
#[test]
fn a_large_message_command_needs_a_large_message_transport() {
    let mut fx = Fx::new();
    let p = CommandPath::new(1, PROBE, cmd::BULK);
    assert_eq!(
        status_of(&one(&mut fx, &case(OPERATOR, 1), p, None)),
        Status::INVALID_TRANSPORT_TYPE
    );
    let tcp = Peer {
        large_transport: true,
        ..case(OPERATOR, 1)
    };
    assert_eq!(status_of(&one(&mut fx, &tcp, p, None)), Status::SUCCESS);
}

// req: CORE-8.8.2.3-018
#[test]
fn a_fabric_scoped_command_needs_an_accessing_fabric() {
    let mut fx = Fx::new();
    let p = CommandPath::new(1, PROBE, cmd::MINE);
    assert_eq!(
        status_of(&one(&mut fx, &pase(), p, None)),
        Status::UNSUPPORTED_ACCESS
    );
    assert_eq!(
        status_of(&one(&mut fx, &case(OPERATOR, 1), p, None)),
        Status::SUCCESS
    );
}

// req: CORE-8.8.2.3-019
#[test]
fn a_timed_command_needs_a_timed_invoke() {
    let mut fx = Fx::new();
    assert_eq!(
        status_of(&one(
            &mut fx,
            &case(OPERATOR, 1),
            CommandPath::new(1, PROBE, cmd::ARM),
            None
        )),
        Status::NEEDS_TIMED_INTERACTION
    );
    assert!(fx.probe(1).invoked.is_empty());
}

// req: CORE-8.8.1.2-001, CORE-8.8.2-002, CORE-8.8.2-003, CORE-8.8.2-004, CORE-8.8.2.2-002
#[test]
fn a_timed_invoke_runs_any_command() {
    let mut fx = Fx::new();
    let peer = case(OPERATOR, 1);
    for c in [cmd::ARM, cmd::TOGGLE] {
        fx.send(4, &peer, &TimedRequest { timeout_ms: 200 });
        assert_eq!(fx.net.status(), Status::SUCCESS);
        fx.now += Duration::from_millis(200);
        let mut r = invoke(vec![command(CommandPath::new(1, PROBE, c), None, None)]);
        r.timed_request = true;
        fx.send(4, &peer, &r);
        let m: InvokeResponseMessage = fx.net.only();
        assert_eq!(status_of(&m.invoke_responses[0]), Status::SUCCESS);
    }
    assert_eq!(
        fx.probe(1).invoked,
        vec![(1, cmd::ARM, true), (1, cmd::TOGGLE, true)]
    );
}

// req: CORE-8.8.2.3-001, CORE-8.8.2.3-002, CORE-8.8.2.3-003
#[test]
fn timed_invoke_failures() {
    let mut fx = Fx::new();
    let peer = case(OPERATOR, 1);
    let mut timed = invoke(vec![command(
        CommandPath::new(1, PROBE, cmd::ARM),
        None,
        None,
    )]);
    timed.timed_request = true;
    // Too late.
    fx.send(4, &peer, &TimedRequest { timeout_ms: 10 });
    assert_eq!(fx.net.status(), Status::SUCCESS);
    fx.now += Duration::from_millis(11);
    fx.send(4, &peer, &timed);
    assert_eq!(fx.net.status(), Status::TIMEOUT);
    // Not flagged inside the Timed transaction.
    fx.send(5, &peer, &TimedRequest { timeout_ms: 10 });
    assert_eq!(fx.net.status(), Status::SUCCESS);
    fx.send(
        5,
        &peer,
        &invoke(vec![command(
            CommandPath::new(1, PROBE, cmd::ARM),
            None,
            None,
        )]),
    );
    assert_eq!(fx.net.status(), Status::TIMED_REQUEST_MISMATCH);
    // Flagged without one.
    fx.send(6, &peer, &timed);
    assert_eq!(fx.net.status(), Status::TIMED_REQUEST_MISMATCH);
    assert!(fx.probe(1).invoked.is_empty());
}

// req: CORE-8.8.2.3-004, CORE-8.8.2.2-005
#[test]
fn more_commands_than_max_paths_per_invoke_is_invalid() {
    let mut fx = Fx::new();
    let two = invoke(vec![
        command(CommandPath::new(1, PROBE, cmd::TOGGLE), None, Some(1)),
        command(CommandPath::new(2, PROBE, cmd::TOGGLE), None, Some(2)),
    ]);
    fx.send(1, &case(OPERATOR, 1), &two);
    assert_eq!(fx.net.status(), Status::INVALID_ACTION);
    fx.send(2, &case(OPERATOR, 1), &invoke(vec![]));
    assert_eq!(fx.net.status(), Status::INVALID_ACTION);
    assert!(fx.probe(1).invoked.is_empty());
}

// req: CORE-8.8.2.3-006, CORE-8.8.2.2-003
#[test]
fn an_invalid_command_path_ends_the_interaction() {
    let mut fx = Fx::new();
    let no_cluster = CommandPath {
        cluster: None,
        ..CommandPath::new(1, 0, cmd::TOGGLE)
    };
    fx.send(
        1,
        &case(OPERATOR, 1),
        &invoke(vec![command(no_cluster, None, None)]),
    );
    assert_eq!(fx.net.status(), Status::INVALID_ACTION);
    let no_command = CommandPath {
        command: None,
        ..CommandPath::new(1, PROBE, 0)
    };
    fx.send(
        2,
        &case(OPERATOR, 1),
        &invoke(vec![command(no_command, None, None)]),
    );
    assert_eq!(fx.net.status(), Status::INVALID_ACTION);
}

fn batch() -> Fx {
    Fx::with(Config {
        max_paths_per_invoke: 4,
        ..Config::default()
    })
}

// req: CORE-8.8.2.2-004, CORE-8.9.4.3-001, CORE-8.9.4.3-002, CORE-8.9.4.3-003, CORE-8.9.5.1-002, CORE-8.9.5.1-003, CORE-8.8.2.3-030, CORE-8.8.2.3-031
#[test]
fn a_batch_runs_in_order_and_answers_by_command_ref() {
    let mut fx = batch();
    let r = invoke(vec![
        command(CommandPath::new(2, PROBE, cmd::TOGGLE), None, Some(7)),
        command(
            CommandPath::new(1, PROBE, cmd::QUERY),
            Some(query(5)),
            Some(3),
        ),
        command(CommandPath::new(1, PROBE, 0x40), None, Some(9)),
    ]);
    fx.send(1, &case(OPERATOR, 1), &r);
    let m: InvokeResponseMessage = fx.net.only();
    let refs: Vec<Option<u16>> = m.invoke_responses.iter().map(|r| r.command_ref()).collect();
    assert_eq!(refs, vec![Some(7), Some(3), Some(9)]);
    assert_eq!(
        status_of(&m.invoke_responses[2]),
        Status::UNSUPPORTED_COMMAND
    );
    assert_eq!(fx.probe(2).invoked, vec![(2, cmd::TOGGLE, false)]);
    assert_eq!(fx.probe(1).invoked, vec![(1, cmd::QUERY, false)]);
}

// req: CORE-8.8.2.2-004, CORE-8.9.4.3-001
#[test]
fn a_batch_needs_concrete_unique_paths_and_refs() {
    let mut fx = batch();
    let t = |e, r| command(CommandPath::new(e, PROBE, cmd::TOGGLE), None, r);
    let wildcard = command(
        CommandPath {
            endpoint: None,
            ..CommandPath::new(0, PROBE, cmd::TOGGLE)
        },
        None,
        Some(2),
    );
    for bad in [
        vec![t(1, Some(1)), t(1, Some(2))],
        vec![t(1, Some(1)), t(2, Some(1))],
        vec![t(1, Some(1)), t(2, None)],
        vec![t(1, Some(1)), wildcard],
    ] {
        fx.send(1, &case(OPERATOR, 1), &invoke(bad));
        assert_eq!(fx.net.status(), Status::INVALID_ACTION);
    }
    assert!(fx.probe(1).invoked.is_empty());
}

// req: CORE-8.9.4.3-004, CORE-8.9.5.1-004
#[test]
fn a_single_command_ref_is_echoed_and_its_absence_kept() {
    let mut fx = Fx::new();
    fx.send(
        1,
        &case(OPERATOR, 1),
        &invoke(vec![command(
            CommandPath::new(1, PROBE, cmd::TOGGLE),
            None,
            Some(5),
        )]),
    );
    assert_eq!(
        fx.net.only::<InvokeResponseMessage>().invoke_responses[0].command_ref(),
        Some(5)
    );
    fx.send(
        2,
        &case(OPERATOR, 1),
        &invoke(vec![command(
            CommandPath::new(1, PROBE, cmd::QUERY),
            Some(query(1)),
            None,
        )]),
    );
    assert_eq!(
        fx.net.only::<InvokeResponseMessage>().invoke_responses[0].command_ref(),
        None
    );
}

// req: CORE-8.8-001, CORE-8.8.2.3-020, CORE-8.8.2.3-021, CORE-8.8.2.3-022, CORE-8.8.2.3-023
#[test]
fn a_wildcard_endpoint_runs_where_it_may() {
    let mut fx = Fx::new();
    let all = |c| CommandPath {
        endpoint: None,
        ..CommandPath::new(0, PROBE, c)
    };
    fx.send(
        1,
        &case(OPERATOR, 1),
        &invoke(vec![command(all(cmd::TOGGLE), None, None)]),
    );
    let m: InvokeResponseMessage = fx.net.only();
    let paths: Vec<_> = m
        .invoke_responses
        .iter()
        .map(|r| {
            if let InvokeResponse::Status(s) = r {
                s.path
            } else {
                panic!()
            }
        })
        .collect();
    assert_eq!(
        paths,
        vec![
            CommandPath::new(1, PROBE, cmd::TOGGLE),
            CommandPath::new(2, PROBE, cmd::TOGGLE)
        ]
    );
    // Inaccessible, untimed, wrong transport, no fabric: all silently
    // discarded.
    for (peer, c) in [
        (case(VIEWER, 1), cmd::TOGGLE),
        (case(OPERATOR, 1), cmd::MANAGE),
        (case(OPERATOR, 1), cmd::ARM),
        (case(OPERATOR, 1), cmd::BULK),
        (pase(), cmd::MINE),
    ] {
        fx.send(2, &peer, &invoke(vec![command(all(c), None, None)]));
        let m: InvokeResponseMessage = fx.net.only();
        assert!(m.invoke_responses.is_empty(), "{c}: {m:?}");
    }
    assert_eq!(fx.probe(1).invoked.len(), 1);
}

// req: CORE-8.8-001, CORE-8.8.2-005
#[test]
fn a_group_invoke_runs_on_the_members_without_a_response() {
    let mut fx = Fx::new();
    let p = CommandPath {
        endpoint: None,
        ..CommandPath::new(0, PROBE, cmd::TOGGLE)
    };
    let mut r = invoke(vec![command(p, None, None)]);
    r.suppress_response = true;
    fx.send(1, &group(1, GROUP), &r);
    assert!(fx.net.sent.is_empty());
    assert_eq!(fx.probe(1).invoked, vec![(1, cmd::TOGGLE, false)]);
    assert_eq!(fx.probe(2).invoked, vec![(2, cmd::TOGGLE, false)]);
    // Even a response command is not sent back to a group.
    let q = CommandPath {
        endpoint: None,
        ..CommandPath::new(0, PROBE, cmd::QUERY)
    };
    fx.send(
        2,
        &group(1, GROUP),
        &invoke(vec![command(q, Some(query(1)), None)]),
    );
    assert!(fx.net.sent.is_empty());
}

// req: CORE-8.8.3.2-003
#[test]
fn suppress_response_holds_back_statuses_but_not_data() {
    let mut fx = Fx::new();
    let mut r = invoke(vec![command(
        CommandPath::new(1, PROBE, cmd::TOGGLE),
        None,
        None,
    )]);
    r.suppress_response = true;
    fx.send(1, &case(OPERATOR, 1), &r);
    assert!(fx.net.sent.is_empty());
    let mut r = invoke(vec![command(
        CommandPath::new(1, PROBE, cmd::QUERY),
        Some(query(2)),
        None,
    )]);
    r.suppress_response = true;
    fx.send(2, &case(OPERATOR, 1), &r);
    let m: InvokeResponseMessage = fx.net.only();
    assert!(matches!(m.invoke_responses[0], InvokeResponse::Command(_)));
}

// req: CORE-10.7.10.3-003, CORE-10.7.10.3-004, CORE-10.7.10.3-001, CORE-10.7.10.2-001
#[test]
fn batch_responses_are_chunked_with_flow_control() {
    let mut fx = batch();
    fx.net.budget = 60;
    let r = invoke(
        (1..=4)
            .map(|i| {
                command(
                    CommandPath::new(
                        if i % 2 == 0 { 2 } else { 1 },
                        PROBE,
                        cmd::QUERY + 0x10 * (i > 2) as u32,
                    ),
                    Some(query(i.into())),
                    Some(i),
                )
            })
            .collect(),
    );
    let peer = case(OPERATOR, 1);
    fx.send(3, &peer, &r);
    let mut got = Vec::new();
    let mut messages = 0;
    loop {
        let m: InvokeResponseMessage = fx.net.only();
        messages += 1;
        got.extend(m.invoke_responses.iter().map(|r| r.command_ref()));
        if !m.more_chunked_messages {
            break;
        }
        assert!(!m.suppress_response);
        assert!(fx.net.sent.is_empty(), "waits for the status");
        fx.send(
            3,
            &peer,
            &StatusResponse {
                status: Status::SUCCESS,
            },
        );
    }
    assert!(messages > 1);
    assert_eq!(got, vec![Some(1), Some(2), Some(3), Some(4)]);
    assert_eq!(fx.net.closed, vec![3]);
}

// req: CORE-10.7.10.3-005
#[test]
fn an_error_status_stops_chunked_responses() {
    let mut fx = batch();
    fx.net.budget = 60;
    let r = invoke(
        (1..=4)
            .map(|i| {
                command(
                    CommandPath::new(1 + (i % 2), PROBE, cmd::QUERY + 0x10 * (i > 2) as u32),
                    Some(query(1)),
                    Some(i),
                )
            })
            .collect(),
    );
    let peer = case(OPERATOR, 1);
    fx.send(3, &peer, &r);
    let m: InvokeResponseMessage = fx.net.only();
    assert!(m.more_chunked_messages);
    fx.send(
        3,
        &peer,
        &StatusResponse {
            status: Status::INVALID_ACTION,
        },
    );
    assert!(fx.net.sent.is_empty());
    assert_eq!(fx.net.closed, vec![3]);
}

// A command to an endpoint hidden from the requester's fabric finds no
// endpoint, and a wildcard command passes it by; another fabric's
// commands still run there.
// req: CORE-8.8.3.2-002, CORE-8.2.1.6-004
#[test]
fn a_hidden_endpoint_takes_no_commands_from_that_fabric() {
    let mut fx = Fx::new();
    // The fixture leaves the root node endpoint without a device type.
    fx.n.model.endpoints.get_mut(&0).unwrap().device_types = vec![(0x0016, 1)];
    assert!(fx.n.set_hidden(2, std::collections::BTreeSet::from([1])));
    let p = CommandPath::new(1, PROBE, cmd::TOGGLE);
    let r = one(&mut fx, &case(STRANGER, 2), p, None);
    assert_eq!(status_of(&r), Status::UNSUPPORTED_ENDPOINT);
    assert_eq!(
        fx.probe(1).values.get(&attr::ON_OFF),
        Some(&Value::Bool(false))
    );
    let wild = CommandPath {
        endpoint: None,
        ..CommandPath::new(0, PROBE, cmd::TOGGLE)
    };
    fx.send(
        2,
        &case(STRANGER, 2),
        &invoke(vec![command(wild, None, None)]),
    );
    let _ = fx.net.take();
    assert_eq!(
        fx.probe(1).values.get(&attr::ON_OFF),
        Some(&Value::Bool(false))
    );
    assert_eq!(
        fx.probe(2).values.get(&attr::ON_OFF),
        Some(&Value::Bool(true))
    );
    let r = one(&mut fx, &case(OPERATOR, 1), p, None);
    assert_eq!(status_of(&r), Status::SUCCESS);
    assert_eq!(
        fx.probe(1).values.get(&attr::ON_OFF),
        Some(&Value::Bool(true))
    );
}
