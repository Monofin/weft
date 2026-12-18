//! Status Response rules that cut across the interactions (8.1.1, 8.2.3,
//! 8.3.1.2).

mod support;

use std::time::Duration;

use support::*;
use weft_im::message::{REVISION_TAG, effective_revision, peer_revision};
use weft_im::*;
use weft_tlv::{Element, Tag, Value};

fn read(paths: Vec<AttributePath>) -> ReadRequest {
    ReadRequest {
        attribute_requests: paths,
        fabric_filtered: true,
        ..Default::default()
    }
}

// req: CORE-8.1.1-001
#[test]
fn revision_one_is_taken_as_revision_ten() {
    assert_eq!(effective_revision(1), 10);
    for r in [10, 11, 12, 13] {
        assert_eq!(effective_revision(r), r);
    }
    // A Matter 1.0 peer's request carries revision 1.
    let msg = Element::anonymous(Value::Structure(vec![Element::new(
        Tag::Context(REVISION_TAG),
        Value::Unsigned(1),
    )]));
    let b = msg.encode().unwrap();
    assert_eq!(peer_revision(&b), Some(10));
    // And it is served like any other.
    let mut fx = Fx::new();
    fx.n.receive(
        &mut fx.net,
        1,
        &case(ADMIN, 1),
        Opcode::TimedRequest as u8,
        &timed(1),
        fx.now,
    );
    assert_eq!(fx.net.status(), Status::SUCCESS);
}

/// A Timed Request payload at a given revision.
fn timed(revision: u64) -> Vec<u8> {
    Element::anonymous(Value::Structure(vec![
        Element::new(Tag::Context(0), Value::Unsigned(500)),
        Element::new(Tag::Context(REVISION_TAG), Value::Unsigned(revision)),
    ]))
    .encode()
    .unwrap()
}

// req: CORE-8.2.3-001, CORE-8.3.1.2-006, CORE-8.3.1.2-007, CORE-10.2.2.1-001
#[test]
fn each_reply_goes_on_its_requests_own_transaction() {
    let mut fx = Fx::new();
    fx.net.budget = 200;
    let entries: Vec<Element> = (0..40u8)
        .map(|i| Element::anonymous(Value::Bytes(vec![i; 20])))
        .collect();
    fx.probe(1).values.insert(attr::BIG, Value::Array(entries));
    // Two requesters, each starting its own transaction; their actions
    // interleave.
    let a = case(ADMIN, 1);
    let b = case(STRANGER, 2);
    fx.send(10, &a, &read(vec![AttributePath::new(1, PROBE, attr::BIG)]));
    fx.send(20, &b, &read(vec![AttributePath::new(1, PROBE, attr::BIG)]));
    fx.send(
        10,
        &a,
        &StatusResponse {
            status: Status::SUCCESS,
        },
    );
    fx.send(
        30,
        &b,
        &StatusResponse {
            status: Status::SUCCESS,
        },
    );
    let sent = fx.net.take();
    let on: Vec<(u32, Opcode)> = sent.iter().map(|s| (s.exchange, s.opcode)).collect();
    assert_eq!(
        on,
        vec![
            (10, Opcode::ReportData),
            (20, Opcode::ReportData),
            (10, Opcode::ReportData),
            (30, Opcode::StatusResponse)
        ]
    );
    // The stray status on a transaction b never began got its own answer,
    // and b's read goes on undisturbed on its own.
    fx.send(
        20,
        &b,
        &StatusResponse {
            status: Status::SUCCESS,
        },
    );
    assert_eq!(fx.net.take()[0].exchange, 20);
}

// req: CORE-8.3.1.2-005, CORE-8.3.1.2-003
#[test]
fn an_error_status_answers_only_the_action_that_caused_it() {
    let mut fx = Fx::new();
    let peer = case(ADMIN, 1);
    fx.send(5, &peer, &TimedRequest { timeout_ms: 100 });
    assert_eq!(fx.net.status(), Status::SUCCESS);
    // The Timed Request's window passes: nothing is said until the
    // following action arrives.
    fx.now += Duration::from_millis(200);
    fx.n.handle_timeout(&mut fx.net, fx.now);
    assert!(fx.net.sent.is_empty());
    let w = WriteRequest {
        timed_request: true,
        write_requests: vec![AttributeData {
            data_version: None,
            path: AttributePath::new(1, PROBE, attr::LIMIT),
            data: Value::Unsigned(1),
        }],
        ..Default::default()
    };
    fx.send(5, &peer, &w);
    assert_eq!(fx.net.status(), Status::TIMEOUT);
    // A success that continues a transaction draws no error.
    fx.net.budget = 200;
    let entries: Vec<Element> = (0..40u8)
        .map(|i| Element::anonymous(Value::Bytes(vec![i; 20])))
        .collect();
    fx.probe(1).values.insert(attr::BIG, Value::Array(entries));
    fx.send(
        6,
        &peer,
        &read(vec![AttributePath::new(1, PROBE, attr::BIG)]),
    );
    let _: ReportData = fx.net.only();
    fx.send(
        6,
        &peer,
        &StatusResponse {
            status: Status::SUCCESS,
        },
    );
    let _: ReportData = fx.net.only();
}

// req: CORE-8.3.1.2-008
#[test]
fn an_error_without_a_status_code_of_its_own_is_failure() {
    let mut fx = Fx::new();
    let op = case(OPERATOR, 1);
    let ask = Value::Structure(vec![Element::new(Tag::Context(0), Value::Unsigned(4))]);
    let run = |fx: &mut Fx| {
        fx.send(
            1,
            &op,
            &InvokeRequest {
                invoke_requests: vec![CommandData {
                    path: CommandPath::new(1, PROBE, cmd::QUERY),
                    fields: Some(ask.clone()),
                    command_ref: None,
                }],
                ..Default::default()
            },
        );
        let r: InvokeResponseMessage = fx.net.only();
        r.invoke_responses[0].clone()
    };
    // The cluster answers with fields its response command does not
    // allow, or with a command that is not the response.
    let bad = Value::Structure(vec![Element::new(Tag::Context(0), Value::Unsigned(300))]);
    for reply in [
        (cmd::QUERY_RESPONSE, bad),
        (cmd::TOGGLE, Value::Structure(vec![])),
        (0x77, Value::Structure(vec![])),
    ] {
        fx.probe(1).reply = Some(reply);
        match run(&mut fx) {
            InvokeResponse::Status(s) => assert_eq!(s.status.status, Status::FAILURE),
            r => panic!("{r:?}"),
        }
    }
    // A well-formed response goes through.
    fx.probe(1).reply = Some((
        cmd::QUERY_RESPONSE,
        Value::Structure(vec![Element::new(Tag::Context(0), Value::Unsigned(9))]),
    ));
    assert!(matches!(run(&mut fx), InvokeResponse::Command(_)));
    // A read of a value the cluster cannot produce.
    fx.probe(1).values.remove(&attr::LEVEL);
    fx.send(
        2,
        &op,
        &read(vec![AttributePath::new(1, PROBE, attr::LEVEL)]),
    );
    let r: ReportData = fx.net.only();
    match &r.attribute_reports[0] {
        AttributeReport::Status(s) => assert_eq!(s.status.status, Status::FAILURE),
        a => panic!("{a:?}"),
    }
}

/// A message layer with handles of its own kind: the engine knows nothing
/// of what lies under it beyond the Transport trait.
#[derive(Default)]
struct Other {
    sent: Vec<((char, u64), Opcode)>,
}

impl weft_im::engine::Transport<(char, u64), &'static str> for Other {
    fn send(
        &mut self,
        x: (char, u64),
        opcode: Opcode,
        _payload: Vec<u8>,
    ) -> Result<(), weft_im::engine::SendFailed> {
        self.sent.push((x, opcode));
        Ok(())
    }
    fn open(&mut self, _session: &'static str) -> Option<(char, u64)> {
        None
    }
    fn close(&mut self, _x: (char, u64)) {}
    fn max_payload(&self, _x: (char, u64)) -> usize {
        1200
    }
}

// req: CORE-8.1.2-001
#[test]
fn the_engine_runs_over_any_message_layer() {
    use weft_im::engine::{Config, Engine, Peer};
    use weft_im::model::event::EventLog;
    let now = std::time::Instant::now();
    let (log, _) = EventLog::new(0, 1000, 64 * 1024);
    let (m, _) = model();
    let mut n: Engine<(char, u64), &'static str> =
        Engine::new(m, acl(), log, Config::default(), now);
    let c = case(VIEWER, 1);
    let peer = Peer {
        session: "a session",
        isd: c.isd,
        local_node: c.local_node,
        peer_node: c.peer_node,
        large_transport: false,
        group: None,
        context: None,
    };
    let mut t = Other::default();
    let req = read(vec![AttributePath::new(1, PROBE, attr::LIMIT)]);
    n.receive(
        &mut t,
        ('x', 7),
        &peer,
        Opcode::ReadRequest as u8,
        &req.encode(),
        now,
    );
    assert_eq!(t.sent, vec![(('x', 7), Opcode::ReportData)]);
}
