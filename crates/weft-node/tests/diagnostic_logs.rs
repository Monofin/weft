//! The Diagnostic Logs cluster (Core 11.11) and BDX (Core 11.22) on the
//! wire: the node answers log requests in the response or over a BDX
//! transfer it starts, answers peers' Inits, and starts transfers for the
//! application.

mod support;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use support::wire::*;
use support::*;
use weft_im::engine::client::ClientEvent;
use weft_im::*;
use weft_message::status::{StatusReport, opcode as sc};
use weft_message::{
    Establishment, Event, ExchangeHandle, Outgoing, ProtocolId, Received, SessionHandle,
};
use weft_node::bdx::{
    self, Answer, Bytes, Collect, Control, Failure, Files, Init, Message, Peer, Sink, Source,
    Transfer, TransferEvent, code, opcode,
};
use weft_node::clusters::diagnostic_logs::{self as dl, cmd};
use weft_node::diagnostics::{LogEntry, LogIntent, LogRefusal, Platform};
use weft_node::runtime::{Config as NodeConfig, MemoryStore};
use weft_onboarding::CommissioningFlow;
use weft_session::SessionEvent;
use weft_tlv::Value;

const CLUSTER_REVISION: u32 = 0xFFFD;

/// The platform's logs, its refusal, and the intents it was asked for.
type LogState = (Vec<LogEntry>, Option<LogRefusal>, Vec<LogIntent>);

#[derive(Clone, Default)]
struct Logs(Arc<Mutex<LogState>>);

impl Platform for Logs {
    fn diagnostic_logs(&mut self, intent: LogIntent) -> Result<Vec<LogEntry>, LogRefusal> {
        let mut s = self.0.lock().unwrap();
        s.2.push(intent);
        match s.1 {
            Some(r) => Err(r),
            None => Ok(s.0.clone()),
        }
    }
}

fn entry(n: usize, fill: u8, t: u64) -> LogEntry {
    LogEntry {
        data: vec![fill; n],
        utc_us: Some(1_000_000 * t),
        since_boot_us: Some(1000 * t),
    }
}

fn setup(entries: Vec<LogEntry>) -> (World, usize, SessionHandle, Logs) {
    let mut cfg = NodeConfig::new("eth0");
    cfg.root.diagnostics.logs = true;
    let mut w = World::configured(
        CommissioningFlow::Standard,
        cfg,
        MemoryStore::default(),
        std::time::Instant::now(),
    );
    let logs = Logs::default();
    logs.0.lock().unwrap().0 = entries;
    let now = w.now;
    w.node.set_platform(Box::new(logs.clone()), now).unwrap();
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    (w, a, c, logs)
}

fn request(intent: u64, protocol: u64, designator: Option<&str>) -> Value {
    let mut f = vec![(0, u(intent)), (1, u(protocol))];
    if let Some(d) = designator {
        f.push((2, Value::Utf8(d.into())));
    }
    fields(&f)
}

fn ask(w: &mut World, a: usize, c: SessionHandle, f: Value) -> Result<Value, StatusIB> {
    let r = w
        .invoke(
            a,
            c,
            dl::ID,
            cmd::RETRIEVE_LOGS_REQUEST,
            f,
            Some(cmd::RETRIEVE_LOGS_RESPONSE),
        )
        .expect("answered");
    response(&r).map(|(id, v)| {
        assert_eq!(id, cmd::RETRIEVE_LOGS_RESPONSE);
        v
    })
}

fn status_of(v: &Value) -> u64 {
    match field(v, 0) {
        Some(Value::Unsigned(n)) => *n,
        _ => panic!("no Status"),
    }
}

fn content(v: &Value) -> Vec<u8> {
    match field(v, 1) {
        Some(Value::Bytes(b)) => b.clone(),
        _ => panic!("no LogContent"),
    }
}

/// BDX and status report messages the admin received.
fn inbox(w: &mut World, a: usize) -> Vec<Received> {
    let mut out = Vec::new();
    w.admins[a].events.retain(|e| match e {
        SessionEvent::Layer(Event::Message(r))
            if r.protocol == ProtocolId::BDX || r.protocol == ProtocolId::SECURE_CHANNEL =>
        {
            out.push(r.clone());
            false
        }
        _ => true,
    });
    out
}

/// The admin's end of a transfer.
struct Far {
    x: ExchangeHandle,
    t: Transfer,
    queue: VecDeque<bdx::Outgoing>,
    seen: Vec<Received>,
}

impl Far {
    fn new(x: ExchangeHandle, t: Transfer, first: Vec<bdx::Outgoing>) -> Self {
        Self {
            x,
            t,
            queue: first.into(),
            seen: Vec::new(),
        }
    }

    fn flush(&mut self, w: &mut World, a: usize) {
        let now = w.now;
        while let Some(o) = self.queue.front() {
            let (p, op, payload) = match o {
                bdx::Outgoing::Bdx(m) => (ProtocolId::BDX, m.opcode(), m.encode()),
                bdx::Outgoing::Status(r) => {
                    (ProtocolId::SECURE_CHANNEL, sc::STATUS_REPORT, r.encode())
                }
            };
            let r = w.admins[a].sm.layer().send(
                self.x,
                Outgoing {
                    protocol: p,
                    opcode: op,
                    payload: &payload,
                    reliable: true,
                },
                now,
            );
            if r.is_err() {
                break;
            }
            self.queue.pop_front();
        }
    }

    /// Runs the transfer until nothing moves.
    fn run(&mut self, w: &mut World, a: usize) {
        let mut idle = 0;
        for _ in 0..10_000 {
            self.flush(w, a);
            w.pump();
            let msgs: Vec<_> = inbox(w, a);
            let mine: Vec<_> = msgs
                .iter()
                .filter(|r| r.exchange == self.x)
                .cloned()
                .collect();
            for r in msgs.into_iter().filter(|r| r.exchange != self.x) {
                w.admins[a]
                    .events
                    .push(SessionEvent::Layer(Event::Message(r)));
            }
            if mine.is_empty() && self.queue.is_empty() {
                // A message held for an acknowledgement goes once the
                // standalone acknowledgement does.
                idle += 1;
                if idle > 3 {
                    break;
                }
                w.advance(Duration::from_millis(300));
                continue;
            }
            idle = 0;
            for r in mine {
                if r.protocol == ProtocolId::BDX {
                    let out = self.t.on_message(r.opcode, &r.payload);
                    self.queue.extend(out);
                } else if r.opcode == sc::STATUS_REPORT {
                    self.t.on_status(StatusReport::decode(&r.payload).unwrap());
                }
                self.seen.push(r);
            }
        }
        let now = w.now;
        w.admins[a].sm.layer().close_exchange(self.x, now);
        w.pump();
    }
}

fn answer(mbs: u16) -> Answer {
    Answer {
        max_block_size: mbs,
        remaining: None,
        metadata: Vec::new(),
    }
}

fn data(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 13 + 1) as u8).collect()
}

// req: CORE-11.11-001, CORE-11.11.1-001
#[test]
fn on_the_root() {
    let (mut w, a, c, _) = setup(Vec::new());
    assert_eq!(w.read(a, c, dl::ID, CLUSTER_REVISION), Ok(u(1)));
    // Without the configuration the root has no such cluster.
    let mut x = World::new(CommissioningFlow::Standard);
    let b = x.admin();
    let (_, s) = x.commission(b, NODE);
    assert_eq!(
        x.read(b, s, dl::ID, CLUSTER_REVISION),
        Err(Status::UNSUPPORTED_CLUSTER)
    );
}

// req: CORE-11.11.5.1-001, CORE-11.11.5.1-002, CORE-11.11.5.1-004, CORE-11.11.5.1-007, CORE-11.11.5.1-013, CORE-11.11.5.2-001, CORE-11.11.5.2-002, CORE-11.11.5.2-003, CORE-11.11.5.2-004, CORE-11.11.5.2-006, CORE-11.11.5.2-007, CORE-11.11.5.2-008, CORE-11.11.5.2-009, CORE-11.11.4.2-001, CORE-11.11.4.1-001, CORE-11.11.4.1-002, CORE-11.11.4.1-003
#[test]
fn response_payload() {
    let (mut w, a, c, logs) = setup(vec![
        entry(600, 1, 10),
        entry(300, 2, 20),
        entry(500, 3, 30),
    ]);
    let v = ask(&mut w, a, c, request(0, 0, None)).unwrap();
    assert_eq!(status_of(&v), dl::LogStatus::Success as u64);
    // The newest entries that fit, oldest first, and the oldest sent's
    // timestamps.
    assert_eq!(content(&v), [vec![2; 300], vec![3; 500]].concat());
    assert_eq!(field(&v, 2), Some(&u(20_000_000)));
    assert_eq!(field(&v, 3), Some(&u(20_000)));
    // Each intent reaches the platform.
    ask(&mut w, a, c, request(1, 0, None)).unwrap();
    ask(&mut w, a, c, request(2, 0, Some("ignored"))).unwrap();
    assert_eq!(
        logs.0.lock().unwrap().2,
        vec![
            LogIntent::EndUserSupport,
            LogIntent::NetworkDiag,
            LogIntent::CrashLogs
        ]
    );
    // An entry too long alone: its newest bytes.
    let mut big = data(3000);
    big[2999] = 0xEE;
    logs.0.lock().unwrap().0 = vec![LogEntry {
        data: big.clone(),
        utc_us: None,
        since_boot_us: Some(5),
    }];
    let v = ask(&mut w, a, c, request(0, 0, None)).unwrap();
    assert_eq!(content(&v), big[3000 - 1024..].to_vec());
    assert_eq!(field(&v, 2), None);
    assert_eq!(field(&v, 3), Some(&u(5)));
    // No transfer is started.
    assert!(inbox(&mut w, a).is_empty());
}

// req: CORE-11.11.4.2-003, CORE-11.11.4.2-005, CORE-11.11.4.2-004
#[test]
fn no_logs_and_refusals() {
    let (mut w, a, c, logs) = setup(Vec::new());
    let v = ask(&mut w, a, c, request(0, 1, Some("x"))).unwrap();
    assert_eq!(status_of(&v), dl::LogStatus::NoLogs as u64);
    assert!(content(&v).is_empty());
    logs.0.lock().unwrap().1 = Some(LogRefusal::Denied);
    let v = ask(&mut w, a, c, request(0, 0, None)).unwrap();
    assert_eq!(status_of(&v), dl::LogStatus::Denied as u64);
    logs.0.lock().unwrap().1 = Some(LogRefusal::Busy);
    let v = ask(&mut w, a, c, request(0, 0, None)).unwrap();
    assert_eq!(status_of(&v), dl::LogStatus::Busy as u64);
    assert!(inbox(&mut w, a).is_empty());
}

// req: CORE-11.11.5.1-011, CORE-11.11.4.2-002, CORE-11.11.5.2-003
#[test]
fn bdx_not_needed() {
    let (mut w, a, c, _) = setup(vec![entry(400, 1, 1), entry(600, 2, 2)]);
    let v = ask(&mut w, a, c, request(0, 1, Some("log"))).unwrap();
    assert_eq!(status_of(&v), dl::LogStatus::Exhausted as u64);
    assert_eq!(content(&v), [vec![1; 400], vec![2; 600]].concat());
    assert!(inbox(&mut w, a).is_empty());
}

// req: CORE-11.11.5.1-014, CORE-11.11.5.1-015, CORE-11.11.5.1-005, CORE-11.11.5.1-001
#[test]
fn bad_requests() {
    let (mut w, a, c, _) = setup(vec![entry(10, 1, 1)]);
    let st = |r: Result<Value, StatusIB>| r.unwrap_err().status;
    assert_eq!(
        st(ask(&mut w, a, c, request(0, 1, None))),
        Status::INVALID_COMMAND
    );
    assert_eq!(
        st(ask(&mut w, a, c, request(3, 0, None))),
        Status::INVALID_COMMAND
    );
    assert_eq!(
        st(ask(&mut w, a, c, request(0, 2, None))),
        Status::INVALID_COMMAND
    );
    let long = "d".repeat(33);
    assert_eq!(
        st(ask(&mut w, a, c, request(0, 1, Some(&long)))),
        Status::CONSTRAINT_ERROR
    );
    assert!(ask(&mut w, a, c, request(0, 1, Some(&"d".repeat(32)))).is_ok());
}

fn start(
    w: &mut World,
    a: usize,
    c: SessionHandle,
    designator: &str,
) -> weft_im::engine::client::Interaction {
    w.start_invoke_at(
        a,
        c,
        0,
        dl::ID,
        cmd::RETRIEVE_LOGS_REQUEST,
        request(0, 1, Some(designator)),
        Some(cmd::RETRIEVE_LOGS_RESPONSE),
    )
}

fn answered(w: &mut World, a: usize, i: weft_im::engine::client::Interaction) -> Option<Value> {
    w.events_of(a, i).into_iter().find_map(|e| match e {
        ClientEvent::InvokeResponse(_, r) => Some(response(&r).unwrap().1),
        _ => None,
    })
}

/// The SendInit the node sent the admin.
fn send_init(w: &mut World, a: usize) -> (ExchangeHandle, Init) {
    let msgs = inbox(w, a);
    assert_eq!(msgs.len(), 1, "{msgs:?}");
    let r = &msgs[0];
    assert_eq!(r.protocol, ProtocolId::BDX);
    assert!(r.new_exchange);
    let Ok(Message::SendInit(i)) = Message::decode(r.opcode, &r.payload) else {
        panic!("not a SendInit");
    };
    (r.exchange, i)
}

// req: CORE-11.22.5.1-008, CORE-11.11-002, CORE-11.11.5.1-003, CORE-11.11.5.1-006, CORE-11.11.5.1-008, CORE-11.11.5.1-009, CORE-11.11.5.2-005, CORE-11.11.4.2-001, CORE-11.11.4.2-004, CORE-11.22.2.8-001, CORE-11.22.4-001
#[test]
fn logs_over_bdx() {
    let entries = vec![entry(3000, 1, 7), entry(2500, 2, 8)];
    let all: Vec<u8> = [vec![1; 3000], vec![2; 2500]].concat();
    let (mut w, a, c, _) = setup(entries);
    let i = start(&mut w, a, c, "diag.log");
    // The node offers the logs over BDX first; the response waits.
    let (x, init) = send_init(&mut w, a);
    assert_eq!(init.designator, b"diag.log".to_vec());
    assert_eq!(init.definite_length(), Some(5500));
    assert!(init.control.sender_drive && init.control.receiver_drive);
    assert!(!init.control.asynchronous);
    assert!(answered(&mut w, a, i).is_none());
    // Meanwhile another request is turned away.
    let v = ask(&mut w, a, c, request(0, 1, Some("other"))).unwrap();
    assert_eq!(status_of(&v), dl::LogStatus::Busy as u64);
    // The client accepts: the response says Success with no content,
    // and the logs come over the exchange.
    let sink = Collect::default();
    let (t, out) = Transfer::accept_send(&init, Box::new(sink.clone()), answer(1000)).unwrap();
    let mut far = Far::new(x, t, out);
    far.run(&mut w, a);
    let v = answered(&mut w, a, i).expect("response after SendAccept");
    assert_eq!(status_of(&v), dl::LogStatus::Success as u64);
    assert!(content(&v).is_empty());
    assert_eq!(field(&v, 2), Some(&u(7_000_000)));
    assert_eq!(field(&v, 3), Some(&u(7000)));
    assert_eq!(sink.bytes(), all);
    assert!(far.t.take_events().contains(&TransferEvent::Completed));
    // One exchange for the whole session, on the CASE session.
    assert!(far.seen.iter().all(|r| r.exchange == x && r.session == c));
    // The transfer is over: a new request may start one.
    assert!(w.node.bdx_transfers().is_empty());
    let _ = start(&mut w, a, c, "again");
    let (_, again) = send_init(&mut w, a);
    assert_eq!(again.designator, b"again".to_vec());
}

// req: CORE-11.11.5.1-010, CORE-11.11.4.2-005
#[test]
fn client_refuses_transfer() {
    let (mut w, a, c, _) = setup(vec![entry(2000, 1, 1)]);
    let i = start(&mut w, a, c, "nope");
    let (x, _) = send_init(&mut w, a);
    let mut far = Far::new(
        x,
        Transfer::send_init(Init::default(), Box::new(Bytes::new(Vec::new()))).0,
        vec![bdx::Outgoing::Status(bdx::failure(
            code::FILE_DESIGNATOR_UNKNOWN,
        ))],
    );
    far.run(&mut w, a);
    let v = answered(&mut w, a, i).expect("answered");
    assert_eq!(status_of(&v), dl::LogStatus::Denied as u64);
    assert!(w.node.bdx_transfers().is_empty());
}

// req: CORE-11.11.5.1-012, CORE-11.22.2.6-001
#[test]
fn transfer_cannot_start() {
    let (mut w, a, c, _) = setup(vec![entry(1500, 1, 1)]);
    let i = start(&mut w, a, c, "lost");
    let (x, _) = send_init(&mut w, a);
    // The client never acknowledges the SendInit: the exchange fails,
    // and the response carries what fits.
    w.cut_to_node = true;
    w.admins[a].sm.layer().close_exchange(x, w.now);
    let mut answer = None;
    for _ in 0..120 {
        w.advance(Duration::from_millis(500));
        if w.node.bdx_transfers().is_empty() {
            w.cut_to_node = false;
            w.advance(Duration::from_secs(1));
            answer = answered(&mut w, a, i);
            break;
        }
    }
    let v = answer.expect("answered");
    assert_eq!(status_of(&v), dl::LogStatus::Exhausted as u64);
    assert_eq!(content(&v), vec![1; 1024]);
}

/// Files the node offers in the tests.
#[derive(Clone, Default)]
struct Shelf {
    uploaded: Collect,
}

impl Files for Shelf {
    fn upload(&mut self, _: &Peer, init: &Init) -> Result<(Box<dyn Sink>, Answer), u16> {
        if init.designator != b"up" {
            return Err(code::FILE_DESIGNATOR_UNKNOWN);
        }
        if init.start_offset.is_some_and(|o| o != 0) {
            return Err(code::START_OFFSET_NOT_SUPPORTED);
        }
        Ok((Box::new(self.uploaded.clone()), answer(400)))
    }
    fn download(&mut self, _: &Peer, init: &Init) -> Result<(Box<dyn Source>, Answer), u16> {
        if init.designator != b"down" {
            return Err(code::FILE_DESIGNATOR_UNKNOWN);
        }
        let src = Bytes::from_offset(data(2000), init.start_offset.unwrap_or(0));
        let remaining = src.remaining();
        Ok((
            Box::new(src),
            Answer {
                max_block_size: 4000,
                remaining: Some(remaining),
                metadata: Vec::new(),
            },
        ))
    }
}

fn admin_init(w: &mut World, a: usize, c: SessionHandle, m: Message) -> ExchangeHandle {
    let x = w.admins[a].sm.layer().new_exchange(c).unwrap();
    let now = w.now;
    w.admins[a]
        .sm
        .layer()
        .send(
            x,
            Outgoing {
                protocol: ProtocolId::BDX,
                opcode: m.opcode(),
                payload: &m.encode(),
                reliable: true,
            },
            now,
        )
        .unwrap();
    x
}

fn proposal(designator: &[u8], control: Control, offset: Option<u64>) -> Init {
    Init {
        control,
        max_block_size: 1000,
        start_offset: offset,
        length: None,
        wide: false,
        designator: designator.to_vec(),
        metadata: Vec::new(),
    }
}

// req: CORE-11.22.5.1-001, CORE-11.22.5.1-002, CORE-11.22.5.1-014, CORE-11.22.2.8-001, CORE-11.22.5.4-009
#[test]
fn node_as_responder() {
    let (mut w, a, c, _) = setup(Vec::new());
    let shelf = Shelf::default();
    w.node.set_bdx_files(Box::new(shelf.clone()));

    // A peer uploads, driving as Receiver: the node answers SendAccept
    // and its first BlockQuery.
    let receiver = Control {
        receiver_drive: true,
        ..Control::default()
    };
    let (t, m) = Transfer::send_init(
        proposal(b"up", receiver, None),
        Box::new(Bytes::new(data(1500))),
    );
    let x = admin_init(&mut w, a, c, m);
    let mut far = Far::new(x, t, Vec::new());
    far.run(&mut w, a);
    assert_eq!(shelf.uploaded.bytes(), data(1500));
    assert_eq!(far.t.max_block_size(), 400);
    assert!(far.t.take_events().contains(&TransferEvent::Completed));
    let ev = w.node.take_bdx_events();
    assert_eq!(ev, vec![(ev[0].0, TransferEvent::Completed)]);

    // A peer downloads from an offset; the block size is capped by the
    // node's message size.
    let sink = Collect::default();
    let (t, m) = Transfer::receive_init(
        Init {
            max_block_size: 5000,
            ..proposal(b"down", Control::proposal(), Some(100))
        },
        Box::new(sink.clone()),
    );
    let x = admin_init(&mut w, a, c, m);
    let mut far = Far::new(x, t, Vec::new());
    far.run(&mut w, a);
    assert_eq!(sink.bytes(), data(2000)[100..].to_vec());
    assert_eq!(far.t.max_block_size(), weft_node::runtime::BDX_MAX_BLOCK);
    assert!(far.t.take_events().contains(&TransferEvent::Completed));

    // Refusals come back as BDX status reports.
    for (m, want) in [
        (
            Message::SendInit(proposal(b"nothing", Control::proposal(), None)),
            code::FILE_DESIGNATOR_UNKNOWN,
        ),
        (
            Message::SendInit(proposal(b"up", Control::proposal(), Some(5))),
            code::START_OFFSET_NOT_SUPPORTED,
        ),
        (
            Message::ReceiveInit(proposal(b"down", Control::default(), None)),
            code::TRANSFER_METHOD_NOT_SUPPORTED,
        ),
        (Message::BlockQuery(0), code::UNEXPECTED_MESSAGE),
    ] {
        let (t, _) = Transfer::send_init(Init::default(), Box::new(Bytes::new(Vec::new())));
        let x = admin_init(&mut w, a, c, m);
        let mut far = Far::new(x, t, Vec::new());
        far.run(&mut w, a);
        let r = far.seen.last().expect("answered");
        assert_eq!(r.opcode, sc::STATUS_REPORT);
        assert_eq!(
            StatusReport::decode(&r.payload).unwrap(),
            bdx::failure(want)
        );
    }
    assert!(w.node.bdx_transfers().is_empty());
}

// req: CORE-11.22.5.1-007
#[test]
fn no_files_offered() {
    let (mut w, a, c, _) = setup(Vec::new());
    let (t, m) = Transfer::send_init(
        proposal(b"up", Control::proposal(), None),
        Box::new(Bytes::new(data(10))),
    );
    let x = admin_init(&mut w, a, c, m);
    let mut far = Far::new(x, t, Vec::new());
    far.run(&mut w, a);
    assert!(matches!(
        far.t.take_events().as_slice(),
        [TransferEvent::Failed(Failure::Received(r))] if r.code == code::FILE_DESIGNATOR_UNKNOWN
    ));
    // A proposal with neither drive is refused before any file is looked
    // for.
    let (t, m) = Transfer::send_init(
        proposal(b"up", Control::default(), None),
        Box::new(Bytes::new(data(10))),
    );
    let x = admin_init(&mut w, a, c, m);
    let mut far = Far::new(x, t, Vec::new());
    far.run(&mut w, a);
    assert!(matches!(
        far.t.take_events().as_slice(),
        [TransferEvent::Failed(Failure::Received(r))]
            if r.code == code::TRANSFER_METHOD_NOT_SUPPORTED
    ));
}

fn node_session(w: &mut World) -> SessionHandle {
    w.node
        .sessions()
        .sessions()
        .find(|(_, i)| i.establishment == Establishment::Case)
        .map(|(h, _)| h)
        .unwrap()
}

// req: CORE-11.22.2.8-001, CORE-11.22.5.1-002
#[test]
fn node_as_initiator() {
    let (mut w, a, _c, _) = setup(Vec::new());
    let s = node_session(&mut w);
    let now = w.now;
    // Upload from the node.
    let x = w
        .node
        .bdx_send(
            s,
            proposal(b"put", Control::proposal(), None),
            Box::new(Bytes::new(data(3000))),
            now,
        )
        .unwrap();
    w.pump();
    let msgs = inbox(&mut w, a);
    let Ok(Message::SendInit(i)) = Message::decode(msgs[0].opcode, &msgs[0].payload) else {
        panic!()
    };
    let sink = Collect::default();
    let (t, out) = Transfer::accept_send(&i, Box::new(sink.clone()), answer(700)).unwrap();
    let mut far = Far::new(msgs[0].exchange, t, out);
    far.run(&mut w, a);
    assert_eq!(sink.bytes(), data(3000));
    assert_eq!(
        w.node.take_bdx_events(),
        vec![(x, TransferEvent::Accepted), (x, TransferEvent::Completed)]
    );

    // Download to the node, the peer choosing Receiver drive.
    let got = Collect::default();
    let x = w
        .node
        .bdx_receive(
            s,
            proposal(b"get", Control::proposal(), None),
            Box::new(got.clone()),
            now,
        )
        .unwrap();
    w.pump();
    let msgs = inbox(&mut w, a);
    let Ok(Message::ReceiveInit(mut i)) = Message::decode(msgs[0].opcode, &msgs[0].payload) else {
        panic!()
    };
    i.control.sender_drive = false;
    let (t, out) =
        Transfer::accept_receive(&i, Box::new(Bytes::new(data(2500))), answer(900)).unwrap();
    let mut far = Far::new(msgs[0].exchange, t, out);
    far.run(&mut w, a);
    assert_eq!(got.bytes(), data(2500));
    assert_eq!(
        w.node.take_bdx_events(),
        vec![(x, TransferEvent::Accepted), (x, TransferEvent::Completed)]
    );
}

// req: CORE-11.22.2.6-001
#[test]
fn transport_failure_aborts() {
    let (mut w, a, _c, _) = setup(Vec::new());
    let s = node_session(&mut w);
    let now = w.now;
    w.cut_from_node = true;
    let x = w
        .node
        .bdx_send(
            s,
            proposal(b"put", Control::proposal(), None),
            Box::new(Bytes::new(data(10))),
            now,
        )
        .unwrap();
    w.advance(Duration::from_secs(60));
    assert_eq!(
        w.node.take_bdx_events(),
        vec![(x, TransferEvent::Failed(Failure::Aborted))]
    );
    assert!(w.node.bdx_transfers().is_empty());
    let _ = inbox(&mut w, a);
    // An application abort tells the peer.
    w.cut_from_node = false;
    let now = w.now;
    let x = w
        .node
        .bdx_send(
            s,
            proposal(b"put", Control::proposal(), None),
            Box::new(Bytes::new(data(10))),
            now,
        )
        .unwrap();
    assert!(
        w.node
            .bdx_abort(x, Some(code::TRANSFER_FAILED_UNKNOWN_ERROR), now)
            .unwrap()
    );
    w.advance(Duration::from_secs(1));
    let msgs = inbox(&mut w, a);
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0].opcode, opcode::SEND_INIT);
    assert_eq!(
        StatusReport::decode(&msgs[1].payload).unwrap(),
        bdx::failure(code::TRANSFER_FAILED_UNKNOWN_ERROR)
    );
}

// req: CORE-11.22.2.6-002
#[test]
fn driver_gives_up_when_set_to() {
    let (mut w, a, _c, _) = setup(Vec::new());
    let s = node_session(&mut w);
    w.node
        .set_bdx_response_timeout(Some(Duration::from_secs(5)));
    let now = w.now;
    let x = w
        .node
        .bdx_send(
            s,
            proposal(b"put", Control::proposal(), None),
            Box::new(Bytes::new(data(10))),
            now,
        )
        .unwrap();
    // The peer acknowledges the SendInit at the message layer and never
    // answers it.
    w.advance(Duration::from_secs(4));
    assert!(w.node.take_bdx_events().is_empty());
    w.advance(Duration::from_secs(2));
    assert_eq!(
        w.node.take_bdx_events(),
        vec![(
            x,
            TransferEvent::Failed(Failure::Sent(code::TRANSFER_FAILED_UNKNOWN_ERROR))
        )]
    );
    let msgs = inbox(&mut w, a);
    assert_eq!(
        StatusReport::decode(&msgs.last().unwrap().payload).unwrap(),
        bdx::failure(code::TRANSFER_FAILED_UNKNOWN_ERROR)
    );
}

// req: CORE-11.22.5.1-004, CORE-11.22.5.1-005
#[test]
fn busy_responder_left_alone() {
    let (mut w, a, _c, _) = setup(Vec::new());
    let s = node_session(&mut w);
    let now = w.now;
    w.node
        .bdx_send(
            s,
            proposal(b"put", Control::proposal(), None),
            Box::new(Bytes::new(data(10))),
            now,
        )
        .unwrap();
    w.pump();
    let msgs = inbox(&mut w, a);
    let mut far = Far::new(
        msgs[0].exchange,
        Transfer::send_init(Init::default(), Box::new(Bytes::new(Vec::new()))).0,
        vec![bdx::Outgoing::Status(bdx::failure(code::RESPONDER_BUSY))],
    );
    far.run(&mut w, a);
    assert!(matches!(
        w.node.take_bdx_events().as_slice(),
        [(_, TransferEvent::Failed(Failure::Received(_)))]
    ));
    // Neither an upload nor a download goes to it for a minute.
    let now = w.now;
    let e = w
        .node
        .bdx_send(
            s,
            proposal(b"put", Control::proposal(), None),
            Box::new(Bytes::new(data(10))),
            now,
        )
        .unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock);
    let e = w
        .node
        .bdx_receive(
            s,
            proposal(b"get", Control::proposal(), None),
            Box::new(Collect::default()),
            now,
        )
        .unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock);
    w.advance(Duration::from_secs(60));
    let now = w.now;
    assert!(
        w.node
            .bdx_receive(
                s,
                proposal(b"get", Control::proposal(), None),
                Box::new(Collect::default()),
                now,
            )
            .is_ok()
    );
}
