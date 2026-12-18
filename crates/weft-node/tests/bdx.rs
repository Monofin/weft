//! The Bulk Data Exchange protocol (Core 11.22): message formats and
//! synchronous transfers between two transfer state machines, both
//! directions, either side driving.

use std::io;

use weft_message::ProtocolId;
use weft_message::status::{GeneralCode, StatusReport};
use weft_node::bdx::{
    Answer, Bytes, Collect, Control, Drive, Failure, Init, Message, Outgoing, ReceiveAccept,
    SendAccept, Sink, Source, Transfer, TransferEvent, code, opcode,
};

fn data(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 + 3) as u8).collect()
}

fn init(control: Control, mbs: u16, length: Option<u64>) -> Init {
    Init {
        control,
        max_block_size: mbs,
        start_offset: None,
        length,
        wide: false,
        designator: b"file".to_vec(),
        metadata: Vec::new(),
    }
}

fn answer(mbs: u16, remaining: Option<u64>) -> Answer {
    Answer {
        max_block_size: mbs,
        remaining,
        metadata: Vec::new(),
    }
}

fn only(drive: Drive) -> Control {
    Control {
        version: 0,
        sender_drive: drive == Drive::Sender,
        receiver_drive: drive == Drive::Receiver,
        asynchronous: false,
    }
}

/// Delivers `out` to `to`, through the wire format, and returns what `to`
/// answers.
fn deliver(to: &mut Transfer, out: Vec<Outgoing>, log: &mut Vec<Message>) -> Vec<Outgoing> {
    let mut back = Vec::new();
    for o in out {
        match o {
            Outgoing::Bdx(m) => {
                log.push(m.clone());
                back.extend(to.on_message(m.opcode(), &m.encode()));
            }
            Outgoing::Status(r) => to.on_status(r),
        }
    }
    back
}

/// Runs the transfer to its end: every message either side sent.
fn run(a: &mut Transfer, b: &mut Transfer, first: Vec<Outgoing>) -> Vec<Message> {
    let mut log = Vec::new();
    let mut to_b = first;
    for _ in 0..100_000 {
        if to_b.is_empty() {
            break;
        }
        let to_a = deliver(b, to_b, &mut log);
        to_b = deliver(a, to_a, &mut log);
    }
    log
}

/// The initiator's Init, answered by the responder: both ends and the
/// messages the responder sent first.
fn upload(
    proposed: Control,
    pmbs: u16,
    mbs: u16,
    bytes: Vec<u8>,
    length: Option<u64>,
) -> (Transfer, Transfer, Collect, Vec<Outgoing>) {
    let (mut a, m) = Transfer::send_init(init(proposed, pmbs, length), Box::new(Bytes::new(bytes)));
    let Message::SendInit(i) = Message::decode(m.opcode(), &m.encode()).unwrap() else {
        panic!("not a SendInit");
    };
    let sink = Collect::default();
    let (b, out) = Transfer::accept_send(&i, Box::new(sink.clone()), answer(mbs, None)).unwrap();
    // The SendAccept goes to the initiator first.
    let mut log = Vec::new();
    let first = deliver(&mut a, out.clone(), &mut log);
    let _ = out;
    (a, b, sink, first)
}

fn blocks(log: &[Message]) -> Vec<(u32, usize, bool)> {
    log.iter()
        .filter_map(|m| match m {
            Message::Block(n, d) => Some((*n, d.len(), false)),
            Message::BlockEof(n, d) => Some((*n, d.len(), true)),
            _ => None,
        })
        .collect()
}

fn completed(t: &mut Transfer) -> bool {
    t.take_events().contains(&TransferEvent::Completed)
}

fn failed(t: &mut Transfer) -> Option<Failure> {
    t.take_events().into_iter().find_map(|e| match e {
        TransferEvent::Failed(f) => Some(f),
        _ => None,
    })
}

// req: CORE-11.22.5.1-002, CORE-11.22.5.1-009, CORE-11.22.5.1-010, CORE-11.22.5.1-011, CORE-11.22.5.4-004, CORE-11.22.5.4-005, CORE-11.22.5.4-009, CORE-11.22.6.2-001, CORE-11.22.6.1-003, CORE-11.22.6.4-001, CORE-11.22.6.4-002, CORE-11.22.6.5-003, CORE-11.22.6.5-004, CORE-11.22.6.6-001, CORE-11.22.6.6-003, CORE-11.22.6.7-001, CORE-11.22.6.7-002, CORE-11.22.6.1-005, CORE-11.22.6.5-002, CORE-11.22.2.5-001, CORE-11.22.5.1-001
#[test]
fn upload_sender_drive() {
    let bytes = data(1000);
    let (mut a, mut b, sink, first) =
        upload(Control::proposal(), 300, 128, bytes.clone(), Some(1000));
    // Both drives offered: the responder picks Sender drive and the
    // smaller block size.
    assert_eq!(b.drive(), Some(Drive::Sender));
    assert_eq!(a.drive(), Some(Drive::Sender));
    assert_eq!(a.max_block_size(), 128);
    assert!(a.take_events().contains(&TransferEvent::Accepted));
    let log = run(&mut a, &mut b, first);
    assert_eq!(sink.bytes(), bytes);
    let bl = blocks(&log);
    assert_eq!(bl.len(), 8);
    for (i, (n, len, eof)) in bl.iter().enumerate() {
        assert_eq!(*n as usize, i);
        assert!(*len > 0 && *len <= 128);
        assert_eq!(*eof, i == 7);
    }
    // Every Block acknowledged with its own counter, the last by
    // BlockAckEOF.
    let acks: Vec<_> = log
        .iter()
        .filter_map(|m| match m {
            Message::BlockAck(n) => Some(*n),
            _ => None,
        })
        .collect();
    assert_eq!(acks, (0..7).collect::<Vec<_>>());
    assert_eq!(log.last(), Some(&Message::BlockAckEof(7)));
    assert!(completed(&mut a));
    assert!(completed(&mut b));
}

// req: CORE-11.22.6.1-001, CORE-11.22.6.2-001, CORE-11.22.5.1-002, CORE-11.22.6.4-002, CORE-11.22.6.7-001, CORE-11.22.2.5-001
#[test]
fn upload_receiver_drive() {
    let bytes = data(700);
    let (mut a, mut b, sink, first) = upload(only(Drive::Receiver), 256, 1024, bytes.clone(), None);
    assert_eq!(b.drive(), Some(Drive::Receiver));
    assert_eq!(b.max_block_size(), 256);
    // The responder drives at once: its first BlockQuery follows the
    // SendAccept, and the initiator answers it with Block 0.
    assert!(matches!(
        first.as_slice(),
        [Outgoing::Bdx(Message::Block(0, _))]
    ));
    let log = run(&mut a, &mut b, first);
    assert_eq!(sink.bytes(), bytes);
    let queries: Vec<_> = log
        .iter()
        .filter_map(|m| match m {
            Message::BlockQuery(n) => Some(*n),
            _ => None,
        })
        .collect();
    assert_eq!(queries, vec![1, 2]);
    assert_eq!(
        blocks(&log),
        vec![(0, 256, false), (1, 256, false), (2, 188, true)]
    );
    assert!(completed(&mut a));
    assert!(completed(&mut b));
}

fn download(
    proposed: Init,
    file: Vec<u8>,
    mbs: u16,
) -> (Transfer, Transfer, Collect, Vec<Message>, ReceiveAccept) {
    let sink = Collect::default();
    let (mut a, m) = Transfer::receive_init(proposed, Box::new(sink.clone()));
    let Message::ReceiveInit(i) = Message::decode(m.opcode(), &m.encode()).unwrap() else {
        panic!("not a ReceiveInit");
    };
    let offset = i.start_offset.unwrap_or(0);
    let src = Bytes::from_offset(file, offset);
    let remaining = src.remaining();
    let (mut b, out) =
        Transfer::accept_receive(&i, Box::new(src), answer(mbs, Some(remaining))).unwrap();
    let Some(Outgoing::Bdx(Message::ReceiveAccept(ra))) = out.first().cloned() else {
        panic!("no ReceiveAccept");
    };
    let mut log = Vec::new();
    let first = deliver(&mut a, out, &mut log);
    log.extend(run(&mut a, &mut b, first));
    (a, b, sink, log, ra)
}

// req: CORE-11.22.5.4-011, CORE-11.22.6.1-001, CORE-11.22.6.2-001, CORE-11.22.6.7-002, CORE-11.22.5.1-013, CORE-11.22.6.5-002
#[test]
fn download_receiver_drive_from_offset() {
    let file = data(1000);
    let mut i = init(only(Drive::Receiver), 300, None);
    i.start_offset = Some(200);
    let (mut a, mut b, sink, log, ra) = download(i, file.clone(), 1024);
    // No proposed length: the accept states what remains.
    assert_eq!(ra.length, Some(800));
    assert_eq!(ra.control, only(Drive::Receiver));
    assert_eq!(sink.bytes(), file[200..].to_vec());
    assert_eq!(log.get(1), Some(&Message::BlockQuery(0)));
    assert_eq!(
        blocks(&log),
        vec![(0, 300, false), (1, 300, false), (2, 200, true)]
    );
    assert_eq!(log.last(), Some(&Message::BlockAckEof(2)));
    assert!(completed(&mut a));
    assert!(completed(&mut b));
}

// req: CORE-11.22.5.4-010, CORE-11.22.6.6-001, CORE-11.22.5.4-005
#[test]
fn download_sender_drive_range() {
    let file = data(3000);
    let mut i = init(Control::proposal(), 512, Some(1000));
    i.start_offset = Some(200);
    let (mut a, _b, sink, log, ra) = download(i, file.clone(), 1024);
    // Sender drive by default; the length is the proposal's when enough
    // remains.
    assert_eq!(ra.control, only(Drive::Sender));
    assert_eq!(ra.length, Some(1000));
    assert_eq!(sink.bytes(), file[200..1200].to_vec());
    assert_eq!(blocks(&log), vec![(0, 512, false), (1, 488, true)]);
    assert!(completed(&mut a));

    // Less remains than proposed: the accepted length is what remains.
    let mut i = init(Control::proposal(), 512, Some(5000));
    i.start_offset = Some(2500);
    let (mut a, _b, sink, _log, ra) = download(i, file.clone(), 1024);
    assert_eq!(ra.length, Some(500));
    assert_eq!(sink.bytes(), file[2500..].to_vec());
    assert!(completed(&mut a));
}

// req: CORE-11.22.6.5-001, CORE-11.22.6.5-004
#[test]
fn single_and_empty_transfers() {
    let (mut a, mut b, sink, first) = upload(Control::proposal(), 512, 512, data(100), None);
    let log = run(&mut a, &mut b, first);
    // All in one block: only a BlockEOF, counter 0.
    assert_eq!(blocks(&log), vec![(0, 100, true)]);
    assert_eq!(sink.bytes(), data(100));

    let (mut a, mut b, sink, first) = upload(Control::proposal(), 512, 512, Vec::new(), None);
    let log = run(&mut a, &mut b, first);
    assert_eq!(blocks(&log), vec![(0, 0, true)]);
    assert!(sink.bytes().is_empty());
    assert!(completed(&mut a));
    assert!(completed(&mut b));
}

// req: CORE-11.22.6.3-001, CORE-11.22.6.3-002, CORE-11.22.6.3-003
#[test]
fn query_with_skip() {
    // The responder sends under Receiver drive; the test drives.
    let file = data(1000);
    let i = init(only(Drive::Receiver), 100, None);
    let (mut b, out) = Transfer::accept_receive(
        &i,
        Box::new(Bytes::new(file.clone())),
        answer(100, Some(1000)),
    )
    .unwrap();
    assert_eq!(out.len(), 1);
    let q = |b: &mut Transfer, m: Message| b.on_message(m.opcode(), &m.encode());
    assert_eq!(
        q(&mut b, Message::BlockQuery(0)),
        vec![Outgoing::Bdx(Message::Block(0, file[..100].to_vec()))]
    );
    // Skip 250 bytes, not a multiple of the block size.
    assert_eq!(
        q(&mut b, Message::BlockQueryWithSkip(1, 250)),
        vec![Outgoing::Bdx(Message::Block(1, file[350..450].to_vec()))]
    );
    // Past the end: an empty BlockEOF, no error.
    assert_eq!(
        q(&mut b, Message::BlockQueryWithSkip(2, 10_000)),
        vec![Outgoing::Bdx(Message::BlockEof(2, Vec::new()))]
    );
    assert_eq!(q(&mut b, Message::BlockAckEof(2)), vec![]);
    assert!(completed(&mut b));
}

/// A sink that asks to skip once.
struct Skipper(Collect, u64);
impl Sink for Skipper {
    fn write(&mut self, d: &[u8]) -> io::Result<()> {
        self.0.write(d)
    }
    fn skip(&mut self) -> u64 {
        std::mem::take(&mut self.1)
    }
}

// req: CORE-11.22.6.3-001
#[test]
fn receiver_skips() {
    let file = data(500);
    let c = Collect::default();
    let (mut a, m) = Transfer::receive_init(
        init(only(Drive::Receiver), 100, None),
        Box::new(Skipper(c.clone(), 50)),
    );
    let Message::ReceiveInit(i) = m else { panic!() };
    let (mut b, out) =
        Transfer::accept_receive(&i, Box::new(Bytes::new(file.clone())), answer(100, None))
            .unwrap();
    let mut log = Vec::new();
    let first = deliver(&mut a, out, &mut log);
    assert_eq!(
        first,
        vec![Outgoing::Bdx(Message::BlockQueryWithSkip(0, 50))]
    );
    run(&mut a, &mut b, first);
    assert_eq!(c.bytes(), file[50..].to_vec());
    assert!(completed(&mut a));
}

// req: CORE-11.22.6.1-004, CORE-11.22.6.1-007, CORE-11.22.6.1-008
#[test]
fn out_of_order_block() {
    let (_a, mut b, _sink, _first) = upload(Control::proposal(), 100, 100, data(500), None);
    let m = Message::Block(1, data(100));
    let out = b.on_message(m.opcode(), &m.encode());
    assert_eq!(
        out,
        vec![Outgoing::Status(StatusReport {
            general: GeneralCode::FAILURE,
            protocol: ProtocolId::BDX,
            code: code::BAD_BLOCK_COUNTER,
            data: vec![],
        })]
    );
    assert_eq!(failed(&mut b), Some(Failure::Sent(code::BAD_BLOCK_COUNTER)));
    assert!(b.is_ended());

    // The other side, told so, aborts.
    let (mut a, _b, _sink, _first) = upload(Control::proposal(), 100, 100, data(500), None);
    a.take_events();
    a.on_status(weft_node::bdx::failure(code::BAD_BLOCK_COUNTER));
    assert!(a.is_ended());
    assert!(matches!(failed(&mut a), Some(Failure::Received(_))));
}

// req: CORE-11.22.6.1-005, CORE-11.22.6.1-006, CORE-11.22.6.1-007
#[test]
fn ack_of_wrong_block() {
    let (mut a, _b, _sink, first) = upload(Control::proposal(), 100, 100, data(500), None);
    assert!(matches!(
        first.as_slice(),
        [Outgoing::Bdx(Message::Block(0, _))]
    ));
    let m = Message::BlockAck(3);
    let out = a.on_message(m.opcode(), &m.encode());
    assert_eq!(
        out,
        vec![Outgoing::Status(weft_node::bdx::failure(
            code::BAD_BLOCK_COUNTER
        ))]
    );
    assert!(a.is_ended());
}

// req: CORE-11.22.6.1-001, CORE-11.22.6.1-002, CORE-11.22.6.1-007
#[test]
fn query_out_of_order() {
    let i = init(only(Drive::Receiver), 100, None);
    let (mut b, _) =
        Transfer::accept_receive(&i, Box::new(Bytes::new(data(500))), answer(100, None)).unwrap();
    let m = Message::BlockQuery(0);
    assert!(matches!(
        b.on_message(m.opcode(), &m.encode()).as_slice(),
        [Outgoing::Bdx(Message::Block(0, _))]
    ));
    // Block 1 skipped over.
    let m = Message::BlockQuery(2);
    assert_eq!(
        b.on_message(m.opcode(), &m.encode()),
        vec![Outgoing::Status(weft_node::bdx::failure(
            code::BAD_BLOCK_COUNTER
        ))]
    );
    assert!(b.is_ended());
}

// req: CORE-11.22.3.2-001
#[test]
fn any_status_report_ends() {
    let (mut a, mut b, _sink, _first) = upload(Control::proposal(), 100, 100, data(500), None);
    a.take_events();
    let r = StatusReport {
        general: GeneralCode::FAILURE,
        protocol: ProtocolId::BDX,
        code: code::TRANSFER_FAILED_UNKNOWN_ERROR,
        data: vec![],
    };
    b.on_status(r.clone());
    assert_eq!(failed(&mut b), Some(Failure::Received(r)));
    // An unexpected success report ends it too; nothing more is sent.
    a.on_status(StatusReport::secure_channel(GeneralCode::SUCCESS, 0));
    assert!(a.is_ended());
    let m = Message::BlockAck(0);
    assert!(a.on_message(m.opcode(), &m.encode()).is_empty());
}

// req: CORE-11.22.3.2-001
#[test]
fn unexpected_and_malformed() {
    let (mut a, m) = Transfer::send_init(
        init(Control::proposal(), 100, None),
        Box::new(Bytes::new(data(10))),
    );
    assert_eq!(m.opcode(), opcode::SEND_INIT);
    // A Block before any accept.
    let b = Message::Block(0, vec![1]);
    assert_eq!(
        a.on_message(b.opcode(), &b.encode()),
        vec![Outgoing::Status(weft_node::bdx::failure(
            code::UNEXPECTED_MESSAGE
        ))]
    );
    // A truncated accept.
    let (mut a, _) = Transfer::send_init(
        init(Control::proposal(), 100, None),
        Box::new(Bytes::new(data(10))),
    );
    assert_eq!(
        a.on_message(opcode::SEND_ACCEPT, &[0x10]),
        vec![Outgoing::Status(weft_node::bdx::failure(
            code::BAD_MESSAGE_CONTENTS
        ))]
    );
    // A query sent to a Sender that drives.
    let (mut a, _b, _s, _f) = upload(Control::proposal(), 100, 100, data(500), None);
    let q = Message::BlockQuery(1);
    assert_eq!(
        a.on_message(q.opcode(), &q.encode()),
        vec![Outgoing::Status(weft_node::bdx::failure(
            code::TRANSFER_METHOD_NOT_SUPPORTED
        ))]
    );
}

// req: CORE-11.22.5.1-006, CORE-11.22.5.1-007, CORE-11.22.5.1-012, CORE-11.22.5.4-008, CORE-11.22.5.4-002, CORE-11.22.5.4-001, CORE-11.22.5.4-006, CORE-11.22.5.4-007
#[test]
fn negotiation() {
    let sink = || Box::new(Collect::default());
    // Neither drive: refused.
    let none = Control::default();
    assert_eq!(
        Transfer::accept_send(&init(none, 100, None), sink(), answer(100, None)).err(),
        Some(code::TRANSFER_METHOD_NOT_SUPPORTED)
    );
    let async_only = Control {
        asynchronous: true,
        ..Control::default()
    };
    assert_eq!(
        Transfer::accept_send(&init(async_only, 100, None), sink(), answer(100, None)).err(),
        Some(code::TRANSFER_METHOD_NOT_SUPPORTED)
    );
    // Asynchronous offered with a drive: synchronous is chosen, and the
    // accept names exactly one drive; a newer proposed version gets the
    // node's own.
    let mixed = Control {
        version: 3,
        sender_drive: false,
        receiver_drive: true,
        asynchronous: true,
    };
    let (_, out) =
        Transfer::accept_send(&init(mixed, 100, None), sink(), answer(100, None)).unwrap();
    let Outgoing::Bdx(Message::SendAccept(sa)) = &out[0] else {
        panic!()
    };
    assert_eq!(sa.control, only(Drive::Receiver));
    assert_eq!(sa.control.byte(), 0x20);
}

// req: CORE-11.22.5.1-003, CORE-11.22.5.2-001, CORE-11.22.5.3-001, CORE-11.22.5.4-001, CORE-11.22.5.4-006, CORE-11.22.5.4-007, CORE-11.22.5.4-009
#[test]
fn initiator_checks_accept() {
    let start =
        |c: Control| Transfer::send_init(init(c, 100, None), Box::new(Bytes::new(data(10)))).0;
    let accept = |a: &mut Transfer, control: Control, mbs: u16| {
        let m = Message::SendAccept(SendAccept {
            control,
            max_block_size: mbs,
            metadata: Vec::new(),
        });
        a.on_message(m.opcode(), &m.encode())
    };
    let st = |c| vec![Outgoing::Status(weft_node::bdx::failure(c))];
    // A drive that was not proposed.
    let mut a = start(only(Drive::Sender));
    assert_eq!(
        accept(&mut a, only(Drive::Receiver), 100),
        st(code::TRANSFER_METHOD_NOT_SUPPORTED)
    );
    // Both drives chosen at once.
    let mut a = start(Control::proposal());
    assert_eq!(
        accept(&mut a, Control::proposal(), 100),
        st(code::TRANSFER_METHOD_NOT_SUPPORTED)
    );
    // A block size above the proposal.
    let mut a = start(Control::proposal());
    assert_eq!(
        accept(&mut a, only(Drive::Sender), 101),
        st(code::BAD_MESSAGE_CONTENTS)
    );
    // A version newer than proposed.
    let mut a = start(Control::proposal());
    let v1 = Control {
        version: 1,
        ..only(Drive::Sender)
    };
    assert_eq!(accept(&mut a, v1, 100), st(code::VERSION_NOT_SUPPORTED));
    // A ReceiveAccept with a longer length than proposed.
    let (mut r, _) = Transfer::receive_init(
        init(Control::proposal(), 100, Some(10)),
        Box::new(Collect::default()),
    );
    let m = Message::ReceiveAccept(ReceiveAccept {
        control: only(Drive::Sender),
        max_block_size: 100,
        length: Some(11),
        wide: false,
        metadata: Vec::new(),
    });
    assert_eq!(
        r.on_message(m.opcode(), &m.encode()),
        st(code::LENGTH_TOO_LARGE)
    );
}

/// A source that runs dry before the promised length.
struct Short(Bytes);
impl Source for Short {
    fn read(&mut self, max: usize) -> io::Result<Vec<u8>> {
        self.0.read(max)
    }
}

// req: CORE-11.22.6.5-002
#[test]
fn length_mismatch() {
    let (mut a, m) = Transfer::send_init(
        init(Control::proposal(), 100, Some(300)),
        Box::new(Short(Bytes::new(data(150)))),
    );
    let Message::SendInit(i) = m else { panic!() };
    let (mut b, out) =
        Transfer::accept_send(&i, Box::new(Collect::default()), answer(100, None)).unwrap();
    let mut log = Vec::new();
    let first = deliver(&mut a, out, &mut log);
    run(&mut a, &mut b, first);
    assert_eq!(failed(&mut b), Some(Failure::Sent(code::LENGTH_MISMATCH)));
    assert!(
        matches!(failed(&mut a), Some(Failure::Received(r)) if r.code == code::LENGTH_MISMATCH)
    );
}

// req: CORE-11.22.6.3-002, CORE-11.22.6.3-003
#[test]
fn receiver_skips_past_a_definite_end() {
    // The accept states a length; the driving Receiver skips beyond it.
    let file = data(500);
    let c = Collect::default();
    let (mut a, m) = Transfer::receive_init(
        init(only(Drive::Receiver), 100, None),
        Box::new(Skipper(c.clone(), 10_000)),
    );
    let Message::ReceiveInit(i) = m else { panic!() };
    let (mut b, out) =
        Transfer::accept_receive(&i, Box::new(Bytes::new(file)), answer(100, Some(500))).unwrap();
    let mut log = Vec::new();
    let first = deliver(&mut a, out, &mut log);
    assert_eq!(
        first,
        vec![Outgoing::Bdx(Message::BlockQueryWithSkip(0, 10_000))]
    );
    let log = run(&mut a, &mut b, first);
    // An empty BlockEOF, and no error on either side.
    assert_eq!(blocks(&log), vec![(0, 0, true)]);
    assert!(c.bytes().is_empty());
    assert!(completed(&mut a));
    assert!(completed(&mut b));
}

// req: CORE-11.22.5.4-010
#[test]
fn proposed_length_bounds_the_sender() {
    // How much remains is unknown: the accept states no length, yet no
    // more than the Receiver proposed is sent.
    let file = data(1000);
    let sink = Collect::default();
    let (mut a, m) = Transfer::receive_init(
        init(Control::proposal(), 128, Some(300)),
        Box::new(sink.clone()),
    );
    let Message::ReceiveInit(i) = m else { panic!() };
    let (mut b, out) =
        Transfer::accept_receive(&i, Box::new(Bytes::new(file.clone())), answer(128, None))
            .unwrap();
    let Some(Outgoing::Bdx(Message::ReceiveAccept(ra))) = out.first().cloned() else {
        panic!("no ReceiveAccept");
    };
    assert_eq!(ra.length, None);
    let mut log = Vec::new();
    let first = deliver(&mut a, out, &mut log);
    log.extend(run(&mut a, &mut b, first));
    assert_eq!(sink.bytes(), file[..300].to_vec());
    assert_eq!(
        blocks(&log),
        vec![(0, 128, false), (1, 128, false), (2, 44, true)]
    );
    assert!(completed(&mut a));
    assert!(completed(&mut b));
}

// req: CORE-11.22.5.1-003
#[test]
fn proposal_names_only_this_nodes_version() {
    // Whatever version the caller asks for, the node proposes the one it
    // speaks, and refuses an accept that names a newer one.
    let mut i = init(Control::proposal(), 100, None);
    i.control.version = 5;
    let (mut a, m) = Transfer::send_init(i.clone(), Box::new(Bytes::new(data(10))));
    assert_eq!(m.encode()[0] & 0x0F, 0);
    let Message::SendInit(sent) = &m else {
        panic!()
    };
    assert_eq!(sent.control.version, weft_node::bdx::VERSION);
    let acc = Message::SendAccept(SendAccept {
        control: Control {
            version: 1,
            ..only(Drive::Sender)
        },
        max_block_size: 100,
        metadata: Vec::new(),
    });
    assert_eq!(
        a.on_message(acc.opcode(), &acc.encode()),
        vec![Outgoing::Status(weft_node::bdx::failure(
            code::VERSION_NOT_SUPPORTED
        ))]
    );
    let (_r, m) = Transfer::receive_init(i, Box::new(Collect::default()));
    assert_eq!(m.encode()[0] & 0x0F, 0);
}

// req: CORE-11.22.6.1-010
#[test]
fn blocks_of_any_size() {
    // Blocks below the block size are taken as they come: offsets are
    // not counter times block size.
    let (_a, mut b, sink, _first) = upload(Control::proposal(), 100, 100, Vec::new(), None);
    let parts: [&[u8]; 3] = [&[1, 2, 3], &[4; 100], &[5]];
    for (n, p) in parts.iter().enumerate() {
        let m = if n == 2 {
            Message::BlockEof(n as u32, p.to_vec())
        } else {
            Message::Block(n as u32, p.to_vec())
        };
        b.on_message(m.opcode(), &m.encode());
    }
    assert_eq!(sink.bytes(), [&[1u8, 2, 3][..], &[4; 100], &[5]].concat());
    assert!(completed(&mut b));
    // An empty Block or one above the block size is malformed.
    let (_a, mut b, _s, _f) = upload(Control::proposal(), 100, 100, Vec::new(), None);
    let m = Message::Block(0, Vec::new());
    assert_eq!(
        b.on_message(m.opcode(), &m.encode()),
        vec![Outgoing::Status(weft_node::bdx::failure(
            code::BAD_MESSAGE_CONTENTS
        ))]
    );
}

#[test]
fn message_formats() {
    let i = Init {
        control: Control {
            version: 2,
            sender_drive: true,
            receiver_drive: false,
            asynchronous: true,
        },
        max_block_size: 0x1234,
        start_offset: Some(0x10),
        length: Some(0x1_0000_0000),
        wide: false,
        designator: b"abc".to_vec(),
        metadata: vec![0x15, 0x18],
    };
    let e = Message::SendInit(i.clone()).encode();
    // PTC, RC (DEFLEN, STARTOFS, WIDERANGE), PMBS, two 64-bit values.
    assert_eq!(&e[..4], &[0x52, 0x13, 0x34, 0x12]);
    assert_eq!(e.len(), 4 + 16 + 2 + 3 + 2);
    let back = Message::decode(opcode::SEND_INIT, &e).unwrap();
    assert_eq!(
        back,
        Message::SendInit(Init {
            wide: true,
            ..i.clone()
        })
    );
    // Narrow values.
    let n = Init {
        start_offset: None,
        length: Some(5),
        metadata: Vec::new(),
        ..i.clone()
    };
    let e = Message::ReceiveInit(n.clone()).encode();
    assert_eq!(
        e,
        [0x52, 0x01, 0x34, 0x12, 5, 0, 0, 0, 3, 0, b'a', b'b', b'c']
    );
    assert_eq!(
        Message::decode(opcode::RECEIVE_INIT, &e),
        Ok(Message::ReceiveInit(n))
    );
    let all = [
        Message::SendAccept(SendAccept {
            control: only(Drive::Sender),
            max_block_size: 9,
            metadata: Vec::new(),
        }),
        Message::ReceiveAccept(ReceiveAccept {
            control: only(Drive::Receiver),
            max_block_size: 9,
            length: Some(7),
            wide: false,
            metadata: Vec::new(),
        }),
        Message::BlockQuery(1),
        Message::BlockQueryWithSkip(2, 3),
        Message::Block(4, vec![1, 2]),
        Message::BlockEof(5, vec![]),
        Message::BlockAck(6),
        Message::BlockAckEof(0xFFFF_FFFF),
    ];
    let ops = [0x02, 0x05, 0x10, 0x15, 0x11, 0x12, 0x13, 0x14];
    for (m, op) in all.iter().zip(ops) {
        assert_eq!(m.opcode(), op);
        assert_eq!(Message::decode(op, &m.encode()).as_ref(), Ok(m));
    }
    assert_eq!(Message::BlockQueryWithSkip(2, 3).encode().len(), 12);
    // Reserved opcodes, trailing bytes, bad metadata, a short designator.
    for (op, p) in [
        (0x03u8, &[][..]),
        (0x06, &[]),
        (0x16, &[]),
        (opcode::BLOCK_ACK, &[0, 0, 0, 0, 0]),
        (opcode::SEND_ACCEPT, &[0x10, 1, 0, 0xFF]),
        (opcode::SEND_INIT, &[0x10, 0, 1, 0, 5, 0, b'a']),
    ] {
        assert_eq!(Message::decode(op, p), Err(code::BAD_MESSAGE_CONTENTS));
    }
}
