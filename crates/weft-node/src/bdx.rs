//! The Bulk Data Exchange protocol (Core 11.22): its messages and
//! synchronous transfers, with either side driving, in both directions.
//!
//! A [`Transfer`] is one BDX session on one exchange. It does no I/O: it
//! takes the peer's messages and status reports, and gives back the
//! messages to send. The bytes come from a [`Source`] on the sending side
//! and go to a [`Sink`] on the receiving side. The node runtime carries
//! the messages ([`crate::runtime::Node::bdx_send`] and friends); the
//! Diagnostic Logs cluster (11.11) and, later, the OTA Software Update
//! Requestor use it.
//!
//! Asynchronous mode is provisional in 1.6.1 (2.13.5): a responder never
//! chooses it, and an initiator never proposes it.

use std::io;

use weft_message::ProtocolId;
use weft_message::status::{GeneralCode, StatusReport};

/// The newest BDX version this node speaks (11.22.5.1, PTC[VERSION]).
pub const VERSION: u8 = 0;

/// BDX protocol opcodes (Table 110).
pub mod opcode {
    #![allow(missing_docs)]
    pub const SEND_INIT: u8 = 0x01;
    pub const SEND_ACCEPT: u8 = 0x02;
    pub const RECEIVE_INIT: u8 = 0x04;
    pub const RECEIVE_ACCEPT: u8 = 0x05;
    pub const BLOCK_QUERY: u8 = 0x10;
    pub const BLOCK: u8 = 0x11;
    pub const BLOCK_EOF: u8 = 0x12;
    pub const BLOCK_ACK: u8 = 0x13;
    pub const BLOCK_ACK_EOF: u8 = 0x14;
    pub const BLOCK_QUERY_WITH_SKIP: u8 = 0x15;
}

/// BDX status codes, the ProtocolCode of a BDX status report (Table 111).
pub mod code {
    #![allow(missing_docs)]
    pub const LENGTH_TOO_LARGE: u16 = 0x0012;
    pub const LENGTH_TOO_SHORT: u16 = 0x0013;
    pub const LENGTH_MISMATCH: u16 = 0x0014;
    pub const LENGTH_REQUIRED: u16 = 0x0015;
    pub const BAD_MESSAGE_CONTENTS: u16 = 0x0016;
    pub const BAD_BLOCK_COUNTER: u16 = 0x0017;
    pub const UNEXPECTED_MESSAGE: u16 = 0x0018;
    pub const RESPONDER_BUSY: u16 = 0x0019;
    pub const TRANSFER_FAILED_UNKNOWN_ERROR: u16 = 0x001F;
    pub const TRANSFER_METHOD_NOT_SUPPORTED: u16 = 0x0050;
    pub const FILE_DESIGNATOR_UNKNOWN: u16 = 0x0051;
    pub const START_OFFSET_NOT_SUPPORTED: u16 = 0x0052;
    pub const VERSION_NOT_SUPPORTED: u16 = 0x0053;
    pub const UNKNOWN: u16 = 0x005F;
}

/// The failure status report with a BDX code (11.22.3.2).
pub fn failure(code: u16) -> StatusReport {
    StatusReport {
        general: GeneralCode::FAILURE,
        protocol: ProtocolId::BDX,
        code,
        data: Vec::new(),
    }
}

// ----- messages -------------------------------------------------------------

/// Transfer control: PTC of an Init (Table 113) or TC of an Accept
/// (Table 117).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Control {
    /// VERSION, 0 to 15.
    pub version: u8,
    /// SENDER_DRIVE.
    pub sender_drive: bool,
    /// RECEIVER_DRIVE.
    pub receiver_drive: bool,
    /// ASYNC.
    pub asynchronous: bool,
}

impl Control {
    /// What this node proposes: its version and both drives, never the
    /// provisional asynchronous mode.
    pub const fn proposal() -> Self {
        Self {
            version: VERSION,
            sender_drive: true,
            receiver_drive: true,
            asynchronous: false,
        }
    }

    /// The octet.
    pub fn byte(self) -> u8 {
        (self.version & 0x0F)
            | u8::from(self.sender_drive) << 4
            | u8::from(self.receiver_drive) << 5
            | u8::from(self.asynchronous) << 6
    }

    /// From the octet; the reserved bit is ignored.
    pub fn from_byte(b: u8) -> Self {
        Self {
            version: b & 0x0F,
            sender_drive: b & 0x10 != 0,
            receiver_drive: b & 0x20 != 0,
            asynchronous: b & 0x40 != 0,
        }
    }

    /// The single drive an accept chose, if it names exactly one.
    fn chosen(self) -> Option<Drive> {
        match (self.sender_drive, self.receiver_drive) {
            (true, false) => Some(Drive::Sender),
            (false, true) => Some(Drive::Receiver),
            _ => None,
        }
    }
}

const RC_DEFLEN: u8 = 0x01;
const RC_STARTOFS: u8 = 0x02;
const RC_WIDERANGE: u8 = 0x10;

/// A SendInit or ReceiveInit (Table 112).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Init {
    /// Proposed Transfer Control.
    pub control: Control,
    /// Proposed Max Block Size.
    pub max_block_size: u16,
    /// Start Offset, when present.
    pub start_offset: Option<u64>,
    /// Proposed length, when present; 0 means indefinite as absence does.
    pub length: Option<u64>,
    /// Whether offset and length go as 64-bit values; they always do when
    /// either does not fit 32 bits.
    pub wide: bool,
    /// File Designator.
    pub designator: Vec<u8>,
    /// Metadata, TLV; empty when absent.
    pub metadata: Vec<u8>,
}

impl Init {
    /// The definite length, if one was proposed.
    pub fn definite_length(&self) -> Option<u64> {
        self.length.filter(|l| *l != 0)
    }
}

/// A SendAccept (Table 115).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SendAccept {
    /// Transfer Control.
    pub control: Control,
    /// Max Block Size.
    pub max_block_size: u16,
    /// Metadata, TLV; empty when absent.
    pub metadata: Vec<u8>,
}

/// A ReceiveAccept (Table 116).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReceiveAccept {
    /// Transfer Control.
    pub control: Control,
    /// Max Block Size.
    pub max_block_size: u16,
    /// Length, when present; 0 means indefinite as absence does.
    pub length: Option<u64>,
    /// Whether the length goes as a 64-bit value.
    pub wide: bool,
    /// Metadata, TLV; empty when absent.
    pub metadata: Vec<u8>,
}

/// A BDX message (11.22.5, 11.22.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// SendInit.
    SendInit(Init),
    /// SendAccept.
    SendAccept(SendAccept),
    /// ReceiveInit.
    ReceiveInit(Init),
    /// ReceiveAccept.
    ReceiveAccept(ReceiveAccept),
    /// BlockQuery: the block counter.
    BlockQuery(u32),
    /// BlockQueryWithSkip: the block counter and BytesToSkip.
    BlockQueryWithSkip(u32, u64),
    /// Block: the block counter and data.
    Block(u32, Vec<u8>),
    /// BlockEOF: the block counter and data.
    BlockEof(u32, Vec<u8>),
    /// BlockAck: the block counter.
    BlockAck(u32),
    /// BlockAckEOF: the block counter.
    BlockAckEof(u32),
}

fn put_range(out: &mut Vec<u8>, v: u64, wide: bool) {
    if wide {
        out.extend_from_slice(&v.to_le_bytes());
    } else {
        out.extend_from_slice(&(v as u32).to_le_bytes());
    }
}

struct Cursor<'a>(&'a [u8]);

impl Cursor<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], u16> {
        if self.0.len() < n {
            return Err(code::BAD_MESSAGE_CONTENTS);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, u16> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, u16> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32, u16> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("4")))
    }
    fn u64(&mut self) -> Result<u64, u16> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().expect("8")))
    }
    fn range(&mut self, wide: bool) -> Result<u64, u16> {
        if wide {
            self.u64()
        } else {
            self.u32().map(u64::from)
        }
    }
    fn end(&self) -> Result<(), u16> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(code::BAD_MESSAGE_CONTENTS)
        }
    }
    /// The rest as metadata: nothing, or one well-formed TLV element.
    fn metadata(&mut self) -> Result<Vec<u8>, u16> {
        let rest = std::mem::take(&mut self.0);
        if !rest.is_empty() && weft_tlv::Element::decode(rest).is_err() {
            return Err(code::BAD_MESSAGE_CONTENTS);
        }
        Ok(rest.to_vec())
    }
}

fn wide_needed(values: &[Option<u64>]) -> bool {
    values.iter().flatten().any(|v| *v > u64::from(u32::MAX))
}

impl Message {
    /// The opcode.
    pub fn opcode(&self) -> u8 {
        match self {
            Self::SendInit(_) => opcode::SEND_INIT,
            Self::SendAccept(_) => opcode::SEND_ACCEPT,
            Self::ReceiveInit(_) => opcode::RECEIVE_INIT,
            Self::ReceiveAccept(_) => opcode::RECEIVE_ACCEPT,
            Self::BlockQuery(_) => opcode::BLOCK_QUERY,
            Self::BlockQueryWithSkip(..) => opcode::BLOCK_QUERY_WITH_SKIP,
            Self::Block(..) => opcode::BLOCK,
            Self::BlockEof(..) => opcode::BLOCK_EOF,
            Self::BlockAck(_) => opcode::BLOCK_ACK,
            Self::BlockAckEof(_) => opcode::BLOCK_ACK_EOF,
        }
    }

    /// The payload, little-endian throughout.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::SendInit(i) | Self::ReceiveInit(i) => {
                let wide = i.wide || wide_needed(&[i.start_offset, i.length]);
                let rc = if i.length.is_some() { RC_DEFLEN } else { 0 }
                    | if i.start_offset.is_some() {
                        RC_STARTOFS
                    } else {
                        0
                    }
                    | if wide { RC_WIDERANGE } else { 0 };
                out.push(i.control.byte());
                out.push(rc);
                out.extend_from_slice(&i.max_block_size.to_le_bytes());
                if let Some(o) = i.start_offset {
                    put_range(&mut out, o, wide);
                }
                if let Some(l) = i.length {
                    put_range(&mut out, l, wide);
                }
                let fdl = u16::try_from(i.designator.len()).unwrap_or(u16::MAX);
                out.extend_from_slice(&fdl.to_le_bytes());
                out.extend_from_slice(&i.designator[..usize::from(fdl)]);
                out.extend_from_slice(&i.metadata);
            }
            Self::SendAccept(a) => {
                out.push(a.control.byte());
                out.extend_from_slice(&a.max_block_size.to_le_bytes());
                out.extend_from_slice(&a.metadata);
            }
            Self::ReceiveAccept(a) => {
                let wide = a.wide || wide_needed(&[a.length]);
                let rc = if a.length.is_some() { RC_DEFLEN } else { 0 }
                    | if wide { RC_WIDERANGE } else { 0 };
                out.push(a.control.byte());
                out.push(rc);
                out.extend_from_slice(&a.max_block_size.to_le_bytes());
                if let Some(l) = a.length {
                    put_range(&mut out, l, wide);
                }
                out.extend_from_slice(&a.metadata);
            }
            Self::BlockQuery(c) | Self::BlockAck(c) | Self::BlockAckEof(c) => {
                out.extend_from_slice(&c.to_le_bytes());
            }
            Self::BlockQueryWithSkip(c, s) => {
                out.extend_from_slice(&c.to_le_bytes());
                out.extend_from_slice(&s.to_le_bytes());
            }
            Self::Block(c, d) | Self::BlockEof(c, d) => {
                out.extend_from_slice(&c.to_le_bytes());
                out.extend_from_slice(d);
            }
        }
        out
    }

    /// Parses a message; the error is the BDX status code to answer with:
    /// BAD_MESSAGE_CONTENTS for anything malformed, a reserved opcode
    /// included.
    pub fn decode(op: u8, payload: &[u8]) -> Result<Self, u16> {
        let mut c = Cursor(payload);
        let m = match op {
            opcode::SEND_INIT | opcode::RECEIVE_INIT => {
                let control = Control::from_byte(c.u8()?);
                let rc = c.u8()?;
                let wide = rc & RC_WIDERANGE != 0;
                let max_block_size = c.u16()?;
                let start_offset = if rc & RC_STARTOFS != 0 {
                    Some(c.range(wide)?)
                } else {
                    None
                };
                let length = if rc & RC_DEFLEN != 0 {
                    Some(c.range(wide)?)
                } else {
                    None
                };
                let fdl = c.u16()?;
                let designator = c.take(usize::from(fdl))?.to_vec();
                let i = Init {
                    control,
                    max_block_size,
                    start_offset,
                    length,
                    wide,
                    designator,
                    metadata: c.metadata()?,
                };
                if op == opcode::SEND_INIT {
                    Self::SendInit(i)
                } else {
                    Self::ReceiveInit(i)
                }
            }
            opcode::SEND_ACCEPT => Self::SendAccept(SendAccept {
                control: Control::from_byte(c.u8()?),
                max_block_size: c.u16()?,
                metadata: c.metadata()?,
            }),
            opcode::RECEIVE_ACCEPT => {
                let control = Control::from_byte(c.u8()?);
                let rc = c.u8()?;
                let wide = rc & RC_WIDERANGE != 0;
                let max_block_size = c.u16()?;
                let length = if rc & RC_DEFLEN != 0 {
                    Some(c.range(wide)?)
                } else {
                    None
                };
                Self::ReceiveAccept(ReceiveAccept {
                    control,
                    max_block_size,
                    length,
                    wide,
                    metadata: c.metadata()?,
                })
            }
            opcode::BLOCK_QUERY | opcode::BLOCK_ACK | opcode::BLOCK_ACK_EOF => {
                let n = c.u32()?;
                c.end()?;
                match op {
                    opcode::BLOCK_QUERY => Self::BlockQuery(n),
                    opcode::BLOCK_ACK => Self::BlockAck(n),
                    _ => Self::BlockAckEof(n),
                }
            }
            opcode::BLOCK_QUERY_WITH_SKIP => {
                let n = c.u32()?;
                let s = c.u64()?;
                c.end()?;
                Self::BlockQueryWithSkip(n, s)
            }
            opcode::BLOCK | opcode::BLOCK_EOF => {
                let n = c.u32()?;
                let d = c.0.to_vec();
                if op == opcode::BLOCK {
                    Self::Block(n, d)
                } else {
                    Self::BlockEof(n, d)
                }
            }
            _ => return Err(code::BAD_MESSAGE_CONTENTS),
        };
        Ok(m)
    }
}

// ----- data ends ------------------------------------------------------------

/// Where a sending transfer's bytes come from.
pub trait Source: Send {
    /// Up to `max` (at least 1) of the next bytes; none at the end.
    fn read(&mut self, max: usize) -> io::Result<Vec<u8>>;

    /// Moves past up to `n` bytes; returns how many there were.
    fn skip(&mut self, n: u64) -> io::Result<u64> {
        let mut done = 0;
        while done < n {
            let want = usize::try_from(n - done).unwrap_or(usize::MAX).min(4096);
            let d = self.read(want)?;
            if d.is_empty() {
                break;
            }
            done += d.len() as u64;
        }
        Ok(done)
    }
}

/// Where a receiving transfer's bytes go.
pub trait Sink: Send {
    /// The next bytes received, in order.
    fn write(&mut self, data: &[u8]) -> io::Result<()>;

    /// Called before each BlockQuery when this side drives: bytes to skip
    /// in the stream before the next block (BlockQueryWithSkip, 11.22.6.3).
    fn skip(&mut self) -> u64 {
        0
    }
}

/// A source over bytes in memory.
#[derive(Clone, Debug, Default)]
pub struct Bytes {
    data: Vec<u8>,
    at: usize,
}

impl Bytes {
    /// A source of `data`, from its start.
    pub fn new(data: Vec<u8>) -> Self {
        Self { data, at: 0 }
    }

    /// From `offset`; past the end it is empty.
    pub fn from_offset(data: Vec<u8>, offset: u64) -> Self {
        let at = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(data.len());
        Self { data, at }
    }

    /// Bytes not read yet.
    pub fn remaining(&self) -> u64 {
        (self.data.len() - self.at) as u64
    }
}

impl Source for Bytes {
    fn read(&mut self, max: usize) -> io::Result<Vec<u8>> {
        let end = self.at.saturating_add(max).min(self.data.len());
        let d = self.data[self.at..end].to_vec();
        self.at = end;
        Ok(d)
    }

    fn skip(&mut self, n: u64) -> io::Result<u64> {
        let k = usize::try_from(n)
            .unwrap_or(usize::MAX)
            .min(self.data.len() - self.at);
        self.at += k;
        Ok(k as u64)
    }
}

/// A sink that collects into shared memory, for whoever holds a clone.
#[derive(Clone, Debug, Default)]
pub struct Collect(pub std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl Collect {
    /// What arrived so far.
    pub fn bytes(&self) -> Vec<u8> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl Sink for Collect {
    fn write(&mut self, data: &[u8]) -> io::Result<()> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(data);
        Ok(())
    }
}

// ----- transfers --------------------------------------------------------------

/// Which side moves the transfer on (11.22.2.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Drive {
    /// The Sender sends each Block when the previous one is acknowledged.
    Sender,
    /// The Receiver asks for each Block with a BlockQuery.
    Receiver,
}

/// Which way the bytes go, from this node's side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// This node sends.
    Sender,
    /// This node receives.
    Receiver,
}

/// What a transfer sends next on its exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outgoing {
    /// A BDX message.
    Bdx(Message),
    /// A Secure Channel StatusReport, which also ends the transfer.
    Status(StatusReport),
}

/// How a transfer failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// This node ended it with a status report of this BDX code.
    Sent(u16),
    /// The peer ended it with this status report.
    Received(StatusReport),
    /// The exchange or its session failed, or the application ended it.
    Aborted,
}

/// What happened to a transfer, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransferEvent {
    /// The responder accepted the proposal (an initiator's transfer only).
    Accepted,
    /// The whole file went across: BlockAckEOF was sent or received.
    Completed,
    /// The transfer ended without completing.
    Failed(Failure),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// An initiator's Init is out.
    Proposed,
    /// Blocks are moving.
    Moving,
    /// It ended.
    Ended,
}

/// One synchronous BDX session, either end.
pub struct Transfer {
    role: Role,
    initiator: bool,
    state: State,
    drive: Drive,
    proposal: Option<Init>,
    max_block_size: u16,
    /// The definite length, if any.
    length: Option<u64>,
    /// Bytes moved past so far: sent or received, skipped included.
    moved: u64,
    /// The counter of the next Block to send or expect.
    next: u32,
    /// The counter of the last Block sent, for checking acknowledgements.
    last_sent: Option<u32>,
    /// Whether BlockEOF went (sender) or arrived (receiver).
    eof: bool,
    source: Option<Box<dyn Source>>,
    /// Read ahead from the source, to know which block is the last.
    ahead: Vec<u8>,
    source_done: bool,
    sink: Option<Box<dyn Sink>>,
    events: Vec<TransferEvent>,
}

impl std::fmt::Debug for Transfer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transfer")
            .field("role", &self.role)
            .field("initiator", &self.initiator)
            .field("state", &self.state)
            .field("drive", &self.drive)
            .field("max_block_size", &self.max_block_size)
            .field("length", &self.length)
            .field("moved", &self.moved)
            .finish_non_exhaustive()
    }
}

/// What a responder offers for an accepted Init.
pub struct Answer {
    /// The largest block this node takes or sends; the transfer's is the
    /// smaller of this and the proposal's.
    pub max_block_size: u16,
    /// For a ReceiveInit: how many bytes remain from the start offset, if
    /// known. The accepted length follows 11.22.5.4.
    pub remaining: Option<u64>,
    /// Metadata for the accept, TLV; empty for none.
    pub metadata: Vec<u8>,
}

impl Transfer {
    fn new(role: Role, initiator: bool) -> Self {
        Self {
            role,
            initiator,
            state: State::Proposed,
            drive: Drive::Sender,
            proposal: None,
            max_block_size: 0,
            length: None,
            moved: 0,
            next: 0,
            last_sent: None,
            eof: false,
            source: None,
            ahead: Vec::new(),
            source_done: false,
            sink: None,
            events: Vec::new(),
        }
    }

    /// Starts a transfer as the Initiator and Sender (an upload): the
    /// SendInit to send. Asynchronous mode is never proposed.
    pub fn send_init(mut init: Init, source: Box<dyn Source>) -> (Self, Message) {
        // PTC[VERSION] is the newest version this node speaks, whatever
        // the caller put there.
        init.control.version = VERSION;
        init.control.asynchronous = false;
        let mut t = Self::new(Role::Sender, true);
        t.source = Some(source);
        t.proposal = Some(init.clone());
        (t, Message::SendInit(init))
    }

    /// Starts a transfer as the Initiator and Receiver (a download): the
    /// ReceiveInit to send.
    pub fn receive_init(mut init: Init, sink: Box<dyn Sink>) -> (Self, Message) {
        init.control.version = VERSION;
        init.control.asynchronous = false;
        let mut t = Self::new(Role::Receiver, true);
        t.sink = Some(sink);
        t.proposal = Some(init.clone());
        (t, Message::ReceiveInit(init))
    }

    /// The transfer mode a responder picks from a proposal: synchronous,
    /// Sender drive when both are offered (CORE-11.22.5.4-005), version 0.
    /// A proposal with neither drive is refused (CORE-11.22.5.1-007).
    pub fn choose(proposed: Control) -> Result<(Control, Drive), u16> {
        let drive = if proposed.sender_drive {
            Drive::Sender
        } else if proposed.receiver_drive {
            Drive::Receiver
        } else {
            return Err(code::TRANSFER_METHOD_NOT_SUPPORTED);
        };
        // The node speaks only version 0, the oldest there is: never newer
        // than any proposal, so VERSION_NOT_SUPPORTED cannot arise here.
        let version = VERSION;
        Ok((
            Control {
                version,
                sender_drive: drive == Drive::Sender,
                receiver_drive: drive == Drive::Receiver,
                asynchronous: false,
            },
            drive,
        ))
    }

    fn block_size(proposed: u16, ours: u16) -> Result<u16, u16> {
        // A zero block size could carry no data at all.
        match proposed.min(ours) {
            0 => Err(code::BAD_MESSAGE_CONTENTS),
            n => Ok(n),
        }
    }

    /// Accepts a SendInit as the Responder and Receiver: the messages to
    /// send (the SendAccept, then the first BlockQuery under Receiver
    /// drive), or the BDX code to refuse with.
    pub fn accept_send(
        init: &Init,
        sink: Box<dyn Sink>,
        answer: Answer,
    ) -> Result<(Self, Vec<Outgoing>), u16> {
        let (control, drive) = Self::choose(init.control)?;
        let mbs = Self::block_size(init.max_block_size, answer.max_block_size)?;
        let mut t = Self::new(Role::Receiver, false);
        t.sink = Some(sink);
        t.drive = drive;
        t.max_block_size = mbs;
        t.length = init.definite_length();
        t.state = State::Moving;
        let mut out = vec![Outgoing::Bdx(Message::SendAccept(SendAccept {
            control,
            max_block_size: mbs,
            metadata: answer.metadata,
        }))];
        if drive == Drive::Receiver {
            out.push(t.query());
        }
        Ok((t, out))
    }

    /// Accepts a ReceiveInit as the Responder and Sender: the messages to
    /// send (the ReceiveAccept, then the first Block under Sender drive),
    /// or the BDX code to refuse with. `source` starts at the proposed
    /// offset.
    pub fn accept_receive(
        init: &Init,
        source: Box<dyn Source>,
        answer: Answer,
    ) -> Result<(Self, Vec<Outgoing>), u16> {
        let (control, drive) = Self::choose(init.control)?;
        let mbs = Self::block_size(init.max_block_size, answer.max_block_size)?;
        // 11.22.5.4 Length: no more than proposed, and no more than there
        // is. Without knowing what remains the node states no length.
        let length = match (init.definite_length(), answer.remaining) {
            (Some(p), Some(r)) => Some(p.min(r)),
            (None, r) => r,
            (Some(_), None) => None,
        };
        let mut t = Self::new(Role::Sender, false);
        t.source = Some(source);
        t.drive = drive;
        t.max_block_size = mbs;
        // A proposed length is the most the Receiver wants: even when the
        // accept states none, no more than that is sent.
        t.length = length.filter(|l| *l != 0).or(init.definite_length());
        t.state = State::Moving;
        let mut out = vec![Outgoing::Bdx(Message::ReceiveAccept(ReceiveAccept {
            control,
            max_block_size: mbs,
            length,
            wide: false,
            metadata: answer.metadata,
        }))];
        if drive == Drive::Sender {
            out.push(t.send_block());
        }
        Ok((t, out))
    }

    /// This node's role.
    pub fn role(&self) -> Role {
        self.role
    }

    /// The drive in use, once accepted.
    pub fn drive(&self) -> Option<Drive> {
        (self.state != State::Proposed).then_some(self.drive)
    }

    /// The negotiated block size, once accepted.
    pub fn max_block_size(&self) -> u16 {
        self.max_block_size
    }

    /// The definite length in force, if any; for a responding Sender,
    /// also the Receiver's proposed length when the accept stated none.
    pub fn length(&self) -> Option<u64> {
        self.length
    }

    /// Bytes sent or received so far, skipped bytes included.
    pub fn moved(&self) -> u64 {
        self.moved
    }

    /// Whether this node started the transfer.
    pub fn is_initiator(&self) -> bool {
        self.initiator
    }

    /// Whether this node waits on the peer to answer a request of its
    /// own: its Init, or, as the driver, its last Block or BlockQuery.
    pub fn awaiting_response(&self) -> bool {
        match self.state {
            State::Proposed => true,
            State::Moving => matches!(
                (self.role, self.drive),
                (Role::Sender, Drive::Sender) | (Role::Receiver, Drive::Receiver)
            ),
            State::Ended => false,
        }
    }

    /// Whether it ended, either way.
    pub fn is_ended(&self) -> bool {
        self.state == State::Ended
    }

    /// What happened since the last call.
    pub fn take_events(&mut self) -> Vec<TransferEvent> {
        std::mem::take(&mut self.events)
    }

    fn fail(&mut self, code: u16) -> Outgoing {
        self.end(TransferEvent::Failed(Failure::Sent(code)));
        Outgoing::Status(failure(code))
    }

    fn end(&mut self, e: TransferEvent) {
        if self.state != State::Ended {
            self.state = State::Ended;
            self.source = None;
            self.sink = None;
            self.events.push(e);
        }
    }

    /// The application or the transport ends the transfer. With a code,
    /// the status report to send the peer.
    pub fn abort(&mut self, code: Option<u16>) -> Option<Outgoing> {
        if self.state == State::Ended {
            return None;
        }
        match code {
            Some(c) => Some(self.fail(c)),
            None => {
                self.end(TransferEvent::Failed(Failure::Aborted));
                None
            }
        }
    }

    /// A status report on the exchange: any ends the transfer
    /// (CORE-11.22.3.2-001).
    pub fn on_status(&mut self, report: StatusReport) {
        self.end(TransferEvent::Failed(Failure::Received(report)));
    }

    /// A BDX message on the exchange: what to send in reply.
    pub fn on_message(&mut self, op: u8, payload: &[u8]) -> Vec<Outgoing> {
        if self.state == State::Ended {
            return Vec::new();
        }
        let m = match Message::decode(op, payload) {
            Ok(m) => m,
            Err(c) => return vec![self.fail(c)],
        };
        match self.handle(m) {
            Ok(out) => out,
            Err(c) => vec![self.fail(c)],
        }
    }

    fn handle(&mut self, m: Message) -> Result<Vec<Outgoing>, u16> {
        if self.state == State::Proposed {
            return self.on_accept(m);
        }
        match (self.role, m) {
            (Role::Sender, Message::BlockQuery(n)) => self.on_query(n, 0),
            (Role::Sender, Message::BlockQueryWithSkip(n, s)) => self.on_query(n, s),
            (Role::Sender, Message::BlockAck(n)) => self.on_ack(n),
            (Role::Sender, Message::BlockAckEof(n)) => {
                if !self.eof {
                    return Err(code::UNEXPECTED_MESSAGE);
                }
                if Some(n) != self.last_sent {
                    return Err(code::BAD_BLOCK_COUNTER);
                }
                self.end(TransferEvent::Completed);
                Ok(Vec::new())
            }
            (Role::Receiver, Message::Block(n, d)) => self.on_block(n, d, false),
            (Role::Receiver, Message::BlockEof(n, d)) => self.on_block(n, d, true),
            _ => Err(code::UNEXPECTED_MESSAGE),
        }
    }

    /// The responder's answer to this node's Init (11.22.5.4).
    fn on_accept(&mut self, m: Message) -> Result<Vec<Outgoing>, u16> {
        let proposal = self.proposal.take().unwrap_or_default();
        let (control, mbs, length) = match (self.role, m) {
            (Role::Sender, Message::SendAccept(a)) => {
                (a.control, a.max_block_size, proposal.definite_length())
            }
            (Role::Receiver, Message::ReceiveAccept(a)) => {
                let l = a.length.filter(|l| *l != 0);
                if let (Some(l), Some(p)) = (l, proposal.definite_length())
                    && l > p
                {
                    return Err(code::LENGTH_TOO_LARGE);
                }
                (a.control, a.max_block_size, l)
            }
            _ => return Err(code::UNEXPECTED_MESSAGE),
        };
        if control.version > proposal.control.version {
            return Err(code::VERSION_NOT_SUPPORTED);
        }
        let drive = control
            .chosen()
            .filter(|_| !control.asynchronous)
            .ok_or(code::TRANSFER_METHOD_NOT_SUPPORTED)?;
        let offered = match drive {
            Drive::Sender => proposal.control.sender_drive,
            Drive::Receiver => proposal.control.receiver_drive,
        };
        if !offered {
            return Err(code::TRANSFER_METHOD_NOT_SUPPORTED);
        }
        if mbs == 0 || mbs > proposal.max_block_size {
            return Err(code::BAD_MESSAGE_CONTENTS);
        }
        self.drive = drive;
        self.max_block_size = mbs;
        self.length = length;
        self.state = State::Moving;
        self.events.push(TransferEvent::Accepted);
        Ok(match (self.role, drive) {
            (Role::Sender, Drive::Sender) => vec![self.send_block()],
            (Role::Receiver, Drive::Receiver) => vec![self.query()],
            _ => Vec::new(),
        })
    }

    /// The next BlockQuery, with a skip when the sink asks for one.
    fn query(&mut self) -> Outgoing {
        let skip = self.sink.as_mut().map_or(0, |s| s.skip());
        if skip == 0 {
            Outgoing::Bdx(Message::BlockQuery(self.next))
        } else {
            // A skip past the end is no error (11.22.6.3): the cursor stops
            // at the definite length, if there is one.
            self.moved = self.moved.saturating_add(skip);
            if let Some(l) = self.length {
                self.moved = self.moved.min(l);
            }
            Outgoing::Bdx(Message::BlockQueryWithSkip(self.next, skip))
        }
    }

    fn on_query(&mut self, n: u32, skip: u64) -> Result<Vec<Outgoing>, u16> {
        if self.drive != Drive::Receiver {
            return Err(code::TRANSFER_METHOD_NOT_SUPPORTED);
        }
        if self.eof {
            return Err(code::UNEXPECTED_MESSAGE);
        }
        if n != self.next {
            return Err(code::BAD_BLOCK_COUNTER);
        }
        if skip != 0 {
            self.skip(skip)?;
        }
        Ok(vec![self.send_block()])
    }

    fn on_ack(&mut self, n: u32) -> Result<Vec<Outgoing>, u16> {
        if self.eof {
            // A BlockEOF is answered by BlockAckEOF only.
            return Err(code::UNEXPECTED_MESSAGE);
        }
        if Some(n) != self.last_sent {
            return Err(code::BAD_BLOCK_COUNTER);
        }
        Ok(match self.drive {
            Drive::Sender => vec![self.send_block()],
            // Under Receiver drive an acknowledgement only lets go of the
            // block; the next comes with the next query.
            Drive::Receiver => Vec::new(),
        })
    }

    /// Moves the cursor on `n` bytes (BlockQueryWithSkip): past the end
    /// is no error, the next block is an empty BlockEOF.
    fn skip(&mut self, n: u64) -> Result<(), u16> {
        let n = match self.length {
            Some(l) => n.min(l.saturating_sub(self.moved)),
            None => n,
        };
        let from_ahead = usize::try_from(n)
            .unwrap_or(usize::MAX)
            .min(self.ahead.len());
        self.ahead.drain(..from_ahead);
        let rest = n - from_ahead as u64;
        if rest > 0 && !self.source_done {
            let src = self
                .source
                .as_mut()
                .ok_or(code::TRANSFER_FAILED_UNKNOWN_ERROR)?;
            let k = src
                .skip(rest)
                .map_err(|_| code::TRANSFER_FAILED_UNKNOWN_ERROR)?;
            if k < rest {
                self.source_done = true;
            }
        }
        self.moved = self.moved.saturating_add(n);
        Ok(())
    }

    /// The next Block or BlockEOF, read from the source.
    fn send_block(&mut self) -> Outgoing {
        match self.next_block() {
            Ok(m) => Outgoing::Bdx(m),
            Err(c) => self.fail(c),
        }
    }

    fn next_block(&mut self) -> Result<Message, u16> {
        let mbs = u64::from(self.max_block_size);
        let left = self.length.map(|l| l.saturating_sub(self.moved));
        let want = left.map_or(mbs, |l| l.min(mbs));
        // One byte past the block says whether more follows; at the
        // definite length nothing does.
        let need = match left {
            Some(l) if l <= mbs => l,
            _ => mbs + 1,
        } as usize;
        while self.ahead.len() < need && !self.source_done {
            let src = self
                .source
                .as_mut()
                .ok_or(code::TRANSFER_FAILED_UNKNOWN_ERROR)?;
            let d = src
                .read(need - self.ahead.len())
                .map_err(|_| code::TRANSFER_FAILED_UNKNOWN_ERROR)?;
            if d.is_empty() {
                self.source_done = true;
            } else {
                self.ahead.extend_from_slice(&d);
            }
        }
        let take = (want as usize).min(self.ahead.len());
        let data: Vec<u8> = self.ahead.drain(..take).collect();
        self.moved += take as u64;
        let at_length = left.is_some_and(|l| l == take as u64);
        let last = at_length || (self.source_done && self.ahead.is_empty());
        let n = self.next;
        self.last_sent = Some(n);
        self.next = n.wrapping_add(1);
        if last {
            self.eof = true;
            Ok(Message::BlockEof(n, data))
        } else {
            Ok(Message::Block(n, data))
        }
    }

    fn on_block(&mut self, n: u32, data: Vec<u8>, last: bool) -> Result<Vec<Outgoing>, u16> {
        if n != self.next {
            return Err(code::BAD_BLOCK_COUNTER);
        }
        let len = data.len() as u64;
        if (!last && len == 0) || len > u64::from(self.max_block_size) {
            return Err(code::BAD_MESSAGE_CONTENTS);
        }
        let total = self.moved.saturating_add(len);
        if let Some(l) = self.length
            && (total > l || (last && total != l))
        {
            return Err(code::LENGTH_MISMATCH);
        }
        if let Some(s) = self.sink.as_mut() {
            s.write(&data)
                .map_err(|_| code::TRANSFER_FAILED_UNKNOWN_ERROR)?;
        }
        self.moved = total;
        self.next = n.wrapping_add(1);
        if last {
            self.eof = true;
            self.end(TransferEvent::Completed);
            return Ok(vec![Outgoing::Bdx(Message::BlockAckEof(n))]);
        }
        Ok(vec![match self.drive {
            Drive::Sender => Outgoing::Bdx(Message::BlockAck(n)),
            // The next query acknowledges this block.
            Drive::Receiver => self.query(),
        }])
    }
}

// ----- the responder's files ----------------------------------------------------

/// Who a transfer is with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    /// The secure session it runs on.
    pub session: weft_message::SessionHandle,
    /// The session's fabric; 0 for a PASE session before AddNOC.
    pub fabric_index: u8,
    /// The peer's Node ID under CASE; 0 under PASE.
    pub node_id: u64,
}

/// What the application offers peers that start a transfer with this
/// node (the BDX Responder role). Each method answers an Init with the
/// data end and the accept's terms, or the BDX status code to refuse with
/// (11.22.5.1): FILE_DESIGNATOR_UNKNOWN, START_OFFSET_NOT_SUPPORTED,
/// LENGTH_TOO_LARGE, LENGTH_TOO_SHORT, LENGTH_REQUIRED or RESPONDER_BUSY.
/// By default nothing is offered.
pub trait Files: Send {
    /// The peer wants to send a file here (it sent SendInit).
    fn upload(&mut self, peer: &Peer, init: &Init) -> Result<(Box<dyn Sink>, Answer), u16> {
        let _ = (peer, init);
        Err(code::FILE_DESIGNATOR_UNKNOWN)
    }

    /// The peer wants a file from here (it sent ReceiveInit); the source
    /// starts at the proposed offset.
    fn download(&mut self, peer: &Peer, init: &Init) -> Result<(Box<dyn Source>, Answer), u16> {
        let _ = (peer, init);
        Err(code::FILE_DESIGNATOR_UNKNOWN)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Carries messages both ways until neither side has more; returns
    /// the block counters seen, in order.
    fn run(a: &mut Transfer, b: &mut Transfer, first: Vec<Outgoing>) -> Vec<u32> {
        let mut seen = Vec::new();
        let mut to_a = first;
        let mut to_b = Vec::new();
        for _ in 0..1000 {
            if to_a.is_empty() && to_b.is_empty() {
                break;
            }
            for o in std::mem::take(&mut to_a) {
                if let Outgoing::Bdx(m) = o {
                    if let Message::Block(n, _) | Message::BlockEof(n, _) = &m {
                        seen.push(*n);
                    }
                    to_b.extend(a.on_message(m.opcode(), &m.encode()));
                }
            }
            for o in std::mem::take(&mut to_b) {
                if let Outgoing::Bdx(m) = o {
                    if let Message::Block(n, _) | Message::BlockEof(n, _) = &m {
                        seen.push(*n);
                    }
                    to_a.extend(b.on_message(m.opcode(), &m.encode()));
                }
            }
        }
        seen
    }

    fn control(receiver_drive: bool) -> Control {
        Control {
            version: VERSION,
            sender_drive: !receiver_drive,
            receiver_drive,
            asynchronous: false,
        }
    }

    // A transfer whose counters start just below 2^32 goes on through 0;
    // no wire test can reach the wrap, as it needs 4 GiB of blocks.
    // req: CORE-11.22.6.1-009
    #[test]
    fn block_counters_wrap_modulo_2_32() {
        for receiver_drive in [true, false] {
            let data: Vec<u8> = (0..64u8).collect();
            let got = Collect::default();
            let init = Init {
                control: control(receiver_drive),
                max_block_size: 16,
                start_offset: None,
                length: None,
                wide: false,
                designator: b"f".to_vec(),
                metadata: Vec::new(),
            };
            let answer = Answer {
                max_block_size: 16,
                remaining: None,
                metadata: Vec::new(),
            };
            // Receiver drive: a download; Sender drive: an upload, so that
            // no block goes before the counters are set.
            let (mut a, mut b, out) = if receiver_drive {
                let (a, _) = Transfer::receive_init(init.clone(), Box::new(got.clone()));
                let (b, out) =
                    Transfer::accept_receive(&init, Box::new(Bytes::new(data.clone())), answer)
                        .unwrap();
                (a, b, out)
            } else {
                let (a, _) = Transfer::send_init(init.clone(), Box::new(Bytes::new(data.clone())));
                let (b, out) = Transfer::accept_send(&init, Box::new(got.clone()), answer).unwrap();
                (a, b, out)
            };
            a.next = u32::MAX - 1;
            b.next = u32::MAX - 1;
            let seen = run(&mut a, &mut b, out);
            assert_eq!(seen, vec![u32::MAX - 1, u32::MAX, 0, 1], "{receiver_drive}");
            assert!(a.take_events().contains(&TransferEvent::Completed));
            assert!(b.take_events().contains(&TransferEvent::Completed));
            assert_eq!(*got.0.lock().unwrap(), data);
        }
    }
}
