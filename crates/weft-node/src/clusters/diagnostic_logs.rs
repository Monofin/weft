//! The Diagnostic Logs cluster (11.11), on the root endpoint: a client
//! asks for the node's logs, which come back in the response or, when
//! they do not fit, over BDX (11.22) with the node as Initiator and
//! Sender. The logs come from the platform
//! ([`crate::diagnostics::Platform::diagnostic_logs`]).

use weft_im::engine::model::{ClusterServer, Invoked, Request};
use weft_im::model::cluster::{Classification, ClusterDef, CommandDef, Privilege, Response};
use weft_im::model::types::{Constraint, DataType, EnumValue, Field, t};
use weft_im::{Status, StatusIB};
use weft_tlv::{Element, Tag, Value};

use super::{Shared, enum8, ev, f, lock, octstr, string};
use crate::diagnostics::{LogEntry, LogIntent, LogRefusal};
use crate::fields;

/// Cluster ID.
pub const ID: u32 = 0x0032;
/// ClusterRevision (11.11.1).
pub const REVISION: u16 = 1;
/// The largest LogContent (11.11.5.2).
pub const MAX_LOG_CONTENT: usize = 1024;

/// Command IDs (11.11.5).
pub mod cmd {
    #![allow(missing_docs)]
    pub const RETRIEVE_LOGS_REQUEST: u32 = 0x00;
    pub const RETRIEVE_LOGS_RESPONSE: u32 = 0x01;
}

/// StatusEnum (11.11.4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogStatus {
    /// Success.
    Success = 0,
    /// Exhausted.
    Exhausted = 1,
    /// NoLogs.
    NoLogs = 2,
    /// Busy.
    Busy = 3,
    /// Denied.
    Denied = 4,
}

/// TransferProtocolEnum (11.11.4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferProtocol {
    /// ResponsePayload.
    ResponsePayload = 0,
    /// BDX.
    Bdx = 1,
}

static INTENT_VALUES: [EnumValue; 3] = [
    ev(0, "EndUserSupport", "M"),
    ev(1, "NetworkDiag", "M"),
    ev(2, "CrashLogs", "M"),
];
/// IntentEnum (11.11.4.1).
pub static INTENT: DataType = enum8(&INTENT_VALUES);
static STATUS_VALUES: [EnumValue; 5] = [
    ev(0, "Success", "M"),
    ev(1, "Exhausted", "M"),
    ev(2, "NoLogs", "M"),
    ev(3, "Busy", "M"),
    ev(4, "Denied", "M"),
];
static STATUS: DataType = enum8(&STATUS_VALUES);
static PROTOCOL_VALUES: [EnumValue; 2] = [ev(0, "ResponsePayload", "M"), ev(1, "BDX", "M")];
/// TransferProtocolEnum (11.11.4.3).
pub static TRANSFER_PROTOCOL: DataType = enum8(&PROTOCOL_VALUES);

// The request's two enums are taken as plain enum8 numbers: an
// out-of-range value fails with INVALID_COMMAND (11.11.5.1), where the
// engine's own enum check would answer CONSTRAINT_ERROR.
static RAW_ENUM: DataType = t::UINT8;
static DESIGNATOR: DataType = string(32);
static REQUEST_FIELDS: [Field; 3] = [
    f(0, "Intent", &RAW_ENUM, "M"),
    f(1, "RequestedProtocol", &RAW_ENUM, "M"),
    f(2, "TransferFileDesignator", &DESIGNATOR, "O"),
];
static CONTENT: DataType = octstr(Constraint::Max(MAX_LOG_CONTENT as i128));
static EPOCH_US: DataType = t::EPOCH_US;
static SYSTIME_US: DataType = t::SYSTIME_US;
static RESPONSE_FIELDS: [Field; 4] = [
    f(0, "Status", &STATUS, "M"),
    f(1, "LogContent", &CONTENT, "M"),
    f(2, "UTCTimeStamp", &EPOCH_US, "O"),
    f(3, "TimeSinceBoot", &SYSTIME_US, "O"),
];

static COMMANDS: [CommandDef; 2] = [
    CommandDef::request(
        cmd::RETRIEVE_LOGS_REQUEST,
        "RetrieveLogsRequest",
        Response::Command(cmd::RETRIEVE_LOGS_RESPONSE),
        &REQUEST_FIELDS,
        "M",
    )
    .privilege(Privilege::Operate),
    CommandDef::response(
        cmd::RETRIEVE_LOGS_RESPONSE,
        "RetrieveLogsResponse",
        &RESPONSE_FIELDS,
        "M",
    ),
];

/// The cluster definition (11.11).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "DiagnosticLogs",
    revision: REVISION,
    classification: Classification::Utility,
    quality: 0,
    features: &[],
    attributes: &[],
    commands: &COMMANDS,
    events: &[],
};

/// A RetrieveLogsRequest whose answer waits on a BDX transfer: the node
/// runtime sends the SendInit and completes the command.
#[derive(Clone, Debug, PartialEq)]
pub struct Pending {
    /// The deferred command's ticket.
    pub ticket: u32,
    /// The secure session it came on ([`weft_message::SessionHandle::id`]).
    pub session: u64,
    /// The File Designator of the transfer.
    pub designator: Vec<u8>,
    /// Every byte of the logs.
    pub data: Vec<u8>,
    /// The response once the client accepts the transfer (Success).
    pub accepted: Value,
    /// The response when the client refuses it (Denied).
    pub refused: Value,
    /// The response when no transfer can start: as much as fits
    /// (Exhausted).
    pub fallback: Value,
}

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

/// RetrieveLogsResponse fields: the status, the content, and the oldest
/// entry's timestamps when there is one.
pub fn response(status: LogStatus, content: Vec<u8>, oldest: Option<&LogEntry>) -> Value {
    let mut v = vec![
        ctx(0, Value::Unsigned(status as u64)),
        ctx(1, Value::Bytes(content)),
    ];
    if let Some(e) = oldest {
        if let Some(u) = e.utc_us {
            v.push(ctx(2, Value::Unsigned(u)));
        }
        if let Some(b) = e.since_boot_us {
            v.push(ctx(3, Value::Unsigned(b)));
        }
    }
    Value::Structure(v)
}

/// The newest entries that fit in a LogContent, oldest first, and the
/// oldest of them; an entry too large alone is cut to its newest bytes.
pub fn newest(entries: &[LogEntry]) -> (Vec<u8>, Option<&LogEntry>) {
    let mut room = MAX_LOG_CONTENT;
    let mut from = entries.len();
    for (i, e) in entries.iter().enumerate().rev() {
        if e.data.len() > room {
            if from == entries.len() {
                // Not even the newest entry fits: its tail does.
                let d = &e.data[e.data.len() - room..];
                return (d.to_vec(), Some(e));
            }
            break;
        }
        room -= e.data.len();
        from = i;
    }
    let content = entries[from..]
        .iter()
        .flat_map(|e| e.data.iter().copied())
        .collect();
    (content, entries.get(from))
}

/// The Diagnostic Logs server.
pub struct DiagnosticLogs {
    core: Shared,
}

impl DiagnosticLogs {
    /// A server over the node core.
    pub fn new(core: Shared) -> Self {
        Self { core }
    }
}

impl ClusterServer for DiagnosticLogs {
    fn read(&self, _req: &Request<'_>, _attribute: u32) -> Result<Value, Status> {
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    }

    fn invoke(&mut self, req: &mut Request<'_>, command: u32, fv: &Value) -> Invoked {
        if command != cmd::RETRIEVE_LOGS_REQUEST {
            return Invoked::Status(StatusIB::new(Status::UNSUPPORTED_COMMAND));
        }
        let invalid = Invoked::Status(StatusIB::new(Status::INVALID_COMMAND));
        let intent = match fields::uint(fv, 0) {
            Some(0) => LogIntent::EndUserSupport,
            Some(1) => LogIntent::NetworkDiag,
            Some(2) => LogIntent::CrashLogs,
            _ => return invalid,
        };
        let bdx = match fields::uint(fv, 1) {
            Some(0) => false,
            Some(1) => true,
            _ => return invalid,
        };
        let designator = fields::string(fv, 2);
        if bdx && designator.is_none() {
            return invalid;
        }
        let answer = |v: Value| Invoked::Response(cmd::RETRIEVE_LOGS_RESPONSE, v);
        let c = &mut *lock(&self.core);
        let d = &mut c.diagnostics;
        let entries = match d.platform.diagnostic_logs(intent) {
            Ok(e) => e,
            Err(LogRefusal::Busy) => return answer(response(LogStatus::Busy, Vec::new(), None)),
            Err(LogRefusal::Denied) => {
                return answer(response(LogStatus::Denied, Vec::new(), None));
            }
        };
        let total: usize = entries.iter().map(|e| e.data.len()).sum();
        if total == 0 {
            return answer(response(LogStatus::NoLogs, Vec::new(), None));
        }
        let (content, oldest) = newest(&entries);
        if !bdx {
            return answer(response(LogStatus::Success, content, oldest));
        }
        if total <= MAX_LOG_CONTENT {
            // Everything fits: no transfer.
            return answer(response(LogStatus::Exhausted, content, oldest));
        }
        let session = req.session.as_ref().map(|s| s.id);
        let (Some(session), false) = (session, req.group) else {
            // No session to start a transfer on.
            return answer(response(LogStatus::Exhausted, content, oldest));
        };
        if d.log_transfer {
            return answer(response(LogStatus::Busy, Vec::new(), None));
        }
        d.log_transfer = true;
        d.log_requests.push(Pending {
            ticket: req.ticket,
            session,
            designator: designator.unwrap_or_default().as_bytes().to_vec(),
            data: entries
                .iter()
                .flat_map(|e| e.data.iter().copied())
                .collect(),
            accepted: response(LogStatus::Success, Vec::new(), entries.first()),
            refused: response(LogStatus::Denied, Vec::new(), None),
            fallback: response(LogStatus::Exhausted, content, oldest),
        });
        Invoked::Deferred
    }
}
