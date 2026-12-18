//! The Messages cluster (App 1.16): clients queue messages for the thing
//! to present to its user, and hear when they are presented and when
//! the user confirmed them or they ran out.
//!
//! The node keeps the queue, starts and ends each message's window of
//! availability, and tells the application when to present a message
//! and when to stop ([`MessageEffect`]). The application reports what it
//! presents (ActiveMessageIDs, by
//! [`crate::runtime::Node::report_attribute`]) and what the user answered
//! (a MessageComplete, by [`crate::runtime::Node::report_event`] with
//! [`completion`]).

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, ClusterDef, CommandDef, EventDef, FeatureDef, InstanceConfig, Response,
};
use weft_im::model::types::{Bit, Constraint, DataType, Field, Kind, StructDef, t};
use weft_tlv::{Element, Value};

use super::{Call, Effect, Out, Part, WallClock, ctx, status};
use crate::clusters::basic_information::event_def;
use crate::clusters::{enum8, ev, f, octstr, string};

/// Cluster ID.
pub const ID: u32 = 0x0097;
/// ClusterRevision (App 1.16.1).
pub const REVISION: u16 = 3;
/// The most messages the Messages list holds (App 1.16.6).
pub const MAX_MESSAGES: usize = 8;

/// Feature bits (App 1.16.4).
pub mod feature {
    /// ReceivedConfirmation.
    pub const CONF: u32 = 1 << 0;
    /// ConfirmationResponse.
    pub const RESP: u32 = 1 << 1;
    /// ConfirmationReply.
    pub const RPLY: u32 = 1 << 2;
    /// ProtectedMessages.
    pub const PROT: u32 = 1 << 3;
}

/// MessageControlBitmap bits (App 1.16.5.2).
pub mod control {
    /// ConfirmationRequired.
    pub const CONFIRMATION_REQUIRED: u16 = 1 << 0;
    /// ResponseRequired.
    pub const RESPONSE_REQUIRED: u16 = 1 << 1;
    /// ReplyMessage.
    pub const REPLY_MESSAGE: u16 = 1 << 2;
    /// MessageConfirmed.
    pub const MESSAGE_CONFIRMED: u16 = 1 << 3;
    /// MessageProtected.
    pub const MESSAGE_PROTECTED: u16 = 1 << 4;
}

/// Attribute IDs (App 1.16.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const MESSAGES: u32 = 0x0000;
    pub const ACTIVE_MESSAGE_IDS: u32 = 0x0001;
}

/// Command IDs (App 1.16.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const PRESENT_MESSAGES_REQUEST: u32 = 0x00;
    pub const CANCEL_MESSAGES_REQUEST: u32 = 0x01;
}

/// Event IDs (App 1.16.8).
pub mod event {
    #![allow(missing_docs)]
    pub const MESSAGE_QUEUED: u32 = 0x00;
    pub const MESSAGE_PRESENTED: u32 = 0x01;
    pub const MESSAGE_COMPLETE: u32 = 0x02;
}

/// MessagePriorityEnum (App 1.16.5.4).
pub mod priority {
    #![allow(missing_docs)]
    pub const LOW: u8 = 0;
    pub const MEDIUM: u8 = 1;
    pub const HIGH: u8 = 2;
    pub const CRITICAL: u8 = 3;
}

/// FutureMessagePreferenceEnum (App 1.16.5.3).
pub mod preference {
    #![allow(missing_docs)]
    pub const ALLOWED: u8 = 0;
    pub const INCREASED: u8 = 1;
    pub const REDUCED: u8 = 2;
    pub const DISALLOWED: u8 = 3;
    pub const BANNED: u8 = 4;
}

static FEATURES: [FeatureDef; 4] = [
    FeatureDef {
        bit: 0,
        code: "CONF",
        name: "ReceivedConfirmation",
        conformance: "O",
    },
    FeatureDef {
        bit: 1,
        code: "RESP",
        name: "ConfirmationResponse",
        conformance: "[CONF]",
    },
    FeatureDef {
        bit: 2,
        code: "RPLY",
        name: "ConfirmationReply",
        conformance: "[CONF]",
    },
    FeatureDef {
        bit: 3,
        code: "PROT",
        name: "ProtectedMessages",
        conformance: "O",
    },
];

const fn ty(kind: Kind, nullable: bool, constraint: Constraint) -> DataType {
    DataType {
        kind,
        nullable,
        constraint,
    }
}

static MESSAGE_ID: DataType = octstr(Constraint::Exact(16));
static PRIORITY_VALUES: [weft_im::model::types::EnumValue; 4] = [
    ev(0, "Low", "M"),
    ev(1, "Medium", "M"),
    ev(2, "High", "M"),
    ev(3, "Critical", "M"),
];
static PRIORITY: DataType = enum8(&PRIORITY_VALUES);
static PREFERENCE_VALUES: [weft_im::model::types::EnumValue; 5] = [
    ev(0, "Allowed", "M"),
    ev(1, "Increased", "M"),
    ev(2, "Reduced", "M"),
    ev(3, "Disallowed", "M"),
    ev(4, "Banned", "M"),
];
static PREFERENCE_X: DataType = enum8(&PREFERENCE_VALUES).nullable();
static CONTROL_BITS: [Bit; 5] = [
    Bit {
        bit: 0,
        width: 1,
        name: "ConfirmationRequired",
        conformance: "CONF",
    },
    Bit {
        bit: 1,
        width: 1,
        name: "ResponseRequired",
        conformance: "RESP",
    },
    Bit {
        bit: 2,
        width: 1,
        name: "ReplyMessage",
        conformance: "RPLY",
    },
    Bit {
        bit: 3,
        width: 1,
        name: "MessageConfirmed",
        conformance: "CONF",
    },
    Bit {
        bit: 4,
        width: 1,
        name: "MessageProtected",
        conformance: "PROT",
    },
];
static CONTROL: DataType = ty(
    Kind::Bitmap {
        bytes: 2,
        bits: &CONTROL_BITS,
    },
    false,
    Constraint::All,
);
static START_X: DataType = t::EPOCH_S.nullable();
static DURATION_X: DataType = t::UINT64.nullable();
static TEXT: DataType = string(256);
static REPLY_X: DataType = string(256).nullable();
static RESPONSE_ID: DataType = t::UINT32.constrained(Constraint::Min(1));
static RESPONSE_ID_X: DataType = t::UINT32.nullable();
static LABEL: DataType = string(32);
static OPTION_FIELDS: [Field; 2] = [
    f(0, "MessageResponseID", &RESPONSE_ID, "M"),
    f(1, "Label", &LABEL, "M"),
];
static OPTION_STRUCT: StructDef = StructDef {
    name: "MessageResponseOptionStruct",
    fields: &OPTION_FIELDS,
    fabric_scoped: false,
};
static OPTION: DataType = ty(Kind::Struct(&OPTION_STRUCT), false, Constraint::All);
static OPTIONS: DataType = ty(Kind::List(&OPTION), false, Constraint::Max(4));

const fn s(field: Field) -> Field {
    Field {
        fabric_sensitive: true,
        ..field
    }
}

static MESSAGE_FIELDS: [Field; 7] = [
    s(f(0, "MessageID", &MESSAGE_ID, "M")),
    s(f(1, "Priority", &PRIORITY, "M")),
    s(f(2, "MessageControl", &CONTROL, "M")),
    s(f(3, "StartTime", &START_X, "M")),
    s(f(4, "Duration", &DURATION_X, "M")),
    s(f(5, "MessageText", &TEXT, "M")),
    s(f(6, "Responses", &OPTIONS, "RESP")),
];
static MESSAGE_STRUCT: StructDef = StructDef {
    name: "MessageStruct",
    fields: &MESSAGE_FIELDS,
    fabric_scoped: true,
};
static MESSAGE: DataType = ty(Kind::Struct(&MESSAGE_STRUCT), false, Constraint::All);
static MESSAGE_LIST: DataType = ty(
    Kind::List(&MESSAGE),
    false,
    Constraint::Max(MAX_MESSAGES as i128),
);
static ID_LIST: DataType = ty(
    Kind::List(&MESSAGE_ID),
    false,
    Constraint::Max(MAX_MESSAGES as i128),
);

static ATTRIBUTES: [AttributeDef; 2] = [
    AttributeDef::ro(attr::MESSAGES, "Messages", &MESSAGE_LIST, "M").fabric(false),
    AttributeDef::ro(attr::ACTIVE_MESSAGE_IDS, "ActiveMessageIDs", &ID_LIST, "M"),
];

static PRESENT_FIELDS: [Field; 7] = [
    f(0, "MessageID", &MESSAGE_ID, "M"),
    f(1, "Priority", &PRIORITY, "M"),
    f(2, "MessageControl", &CONTROL, "M"),
    f(3, "StartTime", &START_X, "M"),
    f(4, "Duration", &DURATION_X, "M"),
    f(5, "MessageText", &TEXT, "M"),
    f(6, "Responses", &OPTIONS, "RESP"),
];
static CANCEL_FIELDS: [Field; 1] = [f(0, "MessageIDs", &ID_LIST, "M")];

static COMMANDS: [CommandDef; 2] = [
    CommandDef::request(
        cmd::PRESENT_MESSAGES_REQUEST,
        "PresentMessagesRequest",
        Response::Status,
        &PRESENT_FIELDS,
        "M",
    )
    .fabric(),
    CommandDef::request(
        cmd::CANCEL_MESSAGES_REQUEST,
        "CancelMessagesRequest",
        Response::Status,
        &CANCEL_FIELDS,
        "M",
    )
    .fabric(),
];

static ID_FIELDS: [Field; 1] = [f(0, "MessageID", &MESSAGE_ID, "M")];
static COMPLETE_FIELDS: [Field; 4] = [
    f(0, "MessageID", &MESSAGE_ID, "M"),
    f(1, "ResponseID", &RESPONSE_ID_X, "RESP"),
    f(2, "Reply", &REPLY_X, "RPLY"),
    f(3, "FutureMessagesPreference", &PREFERENCE_X, "M"),
];

const fn sensitive(e: EventDef) -> EventDef {
    EventDef {
        fabric_sensitive: true,
        ..e
    }
}

static EVENTS: [EventDef; 3] = [
    sensitive(event_def(
        event::MESSAGE_QUEUED,
        "MessageQueued",
        Priority::Info,
        &ID_FIELDS,
        "M",
    )),
    sensitive(event_def(
        event::MESSAGE_PRESENTED,
        "MessagePresented",
        Priority::Info,
        &ID_FIELDS,
        "M",
    )),
    sensitive(event_def(
        event::MESSAGE_COMPLETE,
        "MessageComplete",
        Priority::Info,
        &COMPLETE_FIELDS,
        "M",
    )),
];

/// The cluster definition (App 1.16).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Messages",
    revision: REVISION,
    classification: weft_im::model::cluster::Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

/// A Messages cluster's configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// ReceivedConfirmation: the user can confirm a message.
    pub confirmation: bool,
    /// ConfirmationResponse: the user can pick one of a message's
    /// responses (needs `confirmation`).
    pub response: bool,
    /// ConfirmationReply: the user can type a reply (needs
    /// `confirmation`).
    pub reply: bool,
    /// ProtectedMessages: the thing can ask the user to authenticate
    /// before showing a message.
    pub protected: bool,
    /// How many messages the thing can hold, 1 to 8.
    pub capacity: u8,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            confirmation: false,
            response: false,
            reply: false,
            protected: false,
            capacity: MAX_MESSAGES as u8,
        }
    }
}

/// A message as queued, with where it came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// MessageID: a UUID.
    pub id: [u8; 16],
    /// MessagePriorityEnum.
    pub priority: u8,
    /// MessageControlBitmap.
    pub control: u16,
    /// StartTime in UTC epoch-s; `None` for at once.
    pub start: Option<u32>,
    /// Duration in milliseconds from the start; `None` until cancelled.
    pub duration: Option<u64>,
    /// MessageText.
    pub text: String,
    /// The responses offered (MessageResponseID, Label); empty unless
    /// the message requires a response.
    pub responses: Vec<(u32, String)>,
    /// The fabric of the client that queued it.
    pub fabric: u8,
    /// The client's operational Node ID, for the thing to show who the
    /// message is from (App 1.16.7.1); `None` over PASE.
    pub origin: Option<u64>,
}

/// What the thing is to do with the messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MessageEffect {
    /// Present a message whose time has come, with an indication of its
    /// origin.
    Present(Message),
    /// Stop presenting a message: cancelled, out of time, or its fabric
    /// left.
    Withdraw([u8; 16]),
}

struct Queued {
    m: Message,
    /// System Time it was queued at, for a message that starts at once.
    queued_at: u64,
    /// Handed to the thing to present.
    shown: bool,
    /// The user confirmed it, or it ran out.
    completed: bool,
}

pub(crate) struct Messages {
    config: Config,
    queue: Vec<Queued>,
    active: Vec<[u8; 16]>,
    clock: Option<WallClock>,
}

impl Messages {
    pub(crate) fn new(config: Config) -> Self {
        Self {
            config,
            queue: Vec::new(),
            active: Vec::new(),
            clock: None,
        }
    }

    fn feature_map(&self) -> u32 {
        let c = &self.config;
        let mut m = 0;
        for (on, bit) in [
            (c.confirmation, feature::CONF),
            (c.response, feature::RESP),
            (c.reply, feature::RPLY),
            (c.protected, feature::PROT),
        ] {
            if on {
                m |= bit;
            }
        }
        m
    }

    fn has(&self, bit: u32) -> bool {
        self.feature_map() & bit != 0
    }

    /// The System Time at which UTC reaches `utc_ms`, by the clock.
    fn system_at(clock: &WallClock, utc_ms: u64) -> u64 {
        if utc_ms >= clock.utc_ms {
            clock.at.saturating_add(utc_ms - clock.utc_ms)
        } else {
            clock.at.saturating_sub(clock.utc_ms - utc_ms)
        }
    }

    /// When a message becomes available, in System Time; `None` while
    /// its start cannot be placed for want of a clock.
    fn starts(&self, q: &Queued) -> Option<u64> {
        match q.m.start {
            None => Some(q.queued_at),
            Some(s) => {
                let c = self.clock.as_ref()?;
                Some(Self::system_at(c, u64::from(s) * 1000))
            }
        }
    }

    /// When a message's window ends, in System Time.
    fn ends(&self, q: &Queued) -> Option<u64> {
        let d = q.m.duration?;
        Some(self.starts(q)?.saturating_add(d))
    }

    fn to_value(q: &Queued, resp: bool) -> Value {
        let m = &q.m;
        let mut v = vec![
            ctx(0, Value::Bytes(m.id.to_vec())),
            ctx(1, Value::Unsigned(m.priority.into())),
            ctx(2, Value::Unsigned(m.control.into())),
            ctx(3, super::opt_u(m.start)),
            ctx(4, super::opt_u(m.duration)),
            ctx(5, Value::Utf8(m.text.clone())),
        ];
        if resp {
            v.push(ctx(
                6,
                Value::Array(
                    m.responses
                        .iter()
                        .map(|(id, label)| {
                            Element::anonymous(Value::Structure(vec![
                                ctx(0, Value::Unsigned((*id).into())),
                                ctx(1, Value::Utf8(label.clone())),
                            ]))
                        })
                        .collect(),
                ),
            ));
        }
        v.push(ctx(0xFE, Value::Unsigned(m.fabric.into())));
        Value::Structure(v)
    }

    fn id_event(&self, id: u32, m: &Message, out: &mut Out) {
        out.events.push((
            ID,
            id,
            Priority::Info,
            Value::Structure(vec![
                ctx(0, Value::Bytes(m.id.to_vec())),
                ctx(0xFE, Value::Unsigned(m.fabric.into())),
            ]),
        ));
    }

    fn complete_event(
        &self,
        m: &Message,
        response: Option<u32>,
        reply: Option<String>,
        pref: Option<u8>,
        out: &mut Out,
    ) {
        let mut v = vec![ctx(0, Value::Bytes(m.id.to_vec()))];
        if self.has(feature::RESP) {
            v.push(ctx(1, super::opt_u(response)));
        }
        if self.has(feature::RPLY) {
            v.push(ctx(2, reply.map_or(Value::Null, Value::Utf8)));
        }
        v.push(ctx(3, super::opt_u(pref)));
        v.push(ctx(0xFE, Value::Unsigned(m.fabric.into())));
        out.events.push((
            ID,
            event::MESSAGE_COMPLETE,
            Priority::Info,
            Value::Structure(v),
        ));
    }

    /// Takes a message out of the queue, and out of presentation.
    fn drop_at(&mut self, i: usize, out: &mut Out) -> Queued {
        let q = self.queue.remove(i);
        out.changed.push((ID, attr::MESSAGES));
        if let Some(a) = self.active.iter().position(|x| *x == q.m.id) {
            self.active.remove(a);
            out.changed.push((ID, attr::ACTIVE_MESSAGE_IDS));
        }
        if q.shown && !q.completed {
            out.effects
                .push(Effect::Messages(MessageEffect::Withdraw(q.m.id)));
        }
        q
    }

    /// Starts the messages whose time came and ends those whose time ran
    /// out.
    fn run(&mut self, now: u64, out: &mut Out) {
        let mut i = 0;
        while i < self.queue.len() {
            let q = &self.queue[i];
            if self.ends(q).is_some_and(|e| e <= now) {
                let q = self.drop_at(i, out);
                // App 1.16.8.3: running out without a confirmation
                // completes the message with no answer.
                if !q.completed {
                    self.complete_event(&q.m, None, None, None, out);
                }
                continue;
            }
            if !q.shown && self.starts(q).is_some_and(|s| s <= now) {
                let m = q.m.clone();
                self.queue[i].shown = true;
                out.effects
                    .push(Effect::Messages(MessageEffect::Present(m)));
            }
            i += 1;
        }
    }

    fn present(&mut self, fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        let Some(fabric) = call.fabric.filter(|f| *f != 0) else {
            return status(Status::UNSUPPORTED_ACCESS);
        };
        let get = |t: u8| super::member(fields, t);
        let Some(Value::Bytes(id)) = get(0) else {
            return status(Status::INVALID_COMMAND);
        };
        let Ok(id) = <[u8; 16]>::try_from(id.as_slice()) else {
            return status(Status::CONSTRAINT_ERROR);
        };
        let (Some(priority), Some(control), Some(Value::Utf8(text))) = (
            get(1).and_then(super::uint),
            get(2).and_then(super::uint),
            get(5),
        ) else {
            return status(Status::INVALID_COMMAND);
        };
        let start = match get(3).and_then(super::nullable) {
            Some(s) => s.map(|s| s as u32),
            None => return status(Status::INVALID_COMMAND),
        };
        let Some(duration) = get(4).and_then(super::nullable) else {
            return status(Status::INVALID_COMMAND);
        };
        // The confirmation state is the node's to keep, whatever the
        // client sent.
        let control = control as u16 & !control::MESSAGE_CONFIRMED;
        let mut responses = Vec::new();
        // Without ResponseRequired the list does not count, not even its
        // repeats (App 1.16.7.1.7).
        let wanted = control & control::RESPONSE_REQUIRED != 0;
        if let Some(Value::Array(list)) = get(6).filter(|_| wanted && self.has(feature::RESP)) {
            for e in list {
                let (Some(rid), Some(Value::Utf8(label))) = (
                    super::member(&e.value, 0).and_then(super::uint),
                    super::member(&e.value, 1),
                ) else {
                    return status(Status::INVALID_COMMAND);
                };
                // App 1.16.7.1.7: the IDs are unique.
                if responses.iter().any(|(r, _)| *r == rid as u32) {
                    return status(Status::CONSTRAINT_ERROR);
                }
                responses.push((rid as u32, label.clone()));
            }
        }
        if self.queue.iter().any(|q| q.m.id == id) {
            return status(Status::ALREADY_EXISTS);
        }
        // App 1.16.7.1: a full queue takes nothing.
        if self.queue.len() >= usize::from(self.config.capacity) {
            return status(Status::RESOURCE_EXHAUSTED);
        }
        let m = Message {
            id,
            priority: priority as u8,
            control,
            start,
            duration,
            text: text.clone(),
            responses,
            fabric,
            origin: call.writer,
        };
        self.id_event(event::MESSAGE_QUEUED, &m, out);
        self.queue.push(Queued {
            m,
            queued_at: call.now,
            shown: false,
            completed: false,
        });
        out.changed.push((ID, attr::MESSAGES));
        self.run(call.now, out);
        status(Status::SUCCESS)
    }

    fn cancel(&mut self, fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        let Some(Value::Array(ids)) = super::member(fields, 0) else {
            return status(Status::INVALID_COMMAND);
        };
        for e in ids {
            let Value::Bytes(id) = &e.value else { continue };
            // App 1.16.7.2.1: another fabric's messages and unknown IDs
            // are passed over.
            if let Some(i) = self
                .queue
                .iter()
                .position(|q| q.m.id.as_slice() == id.as_slice() && Some(q.m.fabric) == call.fabric)
            {
                self.drop_at(i, out);
            }
        }
        status(Status::SUCCESS)
    }

    fn set_active(&mut self, value: &Value, out: &mut Out) -> Result<(), Status> {
        let Value::Array(list) = value else {
            return Err(Status::INVALID_DATA_TYPE);
        };
        let mut ids: Vec<[u8; 16]> = Vec::new();
        for e in list {
            let Value::Bytes(b) = &e.value else {
                return Err(Status::INVALID_DATA_TYPE);
            };
            let id = <[u8; 16]>::try_from(b.as_slice()).map_err(|_| Status::CONSTRAINT_ERROR)?;
            // Only a message the node handed over, not yet done with,
            // can be on show.
            let known = self
                .queue
                .iter()
                .any(|q| q.m.id == id && q.shown && !q.completed);
            if !known || ids.contains(&id) {
                return Err(Status::CONSTRAINT_ERROR);
            }
            ids.push(id);
        }
        if ids.len() > MAX_MESSAGES {
            return Err(Status::CONSTRAINT_ERROR);
        }
        for id in &ids {
            if !self.active.contains(id)
                && let Some(q) = self.queue.iter().find(|q| q.m.id == *id)
            {
                self.id_event(event::MESSAGE_PRESENTED, &q.m.clone(), out);
            }
        }
        if ids != self.active {
            self.active = ids;
            out.changed.push((ID, attr::ACTIVE_MESSAGE_IDS));
        }
        Ok(())
    }

    fn completed(&mut self, fields: &Value, out: &mut Out) -> Result<(), Status> {
        let Some(Value::Bytes(id)) = super::member(fields, 0) else {
            return Err(Status::INVALID_COMMAND);
        };
        let i = self
            .queue
            .iter()
            .position(|q| q.m.id.as_slice() == id.as_slice() && !q.completed)
            .ok_or(Status::NOT_FOUND)?;
        let m = self.queue[i].m.clone();
        let response = match super::member(fields, 1).and_then(super::nullable) {
            Some(Some(r)) => Some(r),
            _ => None,
        };
        // ResponseID only counts for a message that asked for one; it
        // names one of the message's options when it offered any.
        let response = response
            .filter(|_| self.has(feature::RESP) && m.control & control::RESPONSE_REQUIRED != 0);
        if let Some(r) = response
            && !m.responses.is_empty()
            && m.responses.iter().all(|(id, _)| u64::from(*id) != r)
        {
            return Err(Status::CONSTRAINT_ERROR);
        }
        let reply = match super::member(fields, 2) {
            Some(Value::Utf8(s)) if s.len() <= 256 => Some(s.clone()),
            Some(Value::Utf8(_)) => return Err(Status::CONSTRAINT_ERROR),
            _ => None,
        }
        .filter(|_| self.has(feature::RPLY) && m.control & control::REPLY_MESSAGE != 0);
        let pref = match super::member(fields, 3).and_then(super::nullable) {
            Some(Some(p)) if p <= u64::from(preference::BANNED) => Some(p as u8),
            Some(Some(_)) => return Err(Status::CONSTRAINT_ERROR),
            _ => None,
        };
        self.complete_event(&m, response.map(|r| r as u32), reply, pref, out);
        // A confirmed message stays queued with MessageConfirmed set, for
        // the other clients; one that asked for no confirmation is done.
        if self.has(feature::CONF) && m.control & control::CONFIRMATION_REQUIRED != 0 {
            let q = &mut self.queue[i];
            q.completed = true;
            q.m.control |= control::MESSAGE_CONFIRMED;
            out.changed.push((ID, attr::MESSAGES));
            if let Some(a) = self.active.iter().position(|x| *x == m.id) {
                self.active.remove(a);
                out.changed.push((ID, attr::ACTIVE_MESSAGE_IDS));
            }
        } else {
            self.queue[i].completed = true;
            self.drop_at(i, out);
        }
        Ok(())
    }
}

/// The fields of a MessageComplete for
/// [`crate::runtime::Node::report_event`]: the user confirmed message
/// `id`, picking `response`, writing `reply`, with a preference for
/// similar messages (FutureMessagePreferenceEnum). The node leaves out
/// what the cluster's features or the message do not allow.
pub fn completion(
    id: [u8; 16],
    response: Option<u32>,
    reply: Option<&str>,
    preference: Option<u8>,
) -> Value {
    Value::Structure(vec![
        ctx(0, Value::Bytes(id.to_vec())),
        ctx(1, super::opt_u(response)),
        ctx(2, reply.map_or(Value::Null, |r| Value::Utf8(r.into()))),
        ctx(3, super::opt_u(preference)),
    ])
}

impl Part for Messages {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        InstanceConfig {
            feature_map: self.feature_map(),
            ..Default::default()
        }
    }

    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let ok = (1..=MAX_MESSAGES as u8).contains(&c.capacity)
            && (c.confirmation || !(c.response || c.reply));
        if ok { Ok(()) } else { Err(()) }
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        let resp = self.has(feature::RESP);
        match attribute {
            attr::MESSAGES => Ok(Value::Array(
                self.queue
                    .iter()
                    .map(|q| Element::anonymous(Self::to_value(q, resp)))
                    .collect(),
            )),
            attr::ACTIVE_MESSAGE_IDS => Ok(Value::Array(
                self.active
                    .iter()
                    .map(|id| Element::anonymous(Value::Bytes(id.to_vec())))
                    .collect(),
            )),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn invoke(&mut self, command: u32, fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        match command {
            cmd::PRESENT_MESSAGES_REQUEST => self.present(fields, call, out),
            cmd::CANCEL_MESSAGES_REQUEST => self.cancel(fields, call, out),
            _ => status(Status::UNSUPPORTED_COMMAND),
        }
    }

    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::ACTIVE_MESSAGE_IDS => self.set_active(value, out),
            attr::MESSAGES => Err(Status::UNSUPPORTED_WRITE),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn occurred(
        &mut self,
        event_id: u32,
        fields: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match event_id {
            event::MESSAGE_COMPLETE => self.completed(fields, out),
            _ => Err(Status::UNSUPPORTED_EVENT),
        }
    }

    fn next_due(&self) -> Option<u64> {
        self.queue
            .iter()
            .filter_map(|q| {
                let end = self.ends(q);
                let start = (!q.shown).then(|| self.starts(q)).flatten();
                [end, start].into_iter().flatten().min()
            })
            .min()
    }

    fn tick(&mut self, now: u64, out: &mut Out) {
        self.run(now, out);
    }

    fn set_clock(&mut self, clock: Option<WallClock>, now: Option<u64>, out: &mut Out) {
        self.clock = clock;
        if let Some(now) = now {
            self.run(now, out);
        }
    }

    fn undo_point(&self, _now: u64) -> Option<Value> {
        Some(Value::Array(
            self.queue
                .iter()
                .map(|q| Element::anonymous(Value::Bytes(q.m.id.to_vec())))
                .collect(),
        ))
    }

    fn command_failed(
        &mut self,
        command: u32,
        before: &Value,
        _after: &Value,
        _now: u64,
        out: &mut Out,
    ) {
        // A thing that would not take a message: it leaves the queue
        // again. A cancel the thing failed stays done; the node no
        // longer has the message to give back.
        if command != cmd::PRESENT_MESSAGES_REQUEST {
            return;
        }
        let Value::Array(kept) = before else { return };
        let kept: Vec<&Value> = kept.iter().map(|e| &e.value).collect();
        while let Some(i) = self
            .queue
            .iter()
            .position(|q| !kept.contains(&&Value::Bytes(q.m.id.to_vec())))
        {
            self.queue[i].shown = false;
            self.drop_at(i, out);
        }
    }

    fn remove_fabric(&mut self, fabric: u8, out: &mut Out) {
        while let Some(i) = self.queue.iter().position(|q| q.m.fabric == fabric) {
            self.drop_at(i, out);
        }
    }
}
