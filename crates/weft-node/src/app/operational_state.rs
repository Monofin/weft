//! The Operational State cluster (App 1.14): the state machine of an
//! appliance's operation (stopped, running, paused, in error), the phases
//! of the selected cycle and the time left, with Pause, Stop, Start and
//! Resume answered by an OperationalCommandResponse.
//!
//! The thing's state comes from the application's reports
//! ([`crate::runtime::Node::report_attribute`]): OperationalState,
//! OperationalError (an error puts the state in Error and raises the
//! OperationalError event), PhaseList, CurrentPhase and CountdownTime. A
//! command the state allows is handed to the application as an
//! [`Effect::Operation`](super::Effect::Operation); on a device that
//! follows its thing's reports the state then waits for the thing's
//! report, and the application may answer the command with an error of
//! its own ([`crate::runtime::Node::complete_command_response`] with
//! [`response_fields`]).
//!
//! The node keeps the time of the operation: it runs CountdownTime down
//! between the thing's reports, and marks it for report only on the
//! changes the Q quality of App 1.14.5.3 allows. It raises the
//! OperationCompletion event when an operation ends, with its total and
//! paused times.
//!
//! The clusters derived from this one (RVC Operational State, Oven Cavity
//! Operational State) differ in their definition, their own states and
//! errors, and which states mean no operation is in progress; a
//! [`Flavour`] holds those, and [`BASE`] is this cluster's.

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, EventDef, InstanceConfig, Response,
    quality,
};
use weft_im::model::types::{Constraint, DataType, Field, Kind, StructDef, t};
use weft_tlv::{Element, Value};

use super::{Call, Effect, Out, Part, ctx, status};
use crate::clusters::basic_information::event_def;
use crate::clusters::{f, string};

/// Cluster ID.
pub const ID: u32 = 0x0060;
/// ClusterRevision (App 1.14.1).
pub const REVISION: u16 = 3;

/// Attribute IDs (App 1.14.5).
pub mod attr {
    #![allow(missing_docs)]
    pub const PHASE_LIST: u32 = 0x0000;
    pub const CURRENT_PHASE: u32 = 0x0001;
    pub const COUNTDOWN_TIME: u32 = 0x0002;
    pub const OPERATIONAL_STATE_LIST: u32 = 0x0003;
    pub const OPERATIONAL_STATE: u32 = 0x0004;
    pub const OPERATIONAL_ERROR: u32 = 0x0005;
}

/// Command IDs (App 1.14.6).
pub mod cmd {
    #![allow(missing_docs)]
    pub const PAUSE: u32 = 0x00;
    pub const STOP: u32 = 0x01;
    pub const START: u32 = 0x02;
    pub const RESUME: u32 = 0x03;
    pub const OPERATIONAL_COMMAND_RESPONSE: u32 = 0x04;
}

/// Event IDs (App 1.14.7).
pub mod event {
    #![allow(missing_docs)]
    pub const OPERATIONAL_ERROR: u32 = 0x00;
    pub const OPERATION_COMPLETION: u32 = 0x01;
}

/// The general values of OperationalStateEnum (App 1.14.4.1).
pub mod state {
    #![allow(missing_docs)]
    pub const STOPPED: u8 = 0x00;
    pub const RUNNING: u8 = 0x01;
    pub const PAUSED: u8 = 0x02;
    pub const ERROR: u8 = 0x03;
}

/// The general values of ErrorStateEnum (App 1.14.4.3.1).
pub mod error {
    #![allow(missing_docs)]
    pub const NO_ERROR: u8 = 0x00;
    pub const UNABLE_TO_START_OR_RESUME: u8 = 0x01;
    pub const UNABLE_TO_COMPLETE_OPERATION: u8 = 0x02;
    pub const COMMAND_INVALID_IN_STATE: u8 = 0x03;
}

/// The values a derived cluster defines (App 1.14.4.1, 1.14.4.3).
const DERIVED: std::ops::RangeInclusive<u8> = 0x40..=0x7F;
/// The values left to manufacturers.
const MANUFACTURER: std::ops::RangeInclusive<u8> = 0x80..=0xBF;
/// The general values this revision defines.
const GENERAL: std::ops::RangeInclusive<u8> = 0x00..=0x03;

/// The largest CountdownTime, three days in seconds (App 1.14.5).
pub const MAX_COUNTDOWN: u32 = 259_200;

// The two enumerations are open to derived and manufacturer values, so
// they are checked here rather than by the engine's enum check.
static ENUM8: DataType = t::UINT8.constrained(Constraint::Desc);
static LABEL: DataType = string(64);
static PHASE: DataType = string(64);

static STATE_FIELDS: [Field; 2] = [
    f(0, "OperationalStateID", &ENUM8, "M"),
    f(
        1,
        "OperationalStateLabel",
        &LABEL,
        "OperationalStateID >= 0x80 & OperationalStateID <= 0xBF",
    ),
];
static STATE_STRUCT: StructDef = StructDef {
    name: "OperationalStateStruct",
    fields: &STATE_FIELDS,
    fabric_scoped: false,
};
static STATE: DataType = DataType {
    kind: Kind::Struct(&STATE_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static STATES: DataType = DataType {
    kind: Kind::List(&STATE),
    nullable: false,
    constraint: Constraint::Desc,
};
static ERROR_FIELDS: [Field; 3] = [
    f(0, "ErrorStateID", &ENUM8, "M"),
    f(
        1,
        "ErrorStateLabel",
        &LABEL,
        "ErrorStateID >= 0x80 & ErrorStateID <= 0xBF",
    ),
    f(2, "ErrorStateDetails", &LABEL, "O"),
];
static ERROR_STRUCT: StructDef = StructDef {
    name: "ErrorStateStruct",
    fields: &ERROR_FIELDS,
    fabric_scoped: false,
};
static ERROR: DataType = DataType {
    kind: Kind::Struct(&ERROR_STRUCT),
    nullable: false,
    constraint: Constraint::Desc,
};
static PHASES: DataType = DataType {
    kind: Kind::List(&PHASE),
    nullable: true,
    constraint: Constraint::Max(32),
};
static CURRENT_PHASE: DataType = t::UINT8.nullable().constrained(Constraint::Desc);
static COUNTDOWN: DataType = t::ELAPSED_S
    .nullable()
    .constrained(Constraint::Max(MAX_COUNTDOWN as i128));

pub(crate) static ATTRIBUTES: [AttributeDef; 6] = [
    AttributeDef::ro(attr::PHASE_LIST, "PhaseList", &PHASES, "M"),
    AttributeDef::ro(attr::CURRENT_PHASE, "CurrentPhase", &CURRENT_PHASE, "M"),
    AttributeDef::ro(attr::COUNTDOWN_TIME, "CountdownTime", &COUNTDOWN, "O")
        .q(quality::QUIETER_REPORTING),
    AttributeDef::ro(
        attr::OPERATIONAL_STATE_LIST,
        "OperationalStateList",
        &STATES,
        "M",
    ),
    AttributeDef::ro(attr::OPERATIONAL_STATE, "OperationalState", &ENUM8, "M"),
    AttributeDef::ro(attr::OPERATIONAL_ERROR, "OperationalError", &ERROR, "M"),
];

pub(crate) static RESPONSE_FIELDS: [Field; 1] = [f(0, "CommandResponseState", &ERROR, "M")];
static COMMANDS: [CommandDef; 5] = [
    CommandDef::request(
        cmd::PAUSE,
        "Pause",
        Response::Command(cmd::OPERATIONAL_COMMAND_RESPONSE),
        &[],
        "Resume, O",
    ),
    CommandDef::request(
        cmd::STOP,
        "Stop",
        Response::Command(cmd::OPERATIONAL_COMMAND_RESPONSE),
        &[],
        "Start, O",
    ),
    CommandDef::request(
        cmd::START,
        "Start",
        Response::Command(cmd::OPERATIONAL_COMMAND_RESPONSE),
        &[],
        "O",
    ),
    CommandDef::request(
        cmd::RESUME,
        "Resume",
        Response::Command(cmd::OPERATIONAL_COMMAND_RESPONSE),
        &[],
        "Pause, O",
    ),
    CommandDef::response(
        cmd::OPERATIONAL_COMMAND_RESPONSE,
        "OperationalCommandResponse",
        &RESPONSE_FIELDS,
        "Pause | Stop | Start | Resume",
    ),
];

static ERROR_EVENT_FIELDS: [Field; 1] = [f(0, "ErrorState", &ERROR, "M")];
static ELAPSED_N: DataType = t::ELAPSED_S.nullable();
static COMPLETION_FIELDS: [Field; 3] = [
    f(0, "CompletionErrorCode", &ENUM8, "M"),
    f(1, "TotalOperationalTime", &ELAPSED_N, "O"),
    f(2, "PausedTime", &ELAPSED_N, "O"),
];
pub(crate) static EVENTS: [EventDef; 2] = [
    event_def(
        event::OPERATIONAL_ERROR,
        "OperationalError",
        Priority::Critical,
        &ERROR_EVENT_FIELDS,
        "M",
    ),
    event_def(
        event::OPERATION_COMPLETION,
        "OperationCompletion",
        Priority::Info,
        &COMPLETION_FIELDS,
        "O",
    ),
];

/// The cluster definition (App 1.14).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Operational State",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &[],
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

/// What a cluster derived from Operational State brings to the base:
/// its definition, the states and errors it defines in the derived
/// range, and the states in which no operation is in progress.
pub struct Flavour {
    /// The cluster's definition; its ID is the one effects name.
    pub def: &'static ClusterDef,
    /// The derived states: (value, Pause-compatible, Resume-compatible).
    pub states: &'static [(u8, bool, bool)],
    /// The derived errors.
    pub errors: &'static [u8],
    /// The states in which no operation is in progress; reaching one of
    /// them ends the operation under way.
    pub idle: &'static [u8],
}

/// The base cluster's flavour: no derived states or errors.
pub static BASE: Flavour = Flavour {
    def: &DEF,
    states: &[],
    errors: &[],
    idle: &[state::STOPPED],
};

impl Flavour {
    fn known_state(&self, id: u8) -> bool {
        GENERAL.contains(&id)
            || MANUFACTURER.contains(&id)
            || self.states.iter().any(|s| s.0 == id) && DERIVED.contains(&id)
    }

    fn known_error(&self, id: u8) -> bool {
        GENERAL.contains(&id)
            || MANUFACTURER.contains(&id)
            || self.errors.contains(&id) && DERIVED.contains(&id)
    }
}

/// One state the thing can be in (OperationalStateStruct, App
/// 1.14.4.2), with what the commands may do from it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateOption {
    /// OperationalStateID.
    pub id: u8,
    /// OperationalStateLabel: present for a manufacturer state
    /// (0x80 to 0xBF) only, at most 64 bytes.
    pub label: Option<String>,
    /// For a manufacturer state, whether Pause may pause it (the general
    /// and derived states have theirs from their specification).
    pub pause_compatible: bool,
    /// For a manufacturer state, whether Resume is allowed in it.
    pub resume_compatible: bool,
    /// Whether Start can start an operation from this state.
    pub startable: bool,
}

impl StateOption {
    /// A general or derived state; Start starts from Stopped only.
    pub fn general(id: u8) -> Self {
        Self {
            id,
            label: None,
            pause_compatible: false,
            resume_compatible: false,
            startable: id == state::STOPPED,
        }
    }

    /// A manufacturer state (0x80 to 0xBF) with its label.
    pub fn manufacturer(id: u8, label: &str, pause: bool, resume: bool) -> Self {
        Self {
            id,
            label: Some(label.into()),
            pause_compatible: pause,
            resume_compatible: resume,
            startable: false,
        }
    }
}

/// An error state (ErrorStateStruct, App 1.14.4.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErrorState {
    /// ErrorStateID.
    pub id: u8,
    /// ErrorStateLabel: for a manufacturer error (0x80 to 0xBF) only.
    pub label: Option<String>,
    /// ErrorStateDetails, if any.
    pub details: Option<String>,
}

impl ErrorState {
    /// A general or derived error, without details.
    pub fn new(id: u8) -> Self {
        Self {
            id,
            label: None,
            details: None,
        }
    }

    /// NoError.
    pub fn none() -> Self {
        Self::new(error::NO_ERROR)
    }

    /// As TLV.
    pub fn to_value(&self) -> Value {
        let mut v = vec![ctx(0, Value::Unsigned(self.id.into()))];
        if let Some(l) = &self.label {
            v.push(ctx(1, Value::Utf8(l.clone())));
        }
        if let Some(d) = &self.details {
            v.push(ctx(2, Value::Utf8(d.clone())));
        }
        Value::Structure(v)
    }

    /// From TLV, checked against the flavour: a known value, a label
    /// exactly for a manufacturer error, strings within 64 bytes.
    fn from_value(v: &Value, flavour: &Flavour) -> Result<Self, Status> {
        let m = super::quiet::members(v).ok_or(Status::INVALID_DATA_TYPE)?;
        let id = m
            .get(&0)
            .and_then(|v| super::uint(v))
            .and_then(|n| u8::try_from(n).ok())
            .ok_or(Status::CONSTRAINT_ERROR)?;
        let text = |tag: u8| -> Result<Option<String>, Status> {
            match m.get(&tag) {
                None => Ok(None),
                Some(Value::Utf8(s)) if s.len() <= 64 => Ok(Some(s.clone())),
                Some(_) => Err(Status::CONSTRAINT_ERROR),
            }
        };
        let e = Self {
            id,
            label: text(1)?,
            details: text(2)?,
        };
        if m.keys().any(|k| *k > 2) || !e.valid(flavour) {
            return Err(Status::CONSTRAINT_ERROR);
        }
        Ok(e)
    }

    fn valid(&self, flavour: &Flavour) -> bool {
        flavour.known_error(self.id)
            && self.label.is_some() == MANUFACTURER.contains(&self.id)
            && [&self.label, &self.details]
                .into_iter()
                .flatten()
                .all(|s| s.len() <= 64)
    }
}

/// The fields of an OperationalCommandResponse carrying `e`, for an
/// application that answers a command itself
/// ([`crate::runtime::Node::complete_command_response`]).
pub fn response_fields(e: &ErrorState) -> Value {
    Value::Structure(vec![ctx(0, e.to_value())])
}

fn respond(id: u8) -> Invoked {
    Invoked::Response(
        cmd::OPERATIONAL_COMMAND_RESPONSE,
        response_fields(&ErrorState::new(id)),
    )
}

/// A command the thing is to carry out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    /// Pause the operation.
    Pause,
    /// Stop the operation.
    Stop,
    /// Start an operation.
    Start,
    /// Resume the paused operation.
    Resume,
}

/// An Operational State cluster's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// OperationalStateList: Error, and the states the supported
    /// commands lead to (Paused for Pause, Stopped for Stop, Running for
    /// Start and Resume).
    pub states: Vec<StateOption>,
    /// OperationalState at first start; not Error.
    pub state: u8,
    /// PhaseList at first start: None for null, at most 32 names of at
    /// most 64 bytes.
    pub phases: Option<Vec<String>>,
    /// CurrentPhase at first start: an index into `phases`.
    pub phase: Option<u8>,
    /// Whether CountdownTime is served.
    pub countdown: bool,
    /// Pause and Resume, which go together.
    pub pause_resume: bool,
    /// Stop.
    pub stop: bool,
    /// Start, which needs Stop.
    pub start: bool,
    /// Whether the OperationCompletion event is raised.
    pub completion_event: bool,
    /// Whether a remote Start may follow a remote Stop without anyone
    /// acting at the device first. App 1.14.6.2 asks for attended
    /// operation unless the device type and the jurisdiction allow a
    /// remote restart, so this is off unless the integrator knows both do.
    /// While off, a device the node keeps answers a Start after a Stop
    /// with CommandInvalidInState until the thing reports a state other
    /// than Stopped; on a device that follows its thing, the thing answers
    /// ([`crate::runtime::Node::complete_command_response`]).
    pub remote_restart: bool,
}

impl Config {
    /// Every element: the four general states, Stopped at first, no
    /// phases, CountdownTime, all four commands and the completion event.
    pub fn new() -> Self {
        Self {
            states: [state::STOPPED, state::RUNNING, state::PAUSED, state::ERROR]
                .into_iter()
                .map(StateOption::general)
                .collect(),
            state: state::STOPPED,
            phases: None,
            phase: None,
            countdown: true,
            pause_resume: true,
            stop: true,
            start: true,
            completion_event: true,
            remote_restart: false,
        }
    }

    /// Monitoring only: no commands, Stopped, Running and Error.
    pub fn read_only() -> Self {
        Self {
            states: [state::STOPPED, state::RUNNING, state::ERROR]
                .into_iter()
                .map(StateOption::general)
                .collect(),
            pause_resume: false,
            stop: false,
            start: false,
            ..Self::new()
        }
    }

    fn option(&self, id: u8) -> Option<&StateOption> {
        self.states.iter().find(|s| s.id == id)
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::new()
    }
}

/// CountdownTime as last learnt: the remaining time at `at`, and whether
/// it is running down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Countdown {
    remaining_ms: u64,
    at: u64,
    running: bool,
}

impl Countdown {
    fn ms_at(&self, now: u64) -> u64 {
        if self.running {
            self.remaining_ms
                .saturating_sub(now.saturating_sub(self.at))
        } else {
            self.remaining_ms
        }
    }

    /// In whole seconds, rounded up so that 0 means done.
    fn secs_at(&self, now: u64) -> u32 {
        self.ms_at(now).div_ceil(1000) as u32
    }

    fn at(self, now: u64, running: bool) -> Self {
        Self {
            remaining_ms: self.ms_at(now),
            at: now,
            running,
        }
    }
}

/// The operation under way: when it started (unknown if before a
/// restart of the node), its paused time so far, and the error it was
/// last held in, cleared when it goes on.
#[derive(Clone, Copy, Debug, Default)]
struct Operation {
    start: Option<u64>,
    paused_ms: u64,
    paused_since: Option<u64>,
    error: u8,
}

#[derive(Clone)]
pub(crate) struct OperationalState {
    flavour: &'static Flavour,
    config: Config,
    state: u8,
    /// The latest state other than Error and Paused, for Resume.
    before_pause: u8,
    error: ErrorState,
    phases: Option<Vec<String>>,
    phase: Option<u8>,
    /// What the thing said, run down since.
    countdown: Option<Countdown>,
    /// What subscribers were last told: the value marked and, to judge
    /// later reports against, its course since.
    told: Option<Countdown>,
    /// Whether the run-down reaching zero has been marked.
    zero_marked: bool,
    operation: Option<Operation>,
    follows: bool,
    /// Stopped by a Stop command: a Start waits for an action at the
    /// device (App 1.14.6.2, 1.14.6.3).
    held: bool,
}

impl OperationalState {
    pub(crate) fn new(flavour: &'static Flavour, config: Config) -> Self {
        let state = config.state;
        Self {
            flavour,
            before_pause: if state == state::PAUSED {
                state::RUNNING
            } else {
                state
            },
            error: ErrorState::none(),
            phases: config.phases.clone(),
            phase: config.phase,
            countdown: None,
            told: None,
            zero_marked: false,
            operation: (!flavour.idle.contains(&state) && state != state::ERROR)
                .then(Operation::default),
            follows: false,
            held: false,
            state,
            config,
        }
    }

    fn id(&self) -> u32 {
        self.flavour.def.id
    }

    fn mark(&self, attribute: u32, out: &mut Out) {
        out.changed.push((self.id(), attribute));
    }

    fn pause_compatible(&self, id: u8) -> bool {
        match id {
            state::RUNNING | state::PAUSED => true,
            _ if GENERAL.contains(&id) => false,
            _ if DERIVED.contains(&id) => self.flavour.states.iter().any(|s| s.0 == id && s.1),
            _ => self.config.option(id).is_some_and(|s| s.pause_compatible),
        }
    }

    fn resume_compatible(&self, id: u8) -> bool {
        match id {
            state::RUNNING | state::PAUSED => true,
            _ if GENERAL.contains(&id) => false,
            _ if DERIVED.contains(&id) => self.flavour.states.iter().any(|s| s.0 == id && s.2),
            _ => self.config.option(id).is_some_and(|s| s.resume_compatible),
        }
    }

    /// Whether the countdown runs down in state `s`: in an operation and
    /// neither paused nor in error.
    fn counting(&self, s: u8) -> bool {
        !self.flavour.idle.contains(&s) && s != state::PAUSED && s != state::ERROR
    }

    fn countdown_value(&self, now: u64) -> Option<u32> {
        self.countdown.map(|c| c.secs_at(now))
    }

    /// Marks CountdownTime if its value differs from what subscribers
    /// were last told, as after a change of state or phase.
    fn retell_countdown(&mut self, now: u64, out: &mut Out) {
        if !self.config.countdown {
            return;
        }
        let now_v = self.countdown_value(now);
        let told_v = self.told.map(|c| c.secs_at(c.at));
        if now_v != told_v {
            self.tell_countdown(now, out);
        } else {
            // The same value, on a course that may have changed with the
            // state.
            self.told = self.countdown.map(|c| c.at(now, c.running));
        }
    }

    fn tell_countdown(&mut self, now: u64, out: &mut Out) {
        self.told = self.countdown.map(|c| c.at(now, c.running));
        self.zero_marked = self.countdown_value(now) == Some(0);
        self.mark(attr::COUNTDOWN_TIME, out);
    }

    /// The thing is now in state `s`: the operation, the countdown and
    /// the error follow.
    fn set_state(&mut self, s: u8, now: u64, out: &mut Out) {
        if s == self.state {
            return;
        }
        let was = self.state;
        self.state = s;
        out.persist = true;
        if s != state::STOPPED {
            self.held = false;
        }
        self.mark(attr::OPERATIONAL_STATE, out);
        if s == state::PAUSED {
            if was != state::ERROR {
                self.before_pause = was;
            }
        } else if s != state::ERROR {
            self.before_pause = s;
        }
        // An error is current only while the state shows it.
        if was == state::ERROR && self.error.id != error::NO_ERROR {
            self.error = ErrorState::none();
            self.mark(attr::OPERATIONAL_ERROR, out);
        }
        // Paused time, and the error the operation is held in.
        let counting = self.counting(s);
        if let Some(op) = &mut self.operation {
            if s == state::ERROR {
                op.error = self.error.id;
            } else if counting {
                op.error = error::NO_ERROR;
            }
            if s == state::PAUSED && op.paused_since.is_none() {
                op.paused_since = Some(now);
            } else if s != state::PAUSED
                && let Some(since) = op.paused_since.take()
            {
                op.paused_ms += now.saturating_sub(since);
            }
        }
        let idle = self.flavour.idle.contains(&s);
        match self.operation {
            Some(op) if idle => {
                self.operation = None;
                self.completed(op, op.error, now, out);
            }
            None if !idle && s != state::ERROR => {
                self.operation = Some(Operation {
                    start: Some(now),
                    paused_since: (s == state::PAUSED).then_some(now),
                    ..Operation::default()
                });
            }
            _ => {}
        }
        if let Some(c) = self.countdown {
            self.countdown = Some(c.at(now, self.counting(s)));
        }
        self.retell_countdown(now, out);
    }

    /// OperationCompletion (App 1.14.7.2), when the cluster raises it.
    fn completed(&self, op: Operation, code: u8, now: u64, out: &mut Out) {
        if !self.config.completion_event {
            return;
        }
        let secs = |ms: u64| u32::try_from(ms / 1000).ok();
        let total = op.start.and_then(|s| secs(now.saturating_sub(s)));
        let paused = op.start.and_then(|_| secs(op.paused_ms));
        out.events.push((
            self.id(),
            event::OPERATION_COMPLETION,
            Priority::Info,
            Value::Structure(vec![
                ctx(0, Value::Unsigned(code.into())),
                ctx(1, super::opt_u(total)),
                ctx(2, super::opt_u(paused)),
            ]),
        ));
    }

    /// The thing reports an error: OperationalError, the event and the
    /// Error state (App 1.14.5.6, 1.14.7.1); NoError clears it.
    fn set_error(&mut self, e: ErrorState, now: u64, out: &mut Out) {
        if e.id == error::NO_ERROR {
            if self.error != e {
                self.error = e;
                self.mark(attr::OPERATIONAL_ERROR, out);
                out.persist = true;
            }
            return;
        }
        if self.error == e && self.state == state::ERROR {
            return;
        }
        if self.error != e {
            self.error = e.clone();
            self.mark(attr::OPERATIONAL_ERROR, out);
            out.persist = true;
        }
        if let Some(op) = &mut self.operation {
            op.error = e.id;
        }
        out.events.push((
            self.id(),
            event::OPERATIONAL_ERROR,
            Priority::Critical,
            Value::Structure(vec![ctx(0, e.to_value())]),
        ));
        self.set_state(state::ERROR, now, out);
    }

    /// The thing reports CountdownTime: kept, and marked only on the
    /// changes App 1.14.5.3 allows.
    fn set_countdown(&mut self, v: Option<u32>, now: u64, out: &mut Out) {
        let running = self.counting(self.state);
        let new = v.map(|s| Countdown {
            remaining_ms: u64::from(s) * 1000,
            at: now,
            running,
        });
        let current = self.countdown_value(now);
        let course = self.told.map(|c| c.secs_at(now));
        self.countdown = new;
        let tell = match (current, course, v) {
            (_, None, None) => false,
            (_, None, Some(_)) | (_, Some(_), None) => true,
            (c, Some(e), Some(n)) => {
                // To or from zero, judged on the value itself.
                c.is_none_or(|c| (c == 0) != (n == 0))
                    || c.is_some_and(|c| n > c)
                    // A step off the course subscribers were told of: new
                    // insight, or a rate other than a second a second.
                    // A second either way is rounding.
                    || e.abs_diff(n) > 1
            }
        };
        if tell {
            self.tell_countdown(now, out);
        }
    }

    fn set_phases(&mut self, phases: Option<Vec<String>>, out: &mut Out) {
        if phases == self.phases {
            return;
        }
        self.phases = phases;
        self.mark(attr::PHASE_LIST, out);
        out.persist = true;
        let len = self.phases.as_ref().map_or(0, Vec::len);
        if self.phase.is_some_and(|p| usize::from(p) >= len) {
            self.phase = None;
            self.mark(attr::CURRENT_PHASE, out);
        }
    }

    fn valid_phase(&self, p: Option<u8>) -> bool {
        let len = self.phases.as_ref().map_or(0, Vec::len);
        p.is_none_or(|p| usize::from(p) < len)
    }

    fn command(&mut self, c: Command, target: u8, now: u64, out: &mut Out) -> Invoked {
        if !self.follows {
            self.set_state(target, now, out);
        }
        out.effects.push(Effect::Operation {
            cluster: self.id(),
            command: c,
            state: target,
        });
        respond(error::NO_ERROR)
    }
}

fn phases_value(p: &Option<Vec<String>>) -> Value {
    match p {
        None => Value::Null,
        Some(p) => Value::Array(
            p.iter()
                .map(|s| Element::anonymous(Value::Utf8(s.clone())))
                .collect(),
        ),
    }
}

fn parse_phases(v: &Value) -> Result<Option<Vec<String>>, Status> {
    match v {
        Value::Null => Ok(None),
        Value::Array(a) => {
            if a.len() > 32 {
                return Err(Status::CONSTRAINT_ERROR);
            }
            a.iter()
                .map(|e| match &e.value {
                    Value::Utf8(s) if s.len() <= 64 => Ok(s.clone()),
                    Value::Utf8(_) => Err(Status::CONSTRAINT_ERROR),
                    _ => Err(Status::INVALID_DATA_TYPE),
                })
                .collect::<Result<Vec<_>, _>>()
                .map(Some)
        }
        _ => Err(Status::INVALID_DATA_TYPE),
    }
}

impl Part for OperationalState {
    fn def(&self) -> &'static ClusterDef {
        self.flavour.def
    }

    fn instance_config(&self) -> InstanceConfig {
        let c = &self.config;
        let mut i = InstanceConfig::default();
        if c.countdown {
            i.attributes.insert(attr::COUNTDOWN_TIME);
        }
        if c.pause_resume {
            i.commands.insert(cmd::PAUSE);
            i.commands.insert(cmd::RESUME);
        }
        if c.stop {
            i.commands.insert(cmd::STOP);
        }
        if c.start {
            i.commands.insert(cmd::START);
        }
        if c.completion_event {
            i.events.insert(event::OPERATION_COMPLETION);
        }
        i
    }

    /// The states: unique, known to the flavour, labelled exactly when a
    /// manufacturer's, Error among them and those the commands lead to;
    /// Start only with Stop; the phases within their limits.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let mut seen = std::collections::BTreeSet::new();
        let states_ok = c.states.iter().all(|s| {
            seen.insert(s.id)
                && self.flavour.known_state(s.id)
                && s.label.is_some() == MANUFACTURER.contains(&s.id)
                && s.label.as_ref().is_none_or(|l| l.len() <= 64)
        });
        let has = |id| seen.contains(&id);
        let needed = has(state::ERROR)
            && (!c.pause_resume || has(state::PAUSED) && has(state::RUNNING))
            && (!c.stop || has(state::STOPPED))
            && (!c.start || has(state::RUNNING) && c.stop);
        let phases_ok = c
            .phases
            .as_ref()
            .is_none_or(|p| p.len() <= 32 && p.iter().all(|s| s.len() <= 64))
            && self.valid_phase(c.phase);
        (states_ok && needed && phases_ok && has(c.state) && c.state != state::ERROR)
            .then_some(())
            .ok_or(())
    }

    fn read(&self, attribute: u32, now: u64) -> Result<Value, Status> {
        match attribute {
            attr::PHASE_LIST => Ok(phases_value(&self.phases)),
            attr::CURRENT_PHASE => Ok(super::opt_u(self.phase)),
            attr::COUNTDOWN_TIME if self.config.countdown => {
                Ok(super::opt_u(self.countdown_value(now)))
            }
            attr::OPERATIONAL_STATE_LIST => Ok(Value::Array(
                self.config
                    .states
                    .iter()
                    .map(|s| {
                        let mut v = vec![ctx(0, Value::Unsigned(s.id.into()))];
                        if let Some(l) = &s.label {
                            v.push(ctx(1, Value::Utf8(l.clone())));
                        }
                        Element::anonymous(Value::Structure(v))
                    })
                    .collect(),
            )),
            attr::OPERATIONAL_STATE => Ok(Value::Unsigned(self.state.into())),
            attr::OPERATIONAL_ERROR => Ok(self.error.to_value()),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    /// Pause, Stop, Start and Resume, each answered with the outcome as
    /// an ErrorStateID (App 1.14.6).
    fn invoke(&mut self, command: u32, _fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        let c = &self.config;
        let s = self.state;
        let now = call.now;
        match command {
            cmd::PAUSE if c.pause_resume => {
                if s == state::PAUSED {
                    respond(error::NO_ERROR)
                } else if !self.pause_compatible(s) || c.option(state::PAUSED).is_none() {
                    respond(error::COMMAND_INVALID_IN_STATE)
                } else {
                    self.command(Command::Pause, state::PAUSED, now, out)
                }
            }
            cmd::RESUME if c.pause_resume => {
                if s == state::RUNNING {
                    respond(error::NO_ERROR)
                } else if !self.resume_compatible(s) {
                    respond(error::COMMAND_INVALID_IN_STATE)
                } else if s != state::PAUSED {
                    // A state other than Paused that the manufacturer (or
                    // a derived cluster) lets Resume act from: the
                    // operation goes on running, if there is one.
                    if self.operation.is_none() {
                        respond(error::UNABLE_TO_START_OR_RESUME)
                    } else {
                        self.command(Command::Resume, state::RUNNING, now, out)
                    }
                } else {
                    let target = self.before_pause;
                    self.command(Command::Resume, target, now, out)
                }
            }
            cmd::STOP if c.stop => {
                if s == state::STOPPED {
                    respond(error::NO_ERROR)
                } else {
                    let hold = !self.follows && !c.remote_restart;
                    let r = self.command(Command::Stop, state::STOPPED, now, out);
                    if hold {
                        self.held = true;
                    }
                    r
                }
            }
            cmd::START if c.start => {
                if s == state::RUNNING {
                    respond(error::NO_ERROR)
                } else if !c.option(s).is_some_and(|o| o.startable) {
                    respond(error::UNABLE_TO_START_OR_RESUME)
                } else if self.held {
                    // Someone has to act at the device first.
                    respond(error::COMMAND_INVALID_IN_STATE)
                } else {
                    self.command(Command::Start, state::RUNNING, now, out)
                }
            }
            _ => status(Status::UNSUPPORTED_COMMAND),
        }
    }

    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::OPERATIONAL_STATE => {
                let s = super::uint(value)
                    .and_then(|n| u8::try_from(n).ok())
                    .filter(|s| self.config.option(*s).is_some())
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                // The Error state comes with its error, by OperationalError.
                if s == state::ERROR && self.state != state::ERROR {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.set_state(s, now, out);
                Ok(())
            }
            attr::OPERATIONAL_ERROR => {
                let e = ErrorState::from_value(value, self.flavour)?;
                if e.id != error::NO_ERROR && self.config.option(state::ERROR).is_none() {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                // In Error the attribute holds the current error (App
                // 1.14.5.6): the thing leaves Error by reporting its new
                // state, which clears the error.
                if e.id == error::NO_ERROR && self.state == state::ERROR {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.set_error(e, now, out);
                Ok(())
            }
            attr::PHASE_LIST => {
                let p = parse_phases(value)?;
                self.set_phases(p, out);
                Ok(())
            }
            attr::CURRENT_PHASE => {
                let p = super::nullable(value)
                    .ok_or(Status::INVALID_DATA_TYPE)?
                    .map(|n| u8::try_from(n).map_err(|_| Status::CONSTRAINT_ERROR))
                    .transpose()?;
                if !self.valid_phase(p) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                if p != self.phase {
                    self.phase = p;
                    self.mark(attr::CURRENT_PHASE, out);
                    out.persist = true;
                    self.retell_countdown(now, out);
                }
                Ok(())
            }
            attr::COUNTDOWN_TIME if self.config.countdown => {
                let v = super::nullable(value)
                    .ok_or(Status::INVALID_DATA_TYPE)?
                    .map(|n| {
                        u32::try_from(n)
                            .ok()
                            .filter(|n| *n <= MAX_COUNTDOWN)
                            .ok_or(Status::CONSTRAINT_ERROR)
                    })
                    .transpose()?;
                self.set_countdown(v, now, out);
                Ok(())
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    /// When the run-down countdown reaches zero, which is marked.
    fn next_due(&self) -> Option<u64> {
        let c = self.countdown?;
        (self.config.countdown && c.running && c.remaining_ms > 0 && !self.zero_marked)
            .then_some(c.at + c.remaining_ms)
    }

    fn tick(&mut self, now: u64, out: &mut Out) {
        if self.next_due().is_some_and(|d| d <= now) {
            self.tell_countdown(now, out);
        }
    }

    fn follow_reports(&mut self) {
        self.follows = true;
    }

    fn save(&self) -> Option<Value> {
        Some(Value::Structure(vec![
            ctx(0, Value::Unsigned(self.state.into())),
            ctx(1, Value::Unsigned(self.before_pause.into())),
            ctx(2, self.error.to_value()),
            ctx(3, phases_value(&self.phases)),
            ctx(4, super::opt_u(self.phase)),
            ctx(5, super::opt_u(self.operation.map(|o| o.error))),
            ctx(6, Value::Bool(self.held)),
        ]))
    }

    /// The saved state, where the configuration still allows it. An
    /// operation under way at the restart has no known start.
    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let get = |i| crate::fields::get(saved, i);
        let state_of = |i| {
            get(i)
                .and_then(super::uint)
                .and_then(|n| u8::try_from(n).ok())
                .filter(|s| self.config.option(*s).is_some())
        };
        if let Some(s) = state_of(0) {
            self.state = s;
            // The operation under way, if any, and the error it is held
            // in; its start is unknown.
            self.operation = get(5)
                .and_then(super::uint)
                .and_then(|n| u8::try_from(n).ok())
                .map(|error| Operation {
                    error,
                    ..Operation::default()
                });
        }
        if let Some(s) = state_of(1) {
            self.before_pause = s;
        }
        self.held = self.state == state::STOPPED && get(6) == Some(&Value::Bool(true));
        if let Some(e) = get(2).and_then(|v| ErrorState::from_value(v, self.flavour).ok()) {
            self.error = e;
        }
        if let Some(p) = get(3).and_then(|v| parse_phases(v).ok()) {
            self.phases = p;
        }
        let p = get(4)
            .and_then(super::nullable)
            .map(|p| p.and_then(|n| u8::try_from(n).ok()));
        self.phase = p.flatten().filter(|p| self.valid_phase(Some(*p)));
        Ok(())
    }
}

impl super::Device {
    /// With an Operational State cluster (App 1.14).
    pub fn with_operational_state(self, config: Config) -> Self {
        self.with_part(OperationalState::new(&BASE, config))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Times beyond what an elapsed-s holds are null in OperationCompletion.
    // req: APP-1.14.7.2.2-001, APP-1.14.7.2.3-001
    #[test]
    fn completion_times_too_long_are_null() {
        let s = OperationalState::new(&BASE, Config::new());
        let mut out = Out::default();
        let long = (u64::from(u32::MAX) + 1) * 1000;
        let op = Operation {
            start: Some(0),
            paused_ms: long,
            ..Operation::default()
        };
        s.completed(op, error::NO_ERROR, long + 5000, &mut out);
        let (_, id, _, data) = &out.events[0];
        assert_eq!(*id, event::OPERATION_COMPLETION);
        assert_eq!(crate::fields::get(data, 1), Some(&Value::Null));
        assert_eq!(crate::fields::get(data, 2), Some(&Value::Null));
        // Within range, both are given in seconds.
        let op = Operation {
            start: Some(1000),
            paused_ms: 2999,
            ..Operation::default()
        };
        s.completed(op, error::NO_ERROR, 11_500, &mut out);
        let (_, _, _, data) = &out.events[1];
        assert_eq!(crate::fields::get(data, 1), Some(&Value::Unsigned(10)));
        assert_eq!(crate::fields::get(data, 2), Some(&Value::Unsigned(2)));
    }
}
