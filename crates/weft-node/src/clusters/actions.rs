//! The Actions cluster (9.14): the logical grouping of a node's endpoints
//! and the named actions it offers on them, such as recalling a scene in a
//! room.
//!
//! The application defines the actions and endpoint lists and carries the
//! actions out. The server keeps each action's state, answers the commands
//! (9.14.6), runs the timed state changes of the "With…" commands, and
//! generates StateChanged and ActionFailed (9.14.7) for clients that gave
//! an InvokeID.

use std::collections::{BTreeMap, BTreeSet};

use weft_im::engine::model::{Cluster, ClusterServer, Invoked, Request};
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, ConfigError, EventDef, InstanceConfig,
    Privilege, Response,
};
use weft_im::model::event::Timestamp;
use weft_im::model::types::{Bit, Constraint, DataType, Field, Kind, StructDef, t};
use weft_im::{Status, StatusIB};
use weft_tlv::{Element, Tag, Value};

use super::basic_information::event_def;
use super::{enum8, ev, f};

/// Cluster ID (9.14.3).
pub const ID: u32 = 0x0025;
/// ClusterRevision (9.14.1).
pub const REVISION: u16 = 1;
/// The most entries of ActionList and of EndpointLists, and the most
/// endpoints in one list (9.14.5, 9.14.4.7).
pub const MAX_ENTRIES: usize = 256;

/// Attribute IDs (9.14.5).
pub mod attr {
    /// ActionList.
    pub const ACTION_LIST: u32 = 0x0000;
    /// EndpointLists.
    pub const ENDPOINT_LISTS: u32 = 0x0001;
    /// SetupURL.
    pub const SETUP_URL: u32 = 0x0002;
}

/// Event IDs (9.14.7).
pub mod event {
    /// StateChanged.
    pub const STATE_CHANGED: u32 = 0x00;
    /// ActionFailed.
    pub const ACTION_FAILED: u32 = 0x01;
}

/// The commands (9.14.6). The command ID is also the command's bit in
/// CommandBits (9.14.4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Command {
    /// InstantAction.
    InstantAction = 0x00,
    /// InstantActionWithTransition.
    InstantActionWithTransition = 0x01,
    /// StartAction.
    StartAction = 0x02,
    /// StartActionWithDuration.
    StartActionWithDuration = 0x03,
    /// StopAction.
    StopAction = 0x04,
    /// PauseAction.
    PauseAction = 0x05,
    /// PauseActionWithDuration.
    PauseActionWithDuration = 0x06,
    /// ResumeAction.
    ResumeAction = 0x07,
    /// EnableAction.
    EnableAction = 0x08,
    /// EnableActionWithDuration.
    EnableActionWithDuration = 0x09,
    /// DisableAction.
    DisableAction = 0x0A,
    /// DisableActionWithDuration.
    DisableActionWithDuration = 0x0B,
}

impl Command {
    /// Every command, by ID.
    pub const ALL: [Command; 12] = [
        Self::InstantAction,
        Self::InstantActionWithTransition,
        Self::StartAction,
        Self::StartActionWithDuration,
        Self::StopAction,
        Self::PauseAction,
        Self::PauseActionWithDuration,
        Self::ResumeAction,
        Self::EnableAction,
        Self::EnableActionWithDuration,
        Self::DisableAction,
        Self::DisableActionWithDuration,
    ];

    /// The command with this ID.
    pub fn from_id(id: u32) -> Option<Self> {
        Self::ALL.get(usize::try_from(id).ok()?).copied()
    }

    /// Its bit in CommandBits (9.14.4.1).
    pub const fn bit(self) -> u16 {
        1 << self as u8
    }

    /// Whether it applies to an action in `state`; otherwise the server
    /// answers INVALID_COMMAND (9.14.6). See the development notes.
    pub fn applies(self, state: ActionState) -> bool {
        use ActionState::*;
        match self {
            Self::InstantAction
            | Self::InstantActionWithTransition
            | Self::StartAction
            | Self::StartActionWithDuration => state != Disabled,
            Self::StopAction => matches!(state, Active | Paused),
            Self::PauseAction | Self::PauseActionWithDuration => state == Active,
            Self::ResumeAction => state == Paused,
            Self::EnableAction
            | Self::EnableActionWithDuration
            | Self::DisableAction
            | Self::DisableActionWithDuration => true,
        }
    }
}

/// CommandBits: every command (9.14.4.1).
pub const ALL_COMMANDS: u16 = 0x0FFF;

/// ActionTypeEnum (9.14.4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ActionType {
    /// Other.
    Other = 0,
    /// Scene.
    Scene = 1,
    /// Sequence.
    Sequence = 2,
    /// Automation.
    Automation = 3,
    /// Exception.
    Exception = 4,
    /// Notification.
    Notification = 5,
    /// Alarm.
    Alarm = 6,
}

/// ActionStateEnum (9.14.4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ActionState {
    /// Inactive.
    Inactive = 0,
    /// Active.
    Active = 1,
    /// Paused.
    Paused = 2,
    /// Disabled.
    Disabled = 3,
}

/// ActionErrorEnum (9.14.4.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ActionError {
    /// Unknown.
    Unknown = 0,
    /// Interrupted.
    Interrupted = 1,
}

/// EndpointListTypeEnum (9.14.4.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EndpointListType {
    /// Other: a list tied to one action; its name may be empty.
    Other = 0,
    /// Room: an endpoint is in at most one room.
    Room = 1,
    /// Zone: an endpoint may be in any number of zones.
    Zone = 2,
}

/// An action (ActionStruct, 9.14.4.6), as the application defines it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionDef {
    /// ActionID: unique in the list.
    pub id: u16,
    /// Name, at most 128 bytes and 32 codepoints.
    pub name: String,
    /// Type.
    pub action_type: ActionType,
    /// EndpointListID: an entry of the endpoint lists.
    pub endpoint_list: u16,
    /// SupportedCommands (CommandBits); only bits 0 to 11.
    pub supported: u16,
    /// The state of an action new to the server.
    pub state: ActionState,
    /// The state DisableActionWithDuration returns the action to when the
    /// duration ends: Inactive or Active, depending on the action
    /// (9.14.6.12).
    pub after_disable: ActionState,
}

/// An endpoint list (EndpointListStruct, 9.14.4.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointList {
    /// EndpointListID: unique in the lists.
    pub id: u16,
    /// Name, at most 128 bytes and 32 codepoints.
    pub name: String,
    /// Type.
    pub list_type: EndpointListType,
    /// The endpoints, at most 256.
    pub endpoints: Vec<u16>,
}

/// The cluster's configuration: what ActionList, EndpointLists and
/// SetupURL hold.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActionsInfo {
    /// The actions; may be empty, to expose only the grouping of
    /// endpoints (9.14).
    pub actions: Vec<ActionDef>,
    /// The endpoint lists.
    pub endpoint_lists: Vec<EndpointList>,
    /// SetupURL: an https URL of at most 512 ASCII characters (9.14.5.3);
    /// `None` leaves the attribute out.
    pub setup_url: Option<String>,
    /// The commands the server accepts (CommandBits): at least those of
    /// every action, now and after any later change of the actions
    /// (9.14.6). Zero takes those of the actions given here.
    pub commands: u16,
}

/// Why actions were refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActionsError {
    /// More than 256 actions, endpoint lists or endpoints in a list.
    TooMany,
    /// Two actions, or two endpoint lists, with one ID.
    DuplicateId,
    /// An action's EndpointListID names no endpoint list.
    UnknownEndpointList(u16),
    /// A name longer than 128 bytes or 32 codepoints.
    Name,
    /// SupportedCommands with a bit outside 0 to 11, or outside the
    /// commands the server accepts.
    Commands(u16),
    /// A SetupURL that is not an https URL of at most 512 ASCII characters.
    SetupUrl,
    /// An endpoint number of 0xFFFF.
    Endpoint,
    /// An after-disable state other than Inactive or Active.
    AfterDisable(u16),
}

impl From<ActionsError> for ConfigError {
    fn from(e: ActionsError) -> Self {
        ConfigError::Disallowed(format!("Actions: {e:?}"))
    }
}

fn name_ok(s: &str) -> bool {
    s.len() <= 128 && s.chars().count() <= 32
}

/// 9.14.5.3: RFC 1738 syntax, https scheme, at most 512 ASCII characters.
fn setup_url_ok(u: &str) -> bool {
    u.len() <= 512
        && u.is_ascii()
        && u.strip_prefix("https://")
            .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/'))
        && u.bytes().all(|b| b.is_ascii_graphic())
}

fn check(actions: &[ActionDef], lists: &[EndpointList], accepted: u16) -> Result<(), ActionsError> {
    if actions.len() > MAX_ENTRIES || lists.len() > MAX_ENTRIES {
        return Err(ActionsError::TooMany);
    }
    let mut ids = BTreeSet::new();
    for l in lists {
        if !ids.insert(l.id) {
            return Err(ActionsError::DuplicateId);
        }
        if !name_ok(&l.name) {
            return Err(ActionsError::Name);
        }
        if l.endpoints.len() > MAX_ENTRIES {
            return Err(ActionsError::TooMany);
        }
        if l.endpoints.contains(&0xFFFF) {
            return Err(ActionsError::Endpoint);
        }
    }
    let mut seen = BTreeSet::new();
    for a in actions {
        if !seen.insert(a.id) {
            return Err(ActionsError::DuplicateId);
        }
        if !name_ok(&a.name) {
            return Err(ActionsError::Name);
        }
        // CORE-9.14.5.1: the EndpointListID exists.
        if !ids.contains(&a.endpoint_list) {
            return Err(ActionsError::UnknownEndpointList(a.endpoint_list));
        }
        // CORE-9.14.4.6-007: other bits are 0; 9.14.6: the server
        // supports every command an action lists.
        if a.supported & !ALL_COMMANDS != 0 || a.supported & !accepted != 0 {
            return Err(ActionsError::Commands(a.id));
        }
        if !matches!(a.after_disable, ActionState::Inactive | ActionState::Active) {
            return Err(ActionsError::AfterDisable(a.id));
        }
    }
    Ok(())
}

// ----- definition ----------------------------------------------------------

static U16: DataType = t::UINT16;
static U32: DataType = t::UINT32;
static NAME: DataType = DataType {
    kind: Kind::String(Some(32)),
    nullable: false,
    constraint: Constraint::Max(128),
};
static ENDPOINT_NO: DataType = t::ENDPOINT_NO;

static COMMAND_BITS_BITS: [Bit; 12] = [
    bit(0, "InstantAction"),
    bit(1, "InstantActionWithTransition"),
    bit(2, "StartAction"),
    bit(3, "StartActionWithDuration"),
    bit(4, "StopAction"),
    bit(5, "PauseAction"),
    bit(6, "PauseActionWithDuration"),
    bit(7, "ResumeAction"),
    bit(8, "EnableAction"),
    bit(9, "EnableActionWithDuration"),
    bit(10, "DisableAction"),
    bit(11, "DisableActionWithDuration"),
];
const fn bit(bit: u8, name: &'static str) -> Bit {
    Bit {
        bit,
        width: 1,
        name,
        conformance: "M",
    }
}
static COMMAND_BITS: DataType = DataType {
    kind: Kind::Bitmap {
        bytes: 2,
        bits: &COMMAND_BITS_BITS,
    },
    nullable: false,
    constraint: Constraint::Range(0, 0x0FFF),
};

static ACTION_TYPE_VALUES: [weft_im::model::types::EnumValue; 7] = [
    ev(0, "Other", "M"),
    ev(1, "Scene", "M"),
    ev(2, "Sequence", "M"),
    ev(3, "Automation", "M"),
    ev(4, "Exception", "M"),
    ev(5, "Notification", "M"),
    ev(6, "Alarm", "M"),
];
static ACTION_TYPE: DataType = enum8(&ACTION_TYPE_VALUES);
static ACTION_STATE_VALUES: [weft_im::model::types::EnumValue; 4] = [
    ev(0, "Inactive", "M"),
    ev(1, "Active", "M"),
    ev(2, "Paused", "M"),
    ev(3, "Disabled", "M"),
];
static ACTION_STATE: DataType = enum8(&ACTION_STATE_VALUES);
static ACTION_ERROR_VALUES: [weft_im::model::types::EnumValue; 2] =
    [ev(0, "Unknown", "M"), ev(1, "Interrupted", "M")];
static ACTION_ERROR: DataType = enum8(&ACTION_ERROR_VALUES);
static LIST_TYPE_VALUES: [weft_im::model::types::EnumValue; 3] =
    [ev(0, "Other", "M"), ev(1, "Room", "M"), ev(2, "Zone", "M")];
static LIST_TYPE: DataType = enum8(&LIST_TYPE_VALUES);

static ACTION_FIELDS: [Field; 6] = [
    f(0, "ActionID", &U16, "M"),
    f(1, "Name", &NAME, "M"),
    f(2, "Type", &ACTION_TYPE, "M"),
    f(3, "EndpointListID", &U16, "M"),
    f(4, "SupportedCommands", &COMMAND_BITS, "M"),
    f(5, "State", &ACTION_STATE, "M"),
];
/// ActionStruct (9.14.4.6).
pub static ACTION_STRUCT: StructDef = StructDef {
    name: "ActionStruct",
    fields: &ACTION_FIELDS,
    fabric_scoped: false,
};
static ACTION: DataType = DataType {
    kind: Kind::Struct(&ACTION_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static ACTIONS: DataType = DataType {
    kind: Kind::List(&ACTION),
    nullable: false,
    constraint: Constraint::Max(256),
};

static ENDPOINTS: DataType = DataType {
    kind: Kind::List(&ENDPOINT_NO),
    nullable: false,
    constraint: Constraint::Max(256),
};
static LIST_FIELDS: [Field; 4] = [
    f(0, "EndpointListID", &U16, "M"),
    f(1, "Name", &NAME, "M"),
    f(2, "Type", &LIST_TYPE, "M"),
    f(3, "Endpoints", &ENDPOINTS, "M"),
];
/// EndpointListStruct (9.14.4.7).
pub static ENDPOINT_LIST_STRUCT: StructDef = StructDef {
    name: "EndpointListStruct",
    fields: &LIST_FIELDS,
    fabric_scoped: false,
};
static ENDPOINT_LIST: DataType = DataType {
    kind: Kind::Struct(&ENDPOINT_LIST_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static ENDPOINT_LISTS: DataType = DataType {
    kind: Kind::List(&ENDPOINT_LIST),
    nullable: false,
    constraint: Constraint::Max(256),
};
static URL: DataType = DataType {
    kind: Kind::String(None),
    nullable: false,
    constraint: Constraint::Max(512),
};

static ATTRIBUTES: [AttributeDef; 3] = [
    AttributeDef::ro(attr::ACTION_LIST, "ActionList", &ACTIONS, "M"),
    AttributeDef::ro(attr::ENDPOINT_LISTS, "EndpointLists", &ENDPOINT_LISTS, "M"),
    AttributeDef::ro(attr::SETUP_URL, "SetupURL", &URL, "O"),
];

static PLAIN_FIELDS: [Field; 2] = [f(0, "ActionID", &U16, "M"), f(1, "InvokeID", &U32, "O")];
static TRANSITION_FIELDS: [Field; 3] = [
    f(0, "ActionID", &U16, "M"),
    f(1, "InvokeID", &U32, "O"),
    f(2, "TransitionTime", &U16, "M"),
];
static DURATION_FIELDS: [Field; 3] = [
    f(0, "ActionID", &U16, "M"),
    f(1, "InvokeID", &U32, "O"),
    f(2, "Duration", &U32, "M"),
];

// 9.14.6: each command's conformance is "desc", which the definitions
// write as O; the server takes those its actions list (ActionsInfo::commands).
const fn command(id: u32, name: &'static str, fields: &'static [Field]) -> CommandDef {
    CommandDef::request(id, name, Response::Status, fields, "O").privilege(Privilege::Operate)
}
static COMMANDS: [CommandDef; 12] = [
    command(0x00, "InstantAction", &PLAIN_FIELDS),
    command(0x01, "InstantActionWithTransition", &TRANSITION_FIELDS),
    command(0x02, "StartAction", &PLAIN_FIELDS),
    command(0x03, "StartActionWithDuration", &DURATION_FIELDS),
    command(0x04, "StopAction", &PLAIN_FIELDS),
    command(0x05, "PauseAction", &PLAIN_FIELDS),
    command(0x06, "PauseActionWithDuration", &DURATION_FIELDS),
    command(0x07, "ResumeAction", &PLAIN_FIELDS),
    command(0x08, "EnableAction", &PLAIN_FIELDS),
    command(0x09, "EnableActionWithDuration", &DURATION_FIELDS),
    command(0x0A, "DisableAction", &PLAIN_FIELDS),
    command(0x0B, "DisableActionWithDuration", &DURATION_FIELDS),
];

static STATE_CHANGED_FIELDS: [Field; 3] = [
    f(0, "ActionID", &U16, "M"),
    f(1, "InvokeID", &U32, "M"),
    f(2, "NewState", &ACTION_STATE, "M"),
];
static ACTION_FAILED_FIELDS: [Field; 4] = [
    f(0, "ActionID", &U16, "M"),
    f(1, "InvokeID", &U32, "M"),
    f(2, "NewState", &ACTION_STATE, "M"),
    f(3, "Error", &ACTION_ERROR, "M"),
];
static EVENTS: [EventDef; 2] = [
    event_def(
        event::STATE_CHANGED,
        "StateChanged",
        Priority::Info,
        &STATE_CHANGED_FIELDS,
        "M",
    ),
    event_def(
        event::ACTION_FAILED,
        "ActionFailed",
        Priority::Info,
        &ACTION_FAILED_FIELDS,
        "M",
    ),
];

/// The cluster definition (9.14).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Actions",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &[],
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

// ----- server --------------------------------------------------------------

/// A command the application is to carry out, or a timed state change
/// the server made, for the application to follow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionRequest {
    /// A client invoked a command on an action; the action is now in
    /// `state`. `time` is the TransitionTime (1/10 s) or Duration (s) of
    /// the "With…" commands.
    Invoked {
        /// The ActionID.
        action: u16,
        /// The command.
        command: Command,
        /// TransitionTime or Duration, when the command has one.
        time: Option<u32>,
        /// The state the command left the action in.
        state: ActionState,
    },
    /// The transition or duration of a "With…" command ended: the action
    /// is now in `state`.
    Ended {
        /// The ActionID.
        action: u16,
        /// The command whose time ended.
        command: Command,
        /// The action's state now.
        state: ActionState,
    },
}

/// A timed state change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Timer {
    /// System time (ms) it is due.
    due: u64,
    then: ActionState,
    command: Command,
}

#[derive(Clone, Debug)]
struct Action {
    def: ActionDef,
    state: ActionState,
    /// The InvokeID of the most recent command on the action, if it had
    /// one (9.14.6, CORE-9.14.6-006).
    invoke_id: Option<u32>,
    timer: Option<Timer>,
}

/// An event for the node to record.
#[derive(Clone, Debug, PartialEq)]
pub struct ActionEvent {
    /// StateChanged or ActionFailed.
    pub event: u32,
    /// Its data.
    pub data: Value,
}

/// The Actions server of one endpoint.
pub struct Actions {
    actions: BTreeMap<u16, Action>,
    order: Vec<u16>,
    lists: Vec<EndpointList>,
    setup_url: Option<String>,
    accepted: u16,
    requests: Vec<ActionRequest>,
}

/// The cluster for the endpoint that offers the actions.
pub fn cluster(info: ActionsInfo) -> Result<Cluster, ConfigError> {
    let accepted = if info.commands == 0 {
        info.actions.iter().fold(0, |b, a| b | a.supported)
    } else {
        info.commands
    };
    if accepted & !ALL_COMMANDS != 0 {
        return Err(ActionsError::Commands(accepted).into());
    }
    check(&info.actions, &info.endpoint_lists, accepted)?;
    if info.setup_url.as_deref().is_some_and(|u| !setup_url_ok(u)) {
        return Err(ActionsError::SetupUrl.into());
    }
    let config = InstanceConfig {
        attributes: info
            .setup_url
            .as_ref()
            .map(|_| attr::SETUP_URL)
            .into_iter()
            .collect(),
        commands: Command::ALL
            .iter()
            .filter(|c| accepted & c.bit() != 0)
            .map(|&c| c as u32)
            .collect(),
        ..Default::default()
    };
    let mut server = Actions {
        actions: BTreeMap::new(),
        order: Vec::new(),
        lists: Vec::new(),
        setup_url: info.setup_url,
        accepted,
        requests: Vec::new(),
    };
    server.replace(info.actions, info.endpoint_lists);
    super::cluster(&DEF, &config, server)
}

fn system_ms(t: Timestamp) -> u64 {
    match t {
        Timestamp::System(ms) | Timestamp::Posix(ms) => ms,
    }
}

fn u(v: impl Into<u64>) -> Value {
    Value::Unsigned(v.into())
}

/// StateChanged's data (9.14.7.1).
pub fn state_changed(action: u16, invoke_id: u32, state: ActionState) -> Value {
    Value::Structure(vec![
        Element::new(Tag::Context(0), u(action)),
        Element::new(Tag::Context(1), u(invoke_id)),
        Element::new(Tag::Context(2), u(state as u8)),
    ])
}

/// ActionFailed's data (9.14.7.2).
pub fn action_failed(action: u16, invoke_id: u32, state: ActionState, error: ActionError) -> Value {
    Value::Structure(vec![
        Element::new(Tag::Context(0), u(action)),
        Element::new(Tag::Context(1), u(invoke_id)),
        Element::new(Tag::Context(2), u(state as u8)),
        Element::new(Tag::Context(3), u(error as u8)),
    ])
}

impl Actions {
    fn replace(&mut self, defs: Vec<ActionDef>, lists: Vec<EndpointList>) {
        let mut old = std::mem::take(&mut self.actions);
        self.order = defs.iter().map(|d| d.id).collect();
        for d in defs {
            // An action the server already has keeps its state, its
            // InvokeID and its timer.
            let a = match old.remove(&d.id) {
                Some(mut a) => {
                    a.def = d;
                    a
                }
                None => Action {
                    state: d.state,
                    def: d,
                    invoke_id: None,
                    timer: None,
                },
            };
            self.actions.insert(a.def.id, a);
        }
        self.lists = lists;
    }

    /// Replaces the actions and endpoint lists (the application's
    /// configuration changed). An action the server already has keeps its
    /// state; a new one starts in its given state.
    pub fn set(
        &mut self,
        actions: Vec<ActionDef>,
        lists: Vec<EndpointList>,
    ) -> Result<(), ActionsError> {
        check(&actions, &lists, self.accepted)?;
        self.replace(actions, lists);
        Ok(())
    }

    /// An action's state.
    pub fn state(&self, action: u16) -> Option<ActionState> {
        self.actions.get(&action).map(|a| a.state)
    }

    /// The application moved an action to `state`, such as an automation
    /// that ran or a sequence that finished: any timed change is
    /// cancelled. Returns the StateChanged to record, if the state changed
    /// and the most recent command gave an InvokeID (9.14.7.1); `None`
    /// for an unknown action.
    pub fn set_state(&mut self, action: u16, state: ActionState) -> Option<Option<ActionEvent>> {
        let a = self.actions.get_mut(&action)?;
        a.timer = None;
        Some(Self::enter(a, state))
    }

    /// The action could not run as planned: it is in `state` now, and
    /// ActionFailed reports `error` to the client of the most recent
    /// command, if it gave an InvokeID (9.14.7.2). Any timed change is
    /// cancelled. Returns the events to record; `None` for an unknown
    /// action.
    pub fn failed(
        &mut self,
        action: u16,
        state: ActionState,
        error: ActionError,
    ) -> Option<Vec<ActionEvent>> {
        let a = self.actions.get_mut(&action)?;
        a.timer = None;
        let mut out = Vec::new();
        if let Some(id) = a.invoke_id {
            out.push(ActionEvent {
                event: event::ACTION_FAILED,
                data: action_failed(action, id, state, error),
            });
        }
        out.extend(Self::enter(a, state));
        Some(out)
    }

    /// The requests the application has yet to act on.
    pub fn take_requests(&mut self) -> Vec<ActionRequest> {
        std::mem::take(&mut self.requests)
    }

    /// When the next timed state change is due, in system time (ms).
    pub fn next_due(&self) -> Option<u64> {
        self.actions
            .values()
            .filter_map(|a| a.timer)
            .map(|t| t.due)
            .min()
    }

    /// Makes the timed state changes due at `now` (system time, ms):
    /// whether any was, and the events to record. Each is also a request
    /// for the application.
    pub fn run_due(&mut self, now: u64) -> (bool, Vec<ActionEvent>) {
        let mut fired = false;
        let mut out = Vec::new();
        for a in self.actions.values_mut() {
            let Some(t) = a.timer.filter(|t| t.due <= now) else {
                continue;
            };
            a.timer = None;
            fired = true;
            out.extend(Self::enter(a, t.then));
            self.requests.push(ActionRequest::Ended {
                action: a.def.id,
                command: t.command,
                state: t.then,
            });
        }
        (fired, out)
    }

    /// Moves `a` to `state`: StateChanged when it changed and the most
    /// recent command gave an InvokeID (9.14.7.1).
    fn enter(a: &mut Action, state: ActionState) -> Option<ActionEvent> {
        if a.state == state {
            return None;
        }
        a.state = state;
        a.invoke_id.map(|id| ActionEvent {
            event: event::STATE_CHANGED,
            data: state_changed(a.def.id, id, state),
        })
    }

    fn action_value(&self, a: &Action) -> Value {
        Value::Structure(vec![
            Element::new(Tag::Context(0), u(a.def.id)),
            Element::new(Tag::Context(1), Value::Utf8(a.def.name.clone())),
            Element::new(Tag::Context(2), u(a.def.action_type as u8)),
            Element::new(Tag::Context(3), u(a.def.endpoint_list)),
            Element::new(Tag::Context(4), u(a.def.supported)),
            Element::new(Tag::Context(5), u(a.state as u8)),
        ])
    }
}

fn list_value(l: &EndpointList) -> Value {
    Value::Structure(vec![
        Element::new(Tag::Context(0), u(l.id)),
        Element::new(Tag::Context(1), Value::Utf8(l.name.clone())),
        Element::new(Tag::Context(2), u(l.list_type as u8)),
        Element::new(
            Tag::Context(3),
            Value::Array(
                l.endpoints
                    .iter()
                    .map(|&e| Element::anonymous(u(e)))
                    .collect(),
            ),
        ),
    ])
}

fn field(fields: &Value, n: u8) -> Option<u64> {
    match fields {
        Value::Structure(m) => m.iter().find_map(|e| match (&e.tag, &e.value) {
            (Tag::Context(t), Value::Unsigned(v)) if *t == n => Some(*v),
            _ => None,
        }),
        _ => None,
    }
}

impl ClusterServer for Actions {
    fn read(&self, _req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        Ok(match attribute {
            attr::ACTION_LIST => Value::Array(
                self.order
                    .iter()
                    .filter_map(|id| self.actions.get(id))
                    .map(|a| Element::anonymous(self.action_value(a)))
                    .collect(),
            ),
            attr::ENDPOINT_LISTS => Value::Array(
                self.lists
                    .iter()
                    .map(|l| Element::anonymous(list_value(l)))
                    .collect(),
            ),
            attr::SETUP_URL => Value::Utf8(
                self.setup_url
                    .clone()
                    .ok_or(Status::UNSUPPORTED_ATTRIBUTE)?,
            ),
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    fn invoke(&mut self, req: &mut Request<'_>, command: u32, fields: &Value) -> Invoked {
        let status = |s| Invoked::Status(StatusIB::new(s));
        let Some(cmd) = Command::from_id(command).filter(|c| self.accepted & c.bit() != 0) else {
            return status(Status::UNSUPPORTED_COMMAND);
        };
        let Some(id) = field(fields, 0).and_then(|v| u16::try_from(v).ok()) else {
            return status(Status::INVALID_COMMAND);
        };
        let invoke_id = field(fields, 1).and_then(|v| u32::try_from(v).ok());
        let time = match cmd {
            Command::InstantActionWithTransition => {
                match field(fields, 2).and_then(|v| u16::try_from(v).ok()) {
                    Some(t) => Some(u32::from(t)),
                    None => return status(Status::INVALID_COMMAND),
                }
            }
            Command::StartActionWithDuration
            | Command::PauseActionWithDuration
            | Command::EnableActionWithDuration
            | Command::DisableActionWithDuration => {
                match field(fields, 2).and_then(|v| u32::try_from(v).ok()) {
                    Some(t) => Some(t),
                    None => return status(Status::INVALID_COMMAND),
                }
            }
            _ => None,
        };
        // CORE-9.14.6-003: an unknown ActionID is NOT_FOUND.
        let Some(a) = self.actions.get_mut(&id) else {
            return status(Status::NOT_FOUND);
        };
        // 9.14.6: a command the action does not support, or that does not
        // apply in its state, is INVALID_COMMAND.
        if a.def.supported & cmd.bit() == 0 || !cmd.applies(a.state) {
            return status(Status::INVALID_COMMAND);
        }
        let now = system_ms(req.now);
        let mut events = Vec::new();
        // CORE-9.14.6-006: events carry the most recent command's InvokeID.
        a.invoke_id = invoke_id;
        // 9.14.7.2: a command that cuts a transition short interrupts it.
        let interrupted = a
            .timer
            .is_some_and(|t| t.command == Command::InstantActionWithTransition);
        a.timer = None;
        use ActionState::*;
        let (state, timer) = match cmd {
            Command::InstantAction => (Inactive, None),
            // CORE-9.14.6.2-003: Active during the transition, then
            // Inactive. A transition of 0 has no "during".
            Command::InstantActionWithTransition => match time {
                Some(0) | None => (Inactive, None),
                Some(t) => (Active, Some((u64::from(t) * 100, Inactive))),
            },
            Command::StartAction => (Active, None),
            Command::StartActionWithDuration => {
                (Active, time.map(|d| (u64::from(d) * 1000, Inactive)))
            }
            Command::StopAction => (Inactive, None),
            Command::PauseAction => (Paused, None),
            Command::PauseActionWithDuration => {
                (Paused, time.map(|d| (u64::from(d) * 1000, Active)))
            }
            Command::ResumeAction => (Active, None),
            Command::EnableAction => (Active, None),
            Command::EnableActionWithDuration => {
                (Active, time.map(|d| (u64::from(d) * 1000, Disabled)))
            }
            // 9.14.6.11: the normative text has DisableAction leave the
            // action Inactive. See the development notes.
            Command::DisableAction => (Inactive, None),
            Command::DisableActionWithDuration => (
                Disabled,
                time.map(|d| (u64::from(d) * 1000, a.def.after_disable)),
            ),
        };
        if interrupted && let Some(id_) = a.invoke_id {
            events.push(ActionEvent {
                event: event::ACTION_FAILED,
                data: action_failed(id, id_, state, ActionError::Interrupted),
            });
        }
        let before = a.state;
        events.extend(Self::enter(a, state));
        let changed = a.state != before;
        a.timer = timer.map(|(after, then)| Timer {
            due: now.saturating_add(after),
            then,
            command: cmd,
        });
        self.requests.push(ActionRequest::Invoked {
            action: id,
            command: cmd,
            time,
            state,
        });
        for e in events {
            let ne = req.new_event(ID, e.event, Priority::Info, None, e.data);
            req.event(ne);
        }
        if changed {
            req.changed(req.endpoint, ID, attr::ACTION_LIST);
        }
        Invoked::Status(StatusIB::new(Status::SUCCESS))
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
        Some(self)
    }
}
