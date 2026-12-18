//! The Account Login cluster (App 6.2): an admin asks a Content App for
//! the Setup PIN of a commissionee whose user account matches its own,
//! tells it a client was commissioned (Login) or lost access (Logout),
//! and hears when its user logs out.
//!
//! Only the app knows its accounts, so every command is the
//! application's to carry out: it comes as a
//! [`DeviceCommand`](super::DeviceCommand) once the node has checked it,
//! and GetSetupPIN is answered with
//! [`crate::runtime::Node::complete_command_response`] and fields made by
//! [`setup_pin_response`]. The node itself enforces the rate limit of
//! GetSetupPIN and Login: at most ten distinct requests of each in any
//! ten minutes; more fail with FAILURE without reaching the app. The
//! application reports a user logging out with
//! [`crate::runtime::Node::report_event`] (LoggedOut, [`event::LOGGED_OUT`]).

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    ClusterDef, CommandDef, EventDef, InstanceConfig, Privilege, Response,
};
use weft_im::model::types::{Constraint, DataType, Field, Kind, t};
use weft_tlv::Value;

use super::{Call, Out, Part, ctx, status};
use crate::clusters::basic_information::event_def;
use crate::clusters::f;

/// Cluster ID.
pub const ID: u32 = 0x050E;
/// ClusterRevision (App 6.2.1).
pub const REVISION: u16 = 2;

/// Command IDs (App 6.2.4).
pub mod cmd {
    #![allow(missing_docs)]
    pub const GET_SETUP_PIN: u32 = 0x00;
    pub const GET_SETUP_PIN_RESPONSE: u32 = 0x01;
    pub const LOGIN: u32 = 0x02;
    pub const LOGOUT: u32 = 0x03;
}

/// Event IDs (App 6.2.5).
pub mod event {
    #![allow(missing_docs)]
    pub const LOGGED_OUT: u32 = 0x00;
}

/// The window of the rate limit, in milliseconds: ten minutes.
pub const RATE_WINDOW_MS: u64 = 10 * 60 * 1000;
/// Distinct requests allowed in the window.
pub const RATE_LIMIT: usize = 10;

static TEMP_ID: DataType = DataType {
    kind: Kind::String(None),
    nullable: false,
    constraint: Constraint::Range(16, 100),
};
static PIN_DESC: DataType = t::STRING.constrained(Constraint::Desc);
static PIN_MIN8: DataType = t::STRING.constrained(Constraint::Min(8));

static GET_FIELDS: [Field; 1] = [f(0, "TempAccountIdentifier", &TEMP_ID, "M")];
static GET_RESPONSE_FIELDS: [Field; 1] = [f(0, "SetupPIN", &PIN_DESC, "M")];
static LOGIN_FIELDS: [Field; 3] = [
    f(0, "TempAccountIdentifier", &TEMP_ID, "M"),
    f(1, "SetupPIN", &PIN_MIN8, "M"),
    f(2, "Node", &t::NODE_ID, "O"),
];
static LOGOUT_FIELDS: [Field; 1] = [f(0, "Node", &t::NODE_ID, "O")];

static COMMANDS: [CommandDef; 4] = [
    CommandDef::request(
        cmd::GET_SETUP_PIN,
        "GetSetupPIN",
        Response::Command(cmd::GET_SETUP_PIN_RESPONSE),
        &GET_FIELDS,
        "M",
    )
    .privilege(Privilege::Administer)
    .fabric()
    .timed(),
    CommandDef::response(
        cmd::GET_SETUP_PIN_RESPONSE,
        "GetSetupPINResponse",
        &GET_RESPONSE_FIELDS,
        "M",
    )
    .fabric(),
    CommandDef::request(cmd::LOGIN, "Login", Response::Status, &LOGIN_FIELDS, "M")
        .privilege(Privilege::Administer)
        .fabric()
        .timed(),
    CommandDef::request(cmd::LOGOUT, "Logout", Response::Status, &LOGOUT_FIELDS, "M")
        .fabric()
        .timed(),
];

static LOGGED_OUT_FIELDS: [Field; 1] = [f(0, "Node", &t::NODE_ID, "O")];

static EVENTS: [EventDef; 1] = [EventDef {
    read: Privilege::Administer,
    fabric_sensitive: true,
    ..event_def(
        event::LOGGED_OUT,
        "LoggedOut",
        Priority::Critical,
        &LOGGED_OUT_FIELDS,
        "O",
    )
}];

/// The cluster definition (App 6.2).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Account Login",
    revision: REVISION,
    classification: weft_im::model::cluster::Classification::Application,
    quality: 0,
    features: &[],
    attributes: &[],
    commands: &COMMANDS,
    events: &EVENTS,
};

/// An Account Login cluster's configuration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// Whether the app reports its user logging out (the LoggedOut
    /// event).
    pub logged_out: bool,
}

/// The fields of a GetSetupPINResponse: the Setup PIN, at least 8
/// characters, or `None` when the accounts do not match (sent as an
/// empty string). `None` for a PIN that is too short.
pub fn setup_pin_response(pin: Option<&str>) -> Option<Value> {
    let pin = pin.unwrap_or("");
    if !pin.is_empty() && pin.chars().count() < 8 {
        return None;
    }
    Some(Value::Structure(vec![ctx(0, Value::Utf8(pin.into()))]))
}

/// The distinct requests of one command seen in the last ten minutes.
#[derive(Default, Clone)]
struct Window {
    seen: Vec<(u64, String)>,
}

impl Window {
    /// Whether a request with this key may go on at `now`.
    fn admit(&mut self, key: String, now: u64) -> bool {
        self.seen
            .retain(|(at, _)| now.saturating_sub(*at) < RATE_WINDOW_MS);
        if self.seen.iter().any(|(_, k)| *k == key) {
            return true;
        }
        if self.seen.len() >= RATE_LIMIT {
            return false;
        }
        self.seen.push((now, key));
        true
    }
}

#[derive(Clone)]
pub(crate) struct AccountLogin {
    config: Config,
    get_pin: Window,
    login: Window,
}

impl Part for AccountLogin {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut i = InstanceConfig::default();
        if self.config.logged_out {
            i.events.insert(event::LOGGED_OUT);
        }
        i
    }

    /// Every command is the app's to answer.
    fn defers(&self) -> bool {
        true
    }

    fn invoke(&mut self, command: u32, fields: &Value, call: &Call, _out: &mut Out) -> Invoked {
        let temp = crate::fields::string(fields, 0).unwrap_or("");
        match command {
            cmd::GET_SETUP_PIN => {
                if !self.get_pin.admit(temp.into(), call.now) {
                    return status(Status::FAILURE);
                }
                Invoked::Response(
                    cmd::GET_SETUP_PIN_RESPONSE,
                    Value::Structure(vec![ctx(0, Value::Utf8(String::new()))]),
                )
            }
            cmd::LOGIN => {
                let pin = crate::fields::string(fields, 1).unwrap_or("");
                // A request is the same as another when both its
                // identifier and its PIN are.
                if !self.login.admit(format!("{temp}\u{1F}{pin}"), call.now) {
                    return status(Status::FAILURE);
                }
                status(Status::SUCCESS)
            }
            cmd::LOGOUT => status(Status::SUCCESS),
            _ => status(Status::UNSUPPORTED_COMMAND),
        }
    }

    /// On a following device the command ran on a copy that is put back:
    /// the requests counted for the rate limit stand all the same, as the
    /// limit is on requests received, whatever the app makes of them.
    fn keep_pending(&mut self, ran: &dyn Part) {
        if let Some(r) = ran.as_any().downcast_ref::<Self>() {
            self.get_pin = r.get_pin.clone();
            self.login = r.login.clone();
        }
    }

    fn read(&self, _attribute: u32, _now: u64) -> Result<Value, Status> {
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    }

    fn report(
        &mut self,
        _attribute: u32,
        _value: &Value,
        _now: u64,
        _out: &mut Out,
    ) -> Result<(), Status> {
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    }

    /// LoggedOut: the Node whose user logged out, when the app knows it,
    /// and the fabric it belongs to (FabricIndex, field 0xFE), when the
    /// event is for one fabric only.
    fn occurred(
        &mut self,
        event: u32,
        fields: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        if event != event::LOGGED_OUT || !self.config.logged_out {
            return Err(Status::UNSUPPORTED_EVENT);
        }
        let mut data = Vec::new();
        match crate::fields::get(fields, 0) {
            None => {}
            Some(Value::Unsigned(n)) => data.push(ctx(0, Value::Unsigned(*n))),
            Some(_) => return Err(Status::CONSTRAINT_ERROR),
        }
        match crate::fields::get(fields, 0xFE) {
            None => {}
            Some(Value::Unsigned(n)) if (1..=254).contains(n) => {
                data.push(ctx(0xFE, Value::Unsigned(*n)))
            }
            Some(_) => return Err(Status::CONSTRAINT_ERROR),
        }
        out.events.push((
            ID,
            event::LOGGED_OUT,
            Priority::Critical,
            Value::Structure(data),
        ));
        Ok(())
    }
}

impl super::Device {
    /// With an Account Login cluster (App 6.2), for an endpoint that
    /// stands for a Content App.
    pub fn with_account_login(self, config: Config) -> Self {
        self.with_part(AccountLogin {
            config,
            get_pin: Window::default(),
            login: Window::default(),
        })
    }
}
