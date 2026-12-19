//! The Thread Border Router Management cluster (App 10.3): the datasets
//! of the Thread network a border router (the thing) belongs to, served
//! to administrators over CASE, and set by them.
//!
//! The radio is the application's. A set command goes to it as an
//! [`Effect::ThreadBorderRouter`]; what the radio really runs comes back
//! with [`crate::runtime::Node::report_attribute`]:
//!
//! - InterfaceEnabled: a bool.
//! - ActiveDatasetTimestamp: the active dataset itself, as the raw
//!   MeshCoP TLVs (octets), or null when the router has none. The node
//!   keeps the dataset, serves it to GetActiveDatasetRequest, and shows
//!   its timestamp.
//! - PendingDatasetTimestamp: the pending dataset the same way.
//! - BorderRouterName and BorderAgentID, should the router change them.
//!
//! On a device built with [`super::Device::following_reports`] (what a
//! real border router wants) SetActiveDatasetRequest is answered only
//! once the application completes it
//! ([`crate::runtime::Node::complete_command`]), after the radio joined or
//! formed the network; nothing changes before the radio reports it, and
//! the Breadcrumb the command carries is set only once the application
//! completes it with success. A fail-safe that expires first ends the
//! command with TIMEOUT and tells the radio to drop the dataset
//! ([`Action::Abandon`]). Without it the node takes a set command as
//! done at once.

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, InstanceConfig, Privilege,
    Response, quality,
};
use weft_im::model::types::{Constraint, DataType, Field, t};
use weft_tlv::Value;

use super::thread_dataset::Dataset;
use super::{Call, Effect, Out, Part, ctx, member, status};
use crate::clusters::{f, octstr, string};

/// Cluster ID.
pub const ID: u32 = 0x0452;
/// ClusterRevision (App 10.3.1).
pub const REVISION: u16 = 1;

/// Feature bits (App 10.3.4).
pub mod feature {
    /// PANChange: a configured network can move to a pending dataset.
    pub const PAN_CHANGE: u32 = 1 << 0;
}

/// Attribute IDs (App 10.3.5).
pub mod attr {
    #![allow(missing_docs)]
    pub const BORDER_ROUTER_NAME: u32 = 0x0000;
    pub const BORDER_AGENT_ID: u32 = 0x0001;
    pub const THREAD_VERSION: u32 = 0x0002;
    pub const INTERFACE_ENABLED: u32 = 0x0003;
    pub const ACTIVE_DATASET_TIMESTAMP: u32 = 0x0004;
    pub const PENDING_DATASET_TIMESTAMP: u32 = 0x0005;
}

/// Command IDs (App 10.3.6).
pub mod cmd {
    #![allow(missing_docs)]
    pub const GET_ACTIVE_DATASET_REQUEST: u32 = 0x00;
    pub const GET_PENDING_DATASET_REQUEST: u32 = 0x01;
    pub const DATASET_RESPONSE: u32 = 0x02;
    pub const SET_ACTIVE_DATASET_REQUEST: u32 = 0x03;
    pub const SET_PENDING_DATASET_REQUEST: u32 = 0x04;
}

/// Not an attribute of the cluster: the active dataset as the Thread
/// Network Directory beside it reads it (App 10.4.5.2).
pub(crate) const OWN_NETWORK: u32 = 0xFFFF_0452;
/// Not an attribute either: the pending dataset, for the Thread Network
/// Diagnostics cluster beside it.
pub(crate) const OWN_PENDING: u32 = 0xFFFE_0452;

static FEATURES: [FeatureDef; 1] = [FeatureDef {
    bit: 0,
    code: "PC",
    name: "PANChange",
    conformance: "O",
}];

static NAME_T: DataType = string(63).constrained(Constraint::Range(1, 63));
static AGENT_T: DataType = octstr(Constraint::Exact(16));
static TIMESTAMP_T: DataType = t::UINT64.nullable();
static DATASET_T: DataType = octstr(Constraint::Max(254));

static ATTRIBUTES: [AttributeDef; 6] = [
    AttributeDef::ro(attr::BORDER_ROUTER_NAME, "BorderRouterName", &NAME_T, "M"),
    AttributeDef::ro(attr::BORDER_AGENT_ID, "BorderAgentID", &AGENT_T, "M"),
    AttributeDef::ro(attr::THREAD_VERSION, "ThreadVersion", &t::UINT16, "M").q(quality::FIXED),
    AttributeDef::ro(attr::INTERFACE_ENABLED, "InterfaceEnabled", &t::BOOL, "M")
        .q(quality::NON_VOLATILE),
    AttributeDef::ro(
        attr::ACTIVE_DATASET_TIMESTAMP,
        "ActiveDatasetTimestamp",
        &TIMESTAMP_T,
        "M",
    )
    .q(quality::NON_VOLATILE),
    AttributeDef::ro(
        attr::PENDING_DATASET_TIMESTAMP,
        "PendingDatasetTimestamp",
        &TIMESTAMP_T,
        "M",
    )
    .q(quality::NON_VOLATILE),
];

static DATASET_FIELDS: [Field; 1] = [f(0, "Dataset", &DATASET_T, "M")];
static SET_ACTIVE_FIELDS: [Field; 2] = [
    f(0, "ActiveDataset", &DATASET_T, "M"),
    f(1, "Breadcrumb", &t::UINT64, "O"),
];
static SET_PENDING_FIELDS: [Field; 1] = [f(0, "PendingDataset", &DATASET_T, "M")];

static COMMANDS: [CommandDef; 5] = [
    CommandDef::request(
        cmd::GET_ACTIVE_DATASET_REQUEST,
        "GetActiveDatasetRequest",
        Response::Command(cmd::DATASET_RESPONSE),
        &[],
        "M",
    )
    .privilege(Privilege::Manage),
    CommandDef::request(
        cmd::GET_PENDING_DATASET_REQUEST,
        "GetPendingDatasetRequest",
        Response::Command(cmd::DATASET_RESPONSE),
        &[],
        "M",
    )
    .privilege(Privilege::Manage),
    CommandDef::response(
        cmd::DATASET_RESPONSE,
        "DatasetResponse",
        &DATASET_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::SET_ACTIVE_DATASET_REQUEST,
        "SetActiveDatasetRequest",
        Response::Status,
        &SET_ACTIVE_FIELDS,
        "M",
    )
    .privilege(Privilege::Manage)
    .timed(),
    CommandDef::request(
        cmd::SET_PENDING_DATASET_REQUEST,
        "SetPendingDatasetRequest",
        Response::Status,
        &SET_PENDING_FIELDS,
        "PC",
    )
    .privilege(Privilege::Manage)
    .timed(),
];

/// The cluster definition (App 10.3).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Thread Border Router Management",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// What the radio is to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Form or join the network of this active dataset (raw MeshCoP
    /// TLVs), enable the Thread interface, and border-route when the
    /// infrastructure link is up.
    SetActiveDataset(Vec<u8>),
    /// Take this pending dataset (raw MeshCoP TLVs) and let the Thread
    /// network move to it when its delay ends.
    SetPendingDataset(Vec<u8>),
    /// The fail-safe expired before the active dataset was in place:
    /// stop, and go back to having no active dataset.
    Abandon,
}

/// A Thread Border Router Management cluster's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// PANChange: SetPendingDatasetRequest is supported.
    pub pan_change: bool,
    /// BorderRouterName, 1 to 63 characters: the MeshCoP service name,
    /// such as "ACME Router (74be)._meshcop._udp".
    pub border_router_name: String,
    /// BorderAgentID: the router's 16-byte unique ID.
    pub border_agent_id: [u8; 16],
    /// ThreadVersion: the Version TLV value of the Thread stack (4 for
    /// Thread 1.3.0).
    pub thread_version: u16,
    /// Whether the Thread interface is enabled at start.
    pub interface_enabled: bool,
    /// The active dataset at start (raw MeshCoP TLVs), if any.
    pub active_dataset: Option<Vec<u8>>,
    /// The pending dataset at start, if any.
    pub pending_dataset: Option<Vec<u8>>,
}

/// A SetActiveDatasetRequest the radio is carrying out.
#[derive(Clone)]
struct Activation {
    breadcrumb: Option<u64>,
}

#[derive(Clone)]
pub(crate) struct ThreadBorderRouter {
    pan_change: bool,
    name: String,
    agent_id: [u8; 16],
    version: u16,
    enabled: bool,
    active: Option<Dataset>,
    pending: Option<Dataset>,
    /// Set from the start: a dataset in the configuration that does not
    /// parse.
    bad_config: bool,
    follows: bool,
    activating: Option<Activation>,
    /// The active and the pending dataset the node kept could not be
    /// read back after a restart: until the radio reports them again or
    /// a set command replaces them, asking for them is an internal error.
    unreadable: [bool; 2],
}

fn active_ok(d: &Dataset) -> bool {
    d.complete()
}

fn pending_ok(d: &Dataset) -> bool {
    d.pending()
}

impl ThreadBorderRouter {
    pub(crate) fn new(config: Config) -> Self {
        let parse = |r: &Option<Vec<u8>>, ok: fn(&Dataset) -> bool| match r {
            None => (None, false),
            Some(r) => match Dataset::parse(r).filter(ok) {
                Some(d) => (Some(d), false),
                None => (None, true),
            },
        };
        let (active, bad_a) = parse(&config.active_dataset, active_ok);
        let (pending, bad_p) = parse(&config.pending_dataset, pending_ok);
        Self {
            pan_change: config.pan_change,
            name: config.border_router_name,
            agent_id: config.border_agent_id,
            version: config.thread_version,
            enabled: config.interface_enabled,
            active,
            pending,
            bad_config: bad_a || bad_p,
            follows: false,
            activating: None,
            unreadable: [false; 2],
        }
    }

    fn set_active(&mut self, d: Option<Dataset>, out: &mut Out) {
        self.unreadable[0] = false;
        let before = self.active.as_ref().and_then(Dataset::active_timestamp);
        let after = d.as_ref().and_then(Dataset::active_timestamp);
        if self.active != d {
            self.active = d;
            out.persist = true;
        }
        if before != after || (self.active.is_none()) != (before.is_none()) {
            out.changed.push((ID, attr::ACTIVE_DATASET_TIMESTAMP));
        }
    }

    fn set_pending(&mut self, d: Option<Dataset>, out: &mut Out) {
        self.unreadable[1] = false;
        let before = self.pending.as_ref().and_then(Dataset::pending_timestamp);
        let had = self.pending.is_some();
        if self.pending != d {
            self.pending = d;
            out.persist = true;
        }
        let after = self.pending.as_ref().and_then(Dataset::pending_timestamp);
        if before != after || had != self.pending.is_some() {
            out.changed.push((ID, attr::PENDING_DATASET_TIMESTAMP));
        }
    }

    fn set_enabled(&mut self, on: bool, out: &mut Out) {
        if self.enabled != on {
            self.enabled = on;
            out.changed.push((ID, attr::INTERFACE_ENABLED));
            out.persist = true;
        }
    }

    fn dataset_response(d: Option<&Dataset>) -> Invoked {
        let raw = d.map(|d| d.raw().to_vec()).unwrap_or_default();
        Invoked::Response(
            cmd::DATASET_RESPONSE,
            Value::Structure(vec![ctx(0, Value::Bytes(raw))]),
        )
    }

    fn set_active_request(&mut self, fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        if call.completing {
            // The radio has the network: the command's Breadcrumb is set
            // now. What the radio runs comes from its reports.
            if let Some(a) = self.activating.take() {
                out.breadcrumb = a.breadcrumb;
            }
            return status(Status::SUCCESS);
        }
        if call.writer.is_none() {
            return status(Status::UNSUPPORTED_ACCESS);
        }
        // The fail-safe context has to be the requester's fabric's.
        if call.fail_safe.is_none() || call.fail_safe != call.fabric {
            return status(Status::FAILSAFE_REQUIRED);
        }
        let Some(Value::Bytes(raw)) = member(fields, 0) else {
            return status(Status::INVALID_COMMAND);
        };
        let Some(d) = Dataset::parse(raw).filter(active_ok) else {
            return status(Status::INVALID_COMMAND);
        };
        if self.active.is_some() {
            return status(Status::INVALID_IN_STATE);
        }
        if self.activating.is_some() {
            return status(Status::BUSY);
        }
        let breadcrumb = member(fields, 1).and_then(super::uint);
        out.effects
            .push(Effect::ThreadBorderRouter(Action::SetActiveDataset(
                raw.clone(),
            )));
        if self.follows {
            // The answer waits for the radio; the state for its reports.
            self.activating = Some(Activation { breadcrumb });
        } else {
            self.set_active(Some(d), out);
            self.set_enabled(true, out);
            out.breadcrumb = breadcrumb;
        }
        status(Status::SUCCESS)
    }

    fn set_pending_request(&mut self, fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        if !self.pan_change {
            return status(Status::UNSUPPORTED_COMMAND);
        }
        if call.writer.is_none() {
            return status(Status::UNSUPPORTED_ACCESS);
        }
        let Some(Value::Bytes(raw)) = member(fields, 0) else {
            return status(Status::INVALID_COMMAND);
        };
        let Some(d) = Dataset::parse(raw).filter(pending_ok) else {
            return status(Status::INVALID_COMMAND);
        };
        out.effects
            .push(Effect::ThreadBorderRouter(Action::SetPendingDataset(
                raw.clone(),
            )));
        if !self.follows {
            self.set_pending(Some(d), out);
        }
        status(Status::SUCCESS)
    }
}

impl Part for ThreadBorderRouter {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        InstanceConfig {
            feature_map: if self.pan_change {
                feature::PAN_CHANGE
            } else {
                0
            },
            ..Default::default()
        }
    }

    fn check(&self) -> Result<(), ()> {
        let name = (1..=63).contains(&self.name.len());
        if name && !self.bad_config {
            Ok(())
        } else {
            Err(())
        }
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        Ok(match attribute {
            attr::BORDER_ROUTER_NAME => Value::Utf8(self.name.clone()),
            attr::BORDER_AGENT_ID => Value::Bytes(self.agent_id.to_vec()),
            attr::THREAD_VERSION => Value::Unsigned(self.version.into()),
            attr::INTERFACE_ENABLED => Value::Bool(self.enabled),
            attr::ACTIVE_DATASET_TIMESTAMP => {
                super::opt_u(self.active.as_ref().and_then(Dataset::active_timestamp))
            }
            attr::PENDING_DATASET_TIMESTAMP => {
                super::opt_u(self.pending.as_ref().and_then(Dataset::pending_timestamp))
            }
            OWN_NETWORK => self
                .active
                .as_ref()
                .map_or(Value::Null, |d| Value::Bytes(d.raw().to_vec())),
            OWN_PENDING => self
                .pending
                .as_ref()
                .map_or(Value::Null, |d| Value::Bytes(d.raw().to_vec())),
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    fn invoke(&mut self, command: u32, fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        match command {
            cmd::GET_ACTIVE_DATASET_REQUEST | cmd::GET_PENDING_DATASET_REQUEST => {
                if call.writer.is_none() {
                    return status(Status::UNSUPPORTED_ACCESS);
                }
                let which = usize::from(command == cmd::GET_PENDING_DATASET_REQUEST);
                // App 10.3.6.1, 10.3.6.2: a dataset the node lost is an
                // internal error, not an empty answer.
                if self.unreadable[which] {
                    return status(Status::FAILURE);
                }
                let d = if which == 0 {
                    self.active.as_ref()
                } else {
                    self.pending.as_ref()
                };
                Self::dataset_response(d)
            }
            cmd::SET_ACTIVE_DATASET_REQUEST => self.set_active_request(fields, call, out),
            cmd::SET_PENDING_DATASET_REQUEST => self.set_pending_request(fields, call, out),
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
        match (attribute, value) {
            (attr::INTERFACE_ENABLED, Value::Bool(b)) => self.set_enabled(*b, out),
            (attr::ACTIVE_DATASET_TIMESTAMP, Value::Null) => self.set_active(None, out),
            (attr::ACTIVE_DATASET_TIMESTAMP, Value::Bytes(raw)) => {
                let d = Dataset::parse(raw)
                    .filter(active_ok)
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                self.set_active(Some(d), out);
            }
            (attr::PENDING_DATASET_TIMESTAMP, Value::Null) => self.set_pending(None, out),
            (attr::PENDING_DATASET_TIMESTAMP, Value::Bytes(raw)) => {
                let d = Dataset::parse(raw)
                    .filter(pending_ok)
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                self.set_pending(Some(d), out);
            }
            (attr::BORDER_ROUTER_NAME, Value::Utf8(s)) => {
                if !(1..=63).contains(&s.len()) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                if self.name != *s {
                    self.name = s.clone();
                    out.changed.push((ID, attr::BORDER_ROUTER_NAME));
                }
            }
            (attr::BORDER_AGENT_ID, Value::Bytes(b)) => {
                let id =
                    <[u8; 16]>::try_from(b.as_slice()).map_err(|_| Status::CONSTRAINT_ERROR)?;
                if self.agent_id != id {
                    self.agent_id = id;
                    out.changed.push((ID, attr::BORDER_AGENT_ID));
                }
            }
            (attr::THREAD_VERSION, _) => return Err(Status::UNSUPPORTED_WRITE),
            (
                attr::INTERFACE_ENABLED
                | attr::ACTIVE_DATASET_TIMESTAMP
                | attr::PENDING_DATASET_TIMESTAMP
                | attr::BORDER_ROUTER_NAME
                | attr::BORDER_AGENT_ID,
                _,
            ) => return Err(Status::CONSTRAINT_ERROR),
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
        Ok(())
    }

    fn follow_reports(&mut self) {
        self.follows = true;
    }

    fn keeps(&self, command: u32) -> bool {
        // The Breadcrumb of a SetActiveDatasetRequest is the node's own
        // (General Commissioning), set once the radio has the network.
        command == cmd::SET_ACTIVE_DATASET_REQUEST
    }

    fn keep_pending(&mut self, ran: &dyn Part) {
        // The activation the command started is not seen by clients, but
        // makes later requests BUSY and ends with the fail-safe.
        if let Some(r) = ran.as_any().downcast_ref::<Self>() {
            self.activating = r.activating.clone();
        }
    }

    fn command_failed(&mut self, command: u32, _now: u64, _out: &mut Out) {
        if command == cmd::SET_ACTIVE_DATASET_REQUEST {
            self.activating = None;
        }
    }

    fn fail_safe_expired(&mut self, _now: u64, out: &mut Out) -> Option<u32> {
        self.activating.take().map(|_| {
            out.effects
                .push(Effect::ThreadBorderRouter(Action::Abandon));
            cmd::SET_ACTIVE_DATASET_REQUEST
        })
    }

    fn save(&self) -> Option<Value> {
        let raw = |d: &Option<Dataset>| {
            d.as_ref()
                .map_or(Value::Null, |d| Value::Bytes(d.raw().to_vec()))
        };
        Some(Value::Structure(vec![
            ctx(0, Value::Bool(self.enabled)),
            ctx(1, raw(&self.active)),
            ctx(2, raw(&self.pending)),
        ]))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        if let Some(Value::Bool(b)) = member(saved, 0) {
            self.enabled = *b;
        }
        // Some(None) for a dataset kept that no longer reads.
        let get = |i, ok: fn(&Dataset) -> bool| match member(saved, i) {
            Some(Value::Null) => Some(Some(None)),
            Some(Value::Bytes(r)) => Some(Dataset::parse(r).filter(ok).map(Some)),
            _ => None,
        };
        for (i, ok, slot) in [
            (1, active_ok as fn(&Dataset) -> bool, &mut self.active),
            (2, pending_ok, &mut self.pending),
        ] {
            match get(i, ok) {
                Some(Some(d)) => *slot = d,
                Some(None) => {
                    *slot = None;
                    self.unreadable[usize::from(i) - 1] = true;
                }
                None => {}
            }
        }
        Ok(())
    }
}

impl super::Device {
    /// With a Thread Border Router Management cluster (App 10.3). A name
    /// of the wrong length, or a dataset in the configuration that is
    /// not sound (an active one lacking a sub-TLV a network needs, a
    /// pending one without its timestamp and delay), fails the build.
    pub fn with_thread_border_router_management(self, config: Config) -> Self {
        self.with_part(ThreadBorderRouter::new(config))
    }
}
