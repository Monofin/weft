//! The Commissioner Control cluster (11.26): clients ask the node to
//! commission a device onto the node's fabric, as in the reverse step of
//! Fabric Synchronization (12.6.8.4).
//!
//! The node keeps the protocol: who asked for what, which requests are
//! approved, and the commissioning window parameters it hands back in
//! ReverseOpenCommissioningWindow. Approving a request (with the user's
//! say, if the product asks) and commissioning the device once its window
//! is open are the application's: it takes [`CommissionerRequest`]s with
//! [`crate::runtime::Node::take_commissioner_requests`] and answers an
//! approval with [`crate::runtime::Node::commissioning_approval`].

use std::collections::BTreeSet;

use weft_crypto::PbkdfParams;
use weft_crypto::spake2p::VerifierValues;
use weft_im::acl::AuthMode;
use weft_im::engine::model::{Cluster, ClusterServer, Invoked, Request};
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, ConfigError, EventDef, InstanceConfig,
    Privilege, Response,
};
use weft_im::model::types::{Bit, Constraint, DataType, Field, Kind, t};
use weft_im::{Status, StatusIB};
use weft_onboarding::{Discriminator, Passcode};
use weft_tlv::{Element, Tag, Value};

use super::{Shared, f, lock};
use crate::fields;

/// Cluster ID.
pub const ID: u32 = 0x0751;
/// ClusterRevision: the highest of 11.26.1.
pub const REVISION: u16 = 1;

/// SupportedDeviceCategoryBitmap (11.26.4.1).
pub mod category {
    /// FabricSynchronization: Aggregators that support Fabric
    /// Synchronization may be commissioned.
    pub const FABRIC_SYNCHRONIZATION: u32 = 1 << 0;
}

/// Attribute IDs (11.26.5).
pub mod attr {
    /// SupportedDeviceCategories.
    pub const SUPPORTED_DEVICE_CATEGORIES: u32 = 0x0000;
}

/// Command IDs (11.26.6).
pub mod cmd {
    /// RequestCommissioningApproval.
    pub const REQUEST_COMMISSIONING_APPROVAL: u32 = 0x00;
    /// CommissionNode.
    pub const COMMISSION_NODE: u32 = 0x01;
    /// ReverseOpenCommissioningWindow.
    pub const REVERSE_OPEN_COMMISSIONING_WINDOW: u32 = 0x02;
}

/// Event IDs (11.26.7).
pub mod event {
    /// CommissioningRequestResult.
    pub const COMMISSIONING_REQUEST_RESULT: u32 = 0x00;
}

static CATEGORY_BITS: [Bit; 1] = [Bit {
    bit: 0,
    width: 1,
    name: "FabricSynchronization",
    conformance: "O",
}];
static CATEGORIES: DataType = DataType {
    kind: Kind::Bitmap {
        bytes: 4,
        bits: &CATEGORY_BITS,
    },
    nullable: false,
    constraint: Constraint::All,
};

static ATTRIBUTES: [AttributeDef; 1] = [AttributeDef::ro(
    attr::SUPPORTED_DEVICE_CATEGORIES,
    "SupportedDeviceCategories",
    &CATEGORIES,
    "M",
)
.access(Some(Privilege::Manage), None)];

static LABEL: DataType = super::string(64);
static APPROVAL_FIELDS: [Field; 4] = [
    f(0, "RequestID", &t::UINT64, "M"),
    f(1, "VendorID", &t::VENDOR_ID, "M"),
    f(2, "ProductID", &t::UINT16, "M"),
    f(3, "Label", &LABEL, "O"),
];
static RESPONSE_TIMEOUT: DataType = t::UINT16.constrained(Constraint::Range(30, 120));
static COMMISSION_FIELDS: [Field; 2] = [
    f(0, "RequestID", &t::UINT64, "M"),
    f(1, "ResponseTimeoutSeconds", &RESPONSE_TIMEOUT, "M"),
];
static TIMEOUT: DataType = t::UINT16.constrained(Constraint::Desc);
static VERIFIER: DataType = super::octstr(Constraint::Exact(97));
static DISCRIMINATOR: DataType = t::UINT16.constrained(Constraint::Max(4095));
static ITERATIONS: DataType = t::UINT32.constrained(Constraint::Range(1000, 100_000));
static SALT: DataType = super::octstr(Constraint::Range(16, 32));
static WINDOW_FIELDS: [Field; 5] = [
    f(0, "CommissioningTimeout", &TIMEOUT, "M"),
    f(1, "PAKEPasscodeVerifier", &VERIFIER, "M"),
    f(2, "Discriminator", &DISCRIMINATOR, "M"),
    f(3, "Iterations", &ITERATIONS, "M"),
    f(4, "Salt", &SALT, "M"),
];

static COMMANDS: [CommandDef; 3] = [
    CommandDef::request(
        cmd::REQUEST_COMMISSIONING_APPROVAL,
        "RequestCommissioningApproval",
        Response::Status,
        &APPROVAL_FIELDS,
        "M",
    )
    .privilege(Privilege::Manage),
    CommandDef::request(
        cmd::COMMISSION_NODE,
        "CommissionNode",
        Response::Command(cmd::REVERSE_OPEN_COMMISSIONING_WINDOW),
        &COMMISSION_FIELDS,
        "M",
    )
    .privilege(Privilege::Manage),
    CommandDef::response(
        cmd::REVERSE_OPEN_COMMISSIONING_WINDOW,
        "ReverseOpenCommissioningWindow",
        &WINDOW_FIELDS,
        "M",
    ),
];

static RESULT_FIELDS: [Field; 3] = [
    f(0, "RequestID", &t::UINT64, "M"),
    f(1, "ClientNodeID", &t::NODE_ID, "M"),
    f(2, "StatusCode", &t::STATUS, "M"),
];
static EVENTS: [EventDef; 1] = [EventDef {
    id: event::COMMISSIONING_REQUEST_RESULT,
    name: "CommissioningRequestResult",
    priority: Priority::Info,
    read: Privilege::Manage,
    fabric_sensitive: true,
    fields: &RESULT_FIELDS,
    conformance: "M",
}];

/// The cluster definition (11.26).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "CommissionerControl",
    revision: REVISION,
    classification: Classification::Utility,
    quality: 0,
    features: &[],
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

/// How the node answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// SupportedDeviceCategories: the [`category`] bits of the devices the
    /// application can commission.
    pub categories: u32,
    /// The CommissioningTimeout of the windows it asks for, in seconds:
    /// what OpenCommissioningWindow accepts (11.19.8.1), 180 to 900.
    pub window_timeout_s: u16,
    /// The PBKDF iterations of the window's verifier, 1000 to 100000.
    pub iterations: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            categories: category::FABRIC_SYNCHRONIZATION,
            window_timeout_s: 180,
            iterations: 10_000,
        }
    }
}

/// Who asked, and for which request (11.26.6.1, 11.26.7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RequestKey {
    /// The client's fabric.
    pub fabric: u8,
    /// The client's Node ID.
    pub client_node: u64,
    /// Its RequestID.
    pub request_id: u64,
}

/// The device a client wants commissioned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wanted {
    /// The VendorID of its Device Attestation Certificate.
    pub vendor_id: u16,
    /// Its ProductID.
    pub product_id: u16,
    /// A name for it, for the user.
    pub label: Option<String>,
}

/// What the application is asked to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommissionerRequest {
    /// Decide whether to commission the device, asking the user if it
    /// chooses, and answer with
    /// [`crate::runtime::Node::commissioning_approval`].
    Approve {
        /// The request.
        key: RequestKey,
        /// The device.
        wanted: Wanted,
    },
    /// The client is opening a commissioning window on the device with
    /// these parameters: commission it within `window_timeout_s`. The
    /// device's VendorID and ProductID, as attested, must be `wanted`'s;
    /// otherwise commissioning is not to be completed (11.26.6.8).
    Commission {
        /// The request.
        key: RequestKey,
        /// The device.
        wanted: Wanted,
        /// The passcode of the window.
        passcode: u32,
        /// Its discriminator.
        discriminator: u16,
        /// Its PBKDF parameters.
        pbkdf: PbkdfParams,
        /// How long the window stays open, in seconds.
        window_timeout_s: u16,
        /// How long the client waits for the response, in seconds.
        response_timeout_s: u16,
    },
}

/// The application's answer to an approval request (11.26.7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Approval {
    /// Ready to commission the device.
    Approved,
    /// The user did not act in time.
    TimedOut,
    /// Refused, or failed otherwise.
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// With the application.
    Pending,
    /// Approved, and CommissionNode not yet answered. A request refused,
    /// timed out, or answered with a window is no longer kept.
    Approved,
}

#[derive(Clone, Debug)]
struct Entry {
    key: RequestKey,
    wanted: Wanted,
    state: State,
}

/// The server.
pub struct CommissionerControl {
    core: Shared,
    config: Config,
    entries: Vec<Entry>,
    requests: Vec<CommissionerRequest>,
}

/// The cluster.
pub fn cluster(core: Shared, config: Config) -> Result<Cluster, ConfigError> {
    if config.categories & !category::FABRIC_SYNCHRONIZATION != 0
        || !(180..=900).contains(&config.window_timeout_s)
        || !(1000..=100_000).contains(&config.iterations)
    {
        return Err(ConfigError::Disallowed(
            "Commissioner Control configuration out of range".into(),
        ));
    }
    super::cluster(
        &DEF,
        &InstanceConfig {
            events: BTreeSet::from([event::COMMISSIONING_REQUEST_RESULT]),
            ..Default::default()
        },
        CommissionerControl {
            core,
            config,
            entries: Vec::new(),
            requests: Vec::new(),
        },
    )
}

/// The data of CommissioningRequestResult, with the fabric it is
/// associated with.
pub fn result_event(key: RequestKey, approval: Approval) -> Value {
    let status = match approval {
        Approval::Approved => Status::SUCCESS,
        Approval::TimedOut => Status::TIMEOUT,
        Approval::Failed => Status::FAILURE,
    };
    Value::Structure(vec![
        Element::new(Tag::Context(0), Value::Unsigned(key.request_id)),
        Element::new(Tag::Context(1), Value::Unsigned(key.client_node)),
        Element::new(Tag::Context(2), Value::Unsigned(status.0.into())),
        Element::new(Tag::Context(0xFE), Value::Unsigned(key.fabric.into())),
    ])
}

fn status(s: Status) -> Invoked {
    Invoked::Status(StatusIB::new(s))
}

impl CommissionerControl {
    /// Takes what the application is asked to do.
    pub fn take_requests(&mut self) -> Vec<CommissionerRequest> {
        std::mem::take(&mut self.requests)
    }

    /// The application's answer to a pending approval; `false` when none
    /// is pending for `key`.
    pub fn approve(&mut self, key: RequestKey, approval: Approval) -> bool {
        let Some(e) = self
            .entries
            .iter_mut()
            .find(|e| e.key == key && e.state == State::Pending)
        else {
            return false;
        };
        if approval == Approval::Approved {
            e.state = State::Approved;
        } else {
            // Nothing more can come of a refused request: forget it.
            self.entries.retain(|e| e.key != key);
        }
        true
    }

    /// The requester of a command: its fabric and Node ID over CASE.
    fn requester(req: &Request<'_>) -> Option<(u8, u64)> {
        let fabric = req.accessing().fabric()?;
        (req.isd.auth_mode == Some(AuthMode::Case))
            .then(|| req.isd.subjects.first().copied())
            .flatten()
            .map(|n| (fabric, n))
    }

    fn request_approval(&mut self, req: &Request<'_>, fv: &Value) -> Invoked {
        let Some((fabric, client_node)) = Self::requester(req) else {
            return status(Status::UNSUPPORTED_ACCESS);
        };
        let (Some(request_id), Some(vendor_id), Some(product_id)) = (
            fields::uint(fv, 0),
            fields::uint(fv, 1).and_then(|v| u16::try_from(v).ok()),
            fields::uint(fv, 2).and_then(|v| u16::try_from(v).ok()),
        ) else {
            return status(Status::INVALID_COMMAND);
        };
        let key = RequestKey {
            fabric,
            client_node,
            request_id,
        };
        // 11.26.6.1: the same request again, while the first is still
        // being decided or waits for CommissionNode.
        if self.entries.iter().any(|e| e.key == key) {
            return status(Status::FAILURE);
        }
        let wanted = Wanted {
            vendor_id,
            product_id,
            label: fields::string(fv, 3).map(String::from),
        };
        self.entries.push(Entry {
            key,
            wanted: wanted.clone(),
            state: State::Pending,
        });
        self.requests
            .push(CommissionerRequest::Approve { key, wanted });
        status(Status::SUCCESS)
    }

    fn commission_node(&mut self, req: &Request<'_>, fv: &Value) -> Invoked {
        let Some((fabric, client_node)) = Self::requester(req) else {
            return status(Status::UNSUPPORTED_ACCESS);
        };
        let (Some(request_id), Some(response_timeout_s)) = (
            fields::uint(fv, 0),
            fields::uint(fv, 1).and_then(|v| u16::try_from(v).ok()),
        ) else {
            return status(Status::INVALID_COMMAND);
        };
        let key = RequestKey {
            fabric,
            client_node,
            request_id,
        };
        // 11.26.6.5: only an approved request of this client on this
        // fabric, and only once.
        let Some(e) = self
            .entries
            .iter()
            .find(|e| e.key == key && e.state == State::Approved)
        else {
            return status(Status::FAILURE);
        };
        let (passcode, discriminator, salt) = {
            let mut c = lock(&self.core);
            let d = c.drbg();
            let passcode = Passcode::generate(d).value();
            let discriminator = Discriminator::random(d).value();
            let mut salt = vec![0u8; 32];
            d.generate(&mut salt, &[]);
            (passcode, discriminator, salt)
        };
        let pbkdf = PbkdfParams {
            iterations: self.config.iterations,
            salt,
        };
        let Ok(verifier) = VerifierValues::derive(passcode, &pbkdf) else {
            return status(Status::FAILURE);
        };
        let wanted = e.wanted.clone();
        // Answered once: the request is spent (11.26.6.5).
        self.entries.retain(|e| e.key != key);
        let fields = Value::Structure(vec![
            Element::new(
                Tag::Context(0),
                Value::Unsigned(self.config.window_timeout_s.into()),
            ),
            Element::new(Tag::Context(1), Value::Bytes(verifier.to_bytes().to_vec())),
            Element::new(Tag::Context(2), Value::Unsigned(discriminator.into())),
            Element::new(Tag::Context(3), Value::Unsigned(pbkdf.iterations.into())),
            Element::new(Tag::Context(4), Value::Bytes(pbkdf.salt.clone())),
        ]);
        self.requests.push(CommissionerRequest::Commission {
            key,
            wanted,
            passcode,
            discriminator,
            pbkdf,
            window_timeout_s: self.config.window_timeout_s,
            response_timeout_s,
        });
        Invoked::Response(cmd::REVERSE_OPEN_COMMISSIONING_WINDOW, fields)
    }
}

impl ClusterServer for CommissionerControl {
    fn read(&self, _req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        match attribute {
            attr::SUPPORTED_DEVICE_CATEGORIES => Ok(Value::Unsigned(self.config.categories.into())),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn invoke(&mut self, req: &mut Request<'_>, command: u32, fields: &Value) -> Invoked {
        match command {
            cmd::REQUEST_COMMISSIONING_APPROVAL => self.request_approval(req, fields),
            cmd::COMMISSION_NODE => self.commission_node(req, fields),
            _ => status(Status::UNSUPPORTED_COMMAND),
        }
    }

    fn remove_fabric(&mut self, fabric: u8) -> Vec<u32> {
        self.entries.retain(|e| e.key.fabric != fabric);
        Vec::new()
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
        Some(self)
    }
}
