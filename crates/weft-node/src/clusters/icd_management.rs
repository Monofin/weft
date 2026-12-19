//! The ICD Management cluster (Core 9.16) on the root endpoint of a node
//! configured as an Intermittently Connected Device. The state it shows
//! and changes is the node core's [`crate::icd::Icd`].
//!
//! The deprecated Key field of MonitoringRegistrationStruct is left out.

use weft_im::engine::model::{ClusterServer, Invoked, Request};
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, Privilege, Response, quality,
};
use weft_im::model::fabric::FABRIC_INDEX_TAG;
use weft_im::model::types::{Bit, Constraint, DataType, Field, Kind, StructDef, t};
use weft_im::{Status, StatusIB};
use weft_tlv::{Element, Tag, Value};

use super::{Shared, ev, f, flush, lock};
use crate::fields;
use crate::icd::{ClientType, OperatingMode};

/// Cluster ID.
pub const ID: u32 = 0x0046;
/// ClusterRevision: the highest of 9.16.1.
pub const REVISION: u16 = 3;

/// Feature bits (9.16.4).
pub mod feature {
    /// CheckInProtocolSupport.
    pub const CHECK_IN_PROTOCOL_SUPPORT: u32 = 1 << 0;
    /// UserActiveModeTrigger.
    pub const USER_ACTIVE_MODE_TRIGGER: u32 = 1 << 1;
    /// LongIdleTimeSupport.
    pub const LONG_IDLE_TIME_SUPPORT: u32 = 1 << 2;
    /// DynamicSitLitSupport.
    pub const DYNAMIC_SIT_LIT_SUPPORT: u32 = 1 << 3;
}

/// Attribute IDs (9.16.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const IDLE_MODE_DURATION: u32 = 0x0000;
    pub const ACTIVE_MODE_DURATION: u32 = 0x0001;
    pub const ACTIVE_MODE_THRESHOLD: u32 = 0x0002;
    pub const REGISTERED_CLIENTS: u32 = 0x0003;
    pub const ICD_COUNTER: u32 = 0x0004;
    pub const CLIENTS_SUPPORTED_PER_FABRIC: u32 = 0x0005;
    pub const USER_ACTIVE_MODE_TRIGGER_HINT: u32 = 0x0006;
    pub const USER_ACTIVE_MODE_TRIGGER_INSTRUCTION: u32 = 0x0007;
    pub const OPERATING_MODE: u32 = 0x0008;
    pub const MAXIMUM_CHECK_IN_BACKOFF: u32 = 0x0009;
}

/// Command IDs (9.16.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const REGISTER_CLIENT: u32 = 0x00;
    pub const REGISTER_CLIENT_RESPONSE: u32 = 0x01;
    pub const UNREGISTER_CLIENT: u32 = 0x02;
    pub const STAY_ACTIVE_REQUEST: u32 = 0x03;
    pub const STAY_ACTIVE_RESPONSE: u32 = 0x04;
}

static FEATURES: [FeatureDef; 4] = [
    FeatureDef {
        bit: 0,
        code: "CIP",
        name: "CheckInProtocolSupport",
        conformance: "LITS, O",
    },
    FeatureDef {
        bit: 1,
        code: "UAT",
        name: "UserActiveModeTrigger",
        conformance: "LITS, O",
    },
    FeatureDef {
        bit: 2,
        code: "LITS",
        name: "LongIdleTimeSupport",
        conformance: "O",
    },
    FeatureDef {
        bit: 3,
        code: "DSLS",
        name: "DynamicSitLitSupport",
        conformance: "[LITS]",
    },
];

const fn bit(bit: u8, name: &'static str) -> Bit {
    Bit {
        bit,
        width: 1,
        name,
        conformance: "M",
    }
}

static TRIGGER_BITS: [Bit; 17] = [
    bit(0, "PowerCycle"),
    bit(1, "SettingsMenu"),
    bit(2, "CustomInstruction"),
    bit(3, "DeviceManual"),
    bit(4, "ActuateSensor"),
    bit(5, "ActuateSensorSeconds"),
    bit(6, "ActuateSensorTimes"),
    bit(7, "ActuateSensorLightsBlink"),
    bit(8, "ResetButton"),
    bit(9, "ResetButtonLightsBlink"),
    bit(10, "ResetButtonSeconds"),
    bit(11, "ResetButtonTimes"),
    bit(12, "SetupButton"),
    bit(13, "SetupButtonSeconds"),
    bit(14, "SetupButtonLightsBlink"),
    bit(15, "SetupButtonTimes"),
    bit(16, "AppDefinedButton"),
];
static TRIGGER_MAP: DataType = DataType {
    kind: Kind::Bitmap {
        bytes: 4,
        bits: &TRIGGER_BITS,
    },
    nullable: false,
    constraint: Constraint::Desc,
};

static CLIENT_TYPES: [weft_im::model::types::EnumValue; 2] =
    [ev(0, "Permanent", "M"), ev(1, "Ephemeral", "M")];
static CLIENT_TYPE: DataType = super::enum8(&CLIENT_TYPES);
static OPERATING_MODES: [weft_im::model::types::EnumValue; 2] =
    [ev(0, "SIT", "M"), ev(1, "LIT", "M")];
static OPERATING_MODE: DataType = super::enum8(&OPERATING_MODES);

static NODE: DataType = t::NODE_ID;
static SUBJECT: DataType = t::SUBJECT_ID;
static U16: DataType = t::UINT16;
static U32: DataType = t::UINT32;
static U16_MIN1: DataType = t::UINT16.constrained(Constraint::Min(1));
static IMD: DataType = t::UINT32.constrained(Constraint::Range(1, 64800));
static MCB: DataType = t::UINT32.constrained(Constraint::Desc);
static INSTRUCTION: DataType = super::string(128);
static KEY: DataType = super::octstr(Constraint::Exact(16));
// A verification key of the wrong length is a FAILURE of the procedure
// (9.16.7.1 step 3a), not a constraint error, so the server checks it.
static VERIFICATION_KEY: DataType = super::octstr(Constraint::All);

const fn sensitive(id: u32, name: &'static str, ty: &'static DataType) -> Field {
    Field {
        id,
        name,
        ty,
        conformance: "M",
        fabric_sensitive: true,
    }
}

static REGISTRATION_FIELDS: [Field; 3] = [
    sensitive(1, "CheckInNodeID", &NODE),
    sensitive(2, "MonitoredSubject", &SUBJECT),
    sensitive(4, "ClientType", &CLIENT_TYPE),
];
/// MonitoringRegistrationStruct (9.16.5.3), without the deprecated Key.
pub static REGISTRATION_STRUCT: StructDef = StructDef {
    name: "MonitoringRegistrationStruct",
    fields: &REGISTRATION_FIELDS,
    fabric_scoped: true,
};
static REGISTRATION: DataType = DataType {
    kind: Kind::Struct(&REGISTRATION_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static REGISTRATIONS: DataType = DataType {
    kind: Kind::List(&REGISTRATION),
    nullable: false,
    constraint: Constraint::Desc,
};

const A: Privilege = Privilege::Administer;
const F: u16 = quality::FIXED;

static ATTRIBUTES: [AttributeDef; 10] = [
    AttributeDef::ro(attr::IDLE_MODE_DURATION, "IdleModeDuration", &IMD, "M").q(F),
    AttributeDef::ro(attr::ACTIVE_MODE_DURATION, "ActiveModeDuration", &U32, "M").q(F),
    AttributeDef::ro(
        attr::ACTIVE_MODE_THRESHOLD,
        "ActiveModeThreshold",
        &U16,
        "M",
    )
    .q(F),
    AttributeDef::ro(
        attr::REGISTERED_CLIENTS,
        "RegisteredClients",
        &REGISTRATIONS,
        "CIP",
    )
    .access(Some(A), None)
    .fabric(false)
    .q(quality::NON_VOLATILE),
    AttributeDef::ro(attr::ICD_COUNTER, "ICDCounter", &U32, "CIP")
        .access(Some(A), None)
        .q(quality::CHANGES_OMITTED | quality::NON_VOLATILE),
    AttributeDef::ro(
        attr::CLIENTS_SUPPORTED_PER_FABRIC,
        "ClientsSupportedPerFabric",
        &U16_MIN1,
        "CIP",
    )
    .q(F),
    AttributeDef::ro(
        attr::USER_ACTIVE_MODE_TRIGGER_HINT,
        "UserActiveModeTriggerHint",
        &TRIGGER_MAP,
        "UAT",
    )
    .q(F),
    AttributeDef::ro(
        attr::USER_ACTIVE_MODE_TRIGGER_INSTRUCTION,
        "UserActiveModeTriggerInstruction",
        &INSTRUCTION,
        "[UAT]",
    )
    .q(F),
    AttributeDef::ro(
        attr::OPERATING_MODE,
        "OperatingMode",
        &OPERATING_MODE,
        "LITS",
    ),
    AttributeDef::ro(
        attr::MAXIMUM_CHECK_IN_BACKOFF,
        "MaximumCheckInBackoff",
        &MCB,
        "CIP",
    )
    .q(F),
];

static REGISTER_FIELDS: [Field; 5] = [
    f(0, "CheckInNodeID", &NODE, "M"),
    f(1, "MonitoredSubject", &SUBJECT, "M"),
    f(2, "Key", &KEY, "M"),
    f(3, "VerificationKey", &VERIFICATION_KEY, "O"),
    f(4, "ClientType", &CLIENT_TYPE, "M"),
];
static REGISTER_RESPONSE_FIELDS: [Field; 1] = [f(0, "ICDCounter", &U32, "M")];
static UNREGISTER_FIELDS: [Field; 2] = [
    f(0, "CheckInNodeID", &NODE, "M"),
    f(1, "VerificationKey", &VERIFICATION_KEY, "O"),
];
static STAY_ACTIVE_FIELDS: [Field; 1] = [f(0, "StayActiveDuration", &U32, "M")];
static STAY_ACTIVE_RESPONSE_FIELDS: [Field; 1] = [f(0, "PromisedActiveDuration", &U32, "M")];

static COMMANDS: [CommandDef; 5] = [
    CommandDef::request(
        cmd::REGISTER_CLIENT,
        "RegisterClient",
        Response::Command(cmd::REGISTER_CLIENT_RESPONSE),
        &REGISTER_FIELDS,
        "CIP",
    )
    .privilege(Privilege::Manage)
    .fabric(),
    CommandDef::response(
        cmd::REGISTER_CLIENT_RESPONSE,
        "RegisterClientResponse",
        &REGISTER_RESPONSE_FIELDS,
        "CIP",
    ),
    CommandDef::request(
        cmd::UNREGISTER_CLIENT,
        "UnregisterClient",
        Response::Status,
        &UNREGISTER_FIELDS,
        "CIP",
    )
    .privilege(Privilege::Manage)
    .fabric(),
    CommandDef::request(
        cmd::STAY_ACTIVE_REQUEST,
        "StayActiveRequest",
        Response::Command(cmd::STAY_ACTIVE_RESPONSE),
        &STAY_ACTIVE_FIELDS,
        "LITS, O",
    ),
    CommandDef::response(
        cmd::STAY_ACTIVE_RESPONSE,
        "StayActiveResponse",
        &STAY_ACTIVE_RESPONSE_FIELDS,
        "LITS, O",
    ),
];

/// The cluster definition (9.16).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "ICDManagement",
    revision: REVISION,
    classification: Classification::Utility,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// The optional attributes an instance has: the instruction when the
/// configuration gives one (its conformance is the hint's dependency
/// column, 9.16.6.8).
pub fn optional_attributes(config: &crate::icd::IcdConfig) -> Vec<u32> {
    config
        .user_active_mode_trigger
        .as_ref()
        .and_then(|t| t.instruction.as_ref())
        .map(|_| vec![attr::USER_ACTIVE_MODE_TRIGGER_INSTRUCTION])
        .unwrap_or_default()
}

/// The optional commands an instance has: StayActiveRequest always, as
/// the node can keep any promise of 9.16.7.4.
pub fn optional_commands() -> Vec<u32> {
    vec![cmd::STAY_ACTIVE_REQUEST]
}

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

/// The ICD Management server.
pub struct IcdManagement {
    core: Shared,
}

impl IcdManagement {
    /// A server over the node core, which has the ICD state.
    pub fn new(core: Shared) -> Self {
        Self { core }
    }
}

impl ClusterServer for IcdManagement {
    fn read(&self, _req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        let c = lock(&self.core);
        let icd = c.icd.as_ref().ok_or(Status::UNSUPPORTED_CLUSTER)?;
        let cfg = &icd.config;
        let u = |v: u64| Value::Unsigned(v);
        Ok(match attribute {
            attr::IDLE_MODE_DURATION => u(cfg.idle_mode_duration.into()),
            attr::ACTIVE_MODE_DURATION => u(cfg.active_mode_duration.into()),
            attr::ACTIVE_MODE_THRESHOLD => u(cfg.active_mode_threshold.into()),
            attr::REGISTERED_CLIENTS => Value::Array(
                icd.registrations()
                    .iter()
                    .map(|r| {
                        Element::anonymous(Value::Structure(vec![
                            ctx(1, u(r.check_in_node)),
                            ctx(2, u(r.monitored_subject)),
                            ctx(4, u(r.client_type as u64)),
                            Element::new(FABRIC_INDEX_TAG, u(r.fabric.into())),
                        ]))
                    })
                    .collect(),
            ),
            attr::ICD_COUNTER => u(icd.counter().into()),
            attr::CLIENTS_SUPPORTED_PER_FABRIC => u(cfg.clients_per_fabric.into()),
            attr::USER_ACTIVE_MODE_TRIGGER_HINT => u(cfg
                .user_active_mode_trigger
                .as_ref()
                .map_or(0, |t| t.hint)
                .into()),
            attr::USER_ACTIVE_MODE_TRIGGER_INSTRUCTION => Value::Utf8(
                cfg.user_active_mode_trigger
                    .as_ref()
                    .and_then(|t| t.instruction.clone())
                    .unwrap_or_default(),
            ),
            attr::OPERATING_MODE => u(match icd.operating_mode() {
                OperatingMode::Sit => 0,
                OperatingMode::Lit => 1,
            }),
            attr::MAXIMUM_CHECK_IN_BACKOFF => u(cfg.maximum_check_in_backoff.into()),
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    fn invoke(&mut self, req: &mut Request<'_>, command: u32, fv: &Value) -> Invoked {
        let admin = req.granted.contains(Privilege::Administer);
        let fabric = req.accessing().fabric();
        let c = &mut *lock(&self.core);
        let now = c.now();
        let Some(icd) = c.icd.as_mut() else {
            return Invoked::Status(StatusIB::new(Status::UNSUPPORTED_CLUSTER));
        };
        // A verification key of any length but 16 is not a valid one.
        let verification = |n: u8| fields::bytes(fv, n).filter(|k| k.len() == 16);
        let mut saved: Option<(Invoked, Vec<crate::icd::Registration>)> = None;
        let out = match command {
            cmd::REGISTER_CLIENT => {
                let Some(fabric) = fabric else {
                    return Invoked::Status(StatusIB::new(Status::UNSUPPORTED_ACCESS));
                };
                let key: Option<[u8; 16]> = fields::bytes(fv, 2).and_then(|k| k.try_into().ok());
                let node = fields::uint(fv, 0);
                let subject = fields::uint(fv, 1);
                let client_type = fields::uint(fv, 4)
                    .and_then(|v| u8::try_from(v).ok())
                    .and_then(ClientType::from_u8);
                match (node, subject, key, client_type) {
                    (Some(node), Some(subject), Some(key), Some(ct)) => {
                        let table = icd.table();
                        match icd.register(fabric, node, subject, key, verification(3), ct, admin) {
                            Ok(counter) => {
                                saved = Some((
                                    Invoked::Response(
                                        cmd::REGISTER_CLIENT_RESPONSE,
                                        Value::Structure(vec![ctx(
                                            0,
                                            Value::Unsigned(counter.into()),
                                        )]),
                                    ),
                                    table,
                                ));
                                Invoked::Deferred
                            }
                            Err(s) => Invoked::Status(StatusIB::new(s)),
                        }
                    }
                    _ => Invoked::Status(StatusIB::new(Status::INVALID_COMMAND)),
                }
            }
            cmd::UNREGISTER_CLIENT => {
                let Some(fabric) = fabric else {
                    return Invoked::Status(StatusIB::new(Status::UNSUPPORTED_ACCESS));
                };
                let Some(node) = fields::uint(fv, 0) else {
                    return Invoked::Status(StatusIB::new(Status::INVALID_COMMAND));
                };
                let table = icd.table();
                match icd.unregister(fabric, node, verification(1), admin) {
                    Status::SUCCESS => {
                        saved = Some((Invoked::Status(StatusIB::new(Status::SUCCESS)), table));
                        Invoked::Deferred
                    }
                    s => Invoked::Status(StatusIB::new(s)),
                }
            }
            cmd::STAY_ACTIVE_REQUEST => {
                let requested = fields::uint(fv, 0)
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(0);
                let promised = icd.stay_active(requested, now);
                Invoked::Response(
                    cmd::STAY_ACTIVE_RESPONSE,
                    Value::Structure(vec![ctx(0, Value::Unsigned(promised.into()))]),
                )
            }
            _ => Invoked::Status(StatusIB::new(Status::UNSUPPORTED_COMMAND)),
        };
        // A changed table is stored before the answer goes; the node
        // completes the command once it knows whether the store took it.
        let out = match saved {
            Some((answer, table)) if req.ticket != 0 => {
                c.icd_saves.push(crate::core::IcdSave {
                    ticket: req.ticket,
                    answer,
                    table,
                });
                out
            }
            Some((answer, _)) => answer,
            None => out,
        };
        c.icd_flush();
        flush(c, req);
        out
    }
}
