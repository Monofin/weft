//! The General Commissioning cluster (11.10).

use weft_im::engine::model::{ClusterServer, Invoked, Request, WriteOp};
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, Privilege, Response, quality,
};
use weft_im::model::types::{Bit, Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_im::{Status, StatusIB};
use weft_tlv::{Element, Tag, Value};

use super::{Shared, ctx, enum8, ev, f, flush, lock, string};
use crate::core::CommissioningError;
use crate::fields;

/// Cluster ID.
pub const ID: u32 = 0x0030;
/// ClusterRevision (11.10.1).
pub const REVISION: u16 = 2;

/// Feature bits (11.10.4).
pub mod feature {
    /// TC: TermsAndConditions.
    pub const TERMS_AND_CONDITIONS: u32 = 1 << 0;
    /// NR: NetworkRecovery (provisional).
    pub const NETWORK_RECOVERY: u32 = 1 << 1;
}

/// Attribute IDs (11.10.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const BREADCRUMB: u32 = 0x0000;
    pub const BASIC_COMMISSIONING_INFO: u32 = 0x0001;
    pub const REGULATORY_CONFIG: u32 = 0x0002;
    pub const LOCATION_CAPABILITY: u32 = 0x0003;
    pub const SUPPORTS_CONCURRENT_CONNECTION: u32 = 0x0004;
    pub const TC_ACCEPTED_VERSION: u32 = 0x0005;
    pub const TC_MIN_REQUIRED_VERSION: u32 = 0x0006;
    pub const TC_ACKNOWLEDGEMENTS: u32 = 0x0007;
    pub const TC_ACKNOWLEDGEMENTS_REQUIRED: u32 = 0x0008;
    pub const TC_UPDATE_DEADLINE: u32 = 0x0009;
    pub const RECOVERY_IDENTIFIER: u32 = 0x000A;
    pub const NETWORK_RECOVERY_REASON: u32 = 0x000B;
    pub const IS_COMMISSIONING_WITHOUT_POWER: u32 = 0x000C;
}

/// Command IDs (11.10.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const ARM_FAIL_SAFE: u32 = 0x00;
    pub const ARM_FAIL_SAFE_RESPONSE: u32 = 0x01;
    pub const SET_REGULATORY_CONFIG: u32 = 0x02;
    pub const SET_REGULATORY_CONFIG_RESPONSE: u32 = 0x03;
    pub const COMMISSIONING_COMPLETE: u32 = 0x04;
    pub const COMMISSIONING_COMPLETE_RESPONSE: u32 = 0x05;
    pub const SET_TC_ACKNOWLEDGEMENTS: u32 = 0x06;
    pub const SET_TC_ACKNOWLEDGEMENTS_RESPONSE: u32 = 0x07;
}

static ERROR_VALUES: [EnumValue; 8] = [
    ev(0, "OK", "M"),
    ev(1, "ValueOutsideRange", "M"),
    ev(2, "InvalidAuthentication", "M"),
    ev(3, "NoFailSafe", "M"),
    ev(4, "BusyWithOtherAdmin", "M"),
    ev(5, "RequiredTCNotAccepted", "TC"),
    ev(6, "TCAcknowledgementsNotReceived", "TC"),
    ev(7, "TCMinVersionNotMet", "TC"),
];
static LOCATION_VALUES: [EnumValue; 3] = [
    ev(0, "Indoor", "M"),
    ev(1, "Outdoor", "M"),
    ev(2, "IndoorOutdoor", "M"),
];
#[cfg(feature = "provisional")]
static RECOVERY_REASON_VALUES: [EnumValue; 3] = [
    ev(0, "Unspecified", "P, M"),
    ev(1, "Auth", "P, M"),
    ev(2, "Visibility", "P, M"),
];
static ERROR: DataType = enum8(&ERROR_VALUES);
static LOCATION: DataType = enum8(&LOCATION_VALUES);
#[cfg(feature = "provisional")]
static RECOVERY_REASON_N: DataType = enum8(&RECOVERY_REASON_VALUES).nullable();

static U16: DataType = t::UINT16;
static U16_DESC: DataType = t::UINT16.constrained(Constraint::Desc);
static U32_N: DataType = t::UINT32.nullable();
static U64: DataType = t::UINT64;
static BOOL: DataType = t::BOOL;
static DEBUG_TEXT: DataType = string(128);
static DEBUG_TEXT_ALL: DataType = t::STRING;
#[cfg(feature = "provisional")]
static OCT8: DataType = super::octstr(Constraint::Exact(8));
static COUNTRY: DataType = DataType {
    kind: Kind::String(None),
    nullable: false,
    constraint: Constraint::Exact(2),
};
static TERMS_BITS: [Bit; 1] = [Bit {
    bit: 0,
    width: 16,
    name: "Terms",
    conformance: "M",
}];
static MAP16: DataType = DataType {
    kind: Kind::Bitmap {
        bytes: 2,
        bits: &TERMS_BITS,
    },
    nullable: false,
    constraint: Constraint::All,
};

static INFO_FIELDS: [Field; 2] = [
    f(0, "FailSafeExpiryLengthSeconds", &U16, "M"),
    f(1, "MaxCumulativeFailsafeSeconds", &U16_DESC, "M"),
];
/// BasicCommissioningInfo (11.10.5.4).
pub static INFO_STRUCT: StructDef = StructDef {
    name: "BasicCommissioningInfo",
    fields: &INFO_FIELDS,
    fabric_scoped: false,
};
static INFO: DataType = DataType {
    kind: Kind::Struct(&INFO_STRUCT),
    nullable: false,
    constraint: Constraint::Desc,
};

const VIEW: Option<Privilege> = Some(Privilege::View);
const ADMIN: Option<Privilege> = Some(Privilege::Administer);
#[cfg(feature = "provisional")]
const MANAGE: Option<Privilege> = Some(Privilege::Manage);
const F: u16 = quality::FIXED;
const N: u16 = quality::NON_VOLATILE;

static ATTRIBUTES: &[AttributeDef] = &[
    AttributeDef::rw(attr::BREADCRUMB, "Breadcrumb", &U64, "M").access(VIEW, ADMIN),
    AttributeDef::ro(
        attr::BASIC_COMMISSIONING_INFO,
        "BasicCommissioningInfo",
        &INFO,
        "M",
    )
    .q(F),
    AttributeDef::ro(attr::REGULATORY_CONFIG, "RegulatoryConfig", &LOCATION, "M"),
    AttributeDef::ro(
        attr::LOCATION_CAPABILITY,
        "LocationCapability",
        &LOCATION,
        "M",
    )
    .q(F),
    AttributeDef::ro(
        attr::SUPPORTS_CONCURRENT_CONNECTION,
        "SupportsConcurrentConnection",
        &BOOL,
        "M",
    )
    .q(F),
    AttributeDef::ro(attr::TC_ACCEPTED_VERSION, "TCAcceptedVersion", &U16, "TC")
        .access(ADMIN, None)
        .q(N),
    AttributeDef::ro(
        attr::TC_MIN_REQUIRED_VERSION,
        "TCMinRequiredVersion",
        &U16,
        "TC",
    )
    .access(ADMIN, None)
    .q(N),
    AttributeDef::ro(
        attr::TC_ACKNOWLEDGEMENTS,
        "TCAcknowledgements",
        &MAP16,
        "TC",
    )
    .access(ADMIN, None)
    .q(N),
    AttributeDef::ro(
        attr::TC_ACKNOWLEDGEMENTS_REQUIRED,
        "TCAcknowledgementsRequired",
        &BOOL,
        "TC",
    )
    .access(ADMIN, None)
    .q(N),
    AttributeDef::ro(attr::TC_UPDATE_DEADLINE, "TCUpdateDeadline", &U32_N, "TC")
        .access(ADMIN, None)
        .q(N),
    #[cfg(feature = "provisional")]
    AttributeDef::ro(
        attr::RECOVERY_IDENTIFIER,
        "RecoveryIdentifier",
        &OCT8,
        "P, NR",
    )
    .access(MANAGE, None)
    .q(N),
    #[cfg(feature = "provisional")]
    AttributeDef::ro(
        attr::NETWORK_RECOVERY_REASON,
        "NetworkRecoveryReason",
        &RECOVERY_REASON_N,
        "P, NR",
    )
    .access(MANAGE, None),
    AttributeDef::ro(
        attr::IS_COMMISSIONING_WITHOUT_POWER,
        "IsCommissioningWithoutPower",
        &BOOL,
        "O",
    ),
];

static ARM_FIELDS: [Field; 2] = [
    f(0, "ExpiryLengthSeconds", &U16, "M"),
    f(1, "Breadcrumb", &U64, "M"),
];
static RESPONSE_FIELDS: [Field; 2] = [
    f(0, "ErrorCode", &ERROR, "M"),
    f(1, "DebugText", &DEBUG_TEXT, "M"),
];
static RESPONSE_ALL_FIELDS: [Field; 2] = [
    f(0, "ErrorCode", &ERROR, "M"),
    f(1, "DebugText", &DEBUG_TEXT_ALL, "M"),
];
static REGULATORY_FIELDS: [Field; 3] = [
    f(0, "NewRegulatoryConfig", &LOCATION, "M"),
    f(1, "CountryCode", &COUNTRY, "M"),
    f(2, "Breadcrumb", &U64, "M"),
];
static TC_FIELDS: [Field; 2] = [
    f(0, "TCVersion", &U16, "M"),
    f(1, "TCUserResponse", &MAP16, "M"),
];
static TC_RESPONSE_FIELDS: [Field; 1] = [f(0, "ErrorCode", &ERROR, "M")];
static NO_FIELDS: [Field; 0] = [];

static COMMANDS: [CommandDef; 8] = [
    CommandDef::request(
        cmd::ARM_FAIL_SAFE,
        "ArmFailSafe",
        Response::Command(cmd::ARM_FAIL_SAFE_RESPONSE),
        &ARM_FIELDS,
        "M",
    )
    .privilege(Privilege::Administer),
    CommandDef::response(
        cmd::ARM_FAIL_SAFE_RESPONSE,
        "ArmFailSafeResponse",
        &RESPONSE_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::SET_REGULATORY_CONFIG,
        "SetRegulatoryConfig",
        Response::Command(cmd::SET_REGULATORY_CONFIG_RESPONSE),
        &REGULATORY_FIELDS,
        "M",
    )
    .privilege(Privilege::Administer),
    CommandDef::response(
        cmd::SET_REGULATORY_CONFIG_RESPONSE,
        "SetRegulatoryConfigResponse",
        &RESPONSE_ALL_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::COMMISSIONING_COMPLETE,
        "CommissioningComplete",
        Response::Command(cmd::COMMISSIONING_COMPLETE_RESPONSE),
        &NO_FIELDS,
        "M",
    )
    .privilege(Privilege::Administer)
    .fabric(),
    CommandDef::response(
        cmd::COMMISSIONING_COMPLETE_RESPONSE,
        "CommissioningCompleteResponse",
        &RESPONSE_ALL_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::SET_TC_ACKNOWLEDGEMENTS,
        "SetTCAcknowledgements",
        Response::Command(cmd::SET_TC_ACKNOWLEDGEMENTS_RESPONSE),
        &TC_FIELDS,
        "TC",
    )
    .privilege(Privilege::Administer),
    CommandDef::response(
        cmd::SET_TC_ACKNOWLEDGEMENTS_RESPONSE,
        "SetTCAcknowledgementsResponse",
        &TC_RESPONSE_FIELDS,
        "TC",
    ),
];

static FEATURES: [FeatureDef; 2] = [
    FeatureDef {
        bit: 0,
        code: "TC",
        name: "TermsAndConditions",
        conformance: "O",
    },
    FeatureDef {
        bit: 1,
        code: "NR",
        name: "NetworkRecovery",
        conformance: "P, O",
    },
];

/// The cluster definition (11.10).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "GeneralCommissioning",
    revision: REVISION,
    classification: Classification::Utility,
    quality: 0,
    features: &FEATURES,
    attributes: ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// The FeatureMap a node with this core has.
pub fn feature_map(core: &Shared) -> u32 {
    if lock(core).terms.is_some() {
        feature::TERMS_AND_CONDITIONS
    } else {
        0
    }
}

/// NetworkRecoveryReasonEnum (11.10.5.3), provisional: why a node is in
/// the Network Recovery flow.
#[cfg(feature = "provisional")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum NetworkRecoveryReason {
    /// Unspecified or unknown.
    Unspecified = 0,
    /// The operational network refused the credentials.
    Auth = 1,
    /// The operational network cannot be found.
    Visibility = 2,
}

/// The Network Recovery state of a node with the provisional NR feature
/// (5.9, 11.10.6.11, 11.10.6.12).
#[cfg(feature = "provisional")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetworkRecovery {
    /// RecoveryIdentifier: random, kept until a factory reset.
    pub identifier: [u8; 8],
    /// NetworkRecoveryReason: `None` unless the node is in the flow.
    pub reason: Option<NetworkRecoveryReason>,
    /// The CASE session an Administrator opened over a recovery channel
    /// (5.9.3 step 9), while it lasts.
    pub channel_session: Option<u64>,
}

/// The General Commissioning cluster of a node offering the provisional
/// NetworkRecovery feature: NR is offered as optional, and its two
/// attributes are served. `None` for a node without it.
#[cfg(feature = "provisional")]
pub fn recovery_instance(
    core: &Shared,
    data_version: u32,
) -> Option<Result<(u32, weft_im::engine::model::Cluster), weft_im::model::cluster::ConfigError>> {
    lock(core).network_recovery?;
    let ic = weft_im::model::cluster::InstanceConfig {
        feature_map: feature_map(core) | feature::NETWORK_RECOVERY,
        feature_conformance: [("NR", "O")].into_iter().collect(),
        attributes: [attr::RECOVERY_IDENTIFIER, attr::NETWORK_RECOVERY_REASON]
            .into_iter()
            .collect(),
        ..Default::default()
    };
    Some(
        weft_im::model::cluster::ClusterInstance::new(&DEF, &ic, data_version).map(|instance| {
            (
                ID,
                weft_im::engine::model::Cluster {
                    instance,
                    server: Some(Box::new(GeneralCommissioning::new(core.clone()))),
                },
            )
        }),
    )
}

/// The General Commissioning server.
pub struct GeneralCommissioning {
    core: Shared,
}

impl GeneralCommissioning {
    /// A server over the node core.
    pub fn new(core: Shared) -> Self {
        Self { core }
    }
}

fn response(id: u32, e: CommissioningError, debug: bool) -> Invoked {
    let mut m = vec![Element::new(Tag::Context(0), Value::Unsigned(e as u64))];
    if debug {
        m.push(Element::new(Tag::Context(1), Value::Utf8(String::new())));
    }
    Invoked::Response(id, Value::Structure(m))
}

impl ClusterServer for GeneralCommissioning {
    fn read(&self, _req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        let c = lock(&self.core);
        let u = |v: u64| Value::Unsigned(v);
        let terms = || c.terms.as_ref().ok_or(Status::UNSUPPORTED_ATTRIBUTE);
        Ok(match attribute {
            attr::BREADCRUMB => u(c.breadcrumb),
            attr::BASIC_COMMISSIONING_INFO => Value::Structure(vec![
                Element::new(
                    Tag::Context(0),
                    u(c.commissioning.fail_safe_expiry_length.into()),
                ),
                Element::new(
                    Tag::Context(1),
                    u(c.commissioning.max_cumulative_failsafe.into()),
                ),
            ]),
            attr::REGULATORY_CONFIG => u(c.regulatory_config.into()),
            attr::LOCATION_CAPABILITY => u(c.commissioning.location_capability.into()),
            // The operational and commissioning channels are the same
            // Ethernet interface: commissioning is always concurrent.
            attr::SUPPORTS_CONCURRENT_CONNECTION => Value::Bool(true),
            attr::TC_ACCEPTED_VERSION => u(terms()?.accepted_version.into()),
            attr::TC_MIN_REQUIRED_VERSION => u(terms()?.min_required_version.into()),
            attr::TC_ACKNOWLEDGEMENTS => u(terms()?.acknowledgements.into()),
            attr::TC_ACKNOWLEDGEMENTS_REQUIRED => Value::Bool(terms()?.acknowledgements_required),
            attr::TC_UPDATE_DEADLINE => terms()?
                .update_deadline
                .map_or(Value::Null, |d| u(d.into())),
            #[cfg(feature = "provisional")]
            attr::RECOVERY_IDENTIFIER => Value::Bytes(
                c.network_recovery
                    .ok_or(Status::UNSUPPORTED_ATTRIBUTE)?
                    .identifier
                    .to_vec(),
            ),
            #[cfg(feature = "provisional")]
            attr::NETWORK_RECOVERY_REASON => c
                .network_recovery
                .ok_or(Status::UNSUPPORTED_ATTRIBUTE)?
                .reason
                .map_or(Value::Null, |r| u(r as u64)),
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    fn write(
        &mut self,
        req: &mut Request<'_>,
        attribute: u32,
        op: WriteOp,
    ) -> Result<(), StatusIB> {
        match (attribute, op) {
            (attr::BREADCRUMB, WriteOp::Replace(Value::Unsigned(v))) => {
                let c = &mut *lock(&self.core);
                c.write_breadcrumb(v);
                flush(c, req);
                Ok(())
            }
            _ => Err(StatusIB::new(Status::INVALID_DATA_TYPE)),
        }
    }

    fn invoke(&mut self, req: &mut Request<'_>, command: u32, fv: &Value) -> Invoked {
        let x = ctx(req);
        let c = &mut *lock(&self.core);
        let out = match command {
            cmd::ARM_FAIL_SAFE => {
                let expiry = fields::uint(fv, 0).unwrap_or(0) as u16;
                let breadcrumb = fields::uint(fv, 1).unwrap_or(0);
                let e = c.arm_fail_safe(&x, expiry, breadcrumb);
                response(cmd::ARM_FAIL_SAFE_RESPONSE, e, true)
            }
            cmd::SET_REGULATORY_CONFIG => {
                let config = fields::uint(fv, 0).unwrap_or(0) as u8;
                let country = fields::string(fv, 1).unwrap_or("");
                let breadcrumb = fields::uint(fv, 2).unwrap_or(0);
                let e = c.set_regulatory_config(config, country, breadcrumb);
                response(cmd::SET_REGULATORY_CONFIG_RESPONSE, e, true)
            }
            cmd::COMMISSIONING_COMPLETE => {
                let e = c.commissioning_complete(&x);
                response(cmd::COMMISSIONING_COMPLETE_RESPONSE, e, true)
            }
            cmd::SET_TC_ACKNOWLEDGEMENTS => {
                let version = fields::uint(fv, 0).unwrap_or(0) as u16;
                let response_bits = fields::uint(fv, 1).unwrap_or(0) as u16;
                let e = c.set_tc_acknowledgements(version, response_bits);
                response(cmd::SET_TC_ACKNOWLEDGEMENTS_RESPONSE, e, false)
            }
            _ => Invoked::Status(StatusIB::new(Status::UNSUPPORTED_COMMAND)),
        };
        flush(c, req);
        out
    }
}
