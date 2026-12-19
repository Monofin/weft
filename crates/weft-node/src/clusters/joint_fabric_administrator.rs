//! The Joint Fabric Administrator cluster (11.25), over the node's Joint
//! Fabric state ([`crate::joint_fabric`]).
//!
//! The cluster is node-scoped but sits on the endpoint of the Joint Fabric
//! Administrator device type (DEV 2.9); a node has at most one. Its
//! commands carry the Joint Commissioning Method (12.2.5) on the joining
//! administrator's side and the Anchor Transfer (12.2.6) on the anchor's.

use weft_im::acl::AuthMode;
use weft_im::engine::model::{ClusterServer, Invoked, Request};
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, InstanceConfig, Privilege, Response,
};
use weft_im::model::types::{Constraint, DataType, EnumValue, Field, t};
use weft_im::{Status, StatusIB};
use weft_tlv::{Element, Tag, Value};

use super::{Shared, ctx, enum8, ev, f, flush, lock, octstr, refused};
use crate::fields;
use crate::joint_fabric::{Requester, subject_cats};

/// Cluster ID.
pub const ID: u32 = 0x0753;
/// ClusterRevision: the highest of 11.25.1.
pub const REVISION: u16 = 1;

/// Attribute IDs (11.25.5).
pub mod attr {
    /// AdministratorFabricIndex.
    pub const ADMINISTRATOR_FABRIC_INDEX: u32 = 0x0000;
}

/// Command IDs (11.25.6).
pub mod cmd {
    /// ICACCSRRequest.
    pub const ICAC_CSR_REQUEST: u32 = 0x00;
    /// ICACCSRResponse.
    pub const ICAC_CSR_RESPONSE: u32 = 0x01;
    /// AddICAC.
    pub const ADD_ICAC: u32 = 0x02;
    /// ICACResponse.
    pub const ICAC_RESPONSE: u32 = 0x03;
    /// OpenJointCommissioningWindow.
    pub const OPEN_JOINT_COMMISSIONING_WINDOW: u32 = 0x04;
    /// TransferAnchorRequest.
    pub const TRANSFER_ANCHOR_REQUEST: u32 = 0x05;
    /// TransferAnchorResponse.
    pub const TRANSFER_ANCHOR_RESPONSE: u32 = 0x06;
    /// TransferAnchorComplete.
    pub const TRANSFER_ANCHOR_COMPLETE: u32 = 0x07;
    /// AnnounceJointFabricAdministrator.
    pub const ANNOUNCE_JOINT_FABRIC_ADMINISTRATOR: u32 = 0x08;
}

static ICAC_STATUS_VALUES: [EnumValue; 3] = [
    ev(0, "OK", "M"),
    ev(1, "InvalidPublicKey", "M"),
    ev(2, "InvalidICAC", "M"),
];
static ICAC_STATUS: DataType = enum8(&ICAC_STATUS_VALUES);
static TRANSFER_STATUS_VALUES: [EnumValue; 3] = [
    ev(0, "OK", "M"),
    ev(1, "TransferAnchorStatusDatastoreBusy", "M"),
    ev(2, "TransferAnchorStatusNoUserConsent", "M"),
];
static TRANSFER_STATUS: DataType = enum8(&TRANSFER_STATUS_VALUES);
static CSR_STATUS_VALUES: [EnumValue; 6] = [
    ev(0, "OK", "M"),
    ev(1, "Busy", "M"),
    ev(2, "PAKEParameterError", "M"),
    ev(3, "WindowNotOpen", "M"),
    ev(4, "VIDNotVerified", "M"),
    ev(5, "InvalidAdministratorFabricIndex", "M"),
];
static CSR_STATUS: DataType = enum8(&CSR_STATUS_VALUES);
static FABRIC_IDX_N: DataType = t::FABRIC_IDX.nullable();

static ATTRIBUTES: [AttributeDef; 1] = [AttributeDef::ro(
    attr::ADMINISTRATOR_FABRIC_INDEX,
    "AdministratorFabricIndex",
    &FABRIC_IDX_N,
    "M",
)
.access(Some(Privilege::Administer), None)];

static NO_FIELDS: [Field; 0] = [];
static CSR: DataType = octstr(Constraint::Max(600));
static CSR_RESPONSE_FIELDS: [Field; 2] = [
    f(0, "StatusCode", &CSR_STATUS, "M"),
    f(1, "ICACCSR", &CSR, "StatusCode == OK, O"),
];
static ICAC: DataType = octstr(Constraint::Max(400));
static ADD_ICAC_FIELDS: [Field; 1] = [f(0, "ICACValue", &ICAC, "M")];
static ICAC_RESPONSE_FIELDS: [Field; 1] = [f(0, "StatusCode", &ICAC_STATUS, "M")];
// As for OpenCommissioningWindow, the PAKE parameters and timeout are
// declared without constraints: the server answers them with the
// cluster's own statuses.
static U16: DataType = t::UINT16;
static U32: DataType = t::UINT32;
static OCT: DataType = t::OCTSTR;
static WINDOW_FIELDS: [Field; 5] = [
    f(0, "CommissioningTimeout", &U16, "M"),
    f(1, "PAKEPasscodeVerifier", &OCT, "M"),
    f(2, "Discriminator", &U16, "M"),
    f(3, "Iterations", &U32, "M"),
    f(4, "Salt", &OCT, "M"),
];
static TRANSFER_RESPONSE_FIELDS: [Field; 1] = [f(0, "StatusCode", &TRANSFER_STATUS, "M")];
static ANNOUNCE_FIELDS: [Field; 1] = [f(0, "EndpointID", &t::ENDPOINT_NO, "M")];

static COMMANDS: [CommandDef; 9] = [
    CommandDef::request(
        cmd::ICAC_CSR_REQUEST,
        "ICACCSRRequest",
        Response::Command(cmd::ICAC_CSR_RESPONSE),
        &NO_FIELDS,
        "M",
    )
    .privilege(Privilege::Administer),
    CommandDef::response(
        cmd::ICAC_CSR_RESPONSE,
        "ICACCSRResponse",
        &CSR_RESPONSE_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::ADD_ICAC,
        "AddICAC",
        Response::Command(cmd::ICAC_RESPONSE),
        &ADD_ICAC_FIELDS,
        "M",
    )
    .privilege(Privilege::Administer),
    CommandDef::response(
        cmd::ICAC_RESPONSE,
        "ICACResponse",
        &ICAC_RESPONSE_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::OPEN_JOINT_COMMISSIONING_WINDOW,
        "OpenJointCommissioningWindow",
        Response::Status,
        &WINDOW_FIELDS,
        "M",
    )
    .privilege(Privilege::Administer),
    CommandDef::request(
        cmd::TRANSFER_ANCHOR_REQUEST,
        "TransferAnchorRequest",
        Response::Command(cmd::TRANSFER_ANCHOR_RESPONSE),
        &NO_FIELDS,
        "M",
    )
    .privilege(Privilege::Administer),
    CommandDef::response(
        cmd::TRANSFER_ANCHOR_RESPONSE,
        "TransferAnchorResponse",
        &TRANSFER_RESPONSE_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::TRANSFER_ANCHOR_COMPLETE,
        "TransferAnchorComplete",
        Response::Status,
        &NO_FIELDS,
        "M",
    )
    .privilege(Privilege::Administer),
    CommandDef::request(
        cmd::ANNOUNCE_JOINT_FABRIC_ADMINISTRATOR,
        "AnnounceJointFabricAdministrator",
        Response::Status,
        &ANNOUNCE_FIELDS,
        "M",
    )
    .privilege(Privilege::Administer),
];

/// The cluster definition (11.25).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "JointFabricAdministrator",
    revision: REVISION,
    classification: Classification::Utility,
    quality: 0,
    features: &[],
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// The server.
pub struct JointFabricAdministrator {
    core: Shared,
}

/// The cluster, for the endpoint of the Joint Fabric Administrator device
/// type. The node must be configured as a Joint Fabric Administrator.
pub fn cluster(
    core: Shared,
) -> Result<weft_im::engine::model::Cluster, weft_im::model::cluster::ConfigError> {
    if lock(&core).joint_fabric.is_none() {
        return Err(weft_im::model::cluster::ConfigError::Disallowed(
            "the node is not configured as a Joint Fabric Administrator".into(),
        ));
    }
    super::cluster(
        &DEF,
        &InstanceConfig::default(),
        JointFabricAdministrator { core },
    )
}

fn requester(req: &Request<'_>) -> Requester {
    let case = req.isd.auth_mode == Some(AuthMode::Case);
    Requester {
        fabric: req.isd.fabric_index,
        node: if case {
            req.isd.subjects.first().copied().unwrap_or(0)
        } else {
            0
        },
        case,
    }
}

fn st(n: u8, s: u8) -> Element {
    Element::new(Tag::Context(n), Value::Unsigned(s.into()))
}

impl ClusterServer for JointFabricAdministrator {
    fn read(&self, _req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        let c = lock(&self.core);
        let j = c.joint_fabric.as_ref().ok_or(Status::FAILURE)?;
        match attribute {
            attr::ADMINISTRATOR_FABRIC_INDEX => Ok(j
                .admin_fabric()
                .map_or(Value::Null, |f| Value::Unsigned(f.into()))),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn invoke(&mut self, req: &mut Request<'_>, command: u32, fv: &Value) -> Invoked {
        let who = requester(req);
        let c = &mut *lock(&self.core);
        if let Some(j) = &mut c.joint_fabric {
            j.endpoint = Some(req.endpoint);
        }
        let out = match command {
            cmd::ICAC_CSR_REQUEST => c.icac_csr_request(who).map(|(s, csr)| {
                let mut m = vec![st(0, s)];
                if let Some(csr) = csr {
                    m.push(Element::new(Tag::Context(1), Value::Bytes(csr)));
                }
                Invoked::Response(cmd::ICAC_CSR_RESPONSE, Value::Structure(m))
            }),
            cmd::ADD_ICAC => c
                .add_icac(who, fields::bytes(fv, 0).unwrap_or(&[]))
                .map(|s| {
                    Invoked::Response(cmd::ICAC_RESPONSE, Value::Structure(vec![st(0, s as u8)]))
                }),
            cmd::OPEN_JOINT_COMMISSIONING_WINDOW => {
                let x = ctx(req);
                c.open_joint_commissioning_window(
                    Some(&x),
                    fields::uint(fv, 0)
                        .unwrap_or(0)
                        .try_into()
                        .unwrap_or(u16::MAX),
                    fields::bytes(fv, 1).unwrap_or(&[]),
                    fields::uint(fv, 2)
                        .unwrap_or(0)
                        .try_into()
                        .unwrap_or(u16::MAX),
                    fields::uint(fv, 3)
                        .unwrap_or(0)
                        .try_into()
                        .unwrap_or(u32::MAX),
                    fields::bytes(fv, 4).unwrap_or(&[]),
                )
                .map(|()| Invoked::Status(StatusIB::SUCCESS))
            }
            cmd::TRANSFER_ANCHOR_REQUEST => c
                .transfer_anchor_request(who, &subject_cats(&req.isd.subjects))
                .map(|s| {
                    Invoked::Response(
                        cmd::TRANSFER_ANCHOR_RESPONSE,
                        Value::Structure(vec![st(0, s as u8)]),
                    )
                }),
            cmd::TRANSFER_ANCHOR_COMPLETE => c
                .transfer_anchor_complete(who)
                .map(|()| Invoked::Status(StatusIB::SUCCESS)),
            cmd::ANNOUNCE_JOINT_FABRIC_ADMINISTRATOR => {
                match fields::uint(fv, 0).and_then(|e| u16::try_from(e).ok()) {
                    Some(e) => c
                        .announce_joint_fabric_administrator(who, e)
                        .map(|()| Invoked::Status(StatusIB::SUCCESS)),
                    None => Ok(Invoked::Status(StatusIB::new(Status::INVALID_COMMAND))),
                }
            }
            _ => Ok(Invoked::Status(StatusIB::new(Status::UNSUPPORTED_COMMAND))),
        };
        flush(c, req);
        out.unwrap_or_else(|r| Invoked::Status(refused(r)))
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
        Some(self)
    }
}
