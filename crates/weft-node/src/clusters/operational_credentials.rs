//! The Operational Credentials cluster (11.18).

use weft_im::clusters::access_control;
use weft_im::engine::model::{ClusterServer, Invoked, Request};
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, Privilege, Response, quality,
};
use weft_im::model::fabric::FABRIC_INDEX_TAG;
use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_im::{Status, StatusIB};
use weft_tlv::{Element, Tag, Value};

use super::{Shared, ctx, enum8, ev, f, flush, lock, octstr, refused, string};
use crate::core::{NocStatus, RESP_MAX};
use crate::fabric::Fabric;
use crate::fields;

/// Cluster ID.
pub const ID: u32 = 0x003E;
/// ClusterRevision (11.18.1).
pub const REVISION: u16 = 2;
/// The largest Matter Certificate Encoding a command carries (6.5.15).
pub const CERT_MAX: usize = 400;

/// Attribute IDs (11.18.5).
pub mod attr {
    #![allow(missing_docs)]
    pub const NOCS: u32 = 0x0000;
    pub const FABRICS: u32 = 0x0001;
    pub const SUPPORTED_FABRICS: u32 = 0x0002;
    pub const COMMISSIONED_FABRICS: u32 = 0x0003;
    pub const TRUSTED_ROOT_CERTIFICATES: u32 = 0x0004;
    pub const CURRENT_FABRIC_INDEX: u32 = 0x0005;
}

/// Command IDs (11.18.6).
pub mod cmd {
    #![allow(missing_docs)]
    pub const ATTESTATION_REQUEST: u32 = 0x00;
    pub const ATTESTATION_RESPONSE: u32 = 0x01;
    pub const CERTIFICATE_CHAIN_REQUEST: u32 = 0x02;
    pub const CERTIFICATE_CHAIN_RESPONSE: u32 = 0x03;
    pub const CSR_REQUEST: u32 = 0x04;
    pub const CSR_RESPONSE: u32 = 0x05;
    pub const ADD_NOC: u32 = 0x06;
    pub const UPDATE_NOC: u32 = 0x07;
    pub const NOC_RESPONSE: u32 = 0x08;
    pub const UPDATE_FABRIC_LABEL: u32 = 0x09;
    pub const REMOVE_FABRIC: u32 = 0x0A;
    pub const ADD_TRUSTED_ROOT_CERTIFICATE: u32 = 0x0B;
    pub const SET_VID_VERIFICATION_STATEMENT: u32 = 0x0C;
    pub const SIGN_VID_VERIFICATION_REQUEST: u32 = 0x0D;
    pub const SIGN_VID_VERIFICATION_RESPONSE: u32 = 0x0E;
}

static NOC_STATUS_VALUES: [EnumValue; 10] = [
    ev(0, "OK", "M"),
    ev(1, "InvalidPublicKey", "M"),
    ev(2, "InvalidNodeOpId", "M"),
    ev(3, "InvalidNOC", "M"),
    ev(4, "MissingCsr", "M"),
    ev(5, "TableFull", "M"),
    ev(6, "InvalidAdminSubject", "M"),
    ev(9, "FabricConflict", "M"),
    ev(10, "LabelConflict", "M"),
    ev(11, "InvalidFabricIndex", "M"),
];
static NOC_STATUS: DataType = enum8(&NOC_STATUS_VALUES);

static CERT: DataType = octstr(Constraint::Max(400));
static CERT_N: DataType = octstr(Constraint::Max(400)).nullable();
static VVSC: DataType = octstr(Constraint::Max(400));
static OCT: DataType = t::OCTSTR;
static OCT65: DataType = octstr(Constraint::Exact(65));
static OCT85: DataType = octstr(Constraint::Exact(85));
static OCT_MAX85: DataType = octstr(Constraint::Max(85));
static OCT16: DataType = octstr(Constraint::Exact(16));
static OCT32: DataType = octstr(Constraint::Exact(32));
static OCT64: DataType = octstr(Constraint::Exact(64));
static OCT_RESP: DataType = octstr(Constraint::Max(RESP_MAX as i128));
static OCT600: DataType = octstr(Constraint::Max(600));
static OCT_MIN1: DataType = octstr(Constraint::Min(1));
static VENDOR: DataType = t::VENDOR_ID;
static VENDOR_DESC: DataType = t::VENDOR_ID.constrained(Constraint::Desc);
static FABRIC_ID: DataType = t::FABRIC_ID;
static NODE_ID: DataType = t::NODE_ID;
static SUBJECT: DataType = t::SUBJECT_ID;
static FABRIC_IDX: DataType = t::FABRIC_IDX;
static LABEL: DataType = string(32);
static DEBUG_TEXT: DataType = string(128);
static BOOL: DataType = t::BOOL;
static U8: DataType = t::UINT8;
static U8_1_255: DataType = t::UINT8.constrained(Constraint::Range(1, 255));
static SUPPORTED: DataType = t::UINT8.constrained(Constraint::Range(5, 254));
static COMMISSIONED: DataType = t::UINT8.constrained(Constraint::Desc);

static NOC_FIELDS: [Field; 3] = [
    f(1, "NOC", &CERT, "M"),
    f(2, "ICAC", &CERT_N, "M"),
    f(3, "VVSC", &VVSC, "desc"),
];
/// NOCStruct (11.18.4.4).
pub static NOC_STRUCT: StructDef = StructDef {
    name: "NOCStruct",
    fields: &NOC_FIELDS,
    fabric_scoped: true,
};
static DESCRIPTOR_FIELDS: [Field; 6] = [
    f(1, "RootPublicKey", &OCT65, "M"),
    f(2, "VendorID", &VENDOR_DESC, "M"),
    f(3, "FabricID", &FABRIC_ID, "M"),
    f(4, "NodeID", &NODE_ID, "M"),
    f(5, "Label", &LABEL, "M"),
    f(6, "VIDVerificationStatement", &OCT85, "O"),
];
/// FabricDescriptorStruct (11.18.4.5).
pub static DESCRIPTOR_STRUCT: StructDef = StructDef {
    name: "FabricDescriptorStruct",
    fields: &DESCRIPTOR_FIELDS,
    fabric_scoped: true,
};
static NOC_TY: DataType = DataType {
    kind: Kind::Struct(&NOC_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static DESCRIPTOR_TY: DataType = DataType {
    kind: Kind::Struct(&DESCRIPTOR_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
// "max SupportedFabrics": the server keeps the table within it.
static NOCS: DataType = DataType {
    kind: Kind::List(&NOC_TY),
    nullable: false,
    constraint: Constraint::Desc,
};
static FABRICS: DataType = DataType {
    kind: Kind::List(&DESCRIPTOR_TY),
    nullable: false,
    constraint: Constraint::Desc,
};
static ROOTS: DataType = DataType {
    kind: Kind::List(&CERT),
    nullable: false,
    constraint: Constraint::Desc,
};

const VIEW: Option<Privilege> = Some(Privilege::View);
const ADMIN: Option<Privilege> = Some(Privilege::Administer);
const CN: u16 = quality::CHANGES_OMITTED | quality::NON_VOLATILE;

static ATTRIBUTES: [AttributeDef; 6] = [
    AttributeDef::ro(attr::NOCS, "NOCs", &NOCS, "M")
        .access(ADMIN, None)
        .fabric(false)
        .q(CN),
    AttributeDef::ro(attr::FABRICS, "Fabrics", &FABRICS, "M")
        .access(VIEW, None)
        .fabric(false)
        .q(quality::NON_VOLATILE),
    AttributeDef::ro(attr::SUPPORTED_FABRICS, "SupportedFabrics", &SUPPORTED, "M")
        .q(quality::FIXED),
    AttributeDef::ro(
        attr::COMMISSIONED_FABRICS,
        "CommissionedFabrics",
        &COMMISSIONED,
        "M",
    )
    .q(quality::NON_VOLATILE),
    AttributeDef::ro(
        attr::TRUSTED_ROOT_CERTIFICATES,
        "TrustedRootCertificates",
        &ROOTS,
        "M",
    )
    .q(CN),
    AttributeDef::ro(attr::CURRENT_FABRIC_INDEX, "CurrentFabricIndex", &U8, "M"),
];

// Fields the cluster text gives their own error for are declared without
// the constraint, so the server, not the generic check, answers them
// (the development notes).
static ATTESTATION_REQUEST_FIELDS: [Field; 1] = [f(0, "AttestationNonce", &OCT, "M")];
static ATTESTATION_RESPONSE_FIELDS: [Field; 2] = [
    f(0, "AttestationElements", &OCT_RESP, "M"),
    f(1, "AttestationSignature", &OCT64, "M"),
];
static CHAIN_REQUEST_FIELDS: [Field; 1] = [f(0, "CertificateType", &U8, "M")];
static CHAIN_RESPONSE_FIELDS: [Field; 1] = [f(0, "Certificate", &OCT600, "M")];
static CSR_REQUEST_FIELDS: [Field; 2] = [
    f(0, "CSRNonce", &OCT, "M"),
    f(1, "IsForUpdateNOC", &BOOL, "O"),
];
static CSR_RESPONSE_FIELDS: [Field; 2] = [
    f(0, "NOCSRElements", &OCT_RESP, "M"),
    f(1, "AttestationSignature", &OCT64, "M"),
];
static ADD_NOC_FIELDS: [Field; 5] = [
    f(0, "NOCValue", &CERT, "M"),
    f(1, "ICACValue", &CERT, "O"),
    f(2, "IPKValue", &OCT16, "M"),
    f(3, "CaseAdminSubject", &SUBJECT, "M"),
    f(4, "AdminVendorId", &VENDOR, "M"),
];
static UPDATE_NOC_FIELDS: [Field; 2] =
    [f(0, "NOCValue", &CERT, "M"), f(1, "ICACValue", &CERT, "O")];
static NOC_RESPONSE_FIELDS: [Field; 3] = [
    f(0, "StatusCode", &NOC_STATUS, "M"),
    f(1, "FabricIndex", &FABRIC_IDX, "StatusCode == OK, O"),
    f(2, "DebugText", &DEBUG_TEXT, "O"),
];
static LABEL_FIELDS: [Field; 1] = [f(0, "Label", &LABEL, "M")];
static REMOVE_FIELDS: [Field; 1] = [f(0, "FabricIndex", &FABRIC_IDX, "M")];
static ROOT_FIELDS: [Field; 1] = [f(0, "RootCACertificate", &OCT, "M")];
static VID_STATEMENT_FIELDS: [Field; 3] = [
    f(0, "VendorID", &VENDOR, "O.a+"),
    f(1, "VIDVerificationStatement", &OCT_MAX85, "O.a+"),
    f(2, "VVSC", &VVSC, "O.a+"),
];
static SIGN_REQUEST_FIELDS: [Field; 2] = [
    f(0, "FabricIndex", &FABRIC_IDX, "M"),
    f(1, "ClientChallenge", &OCT32, "M"),
];
static SIGN_RESPONSE_FIELDS: [Field; 3] = [
    f(0, "FabricIndex", &FABRIC_IDX, "M"),
    f(1, "FabricBindingVersion", &U8_1_255, "M"),
    f(2, "Signature", &OCT_MIN1, "M"),
];

const A: Privilege = Privilege::Administer;

static COMMANDS: [CommandDef; 15] = [
    CommandDef::request(
        cmd::ATTESTATION_REQUEST,
        "AttestationRequest",
        Response::Command(cmd::ATTESTATION_RESPONSE),
        &ATTESTATION_REQUEST_FIELDS,
        "M",
    )
    .privilege(A),
    CommandDef::response(
        cmd::ATTESTATION_RESPONSE,
        "AttestationResponse",
        &ATTESTATION_RESPONSE_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::CERTIFICATE_CHAIN_REQUEST,
        "CertificateChainRequest",
        Response::Command(cmd::CERTIFICATE_CHAIN_RESPONSE),
        &CHAIN_REQUEST_FIELDS,
        "M",
    )
    .privilege(A),
    CommandDef::response(
        cmd::CERTIFICATE_CHAIN_RESPONSE,
        "CertificateChainResponse",
        &CHAIN_RESPONSE_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::CSR_REQUEST,
        "CSRRequest",
        Response::Command(cmd::CSR_RESPONSE),
        &CSR_REQUEST_FIELDS,
        "M",
    )
    .privilege(A),
    CommandDef::response(cmd::CSR_RESPONSE, "CSRResponse", &CSR_RESPONSE_FIELDS, "M"),
    CommandDef::request(
        cmd::ADD_NOC,
        "AddNOC",
        Response::Command(cmd::NOC_RESPONSE),
        &ADD_NOC_FIELDS,
        "M",
    )
    .privilege(A),
    CommandDef::request(
        cmd::UPDATE_NOC,
        "UpdateNOC",
        Response::Command(cmd::NOC_RESPONSE),
        &UPDATE_NOC_FIELDS,
        "M",
    )
    .privilege(A)
    .fabric(),
    CommandDef::response(cmd::NOC_RESPONSE, "NOCResponse", &NOC_RESPONSE_FIELDS, "M"),
    CommandDef::request(
        cmd::UPDATE_FABRIC_LABEL,
        "UpdateFabricLabel",
        Response::Command(cmd::NOC_RESPONSE),
        &LABEL_FIELDS,
        "M",
    )
    .privilege(A)
    .fabric(),
    CommandDef::request(
        cmd::REMOVE_FABRIC,
        "RemoveFabric",
        Response::Command(cmd::NOC_RESPONSE),
        &REMOVE_FIELDS,
        "M",
    )
    .privilege(A),
    CommandDef::request(
        cmd::ADD_TRUSTED_ROOT_CERTIFICATE,
        "AddTrustedRootCertificate",
        Response::Status,
        &ROOT_FIELDS,
        "M",
    )
    .privilege(A),
    CommandDef::request(
        cmd::SET_VID_VERIFICATION_STATEMENT,
        "SetVIDVerificationStatement",
        Response::Status,
        &VID_STATEMENT_FIELDS,
        "M",
    )
    .privilege(A)
    .fabric(),
    CommandDef::request(
        cmd::SIGN_VID_VERIFICATION_REQUEST,
        "SignVIDVerificationRequest",
        Response::Command(cmd::SIGN_VID_VERIFICATION_RESPONSE),
        &SIGN_REQUEST_FIELDS,
        "M",
    )
    .privilege(A),
    CommandDef::response(
        cmd::SIGN_VID_VERIFICATION_RESPONSE,
        "SignVIDVerificationResponse",
        &SIGN_RESPONSE_FIELDS,
        "M",
    ),
];

/// The cluster definition (11.18).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "OperationalCredentials",
    revision: REVISION,
    classification: Classification::Utility,
    quality: 0,
    features: &[],
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

fn ctxt(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

/// A NOCs entry (11.18.4.4).
pub fn noc_entry(fb: &Fabric) -> Value {
    let mut m = vec![
        ctxt(1, Value::Bytes(fb.noc.clone())),
        ctxt(2, fb.icac.clone().map_or(Value::Null, Value::Bytes)),
    ];
    if let Some(v) = &fb.vvsc {
        m.push(ctxt(3, Value::Bytes(v.clone())));
    }
    m.push(Element::new(
        FABRIC_INDEX_TAG,
        Value::Unsigned(fb.index.into()),
    ));
    Value::Structure(m)
}

/// A Fabrics entry (11.18.4.5).
pub fn descriptor(fb: &Fabric) -> Value {
    let mut m = vec![
        ctxt(1, Value::Bytes(fb.root_public_key.to_vec())),
        ctxt(2, Value::Unsigned(fb.vendor_id.into())),
        ctxt(3, Value::Unsigned(fb.fabric_id)),
        ctxt(4, Value::Unsigned(fb.node_id)),
        ctxt(5, Value::Utf8(fb.label.clone())),
    ];
    if let Some(s) = &fb.vid_statement {
        m.push(ctxt(6, Value::Bytes(s.to_vec())));
    }
    m.push(Element::new(
        FABRIC_INDEX_TAG,
        Value::Unsigned(fb.index.into()),
    ));
    Value::Structure(m)
}

/// The NOCResponse to `command`; a refusal is logged with its reason, as
/// the administrator alone hears it otherwise.
fn noc_answer(
    command: &str,
    r: Result<(NocStatus, Option<u8>), crate::core::Refused>,
) -> Result<(NocStatus, Option<u8>), crate::core::Refused> {
    match &r {
        Ok((s, _)) if *s != NocStatus::Ok => log::warn!("{command} answered {s:?}"),
        Err(e) => log::warn!("{command} refused: {e:?}"),
        _ => {}
    }
    r
}

fn noc_response(status: NocStatus, index: Option<u8>) -> Invoked {
    let mut m = vec![ctxt(0, Value::Unsigned(status as u64))];
    if let Some(i) = index {
        m.push(ctxt(1, Value::Unsigned(i.into())));
    }
    Invoked::Response(cmd::NOC_RESPONSE, Value::Structure(m))
}

fn signed(id: u32, (elements, sig): (Vec<u8>, [u8; 64])) -> Invoked {
    Invoked::Response(
        id,
        Value::Structure(vec![
            ctxt(0, Value::Bytes(elements)),
            ctxt(1, Value::Bytes(sig.to_vec())),
        ]),
    )
}

/// The Operational Credentials server.
pub struct OperationalCredentials {
    core: Shared,
}

impl OperationalCredentials {
    /// A server over the node core.
    pub fn new(core: Shared) -> Self {
        Self { core }
    }
}

impl ClusterServer for OperationalCredentials {
    fn read(&self, req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        let c = lock(&self.core);
        let list = |f: fn(&Fabric) -> Value| {
            Value::Array(c.fabrics.iter().map(|x| Element::anonymous(f(x))).collect())
        };
        Ok(match attribute {
            attr::NOCS => list(noc_entry),
            attr::FABRICS => list(descriptor),
            attr::SUPPORTED_FABRICS => Value::Unsigned(c.commissioning.supported_fabrics.into()),
            attr::COMMISSIONED_FABRICS => Value::Unsigned(c.fabrics.len() as u64),
            attr::TRUSTED_ROOT_CERTIFICATES => Value::Array(
                c.trusted_roots()
                    .into_iter()
                    .map(|r| Element::anonymous(Value::Bytes(r)))
                    .collect(),
            ),
            attr::CURRENT_FABRIC_INDEX => Value::Unsigned(req.isd.fabric_index.into()),
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    fn invoke(&mut self, req: &mut Request<'_>, command: u32, fv: &Value) -> Invoked {
        let x = ctx(req);
        let c = &mut *lock(&self.core);
        let b = |n| fields::bytes(fv, n);
        let out = match command {
            cmd::ATTESTATION_REQUEST => match c.attestation_request(&x, b(0).unwrap_or(&[])) {
                Ok(r) => signed(cmd::ATTESTATION_RESPONSE, r),
                Err(e) => Invoked::Status(refused(e)),
            },
            cmd::CERTIFICATE_CHAIN_REQUEST => {
                match c.certificate_chain(fields::uint(fv, 0).unwrap_or(0)) {
                    Ok(cert) => Invoked::Response(
                        cmd::CERTIFICATE_CHAIN_RESPONSE,
                        Value::Structure(vec![ctxt(0, Value::Bytes(cert))]),
                    ),
                    Err(e) => Invoked::Status(refused(e)),
                }
            }
            cmd::CSR_REQUEST => {
                let update = fields::boolean(fv, 1).unwrap_or(false);
                match c.csr_request(&x, b(0).unwrap_or(&[]), update) {
                    Ok(r) => signed(cmd::CSR_RESPONSE, r),
                    Err(e) => Invoked::Status(refused(e)),
                }
            }
            cmd::ADD_NOC => {
                let ipk: [u8; 16] = b(2).and_then(|k| k.try_into().ok()).unwrap_or([0; 16]);
                match noc_answer(
                    "AddNOC",
                    c.add_noc(
                        &x,
                        b(0).unwrap_or(&[]),
                        b(1),
                        ipk,
                        fields::uint(fv, 3).unwrap_or(0),
                        fields::uint(fv, 4).unwrap_or(0) as u16,
                    ),
                ) {
                    Ok((s, i)) => {
                        // CORE-9.10.9.1-001: the invoking Administrator
                        // added the new fabric's admin entry to the ACL.
                        if let (Some(f), Some(e)) = (i, c.pending_admin_entry()) {
                            req.event(access_control::entry_changed_event(
                                req.isd,
                                req.now,
                                f,
                                access_control::ChangeType::Added,
                                Some(e),
                            ));
                        }
                        noc_response(s, i)
                    }
                    Err(e) => Invoked::Status(refused(e)),
                }
            }
            cmd::UPDATE_NOC => {
                match noc_answer("UpdateNOC", c.update_noc(&x, b(0).unwrap_or(&[]), b(1))) {
                    Ok((s, i)) => noc_response(s, i),
                    Err(e) => Invoked::Status(refused(e)),
                }
            }
            cmd::UPDATE_FABRIC_LABEL => {
                let (s, i) = c.update_fabric_label(&x, fields::string(fv, 0).unwrap_or(""));
                noc_response(s, i)
            }
            cmd::REMOVE_FABRIC => {
                let (s, i) = c.remove_fabric(fields::uint(fv, 0).unwrap_or(0) as u8);
                noc_response(s, i)
            }
            cmd::ADD_TRUSTED_ROOT_CERTIFICATE => {
                let r = b(0).unwrap_or(&[]);
                // An oversize value fails like any invalid encoding
                // (11.18.6.13).
                let res = if r.len() > CERT_MAX {
                    Err(crate::core::Refused::InvalidCommand)
                } else {
                    c.add_trusted_root(r)
                };
                Invoked::Status(res.map_or_else(refused, |()| StatusIB::SUCCESS))
            }
            cmd::SET_VID_VERIFICATION_STATEMENT => {
                let vid = fields::uint(fv, 0).map(|v| v as u16);
                let res = c.set_vid_verification_statement(&x, vid, b(1), b(2));
                Invoked::Status(res.map_or_else(refused, |()| StatusIB::SUCCESS))
            }
            cmd::SIGN_VID_VERIFICATION_REQUEST => {
                let index = fields::uint(fv, 0).unwrap_or(0) as u8;
                match c.sign_vid_verification(&x, index, b(1).unwrap_or(&[])) {
                    Ok((version, sig)) => Invoked::Response(
                        cmd::SIGN_VID_VERIFICATION_RESPONSE,
                        Value::Structure(vec![
                            ctxt(0, Value::Unsigned(index.into())),
                            ctxt(1, Value::Unsigned(version.into())),
                            ctxt(2, Value::Bytes(sig.to_vec())),
                        ]),
                    ),
                    Err(e) => Invoked::Status(refused(e)),
                }
            }
            _ => Invoked::Status(StatusIB::new(Status::UNSUPPORTED_COMMAND)),
        };
        flush(c, req);
        out
    }
}
