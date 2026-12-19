//! What an Administrator owes the Node Operational Credentials cluster as
//! its client (Core 11.18), and the related best practices of 13.6 and
//! 13.7: reading Attestation and NOCSR Elements, the order of the
//! credential commands, the AddNOC arguments, NOCResponse handling, fabric
//! labels, removing fabrics with the user's consent, trusting a fabric's
//! Vendor ID only once verified, and reviewing privileges before granting
//! them.
//!
//! Everything here is pure logic: the caller sends the commands and reads
//! the attributes.

use weft_cert::MatterCert;
use weft_tlv::{Element, Tag, Value};

use crate::dcl::vid::{Candidate, Verified};

/// The Node Operational Credentials cluster.
pub const CLUSTER_ID: u32 = 0x003E;

/// Command IDs of the cluster (11.18.6).
pub mod command {
    /// AttestationRequest.
    pub const ATTESTATION_REQUEST: u32 = 0x00;
    /// CSRRequest.
    pub const CSR_REQUEST: u32 = 0x04;
    /// AddNOC.
    pub const ADD_NOC: u32 = 0x06;
    /// UpdateNOC.
    pub const UPDATE_NOC: u32 = 0x07;
    /// UpdateFabricLabel.
    pub const UPDATE_FABRIC_LABEL: u32 = 0x09;
    /// RemoveFabric.
    pub const REMOVE_FABRIC: u32 = 0x0A;
    /// AddTrustedRootCertificate.
    pub const ADD_TRUSTED_ROOT_CERTIFICATE: u32 = 0x0B;
    /// SetVIDVerificationStatement.
    pub const SET_VID_VERIFICATION_STATEMENT: u32 = 0x0C;
    /// SignVIDVerificationRequest.
    pub const SIGN_VID_VERIFICATION_REQUEST: u32 = 0x0D;
    /// SignVIDVerificationResponse.
    pub const SIGN_VID_VERIFICATION_RESPONSE: u32 = 0x0E;
}

/// Whether a node supports Fabric Table Vendor ID Verification: its
/// cluster revision is 2 or later, or its AcceptedCommandList and
/// GeneratedCommandList carry the commands (11.18.6). `None` for a list
/// not read.
pub fn supports_vid_verification(
    cluster_revision: Option<u16>,
    accepted_commands: Option<&[u32]>,
    generated_commands: Option<&[u32]>,
) -> bool {
    let by_lists = match (accepted_commands, generated_commands) {
        (Some(a), Some(g)) => {
            a.contains(&command::SET_VID_VERIFICATION_STATEMENT)
                && a.contains(&command::SIGN_VID_VERIFICATION_REQUEST)
                && g.contains(&command::SIGN_VID_VERIFICATION_RESPONSE)
        }
        (Some(a), None) => {
            a.contains(&command::SET_VID_VERIFICATION_STATEMENT)
                && a.contains(&command::SIGN_VID_VERIFICATION_REQUEST)
        }
        _ => false,
    };
    by_lists || cluster_revision.is_some_and(|r| r >= 2)
}

/// Why a TLV payload from the node is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElementsError {
    /// Not TLV, or not an anonymous structure.
    Encoding,
    /// A defined field is missing, of the wrong type or length, or out of
    /// order.
    Field(&'static str),
}

fn top_fields(tlv: &[u8]) -> Result<Vec<Element>, ElementsError> {
    let el = Element::decode(tlv).map_err(|_| ElementsError::Encoding)?;
    match (el.tag, el.value) {
        (Tag::Anonymous, Value::Structure(m)) => Ok(m),
        _ => Err(ElementsError::Encoding),
    }
}

/// Walks a tag-ordered structure: the known context tags must come in
/// increasing order; unknown context tags are skipped; anything else is
/// kept for the caller.
fn walk(
    m: Vec<Element>,
    known: &[u8],
    mut take: impl FnMut(u8, Value) -> Result<(), ElementsError>,
) -> Result<Vec<Element>, ElementsError> {
    let mut last: Option<u8> = None;
    let mut rest = Vec::new();
    for e in m {
        match e.tag {
            Tag::Context(t) if known.contains(&t) => {
                if last.is_some_and(|l| t <= l) {
                    return Err(ElementsError::Field("tag order"));
                }
                last = Some(t);
                take(t, e.value)?;
            }
            // Reserved for future use: ignored.
            Tag::Context(_) => {}
            _ => rest.push(e),
        }
    }
    Ok(rest)
}

/// The Attestation Elements (11.18.4.6).
#[derive(Clone, Debug, PartialEq)]
pub struct AttestationElements {
    /// certification_declaration: the CMS-encoded declaration.
    pub certification_declaration: Vec<u8>,
    /// attestation_nonce.
    pub attestation_nonce: [u8; 32],
    /// timestamp, epoch-s.
    pub timestamp: u32,
    /// firmware_information.
    pub firmware_information: Option<Vec<u8>>,
    /// Vendor-specific fields, under fully qualified tags.
    pub vendor: Vec<Element>,
}

impl AttestationElements {
    /// Parses attestation_elements_message. Context tags the schema does
    /// not define are ignored.
    pub fn parse(tlv: &[u8]) -> Result<Self, ElementsError> {
        let (mut cd, mut nonce, mut ts, mut fw) = (None, None, None, None);
        let vendor = walk(top_fields(tlv)?, &[1, 2, 3, 4], |t, v| {
            match (t, v) {
                (1, Value::Bytes(b)) => cd = Some(b),
                (2, Value::Bytes(b)) if b.len() == 32 => {
                    nonce = Some(<[u8; 32]>::try_from(b.as_slice()).expect("length checked"));
                }
                (3, Value::Unsigned(n)) if n <= u64::from(u32::MAX) => ts = Some(n as u32),
                (4, Value::Bytes(b)) => fw = Some(b),
                (1, _) => return Err(ElementsError::Field("certification_declaration")),
                (2, _) => return Err(ElementsError::Field("attestation_nonce")),
                (3, _) => return Err(ElementsError::Field("timestamp")),
                _ => return Err(ElementsError::Field("firmware_information")),
            }
            Ok(())
        })?;
        Ok(Self {
            certification_declaration: cd
                .ok_or(ElementsError::Field("certification_declaration"))?,
            attestation_nonce: nonce.ok_or(ElementsError::Field("attestation_nonce"))?,
            timestamp: ts.ok_or(ElementsError::Field("timestamp"))?,
            firmware_information: fw,
            vendor,
        })
    }
}

/// The NOCSR Elements (11.18.4.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NocsrElements {
    /// csr: the PKCS #10 request, DER.
    pub csr: Vec<u8>,
    /// CSRNonce.
    pub csr_nonce: [u8; 32],
    /// vendor_reserved1 to vendor_reserved3.
    pub vendor_reserved: [Option<Vec<u8>>; 3],
}

impl NocsrElements {
    /// Parses nocsr_elements_message. Context tags the schema does not
    /// define are ignored.
    pub fn parse(tlv: &[u8]) -> Result<Self, ElementsError> {
        let (mut csr, mut nonce) = (None, None);
        let mut vr: [Option<Vec<u8>>; 3] = [None, None, None];
        walk(top_fields(tlv)?, &[1, 2, 3, 4, 5], |t, v| {
            match (t, v) {
                (1, Value::Bytes(b)) => csr = Some(b),
                (2, Value::Bytes(b)) if b.len() == 32 => {
                    nonce = Some(<[u8; 32]>::try_from(b.as_slice()).expect("length checked"));
                }
                (3..=5, Value::Bytes(b)) => vr[usize::from(t - 3)] = Some(b),
                (1, _) => return Err(ElementsError::Field("csr")),
                (2, _) => return Err(ElementsError::Field("CSRNonce")),
                _ => return Err(ElementsError::Field("vendor_reserved")),
            }
            Ok(())
        })?;
        Ok(Self {
            csr: csr.ok_or(ElementsError::Field("csr"))?,
            csr_nonce: nonce.ok_or(ElementsError::Field("CSRNonce"))?,
            vendor_reserved: vr,
        })
    }
}

/// Whether a Vendor ID may be given as AdminVendorID: not one Table 1
/// reserves, which leaves the Manufacturer Codes and the Test Vendor IDs
/// (0x0001 to 0xFFF4).
pub fn admin_vendor_id_allowed(v: u16) -> bool {
    (0x0001..=0xFFF4).contains(&v)
}

/// Why the client refuses to send a credentials command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SequenceError {
    /// AddNOC or UpdateNOC before a CSRResponse was received.
    NoCsrResponse,
    /// AddNOC or UpdateNOC before the Attestation Procedure, while the
    /// sequence asks for it.
    NotAttested,
    /// The CSRResponse's nonce is not the one sent.
    CsrNonce,
    /// The NOCSR Elements could not be read.
    Elements(ElementsError),
    /// AdminVendorID is a reserved Vendor ID.
    AdminVendorId,
    /// A certificate argument is longer than 400 octets.
    CertificateLength,
    /// The fabric label is longer than 32 octets.
    LabelLength,
    /// Commissioning would complete without a fabric label.
    NoLabel,
}

/// The arguments of AddNOC (11.18.6.8) or UpdateNOC (11.18.6.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NocArgs {
    /// NOCValue.
    pub noc: Vec<u8>,
    /// ICACValue.
    pub icac: Option<Vec<u8>>,
    /// IPKValue (AddNOC only).
    pub ipk: [u8; 16],
    /// CaseAdminSubject (AddNOC only).
    pub case_admin_subject: u64,
    /// AdminVendorId (AddNOC only): the Vendor ID of the entity issuing
    /// the command.
    pub admin_vendor_id: u16,
}

impl NocArgs {
    /// Whether CaseAdminSubject is one of the subjects (node IDs or CASE
    /// Authenticated Tag subjects) the invoking entity holds itself, as
    /// 11.18.6.8 recommends.
    pub fn admin_subject_is_ours(&self, our_subjects: &[u64]) -> bool {
        our_subjects.contains(&self.case_admin_subject)
    }
}

/// The order of the commands that give a node an operational identity
/// (11.18.6.8, 11.18.6.9, 11.18.6.11): attestation, CSRRequest and its
/// response, AddNOC or UpdateNOC, and a fabric label before commissioning
/// completes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NocSequence {
    require_attestation: bool,
    attested: bool,
    csr_nonce: Option<[u8; 32]>,
    csr: Option<NocsrElements>,
    label: Option<String>,
    for_update: bool,
}

impl NocSequence {
    /// A sequence for AddNOC (`for_update` false) or UpdateNOC that
    /// performs the Attestation Procedure first, as the spec recommends.
    pub fn new(for_update: bool) -> Self {
        Self {
            require_attestation: true,
            attested: false,
            csr_nonce: None,
            csr: None,
            label: None,
            for_update,
        }
    }

    /// A sequence that goes without the Attestation Procedure, by the
    /// caller's explicit choice (an UpdateNOC on a node attested before,
    /// for instance).
    pub fn without_attestation(for_update: bool) -> Self {
        Self {
            require_attestation: false,
            ..Self::new(for_update)
        }
    }

    /// Records that the Attestation Procedure succeeded.
    pub fn attested(&mut self) {
        self.attested = true;
    }

    /// Records the CSRNonce sent with CSRRequest.
    pub fn csr_requested(&mut self, nonce: [u8; 32]) {
        self.csr_nonce = Some(nonce);
        self.csr = None;
    }

    /// Takes the CSRResponse's NOCSR Elements: they must carry the nonce
    /// sent.
    pub fn csr_response(&mut self, nocsr_elements: &[u8]) -> Result<&NocsrElements, SequenceError> {
        let e = NocsrElements::parse(nocsr_elements).map_err(SequenceError::Elements)?;
        if Some(e.csr_nonce) != self.csr_nonce {
            return Err(SequenceError::CsrNonce);
        }
        Ok(self.csr.insert(e))
    }

    /// Checks AddNOC or UpdateNOC arguments, and that the command may be
    /// sent now.
    pub fn noc_command(&self, args: &NocArgs) -> Result<u32, SequenceError> {
        if self.csr.is_none() {
            return Err(SequenceError::NoCsrResponse);
        }
        if self.require_attestation && !self.attested {
            return Err(SequenceError::NotAttested);
        }
        if args.noc.len() > 400 || args.icac.as_ref().is_some_and(|i| i.len() > 400) {
            return Err(SequenceError::CertificateLength);
        }
        if self.for_update {
            return Ok(command::UPDATE_NOC);
        }
        if !admin_vendor_id_allowed(args.admin_vendor_id) {
            return Err(SequenceError::AdminVendorId);
        }
        Ok(command::ADD_NOC)
    }

    /// The UpdateFabricLabel argument, recorded as set once the node
    /// answers OK.
    pub fn fabric_label(&mut self, label: &str) -> Result<String, SequenceError> {
        if label.len() > 32 {
            return Err(SequenceError::LabelLength);
        }
        self.label = Some(label.to_owned());
        Ok(label.to_owned())
    }

    /// Whether commissioning may complete: a new fabric has its label.
    pub fn ready_to_complete(&self) -> Result<(), SequenceError> {
        if !self.for_update && self.label.is_none() {
            return Err(SequenceError::NoLabel);
        }
        Ok(())
    }
}

/// NodeOperationalCertStatusEnum (11.18.4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NocStatus {
    /// OK.
    Ok,
    /// InvalidPublicKey.
    InvalidPublicKey,
    /// InvalidNodeOpId.
    InvalidNodeOpId,
    /// InvalidNOC.
    InvalidNoc,
    /// MissingCsr.
    MissingCsr,
    /// TableFull.
    TableFull,
    /// InvalidAdminSubject.
    InvalidAdminSubject,
    /// FabricConflict.
    FabricConflict,
    /// LabelConflict.
    LabelConflict,
    /// InvalidFabricIndex.
    InvalidFabricIndex,
    /// A value this implementation does not know.
    Unknown(u8),
}

impl NocStatus {
    /// The status for an enumeration value.
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Ok,
            1 => Self::InvalidPublicKey,
            2 => Self::InvalidNodeOpId,
            3 => Self::InvalidNoc,
            4 => Self::MissingCsr,
            5 => Self::TableFull,
            6 => Self::InvalidAdminSubject,
            9 => Self::FabricConflict,
            10 => Self::LabelConflict,
            11 => Self::InvalidFabricIndex,
            v => Self::Unknown(v),
        }
    }
}

/// A NOCResponse (11.18.6.10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NocResponse {
    /// StatusCode.
    pub status: NocStatus,
    /// FabricIndex.
    pub fabric_index: Option<u8>,
    debug_text: Option<String>,
}

impl NocResponse {
    /// Parses the command fields.
    pub fn parse(tlv: &[u8]) -> Result<Self, ElementsError> {
        let (mut status, mut fi, mut dt) = (None, None, None);
        walk(top_fields(tlv)?, &[0, 1, 2], |t, v| {
            match (t, v) {
                (0, Value::Unsigned(n)) if n <= 0xFF => status = Some(NocStatus::from_u8(n as u8)),
                (1, Value::Unsigned(n)) if (1..=254).contains(&n) => fi = Some(n as u8),
                (2, Value::Utf8(s)) if s.len() <= 128 => dt = Some(s),
                (0, _) => return Err(ElementsError::Field("StatusCode")),
                (1, _) => return Err(ElementsError::Field("FabricIndex")),
                _ => return Err(ElementsError::Field("DebugText")),
            }
            Ok(())
        })?;
        Ok(Self {
            status: status.ok_or(ElementsError::Field("StatusCode"))?,
            fabric_index: fi,
            debug_text: dt,
        })
    }

    /// A message fit for a user interface. DebugText never appears in it.
    pub fn user_message(&self) -> &'static str {
        match self.status {
            NocStatus::Ok => "Done.",
            NocStatus::InvalidPublicKey
            | NocStatus::InvalidNodeOpId
            | NocStatus::InvalidNoc
            | NocStatus::MissingCsr
            | NocStatus::InvalidAdminSubject => "The device refused its credentials.",
            NocStatus::TableFull => "The device cannot join any more fabrics.",
            NocStatus::FabricConflict => "The device is already on this fabric.",
            NocStatus::LabelConflict => "Another fabric on the device already uses this name.",
            NocStatus::InvalidFabricIndex => "The device has no such fabric.",
            NocStatus::Unknown(_) => "The device reported an unknown error.",
        }
    }

    /// The text for logs and crash reports, DebugText included.
    pub fn diagnostics(&self) -> String {
        match &self.debug_text {
            Some(d) => format!("{:?} {:?}: {d}", self.status, self.fabric_index),
            None => format!("{:?} {:?}", self.status, self.fabric_index),
        }
    }
}

/// One entry of a node's Fabrics attribute, as read by the client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FabricEntry {
    /// FabricIndex.
    pub fabric_index: u8,
    /// RootPublicKey.
    pub root_public_key: Vec<u8>,
    /// VendorID: a claim until verified.
    pub vendor_id: u16,
    /// FabricID.
    pub fabric_id: u64,
    /// NodeID.
    pub node_id: u64,
    /// Label.
    pub label: String,
    /// VIDVerificationStatement.
    pub vid_verification_statement: Option<Vec<u8>>,
}

/// What a fabric's VendorID may be taken to mean.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VendorClaim {
    /// Verified by the Fabric Table Vendor ID Verification Procedure on
    /// the fabric as it reads now.
    Verified(u16),
    /// Not verified: the value may not be trusted or shown as genuine.
    Unverified(u16),
}

impl FabricEntry {
    /// The fabric's Vendor ID, trusted only when `verified` came from the
    /// Fabric Table Vendor ID Verification Procedure run on this very
    /// fabric data (11.18.4.5); a verification made before the VendorID
    /// or VIDVerificationStatement changed no longer counts.
    pub fn vendor(&self, verified: Option<&Verified>, chain: &NocChain<'_>) -> VendorClaim {
        let c = self.candidate(chain);
        match verified {
            Some(v) if v.vendor_id == self.vendor_id && v.still_applies(&c) => {
                VendorClaim::Verified(self.vendor_id)
            }
            _ => VendorClaim::Unverified(self.vendor_id),
        }
    }

    /// The fabric as the verification procedure takes it.
    pub fn candidate<'a>(&'a self, chain: &NocChain<'a>) -> Candidate<'a> {
        Candidate {
            fabric_index: self.fabric_index,
            root_public_key: &self.root_public_key,
            fabric_id: self.fabric_id,
            vendor_id: self.vendor_id,
            statement: self.vid_verification_statement.as_deref(),
            noc: chain.noc,
            icac: chain.icac,
            vvsc: chain.vvsc,
            rcac: chain.rcac,
        }
    }
}

/// The NOCs and TrustedRootCertificates entries of one fabric.
#[derive(Clone, Copy, Debug)]
pub struct NocChain<'a> {
    /// NOC.
    pub noc: &'a [u8],
    /// ICAC.
    pub icac: Option<&'a [u8]>,
    /// VVSC.
    pub vvsc: Option<&'a [u8]>,
    /// The fabric's trusted root.
    pub rcac: &'a [u8],
}

/// What a user is shown before agreeing to remove a fabric that is not
/// the Administrator's own (11.18.6.12): everything known about it and
/// about the node's other fabrics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsentPrompt {
    /// The fabric to remove.
    pub target: FabricEntry,
    /// What its Vendor ID may be taken to mean.
    pub vendor: VendorClaim,
    /// The vendor's display name from the ledger, when the Vendor ID is
    /// verified and the ledger knows it.
    pub vendor_name: Option<String>,
    /// The node's other fabrics, label and vendor claim.
    pub others: Vec<(String, VendorClaim)>,
}

/// The user's explicit consent to remove one fabric, given on a prompt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Consent {
    fabric_index: u8,
    fabric_id: u64,
    root_public_key: Vec<u8>,
}

impl ConsentPrompt {
    /// The user agreed, having seen this prompt.
    pub fn accept(&self) -> Consent {
        Consent {
            fabric_index: self.target.fabric_index,
            fabric_id: self.target.fabric_id,
            root_public_key: self.target.root_public_key.clone(),
        }
    }
}

/// One step of removing a fabric.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RemovalStep {
    /// Invoke RevokeCommissioning of the Administrator Commissioning
    /// cluster.
    RevokeCommissioning,
    /// Invoke RemoveFabric. When `await_response` is false, the session
    /// goes with the fabric: end it rather than wait for a response.
    RemoveFabric {
        /// The FabricIndex.
        fabric_index: u8,
        /// Whether a NOCResponse can be expected.
        await_response: bool,
    },
    /// Once the removal succeeded, invoke RevokeCommissioning again.
    RevokeCommissioningAfterSuccess,
    /// Tell the fabric's own administrator, by whatever means the
    /// application has, that the fabric was removed.
    NotifyOtherAdministrator {
        /// The removed fabric's Vendor ID claim.
        vendor: VendorClaim,
        /// Its label.
        label: String,
    },
}

/// The steps to remove `target` from a node whose Fabrics attribute reads
/// `all`, invoked by an Administrator on `own` (its own fabric index on
/// the node), over CASE when `over_case`.
///
/// Removing another administrator's fabric needs `consent` given on the
/// prompt the `Err` carries; the prompt lists every fabric with its label
/// and Vendor ID claim.
pub fn plan_removal(
    target: &FabricEntry,
    all: &[FabricEntry],
    own: Option<u8>,
    over_case: bool,
    consent: Option<&Consent>,
    vendor_claims: &dyn Fn(&FabricEntry) -> VendorClaim,
    vendor_name: Option<String>,
) -> Result<Vec<RemovalStep>, Box<ConsentPrompt>> {
    let ours = own == Some(target.fabric_index);
    let consented = consent.is_some_and(|c| {
        c.fabric_index == target.fabric_index
            && c.fabric_id == target.fabric_id
            && c.root_public_key == target.root_public_key
    });
    if !ours && !consented {
        return Err(Box::new(ConsentPrompt {
            target: target.clone(),
            vendor: vendor_claims(target),
            vendor_name: match vendor_claims(target) {
                VendorClaim::Verified(_) => vendor_name,
                VendorClaim::Unverified(_) => None,
            },
            others: all
                .iter()
                .filter(|f| f.fabric_index != target.fabric_index)
                .map(|f| (f.label.clone(), vendor_claims(f)))
                .collect(),
        }));
    }
    let last = all.len() == 1 && all[0].fabric_index == target.fabric_index;
    // Removing the session's own fabric, or the last one, tears the
    // session down: no response can be expected, and nothing can follow.
    let session_survives = !ours && !last;
    let mut steps = Vec::new();
    if over_case {
        steps.push(RemovalStep::RevokeCommissioning);
    }
    steps.push(RemovalStep::RemoveFabric {
        fabric_index: target.fabric_index,
        await_response: session_survives,
    });
    if over_case && session_survives {
        steps.push(RemovalStep::RevokeCommissioningAfterSuccess);
    }
    if !ours {
        steps.push(RemovalStep::NotifyOtherAdministrator {
            vendor: vendor_claims(target),
            label: target.label.clone(),
        });
    }
    Ok(steps)
}

/// Why a root is not offered with AddTrustedRootCertificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootRefusal {
    /// Not a valid Matter RCAC.
    Invalid,
    /// Not one of the roots the Administrator trusts.
    NotTrusted,
}

/// Checks a root before AddTrustedRootCertificate: a valid RCAC, and one
/// of the roots the Administrator itself trusts (13.6.2 e).
pub fn root_to_add(rcac: &[u8], trusted: &[Vec<u8>]) -> Result<(), RootRefusal> {
    let c = MatterCert::decode(rcac).map_err(|_| RootRefusal::Invalid)?;
    weft_cert::chain::check_root(&c).map_err(|_| RootRefusal::Invalid)?;
    if trusted.iter().any(|t| t == rcac) {
        Ok(())
    } else {
        Err(RootRefusal::NotTrusted)
    }
}

/// Access Control privileges (9.10.5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Privilege {
    /// View.
    View,
    /// ProxyView.
    ProxyView,
    /// Operate.
    Operate,
    /// Manage.
    Manage,
    /// Administer.
    Administer,
}

/// What reviewing a privilege grant found (13.6.2 g, 13.6.9 a).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Review {
    /// Nothing needs the user's attention.
    Fine,
    /// The user has to confirm the grant, for the reasons given.
    Confirm(Vec<Concern>),
}

/// A reason to ask the user before granting a privilege.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Concern {
    /// Operate or more on a safety-critical device (a door lock, a smoke
    /// and CO alarm, and the like).
    SafetyCritical,
    /// The subject is a bridge: every bridged device it exposes gains the
    /// privilege, not just one.
    WholeBridge,
}

/// Device types whose control is safety-critical: Door Lock, Door Lock
/// Controller, Smoke CO Alarm, Window Covering, Water Valve, Closure,
/// and the Evse and Water Heater energy devices.
pub const SAFETY_CRITICAL_DEVICE_TYPES: [u32; 8] = [
    0x000A, 0x000B, 0x0076, 0x0202, 0x0042, 0x0230, 0x050C, 0x050F,
];

/// The Aggregator device type, which a bridge's root endpoint carries.
pub const AGGREGATOR_DEVICE_TYPE: u32 = 0x000E;

/// Reviews granting `privilege` on a target node with `target_types`
/// device types to a subject node with `subject_types` device types.
pub fn review_grant(privilege: Privilege, target_types: &[u32], subject_types: &[u32]) -> Review {
    let mut c = Vec::new();
    if privilege >= Privilege::Operate
        && target_types
            .iter()
            .any(|t| SAFETY_CRITICAL_DEVICE_TYPES.contains(t))
    {
        c.push(Concern::SafetyCritical);
    }
    if privilege >= Privilege::Operate && subject_types.contains(&AGGREGATOR_DEVICE_TYPE) {
        c.push(Concern::WholeBridge);
    }
    if c.is_empty() {
        Review::Fine
    } else {
        Review::Confirm(c)
    }
}

/// The devices a commissioner set up over NFC and still expects on the
/// operational network (13.7, CM276). Once the second phase ends, the
/// ones that never appeared are the ones to tell the user about: they may
/// have been commissioned again over NFC by someone else.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NfcFollowUp {
    pending: Vec<u64>,
}

impl NfcFollowUp {
    /// The first, NFC, phase finished for the node that will be `node_id`.
    pub fn first_phase_done(&mut self, node_id: u64) {
        if !self.pending.contains(&node_id) {
            self.pending.push(node_id);
        }
    }

    /// The node was reached on the operational network.
    pub fn appeared(&mut self, node_id: u64) {
        self.pending.retain(|n| *n != node_id);
    }

    /// The second phase is over: the nodes the user must be told did not
    /// appear. They are dropped from the list once reported.
    pub fn second_phase_over(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.pending)
    }
}
