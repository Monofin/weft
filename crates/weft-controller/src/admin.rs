//! What an administrator does on a commissioned node: opening a
//! commissioning window for another administrator (5.6, 11.19, 12.3,
//! 12.4), writing access control lists whole (6.6.2.1.2), managing group
//! membership with Groupcast (2.12.3), checking a fabric's Vendor ID
//! (6.4.10), and keeping up with updated Terms and Conditions (5.7.4.6).

use weft_cert::MatterCert;
use weft_cert::vid::{
    CHALLENGE_LEN, FabricReference, Statement, VerificationRequest, verify_verification,
};
use weft_cert::x509::X509;
use weft_crypto::spake2p::VerifierValues;
use weft_crypto::{Drbg, PbkdfParams, PublicKey, Signature};
use weft_im::{AttributeData, AttributePath, Status};
use weft_onboarding::{
    Capabilities, CommissioningFlow, Discriminator, Extensions, ManualCode, Passcode, Payload,
};
use weft_tlv::{Element, Value};

use crate::commissioning::Request;
use crate::fields::{self, structure};
use crate::ids::{
    access_control as ac, administrator_commissioning as adc, general_commissioning as gc,
    groupcast as gcast, operational_credentials as oc,
};
use crate::revocation::{issued_by, self_signed};

fn timed(endpoint: u16, cluster: u32, command: u32, f: Vec<(u8, Value)>) -> Request {
    Request::Invoke {
        endpoint,
        cluster,
        command,
        fields: structure(f),
        response: None,
        timed: true,
        wait: true,
    }
}

fn u(v: u64) -> Value {
    Value::Unsigned(v)
}

// ----- commissioning windows -----------------------------------------------------

/// The fewest PBKDF iterations allowed (3.9).
pub const MIN_ITERATIONS: u32 = 1000;
/// The most PBKDF iterations allowed.
pub const MAX_ITERATIONS: u32 = 100_000;

/// A window opened with the Enhanced Commissioning Method: the passcode
/// is new and known only here, and only its verifier goes to the node.
#[derive(Clone, Debug)]
pub struct EnhancedWindow {
    /// The ephemeral passcode.
    pub passcode: Passcode,
    /// The discriminator the node will announce.
    pub discriminator: Discriminator,
    /// The PBKDF parameters.
    pub pbkdf: PbkdfParams,
    /// How long the window stays open, in seconds.
    pub timeout: u16,
}

impl EnhancedWindow {
    /// A new window: a random passcode, discriminator and salt, and
    /// `iterations` clamped to the allowed range.
    pub fn new(timeout: u16, iterations: u32, drbg: &mut Drbg) -> Self {
        let mut salt = [0u8; 32];
        drbg.generate(&mut salt, b"pbkdf salt");
        Self {
            passcode: Passcode::generate(drbg),
            discriminator: Discriminator::random(drbg),
            pbkdf: PbkdfParams {
                iterations: iterations.clamp(MIN_ITERATIONS, MAX_ITERATIONS),
                salt: salt.to_vec(),
            },
            timeout,
        }
    }

    /// OpenCommissioningWindow, a timed invoke on the root endpoint.
    pub fn request(&self) -> Request {
        let v = VerifierValues::derive(self.passcode.value(), &self.pbkdf)
            .expect("passcode and parameters are valid");
        timed(
            0,
            adc::ID,
            adc::OPEN_COMMISSIONING_WINDOW,
            vec![
                (0, u(u64::from(self.timeout))),
                (1, Value::Bytes(v.to_bytes().to_vec())),
                (2, u(u64::from(self.discriminator.value()))),
                (3, u(u64::from(self.pbkdf.iterations))),
                (4, Value::Bytes(self.pbkdf.salt.clone())),
            ],
        )
    }

    /// The onboarding payload for the new administrator: standard flow,
    /// on the IP network.
    pub fn payload(&self, vendor_id: u16, product_id: u16) -> Payload {
        Payload {
            vendor_id,
            product_id,
            flow: CommissioningFlow::Standard,
            capabilities: Capabilities::ON_NETWORK,
            discriminator: self.discriminator,
            passcode: self.passcode.clone(),
            extensions: Extensions::default(),
        }
    }

    /// The Manual Pairing Code for the same window.
    pub fn manual_code(&self) -> ManualCode {
        ManualCode {
            short_discriminator: (self.discriminator.value() >> 8) as u8,
            passcode: self.passcode.clone(),
            vendor_product: None,
        }
    }
}

/// OpenBasicCommissioningWindow: the node's own passcode is used.
pub fn open_basic_commissioning_window(timeout: u16) -> Request {
    timed(
        0,
        adc::ID,
        adc::OPEN_BASIC_COMMISSIONING_WINDOW,
        vec![(0, u(u64::from(timeout)))],
    )
}

/// RevokeCommissioning: closes a window this or another administrator
/// opened.
pub fn revoke_commissioning() -> Request {
    timed(0, adc::ID, adc::REVOKE_COMMISSIONING, vec![])
}

// ----- access control ------------------------------------------------------------

/// The privilege of an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Privilege {
    /// View.
    View = 1,
    // 2, Proxy View, is deprecated and left out.
    /// Operate.
    Operate = 3,
    /// Manage.
    Manage = 4,
    /// Administer.
    Administer = 5,
}

/// The authentication mode of an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AuthMode {
    /// CASE.
    Case = 2,
    /// Group.
    Group = 3,
}

/// One target: a cluster, an endpoint, or a device type, as the entry
/// allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    /// Cluster.
    pub cluster: Option<u32>,
    /// Endpoint.
    pub endpoint: Option<u16>,
    /// Device type.
    pub device_type: Option<u32>,
}

/// An Access Control Entry to write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AclEntry {
    /// Privilege.
    pub privilege: Privilege,
    /// Authentication mode.
    pub auth_mode: AuthMode,
    /// Subjects; empty is the wildcard (any subject).
    pub subjects: Vec<u64>,
    /// Targets; empty is the wildcard (everything).
    pub targets: Vec<Target>,
}

impl AclEntry {
    /// An AccessControlEntryStruct as read; `None` for one this side
    /// cannot represent (PASE auth mode, or a field out of range).
    pub fn parse(v: &Value) -> Option<Self> {
        let privilege = match fields::uint(v, 1)? {
            1 => Privilege::View,
            3 => Privilege::Operate,
            4 => Privilege::Manage,
            5 => Privilege::Administer,
            _ => return None,
        };
        let auth_mode = match fields::uint(v, 2)? {
            2 => AuthMode::Case,
            3 => AuthMode::Group,
            _ => return None,
        };
        let subjects = fields::items(fields::field(v, 3)?)
            .into_iter()
            .map(fields::as_uint)
            .collect::<Option<Vec<_>>>()?;
        let opt = |t: &Value, n: u8| match fields::field(t, n) {
            None | Some(Value::Null) => Some(None),
            Some(x) => fields::as_uint(x).map(Some),
        };
        let targets = fields::items(fields::field(v, 4)?)
            .into_iter()
            .map(|t| {
                Some(Target {
                    cluster: opt(t, 0)?.map(u32::try_from).transpose().ok()?,
                    endpoint: opt(t, 1)?.map(u16::try_from).transpose().ok()?,
                    device_type: opt(t, 2)?.map(u32::try_from).transpose().ok()?,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            privilege,
            auth_mode,
            subjects,
            targets,
        })
    }

    /// Whether the entry gives `subject` at least `privilege` over CASE on
    /// this cluster of this endpoint.
    pub fn grants(&self, subject: u64, privilege: Privilege, endpoint: u16, cluster: u32) -> bool {
        self.auth_mode == AuthMode::Case
            && self.privilege >= privilege
            && (self.subjects.is_empty() || self.subjects.contains(&subject))
            && (self.targets.is_empty()
                || self.targets.iter().any(|t| {
                    t.device_type.is_none()
                        && t.endpoint.is_none_or(|e| e == endpoint)
                        && t.cluster.is_none_or(|c| c == cluster)
                }))
    }

    /// Whether the entry grants to any subject.
    pub fn wildcard_subject(&self) -> bool {
        self.subjects.is_empty()
    }

    /// The AccessControlEntryStruct value.
    pub fn value(&self) -> Value {
        let list = |v: Vec<Value>| -> Value {
            if v.is_empty() {
                Value::Null
            } else {
                Value::Array(v.into_iter().map(Element::anonymous).collect())
            }
        };
        let opt = |v: Option<u64>| v.map_or(Value::Null, u);
        structure(vec![
            (1, u(self.privilege as u64)),
            (2, u(self.auth_mode as u64)),
            (3, list(self.subjects.iter().map(|s| u(*s)).collect())),
            (
                4,
                list(
                    self.targets
                        .iter()
                        .map(|t| {
                            structure(vec![
                                (0, opt(t.cluster.map(u64::from))),
                                (1, opt(t.endpoint.map(u64::from))),
                                (2, opt(t.device_type.map(u64::from))),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
    }
}

/// Why an ACL was not written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AclError {
    /// An entry would grant to any subject and that was not asked for.
    WildcardSubject,
    /// No entry would leave this administrator with Administer over CASE.
    NoAdministrator,
}

/// The whole ACL as one write, so that the node never holds a partial
/// list in which a removed subject or target turns an entry into a
/// wildcard. A wildcard subject is refused unless `allow_wildcard`, and
/// the list must keep `admin` an Administer subject over CASE.
pub fn write_acl(
    entries: &[AclEntry],
    admin: u64,
    allow_wildcard: bool,
) -> Result<Request, AclError> {
    if !allow_wildcard && entries.iter().any(AclEntry::wildcard_subject) {
        return Err(AclError::WildcardSubject);
    }
    let keeps_admin = entries.iter().any(|e| {
        e.privilege == Privilege::Administer
            && e.auth_mode == AuthMode::Case
            && e.targets.is_empty()
            && (e.subjects.is_empty() || e.subjects.contains(&admin))
    });
    if !keeps_admin {
        return Err(AclError::NoAdministrator);
    }
    Ok(Request::Write(vec![AttributeData {
        data_version: None,
        path: AttributePath::new(0, ac::ID, ac::attr::ACL),
        data: Value::Array(
            entries
                .iter()
                .map(|e| Element::anonymous(e.value()))
                .collect(),
        ),
    }]))
}

/// The entry a Trusted Time Source's ACL needs so that a node it serves
/// may read its Time Synchronization cluster: `None` when `acl` already
/// grants that. The caller writes the whole list back with
/// [`write_acl`].
pub fn time_source_view(acl: &[AclEntry], commissionee: u64, endpoint: u16) -> Option<AclEntry> {
    let cluster = crate::ids::time_synchronization::ID;
    if acl
        .iter()
        .any(|e| e.grants(commissionee, Privilege::View, endpoint, cluster))
    {
        return None;
    }
    Some(AclEntry {
        privilege: Privilege::View,
        auth_mode: AuthMode::Case,
        subjects: vec![commissionee],
        targets: vec![Target {
            cluster: Some(cluster),
            endpoint: Some(endpoint),
            device_type: None,
        }],
    })
}

// ----- groups ----------------------------------------------------------------------

/// One MembershipStruct of the Groupcast Membership attribute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Membership {
    /// GroupID.
    pub group_id: u16,
    /// Endpoints.
    pub endpoints: Vec<u16>,
    /// KeySetID.
    pub key_set_id: u16,
    /// HasAuxiliaryACL.
    pub has_auxiliary_acl: Option<bool>,
    /// McastAddrPolicy.
    pub mcast_addr_policy: u8,
}

/// The node's group configuration on this fabric, from the Groupcast
/// Membership attribute: where administrators look (2.12.3).
pub fn membership_path(endpoint: u16) -> AttributePath {
    AttributePath::new(endpoint, gcast::ID, gcast::MEMBERSHIP)
}

/// Reads the Membership attribute's value; entries that do not decode
/// are left out.
pub fn membership(v: &Value) -> Vec<Membership> {
    fields::items(v)
        .into_iter()
        .filter_map(|m| {
            Some(Membership {
                group_id: fields::uint(m, 0)? as u16,
                endpoints: fields::field(m, 1)
                    .map(fields::items)
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(fields::as_uint)
                    .map(|e| e as u16)
                    .collect(),
                key_set_id: fields::uint(m, 2)? as u16,
                has_auxiliary_acl: fields::field(m, 3).and_then(fields::as_bool),
                mcast_addr_policy: fields::uint(m, 4).unwrap_or(0) as u8,
            })
        })
        .collect()
}

/// JoinGroup.
pub fn join_group(
    endpoint: u16,
    group_id: u16,
    endpoints: &[u16],
    key_set_id: u16,
    key: Option<[u8; 16]>,
) -> Request {
    let mut f = vec![
        (0, u(u64::from(group_id))),
        (
            1,
            Value::Array(
                endpoints
                    .iter()
                    .map(|e| Element::anonymous(u(u64::from(*e))))
                    .collect(),
            ),
        ),
        (2, u(u64::from(key_set_id))),
    ];
    if let Some(k) = key {
        f.push((3, Value::Bytes(k.to_vec())));
    }
    Request::Invoke {
        endpoint,
        cluster: gcast::ID,
        command: gcast::JOIN_GROUP,
        fields: structure(f),
        response: None,
        timed: false,
        wait: true,
    }
}

/// The optional fields of JoinGroup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JoinOptions {
    /// UseAuxiliaryACL (Listener nodes).
    pub use_auxiliary_acl: Option<bool>,
    /// ReplaceEndpoints (Listener nodes): the endpoints given replace the
    /// group's, instead of being added to them.
    pub replace_endpoints: Option<bool>,
    /// McastAddrPolicy: 0 for the IANA address, 1 for the per-group
    /// address (PerGroup feature).
    pub mcast_addr_policy: Option<u8>,
}

/// JoinGroup with its optional fields.
pub fn join_group_with(
    endpoint: u16,
    group_id: u16,
    endpoints: &[u16],
    key_set_id: u16,
    key: Option<[u8; 16]>,
    options: JoinOptions,
) -> Request {
    let mut r = join_group(endpoint, group_id, endpoints, key_set_id, key);
    if let Request::Invoke {
        fields: Value::Structure(m),
        ..
    } = &mut r
    {
        let mut put = |t: u8, v: Value| m.push(Element::new(weft_tlv::Tag::Context(t), v));
        if let Some(b) = options.use_auxiliary_acl {
            put(4, Value::Bool(b));
        }
        if let Some(b) = options.replace_endpoints {
            put(5, Value::Bool(b));
        }
        if let Some(p) = options.mcast_addr_policy {
            put(6, u(u64::from(p)));
        }
    }
    r
}

/// ConfigureAuxiliaryACL: turns the Auxiliary ACL entries of a joined
/// group on or off.
pub fn configure_auxiliary_acl(endpoint: u16, group_id: u16, use_auxiliary_acl: bool) -> Request {
    Request::Invoke {
        endpoint,
        cluster: gcast::ID,
        command: gcast::CONFIGURE_AUXILIARY_ACL,
        fields: structure(vec![
            (0, u(u64::from(group_id))),
            (1, Value::Bool(use_auxiliary_acl)),
        ]),
        response: None,
        timed: false,
        wait: true,
    }
}

/// LeaveGroup: every endpoint when `endpoints` is empty; group 0 is every
/// group of the fabric.
pub fn leave_group(endpoint: u16, group_id: u16, endpoints: &[u16]) -> Request {
    let mut f = vec![(0, u(u64::from(group_id)))];
    if !endpoints.is_empty() {
        f.push((
            1,
            Value::Array(
                endpoints
                    .iter()
                    .map(|e| Element::anonymous(u(u64::from(*e))))
                    .collect(),
            ),
        ));
    }
    Request::Invoke {
        endpoint,
        cluster: gcast::ID,
        command: gcast::LEAVE_GROUP,
        fields: structure(f),
        response: Some(gcast::LEAVE_GROUP_RESPONSE),
        timed: false,
        wait: true,
    }
}

/// UpdateGroupKey.
pub fn update_group_key(
    endpoint: u16,
    group_id: u16,
    key_set_id: u16,
    key: Option<[u8; 16]>,
) -> Request {
    let mut f = vec![(0, u(u64::from(group_id))), (1, u(u64::from(key_set_id)))];
    if let Some(k) = key {
        f.push((2, Value::Bytes(k.to_vec())));
    }
    Request::Invoke {
        endpoint,
        cluster: gcast::ID,
        command: gcast::UPDATE_GROUP_KEY,
        fields: structure(f),
        response: None,
        timed: false,
        wait: true,
    }
}

// ----- Vendor ID verification ----------------------------------------------------

/// One Operational Trust Anchors entry of the ledger for a Vendor ID,
/// certificate as DER.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustAnchor {
    /// The certificate.
    pub certificate: Vec<u8>,
    /// IsRoot.
    pub is_root: bool,
    /// IsVIDVerificationSigner.
    pub is_vid_verification_signer: bool,
}

/// What the three non-fabric-filtered reads gave for the fabric being
/// verified (steps 1 to 4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FabricEvidence {
    /// The FabricIndex.
    pub fabric_index: u8,
    /// RootPublicKey.
    pub root_public_key: Vec<u8>,
    /// FabricID.
    pub fabric_id: u64,
    /// VendorID.
    pub vendor_id: u16,
    /// VIDVerificationStatement, if any.
    pub statement: Option<Vec<u8>>,
    /// NOC.
    pub noc: Vec<u8>,
    /// ICAC, if any.
    pub icac: Option<Vec<u8>>,
    /// VVSC, if any.
    pub vvsc: Option<Vec<u8>>,
    /// The trusted root with RootPublicKey.
    pub rcac: Vec<u8>,
}

/// The paths of steps 1 to 3; read them without fabric filtering.
pub fn vid_verification_reads() -> Vec<AttributePath> {
    [oc::NOCS, oc::FABRICS, oc::TRUSTED_ROOT_CERTIFICATES]
        .into_iter()
        .map(|a| AttributePath::new(0, oc::ID, a))
        .collect()
}

/// Picks out one fabric's evidence from the three attributes.
pub fn fabric_evidence(
    nocs: &Value,
    fabrics: &Value,
    roots: &Value,
    fabric_index: u8,
) -> Option<FabricEvidence> {
    let idx = |v: &Value| fields::uint(v, 254) == Some(u64::from(fabric_index));
    let f = fields::items(fabrics).into_iter().find(|v| idx(v))?;
    let n = fields::items(nocs).into_iter().find(|v| idx(v))?;
    let root_public_key = fields::bytes(f, 1)?.to_vec();
    let rcac = fields::items(roots)
        .into_iter()
        .filter_map(|r| match r {
            Value::Bytes(b) => Some(b.clone()),
            _ => None,
        })
        .find(|r| MatterCert::decode(r).is_ok_and(|c| c.public_key[..] == root_public_key[..]))?;
    Some(FabricEvidence {
        fabric_index,
        root_public_key,
        fabric_id: fields::uint(f, 3)?,
        vendor_id: fields::uint(f, 2)? as u16,
        statement: fields::bytes(f, 6).map(<[u8]>::to_vec),
        noc: fields::bytes(n, 1)?.to_vec(),
        icac: fields::bytes(n, 2).map(<[u8]>::to_vec),
        vvsc: fields::bytes(n, 3).map(<[u8]>::to_vec),
        rcac,
    })
}

/// SignVIDVerificationRequest with a fresh 32-octet challenge (step 5
/// and 6). Keep the challenge for [`verify_vendor_id`].
pub fn sign_vid_verification(fabric_index: u8, drbg: &mut Drbg) -> ([u8; CHALLENGE_LEN], Request) {
    let mut c = [0u8; CHALLENGE_LEN];
    drbg.generate(&mut c, b"vid challenge");
    (
        c,
        Request::Invoke {
            endpoint: 0,
            cluster: oc::ID,
            command: oc::SIGN_VID_VERIFICATION_REQUEST,
            fields: structure(vec![
                (0, u(u64::from(fabric_index))),
                (1, Value::Bytes(c.to_vec())),
            ]),
            response: Some(oc::SIGN_VID_VERIFICATION_RESPONSE),
            timed: false,
            wait: true,
        },
    )
}

/// Why a fabric's Vendor ID is not deemed authentic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VidFailure {
    /// The response is not for the fabric asked about, or malformed.
    Response,
    /// The node's signature does not verify with its NOC key (step 10).
    Signature,
    /// The NOC chain does not verify (step 11).
    Chain,
    /// The statement is not version 0x21 or the wrong length.
    Statement,
    /// No VID verification signer certificate (step 12.a.i.C).
    NoSigner,
    /// The signer's SKID is not the statement's (12.a.ii).
    SignerMismatch,
    /// The signer's path to a self-signed anchor of the Vendor ID fails
    /// (12.a.iii).
    SignerPath,
    /// The statement's signature does not verify (12.a.v).
    StatementSignature,
    /// No root of the Vendor ID in the ledger has the fabric's root key
    /// identifier (12.b.i).
    NoGlobalRoot,
    /// The chain does not verify against the ledger's root (12.b.ii).
    GlobalChain,
}

fn skid(der: &[u8]) -> Option<Vec<u8>> {
    X509::parse(der)
        .ok()?
        .subject_key_id()
        .ok()
        .flatten()
        .map(<[u8]>::to_vec)
}

/// Whether `leaf` has a path of at most three certificates, itself
/// included, to a self-signed certificate among `anchors`; only
/// self-signed certificates are trust anchors.
fn path_ok(leaf: &[u8], anchors: &[TrustAnchor]) -> bool {
    let Ok(leaf) = X509::parse(leaf) else {
        return false;
    };
    let certs: Vec<X509<'_>> = anchors
        .iter()
        .filter_map(|a| X509::parse(&a.certificate).ok())
        .collect();
    fn walk(c: &X509<'_>, certs: &[X509<'_>], left: usize) -> bool {
        if certs.iter().any(|a| a.raw == c.raw) && self_signed(c) {
            return true;
        }
        if left == 0 {
            return false;
        }
        certs
            .iter()
            .filter(|p| p.raw != c.raw && issued_by(c, p))
            .any(|p| walk(p, certs, left - 1))
    }
    walk(&leaf, &certs, 2)
}

/// Steps 7 to 13 on a SignVIDVerificationResponse: `anchors` are the
/// ledger's Operational Trust Anchors under the fabric's VendorID, `at` is
/// the time for chain validity.
pub fn verify_vendor_id(
    ev: &FabricEvidence,
    client_challenge: &[u8; CHALLENGE_LEN],
    attestation_challenge: &[u8; 16],
    response: &Value,
    anchors: &[TrustAnchor],
    at: u32,
) -> Result<(), VidFailure> {
    let index = fields::uint(response, 0).ok_or(VidFailure::Response)?;
    if index != u64::from(ev.fabric_index) {
        return Err(VidFailure::Response);
    }
    let version = fields::uint(response, 1).ok_or(VidFailure::Response)? as u8;
    let sig: [u8; 64] = fields::bytes(response, 2)
        .and_then(|s| s.try_into().ok())
        .ok_or(VidFailure::Response)?;
    let fabric = FabricReference {
        root_public_key: &ev.root_public_key,
        fabric_id: ev.fabric_id,
        vendor_id: ev.vendor_id,
    };
    let req = VerificationRequest {
        version,
        client_challenge,
        attestation_challenge,
        fabric_index: ev.fabric_index,
        fabric,
        statement: ev.statement.as_deref(),
    };
    let noc = MatterCert::decode(&ev.noc).map_err(|_| VidFailure::Chain)?;
    let noc_key = PublicKey::from_sec1(&noc.public_key).map_err(|_| VidFailure::Signature)?;
    verify_verification(&noc_key, &req, &Signature(sig)).map_err(|_| VidFailure::Signature)?;
    weft_cert::verify_noc_chain(&ev.noc, ev.icac.as_deref(), &ev.rcac, at)
        .map_err(|_| VidFailure::Chain)?;
    match &ev.statement {
        Some(st) => {
            let st = Statement::parse(st).map_err(|_| VidFailure::Statement)?;
            let signer = match &ev.vvsc {
                Some(v) => v.clone(),
                None => anchors
                    .iter()
                    .find(|a| {
                        a.is_vid_verification_signer
                            && skid(&a.certificate).as_deref() == Some(&st.signer_skid[..])
                    })
                    .map(|a| a.certificate.clone())
                    .ok_or(VidFailure::NoSigner)?,
            };
            let signer_skid = skid(&signer).ok_or(VidFailure::SignerMismatch)?;
            if signer_skid != st.signer_skid {
                return Err(VidFailure::SignerMismatch);
            }
            if !path_ok(&signer, anchors) {
                return Err(VidFailure::SignerPath);
            }
            let key = X509::parse(&signer)
                .ok()
                .and_then(|c| c.key())
                .ok_or(VidFailure::SignerPath)?;
            st.verify(version, &fabric, &signer_skid, &key)
                .map_err(|_| VidFailure::StatementSignature)
        }
        None => {
            let rcac = MatterCert::decode(&ev.rcac).map_err(|_| VidFailure::Chain)?;
            let rcac_x509 = rcac.to_x509();
            let own = X509::parse(&rcac_x509).map_err(|_| VidFailure::Chain)?;
            let own_skid = own.subject_key_id().ok().flatten();
            let global = anchors
                .iter()
                .filter(|a| a.is_root)
                .find(|a| skid(&a.certificate).as_deref() == own_skid)
                .ok_or(VidFailure::NoGlobalRoot)?;
            // The chain was checked against the node's root; it holds
            // against the ledger's root when that root is the same
            // self-signed subject and key.
            let g = X509::parse(&global.certificate).map_err(|_| VidFailure::GlobalChain)?;
            if !self_signed(&g)
                || g.subject.raw != own.subject.raw
                || g.public_key != own.public_key
            {
                return Err(VidFailure::GlobalChain);
            }
            Ok(())
        }
    }
}

// ----- updated Terms and Conditions --------------------------------------------

/// The Terms and Conditions attributes to watch on a node (5.7.4.6).
pub fn terms_paths() -> Vec<AttributePath> {
    [
        gc::TC_ACKNOWLEDGEMENTS_REQUIRED,
        gc::TC_MIN_REQUIRED_VERSION,
        gc::TC_UPDATE_DEADLINE,
    ]
    .into_iter()
    .map(|a| AttributePath::new(0, gc::ID, a))
    .collect()
}

/// Updated terms the user should see.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TermsUpdate {
    /// TCMinRequiredVersion.
    pub min_version: u16,
    /// TCUpdateDeadline: seconds left to accept before functionality may
    /// be limited, when the node gives one.
    pub deadline: Option<u32>,
}

/// Whether the node asks for acknowledgements again, from its
/// TCAcknowledgementsRequired, TCMinRequiredVersion and TCUpdateDeadline.
pub fn terms_update(
    required: &Value,
    min_version: &Value,
    deadline: &Value,
) -> Option<TermsUpdate> {
    if fields::as_bool(required) != Some(true) {
        return None;
    }
    Some(TermsUpdate {
        min_version: fields::as_uint(min_version).unwrap_or(0) as u16,
        deadline: fields::as_uint(deadline).map(|d| d as u32),
    })
}

/// SetTCAcknowledgements with the user's answers.
pub fn set_tc_acknowledgements(version: u16, acknowledgements: u16) -> Request {
    Request::Invoke {
        endpoint: 0,
        cluster: gc::ID,
        command: gc::SET_TC_ACKNOWLEDGEMENTS,
        fields: structure(vec![
            (0, u(u64::from(version))),
            (1, u(u64::from(acknowledgements))),
        ]),
        response: Some(gc::SET_TC_ACKNOWLEDGEMENTS_RESPONSE),
        timed: false,
        wait: true,
    }
}

/// What to do on a status from a node: TERMS_AND_CONDITIONS_CHANGED
/// sends the user to the ledger's EnhancedSetupFlowMaintenanceUrl.
pub fn maintenance_url(status: Status, maintenance_url: Option<&str>) -> Option<&str> {
    (status == Status::TERMS_AND_CONDITIONS_CHANGED)
        .then_some(maintenance_url)
        .flatten()
}
