//! The Joint Fabric (Core 12.2) as administrators run it: the user's
//! consent (12.2.5.1, 12.2.6), the Joint Commissioning Method on the
//! anchor's side (12.2.5 steps 3 to 10, run inside the commissioning flow
//! when [`crate::commissioning::Params::joint`] is set), the joining
//! administrator's check of the anchor (12.2.5 step 6.b), moving nodes
//! onto the Joint Fabric with the Datastores kept in step (12.2.5), the
//! Anchor Transfer from the candidate's and the other administrators'
//! sides (12.2.6), removing an administrator (12.2.7, 12.2.7.1), and the
//! NOCs administrators hand out (11.24.4.9, 12.2.4.1).
//!
//! The node's side (the Joint Fabric Administrator cluster, the
//! Datastore) is in `weft_node`; the certificate helpers there
//! ([`weft_node::joint_fabric`]) are reused.

use weft_cert::MatterCert;
use weft_cert::vid::CHALLENGE_LEN;
use weft_crypto::{Drbg, PUBLIC_KEY_SIZE_BYTES};
use weft_im::{AttributePath, AttributeReport};
use weft_node::clusters::joint_fabric_administrator as jfa;
use weft_node::clusters::joint_fabric_datastore::{
    self as jfds, AdminEntry, DatastoreState, GroupEntry, client::View,
};
use weft_node::joint_fabric::{
    self as node_jf, ADMINISTRATOR_CAT_ID, ANCHOR_CAT_ID, AnchorCa, FabricRef, JcmError, Validity,
};
use weft_onboarding::{ManualCode, Payload};
use weft_tlv::Value;

use crate::admin::{self, FabricEvidence, TrustAnchor, VidFailure};
use crate::commissioning::{Params, Request};
use crate::discovery::Filter;
use crate::fields::{self, Attributes, structure};
use crate::ids::{descriptor, operational_credentials as oc};
use crate::issuer::{Authority, Cat, IssueError};

fn u(v: u64) -> Value {
    Value::Unsigned(v)
}

fn invoke(
    endpoint: u16,
    cluster: u32,
    command: u32,
    f: Vec<(u8, Value)>,
    r: Option<u32>,
) -> Request {
    Request::Invoke {
        endpoint,
        cluster,
        command,
        fields: structure(f),
        response: r,
        timed: false,
        wait: true,
    }
}

// ----- the user's consent -------------------------------------------------------

/// What a user is asked to agree to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsentScope {
    /// Ecosystem A: commission the Joint Fabric Administrator found with
    /// this discriminator and make a Joint Fabric with its ecosystem
    /// (12.2.5.1).
    Commission {
        /// The discriminator of the onboarding payload.
        discriminator: u16,
    },
    /// Ecosystem B: open a window for the Joint Commissioning Method on
    /// this administrator, so that another ecosystem can join it
    /// (12.2.5.1, 12.2.5 step 1).
    OpenWindow {
        /// The administrator's Node ID on the ecosystem's fabric.
        node: u64,
    },
    /// The candidate's side of an Anchor Transfer: receive the anchor role
    /// from this administrator (12.2.6 step 1.b), and with it the choice
    /// of the anchor CA (12.2.6).
    TakeAnchor {
        /// The current anchor's Node ID.
        from: u64,
    },
    /// Remove this administrator from the Joint Fabric (12.2.7 step 1).
    /// RemoveFabric falls under the warning of 11.18.6.12, so the user
    /// is shown what the Datastore knows of the administrator.
    RemoveAdministrator {
        /// Its Node ID.
        node: u64,
        /// Its FriendlyName in AdminList.
        name: String,
        /// Its VendorID in AdminList.
        vendor_id: u16,
    },
}

/// A question for the user; [`ConsentRequest::accept`] is the only way to
/// make a [`Consent`], so the steps that need one cannot run without the
/// user having been asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsentRequest {
    /// What is asked.
    pub scope: ConsentScope,
}

/// The user agreed to what a [`ConsentRequest`] asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Consent {
    scope: ConsentScope,
}

impl ConsentRequest {
    /// Asks for `scope`.
    pub fn new(scope: ConsentScope) -> Self {
        Self { scope }
    }

    /// The user said yes.
    pub fn accept(&self) -> Consent {
        Consent {
            scope: self.scope.clone(),
        }
    }
}

impl Consent {
    /// What was agreed to.
    pub fn scope(&self) -> &ConsentScope {
        &self.scope
    }
}

/// Why a Joint Fabric step was not taken, or why the procedure ended; the
/// user is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JcmFailure {
    /// The user's consent is missing or for something else.
    NoConsent,
    /// The peer has no Joint Fabric Administrator (12.2.5 step 4.a.i).
    NoJointFabricAdministrator,
    /// AdministratorFabricIndex is null, or names a fabric the peer does
    /// not list.
    NoAdministratorFabric,
    /// The NOC of that fabric has no Administrator CAT (step 4.b.i).
    NotAdministrator,
    /// The fabric has no ICAC: a Joint Fabric needs one (12.2.5).
    NoIcac,
    /// The Fabric Table Vendor ID Verification Procedure failed (step
    /// 4.c.i, 6.b.i).
    VendorId(VidFailure),
    /// The fabric the announcer's AdministratorFabricIndex names is not
    /// the one it reached the node over (step 6.b).
    FabricMismatch,
    /// No name is known for the fabric's VendorID, so the user could not
    /// be asked properly (step 4.d).
    UnknownVendorName,
    /// ICACCSRResponse came back with this StatusCode (step 7.a).
    CsrStatus(u8),
    /// The ICA CSR did not pass the anchor's checks (12.2.5.4).
    CrossSign(JcmError),
    /// ICACResponse came back with this StatusCode (step 7.a).
    IcacStatus(u8),
    /// The Datastore is DeletePending: an Anchor Transfer runs and no
    /// node may be commissioned onto the Joint Fabric (12.2.6 step 3.a).
    DatastoreReadOnly,
    /// The Datastore lacks the Administrator or Anchor CAT group.
    NoCatGroup,
    /// The peer is not the Joint Fabric's anchor (12.2.4.2, 12.2.6 step
    /// 5.b).
    NotAnchor,
    /// The Datastore's GroupKeySetList has no IPK (key set 0) to install
    /// with AddNOC.
    NoIpk,
    /// A certificate could not be issued.
    Issue(IssueError),
    /// The answer was not what the command defines.
    Malformed,
}

// ----- 12.2.5 step 3: the onboarding payload ---------------------------------------

/// What Ecosystem A's user is offered once a Joint Fabric Administrator's
/// onboarding payload is entered: the option to start the Joint
/// Commissioning Method with it (12.2.5 step 3), and the consent that
/// must be given first (12.2.5.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JcmOffer {
    /// Where to look for the administrator.
    pub filter: Filter,
    /// The passcode for PASE.
    pub passcode: u32,
    /// The question to put to the user before anything starts.
    pub consent: ConsentRequest,
}

/// Reads a QR code or Manual Pairing Code as the start of the Joint
/// Commissioning Method.
pub fn jcm_offer(code: &str) -> Option<JcmOffer> {
    let (filter, passcode, discriminator) = if code.starts_with("MT:") {
        let p: Payload = weft_onboarding::parse_qr(code).ok()?.into_iter().next()?;
        (
            Filter::from_payload(&p),
            p.passcode.value(),
            p.discriminator.value(),
        )
    } else {
        let m = ManualCode::parse(code).ok()?;
        (
            Filter::from_manual(&m),
            m.passcode.value(),
            u16::from(m.short_discriminator) << 8,
        )
    };
    Some(JcmOffer {
        filter,
        passcode,
        consent: ConsentRequest::new(ConsentScope::Commission { discriminator }),
    })
}

// ----- 12.2.5 on the anchor's side, inside the commissioning flow -----------------

/// What the commissioning flow needs to run the Joint Commissioning
/// Method as Ecosystem A's Anchor Administrator; set as
/// [`crate::commissioning::Params::joint`] by [`jcm_params`].
#[derive(Clone, Debug)]
pub struct Jcm {
    /// The user's consent to commission a Joint Fabric Administrator.
    pub consent: Consent,
    /// The endpoint of this administrator's own Joint Fabric
    /// Administrator cluster, sent in AnnounceJointFabricAdministrator.
    pub own_endpoint: u16,
    /// The ledger's Operational Trust Anchors, by VendorID, for the
    /// Vendor ID verification of the peer's fabric.
    pub trust_anchors: Vec<(u16, TrustAnchor)>,
    /// Vendor names by VendorID, to show the user (step 4.d).
    pub vendor_names: Vec<(u16, String)>,
    /// The icac-id of the cross-signed ICAC.
    pub icac_id: u64,
    /// Its validity.
    pub validity: Validity,
}

/// The Administrator and Anchor CAT groups of a Datastore: the versions a
/// joining administrator's NOC and CaseAdminSubject take (12.2.5 step 5).
pub fn cat_versions(view: &View) -> Result<(u16, u16), JcmFailure> {
    let version = |id: u16| {
        view.groups
            .iter()
            .find(|g| g.cat == Some(id))
            .and_then(|g| g.cat_version)
            .ok_or(JcmFailure::NoCatGroup)
    };
    Ok((version(ADMINISTRATOR_CAT_ID)?, version(ANCHOR_CAT_ID)?))
}

/// Whether a node may be commissioned onto the Joint Fabric now: not
/// while the Datastore is read-only for an Anchor Transfer (12.2.6 step
/// 3.a).
pub fn may_commission(view: &View) -> Result<(), JcmFailure> {
    if view.status.state == DatastoreState::DeletePending {
        Err(JcmFailure::DatastoreReadOnly)
    } else {
        Ok(())
    }
}

/// The commissioning parameters for the Joint Commissioning Method:
/// `base` with the NOC's Administrator CAT and the Anchor CAT as
/// CaseAdminSubject, at the versions of the Datastore's GroupList (12.2.5
/// steps 5.a, 5.b), and the JCM steps on.
pub fn jcm_params(mut base: Params, jcm: Jcm, view: &View) -> Result<Params, JcmFailure> {
    if !matches!(jcm.consent.scope(), ConsentScope::Commission { .. }) {
        return Err(JcmFailure::NoConsent);
    }
    may_commission(view)?;
    let (admin, anchor) = cat_versions(view)?;
    base.cats = vec![Cat::new(ADMINISTRATOR_CAT_ID, admin).ok_or(JcmFailure::NoCatGroup)?];
    base.case_admin_subject = node_jf::anchor_subject(anchor);
    base.joint = Some(jcm);
    Ok(base)
}

/// What the user is asked at step 4.d before the peer's fabric is
/// onboarded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JointPrompt {
    /// The peer's FabricIndex for its own fabric (AdministratorFabricIndex).
    pub fabric_index: u8,
    /// That fabric's Fabric ID.
    pub fabric_id: u64,
    /// Its VendorID, verified.
    pub vendor_id: u16,
    /// The name that goes with the VendorID.
    pub vendor_name: String,
    /// Its label.
    pub label: String,
}

/// The Joint Fabric Administrator once the method completed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Joined {
    /// JointEndPointB.
    pub endpoint: u16,
    /// The peer's own fabric, as shown to the user.
    pub peer: JointPrompt,
    /// The ICAC cross-signed for it.
    pub cross_signed_icac: Vec<u8>,
}

/// The flow's state for the method.
#[derive(Clone, Debug, Default)]
pub(crate) struct JcmRun {
    pub endpoint_b: u16,
    pub evidence: Option<FabricEvidence>,
    pub label: String,
    pub challenge: [u8; CHALLENGE_LEN],
    pub prompt: Option<JointPrompt>,
    pub trusted_key: Option<[u8; PUBLIC_KEY_SIZE_BYTES]>,
    pub cross_signed: Option<Vec<u8>>,
}

/// Step 4.a: every endpoint's DeviceTypeList.
pub(crate) fn descriptor_read() -> Request {
    let mut p = AttributePath::new(0, descriptor::ID, descriptor::DEVICE_TYPE_LIST);
    p.endpoint = None;
    Request::Read(vec![p])
}

/// Endpoints and their device types, from DeviceTypeList reports.
pub fn device_types(reports: &[AttributeReport]) -> Vec<(u16, Vec<u32>)> {
    let mut a = Attributes::default();
    a.extend(reports);
    a.on_all(descriptor::ID, descriptor::DEVICE_TYPE_LIST)
        .into_iter()
        .map(|(e, v)| {
            let types = fields::items(v)
                .into_iter()
                .filter_map(|d| fields::uint(d, 0))
                .map(|t| t as u32)
                .collect();
            (e, types)
        })
        .collect()
}

/// JointEndPointB from the reads of step 4.a.
pub(crate) fn joint_endpoint(reports: &[AttributeReport]) -> Result<u16, JcmFailure> {
    node_jf::find_joint_endpoint(&device_types(reports))
        .map_err(|_| JcmFailure::NoJointFabricAdministrator)
}

/// Step 4.b and 4.c: AdministratorFabricIndex at the endpoint, and the
/// fabric table, read without fabric filtering.
pub(crate) fn fabric_read(endpoint: u16) -> Request {
    let mut paths = vec![AttributePath::new(
        endpoint,
        jfa::ID,
        jfa::attr::ADMINISTRATOR_FABRIC_INDEX,
    )];
    paths.extend(admin::vid_verification_reads());
    Request::ReadAll(paths)
}

/// The fabric AdministratorFabricIndex names, with its evidence and
/// label, checked for the Administrator CAT (step 4.b).
pub fn administrator_fabric(
    reports: &[AttributeReport],
    endpoint: u16,
) -> Result<(FabricEvidence, String), JcmFailure> {
    let mut a = Attributes::default();
    a.extend(reports);
    let index = a
        .get(endpoint, jfa::ID, jfa::attr::ADMINISTRATOR_FABRIC_INDEX)
        .and_then(fields::as_uint)
        .ok_or(JcmFailure::NoAdministratorFabric)? as u8;
    let get = |attr| {
        a.get(0, oc::ID, attr)
            .ok_or(JcmFailure::NoAdministratorFabric)
    };
    let (nocs, fabrics, roots) = (
        get(oc::NOCS)?,
        get(oc::FABRICS)?,
        get(oc::TRUSTED_ROOT_CERTIFICATES)?,
    );
    let ev = admin::fabric_evidence(nocs, fabrics, roots, index)
        .ok_or(JcmFailure::NoAdministratorFabric)?;
    let label = fields::items(fabrics)
        .into_iter()
        .find(|f| fields::uint(f, 254) == Some(u64::from(index)))
        .and_then(|f| match fields::field(f, 5) {
            Some(Value::Utf8(s)) => Some(s.clone()),
            _ => None,
        })
        .unwrap_or_default();
    let noc = MatterCert::decode(&ev.noc).map_err(|_| JcmFailure::NotAdministrator)?;
    node_jf::check_administrator(&noc.subject.cats()).map_err(|_| JcmFailure::NotAdministrator)?;
    if ev.icac.is_none() {
        return Err(JcmFailure::NoIcac);
    }
    Ok((ev, label))
}

/// Matter epoch-s from Unix epoch-us, for certificate validity.
pub fn matter_seconds(unix_us: u64) -> u32 {
    let s = (unix_us / 1_000_000).saturating_sub(weft_cert::time::MATTER_EPOCH_UNIX);
    u32::try_from(s).unwrap_or(u32::MAX)
}

/// Step 4.c: the Vendor ID verification of the fabric, with the ledger's
/// anchors for its VendorID.
pub fn verify_fabric_vendor(
    ev: &FabricEvidence,
    client_challenge: &[u8; CHALLENGE_LEN],
    attestation_challenge: &[u8; 16],
    response: &Value,
    anchors: &[(u16, TrustAnchor)],
    at: u32,
) -> Result<(), JcmFailure> {
    let mine: Vec<TrustAnchor> = anchors
        .iter()
        .filter(|(v, _)| *v == ev.vendor_id)
        .map(|(_, a)| a.clone())
        .collect();
    admin::verify_vendor_id(
        ev,
        client_challenge,
        attestation_challenge,
        response,
        &mine,
        at,
    )
    .map_err(JcmFailure::VendorId)
}

/// Step 4.d: what the user is asked, with the vendor's name.
pub(crate) fn prompt(
    ev: &FabricEvidence,
    label: &str,
    jcm: &Jcm,
) -> Result<JointPrompt, JcmFailure> {
    let vendor_name = jcm
        .vendor_names
        .iter()
        .find(|(v, _)| *v == ev.vendor_id)
        .map(|(_, n)| n.clone())
        .ok_or(JcmFailure::UnknownVendorName)?;
    Ok(JointPrompt {
        fabric_index: ev.fabric_index,
        fabric_id: ev.fabric_id,
        vendor_id: ev.vendor_id,
        vendor_name,
        label: label.into(),
    })
}

/// Step 4.e: TrustedIcacPublicKeyB.
pub(crate) fn trusted_key(ev: &FabricEvidence) -> Result<[u8; PUBLIC_KEY_SIZE_BYTES], JcmFailure> {
    let icac = ev.icac.as_deref().ok_or(JcmFailure::NoIcac)?;
    node_jf::trusted_icac_key(icac).map_err(|_| JcmFailure::NoIcac)
}

/// Step 6.a: AnnounceJointFabricAdministrator on JointEndPointB, naming
/// this administrator's own endpoint.
pub fn announce(endpoint_b: u16, own_endpoint: u16) -> Request {
    invoke(
        endpoint_b,
        jfa::ID,
        jfa::cmd::ANNOUNCE_JOINT_FABRIC_ADMINISTRATOR,
        vec![(0, u(u64::from(own_endpoint)))],
        None,
    )
}

/// Step 7: ICACCSRRequest.
pub fn icac_csr_request(endpoint_b: u16) -> Request {
    invoke(
        endpoint_b,
        jfa::ID,
        jfa::cmd::ICAC_CSR_REQUEST,
        vec![],
        Some(jfa::cmd::ICAC_CSR_RESPONSE),
    )
}

/// The ICA CSR of an ICACCSRResponse.
pub fn csr_of(response: &Value) -> Result<Vec<u8>, JcmFailure> {
    match fields::uint(response, 0) {
        Some(0) => fields::bytes(response, 1)
            .map(<[u8]>::to_vec)
            .ok_or(JcmFailure::Malformed),
        Some(s) => Err(JcmFailure::CsrStatus(s as u8)),
        None => Err(JcmFailure::Malformed),
    }
}

/// The anchor's part of ICAC Cross Signing (12.2.5.4) with the
/// authority's root.
pub fn cross_sign(
    authority: &Authority,
    fabric_id: u64,
    csr: &[u8],
    trusted: &[u8; PUBLIC_KEY_SIZE_BYTES],
    icac_id: u64,
    validity: Validity,
    drbg: &mut Drbg,
) -> Result<Vec<u8>, JcmFailure> {
    let rcac = authority.rcac();
    let ca = AnchorCa {
        rcac: &rcac,
        key: &authority.root().key,
        fabric_id,
    };
    node_jf::cross_sign_icac(&ca, csr, trusted, icac_id, validity, drbg)
        .map_err(JcmFailure::CrossSign)
}

/// AddICAC with the cross-signed ICAC.
pub fn add_icac(endpoint_b: u16, icac: &[u8]) -> Request {
    invoke(
        endpoint_b,
        jfa::ID,
        jfa::cmd::ADD_ICAC,
        vec![(0, Value::Bytes(icac.to_vec()))],
        Some(jfa::cmd::ICAC_RESPONSE),
    )
}

/// Whether an ICACResponse says OK.
pub fn icac_ok(response: &Value) -> Result<(), JcmFailure> {
    match fields::uint(response, 0) {
        Some(0) => Ok(()),
        Some(s) => Err(JcmFailure::IcacStatus(s as u8)),
        None => Err(JcmFailure::Malformed),
    }
}

// ----- 12.2.5 step 1 and 6.b: the joining administrator's ecosystem ---------------

/// OpenJointCommissioningWindow on the joining administrator, by another
/// administrator of its ecosystem (12.2.5 step 1.a), with a new random
/// passcode (step 2) whose code is then presented as for ECM. The user's
/// consent comes first (12.2.5.1).
pub fn open_joint_window(
    consent: &Consent,
    endpoint: u16,
    window: &admin::EnhancedWindow,
) -> Result<Request, JcmFailure> {
    if !matches!(consent.scope(), ConsentScope::OpenWindow { .. }) {
        return Err(JcmFailure::NoConsent);
    }
    let v = weft_crypto::spake2p::VerifierValues::derive(window.passcode.value(), &window.pbkdf)
        .map_err(|_| JcmFailure::Malformed)?;
    Ok(invoke(
        endpoint,
        jfa::ID,
        jfa::cmd::OPEN_JOINT_COMMISSIONING_WINDOW,
        vec![
            (0, u(u64::from(window.timeout))),
            (1, Value::Bytes(v.to_bytes().to_vec())),
            (2, u(u64::from(window.discriminator.value()))),
            (3, u(u64::from(window.pbkdf.iterations))),
            (4, Value::Bytes(window.pbkdf.salt.clone())),
        ],
        None,
    ))
}

/// Step 6.b on the joining administrator, after the announcement
/// (`JointFabricEvent::Announced` from its node): read the announcer's
/// AdministratorFabricIndex at JointEndPointA and its fabric table.
pub fn anchor_fabric_read(endpoint_a: u16) -> Request {
    fabric_read(endpoint_a)
}

/// Step 6.b, after [`anchor_fabric_read`]: the fabric the announcer
/// names must be the one this administrator reached it over (`own`, the
/// accessing fabric's root key and Fabric ID); the
/// SignVIDVerificationRequest to send follows, with its challenge.
pub fn check_announcer(
    reports: &[AttributeReport],
    endpoint_a: u16,
    own: &FabricRef,
    drbg: &mut Drbg,
) -> Result<(FabricEvidence, [u8; CHALLENGE_LEN], Request), JcmFailure> {
    let (ev, _) = administrator_fabric(reports, endpoint_a)?;
    let indicated = FabricRef {
        root_public_key: ev
            .root_public_key
            .as_slice()
            .try_into()
            .map_err(|_| JcmFailure::Malformed)?,
        fabric_id: ev.fabric_id,
    };
    node_jf::check_anchor_fabric(own, &indicated).map_err(|_| JcmFailure::FabricMismatch)?;
    let (c, r) = admin::sign_vid_verification(ev.fabric_index, drbg);
    Ok((ev, c, r))
}

// ----- 12.2.5: moving nodes onto the Joint Fabric -----------------------------------

/// Which Datastore a command goes to while nodes move.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Datastore {
    /// The Datastore of the joining ecosystem's own fabric (Fabric B).
    Own,
    /// The Joint Fabric's, held by Ecosystem A's anchor.
    Joint,
}

/// The Datastore commands for moving nodes from Fabric B to the Joint
/// Fabric (12.2.5, after the method): each node leaves Fabric B's
/// Datastore, with its access, and is added to the Joint Fabric's, as
/// pending until its commissioning there completes. `own` is Fabric B's
/// Datastore as read; `moving` the Node IDs on Fabric B and on the Joint
/// Fabric, with a name.
pub fn move_nodes(
    own: &View,
    moving: &[(u64, u64, String)],
) -> Vec<(Datastore, jfds::client::Command)> {
    let mut out = Vec::new();
    for (old, new, name) in moving {
        for c in jfds::client::remove_from_joint_fabric(own, *old) {
            out.push((Datastore::Own, c));
        }
        out.push((
            Datastore::Joint,
            jfds::client::commissioning_started(*new, name),
        ));
    }
    out
}

/// Once a moved node is on the Joint Fabric: the refresh that commits it
/// in the Joint Fabric's Datastore, or its removal when the move failed.
pub fn moved(node: u64, completed: bool) -> (Datastore, jfds::client::Command) {
    (
        Datastore::Joint,
        jfds::client::commissioning_finished(node, completed),
    )
}

/// A Datastore command as a request to its server.
pub fn datastore_request(c: &jfds::client::Command) -> Request {
    Request::Invoke {
        endpoint: 0,
        cluster: jfds::ID,
        command: c.0,
        fields: c.1.clone(),
        response: None,
        timed: false,
        wait: true,
    }
}

// ----- NOCs issued by administrators (12.2.4.1, 11.24.4.9) -------------------------

/// A NOC for `public_key` as `node_id`, issued by an administrator of the
/// Joint Fabric: only an Administrator issues NOCs there (12.2.4.1), so
/// the issuer's own NOC (`own_noc`) must carry the Administrator CAT.
pub fn issue_as_administrator(
    authority: &Authority,
    own_noc: &[u8],
    fabric_id: u64,
    node_id: u64,
    public_key: &[u8; PUBLIC_KEY_SIZE_BYTES],
    cats: &[Cat],
    drbg: &mut Drbg,
) -> Result<crate::issuer::NocChain, JcmFailure> {
    let own = MatterCert::decode(own_noc).map_err(|_| JcmFailure::NotAdministrator)?;
    node_jf::check_administrator(&own.subject.cats()).map_err(|_| JcmFailure::NotAdministrator)?;
    // A NOC with the Anchor CAT comes only from an Anchor ICAC (12.2.4.2).
    let anchor_icac = authority
        .intermediate()
        .is_some_and(|i| node_jf::is_anchor_icac(&i.cert));
    if cats.iter().any(|c| c.identifier() == ANCHOR_CAT_ID) && !anchor_icac {
        return Err(JcmFailure::NotAnchor);
    }
    authority
        .issue_noc(fabric_id, node_id, public_key, cats, drbg)
        .map_err(JcmFailure::Issue)
}

/// The CATs a controller's NOC carries for the Datastore groups it was
/// granted access through (11.24.4.9): each group's CAT at its current
/// version. Groups without a CAT give access by group messages, not by
/// NOC, and add nothing.
pub fn controller_cats(groups: &[&GroupEntry]) -> Vec<Cat> {
    groups
        .iter()
        .filter_map(|g| Cat::new(g.cat?, g.cat_version?))
        .collect()
}

// ----- 12.2.6: Anchor Transfer -------------------------------------------------------

/// TransferAnchorRequest to the current anchor, sent by the candidate
/// once its user agreed to receive the role (12.2.6 step 1).
pub fn transfer_anchor_request(consent: &Consent, endpoint: u16) -> Result<Request, JcmFailure> {
    if !matches!(consent.scope(), ConsentScope::TakeAnchor { .. }) {
        return Err(JcmFailure::NoConsent);
    }
    Ok(invoke(
        endpoint,
        jfa::ID,
        jfa::cmd::TRANSFER_ANCHOR_REQUEST,
        vec![],
        Some(jfa::cmd::TRANSFER_ANCHOR_RESPONSE),
    ))
}

/// The StatusCode of a TransferAnchorResponse.
pub fn transfer_status(response: &Value) -> Option<u8> {
    fields::uint(response, 0).map(|s| s as u8)
}

/// TransferAnchorComplete to the former anchor (12.2.6 step 4.h).
pub fn transfer_anchor_complete(endpoint: u16) -> Request {
    invoke(
        endpoint,
        jfa::ID,
        jfa::cmd::TRANSFER_ANCHOR_COMPLETE,
        vec![],
        None,
    )
}

/// Every attribute of the Datastore: what the candidate copies (12.2.6
/// step 4.a), and what the other administrators subscribe to on the new
/// Datastore provider (step 5.a, with [`crate::commissioner::Commissioner::subscribe`]).
pub fn datastore_paths() -> Vec<AttributePath> {
    jfds::attr::ALL
        .iter()
        .map(|a| AttributePath::new(0, jfds::ID, *a))
        .collect()
}

/// Every attribute of the Datastore, to copy it (12.2.6 step 4.a).
pub fn datastore_read() -> Request {
    Request::Read(datastore_paths())
}

/// The Datastore as read.
pub fn datastore_view(reports: &[AttributeReport]) -> Option<View> {
    let mut a = Attributes::default();
    a.extend(reports);
    View::decode(|attr| a.get(0, jfds::ID, attr).cloned())
}

/// What the candidate does with the copied Datastore before it takes
/// over (12.2.6 step 4.b to 4.d): Status Committed, AnchorNodeID its own,
/// and the Administrator CAT one version higher. With `new_root`, the
/// candidate's own Anchor CA, AnchorRootCA names it from now on
/// (11.24.6.1). The other administrators' NOCs and the candidate's own
/// then follow ([`new_anchor_cats`], [`readmit`]).
pub fn take_over(
    mut copy: View,
    own_node: u64,
    own_vendor: u16,
    new_root: Option<&[u8]>,
) -> Result<View, JcmFailure> {
    copy.status = jfds::StatusEntry::new(DatastoreState::Committed, copy.status.update_timestamp);
    copy.anchor_node = own_node;
    copy.anchor_vendor = own_vendor;
    if let Some(r) = new_root {
        copy.anchor_root_ca = r.to_vec();
    }
    let g = copy
        .groups
        .iter_mut()
        .find(|g| g.cat == Some(ADMINISTRATOR_CAT_ID))
        .ok_or(JcmFailure::NoCatGroup)?;
    let v = g.cat_version.ok_or(JcmFailure::NoCatGroup)?;
    g.cat_version = Some(node_jf::next_cat_version(v).ok_or(JcmFailure::NoCatGroup)?);
    Ok(copy)
}

/// What an administrator of the Joint Fabric receives after a change of
/// anchor or a revocation: the root to trust (when the root changes), and
/// a NOC with the Administrator CAT at the new version (12.2.6 step 4.e,
/// 12.2.7 step 5).
#[derive(Clone, Debug, PartialEq)]
pub struct Readmission {
    /// The administrator.
    pub node: u64,
    /// AddTrustedRootCertificate first, when the root is new to it.
    pub add_root: Option<Request>,
    /// The CATs of the NOC to install for its key ([`NocUpdate`]).
    pub cats: Vec<Cat>,
    /// With a new root, AddNOC makes a new fabric on the administrator:
    /// its CaseAdminSubject, the Anchor CAT at the Datastore's version
    /// (12.2.4.2).
    pub case_admin_subject: u64,
    /// With a new root, AddNOC's AdminVendorId: the anchor's VendorID.
    pub admin_vendor_id: u16,
    /// With a new root, AddNOC's IPKValue: the Joint Fabric's IPK from the
    /// Datastore ([`joint_ipk`]), so that the administrator and the nodes
    /// moved under the new root share it.
    pub ipk: Option<[u8; 16]>,
}

/// The Joint Fabric's IPK as the Datastore holds it: the newest epoch key
/// of GroupKeySet 0 in GroupKeySetList, the key 12.2.5 has administrators
/// install with AddNOC on the Joint Fabric.
pub fn joint_ipk(view: &View) -> Option<[u8; 16]> {
    view.key_sets
        .iter()
        .find(|k| k.id == 0)?
        .epoch_keys
        .iter()
        .filter_map(|e| Some((e.start_time.unwrap_or(0), e.key?)))
        .max_by_key(|(t, _)| *t)
        .map(|(_, k)| k)
}

/// The administrators to re-admit at the new Administrator CAT version:
/// every administrator in AdminList but `skip` (the issuer itself, which
/// issues its own NOC, and any administrator being removed).
pub fn readmit(
    view: &View,
    new_root: Option<&[u8]>,
    skip: &[u64],
) -> Result<Vec<Readmission>, JcmFailure> {
    let (admin, anchor) = cat_versions(view)?;
    let cats = vec![Cat::new(ADMINISTRATOR_CAT_ID, admin).ok_or(JcmFailure::NoCatGroup)?];
    let ipk = match new_root {
        Some(_) => Some(joint_ipk(view).ok_or(JcmFailure::NoIpk)?),
        None => None,
    };
    Ok(view
        .admins
        .iter()
        .filter(|a| !skip.contains(&a.node))
        .map(|a: &AdminEntry| Readmission {
            node: a.node,
            add_root: new_root.map(|r| {
                invoke(
                    0,
                    oc::ID,
                    oc::ADD_TRUSTED_ROOT_CERTIFICATE,
                    vec![(0, Value::Bytes(r.to_vec()))],
                    None,
                )
            }),
            cats: cats.clone(),
            case_admin_subject: node_jf::anchor_subject(anchor),
            admin_vendor_id: view.anchor_vendor,
            ipk,
        })
        .collect())
}

/// The new anchor's own CATs (12.2.6 step 4.f): the Anchor CAT one
/// version higher than the Datastore's Anchor group, with the
/// Administrator CAT at its (already raised) version.
pub fn new_anchor_cats(view: &mut View) -> Result<Vec<Cat>, JcmFailure> {
    let g = view
        .groups
        .iter_mut()
        .find(|g| g.cat == Some(ANCHOR_CAT_ID))
        .ok_or(JcmFailure::NoCatGroup)?;
    let v = g.cat_version.ok_or(JcmFailure::NoCatGroup)?;
    let next = node_jf::next_cat_version(v).ok_or(JcmFailure::NoCatGroup)?;
    g.cat_version = Some(next);
    let (admin, anchor) = cat_versions(view)?;
    Ok(vec![
        Cat::new(ANCHOR_CAT_ID, anchor).ok_or(JcmFailure::NoCatGroup)?,
        Cat::new(ADMINISTRATOR_CAT_ID, admin).ok_or(JcmFailure::NoCatGroup)?,
    ])
}

/// The JF bits a Datastore provider advertises (4.3.1.13): bit 1
/// Administrator, bit 2 Anchor, bit 3 Datastore.
pub const JF_ADMINISTRATOR: u8 = 1 << 1;
/// JF bit 2.
pub const JF_ANCHOR: u8 = 1 << 2;
/// JF bit 3.
pub const JF_DATASTORE: u8 = 1 << 3;

/// What another administrator does when the Datastore changes hands
/// (12.2.6 steps 3 and 5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Follow {
    /// The Datastore went read-only: stop commissioning onto the Joint
    /// Fabric (step 3.a).
    StopCommissioning,
    /// A node advertises the Anchor and Datastore bits: connect to it with
    /// CASE and check it (step 5.a, 5.b).
    Connect {
        /// Its Node ID.
        node: u64,
    },
}

/// Step 3.a and 5.a: what the Datastore's Status, or a node's JF key in
/// operational discovery, tells another administrator.
pub fn follow(status: Option<DatastoreState>, advertised: Option<(u64, u8)>) -> Option<Follow> {
    if status == Some(DatastoreState::DeletePending) {
        return Some(Follow::StopCommissioning);
    }
    let (node, jf) = advertised?;
    let wanted = JF_ADMINISTRATOR | JF_ANCHOR | JF_DATASTORE;
    (jf & wanted == wanted).then_some(Follow::Connect { node })
}

/// Step 5.b (and 12.2.4.2): the new Datastore provider is the anchor.
///
/// `peer_node` and `peer_cats` are what CASE authenticated of the peer
/// (the session's SessionInfo); `noc` and `icac` the credentials the peer
/// reports for this fabric ([`own_credentials_read`]); `rcac` the root this
/// administrator trusts on the fabric, and `time` the current time for the
/// chain. The reported NOC has to be the one CASE saw (same Node ID and
/// CATs), carry the Anchor CAT, and be signed by `icac`, which has to be an
/// Anchor ICAC issued by `rcac`. A NOC paired with someone else's Anchor
/// ICAC fails, as does an Anchor ICAC that did not sign it.
pub fn check_new_anchor(
    peer_node: u64,
    peer_cats: &[u32],
    noc: &[u8],
    icac: Option<&[u8]>,
    rcac: &[u8],
    time: weft_cert::ChainTime,
) -> Result<(), JcmFailure> {
    let id =
        weft_cert::verify_noc_chain_at(noc, icac, rcac, time).map_err(|_| JcmFailure::NotAnchor)?;
    let mut seen = peer_cats.to_vec();
    let mut held = id.cats.clone();
    seen.sort_unstable();
    held.sort_unstable();
    if id.node_id != peer_node || seen != held {
        return Err(JcmFailure::NotAnchor);
    }
    node_jf::check_anchor(&id.cats, icac).map_err(|_| JcmFailure::NotAnchor)
}

/// Step 5 for another administrator, once the new anchor checked out: the
/// fabric under the old anchor CA is removed from each of its devices
/// (step 5.d) once they are on the Joint Fabric under the new ICAC (step
/// 5.e); RemoveFabric for each, over the new fabric.
pub fn leave_old_root(old_fabric_indexes: &[(u64, u8)]) -> Vec<(u64, Request)> {
    old_fabric_indexes
        .iter()
        .map(|(node, fi)| {
            (
                *node,
                invoke(
                    0,
                    oc::ID,
                    oc::REMOVE_FABRIC,
                    vec![(0, u(u64::from(*fi)))],
                    Some(oc::NOC_RESPONSE),
                ),
            )
        })
        .collect()
}

// ----- 12.2.7: removing an administrator ---------------------------------------------

/// The steps to remove an administrator from the Joint Fabric, as its
/// anchor (12.2.7): RemoveFabric on it (with the warning of 11.18.6.12,
/// so only with the user's consent), its entry out of the Datastore, the
/// Administrator CAT one version up and the remaining administrators
/// re-admitted at it. The revocation only takes effect once each node's
/// ACL names the new version ([`revoke_in_acl`], 12.2.4.1).
#[derive(Clone, Debug, PartialEq)]
pub struct Removal {
    /// RevokeCommissioning before the removal, so that no window the
    /// administrator opened lets it back (11.18.6.12).
    pub revoke_commissioning: Request,
    /// RemoveFabric on the outgoing administrator, for its index of the
    /// Joint Fabric; over a session on that fabric no response comes.
    pub remove_fabric: Request,
    /// The Datastore command taking it out of AdminList (step 2).
    pub datastore: jfds::client::Command,
    /// The Datastore command raising the Administrator CAT version (step
    /// 4).
    pub bump: jfds::client::Command,
    /// The CATs of the anchor's own new NOC (step 4): its Anchor CAT and
    /// the Administrator CAT at the new version.
    pub own_cats: Vec<Cat>,
    /// The administrators that get a NOC at the new version (step 5).
    pub readmit: Vec<Readmission>,
    /// Whether a new root should follow, which leaves the outgoing
    /// administrator's cross-signed ICAC behind (12.2.7.1): the anchor's
    /// recommended course; see [`RootTransition`].
    pub new_root_recommended: bool,
}

/// The question to put to the user before administrator `node` is
/// removed (12.2.7 step 1), with what AdminList holds about it; `None`
/// when it is not an administrator of the Joint Fabric.
pub fn removal_prompt(view: &View, node: u64) -> Option<ConsentRequest> {
    let a = view.admins.iter().find(|a| a.node == node)?;
    Some(ConsentRequest::new(ConsentScope::RemoveAdministrator {
        node,
        name: a.name.clone(),
        vendor_id: a.vendor_id,
    }))
}

/// Plans the removal of administrator `node`, whose index of the Joint
/// Fabric is `fabric_index`, from the Datastore `view` the anchor holds,
/// after the user agreed to it on [`removal_prompt`].
pub fn remove_administrator(
    consent: &Consent,
    view: &View,
    node: u64,
    fabric_index: u8,
    anchor_node: u64,
) -> Result<Removal, JcmFailure> {
    if !matches!(consent.scope(), ConsentScope::RemoveAdministrator { node: n, .. } if *n == node) {
        return Err(JcmFailure::NoConsent);
    }
    let g = view
        .groups
        .iter()
        .find(|g| g.cat == Some(ADMINISTRATOR_CAT_ID))
        .ok_or(JcmFailure::NoCatGroup)?;
    let v = g.cat_version.ok_or(JcmFailure::NoCatGroup)?;
    let next = node_jf::next_cat_version(v).ok_or(JcmFailure::NoCatGroup)?;
    let mut after = view.clone();
    after.admins.retain(|a| a.node != node);
    for x in after.groups.iter_mut() {
        if x.cat == Some(ADMINISTRATOR_CAT_ID) {
            x.cat_version = Some(next);
        }
    }
    Ok(Removal {
        revoke_commissioning: Request::Invoke {
            endpoint: 0,
            cluster: crate::ids::administrator_commissioning::ID,
            command: crate::ids::administrator_commissioning::REVOKE_COMMISSIONING,
            fields: structure(vec![]),
            response: None,
            timed: true,
            wait: true,
        },
        remove_fabric: Request::Invoke {
            endpoint: 0,
            cluster: oc::ID,
            command: oc::REMOVE_FABRIC,
            fields: structure(vec![(0, u(u64::from(fabric_index)))]),
            response: Some(oc::NOC_RESPONSE),
            timed: false,
            wait: false,
        },
        datastore: (jfds::cmd::REMOVE_ADMIN, jfds::client::remove_admin(node)),
        bump: (
            jfds::cmd::UPDATE_GROUP,
            jfds::client::update_group(
                g.group,
                &jfds::client::GroupUpdate {
                    cat_version: Some(next),
                    ..Default::default()
                },
            ),
        ),
        own_cats: vec![
            Cat::new(ANCHOR_CAT_ID, cat_versions(&after)?.1).ok_or(JcmFailure::NoCatGroup)?,
            Cat::new(ADMINISTRATOR_CAT_ID, next).ok_or(JcmFailure::NoCatGroup)?,
        ],
        readmit: readmit(&after, None, &[anchor_node])?,
        new_root_recommended: true,
    })
}

/// A move to a new Trusted Root after an administrator was removed
/// (12.2.7.1): the anchor runs an Anchor Transfer to a new anchor CA
/// (possibly of its own ecosystem), and the new root cross-signs the
/// ICACs of the administrators that remain, never the removed one's.
#[derive(Clone, Debug, PartialEq)]
pub struct RootTransition {
    /// The administrators whose ICACs the new root cross-signs.
    pub cross_sign: Vec<u64>,
    /// The administrators that get the new root and a NOC under it.
    pub readmit: Vec<Readmission>,
}

/// Plans [`RootTransition`] from the Datastore after the removal, with
/// the new root `rcac`; `removed` never appears in it.
pub fn root_transition(
    view: &View,
    rcac: &[u8],
    anchor_node: u64,
    removed: &[u64],
) -> Result<RootTransition, JcmFailure> {
    let mut skip = removed.to_vec();
    skip.push(anchor_node);
    let readmit = readmit(view, Some(rcac), &skip)?;
    Ok(RootTransition {
        cross_sign: readmit.iter().map(|r| r.node).collect(),
        readmit,
    })
}

// ----- re-issuing an administrator's NOC over CASE ------------------------------------

/// Gives an administrator of the Joint Fabric a new NOC at the CATs of a
/// [`Readmission`], over a CASE session with it on the Joint Fabric; feed
/// each reply to [`NocUpdate::next`].
///
/// It starts by reading BasicCommissioningInfo, so that the fail-safe is
/// armed for as long as the node itself says a commissioning needs
/// ([`crate::setup::fail_safe_expiry`]). Under the same root (12.2.7 step
/// 5): ArmFailSafe, CSRRequest for an update, UpdateNOC,
/// CommissioningComplete. Under a new root (12.2.6 step 4.e, when the
/// Readmission carries AddTrustedRootCertificate): ArmFailSafe,
/// AddTrustedRootCertificate, CSRRequest, AddNOC with the Readmission's
/// IPK, CaseAdminSubject and AdminVendorId, then CommissioningComplete,
/// which the node takes only over CASE on the new fabric:
/// [`NocUpdate::on_new_fabric`] says so, and the caller sends it there.
#[derive(Clone, Debug)]
pub struct NocUpdate {
    node: u64,
    fabric_id: u64,
    cats: Vec<Cat>,
    add: Option<NewFabric>,
    nonce: [u8; 32],
    stage: Stage,
}

/// What AddNOC needs beyond the chain when the root is new.
#[derive(Clone, Debug)]
struct NewFabric {
    add_root: Request,
    ipk: Option<[u8; 16]>,
    case_admin_subject: u64,
    admin_vendor_id: u16,
}

/// The reply [`NocUpdate::next`] waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    NotStarted,
    Info,
    Arm,
    Root,
    Csr,
    Noc,
    Complete,
    Done,
}

fn reply_fields(reply: &crate::commissioning::Reply) -> Result<&Value, JcmFailure> {
    match reply {
        crate::commissioning::Reply::Invoke(Some(r)) => {
            fields::response_fields(r).ok_or(JcmFailure::Malformed)
        }
        _ => Err(JcmFailure::Malformed),
    }
}

fn reply_success(reply: &crate::commissioning::Reply) -> Result<(), JcmFailure> {
    match reply {
        crate::commissioning::Reply::Invoke(Some(weft_im::InvokeResponse::Status(s)))
            if s.status.status == weft_im::Status::SUCCESS =>
        {
            Ok(())
        }
        _ => Err(JcmFailure::Malformed),
    }
}

fn ok_code(reply: &crate::commissioning::Reply) -> Result<(), JcmFailure> {
    if fields::uint(reply_fields(reply)?, 0) == Some(0) {
        Ok(())
    } else {
        Err(JcmFailure::Malformed)
    }
}

impl NocUpdate {
    /// For administrator `r.node` on `fabric_id` (under the issuing
    /// authority's root).
    pub fn new(r: &Readmission, fabric_id: u64) -> Self {
        Self {
            node: r.node,
            fabric_id,
            cats: r.cats.clone(),
            add: r.add_root.clone().map(|add_root| NewFabric {
                add_root,
                ipk: r.ipk,
                case_admin_subject: r.case_admin_subject,
                admin_vendor_id: r.admin_vendor_id,
            }),
            nonce: [0; 32],
            stage: Stage::NotStarted,
        }
    }

    /// Whether the new NOC makes a new fabric on the administrator, so
    /// that CommissioningComplete goes over CASE on that fabric.
    pub fn on_new_fabric(&self) -> bool {
        self.add.is_some()
    }

    /// The first request: the read of BasicCommissioningInfo.
    pub fn start(&mut self) -> Request {
        self.stage = Stage::Info;
        Request::Read(vec![AttributePath::new(
            0,
            crate::ids::general_commissioning::ID,
            crate::ids::general_commissioning::BASIC_COMMISSIONING_INFO,
        )])
    }

    fn csr_request(&mut self, drbg: &mut Drbg) -> Request {
        drbg.generate(&mut self.nonce, b"csr nonce");
        self.stage = Stage::Csr;
        invoke(
            0,
            oc::ID,
            oc::CSR_REQUEST,
            vec![
                (0, Value::Bytes(self.nonce.to_vec())),
                (1, Value::Bool(self.add.is_none())),
            ],
            Some(oc::CSR_RESPONSE),
        )
    }

    /// The next request, or `None` once CommissioningComplete succeeded.
    pub fn next(
        &mut self,
        reply: &crate::commissioning::Reply,
        authority: &mut Authority,
        drbg: &mut Drbg,
    ) -> Result<Option<Request>, JcmFailure> {
        use crate::ids::general_commissioning as gc;
        match self.stage {
            Stage::Info => {
                let crate::commissioning::Reply::Read(reports) = reply else {
                    return Err(JcmFailure::Malformed);
                };
                let mut a = Attributes::default();
                a.extend(reports);
                let info = a
                    .get(0, gc::ID, gc::BASIC_COMMISSIONING_INFO)
                    .ok_or(JcmFailure::Malformed)?;
                let expiry = crate::setup::fail_safe_expiry(info);
                self.stage = Stage::Arm;
                Ok(Some(invoke(
                    0,
                    gc::ID,
                    gc::ARM_FAIL_SAFE,
                    vec![(0, u(u64::from(expiry))), (1, u(0))],
                    Some(gc::ARM_FAIL_SAFE_RESPONSE),
                )))
            }
            Stage::Arm => {
                ok_code(reply)?;
                if let Some(n) = &self.add {
                    self.stage = Stage::Root;
                    return Ok(Some(n.add_root.clone()));
                }
                Ok(Some(self.csr_request(drbg)))
            }
            Stage::Root => {
                // AddTrustedRootCertificate answers with a status.
                reply_success(reply)?;
                Ok(Some(self.csr_request(drbg)))
            }
            Stage::Csr => {
                let f = reply_fields(reply)?;
                let el = fields::bytes(f, 0).ok_or(JcmFailure::Malformed)?;
                let el = crate::fabric_admin::NocsrElements::parse(el)
                    .map_err(|_| JcmFailure::Malformed)?;
                if el.csr_nonce != self.nonce {
                    return Err(JcmFailure::Malformed);
                }
                let key = weft_cert::csr::verify(&el.csr).map_err(|_| JcmFailure::Malformed)?;
                // The administrator's Node ID stays; it may be known to
                // this authority already.
                match authority.allocate_node_id(self.fabric_id, Some(self.node), drbg) {
                    Ok(_) | Err(IssueError::NodeId) => {}
                    Err(e) => return Err(JcmFailure::Issue(e)),
                }
                let chain = authority
                    .issue_noc(self.fabric_id, self.node, &key, &self.cats, drbg)
                    .map_err(JcmFailure::Issue)?;
                let mut f = vec![(0, Value::Bytes(chain.noc))];
                if let Some(i) = chain.icac {
                    f.push((1, Value::Bytes(i)));
                }
                let command = match &self.add {
                    Some(n) => {
                        let ipk = n.ipk.ok_or(JcmFailure::NoIpk)?;
                        f.push((2, Value::Bytes(ipk.to_vec())));
                        f.push((3, u(n.case_admin_subject)));
                        f.push((4, u(u64::from(n.admin_vendor_id))));
                        oc::ADD_NOC
                    }
                    None => oc::UPDATE_NOC,
                };
                self.stage = Stage::Noc;
                Ok(Some(invoke(0, oc::ID, command, f, Some(oc::NOC_RESPONSE))))
            }
            Stage::Noc => {
                ok_code(reply)?;
                self.stage = Stage::Complete;
                Ok(Some(invoke(
                    0,
                    gc::ID,
                    gc::COMMISSIONING_COMPLETE,
                    vec![],
                    Some(gc::COMMISSIONING_COMPLETE_RESPONSE),
                )))
            }
            Stage::Complete => {
                ok_code(reply)?;
                self.stage = Stage::Done;
                Ok(None)
            }
            Stage::NotStarted | Stage::Done => Err(JcmFailure::Malformed),
        }
    }
}

/// The ACL write that finishes a revocation on one node (12.2.4.1): once
/// the Administrator CAT moved to `version` and the administrators that
/// stay hold NOCs at it (the anchor's own first, or it locks itself out),
/// every subject naming an older version of the Administrator CAT names
/// `version` instead, which leaves holders of the old version without
/// Administer. `acl` is the node's ACL attribute as read over CASE on the
/// Joint Fabric (fabric-filtered). `Ok(None)` when no entry names an older
/// version; an entry that cannot be read refuses the rewrite rather than
/// dropping it.
pub fn revoke_in_acl(acl: &[AttributeReport], version: u16) -> Result<Option<Request>, JcmFailure> {
    use crate::ids::access_control as ac;
    let mut a = Attributes::default();
    a.extend(acl);
    let v = a
        .get(0, ac::ID, ac::attr::ACL)
        .ok_or(JcmFailure::Malformed)?;
    let mut list = crate::acl::parse(v);
    if list.len() != fields::items(v).len() {
        return Err(JcmFailure::Malformed);
    }
    let mut changed = false;
    for e in &mut list {
        for s in &mut e.subjects {
            let is_cat = *s >> 32 == 0xFFFF_FFFD;
            let id = (*s >> 16) as u16;
            if is_cat && id == ADMINISTRATOR_CAT_ID && (*s as u16) < version {
                *s = node_jf::administrator_subject(version);
                changed = true;
            }
        }
    }
    Ok(changed.then(|| {
        Request::Write(vec![weft_im::AttributeData {
            data_version: None,
            path: AttributePath::new(0, ac::ID, ac::attr::ACL),
            data: crate::acl::encode(&list),
        }])
    }))
}

/// The NOC the peer used on this fabric, for [`check_new_anchor`]: read
/// NOCs, fabric-filtered, over the CASE session with it.
pub fn own_credentials_read() -> Request {
    Request::Read(vec![AttributePath::new(0, oc::ID, oc::NOCS)])
}

/// The NOC and ICAC of a fabric-filtered NOCs read.
pub fn credentials_of(reports: &[AttributeReport]) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    let mut a = Attributes::default();
    a.extend(reports);
    let v = a.get(0, oc::ID, oc::NOCS)?;
    let n = fields::items(v).into_iter().next()?;
    Some((
        fields::bytes(n, 1)?.to_vec(),
        fields::bytes(n, 2).map(<[u8]>::to_vec),
    ))
}
