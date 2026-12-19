//! Joint Fabric (Core 12.2): the node's part as a Joint Fabric
//! Administrator, and the steps of the other side for an application that
//! drives them with its own controller.
//!
//! The node side is the state behind the Joint Fabric Administrator
//! cluster (11.25): AdministratorFabricIndex, the cross-signed ICAC the
//! node receives in the Joint Commissioning Method (12.2.5), the JF key of
//! Commissionable Node Discovery (4.3.1.13) and the Anchor Transfer
//! procedure (12.2.6) on the anchor's side. The checks AddNOC makes during
//! the Joint Commissioning Method live in [`crate::core`].
//!
//! The controller side has no controller crate in Weft yet: the steps an
//! Anchor Administrator, a commissioner of Ecosystem A, or a joining
//! administrator carry out on other nodes are the functions at the end of
//! this module, for the application to call around its own Interaction
//! Model client.

use weft_cert::MatterCert;
use weft_cert::cert::{Extension, key_identifier, key_usage};
use weft_cert::dn::{self, AttrValue, Attribute, Dn};
use weft_crypto::{Drbg, KeyPair, PUBLIC_KEY_SIZE_BYTES, Signature};
use weft_tlv::Value;

use crate::persist::{Corrupt, Fields, c};

/// The Joint Fabric Administrator device type (DEV 2.9).
pub const DEVICE_TYPE: u32 = 0x0130;
/// The identifier of the Administrator CAT (6.6.2.1.2, 12.2.4.1).
pub const ADMINISTRATOR_CAT_ID: u16 = 0xFFFF;
/// The identifier of the Anchor CAT (6.6.2.1.2, 12.2.4.2).
pub const ANCHOR_CAT_ID: u16 = 0xFFFE;
/// The first version of either CAT (6.6.2.1.2).
pub const INITIAL_CAT_VERSION: u16 = 0x0001;
/// The org-unit-name an Anchor ICAC carries in its subject (12.2.3).
pub const ANCHOR_ICAC_ORG_UNIT: &str = "jf-anchor-icac";
/// The DN tag of org-unit-name (Table 87).
pub const ORG_UNIT_NAME: u8 = 8;

/// A CASE Authenticated Tag from its identifier and version (6.6.2.1.2).
pub const fn cat(id: u16, version: u16) -> u32 {
    (id as u32) << 16 | version as u32
}

/// The subject a CAT is in an Access Control entry or an ISD: the CAT
/// sub-space of Node IDs (6.6.2.1.2).
pub const fn cat_subject(cat: u32) -> u64 {
    0xFFFF_FFFD_0000_0000 | cat as u64
}

/// The CATs among ISD subjects.
pub fn subject_cats(subjects: &[u64]) -> Vec<u32> {
    subjects
        .iter()
        .filter(|s| *s >> 32 == 0xFFFF_FFFD)
        .map(|s| (*s & 0xFFFF_FFFF) as u32)
        .collect()
}

/// The version of the CAT with identifier `id` among `cats`, if present.
pub fn cat_version(cats: &[u32], id: u16) -> Option<u16> {
    cats.iter()
        .filter(|c| (*c >> 16) as u16 == id)
        .map(|c| *c as u16)
        .filter(|v| *v != 0)
        .max()
}

/// The next version of a CAT, for a revocation (12.2.4.1): `None` at the
/// last version, where the identifier can only be retired (6.6.2.1.2).
pub fn next_cat_version(version: u16) -> Option<u16> {
    version.checked_add(1)
}

/// What the node is in the Joint Fabric: the JF bits of Table 6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Capable of being a Joint Fabric Administrator, not yet one.
    Available,
    /// A Joint Fabric Administrator.
    Administrator,
    /// An Anchor Administrator that does not hold the Datastore.
    Anchor,
    /// The Anchor Administrator holding the Joint Fabric Datastore.
    AnchorDatastore,
}

impl Role {
    /// The JF value (4.3.1.13).
    pub fn bits(self) -> u8 {
        use weft_dnssd::matter::joint_fabric::*;
        match self {
            Self::Available => AVAILABLE,
            Self::Administrator => ADMINISTRATOR,
            Self::Anchor => ADMINISTRATOR | ANCHOR,
            Self::AnchorDatastore => ADMINISTRATOR | ANCHOR | DATASTORE,
        }
    }

    fn code(self) -> u64 {
        match self {
            Self::Available => 0,
            Self::Administrator => 1,
            Self::Anchor => 2,
            Self::AnchorDatastore => 3,
        }
    }

    fn from_code(v: u64) -> Option<Self> {
        Some(match v {
            0 => Self::Available,
            1 => Self::Administrator,
            2 => Self::Anchor,
            3 => Self::AnchorDatastore,
            _ => return None,
        })
    }

    /// Whether the role holds the anchor.
    pub fn is_anchor(self) -> bool {
        matches!(self, Self::Anchor | Self::AnchorDatastore)
    }
}

/// How the node starts as a Joint Fabric Administrator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The role before anything is saved: [`Role::Available`] for an
    /// administrator that has not joined a Joint Fabric.
    pub role: Role,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            role: Role::Available,
        }
    }
}

/// Signs with the private key of the ICA that issues the node's
/// ecosystem's NOCs on the fabric AdministratorFabricIndex names: the key
/// of the ICA CSR (12.2.5.4). It may live outside the node.
pub trait IcaSigner: Send {
    /// The ICA's public key, an uncompressed P-256 point.
    fn public_key(&self) -> [u8; PUBLIC_KEY_SIZE_BYTES];
    /// An ECDSA signature over `message`; `None` when the key holder
    /// refuses.
    fn sign(&mut self, message: &[u8]) -> Option<Signature>;
}

/// An [`IcaSigner`] over a key pair the application holds in memory.
pub struct KeySigner {
    key: KeyPair,
    drbg: Drbg,
}

impl KeySigner {
    /// A signer with `key`.
    pub fn new(key: KeyPair) -> Self {
        Self {
            key,
            drbg: Drbg::new(b"weft-node ica signer"),
        }
    }
}

impl IcaSigner for KeySigner {
    fn public_key(&self) -> [u8; PUBLIC_KEY_SIZE_BYTES] {
        self.key.public_key().to_uncompressed()
    }
    fn sign(&mut self, message: &[u8]) -> Option<Signature> {
        Some(self.key.sign(&mut self.drbg, message))
    }
}

/// What the application learns from the Joint Fabric Administrator
/// cluster, to act on with its controller and its user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JointFabricEvent {
    /// Ecosystem A's administrator announced its Joint Fabric
    /// Administrator endpoint (JointEndPointA, 12.2.5 step 6.a): read its
    /// AdministratorFabricIndex there, run the Fabric Table Vendor ID
    /// Verification Procedure against that fabric and compare it with the
    /// accessing fabric ([`check_anchor_fabric`]); on failure, end the
    /// procedure (remove `fabric`) and tell the user.
    Announced {
        /// The fabric the announcement came over (Fabric A).
        fabric: u8,
        /// The announcer's Node ID.
        node: u64,
        /// JointEndPointA.
        endpoint: u16,
    },
    /// The Joint Commissioning Method completed: the node holds an ICAC
    /// cross-signed by the anchor of `fabric`
    /// ([`crate::runtime::Node::joint_fabric_icac`]) and can issue NOCs
    /// chaining to it (12.2.5.4). The user may be told, with the fabric's
    /// VendorID (12.2.5 step 11).
    Joined {
        /// The Joint Fabric: AdministratorFabricIndex now.
        fabric: u8,
        /// Its VendorID.
        vendor_id: u16,
    },
    /// A candidate asked for the anchor role and the node, as the
    /// anchor, agreed (12.2.6 step 2): the Datastore is to go read-only
    /// (StatusEntry DeletePending) and the candidate copies it.
    AnchorTransferStarted {
        /// The candidate's fabric.
        fabric: u8,
        /// The candidate's Node ID.
        node: u64,
    },
    /// The candidate announced that it is the anchor now (12.2.6 step 4.h).
    AnchorTransferCompleted {
        /// The new anchor's fabric.
        fabric: u8,
        /// The new anchor's Node ID.
        node: u64,
    },
    /// The Joint Fabric was removed from the node, with what the node
    /// held for it (12.2.7 step 3).
    Left {
        /// The fabric index it had.
        fabric: u8,
    },
}

/// An ICAC cross-signed by a Joint Fabric's anchor (JFCrossSignedICAC).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossSigned {
    /// The fabric whose root issued it.
    pub fabric: u8,
    /// The ICAC, Matter TLV.
    pub icac: Vec<u8>,
}

/// What AddICAC changed within the fail-safe, undone if it expires.
#[derive(Clone, Debug)]
struct Added {
    icac: CrossSigned,
    previous_fabric: Option<u8>,
}

/// The Anchor Transfer in progress on the current anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Transfer {
    fabric: u8,
    node: u64,
}

/// ICACCSRResponseStatusCodeEnum (11.25.4.3): the StatusCode of
/// ICACCSRResponse, and the cluster-specific statuses of
/// OpenJointCommissioningWindow.
pub mod csr_status {
    /// OK.
    pub const OK: u8 = 0;
    /// Busy.
    pub const BUSY: u8 = 1;
    /// PAKEParameterError.
    pub const PAKE_PARAMETER_ERROR: u8 = 2;
    /// WindowNotOpen.
    pub const WINDOW_NOT_OPEN: u8 = 3;
    /// VIDNotVerified.
    pub const VID_NOT_VERIFIED: u8 = 4;
    /// InvalidAdministratorFabricIndex.
    pub const INVALID_ADMINISTRATOR_FABRIC_INDEX: u8 = 5;
}

/// ICACResponseStatusEnum (11.25.4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum IcacStatus {
    /// OK.
    Ok = 0,
    /// InvalidPublicKey.
    InvalidPublicKey = 1,
    /// InvalidICAC.
    InvalidIcac = 2,
}

/// The node's Joint Fabric state.
pub struct JointFabric {
    /// The endpoint of the Joint Fabric Administrator cluster.
    pub(crate) endpoint: Option<u16>,
    initial: Role,
    admin_fabric: Option<u8>,
    role: Role,
    cross_signed: Option<CrossSigned>,
    joint_endpoint_a: Option<(u8, u16)>,
    transfer: Option<Transfer>,
    transfer_consent: bool,
    datastore_busy: bool,
    signer: Option<Box<dyn IcaSigner>>,
    // Fail-safe scoped.
    vid_verified: Option<u8>,
    csr_given: Option<(u8, u64, [u8; PUBLIC_KEY_SIZE_BYTES])>,
    added: Option<Added>,
    events: Vec<JointFabricEvent>,
}

/// AdministratorFabricIndex (11.25.5.1).
pub(crate) const ADMIN_FABRIC_ATTR: u32 = 0x0000;

impl JointFabric {
    /// The state of a node configured with `config`.
    pub fn new(config: Config) -> Self {
        Self {
            endpoint: None,
            initial: config.role,
            admin_fabric: None,
            role: config.role,
            cross_signed: None,
            joint_endpoint_a: None,
            transfer: None,
            transfer_consent: false,
            datastore_busy: false,
            signer: None,
            vid_verified: None,
            csr_given: None,
            added: None,
            events: Vec::new(),
        }
    }

    /// Back to the factory state; the signer stays, being the
    /// application's.
    pub(crate) fn factory_reset(&mut self) {
        let signer = self.signer.take();
        let endpoint = self.endpoint;
        *self = Self::new(Config { role: self.initial });
        self.signer = signer;
        self.endpoint = endpoint;
    }

    /// AdministratorFabricIndex.
    pub fn admin_fabric(&self) -> Option<u8> {
        self.admin_fabric
    }

    /// The role.
    pub fn role(&self) -> Role {
        self.role
    }

    /// The JF value of Commissionable Node Discovery. While an Anchor
    /// Transfer runs the node stops advertising Administrator, Anchor and
    /// Datastore (12.2.6 step 2.e) but stays capable, so the key stays
    /// with no bit set (4.3.1.13).
    pub fn txt(&self) -> Option<u8> {
        Some(if self.transfer.is_some() {
            0
        } else {
            self.role.bits()
        })
    }

    /// JFCrossSignedICAC, once committed.
    pub fn cross_signed(&self) -> Option<&CrossSigned> {
        self.cross_signed.as_ref()
    }

    /// JointEndPointA: the fabric it was announced over and the endpoint.
    pub fn joint_endpoint_a(&self) -> Option<(u8, u16)> {
        self.joint_endpoint_a
    }

    /// Whether an Anchor Transfer to a candidate is in progress.
    pub fn transferring(&self) -> bool {
        self.transfer.is_some()
    }

    pub(crate) fn set_admin_fabric(&mut self, f: Option<u8>) -> bool {
        let changed = self.admin_fabric != f;
        self.admin_fabric = f;
        changed
    }

    pub(crate) fn set_role(&mut self, r: Role) {
        self.role = r;
        if !r.is_anchor() {
            self.transfer = None;
        }
    }

    pub(crate) fn set_signer(&mut self, s: Option<Box<dyn IcaSigner>>) {
        self.signer = s;
    }

    pub(crate) fn set_transfer_consent(&mut self, c: bool) {
        self.transfer_consent = c;
    }

    pub(crate) fn set_datastore_busy(&mut self, b: bool) {
        self.datastore_busy = b;
    }

    /// Takes what the application is told.
    pub fn take_events(&mut self) -> Vec<JointFabricEvent> {
        std::mem::take(&mut self.events)
    }

    // ----- fail-safe scoped ----------------------------------------------

    /// SignVIDVerificationRequest was served for `fabric` in the current
    /// fail-safe context.
    pub(crate) fn vid_verified(&mut self, fabric: u8) {
        self.vid_verified = Some(fabric);
    }

    pub(crate) fn vid_verified_for(&self, fabric: u8) -> bool {
        self.vid_verified == Some(fabric)
    }

    pub(crate) fn added_in_failsafe(&self) -> bool {
        self.added.is_some()
    }

    pub(crate) fn csr_given(&mut self, fabric: u8, node: u64, key: [u8; PUBLIC_KEY_SIZE_BYTES]) {
        self.csr_given = Some((fabric, node, key));
    }

    pub(crate) fn csr_key_for(&self, fabric: u8, node: u64) -> Option<[u8; PUBLIC_KEY_SIZE_BYTES]> {
        self.csr_given
            .filter(|(f, n, _)| *f == fabric && *n == node)
            .map(|(_, _, k)| k)
    }

    pub(crate) fn signer_mut(&mut self) -> Option<&mut Box<dyn IcaSigner>> {
        self.signer.as_mut()
    }

    /// AddICAC succeeded: the ICAC is kept, and AdministratorFabricIndex
    /// names the Joint Fabric (12.2.5 steps 8, 9), until the fail-safe
    /// decides.
    pub(crate) fn add_icac(&mut self, fabric: u8, icac: Vec<u8>) {
        self.added = Some(Added {
            icac: CrossSigned { fabric, icac },
            previous_fabric: self.admin_fabric,
        });
        self.admin_fabric = Some(fabric);
    }

    /// The fail-safe ended: committed by CommissioningComplete, or
    /// expired. Returns whether AdministratorFabricIndex changed.
    pub(crate) fn failsafe_ended(
        &mut self,
        committed: bool,
        vendor_of: impl Fn(u8) -> u16,
    ) -> bool {
        self.vid_verified = None;
        self.csr_given = None;
        let Some(a) = self.added.take() else {
            return false;
        };
        if committed {
            let fabric = a.icac.fabric;
            self.cross_signed = Some(a.icac);
            if self.role == Role::Available {
                // 4.3.1.13 Note 1: Available goes once on the Joint Fabric.
                self.role = Role::Administrator;
            }
            self.events.push(JointFabricEvent::Joined {
                fabric,
                vendor_id: vendor_of(fabric),
            });
            false
        } else {
            self.set_admin_fabric(a.previous_fabric)
        }
    }

    /// A fabric left the node. Returns whether AdministratorFabricIndex
    /// changed.
    pub(crate) fn fabric_removed(&mut self, fabric: u8) -> bool {
        if self.joint_endpoint_a.is_some_and(|(f, _)| f == fabric) {
            self.joint_endpoint_a = None;
        }
        if self.csr_given.is_some_and(|(f, _, _)| f == fabric) {
            self.csr_given = None;
        }
        if self.transfer.is_some_and(|t| t.fabric == fabric) {
            self.transfer = None;
        }
        if self.added.as_ref().is_some_and(|a| a.icac.fabric == fabric) {
            let a = self.added.take().expect("checked");
            self.admin_fabric = a.previous_fabric;
        }
        if self
            .added
            .as_ref()
            .is_some_and(|a| a.previous_fabric == Some(fabric))
            && let Some(a) = &mut self.added
        {
            a.previous_fabric = None;
        }
        let mut left = false;
        if self
            .cross_signed
            .as_ref()
            .is_some_and(|c| c.fabric == fabric)
        {
            self.cross_signed = None;
            left = true;
        }
        let changed = if self.admin_fabric == Some(fabric) {
            self.admin_fabric = None;
            // A node that never joined a Joint Fabric (still Available)
            // only loses its own ecosystem's fabric: nothing to leave.
            left |= self.role != Role::Available;
            true
        } else {
            false
        };
        if left {
            // 12.2.7 step 3: what the node held for the Joint Fabric goes,
            // and it can join one again.
            self.role = Role::Available;
            self.events.push(JointFabricEvent::Left { fabric });
        }
        changed
    }

    pub(crate) fn announced(&mut self, fabric: u8, node: u64, endpoint: u16) {
        self.joint_endpoint_a = Some((fabric, endpoint));
        self.events.push(JointFabricEvent::Announced {
            fabric,
            node,
            endpoint,
        });
    }

    /// TransferAnchorRequest on the anchor (12.2.6 step 2.b to 2.e).
    pub(crate) fn transfer_request(&mut self, fabric: u8, node: u64) -> TransferStatus {
        if !self.transfer_consent {
            return TransferStatus::NoUserConsent;
        }
        if self.datastore_busy {
            return TransferStatus::DatastoreBusy;
        }
        self.transfer = Some(Transfer { fabric, node });
        self.events
            .push(JointFabricEvent::AnchorTransferStarted { fabric, node });
        TransferStatus::Ok
    }

    /// TransferAnchorComplete on the former anchor: `false` when no
    /// transfer to this candidate runs.
    pub(crate) fn transfer_complete(&mut self, fabric: u8, node: u64) -> bool {
        if self.transfer != Some(Transfer { fabric, node }) {
            return false;
        }
        self.transfer = None;
        // The node stays an administrator of the Joint Fabric, under the
        // new anchor.
        self.role = Role::Administrator;
        self.transfer_consent = false;
        self.events
            .push(JointFabricEvent::AnchorTransferCompleted { fabric, node });
        true
    }

    pub(crate) fn to_value(&self) -> Value {
        let mut m = vec![c(0, Value::Unsigned(self.role.code()))];
        if let Some(f) = self.admin_fabric {
            m.push(c(1, Value::Unsigned(f.into())));
        }
        if let Some(x) = &self.cross_signed {
            m.push(c(
                2,
                Value::Structure(vec![
                    c(0, Value::Unsigned(x.fabric.into())),
                    c(1, Value::Bytes(x.icac.clone())),
                ]),
            ));
        }
        if let Some((f, e)) = self.joint_endpoint_a {
            m.push(c(
                3,
                Value::Structure(vec![
                    c(0, Value::Unsigned(f.into())),
                    c(1, Value::Unsigned(e.into())),
                ]),
            ));
        }
        // An Anchor Transfer outlives a restart: the Datastore stays
        // read-only and the candidate still has to complete it.
        if let Some(t) = self.transfer {
            m.push(c(
                4,
                Value::Structure(vec![
                    c(0, Value::Unsigned(t.fabric.into())),
                    c(1, Value::Unsigned(t.node)),
                ]),
            ));
        }
        Value::Structure(m)
    }

    pub(crate) fn restore(&mut self, v: &Value) -> Result<(), Corrupt> {
        let m = Fields::of(v)?;
        self.role = Role::from_code(m.uint(0)?).ok_or(Corrupt("joint fabric role"))?;
        self.admin_fabric = match m.get(1) {
            Some(_) => Some(m.small(1)?),
            None => None,
        };
        self.cross_signed = match m.get(2) {
            Some(x) => {
                let x = Fields::of(x)?;
                Some(CrossSigned {
                    fabric: x.small(0)?,
                    icac: x.bytes(1)?.to_vec(),
                })
            }
            None => None,
        };
        self.joint_endpoint_a = match m.get(3) {
            Some(x) => {
                let x = Fields::of(x)?;
                Some((x.small(0)?, x.small(1)?))
            }
            None => None,
        };
        self.transfer = match m.get(4) {
            Some(x) => {
                let x = Fields::of(x)?;
                Some(Transfer {
                    fabric: x.small(0)?,
                    node: x.uint(1)?,
                })
            }
            None => None,
        };
        Ok(())
    }
}

/// TransferAnchorResponseStatusEnum (11.25.4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TransferStatus {
    /// OK.
    Ok = 0,
    /// TransferAnchorStatusDatastoreBusy.
    DatastoreBusy = 1,
    /// TransferAnchorStatusNoUserConsent.
    NoUserConsent = 2,
}

// ----- the other side: steps for the application's controller -----------

/// Why a Joint Fabric step on another node failed; the procedure ends
/// and the user is told (12.2.5, 12.2.5.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JcmError {
    /// No endpoint of the peer has the Joint Fabric Administrator device
    /// type: the peer lacks the functionality (12.2.5 step 4.a.i).
    NoJointFabricAdministrator,
    /// The peer's NOC lacks the Administrator CAT (12.2.5 step 4.b.i).
    NotAdministrator,
    /// The peer's NOC lacks the Anchor CAT, or does not chain to an
    /// Anchor ICAC (12.2.4.2).
    NotAnchor,
    /// The fabric the peer named is not the fabric it reached the node
    /// over (12.2.5 step 6.b).
    FabricMismatch,
    /// The ICA CSR does not follow PKCS #10 or its signature does not
    /// verify (12.2.5.4).
    Csr,
    /// The ICA CSR's key is not the trusted SubjectPublicKey (12.2.5.4).
    UntrustedKey,
    /// A certificate could not be built or read.
    Certificate,
}

/// The endpoint holding the Joint Fabric Administrator cluster among a
/// peer's endpoints and their device types, as Descriptor lists them:
/// JointEndPointB (12.2.5 step 4.a).
pub fn find_joint_endpoint(endpoints: &[(u16, Vec<u32>)]) -> Result<u16, JcmError> {
    endpoints
        .iter()
        .find(|(_, types)| types.contains(&DEVICE_TYPE))
        .map(|(e, _)| *e)
        .ok_or(JcmError::NoJointFabricAdministrator)
}

/// Whether a peer's CATs, from its CASE session, make it an administrator
/// of the Joint Fabric (12.2.4.1, 12.2.5 step 4.b).
pub fn check_administrator(cats: &[u32]) -> Result<(), JcmError> {
    cat_version(cats, ADMINISTRATOR_CAT_ID)
        .map(|_| ())
        .ok_or(JcmError::NotAdministrator)
}

/// Whether a peer is the Joint Fabric's anchor: its NOC carries the
/// Anchor CAT and was issued by an Anchor ICAC (12.2.4.2). `icac` is the
/// ICAC of the peer's chain, from its CASE session.
pub fn check_anchor(cats: &[u32], icac: Option<&[u8]>) -> Result<(), JcmError> {
    if cat_version(cats, ANCHOR_CAT_ID).is_none() {
        return Err(JcmError::NotAnchor);
    }
    let anchor_icac = icac
        .and_then(|i| MatterCert::decode(i).ok())
        .is_some_and(|i| is_anchor_icac(&i));
    if anchor_icac {
        Ok(())
    } else {
        Err(JcmError::NotAnchor)
    }
}

/// Whether a certificate is an Anchor ICAC (12.2.3).
pub fn is_anchor_icac(c: &MatterCert) -> bool {
    c.cert_type() == Ok(weft_cert::cert::CertType::Icac)
        && c.subject.0.iter().any(|a| {
            a.base() == ORG_UNIT_NAME && a.value == AttrValue::Text(ANCHOR_ICAC_ORG_UNIT.into())
        })
}

/// The subject public key of a fabric's ICAC: TrustedIcacPublicKeyB
/// (12.2.5 step 4.e), the input of cross-signing.
pub fn trusted_icac_key(icac: &[u8]) -> Result<[u8; PUBLIC_KEY_SIZE_BYTES], JcmError> {
    MatterCert::decode(icac)
        .map(|c| c.public_key)
        .map_err(|_| JcmError::Certificate)
}

/// A fabric as a FabricDescriptorStruct names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FabricRef {
    /// RootPublicKey.
    pub root_public_key: [u8; PUBLIC_KEY_SIZE_BYTES],
    /// FabricID.
    pub fabric_id: u64,
}

/// The joining administrator's check of 12.2.5 step 6.b: the fabric the
/// announcer's AdministratorFabricIndex names is the fabric it reached
/// the node over.
pub fn check_anchor_fabric(accessing: &FabricRef, indicated: &FabricRef) -> Result<(), JcmError> {
    if accessing == indicated {
        Ok(())
    } else {
        Err(JcmError::FabricMismatch)
    }
}

/// A new Node ID for the Joint Fabric (12.2.2): random within the
/// operational range, drawn again while `in_use` (the Datastore's
/// NodeList) has it.
pub fn allocate_node_id(drbg: &mut Drbg, in_use: impl Fn(u64) -> bool) -> u64 {
    loop {
        let mut b = [0u8; 8];
        drbg.generate(&mut b, &[]);
        let id = u64::from_be_bytes(b);
        // 12.2.2 bounds the range strictly below 0xFFFF_FFEF_FFFF_FFFF,
        // one short of the top of the operational range.
        if weft_message::ids::is_operational_node_id(id)
            && id < 0xFFFF_FFEF_FFFF_FFFF
            && !in_use(id)
        {
            return id;
        }
    }
}

/// An Anchor CA: the Joint Fabric's root and its key.
pub struct AnchorCa<'a> {
    /// The RCAC, Matter TLV.
    pub rcac: &'a [u8],
    /// Its private key.
    pub key: &'a KeyPair,
    /// The Anchor Fabric's Fabric ID.
    pub fabric_id: u64,
}

/// The validity of a certificate to issue, epoch-s; not-after 0 has no
/// end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Validity {
    /// not-before.
    pub not_before: u32,
    /// not-after.
    pub not_after: u32,
}

fn serial(drbg: &mut Drbg) -> Vec<u8> {
    let mut s = vec![0u8; 8];
    drbg.generate(&mut s, &[]);
    // Positive and minimally encoded.
    s[0] = (s[0] & 0x7F) | 0x40;
    s
}

fn ca_cert(
    issuer: &MatterCert,
    subject: Vec<Attribute>,
    public_key: [u8; PUBLIC_KEY_SIZE_BYTES],
    path_len: Option<u8>,
    validity: Validity,
    drbg: &mut Drbg,
) -> MatterCert {
    MatterCert {
        serial: serial(drbg),
        issuer: issuer.subject.clone(),
        not_before: validity.not_before,
        not_after: validity.not_after,
        subject: Dn(subject),
        public_key,
        extensions: vec![
            Extension::BasicConstraints {
                is_ca: true,
                path_len,
            },
            Extension::KeyUsage(key_usage::KEY_CERT_SIGN | key_usage::CRL_SIGN),
            Extension::SubjectKeyId(key_identifier(&public_key)),
            Extension::AuthorityKeyId(key_identifier(&issuer.public_key)),
        ],
        signature: [0; 64],
    }
}

fn id_attr(tag: u8, v: u64) -> Attribute {
    Attribute {
        tag,
        value: AttrValue::Id(v),
    }
}

/// The Anchor ICAC (12.2.3): issued by the Anchor CA to the Anchor
/// Administrator's key, with org-unit-name `jf-anchor-icac`.
pub fn issue_anchor_icac(
    anchor: &AnchorCa<'_>,
    public_key: &[u8; PUBLIC_KEY_SIZE_BYTES],
    icac_id: u64,
    validity: Validity,
    drbg: &mut Drbg,
) -> Result<Vec<u8>, JcmError> {
    let root = MatterCert::decode(anchor.rcac).map_err(|_| JcmError::Certificate)?;
    let mut c = ca_cert(
        &root,
        vec![
            id_attr(dn::ICAC_ID, icac_id),
            id_attr(dn::FABRIC_ID, anchor.fabric_id),
            Attribute {
                tag: ORG_UNIT_NAME,
                value: AttrValue::Text(ANCHOR_ICAC_ORG_UNIT.into()),
            },
        ],
        *public_key,
        Some(0),
        validity,
        drbg,
    );
    c.sign(anchor.key, drbg);
    let out = c.encode();
    MatterCert::decode(&out).map_err(|_| JcmError::Certificate)?;
    Ok(out)
}

/// The anchor's part of ICAC Cross Signing (12.2.5.4): checks the ICA CSR
/// a joining administrator returned in ICACCSRResponse against the
/// trusted SubjectPublicKey (TrustedIcacPublicKeyB), and issues the ICAC
/// for AddICAC, signed by the Anchor CA and naming the Anchor Fabric.
pub fn cross_sign_icac(
    anchor: &AnchorCa<'_>,
    csr: &[u8],
    trusted_key: &[u8; PUBLIC_KEY_SIZE_BYTES],
    icac_id: u64,
    validity: Validity,
    drbg: &mut Drbg,
) -> Result<Vec<u8>, JcmError> {
    // PKCS #10 form and its signature, made with the key it carries.
    let key = weft_cert::csr::verify(csr).map_err(|_| JcmError::Csr)?;
    // That key must be the trusted one, so the signature verifies under
    // it too, and its encoding matches.
    if &key != trusted_key {
        return Err(JcmError::UntrustedKey);
    }
    let root = MatterCert::decode(anchor.rcac).map_err(|_| JcmError::Certificate)?;
    let mut c = ca_cert(
        &root,
        vec![
            id_attr(dn::ICAC_ID, icac_id),
            id_attr(dn::FABRIC_ID, anchor.fabric_id),
        ],
        key,
        Some(0),
        validity,
        drbg,
    );
    c.sign(anchor.key, drbg);
    let out = c.encode();
    MatterCert::decode(&out).map_err(|_| JcmError::Certificate)?;
    Ok(out)
}

/// A NOC issued by an ICAC: by the joining administrator with
/// JFCrossSignedICAC (12.2.5, moving nodes), or by the anchor with its
/// Anchor ICAC. The subject names the ICAC's Fabric ID.
pub fn issue_noc(
    icac: &[u8],
    icac_key: &KeyPair,
    public_key: &[u8; PUBLIC_KEY_SIZE_BYTES],
    node_id: u64,
    cats: &[u32],
    validity: Validity,
    drbg: &mut Drbg,
) -> Result<Vec<u8>, JcmError> {
    let ica = MatterCert::decode(icac).map_err(|_| JcmError::Certificate)?;
    let fabric_id = ica.subject.fabric_id().ok_or(JcmError::Certificate)?;
    let mut subject = vec![
        id_attr(dn::NODE_ID, node_id),
        id_attr(dn::FABRIC_ID, fabric_id),
    ];
    subject.extend(cats.iter().map(|c| id_attr(dn::NOC_CAT, u64::from(*c))));
    let mut c = MatterCert {
        serial: serial(drbg),
        issuer: ica.subject.clone(),
        not_before: validity.not_before,
        not_after: validity.not_after,
        subject: Dn(subject),
        public_key: *public_key,
        extensions: vec![
            Extension::BasicConstraints {
                is_ca: false,
                path_len: None,
            },
            Extension::KeyUsage(key_usage::DIGITAL_SIGNATURE),
            Extension::ExtendedKeyUsage(vec![
                weft_cert::cert::key_purpose::CLIENT_AUTH,
                weft_cert::cert::key_purpose::SERVER_AUTH,
            ]),
            Extension::SubjectKeyId(key_identifier(public_key)),
            Extension::AuthorityKeyId(key_identifier(&ica.public_key)),
        ],
        signature: [0; 64],
    };
    c.sign(icac_key, drbg);
    let out = c.encode();
    MatterCert::decode(&out).map_err(|_| JcmError::Certificate)?;
    Ok(out)
}

/// What AddNOC carries when a joining administrator moves a node of its
/// ecosystem onto the Joint Fabric (12.2.5, after the JCM steps).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MoveCredentials {
    /// NOCValue: issued under JFCrossSignedICAC.
    pub noc: Vec<u8>,
    /// ICACValue: JFCrossSignedICAC.
    pub icac: Vec<u8>,
    /// IPKValue: the Joint Fabric's IPK.
    pub ipk: [u8; 16],
    /// CaseAdminSubject: the Administrator CAT.
    pub case_admin_subject: u64,
    /// AdminVendorId: the Joint Fabric's VendorID in the administrator's
    /// own fabric table.
    pub admin_vendor_id: u16,
}

/// Builds [`MoveCredentials`] for a node whose CSR gave `public_key`.
/// `admin_cat_version` is the Administrator CAT version the Datastore's
/// GroupList holds; `ipk` the Joint Fabric's IPK from its GroupKeySetList;
/// `admin_vendor_id` the VendorID [`crate::runtime::Node::joint_fabric_vendor`]
/// gives.
#[allow(clippy::too_many_arguments)]
pub fn move_credentials(
    cross_signed_icac: &[u8],
    icac_key: &KeyPair,
    public_key: &[u8; PUBLIC_KEY_SIZE_BYTES],
    node_id: u64,
    admin_cat_version: u16,
    ipk: [u8; 16],
    admin_vendor_id: u16,
    validity: Validity,
    drbg: &mut Drbg,
) -> Result<MoveCredentials, JcmError> {
    let noc = issue_noc(
        cross_signed_icac,
        icac_key,
        public_key,
        node_id,
        &[],
        validity,
        drbg,
    )?;
    Ok(MoveCredentials {
        noc,
        icac: cross_signed_icac.to_vec(),
        ipk,
        case_admin_subject: cat_subject(cat(ADMINISTRATOR_CAT_ID, admin_cat_version)),
        admin_vendor_id,
    })
}

/// The subjects of an Access Control entry after a CAT version change
/// (12.2.4.1): every subject naming the CAT with identifier `id` names
/// version `to` instead, which revokes holders of older versions.
pub fn replace_cat_subjects(subjects: &[u64], id: u16, to: u16) -> Vec<u64> {
    subjects
        .iter()
        .map(|s| {
            let is_cat = *s >> 32 == 0xFFFF_FFFD;
            if is_cat && (*s >> 16) & 0xFFFF == u64::from(id) {
                cat_subject(cat(id, to))
            } else {
                *s
            }
        })
        .collect()
}

/// The Access Control entry subject every node of the Joint Fabric grants
/// Administer to: the Administrator CAT (12.2.4.1).
pub fn administrator_subject(version: u16) -> u64 {
    cat_subject(cat(ADMINISTRATOR_CAT_ID, version))
}

/// The subject an administrator node grants Administer to, and the
/// CaseAdminSubject of its AddNOC: the Anchor CAT (12.2.4.2).
pub fn anchor_subject(version: u16) -> u64 {
    cat_subject(cat(ANCHOR_CAT_ID, version))
}

// ----- the commands of the Joint Fabric Administrator cluster -----------

/// Who sent a command: its fabric and Node ID over CASE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Requester {
    /// The accessing fabric.
    pub fabric: u8,
    /// The requester's Node ID.
    pub node: u64,
    /// Whether the session is CASE.
    pub case: bool,
}

impl crate::core::NodeCore {
    fn jf(&mut self) -> Result<&mut JointFabric, crate::core::Refused> {
        self.joint_fabric
            .as_mut()
            .ok_or(crate::core::Refused::Failure)
    }

    /// ICACCSRRequest (11.25.6.1): the StatusCode of ICACCSRResponse and,
    /// when OK, the ICA CSR (12.2.5.4).
    pub fn icac_csr_request(
        &mut self,
        who: Requester,
    ) -> Result<(u8, Option<Vec<u8>>), crate::core::Refused> {
        use crate::core::Refused;
        if !who.case {
            return Err(Refused::InvalidCommand);
        }
        if !self.fail_safe_armed() {
            return Err(Refused::FailsafeRequired);
        }
        let j = self.jf()?;
        // Once AddICAC succeeded, AdministratorFabricIndex names the Joint
        // Fabric, so the repeat is caught before the checks that read it.
        if j.added_in_failsafe() {
            return Err(Refused::ConstraintError);
        }
        let Some(admin) = j.admin_fabric() else {
            // The VID check needs the fabric this names, so the null case
            // is answered first.
            return Ok((csr_status::INVALID_ADMINISTRATOR_FABRIC_INDEX, None));
        };
        if !j.vid_verified_for(admin) {
            return Ok((csr_status::VID_NOT_VERIFIED, None));
        }
        // The CSR carries the key of the ICAC the node holds on its own
        // ecosystem's fabric, signed with that key (12.2.5.4 steps 1, 2).
        let Some(icac) = self.fabrics.get(admin).and_then(|f| f.icac.clone()) else {
            return Err(Refused::Failure);
        };
        let icac_key = MatterCert::decode(&icac)
            .map_err(|_| Refused::Failure)?
            .public_key;
        let j = self.jf()?;
        let Some(signer) = j.signer_mut() else {
            return Err(Refused::Failure);
        };
        if signer.public_key() != icac_key {
            return Err(Refused::Failure);
        }
        let mut refused = false;
        let csr = weft_cert::csr::generate_with(&icac_key, |info| {
            signer.sign(info).unwrap_or_else(|| {
                refused = true;
                Signature([0; 64])
            })
        });
        if refused || csr.len() > 600 {
            return Err(Refused::Failure);
        }
        j.csr_given(who.fabric, who.node, icac_key);
        Ok((csr_status::OK, Some(csr)))
    }

    /// AddICAC (11.25.6.3): the StatusCode of ICACResponse.
    pub fn add_icac(
        &mut self,
        who: Requester,
        icac: &[u8],
    ) -> Result<IcacStatus, crate::core::Refused> {
        use crate::core::Refused;
        if !who.case {
            return Err(Refused::InvalidCommand);
        }
        if !self.fail_safe_armed() {
            return Err(Refused::FailsafeRequired);
        }
        if self.jf()?.added_in_failsafe() {
            return Err(Refused::ConstraintError);
        }
        let Some(fabric) = self.fabrics.get(who.fabric) else {
            return Err(Refused::UnsupportedAccess);
        };
        let (rcac, fabric_id) = (fabric.rcac.clone(), fabric.fabric_id);
        // 1: the chain to the accessing fabric's root.
        let Ok(cert) = weft_cert::chain::verify_icac_chain_at(icac, &rcac, self.chain_time())
        else {
            return Ok(IcacStatus::InvalidIcac);
        };
        // 2: the key of the CSR this administrator was given.
        let j = self.jf()?;
        if j.csr_key_for(who.fabric, who.node) != Some(cert.public_key) {
            return Ok(IcacStatus::InvalidPublicKey);
        }
        // 3: the DN rules, which decoding checked, and the Anchor Fabric's
        // Fabric ID in the subject (12.2.5.4 step 4.a).
        if cert.subject.fabric_id() != Some(fabric_id) {
            return Ok(IcacStatus::InvalidIcac);
        }
        j.add_icac(who.fabric, icac.to_vec());
        self.changed(
            crate::core::ids::JOINT_FABRIC_ADMINISTRATOR,
            ADMIN_FABRIC_ATTR,
        );
        self.push_action(crate::core::Action::Persist);
        Ok(IcacStatus::Ok)
    }

    /// AnnounceJointFabricAdministrator (11.25.6.9).
    pub fn announce_joint_fabric_administrator(
        &mut self,
        who: Requester,
        endpoint: u16,
    ) -> Result<(), crate::core::Refused> {
        self.jf()?.announced(who.fabric, who.node, endpoint);
        self.push_action(crate::core::Action::Persist);
        Ok(())
    }

    /// TransferAnchorRequest (11.25.6.6) on the anchor, with the
    /// requester's CATs (12.2.6 step 2).
    pub fn transfer_anchor_request(
        &mut self,
        who: Requester,
        cats: &[u32],
    ) -> Result<TransferStatus, crate::core::Refused> {
        use crate::core::Refused;
        let j = self.jf()?;
        if !j.role().is_anchor() || j.transferring() {
            return Err(Refused::InvalidInState);
        }
        // 2.a: only an administrator of the Joint Fabric may become its
        // anchor.
        if !who.case || cat_version(cats, ADMINISTRATOR_CAT_ID).is_none() {
            return Err(Refused::UnsupportedAccess);
        }
        let s = j.transfer_request(who.fabric, who.node);
        if s == TransferStatus::Ok {
            self.push_action(crate::core::Action::WindowChanged);
            self.push_action(crate::core::Action::Persist);
        }
        Ok(s)
    }

    /// TransferAnchorComplete (11.25.6.8) on the former anchor.
    pub fn transfer_anchor_complete(&mut self, who: Requester) -> Result<(), crate::core::Refused> {
        if !self.jf()?.transfer_complete(who.fabric, who.node) {
            return Err(crate::core::Refused::InvalidInState);
        }
        self.push_action(crate::core::Action::WindowChanged);
        self.push_action(crate::core::Action::Persist);
        Ok(())
    }
}
