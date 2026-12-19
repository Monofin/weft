//! Operational credentials issued as an administrator (6.4, 6.5): a root
//! CA with an optional intermediate, Fabric IDs unique under the root,
//! Node IDs unique within each fabric, NOCs for commissionees and for the
//! administrator itself, and CASE Authenticated Tags (6.6.2.1.2).

use std::collections::BTreeSet;

use weft_cert::cert::{Extension, key_identifier, key_purpose, key_usage};
use weft_cert::dn::{self, AttrValue, Attribute, Dn};
use weft_cert::{CertError, MatterCert};
use weft_crypto::{Drbg, KeyPair, PUBLIC_KEY_SIZE_BYTES, SYMMETRIC_KEY_LENGTH_BYTES};
use weft_session::fabric::{EpochKey, OperationalCredentials};

/// The smallest operational Node ID (2.5.5).
pub const MIN_OPERATIONAL_NODE_ID: u64 = 0x0000_0000_0000_0001;
/// The largest operational Node ID (2.5.5).
pub const MAX_OPERATIONAL_NODE_ID: u64 = 0xFFFF_FFEF_FFFF_FFFF;
/// The upper half of a Node ID that carries a CASE Authenticated Tag in an
/// ACL subject (6.6.2.1.2).
pub const CAT_SUBJECT_PREFIX: u64 = 0xFFFF_FFFD_0000_0000;

/// Why credentials were not issued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IssueError {
    /// The requested Node ID is outside the operational range or already
    /// allocated in the fabric.
    NodeId,
    /// The requested Fabric ID is 0 or already used under this root.
    FabricId,
    /// More than three CATs, a CAT with version 0, or two CATs with the
    /// same identifier.
    Cats,
    /// The public key is not a P-256 point.
    PublicKey,
    /// The certificate came out invalid (should not happen).
    Cert(CertError),
}

/// A CASE Authenticated Tag: a 16-bit identifier and a 16-bit version
/// (6.6.2.1.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cat(pub u32);

impl Cat {
    /// A tag from its parts; `None` for version 0, which is invalid.
    pub fn new(identifier: u16, version: u16) -> Option<Self> {
        (version != 0).then(|| Self(u32::from(identifier) << 16 | u32::from(version)))
    }

    /// The identifier.
    pub fn identifier(self) -> u16 {
        (self.0 >> 16) as u16
    }

    /// The version.
    pub fn version(self) -> u16 {
        self.0 as u16
    }

    /// The ACL subject form of the tag.
    pub fn subject(self) -> u64 {
        CAT_SUBJECT_PREFIX | u64::from(self.0)
    }

    /// Whether the identifier is in the generally available range; the
    /// others are reserved and kept for their own purposes.
    pub fn generally_available(self) -> bool {
        self.identifier() <= 0xEFFF
    }

    /// The next version of the tag, or `None` once version 65535 is
    /// reached: there is no wraparound and the identifier is retired.
    pub fn next_version(self) -> Option<Self> {
        self.version()
            .checked_add(1)
            .map(|v| Self::new(self.identifier(), v).expect("not 0"))
    }
}

/// A key and the certificate it goes with.
pub struct Signer {
    /// The private key.
    pub key: KeyPair,
    /// The Matter TLV certificate.
    pub cert: MatterCert,
}

impl Signer {
    /// The encoded Matter TLV certificate.
    pub fn encoded(&self) -> Vec<u8> {
        self.cert.encode()
    }
}

/// The credentials a commissioner installs on a node: AddTrustedRoot-
/// Certificate and AddNOC fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NocChain {
    /// The node's NOC.
    pub noc: Vec<u8>,
    /// The ICAC, if the fabric has one.
    pub icac: Option<Vec<u8>>,
    /// The RCAC.
    pub rcac: Vec<u8>,
    /// The Node ID in the NOC.
    pub node_id: u64,
    /// The Fabric ID in the NOC.
    pub fabric_id: u64,
}

/// One fabric under a root: its Fabric ID, Identity Protection Key and
/// the Node IDs allocated in it.
#[derive(Clone, Debug)]
pub struct Fabric {
    /// The Fabric ID.
    pub fabric_id: u64,
    /// The IPK epoch key installed with AddNOC.
    pub ipk: [u8; SYMMETRIC_KEY_LENGTH_BYTES],
    /// The Node IDs handed out so far: the application keeps this across
    /// restarts so that no ID is given twice.
    pub allocated: BTreeSet<u64>,
}

/// Validity of the certificates issued, in epoch-s.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Validity {
    /// notBefore.
    pub not_before: u32,
    /// notAfter; 0 for no well-defined expiry.
    pub not_after: u32,
}

/// An operational certificate authority: a root, an optional
/// intermediate, and the fabrics issued under the root.
pub struct Authority {
    root: Signer,
    intermediate: Option<Signer>,
    fabrics: Vec<Fabric>,
    validity: Validity,
}

fn random_u64(drbg: &mut Drbg) -> u64 {
    let mut b = [0u8; 8];
    drbg.generate(&mut b, &[]);
    u64::from_be_bytes(b)
}

/// A positive serial number of eight octets.
fn serial(drbg: &mut Drbg) -> Vec<u8> {
    let mut b = [0u8; 8];
    drbg.generate(&mut b, &[]);
    b[0] &= 0x7F;
    b[0] |= 0x01;
    b.to_vec()
}

fn id_attr(tag: u8, v: u64) -> Attribute {
    Attribute {
        tag,
        value: AttrValue::Id(v),
    }
}

fn ca_extensions(subject: &[u8; PUBLIC_KEY_SIZE_BYTES], issuer: &[u8; 65]) -> Vec<Extension> {
    vec![
        Extension::BasicConstraints {
            is_ca: true,
            path_len: None,
        },
        Extension::KeyUsage(key_usage::KEY_CERT_SIGN | key_usage::CRL_SIGN),
        Extension::SubjectKeyId(key_identifier(subject)),
        Extension::AuthorityKeyId(key_identifier(issuer)),
    ]
}

impl Authority {
    /// A new root with RCAC identifier `rcac_id`, and an intermediate
    /// with `icac_id` when given. Keys come from `drbg`.
    pub fn new(
        rcac_id: u64,
        icac_id: Option<u64>,
        validity: Validity,
        drbg: &mut Drbg,
    ) -> Result<Self, IssueError> {
        let key = KeyPair::generate(drbg);
        let pk = key.public_key().to_uncompressed();
        let name = Dn(vec![id_attr(dn::RCAC_ID, rcac_id)]);
        let mut cert = MatterCert {
            serial: serial(drbg),
            issuer: name.clone(),
            not_before: validity.not_before,
            not_after: validity.not_after,
            subject: name,
            public_key: pk,
            extensions: ca_extensions(&pk, &pk),
            signature: [0; 64],
        };
        cert.sign(&key, drbg);
        let root = Signer { key, cert };
        let intermediate = match icac_id {
            None => None,
            Some(id) => {
                let key = KeyPair::generate(drbg);
                let ipk = key.public_key().to_uncompressed();
                let mut cert = MatterCert {
                    serial: serial(drbg),
                    issuer: root.cert.subject.clone(),
                    not_before: validity.not_before,
                    not_after: validity.not_after,
                    subject: Dn(vec![id_attr(dn::ICAC_ID, id)]),
                    public_key: ipk,
                    extensions: ca_extensions(&ipk, &pk),
                    signature: [0; 64],
                };
                cert.sign(&root.key, drbg);
                Some(Signer { key, cert })
            }
        };
        let a = Self {
            root,
            intermediate,
            fabrics: Vec::new(),
            validity,
        };
        // Both certificates must pass the rules a node applies to them.
        let rcac = a.rcac();
        weft_cert::chain::check_root(&MatterCert::decode(&rcac).map_err(IssueError::Cert)?)
            .map_err(IssueError::Cert)?;
        Ok(a)
    }

    /// An authority from keys and certificates kept by the application.
    pub fn from_parts(root: Signer, intermediate: Option<Signer>, validity: Validity) -> Self {
        Self {
            root,
            intermediate,
            fabrics: Vec::new(),
            validity,
        }
    }

    /// The root: its key signs ICACs, as the anchor's does when it
    /// cross-signs another ecosystem's ICAC (Core 12.2.5.4).
    pub fn root(&self) -> &Signer {
        &self.root
    }

    /// The intermediate, if any.
    pub fn intermediate(&self) -> Option<&Signer> {
        self.intermediate.as_ref()
    }

    /// The encoded RCAC.
    pub fn rcac(&self) -> Vec<u8> {
        self.root.encoded()
    }

    /// The encoded ICAC, if any.
    pub fn icac(&self) -> Option<Vec<u8>> {
        self.intermediate.as_ref().map(Signer::encoded)
    }

    /// The root's public key.
    pub fn root_public_key(&self) -> [u8; PUBLIC_KEY_SIZE_BYTES] {
        self.root.cert.public_key
    }

    /// The fabrics issued under this root.
    pub fn fabrics(&self) -> &[Fabric] {
        &self.fabrics
    }

    /// The fabric with `fabric_id`.
    pub fn fabric(&self, fabric_id: u64) -> Option<&Fabric> {
        self.fabrics.iter().find(|f| f.fabric_id == fabric_id)
    }

    /// Takes back a fabric the application kept, with its allocations.
    pub fn restore_fabric(&mut self, fabric: Fabric) -> Result<(), IssueError> {
        if fabric.fabric_id == 0 || self.fabric(fabric.fabric_id).is_some() {
            return Err(IssueError::FabricId);
        }
        self.fabrics.push(fabric);
        Ok(())
    }

    /// The fabric to commission into: an existing one is joined when
    /// there is one (`prefer`, or else the first), and a new one is only
    /// created when the root has none.
    pub fn fabric_for_commissioning(&mut self, prefer: Option<u64>, drbg: &mut Drbg) -> u64 {
        if let Some(f) = prefer.and_then(|id| self.fabric(id)) {
            return f.fabric_id;
        }
        if let Some(f) = self.fabrics.first() {
            return f.fabric_id;
        }
        self.new_fabric(None, drbg).expect("random ID is free")
    }

    /// A new fabric: `fabric_id` if given and free, otherwise a random ID
    /// not yet used under this root. Fabric ID 0 is never used.
    pub fn new_fabric(
        &mut self,
        fabric_id: Option<u64>,
        drbg: &mut Drbg,
    ) -> Result<u64, IssueError> {
        let id = match fabric_id {
            Some(id) => {
                if id == 0 || self.fabric(id).is_some() {
                    return Err(IssueError::FabricId);
                }
                id
            }
            None => loop {
                let id = random_u64(drbg);
                if id != 0 && self.fabric(id).is_none() {
                    break id;
                }
            },
        };
        let mut ipk = [0u8; SYMMETRIC_KEY_LENGTH_BYTES];
        drbg.generate(&mut ipk, &[]);
        self.fabrics.push(Fabric {
            fabric_id: id,
            ipk,
            allocated: BTreeSet::new(),
        });
        Ok(id)
    }

    fn fabric_mut(&mut self, fabric_id: u64) -> Result<&mut Fabric, IssueError> {
        self.fabrics
            .iter_mut()
            .find(|f| f.fabric_id == fabric_id)
            .ok_or(IssueError::FabricId)
    }

    /// Allocates a Node ID in a fabric: `wanted` if it is operational and
    /// free, otherwise a random free operational ID.
    pub fn allocate_node_id(
        &mut self,
        fabric_id: u64,
        wanted: Option<u64>,
        drbg: &mut Drbg,
    ) -> Result<u64, IssueError> {
        let f = self.fabric_mut(fabric_id)?;
        let ok = |id: u64| (MIN_OPERATIONAL_NODE_ID..=MAX_OPERATIONAL_NODE_ID).contains(&id);
        let id = match wanted {
            Some(id) => {
                if !ok(id) || f.allocated.contains(&id) {
                    return Err(IssueError::NodeId);
                }
                id
            }
            None => loop {
                let id = random_u64(drbg);
                if ok(id) && !f.allocated.contains(&id) {
                    break id;
                }
            },
        };
        f.allocated.insert(id);
        Ok(id)
    }

    /// Gives a Node ID back, once the node has left the fabric.
    pub fn release_node_id(&mut self, fabric_id: u64, node_id: u64) {
        if let Ok(f) = self.fabric_mut(fabric_id) {
            f.allocated.remove(&node_id);
        }
    }

    /// Issues a NOC for `public_key` (from a verified CSR) as `node_id`,
    /// which must already be allocated in the fabric. The subject holds
    /// the Node ID, the Fabric ID and the CATs only: nothing about the
    /// user or the device.
    pub fn issue_noc(
        &self,
        fabric_id: u64,
        node_id: u64,
        public_key: &[u8; PUBLIC_KEY_SIZE_BYTES],
        cats: &[Cat],
        drbg: &mut Drbg,
    ) -> Result<NocChain, IssueError> {
        let f = self.fabric(fabric_id).ok_or(IssueError::FabricId)?;
        if !f.allocated.contains(&node_id) {
            return Err(IssueError::NodeId);
        }
        if cats.len() > 3
            || cats.iter().any(|c| c.version() == 0)
            || cats
                .iter()
                .enumerate()
                .any(|(i, c)| cats[..i].iter().any(|o| o.identifier() == c.identifier()))
        {
            return Err(IssueError::Cats);
        }
        weft_crypto::PublicKey::from_sec1(public_key).map_err(|_| IssueError::PublicKey)?;
        let signer = self.intermediate.as_ref().unwrap_or(&self.root);
        let mut subject = vec![
            id_attr(dn::NODE_ID, node_id),
            id_attr(dn::FABRIC_ID, fabric_id),
        ];
        subject.extend(cats.iter().map(|c| id_attr(dn::NOC_CAT, u64::from(c.0))));
        let mut cert = MatterCert {
            serial: serial(drbg),
            issuer: signer.cert.subject.clone(),
            not_before: self.validity.not_before,
            not_after: self.validity.not_after,
            subject: Dn(subject),
            public_key: *public_key,
            extensions: vec![
                Extension::BasicConstraints {
                    is_ca: false,
                    path_len: None,
                },
                Extension::KeyUsage(key_usage::DIGITAL_SIGNATURE),
                Extension::ExtendedKeyUsage(vec![
                    key_purpose::CLIENT_AUTH,
                    key_purpose::SERVER_AUTH,
                ]),
                Extension::SubjectKeyId(key_identifier(public_key)),
                Extension::AuthorityKeyId(key_identifier(&signer.cert.public_key)),
            ],
            signature: [0; 64],
        };
        cert.sign(&signer.key, drbg);
        let noc = cert.encode();
        // What a node would check of the chain (time aside).
        let icac = self.icac();
        let rcac = self.rcac();
        weft_cert::verify_noc_chain(&noc, icac.as_deref(), &rcac, self.validity.not_before)
            .map_err(IssueError::Cert)?;
        Ok(NocChain {
            noc,
            icac,
            rcac,
            node_id,
            fabric_id,
        })
    }

    /// Operational credentials for this administrator itself on a fabric,
    /// so that it can run CASE: a new key, a Node ID allocated for it, and
    /// a NOC with `cats`. `fabric_index` is the index the credentials take
    /// in the administrator's own session manager.
    pub fn administrator(
        &mut self,
        fabric_id: u64,
        fabric_index: u8,
        node_id: Option<u64>,
        cats: &[Cat],
        drbg: &mut Drbg,
    ) -> Result<OperationalCredentials, IssueError> {
        let node_id = self.allocate_node_id(fabric_id, node_id, drbg)?;
        let key = KeyPair::generate(drbg);
        let pk = key.public_key().to_uncompressed();
        let chain = self.issue_noc(fabric_id, node_id, &pk, cats, drbg)?;
        let ipk = self.fabric(fabric_id).expect("exists").ipk;
        OperationalCredentials::new(
            fabric_index,
            chain.rcac,
            chain.icac,
            chain.noc,
            key,
            &[EpochKey {
                start_time: 0,
                key: ipk,
            }],
        )
        .map_err(|_| IssueError::PublicKey)
    }
}
