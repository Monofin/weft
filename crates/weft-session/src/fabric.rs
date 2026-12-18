//! What CASE needs to know about a fabric this node belongs to: its
//! operational certificates and key, and its Identity Protection Key
//! (4.14.2.6.1), with the derivations that lead to it (4.3.2.2, 4.17.2).

use weft_cert::cert::CertType;
use weft_cert::{CertError, MatterCert};
use weft_crypto::{KeyPair, PUBLIC_KEY_SIZE_BYTES, SYMMETRIC_KEY_LENGTH_BYTES, hmac, kdf};

/// CompressedFabricInfo (4.3.2.2): "CompressedFabric".
pub const COMPRESSED_FABRIC_INFO: &[u8] = b"CompressedFabric";

/// The group security info (4.17.2.1): "GroupKey v1.0".
pub use weft_message::group::GROUP_SECURITY_INFO;

/// The Compressed Fabric Identifier (4.3.2.2): Crypto_KDF over the root
/// public key without its format byte, salted with the Fabric ID
/// big-endian, 64 bits long.
pub fn compressed_fabric_id(
    root_public_key: &[u8; PUBLIC_KEY_SIZE_BYTES],
    fabric_id: u64,
) -> [u8; 8] {
    let mut out = [0u8; 8];
    kdf(
        &root_public_key[1..],
        &fabric_id.to_be_bytes(),
        COMPRESSED_FABRIC_INFO,
        &mut out,
    )
    .expect("8 bytes is within HKDF's limit");
    out
}

/// An operational group key (4.17.2): Crypto_KDF over an epoch key, salted
/// with the Compressed Fabric Identifier, with the group security info.
pub fn operational_group_key(
    epoch_key: &[u8; SYMMETRIC_KEY_LENGTH_BYTES],
    compressed_fabric_id: &[u8; 8],
) -> [u8; SYMMETRIC_KEY_LENGTH_BYTES] {
    weft_message::group::operational_group_key(epoch_key, compressed_fabric_id).0
}

/// destinationIdentifier (4.14.2.4.1): Crypto_HMAC keyed with the IPK over
/// initiatorRandom, the root public key and the Fabric ID and Node ID
/// little-endian.
pub fn destination_id(
    ipk: &[u8; SYMMETRIC_KEY_LENGTH_BYTES],
    initiator_random: &[u8],
    root_public_key: &[u8; PUBLIC_KEY_SIZE_BYTES],
    fabric_id: u64,
    node_id: u64,
) -> [u8; 32] {
    let mut m = Vec::with_capacity(initiator_random.len() + PUBLIC_KEY_SIZE_BYTES + 16);
    m.extend_from_slice(initiator_random);
    m.extend_from_slice(root_public_key);
    m.extend_from_slice(&fabric_id.to_le_bytes());
    m.extend_from_slice(&node_id.to_le_bytes());
    hmac(ipk, &m)
}

/// An epoch key of Group Key Set 0, the IPK's set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochKey {
    /// EpochStartTime.
    pub start_time: u64,
    /// The epoch key itself.
    pub key: [u8; SYMMETRIC_KEY_LENGTH_BYTES],
}

/// This node's credentials on one fabric, as CASE uses them.
#[derive(Clone)]
pub struct OperationalCredentials {
    fabric_index: u8,
    rcac: Vec<u8>,
    icac: Option<Vec<u8>>,
    noc: Vec<u8>,
    key: KeyPair,
    root_public_key: [u8; PUBLIC_KEY_SIZE_BYTES],
    fabric_id: u64,
    node_id: u64,
    compressed_fabric_id: [u8; 8],
    /// Operational IPKs, oldest EpochStartTime first.
    ipks: Vec<[u8; SYMMETRIC_KEY_LENGTH_BYTES]>,
}

impl OperationalCredentials {
    /// Credentials from the fabric's certificates (Matter TLV), the NOC's
    /// key pair and the epoch keys of Group Key Set 0. The certificates
    /// must be of the right types and the key must match the NOC; the
    /// chain itself was validated when it was installed (AddNOC).
    pub fn new(
        fabric_index: u8,
        rcac: Vec<u8>,
        icac: Option<Vec<u8>>,
        noc: Vec<u8>,
        key: KeyPair,
        epoch_keys: &[EpochKey],
    ) -> Result<Self, CertError> {
        if epoch_keys.is_empty() {
            return Err(CertError::Invalid("no IPK epoch key"));
        }
        let mut c = Self::unkeyed(fabric_index, rcac, icac, noc, key)?;
        let mut sorted = epoch_keys.to_vec();
        sorted.sort_by_key(|k| k.start_time);
        c.ipks = sorted
            .iter()
            .map(|k| operational_group_key(&k.key, &c.compressed_fabric_id))
            .collect();
        Ok(c)
    }

    /// As [`Self::new`], with the operational keys of Group Key Set 0
    /// already derived, as a node keeps them (11.2.5.4): `(EpochStartTime,
    /// operational key)`.
    pub fn with_operational_ipks(
        fabric_index: u8,
        rcac: Vec<u8>,
        icac: Option<Vec<u8>>,
        noc: Vec<u8>,
        key: KeyPair,
        ipks: &[(u64, [u8; SYMMETRIC_KEY_LENGTH_BYTES])],
    ) -> Result<Self, CertError> {
        if ipks.is_empty() {
            return Err(CertError::Invalid("no IPK epoch key"));
        }
        let mut c = Self::unkeyed(fabric_index, rcac, icac, noc, key)?;
        let mut sorted = ipks.to_vec();
        sorted.sort_by_key(|k| k.0);
        c.ipks = sorted.into_iter().map(|k| k.1).collect();
        Ok(c)
    }

    fn unkeyed(
        fabric_index: u8,
        rcac: Vec<u8>,
        icac: Option<Vec<u8>>,
        noc: Vec<u8>,
        key: KeyPair,
    ) -> Result<Self, CertError> {
        let root = MatterCert::decode(&rcac)?;
        let leaf = MatterCert::decode(&noc)?;
        if root.cert_type()? != CertType::Rcac || leaf.cert_type()? != CertType::Noc {
            return Err(CertError::WrongType);
        }
        if let Some(i) = &icac
            && MatterCert::decode(i)?.cert_type()? != CertType::Icac
        {
            return Err(CertError::WrongType);
        }
        if key.public_key().to_uncompressed() != leaf.public_key {
            return Err(CertError::Invalid("key pair does not match the NOC"));
        }
        let fabric_id = leaf.subject.fabric_id().expect("NOC profile");
        let node_id = leaf.subject.node_id().expect("NOC profile");
        let cfid = compressed_fabric_id(&root.public_key, fabric_id);
        Ok(Self {
            fabric_index,
            root_public_key: root.public_key,
            fabric_id,
            node_id,
            compressed_fabric_id: cfid,
            ipks: Vec::new(),
            rcac,
            icac,
            noc,
            key,
        })
    }

    /// The Local Fabric Index.
    pub fn fabric_index(&self) -> u8 {
        self.fabric_index
    }

    /// The Fabric ID.
    pub fn fabric_id(&self) -> u64 {
        self.fabric_id
    }

    /// This node's Node ID on the fabric.
    pub fn node_id(&self) -> u64 {
        self.node_id
    }

    /// The root public key.
    pub fn root_public_key(&self) -> &[u8; PUBLIC_KEY_SIZE_BYTES] {
        &self.root_public_key
    }

    /// The Compressed Fabric Identifier.
    pub fn compressed_fabric_id(&self) -> [u8; 8] {
        self.compressed_fabric_id
    }

    /// The RCAC, ICAC and NOC in Matter TLV.
    pub fn certificates(&self) -> (&[u8], Option<&[u8]>, &[u8]) {
        (&self.rcac, self.icac.as_deref(), &self.noc)
    }

    /// The NOC's key pair.
    pub fn key(&self) -> &KeyPair {
        &self.key
    }

    /// The IPK an initiator uses: the operational key of the epoch key
    /// with the second newest EpochStartTime, or of the only one
    /// (4.14.2.6.1, CORE-4.14.2.6-004).
    pub fn initiator_ipk(&self) -> &[u8; SYMMETRIC_KEY_LENGTH_BYTES] {
        &self.ipks[self.ipks.len().saturating_sub(2)]
    }

    /// Every IPK a responder tries (4.14.2.3.5, step 1.c).
    pub fn ipks(&self) -> &[[u8; SYMMETRIC_KEY_LENGTH_BYTES]] {
        &self.ipks
    }

    /// The destination identifier naming this node on this fabric under
    /// `ipk`.
    pub fn destination_id_with(
        &self,
        ipk: &[u8; SYMMETRIC_KEY_LENGTH_BYTES],
        initiator_random: &[u8],
    ) -> [u8; 32] {
        destination_id(
            ipk,
            initiator_random,
            &self.root_public_key,
            self.fabric_id,
            self.node_id,
        )
    }
}
