//! The fabric table (11.18.5.2): this node's operational identities.

use weft_cert::MatterCert;
use weft_crypto::{KeyPair, PUBLIC_KEY_SIZE_BYTES, SYMMETRIC_KEY_LENGTH_BYTES};
use weft_session::fabric::{OperationalCredentials, compressed_fabric_id};

/// The length of a VIDVerificationStatement (11.18.4.5).
pub const VID_STATEMENT_LEN: usize = 85;

/// One fabric this node is commissioned into.
#[derive(Clone)]
pub struct Fabric {
    /// Local Fabric Index, 1 to 254.
    pub index: u8,
    /// The trusted root (RCAC), Matter TLV.
    pub rcac: Vec<u8>,
    /// The ICAC, if the chain has one.
    pub icac: Option<Vec<u8>>,
    /// The NOC.
    pub noc: Vec<u8>,
    /// The Vendor Verification Signer Certificate, if set.
    pub vvsc: Option<Vec<u8>>,
    /// The Node Operational Key Pair.
    pub key: KeyPair,
    /// Group Key Set 0, the IPK's: each epoch's start time and
    /// operational key, oldest first. The epoch keys themselves are not
    /// kept (11.2.5.4, CORE-11.18.6.8-028).
    pub ipks: Vec<(u64, [u8; SYMMETRIC_KEY_LENGTH_BYTES])>,
    /// VendorID of the fabric descriptor.
    pub vendor_id: u16,
    /// Label.
    pub label: String,
    /// VIDVerificationStatement, if set.
    pub vid_statement: Option<[u8; VID_STATEMENT_LEN]>,
    /// From the NOC: matter-fabric-id.
    pub fabric_id: u64,
    /// From the NOC: matter-node-id.
    pub node_id: u64,
    /// The root's public key.
    pub root_public_key: [u8; PUBLIC_KEY_SIZE_BYTES],
}

impl Fabric {
    /// The credentials CASE uses for this fabric.
    pub fn credentials(&self) -> OperationalCredentials {
        OperationalCredentials::with_operational_ipks(
            self.index,
            self.rcac.clone(),
            self.icac.clone(),
            self.noc.clone(),
            self.key.clone(),
            &self.ipks,
        )
        .expect("checked when installed")
    }

    /// The Compressed Fabric Identifier (4.3.2.2).
    pub fn compressed_fabric_id(&self) -> [u8; 8] {
        compressed_fabric_id(&self.root_public_key, self.fabric_id)
    }

    /// The latest notBefore of the fabric's certificates, in epoch-s.
    pub fn not_before(&self) -> u32 {
        [Some(&self.noc), self.icac.as_ref(), Some(&self.rcac)]
            .into_iter()
            .flatten()
            .filter_map(|c| MatterCert::decode(c).ok())
            .map(|c| c.not_before)
            .max()
            .unwrap_or(0)
    }
}

/// The fabric table.
#[derive(Clone, Default)]
pub struct FabricTable {
    fabrics: Vec<Fabric>,
    /// The last Fabric Index allocated.
    last_index: u8,
}

impl FabricTable {
    /// The fabrics, by Fabric Index.
    pub fn iter(&self) -> impl Iterator<Item = &Fabric> {
        self.fabrics.iter()
    }

    /// How many fabrics there are.
    pub fn len(&self) -> usize {
        self.fabrics.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.fabrics.is_empty()
    }

    /// A fabric.
    pub fn get(&self, index: u8) -> Option<&Fabric> {
        self.fabrics.iter().find(|f| f.index == index)
    }

    /// A fabric, mutably.
    pub fn get_mut(&mut self, index: u8) -> Option<&mut Fabric> {
        self.fabrics.iter_mut().find(|f| f.index == index)
    }

    /// The next Fabric Index: the next value after the last allocated, in
    /// increasing order, wrapping from 254 to 1 and skipping indexes in
    /// use (11.18.6.8 step 1).
    pub fn next_index(&self) -> Option<u8> {
        let mut i = self.last_index;
        for _ in 0..254 {
            i = if i >= 254 { 1 } else { i + 1 };
            if self.get(i).is_none() {
                return Some(i);
            }
        }
        None
    }

    /// Adds a fabric under its index.
    pub fn insert(&mut self, f: Fabric) {
        self.last_index = f.index;
        self.fabrics.push(f);
        self.fabrics.sort_by_key(|f| f.index);
    }

    /// Removes a fabric.
    pub fn remove(&mut self, index: u8) -> Option<Fabric> {
        let i = self.fabrics.iter().position(|f| f.index == index)?;
        Some(self.fabrics.remove(i))
    }

    /// Removes every fabric; the allocation order carries on.
    pub fn clear(&mut self) {
        self.fabrics.clear();
    }

    /// The last Fabric Index allocated.
    pub fn last_index(&self) -> u8 {
        self.last_index
    }

    /// Restores the allocation position.
    pub fn set_last_index(&mut self, i: u8) {
        self.last_index = i;
    }
}
