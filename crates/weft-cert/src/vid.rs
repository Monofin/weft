//! Fabric Table Vendor ID Verification (6.4.10): the messages a node
//! signs with its operational key when asked to prove which Vendor ID a
//! fabric belongs to, and the VIDVerificationStatement a vendor signer
//! issues for a fabric reference.
//!
//! Finding and validating the statement signer against the Distributed
//! Compliance Ledger (6.4.10.1 step 12) is a verifier's job and stays out
//! of this module; what is here is every octet string the procedure
//! signs or checks.

use weft_crypto::{Drbg, KeyPair, PublicKey, Signature};

/// The only fabric_binding_version defined (6.4.10.1 step 8).
pub const FABRIC_BINDING_VERSION_1: u8 = 0x01;

/// The statement_version of cryptographic primitives mapping 1.0
/// (6.4.10.3).
pub const STATEMENT_VERSION_1: u8 = 0x21;

/// The length of a client challenge (6.4.10.1 step 5).
pub const CHALLENGE_LEN: usize = 32;

/// The length of a subject key identifier.
pub const SKID_LEN: usize = 20;

/// The length of a VIDVerificationStatement of version 0x21: version,
/// signer SKID and an r||s signature.
pub const STATEMENT_LEN: usize = 1 + SKID_LEN + 64;

/// Why a Vendor ID verification step failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VidError {
    /// A fabric_binding_version or statement_version Weft does not know.
    UnknownVersion,
    /// A statement of the wrong length.
    Length,
    /// The signer's SKID is not the one the statement names (step 12.a.ii).
    SignerMismatch,
    /// A signature does not verify.
    BadSignature,
}

/// The fabric reference and Vendor ID a fabric binding covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FabricReference<'a> {
    /// The RootPublicKey field of the fabric descriptor.
    pub root_public_key: &'a [u8],
    /// The FabricID field.
    pub fabric_id: u64,
    /// The VendorID field.
    pub vendor_id: u16,
}

/// vendor_fabric_binding_message (6.4.10.1 step 8): version 0x01, the
/// root public key, then the Fabric ID and Vendor ID big-endian with their
/// leading zeroes.
pub fn binding_message(version: u8, fabric: &FabricReference<'_>) -> Result<Vec<u8>, VidError> {
    if version != FABRIC_BINDING_VERSION_1 {
        return Err(VidError::UnknownVersion);
    }
    let mut m = Vec::with_capacity(1 + fabric.root_public_key.len() + 10);
    m.push(version);
    m.extend_from_slice(fabric.root_public_key);
    m.extend_from_slice(&fabric.fabric_id.to_be_bytes());
    m.extend_from_slice(&fabric.vendor_id.to_be_bytes());
    Ok(m)
}

/// The inputs of one SignVIDVerificationRequest.
#[derive(Clone, Copy, Debug)]
pub struct VerificationRequest<'a> {
    /// The fabric_binding_version the node answers with.
    pub version: u8,
    /// The client's 32-octet challenge.
    pub client_challenge: &'a [u8; CHALLENGE_LEN],
    /// The AttestationChallenge of the secure session the request came
    /// over (6.4.10.1 step 7).
    pub attestation_challenge: &'a [u8],
    /// The fabric index being verified.
    pub fabric_index: u8,
    /// The fabric's reference and Vendor ID.
    pub fabric: FabricReference<'a>,
    /// The fabric's VIDVerificationStatement, when it has one.
    pub statement: Option<&'a [u8]>,
}

/// vendor_id_verification_tbs (6.4.10.1 step 9).
pub fn verification_tbs(req: &VerificationRequest<'_>) -> Result<Vec<u8>, VidError> {
    let binding = binding_message(req.version, &req.fabric)?;
    let mut m = Vec::new();
    m.push(req.version);
    m.extend_from_slice(req.client_challenge);
    m.extend_from_slice(req.attestation_challenge);
    m.push(req.fabric_index);
    m.extend_from_slice(&binding);
    if let Some(s) = req.statement {
        m.extend_from_slice(s);
    }
    Ok(m)
}

/// The node's side: signs vendor_id_verification_tbs with its NOC key.
pub fn sign_verification(
    noc_key: &KeyPair,
    drbg: &mut Drbg,
    req: &VerificationRequest<'_>,
) -> Result<Signature, VidError> {
    Ok(noc_key.sign(drbg, &verification_tbs(req)?))
}

/// The verifier's step 10: the signature verifies under the public key of
/// the fabric's NOC.
pub fn verify_verification(
    noc_public_key: &PublicKey,
    req: &VerificationRequest<'_>,
    signature: &Signature,
) -> Result<(), VidError> {
    noc_public_key
        .verify(&verification_tbs(req)?, signature)
        .map_err(|_| VidError::BadSignature)
}

/// vid_verification_statement_tbs (6.4.10.3).
pub fn statement_tbs(
    version: u8,
    binding: &[u8],
    signer_skid: &[u8; SKID_LEN],
) -> Result<Vec<u8>, VidError> {
    if version != STATEMENT_VERSION_1 {
        return Err(VidError::UnknownVersion);
    }
    let mut m = Vec::with_capacity(1 + binding.len() + SKID_LEN);
    m.push(version);
    m.extend_from_slice(binding);
    m.extend_from_slice(signer_skid);
    Ok(m)
}

/// A VIDVerificationStatement (6.4.10.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Statement {
    /// statement_version.
    pub version: u8,
    /// vid_verification_signer_skid.
    pub signer_skid: [u8; SKID_LEN],
    /// vid_verification_statement_signature.
    pub signature: Signature,
}

impl Statement {
    /// Splits a statement, refusing a version other than 0x21 (step
    /// 12.a.i.A).
    pub fn parse(bytes: &[u8]) -> Result<Self, VidError> {
        match bytes.first() {
            Some(&STATEMENT_VERSION_1) => {}
            Some(_) => return Err(VidError::UnknownVersion),
            None => return Err(VidError::Length),
        }
        if bytes.len() != STATEMENT_LEN {
            return Err(VidError::Length);
        }
        let mut signer_skid = [0; SKID_LEN];
        signer_skid.copy_from_slice(&bytes[1..1 + SKID_LEN]);
        let mut sig = [0; 64];
        sig.copy_from_slice(&bytes[1 + SKID_LEN..]);
        Ok(Self {
            version: bytes[0],
            signer_skid,
            signature: Signature(sig),
        })
    }

    /// The statement as installed with SetVIDVerificationStatement.
    pub fn encode(&self) -> [u8; STATEMENT_LEN] {
        let mut out = [0; STATEMENT_LEN];
        out[0] = self.version;
        out[1..1 + SKID_LEN].copy_from_slice(&self.signer_skid);
        out[1 + SKID_LEN..].copy_from_slice(&self.signature.0);
        out
    }

    /// Issues a statement for a fabric reference (6.4.10.2), signed by the
    /// holder of the certificate whose SKID is `signer_skid`.
    pub fn sign(
        signer: &KeyPair,
        signer_skid: &[u8; SKID_LEN],
        fabric: &FabricReference<'_>,
        drbg: &mut Drbg,
    ) -> Self {
        let binding =
            binding_message(FABRIC_BINDING_VERSION_1, fabric).expect("version 1 is always known");
        let tbs = statement_tbs(STATEMENT_VERSION_1, &binding, signer_skid)
            .expect("version 0x21 is always known");
        Self {
            version: STATEMENT_VERSION_1,
            signer_skid: *signer_skid,
            signature: signer.sign(drbg, &tbs),
        }
    }

    /// Steps 12.a.ii, iv and v: the signer certificate's SKID is the one
    /// the statement names, and its signature covers the fabric reference
    /// with the statement's own version and SKID. The signer certificate's
    /// path is the caller's to validate.
    pub fn verify(
        &self,
        binding_version: u8,
        fabric: &FabricReference<'_>,
        signer_skid: &[u8],
        signer_key: &PublicKey,
    ) -> Result<(), VidError> {
        if signer_skid != self.signer_skid {
            return Err(VidError::SignerMismatch);
        }
        let binding = binding_message(binding_version, fabric)?;
        let tbs = statement_tbs(self.version, &binding, &self.signer_skid)?;
        signer_key
            .verify(&tbs, &self.signature)
            .map_err(|_| VidError::BadSignature)
    }
}
