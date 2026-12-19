//! The verifier's side of Fabric Table Vendor ID Verification (6.4.10.1)
//! from the moment the SignVIDVerificationResponse is in hand: the
//! signature over the challenge, the fabric's NOC chain, and the
//! cross-check against the Operational Trust Anchors Schema of the ledger
//! (step 12). Reading the node's attributes and invoking the command are
//! the caller's.

use weft_cert::chain::{ChainTime, verify_noc_chain_at};
use weft_cert::time::Civil;
use weft_cert::vid::{
    CHALLENGE_LEN, FabricReference, STATEMENT_VERSION_1, Statement, VerificationRequest, VidError,
    verify_verification,
};
use weft_cert::x509::X509;
use weft_cert::{CertError, MatterCert};
use weft_crypto::{Digest, Sha256, Signature};

use super::Ledger;
use super::pki::{OperationalKind, build_path, check_noc_record, issued_by, self_signed, skid};
use super::schema::{CertificationType, NocCertRecord};

/// The longest VVSC certification path, the VVSC and its anchor included
/// (6.4.10.1 step 12.a.iii).
pub const MAX_VVSC_PATH: usize = 3;

/// What the verifier read from the candidate about the fabric under test
/// (6.4.10.1 steps 1 to 4), in the node's Matter TLV encodings.
#[derive(Clone, Copy, Debug)]
pub struct Candidate<'a> {
    /// FabricIndex of the Fabrics entry.
    pub fabric_index: u8,
    /// RootPublicKey of the Fabrics entry.
    pub root_public_key: &'a [u8],
    /// FabricID of the Fabrics entry.
    pub fabric_id: u64,
    /// VendorID of the Fabrics entry: the claim under test.
    pub vendor_id: u16,
    /// VIDVerificationStatement of the Fabrics entry, when present.
    pub statement: Option<&'a [u8]>,
    /// NOC of the NOCs entry.
    pub noc: &'a [u8],
    /// ICAC of the NOCs entry.
    pub icac: Option<&'a [u8]>,
    /// VVSC of the NOCs entry.
    pub vvsc: Option<&'a [u8]>,
    /// The TrustedRootCertificates entry of the fabric.
    pub rcac: &'a [u8],
}

/// The SignVIDVerificationResponse (6.4.10.1 step 6).
#[derive(Clone, Copy, Debug)]
pub struct Response {
    /// FabricIndex.
    pub fabric_index: u8,
    /// FabricBindingVersion.
    pub fabric_binding_version: u8,
    /// Signature.
    pub signature: Signature,
}

/// Why verification failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VidFailure {
    /// The response names another fabric than the one asked about.
    FabricIndex,
    /// A version this implementation does not know, or a malformed
    /// statement.
    Statement(VidError),
    /// The signature over the challenge does not verify under the NOC.
    Signature,
    /// The fabric's own NOC chain is not valid.
    Chain(CertError),
    /// No usable VVSC: neither on the node nor on the ledger under the
    /// Vendor ID.
    NoSigner,
    /// The VVSC does not chain to a ledger root under the Vendor ID.
    SignerPath,
    /// The statement's signature does not verify.
    StatementSignature,
    /// No ledger root under the Vendor ID is the fabric's root.
    NoGlobalRoot,
}

/// A fabric whose Vendor ID was found authentic (6.4.10.1 step 13). It
/// stays tied to the exact fabric data it was verified on: the root key,
/// Fabric ID, Vendor ID and statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verified {
    /// The authentic Vendor ID.
    pub vendor_id: u16,
    /// The fabric index verified.
    pub fabric_index: u8,
    fingerprint: [u8; 32],
}

fn fingerprint(c: &Candidate<'_>) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(c.root_public_key);
    h.update(c.fabric_id.to_be_bytes());
    h.update(c.vendor_id.to_be_bytes());
    match c.statement {
        Some(s) => {
            h.update([1]);
            h.update(s);
        }
        None => h.update([0]),
    }
    h.finalize().into()
}

impl Verified {
    /// Whether this verification still speaks for the fabric as it reads
    /// now. Any change to the fabric's root key, Fabric ID, Vendor ID or
    /// statement means the procedure has to run again.
    pub fn still_applies(&self, now: &Candidate<'_>) -> bool {
        self.fabric_index == now.fabric_index && self.fingerprint == fingerprint(now)
    }
}

/// Whether every certificate is valid at `time`, read as 3.5.6 reads it
/// (the same policy the NOC chain check uses): a trusted clock must fall
/// inside every validity period; with only the Last Known Good UTC Time,
/// some time no earlier than it must.
fn valid_at(certs: &[&[u8]], time: ChainTime) -> bool {
    let Ok(cs) = certs
        .iter()
        .map(|d| X509::parse(d))
        .collect::<Result<Vec<_>, _>>()
    else {
        return false;
    };
    let at = match time {
        ChainTime::Trusted(t) => Civil::from_epoch_s(t),
        ChainTime::LastKnownGood(t) => cs.iter().fold(Civil::from_epoch_s(t), |a, c| {
            if c.not_before > a { c.not_before } else { a }
        }),
    };
    cs.iter().all(|c| c.valid_at(&at))
}

fn x509_of(tlv: &[u8]) -> Option<Vec<u8>> {
    MatterCert::decode(tlv).ok().map(|c| c.to_x509())
}

/// Runs steps 8 to 13 of 6.4.10.1 for `candidate` with the client's
/// challenge, the session's attestation challenge, the node's response,
/// and the ledger's operational trust anchor records under the claimed
/// Vendor ID. `time` is the current time for chain validation.
pub fn verify(
    candidate: &Candidate<'_>,
    client_challenge: &[u8; CHALLENGE_LEN],
    attestation_challenge: &[u8],
    response: &Response,
    ledger_records: &[NocCertRecord],
    time: ChainTime,
) -> Result<Verified, VidFailure> {
    if response.fabric_index != candidate.fabric_index {
        return Err(VidFailure::FabricIndex);
    }
    let fabric = FabricReference {
        root_public_key: candidate.root_public_key,
        fabric_id: candidate.fabric_id,
        vendor_id: candidate.vendor_id,
    };
    // Steps 8 to 10.
    let req = VerificationRequest {
        version: response.fabric_binding_version,
        client_challenge,
        attestation_challenge,
        fabric_index: response.fabric_index,
        fabric,
        statement: candidate.statement,
    };
    let noc = MatterCert::decode(candidate.noc).map_err(VidFailure::Chain)?;
    verify_verification(&noc.public_key(), &req, &response.signature).map_err(|e| match e {
        VidError::BadSignature => VidFailure::Signature,
        e => VidFailure::Statement(e),
    })?;
    check_fabric(
        candidate,
        ledger_records,
        time,
        response.fabric_binding_version,
    )
}

/// Steps 11 to 13 of 6.4.10.1 on a fabric entry the caller holds itself,
/// with no node to sign a challenge: a managed device checking the Vendor
/// ID of the fabric that asks it to review restrictions (9.10.8.1), from
/// its own fabric table and the ledger's operational trust anchor records
/// under that Vendor ID. A statement is checked under fabric binding
/// version 1, the only one there is.
pub fn verify_own_fabric(
    candidate: &Candidate<'_>,
    ledger_records: &[NocCertRecord],
    time: ChainTime,
) -> Result<Verified, VidFailure> {
    check_fabric(
        candidate,
        ledger_records,
        time,
        weft_cert::vid::FABRIC_BINDING_VERSION_1,
    )
}

/// A node's own fabric table entry as a [`Candidate`].
pub fn own_candidate(f: &weft_node::fabric::Fabric) -> Candidate<'_> {
    Candidate {
        fabric_index: f.index,
        root_public_key: &f.root_public_key,
        fabric_id: f.fabric_id,
        vendor_id: f.vendor_id,
        statement: f.vid_statement.as_ref().map(|s| &s[..]),
        noc: &f.noc,
        icac: f.icac.as_deref(),
        vvsc: f.vvsc.as_deref(),
        rcac: &f.rcac,
    }
}

fn check_fabric(
    candidate: &Candidate<'_>,
    ledger_records: &[NocCertRecord],
    time: ChainTime,
    binding_version: u8,
) -> Result<Verified, VidFailure> {
    let fabric = FabricReference {
        root_public_key: candidate.root_public_key,
        fabric_id: candidate.fabric_id,
        vendor_id: candidate.vendor_id,
    };
    // Step 11.
    verify_noc_chain_at(candidate.noc, candidate.icac, candidate.rcac, time)
        .map_err(VidFailure::Chain)?;
    // The ledger records under the Vendor ID that pass their own checks.
    let usable: Vec<(Vec<u8>, &NocCertRecord, Option<OperationalKind>)> = ledger_records
        .iter()
        .filter(|r| r.vid == candidate.vendor_id)
        .filter_map(|r| check_noc_record(r).ok().map(|(d, k)| (d, r, k)))
        .collect();
    let pool: Vec<Vec<u8>> = usable.iter().map(|(d, _, _)| d.clone()).collect();
    match candidate.statement {
        Some(s) => {
            // Step 12.a.
            let st = Statement::parse(s).map_err(VidFailure::Statement)?;
            if st.version != STATEMENT_VERSION_1 {
                return Err(VidFailure::Statement(VidError::UnknownVersion));
            }
            let signer = match candidate.vvsc {
                Some(v) => x509_of(v).ok_or(VidFailure::NoSigner)?,
                None => usable
                    .iter()
                    .find(|(d, r, k)| {
                        CertificationType::from_u8(r.certification_type)
                            == Some(CertificationType::VidSignerPki)
                            && *k == Some(OperationalKind::Vvsc)
                            && X509::parse(d)
                                .is_ok_and(|c| skid(&c).as_deref() == Some(&st.signer_skid[..]))
                    })
                    .map(|(d, _, _)| d.clone())
                    .ok_or(VidFailure::NoSigner)?,
            };
            let c = X509::parse(&signer).map_err(|_| VidFailure::NoSigner)?;
            let signer_skid = skid(&c).ok_or(VidFailure::NoSigner)?;
            if signer_skid != st.signer_skid {
                return Err(VidFailure::Statement(VidError::SignerMismatch));
            }
            let path =
                build_path(&signer, &pool, MAX_VVSC_PATH, None).ok_or(VidFailure::SignerPath)?;
            if !valid_at(&path, time) {
                return Err(VidFailure::SignerPath);
            }
            let key = c.key().ok_or(VidFailure::NoSigner)?;
            st.verify(binding_version, &fabric, &signer_skid, &key)
                .map_err(|_| VidFailure::StatementSignature)?;
        }
        None => {
            // Step 12.b: the fabric's root is a ledger root under the
            // Vendor ID, and the chain verifies with the ledger's copy.
            let rcac = MatterCert::decode(candidate.rcac).map_err(VidFailure::Chain)?;
            let root_skid = rcac.subject_key_id().map(|k| k.to_vec());
            let global = usable
                .iter()
                .find(|(d, r, k)| {
                    r.is_root
                        && *k == Some(OperationalKind::Rcac)
                        && X509::parse(d).is_ok_and(|c| skid(&c) == root_skid)
                })
                .map(|(d, _, _)| d)
                .ok_or(VidFailure::NoGlobalRoot)?;
            let g = X509::parse(global).map_err(|_| VidFailure::NoGlobalRoot)?;
            let top = candidate.icac.unwrap_or(candidate.noc);
            let top = x509_of(top).ok_or(VidFailure::NoGlobalRoot)?;
            let top = X509::parse(&top).map_err(|_| VidFailure::NoGlobalRoot)?;
            if !self_signed(&g) || !issued_by(&top, &g) {
                return Err(VidFailure::NoGlobalRoot);
            }
            // The chain with the ledger's copy of the root must be valid
            // now, which includes that copy's own validity period.
            let mut chain = vec![x509_of(candidate.noc).ok_or(VidFailure::NoGlobalRoot)?];
            if let Some(i) = candidate.icac {
                chain.push(x509_of(i).ok_or(VidFailure::NoGlobalRoot)?);
            }
            chain.push(global.clone());
            let chain: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
            if !valid_at(&chain, time) {
                return Err(VidFailure::NoGlobalRoot);
            }
        }
    }
    Ok(Verified {
        vendor_id: candidate.vendor_id,
        fabric_index: candidate.fabric_index,
        fingerprint: fingerprint(candidate),
    })
}

/// [`verify`], reading the trust anchors from the ledger.
pub fn verify_with_ledger<L: Ledger>(
    ledger: &mut L,
    candidate: &Candidate<'_>,
    client_challenge: &[u8; CHALLENGE_LEN],
    attestation_challenge: &[u8],
    response: &Response,
    time: ChainTime,
) -> Result<Result<Verified, VidFailure>, L::Error> {
    let records = ledger.noc_certificates(candidate.vendor_id)?;
    Ok(verify(
        candidate,
        client_challenge,
        attestation_challenge,
        response,
        &records,
        time,
    ))
}
