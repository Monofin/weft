//! Device attestation as a commissioner (6.2.3, 6.3, 6.4.6.1): the
//! Attestation and NOCSR elements, the trusted PAA and Certification
//! Declaration signer stores, and the validation of 6.2.3.1 with a report
//! detailed enough to tell the user why a device is not trusted.
//!
//! Revocation and the Distributed Compliance Ledger are reached through
//! the [`crate::revocation::RevocationSource`] and [`Ledger`] traits, which
//! the application implements over whatever copy of the ledger it keeps.

use weft_cert::attestation::{self, AttestationError, Role};
use weft_cert::cd::{CdError, CertificationDeclaration};
use weft_cert::x509::X509;
use weft_crypto::{PublicKey, Signature};
use weft_tlv::{Element, Tag, Value};

use crate::revocation::{RevocationSource, RevocationStatus};

/// The length of the attestation and CSR nonces (6.2.3, 6.4.6.1).
pub const NONCE_LEN: usize = 32;

/// The Attestation Information of an AttestationResponse (11.18.4.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestationElements {
    /// certification_declaration: the CMS-encoded CD.
    pub certification_declaration: Vec<u8>,
    /// attestation_nonce.
    pub nonce: Vec<u8>,
    /// timestamp, epoch-s (0 when the device has no time).
    pub timestamp: u32,
    /// firmware_information, an opaque octet string.
    pub firmware_information: Option<Vec<u8>>,
}

/// Why elements did not decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElementsError(pub &'static str);

fn top_fields(tlv: &[u8]) -> Result<Vec<Element>, ElementsError> {
    let e = Element::decode(tlv).map_err(|_| ElementsError("TLV"))?;
    match e.value {
        Value::Structure(m) if e.tag == Tag::Anonymous => Ok(m),
        _ => Err(ElementsError("not an anonymous structure")),
    }
}

fn bytes_field(m: &[Element], t: u8) -> Option<&[u8]> {
    m.iter()
        .find(|e| e.tag == Tag::Context(t))
        .and_then(|e| match &e.value {
            Value::Bytes(b) => Some(&b[..]),
            _ => None,
        })
}

impl AttestationElements {
    /// Decodes the TLV. Vendor-reserved fields are skipped.
    pub fn decode(tlv: &[u8]) -> Result<Self, ElementsError> {
        let m = top_fields(tlv)?;
        let cd = bytes_field(&m, 1).ok_or(ElementsError("certification_declaration"))?;
        let nonce = bytes_field(&m, 2).ok_or(ElementsError("attestation_nonce"))?;
        let timestamp = m
            .iter()
            .find(|e| e.tag == Tag::Context(3))
            .and_then(|e| match e.value {
                Value::Unsigned(v) => u32::try_from(v).ok(),
                _ => None,
            })
            .ok_or(ElementsError("timestamp"))?;
        let firmware_information = bytes_field(&m, 4).map(<[u8]>::to_vec);
        Ok(Self {
            certification_declaration: cd.to_vec(),
            nonce: nonce.to_vec(),
            timestamp,
            firmware_information,
        })
    }
}

/// The NOCSR Information of a CSRResponse (11.18.4.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NocsrElements {
    /// csr: the PKCS #10 request.
    pub csr: Vec<u8>,
    /// CSRNonce.
    pub nonce: Vec<u8>,
}

impl NocsrElements {
    /// Decodes the TLV. Vendor-reserved fields are skipped.
    pub fn decode(tlv: &[u8]) -> Result<Self, ElementsError> {
        let m = top_fields(tlv)?;
        Ok(Self {
            csr: bytes_field(&m, 1).ok_or(ElementsError("csr"))?.to_vec(),
            nonce: bytes_field(&m, 2)
                .ok_or(ElementsError("CSRNonce"))?
                .to_vec(),
        })
    }
}

/// Why a CSRResponse was refused (6.4.6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CsrError {
    /// The NOCSR elements do not decode.
    Elements,
    /// The Device Attestation signature over the elements and the
    /// attestation challenge does not verify with the DAC's key.
    Signature,
    /// The CSRNonce is not the one sent.
    Nonce,
    /// The PKCS #10 request or its own signature is bad.
    Csr,
}

/// Checks a CSRResponse: the outer signature with the DAC's public key
/// over the elements followed by the session's attestation challenge,
/// the nonce, and the PKCS #10 request's inner signature. Returns the
/// operational public key to certify.
pub fn verify_csr_response(
    elements: &[u8],
    signature: &[u8; 64],
    dac_public_key: &[u8; 65],
    attestation_challenge: &[u8; 16],
    nonce: &[u8; NONCE_LEN],
) -> Result<[u8; 65], CsrError> {
    let e = NocsrElements::decode(elements).map_err(|_| CsrError::Elements)?;
    let key = PublicKey::from_sec1(dac_public_key).map_err(|_| CsrError::Signature)?;
    let mut tbs = elements.to_vec();
    tbs.extend_from_slice(attestation_challenge);
    key.verify(&tbs, &Signature(*signature))
        .map_err(|_| CsrError::Signature)?;
    if e.nonce != nonce {
        return Err(CsrError::Nonce);
    }
    weft_cert::csr::verify(&e.csr).map_err(|_| CsrError::Csr)
}

/// A Certification Declaration signing key, named by the subject key
/// identifier the CMS SignerInfo carries.
#[derive(Clone, Debug)]
pub struct CdSigner {
    /// The signer's subject key identifier.
    pub key_id: Vec<u8>,
    /// The signer's public key.
    pub public_key: [u8; 65],
}

/// Why a certificate was not taken into a trust store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustError {
    /// It is not a valid PAA (6.2.2.5).
    NotPaa(AttestationError),
    /// It is not a parsable certificate with a P-256 key and a subject key
    /// identifier.
    Certificate,
}

/// The roots a commissioner trusts: PAA certificates (a copy of those the
/// ledger lists as approved), and the keys that sign Certification
/// Declarations.
#[derive(Clone, Debug, Default)]
pub struct TrustStore {
    paas: Vec<Vec<u8>>,
    cd_signers: Vec<CdSigner>,
}

impl TrustStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a PAA certificate (DER), checked against the PAA profile.
    pub fn add_paa(&mut self, der: &[u8]) -> Result<(), TrustError> {
        attestation::check(der, Role::Paa).map_err(TrustError::NotPaa)?;
        if !self.paas.iter().any(|p| p == der) {
            self.paas.push(der.to_vec());
        }
        Ok(())
    }

    /// Removes a PAA that the ledger no longer approves.
    pub fn remove_paa(&mut self, der: &[u8]) {
        self.paas.retain(|p| p != der);
    }

    /// The trusted PAAs.
    pub fn paas(&self) -> &[Vec<u8>] {
        &self.paas
    }

    /// Adds a Certification Declaration signing certificate (DER): its
    /// subject key identifier and public key.
    pub fn add_cd_signer_certificate(&mut self, der: &[u8]) -> Result<(), TrustError> {
        let c = X509::parse(der).map_err(|_| TrustError::Certificate)?;
        let key_id = c
            .subject_key_id()
            .ok()
            .flatten()
            .ok_or(TrustError::Certificate)?;
        let public_key = c.public_key.ok_or(TrustError::Certificate)?;
        self.add_cd_signer(CdSigner {
            key_id: key_id.to_vec(),
            public_key,
        });
        Ok(())
    }

    /// Adds a Certification Declaration signing key.
    pub fn add_cd_signer(&mut self, s: CdSigner) {
        self.cd_signers.retain(|o| o.key_id != s.key_id);
        self.cd_signers.push(s);
    }

    /// Removes a signing key, by key identifier.
    pub fn remove_cd_signer(&mut self, key_id: &[u8]) {
        self.cd_signers.retain(|o| o.key_id != key_id);
    }

    /// The signer with `key_id`.
    pub fn cd_signer(&self, key_id: &[u8]) -> Option<&CdSigner> {
        self.cd_signers.iter().find(|s| s.key_id == key_id)
    }

    /// The trusted PAA that issued `pai`: its subject is the PAI's issuer
    /// and its key identifier the PAI's authority key identifier.
    pub fn issuer_of(&self, pai: &[u8]) -> Option<&[u8]> {
        let p = X509::parse(pai).ok()?;
        let akid = p.authority_key_id().ok()??;
        self.paas
            .iter()
            .find(|der| {
                X509::parse(der).is_ok_and(|a| {
                    a.subject.raw == p.issuer.raw && a.subject_key_id().ok().flatten() == Some(akid)
                })
            })
            .map(Vec::as_slice)
    }
}

/// An answer from the ledger, or the lack of one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LedgerAnswer<T> {
    /// The ledger (or the application's copy of it) cannot be reached.
    Unavailable,
    /// The answer.
    Known(T),
}

/// What the Distributed Compliance Ledger says about a device, as the
/// application can find out.
pub trait Ledger {
    /// The CDCertificateID of the DeviceSoftwareCompliance entry for this
    /// Vendor ID, Product ID and SoftwareVersion; `None` when there is no
    /// such entry.
    fn certificate_id(
        &self,
        vid: u16,
        pid: u16,
        software_version: u32,
    ) -> LedgerAnswer<Option<String>>;
    /// The firmware information values recorded for this software image.
    fn firmware_information(
        &self,
        vid: u16,
        pid: u16,
        software_version: u32,
    ) -> LedgerAnswer<Vec<Vec<u8>>>;
}

/// A ledger that cannot be reached: offline commissioning.
#[derive(Clone, Copy, Debug, Default)]
pub struct Offline;

impl Ledger for Offline {
    fn certificate_id(&self, _: u16, _: u16, _: u32) -> LedgerAnswer<Option<String>> {
        LedgerAnswer::Unavailable
    }
    fn firmware_information(&self, _: u16, _: u16, _: u32) -> LedgerAnswer<Vec<Vec<u8>>> {
        LedgerAnswer::Unavailable
    }
}

/// Basic Information attributes of the commissionee.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BasicInfo {
    /// VendorID.
    pub vendor_id: u16,
    /// ProductID.
    pub product_id: u16,
    /// SoftwareVersion.
    pub software_version: u32,
}

/// What the commissioner has to validate.
#[derive(Clone, Debug)]
pub struct Evidence<'a> {
    /// The DAC, DER.
    pub dac: &'a [u8],
    /// The PAI, DER.
    pub pai: &'a [u8],
    /// AttestationElements from the AttestationResponse.
    pub elements: &'a [u8],
    /// AttestationSignature.
    pub signature: &'a [u8; 64],
    /// The nonce the commissioner sent.
    pub nonce: &'a [u8; NONCE_LEN],
    /// The attestation challenge of the session the request went over.
    pub challenge: &'a [u8; 16],
    /// The commissionee's Basic Information.
    pub basic: BasicInfo,
}

/// One reason the commissionee failed attestation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The AttestationElements do not decode.
    Elements(&'static str),
    /// No trusted PAA issued the PAI.
    PaaNotTrusted,
    /// The DAC, PAI or PAA breaks its profile or the chain does not
    /// verify.
    Chain(AttestationError),
    /// A certificate of the chain was not valid at the DAC's notBefore.
    Expired,
    /// The DAC is revoked.
    DacRevoked,
    /// The PAI is revoked.
    PaiRevoked,
    /// The Device Attestation signature does not verify with the DAC key.
    Signature,
    /// The AttestationNonce is not the one sent.
    Nonce,
    /// The Certification Declaration does not parse.
    Cd(CdError),
    /// The Certification Declaration's signer is not a trusted key.
    CdSignerUnknown,
    /// The Certification Declaration's signature does not verify.
    CdSignature,
    /// vendor_id is not the Basic Information VendorID.
    CdVendorId,
    /// product_id_array lacks the Basic Information ProductID.
    CdProductId,
    /// The DAC or PAI Vendor ID does not match the CD (dac_origin_vendor_id
    /// or vendor_id).
    CdDacVendorId,
    /// The DAC or PAI Product ID does not match the CD
    /// (dac_origin_product_id or product_id_array).
    CdDacProductId,
    /// authorized_paa_list lacks the PAA's subject key identifier.
    CdPaaNotAuthorized,
    /// firmware_information is not one the ledger records for this image.
    Firmware,
}

/// Something the user should be told that does not by itself fail the
/// commissionee.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notice {
    /// certification_type is 1: provisional. Accepted.
    ProvisionalCertification,
    /// certification_type is 0: a test declaration.
    TestCertification,
    /// The DAC's Vendor ID is a test Vendor ID (0xFFF1 to 0xFFF4): the
    /// device is uncertified test or development equipment.
    TestVendorId(u16),
    /// No revocation information could be had: revoked devices may pass.
    RevocationUnavailable,
    /// The revocation information is past its next update time.
    RevocationStale,
    /// certificate_id does not match the ledger's CDCertificateID for this
    /// software version; `certified` says whether the ledger has an entry
    /// for the version at all.
    CertificateIdMismatch {
        /// Whether an entry for the software version exists.
        certified: bool,
    },
    /// The ledger has no entry for this software version.
    SoftwareNotCertified,
    /// The ledger could not be reached: the software version is unchecked
    /// and should be checked later.
    LedgerUnavailable,
}

/// What the chain attests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attested {
    /// The DAC's Vendor ID: the device's attested vendor.
    pub vendor_id: u16,
    /// The DAC's Product ID.
    pub product_id: u16,
    /// The DAC's public key, for the CSRResponse.
    pub dac_public_key: [u8; 65],
    /// The decoded Certification Elements, when the CD parsed.
    pub certification: Option<weft_cert::cd::CertificationElements>,
    /// The AttestationElements timestamp.
    pub timestamp: u32,
}

/// The outcome of validation: every failure found and every notice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// Reasons the device is not attested; empty when it is.
    pub failures: Vec<Failure>,
    /// Things to tell the user anyway.
    pub notices: Vec<Notice>,
    /// What the DAC says, when the chain parsed.
    pub device: Option<Attested>,
}

impl Report {
    /// Whether the commissionee is successfully attested.
    pub fn attested(&self) -> bool {
        self.failures.is_empty()
    }
}

/// The test Vendor IDs of 2.5.2.
pub fn is_test_vendor(vid: u16) -> bool {
    (0xFFF1..=0xFFF4).contains(&vid)
}

/// Validates Attestation Information as 6.2.3.1 lays out. Every check is
/// run, so that the report lists all failures.
pub fn verify(
    ev: &Evidence<'_>,
    trust: &TrustStore,
    revocation: &dyn RevocationSource,
    ledger: &dyn Ledger,
) -> Report {
    let mut failures = Vec::new();
    let mut notices = Vec::new();

    // The chain: the PAA must be trusted, and the chain is exactly DAC,
    // PAI, PAA, checked at the DAC's notBefore.
    let paa = trust.issuer_of(ev.pai);
    if paa.is_none() {
        failures.push(Failure::PaaNotTrusted);
    }
    let chain = paa.map(|paa| attestation::verify_dac_chain(ev.dac, ev.pai, paa));
    match &chain {
        Some(Err(AttestationError::Validity)) => failures.push(Failure::Expired),
        Some(Err(e)) => failures.push(Failure::Chain(*e)),
        _ => {}
    }
    // The IDs as each certificate states them, even when the chain failed,
    // so that the CD checks below still report.
    let dac = attestation::check(ev.dac, Role::Dac).ok();
    let pai = attestation::check(ev.pai, Role::Pai).ok();
    if paa.is_none() && (dac.is_none() || pai.is_none()) {
        let e = attestation::check(ev.dac, Role::Dac)
            .and(attestation::check(ev.pai, Role::Pai))
            .err();
        if let Some(e) = e {
            failures.push(Failure::Chain(e));
        }
    }
    if let (Some(d), Some(p)) = (&dac, &pai) {
        // Repeated from the chain function so that the report names it
        // even when no PAA was found.
        if paa.is_none() && d.vid != p.vid {
            failures.push(Failure::Chain(AttestationError::Chain(
                "DAC and PAI Vendor IDs differ",
            )));
        }
        if let Some(v) = d.vid.filter(|v| is_test_vendor(*v)) {
            notices.push(Notice::TestVendorId(v));
        }
        // Revocation of the DAC and of the PAI.
        let pai_issuer = paa.and_then(|p| X509::parse(p).ok());
        let mut statuses = vec![revocation.status(&d.cert, &p.cert, Role::Dac)];
        if let Some(a) = &pai_issuer {
            statuses.push(revocation.status(&p.cert, a, Role::Pai));
        }
        for (i, s) in statuses.iter().enumerate() {
            match s {
                RevocationStatus::Revoked => failures.push(if i == 0 {
                    Failure::DacRevoked
                } else {
                    Failure::PaiRevoked
                }),
                RevocationStatus::Unavailable => {
                    if !notices.contains(&Notice::RevocationUnavailable) {
                        notices.push(Notice::RevocationUnavailable)
                    }
                }
                RevocationStatus::Stale => {
                    if !notices.contains(&Notice::RevocationStale) {
                        notices.push(Notice::RevocationStale)
                    }
                }
                RevocationStatus::NotRevoked => {}
            }
        }
    }

    // The signature over the elements and the session's challenge.
    let dac_key = dac.as_ref().and_then(|d| d.cert.public_key);
    match dac_key.and_then(|k| PublicKey::from_sec1(&k).ok()) {
        Some(k) => {
            let mut tbs = ev.elements.to_vec();
            tbs.extend_from_slice(ev.challenge);
            if k.verify(&tbs, &Signature(*ev.signature)).is_err() {
                failures.push(Failure::Signature);
            }
        }
        None => failures.push(Failure::Signature),
    }

    let elements = match AttestationElements::decode(ev.elements) {
        Ok(e) => Some(e),
        Err(e) => {
            failures.push(Failure::Elements(e.0));
            None
        }
    };
    let mut certification = None;
    if let Some(el) = &elements {
        if el.nonce != ev.nonce {
            failures.push(Failure::Nonce);
        }
        match CertificationDeclaration::parse(&el.certification_declaration) {
            Err(e) => failures.push(Failure::Cd(e)),
            Ok(cd) => {
                match trust.cd_signer(&cd.signer_key_id) {
                    None => failures.push(Failure::CdSignerUnknown),
                    Some(s) => {
                        let ok = PublicKey::from_sec1(&s.public_key)
                            .is_ok_and(|k| cd.verify(&k).is_ok());
                        if !ok {
                            failures.push(Failure::CdSignature);
                        }
                    }
                }
                let c = &cd.elements;
                if c.vendor_id != ev.basic.vendor_id {
                    failures.push(Failure::CdVendorId);
                }
                if !c.product_ids.contains(&ev.basic.product_id) {
                    failures.push(Failure::CdProductId);
                }
                if let (Some(d), Some(p)) = (&dac, &pai) {
                    match c.dac_origin {
                        Some((ovid, opid)) => {
                            if d.vid != Some(ovid) || p.vid != Some(ovid) {
                                failures.push(Failure::CdDacVendorId);
                            }
                            if d.pid != Some(opid) || p.pid.is_some_and(|x| x != opid) {
                                failures.push(Failure::CdDacProductId);
                            }
                        }
                        None => {
                            if d.vid != Some(c.vendor_id) || p.vid != Some(c.vendor_id) {
                                failures.push(Failure::CdDacVendorId);
                            }
                            let in_list =
                                |x: Option<u16>| x.is_some_and(|x| c.product_ids.contains(&x));
                            if !in_list(d.pid) || p.pid.is_some_and(|x| !c.product_ids.contains(&x))
                            {
                                failures.push(Failure::CdDacProductId);
                            }
                        }
                    }
                }
                if let Some(list) = &c.authorized_paa_list {
                    let skid = paa
                        .and_then(|p| X509::parse(p).ok())
                        .and_then(|a| a.subject_key_id().ok().flatten().map(<[u8]>::to_vec));
                    if !skid.is_some_and(|k| list.iter().any(|l| l[..] == k[..])) {
                        failures.push(Failure::CdPaaNotAuthorized);
                    }
                }
                match c.certification_type {
                    0 => notices.push(Notice::TestCertification),
                    1 => notices.push(Notice::ProvisionalCertification),
                    _ => {}
                }
                // The certificate_id against the ledger: a mismatch is no
                // reason to refuse, but the software version should be
                // certified.
                let b = ev.basic;
                match ledger.certificate_id(b.vendor_id, b.product_id, b.software_version) {
                    LedgerAnswer::Unavailable => notices.push(Notice::LedgerUnavailable),
                    LedgerAnswer::Known(None) => notices.push(Notice::SoftwareNotCertified),
                    LedgerAnswer::Known(Some(id)) if id != c.certificate_id => {
                        notices.push(Notice::CertificateIdMismatch { certified: true })
                    }
                    LedgerAnswer::Known(Some(_)) => {}
                }
                certification = Some(cd.elements);
            }
        }
        // Firmware information, compared as an opaque octet string.
        if let Some(fw) = &el.firmware_information {
            let b = ev.basic;
            match ledger.firmware_information(b.vendor_id, b.product_id, b.software_version) {
                LedgerAnswer::Known(known) if !known.iter().any(|k| k == fw) => {
                    failures.push(Failure::Firmware)
                }
                LedgerAnswer::Unavailable if !notices.contains(&Notice::LedgerUnavailable) => {
                    notices.push(Notice::LedgerUnavailable)
                }
                _ => {}
            }
        }
    }

    let device = match (&dac, chain) {
        (Some(d), _) => Some(Attested {
            vendor_id: d.vid.unwrap_or_default(),
            product_id: d.pid.unwrap_or_default(),
            dac_public_key: d.cert.public_key.unwrap_or([0; 65]),
            certification,
            timestamp: elements.as_ref().map_or(0, |e| e.timestamp),
        }),
        _ => None,
    };
    Report {
        failures,
        notices,
        device,
    }
}
