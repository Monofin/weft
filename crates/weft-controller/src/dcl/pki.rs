//! Certificates from the ledger: the PAA and PAI schema (11.23.5) as the
//! attestation trust store, the Operational Trust Anchors Schema
//! (11.23.6), and the X.509 path checks both rely on.
//!
//! Ledger certificates are PEM X.509. Where they meet Matter TLV
//! certificates (operational roots in cluster data), the TLV form is
//! converted to X.509 with [`weft_cert::MatterCert::to_x509`] and the two
//! are compared byte for byte, so a comparison never trusts a loose match.

use weft_cert::attestation::{self, AttestationError, DacInfo, Role};
use weft_cert::cert::{KEY_ID_LEN, MAX_DER_CERT_LEN, key_usage};
use weft_cert::time::Civil;
use weft_cert::x509::{Name, X509};

use super::schema::{CertificationType, DaCertRecord, Grant, NocCertRecord, name_text_matches};
use super::text::{parse_key_id, pem_certificate};
use super::{Invalid, invalid};

/// The longest PEMCert the certificate schemas allow (11.23.5, 11.23.6).
pub const MAX_PEM_CERT_LEN: usize = 20480;

/// The longest serial number a Matter implementation admits, in octets
/// (11.23.5.2, 11.23.6.2, after RFC 5280 4.1.2.2).
pub const MAX_SERIAL_LEN: usize = 20;

/// The serial number's magnitude: the INTEGER contents without the sign
/// octet DER adds before a high bit.
pub fn serial_magnitude(serial: &[u8]) -> &[u8] {
    match serial {
        [0, rest @ ..] if !rest.is_empty() => rest,
        s => s,
    }
}

/// Whether the certificate is self-issued: its issuer and subject names
/// are the same octets.
pub fn self_issued(c: &X509<'_>) -> bool {
    c.issuer.raw == c.subject.raw
}

/// Whether the certificate is self-signed: self-issued, and its own key
/// verifies its signature.
pub fn self_signed(c: &X509<'_>) -> bool {
    self_issued(c) && c.key().is_some_and(|k| c.signed_by(&k))
}

/// Whether `parent` issued `child` (RFC 5280 6.1.3 and 6.1.4): the names
/// chain, the key identifiers chain when the child names its authority
/// key, the parent is a CA allowed to sign certificates, and the
/// signature verifies.
pub fn issued_by(child: &X509<'_>, parent: &X509<'_>) -> bool {
    if child.issuer.raw != parent.subject.raw {
        return false;
    }
    match (child.authority_key_id(), parent.subject_key_id()) {
        (Ok(Some(a)), Ok(Some(s))) if a != s => return false,
        (Err(_), _) | (_, Err(_)) => return false,
        _ => {}
    }
    if !matches!(parent.basic_constraints(), Ok(Some((_, true, _)))) {
        return false;
    }
    if !matches!(parent.key_usage(), Ok(Some((_, k))) if k & key_usage::KEY_CERT_SIGN != 0) {
        return false;
    }
    parent.key().is_some_and(|k| child.signed_by(&k))
}

/// The subject key identifier of a certificate, when it has a well-formed
/// one.
pub fn skid(c: &X509<'_>) -> Option<Vec<u8>> {
    c.subject_key_id().ok().flatten().map(<[u8]>::to_vec)
}

/// The authority key identifier of a certificate, when it has one.
pub fn akid(c: &X509<'_>) -> Option<Vec<u8>> {
    c.authority_key_id().ok().flatten().map(<[u8]>::to_vec)
}

fn pem_der(field: &'static str, pem: &str, max: usize) -> Result<Vec<u8>, Invalid> {
    if pem.len() > max {
        return Err(invalid(field, "too long"));
    }
    pem_certificate(pem).ok_or(invalid(field, "not a PEM certificate"))
}

/// The fields the two certificate schemas share.
struct CertFields<'a> {
    serial_number: &'a [u8],
    issuer: &'a Option<String>,
    authority_key_id: &'a Option<String>,
    root_subject: &'a Option<String>,
    root_subject_key_id: &'a Option<String>,
    owner: &'a str,
    subject: &'a str,
    subject_as_text: &'a str,
    subject_key_id: &'a str,
}

/// Checks the shared fields against the certificate. `root` says whether
/// the record describes a root, whose RootSubject fields are its own.
fn check_fields(
    f: &CertFields<'_>,
    c: &X509<'_>,
    root: bool,
    subject_optional: bool,
) -> Result<(), Invalid> {
    let serial = serial_magnitude(c.serial);
    if serial.len() > MAX_SERIAL_LEN {
        return Err(invalid("SerialNumber", "longer than 20 octets"));
    }
    if f.serial_number.len() > MAX_SERIAL_LEN {
        return Err(invalid("SerialNumber", "longer than 20 octets"));
    }
    if serial_magnitude(f.serial_number) != serial {
        return Err(invalid("SerialNumber", "not the certificate's"));
    }
    if root && f.issuer.is_some() {
        return Err(invalid("Issuer", "set only for an intermediate"));
    }
    if root && f.authority_key_id.is_some() {
        return Err(invalid("AuthorityKeyID", "set only for an intermediate"));
    }
    if let Some(i) = f.issuer
        && (i.len() > 1024 || !name_text_matches(i, c.issuer.raw))
    {
        return Err(invalid("Issuer", "not the certificate's issuer"));
    }
    if let Some(a) = f.authority_key_id
        && (a.len() > 256 || parse_key_id(a) != akid(c) || akid(c).is_none())
    {
        return Err(invalid("AuthorityKeyID", "not the certificate's"));
    }
    // A root's root is itself; an intermediate's root is its issuer, since
    // both PKIs have at most one level of intermediates below a root.
    let (root_name, root_key) = if root {
        (c.subject.raw, skid(c))
    } else {
        (c.issuer.raw, akid(c))
    };
    if let Some(r) = f.root_subject
        && (r.len() > 1024 || !name_text_matches(r, root_name))
    {
        return Err(invalid("RootSubject", "not the root's subject"));
    }
    if let Some(r) = f.root_subject_key_id
        && (r.len() > 256 || root_key.is_none() || parse_key_id(r) != root_key)
    {
        return Err(invalid("RootSubjectKeyID", "not the root's key identifier"));
    }
    if f.owner.len() > 90 {
        return Err(invalid("Owner", "too long"));
    }
    if !(subject_optional && f.subject.is_empty())
        && (f.subject.len() > 1024 || !name_text_matches(f.subject, c.subject.raw))
    {
        return Err(invalid("Subject", "not the certificate's subject"));
    }
    if f.subject_as_text.is_empty() || f.subject_as_text.len() > 1024 {
        return Err(invalid("SubjectAsText", "empty or too long"));
    }
    let k = skid(c).ok_or(invalid("SubjectKeyID", "the certificate has none"))?;
    if f.subject_key_id.len() > 256 || parse_key_id(f.subject_key_id).as_deref() != Some(&k[..]) {
        return Err(invalid("SubjectKeyID", "not the certificate's"));
    }
    Ok(())
}

fn check_grants(grants: &[Grant]) -> Result<(), Invalid> {
    if grants.len() > 12 {
        return Err(invalid("Approvals", "more than 12 grants"));
    }
    grants.iter().try_for_each(Grant::validate)
}

/// A PAA or PAI record checked against its certificate (11.23.5): the
/// certificate's profile (6.2.2.4, 6.2.2.5), IsRoot, and every field that
/// restates the certificate. Returns the certificate's DER.
pub fn check_da_record(r: &DaCertRecord) -> Result<Vec<u8>, Invalid> {
    let der = pem_der("PEMCert", &r.pem_cert, MAX_PEM_CERT_LEN)?;
    let c = X509::parse(&der).map_err(|_| invalid("PEMCert", "not a DER certificate"))?;
    if r.is_root != self_issued(&c) {
        return Err(invalid("IsRoot", "does not say whether this is the PAA"));
    }
    let role = if r.is_root { Role::Paa } else { Role::Pai };
    let checked = attestation::check(&der, role)
        .map_err(|_| invalid("PEMCert", "breaks the PAA or PAI profile"))?;
    if r.is_root && !self_signed(&c) {
        return Err(invalid("PEMCert", "a PAA is self-signed"));
    }
    check_fields(
        &CertFields {
            serial_number: &r.serial_number,
            issuer: &r.issuer,
            authority_key_id: &r.authority_key_id,
            root_subject: &r.root_subject,
            root_subject_key_id: &r.root_subject_key_id,
            owner: &r.owner,
            subject: &r.subject,
            subject_as_text: &r.subject_as_text,
            subject_key_id: &r.subject_key_id,
        },
        &c,
        r.is_root,
        r.is_root,
    )?;
    if !r.is_root && (!r.approvals.is_empty() || !r.rejects.is_empty()) {
        return Err(invalid("Approvals", "set only for a PAA"));
    }
    check_grants(&r.approvals)?;
    check_grants(&r.rejects).map_err(|e| invalid("Rejects", e.why))?;
    // A PAI always names its Vendor ID; a PAA only when vendor-scoped.
    if checked.vid.is_some_and(|v| v != r.vid) {
        return Err(invalid("VID", "not the certificate's Vendor ID"));
    }
    Ok(der)
}

/// The OID contents of Matter-specific DN attribute `n` (6.1.1):
/// 1.3.6.1.4.1.37244.1.n.
fn matter_dn_oid(n: u8) -> [u8; 10] {
    [0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0xA2, 0x7C, 0x01, n]
}

fn count_attr(name: &Name<'_>, n: u8) -> usize {
    let o = matter_dn_oid(n);
    name.attributes().filter(|a| a.oid == o).count()
}

const NODE_ID: u8 = 1;
const ICAC_ID: u8 = 3;
const RCAC_ID: u8 = 4;
const FABRIC_ID: u8 = 5;
const NOC_CAT: u8 = 6;
const VVS_ID: u8 = 7;

/// The kinds of operational certificate the ledger holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperationalKind {
    /// Root CA certificate.
    Rcac,
    /// Intermediate CA certificate.
    Icac,
    /// Vendor ID Verification Signer Certificate.
    Vvsc,
}

/// Checks an X.509 operational certificate against the Matter profile of
/// its kind (6.4.5.2, 6.4.5.3, 6.4.5.4, 6.5.6.3, 6.5.12): v3, ECDSA with
/// SHA-256 on P-256, the size limit, the DN attributes, and the
/// extensions.
pub fn operational_profile(c: &X509<'_>, kind: OperationalKind) -> Result<(), &'static str> {
    if c.raw.len() > MAX_DER_CERT_LEN {
        return Err("larger than 600 octets");
    }
    if c.version != 2 || !c.ecdsa_sha256 || c.key().is_none() {
        return Err("not a v3 ECDSA P-256 certificate");
    }
    c.check_extensions().map_err(|_| "extensions")?;
    let s = &c.subject;
    let one = |n| count_attr(s, n) == 1;
    let none = |n| count_attr(s, n) == 0;
    let bc = c
        .basic_constraints()
        .ok()
        .flatten()
        .ok_or("basic constraints")?;
    let ku = c.key_usage().ok().flatten().ok_or("key usage")?;
    if !bc.0 || !ku.0 {
        return Err("basic constraints and key usage are critical");
    }
    let k = skid(c).ok_or("subject key identifier")?;
    let a = akid(c);
    if k.len() != KEY_ID_LEN || a.as_ref().is_some_and(|a| a.len() != KEY_ID_LEN) {
        return Err("key identifier length");
    }
    let ca_usage = |u: u16| {
        let need = key_usage::KEY_CERT_SIGN | key_usage::CRL_SIGN;
        u & need == need && u & !(need | key_usage::DIGITAL_SIGNATURE) == 0
    };
    let eku = c.extension(weft_cert::x509::oid::EXT_KEY_USAGE).is_some();
    match kind {
        OperationalKind::Rcac => {
            if !(one(RCAC_ID) && none(NODE_ID) && none(ICAC_ID) && none(NOC_CAT) && none(VVS_ID)) {
                return Err("RCAC subject attributes");
            }
            if !bc.1 || !ca_usage(ku.1) || eku {
                return Err("RCAC extensions");
            }
            if a.is_some_and(|a| a != k) {
                return Err("RCAC authority key identifier");
            }
            if !self_issued(c) {
                return Err("RCAC is self-issued");
            }
        }
        OperationalKind::Icac => {
            if !(one(ICAC_ID) && none(NODE_ID) && none(RCAC_ID) && none(NOC_CAT) && none(VVS_ID)) {
                return Err("ICAC subject attributes");
            }
            if !bc.1 || !ca_usage(ku.1) || eku || a.is_none() {
                return Err("ICAC extensions");
            }
        }
        OperationalKind::Vvsc => {
            if !(one(VVS_ID) && none(NODE_ID) && none(FABRIC_ID) && none(NOC_CAT)) {
                return Err("VVSC subject attributes");
            }
            if bc.1 || ku.1 != key_usage::DIGITAL_SIGNATURE || a.is_none() {
                return Err("VVSC extensions");
            }
        }
    }
    Ok(())
}

/// An operational trust anchor record checked against its certificate
/// (11.23.6): IsRoot, CertificationType, the format constraints of the
/// certificate type, and every field that restates the certificate.
/// Returns the certificate's DER and the kind it was checked as.
pub fn check_noc_record(r: &NocCertRecord) -> Result<(Vec<u8>, Option<OperationalKind>), Invalid> {
    let der = pem_der("PEMCert", &r.pem_cert, MAX_PEM_CERT_LEN)?;
    let c = X509::parse(&der).map_err(|_| invalid("PEMCert", "not a DER certificate"))?;
    if r.is_root != self_issued(&c) {
        return Err(invalid("IsRoot", "does not say whether this is a root"));
    }
    let ty = CertificationType::from_u8(r.certification_type)
        .ok_or(invalid("CertificationType", "out of range"))?;
    let kind = match ty {
        CertificationType::DeviceAttestationPki => {
            let role = if r.is_root { Role::Paa } else { Role::Pai };
            attestation::check(&der, role)
                .map_err(|_| invalid("PEMCert", "breaks the PAA or PAI profile"))?;
            None
        }
        CertificationType::OperationalPki | CertificationType::VidSignerPki => {
            let kinds: &[OperationalKind] = match (ty, r.is_root) {
                (_, true) => &[OperationalKind::Rcac],
                (CertificationType::OperationalPki, false) => &[OperationalKind::Icac],
                _ => &[OperationalKind::Icac, OperationalKind::Vvsc],
            };
            let k = kinds
                .iter()
                .find(|k| operational_profile(&c, **k).is_ok())
                .ok_or(invalid(
                    "PEMCert",
                    "breaks the profile of its certificate type",
                ))?;
            Some(*k)
        }
    };
    if r.is_root && !self_signed(&c) {
        return Err(invalid("PEMCert", "a root is self-signed"));
    }
    check_fields(
        &CertFields {
            serial_number: &r.serial_number,
            issuer: &r.issuer,
            authority_key_id: &r.authority_key_id,
            root_subject: &r.root_subject,
            root_subject_key_id: &r.root_subject_key_id,
            owner: &r.owner,
            subject: &r.subject,
            subject_as_text: &r.subject_as_text,
            subject_key_id: &r.subject_key_id,
        },
        &c,
        r.is_root,
        false,
    )?;
    Ok((der, kind))
}

/// Why a DAC chain could not be checked against the ledger's roots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootError {
    /// No approved PAA issued the PAI.
    UnknownPaa,
    /// The chain itself is refused.
    Chain(AttestationError),
}

/// The attestation trust store: the approved PAAs (and PAIs) of the
/// ledger.
#[derive(Clone, Debug, Default)]
pub struct AttestationRoots {
    paas: Vec<Vec<u8>>,
    pais: Vec<Vec<u8>>,
}

impl AttestationRoots {
    /// The store from GET_ALL_DA_CERTS. Records that break a rule are left
    /// out and reported by index.
    pub fn from_records(records: &[DaCertRecord]) -> (Self, Vec<(usize, Invalid)>) {
        let mut s = Self::default();
        let mut bad = Vec::new();
        for (i, r) in records.iter().enumerate() {
            match check_da_record(r) {
                Ok(der) if r.is_root => s.paas.push(der),
                Ok(der) => s.pais.push(der),
                Err(e) => bad.push((i, e)),
            }
        }
        (s, bad)
    }

    /// Adds a PAA from outside the ledger, such as a test root. It is
    /// checked against the PAA profile.
    pub fn add_paa(&mut self, der: Vec<u8>) -> Result<(), AttestationError> {
        attestation::check(&der, Role::Paa)?;
        if !self.paas.contains(&der) {
            self.paas.push(der);
        }
        Ok(())
    }

    /// The approved PAAs, DER.
    pub fn paas(&self) -> impl Iterator<Item = &[u8]> {
        self.paas.iter().map(Vec::as_slice)
    }

    /// The PAIs the ledger holds, DER.
    pub fn pais(&self) -> impl Iterator<Item = &[u8]> {
        self.pais.iter().map(Vec::as_slice)
    }

    /// Whether `der` is an approved PAA, by exact byte equality.
    pub fn is_paa(&self, der: &[u8]) -> bool {
        self.paas.iter().any(|p| p == der)
    }

    /// The approved PAA that issued `c`, if any.
    pub fn paa_issuing(&self, c: &X509<'_>) -> Option<&[u8]> {
        self.paas
            .iter()
            .find(|p| X509::parse(p).is_ok_and(|p| issued_by(c, &p)))
            .map(Vec::as_slice)
    }

    /// Checks a DAC and PAI against the store: finds the approved PAA that
    /// issued the PAI and verifies the whole chain (6.2.3.1).
    pub fn verify_dac_chain(&self, dac: &[u8], pai: &[u8]) -> Result<DacInfo, RootError> {
        let p = X509::parse(pai).map_err(|_| RootError::Chain(AttestationError::Encoding))?;
        let paa = self.paa_issuing(&p).ok_or(RootError::UnknownPaa)?;
        attestation::verify_dac_chain(dac, pai, paa).map_err(RootError::Chain)
    }
}

/// Validates a certification path made of ledger certificates (RFC 5280
/// 6.1, as far as Matter certificates need it): starting at `leaf`, each
/// next certificate is found among `pool` by [`issued_by`] until a
/// self-signed one is reached. Only self-signed certificates are trust
/// anchors. The path, leaf and anchor included, is at most `max_len`
/// long. When `at` is given, every certificate on the path is valid then.
/// Returns the path from leaf to anchor.
pub fn build_path<'a>(
    leaf: &'a [u8],
    pool: &'a [Vec<u8>],
    max_len: usize,
    at: Option<&Civil>,
) -> Option<Vec<&'a [u8]>> {
    let mut path: Vec<&[u8]> = vec![leaf];
    loop {
        let cur = X509::parse(path.last().expect("never empty")).ok()?;
        if at.is_some_and(|t| !cur.valid_at(t)) {
            return None;
        }
        if self_signed(&cur) {
            // The anchor always comes from the pool, never from the caller.
            let anchored = path.len() > 1 || pool.iter().any(|p| p.as_slice() == leaf);
            return anchored.then_some(path);
        }
        if path.len() >= max_len {
            return None;
        }
        let next = pool.iter().find(|p| {
            !path.contains(&p.as_slice()) && X509::parse(p).is_ok_and(|p| issued_by(&cur, &p))
        })?;
        path.push(next);
    }
}
