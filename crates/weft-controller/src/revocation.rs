//! Device attestation revocation (6.2.4): the revocation set built from
//! the ledger's Device Attestation PKI Revocation Distribution Points
//! (11.23.11) and the CRLs they point to, and the revocation status of a
//! DAC or PAI looked up in it (6.2.4.2).
//!
//! Fetching is the application's business: it hands each distribution
//! point over with the CRL it downloaded from the point's DataURL, or
//! without one when the download failed. Entries that fail validation are
//! left out and reported, since such failures point at a broken or
//! compromised CRL publisher and deserve a look.

use std::collections::BTreeMap;

use weft_cert::attestation::{self, Role};
use weft_cert::der::{self, DerError, Reader, Tlv, tag};
use weft_cert::time;
use weft_cert::x509::{X509, ecdsa_sig_raw, oid};
use weft_crypto::Signature;

use crate::attestation::TrustStore;

/// cRLNumber's sibling deltaCRLIndicator, 2.5.29.27.
const DELTA_CRL_INDICATOR: &[u8] = &[0x55, 0x1D, 0x1B];
/// issuingDistributionPoint, 2.5.29.28.
const ISSUING_DISTRIBUTION_POINT: &[u8] = &[0x55, 0x1D, 0x1C];
/// certificateIssuer, 2.5.29.29.
const CERTIFICATE_ISSUER: &[u8] = &[0x55, 0x1D, 0x1D];

/// What is known of a certificate's revocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevocationStatus {
    /// Not in the revocation set.
    NotRevoked,
    /// In the revocation set.
    Revoked,
    /// No revocation set could be had.
    Unavailable,
    /// Not revoked as far as is known, but the CRL in use is past its
    /// nextUpdate time.
    Stale,
}

/// Anything that can tell whether a DAC or PAI is revoked: the
/// application may answer from its own sources.
pub trait RevocationSource {
    /// The status of `subject`, issued by `issuer`. `role` is
    /// [`Role::Dac`] (the issuer is the PAI) or [`Role::Pai`] (the issuer
    /// is the PAA).
    fn status(&self, subject: &X509<'_>, issuer: &X509<'_>, role: Role) -> RevocationStatus;
}

/// No revocation information at all.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoRevocationData;

impl RevocationSource for NoRevocationData {
    fn status(&self, _: &X509<'_>, _: &X509<'_>, _: Role) -> RevocationStatus {
        RevocationStatus::Unavailable
    }
}

/// One Device Attestation PKI Revocation Distribution Points entry of the
/// ledger (11.23.11), certificates as DER.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DistributionPoint {
    /// VendorID.
    pub vendor_id: u16,
    /// ProductID, for a PAI scoped to one product.
    pub product_id: Option<u16>,
    /// IsPAA.
    pub is_paa: bool,
    /// CRLSignerCertificate.
    pub crl_signer: Vec<u8>,
    /// CRLSignerDelegator, when the signer is a delegate.
    pub crl_signer_delegator: Option<Vec<u8>>,
    /// IssuerSubjectKeyID.
    pub issuer_subject_key_id: Vec<u8>,
    /// DataURL.
    pub data_url: String,
    /// RevocationType: 1 for an RFC 5280 CRL.
    pub revocation_type: u32,
}

/// Why a distribution point was left out of the set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rejected {
    /// A revocation type this version does not define.
    RevocationType,
    /// No CRL was fetched for it.
    NoCrl,
    /// The signer or delegator does not parse.
    Certificate,
    /// The signer's (or delegator's) Vendor ID or Product ID does not match
    /// the entry.
    VendorOrProduct,
    /// The signer's path does not lead to an approved PAA.
    Path,
    /// The CRL does not parse.
    Crl,
    /// The CRL's authority key identifier is not the signer's.
    AuthorityKeyId,
    /// Several entries share the Vendor ID and issuer key, and the CRL's
    /// issuing distribution point is not this entry's DataURL.
    IssuingDistributionPoint,
    /// The CRL fails RFC 5280 6.3 validation against the signer.
    Validation(&'static str),
    /// The certificate authority found is not the entry's
    /// IssuerSubjectKeyID.
    IssuerKeyId,
}

/// A revoked certificate's serial contents and the entry's
/// certificateIssuer names (whole Name elements), if it has them.
pub type RevokedEntry<'a> = (&'a [u8], Option<Vec<&'a [u8]>>);

/// An extension: OID contents, critical, value contents.
pub type Extension<'a> = (&'a [u8], bool, &'a [u8]);

/// A parsed CRL (RFC 5280 5.1).
#[derive(Clone, Debug)]
pub struct Crl<'a> {
    /// The tbsCertList element, as signed.
    pub tbs: &'a [u8],
    /// The issuer Name, whole.
    pub issuer: &'a [u8],
    /// thisUpdate, epoch-s.
    pub this_update: Option<u32>,
    /// nextUpdate, epoch-s.
    pub next_update: Option<u32>,
    /// Each revoked certificate: serial contents and the entry's
    /// certificateIssuer names (whole Name elements), if the extension is
    /// on the entry.
    pub revoked: Vec<RevokedEntry<'a>>,
    /// crlExtensions: OID contents, critical, value contents.
    pub extensions: Vec<Extension<'a>>,
    /// Whether both signature algorithms are ecdsa-with-SHA256.
    pub ecdsa_sha256: bool,
    /// The signature, r || s.
    pub signature: [u8; 64],
}

fn alg_is_ecdsa(t: Tlv<'_>) -> bool {
    t.tag == tag::SEQUENCE
        && der::single(t.contents, tag::OID).is_ok_and(|o| o.contents == oid::ECDSA_WITH_SHA256)
}

fn epoch(t: &Tlv<'_>) -> Result<Option<u32>, DerError> {
    Ok(time::parse(t)?.and_then(|c| c.to_epoch_s()))
}

fn extensions(list: &[u8]) -> Result<Vec<Extension<'_>>, DerError> {
    let seq = der::single(list, tag::SEQUENCE)?;
    let mut l = Reader::new(seq.contents);
    let mut out = Vec::new();
    while !l.is_empty() {
        let e = l.expect(tag::SEQUENCE)?;
        let mut x = Reader::new(e.contents);
        let o = x.expect(tag::OID)?.contents;
        let critical = match x.optional(tag::BOOLEAN)? {
            Some(b) if b.contents == [0xFF] => true,
            Some(_) => return Err(DerError),
            None => false,
        };
        let v = x.expect(tag::OCTET_STRING)?.contents;
        x.finish()?;
        out.push((o, critical, v));
    }
    Ok(out)
}

/// The directoryName entries of a GeneralNames value.
fn directory_names(general_names: &[u8]) -> Result<Vec<&[u8]>, DerError> {
    let seq = der::single(general_names, tag::SEQUENCE)?;
    let mut r = Reader::new(seq.contents);
    let mut out = Vec::new();
    while !r.is_empty() {
        let g = r.read()?;
        if g.tag == tag::context_constructed(4) {
            out.push(der::single(g.contents, tag::SEQUENCE)?.raw);
        }
    }
    Ok(out)
}

impl<'a> Crl<'a> {
    /// Parses a DER CertificateList.
    pub fn parse(raw: &'a [u8]) -> Result<Self, DerError> {
        let cl = der::single(raw, tag::SEQUENCE)?;
        let mut c = Reader::new(cl.contents);
        let tbs = c.expect(tag::SEQUENCE)?;
        let outer = c.expect(tag::SEQUENCE)?;
        let bits = c.expect(tag::BIT_STRING)?.contents;
        c.finish()?;
        let signature = match bits {
            [0, rest @ ..] => ecdsa_sig_raw(rest)?,
            _ => return Err(DerError),
        };
        let mut t = Reader::new(tbs.contents);
        t.optional(tag::INTEGER)?;
        let inner = t.expect(tag::SEQUENCE)?;
        let issuer = t.expect(tag::SEQUENCE)?.raw;
        let this_update = epoch(&t.read()?)?;
        let mut next_update = None;
        let mut revoked = Vec::new();
        let mut exts = Vec::new();
        while !t.is_empty() {
            let e = t.read()?;
            match e.tag {
                tag::UTC_TIME | tag::GENERALIZED_TIME if revoked.is_empty() => {
                    next_update = epoch(&e)?
                }
                tag::SEQUENCE => {
                    let mut l = Reader::new(e.contents);
                    // A certificateIssuer extension carries over to the
                    // entries after it (RFC 5280 5.3.3).
                    let mut current: Option<Vec<&[u8]>> = None;
                    while !l.is_empty() {
                        let entry = l.expect(tag::SEQUENCE)?;
                        let mut x = Reader::new(entry.contents);
                        let serial = x.expect(tag::INTEGER)?.contents;
                        x.read()?;
                        if let Some(ee) = x.optional(tag::SEQUENCE)? {
                            for (o, _, v) in extensions(ee.raw)? {
                                if o == CERTIFICATE_ISSUER {
                                    current = Some(directory_names(v)?);
                                }
                            }
                        }
                        x.finish()?;
                        revoked.push((serial, current.clone()));
                    }
                }
                t0 if t0 == tag::context_constructed(0) => exts = extensions(e.contents)?,
                _ => return Err(DerError),
            }
        }
        Ok(Self {
            tbs: tbs.raw,
            issuer,
            this_update,
            next_update,
            revoked,
            extensions: exts,
            ecdsa_sha256: alg_is_ecdsa(inner) && alg_is_ecdsa(outer),
            signature,
        })
    }

    fn extension(&self, o: &[u8]) -> Option<(bool, &'a [u8])> {
        self.extensions
            .iter()
            .find(|(x, _, _)| *x == o)
            .map(|(_, c, v)| (*c, *v))
    }

    /// The authority key identifier extension's keyIdentifier.
    pub fn authority_key_id(&self) -> Option<&'a [u8]> {
        let (_, v) = self.extension(oid::AUTHORITY_KEY_ID)?;
        let seq = der::single(v, tag::SEQUENCE).ok()?;
        let mut r = Reader::new(seq.contents);
        r.optional(tag::context_primitive(0))
            .ok()?
            .map(|k| k.contents)
    }

    /// The issuing distribution point's URIs, and whether the extension
    /// is critical.
    pub fn issuing_distribution_point(&self) -> Option<(bool, Vec<&'a [u8]>)> {
        let (critical, v) = self.extension(ISSUING_DISTRIBUTION_POINT)?;
        let seq = der::single(v, tag::SEQUENCE).ok()?;
        let mut r = Reader::new(seq.contents);
        let mut uris = Vec::new();
        // distributionPoint [0] { fullName [0] GeneralNames }
        if let Ok(Some(dp)) = r.optional(tag::context_constructed(0)) {
            let full = der::single(dp.contents, tag::context_constructed(0)).ok()?;
            let mut g = Reader::new(full.contents);
            while !g.is_empty() {
                let n = g.read().ok()?;
                uris.push(if n.tag == tag::context_primitive(6) {
                    n.contents
                } else {
                    &[][..]
                });
            }
        }
        Some((critical, uris))
    }
}

/// What the revocation set keeps for one certificate authority.
#[derive(Clone, Debug, Default)]
struct Entry {
    /// Revoked serial numbers (INTEGER contents).
    serials: Vec<Vec<u8>>,
    /// The CRL signer's subject Name and key identifier.
    signer: (Vec<u8>, Vec<u8>),
    /// The CRL signer's issuer Name and authority key identifier.
    signer_issuer: (Vec<u8>, Vec<u8>),
    /// The delegator's subject Name and key identifier, if any.
    delegator: Option<(Vec<u8>, Vec<u8>)>,
    /// The earliest nextUpdate of the CRLs that went in.
    next_update: Option<u32>,
}

/// The revocation set: for each (key identifier, Name) of a PAA or PAI,
/// the serial numbers it revoked and who signed the CRL.
#[derive(Clone, Debug, Default)]
pub struct RevocationSet {
    sets: BTreeMap<(Vec<u8>, Vec<u8>), Entry>,
    now: Option<u32>,
    available: bool,
}

fn skid<'a>(c: &X509<'a>) -> Option<&'a [u8]> {
    c.subject_key_id().ok().flatten()
}

fn akid<'a>(c: &X509<'a>) -> Option<&'a [u8]> {
    c.authority_key_id().ok().flatten()
}

pub(crate) fn issued_by(child: &X509<'_>, parent: &X509<'_>) -> bool {
    let ca = parent
        .basic_constraints()
        .ok()
        .flatten()
        .is_some_and(|b| b.1);
    ca && child.issuer.raw == parent.subject.raw
        && akid(child).is_some()
        && akid(child) == skid(parent)
        && parent.key().is_some_and(|k| child.signed_by(&k))
}

pub(crate) fn self_signed(c: &X509<'_>) -> bool {
    c.issuer.raw == c.subject.raw && c.key().is_some_and(|k| c.signed_by(&k))
}

impl RevocationSet {
    /// A set that holds no information: every lookup is
    /// [`RevocationStatus::Unavailable`] until one is built.
    pub fn unavailable() -> Self {
        Self::default()
    }

    /// Sets the current time, epoch-s, for the nextUpdate check.
    pub fn set_now(&mut self, now: u32) {
        self.now = Some(now);
    }

    /// Builds the set from the ledger's distribution points, each with the
    /// CRL fetched from its DataURL (6.2.4.1), validating signer paths
    /// against the approved PAAs of `trust`. Returns the set and each
    /// entry left out, by index.
    pub fn build(
        points: &[(DistributionPoint, Option<Vec<u8>>)],
        trust: &TrustStore,
        now: u32,
    ) -> (Self, Vec<(usize, Rejected)>) {
        let mut set = Self {
            sets: BTreeMap::new(),
            now: Some(now),
            available: true,
        };
        let mut rejected = Vec::new();
        for (i, (p, crl)) in points.iter().enumerate() {
            let shared = points
                .iter()
                .filter(|(q, _)| {
                    q.vendor_id == p.vendor_id && q.issuer_subject_key_id == p.issuer_subject_key_id
                })
                .count()
                > 1;
            if let Err(r) = set.add(p, crl.as_deref(), shared, trust) {
                rejected.push((i, r));
            }
        }
        (set, rejected)
    }

    fn add(
        &mut self,
        p: &DistributionPoint,
        crl: Option<&[u8]>,
        shared: bool,
        trust: &TrustStore,
    ) -> Result<(), Rejected> {
        if p.revocation_type != 1 {
            return Err(Rejected::RevocationType);
        }
        let signer = X509::parse(&p.crl_signer).map_err(|_| Rejected::Certificate)?;
        let delegator = match &p.crl_signer_delegator {
            Some(d) => Some(X509::parse(d).map_err(|_| Rejected::Certificate)?),
            None => None,
        };
        let ids = |c: &X509<'_>| attestation::vid_pid(&c.subject).ok();
        let first = |v: Vec<u16>| v.first().copied();
        if p.is_paa {
            if let Some((v, _)) = ids(&signer)
                && first(v).is_some_and(|v| v != p.vendor_id)
            {
                return Err(Rejected::VendorOrProduct);
            }
        } else {
            // The PAI itself, or the PAI that delegated.
            let pai = delegator.as_ref().unwrap_or(&signer);
            let (v, pid) = ids(pai).ok_or(Rejected::VendorOrProduct)?;
            if first(v) != Some(p.vendor_id) {
                return Err(Rejected::VendorOrProduct);
            }
            if let Some(pid) = first(pid)
                && Some(pid) != p.product_id
            {
                return Err(Rejected::VendorOrProduct);
            }
        }
        // The path from the signer (through the delegator) to an approved
        // PAA, which is the only kind of trust anchor here.
        let paas: Vec<X509<'_>> = trust
            .paas()
            .iter()
            .filter_map(|d| X509::parse(d).ok())
            .collect();
        let top = delegator.as_ref().unwrap_or(&signer);
        if let Some(d) = &delegator
            && !issued_by(&signer, d)
        {
            return Err(Rejected::Path);
        }
        let anchor = if paas.iter().any(|a| a.raw == top.raw) {
            paas.iter().find(|a| a.raw == top.raw)
        } else {
            paas.iter().find(|a| issued_by(top, a))
        };
        let Some(anchor) = anchor else {
            return Err(Rejected::Path);
        };
        let crl_bytes = crl.ok_or(Rejected::NoCrl)?;
        let c = Crl::parse(crl_bytes).map_err(|_| Rejected::Crl)?;
        if c.authority_key_id().is_none() || c.authority_key_id() != skid(&signer) {
            return Err(Rejected::AuthorityKeyId);
        }
        if shared {
            let ok = c
                .issuing_distribution_point()
                .is_some_and(|(critical, uris)| {
                    critical && uris.len() == 1 && uris[0] == p.data_url.as_bytes()
                });
            if !ok {
                return Err(Rejected::IssuingDistributionPoint);
            }
        }
        // RFC 5280 6.3, as far as it applies to a set built ahead of time:
        // the signer issued the CRL and signed it, no delta CRLs, and only
        // the critical extensions understood here.
        if c.issuer != signer.subject.raw {
            return Err(Rejected::Validation("CRL issuer"));
        }
        if !c.ecdsa_sha256 {
            return Err(Rejected::Validation("signature algorithm"));
        }
        let key = signer.key().ok_or(Rejected::Validation("signer key"))?;
        if key.verify(c.tbs, &Signature(c.signature)).is_err() {
            return Err(Rejected::Validation("signature"));
        }
        if signer
            .key_usage()
            .ok()
            .flatten()
            .is_some_and(|k| k.1 & weft_cert::cert::key_usage::CRL_SIGN == 0)
        {
            return Err(Rejected::Validation("signer may not sign CRLs"));
        }
        for (o, critical, _) in &c.extensions {
            if *o == DELTA_CRL_INDICATOR {
                return Err(Rejected::Validation("delta CRL"));
            }
            let known = *o == oid::AUTHORITY_KEY_ID || *o == ISSUING_DISTRIBUTION_POINT;
            if *critical && !known {
                return Err(Rejected::Validation("unknown critical extension"));
            }
        }
        // Whose revocations these are.
        let ca: &X509<'_> = if p.is_paa && !self_signed(&signer) {
            anchor
        } else if let Some(d) = &delegator {
            d
        } else {
            &signer
        };
        let ca_kid = skid(ca).ok_or(Rejected::IssuerKeyId)?;
        if ca_kid != p.issuer_subject_key_id.as_slice() {
            return Err(Rejected::IssuerKeyId);
        }
        let k = (ca_kid.to_vec(), ca.subject.raw.to_vec());
        let e = self.sets.entry(k).or_insert_with(|| Entry {
            signer: (
                signer.subject.raw.to_vec(),
                skid(&signer).unwrap_or_default().to_vec(),
            ),
            signer_issuer: (
                signer.issuer.raw.to_vec(),
                akid(&signer).unwrap_or_default().to_vec(),
            ),
            delegator: delegator
                .as_ref()
                .map(|d| (d.subject.raw.to_vec(), skid(d).unwrap_or_default().to_vec())),
            ..Default::default()
        });
        e.next_update = match (e.next_update, c.next_update) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        for (serial, issuers) in &c.revoked {
            if issuers
                .as_ref()
                .is_some_and(|names| !names.contains(&ca.subject.raw))
            {
                continue;
            }
            if !e.serials.iter().any(|s| s == serial) {
                e.serials.push(serial.to_vec());
            }
        }
        Ok(())
    }

    /// Whether `subject` is revoked: the lookup of 6.2.4.2.
    pub fn is_revoked(&self, subject: &X509<'_>, issuer: &X509<'_>, role: Role) -> bool {
        let Some(k) = akid(subject) else {
            return false;
        };
        let Some(e) = self.sets.get(&(k.to_vec(), subject.issuer.raw.to_vec())) else {
            return false;
        };
        let issuer_id = (
            issuer.subject.raw.to_vec(),
            skid(issuer).unwrap_or_default().to_vec(),
        );
        let matches = match role {
            // The PAI's issuer is the PAA that signed the CRL, or the PAA
            // that issued the delegated CRL signer.
            Role::Pai => issuer_id == e.signer || issuer_id == e.signer_issuer,
            Role::Dac => match &e.delegator {
                Some(d) => issuer_id == *d,
                None => issuer_id == e.signer,
            },
            Role::Paa => false,
        };
        matches && e.serials.iter().any(|s| s == subject.serial)
    }

    /// Whether every CRL used is still within its nextUpdate time.
    fn stale_for(&self, subject: &X509<'_>) -> bool {
        let (Some(now), Some(k)) = (self.now, akid(subject)) else {
            return false;
        };
        self.sets
            .get(&(k.to_vec(), subject.issuer.raw.to_vec()))
            .and_then(|e| e.next_update)
            .is_some_and(|n| n < now)
    }
}

impl RevocationSource for RevocationSet {
    fn status(&self, subject: &X509<'_>, issuer: &X509<'_>, role: Role) -> RevocationStatus {
        if !self.available {
            RevocationStatus::Unavailable
        } else if self.is_revoked(subject, issuer, role) {
            RevocationStatus::Revoked
        } else if self.stale_for(subject) {
            RevocationStatus::Stale
        } else {
            RevocationStatus::NotRevoked
        }
    }
}

/// Decodes a PEM certificate (the ledger's encoding of CRL signers) into
/// DER.
pub fn pem_to_der(pem: &str) -> Option<Vec<u8>> {
    let body: String = pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("-----") && !l.is_empty())
        .collect();
    base64_decode(&body)
}

pub(crate) fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let s = s.trim_end_matches('=').as_bytes();
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0;
    for &c in s {
        acc = acc << 6 | val(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}
