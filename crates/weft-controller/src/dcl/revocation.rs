//! Device Attestation revocation from the ledger's revocation distribution
//! points (11.23.11): checking each point and its CRL signer, fetching and
//! validating its CRL, and the revocation set the commissioner consults
//! during device attestation (6.2.4.1, 6.2.4.2).

use std::collections::{BTreeMap, BTreeSet};

use weft_cert::attestation::{self, Role, vid_pid};
use weft_cert::cert::key_usage;
use weft_cert::time::Civil;
use weft_cert::x509::X509;

use super::crl::{Crl, GENERAL_NAME_URI, crl_oid};
use super::pki::{AttestationRoots, akid, issued_by, self_signed, skid};
use super::schema::{REVOCATION_TYPE_CRL, RevocationPoint};
use super::text::pem_certificate;
use super::{Fetch, FetchError, Invalid, invalid};

/// Why a distribution point contributed nothing to the revocation set.
/// Every reason but [`Skip::OtherType`] is worth noting and investigating:
/// it may be a broken or a compromised CRL distribution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Skip {
    /// The record breaks a rule of the schema.
    Invalid(Invalid),
    /// The record repeats the VendorID, Label and IssuerSubjectKeyID, or
    /// the VendorID, IssuerSubjectKeyID and DataUrl, of an earlier one.
    Duplicate,
    /// A revocation type this implementation does not define.
    OtherType(u32),
    /// The CRL signer names another Vendor ID than the record.
    VendorMismatch,
    /// The CRL signer names another Product ID than the record.
    ProductMismatch,
    /// The CRL signer's certificate breaks the format of its kind.
    SignerFormat(&'static str),
    /// The CRL signer does not chain to an approved PAA.
    Path,
    /// IssuerSubjectKeyID is not the key identifier of the issuer whose
    /// revocations the CRL carries.
    IssuerKeyId,
    /// The CRL could not be obtained.
    Unavailable(FetchError),
    /// The CRL is not well-formed DER.
    CrlMalformed,
    /// The CRL's authority key identifier is not the signer's.
    AuthorityKeyId,
    /// The Issuing Distribution Point extension is missing or does not
    /// match the record.
    DistributionPoint(&'static str),
    /// The CRL fails RFC 5280 validation against its signer.
    CrlValidation(&'static str),
}

/// What became of one distribution point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PointOutcome {
    /// The point's index in the list given.
    pub index: usize,
    /// Its Label.
    pub label: String,
    /// `Ok` with the number of serial numbers taken, or why none were.
    pub result: Result<usize, Skip>,
}

/// Which certificates of an issuer a CRL covers (RFC 5280 5.2.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
struct Scope {
    only_user: bool,
    only_ca: bool,
}

/// The revocations one CRL holds for one issuer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationPart {
    /// CRLSignerCertificate, DER.
    pub signer: Vec<u8>,
    /// CRLSignerDelegator, DER.
    pub delegator: Option<Vec<u8>>,
    /// The revoked serial numbers, as INTEGER contents.
    pub serials: BTreeSet<Vec<u8>>,
    /// The CRL's nextUpdate.
    pub next_update: Option<Civil>,
    /// The record's Label.
    pub label: String,
    /// The record's DataUrl.
    pub data_url: String,
    scope: Scope,
}

/// The kind of certificate whose revocation is asked about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entity {
    /// A Device Attestation Certificate, revoked by its PAI.
    Dac,
    /// A Product Attestation Intermediate, revoked by its PAA.
    Pai,
}

/// The revocation set: for each (issuer key identifier, issuer name), the
/// revocations of every CRL that covers that issuer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RevocationSet {
    sets: BTreeMap<(Vec<u8>, Vec<u8>), Vec<RevocationPart>>,
}

fn has_pid(name: &weft_cert::x509::Name<'_>) -> bool {
    vid_pid(name).map_or(true, |(_, p)| !p.is_empty())
}

/// The key usage a delegated CRL signer has: cRLSign, optionally
/// digitalSignature, nothing else.
fn crl_signer_usage(c: &X509<'_>) -> bool {
    matches!(c.key_usage(), Ok(Some((true, k)))
        if k & key_usage::CRL_SIGN != 0
            && k & !(key_usage::CRL_SIGN | key_usage::DIGITAL_SIGNATURE) == 0)
}

/// The format of a CRL signer delegated by a PAA (11.23.11.6, "PAA-
/// delegated CRLSignerCertificate format") or by a PAI ("PAI-delegated").
/// The issuer link to the delegating certificate is checked by the path.
pub fn check_delegated_signer(c: &X509<'_>, by_paa: bool) -> Result<(), &'static str> {
    if c.version != 2 {
        return Err("not a v3 certificate");
    }
    if !c.ecdsa_sha256 {
        return Err("not signed with ecdsa-with-SHA256");
    }
    if !c.p256 || c.key().is_none() {
        return Err("not a prime256v1 key");
    }
    if c.check_extensions().is_err() {
        return Err("extensions");
    }
    if by_paa && (has_pid(&c.subject) || has_pid(&c.issuer)) {
        return Err("a Product ID in a PAA-delegated signer");
    }
    if !matches!(c.basic_constraints(), Ok(Some((true, false, None)))) {
        return Err("basic constraints are critical with cA false");
    }
    if !crl_signer_usage(c) {
        return Err("key usage is critical with cRLSign only");
    }
    if skid(c).is_none() {
        return Err("no subject key identifier");
    }
    if !by_paa && akid(c).is_none() {
        return Err("no authority key identifier");
    }
    Ok(())
}

/// The checked signer of one point, and the issuer whose revocations its
/// CRL carries.
struct Signer {
    signer: Vec<u8>,
    delegator: Option<Vec<u8>>,
    /// Whether the signer is a delegate rather than the issuing CA itself.
    delegated: bool,
    ca_name: Vec<u8>,
    ca_key_id: Vec<u8>,
}

fn pem(field: &'static str, s: &str) -> Result<Vec<u8>, Skip> {
    pem_certificate(s).ok_or(Skip::Invalid(invalid(field, "not a PEM certificate")))
}

fn parse<'a>(field: &'static str, der: &'a [u8]) -> Result<X509<'a>, Skip> {
    X509::parse(der).map_err(|_| Skip::Invalid(invalid(field, "not a DER certificate")))
}

fn valid_at(c: &X509<'_>, now: Option<&Civil>) -> bool {
    now.is_none_or(|t| c.valid_at(t))
}

/// Steps 2 to 5 and 9 of 6.2.4.1, and the chaining rules of 11.23.11.5
/// and 11.23.11.6.
fn check_signer(
    p: &RevocationPoint,
    roots: &AttestationRoots,
    now: Option<&Civil>,
) -> Result<Signer, Skip> {
    let signer_der = pem("CRLSignerCertificate", &p.crl_signer_certificate)?;
    let delegator_der = match &p.crl_signer_delegator {
        Some(d) if !d.is_empty() => Some(pem("CRLSignerDelegator", d)?),
        _ => None,
    };
    let s = parse("CRLSignerCertificate", &signer_der)?;
    if !valid_at(&s, now) {
        return Err(Skip::Path);
    }
    let names_vid = |c: &X509<'_>| {
        vid_pid(&c.subject)
            .ok()
            .and_then(|(v, _)| v.first().copied())
    };
    let names_pid = |c: &X509<'_>| {
        vid_pid(&c.subject)
            .ok()
            .and_then(|(_, p)| p.first().copied())
    };
    let ss = self_signed(&s);
    let (ca_name, ca_key, delegated) = if p.is_paa {
        if names_vid(&s).is_some_and(|v| v != p.vendor_id) {
            return Err(Skip::VendorMismatch);
        }
        // A delegator is never needed here, but when given it can only be
        // the certificate that signed the signer: the PAA itself
        // (11.23.11.5).
        let delegator_ok = |issuer: &[u8]| delegator_der.as_deref().is_none_or(|d| d == issuer);
        if ss {
            // The PAA itself, which is in force on the ledger.
            if !roots.is_paa(&signer_der) {
                return Err(Skip::Path);
            }
            if !delegator_ok(&signer_der) {
                return Err(Skip::Invalid(invalid(
                    "CRLSignerDelegator",
                    "not the certificate that signed CRLSignerCertificate",
                )));
            }
            (s.subject.raw.to_vec(), skid(&s), false)
        } else {
            check_delegated_signer(&s, true).map_err(Skip::SignerFormat)?;
            let paa_der = roots.paa_issuing(&s).ok_or(Skip::Path)?;
            if !delegator_ok(paa_der) {
                return Err(Skip::Invalid(invalid(
                    "CRLSignerDelegator",
                    "not the certificate that signed CRLSignerCertificate",
                )));
            }
            let paa = parse("CRLSignerCertificate", paa_der)?;
            if !valid_at(&paa, now) {
                return Err(Skip::Path);
            }
            (paa.subject.raw.to_vec(), skid(&paa), true)
        }
    } else {
        if ss {
            return Err(Skip::Invalid(invalid(
                "IsPAA",
                "a self-signed signer is a PAA",
            )));
        }
        let is_pai = attestation::check(&signer_der, Role::Pai).is_ok();
        // The certificate that names the Vendor and Product IDs: the PAI
        // itself, or the PAI that delegated to the signer.
        let (pai_der, delegated) = if is_pai {
            if delegator_der.is_some() {
                return Err(Skip::Invalid(invalid(
                    "CRLSignerDelegator",
                    "not used when the PAI signs",
                )));
            }
            (&signer_der, false)
        } else {
            let Some(d) = &delegator_der else {
                return Err(Skip::Invalid(invalid(
                    "CRLSignerDelegator",
                    "required for a PAI-delegated signer",
                )));
            };
            check_delegated_signer(&s, false).map_err(Skip::SignerFormat)?;
            if attestation::check(d, Role::Pai).is_err() {
                return Err(Skip::SignerFormat("the delegator is not a PAI"));
            }
            (d, true)
        };
        let pai = parse("CRLSignerDelegator", pai_der)?;
        if names_vid(&pai) != Some(p.vendor_id) {
            return Err(Skip::VendorMismatch);
        }
        if names_pid(&pai) != p.product_id {
            return Err(Skip::ProductMismatch);
        }
        if delegated && !issued_by(&s, &pai) {
            return Err(Skip::Path);
        }
        let paa = roots.paa_issuing(&pai).ok_or(Skip::Path)?;
        let paa = parse("CRLSignerDelegator", paa)?;
        if !valid_at(&pai, now) || !valid_at(&paa, now) {
            return Err(Skip::Path);
        }
        (pai.subject.raw.to_vec(), skid(&pai), delegated)
    };
    let ca_key = ca_key.ok_or(Skip::IssuerKeyId)?;
    if p.issuer_key_id().as_deref() != Some(&ca_key[..]) {
        return Err(Skip::IssuerKeyId);
    }
    Ok(Signer {
        signer: signer_der.clone(),
        delegator: delegator_der.clone(),
        delegated,
        ca_name,
        ca_key_id: ca_key,
    })
}

/// Steps 7, 8 and 10 of 6.2.4.1, and the CRL rules of 11.23.11.6 and
/// 11.23.11.8. `shared` says whether other points share this one's
/// VendorID and IssuerSubjectKeyID.
fn take_crl(
    p: &RevocationPoint,
    sg: &Signer,
    data: &[u8],
    shared: bool,
) -> Result<RevocationPart, Skip> {
    let crl = Crl::parse(data).map_err(|_| Skip::CrlMalformed)?;
    let s = X509::parse(&sg.signer).map_err(|_| Skip::CrlMalformed)?;
    if crl.authority_key_id().is_none() || crl.authority_key_id().map(<[u8]>::to_vec) != skid(&s) {
        return Err(Skip::AuthorityKeyId);
    }
    let idp = crl
        .issuing_distribution_point()
        .map_err(|_| Skip::CrlMalformed)?;
    let mut scope = Scope::default();
    match idp {
        None if shared => return Err(Skip::DistributionPoint("missing")),
        None => {}
        Some((critical, idp)) => {
            if !critical {
                return Err(Skip::DistributionPoint("not critical"));
            }
            match idp.full_name.as_slice() {
                [(GENERAL_NAME_URI, uri)] if *uri == p.data_url.as_bytes() => {}
                [(GENERAL_NAME_URI, _)] => return Err(Skip::DistributionPoint("another URL")),
                _ => return Err(Skip::DistributionPoint("not a single URL")),
            }
            if idp.indirect != sg.delegated {
                return Err(Skip::DistributionPoint(
                    "indirectCRL does not match the signer",
                ));
            }
            if idp.only_attribute_certs {
                return Err(Skip::DistributionPoint(
                    "covers attribute certificates only",
                ));
            }
            scope = Scope {
                only_user: idp.only_user_certs,
                only_ca: idp.only_ca_certs,
            };
        }
    }
    // RFC 5280 6.3: a v2 CRL issued and signed by the signer, no delta
    // CRLs, and no critical extension this implementation cannot process.
    if crl.version != 1 {
        return Err(Skip::CrlValidation("not a v2 CRL"));
    }
    if !crl.issued_by(&s) {
        return Err(Skip::CrlValidation("not issued and signed by the signer"));
    }
    if crl.extension(crl_oid::DELTA_CRL_INDICATOR).is_some() {
        return Err(Skip::CrlValidation("a delta CRL"));
    }
    let known = [
        weft_cert::x509::oid::AUTHORITY_KEY_ID,
        crl_oid::CRL_NUMBER,
        crl_oid::ISSUING_DISTRIBUTION_POINT,
    ];
    if crl
        .extensions
        .iter()
        .any(|e| e.critical && !known.contains(&e.oid))
    {
        return Err(Skip::CrlValidation("an unknown critical extension"));
    }
    let entry_known = [
        crl_oid::CERTIFICATE_ISSUER,
        crl_oid::REASON_CODE,
        crl_oid::INVALIDITY_DATE,
    ];
    let mut serials = BTreeSet::new();
    let mut current_issuer: Option<&[u8]> = None;
    for r in &crl.revoked {
        if r.extensions
            .iter()
            .any(|e| e.critical && !entry_known.contains(&e.oid))
        {
            return Err(Skip::CrlValidation("an unknown critical entry extension"));
        }
        // A certificateIssuer applies to its entry and to the entries
        // after it, until the next one (RFC 5280 5.3.3).
        if let Some(ci) = r.certificate_issuer().map_err(|_| Skip::CrlMalformed)? {
            current_issuer = Some(ci);
        }
        if current_issuer.is_some_and(|ci| ci != sg.ca_name.as_slice()) {
            continue;
        }
        serials.insert(r.serial.to_vec());
    }
    Ok(RevocationPart {
        signer: sg.signer.clone(),
        delegator: sg.delegator.clone(),
        serials,
        next_update: crl.next_update,
        label: p.label.clone(),
        data_url: p.data_url.clone(),
        scope,
    })
}

impl RevocationSet {
    /// Builds the set from every revocation distribution point of the
    /// ledger (6.2.4.1), with the approved PAAs of `roots` as the trust
    /// anchors and `fetch` to obtain each CRL. `now`, when known, is the
    /// time certificates must be valid at. Points that fail are left out
    /// and reported; the outcomes list every point given.
    pub fn build(
        points: &[RevocationPoint],
        roots: &AttestationRoots,
        fetch: &mut impl Fetch,
        now: Option<&Civil>,
    ) -> (Self, Vec<PointOutcome>) {
        let mut set = Self::default();
        let mut outcomes = Vec::with_capacity(points.len());
        // Uniqueness of (VendorID, Label, IssuerSubjectKeyID) and of the
        // DataUrl among points of one issuer: the first record wins.
        let mut seen_label = BTreeSet::new();
        let mut seen_url = BTreeSet::new();
        let mut usable = vec![false; points.len()];
        // Step 7.b counts every entry of the ledger under the same Vendor
        // ID and IssuerSubjectKeyID, whether or not it is usable itself:
        // a partition whose record is broken still makes the others
        // partitions.
        let mut shared: BTreeMap<(u16, String), usize> = BTreeMap::new();
        for p in points {
            *shared
                .entry((p.vendor_id, p.issuer_subject_key_id.clone()))
                .or_default() += 1;
        }
        let mut early: Vec<Option<Skip>> = vec![None; points.len()];
        for (i, p) in points.iter().enumerate() {
            if let Err(e) = p.validate() {
                early[i] = Some(Skip::Invalid(e));
                continue;
            }
            let k = (p.vendor_id, p.issuer_subject_key_id.clone());
            if !seen_label.insert((k.0, p.label.clone(), k.1.clone()))
                || !seen_url.insert((k.0, k.1.clone(), p.data_url.clone()))
            {
                early[i] = Some(Skip::Duplicate);
                continue;
            }
            usable[i] = true;
        }
        for (i, p) in points.iter().enumerate() {
            let result = match early[i].take() {
                Some(s) => Err(s),
                None => {
                    debug_assert!(usable[i]);
                    let many = shared[&(p.vendor_id, p.issuer_subject_key_id.clone())] > 1;
                    set.take_point(p, roots, fetch, now, many)
                }
            };
            outcomes.push(PointOutcome {
                index: i,
                label: p.label.clone(),
                result,
            });
        }
        (set, outcomes)
    }

    fn take_point(
        &mut self,
        p: &RevocationPoint,
        roots: &AttestationRoots,
        fetch: &mut impl Fetch,
        now: Option<&Civil>,
        shared: bool,
    ) -> Result<usize, Skip> {
        if p.revocation_type != REVOCATION_TYPE_CRL {
            return Err(Skip::OtherType(p.revocation_type));
        }
        let sg = check_signer(p, roots, now)?;
        let data = fetch.fetch(&p.data_url, None).map_err(Skip::Unavailable)?;
        let part = take_crl(p, &sg, &data, shared)?;
        let n = part.serials.len();
        self.sets
            .entry((sg.ca_key_id, sg.ca_name))
            .or_default()
            .push(part);
        Ok(n)
    }

    /// Whether a DAC or PAI is revoked (6.2.4.2), looked up by its
    /// authority key identifier, issuer name and serial number. `Err` when
    /// the certificate cannot be parsed.
    pub fn is_revoked(&self, cert: &[u8], entity: Entity) -> Result<bool, Invalid> {
        let c = X509::parse(cert).map_err(|_| invalid("certificate", "not a DER certificate"))?;
        let Some(key) = akid(&c) else {
            return Ok(false);
        };
        let Some(parts) = self.sets.get(&(key.clone(), c.issuer.raw.to_vec())) else {
            return Ok(false);
        };
        let issuer = (c.issuer.raw, Some(key));
        for part in parts {
            let Ok(s) = X509::parse(&part.signer) else {
                continue;
            };
            let covered = match entity {
                // The PAI's issuer is the CRL signer itself, or the PAA
                // that delegated to it.
                Entity::Pai => {
                    !part.scope.only_user
                        && ((s.subject.raw, skid(&s)) == issuer
                            || (s.issuer.raw, akid(&s)) == issuer)
                }
                // The DAC's issuer is the delegating PAI when there is one,
                // and the signer otherwise.
                Entity::Dac => {
                    let m = match &part.delegator {
                        Some(d) => {
                            X509::parse(d).is_ok_and(|d| (d.subject.raw, skid(&d)) == issuer)
                        }
                        None => (s.subject.raw, skid(&s)) == issuer,
                    };
                    !part.scope.only_ca && m
                }
            };
            if covered && part.serials.contains(c.serial) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Every part whose CRL's nextUpdate has passed at `now`: revocation
    /// information that may be out of date.
    pub fn stale(&self, now: &Civil) -> Vec<&RevocationPart> {
        self.sets
            .values()
            .flatten()
            .filter(|p| p.next_update.is_some_and(|n| n < *now))
            .collect()
    }

    /// Every part, for diagnostics.
    pub fn parts(&self) -> impl Iterator<Item = &RevocationPart> {
        self.sets.values().flatten()
    }
}
