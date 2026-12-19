//! RFC 5280 Certificate Revocation Lists, as the revocation distribution
//! points serve them (11.23.11.8): DER parsing, the extensions the
//! revocation set needs, and signature verification.

use weft_cert::der::{self, DerError, Reader, Tlv, tag};
use weft_cert::time::{self, Civil};
use weft_cert::x509::{X509, ecdsa_sig_raw, oid};
use weft_crypto::{PublicKey, Signature};

/// OID contents of the CRL extensions used here.
pub mod crl_oid {
    /// cRLNumber, 2.5.29.20.
    pub const CRL_NUMBER: &[u8] = &[0x55, 0x1D, 0x14];
    /// reasonCode, 2.5.29.21.
    pub const REASON_CODE: &[u8] = &[0x55, 0x1D, 0x15];
    /// invalidityDate, 2.5.29.24.
    pub const INVALIDITY_DATE: &[u8] = &[0x55, 0x1D, 0x18];
    /// deltaCRLIndicator, 2.5.29.27.
    pub const DELTA_CRL_INDICATOR: &[u8] = &[0x55, 0x1D, 0x1B];
    /// issuingDistributionPoint, 2.5.29.28.
    pub const ISSUING_DISTRIBUTION_POINT: &[u8] = &[0x55, 0x1D, 0x1C];
    /// certificateIssuer, 2.5.29.29.
    pub const CERTIFICATE_ISSUER: &[u8] = &[0x55, 0x1D, 0x1D];
    /// freshestCRL, 2.5.29.46.
    pub const FRESHEST_CRL: &[u8] = &[0x55, 0x1D, 0x2E];
}

/// One extension of a CRL or of a CRL entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrlExt<'a> {
    /// extnID contents.
    pub oid: &'a [u8],
    /// critical.
    pub critical: bool,
    /// extnValue contents.
    pub value: &'a [u8],
}

/// One revokedCertificates entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revoked<'a> {
    /// userCertificate: the serial number's INTEGER contents.
    pub serial: &'a [u8],
    /// revocationDate.
    pub date: Option<Civil>,
    /// crlEntryExtensions.
    pub extensions: Vec<CrlExt<'a>>,
}

/// The issuingDistributionPoint extension (RFC 5280 5.2.5).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct IssuingDistributionPoint<'a> {
    /// The fullName GeneralNames, each as (context tag number, contents).
    pub full_name: Vec<(u8, &'a [u8])>,
    /// Whether nameRelativeToCRLIssuer was used instead of fullName.
    pub relative_name: bool,
    /// onlyContainsUserCerts.
    pub only_user_certs: bool,
    /// onlyContainsCACerts.
    pub only_ca_certs: bool,
    /// Whether onlySomeReasons is present.
    pub only_some_reasons: bool,
    /// indirectCRL.
    pub indirect: bool,
    /// onlyContainsAttributeCerts.
    pub only_attribute_certs: bool,
}

/// GeneralName uniformResourceIdentifier, `[6]`.
pub const GENERAL_NAME_URI: u8 = 6;
/// GeneralName directoryName, `[4]`.
pub const GENERAL_NAME_DIRECTORY: u8 = 4;

/// A parsed CRL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Crl<'a> {
    /// The tbsCertList element, as signed.
    pub tbs: &'a [u8],
    /// version: 1 for v2, absent (0) for v1.
    pub version: u8,
    /// Whether both signature algorithm fields are ecdsa-with-SHA256.
    pub ecdsa_sha256: bool,
    /// issuer, DER.
    pub issuer: &'a [u8],
    /// thisUpdate.
    pub this_update: Civil,
    /// nextUpdate; `None` when absent or 99991231235959Z.
    pub next_update: Option<Civil>,
    /// revokedCertificates, in order.
    pub revoked: Vec<Revoked<'a>>,
    /// crlExtensions.
    pub extensions: Vec<CrlExt<'a>>,
    /// signatureValue as r || s; `None` when not an ECDSA P-256 value.
    pub signature: Option<[u8; 64]>,
}

fn is_time(t: u8) -> bool {
    t == tag::UTC_TIME || t == tag::GENERALIZED_TIME
}

fn sig_alg(t: Tlv<'_>) -> bool {
    t.tag == tag::SEQUENCE
        && der::single(t.contents, tag::OID).is_ok_and(|o| o.contents == oid::ECDSA_WITH_SHA256)
}

fn extensions(contents: &[u8]) -> Result<Vec<CrlExt<'_>>, DerError> {
    let list = der::single(contents, tag::SEQUENCE)?;
    let mut l = Reader::new(list.contents);
    let mut out: Vec<CrlExt<'_>> = Vec::new();
    while !l.is_empty() {
        let e = l.expect(tag::SEQUENCE)?;
        let mut x = Reader::new(e.contents);
        let oid = x.expect(tag::OID)?.contents;
        let critical = match x.optional(tag::BOOLEAN)? {
            Some(b) if b.contents == [0xFF] => true,
            Some(_) => return Err(DerError),
            None => false,
        };
        let value = x.expect(tag::OCTET_STRING)?.contents;
        x.finish()?;
        // An extension appears at most once (RFC 5280 5.2).
        if out.iter().any(|p| p.oid == oid) {
            return Err(DerError);
        }
        out.push(CrlExt {
            oid,
            critical,
            value,
        });
    }
    Ok(out)
}

impl<'a> Crl<'a> {
    /// Parses a DER CertificateList (RFC 5280 5.1).
    pub fn parse(raw: &'a [u8]) -> Result<Self, DerError> {
        let cl = der::single(raw, tag::SEQUENCE)?;
        let mut c = Reader::new(cl.contents);
        let tbs = c.expect(tag::SEQUENCE)?;
        let outer = c.expect(tag::SEQUENCE)?;
        let bits = c.expect(tag::BIT_STRING)?.contents;
        c.finish()?;
        let signature = match bits {
            [0, rest @ ..] => ecdsa_sig_raw(rest).ok(),
            _ => return Err(DerError),
        };
        let mut t = Reader::new(tbs.contents);
        let version = match t.optional(tag::INTEGER)? {
            Some(v) => match v.contents {
                [n] if *n <= 1 => *n,
                _ => return Err(DerError),
            },
            None => 0,
        };
        let inner = t.expect(tag::SEQUENCE)?;
        let issuer = t.expect(tag::SEQUENCE)?.raw;
        let this_update = time::parse(&t.read()?)?.ok_or(DerError)?;
        let mut rest = t.clone();
        let next_update = match rest.read() {
            Ok(n) if is_time(n.tag) => {
                t = rest;
                time::parse(&n)?
            }
            _ => None,
        };
        let mut revoked = Vec::new();
        if let Some(list) = t.optional(tag::SEQUENCE)? {
            let mut r = Reader::new(list.contents);
            while !r.is_empty() {
                let e = r.expect(tag::SEQUENCE)?;
                let mut x = Reader::new(e.contents);
                let serial = x.expect(tag::INTEGER)?.contents;
                let date = time::parse(&x.read()?)?;
                let exts = match x.optional(tag::SEQUENCE)? {
                    Some(s) => extensions(s.raw)?,
                    None => Vec::new(),
                };
                x.finish()?;
                revoked.push(Revoked {
                    serial,
                    date,
                    extensions: exts,
                });
            }
        }
        let exts = match t.optional(tag::context_constructed(0))? {
            Some(e) => extensions(e.contents)?,
            None => Vec::new(),
        };
        t.finish()?;
        Ok(Self {
            tbs: tbs.raw,
            version,
            ecdsa_sha256: sig_alg(inner) && sig_alg(outer),
            issuer,
            this_update,
            next_update,
            revoked,
            extensions: exts,
            signature,
        })
    }

    /// The CRL extension with `oid`.
    pub fn extension(&self, oid: &[u8]) -> Option<&CrlExt<'a>> {
        self.extensions.iter().find(|e| e.oid == oid)
    }

    /// The keyIdentifier of the authorityKeyIdentifier extension.
    pub fn authority_key_id(&self) -> Option<&'a [u8]> {
        let e = self.extension(oid::AUTHORITY_KEY_ID)?;
        let seq = der::single(e.value, tag::SEQUENCE).ok()?;
        let mut r = Reader::new(seq.contents);
        r.optional(tag::context_primitive(0))
            .ok()
            .flatten()
            .map(|t| t.contents)
    }

    /// The cRLNumber's INTEGER contents.
    pub fn crl_number(&self) -> Option<&'a [u8]> {
        let e = self.extension(crl_oid::CRL_NUMBER)?;
        der::single(e.value, tag::INTEGER).ok().map(|t| t.contents)
    }

    /// The issuingDistributionPoint extension, with whether it is
    /// critical. `Err` when present but malformed.
    pub fn issuing_distribution_point(
        &self,
    ) -> Result<Option<(bool, IssuingDistributionPoint<'a>)>, DerError> {
        let Some(e) = self.extension(crl_oid::ISSUING_DISTRIBUTION_POINT) else {
            return Ok(None);
        };
        let seq = der::single(e.value, tag::SEQUENCE)?;
        let mut r = Reader::new(seq.contents);
        let mut idp = IssuingDistributionPoint::default();
        let flag = |t: Tlv<'_>| match t.contents {
            [0xFF] => Ok(true),
            // DER leaves a DEFAULT FALSE out rather than encode it.
            _ => Err(DerError),
        };
        if let Some(dp) = r.optional(tag::context_constructed(0))? {
            let choice = der::single(dp.contents, dp.contents.first().copied().ok_or(DerError)?)?;
            match choice.tag {
                0xA0 => {
                    let mut g = Reader::new(choice.contents);
                    while !g.is_empty() {
                        let n = g.read()?;
                        if n.tag & 0x80 == 0 {
                            return Err(DerError);
                        }
                        idp.full_name.push((n.tag & 0x1F, n.contents));
                    }
                }
                0xA1 => idp.relative_name = true,
                _ => return Err(DerError),
            }
        }
        if let Some(t) = r.optional(tag::context_primitive(1))? {
            idp.only_user_certs = flag(t)?;
        }
        if let Some(t) = r.optional(tag::context_primitive(2))? {
            idp.only_ca_certs = flag(t)?;
        }
        if r.optional(tag::context_primitive(3))?.is_some() {
            idp.only_some_reasons = true;
        }
        if let Some(t) = r.optional(tag::context_primitive(4))? {
            idp.indirect = flag(t)?;
        }
        if let Some(t) = r.optional(tag::context_primitive(5))? {
            idp.only_attribute_certs = flag(t)?;
        }
        r.finish()?;
        Ok(Some((e.critical, idp)))
    }

    /// Whether `key` verifies the CRL's signature.
    pub fn signed_by(&self, key: &PublicKey) -> bool {
        self.ecdsa_sha256
            && self
                .signature
                .is_some_and(|s| key.verify(self.tbs, &Signature(s)).is_ok())
    }

    /// Whether `signer` signed this CRL as its issuer: the CRL's issuer
    /// name is the certificate's subject, the certificate may sign CRLs,
    /// and its key verifies the signature (RFC 5280 6.3.3 (f), (g), (j)).
    pub fn issued_by(&self, signer: &X509<'_>) -> bool {
        self.issuer == signer.subject.raw
            && matches!(signer.key_usage(), Ok(Some((_, k))) if k & weft_cert::cert::key_usage::CRL_SIGN != 0)
            && signer.key().is_some_and(|k| self.signed_by(&k))
    }
}

impl Revoked<'_> {
    /// The directoryName of a certificateIssuer entry extension, DER, if
    /// this entry has one. `Err` when the extension is malformed or names
    /// no directory.
    pub fn certificate_issuer(&self) -> Result<Option<&[u8]>, DerError> {
        let Some(e) = self
            .extensions
            .iter()
            .find(|e| e.oid == crl_oid::CERTIFICATE_ISSUER)
        else {
            return Ok(None);
        };
        let names = der::single(e.value, tag::SEQUENCE)?;
        let mut r = Reader::new(names.contents);
        while !r.is_empty() {
            let n = r.read()?;
            if n.tag == tag::context_constructed(GENERAL_NAME_DIRECTORY) {
                let name = der::single(n.contents, tag::SEQUENCE)?;
                return Ok(Some(name.raw));
            }
        }
        Err(DerError)
    }
}
