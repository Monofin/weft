//! X.509 v3 certificates in DER (RFC 5280), as the Device Attestation PKI
//! uses them (6.2.2): parsing into the parts Matter checks.

use weft_crypto::{GROUP_SIZE_BYTES, PUBLIC_KEY_SIZE_BYTES, PublicKey, Signature};

use crate::der::{self, DerError, Reader, Tlv, tag};
use crate::time::{self, Civil};

/// Encoded OBJECT IDENTIFIER contents Matter names.
pub mod oid {
    /// ecdsa-with-SHA256, 1.2.840.10045.4.3.2.
    pub const ECDSA_WITH_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
    /// id-ecPublicKey, 1.2.840.10045.2.1.
    pub const EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    /// prime256v1, 1.2.840.10045.3.1.7.
    pub const PRIME256V1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
    /// commonName, 2.5.4.3.
    pub const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
    /// matter-oid-vid, 1.3.6.1.4.1.37244.2.1.
    pub const MATTER_VID: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0xA2, 0x7C, 0x02, 0x01];
    /// matter-oid-pid, 1.3.6.1.4.1.37244.2.2.
    pub const MATTER_PID: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0xA2, 0x7C, 0x02, 0x02];
    /// basicConstraints, 2.5.29.19.
    pub const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
    /// keyUsage, 2.5.29.15.
    pub const KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
    /// extKeyUsage, 2.5.29.37.
    pub const EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x25];
    /// subjectKeyIdentifier, 2.5.29.14.
    pub const SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1D, 0x0E];
    /// authorityKeyIdentifier, 2.5.29.35.
    pub const AUTHORITY_KEY_ID: &[u8] = &[0x55, 0x1D, 0x23];
}

/// One AttributeTypeAndValue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Atv<'a> {
    /// The type's OID contents.
    pub oid: &'a [u8],
    /// The value's universal tag.
    pub tag: u8,
    /// The value's contents.
    pub value: &'a [u8],
}

/// A Name: the raw DER and its RDNs in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Name<'a> {
    /// The whole Name element.
    pub raw: &'a [u8],
    /// Each RDN's attributes.
    pub rdns: Vec<Vec<Atv<'a>>>,
}

impl<'a> Name<'a> {
    fn parse(t: Tlv<'a>) -> Result<Self, DerError> {
        if t.tag != tag::SEQUENCE {
            return Err(DerError);
        }
        let mut rdns = Vec::new();
        let mut r = Reader::new(t.contents);
        while !r.is_empty() {
            let set = r.expect(tag::SET)?;
            let mut s = Reader::new(set.contents);
            let mut atvs = Vec::new();
            while !s.is_empty() {
                let seq = s.expect(tag::SEQUENCE)?;
                let mut a = Reader::new(seq.contents);
                let oid = a.expect(tag::OID)?.contents;
                let v = a.read()?;
                a.finish()?;
                atvs.push(Atv {
                    oid,
                    tag: v.tag,
                    value: v.contents,
                });
            }
            if atvs.is_empty() {
                return Err(DerError);
            }
            rdns.push(atvs);
        }
        Ok(Self { raw: t.raw, rdns })
    }

    /// Every attribute, in order.
    pub fn attributes(&self) -> impl Iterator<Item = &Atv<'a>> {
        self.rdns.iter().flatten()
    }
}

/// One extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ext<'a> {
    /// The extnID's OID contents.
    pub oid: &'a [u8],
    /// critical.
    pub critical: bool,
    /// The extnValue's contents.
    pub value: &'a [u8],
}

/// A parsed X.509 v3 certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct X509<'a> {
    /// The whole certificate.
    pub raw: &'a [u8],
    /// The tbsCertificate element, as signed.
    pub tbs: &'a [u8],
    /// The version field's value: 2 for v3.
    pub version: u8,
    /// The serialNumber INTEGER contents.
    pub serial: &'a [u8],
    /// Whether the tbsCertificate and certificate signature algorithms are
    /// both ecdsa-with-SHA256 without parameters.
    pub ecdsa_sha256: bool,
    /// issuer.
    pub issuer: Name<'a>,
    /// notBefore.
    pub not_before: Civil,
    /// notAfter; `None` for 99991231235959Z.
    pub not_after: Option<Civil>,
    /// subject.
    pub subject: Name<'a>,
    /// Whether the key is id-ecPublicKey on prime256v1.
    pub p256: bool,
    /// subjectPublicKey: an uncompressed point, when `p256`.
    pub public_key: Option<[u8; PUBLIC_KEY_SIZE_BYTES]>,
    /// extensions, in order.
    pub extensions: Vec<Ext<'a>>,
    /// signatureValue as r || s.
    pub signature: [u8; 2 * GROUP_SIZE_BYTES],
}

/// Parses an ECDSA-Sig-Value into r || s.
pub fn ecdsa_sig_raw(der_sig: &[u8]) -> Result<[u8; 2 * GROUP_SIZE_BYTES], DerError> {
    let seq = der::single(der_sig, tag::SEQUENCE)?;
    let mut r = Reader::new(seq.contents);
    let mut out = [0u8; 2 * GROUP_SIZE_BYTES];
    for half in 0..2 {
        let i = r.expect(tag::INTEGER)?.contents;
        let minimal = match i {
            [] => false,
            [0, b, ..] => b & 0x80 != 0,
            [b, ..] => b & 0x80 == 0,
        };
        let m = if i[0] == 0 { &i[1..] } else { i };
        if !minimal || m.len() > GROUP_SIZE_BYTES {
            return Err(DerError);
        }
        let end = (half + 1) * GROUP_SIZE_BYTES;
        out[end - m.len()..end].copy_from_slice(m);
    }
    r.finish()?;
    Ok(out)
}

fn is_sig_alg(t: Tlv<'_>) -> bool {
    t.tag == tag::SEQUENCE
        && der::single(t.contents, tag::OID).is_ok_and(|o| o.contents == oid::ECDSA_WITH_SHA256)
}

impl<'a> X509<'a> {
    /// Parses a DER certificate.
    pub fn parse(raw: &'a [u8]) -> Result<Self, DerError> {
        let cert = der::single(raw, tag::SEQUENCE)?;
        let mut c = Reader::new(cert.contents);
        let tbs = c.expect(tag::SEQUENCE)?;
        let outer_alg = c.expect(tag::SEQUENCE)?;
        let sig_bits = c.expect(tag::BIT_STRING)?.contents;
        c.finish()?;
        if sig_bits.first() != Some(&0) {
            return Err(DerError);
        }
        let signature = ecdsa_sig_raw(&sig_bits[1..])?;

        let mut t = Reader::new(tbs.contents);
        let version = match t.optional(tag::context_constructed(0))? {
            Some(v) => match der::single(v.contents, tag::INTEGER)?.contents {
                [n] => *n,
                _ => return Err(DerError),
            },
            None => 0,
        };
        let serial = t.expect(tag::INTEGER)?.contents;
        let inner_alg = t.expect(tag::SEQUENCE)?;
        let issuer = Name::parse(t.read()?)?;
        let validity = t.expect(tag::SEQUENCE)?;
        let mut v = Reader::new(validity.contents);
        let not_before = time::parse(&v.read()?)?.ok_or(DerError)?;
        let not_after = time::parse(&v.read()?)?;
        v.finish()?;
        let subject = Name::parse(t.read()?)?;
        let spki = t.expect(tag::SEQUENCE)?;
        let mut s = Reader::new(spki.contents);
        let alg = s.expect(tag::SEQUENCE)?;
        let key_bits = s.expect(tag::BIT_STRING)?.contents;
        s.finish()?;
        let mut a = Reader::new(alg.contents);
        let p256 = a.expect(tag::OID)?.contents == oid::EC_PUBLIC_KEY
            && a.optional(tag::OID)?
                .is_some_and(|o| o.contents == oid::PRIME256V1)
            && a.finish().is_ok();
        let public_key = match key_bits {
            [0, rest @ ..] if p256 && rest.len() == PUBLIC_KEY_SIZE_BYTES => {
                Some(<[u8; PUBLIC_KEY_SIZE_BYTES]>::try_from(rest).expect("length checked"))
            }
            _ => None,
        };
        // issuerUniqueID [1] and subjectUniqueID [2] are not used by
        // Matter certificates; tolerate and skip them.
        t.optional(tag::context_primitive(1))?;
        t.optional(tag::context_primitive(2))?;
        let mut extensions = Vec::new();
        if let Some(e) = t.optional(tag::context_constructed(3))? {
            let list = der::single(e.contents, tag::SEQUENCE)?;
            let mut l = Reader::new(list.contents);
            while !l.is_empty() {
                let ext = l.expect(tag::SEQUENCE)?;
                let mut x = Reader::new(ext.contents);
                let oid = x.expect(tag::OID)?.contents;
                let critical = match x.optional(tag::BOOLEAN)? {
                    Some(b) if b.contents == [0xFF] => true,
                    Some(_) => return Err(DerError),
                    None => false,
                };
                let value = x.expect(tag::OCTET_STRING)?.contents;
                x.finish()?;
                extensions.push(Ext {
                    oid,
                    critical,
                    value,
                });
            }
        }
        t.finish()?;
        Ok(Self {
            raw,
            tbs: tbs.raw,
            version,
            serial,
            ecdsa_sha256: is_sig_alg(inner_alg) && is_sig_alg(outer_alg),
            issuer,
            not_before,
            not_after,
            subject,
            p256,
            public_key,
            extensions,
            signature,
        })
    }

    /// The extension with `oid`. Repeats are refused by [`X509::check_extensions`].
    pub fn extension(&self, oid: &[u8]) -> Option<&Ext<'a>> {
        self.extensions.iter().find(|e| e.oid == oid)
    }

    /// No extension appears twice (RFC 5280 4.2), and every critical
    /// extension is one Weft understands (RFC 5280 4.2).
    pub fn check_extensions(&self) -> Result<(), DerError> {
        for (i, e) in self.extensions.iter().enumerate() {
            if self.extensions[..i].iter().any(|p| p.oid == e.oid) {
                return Err(DerError);
            }
            let known = [
                oid::BASIC_CONSTRAINTS,
                oid::KEY_USAGE,
                oid::EXT_KEY_USAGE,
                oid::SUBJECT_KEY_ID,
                oid::AUTHORITY_KEY_ID,
            ];
            if e.critical && !known.contains(&e.oid) {
                return Err(DerError);
            }
        }
        Ok(())
    }

    /// basicConstraints: (critical, cA, pathLenConstraint).
    pub fn basic_constraints(&self) -> Result<Option<(bool, bool, Option<u64>)>, DerError> {
        let Some(e) = self.extension(oid::BASIC_CONSTRAINTS) else {
            return Ok(None);
        };
        let seq = der::single(e.value, tag::SEQUENCE)?;
        let mut r = Reader::new(seq.contents);
        let ca = match r.optional(tag::BOOLEAN)? {
            Some(b) if b.contents == [0xFF] => true,
            Some(_) => return Err(DerError),
            None => false,
        };
        let path = match r.optional(tag::INTEGER)? {
            Some(i) => match i.contents {
                [n] if n & 0x80 == 0 => Some(u64::from(*n)),
                [0, n] if n & 0x80 != 0 => Some(u64::from(*n)),
                _ => return Err(DerError),
            },
            None => None,
        };
        r.finish()?;
        Ok(Some((e.critical, ca, path)))
    }

    /// keyUsage: (critical, flags as in 6.5.11.2).
    pub fn key_usage(&self) -> Result<Option<(bool, u16)>, DerError> {
        let Some(e) = self.extension(oid::KEY_USAGE) else {
            return Ok(None);
        };
        let bits = der::single(e.value, tag::BIT_STRING)?.contents;
        let (&unused, bytes) = bits.split_first().ok_or(DerError)?;
        if unused > 7 || bytes.is_empty() || bytes.len() > 2 {
            return Err(DerError);
        }
        let mut flags = 0u16;
        for (i, b) in bytes.iter().enumerate() {
            for k in 0..8 {
                if b & (0x80 >> k) != 0 {
                    flags |= 1 << (i * 8 + k);
                }
            }
        }
        Ok(Some((e.critical, flags)))
    }

    /// subjectKeyIdentifier.
    pub fn subject_key_id(&self) -> Result<Option<&'a [u8]>, DerError> {
        self.extension(oid::SUBJECT_KEY_ID)
            .map(|e| der::single(e.value, tag::OCTET_STRING).map(|t| t.contents))
            .transpose()
    }

    /// The keyIdentifier of authorityKeyIdentifier.
    pub fn authority_key_id(&self) -> Result<Option<&'a [u8]>, DerError> {
        let Some(e) = self.extension(oid::AUTHORITY_KEY_ID) else {
            return Ok(None);
        };
        let seq = der::single(e.value, tag::SEQUENCE)?;
        let mut r = Reader::new(seq.contents);
        let id = r.optional(tag::context_primitive(0))?.map(|t| t.contents);
        Ok(id)
    }

    /// The subject public key.
    pub fn key(&self) -> Option<PublicKey> {
        self.public_key.and_then(|k| PublicKey::from_sec1(&k).ok())
    }

    /// Whether `issuer_key` signed the tbsCertificate.
    pub fn signed_by(&self, issuer_key: &PublicKey) -> bool {
        issuer_key
            .verify(self.tbs, &Signature(self.signature))
            .is_ok()
    }

    /// Whether `at` lies within the validity period.
    pub fn valid_at(&self, at: &Civil) -> bool {
        *at >= self.not_before && self.not_after.is_none_or(|n| *at <= n)
    }
}
