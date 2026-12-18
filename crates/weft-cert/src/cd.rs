//! The Certification Declaration (6.3.1): Certification Elements in TLV,
//! wrapped in a CMS SignedData (RFC 5652).

use weft_crypto::{Drbg, KeyPair, PublicKey, Signature};
use weft_tlv::{Element, Tag, Value, Writer};

use crate::cert::{KEY_ID_LEN, ecdsa_sig_der};
use crate::der::{self, DerError, Reader, tag};
use crate::x509::{ecdsa_sig_raw, oid};

/// id-signedData, 1.2.840.113549.1.7.2.
const SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
/// pkcs7-data, 1.2.840.113549.1.7.1.
const PKCS7_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01];
/// sha256, 2.16.840.1.101.3.4.2.1.
const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

/// The length of certificate_id.
pub const CERTIFICATE_ID_LEN: usize = 19;

/// Why a Certification Declaration was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CdError {
    /// The CMS encoding breaks a rule of 6.3.1.
    Cms(&'static str),
    /// The Certification Elements break their schema.
    Elements(&'static str),
    /// The signature does not verify.
    Signature,
}

impl From<DerError> for CdError {
    fn from(_: DerError) -> Self {
        Self::Cms("DER")
    }
}

/// The certification-elements structure (6.3.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificationElements {
    /// format_version: 1.
    pub format_version: u16,
    /// vendor_id.
    pub vendor_id: u16,
    /// product_id_array: 1 to 100 Product IDs.
    pub product_ids: Vec<u16>,
    /// device_type_id.
    pub device_type_id: u32,
    /// certificate_id: 19 characters.
    pub certificate_id: String,
    /// security_level: reserved, 0 at issuance, ignored on reading.
    pub security_level: u8,
    /// security_information: reserved, 0 at issuance, ignored on reading.
    pub security_information: u16,
    /// version_number.
    pub version_number: u16,
    /// certification_type: 0 test, 1 provisional, 2 official.
    pub certification_type: u8,
    /// dac_origin_vendor_id and dac_origin_product_id, which come together.
    pub dac_origin: Option<(u16, u16)>,
    /// authorized_paa_list: 1 to 10 PAA subject key identifiers.
    pub authorized_paa_list: Option<Vec<[u8; KEY_ID_LEN]>>,
}

fn bad(what: &'static str) -> CdError {
    CdError::Elements(what)
}

impl CertificationElements {
    /// Parses the TLV. Unknown context tags are ignored (6.3.1).
    pub fn decode(tlv: &[u8]) -> Result<Self, CdError> {
        let el = Element::decode(tlv).map_err(|_| bad("TLV"))?;
        let (Tag::Anonymous, Value::Structure(m)) = (el.tag, &el.value) else {
            return Err(bad("outer structure"));
        };
        // tag-order: known tags ascending.
        let mut last = None;
        for e in m {
            let Tag::Context(t) = e.tag else {
                return Err(bad("tag"));
            };
            if t <= 11 {
                if last.is_some_and(|l| t <= l) {
                    return Err(bad("tag order"));
                }
                last = Some(t);
            }
        }
        let get = |t: u8| {
            m.iter()
                .find(|e| e.tag == Tag::Context(t))
                .map(|e| &e.value)
        };
        let uint = |t: u8, max: u64, what| match get(t) {
            Some(Value::Unsigned(v)) if *v <= max => Ok(*v),
            _ => Err(bad(what)),
        };
        let opt_uint = |t: u8, what| match get(t) {
            None => Ok(None),
            Some(Value::Unsigned(v)) if *v <= u64::from(u16::MAX) => Ok(Some(*v as u16)),
            _ => Err(bad(what)),
        };
        let format_version = uint(0, u16::MAX.into(), "format_version")? as u16;
        if format_version != 1 {
            return Err(bad("format_version"));
        }
        let product_ids = match get(2) {
            Some(Value::Array(a)) if (1..=100).contains(&a.len()) => a
                .iter()
                .map(|e| match e.value {
                    Value::Unsigned(v) if v <= u64::from(u16::MAX) => Ok(v as u16),
                    _ => Err(bad("product_id_array")),
                })
                .collect::<Result<_, _>>()?,
            _ => return Err(bad("product_id_array")),
        };
        let certificate_id = match get(4) {
            Some(Value::Utf8(s)) if s.len() == CERTIFICATE_ID_LEN => s.clone(),
            _ => return Err(bad("certificate_id")),
        };
        let dac_origin = match (
            opt_uint(9, "dac_origin_vendor_id")?,
            opt_uint(10, "dac_origin_product_id")?,
        ) {
            (Some(v), Some(p)) => Some((v, p)),
            (None, None) => None,
            // Only together (6.3.1).
            _ => return Err(bad("dac_origin_vendor_id and dac_origin_product_id")),
        };
        let authorized_paa_list = match get(11) {
            None => None,
            Some(Value::Array(a)) if (1..=10).contains(&a.len()) => Some(
                a.iter()
                    .map(|e| match &e.value {
                        Value::Bytes(b) if b.len() == KEY_ID_LEN => {
                            Ok(<[u8; KEY_ID_LEN]>::try_from(&b[..]).expect("checked"))
                        }
                        _ => Err(bad("authorized_paa_list")),
                    })
                    .collect::<Result<_, _>>()?,
            ),
            _ => return Err(bad("authorized_paa_list")),
        };
        Ok(Self {
            format_version,
            vendor_id: uint(1, u16::MAX.into(), "vendor_id")? as u16,
            product_ids,
            device_type_id: uint(3, u32::MAX.into(), "device_type_id")? as u32,
            certificate_id,
            security_level: uint(5, u8::MAX.into(), "security_level")? as u8,
            security_information: uint(6, u16::MAX.into(), "security_information")? as u16,
            version_number: uint(7, u16::MAX.into(), "version_number")? as u16,
            certification_type: uint(8, u8::MAX.into(), "certification_type")? as u8,
            dac_origin,
            authorized_paa_list,
        })
    }

    /// The TLV encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        let go = |w: &mut Writer| -> Result<(), weft_tlv::Error> {
            w.start_structure(Tag::Anonymous)?;
            w.unsigned(Tag::Context(0), self.format_version.into())?;
            w.unsigned(Tag::Context(1), self.vendor_id.into())?;
            w.start_array(Tag::Context(2))?;
            for p in &self.product_ids {
                w.unsigned(Tag::Anonymous, (*p).into())?;
            }
            w.end_container()?;
            w.unsigned(Tag::Context(3), self.device_type_id.into())?;
            w.utf8(Tag::Context(4), &self.certificate_id)?;
            w.unsigned(Tag::Context(5), self.security_level.into())?;
            w.unsigned(Tag::Context(6), self.security_information.into())?;
            w.unsigned(Tag::Context(7), self.version_number.into())?;
            w.unsigned(Tag::Context(8), self.certification_type.into())?;
            if let Some((v, p)) = self.dac_origin {
                w.unsigned(Tag::Context(9), v.into())?;
                w.unsigned(Tag::Context(10), p.into())?;
            }
            if let Some(list) = &self.authorized_paa_list {
                w.start_array(Tag::Context(11))?;
                for k in list {
                    w.bytes(Tag::Anonymous, k)?;
                }
                w.end_container()?;
            }
            w.end_container()
        };
        go(&mut w).expect("well-formed by construction");
        w.finish().expect("closed")
    }
}

/// A parsed Certification Declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificationDeclaration {
    /// The eContent: the TLV that is signed.
    pub content: Vec<u8>,
    /// The decoded Certification Elements.
    pub elements: CertificationElements,
    /// The signer's subject key identifier.
    pub signer_key_id: Vec<u8>,
    /// The signature, r || s.
    pub signature: [u8; 64],
}

fn alg_is(t: der::Tlv<'_>, oid: &[u8]) -> Result<bool, DerError> {
    if t.tag != tag::SEQUENCE {
        return Ok(false);
    }
    let mut r = Reader::new(t.contents);
    let o = r.expect(tag::OID)?.contents;
    // A NULL parameter is tolerated for sha256.
    r.optional(tag::NULL)?;
    r.finish()?;
    Ok(o == oid)
}

impl CertificationDeclaration {
    /// Parses a CMS ContentInfo holding the SignedData of 6.3.1: version 3,
    /// sha256, pkcs7-data content, one SignerInfo identified by subject
    /// key identifier, signed with ecdsa-with-SHA256.
    pub fn parse(cms: &[u8]) -> Result<Self, CdError> {
        let ci = der::single(cms, tag::SEQUENCE)?;
        let mut r = Reader::new(ci.contents);
        if r.expect(tag::OID)?.contents != SIGNED_DATA {
            return Err(CdError::Cms("contentType"));
        }
        let explicit = r.expect(tag::context_constructed(0))?;
        r.finish()?;
        let sd = der::single(explicit.contents, tag::SEQUENCE)?;
        let mut s = Reader::new(sd.contents);
        if s.expect(tag::INTEGER)?.contents != [3] {
            return Err(CdError::Cms("version"));
        }
        let algs = s.expect(tag::SET)?;
        let mut a = Reader::new(algs.contents);
        if !alg_is(a.read()?, SHA256)? || !a.is_empty() {
            return Err(CdError::Cms("digestAlgorithms"));
        }
        let eci = s.expect(tag::SEQUENCE)?;
        let mut e = Reader::new(eci.contents);
        if e.expect(tag::OID)?.contents != PKCS7_DATA {
            return Err(CdError::Cms("eContentType"));
        }
        let ec = e.expect(tag::context_constructed(0))?;
        e.finish()?;
        let content = der::single(ec.contents, tag::OCTET_STRING)?
            .contents
            .to_vec();
        // Certificates and CRLs are not part of the format.
        let infos = s.expect(tag::SET)?;
        s.finish()?;
        let si = der::single(infos.contents, tag::SEQUENCE)?;
        let mut i = Reader::new(si.contents);
        if i.expect(tag::INTEGER)?.contents != [3] {
            return Err(CdError::Cms("SignerInfo version"));
        }
        let signer_key_id = i.expect(tag::context_primitive(0))?.contents.to_vec();
        if !alg_is(i.read()?, SHA256)? {
            return Err(CdError::Cms("SignerInfo digestAlgorithm"));
        }
        if !alg_is(i.read()?, oid::ECDSA_WITH_SHA256)? {
            return Err(CdError::Cms("signatureAlgorithm"));
        }
        let signature = ecdsa_sig_raw(i.expect(tag::OCTET_STRING)?.contents)?;
        i.finish()?;
        let elements = CertificationElements::decode(&content)?;
        Ok(Self {
            content,
            elements,
            signer_key_id,
            signature,
        })
    }

    /// Checks the signature with the signer's public key. Without signed
    /// attributes the signature covers the eContent octets (RFC 5652 5.4).
    pub fn verify(&self, signer: &PublicKey) -> Result<(), CdError> {
        signer
            .verify(&self.content, &Signature(self.signature))
            .map_err(|_| CdError::Signature)
    }

    /// Builds and signs a Certification Declaration, as the Alliance does.
    /// Nodes never generate one (6.3.1); this is for test material.
    pub fn sign(
        elements: &CertificationElements,
        signer_key_id: &[u8],
        key: &KeyPair,
        drbg: &mut Drbg,
    ) -> Vec<u8> {
        let content = elements.encode();
        let sig = key.sign(drbg, &content);
        let sha = der::wrap(tag::SEQUENCE, &der::wrap(tag::OID, SHA256));
        let mut eci = der::wrap(tag::OID, PKCS7_DATA);
        eci.extend(der::wrap(
            tag::context_constructed(0),
            &der::wrap(tag::OCTET_STRING, &content),
        ));
        let mut si = der::wrap(tag::INTEGER, &[3]);
        si.extend(der::wrap(tag::context_primitive(0), signer_key_id));
        si.extend(&sha);
        si.extend(der::wrap(
            tag::SEQUENCE,
            &der::wrap(tag::OID, oid::ECDSA_WITH_SHA256),
        ));
        si.extend(der::wrap(tag::OCTET_STRING, &ecdsa_sig_der(&sig.0)));
        let mut sd = der::wrap(tag::INTEGER, &[3]);
        sd.extend(der::wrap(tag::SET, &sha));
        sd.extend(der::wrap(tag::SEQUENCE, &eci));
        sd.extend(der::wrap(tag::SET, &der::wrap(tag::SEQUENCE, &si)));
        let mut ci = der::wrap(tag::OID, SIGNED_DATA);
        ci.extend(der::wrap(
            tag::context_constructed(0),
            &der::wrap(tag::SEQUENCE, &sd),
        ));
        der::wrap(tag::SEQUENCE, &ci)
    }
}
