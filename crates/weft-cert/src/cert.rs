//! The Matter certificate (6.5): its TLV form, its rules, and the X.509
//! certificate it stands for.

use sha1::{Digest, Sha1};
use weft_crypto::{Drbg, GROUP_SIZE_BYTES, KeyPair, PUBLIC_KEY_SIZE_BYTES, PublicKey, Signature};
use weft_tlv::{Element, Tag, Value, Writer};

use crate::CertError;
use crate::der::{self, tag};
use crate::dn::{self, Dn};
use crate::time;

/// The most octets of a serial number (6.5.4).
pub const MAX_SERIAL_LEN: usize = 20;
/// The most octets of a certificate in Matter TLV form (6.1.3).
pub const MAX_TLV_CERT_LEN: usize = 400;
/// The most octets of a certificate in X.509 DER form (6.1.3).
pub const MAX_DER_CERT_LEN: usize = 600;
/// The length of a key identifier (6.1.2).
pub const KEY_ID_LEN: usize = 20;

/// Key usage flags (6.5.11.2).
pub mod key_usage {
    /// digitalSignature.
    pub const DIGITAL_SIGNATURE: u16 = 0x0001;
    /// nonRepudiation.
    pub const NON_REPUDIATION: u16 = 0x0002;
    /// keyEncipherment.
    pub const KEY_ENCIPHERMENT: u16 = 0x0004;
    /// dataEncipherment.
    pub const DATA_ENCIPHERMENT: u16 = 0x0008;
    /// keyAgreement.
    pub const KEY_AGREEMENT: u16 = 0x0010;
    /// keyCertSign.
    pub const KEY_CERT_SIGN: u16 = 0x0020;
    /// CRLSign.
    pub const CRL_SIGN: u16 = 0x0040;
    /// encipherOnly.
    pub const ENCIPHER_ONLY: u16 = 0x0080;
    /// decipherOnly.
    pub const DECIPHER_ONLY: u16 = 0x0100;
    /// Every defined flag.
    pub const ALL: u16 = 0x01FF;
}

/// Key purpose identifiers (Table 93).
pub mod key_purpose {
    /// serverAuth.
    pub const SERVER_AUTH: u8 = 1;
    /// clientAuth.
    pub const CLIENT_AUTH: u8 = 2;
    /// codeSigning.
    pub const CODE_SIGNING: u8 = 3;
    /// emailProtection.
    pub const EMAIL_PROTECTION: u8 = 4;
    /// timeStamping.
    pub const TIME_STAMPING: u8 = 5;
    /// OCSPSigning.
    pub const OCSP_SIGNING: u8 = 6;
    /// The last arc under id-kp (1.3.6.1.5.5.7.3) of each value.
    pub(crate) const ARCS: [u64; 6] = [1, 2, 3, 4, 8, 9];
}

/// A certificate extension (6.5.11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Extension {
    /// Basic constraints; critical.
    BasicConstraints {
        /// is-ca.
        is_ca: bool,
        /// path-len-constraint.
        path_len: Option<u8>,
    },
    /// Key usage flags; critical.
    KeyUsage(u16),
    /// Key purposes, in order; critical.
    ExtendedKeyUsage(Vec<u8>),
    /// Subject key identifier; not critical.
    SubjectKeyId([u8; KEY_ID_LEN]),
    /// Authority key identifier; not critical.
    AuthorityKeyId([u8; KEY_ID_LEN]),
    /// Any other extension, as its exact DER Extension encoding.
    Future(Vec<u8>),
}

impl Extension {
    fn tag(&self) -> u8 {
        match self {
            Self::BasicConstraints { .. } => 1,
            Self::KeyUsage(_) => 2,
            Self::ExtendedKeyUsage(_) => 3,
            Self::SubjectKeyId(_) => 4,
            Self::AuthorityKeyId(_) => 5,
            Self::Future(_) => 6,
        }
    }

    fn from_element(el: &Element) -> Result<Self, CertError> {
        let bad = CertError::Invalid;
        let key_id = |v: &Value| match v {
            Value::Bytes(b) if b.len() == KEY_ID_LEN => {
                Ok(<[u8; KEY_ID_LEN]>::try_from(&b[..]).expect("checked"))
            }
            _ => Err(bad("key identifier")),
        };
        Ok(match (el.tag, &el.value) {
            (Tag::Context(1), Value::Structure(m)) => {
                let (is_ca, path_len) = match &m[..] {
                    [
                        Element {
                            tag: Tag::Context(1),
                            value: Value::Bool(ca),
                        },
                    ] => (*ca, None),
                    [
                        Element {
                            tag: Tag::Context(1),
                            value: Value::Bool(ca),
                        },
                        Element {
                            tag: Tag::Context(2),
                            value: Value::Unsigned(n),
                        },
                    ] => (
                        *ca,
                        Some(u8::try_from(*n).map_err(|_| bad("path-len-constraint"))?),
                    ),
                    _ => return Err(bad("basic-constraints")),
                };
                if path_len.is_some() && !is_ca {
                    return Err(bad("path-len-constraint without is-ca"));
                }
                Self::BasicConstraints { is_ca, path_len }
            }
            (Tag::Context(2), Value::Unsigned(v)) => {
                let v = u16::try_from(*v).map_err(|_| bad("key-usage range"))?;
                if v == 0 || v & !key_usage::ALL != 0 {
                    return Err(bad("key-usage flags"));
                }
                Self::KeyUsage(v)
            }
            (Tag::Context(3), Value::Array(a)) if !a.is_empty() => Self::ExtendedKeyUsage(
                a.iter()
                    .map(|e| match e.value {
                        Value::Unsigned(v @ 1..=6) => Ok(v as u8),
                        _ => Err(bad("key-purpose-id")),
                    })
                    .collect::<Result<_, _>>()?,
            ),
            (Tag::Context(4), v) => Self::SubjectKeyId(key_id(v)?),
            (Tag::Context(5), v) => Self::AuthorityKeyId(key_id(v)?),
            (Tag::Context(6), Value::Bytes(b)) => {
                // An exact copy of a DER Extension. Weft understands no
                // future extension, so a critical one invalidates the
                // certificate (6.5.11.6).
                let ext = der::single(b, tag::SEQUENCE).map_err(|_| bad("future-extension"))?;
                let mut r = der::Reader::new(ext.contents);
                r.expect(tag::OID).map_err(|_| bad("future-extension"))?;
                let critical = r
                    .optional(tag::BOOLEAN)
                    .map_err(|_| bad("future-extension"))?;
                r.expect(tag::OCTET_STRING)
                    .map_err(|_| bad("future-extension"))?;
                r.finish().map_err(|_| bad("future-extension"))?;
                match critical.map(|c| c.contents) {
                    None => {}
                    Some([0xFF]) => return Err(CertError::UnsupportedCriticalExtension),
                    // DER leaves out a FALSE default.
                    Some(_) => return Err(bad("future-extension critical flag")),
                }
                Self::Future(b.clone())
            }
            _ => return Err(bad("extension")),
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        let t = Tag::Context(self.tag());
        match self {
            Self::BasicConstraints { is_ca, path_len } => {
                w.start_structure(t)?;
                w.bool(Tag::Context(1), *is_ca)?;
                if let Some(n) = path_len {
                    w.unsigned(Tag::Context(2), u64::from(*n))?;
                }
                w.end_container()
            }
            Self::KeyUsage(v) => w.unsigned(t, u64::from(*v)),
            Self::ExtendedKeyUsage(p) => {
                w.start_array(t)?;
                for v in p {
                    w.unsigned(Tag::Anonymous, u64::from(*v))?;
                }
                w.end_container()
            }
            Self::SubjectKeyId(k) | Self::AuthorityKeyId(k) => w.bytes(t, k),
            Self::Future(b) => w.bytes(t, b),
        }
    }

    /// The X.509 Extension. Basic constraints, key usage and extended key
    /// usage are marked critical, the key identifiers not (6.5.11.1 to
    /// 6.5.11.5).
    fn to_der(&self) -> Vec<u8> {
        let ce = |n: u64| der::oid_contents(&[2, 5, 29, n]);
        let (oid, critical, value) = match self {
            Self::Future(b) => return b.clone(),
            Self::BasicConstraints { is_ca, path_len } => {
                let mut v = Vec::new();
                if *is_ca {
                    der::element(&mut v, tag::BOOLEAN, &[0xFF]);
                }
                if let Some(n) = path_len {
                    der::element(&mut v, tag::INTEGER, &der::unsigned_integer_contents(&[*n]));
                }
                (ce(19), true, der::wrap(tag::SEQUENCE, &v))
            }
            Self::KeyUsage(flags) => {
                // NamedBitList: bit n of the flags is bit n of the BIT
                // STRING, trailing zero bits dropped (X.690 11.2.2).
                let high = 15 - flags.leading_zeros() as usize;
                let mut bits = vec![0u8; high / 8 + 1];
                for i in 0..=high {
                    if flags & (1 << i) != 0 {
                        bits[i / 8] |= 0x80 >> (i % 8);
                    }
                }
                let mut c = vec![(7 - high % 8) as u8];
                c.extend_from_slice(&bits);
                (ce(15), true, der::wrap(tag::BIT_STRING, &c))
            }
            Self::ExtendedKeyUsage(p) => {
                let v: Vec<u8> = p
                    .iter()
                    .flat_map(|k| {
                        let arc = key_purpose::ARCS[usize::from(*k) - 1];
                        der::wrap(tag::OID, &der::oid_contents(&[1, 3, 6, 1, 5, 5, 7, 3, arc]))
                    })
                    .collect();
                (ce(37), true, der::wrap(tag::SEQUENCE, &v))
            }
            Self::SubjectKeyId(k) => (ce(14), false, der::wrap(tag::OCTET_STRING, k)),
            Self::AuthorityKeyId(k) => (
                ce(35),
                false,
                der::wrap(tag::SEQUENCE, &der::wrap(tag::context_primitive(0), k)),
            ),
        };
        let mut e = der::wrap(tag::OID, &oid);
        if critical {
            der::element(&mut e, tag::BOOLEAN, &[0xFF]);
        }
        der::element(&mut e, tag::OCTET_STRING, &value);
        der::wrap(tag::SEQUENCE, &e)
    }
}

/// The kinds of Matter certificate (Table 89).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertType {
    /// Node Operational Certificate.
    Noc,
    /// Intermediate CA Certificate.
    Icac,
    /// Root CA Certificate.
    Rcac,
    /// Vendor Verification Signer Certificate.
    Vvsc,
    /// Firmware signing certificate.
    FirmwareSigning,
}

/// A Matter certificate, checked against every rule of 6.5.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatterCert {
    /// serial-num: the contents of the X.509 serialNumber INTEGER.
    pub serial: Vec<u8>,
    /// issuer.
    pub issuer: Dn,
    /// not-before, epoch-s.
    pub not_before: u32,
    /// not-after, epoch-s; 0 for no expiry.
    pub not_after: u32,
    /// subject.
    pub subject: Dn,
    /// ec-pub-key: an uncompressed P-256 point.
    pub public_key: [u8; PUBLIC_KEY_SIZE_BYTES],
    /// extensions, in order.
    pub extensions: Vec<Extension>,
    /// signature: r || s.
    pub signature: [u8; 2 * GROUP_SIZE_BYTES],
}

fn bad(what: &'static str) -> CertError {
    CertError::Invalid(what)
}

/// The DER signature value (ECDSA-Sig-Value) of a raw r || s signature.
pub fn ecdsa_sig_der(sig: &[u8; 2 * GROUP_SIZE_BYTES]) -> Vec<u8> {
    let mut v = Vec::new();
    der::element(
        &mut v,
        tag::INTEGER,
        &der::unsigned_integer_contents(&sig[..GROUP_SIZE_BYTES]),
    );
    der::element(
        &mut v,
        tag::INTEGER,
        &der::unsigned_integer_contents(&sig[GROUP_SIZE_BYTES..]),
    );
    der::wrap(tag::SEQUENCE, &v)
}

/// SHA-1 of a public key: the key identifier of method (1) of RFC 5280
/// 4.2.1.2 (6.5.11.4, 6.5.11.5).
pub fn key_identifier(public_key: &[u8]) -> [u8; KEY_ID_LEN] {
    Sha1::digest(public_key).into()
}

impl MatterCert {
    /// Parses and checks a Matter certificate (6.5, 6.5.14): elements in
    /// order and of the right types and lengths, defined OID values only,
    /// the DN and extension rules of its type (6.5.6.3, 6.5.12), and the
    /// size limits of 6.1.3.
    pub fn decode(tlv: &[u8]) -> Result<Self, CertError> {
        if tlv.len() > MAX_TLV_CERT_LEN {
            return Err(CertError::TooLarge);
        }
        let el = Element::decode(tlv).map_err(|_| bad("TLV"))?;
        let (Tag::Anonymous, Value::Structure(m)) = (el.tag, &el.value) else {
            return Err(bad("outer structure"));
        };
        if m.len() != 11
            || m.iter()
                .enumerate()
                .any(|(i, e)| e.tag != Tag::Context(i as u8 + 1))
        {
            return Err(bad("elements or their order"));
        }
        let uint = |i: usize| match m[i].value {
            Value::Unsigned(v) => Ok(v),
            _ => Err(bad("integer field")),
        };
        let serial = match &m[0].value {
            // An empty serial number has no X.509 INTEGER form.
            Value::Bytes(b) if (1..=MAX_SERIAL_LEN).contains(&b.len()) => b.clone(),
            _ => return Err(bad("serial-num")),
        };
        if uint(1)? != 1 {
            return Err(bad("sig-algo"));
        }
        let list = |i: usize| match &m[i].value {
            Value::List(l) => Dn::from_elements(l),
            _ => Err(bad("DN list")),
        };
        let issuer = list(2)?;
        let not_before = u32::try_from(uint(3)?).map_err(|_| bad("not-before"))?;
        let not_after = u32::try_from(uint(4)?).map_err(|_| bad("not-after"))?;
        let subject = list(5)?;
        if uint(6)? != 1 {
            return Err(bad("pub-key-algo"));
        }
        if uint(7)? != 1 {
            return Err(bad("ec-curve-id"));
        }
        let public_key = match &m[8].value {
            Value::Bytes(b) if b.len() == PUBLIC_KEY_SIZE_BYTES && b[0] == 0x04 => {
                PublicKey::from_sec1(b).map_err(|_| bad("ec-pub-key"))?;
                <[u8; PUBLIC_KEY_SIZE_BYTES]>::try_from(&b[..]).expect("checked")
            }
            _ => return Err(bad("ec-pub-key")),
        };
        let extensions = match &m[9].value {
            Value::List(l) if !l.is_empty() => l
                .iter()
                .map(Extension::from_element)
                .collect::<Result<Vec<_>, _>>()?,
            _ => return Err(bad("extensions")),
        };
        for t in 1..=5 {
            if extensions.iter().filter(|e| e.tag() == t).count() > 1 {
                return Err(bad("repeated extension"));
            }
        }
        let signature = match &m[10].value {
            Value::Bytes(b) if b.len() == 2 * GROUP_SIZE_BYTES => {
                <[u8; 2 * GROUP_SIZE_BYTES]>::try_from(&b[..]).expect("checked")
            }
            _ => return Err(bad("signature")),
        };
        let cert = Self {
            serial,
            issuer,
            not_before,
            not_after,
            subject,
            public_key,
            extensions,
            signature,
        };
        cert.check_profile()?;
        if cert.to_x509().len() > MAX_DER_CERT_LEN {
            return Err(CertError::TooLarge);
        }
        Ok(cert)
    }

    /// The TLV encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        let go = |w: &mut Writer| -> Result<(), weft_tlv::Error> {
            w.start_structure(Tag::Anonymous)?;
            w.bytes(Tag::Context(1), &self.serial)?;
            w.unsigned(Tag::Context(2), 1)?;
            self.issuer.write(w, Tag::Context(3))?;
            w.unsigned(Tag::Context(4), u64::from(self.not_before))?;
            w.unsigned(Tag::Context(5), u64::from(self.not_after))?;
            self.subject.write(w, Tag::Context(6))?;
            w.unsigned(Tag::Context(7), 1)?;
            w.unsigned(Tag::Context(8), 1)?;
            w.bytes(Tag::Context(9), &self.public_key)?;
            w.start_list(Tag::Context(10))?;
            for e in &self.extensions {
                e.write(w)?;
            }
            w.end_container()?;
            w.bytes(Tag::Context(11), &self.signature)?;
            w.end_container()
        };
        go(&mut w).expect("well-formed by construction");
        w.finish().expect("closed")
    }

    /// The type, from the Matter-specific attributes of the subject
    /// (Table 89). Exactly one identifying attribute is allowed.
    pub fn cert_type(&self) -> Result<CertType, CertError> {
        let s = &self.subject;
        let present: Vec<CertType> = [
            (dn::NODE_ID, CertType::Noc),
            (dn::ICAC_ID, CertType::Icac),
            (dn::RCAC_ID, CertType::Rcac),
            (dn::VVS_ID, CertType::Vvsc),
            (dn::FIRMWARE_SIGNING_ID, CertType::FirmwareSigning),
        ]
        .into_iter()
        .filter(|(t, _)| s.count(*t) > 0)
        .map(|(_, c)| c)
        .collect();
        match present[..] {
            [t] => Ok(t),
            [] => Err(bad("subject has no Matter certificate type")),
            _ => Err(bad("subject has contradicting Matter certificate types")),
        }
    }

    /// Basic constraints, if present.
    pub fn basic_constraints(&self) -> Option<(bool, Option<u8>)> {
        self.extensions.iter().find_map(|e| match e {
            Extension::BasicConstraints { is_ca, path_len } => Some((*is_ca, *path_len)),
            _ => None,
        })
    }

    /// Key usage flags, if present.
    pub fn key_usage(&self) -> Option<u16> {
        self.extensions.iter().find_map(|e| match e {
            Extension::KeyUsage(v) => Some(*v),
            _ => None,
        })
    }

    /// Extended key usage, if present.
    pub fn extended_key_usage(&self) -> Option<&[u8]> {
        self.extensions.iter().find_map(|e| match e {
            Extension::ExtendedKeyUsage(v) => Some(&v[..]),
            _ => None,
        })
    }

    /// Subject key identifier, if present.
    pub fn subject_key_id(&self) -> Option<&[u8; KEY_ID_LEN]> {
        self.extensions.iter().find_map(|e| match e {
            Extension::SubjectKeyId(v) => Some(v),
            _ => None,
        })
    }

    /// Authority key identifier, if present.
    pub fn authority_key_id(&self) -> Option<&[u8; KEY_ID_LEN]> {
        self.extensions.iter().find_map(|e| match e {
            Extension::AuthorityKeyId(v) => Some(v),
            _ => None,
        })
    }

    /// The subject public key.
    pub fn public_key(&self) -> PublicKey {
        PublicKey::from_sec1(&self.public_key).expect("checked on decode")
    }

    /// The DN rules of 6.5.6.3 and 6.1.1 and the extension rules of 6.5.12
    /// for the certificate's type.
    fn check_profile(&self) -> Result<(), CertError> {
        let t = self.cert_type()?;
        let s = &self.subject;
        let n = |tag| s.count(tag);
        let fabric_ok = s.all(dn::FABRIC_ID).all(|a| a.id() != Some(0));
        let dn_ok = match t {
            CertType::Noc => {
                let node_ok = s.node_id().is_some_and(weft_crypto_ids::is_operational);
                let cats = s.cats();
                let mut ids: Vec<u16> = cats.iter().map(|c| (c >> 16) as u16).collect();
                ids.sort_unstable();
                ids.dedup();
                n(dn::NODE_ID) == 1
                    && node_ok
                    && n(dn::FABRIC_ID) == 1
                    && fabric_ok
                    && n(dn::ICAC_ID) == 0
                    && n(dn::RCAC_ID) == 0
                    && n(dn::VVS_ID) == 0
                    && cats.len() <= 3
                    && ids.len() == cats.len()
                    && cats.iter().all(|c| c & 0xFFFF != 0)
            }
            CertType::Icac => {
                n(dn::NODE_ID) == 0
                    && n(dn::FABRIC_ID) <= 1
                    && fabric_ok
                    && n(dn::ICAC_ID) == 1
                    && n(dn::RCAC_ID) == 0
                    && n(dn::NOC_CAT) == 0
                    && n(dn::VVS_ID) == 0
            }
            CertType::Rcac => {
                n(dn::NODE_ID) == 0
                    && n(dn::FABRIC_ID) <= 1
                    && fabric_ok
                    && n(dn::ICAC_ID) == 0
                    && n(dn::RCAC_ID) == 1
                    && n(dn::NOC_CAT) == 0
                    && n(dn::VVS_ID) == 0
            }
            CertType::Vvsc => {
                n(dn::VVS_ID) == 1
                    && n(dn::NODE_ID) == 0
                    && n(dn::FABRIC_ID) == 0
                    && n(dn::NOC_CAT) == 0
            }
            CertType::FirmwareSigning => n(dn::FIRMWARE_SIGNING_ID) == 1,
        };
        if !dn_ok {
            return Err(bad("subject DN rules"));
        }
        use key_usage::*;
        let bc = self.basic_constraints();
        let ku = self.key_usage();
        let eku = self.extended_key_usage();
        let mut eku_sorted = eku.map(<[u8]>::to_vec);
        if let Some(v) = &mut eku_sorted {
            v.sort_unstable();
        }
        let ids = self.subject_key_id().is_some() && self.authority_key_id().is_some();
        let leaf = matches!(bc, Some((false, _))) && ku == Some(DIGITAL_SIGNATURE);
        let ext_ok = match t {
            CertType::Noc => {
                leaf && eku.is_some_and(|e| e.len() == 2)
                    && eku_sorted.as_deref()
                        == Some(&[key_purpose::SERVER_AUTH, key_purpose::CLIENT_AUTH][..])
                    && ids
            }
            CertType::Icac | CertType::Rcac => {
                let ku_ok = ku.is_some_and(|k| {
                    k & (KEY_CERT_SIGN | CRL_SIGN) == KEY_CERT_SIGN | CRL_SIGN
                        && k & !(KEY_CERT_SIGN | CRL_SIGN | DIGITAL_SIGNATURE) == 0
                });
                let root_ok =
                    t != CertType::Rcac || self.subject_key_id() == self.authority_key_id();
                matches!(bc, Some((true, _))) && ku_ok && eku.is_none() && ids && root_ok
            }
            CertType::Vvsc => leaf && ids,
            CertType::FirmwareSigning => {
                leaf && eku == Some(&[key_purpose::CODE_SIGNING][..]) && ids
            }
        };
        if !ext_ok {
            return Err(bad("extension rules"));
        }
        Ok(())
    }

    /// The X.509 tbsCertificate (6.5.2): the signed part.
    pub fn tbs_der(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(400);
        // version [0] EXPLICIT v3 (6.5.3)
        der::element(
            &mut v,
            tag::context_constructed(0),
            &der::wrap(tag::INTEGER, &[2]),
        );
        der::element(&mut v, tag::INTEGER, &self.serial);
        v.extend_from_slice(&sig_alg_der());
        v.extend_from_slice(&self.issuer.to_der());
        let mut validity = time::to_der(self.not_before, false);
        validity.extend_from_slice(&time::to_der(self.not_after, true));
        der::element(&mut v, tag::SEQUENCE, &validity);
        v.extend_from_slice(&self.subject.to_der());
        v.extend_from_slice(&spki_der(&self.public_key));
        let exts: Vec<u8> = self.extensions.iter().flat_map(Extension::to_der).collect();
        der::element(
            &mut v,
            tag::context_constructed(3),
            &der::wrap(tag::SEQUENCE, &exts),
        );
        der::wrap(tag::SEQUENCE, &v)
    }

    /// The whole X.509 certificate in DER.
    pub fn to_x509(&self) -> Vec<u8> {
        let mut v = self.tbs_der();
        v.extend_from_slice(&sig_alg_der());
        let mut bits = vec![0u8];
        bits.extend_from_slice(&ecdsa_sig_der(&self.signature));
        der::element(&mut v, tag::BIT_STRING, &bits);
        der::wrap(tag::SEQUENCE, &v)
    }

    /// Signs the certificate with the issuer's key, as a CA does (6.4.5):
    /// the signature covers the X.509 tbsCertificate.
    pub fn sign(&mut self, issuer: &KeyPair, drbg: &mut Drbg) {
        self.signature = issuer.sign(drbg, &self.tbs_der()).0;
    }

    /// Checks the signature against `issuer_key` over the X.509
    /// tbsCertificate (6.4.5, 6.5.2).
    pub fn verify_signed_by(&self, issuer_key: &PublicKey) -> Result<(), CertError> {
        issuer_key
            .verify(&self.tbs_der(), &Signature(self.signature))
            .map_err(|_| CertError::BadSignature)
    }
}

/// AlgorithmIdentifier ecdsa-with-SHA256, without parameters (Table 86).
fn sig_alg_der() -> Vec<u8> {
    der::wrap(
        tag::SEQUENCE,
        &der::wrap(tag::OID, &der::oid_contents(&[1, 2, 840, 10045, 4, 3, 2])),
    )
}

/// SubjectPublicKeyInfo of an uncompressed P-256 point (Tables 90, 91).
pub fn spki_der(point: &[u8]) -> Vec<u8> {
    let mut alg = der::wrap(tag::OID, &der::oid_contents(&[1, 2, 840, 10045, 2, 1]));
    der::element(
        &mut alg,
        tag::OID,
        &der::oid_contents(&[1, 2, 840, 10045, 3, 1, 7]),
    );
    let mut v = der::wrap(tag::SEQUENCE, &alg);
    let mut bits = vec![0u8];
    bits.extend_from_slice(point);
    der::element(&mut v, tag::BIT_STRING, &bits);
    der::wrap(tag::SEQUENCE, &v)
}

mod weft_crypto_ids {
    /// The Operational Node ID range of Table 4.
    pub fn is_operational(id: u64) -> bool {
        (0x0000_0000_0000_0001..=0xFFFF_FFEF_FFFF_FFFF).contains(&id)
    }
}
