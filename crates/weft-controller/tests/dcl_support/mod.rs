//! Builders for the certificates, CRLs and ledger records the controller
//! tests use, and in-memory stand-ins for the ledger and file fetching.

#![allow(dead_code)]

use std::collections::HashMap;

use weft_cert::MatterCert;
use weft_cert::cert::{Extension, KEY_ID_LEN, key_identifier, key_usage, spki_der};
use weft_cert::der::{self, tag};
use weft_cert::dn::{self, AttrValue, Attribute, Dn};
use weft_cert::x509::{X509, oid};
use weft_controller::dcl::schema::REVOCATION_TYPE_CRL;
use weft_controller::dcl::text::{base64_encode, hex_upper, to_pem_certificate};
use weft_controller::dcl::{
    Compliance, ComplianceHistoryItem, DaCertRecord, DeviceModel, Fetch, FetchError, Ledger,
    ModelVersion, NocCertRecord, RevocationPoint, VendorInfo,
};
use weft_crypto::{Drbg, KeyPair};

pub fn drbg() -> Drbg {
    Drbg::new(b"weft-controller tests")
}

/// A fixed key pair; different `n` give different keys.
pub fn key(n: u8) -> KeyPair {
    let mut b = [n; 32];
    b[0] = 0x11;
    KeyPair::from_private_bytes(&b).unwrap()
}

pub fn point(k: &KeyPair) -> [u8; 65] {
    k.public_key().to_uncompressed()
}

pub const CN: &[u8] = oid::COMMON_NAME;
pub const VID: &[u8] = oid::MATTER_VID;
pub const PID: &[u8] = oid::MATTER_PID;

/// A Name of single-attribute RDNs with UTF8String values.
pub fn name(attrs: &[(&[u8], &str)]) -> Vec<u8> {
    let mut v = Vec::new();
    for (o, s) in attrs {
        let mut atv = der::wrap(tag::OID, o);
        atv.extend(der::wrap(tag::UTF8_STRING, s.as_bytes()));
        v.extend(der::wrap(tag::SET, &der::wrap(tag::SEQUENCE, &atv)));
    }
    der::wrap(tag::SEQUENCE, &v)
}

pub fn ext(o: &[u8], critical: bool, value: Vec<u8>) -> Vec<u8> {
    let mut e = der::wrap(tag::OID, o);
    if critical {
        e.extend(der::wrap(tag::BOOLEAN, &[0xFF]));
    }
    e.extend(der::wrap(tag::OCTET_STRING, &value));
    der::wrap(tag::SEQUENCE, &e)
}

pub fn bc(ca: bool, path: Option<u8>) -> Vec<u8> {
    let mut v = Vec::new();
    if ca {
        v.extend(der::wrap(tag::BOOLEAN, &[0xFF]));
    }
    if let Some(p) = path {
        v.extend(der::wrap(tag::INTEGER, &[p]));
    }
    der::wrap(tag::SEQUENCE, &v)
}

/// keyUsage from the flags of weft_cert::cert::key_usage.
pub fn ku(flags: u16) -> Vec<u8> {
    let mut bytes = [0u8; 2];
    for i in 0..9 {
        if flags & (1 << i) != 0 {
            bytes[i / 8] |= 0x80 >> (i % 8);
        }
    }
    let n = if bytes[1] != 0 { 2 } else { 1 };
    let last = bytes[n - 1];
    let unused = last.trailing_zeros().min(7) as u8;
    let mut v = vec![unused];
    v.extend_from_slice(&bytes[..n]);
    der::wrap(tag::BIT_STRING, &v)
}

pub fn skid_ext(k: &[u8; 65]) -> Vec<u8> {
    ext(
        oid::SUBJECT_KEY_ID,
        false,
        der::wrap(tag::OCTET_STRING, &key_identifier(k)),
    )
}

pub fn akid_ext(k: &[u8; 65]) -> Vec<u8> {
    ext(
        oid::AUTHORITY_KEY_ID,
        false,
        der::wrap(
            tag::SEQUENCE,
            &der::wrap(tag::context_primitive(0), &key_identifier(k)),
        ),
    )
}

pub fn ca_exts(k: &[u8; 65], issuer: &[u8; 65], path: Option<u8>) -> Vec<Vec<u8>> {
    vec![
        ext(oid::BASIC_CONSTRAINTS, true, bc(true, path)),
        ext(
            oid::KEY_USAGE,
            true,
            ku(key_usage::KEY_CERT_SIGN | key_usage::CRL_SIGN),
        ),
        skid_ext(k),
        akid_ext(issuer),
    ]
}

/// An X.509 v3 certificate to build.
#[derive(Clone)]
pub struct Cert {
    pub serial: Vec<u8>,
    pub issuer: Vec<u8>,
    pub subject: Vec<u8>,
    pub not_before: Vec<u8>,
    pub not_after: Vec<u8>,
    pub key: [u8; 65],
    pub exts: Vec<Vec<u8>>,
    /// The version field's value; 2 is v3.
    pub version: u8,
    /// The signature algorithm OID.
    pub sig_oid: &'static [u8],
    /// The named curve OID of the key.
    pub curve_oid: &'static [u8],
}

/// ecdsa-with-SHA384.
pub const ECDSA_WITH_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];
/// secp384r1.
pub const SECP384R1: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];

impl Cert {
    pub fn new(issuer: Vec<u8>, subject: Vec<u8>, key: [u8; 65], exts: Vec<Vec<u8>>) -> Self {
        Self {
            serial: vec![0x01, 0x02],
            issuer,
            subject,
            not_before: der::wrap(tag::UTC_TIME, b"210101000000Z"),
            not_after: der::wrap(tag::GENERALIZED_TIME, b"99991231235959Z"),
            key,
            exts,
            version: 2,
            sig_oid: oid::ECDSA_WITH_SHA256,
            curve_oid: oid::PRIME256V1,
        }
    }

    pub fn build(&self, signer: &KeyPair) -> Vec<u8> {
        let alg = der::wrap(tag::SEQUENCE, &der::wrap(tag::OID, self.sig_oid));
        let mut t = der::wrap(
            tag::context_constructed(0),
            &der::wrap(tag::INTEGER, &[self.version]),
        );
        t.extend(der::wrap(tag::INTEGER, &self.serial));
        t.extend(&alg);
        t.extend(&self.issuer);
        let mut validity = self.not_before.clone();
        validity.extend(&self.not_after);
        t.extend(der::wrap(tag::SEQUENCE, &validity));
        t.extend(&self.subject);
        let mut spki = spki_der(&self.key);
        if self.curve_oid != oid::PRIME256V1 {
            // The same point under another named curve.
            let mut alg = der::wrap(tag::OID, oid::EC_PUBLIC_KEY);
            alg.extend(der::wrap(tag::OID, self.curve_oid));
            let mut v = der::wrap(tag::SEQUENCE, &alg);
            let mut bits = vec![0u8];
            bits.extend_from_slice(&self.key);
            v.extend(der::wrap(tag::BIT_STRING, &bits));
            spki = der::wrap(tag::SEQUENCE, &v);
        }
        t.extend(spki);
        t.extend(der::wrap(
            tag::context_constructed(3),
            &der::wrap(tag::SEQUENCE, &self.exts.concat()),
        ));
        sign(&t, signer, &alg)
    }
}

fn sign(tbs_contents: &[u8], signer: &KeyPair, alg: &[u8]) -> Vec<u8> {
    let tbs = der::wrap(tag::SEQUENCE, tbs_contents);
    let sig = signer.sign(&mut drbg(), &tbs);
    let mut c = tbs;
    c.extend(alg);
    let mut bits = vec![0];
    bits.extend(weft_cert::cert::ecdsa_sig_der(&sig.0));
    c.extend(der::wrap(tag::BIT_STRING, &bits));
    der::wrap(tag::SEQUENCE, &c)
}

/// The Device Attestation PKI of the tests: a PAA (vendor FFF1), a PAI
/// for product 8000, and DACs.
pub struct DaPki {
    pub paa_key: KeyPair,
    pub pai_key: KeyPair,
    pub paa: Vec<u8>,
    pub pai: Vec<u8>,
}

pub fn paa_name() -> Vec<u8> {
    name(&[(CN, "Test PAA"), (VID, "FFF1")])
}

pub fn pai_name() -> Vec<u8> {
    name(&[(CN, "Test PAI"), (VID, "FFF1"), (PID, "8000")])
}

pub fn paa_cert(k: &KeyPair) -> Cert {
    let p = point(k);
    Cert::new(paa_name(), paa_name(), p, ca_exts(&p, &p, Some(1)))
}

pub fn pai_cert(k: &KeyPair, paa: &KeyPair) -> Cert {
    let p = point(k);
    Cert::new(paa_name(), pai_name(), p, ca_exts(&p, &point(paa), Some(0)))
}

pub fn dac_cert(k: &KeyPair, pai: &KeyPair, serial: &[u8]) -> Cert {
    let p = point(k);
    let mut c = Cert::new(
        pai_name(),
        name(&[(CN, "Test DAC"), (VID, "FFF1"), (PID, "8000")]),
        p,
        vec![
            ext(oid::BASIC_CONSTRAINTS, true, bc(false, None)),
            ext(oid::KEY_USAGE, true, ku(key_usage::DIGITAL_SIGNATURE)),
            skid_ext(&p),
            akid_ext(&point(pai)),
        ],
    );
    c.serial = serial.to_vec();
    c
}

/// A delegated CRL signer under `issuer_name` signed by `by`.
pub fn delegate_cert(k: &KeyPair, issuer_name: Vec<u8>, by: &KeyPair, with_akid: bool) -> Cert {
    let p = point(k);
    let mut exts = vec![
        ext(oid::BASIC_CONSTRAINTS, true, bc(false, None)),
        ext(oid::KEY_USAGE, true, ku(key_usage::CRL_SIGN)),
        skid_ext(&p),
    ];
    if with_akid {
        exts.push(akid_ext(&point(by)));
    }
    Cert::new(
        issuer_name,
        name(&[(CN, "Test CRL signer"), (VID, "FFF1")]),
        p,
        exts,
    )
}

impl DaPki {
    pub fn new() -> Self {
        let paa_key = key(1);
        let pai_key = key(2);
        let paa = paa_cert(&paa_key).build(&paa_key);
        let pai = pai_cert(&pai_key, &paa_key).build(&paa_key);
        Self {
            paa_key,
            pai_key,
            paa,
            pai,
        }
    }

    pub fn dac(&self, serial: &[u8]) -> Vec<u8> {
        dac_cert(&key(3), &self.pai_key, serial).build(&self.pai_key)
    }
}

/// A CRL to build.
pub struct CrlBuilder {
    pub issuer: Vec<u8>,
    pub version: Option<u8>,
    pub entries: Vec<(Vec<u8>, Vec<Vec<u8>>)>,
    pub exts: Vec<Vec<u8>>,
    pub next_update: Option<Vec<u8>>,
}

impl CrlBuilder {
    /// A v2 CRL of `issuer` with the AKID and CRL number of `signer`.
    pub fn new(issuer: Vec<u8>, signer: &[u8; 65]) -> Self {
        Self {
            issuer,
            version: Some(1),
            entries: Vec::new(),
            exts: vec![
                akid_ext(signer),
                ext(&[0x55, 0x1D, 0x14], false, der::wrap(tag::INTEGER, &[7])),
            ],
            next_update: Some(der::wrap(tag::UTC_TIME, b"300101000000Z")),
        }
    }

    pub fn revoke(mut self, serial: &[u8]) -> Self {
        self.entries.push((serial.to_vec(), Vec::new()));
        self
    }

    pub fn revoke_with(mut self, serial: &[u8], exts: Vec<Vec<u8>>) -> Self {
        self.entries.push((serial.to_vec(), exts));
        self
    }

    pub fn with_ext(mut self, e: Vec<u8>) -> Self {
        self.exts.push(e);
        self
    }

    pub fn build(&self, signer: &KeyPair) -> Vec<u8> {
        let alg = der::wrap(tag::SEQUENCE, &der::wrap(tag::OID, oid::ECDSA_WITH_SHA256));
        let mut t = Vec::new();
        if let Some(v) = self.version {
            t.extend(der::wrap(tag::INTEGER, &[v]));
        }
        t.extend(&alg);
        t.extend(&self.issuer);
        t.extend(der::wrap(tag::UTC_TIME, b"250101000000Z"));
        if let Some(n) = &self.next_update {
            t.extend(n);
        }
        if !self.entries.is_empty() {
            let mut list = Vec::new();
            for (s, e) in &self.entries {
                let mut entry = der::wrap(tag::INTEGER, s);
                entry.extend(der::wrap(tag::UTC_TIME, b"250102000000Z"));
                if !e.is_empty() {
                    entry.extend(der::wrap(tag::SEQUENCE, &e.concat()));
                }
                list.extend(der::wrap(tag::SEQUENCE, &entry));
            }
            t.extend(der::wrap(tag::SEQUENCE, &list));
        }
        if !self.exts.is_empty() {
            t.extend(der::wrap(
                tag::context_constructed(0),
                &der::wrap(tag::SEQUENCE, &self.exts.concat()),
            ));
        }
        sign(&t, signer, &alg)
    }
}

/// The issuingDistributionPoint extension for `url`, critical.
pub fn idp(url: &str, indirect: bool) -> Vec<u8> {
    idp_ext(url, indirect, true)
}

/// The issuingDistributionPoint extension for `url`.
pub fn idp_ext(url: &str, indirect: bool, critical: bool) -> Vec<u8> {
    let uri = der::wrap(tag::context_primitive(6), url.as_bytes());
    let full = der::wrap(tag::context_constructed(0), &uri);
    let mut v = der::wrap(tag::context_constructed(0), &full);
    if indirect {
        v.extend(der::wrap(tag::context_primitive(4), &[0xFF]));
    }
    ext(&[0x55, 0x1D, 0x1C], critical, der::wrap(tag::SEQUENCE, &v))
}

/// The certificateIssuer entry extension naming `issuer`.
pub fn cert_issuer(issuer: &[u8]) -> Vec<u8> {
    let gn = der::wrap(tag::context_constructed(4), issuer);
    ext(&[0x55, 0x1D, 0x1D], true, der::wrap(tag::SEQUENCE, &gn))
}

pub fn pem(der: &[u8]) -> String {
    to_pem_certificate(der)
}

fn kid_text(k: Option<&[u8]>) -> Option<String> {
    k.map(|k| {
        k.iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    })
}

/// A PAA or PAI record consistent with its certificate.
pub fn da_record(der: &[u8], vid: u16) -> DaCertRecord {
    let c = X509::parse(der).unwrap();
    let root = c.issuer.raw == c.subject.raw;
    let skid = c.subject_key_id().unwrap().map(<[u8]>::to_vec);
    let akid = c.authority_key_id().unwrap().map(<[u8]>::to_vec);
    DaCertRecord {
        pem_cert: pem(der),
        serial_number: c.serial.to_vec(),
        issuer: (!root).then(|| base64_encode(c.issuer.raw)),
        authority_key_id: if root {
            None
        } else {
            kid_text(akid.as_deref())
        },
        root_subject: Some(base64_encode(c.issuer.raw)),
        root_subject_key_id: kid_text(if root {
            skid.as_deref()
        } else {
            akid.as_deref()
        }),
        is_root: root,
        owner: "cosmos1owner".into(),
        subject: base64_encode(c.subject.raw),
        subject_as_text: "CN=Test".into(),
        subject_key_id: kid_text(skid.as_deref()).unwrap(),
        approvals: Vec::new(),
        rejects: Vec::new(),
        vid,
        schema_version: 0,
    }
}

/// An operational trust anchor record consistent with its certificate.
pub fn noc_record(der: &[u8], vid: u16, certification_type: u8) -> NocCertRecord {
    let d = da_record(der, vid);
    NocCertRecord {
        pem_cert: d.pem_cert,
        serial_number: d.serial_number,
        issuer: d.issuer,
        authority_key_id: d.authority_key_id,
        root_subject: d.root_subject,
        root_subject_key_id: d.root_subject_key_id,
        is_root: d.is_root,
        certification_type,
        owner: d.owner,
        subject: d.subject,
        subject_as_text: d.subject_as_text,
        subject_key_id: d.subject_key_id,
        vid,
        schema_version: 1,
    }
}

/// A revocation point for a CRL at `url` signed by `signer`.
pub fn point_record(
    vid: u16,
    is_paa: bool,
    label: &str,
    signer: &[u8],
    issuer_skid: &[u8],
    url: &str,
) -> RevocationPoint {
    RevocationPoint {
        vendor_id: vid,
        product_id: None,
        is_paa,
        label: label.into(),
        crl_signer_delegator: None,
        crl_signer_certificate: pem(signer),
        issuer_subject_key_id: hex_upper(issuer_skid),
        data_url: url.into(),
        data_file_size: None,
        data_digest: None,
        data_digest_type: None,
        revocation_type: 1,
        schema_version: 0,
    }
}

/// Files by URL.
#[derive(Default)]
pub struct Files(pub HashMap<String, Vec<u8>>);

impl Fetch for Files {
    fn fetch(&mut self, url: &str, max_len: Option<u64>) -> Result<Vec<u8>, FetchError> {
        let f = self.0.get(url).ok_or(FetchError::Unavailable)?;
        if max_len.is_some_and(|m| f.len() as u64 > m) {
            return Err(FetchError::TooLarge);
        }
        Ok(f.clone())
    }
}

/// A ledger held in memory.
#[derive(Default)]
pub struct MemLedger {
    pub vendors: Vec<VendorInfo>,
    pub models: Vec<DeviceModel>,
    pub versions: Vec<ModelVersion>,
    pub compliance: Vec<Compliance>,
    pub da: Vec<DaCertRecord>,
    pub noc: Vec<NocCertRecord>,
    pub points: Vec<RevocationPoint>,
}

impl Ledger for MemLedger {
    type Error = ();

    fn vendor(&mut self, vendor_id: u16) -> Result<Option<VendorInfo>, ()> {
        Ok(self
            .vendors
            .iter()
            .find(|v| v.vendor_id == vendor_id)
            .cloned())
    }

    fn model(&mut self, v: u16, p: u16) -> Result<Option<DeviceModel>, ()> {
        Ok(self
            .models
            .iter()
            .find(|m| (m.vendor_id, m.product_id) == (v, p))
            .cloned())
    }

    fn model_versions(&mut self, v: u16, p: u16) -> Result<Vec<u32>, ()> {
        Ok(self
            .versions
            .iter()
            .filter(|m| (m.vendor_id, m.product_id) == (v, p))
            .map(|m| m.software_version)
            .collect())
    }

    fn model_version(&mut self, v: u16, p: u16, s: u32) -> Result<Option<ModelVersion>, ()> {
        Ok(self
            .versions
            .iter()
            .find(|m| (m.vendor_id, m.product_id, m.software_version) == (v, p, s))
            .cloned())
    }

    fn compliance(&mut self, v: u16, p: u16, s: u32, t: &str) -> Result<Option<Compliance>, ()> {
        Ok(self
            .compliance
            .iter()
            .find(|c| {
                (c.vendor_id, c.product_id, c.software_version) == (v, p, s)
                    && c.certification_type == t
            })
            .cloned())
    }

    fn da_certificates(&mut self) -> Result<Vec<DaCertRecord>, ()> {
        Ok(self.da.clone())
    }

    fn noc_certificates(&mut self, vid: u16) -> Result<Vec<NocCertRecord>, ()> {
        Ok(self.noc.iter().filter(|r| r.vid == vid).cloned().collect())
    }

    fn revocation_points(&mut self) -> Result<Vec<RevocationPoint>, ()> {
        Ok(self.points.clone())
    }
}

/// Matter TLV operational certificates.
pub fn matter_cert(
    issuer: Vec<Attribute>,
    subject: Vec<Attribute>,
    key: &KeyPair,
    issuer_key: &KeyPair,
    kind: &str,
) -> MatterCert {
    let p = point(key);
    let ip = point(issuer_key);
    let mut exts = match kind {
        "ca" => vec![
            Extension::BasicConstraints {
                is_ca: true,
                path_len: None,
            },
            Extension::KeyUsage(key_usage::KEY_CERT_SIGN | key_usage::CRL_SIGN),
        ],
        "noc" => vec![
            Extension::BasicConstraints {
                is_ca: false,
                path_len: None,
            },
            Extension::KeyUsage(key_usage::DIGITAL_SIGNATURE),
            Extension::ExtendedKeyUsage(vec![1, 2]),
        ],
        _ => vec![
            Extension::BasicConstraints {
                is_ca: false,
                path_len: None,
            },
            Extension::KeyUsage(key_usage::DIGITAL_SIGNATURE),
        ],
    };
    exts.push(Extension::SubjectKeyId(key_identifier(&p)));
    exts.push(Extension::AuthorityKeyId(
        <[u8; KEY_ID_LEN]>::try_from(&key_identifier(&ip)[..]).unwrap(),
    ));
    let mut c = MatterCert {
        serial: vec![0x05],
        issuer: Dn(issuer),
        not_before: 0,
        not_after: 0,
        subject: Dn(subject),
        public_key: p,
        extensions: exts,
        signature: [0; 64],
    };
    c.sign(issuer_key, &mut drbg());
    c
}

pub fn id(tag: u8, v: u64) -> Attribute {
    Attribute {
        tag,
        value: AttrValue::Id(v),
    }
}

pub fn cn_attr(s: &str) -> Attribute {
    Attribute {
        tag: dn::COMMON_NAME,
        value: AttrValue::Text(s.into()),
    }
}

// Sample ledger records, valid for vendor FFF1 and product 8000.

pub fn model() -> DeviceModel {
    DeviceModel {
        vendor_id: 0xFFF1,
        product_id: 0x8000,
        device_type_id: 0x0100,
        product_name: "Acme Lamp".into(),
        product_label: "Lamp".into(),
        part_number: "AL-1".into(),
        discovery_capabilities_bitmask: Some(0x04),
        commissioning_custom_flow: 0,
        commissioning_mode_initial_steps_hint: 1,
        commissioning_mode_secondary_steps_hint: 4,
        creator: "cosmos1creator".into(),
        ..Default::default()
    }
}

pub fn model_with_tc() -> DeviceModel {
    let mut m = model();
    m.enhanced_setup_flow_options = Some(1);
    m.enhanced_setup_flow_tc_url = Some("https://acme.example.com/tc.json".into());
    m.enhanced_setup_flow_tc_revision = Some(1);
    m.enhanced_setup_flow_tc_digest = Some(base64_encode(&[0; 32]));
    m.enhanced_setup_flow_tc_file_size = Some(1000);
    m.enhanced_setup_flow_maintenance_url = Some("https://acme.example.com/m".into());
    m
}

pub fn version(sv: u32) -> ModelVersion {
    ModelVersion {
        vendor_id: 0xFFF1,
        product_id: 0x8000,
        software_version: sv,
        software_version_string: format!("1.{sv}"),
        cd_version_number: 1,
        creator: "cosmos1creator".into(),
        firmware_information: None,
        software_version_valid: true,
        ota_url: None,
        ota_file_size: None,
        ota_checksum: None,
        ota_checksum_type: None,
        min_applicable_software_version: 0,
        max_applicable_software_version: sv.saturating_sub(1),
        release_notes_url: Some("https://acme.example.com/notes".into()),
        schema_version: 0,
    }
}

pub fn compliance(sv: u32, status: u8) -> Compliance {
    Compliance {
        vendor_id: 0xFFF1,
        product_id: 0x8000,
        software_version: sv,
        software_version_string: format!("1.{sv}"),
        cd_version_number: 1,
        cd_certificate_id: "ZIG20141ZB330001-24".into(),
        certification_type: "matter".into(),
        specification_version: 0x0106_0100,
        software_version_certification_status: status,
        date: "2026-01-02T03:04:05Z".into(),
        owner: "cosmos1owner".into(),
        history: vec![ComplianceHistoryItem {
            software_version_certification_status: 1,
            date: "2025-12-01T00:00:00.5+01:00".into(),
            reason: None,
            cd_version_number: 1,
            schema_version: 0,
        }],
        certification_route: Some("fullTested".into()),
        reason: Some("all tests passed".into()),
        transport: Some("thread,wi-fi,ethernet".into()),
        family_id: Some("FAM123456".into()),
        supported_clusters: Some("0x0003,0x0004,0x0006,0x0008,0x0062,0x0300".into()),
        program_type: Some("endProduct".into()),
        program_type_version: Some("1.0".into()),
        parent_child: Some("parent".into()),
        schema_version: 1,
    }
}

pub fn revocation_point() -> RevocationPoint {
    RevocationPoint {
        vendor_id: 0xFFF1,
        product_id: None,
        is_paa: true,
        label: "partition-1".into(),
        crl_signer_delegator: None,
        crl_signer_certificate: "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----"
            .into(),
        issuer_subject_key_id: "A303136D54A84BE24C4887B341066DC270962F99".into(),
        data_url: "https://crl.example.com/paa.crl".into(),
        data_file_size: None,
        data_digest: None,
        data_digest_type: None,
        revocation_type: REVOCATION_TYPE_CRL,
        schema_version: 0,
    }
}
