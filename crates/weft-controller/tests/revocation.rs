//! Building the revocation set from distribution points and CRLs
//! (6.2.4.1) and looking certificates up in it (6.2.4.2).

mod support;

use support::*;
use weft_cert::attestation::Role;
use weft_cert::der::{self, tag};
use weft_cert::x509::{X509, oid};
use weft_controller::attestation::TrustStore;
use weft_controller::revocation::{
    DistributionPoint, Rejected, RevocationSet, RevocationSource, RevocationStatus, pem_to_der,
};
use weft_crypto::{Drbg, KeyPair};

const IDP: &[u8] = &[0x55, 0x1D, 0x1C];
const DELTA: &[u8] = &[0x55, 0x1D, 0x1B];
const CERT_ISSUER: &[u8] = &[0x55, 0x1D, 0x1D];
const URL: &str = "https://crl.example.com/pai.crl";

fn int(b: &[u8]) -> Vec<u8> {
    let mut b: Vec<u8> = b.iter().copied().skip_while(|x| *x == 0).collect();
    if b.first().is_none_or(|x| x & 0x80 != 0) {
        b.insert(0, 0);
    }
    der::wrap(tag::INTEGER, &b)
}

fn ext(o: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut e = der::wrap(tag::OID, o);
    if critical {
        e.extend(der::wrap(tag::BOOLEAN, &[0xFF]));
    }
    e.extend(der::wrap(tag::OCTET_STRING, value));
    der::wrap(tag::SEQUENCE, &e)
}

/// A CRL under construction.
struct Crl {
    issuer: Vec<u8>,
    akid: Option<Vec<u8>>,
    serials: Vec<Vec<u8>>,
    entry_issuer: Option<Vec<u8>>,
    next_update: Option<&'static str>,
    idp: Option<(bool, String)>,
    delta: bool,
    unknown_critical: bool,
}

impl Crl {
    /// A CRL from `signer` (DER) revoking `serials`.
    fn from(signer: &[u8], serials: &[&[u8]]) -> Self {
        let c = X509::parse(signer).unwrap();
        Self {
            issuer: c.subject.raw.to_vec(),
            akid: c.subject_key_id().unwrap().map(<[u8]>::to_vec),
            serials: serials.iter().map(|s| s.to_vec()).collect(),
            entry_issuer: None,
            next_update: None,
            idp: None,
            delta: false,
            unknown_critical: false,
        }
    }

    fn sign(&self, key: &KeyPair) -> Vec<u8> {
        let alg = der::wrap(tag::SEQUENCE, &der::wrap(tag::OID, oid::ECDSA_WITH_SHA256));
        let mut t = int(&[1]);
        t.extend(&alg);
        t.extend(&self.issuer);
        t.extend(der::wrap(tag::UTC_TIME, b"210701000000Z"));
        if let Some(n) = self.next_update {
            t.extend(der::wrap(tag::GENERALIZED_TIME, n.as_bytes()));
        }
        if !self.serials.is_empty() {
            let mut list = Vec::new();
            for s in &self.serials {
                let mut e = int(s);
                e.extend(der::wrap(tag::UTC_TIME, b"210801000000Z"));
                if let Some(name) = &self.entry_issuer {
                    let gn = der::wrap(tag::context_constructed(4), name);
                    let v = der::wrap(tag::SEQUENCE, &gn);
                    e.extend(der::wrap(tag::SEQUENCE, &ext(CERT_ISSUER, true, &v)));
                }
                list.extend(der::wrap(tag::SEQUENCE, &e));
            }
            t.extend(der::wrap(tag::SEQUENCE, &list));
        }
        let mut exts = Vec::new();
        if let Some(k) = &self.akid {
            let v = der::wrap(tag::SEQUENCE, &der::wrap(0x80, k));
            exts.extend(ext(oid::AUTHORITY_KEY_ID, false, &v));
        }
        if let Some((critical, url)) = &self.idp {
            let uri = der::wrap(0x86, url.as_bytes());
            let full = der::wrap(tag::context_constructed(0), &uri);
            let dp = der::wrap(tag::context_constructed(0), &full);
            exts.extend(ext(IDP, *critical, &der::wrap(tag::SEQUENCE, &dp)));
        }
        if self.delta {
            exts.extend(ext(DELTA, true, &int(&[1])));
        }
        if self.unknown_critical {
            exts.extend(ext(&[0x2A, 0x03, 0x04], true, &[0x05, 0x00]));
        }
        if !exts.is_empty() {
            t.extend(der::wrap(
                tag::context_constructed(0),
                &der::wrap(tag::SEQUENCE, &exts),
            ));
        }
        let tbs = der::wrap(tag::SEQUENCE, &t);
        let sig = key.sign(&mut Drbg::new(b"crl"), &tbs).0;
        let mut rs = int(&sig[..32]);
        rs.extend(int(&sig[32..]));
        let mut bits = vec![0];
        bits.extend(der::wrap(tag::SEQUENCE, &rs));
        let mut all = tbs;
        all.extend(alg);
        all.extend(der::wrap(tag::BIT_STRING, &bits));
        der::wrap(tag::SEQUENCE, &all)
    }
}

fn skid(der: &[u8]) -> Vec<u8> {
    X509::parse(der)
        .unwrap()
        .subject_key_id()
        .unwrap()
        .unwrap()
        .to_vec()
}

fn serial(der: &[u8]) -> Vec<u8> {
    X509::parse(der).unwrap().serial.to_vec()
}

/// The PAI's distribution point, for DAC revocation.
fn pai_point() -> DistributionPoint {
    DistributionPoint {
        vendor_id: 0xFFF1,
        product_id: Some(0x8000),
        is_paa: false,
        crl_signer: vector("pai.der"),
        crl_signer_delegator: None,
        issuer_subject_key_id: skid(&vector("pai.der")),
        data_url: URL.into(),
        revocation_type: 1,
    }
}

/// The PAA's distribution point, for PAI revocation.
fn paa_point() -> DistributionPoint {
    DistributionPoint {
        vendor_id: 0xFFF1,
        product_id: None,
        is_paa: true,
        crl_signer: vector("paa.der"),
        crl_signer_delegator: None,
        issuer_subject_key_id: skid(&vector("paa.der")),
        data_url: "https://crl.example.com/paa.crl".into(),
        revocation_type: 1,
    }
}

fn status(set: &RevocationSet) -> (RevocationStatus, RevocationStatus) {
    let (dac, pai, paa) = (vector("dac.der"), vector("pai.der"), vector("paa.der"));
    let (dac, pai, paa) = (
        X509::parse(&dac).unwrap(),
        X509::parse(&pai).unwrap(),
        X509::parse(&paa).unwrap(),
    );
    (
        set.status(&dac, &pai, Role::Dac),
        set.status(&pai, &paa, Role::Pai),
    )
}

fn build(
    points: Vec<(DistributionPoint, Option<Vec<u8>>)>,
) -> (RevocationSet, Vec<(usize, Rejected)>) {
    RevocationSet::build(&points, &trust(), AT)
}

const NOT_REVOKED: (RevocationStatus, RevocationStatus) =
    (RevocationStatus::NotRevoked, RevocationStatus::NotRevoked);

// req: CORE-6.2.4.2-001, CORE-6.2.4.2-004, CORE-6.2.4.2-007, CORE-6.2.4.1-001
#[test]
fn a_dac_revoked_by_its_pai() {
    let crl =
        Crl::from(&vector("pai.der"), &[&serial(&vector("dac.der"))]).sign(&vector_key("pai"));
    let (set, rej) = build(vec![(pai_point(), Some(crl))]);
    assert!(rej.is_empty(), "{rej:?}");
    assert_eq!(
        status(&set),
        (RevocationStatus::Revoked, RevocationStatus::NotRevoked)
    );
    // Another serial: not revoked.
    let crl = Crl::from(&vector("pai.der"), &[&[0x01, 0x02]]).sign(&vector_key("pai"));
    let (set, _) = build(vec![(pai_point(), Some(crl))]);
    assert_eq!(status(&set), NOT_REVOKED);
}

// req: CORE-6.2.4.2-005
#[test]
fn a_pai_revoked_by_its_paa() {
    let crl =
        Crl::from(&vector("paa.der"), &[&serial(&vector("pai.der"))]).sign(&vector_key("paa"));
    let (set, rej) = build(vec![(paa_point(), Some(crl))]);
    assert!(rej.is_empty(), "{rej:?}");
    assert_eq!(
        status(&set),
        (RevocationStatus::NotRevoked, RevocationStatus::Revoked)
    );
}

// req: CORE-6.2.4.2-001
#[test]
fn no_set_means_unavailable() {
    assert_eq!(
        status(&RevocationSet::unavailable()),
        (RevocationStatus::Unavailable, RevocationStatus::Unavailable)
    );
}

// req: CORE-6.2.4.1-003, CORE-6.2.4.1-004
#[test]
fn rejected_points_are_reported() {
    let good = || Crl::from(&vector("pai.der"), &[&serial(&vector("dac.der"))]);
    let k = vector_key("pai");
    // AKID other than the signer's key.
    let mut c = good();
    c.akid = Some(vec![1; 20]);
    let mut p2 = pai_point();
    p2.revocation_type = 2;
    let mut p3 = pai_point();
    p3.issuer_subject_key_id = vec![2; 20];
    let mut p4 = pai_point();
    p4.vendor_id = 0xFFF2;
    let (set, rej) = build(vec![
        (pai_point(), Some(c.sign(&k))),
        (p2, Some(good().sign(&k))),
        (p3, Some(good().sign(&k))),
        (p4, Some(good().sign(&k))),
    ]);
    assert_eq!(
        rej,
        vec![
            (0, Rejected::AuthorityKeyId),
            (1, Rejected::RevocationType),
            (2, Rejected::IssuerKeyId),
            (3, Rejected::VendorOrProduct),
        ]
    );
    assert_eq!(status(&set), NOT_REVOKED);
    // No CRL fetched, or a CRL signed by another key.
    let (_, rej) = build(vec![
        (pai_point(), None),
        (pai_point(), Some(good().sign(&vector_key("dac")))),
    ]);
    assert_eq!(rej[0], (0, Rejected::NoCrl));
    assert!(matches!(
        rej[1],
        (1, Rejected::Validation(_)) | (1, Rejected::IssuingDistributionPoint)
    ));
}

// req: CORE-6.2.4.1-001, CORE-6.2.4.1-002
#[test]
fn delta_crls_and_unknown_critical_extensions_are_refused() {
    let k = vector_key("pai");
    let mut c = Crl::from(&vector("pai.der"), &[&serial(&vector("dac.der"))]);
    c.delta = true;
    let (_, rej) = build(vec![(pai_point(), Some(c.sign(&k)))]);
    assert_eq!(rej, vec![(0, Rejected::Validation("delta CRL"))]);
    let mut c = Crl::from(&vector("pai.der"), &[&serial(&vector("dac.der"))]);
    c.unknown_critical = true;
    let (_, rej) = build(vec![(pai_point(), Some(c.sign(&k)))]);
    assert_eq!(
        rej,
        vec![(0, Rejected::Validation("unknown critical extension"))]
    );
}

// req: CORE-6.2.4.1-002
#[test]
fn shared_issuers_need_the_issuing_distribution_point() {
    let k = vector_key("pai");
    let mut other = pai_point();
    other.data_url = "https://crl.example.com/other.crl".into();
    let mut c = Crl::from(&vector("pai.der"), &[&serial(&vector("dac.der"))]);
    // Without the extension, both entries sharing the issuer are refused.
    let (_, rej) = build(vec![
        (pai_point(), Some(c.sign(&k))),
        (other.clone(), Some(c.sign(&k))),
    ]);
    assert_eq!(rej.len(), 2);
    c.idp = Some((true, URL.into()));
    let mut d = Crl::from(&vector("pai.der"), &[]);
    d.idp = Some((true, other.data_url.clone()));
    let (set, rej) = build(vec![
        (pai_point(), Some(c.sign(&k))),
        (other, Some(d.sign(&k))),
    ]);
    assert!(rej.is_empty(), "{rej:?}");
    assert_eq!(status(&set).0, RevocationStatus::Revoked);
}

// req: CORE-6.2.4.1-002
#[test]
fn entries_for_another_certificate_issuer_are_skipped() {
    let k = vector_key("pai");
    let mut c = Crl::from(&vector("pai.der"), &[&serial(&vector("dac.der"))]);
    c.entry_issuer = Some(
        X509::parse(&vector("paa.der"))
            .unwrap()
            .subject
            .raw
            .to_vec(),
    );
    let (set, rej) = build(vec![(pai_point(), Some(c.sign(&k)))]);
    assert!(rej.is_empty(), "{rej:?}");
    assert_eq!(status(&set), NOT_REVOKED);
    c.entry_issuer = Some(
        X509::parse(&vector("pai.der"))
            .unwrap()
            .subject
            .raw
            .to_vec(),
    );
    let (set, _) = build(vec![(pai_point(), Some(c.sign(&k)))]);
    assert_eq!(status(&set).0, RevocationStatus::Revoked);
}

// req: CORE-6.2.4.2-002
#[test]
fn a_set_past_next_update_is_stale() {
    let k = vector_key("pai");
    let mut c = Crl::from(&vector("pai.der"), &[&[0x01]]);
    c.next_update = Some("20210801000000Z");
    let (mut set, _) = build(vec![(pai_point(), Some(c.sign(&k)))]);
    set.set_now(AT + 400 * 86_400);
    assert_eq!(status(&set).0, RevocationStatus::Stale);
}

// req: CORE-6.2.4.1-002
#[test]
fn a_signer_off_the_trusted_path_is_refused() {
    let k = vector_key("pai");
    let c = Crl::from(&vector("pai.der"), &[&serial(&vector("dac.der"))]);
    let mut t = TrustStore::new();
    t.add_cd_signer_certificate(&vector("cd-signer.der"))
        .unwrap();
    let (_, rej) = RevocationSet::build(&[(pai_point(), Some(c.sign(&k)))], &t, AT);
    assert_eq!(rej, vec![(0, Rejected::Path)]);
}

// req: CORE-6.2.4.2-004
#[test]
fn pem_certificates_decode() {
    let der = vector("pai.der");
    let b64 = {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for ch in der.chunks(3) {
            let n = ch
                .iter()
                .enumerate()
                .fold(0u32, |a, (i, b)| a | (u32::from(*b) << (16 - 8 * i)));
            for i in 0..4 {
                if i <= ch.len() {
                    s.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
                } else {
                    s.push('=');
                }
            }
        }
        s
    };
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        b64
    );
    assert_eq!(pem_to_der(&pem), Some(der));
}

/// An X.509 CRL signer certificate for `key`, issued by the PAI.
fn delegate(key: &KeyPair) -> Vec<u8> {
    let pai = vector("pai.der");
    let p = X509::parse(&pai).unwrap();
    let pk = key.public_key().to_uncompressed();
    let kid = weft_cert::cert::key_identifier(&pk);
    let alg = der::wrap(tag::SEQUENCE, &der::wrap(tag::OID, oid::ECDSA_WITH_SHA256));
    let mut t = der::wrap(tag::context_constructed(0), &int(&[2]));
    t.extend(int(&[0x11, 0x22]));
    t.extend(&alg);
    t.extend(p.subject.raw);
    let mut v = der::wrap(tag::UTC_TIME, b"210628142343Z");
    v.extend(der::wrap(tag::GENERALIZED_TIME, b"99991231235959Z"));
    t.extend(der::wrap(tag::SEQUENCE, &v));
    let rdn = |o: &[u8], s: &str| {
        let mut a = der::wrap(tag::OID, o);
        a.extend(der::wrap(tag::UTF8_STRING, s.as_bytes()));
        der::wrap(tag::SET, &der::wrap(tag::SEQUENCE, &a))
    };
    let mut name = rdn(oid::COMMON_NAME, "CRL signer");
    name.extend(rdn(oid::MATTER_VID, "FFF1"));
    name.extend(rdn(oid::MATTER_PID, "8000"));
    t.extend(der::wrap(tag::SEQUENCE, &name));
    let mut a = der::wrap(tag::OID, oid::EC_PUBLIC_KEY);
    a.extend(der::wrap(tag::OID, oid::PRIME256V1));
    let mut spki = der::wrap(tag::SEQUENCE, &a);
    let mut bits = vec![0];
    bits.extend(pk);
    spki.extend(der::wrap(tag::BIT_STRING, &bits));
    t.extend(der::wrap(tag::SEQUENCE, &spki));
    let mut exts = ext(oid::BASIC_CONSTRAINTS, true, &der::wrap(tag::SEQUENCE, &[]));
    exts.extend(ext(
        oid::KEY_USAGE,
        true,
        &der::wrap(tag::BIT_STRING, &[0x01, 0x02]),
    ));
    exts.extend(ext(
        oid::SUBJECT_KEY_ID,
        false,
        &der::wrap(tag::OCTET_STRING, &kid),
    ));
    let ak = der::wrap(tag::SEQUENCE, &der::wrap(0x80, &skid(&pai)));
    exts.extend(ext(oid::AUTHORITY_KEY_ID, false, &ak));
    t.extend(der::wrap(
        tag::context_constructed(3),
        &der::wrap(tag::SEQUENCE, &exts),
    ));
    let tbs = der::wrap(tag::SEQUENCE, &t);
    let sig = vector_key("pai").sign(&mut Drbg::new(b"cert"), &tbs).0;
    let mut rs = int(&sig[..32]);
    rs.extend(int(&sig[32..]));
    let mut b = vec![0];
    b.extend(der::wrap(tag::SEQUENCE, &rs));
    let mut all = tbs;
    all.extend(alg);
    all.extend(der::wrap(tag::BIT_STRING, &b));
    der::wrap(tag::SEQUENCE, &all)
}

// req: CORE-6.2.4.2-006
#[test]
fn a_dac_revoked_through_a_delegated_signer() {
    let key = KeyPair::generate(&mut Drbg::new(b"delegate"));
    let signer = delegate(&key);
    assert!(X509::parse(&signer).is_ok());
    let crl = Crl::from(&signer, &[&serial(&vector("dac.der"))]).sign(&key);
    let mut p = pai_point();
    p.crl_signer = signer;
    p.crl_signer_delegator = Some(vector("pai.der"));
    let (set, rej) = build(vec![(p.clone(), Some(crl.clone()))]);
    assert!(rej.is_empty(), "{rej:?}");
    assert_eq!(status(&set).0, RevocationStatus::Revoked);
    // The same signer named without its delegator: no path to a PAA.
    p.crl_signer_delegator = None;
    let (_, rej) = build(vec![(p, Some(crl))]);
    assert!(!rej.is_empty());
}
