//! Device attestation verification (6.2.3.1) on the example chain, with
//! Certification Declarations re-signed by the example CD signing key.

mod support;

use support::*;
use weft_cert::cd::{CertificationDeclaration, CertificationElements};
use weft_cert::x509::X509;
use weft_controller::attestation::{
    BasicInfo, CsrError, Evidence, Failure, Ledger, LedgerAnswer, Notice, Offline, Report,
    TrustStore, is_test_vendor, verify, verify_csr_response,
};
use weft_controller::fields::structure;
use weft_controller::revocation::{NoRevocationData, RevocationSource, RevocationStatus};
use weft_crypto::Drbg;
use weft_tlv::{Element, Tag, Value};

const NONCE: [u8; 32] = [0x5A; 32];
const CHALLENGE: [u8; 16] = [0xC4; 16];

fn basic() -> BasicInfo {
    BasicInfo {
        vendor_id: 0xFFF1,
        product_id: 0x8000,
        software_version: 7,
    }
}

fn example_cd() -> CertificationDeclaration {
    CertificationDeclaration::parse(&vector("cd1.cms")).unwrap()
}

/// The example CD's elements, changed by `f` and re-signed.
fn cd_with(f: impl FnOnce(&mut CertificationElements)) -> Vec<u8> {
    let cd = example_cd();
    let mut e = cd.elements.clone();
    f(&mut e);
    let mut d = Drbg::new(b"cd");
    CertificationDeclaration::sign(&e, &cd.signer_key_id, &vector_key("cd-signer"), &mut d)
}

fn elements(cd: &[u8], nonce: &[u8], firmware: Option<&[u8]>) -> Vec<u8> {
    let mut f = vec![
        (1, Value::Bytes(cd.to_vec())),
        (2, Value::Bytes(nonce.to_vec())),
        (3, Value::Unsigned(u64::from(AT))),
    ];
    if let Some(fw) = firmware {
        f.push((4, Value::Bytes(fw.to_vec())));
    }
    Element::new(Tag::Anonymous, structure(f)).encode().unwrap()
}

fn sign_dac(elements: &[u8], challenge: &[u8; 16]) -> [u8; 64] {
    let mut tbs = elements.to_vec();
    tbs.extend_from_slice(challenge);
    let mut d = Drbg::new(b"dac");
    vector_key("dac").sign(&mut d, &tbs).0
}

struct Case {
    dac: Vec<u8>,
    pai: Vec<u8>,
    elements: Vec<u8>,
    signature: [u8; 64],
    basic: BasicInfo,
}

impl Case {
    fn new(cd: Vec<u8>) -> Self {
        let elements = elements(&cd, &NONCE, None);
        Self {
            dac: vector("dac.der"),
            pai: vector("pai.der"),
            signature: sign_dac(&elements, &CHALLENGE),
            elements,
            basic: basic(),
        }
    }

    fn run_with(&self, trust: &TrustStore, r: &dyn RevocationSource, l: &dyn Ledger) -> Report {
        verify(
            &Evidence {
                dac: &self.dac,
                pai: &self.pai,
                elements: &self.elements,
                signature: &self.signature,
                nonce: &NONCE,
                challenge: &CHALLENGE,
                basic: self.basic,
            },
            trust,
            r,
            l,
        )
    }

    fn run(&self) -> Report {
        self.run_with(&trust(), &NoRevocationData, &Offline)
    }
}

fn example() -> Case {
    Case::new(vector("cd1.cms"))
}

// req: CORE-6.2.3-007, CORE-6.2.3.1-003, CORE-6.2.3.1-004, CORE-6.2.3.1-005, CORE-6.2.3.1-008, CORE-6.2.3.1-010, CORE-6.2.3.1-012, CORE-6.2.3.1-013, CORE-6.2.3.1-014
#[test]
fn the_example_device_is_attested() {
    let r = example().run();
    assert!(r.attested(), "{:?}", r.failures);
    let d = r.device.unwrap();
    assert_eq!((d.vendor_id, d.product_id), (0xFFF1, 0x8000));
    assert!(d.certification.is_some());
}

// req: CORE-6.2.3.1-001, CORE-6.2.3.1-033, CORE-2.5.2-001
#[test]
fn offline_and_test_vendor_are_reported_not_refused() {
    let r = example().run();
    assert!(r.attested());
    assert!(r.notices.contains(&Notice::TestVendorId(0xFFF1)));
    assert!(r.notices.contains(&Notice::LedgerUnavailable));
    assert!(r.notices.contains(&Notice::RevocationUnavailable));
    assert!(is_test_vendor(0xFFF4) && !is_test_vendor(0xFFF5));
}

// req: CORE-6.2.3.1-004
#[test]
fn an_unknown_paa_fails() {
    let mut t = TrustStore::new();
    t.add_cd_signer_certificate(&vector("cd-signer.der"))
        .unwrap();
    let r = example().run_with(&t, &NoRevocationData, &Offline);
    assert!(r.failures.contains(&Failure::PaaNotTrusted));
}

// req: CORE-6.2.3.1-012
#[test]
fn a_wrong_nonce_fails() {
    let mut c = example();
    c.elements = elements(&vector("cd1.cms"), &[0; 32], None);
    c.signature = sign_dac(&c.elements, &CHALLENGE);
    assert_eq!(c.run().failures, vec![Failure::Nonce]);
}

// req: CORE-6.2.3.1-010, CORE-6.2.3.1-011
#[test]
fn a_signature_over_another_challenge_fails() {
    let mut c = example();
    c.signature = sign_dac(&c.elements, &[0; 16]);
    assert_eq!(c.run().failures, vec![Failure::Signature]);
}

// req: CORE-6.2.3.1-013, CORE-6.3.1-021
#[test]
fn a_cd_from_an_unknown_signer_fails() {
    let mut t = TrustStore::new();
    t.add_paa(&vector("paa.der")).unwrap();
    let r = example().run_with(&t, &NoRevocationData, &Offline);
    assert_eq!(r.failures, vec![Failure::CdSignerUnknown]);
}

// req: CORE-6.2.3.1-013
#[test]
fn a_cd_signed_by_another_key_fails() {
    let cd = example_cd();
    let mut d = Drbg::new(b"x");
    let forged =
        CertificationDeclaration::sign(&cd.elements, &cd.signer_key_id, &vector_key("dac"), &mut d);
    assert_eq!(Case::new(forged).run().failures, vec![Failure::CdSignature]);
}

// req: CORE-6.2.3.1-015
#[test]
fn cd_vendor_id_must_match_basic_information() {
    let mut c = example();
    c.basic.vendor_id = 0xFFF2;
    assert_eq!(c.run().failures, vec![Failure::CdVendorId]);
}

// req: CORE-6.2.3.1-016
#[test]
fn cd_product_ids_must_hold_basic_information_product_id() {
    let mut c = example();
    c.basic.product_id = 0x8123;
    assert_eq!(c.run().failures, vec![Failure::CdProductId]);
}

// req: CORE-6.2.3.1-023, CORE-6.2.3.1-024, CORE-6.2.3.1-025
#[test]
fn without_origin_the_dac_vendor_must_be_the_cd_vendor() {
    let c = Case::new(cd_with(|e| e.vendor_id = 0xFFF2));
    let mut c = c;
    c.basic.vendor_id = 0xFFF2;
    assert_eq!(c.run().failures, vec![Failure::CdDacVendorId]);
}

/// A CMS around raw eContent, signed by the example CD signing key: for
/// contents the elements type cannot hold.
fn cms_around(content: &[u8]) -> Vec<u8> {
    use weft_cert::cert::ecdsa_sig_der;
    use weft_cert::der::{tag, wrap};
    const SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
    const DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01];
    const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    const ECDSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
    let mut d = Drbg::new(b"raw cd");
    let sig = vector_key("cd-signer").sign(&mut d, content);
    let sha = wrap(tag::SEQUENCE, &wrap(tag::OID, SHA256));
    let mut eci = wrap(tag::OID, DATA);
    eci.extend(wrap(
        tag::context_constructed(0),
        &wrap(tag::OCTET_STRING, content),
    ));
    let mut si = wrap(tag::INTEGER, &[3]);
    si.extend(wrap(tag::context_primitive(0), &example_cd().signer_key_id));
    si.extend(&sha);
    si.extend(wrap(tag::SEQUENCE, &wrap(tag::OID, ECDSA_SHA256)));
    si.extend(wrap(tag::OCTET_STRING, &ecdsa_sig_der(&sig.0)));
    let mut sd = wrap(tag::INTEGER, &[3]);
    sd.extend(wrap(tag::SET, &sha));
    sd.extend(wrap(tag::SEQUENCE, &eci));
    sd.extend(wrap(tag::SET, &wrap(tag::SEQUENCE, &si)));
    let mut ci = wrap(tag::OID, SIGNED_DATA);
    ci.extend(wrap(tag::context_constructed(0), &wrap(tag::SEQUENCE, &sd)));
    wrap(tag::SEQUENCE, &ci)
}

// A CD with dac_origin_vendor_id but no dac_origin_product_id is not
// valid, though correctly signed; with both it is.
// req: CORE-6.2.3.1-017
#[test]
fn dac_origin_fields_come_together() {
    let mut e = example_cd().elements;
    e.dac_origin = Some((0xFFF1, 0x8000));
    let both = e.encode();
    assert!(Case::new(cms_around(&both)).run().attested());
    // Drop the product half: context tag 10, a two-byte unsigned.
    let at = both
        .windows(4)
        .position(|w| w == [0x25, 0x0A, 0x00, 0x80])
        .expect("tag 10");
    let mut half = both.clone();
    half.drain(at..at + 4);
    let r = Case::new(cms_around(&half)).run();
    assert!(
        matches!(r.failures.as_slice(), [Failure::Cd(_)]),
        "{:?}",
        r.failures
    );
}

// req: CORE-6.2.3.1-026, CORE-6.2.3.1-027
#[test]
fn without_origin_the_dac_product_must_be_listed() {
    let mut c = Case::new(cd_with(|e| e.product_ids = vec![0x8001]));
    c.basic.product_id = 0x8001;
    assert_eq!(c.run().failures, vec![Failure::CdDacProductId]);
}

// req: CORE-6.2.3.1-018, CORE-6.2.3.1-019, CORE-6.2.3.1-020, CORE-6.2.3.1-021, CORE-6.2.3.1-022
#[test]
fn with_origin_the_dac_must_match_the_origin() {
    // An origin that is the DAC's own: accepted although vendor_id differs.
    let mut c = Case::new(cd_with(|e| {
        e.vendor_id = 0xFFF2;
        e.product_ids = vec![0x1234];
        e.dac_origin = Some((0xFFF1, 0x8000));
    }));
    c.basic = BasicInfo {
        vendor_id: 0xFFF2,
        product_id: 0x1234,
        software_version: 7,
    };
    assert!(c.run().attested(), "{:?}", c.run().failures);
    // Another origin vendor.
    let mut c = Case::new(cd_with(|e| e.dac_origin = Some((0xFFF3, 0x8000))));
    c.basic = basic();
    assert_eq!(c.run().failures, vec![Failure::CdDacVendorId]);
    // Another origin product.
    let c = Case::new(cd_with(|e| e.dac_origin = Some((0xFFF1, 0x8001))));
    assert_eq!(c.run().failures, vec![Failure::CdDacProductId]);
}

// req: CORE-6.2.3.1-028, CORE-6.2.3.1-029
#[test]
fn authorized_paa_list_must_hold_the_paa() {
    let paa = vector("paa.der");
    let skid: [u8; 20] = X509::parse(&paa)
        .unwrap()
        .subject_key_id()
        .unwrap()
        .unwrap()
        .try_into()
        .unwrap();
    let c = Case::new(cd_with(|e| e.authorized_paa_list = Some(vec![skid])));
    assert!(c.run().attested());
    let c = Case::new(cd_with(|e| e.authorized_paa_list = Some(vec![[9; 20]])));
    assert_eq!(c.run().failures, vec![Failure::CdPaaNotAuthorized]);
}

// req: CORE-5.5-032
#[test]
fn a_provisional_cd_is_accepted_with_a_notice() {
    let c = Case::new(cd_with(|e| e.certification_type = 1));
    let r = c.run();
    assert!(r.attested());
    assert!(r.notices.contains(&Notice::ProvisionalCertification));
}

struct Dcl {
    id: Option<String>,
    firmware: Vec<Vec<u8>>,
}

impl Ledger for Dcl {
    fn certificate_id(&self, _: u16, _: u16, _: u32) -> LedgerAnswer<Option<String>> {
        LedgerAnswer::Known(self.id.clone())
    }
    fn firmware_information(&self, _: u16, _: u16, _: u32) -> LedgerAnswer<Vec<Vec<u8>>> {
        LedgerAnswer::Known(self.firmware.clone())
    }
}

// req: CORE-6.2.3.1-030, CORE-6.2.3.1-031, CORE-6.2.3.1-032
#[test]
fn certificate_id_is_checked_against_the_ledger_without_refusing() {
    let c = example();
    let id = example_cd().elements.certificate_id;
    let ok = Dcl {
        id: Some(id),
        firmware: vec![],
    };
    let r = c.run_with(&trust(), &NoRevocationData, &ok);
    assert!(r.attested());
    assert!(!r.notices.iter().any(|n| matches!(
        n,
        Notice::CertificateIdMismatch { .. } | Notice::SoftwareNotCertified
    )));
    let other = Dcl {
        id: Some("ZIG20142ZB330003-24".into()),
        firmware: vec![],
    };
    let r = c.run_with(&trust(), &NoRevocationData, &other);
    assert!(r.attested());
    assert!(
        r.notices
            .contains(&Notice::CertificateIdMismatch { certified: true })
    );
    let none = Dcl {
        id: None,
        firmware: vec![],
    };
    let r = c.run_with(&trust(), &NoRevocationData, &none);
    assert!(r.attested());
    assert!(r.notices.contains(&Notice::SoftwareNotCertified));
}

// req: CORE-6.2.3.1-034, CORE-6.3.2-012, CORE-6.3.2-013
#[test]
fn firmware_information_must_be_on_the_ledger() {
    let mut c = example();
    c.elements = elements(&vector("cd1.cms"), &NONCE, Some(b"\x30\x03\x02\x01\x00"));
    c.signature = sign_dac(&c.elements, &CHALLENGE);
    let l = Dcl {
        id: None,
        firmware: vec![b"\x30\x03\x02\x01\x00".to_vec()],
    };
    assert!(c.run_with(&trust(), &NoRevocationData, &l).attested());
    let l = Dcl {
        id: None,
        firmware: vec![b"\x30\x03\x02\x01\x01".to_vec()],
    };
    let r = c.run_with(&trust(), &NoRevocationData, &l);
    assert_eq!(r.failures, vec![Failure::Firmware]);
}

struct Revoke(bool, bool);

impl RevocationSource for Revoke {
    fn status(
        &self,
        _: &X509<'_>,
        _: &X509<'_>,
        role: weft_cert::attestation::Role,
    ) -> RevocationStatus {
        let r = match role {
            weft_cert::attestation::Role::Dac => self.0,
            _ => self.1,
        };
        if r {
            RevocationStatus::Revoked
        } else {
            RevocationStatus::NotRevoked
        }
    }
}

// req: CORE-6.2.3.1-007, CORE-6.2.4.2-001, CORE-5.5-031
#[test]
fn revoked_dac_and_pai_fail_with_their_own_reason() {
    let c = example();
    let r = c.run_with(&trust(), &Revoke(true, false), &Offline);
    assert_eq!(r.failures, vec![Failure::DacRevoked]);
    let r = c.run_with(&trust(), &Revoke(false, true), &Offline);
    assert_eq!(r.failures, vec![Failure::PaiRevoked]);
    let r = c.run_with(&trust(), &Revoke(false, false), &Offline);
    assert!(r.attested());
    assert!(!r.notices.contains(&Notice::RevocationUnavailable));
}

// req: CORE-6.2.4.2-002, CORE-6.2.4.2-003
#[test]
fn missing_revocation_data_is_a_notice() {
    let r = example().run();
    assert!(r.notices.contains(&Notice::RevocationUnavailable));
}

// req: CORE-6.2.3.1-006
#[test]
fn the_chain_is_checked_at_the_dac_not_before() {
    // Checked at the DAC's notBefore, not at today's time: the example
    // chain verifies regardless of the commissioner's clock.
    assert!(example().run().attested());
    // A DAC whose signature does not chain to the PAI is a chain failure.
    let mut c = example();
    c.dac = vector("pai.der");
    let r = c.run();
    assert!(!r.attested());
    assert!(r.failures.iter().any(|f| matches!(f, Failure::Chain(_))));
}

fn nocsr(csr: &[u8], nonce: &[u8]) -> Vec<u8> {
    Element::new(
        Tag::Anonymous,
        structure(vec![
            (1, Value::Bytes(csr.to_vec())),
            (2, Value::Bytes(nonce.to_vec())),
        ]),
    )
    .encode()
    .unwrap()
}

// req: CORE-6.4.6.1-010, CORE-6.4.6.1-012
#[test]
fn csr_response_checks() {
    let mut d = Drbg::new(b"op");
    let op = weft_crypto::KeyPair::generate(&mut d);
    let csr = weft_cert::csr::generate(&op, &mut d);
    let dac_pk = X509::parse(&vector("dac.der")).unwrap().public_key.unwrap();
    let e = nocsr(&csr, &NONCE);
    let s = sign_dac(&e, &CHALLENGE);
    assert_eq!(
        verify_csr_response(&e, &s, &dac_pk, &CHALLENGE, &NONCE),
        Ok(op.public_key().to_uncompressed())
    );
    assert_eq!(
        verify_csr_response(&e, &s, &dac_pk, &[0; 16], &NONCE),
        Err(CsrError::Signature)
    );
    let e2 = nocsr(&csr, &[1; 32]);
    let s2 = sign_dac(&e2, &CHALLENGE);
    assert_eq!(
        verify_csr_response(&e2, &s2, &dac_pk, &CHALLENGE, &NONCE),
        Err(CsrError::Nonce)
    );
    let mut bad = csr.clone();
    let n = bad.len();
    bad[n - 1] ^= 1;
    let e3 = nocsr(&bad, &NONCE);
    let s3 = sign_dac(&e3, &CHALLENGE);
    assert_eq!(
        verify_csr_response(&e3, &s3, &dac_pk, &CHALLENGE, &NONCE),
        Err(CsrError::Csr)
    );
}
