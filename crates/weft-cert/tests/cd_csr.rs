//! The Certification Declaration test vectors of F.1, and the CSR.

use weft_cert::cd::{CdError, CertificationDeclaration, CertificationElements};
use weft_cert::der::{self, tag};
use weft_cert::x509::X509;
use weft_crypto::{Drbg, KeyPair};

fn v(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn key(name: &str) -> KeyPair {
    let k = v(&format!("{name}.key.der"));
    let seq = der::single(&k, tag::SEQUENCE).unwrap();
    let mut r = der::Reader::new(seq.contents);
    r.expect(tag::INTEGER).unwrap();
    KeyPair::from_private_bytes(r.expect(tag::OCTET_STRING).unwrap().contents).unwrap()
}

// Both examples of F.1 parse, verify with the sample signing certificate,
// and their elements re-encode to the TLV given.
// req: CORE-6.3.1-001, CORE-6.3.1-002, CORE-6.3.1-003, CORE-6.3.1-004, CORE-6.3.1-006
// req: CORE-6.3.1-008, CORE-6.3.1-010, CORE-6.3.1-011, CORE-6.3.1-012, CORE-6.3.1-014
// req: CORE-6.3.1-016, CORE-6.3.1-017, CORE-6.3.1-018, CORE-6.3.1-019, CORE-6.3.1-020
// req: CORE-6.3.1-022
#[test]
fn f1_vectors() {
    let signer_der = v("cd-signer.der");
    let signer = X509::parse(&signer_der).unwrap();
    let pk = signer.key().unwrap();
    for i in [1, 2] {
        let cd = CertificationDeclaration::parse(&v(&format!("cd{i}.cms"))).unwrap();
        cd.verify(&pk).unwrap();
        assert_eq!(cd.content, v(&format!("cd{i}.tlv")));
        assert_eq!(cd.elements.encode(), cd.content);
        assert_eq!(
            Some(&cd.signer_key_id[..]),
            signer.subject_key_id().unwrap()
        );
    }
    let cd1 = CertificationDeclaration::parse(&v("cd1.cms"))
        .unwrap()
        .elements;
    assert_eq!(
        cd1,
        CertificationElements {
            format_version: 1,
            vendor_id: 0xFFF1,
            product_ids: vec![0x8000],
            device_type_id: 0x1234,
            certificate_id: "ZIG20141ZB330001-24".into(),
            security_level: 0,
            security_information: 0,
            version_number: 0x2694,
            certification_type: 0,
            dac_origin: None,
            authorized_paa_list: None,
        }
    );
    let cd2 = CertificationDeclaration::parse(&v("cd2.cms"))
        .unwrap()
        .elements;
    assert_eq!(cd2.product_ids, [0x8001, 0x8002]);
    assert_eq!(cd2.dac_origin, Some((0xFFF1, 0x8000)));
    assert_eq!(
        cd2.authorized_paa_list.unwrap()[0][..4],
        [0x78, 0x5C, 0xE7, 0x05]
    );
    // Signing anew gives the same structure around a fresh signature.
    let again = CertificationDeclaration::sign(
        &cd1,
        signer.subject_key_id().unwrap().unwrap(),
        &key("cd-signer"),
        &mut Drbg::new(b"cd"),
    );
    let p = CertificationDeclaration::parse(&again).unwrap();
    p.verify(&pk).unwrap();
    assert_eq!(p.content, v("cd1.tlv"));
    // A changed byte in the content breaks the signature.
    let mut bad = v("cd1.cms");
    let at = bad.windows(4).position(|w| w == b"ZIG2").unwrap();
    bad[at] = b'X';
    assert_eq!(
        CertificationDeclaration::parse(&bad).unwrap().verify(&pk),
        Err(CdError::Signature)
    );
}

// Schema rules: unknown tags ignored, origin fields together, lengths.
// req: CORE-6.3.1-007, CORE-6.3.1-009, CORE-6.3.1-013, CORE-6.3.1-015
#[test]
fn elements_schema() {
    let mut e = CertificationElements::decode(&v("cd1.tlv")).unwrap();
    // An unknown context tag after the known ones is ignored.
    let mut tlv = e.encode();
    tlv.pop();
    tlv.extend([0x24, 0x0C, 0x07, 0x18]);
    assert_eq!(CertificationElements::decode(&tlv).unwrap(), e);
    // Reserved fields are read whatever their value.
    e.security_level = 3;
    assert_eq!(
        CertificationElements::decode(&e.encode())
            .unwrap()
            .security_level,
        3
    );
    // One origin field without the other.
    let mut tlv = e.encode();
    tlv.pop();
    tlv.extend([0x25, 0x09, 0xF1, 0xFF, 0x18]);
    assert!(CertificationElements::decode(&tlv).is_err());
    e.certificate_id = "short".into();
    assert!(CertificationElements::decode(&e.encode()).is_err());
    e.certificate_id = "ZIG20141ZB330001-24".into();
    e.product_ids = vec![];
    assert!(CertificationElements::decode(&e.encode()).is_err());
    e.product_ids = vec![1; 101];
    assert!(CertificationElements::decode(&e.encode()).is_err());
}

// The NOCSR is PKCS #10 with a valid inner signature.
// req: CORE-6.4.6.1-003, CORE-6.4.6.1-007, CORE-6.4.6.1-008, CORE-6.4.6.1-013, CORE-6.4.7-001
#[test]
fn csr() {
    let mut d = Drbg::new(b"csr");
    let k = KeyPair::generate(&mut d);
    let csr = weft_cert::csr::generate(&k, &mut d);
    assert_eq!(
        weft_cert::csr::verify(&csr).unwrap(),
        k.public_key().to_uncompressed()
    );
    let mut bad = csr.clone();
    let n = bad.len();
    bad[n - 1] ^= 1;
    assert!(weft_cert::csr::verify(&bad).is_err());
    assert!(csr.len() <= 400);
}

// Writes a CSR for checking with outside tools: WEFT_CSR_OUT=path.
#[test]
fn csr_for_outside_tools() {
    if let Ok(path) = std::env::var("WEFT_CSR_OUT") {
        let mut d = Drbg::new(b"csr out");
        let k = KeyPair::generate(&mut d);
        std::fs::write(path, weft_cert::csr::generate(&k, &mut d)).unwrap();
    }
}
