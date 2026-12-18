//! The rules of 6.5.6.3, 6.5.12 and 6.5.14, one broken at a time.

use weft_cert::cert::{Extension, key_identifier, key_purpose, key_usage};
use weft_cert::der::{self, tag};
use weft_cert::dn::{self, AttrValue, Attribute};
use weft_cert::{CertError, ChainTime, MatterCert, verify_noc_chain, verify_noc_chain_at};
use weft_crypto::{Drbg, KeyPair};
use weft_tlv::{Element, Tag, Value};

fn v(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

/// The private key in an EC PRIVATE KEY (RFC 5915) structure.
fn key(name: &str) -> KeyPair {
    let k = v(&format!("{name}.key.der"));
    let seq = der::single(&k, tag::SEQUENCE).unwrap();
    let mut r = der::Reader::new(seq.contents);
    r.expect(tag::INTEGER).unwrap();
    KeyPair::from_private_bytes(r.expect(tag::OCTET_STRING).unwrap().contents).unwrap()
}

fn drbg() -> Drbg {
    Drbg::new(b"cert rules")
}

const AT: u32 = 662_688_000;

/// The example NOC, changed by `f` and signed again by the example ICAC.
fn noc_with(f: impl FnOnce(&mut MatterCert)) -> Vec<u8> {
    let mut c = MatterCert::decode(&v("noc.tlv")).unwrap();
    f(&mut c);
    c.sign(&key("icac"), &mut drbg());
    c.encode()
}

fn icac_with(f: impl FnOnce(&mut MatterCert)) -> Vec<u8> {
    let mut c = MatterCert::decode(&v("icac.tlv")).unwrap();
    f(&mut c);
    c.sign(&key("rcac"), &mut drbg());
    c.encode()
}

fn rcac_with(f: impl FnOnce(&mut MatterCert)) -> Vec<u8> {
    let mut c = MatterCert::decode(&v("rcac.tlv")).unwrap();
    f(&mut c);
    c.sign(&key("rcac"), &mut drbg());
    c.encode()
}

fn invalid(tlv: &[u8]) -> bool {
    matches!(MatterCert::decode(tlv), Err(CertError::Invalid(_)))
}

fn attr(tag: u8, value: u64) -> Attribute {
    Attribute {
        tag,
        value: AttrValue::Id(value),
    }
}

fn text(tag: u8, s: &str) -> Attribute {
    Attribute {
        tag,
        value: AttrValue::Text(s.into()),
    }
}

/// The example NOC as a TLV tree, changed by `f`.
fn tree_with(f: impl FnOnce(&mut Vec<Element>)) -> Vec<u8> {
    let mut el = Element::decode(&v("noc.tlv")).unwrap();
    let Value::Structure(m) = &mut el.value else {
        panic!()
    };
    f(m);
    el.encode().unwrap()
}

// A re-signed certificate still verifies: the helpers work.
#[test]
fn resigned_examples_verify() {
    let id = verify_noc_chain(
        &noc_with(|_| {}),
        Some(&icac_with(|_| {})),
        &rcac_with(|_| {}),
        AT,
    )
    .unwrap();
    assert_eq!(id.node_id, 0xDEDE_DEDE_0001_0001);
}

// Structure: unknown elements, order, types, lengths, OID values.
// req: CORE-6.5.4-001, CORE-6.5.4-002, CORE-6.5.5-001, CORE-6.5.5-002, CORE-6.5.5-003
// req: CORE-6.5.6-001, CORE-6.5.6-002, CORE-6.5.7-001, CORE-6.5.7-002, CORE-6.5.7-003, CORE-6.5.8-001, CORE-6.5.9-001
// req: CORE-6.5.10-001, CORE-6.5.10-002, CORE-6.5.11-001, CORE-6.5.13-001, CORE-6.5.14-001
#[test]
fn structure_rules() {
    assert!(invalid(&tree_with(
        |m| m.push(Element::new(Tag::Context(12), Value::Unsigned(1)))
    )));
    assert!(invalid(&tree_with(|m| m.swap(3, 4))));
    assert!(invalid(&tree_with(|m| m[1].value = Value::Signed(1))));
    assert!(invalid(&tree_with(|m| m[1].value = Value::Unsigned(2))));
    assert!(invalid(&tree_with(|m| m[6].value = Value::Unsigned(2))));
    assert!(invalid(&tree_with(|m| m[7].value = Value::Unsigned(2))));
    assert!(invalid(&tree_with(
        |m| m[0].value = Value::Bytes(vec![1; 21])
    )));
    assert!(invalid(&tree_with(|m| m[0].value = Value::Bytes(vec![]))));
    assert!(invalid(&tree_with(
        |m| m[3].value = Value::Unsigned(1 << 32)
    )));
    assert!(invalid(&tree_with(
        |m| m[8].value = Value::Bytes(vec![4; 65])
    )));
    assert!(invalid(&tree_with(
        |m| m[10].value = Value::Bytes(vec![0; 63])
    )));
    assert!(invalid(&tree_with(
        |m| m[2].value = Value::Structure(vec![])
    )));
    assert!(invalid(&tree_with(|m| {
        m.remove(9);
    })));
    // Serial numbers up to 20 octets are fine.
    assert!(MatterCert::decode(&noc_with(|c| c.serial = vec![0x7F; 20])).is_ok());
}

// Extensions: types, lengths, flags, repeats, criticality.
// req: CORE-6.5.11-002, CORE-6.5.11.1-001, CORE-6.5.11.1-002, CORE-6.5.11.1-003, CORE-6.5.11.1-004
// req: CORE-6.5.11.2-001, CORE-6.5.11.2-002, CORE-6.5.11.2-003, CORE-6.5.11.3-001, CORE-6.5.11.3-002
// req: CORE-6.5.11.3-003, CORE-6.5.11.3-004, CORE-6.5.11.3-005, CORE-6.5.11.4-001, CORE-6.5.11.4-002
// req: CORE-6.5.11.4-003, CORE-6.5.11.4-004, CORE-6.5.11.4-005, CORE-6.5.11.5-001, CORE-6.5.11.5-002
// req: CORE-6.5.11.5-003, CORE-6.5.11.5-004, CORE-6.5.11.5-005, CORE-6.5.11.6-001, CORE-6.5.11.6-002
// req: CORE-6.5.11.6-003, CORE-6.5.11.6-004, CORE-6.1.2-001, CORE-6.5.14-002
#[test]
fn extension_rules() {
    let ext = |f: fn(&mut Vec<Element>)| {
        tree_with(|m| {
            let Value::List(l) = &mut m[9].value else {
                panic!()
            };
            f(l)
        })
    };
    // Key identifiers of 19 octets.
    assert!(invalid(&ext(|l| l[3].value = Value::Bytes(vec![0; 19]))));
    // An undefined key-usage flag.
    assert!(invalid(&noc_with(
        |c| c.extensions[1] = Extension::KeyUsage(0x201)
    )));
    // An undefined key purpose.
    assert!(invalid(&ext(|l| {
        l[2].value = Value::Array(vec![Element::anonymous(Value::Unsigned(7))])
    })));
    // A repeated extension.
    assert!(invalid(&noc_with(|c| c
        .extensions
        .push(Extension::KeyUsage(1)))));
    // path-len-constraint without is-ca.
    assert!(invalid(&noc_with(|c| {
        c.extensions[0] = Extension::BasicConstraints {
            is_ca: false,
            path_len: Some(1),
        }
    })));
    // A non-critical future extension is carried and signed over...
    let future = |critical: bool| {
        let mut e = der::wrap(tag::OID, &der::oid_contents(&[1, 2, 3, 4]));
        if critical {
            der::element(&mut e, tag::BOOLEAN, &[0xFF]);
        }
        der::element(&mut e, tag::OCTET_STRING, &[0x05, 0x00]);
        der::wrap(tag::SEQUENCE, &e)
    };
    let noc = noc_with(|c| c.extensions.push(Extension::Future(future(false))));
    let c = MatterCert::decode(&noc).unwrap();
    assert!(
        c.to_x509()
            .windows(future(false).len())
            .any(|w| w == future(false))
    );
    assert!(verify_noc_chain(&noc, Some(&v("icac.tlv")), &v("rcac.tlv"), AT).is_ok());
    // ...a critical one makes the certificate fail.
    assert_eq!(
        MatterCert::decode(&noc_with(|c| c
            .extensions
            .push(Extension::Future(future(true))))),
        Err(CertError::UnsupportedCriticalExtension)
    );
    // Basic constraints, key usage and EKU are critical in X.509; the key
    // identifiers are not. The example DER shows it; check one flag.
    let x = MatterCert::decode(&v("noc.tlv")).unwrap().to_x509();
    let skid = [0x06, 0x03, 0x55, 0x1D, 0x0E, 0x04, 0x16];
    assert!(
        x.windows(skid.len()).any(|w| w == skid),
        "no critical flag on the SKID"
    );
    let bc = [0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF];
    assert!(
        x.windows(bc.len()).any(|w| w == bc),
        "critical basic constraints"
    );
    // The SKID is SHA-1 of the public key.
    let c = MatterCert::decode(&v("rcac.tlv")).unwrap();
    assert_eq!(c.subject_key_id(), Some(&key_identifier(&c.public_key)));
}

// The NOC subject DN rules.
// req: CORE-6.5.6.3-001, CORE-6.5.6.3-002, CORE-6.5.6.3-003, CORE-6.5.6.3-004, CORE-6.5.6.3-005
// req: CORE-6.5.6.3-006, CORE-6.5.6.3-007, CORE-6.5.6.3-008, CORE-6.5.6.3-009, CORE-6.5.6.3-028
// req: CORE-6.5.6.3-029, CORE-6.5.6.4-001, CORE-6.5.6.1-001, CORE-2.5.1-001
#[test]
fn noc_dn_rules() {
    let with = |a: Vec<Attribute>| noc_with(|c| c.subject.0 = a);
    let node = attr(dn::NODE_ID, 1);
    let fab = attr(dn::FABRIC_ID, 7);
    assert!(!invalid(&with(vec![node.clone(), fab.clone()])));
    assert!(invalid(&with(vec![fab.clone()])), "no node ID");
    assert!(invalid(&with(vec![node.clone()])), "no fabric ID");
    assert!(invalid(&with(vec![
        node.clone(),
        node.clone(),
        fab.clone()
    ])));
    assert!(
        invalid(&with(vec![attr(dn::NODE_ID, 0), fab.clone()])),
        "node ID 0"
    );
    assert!(invalid(&with(vec![
        attr(dn::NODE_ID, 0xFFFF_FFF0_0000_0000),
        fab.clone()
    ])));
    assert!(
        invalid(&with(vec![node.clone(), attr(dn::FABRIC_ID, 0)])),
        "fabric ID 0"
    );
    assert!(invalid(&with(vec![
        node.clone(),
        fab.clone(),
        attr(dn::RCAC_ID, 1)
    ])));
    assert!(invalid(&with(vec![
        node.clone(),
        fab.clone(),
        attr(dn::ICAC_ID, 1)
    ])));
    assert!(invalid(&with(vec![
        node.clone(),
        fab.clone(),
        attr(dn::VVS_ID, 1)
    ])));
    // CATs: up to three, distinct identifiers, version not 0.
    let cat = |v| attr(dn::NOC_CAT, v);
    let ok = with(vec![
        cat(0xABCD_0004),
        node.clone(),
        cat(0xABCE_0018),
        fab.clone(),
        cat(0xABCF_0002),
    ]);
    assert_eq!(
        MatterCert::decode(&ok).unwrap().subject.cats(),
        [0xABCD_0004, 0xABCE_0018, 0xABCF_0002]
    );
    assert!(invalid(&with(vec![
        node.clone(),
        fab.clone(),
        cat(0xABCD_0004),
        cat(0xABCD_0002)
    ])));
    assert!(invalid(&with(vec![
        node.clone(),
        fab.clone(),
        cat(0xABCD_0000)
    ])));
    assert!(invalid(&with(vec![
        node.clone(),
        fab.clone(),
        cat(0x1_0000_0001)
    ])));
    // Five RDNs are accepted, six are not.
    let cn = text(dn::COMMON_NAME, "NOC Example");
    assert!(!invalid(&with(vec![
        cn.clone(),
        node.clone(),
        fab.clone(),
        cat(0x0001_0001),
        cat(0x0002_0001)
    ])));
    assert!(invalid(&with(vec![
        cn.clone(),
        cn,
        node,
        fab,
        cat(0x0001_0001),
        cat(0x0002_0001)
    ])));
}

// The CA subject DN rules and the extension rules per type.
// req: CORE-6.5.6.3-010, CORE-6.5.6.3-011, CORE-6.5.6.3-012, CORE-6.5.6.3-013, CORE-6.5.6.3-014
// req: CORE-6.5.6.3-015, CORE-6.5.6.3-016, CORE-6.5.6.3-017, CORE-6.5.6.3-018, CORE-6.5.6.3-019
// req: CORE-6.5.6.3-020, CORE-6.5.6.3-021, CORE-6.5.12-001, CORE-6.5.12-002, CORE-6.5.12-003
// req: CORE-6.5.12-004, CORE-6.5.12-005, CORE-6.5.12-006, CORE-6.5.12-007, CORE-6.5.12-008
// req: CORE-6.5.12-009, CORE-6.5.12-010, CORE-6.5.12-011, CORE-6.5.12-012
#[test]
fn ca_and_extension_profiles() {
    // ICAC: no node ID, no CATs; at most one non-zero fabric ID.
    assert!(invalid(&icac_with(|c| c
        .subject
        .0
        .push(attr(dn::NODE_ID, 1)))));
    assert!(invalid(&icac_with(|c| c
        .subject
        .0
        .push(attr(dn::NOC_CAT, 0x0001_0001)))));
    assert!(invalid(&icac_with(|c| c
        .subject
        .0
        .push(attr(dn::FABRIC_ID, 0)))));
    assert!(!invalid(&icac_with(|c| c
        .subject
        .0
        .push(attr(dn::FABRIC_ID, 0xFAB0_0000_0000_001D)))));
    // RCAC: same, and its AKID is its SKID.
    assert!(invalid(&rcac_with(|c| c
        .subject
        .0
        .push(attr(dn::ICAC_ID, 1)))));
    assert!(invalid(&rcac_with(
        |c| c.extensions[3] = Extension::AuthorityKeyId([9; 20])
    )));
    // A CA is a CA, signs certificates and CRLs, and has no EKU.
    assert!(invalid(&icac_with(|c| {
        c.extensions[0] = Extension::BasicConstraints {
            is_ca: false,
            path_len: None,
        }
    })));
    assert!(invalid(&icac_with(
        |c| c.extensions[1] = Extension::KeyUsage(key_usage::KEY_CERT_SIGN)
    )));
    assert!(invalid(&icac_with(|c| {
        c.extensions[1] = Extension::KeyUsage(
            key_usage::KEY_CERT_SIGN | key_usage::CRL_SIGN | key_usage::KEY_AGREEMENT,
        )
    })));
    assert!(!invalid(&icac_with(|c| {
        c.extensions[1] = Extension::KeyUsage(
            key_usage::KEY_CERT_SIGN | key_usage::CRL_SIGN | key_usage::DIGITAL_SIGNATURE,
        )
    })));
    assert!(invalid(&icac_with(|c| c
        .extensions
        .push(Extension::ExtendedKeyUsage(vec![1])))));
    assert!(
        invalid(&icac_with(|c| {
            c.extensions.remove(2);
        })),
        "no SKID"
    );
    // A NOC: not a CA, digitalSignature only, serverAuth and clientAuth.
    assert!(invalid(&noc_with(|c| c.extensions[1] =
        Extension::KeyUsage(
            key_usage::DIGITAL_SIGNATURE | key_usage::KEY_AGREEMENT
        ))));
    assert!(invalid(&noc_with(
        |c| c.extensions[2] = Extension::ExtendedKeyUsage(vec![key_purpose::CLIENT_AUTH])
    )));
    assert!(invalid(&noc_with(|c| {
        c.extensions[2] = Extension::ExtendedKeyUsage(vec![1, 2, 3])
    })));
    assert!(!invalid(&noc_with(|c| {
        c.extensions[2] =
            Extension::ExtendedKeyUsage(vec![key_purpose::SERVER_AUTH, key_purpose::CLIENT_AUTH])
    })));
    assert!(
        invalid(&noc_with(|c| {
            c.extensions.remove(4);
        })),
        "no AKID"
    );
    assert!(invalid(&noc_with(|c| {
        c.extensions[0] = Extension::BasicConstraints {
            is_ca: true,
            path_len: None,
        }
    })));
    // No Matter type at all, or two.
    assert!(invalid(&noc_with(
        |c| c.subject.0 = vec![text(dn::COMMON_NAME, "x")]
    )));
    assert!(invalid(&noc_with(|c| c
        .subject
        .0
        .push(attr(dn::FIRMWARE_SIGNING_ID, 1)))));
}

// Chain-level rules: fabric IDs agree, path length, the root signs itself.
// req: CORE-6.5.6.3-027, CORE-3.5.5-001, CORE-6.4.5.1-001
#[test]
fn chain_rules() {
    let (noc, rcac) = (v("noc.tlv"), v("rcac.tlv"));
    let wrong_fabric = icac_with(|c| c.subject.0.push(attr(dn::FABRIC_ID, 1)));
    assert!(matches!(
        verify_noc_chain(&noc, Some(&wrong_fabric), &rcac, AT),
        Err(CertError::Chain(_))
    ));
    let right_fabric = icac_with(|c| c.subject.0.push(attr(dn::FABRIC_ID, 0xFAB0_0000_0000_001D)));
    // The NOC names the ICAC's old subject as issuer, so re-issue it.
    let icac_subject = MatterCert::decode(&right_fabric).unwrap().subject;
    let noc2 = noc_with(|c| c.issuer = icac_subject);
    assert!(verify_noc_chain(&noc2, Some(&right_fabric), &rcac, AT).is_ok());
    let root0 = rcac_with(|c| {
        c.extensions[0] = Extension::BasicConstraints {
            is_ca: true,
            path_len: Some(0),
        }
    });
    let icac_under_root0 = icac_with(|_| {});
    assert!(matches!(
        verify_noc_chain(&noc, Some(&icac_under_root0), &root0, AT),
        Err(CertError::Chain("path length constraint"))
    ));
    // A root whose signature is not its own.
    let mut r = MatterCert::decode(&rcac).unwrap();
    r.sign(&key("icac"), &mut drbg());
    assert_eq!(
        verify_noc_chain(&noc, Some(&v("icac.tlv")), &r.encode(), AT),
        Err(CertError::BadSignature)
    );
}

// Size limits.
// req: CORE-6.1.3-001, CORE-6.1.3-002, CORE-6.1.3-003, CORE-6.1.3-004
#[test]
fn size_limits() {
    let mut big = v("noc.tlv");
    big.resize(401, 0);
    assert_eq!(MatterCert::decode(&big), Err(CertError::TooLarge));
    // A long common name pushes the TLV form over 400 octets.
    let long = noc_with(|c| c.subject.0.push(text(dn::COMMON_NAME, &"x".repeat(150))));
    assert_eq!(MatterCert::decode(&long), Err(CertError::TooLarge));
}

// Matter-specific attributes become fixed-width uppercase hex
// UTF8String in X.509; PrintableString and IA5String forms follow the
// tag.
// req: CORE-6.1.1-001, CORE-6.1.1-002, CORE-6.1.1-003, CORE-6.5.6.3-030, CORE-6.5.6.1-002
#[test]
fn dn_x509_forms() {
    let c = MatterCert::decode(&noc_with(|c| {
        c.subject.0 = vec![
            attr(dn::NODE_ID, 0x0123_4567_89AB_CDEF),
            attr(dn::FABRIC_ID, 1),
            attr(dn::NOC_CAT, 0xAA_33CC),
            text(dn::COMMON_NAME | dn::PRINTABLE, "Printable"),
            text(dn::DOMAIN_COMPONENT, "example"),
        ]
    }))
    .unwrap();
    let x = c.to_x509();
    let has = |needle: &[u8]| x.windows(needle.len()).any(|w| w == needle);
    assert!(has(&der::wrap(tag::UTF8_STRING, b"0123456789ABCDEF")));
    assert!(has(&der::wrap(tag::UTF8_STRING, b"0000000000000001")));
    assert!(has(&der::wrap(tag::UTF8_STRING, b"00AA33CC")));
    assert!(has(&der::wrap(tag::PRINTABLE_STRING, b"Printable")));
    assert!(has(&der::wrap(tag::IA5_STRING, b"example")));
    // Not every string is printable.
    assert!(invalid(&noc_with(|c| c
        .subject
        .0
        .push(text(dn::COMMON_NAME | dn::PRINTABLE, "a@b")))));
}

// Vendor Verification Signer and firmware signing certificates.
// req: CORE-6.5.6.3-022, CORE-6.5.6.3-023, CORE-6.5.6.3-024, CORE-6.5.6.3-025, CORE-6.5.12-013
// req: CORE-6.5.12-014, CORE-6.5.12-015, CORE-6.5.12-016, CORE-6.5.12-018, CORE-6.5.12-019
// req: CORE-6.5.12-020, CORE-6.5.12-021, CORE-6.5.12-022, CORE-6.5.12-023
#[test]
fn vvsc_and_firmware_profiles() {
    use weft_cert::CertType;
    let leaf = |subject: Vec<Attribute>, eku: Option<Vec<u8>>| {
        noc_with(|c| {
            c.subject.0 = subject;
            c.extensions
                .retain(|e| !matches!(e, Extension::ExtendedKeyUsage(_)));
            if let Some(p) = eku {
                c.extensions.insert(2, Extension::ExtendedKeyUsage(p));
            }
        })
    };
    let vvs = vec![
        text(dn::COMMON_NAME, "Acme Vendor Verification"),
        attr(dn::VVS_ID, 0xEFFF_0011_9988_7766),
    ];
    let c = MatterCert::decode(&leaf(vvs.clone(), None)).unwrap();
    assert_eq!(c.cert_type().unwrap(), CertType::Vvsc);
    let mut with_fabric = vvs.clone();
    with_fabric.push(attr(dn::FABRIC_ID, 1));
    assert!(invalid(&leaf(with_fabric, None)));
    let mut with_cat = vvs.clone();
    with_cat.push(attr(dn::NOC_CAT, 0x0001_0001));
    assert!(invalid(&leaf(with_cat, None)));
    let fw = vec![attr(dn::FIRMWARE_SIGNING_ID, 5)];
    let c = MatterCert::decode(&leaf(fw.clone(), Some(vec![key_purpose::CODE_SIGNING]))).unwrap();
    assert_eq!(c.cert_type().unwrap(), CertType::FirmwareSigning);
    assert!(invalid(&leaf(fw.clone(), None)), "no codeSigning");
    assert!(invalid(&leaf(
        fw,
        Some(vec![key_purpose::CODE_SIGNING, key_purpose::CLIENT_AUTH])
    )));
}

// The current time of 3.5.6: a trusted clock is applied as is; the Last
// Known Good UTC Time refuses only what has certainly expired.
// req: CORE-3.5.6-001, CORE-3.5.6-002, CORE-3.5.6-003
#[test]
fn chain_time() {
    let (icac, rcac) = (icac_with(|_| {}), rcac_with(|_| {}));
    let later = noc_with(|c| {
        c.not_before = AT + 1000;
        c.not_after = 0;
    });
    let check = |noc: &[u8], t| verify_noc_chain_at(noc, Some(&icac), &rcac, t).map(|_| ());
    assert_eq!(
        check(&later, ChainTime::Trusted(AT)),
        Err(CertError::Validity)
    );
    assert_eq!(check(&later, ChainTime::LastKnownGood(AT)), Ok(()));
    let expired = noc_with(|c| c.not_after = AT - 1);
    assert_eq!(
        check(&expired, ChainTime::Trusted(AT)),
        Err(CertError::Validity)
    );
    assert_eq!(
        check(&expired, ChainTime::LastKnownGood(AT)),
        Err(CertError::Validity)
    );
    // No common time: the NOC starts after the ICAC ends.
    let icac_short = icac_with(|c| c.not_after = AT + 10);
    let r = verify_noc_chain_at(
        &later,
        Some(&icac_short),
        &rcac,
        ChainTime::LastKnownGood(AT),
    );
    assert_eq!(r.map(|_| ()), Err(CertError::Validity));
    // A fault other than validity is still reported.
    let bad = noc_with(|c| c.not_before = AT + 1000);
    let mut bad = bad.clone();
    let n = bad.len();
    bad[n - 1] ^= 1;
    assert!(matches!(
        verify_noc_chain_at(&bad, Some(&icac), &rcac, ChainTime::LastKnownGood(AT)),
        Err(CertError::BadSignature | CertError::Invalid(_))
    ));
}
