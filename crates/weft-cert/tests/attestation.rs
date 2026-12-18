//! The Device Attestation PKI (6.2.2) against the examples of the spec and
//! certificates built to break one rule at a time.

use weft_cert::attestation::{AttestationError, Role, check, verify_dac_chain, vid_pid};
use weft_cert::cert::{key_identifier, spki_der};
use weft_cert::der::{self, tag};
use weft_cert::time::Civil;
use weft_cert::x509::{Name, X509, oid};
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

// The example chain of 6.2.2.3 to 6.2.2.5 verifies, with the Vendor and
// Product IDs in Matter-specific attributes or in commonName.
// req: CORE-6.2.2-001, CORE-6.2.2-002, CORE-6.2.2-003, CORE-6.2.2-004, CORE-6.2.2.1-001
#[test]
fn spec_example_chain() {
    for dac in ["dac.der", "dac-fallback.der"] {
        let info = verify_dac_chain(&v(dac), &v("pai.der"), &v("paa.der")).unwrap();
        assert_eq!(
            (info.vid, info.pid, info.pai_pid, info.paa_vid),
            (0xFFF1, 0x8000, Some(0x8000), Some(0xFFF1))
        );
        assert_eq!(info.public_key, key("dac").public_key().to_uncompressed());
    }
    // Chains of the wrong shape.
    assert!(verify_dac_chain(&v("pai.der"), &v("pai.der"), &v("paa.der")).is_err());
    assert!(verify_dac_chain(&v("dac.der"), &v("paa.der"), &v("paa.der")).is_err());
}

fn cn(s: &str) -> Name<'static> {
    let mut atv = der::wrap(tag::OID, oid::COMMON_NAME);
    atv.extend(der::wrap(tag::UTF8_STRING, s.as_bytes()));
    let name = der::wrap(
        tag::SEQUENCE,
        &der::wrap(tag::SET, &der::wrap(tag::SEQUENCE, &atv)),
    );
    let raw: &'static [u8] = Box::leak(name.into_boxed_slice());
    let t = der::single(raw, tag::SEQUENCE).unwrap();
    // Parse through a throwaway certificate-free path: Name::parse is
    // private, so read the RDNs by hand.
    let mut rdns = Vec::new();
    let mut r = der::Reader::new(t.contents);
    while !r.is_empty() {
        let set = r.expect(tag::SET).unwrap();
        let seq = der::single(set.contents, tag::SEQUENCE).unwrap();
        let mut a = der::Reader::new(seq.contents);
        let o = a.expect(tag::OID).unwrap().contents;
        let val = a.read().unwrap();
        rdns.push(vec![weft_cert::x509::Atv {
            oid: o,
            tag: val.tag,
            value: val.contents,
        }]);
    }
    Name { raw, rdns }
}

// Matter-specific attributes switch the fallback off for the whole name,
// and their positions follow MatterDACName and MatterPAName.
// req: CORE-6.2.2-005, CORE-6.2.2-006, CORE-6.2.2.2-006, CORE-6.2.2.2-007, CORE-6.2.2.2-008
#[test]
fn preferred_method_and_positions() {
    let mut b = Builder::dac();
    b.subject = name(&[
        (CN, "DAC Mvid:FFF2 Mpid:0001"),
        (VID, "FFF1"),
        (PID, "8000"),
    ]);
    let d = b.build("pai");
    let c = check(&d, Role::Dac).unwrap();
    assert_eq!(
        (c.vid, c.pid),
        (Some(0xFFF1), Some(0x8000)),
        "commonName not parsed"
    );
    // A malformed Mvid: is not even looked at.
    b.subject = name(&[(CN, "DAC Mvid:zz"), (VID, "FFF1"), (PID, "8000")]);
    assert!(check(&b.build("pai"), Role::Dac).is_ok());
    // Positions.
    b.subject = name(&[(VID, "FFF1"), (PID, "8000"), (CN, "DAC")]);
    assert!(profile_err(check(&b.build("pai"), Role::Dac).map(|_| ())));
    b.subject = name(&[(CN, "DAC"), (PID, "8000"), (VID, "FFF1")]);
    assert!(profile_err(check(&b.build("pai"), Role::Dac).map(|_| ())));
    let mut p = Builder::pai();
    p.subject = name(&[(CN, "PAI"), (VID, "FFF1")]);
    assert!(
        check(&p.build("paa"), Role::Pai).is_ok(),
        "VID last is a MatterPAName"
    );
    p.subject = name(&[(VID, "FFF1"), (CN, "PAI")]);
    assert!(profile_err(check(&p.build("paa"), Role::Pai).map(|_| ())));
    // The fallback DAC of 6.2.2.3 is fine as is.
    assert!(check(&v("dac-fallback.der"), Role::Dac).is_ok());
}

// The fallback encoding, with the examples of 6.2.2.2.
// req: CORE-6.2.2.2-001, CORE-6.2.2.2-002, CORE-6.2.2.2-003, CORE-6.2.2.2-004, CORE-6.2.2.2-005
#[test]
fn fallback_examples() {
    let ok = |s: &str| vid_pid(&cn(s)).unwrap();
    let bad = |s: &str| {
        assert_eq!(
            vid_pid(&cn(s)),
            Err(AttestationError::VidPidEncoding),
            "{s}"
        )
    };
    let both = (vec![0xFFF1], vec![0x00B1]);
    assert_eq!(
        ok("ACME Matter Devel DAC 5CDA9899 Mvid:FFF1 Mpid:00B1"),
        both
    );
    assert_eq!(
        ok("ACME Matter Devel DAC 5CDA9899 Mpid:00B1 Mvid:FFF1"),
        both
    );
    assert_eq!(
        ok("Mpid:00B1,ACME Matter Devel DAC 5CDA9899,Mvid:FFF1"),
        both
    );
    assert_eq!(
        ok("ACME Matter Devel DAC 5CDA9899 Mvid:FFF1Mpid:00B1"),
        both
    );
    assert_eq!(ok("Mvid:FFF1ACME Matter Devel DAC 5CDAMpid:00B19899"), both);
    bad("ACME Matter Devel DAC 5CDA9899 Mvid:FF1 Mpid:00B1");
    bad("ACME Matter Devel DAC 5CDA9899 Mvid:fff1 Mpid:00B1");
    bad("ACME Matter Devel DAC 5CDA9899 Mvid:FFF1 Mpid:B1");
    bad("ACME Matter Devel DAC 5CDA9899 Mpid: Mvid:FFF1");
    assert_eq!(
        ok("Mpid:Mvid:FFF1 Mpid:12cd Matter Test Mpid:FE67"),
        (vec![0xFFF1], vec![0xFE67])
    );
    assert_eq!(ok("Mvid:002A Mpid:03A5"), (vec![0x002A], vec![0x03A5]));
}

/// Builds certificates for the negative cases.
struct Builder {
    issuer: Vec<u8>,
    subject: Vec<u8>,
    not_before: &'static [u8],
    not_after: Vec<u8>,
    public_key: [u8; 65],
    extensions: Vec<Vec<u8>>,
}

fn name(attrs: &[(&[u8], &str)]) -> Vec<u8> {
    let mut v = Vec::new();
    for (o, s) in attrs {
        let mut atv = der::wrap(tag::OID, o);
        atv.extend(der::wrap(tag::UTF8_STRING, s.as_bytes()));
        v.extend(der::wrap(tag::SET, &der::wrap(tag::SEQUENCE, &atv)));
    }
    der::wrap(tag::SEQUENCE, &v)
}

fn ext(o: &[u8], critical: bool, value: Vec<u8>) -> Vec<u8> {
    let mut e = der::wrap(tag::OID, o);
    if critical {
        e.extend(der::wrap(tag::BOOLEAN, &[0xFF]));
    }
    e.extend(der::wrap(tag::OCTET_STRING, &value));
    der::wrap(tag::SEQUENCE, &e)
}

fn bc(ca: bool, path: Option<u8>) -> Vec<u8> {
    let mut v = Vec::new();
    if ca {
        v.extend(der::wrap(tag::BOOLEAN, &[0xFF]));
    }
    if let Some(p) = path {
        v.extend(der::wrap(tag::INTEGER, &[p]));
    }
    der::wrap(tag::SEQUENCE, &v)
}

fn ku(bits: u8) -> Vec<u8> {
    der::wrap(tag::BIT_STRING, &[bits.trailing_zeros() as u8, bits])
}

fn kid(k: &[u8; 65]) -> Vec<u8> {
    der::wrap(tag::OCTET_STRING, &key_identifier(k))
}

fn akid(k: &[u8; 65]) -> Vec<u8> {
    der::wrap(
        tag::SEQUENCE,
        &der::wrap(tag::context_primitive(0), &key_identifier(k)),
    )
}

fn pubkey(k: &str) -> [u8; 65] {
    key(k).public_key().to_uncompressed()
}

const VID: &[u8] = oid::MATTER_VID;
const PID: &[u8] = oid::MATTER_PID;
const CN: &[u8] = oid::COMMON_NAME;

impl Builder {
    fn paa() -> Self {
        let n = name(&[(CN, "Matter Test PAA"), (VID, "FFF1")]);
        let k = pubkey("paa");
        Self {
            issuer: n.clone(),
            subject: n,
            not_before: b"210628142343Z",
            not_after: der::wrap(tag::GENERALIZED_TIME, b"99991231235959Z"),
            public_key: k,
            extensions: vec![
                ext(oid::BASIC_CONSTRAINTS, true, bc(true, Some(1))),
                ext(oid::KEY_USAGE, true, ku(0x06)),
                ext(oid::SUBJECT_KEY_ID, false, kid(&k)),
                ext(oid::AUTHORITY_KEY_ID, false, akid(&k)),
            ],
        }
    }

    fn pai() -> Self {
        let k = pubkey("pai");
        Self {
            issuer: name(&[(CN, "Matter Test PAA"), (VID, "FFF1")]),
            subject: name(&[(CN, "Matter Test PAI"), (VID, "FFF1"), (PID, "8000")]),
            not_before: b"210628142343Z",
            not_after: der::wrap(tag::GENERALIZED_TIME, b"99991231235959Z"),
            public_key: k,
            extensions: vec![
                ext(oid::BASIC_CONSTRAINTS, true, bc(true, Some(0))),
                ext(oid::KEY_USAGE, true, ku(0x06)),
                ext(oid::SUBJECT_KEY_ID, false, kid(&k)),
                ext(oid::AUTHORITY_KEY_ID, false, akid(&pubkey("paa"))),
            ],
        }
    }

    fn dac() -> Self {
        let k = pubkey("dac");
        Self {
            issuer: name(&[(CN, "Matter Test PAI"), (VID, "FFF1"), (PID, "8000")]),
            subject: name(&[(CN, "Matter Test DAC 0001"), (VID, "FFF1"), (PID, "8000")]),
            not_before: b"210628142343Z",
            not_after: der::wrap(tag::GENERALIZED_TIME, b"99991231235959Z"),
            public_key: k,
            extensions: vec![
                ext(oid::BASIC_CONSTRAINTS, true, bc(false, None)),
                ext(oid::KEY_USAGE, true, ku(0x80)),
                ext(oid::SUBJECT_KEY_ID, false, kid(&k)),
                ext(oid::AUTHORITY_KEY_ID, false, akid(&pubkey("pai"))),
            ],
        }
    }

    fn build(&self, signer: &str) -> Vec<u8> {
        let alg = der::wrap(tag::SEQUENCE, &der::wrap(tag::OID, oid::ECDSA_WITH_SHA256));
        let mut t = der::wrap(tag::context_constructed(0), &der::wrap(tag::INTEGER, &[2]));
        t.extend(der::wrap(tag::INTEGER, &[0x01, 0x02]));
        t.extend(&alg);
        t.extend(&self.issuer);
        let mut validity = der::wrap(tag::UTC_TIME, self.not_before);
        validity.extend(&self.not_after);
        t.extend(der::wrap(tag::SEQUENCE, &validity));
        t.extend(&self.subject);
        t.extend(spki_der(&self.public_key));
        let exts: Vec<u8> = self.extensions.concat();
        t.extend(der::wrap(
            tag::context_constructed(3),
            &der::wrap(tag::SEQUENCE, &exts),
        ));
        let tbs = der::wrap(tag::SEQUENCE, &t);
        let sig = key(signer).sign(&mut Drbg::new(b"attestation test"), &tbs);
        let mut c = tbs;
        c.extend(alg);
        let mut bits = vec![0];
        bits.extend(weft_cert::cert::ecdsa_sig_der(&sig.0));
        c.extend(der::wrap(tag::BIT_STRING, &bits));
        der::wrap(tag::SEQUENCE, &c)
    }
}

fn chain(
    dac: Builder,
    pai: Builder,
    paa: Builder,
) -> Result<weft_cert::attestation::DacInfo, AttestationError> {
    verify_dac_chain(&dac.build("pai"), &pai.build("paa"), &paa.build("paa"))
}

fn profile_err(r: Result<impl std::fmt::Debug, AttestationError>) -> bool {
    matches!(r, Err(AttestationError::Profile(_)))
}

// The builder makes a valid chain; then each DAC rule broken.
// req: CORE-6.2.2.3-001, CORE-6.2.2.3-002, CORE-6.2.2.3-003, CORE-6.2.2.3-004, CORE-6.2.2.3-005
// req: CORE-6.2.2.3-006, CORE-6.2.2.3-007, CORE-6.2.2.3-008, CORE-6.2.2.3-009, CORE-6.2.2.3-010
// req: CORE-6.2.2.3-011, CORE-6.2.2.3-012, CORE-6.2.2.3-013, CORE-6.2.2.3-014, CORE-6.2.2.3-015
// req: CORE-6.2.2.3-016, CORE-6.2.2.3-017, CORE-6.2.2.3-018, CORE-6.2.2.3-019
#[test]
fn dac_profile() {
    assert!(chain(Builder::dac(), Builder::pai(), Builder::paa()).is_ok());
    let dac = |f: fn(&mut Builder)| {
        let mut b = Builder::dac();
        f(&mut b);
        check(&b.build("pai"), Role::Dac).map(|_| ())
    };
    assert!(
        profile_err(dac(|b| b.subject = name(&[(CN, "x"), (VID, "FFF1")]))),
        "no PID"
    );
    assert!(profile_err(dac(
        |b| b.subject = name(&[(VID, "FFF1"), (VID, "FFF1"), (PID, "8000")])
    )));
    assert!(
        profile_err(dac(|b| b.subject = name(&[(VID, "FFF2"), (PID, "8000")]))),
        "VID differs from issuer"
    );
    assert!(
        profile_err(dac(|b| b.subject = name(&[(VID, "FFF1"), (PID, "8001")]))),
        "PID differs from issuer"
    );
    assert!(
        profile_err(dac(|b| b.issuer = name(&[(CN, "PAI"), (PID, "8000")]))),
        "issuer without VID"
    );
    assert!(
        profile_err(dac(
            |b| b.extensions[1] = ext(oid::KEY_USAGE, true, ku(0x88))
        )),
        "keyAgreement"
    );
    assert!(profile_err(dac(
        |b| b.extensions[0] = ext(oid::BASIC_CONSTRAINTS, false, bc(false, None))
    )));
    assert!(profile_err(dac(
        |b| b.extensions[0] = ext(oid::BASIC_CONSTRAINTS, true, bc(true, None))
    )));
    assert!(
        profile_err(dac(|b| {
            b.extensions.remove(3);
        })),
        "no AKID"
    );
    // Extra non-critical extensions are ignored; unknown critical ones are not.
    assert!(
        dac(|b| b.extensions.push(ext(
            &[0x55, 0x1D, 0x1F],
            false,
            der::wrap(tag::SEQUENCE, &[])
        )))
        .is_ok()
    );
    assert_eq!(
        dac(|b| b
            .extensions
            .push(ext(&[0x2A, 0x03], true, vec![0x05, 0x00]))),
        Err(AttestationError::Encoding)
    );
    // Without the DAC PID the issuer PID does not bind it.
    let mut d = Builder::dac();
    d.issuer = name(&[(CN, "Matter Test PAI"), (VID, "FFF1")]);
    let mut p = Builder::pai();
    p.subject = d.issuer.clone();
    assert_eq!(chain(d, p, Builder::paa()).unwrap().pai_pid, None);
}

// req: CORE-6.2.2.4-001, CORE-6.2.2.4-002, CORE-6.2.2.4-003, CORE-6.2.2.4-004, CORE-6.2.2.4-005
// req: CORE-6.2.2.4-006, CORE-6.2.2.4-007, CORE-6.2.2.4-008, CORE-6.2.2.4-009, CORE-6.2.2.4-010
// req: CORE-6.2.2.4-011, CORE-6.2.2.4-012, CORE-6.2.2.4-013, CORE-6.2.2.4-014, CORE-6.2.2.4-015
// req: CORE-6.2.2.4-016, CORE-6.2.2.4-017
#[test]
fn pai_profile() {
    let pai = |f: fn(&mut Builder)| {
        let mut b = Builder::pai();
        f(&mut b);
        check(&b.build("paa"), Role::Pai).map(|_| ())
    };
    assert!(pai(|_| {}).is_ok());
    assert!(profile_err(pai(
        |b| b.extensions[0] = ext(oid::BASIC_CONSTRAINTS, true, bc(true, Some(1)))
    )));
    assert!(profile_err(pai(
        |b| b.extensions[0] = ext(oid::BASIC_CONSTRAINTS, true, bc(true, None))
    )));
    assert!(
        profile_err(pai(
            |b| b.extensions[1] = ext(oid::KEY_USAGE, true, ku(0x04))
        )),
        "no cRLSign"
    );
    assert!(
        pai(|b| b.extensions[1] = ext(oid::KEY_USAGE, true, ku(0x86))).is_ok(),
        "digitalSignature allowed"
    );
    assert!(
        profile_err(pai(|b| b.subject = name(&[(CN, "PAI"), (PID, "8000")]))),
        "no VID"
    );
    assert!(
        profile_err(pai(|b| b.subject = name(&[(VID, "FFF2")]))),
        "VID differs from issuer"
    );
    assert!(profile_err(pai(
        |b| b.subject = name(&[(VID, "FFF1"), (PID, "0001"), (PID, "0002")])
    )));
}

// req: CORE-6.2.2.5-001, CORE-6.2.2.5-002, CORE-6.2.2.5-003, CORE-6.2.2.5-004, CORE-6.2.2.5-005
// req: CORE-6.2.2.5-006, CORE-6.2.2.5-007, CORE-6.2.2.5-008, CORE-6.2.2.5-009, CORE-6.2.2.5-010
// req: CORE-6.2.2.5-011, CORE-6.2.2.5-012, CORE-6.2.2.5-013, CORE-6.2.2.5-014, CORE-6.2.2.5-015
// req: CORE-6.2.2.5-016, CORE-6.2.2.5-017
#[test]
fn paa_profile() {
    let paa = |f: fn(&mut Builder)| {
        let mut b = Builder::paa();
        f(&mut b);
        check(&b.build("paa"), Role::Paa).map(|_| ())
    };
    assert!(paa(|_| {}).is_ok());
    assert!(paa(|b| b.extensions[0] = ext(oid::BASIC_CONSTRAINTS, true, bc(true, None))).is_ok());
    assert!(
        paa(|b| {
            b.extensions.remove(3);
        })
        .is_ok(),
        "AKID optional"
    );
    assert!(profile_err(paa(
        |b| b.extensions[0] = ext(oid::BASIC_CONSTRAINTS, true, bc(true, Some(2)))
    )));
    assert!(
        profile_err(paa(|b| b.subject = name(&[(CN, "Other")]))),
        "issuer and subject differ"
    );
    assert!(profile_err(paa(|b| {
        b.subject = name(&[(VID, "FFF1"), (PID, "8000")]);
        b.issuer = b.subject.clone();
    })));
    assert!(
        profile_err(paa(|b| {
            b.extensions.remove(2);
        })),
        "no SKID"
    );
}

// Chain rules: names byte for byte, validity at the DAC's notBefore,
// signatures, sizes.
// req: CORE-6.1.3-002, CORE-6.2.2.1-002, CORE-6.2.2.1-003
#[test]
fn chain_rules() {
    // A PAI whose name is the same text in another string type.
    let mut p = Builder::pai();
    let mut atv = der::wrap(tag::OID, CN);
    atv.extend(der::wrap(tag::PRINTABLE_STRING, b"Matter Test PAI"));
    let mut n = der::wrap(tag::SET, &der::wrap(tag::SEQUENCE, &atv));
    for (o, s) in [(VID, "FFF1"), (PID, "8000")] {
        let mut a = der::wrap(tag::OID, o);
        a.extend(der::wrap(tag::UTF8_STRING, s.as_bytes()));
        n.extend(der::wrap(tag::SET, &der::wrap(tag::SEQUENCE, &a)));
    }
    p.subject = der::wrap(tag::SEQUENCE, &n);
    assert!(matches!(
        chain(Builder::dac(), p, Builder::paa()),
        Err(AttestationError::Chain(_))
    ));
    // A PAI that expired before the DAC was issued.
    let mut p = Builder::pai();
    p.not_after = der::wrap(tag::UTC_TIME, b"210628142342Z");
    assert_eq!(
        chain(Builder::dac(), p, Builder::paa()),
        Err(AttestationError::Validity)
    );
    // The same PAI is fine for a DAC issued in time.
    let mut p = Builder::pai();
    p.not_after = der::wrap(tag::UTC_TIME, b"300101000000Z");
    assert!(chain(Builder::dac(), p, Builder::paa()).is_ok());
    // Signed by the wrong key.
    let r = verify_dac_chain(
        &Builder::dac().build("paa"),
        &Builder::pai().build("paa"),
        &Builder::paa().build("paa"),
    );
    assert_eq!(r, Err(AttestationError::Signature));
    // Over 600 octets.
    let mut d = Builder::dac();
    d.extensions.push(ext(
        &[0x2A, 0x03],
        false,
        der::wrap(tag::OCTET_STRING, &[0; 300]),
    ));
    assert_eq!(
        check(&d.build("pai"), Role::Dac).map(|_| ()),
        Err(AttestationError::Encoding)
    );
    // The parser sees the spec DAC's validity.
    let x = v("dac.der");
    let c = X509::parse(&x).unwrap();
    assert_eq!(
        c.not_before,
        Civil {
            year: 2021,
            month: 6,
            day: 28,
            hour: 14,
            minute: 23,
            second: 43
        }
    );
    assert_eq!(c.not_after, None);
}
