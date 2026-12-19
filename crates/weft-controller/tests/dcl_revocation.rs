//! Device Attestation revocation from the ledger's distribution points
//! (Core 11.23.11): the CRL signer kinds and formats, the CRL rules, and
//! the set a commissioner consults.

#[path = "dcl_support/mod.rs"]
mod support;

use support::*;
use weft_cert::cert::key_usage;
use weft_cert::der::{self, tag};
use weft_cert::time::Civil;
use weft_cert::x509::{X509, oid};
use weft_controller::dcl::RevocationPoint;
use weft_controller::dcl::digest::DigestType;
use weft_controller::dcl::pki::{AttestationRoots, skid};
use weft_controller::dcl::revocation::{
    Entity, PointOutcome, RevocationSet, Skip, check_delegated_signer,
};
use weft_controller::dcl::text::base64_encode;
use weft_controller::dcl::{FetchError, Invalid};

const PAA_URL: &str = "https://crl.example.com/paa.crl";
const PAI_URL: &str = "http://crl.example.com/pai.crl";

fn kid(der: &[u8]) -> Vec<u8> {
    skid(&X509::parse(der).unwrap()).unwrap()
}

fn civil(year: i64) -> Civil {
    Civil {
        year,
        month: 1,
        day: 1,
        hour: 0,
        minute: 0,
        second: 0,
    }
}

struct World {
    pki: DaPki,
    roots: AttestationRoots,
    files: Files,
}

fn world() -> World {
    let pki = DaPki::new();
    let (roots, bad) =
        AttestationRoots::from_records(&[da_record(&pki.paa, 0xFFF1), da_record(&pki.pai, 0xFFF1)]);
    assert!(bad.is_empty());
    World {
        pki,
        roots,
        files: Files::default(),
    }
}

impl World {
    fn build(&mut self, points: &[RevocationPoint]) -> (RevocationSet, Vec<PointOutcome>) {
        RevocationSet::build(points, &self.roots, &mut self.files, None)
    }

    /// A point where the PAA signs its own CRL of PAIs.
    fn paa_point(&mut self, crl: CrlBuilder) -> RevocationPoint {
        let der = crl.build(&self.pki.paa_key);
        self.files.0.insert(PAA_URL.into(), der);
        point_record(
            0xFFF1,
            true,
            "paa",
            &self.pki.paa,
            &kid(&self.pki.paa),
            PAA_URL,
        )
    }

    /// A point where the PAI signs its own CRL of DACs.
    fn pai_point(&mut self, crl: CrlBuilder) -> RevocationPoint {
        let der = crl.build(&self.pki.pai_key);
        self.files.0.insert(PAI_URL.into(), der);
        let mut p = point_record(
            0xFFF1,
            false,
            "pai",
            &self.pki.pai,
            &kid(&self.pki.pai),
            PAI_URL,
        );
        p.product_id = Some(0x8000);
        p
    }

    fn paa_crl(&self) -> CrlBuilder {
        CrlBuilder::new(paa_name(), &point(&self.pki.paa_key)).with_ext(idp(PAA_URL, false))
    }

    fn pai_crl(&self) -> CrlBuilder {
        CrlBuilder::new(pai_name(), &point(&self.pki.pai_key)).with_ext(idp(PAI_URL, false))
    }
}

fn results(o: &[PointOutcome]) -> Vec<Result<usize, Skip>> {
    o.iter().map(|o| o.result.clone()).collect()
}

// A PAA's own CRL revokes PAIs and a PAI's own CRL revokes DACs: the
// signer is the certificate itself (self-signed and approved for a PAA,
// a PAI chaining to an approved PAA otherwise), the CRL's authority key
// identifier is the signer's, the IDP names the DataUrl byte for byte and
// is not indirect, the CRL validates against the signer, and entries are
// looked up by the candidate's authority key identifier, issuer and
// serial number.
// req: CORE-11.23.11.1-001, CORE-11.23.11.3-001, CORE-11.23.11.6-001, CORE-11.23.11.6-002, CORE-11.23.11.6-003
// req: CORE-11.23.11.6-004, CORE-11.23.11.6-005, CORE-11.23.11.6-006, CORE-11.23.11.6-010, CORE-11.23.11.6-011
// req: CORE-11.23.11.6-014, CORE-11.23.11.6-015, CORE-11.23.11.7-001, CORE-11.23.11.7-003, CORE-11.23.11.8-001
// req: CORE-11.23.11.8-004, CORE-11.23.11.8-009, CORE-11.23.11.8-010, CORE-11.23.11.8-011, CORE-11.23.11.8-013
// req: CORE-11.23.11.12-001
#[test]
fn direct_crls() {
    let mut w = world();
    let paa = w.paa_point(w.paa_crl().revoke(&[0x01, 0x02]));
    let pai = w.pai_point(w.pai_crl().revoke(&[0x42]).revoke(&[0x44]));
    let (set, out) = w.build(&[paa.clone(), pai.clone()]);
    assert_eq!(results(&out), vec![Ok(1), Ok(2)]);
    assert_eq!(out[1].label, "pai");
    // The PAI has serial 01 02.
    assert_eq!(set.is_revoked(&w.pki.pai, Entity::Pai), Ok(true));
    assert_eq!(set.is_revoked(&w.pki.dac(&[0x42]), Entity::Dac), Ok(true));
    assert_eq!(set.is_revoked(&w.pki.dac(&[0x43]), Entity::Dac), Ok(false));
    // A DAC whose serial matches a PAI entry is not revoked by it.
    assert_eq!(
        set.is_revoked(&w.pki.dac(&[0x01, 0x02]), Entity::Dac),
        Ok(false)
    );
    // Nor a certificate of another issuer with a listed serial.
    let other = key(30);
    let stranger = dac_cert(&key(3), &other, &[0x42]).build(&other);
    assert_eq!(set.is_revoked(&stranger, Entity::Dac), Ok(false));
    assert!(set.is_revoked(&[0x30, 0x00], Entity::Dac).is_err());
    assert_eq!(set.parts().count(), 2);
    assert!(set.stale(&civil(2029)).is_empty());
    assert_eq!(set.stale(&civil(2031)).len(), 2);

    // The IDP must name this DataUrl.
    let mut w2 = world();
    let p = w2.pai_point(
        CrlBuilder::new(pai_name(), &point(&w2.pki.pai_key))
            .with_ext(idp("http://crl.example.com/other.crl", false)),
    );
    assert_eq!(
        results(&w2.build(&[p]).1),
        vec![Err(Skip::DistributionPoint("another URL"))]
    );
    // Not indirect when the CA signs itself.
    let p = w2.pai_point(
        CrlBuilder::new(pai_name(), &point(&w2.pki.pai_key)).with_ext(idp(PAI_URL, true)),
    );
    assert!(matches!(
        results(&w2.build(&[p]).1)[0],
        Err(Skip::DistributionPoint(_))
    ));
    // The authority key identifier is the signer's.
    let p =
        w2.pai_point(CrlBuilder::new(pai_name(), &point(&key(31))).with_ext(idp(PAI_URL, false)));
    assert_eq!(results(&w2.build(&[p]).1), vec![Err(Skip::AuthorityKeyId)]);
    // Signed by the signer.
    let mut p = w2.pai_point(w2.pai_crl());
    w2.files
        .0
        .insert(PAI_URL.into(), w2.pai_crl().build(&key(31)));
    assert!(matches!(
        results(&w2.build(&[p.clone()]).1)[0],
        Err(Skip::CrlValidation(_))
    ));
    // A DER CRL, nothing else.
    w2.files.0.insert(PAI_URL.into(), b"not a crl".to_vec());
    assert_eq!(
        results(&w2.build(&[p.clone()]).1),
        vec![Err(Skip::CrlMalformed)]
    );
    w2.files.0.clear();
    assert_eq!(
        results(&w2.build(&[p.clone()]).1),
        vec![Err(Skip::Unavailable(FetchError::Unavailable))]
    );
    // IssuerSubjectKeyID names the PAI.
    p.issuer_subject_key_id = weft_controller::dcl::text::hex_upper(&kid(&w2.pki.paa));
    assert_eq!(results(&w2.build(&[p]).1), vec![Err(Skip::IssuerKeyId)]);
    // A self-signed signer that is not an approved PAA.
    let k = key(32);
    let rogue = paa_cert(&k).build(&k);
    let p = point_record(0xFFF1, true, "rogue", &rogue, &kid(&rogue), PAA_URL);
    assert_eq!(results(&w2.build(&[p]).1), vec![Err(Skip::Path)]);
    // A PAI that does not chain to an approved PAA.
    let foreign_pai = pai_cert(&key(33), &k).build(&k);
    let mut p = point_record(
        0xFFF1,
        false,
        "f",
        &foreign_pai,
        &kid(&foreign_pai),
        PAI_URL,
    );
    p.product_id = Some(0x8000);
    assert_eq!(results(&w2.build(&[p]).1), vec![Err(Skip::Path)]);
    // A self-signed signer is a PAA, so IsPAA is true for it.
    let mut p = point_record(0xFFF1, false, "x", &w2.pki.paa, &kid(&w2.pki.paa), PAA_URL);
    p.product_id = None;
    assert!(matches!(
        results(&w2.build(&[p]).1)[0],
        Err(Skip::Invalid(Invalid { field: "IsPAA", .. }))
    ));
}

// The Vendor ID of the point is the one the signing PAA or PAI names, and
// a Product ID is given exactly when the PAI names one; a PAA that names
// no vendor may publish under its operator's Vendor ID.
// req: CORE-11.23.11.1-002, CORE-11.23.11.1-003, CORE-11.23.11.2-001
#[test]
fn vendor_and_product() {
    let mut w = world();
    let mut p = w.pai_point(w.pai_crl());
    p.vendor_id = 0xFFF2;
    assert_eq!(results(&w.build(&[p]).1), vec![Err(Skip::VendorMismatch)]);
    let mut p = w.pai_point(w.pai_crl());
    p.product_id = None;
    assert_eq!(results(&w.build(&[p]).1), vec![Err(Skip::ProductMismatch)]);
    let mut p = w.pai_point(w.pai_crl());
    p.product_id = Some(0x8001);
    assert_eq!(results(&w.build(&[p]).1), vec![Err(Skip::ProductMismatch)]);
    let mut p = w.paa_point(w.paa_crl());
    p.vendor_id = 0xFFF2;
    assert_eq!(results(&w.build(&[p]).1), vec![Err(Skip::VendorMismatch)]);
    // A PAA without a Vendor ID.
    let k = key(40);
    let paa = Cert::new(
        name(&[(CN, "Shared PAA")]),
        name(&[(CN, "Shared PAA")]),
        point(&k),
        ca_exts(&point(&k), &point(&k), Some(1)),
    )
    .build(&k);
    let mut roots = AttestationRoots::default();
    roots.add_paa(paa.clone()).unwrap();
    let crl = CrlBuilder::new(name(&[(CN, "Shared PAA")]), &point(&k))
        .with_ext(idp(PAA_URL, false))
        .revoke(&[7])
        .build(&k);
    let mut files = Files::default();
    files.0.insert(PAA_URL.into(), crl);
    let p = point_record(0x1234, true, "shared", &paa, &kid(&paa), PAA_URL);
    let (_, out) = RevocationSet::build(&[p], &roots, &mut files, None);
    assert_eq!(results(&out), vec![Ok(1)]);
}

// A PAI may delegate signing to a CRL signer certificate of its own; the
// point then carries the PAI as CRLSignerDelegator, the CRL is indirect,
// and its entries name the PAI as certificate issuer, a name carrying
// over to the entries that follow it.
// req: CORE-11.23.11.5-001, CORE-11.23.11.5-002, CORE-11.23.11.6-012, CORE-11.23.11.6-013, CORE-11.23.11.6-030
// req: CORE-11.23.11.6-034, CORE-11.23.11.8-012
#[test]
fn pai_delegated_signer() {
    let mut w = world();
    let dk = key(50);
    let signer = delegate_cert(&dk, pai_name(), &w.pki.pai_key, true).build(&w.pki.pai_key);
    let signer_name = X509::parse(&signer).unwrap().subject.raw.to_vec();
    let other = name(&[(CN, "Someone else"), (VID, "FFF1")]);
    let crl = CrlBuilder::new(signer_name.clone(), &point(&dk))
        .with_ext(idp(PAI_URL, true))
        .revoke_with(&[0x50], vec![cert_issuer(&pai_name())])
        .revoke(&[0x51])
        .revoke_with(&[0x52], vec![cert_issuer(&other)])
        .revoke(&[0x53])
        .build(&dk);
    w.files.0.insert(PAI_URL.into(), crl);
    let mut p = point_record(
        0xFFF1,
        false,
        "delegated",
        &signer,
        &kid(&w.pki.pai),
        PAI_URL,
    );
    p.product_id = Some(0x8000);
    p.crl_signer_delegator = Some(pem(&w.pki.pai));
    let (set, out) = w.build(&[p.clone()]);
    assert_eq!(results(&out), vec![Ok(2)]);
    for (s, r) in [(0x50, true), (0x51, true), (0x52, false), (0x53, false)] {
        assert_eq!(
            set.is_revoked(&w.pki.dac(&[s]), Entity::Dac),
            Ok(r),
            "{s:x}"
        );
    }
    // The delegator is required.
    let mut q = p.clone();
    q.crl_signer_delegator = None;
    assert!(matches!(
        results(&w.build(&[q]).1)[0],
        Err(Skip::Invalid(Invalid {
            field: "CRLSignerDelegator",
            ..
        }))
    ));
    // The delegator must have issued the signer.
    let other_pai = pai_cert(&key(51), &w.pki.paa_key).build(&w.pki.paa_key);
    let mut q = p.clone();
    q.crl_signer_delegator = Some(pem(&other_pai));
    assert_eq!(results(&w.build(&[q]).1), vec![Err(Skip::Path)]);
    // An indirect CRL from a delegate.
    let crl = CrlBuilder::new(signer_name, &point(&dk))
        .with_ext(idp(PAI_URL, false))
        .revoke(&[0x50])
        .build(&dk);
    w.files.0.insert(PAI_URL.into(), crl);
    assert!(matches!(
        results(&w.build(&[p]).1)[0],
        Err(Skip::DistributionPoint(_))
    ));
}

// A PAA may delegate signing its CRL of PAIs; the delegate is not
// self-signed, IsPAA stays true, and it must be issued by the same PAA
// that issued the PAI being checked.
// req: CORE-11.23.11.6-007, CORE-11.23.11.6-008, CORE-11.23.11.6-009, CORE-11.23.11.6-016, CORE-11.23.11.6-020
#[test]
fn paa_delegated_signer() {
    let mut w = world();
    let dk = key(60);
    let signer = delegate_cert(&dk, paa_name(), &w.pki.paa_key, true).build(&w.pki.paa_key);
    let signer_name = X509::parse(&signer).unwrap().subject.raw.to_vec();
    let crl = CrlBuilder::new(signer_name, &point(&dk))
        .with_ext(idp(PAA_URL, true))
        .revoke_with(&[0x01, 0x02], vec![cert_issuer(&paa_name())])
        .build(&dk);
    w.files.0.insert(PAA_URL.into(), crl);
    let p = point_record(
        0xFFF1,
        true,
        "delegated",
        &signer,
        &kid(&w.pki.paa),
        PAA_URL,
    );
    let (set, out) = w.build(std::slice::from_ref(&p));
    assert_eq!(results(&out), vec![Ok(1)]);
    assert_eq!(set.is_revoked(&w.pki.pai, Entity::Pai), Ok(true));
    // A PAI of another PAA with the same serial is untouched.
    let k = key(61);
    let other_pai = pai_cert(&key(62), &k).build(&k);
    assert_eq!(set.is_revoked(&other_pai, Entity::Pai), Ok(false));
    // A delegate of a PAA the ledger does not hold.
    let rogue = delegate_cert(&dk, paa_name(), &k, true).build(&k);
    let q = point_record(0xFFF1, true, "rogue", &rogue, &kid(&w.pki.paa), PAA_URL);
    assert_eq!(results(&w.build(&[q]).1), vec![Err(Skip::Path)]);
    // A delegate whose issuer name is not the PAA's subject.
    let mut c = delegate_cert(&dk, name(&[(CN, "Other")]), &w.pki.paa_key, true);
    c.issuer = name(&[(CN, "Other"), (VID, "FFF1")]);
    let misnamed = c.build(&w.pki.paa_key);
    let q = point_record(
        0xFFF1,
        true,
        "misnamed",
        &misnamed,
        &kid(&w.pki.paa),
        PAA_URL,
    );
    assert_eq!(results(&w.build(&[q]).1), vec![Err(Skip::Path)]);
}

fn signer_cert(by_paa: bool) -> Cert {
    let w = world();
    let issuer = if by_paa { paa_name() } else { pai_name() };
    let by = if by_paa {
        &w.pki.paa_key
    } else {
        &w.pki.pai_key
    };
    delegate_cert(&key(70), issuer, by, true)
}

fn format(c: &Cert, by_paa: bool) -> Result<(), &'static str> {
    let der = c.build(&key(1));
    check_delegated_signer(&X509::parse(&der).unwrap(), by_paa)
}

// The format of a delegated CRL signer, by a PAA and by a PAI: a v3
// certificate signed with ecdsa-with-SHA256, a P-256 key, critical basic
// constraints with cA false, critical key usage with cRLSign and nothing
// else, no Product ID under a PAA, and other extensions tolerated.
// req: CORE-11.23.11.6-017, CORE-11.23.11.6-018, CORE-11.23.11.6-019, CORE-11.23.11.6-021, CORE-11.23.11.6-022
// req: CORE-11.23.11.6-023, CORE-11.23.11.6-024, CORE-11.23.11.6-025, CORE-11.23.11.6-026, CORE-11.23.11.6-027
// req: CORE-11.23.11.6-028, CORE-11.23.11.6-029, CORE-11.23.11.6-031, CORE-11.23.11.6-032, CORE-11.23.11.6-033
// req: CORE-11.23.11.6-035, CORE-11.23.11.6-036, CORE-11.23.11.6-037, CORE-11.23.11.6-038, CORE-11.23.11.6-039
// req: CORE-11.23.11.6-040, CORE-11.23.11.6-041, CORE-11.23.11.6-042
#[test]
fn delegated_signer_format() {
    for by_paa in [true, false] {
        let ok = signer_cert(by_paa);
        assert_eq!(format(&ok, by_paa), Ok(()));
        let with = |f: &dyn Fn(&mut Cert)| {
            let mut c = ok.clone();
            f(&mut c);
            format(&c, by_paa)
        };
        assert!(with(&|c| c.version = 1).is_err());
        assert!(with(&|c| c.sig_oid = ECDSA_WITH_SHA384).is_err());
        assert!(with(&|c| c.curve_oid = SECP384R1).is_err());
        // Basic constraints: critical, cA false.
        assert!(
            with(&|c| c.exts[0] = ext(oid::BASIC_CONSTRAINTS, false, bc(false, None))).is_err()
        );
        assert!(with(&|c| c.exts[0] = ext(oid::BASIC_CONSTRAINTS, true, bc(true, None))).is_err());
        assert!(
            with(&|c| {
                c.exts.remove(0);
            })
            .is_err()
        );
        // Key usage: critical, cRLSign, no other bit beyond the
        // digitalSignature Matter allows alongside it.
        assert!(
            with(&|c| c.exts[1] = ext(oid::KEY_USAGE, false, ku(key_usage::CRL_SIGN))).is_err()
        );
        assert!(
            with(&|c| c.exts[1] = ext(oid::KEY_USAGE, true, ku(key_usage::DIGITAL_SIGNATURE)))
                .is_err()
        );
        assert!(
            with(&|c| c.exts[1] = ext(
                oid::KEY_USAGE,
                true,
                ku(key_usage::CRL_SIGN | key_usage::KEY_CERT_SIGN)
            ))
            .is_err()
        );
        assert!(
            with(&|c| c.exts[1] = ext(
                oid::KEY_USAGE,
                true,
                ku(key_usage::CRL_SIGN | key_usage::KEY_ENCIPHERMENT)
            ))
            .is_err()
        );
        // An extension the profile does not define is ignored.
        assert_eq!(
            with(&|c| c
                .exts
                .push(ext(&[0x2A, 0x03, 0x04], false, vec![0x05, 0x00]))),
            Ok(())
        );
        // The issuer and subject are Names.
        assert!(refused(
            &with_raw(&ok, |c| c.issuer = der::wrap(tag::SET, &[])),
            by_paa
        ));
        assert!(refused(
            &with_raw(&ok, |c| c.subject = der::wrap(tag::UTF8_STRING, b"signer")),
            by_paa
        ));
    }
    // A Product ID is not for a PAA's delegate.
    let mut c = signer_cert(true);
    c.subject = name(&[(CN, "Signer"), (VID, "FFF1"), (PID, "8000")]);
    assert!(format(&c, true).is_err());
    assert_eq!(format(&c, false), Ok(()));
    let mut c = signer_cert(true);
    c.issuer = pai_name();
    assert!(format(&c, true).is_err());
    // A delegate of a PAI cannot be followed without an AKID.
    let w = world();
    let c = delegate_cert(&key(70), pai_name(), &w.pki.pai_key, false);
    assert!(format(&c, false).is_err());
}

fn with_raw(c: &Cert, f: impl Fn(&mut Cert)) -> Vec<u8> {
    let mut c = c.clone();
    f(&mut c);
    c.build(&key(1))
}

/// Refused as a certificate, or as a delegated signer.
fn refused(der: &[u8], by_paa: bool) -> bool {
    X509::parse(der).map_or(true, |c| check_delegated_signer(&c, by_paa).is_err())
}

// Points are unique by Vendor ID, Label and issuer key identifier, and by
// DataUrl for one issuer; a client enforces this itself and uses only the
// first of each. Where one issuer has several points, each CRL carries a
// critical IDP naming its own DataUrl.
// req: CORE-11.23.11.4-001, CORE-11.23.11.4-002, CORE-11.23.11.8-005, CORE-11.23.11.8-006, CORE-11.23.11.8-007
#[test]
fn uniqueness_and_partitions() {
    let mut w = world();
    let url2 = "https://crl.example.com/pai-2.crl";
    let a = w.pai_point(w.pai_crl().revoke(&[0x42]));
    let crl2 = CrlBuilder::new(pai_name(), &point(&w.pki.pai_key))
        .with_ext(idp(url2, false))
        .revoke(&[0x43])
        .build(&w.pki.pai_key);
    w.files.0.insert(url2.into(), crl2);
    let mut b = a.clone();
    b.label = "pai-2".into();
    b.data_url = url2.into();
    let mut same_label = b.clone();
    same_label.label = a.label.clone();
    let mut same_url = a.clone();
    same_url.label = "pai-3".into();
    let (set, out) = w.build(&[a.clone(), b.clone(), same_label, same_url]);
    assert_eq!(
        results(&out),
        vec![Ok(1), Ok(1), Err(Skip::Duplicate), Err(Skip::Duplicate)]
    );
    assert_eq!(set.is_revoked(&w.pki.dac(&[0x42]), Entity::Dac), Ok(true));
    assert_eq!(set.is_revoked(&w.pki.dac(&[0x43]), Entity::Dac), Ok(true));
    // Another vendor may reuse a label.
    let mut c = a.clone();
    c.vendor_id = 0xFFF2;
    assert_eq!(
        results(&w.build(&[a.clone(), c]).1)[1],
        Err(Skip::VendorMismatch)
    );
    // Partitioned without an IDP.
    let plain = CrlBuilder::new(pai_name(), &point(&w.pki.pai_key))
        .revoke(&[0x43])
        .build(&w.pki.pai_key);
    w.files.0.insert(url2.into(), plain.clone());
    assert_eq!(
        results(&w.build(&[a.clone(), b]).1)[1],
        Err(Skip::DistributionPoint("missing"))
    );
    // A single point may go without.
    w.files.0.insert(PAI_URL.into(), plain);
    assert_eq!(results(&w.build(std::slice::from_ref(&a)).1), vec![Ok(1)]);
    // A non-critical IDP.
    let e = idp_ext(PAI_URL, false, false);
    let crl = CrlBuilder::new(pai_name(), &point(&w.pki.pai_key))
        .with_ext(e)
        .build(&w.pki.pai_key);
    w.files.0.insert(PAI_URL.into(), crl);
    assert_eq!(
        results(&w.build(&[a]).1),
        vec![Err(Skip::DistributionPoint("not critical"))]
    );
}

// RFC 5280 CRL validation: a v2 CRL, no critical extension left
// unprocessed; and a revocation type other than CRL is reported, not
// guessed at, while its file size and digest are checked when given.
// req: CORE-11.23.11.8-004, CORE-11.23.11.9-001, CORE-11.23.11.10-001, CORE-11.23.11.10-002
#[test]
fn crl_validation_and_other_types() {
    let mut w = world();
    let mut v1 = w.pai_crl();
    v1.version = None;
    let p = w.pai_point(v1);
    assert_eq!(
        results(&w.build(&[p]).1),
        vec![Err(Skip::CrlValidation("not a v2 CRL"))]
    );
    let p = w.pai_point(
        w.pai_crl()
            .with_ext(ext(&[0x2A, 0x03], true, vec![0x05, 0x00])),
    );
    assert!(matches!(
        results(&w.build(&[p]).1)[0],
        Err(Skip::CrlValidation(_))
    ));
    let p = w.pai_point(
        w.pai_crl()
            .revoke_with(&[1], vec![ext(&[0x2A, 0x03], true, vec![0x05, 0x00])]),
    );
    assert!(matches!(
        results(&w.build(&[p]).1)[0],
        Err(Skip::CrlValidation(_))
    ));
    // Reason codes are understood.
    let reason = ext(&[0x55, 0x1D, 0x15], false, der::wrap(0x0A, &[1]));
    let p = w.pai_point(w.pai_crl().revoke_with(&[0x42], vec![reason]));
    assert_eq!(results(&w.build(&[p]).1), vec![Ok(1)]);
    // Another revocation type.
    let mut p = w.pai_point(w.pai_crl());
    p.revocation_type = 2;
    p.data_file_size = Some(3);
    p.data_digest = Some(base64_encode(&DigestType::Sha256.digest(b"abc")));
    p.data_digest_type = Some(1);
    assert!(p.file_matches(b"abc"));
    assert!(!p.file_matches(b"abd"));
    assert_eq!(results(&w.build(&[p]).1), vec![Err(Skip::OtherType(2))]);
}
