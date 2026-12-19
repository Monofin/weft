//! The certificate schemas of the ledger (Core 11.23.5, 11.23.6) and the
//! attestation trust store built from them.

#[path = "dcl_support/mod.rs"]
mod support;

use support::*;
use weft_cert::dn;
use weft_cert::x509::X509;
use weft_controller::dcl::pki::{
    AttestationRoots, MAX_PEM_CERT_LEN, OperationalKind, RootError, build_path, check_da_record,
    check_noc_record, issued_by, operational_profile,
};
use weft_controller::dcl::text::base64_encode;
use weft_controller::dcl::{DaCertRecord, Grant};

fn grant() -> Grant {
    Grant {
        address: "cosmos1trustee".into(),
        time: 1,
        info: None,
        schema_version: 0,
    }
}

fn field(r: &DaCertRecord) -> Option<&'static str> {
    check_da_record(r).err().map(|e| e.field)
}

// A PAA or PAI record holds its certificate in PEM, in the profile of its
// type, and every other field restates that certificate: the serial
// number (up to 20 octets), the issuer and authority key identifier for a
// PAI only, the root's subject and key identifier, IsRoot, the subject in
// both forms, the subject key identifier, the approvals and rejections for
// a PAA only, and the Vendor ID.
// req: CORE-11.23.5.1-001, CORE-11.23.5.1-002, CORE-11.23.5.1-003, CORE-11.23.5.2-001, CORE-11.23.5.2-002
// req: CORE-11.23.5.3-001, CORE-11.23.5.3-002, CORE-11.23.5.4-001, CORE-11.23.5.5-001, CORE-11.23.5.6-001
// req: CORE-11.23.5.8-001, CORE-11.23.5.9-001, CORE-11.23.5.10-001, CORE-11.23.5.11-001, CORE-11.23.5.12-001
// req: CORE-11.23.5.12-002, CORE-11.23.5.13-001, CORE-11.23.5.13-002, CORE-11.23.5.14-001
#[test]
fn da_certificate_records() {
    let pki = DaPki::new();
    let paa = da_record(&pki.paa, 0xFFF1);
    let pai = da_record(&pki.pai, 0xFFF1);
    assert_eq!(check_da_record(&paa).unwrap(), pki.paa);
    assert_eq!(check_da_record(&pai).unwrap(), pki.pai);
    let with = |r: &DaCertRecord, f: &dyn Fn(&mut DaCertRecord)| {
        let mut r = r.clone();
        f(&mut r);
        field(&r)
    };
    // The certificate.
    assert_eq!(
        with(&paa, &|r| r.pem_cert = base64_encode(&pki.paa)),
        Some("PEMCert")
    );
    assert_eq!(
        with(&paa, &|r| r
            .pem_cert
            .push_str(&" ".repeat(MAX_PEM_CERT_LEN))),
        Some("PEMCert")
    );
    assert_eq!(
        with(&pai, &|r| r.pem_cert = pem(&pki.dac(&[9]))),
        Some("PEMCert")
    );
    assert_eq!(with(&paa, &|r| r.is_root = false), Some("IsRoot"));
    assert_eq!(with(&pai, &|r| r.is_root = true), Some("IsRoot"));
    // Serial number.
    assert_eq!(
        with(&paa, &|r| r.serial_number = vec![9]),
        Some("SerialNumber")
    );
    assert_eq!(
        with(&paa, &|r| r.serial_number.insert(0, 0)),
        None,
        "a leading zero octet is only sign"
    );
    let k = key(5);
    let mut long = paa_cert(&k);
    long.serial = [0x01; 20].to_vec();
    let der = long.build(&k);
    assert_eq!(field(&da_record(&der, 0xFFF1)), None);
    long.serial = [0x01; 21].to_vec();
    let der = long.build(&k);
    assert_eq!(field(&da_record(&der, 0xFFF1)), Some("SerialNumber"));
    // Issuer and AuthorityKeyID only for a PAI, and the certificate's.
    assert_eq!(
        with(&paa, &|r| r.issuer = Some(base64_encode(&paa_name()))),
        Some("Issuer")
    );
    assert_eq!(
        with(&paa, &|r| r.authority_key_id = pai.authority_key_id.clone()),
        Some("AuthorityKeyID")
    );
    assert_eq!(
        with(&pai, &|r| r.issuer = Some(base64_encode(&pai_name()))),
        Some("Issuer")
    );
    assert_eq!(
        with(&pai, &|r| r.authority_key_id = Some("00:11".into())),
        Some("AuthorityKeyID")
    );
    // The root's subject and key identifier: for a PAI, those of its PAA.
    assert_eq!(
        with(&pai, &|r| r.root_subject = Some(base64_encode(&pai_name()))),
        Some("RootSubject")
    );
    assert_eq!(
        with(&pai, &|r| r.root_subject_key_id =
            Some(pai.subject_key_id.clone())),
        Some("RootSubjectKeyID")
    );
    assert_eq!(pai.root_subject_key_id.as_ref(), Some(&paa.subject_key_id));
    // The key identifier may come without colons or in lower case.
    assert_eq!(
        with(&paa, &|r| r.subject_key_id =
            r.subject_key_id.replace(':', "").to_lowercase()),
        None
    );
    assert_eq!(
        with(&paa, &|r| r.subject_key_id = pai.subject_key_id.clone()),
        Some("SubjectKeyID")
    );
    // Subject, in both forms.
    assert_eq!(
        with(&pai, &|r| r.subject = base64_encode(&paa_name())),
        Some("Subject")
    );
    assert_eq!(
        with(&pai, &|r| r.subject_as_text.clear()),
        Some("SubjectAsText")
    );
    // Grants are for the PAA's admission only.
    assert_eq!(with(&paa, &|r| r.approvals = vec![grant(); 3]), None);
    assert_eq!(with(&paa, &|r| r.rejects = vec![grant()]), None);
    assert_eq!(
        with(&pai, &|r| r.approvals = vec![grant()]),
        Some("Approvals")
    );
    assert_eq!(
        with(&pai, &|r| r.rejects = vec![grant()]),
        Some("Approvals")
    );
    assert_eq!(
        with(&paa, &|r| {
            let mut g = grant();
            g.address.clear();
            r.approvals = vec![g];
        }),
        Some("Address")
    );
    // The Vendor ID is the certificate's.
    assert_eq!(with(&pai, &|r| r.vid = 0xFFF2), Some("VID"));
    assert_eq!(with(&paa, &|r| r.vid = 0xFFF2), Some("VID"));
}

// The ledger's PAAs are the attestation trust anchors: a PAI is checked
// against the PAA that issued it, by the PEM decoded to DER and compared
// as such, and records that break their schema are reported and left
// out.
// req: CORE-11.23.5-001
#[test]
fn attestation_roots() {
    let pki = DaPki::new();
    let mut bad = da_record(&pki.pai, 0xFFF1);
    bad.vid = 0xFFF3;
    let (roots, rejected) = AttestationRoots::from_records(&[
        da_record(&pki.paa, 0xFFF1),
        bad,
        da_record(&pki.pai, 0xFFF1),
    ]);
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[0].0, 1);
    assert_eq!(roots.paas().count(), 1);
    assert_eq!(roots.pais().count(), 1);
    assert!(roots.is_paa(&pki.paa));
    assert!(!roots.is_paa(&pki.pai));
    let info = roots.verify_dac_chain(&pki.dac(&[0x42]), &pki.pai).unwrap();
    assert_eq!(info.vid, 0xFFF1);
    // A PAI under a PAA the ledger does not hold.
    let other = key(7);
    let foreign = pai_cert(&key(8), &other).build(&other);
    assert_eq!(
        roots.verify_dac_chain(&pki.dac(&[0x42]), &foreign),
        Err(RootError::UnknownPaa)
    );
    let mut empty = AttestationRoots::default();
    assert_eq!(
        empty.verify_dac_chain(&pki.dac(&[0x42]), &pki.pai),
        Err(RootError::UnknownPaa)
    );
    empty.add_paa(pki.paa.clone()).unwrap();
    empty.add_paa(pki.paa.clone()).unwrap();
    assert_eq!(empty.paas().count(), 1);
    assert!(empty.add_paa(pki.pai.clone()).is_err());
    assert!(empty.verify_dac_chain(&pki.dac(&[0x42]), &pki.pai).is_ok());
}

struct OpPki {
    rcac: Vec<u8>,
    icac: Vec<u8>,
    vvsc: Vec<u8>,
}

fn op_pki() -> OpPki {
    let (rk, ik, vk) = (key(20), key(21), key(22));
    let root = vec![id(dn::RCAC_ID, 0xCACACACA00000001)];
    let inter = vec![id(dn::ICAC_ID, 0xCACACACA00000002)];
    let rcac = matter_cert(root.clone(), root.clone(), &rk, &rk, "ca").to_x509();
    let icac = matter_cert(root.clone(), inter, &rk.clone(), &rk, "ca");
    // The ICAC carries its own key.
    let icac = {
        let mut c = icac;
        c.public_key = point(&ik);
        c.extensions
            .retain(|e| !matches!(e, weft_cert::cert::Extension::SubjectKeyId(_)));
        c.extensions.push(weft_cert::cert::Extension::SubjectKeyId(
            weft_cert::cert::key_identifier(&point(&ik)),
        ));
        c.sign(&rk, &mut drbg());
        c.to_x509()
    };
    let vvsc = matter_cert(
        root,
        vec![cn_attr("Signer"), id(dn::VVS_ID, 0xFFF1_0000_0000_0001)],
        &vk,
        &rk,
        "leaf",
    )
    .to_x509();
    OpPki { rcac, icac, vvsc }
}

// Operational trust anchor records: the certificate in PEM, in the
// profile of an RCAC, an ICAC, or for the VID Signer PKI a VVSC, IsRoot
// saying which, a CertificationType from the enumeration, and the other
// fields restating the certificate as for the attestation schema; the
// Issuer and AuthorityKeyID are for intermediates only. Comparisons with
// a node's certificates are made after converting its TLV certificates to
// X.509.
// req: CORE-11.23.6-001, CORE-11.23.6-002, CORE-11.23.6.1-001, CORE-11.23.6.1-002, CORE-11.23.6.1-003
// req: CORE-11.23.6.2-001, CORE-11.23.6.2-002, CORE-11.23.6.3-001, CORE-11.23.6.3-002, CORE-11.23.6.4-001
// req: CORE-11.23.6.5-001, CORE-11.23.6.6-001, CORE-11.23.6.8-001, CORE-11.23.6.9-001, CORE-11.23.6.9-002
// req: CORE-11.23.6.10-001, CORE-11.23.6.11-001, CORE-11.23.6.12-001
#[test]
fn operational_certificate_records() {
    let p = op_pki();
    let rcac = noc_record(&p.rcac, 0xFFF1, 1);
    let icac = noc_record(&p.icac, 0xFFF1, 1);
    let vvsc = noc_record(&p.vvsc, 0xFFF1, 2);
    assert_eq!(
        check_noc_record(&rcac).unwrap(),
        (p.rcac.clone(), Some(OperationalKind::Rcac))
    );
    assert_eq!(
        check_noc_record(&icac).unwrap(),
        (p.icac.clone(), Some(OperationalKind::Icac))
    );
    assert_eq!(
        check_noc_record(&vvsc).unwrap(),
        (p.vvsc.clone(), Some(OperationalKind::Vvsc))
    );
    let field = |r: &weft_controller::dcl::NocCertRecord,
                 f: &dyn Fn(&mut weft_controller::dcl::NocCertRecord)| {
        let mut r = r.clone();
        f(&mut r);
        check_noc_record(&r).err().map(|e| e.field)
    };
    assert_eq!(
        field(&rcac, &|r| r.certification_type = 3),
        Some("CertificationType")
    );
    // A VVSC is only for the VID Signer PKI.
    assert_eq!(field(&vvsc, &|r| r.certification_type = 1), Some("PEMCert"));
    // The attestation type holds PAAs and PAIs; an ICAC names no vendor.
    assert_eq!(field(&icac, &|r| r.certification_type = 0), Some("PEMCert"));
    let pki = DaPki::new();
    assert_eq!(
        check_noc_record(&noc_record(&pki.paa, 0xFFF1, 0))
            .unwrap()
            .1,
        None
    );
    assert_eq!(field(&rcac, &|r| r.is_root = false), Some("IsRoot"));
    assert_eq!(field(&icac, &|r| r.is_root = true), Some("IsRoot"));
    assert_eq!(
        field(&rcac, &|r| r.pem_cert = "MAA=".into()),
        Some("PEMCert")
    );
    assert_eq!(
        field(&rcac, &|r| r.serial_number = vec![6]),
        Some("SerialNumber")
    );
    assert_eq!(
        field(&rcac, &|r| r.issuer = Some(r.subject.clone())),
        Some("Issuer")
    );
    assert_eq!(
        field(&rcac, &|r| r.authority_key_id =
            Some(r.subject_key_id.clone())),
        Some("AuthorityKeyID")
    );
    assert_eq!(field(&icac, &|r| r.issuer = None), None, "optional");
    assert_eq!(
        field(&icac, &|r| r.issuer = Some(r.subject.clone())),
        Some("Issuer")
    );
    assert_eq!(
        field(&icac, &|r| r.root_subject = Some(r.subject.clone())),
        Some("RootSubject")
    );
    assert_eq!(
        field(&icac, &|r| r.root_subject_key_id =
            Some(r.subject_key_id.clone())),
        Some("RootSubjectKeyID")
    );
    assert_eq!(
        field(&icac, &|r| r.subject = rcac.subject.clone()),
        Some("Subject")
    );
    assert_eq!(field(&icac, &|r| r.subject.clear()), Some("Subject"));
    assert_eq!(
        field(&icac, &|r| r.subject_as_text = "x".repeat(1025)),
        Some("SubjectAsText")
    );
    assert_eq!(
        field(&icac, &|r| r.subject_key_id = rcac.subject_key_id.clone()),
        Some("SubjectKeyID")
    );
    // The profiles themselves.
    let x = |d: &[u8]| {
        X509::parse(d)
            .map(|c| {
                (
                    operational_profile(&c, OperationalKind::Rcac).is_ok(),
                    operational_profile(&c, OperationalKind::Icac).is_ok(),
                    operational_profile(&c, OperationalKind::Vvsc).is_ok(),
                )
            })
            .unwrap()
    };
    assert_eq!(x(&p.rcac), (true, false, false));
    assert_eq!(x(&p.icac), (false, true, false));
    assert_eq!(x(&p.vvsc), (false, false, true));
    assert_eq!(x(&pki.paa), (false, false, false));
}

#[test]
fn certification_paths() {
    let p = op_pki();
    let pool = vec![p.rcac.clone(), p.icac.clone()];
    let path = build_path(&p.vvsc, &pool, 3, None).unwrap();
    assert_eq!(path, vec![p.vvsc.as_slice(), p.rcac.as_slice()]);
    assert!(issued_by(
        &X509::parse(&p.icac).unwrap(),
        &X509::parse(&p.rcac).unwrap()
    ));
    // The anchor must be in the pool.
    assert!(build_path(&p.vvsc, &[], 3, None).is_none());
    assert!(build_path(&p.rcac, &[], 3, None).is_none());
    assert!(build_path(&p.rcac, &pool, 3, None).is_some());
    assert!(build_path(&p.vvsc, &pool, 1, None).is_none());
}
