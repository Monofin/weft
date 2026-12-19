//! Cases found in review: a PAA-delegated CRL signer that names its PAA
//! as delegator, partition counting with a broken sibling record, the
//! validity periods in Vendor ID Verification, and SHA-3 inputs that end
//! exactly on a block boundary.

#[path = "dcl_support/mod.rs"]
mod support;

use support::*;
use weft_cert::MatterCert;
use weft_cert::chain::ChainTime;
use weft_cert::dn;
use weft_cert::vid::{
    FABRIC_BINDING_VERSION_1, FabricReference, Statement, VerificationRequest, sign_verification,
};
use weft_cert::x509::X509;
use weft_controller::dcl::digest::DigestType;
use weft_controller::dcl::pki::{AttestationRoots, skid};
use weft_controller::dcl::revocation::{Entity, RevocationSet, Skip};
use weft_controller::dcl::vid::{Candidate, Response, VidFailure, verify};
use weft_controller::dcl::{NocCertRecord, RevocationPoint};

const PAA_URL: &str = "https://crl.example.com/paa.crl";
const PAI_URL: &str = "http://crl.example.com/pai.crl";

fn kid(der: &[u8]) -> Vec<u8> {
    skid(&X509::parse(der).unwrap()).unwrap()
}

fn roots(pki: &DaPki) -> AttestationRoots {
    let (roots, bad) =
        AttestationRoots::from_records(&[da_record(&pki.paa, 0xFFF1), da_record(&pki.pai, 0xFFF1)]);
    assert!(bad.is_empty());
    roots
}

fn outcome(
    points: &[RevocationPoint],
    roots: &AttestationRoots,
    files: &mut Files,
) -> (RevocationSet, Vec<Result<usize, Skip>>) {
    let (set, out) = RevocationSet::build(points, roots, files, None);
    (set, out.into_iter().map(|o| o.result).collect())
}

// The delegator field is only required for a PAI-delegated signer, but
// when a PAA record carries one anyway it must be the certificate that
// signed the CRL signer: the PAA. Such a record still counts; one naming
// any other certificate does not.
// req: CORE-11.23.11.5-002, CORE-11.23.11.6-007
#[test]
fn paa_records_may_name_their_paa_as_delegator() {
    let pki = DaPki::new();
    let roots = roots(&pki);
    let mut files = Files::default();
    // A delegate of the PAA signs the CRL of PAIs.
    let dk = key(60);
    let signer = delegate_cert(&dk, paa_name(), &pki.paa_key, true).build(&pki.paa_key);
    let signer_name = X509::parse(&signer).unwrap().subject.raw.to_vec();
    let crl = CrlBuilder::new(signer_name, &point(&dk))
        .with_ext(idp(PAA_URL, true))
        .revoke_with(&[0x01, 0x02], vec![cert_issuer(&paa_name())])
        .build(&dk);
    files.0.insert(PAA_URL.into(), crl);
    let mut p = point_record(0xFFF1, true, "delegated", &signer, &kid(&pki.paa), PAA_URL);
    p.crl_signer_delegator = Some(pem(&pki.paa));
    let (set, out) = outcome(std::slice::from_ref(&p), &roots, &mut files);
    assert_eq!(out, vec![Ok(1)]);
    assert_eq!(set.is_revoked(&pki.pai, Entity::Pai), Ok(true));
    // A delegator that did not sign the signer.
    p.crl_signer_delegator = Some(pem(&pki.pai));
    let (_, out) = outcome(std::slice::from_ref(&p), &roots, &mut files);
    assert!(matches!(&out[..], [Err(Skip::Invalid(i))] if i.field == "CRLSignerDelegator"));

    // The PAA signing its own CRL, naming itself as delegator.
    let crl = CrlBuilder::new(paa_name(), &point(&pki.paa_key))
        .with_ext(idp(PAA_URL, false))
        .revoke(&[0x01, 0x02])
        .build(&pki.paa_key);
    files.0.insert(PAA_URL.into(), crl);
    let mut p = point_record(0xFFF1, true, "paa", &pki.paa, &kid(&pki.paa), PAA_URL);
    p.crl_signer_delegator = Some(pem(&pki.paa));
    let (set, out) = outcome(std::slice::from_ref(&p), &roots, &mut files);
    assert_eq!(out, vec![Ok(1)]);
    assert_eq!(set.is_revoked(&pki.pai, Entity::Pai), Ok(true));
    p.crl_signer_delegator = Some(pem(&pki.pai));
    let (_, out) = outcome(std::slice::from_ref(&p), &roots, &mut files);
    assert!(matches!(&out[..], [Err(Skip::Invalid(i))] if i.field == "CRLSignerDelegator"));
}

// Two ledger entries under one Vendor ID and IssuerSubjectKeyID make the
// CRLs partitions, which must each carry an Issuing Distribution Point,
// even when the other entry is itself unusable.
// req: CORE-11.23.11.8-007
#[test]
fn a_broken_partition_record_still_counts() {
    let pki = DaPki::new();
    let roots = roots(&pki);
    let mut files = Files::default();
    let plain = CrlBuilder::new(pai_name(), &point(&pki.pai_key))
        .revoke(&[0x42])
        .build(&pki.pai_key);
    files.0.insert(PAI_URL.into(), plain);
    let mut a = point_record(0xFFF1, false, "pai", &pki.pai, &kid(&pki.pai), PAI_URL);
    a.product_id = Some(0x8000);
    // Alone, a CRL without an IDP is fine.
    let (_, out) = outcome(std::slice::from_ref(&a), &roots, &mut files);
    assert_eq!(out, vec![Ok(1)]);
    // A second partition whose record breaks a rule (no label).
    let mut b = a.clone();
    b.label = String::new();
    b.data_url = "https://crl.example.com/pai-2.crl".into();
    let (set, out) = outcome(&[a, b], &roots, &mut files);
    assert_eq!(out[0], Err(Skip::DistributionPoint("missing")));
    assert!(matches!(out[1], Err(Skip::Invalid(_))));
    assert_eq!(set.is_revoked(&pki.dac(&[0x42]), Entity::Dac), Ok(false));
}

const FABRIC_ID: u64 = 0x1234_5678;
const VID: u16 = 0xFFF1;
const CLIENT: [u8; 32] = [0x5A; 32];
const ATTESTATION: [u8; 16] = [0xA5; 16];
const NOW: u32 = 800_000_000;

struct Fabric {
    root_key: weft_crypto::KeyPair,
    noc_key: weft_crypto::KeyPair,
    rcac: MatterCert,
    noc: MatterCert,
    root_pk: [u8; 65],
}

fn fabric(n: u8) -> Fabric {
    let root_key = key(n);
    let noc_key = key(n + 1);
    let r = vec![id(dn::RCAC_ID, 1), id(dn::FABRIC_ID, FABRIC_ID)];
    let rcac = matter_cert(r.clone(), r.clone(), &root_key, &root_key, "ca");
    let noc = matter_cert(
        r,
        vec![id(dn::NODE_ID, 0x10), id(dn::FABRIC_ID, FABRIC_ID)],
        &noc_key,
        &root_key,
        "noc",
    );
    let root_pk = point(&root_key);
    Fabric {
        root_key,
        noc_key,
        rcac,
        noc,
        root_pk,
    }
}

fn reference(f: &Fabric) -> FabricReference<'_> {
    FabricReference {
        root_public_key: &f.root_pk,
        fabric_id: FABRIC_ID,
        vendor_id: VID,
    }
}

fn run(
    f: &Fabric,
    statement: Option<&[u8]>,
    vvsc: Option<&[u8]>,
    records: &[NocCertRecord],
    time: ChainTime,
) -> Result<u16, VidFailure> {
    let noc = f.noc.encode();
    let rcac = f.rcac.encode();
    let candidate = Candidate {
        fabric_index: 2,
        root_public_key: &f.root_pk,
        fabric_id: FABRIC_ID,
        vendor_id: VID,
        statement,
        noc: &noc,
        icac: None,
        vvsc,
        rcac: &rcac,
    };
    let req = VerificationRequest {
        version: FABRIC_BINDING_VERSION_1,
        client_challenge: &CLIENT,
        attestation_challenge: &ATTESTATION,
        fabric_index: 2,
        fabric: reference(f),
        statement,
    };
    let response = Response {
        fabric_index: 2,
        fabric_binding_version: FABRIC_BINDING_VERSION_1,
        signature: sign_verification(&f.noc_key, &mut drbg(), &req).unwrap(),
    };
    verify(&candidate, &CLIENT, &ATTESTATION, &response, records, time).map(|v| v.vendor_id)
}

fn with_validity(
    c: &MatterCert,
    issuer: &weft_crypto::KeyPair,
    not_before: u32,
    not_after: u32,
) -> MatterCert {
    let mut c = c.clone();
    c.not_before = not_before;
    c.not_after = not_after;
    c.sign(issuer, &mut drbg());
    c
}

// The ledger's certificates take part in a certification path, so they
// must be valid at the verification time: an expired VVSC, VVSC root or
// ledger copy of the fabric's root does not vouch for the Vendor ID.
// With only a Last Known Good time, a certificate that becomes valid
// after it is accepted, but one that expired before it is not.
// req: CORE-11.18.4.5-005, CORE-11.18.6.14-010
#[test]
fn ledger_certificates_must_be_valid_now() {
    let f = fabric(130);
    let trusted = ChainTime::Trusted(NOW);
    // Without a statement: the ledger's copy of the root.
    let good = noc_record(&f.rcac.to_x509(), VID, 1);
    assert_eq!(run(&f, None, None, &[good], trusted), Ok(VID));
    let expired = with_validity(&f.rcac, &f.root_key, 1, NOW - 10);
    let rec = noc_record(&expired.to_x509(), VID, 1);
    assert_eq!(
        run(&f, None, None, std::slice::from_ref(&rec), trusted),
        Err(VidFailure::NoGlobalRoot)
    );
    let later = with_validity(&f.rcac, &f.root_key, NOW + 10, 0);
    let rec = noc_record(&later.to_x509(), VID, 1);
    assert_eq!(
        run(&f, None, None, std::slice::from_ref(&rec), trusted),
        Err(VidFailure::NoGlobalRoot)
    );
    assert_eq!(
        run(
            &f,
            None,
            None,
            std::slice::from_ref(&rec),
            ChainTime::LastKnownGood(NOW)
        ),
        Ok(VID)
    );

    // With a statement: the VVSC and its root.
    let root_key = key(140);
    let vvsc_key = key(141);
    let r = vec![cn_attr("VID Signer Root"), id(dn::RCAC_ID, 2)];
    let root = matter_cert(r.clone(), r.clone(), &root_key, &root_key, "ca");
    let vvsc = matter_cert(
        r,
        vec![cn_attr("VID Signer"), id(dn::VVS_ID, 3)],
        &vvsc_key,
        &root_key,
        "leaf",
    );
    let skid_v = *vvsc.subject_key_id().unwrap();
    let st = Statement::sign(&vvsc_key, &skid_v, &reference(&f), &mut drbg())
        .encode()
        .to_vec();
    let root_rec = noc_record(&root.to_x509(), VID, 2);
    let vvsc_rec = noc_record(&vvsc.to_x509(), VID, 2);
    assert_eq!(
        run(
            &f,
            Some(&st),
            None,
            &[root_rec.clone(), vvsc_rec.clone()],
            trusted
        ),
        Ok(VID)
    );
    // An expired VVSC, from the ledger or from the node.
    let old = with_validity(&vvsc, &root_key, 1, NOW - 10);
    let old_rec = noc_record(&old.to_x509(), VID, 2);
    assert_eq!(
        run(&f, Some(&st), None, &[root_rec.clone(), old_rec], trusted),
        Err(VidFailure::SignerPath)
    );
    assert_eq!(
        run(
            &f,
            Some(&st),
            Some(&old.encode()),
            std::slice::from_ref(&root_rec),
            ChainTime::LastKnownGood(NOW)
        ),
        Err(VidFailure::SignerPath)
    );
    // An expired VVSC root.
    let old_root = with_validity(&root, &root_key, 1, NOW - 10);
    let old_root_rec = noc_record(&old_root.to_x509(), VID, 2);
    assert_eq!(
        run(&f, Some(&st), None, &[old_root_rec, vvsc_rec], trusted),
        Err(VidFailure::SignerPath)
    );
}

// SHA-3 inputs that fill the last block exactly, and one octet short of
// it, where the padding's two marker bits share an octet.
// req: CORE-11.23.8.9-013
#[test]
fn sha3_block_boundaries() {
    let cases: [(DigestType, usize, &str); 3] = [
        (
            DigestType::Sha3_384,
            104,
            "27ac5ebc6f9995eb1038253a951df5471c866f4c764a85091124be6acd81e369c14b5323bbcd2b39310d5e2768317cbd",
        ),
        (
            DigestType::Sha3_512,
            200,
            "e76dfad22084a8b1467fcf2ffa58361bec7628edf5f3fdc0e4805dc48caeeca81b7c13c30adf52a3659584739a2df46be589c51ca1a4a8416df6545a1ce8ba00",
        ),
        (
            DigestType::Sha3_256,
            135,
            "d51927265ca4bf0cc8b4453387700918c03f8894e395ad437d4573f3be4d2c34",
        ),
    ];
    for (t, n, h) in cases {
        assert_eq!(t.digest(&vec![0xA3; n]), hex(h), "{t:?} {n}");
    }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
