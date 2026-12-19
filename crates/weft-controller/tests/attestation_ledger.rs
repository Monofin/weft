//! Device attestation checks that rest on the PAA, the ledger's
//! revocation points and its DeviceModel records (Core 6.2.3.1, 6.2.4,
//! 6.3.1).

#[path = "dcl_support/mod.rs"]
mod support;

use support::*;
use weft_cert::attestation::AttestationError;
use weft_cert::cd::CertificationElements;
use weft_cert::der::{self, tag};
use weft_controller::attestation::{
    BasicInfo, Evidence, Failure, Offline, Report, TrustStore, verify,
};
use weft_controller::dcl::pki::AttestationRoots;
use weft_controller::dcl::revocation::{Entity, RevocationSet};
use weft_controller::dcl::software::{DeviceTypeMismatch, cd_device_type_mismatches};
use weft_controller::dcl::{Fetch, FetchError};
use weft_controller::revocation::NoRevocationData;

/// What the attestation report says about a DAC, PAI and PAA alone (the
/// rest of the evidence is left empty, so it fails on its own counts).
fn chain_report(dac: &[u8], pai: &[u8], paa: &[u8]) -> Report {
    let mut t = TrustStore::new();
    t.add_paa(paa).expect("a PAA");
    verify(
        &Evidence {
            dac,
            pai,
            elements: &[],
            signature: &[0; 64],
            nonce: &[0; 32],
            challenge: &[0; 16],
            basic: BasicInfo {
                vendor_id: 0xFFF1,
                product_id: 0x8000,
                software_version: 1,
            },
        },
        &t,
        &NoRevocationData,
        &Offline,
    )
}

fn chain_failures(r: &Report) -> Vec<Failure> {
    r.failures
        .iter()
        .filter(|f| matches!(f, Failure::Chain(_) | Failure::PaaNotTrusted))
        .cloned()
        .collect()
}

// A PAA that names a Vendor ID must name the PAI's; one that names none
// may issue PAIs of any vendor.
// req: CORE-6.2.3.1-009
#[test]
fn paa_vendor_id_must_match_the_pai() {
    let pki = DaPki::new();
    let dac = pki.dac(&[0x42]);
    assert!(chain_failures(&chain_report(&dac, &pki.pai, &pki.paa)).is_empty());

    // A PAA of vendor FFF2 above a PAI and DAC of vendor FFF1.
    let other_name = name(&[(CN, "Test PAA"), (VID, "FFF2")]);
    let p = point(&pki.paa_key);
    let paa2 = Cert::new(
        other_name.clone(),
        other_name.clone(),
        p,
        ca_exts(&p, &p, Some(1)),
    )
    .build(&pki.paa_key);
    let pai_pt = point(&pki.pai_key);
    let pai2 = Cert::new(
        other_name,
        pai_name(),
        pai_pt,
        ca_exts(&pai_pt, &p, Some(0)),
    )
    .build(&pki.paa_key);
    // The PAI's issuer is the PAA's subject, so the mismatch shows in the
    // PAI itself as well as between PAA and PAI; either way it fails.
    let f = chain_failures(&chain_report(&dac, &pai2, &paa2));
    assert!(
        matches!(
            f.as_slice(),
            [Failure::Chain(
                AttestationError::Chain("PAA and PAI Vendor IDs differ")
                    | AttestationError::Profile("issuer and subject Vendor IDs differ")
            )]
        ),
        "{f:?}"
    );
    assert_eq!(
        weft_cert::attestation::verify_dac_chain(&dac, &pai2, &paa2).err(),
        Some(AttestationError::Profile(
            "issuer and subject Vendor IDs differ"
        ))
    );

    // A PAA without a Vendor ID.
    let plain = name(&[(CN, "Test PAA")]);
    let paa3 =
        Cert::new(plain.clone(), plain.clone(), p, ca_exts(&p, &p, Some(1))).build(&pki.paa_key);
    let pai3 =
        Cert::new(plain, pai_name(), pai_pt, ca_exts(&pai_pt, &p, Some(0))).build(&pki.paa_key);
    assert!(chain_failures(&chain_report(&dac, &pai3, &paa3)).is_empty());
}

/// Files fetched by URL, remembering what was asked for.
#[derive(Default)]
struct Watched {
    files: Files,
    asked: Vec<String>,
}

impl Fetch for Watched {
    fn fetch(&mut self, url: &str, max_len: Option<u64>) -> Result<Vec<u8>, FetchError> {
        self.asked.push(url.to_string());
        self.files.fetch(url, max_len)
    }
}

const LEDGER_URL: &str = "https://crl.example.com/pai.crl";
const CERT_URL: &str = "http://dp.example.com/in-cert.crl";

/// cRLDistributionPoints naming `url`.
fn crl_dp(url: &str) -> Vec<u8> {
    let uri = der::wrap(tag::context_primitive(6), url.as_bytes());
    let full = der::wrap(tag::context_constructed(0), &uri);
    let dp_name = der::wrap(tag::context_constructed(0), &full);
    let dp = der::wrap(tag::SEQUENCE, &dp_name);
    ext(&[0x55, 0x1D, 0x1F], false, der::wrap(tag::SEQUENCE, &dp))
}

// A cRLDistributionPoints extension in an attestation certificate is
// passed over: the DAC is accepted with it, the URL it names is never
// fetched, and only the ledger's distribution points decide revocation.
// req: CORE-6.2.4-001
#[test]
fn certificate_distribution_points_are_ignored() {
    let pki = DaPki::new();
    let with_dp = |serial: &[u8]| {
        let mut c = dac_cert(&key(3), &pki.pai_key, serial);
        c.exts.push(crl_dp(CERT_URL));
        c.build(&pki.pai_key)
    };
    let dac = with_dp(&[0x42]);
    assert!(
        chain_failures(&chain_report(&dac, &pki.pai, &pki.paa)).is_empty(),
        "accepted with the extension"
    );

    let mut w = Watched::default();
    // The URL in the certificate serves a CRL revoking it; the ledger's
    // point revokes another serial.
    let in_cert = CrlBuilder::new(pai_name(), &point(&pki.pai_key))
        .with_ext(idp(CERT_URL, false))
        .revoke(&[0x42])
        .build(&pki.pai_key);
    w.files.0.insert(CERT_URL.into(), in_cert);
    let ledger_crl = CrlBuilder::new(pai_name(), &point(&pki.pai_key))
        .with_ext(idp(LEDGER_URL, false))
        .revoke(&[0x43])
        .build(&pki.pai_key);
    w.files.0.insert(LEDGER_URL.into(), ledger_crl);
    let skid =
        weft_controller::dcl::pki::skid(&weft_cert::x509::X509::parse(&pki.pai).unwrap()).unwrap();
    let mut pt = point_record(0xFFF1, false, "pai", &pki.pai, &skid, LEDGER_URL);
    pt.product_id = Some(0x8000);
    let (roots, bad) =
        AttestationRoots::from_records(&[da_record(&pki.paa, 0xFFF1), da_record(&pki.pai, 0xFFF1)]);
    assert!(bad.is_empty());
    let (set, _) = RevocationSet::build(&[pt], &roots, &mut w, None);
    assert_eq!(set.is_revoked(&dac, Entity::Dac), Ok(false));
    assert_eq!(set.is_revoked(&with_dp(&[0x43]), Entity::Dac), Ok(true));
    assert_eq!(w.asked, vec![LEDGER_URL.to_string()]);
}

fn elements(device_type_id: u32, product_ids: Vec<u16>) -> CertificationElements {
    CertificationElements {
        format_version: 1,
        vendor_id: 0xFFF1,
        product_ids,
        device_type_id,
        certificate_id: "ZIG20141ZB330001-24".into(),
        security_level: 0,
        security_information: 0,
        version_number: 1,
        certification_type: 0,
        dac_origin: None,
        authorized_paa_list: None,
    }
}

// The declaration's primary device type is compared with the ledger's
// record of each product it covers; a difference is reported, products
// without a record are passed over.
// req: CORE-6.3.1-005
#[test]
fn declared_device_type_against_the_ledger() {
    let mut ledger = MemLedger::default();
    let lamp = model();
    let mut socket = model();
    socket.product_id = 0x8001;
    socket.device_type_id = 0x010A;
    ledger.models.push(lamp.clone());
    ledger.models.push(socket);
    assert_eq!(
        cd_device_type_mismatches(&elements(0x0100, vec![0x8000]), &mut ledger),
        Ok(vec![])
    );
    assert_eq!(
        cd_device_type_mismatches(&elements(0x0100, vec![0x8000, 0x8001, 0x8002]), &mut ledger),
        Ok(vec![DeviceTypeMismatch {
            product_id: 0x8001,
            declared: 0x0100,
            ledger: 0x010A,
        }])
    );
}
