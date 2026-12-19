//! Using ledger records against devices: OTA updates, compliance and the
//! Certification Declaration, Basic Information cross-checks,
//! commissioning hints and URLs, the Localized String File and the
//! Enhanced Setup Flow (Core 11.23.7, 11.23.8, 11.23.10).

#[path = "dcl_support/mod.rs"]
mod support;

use support::{Files, MemLedger, compliance, model, model_with_tc, version};
use weft_cert::cd::CertificationElements;
use weft_controller::dcl::digest::DigestType;
use weft_controller::dcl::esf::{
    Acknowledged, TcRefusal, check_tc_file, fetch_tc_file, maintenance_url, may_reuse, tc_required,
};
use weft_controller::dcl::hints::{CustomFlow, esf_options, pairing_hint};
use weft_controller::dcl::model::{
    BasicInformation, LsfCache, Mismatch, advertisement_matches, compare_compliance, compare_model,
    compare_version, custom_flow_url, discovery_matches_payload, fallback_url,
    firmware_information_matches,
};
use weft_controller::dcl::software::{
    CdMismatch, CertificationPolicy, HeaderFacts, ImageRefusal, Installed, NotApplicable,
    applicable, check_header, check_image, compliance_matches_cd, display_version, fetch_image,
    find_update, version_matches_compliance,
};
use weft_controller::dcl::text::base64_encode;
use weft_controller::dcl::{FetchError, ModelVersion, SoftwareVersionCertificationStatus};

const OTA_URL: &str = "https://acme.example.com/ota/";

fn image(sv: u32) -> Vec<u8> {
    format!("image of version {sv}").into_bytes()
}

/// A version with an image, applicable from every earlier version.
fn release(sv: u32) -> ModelVersion {
    let mut v = version(sv);
    let img = image(sv);
    v.ota_url = Some(format!("{OTA_URL}{sv}.bin"));
    v.ota_file_size = Some(img.len() as u64);
    v.ota_checksum = Some(base64_encode(&DigestType::Sha256.digest(&img)));
    v.ota_checksum_type = Some(1);
    v
}

const INSTALLED: Installed = Installed {
    vendor_id: 0xFFF1,
    product_id: 0x8000,
    software_version: 2,
};

// Choosing an update: a version newer than the installed one, still
// valid, whose applicable range covers the installed version, with an
// OTA image, and with a compliance record in a state the policy accepts.
// req: CORE-11.23.8.3-001, CORE-11.23.8.8-001, CORE-11.23.8.9-001, CORE-11.23.8.10-001, CORE-11.23.8.11-001
#[test]
fn choosing_an_update() {
    use SoftwareVersionCertificationStatus as S;
    let certified = |sv| compliance(sv, 2);
    let r = release(5);
    applicable(
        &INSTALLED,
        &r,
        Some(&certified(5)),
        CertificationPolicy::CertifiedOnly,
    )
    .unwrap();
    let not = |r: &ModelVersion, c: Option<u8>, p| {
        applicable(
            &INSTALLED,
            r,
            c.map(|s| compliance(r.software_version, s)).as_ref(),
            p,
        )
        .err()
    };
    let mut w = r.clone();
    w.software_version_valid = false;
    assert_eq!(
        not(&w, Some(2), CertificationPolicy::AnyNotRevoked),
        Some(NotApplicable::Withdrawn)
    );
    assert_eq!(
        not(&release(2), Some(2), CertificationPolicy::CertifiedOnly),
        Some(NotApplicable::NotNewer)
    );
    let mut range = r.clone();
    range.min_applicable_software_version = 3;
    assert_eq!(
        not(&range, Some(2), CertificationPolicy::CertifiedOnly),
        Some(NotApplicable::NotApplicableFrom)
    );
    let mut range = r.clone();
    range.max_applicable_software_version = 1;
    assert_eq!(
        not(&range, Some(2), CertificationPolicy::CertifiedOnly),
        Some(NotApplicable::NotApplicableFrom)
    );
    assert_eq!(
        not(&version(5), Some(2), CertificationPolicy::CertifiedOnly),
        Some(NotApplicable::NoImage)
    );
    let mut bad = r.clone();
    bad.ota_checksum_type = Some(3);
    assert!(matches!(
        not(&bad, Some(2), CertificationPolicy::CertifiedOnly),
        Some(NotApplicable::Invalid(_))
    ));
    // Certification states.
    assert_eq!(
        not(&r, Some(1), CertificationPolicy::CertifiedOnly),
        Some(NotApplicable::Certification(Some(S::Provisional)))
    );
    assert_eq!(
        not(&r, Some(1), CertificationPolicy::AllowProvisional),
        None
    );
    assert_eq!(
        not(&r, Some(0), CertificationPolicy::AllowProvisional),
        Some(NotApplicable::Certification(Some(S::DevTest)))
    );
    assert_eq!(not(&r, Some(0), CertificationPolicy::AnyNotRevoked), None);
    assert_eq!(not(&r, None, CertificationPolicy::AnyNotRevoked), None);
    assert_eq!(
        not(&r, None, CertificationPolicy::CertifiedOnly),
        Some(NotApplicable::Certification(None))
    );
    for p in [
        CertificationPolicy::CertifiedOnly,
        CertificationPolicy::AllowProvisional,
        CertificationPolicy::AnyNotRevoked,
    ] {
        assert_eq!(
            not(&r, Some(3), p),
            Some(NotApplicable::Certification(Some(S::Revoked)))
        );
    }
    // A compliance record for another version does not count.
    let other = certified(6);
    assert_eq!(
        applicable(
            &INSTALLED,
            &r,
            Some(&other),
            CertificationPolicy::CertifiedOnly
        ),
        Err(NotApplicable::Certification(None))
    );

    // From the ledger: the newest applicable version wins.
    let mut ledger = MemLedger::default();
    let mut v7 = release(7);
    v7.min_applicable_software_version = 4;
    ledger.versions = vec![release(1), release(2), release(5), release(6), v7];
    ledger.compliance = vec![certified(5), compliance(6, 3), certified(7)];
    let got = find_update(&mut ledger, &INSTALLED, CertificationPolicy::CertifiedOnly).unwrap();
    assert_eq!(got.map(|v| v.software_version), Some(5));
    let latest = Installed {
        software_version: 7,
        ..INSTALLED
    };
    assert_eq!(
        find_update(&mut ledger, &latest, CertificationPolicy::AnyNotRevoked).unwrap(),
        None
    );
}

// The downloaded image is the one the record describes: its size is
// OtaFileSize, its digest by OtaChecksumType is OtaChecksum, and its
// header names the record's product and version; no more than OtaFileSize
// octets are read.
// req: CORE-11.23.8.9-006, CORE-11.23.8.9-007, CORE-11.23.8.9-009
#[test]
fn checking_an_image() {
    let r = release(5);
    let img = image(5);
    check_image(&r, &img).unwrap();
    assert_eq!(check_image(&r, &img[1..]), Err(ImageRefusal::Size));
    let mut tampered = img.clone();
    tampered[0] ^= 1;
    assert_eq!(check_image(&r, &tampered), Err(ImageRefusal::Checksum));
    assert_eq!(check_image(&version(5), &img), Err(ImageRefusal::NoImage));
    // Other digest types.
    for (id, t) in [
        (7, DigestType::Sha384),
        (10, DigestType::Sha3_256),
        (12, DigestType::Sha3_512),
    ] {
        let mut r = r.clone();
        r.ota_checksum_type = Some(id);
        r.ota_checksum = Some(base64_encode(&t.digest(&img)));
        check_image(&r, &img).unwrap();
        assert_eq!(check_image(&r, &tampered), Err(ImageRefusal::Checksum));
    }
    let mut files = Files::default();
    assert_eq!(
        fetch_image(&r, &mut files),
        Err(ImageRefusal::Unavailable(FetchError::Unavailable))
    );
    files.0.insert(format!("{OTA_URL}5.bin"), img.clone());
    assert_eq!(fetch_image(&r, &mut files).unwrap(), img);
    let mut longer = img.clone();
    longer.push(0);
    files.0.insert(format!("{OTA_URL}5.bin"), longer);
    assert_eq!(
        fetch_image(&r, &mut files),
        Err(ImageRefusal::Unavailable(FetchError::TooLarge))
    );
    // The header.
    let h = HeaderFacts {
        vendor_id: 0xFFF1,
        product_id: 0x8000,
        software_version: 5,
        software_version_string: "1.5".into(),
        min_applicable_version: Some(0),
        max_applicable_version: Some(4),
    };
    check_header(&r, &h).unwrap();
    let bad = |f: &dyn Fn(&mut HeaderFacts)| {
        let mut h = h.clone();
        f(&mut h);
        check_header(&r, &h).is_err()
    };
    assert!(bad(&|h| h.product_id = 0x8001));
    assert!(bad(&|h| h.software_version = 6));
    assert!(bad(&|h| h.software_version_string = "1.5.0".into()));
    assert!(bad(&|h| h.max_applicable_version = Some(5)));
    assert!(!bad(&|h| {
        h.min_applicable_version = None;
        h.max_applicable_version = None;
    }));
}

fn device() -> BasicInformation {
    BasicInformation {
        vendor_id: 0xFFF1,
        product_id: 0x8000,
        product_name: "Acme Lamp".into(),
        product_label: Some("Lamp".into()),
        part_number: Some("AL-1".into()),
        product_url: None,
        software_version: 3,
        software_version_string: "1.3".into(),
        specification_version: Some(0x0106_0100),
    }
}

// The model, version and compliance records restate what a device
// running that software reports in Basic Information; a client compares
// them, the name and label only as a recommendation. The version is shown
// to users as its string. FirmwareInformation matches the attestation
// elements, and the compliance record agrees with the Certification
// Declaration and with the version record's CD Version Number.
// req: CORE-11.23.7.1-001, CORE-11.23.7.2-001, CORE-11.23.7.2-002, CORE-11.23.7.4-001, CORE-11.23.7.5-001
// req: CORE-11.23.7.6-001, CORE-11.23.7.18-002, CORE-11.23.8.3-002, CORE-11.23.8.3-004, CORE-11.23.8.4-001
// req: CORE-11.23.8.5-001, CORE-11.23.8.7-001, CORE-11.23.10.3-001, CORE-11.23.10.3-002
#[test]
fn cross_checks_with_the_device() {
    let m = model();
    let d = device();
    assert!(compare_model(&m, &d).is_empty());
    let diff = |f: &dyn Fn(&mut BasicInformation)| {
        let mut d = device();
        f(&mut d);
        compare_model(&m, &d)
    };
    assert_eq!(diff(&|d| d.vendor_id = 0xFFF2), vec![Mismatch::VendorId]);
    assert_eq!(diff(&|d| d.product_id = 0x8001), vec![Mismatch::ProductId]);
    assert_eq!(
        diff(&|d| d.part_number = Some("AL-2".into())),
        vec![Mismatch::PartNumber]
    );
    let name = diff(&|d| d.product_name = "Lamp".into());
    assert_eq!(name, vec![Mismatch::ProductName]);
    assert!(name[0].advisory());
    let label = diff(&|d| d.product_label = Some("Light".into()));
    assert!(label[0].advisory());
    assert!(!Mismatch::PartNumber.advisory());
    let mut mu = model();
    mu.product_url = Some("https://acme.example.com/lamp".into());
    let mut du = device();
    du.product_url = Some("https://acme.example.com/other".into());
    assert_eq!(compare_model(&mu, &du), vec![Mismatch::ProductUrl]);
    du.product_url = mu.product_url.clone();
    assert!(compare_model(&mu, &du).is_empty());

    let v = version(3);
    assert!(compare_version(&v, &d).is_empty());
    assert_eq!(display_version(&v), "1.3");
    let mut d2 = device();
    d2.software_version = 4;
    d2.software_version_string = "1.3 ".into();
    assert_eq!(
        compare_version(&v, &d2),
        vec![Mismatch::SoftwareVersion, Mismatch::SoftwareVersionString]
    );
    let c = compliance(3, 2);
    assert!(compare_compliance(&c, &d).is_empty());
    let mut d3 = device();
    d3.specification_version = Some(0x0105_0000);
    assert_eq!(
        compare_compliance(&c, &d3),
        vec![Mismatch::SpecificationVersion]
    );

    // FirmwareInformation.
    let mut fv = version(3);
    assert!(firmware_information_matches(&fv, None));
    fv.firmware_information = Some(base64_encode(b"\x01\x02fw"));
    assert!(firmware_information_matches(&fv, Some(b"\x01\x02fw")));
    assert!(!firmware_information_matches(&fv, Some(b"\x01\x02fx")));
    assert!(!firmware_information_matches(&fv, None));

    // The Certification Declaration.
    assert!(version_matches_compliance(&v, &c));
    let mut v2 = v.clone();
    v2.cd_version_number = 2;
    assert!(!version_matches_compliance(&v2, &c));
    let cd = CertificationElements {
        format_version: 1,
        vendor_id: 0xFFF1,
        product_ids: vec![0x8000, 0x8001],
        device_type_id: 0x0100,
        certificate_id: "ZIG20141ZB330001-24".into(),
        security_level: 0,
        security_information: 0,
        version_number: 1,
        certification_type: 2,
        dac_origin: None,
        authorized_paa_list: None,
    };
    compliance_matches_cd(&c, &cd).unwrap();
    let mis = |f: &dyn Fn(&mut CertificationElements)| {
        let mut cd = cd.clone();
        f(&mut cd);
        compliance_matches_cd(&c, &cd).err()
    };
    assert_eq!(
        mis(&|cd| cd.certificate_id = "ZIG20141ZB330002-24".into()),
        Some(CdMismatch::CertificateId)
    );
    assert_eq!(
        mis(&|cd| cd.version_number = 2),
        Some(CdMismatch::VersionNumber)
    );
    assert_eq!(
        mis(&|cd| cd.product_ids = vec![0x8001]),
        Some(CdMismatch::Product)
    );
    assert_eq!(
        mis(&|cd| cd.certification_type = 1),
        Some(CdMismatch::Status)
    );
    assert_eq!(
        compliance_matches_cd(&compliance(3, 3), &cd),
        Err(CdMismatch::Status)
    );
}

// The commissioning data in use: the payload's discovery capabilities and
// the advertised pairing hint and instruction match the record for the
// device's state; the custom flow URL is where the user goes first, the
// fallback URL is where they go when commissioning fails.
// req: CORE-11.23.7.7-002, CORE-11.23.7.10-002, CORE-11.23.7.11-002, CORE-11.23.7.12-004
// req: CORE-11.23.7.13-002, CORE-11.23.7.14-001
#[test]
fn commissioning_data_in_use() {
    let mut m = model();
    assert!(discovery_matches_payload(&m, 0x04));
    assert!(!discovery_matches_payload(&m, 0x06));
    m.discovery_capabilities_bitmask = None;
    assert!(discovery_matches_payload(&m, 0x06));

    let mut m = model();
    m.commissioning_mode_initial_steps_hint = pairing_hint::POWER_CYCLE;
    m.commissioning_mode_secondary_steps_hint =
        pairing_hint::ADMINISTRATOR | pairing_hint::RESET_BUTTON_SECONDS;
    m.commissioning_mode_secondary_steps_instruction = Some("5".into());
    assert!(advertisement_matches(&m, false, Some(1), None));
    assert!(!advertisement_matches(&m, false, Some(4), None));
    assert!(!advertisement_matches(&m, false, None, None));
    assert!(advertisement_matches(&m, true, Some(4 | 1 << 8), Some("5")));
    assert!(!advertisement_matches(
        &m,
        true,
        Some(4 | 1 << 8),
        Some("6")
    ));
    assert!(!advertisement_matches(&m, true, Some(4 | 1 << 8), None));

    let mut m = model();
    assert_eq!(m.custom_flow(), Some(CustomFlow::Standard));
    assert_eq!(custom_flow_url(&m), None);
    m.commissioning_custom_flow = 2;
    m.commissioning_mode_initial_steps_hint = pairing_hint::MANUFACTURER_URL;
    m.commissioning_custom_flow_url = Some("https://acme.example.com/setup".into());
    assert_eq!(m.custom_flow(), Some(CustomFlow::Custom));
    assert_eq!(custom_flow_url(&m), Some("https://acme.example.com/setup"));
    assert_eq!(fallback_url(&m), None);
    m.commissioning_fallback_url = Some("https://acme.example.com/help".into());
    assert_eq!(fallback_url(&m), Some("https://acme.example.com/help"));
}

// A client fetches the Localized String File again only when the ledger
// announces a newer revision than the one it holds.
// req: CORE-11.23.7.20-003
#[test]
fn localized_string_file() {
    let mut m = model();
    let mut cache = LsfCache::default();
    assert_eq!(cache.needs_download(&m), None);
    m.lsf_url = Some("https://acme.example.com/lsf.json".into());
    m.lsf_revision = Some(1);
    m.validate(0xFFF1, 0x8000).unwrap();
    assert_eq!(
        cache.needs_download(&m),
        Some(("https://acme.example.com/lsf.json", 1))
    );
    cache.stored(1);
    assert_eq!(cache.revision(), Some(1));
    assert_eq!(cache.needs_download(&m), None);
    m.lsf_revision = Some(2);
    assert_eq!(cache.needs_download(&m).map(|x| x.1), Some(2));
    assert_eq!(LsfCache::new(Some(5)).needs_download(&m), None);
}

// The Enhanced Setup Flow: whether terms are required, the terms file
// fetched from its URL within its announced size and matching its
// digest, earlier acknowledgements reused only as the options allow, and
// the maintenance URL for when the device reports changed terms.
// req: CORE-11.23.7.22-001, CORE-11.23.7.23-001, CORE-11.23.7.25-001, CORE-11.23.7.26-001, CORE-11.23.7.27-001
#[test]
fn enhanced_setup_flow() {
    let file = b"{\"terms\": []}".to_vec();
    let mut m = model_with_tc();
    m.enhanced_setup_flow_tc_digest = Some(base64_encode(&DigestType::Sha256.digest(&file)));
    m.enhanced_setup_flow_tc_file_size = Some(file.len() as u32);
    m.validate(0xFFF1, 0x8000).unwrap();
    assert!(tc_required(&m));
    assert!(!tc_required(&model()));
    check_tc_file(&m, &file).unwrap();
    let mut other = file.clone();
    other[2] = b'T';
    assert_eq!(check_tc_file(&m, &other), Err(TcRefusal::Digest));
    let mut longer = file.clone();
    longer.push(b' ');
    assert_eq!(check_tc_file(&m, &longer), Err(TcRefusal::Size));
    assert_eq!(check_tc_file(&model(), &file), Err(TcRefusal::NotRequired));
    let mut files = Files::default();
    assert_eq!(
        fetch_tc_file(&m, &mut files),
        Err(TcRefusal::Unavailable(FetchError::Unavailable))
    );
    files
        .0
        .insert("https://acme.example.com/tc.json".into(), file.clone());
    assert_eq!(fetch_tc_file(&m, &mut files).unwrap(), file);
    files
        .0
        .insert("https://acme.example.com/tc.json".into(), longer);
    assert_eq!(
        fetch_tc_file(&m, &mut files),
        Err(TcRefusal::Unavailable(FetchError::TooLarge))
    );
    assert_eq!(maintenance_url(&m), Some("https://acme.example.com/m"));

    // Reuse of earlier acknowledgements (Table 84).
    let ack = Acknowledged {
        vendor_id: 0xFFF1,
        product_id: 0x8000,
        revision: 1,
        digest: m.enhanced_setup_flow_tc_digest.clone().unwrap(),
    };
    let reuse = |opts: u16, ack: &Acknowledged, required: bool| {
        let mut m = m.clone();
        m.enhanced_setup_flow_options = Some(esf_options::TC_ON_INITIAL | opts);
        may_reuse(&m, ack, required)
    };
    assert!(reuse(0, &ack, true));
    assert!(reuse(0, &ack, false));
    assert!(!reuse(esf_options::NO_REUSE_REQUIRED, &ack, true));
    assert!(reuse(esf_options::NO_REUSE_OPTIONAL, &ack, true));
    assert!(!reuse(esf_options::NO_REUSE_OPTIONAL, &ack, false));
    let other_pid = Acknowledged {
        product_id: 0x8001,
        ..ack.clone()
    };
    assert!(reuse(0, &other_pid, true));
    assert!(!reuse(esf_options::NO_REUSE_ACROSS_PIDS, &other_pid, true));
    let other_vid = Acknowledged {
        vendor_id: 0xFFF2,
        ..ack.clone()
    };
    assert!(!reuse(0, &other_vid, true));
    let older = Acknowledged {
        revision: 0,
        ..ack.clone()
    };
    assert!(!reuse(0, &older, true));
}
