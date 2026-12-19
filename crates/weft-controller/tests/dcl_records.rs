//! Ledger records on their own: URLs, digests, and the rules of the
//! Vendor, Grant, DeviceModel, DeviceSoftwareVersionModel, compliance and
//! revocation point schemas (Core 11.23).

#[path = "dcl_support/mod.rs"]
mod support;

use support::{compliance, model, model_with_tc, revocation_point, version};

use weft_controller::dcl::digest::{DigestType, DigestTypeError};
use weft_controller::dcl::hints::{
    InstructionDependency, check_steps, check_uat, instruction_dependency, steps,
};
use weft_controller::dcl::schema::{rfc3339_date_time, schema_version};
use weft_controller::dcl::text::{
    MAX_URL_LEN, Schemes, base64_decode, base64_encode, check_url, parse_hex_upper,
    pem_certificate, to_pem_certificate,
};
use weft_controller::dcl::{
    Compliance, DeviceModel, Grant, ModelVersion, RevocationPoint,
    SoftwareVersionCertificationStatus, VendorInfo,
};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

// Ledger URLs follow the RFC 1738 http grammar, use https (or, for a
// revocation DataUrl, http too), and stay within 256 characters.
// req: CORE-11.23.3.6-003, CORE-11.23.7.9-003, CORE-11.23.7.14-003, CORE-11.23.7.16-003, CORE-11.23.7.17-003
// req: CORE-11.23.7.18-004, CORE-11.23.7.19-004, CORE-11.23.7.23-003, CORE-11.23.7.23-004, CORE-11.23.7.27-004
// req: CORE-11.23.7.27-005, CORE-11.23.8.9-004, CORE-11.23.8.12-003, CORE-11.23.11.8-002, CORE-11.23.11.8-003
#[test]
fn url_syntax_and_schemes() {
    let ok = |u: &str| check_url(u, Schemes::HttpsOnly, MAX_URL_LEN).is_ok();
    assert!(ok("https://example.com"));
    assert!(ok("https://example.com/"));
    assert!(ok("https://www.example.com:8443/a/b-c_d.e?x=1&y=%2F"));
    assert!(ok("https://192.0.2.1/ota/image.bin"));
    assert!(ok("https://example.com/setup?vid=FFF1;pid=8000"));
    for bad in [
        "http://example.com",
        "ftp://example.com",
        "https://",
        "https://-bad.example.com/",
        "https://example.123/",
        "https://user@example.com/",
        "https://example.com/a b",
        "https://example.com/a#frag",
        "https://example.com/%zz",
        "https://example.com:port/",
        "https://example.com/x?a/b",
        "https://exämple.com/",
    ] {
        assert!(!ok(bad), "{bad}");
    }
    let long = format!("https://example.com/{}", "a".repeat(MAX_URL_LEN));
    assert!(!ok(&long));
    assert!(check_url("http://crl.example.com/p.crl", Schemes::HttpOrHttps, 256).is_ok());
    assert!(check_url("https://crl.example.com/p.crl", Schemes::HttpOrHttps, 256).is_ok());
    assert!(check_url("ldap://crl.example.com/p.crl", Schemes::HttpOrHttps, 256).is_err());

    // Every URL field of the records goes through the same check.
    let mut m = model();
    m.validate(0xFFF1, 0x8000).unwrap();
    for f in [
        |m: &mut DeviceModel| m.user_manual_url = Some("http://example.com/manual".into()),
        |m: &mut DeviceModel| m.support_url = Some("http://example.com/s".into()),
        |m: &mut DeviceModel| m.product_url = Some("https://example.com/a b".into()),
        |m: &mut DeviceModel| m.lsf_url = Some("http://example.com/lsf".into()),
        |m: &mut DeviceModel| m.commissioning_fallback_url = Some("http://example.com/f".into()),
        |m: &mut DeviceModel| m.commissioning_custom_flow_url = Some("http://example.com/c".into()),
        |m: &mut DeviceModel| {
            m.enhanced_setup_flow_tc_url = Some("http://example.com/tc.json".into())
        },
        |m: &mut DeviceModel| {
            m.enhanced_setup_flow_maintenance_url = Some("http://example.com/m".into())
        },
    ] {
        let mut x = model_with_tc();
        f(&mut x);
        assert!(x.validate(0xFFF1, 0x8000).is_err());
    }
    m.vendor_id = 0xFFF1;
    let mut v = version(2);
    v.release_notes_url = Some("http://example.com/notes".into());
    assert_eq!(
        v.validate(0xFFF1, 0x8000, 2).unwrap_err().field,
        "ReleaseNotesUrl"
    );
    let mut v = version(2);
    v.ota_url = Some("http://example.com/ota".into());
    assert_eq!(v.validate(0xFFF1, 0x8000, 2).unwrap_err().field, "OtaUrl");
    let mut vi = vendor();
    vi.vendor_landing_page_url = Some("http://example.com".into());
    assert_eq!(
        vi.validate(0xFFF1).unwrap_err().field,
        "VendorLandingPageUrl"
    );
    let mut p = revocation_point();
    p.data_url = "http://crl.example.com/a.crl".into();
    p.validate().unwrap();
    p.data_url = "ftp://crl.example.com/a.crl".into();
    assert_eq!(p.validate().unwrap_err().field, "DataUrl");
}

// Digest types come from the IANA Named Information registry, are at
// least 256 bits long, and are among 1, 7, 8, 10, 11 and 12; each
// computes the algorithm it names.
// req: CORE-11.23.8.9-011, CORE-11.23.8.9-012, CORE-11.23.8.9-013, CORE-11.23.11.11-003, CORE-11.23.11.11-004
// req: CORE-11.23.11.11-005
#[test]
fn digest_types() {
    for id in [1, 7, 8, 10, 11, 12] {
        let t = DigestType::from_id(id).unwrap();
        assert_eq!(t.id(), id);
        assert!(t.len() * 8 >= 256);
    }
    for id in [2, 3, 4, 5, 6, 9] {
        assert_eq!(DigestType::from_id(id), Err(DigestTypeError::TooShort));
    }
    for id in [0, 13, 255] {
        assert_eq!(DigestType::from_id(id), Err(DigestTypeError::Unknown));
    }
    let abc = b"abc";
    let vectors = [
        (
            DigestType::Sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            DigestType::Sha3_256,
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
        ),
        (
            DigestType::Sha3_384,
            "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25",
        ),
        (
            DigestType::Sha3_512,
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
        ),
    ];
    for (t, h) in vectors {
        assert_eq!(t.digest(abc), hex(h), "{t:?}");
        assert!(t.matches(&base64_encode(&hex(h)), abc));
        assert!(!t.matches(&base64_encode(&hex(h)), b"abd"));
    }
    assert_eq!(
        DigestType::Sha3_256.digest(b""),
        hex("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")
    );
    // The 1600-bit test message, longer than one SHA3-256 block.
    assert_eq!(
        DigestType::Sha3_256.digest(&[0xA3; 200]),
        hex("79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787")
    );
    assert_eq!(DigestType::Sha384.digest(abc).len(), 48);
    assert_eq!(DigestType::Sha512.digest(abc).len(), 64);
    // The digest string is canonical base64 of the right length.
    assert!(!DigestType::Sha256.well_formed(&base64_encode(&[0; 31])));
    assert!(DigestType::Sha256.well_formed(&base64_encode(&[0; 32])));
}

#[test]
fn base64_pem_and_hex_forms() {
    for n in 0..10 {
        let d: Vec<u8> = (0..n).map(|i: u8| i.wrapping_mul(97)).collect();
        assert_eq!(base64_decode(&base64_encode(&d)).unwrap(), d);
    }
    assert!(base64_decode("QQ").is_none(), "padding is required");
    assert!(base64_decode("QR==").is_none(), "non-canonical bits");
    assert!(base64_decode("Q===").is_none());
    let der = vec![0x30, 0x03, 0x02, 0x01, 0x05];
    assert_eq!(pem_certificate(&to_pem_certificate(&der)).unwrap(), der);
    assert!(pem_certificate("-----BEGIN KEY-----\nMAMCAQU=\n-----END KEY-----").is_none());
    assert_eq!(parse_hex_upper("A3031F").unwrap(), vec![0xA3, 0x03, 0x1F]);
    for bad in ["a3031f", "A30", "A3 03", "A3:03", ""] {
        assert!(parse_hex_upper(bad).is_none(), "{bad}");
    }
}

fn vendor() -> VendorInfo {
    VendorInfo {
        vendor_id: 0xFFF1,
        vendor_name: "Acme".into(),
        company_legal_name: "Acme Widgets Incorporated".into(),
        company_preferred_name: None,
        creator: "cosmos1creator".into(),
        vendor_landing_page_url: Some("https://acme.example.com".into()),
        schema_version: 0,
    }
}

// The Vendor record answers for its own Vendor ID, has a name to show and
// a legal name, and offers its preferred name for display in place of the
// legal one.
// req: CORE-11.23.3.1-001, CORE-11.23.3.2-001, CORE-11.23.3.3-001, CORE-11.23.3.4-001
#[test]
fn vendor_record() {
    let mut v = vendor();
    v.validate(0xFFF1).unwrap();
    assert_eq!(v.validate(0xFFF2).unwrap_err().field, "VendorID");
    assert_eq!(v.company_display_name(), "Acme Widgets Incorporated");
    v.company_preferred_name = Some("Acme".into());
    assert_eq!(v.company_display_name(), "Acme");
    let mut e = vendor();
    e.vendor_name.clear();
    assert_eq!(e.validate(0xFFF1).unwrap_err().field, "VendorName");
    let mut e = vendor();
    e.company_legal_name = "x".repeat(257);
    assert_eq!(e.validate(0xFFF1).unwrap_err().field, "CompanyLegalName");
    let mut e = vendor();
    e.vendor_name = "x".repeat(129);
    assert_eq!(e.validate(0xFFF1).unwrap_err().field, "VendorName");
}

// Every schema carries a SchemaVersion, which a record from before the
// field existed has as 0; a record of a later version is still used.
// req: CORE-11.23.2.1-001, CORE-11.23.2.1-003
#[test]
fn schema_versions() {
    assert_eq!(VendorInfo::default().schema_version, 0);
    assert_eq!(DeviceModel::default().schema_version, 0);
    assert_eq!(RevocationPoint::default().schema_version, 0);
    assert_eq!(schema_version::NOC_CERT, 1);
    assert_eq!(schema_version::COMPLIANCE, 1);
    assert_eq!(schema_version::VENDOR, 0);
    let mut v = vendor();
    v.schema_version = 7;
    v.validate(0xFFF1).unwrap();
    let mut m = model();
    m.schema_version = 3;
    m.validate(0xFFF1, 0x8000).unwrap();
}

// A Grant names the granting key's address and a time, with optional
// information.
// req: CORE-11.23.4.1-001, CORE-11.23.4.2-001, CORE-11.23.4.3-001
#[test]
fn grant_record() {
    let mut g = Grant {
        address: "cosmos1grantor".into(),
        time: 700_000_000,
        info: Some("approved after review".into()),
        schema_version: 0,
    };
    g.validate().unwrap();
    g.info = Some("x".repeat(4097));
    assert_eq!(g.validate().unwrap_err().field, "Info");
    g.info = None;
    g.address.clear();
    assert_eq!(g.validate().unwrap_err().field, "Address");
    g.address = "x".repeat(91);
    assert_eq!(g.validate().unwrap_err().field, "Address");
}

// DeviceModel commissioning data: the Custom Flow is 0 to 2 and the
// custom flow needs its URL; the Discovery Capabilities Bitmask follows
// Table 60 and is required with a fallback URL; the initial and secondary
// hints come from the Pairing Hint Table, with the Administrator bit
// always set once commissioned, and an instruction exactly where a hint
// bit needs one, in the form that bit sets.
// req: CORE-11.23.7.7-001, CORE-11.23.7.7-003, CORE-11.23.7.8-001, CORE-11.23.7.9-001, CORE-11.23.7.10-001
// req: CORE-11.23.7.11-001, CORE-11.23.7.12-001, CORE-11.23.7.12-002, CORE-11.23.7.13-001, CORE-11.23.7.30-001
// req: CORE-11.23.7.31-001
#[test]
fn commissioning_hints() {
    let ok = model();
    ok.validate(0xFFF1, 0x8000).unwrap();
    assert_eq!(ok.validate(0xFFF2, 0x8000).unwrap_err().field, "VendorID");
    assert_eq!(ok.validate(0xFFF1, 0x8001).unwrap_err().field, "ProductID");
    let field = |f: &dyn Fn(&mut DeviceModel)| {
        let mut m = model();
        f(&mut m);
        m.validate(0xFFF1, 0x8000).err().map(|e| e.field)
    };
    assert_eq!(
        field(&|m| m.commissioning_custom_flow = 3),
        Some("CommissioningCustomFlow")
    );
    // The custom flow: its URL, and the manufacturer URL bit for a device
    // out of the box.
    assert_eq!(
        field(&|m| {
            m.commissioning_custom_flow = 2;
            m.commissioning_mode_initial_steps_hint = 2;
        }),
        Some("CommissioningCustomFlowUrl")
    );
    assert_eq!(
        field(&|m| {
            m.commissioning_custom_flow = 2;
            m.commissioning_mode_initial_steps_hint = 2;
            m.commissioning_custom_flow_url = Some("https://acme.example.com/setup".into());
        }),
        None
    );
    assert_eq!(
        field(&|m| {
            m.commissioning_custom_flow = 2;
            m.commissioning_mode_initial_steps_hint = 0x20;
            m.commissioning_custom_flow_url = Some("https://acme.example.com/setup".into());
        }),
        Some("CommissioningModeInitialStepsHint")
    );
    // Standard flow means Power Cycle; user intent means not.
    assert_eq!(
        field(&|m| m.commissioning_mode_initial_steps_hint = 0x40),
        Some("CommissioningModeInitialStepsHint")
    );
    assert_eq!(
        field(&|m| {
            m.commissioning_custom_flow = 1;
            m.commissioning_mode_initial_steps_hint = 0x40;
        }),
        None
    );
    // Discovery capabilities.
    assert_eq!(
        field(&|m| m.discovery_capabilities_bitmask = Some(0x01)),
        Some("DiscoveryCapabilitiesBitmask")
    );
    assert_eq!(
        field(&|m| m.discovery_capabilities_bitmask = Some(64)),
        Some("DiscoveryCapabilitiesBitmask")
    );
    assert_eq!(
        field(&|m| m.discovery_capabilities_bitmask = Some(62)),
        None
    );
    assert_eq!(
        field(&|m| {
            m.discovery_capabilities_bitmask = None;
            m.commissioning_fallback_url = Some("https://acme.example.com/help".into());
        }),
        Some("DiscoveryCapabilitiesBitmask")
    );
    assert_eq!(field(&|m| m.discovery_capabilities_bitmask = None), None);
    // Secondary steps always offer the Administrator.
    assert_eq!(
        field(&|m| m.commissioning_mode_secondary_steps_hint = 1),
        Some("CommissioningModeSecondaryStepsHint")
    );
    // Instructions follow the hint bits.
    assert_eq!(
        field(&|m| {
            m.commissioning_custom_flow = 1;
            m.commissioning_mode_initial_steps_hint = 1 << 8;
        }),
        Some("CommissioningModeInitialStepsInstruction")
    );
    assert_eq!(
        field(&|m| {
            m.commissioning_custom_flow = 1;
            m.commissioning_mode_initial_steps_hint = 1 << 8;
            m.commissioning_mode_initial_steps_instruction = Some("10".into());
        }),
        None
    );
    assert_eq!(
        field(&|m| {
            m.commissioning_custom_flow = 1;
            m.commissioning_mode_initial_steps_hint = 1 << 8;
            m.commissioning_mode_initial_steps_instruction = Some("ten".into());
        }),
        Some("CommissioningModeInitialStepsInstruction")
    );
    assert_eq!(
        field(&|m| {
            m.commissioning_mode_secondary_steps_hint = 4 | 1 << 20;
            m.commissioning_mode_secondary_steps_instruction = Some("5,1,10,3".into());
        }),
        None
    );
    assert_eq!(
        field(&|m| {
            m.commissioning_mode_secondary_steps_hint = 4 | 1 << 20 | 1 << 8;
            m.commissioning_mode_secondary_steps_instruction = Some("5".into());
        }),
        Some("CommissioningModeSecondaryStepsHint")
    );
    assert_eq!(
        field(&|m| m.commissioning_mode_secondary_steps_instruction = Some("x".into())),
        Some("CommissioningModeSecondaryStepsInstruction")
    );
    // Factory reset steps use the same table.
    assert_eq!(field(&|m| m.factory_reset_steps_hint = Some(1 << 6)), None);
    assert_eq!(
        field(&|m| m.factory_reset_steps_hint = Some(1 << 15)),
        Some("FactoryResetStepsInstruction")
    );
    assert_eq!(
        field(&|m| {
            m.factory_reset_steps_hint = Some(1 << 15);
            m.factory_reset_steps_instruction = Some("12".into());
        }),
        None
    );
    assert_eq!(
        field(&|m| m.factory_reset_steps_instruction = Some("12".into())),
        Some("FactoryResetStepsInstruction")
    );
    // A DeviceModel instruction may be up to 1024 octets.
    let long = "x".repeat(1024);
    assert!(check_steps("H", 1 << 4, "I", Some(&long)).is_ok());
    assert!(check_steps("H", 1 << 4, "I", Some(&"x".repeat(1025))).is_err());
    // Steps for presentation keep the instruction with the bits using it.
    let mut m = model();
    m.commissioning_mode_secondary_steps_hint = 4 | 1 << 8;
    m.commissioning_mode_secondary_steps_instruction = Some("7".into());
    let s = m.commissioning_steps(true);
    assert_eq!(s.len(), 2);
    assert_eq!((s[0].bit, s[0].instruction.as_deref()), (2, None));
    assert_eq!((s[1].bit, s[1].instruction.as_deref()), (8, Some("7")));
    assert_eq!(m.commissioning_steps(false)[0].bit, 0);
    m.factory_reset_steps_hint = Some(1 << 6 | 1 << 30);
    assert_eq!(
        m.factory_reset_steps().len(),
        1,
        "unknown bits are left out"
    );
    assert_eq!(instruction_dependency(8), InstructionDependency::Mandatory);
    assert_eq!(instruction_dependency(9), InstructionDependency::Optional);
    assert_eq!(instruction_dependency(0), InstructionDependency::None);
    assert_eq!(
        steps(1 << 9, Some("red"))[0].instruction.as_deref(),
        Some("red")
    );
}

// The ICD trigger hint and instruction follow the ICD Management
// cluster's own rules: one dependent bit at most, N as a plain decimal,
// a colour as six hexadecimal digits, and blink bits may go without.
// req: CORE-11.23.7.28-001, CORE-11.23.7.28-002, CORE-11.23.7.29-001
#[test]
fn icd_trigger_hints() {
    assert!(check_uat(None, None).is_ok());
    assert!(check_uat(None, Some("3")).is_err());
    assert!(check_uat(Some(1), None).is_ok());
    assert!(check_uat(Some(1), Some("3")).is_err());
    assert!(check_uat(Some(1 << 10), None).is_err());
    assert!(check_uat(Some(1 << 10), Some("6")).is_ok());
    assert!(check_uat(Some(1 << 10), Some("06")).is_err());
    assert!(check_uat(Some(1 << 10), Some("6s")).is_err());
    assert!(check_uat(Some(1 << 9), None).is_ok());
    assert!(check_uat(Some(1 << 9), Some("FF0000")).is_ok());
    assert!(check_uat(Some(1 << 9), Some("ff0000")).is_err());
    assert!(check_uat(Some(1 << 9), Some("red")).is_err());
    assert!(check_uat(Some(1 << 2), Some("Hold the lid")).is_ok());
    assert!(check_uat(Some(1 << 2 | 1 << 5), Some("3")).is_err());
    assert!(check_uat(Some(1 << 2), Some(&"x".repeat(129))).is_err());
    assert!(check_uat(Some(1 << 16), Some("2")).is_ok());
    let mut m = model();
    m.icd_user_active_mode_trigger_hint = Some(1 << 11);
    assert_eq!(
        m.validate(0xFFF1, 0x8000).unwrap_err().field,
        "IcdUserActiveModeTriggerInstruction"
    );
    m.icd_user_active_mode_trigger_instruction = Some("3".into());
    m.validate(0xFFF1, 0x8000).unwrap();
}

// Text fields keep to their lengths, the Localized String File revision
// comes exactly with its URL, and the Enhanced Setup Flow fields appear
// exactly when terms and conditions are required.
// req: CORE-11.23.7.20-004, CORE-11.23.7.23-005, CORE-11.23.7.24-002, CORE-11.23.7.25-002, CORE-11.23.7.25-003
// req: CORE-11.23.7.26-002, CORE-11.23.7.27-002
#[test]
fn model_fields_and_esf_presence() {
    let field = |f: &dyn Fn(&mut DeviceModel)| {
        let mut m = model_with_tc();
        f(&mut m);
        m.validate(0xFFF1, 0x8000).err().map(|e| e.field)
    };
    assert_eq!(field(&|_| {}), None);
    assert_eq!(field(&|m| m.product_name.clear()), Some("ProductName"));
    assert_eq!(
        field(&|m| m.part_number = "x".repeat(33)),
        Some("PartNumber")
    );
    assert_eq!(
        field(&|m| m.lsf_url = Some("https://acme.example.com/lsf".into())),
        Some("LsfRevision")
    );
    assert_eq!(field(&|m| m.lsf_revision = Some(1)), Some("LsfRevision"));
    assert_eq!(
        field(&|m| {
            m.lsf_url = Some("https://acme.example.com/lsf".into());
            m.lsf_revision = Some(1);
        }),
        None
    );
    assert_eq!(
        field(&|m| m.enhanced_setup_flow_tc_url = None),
        Some("EnhancedSetupFlowTCUrl")
    );
    assert_eq!(
        field(&|m| m.enhanced_setup_flow_tc_revision = None),
        Some("EnhancedSetupFlowTCRevision")
    );
    assert_eq!(
        field(&|m| m.enhanced_setup_flow_tc_digest = None),
        Some("EnhancedSetupFlowTCDigest")
    );
    assert_eq!(
        field(&|m| m.enhanced_setup_flow_tc_file_size = None),
        Some("EnhancedSetupFlowTCFileSize")
    );
    assert_eq!(
        field(&|m| m.enhanced_setup_flow_maintenance_url = None),
        Some("EnhancedSetupFlowMaintenanceUrl")
    );
    // A SHA-256 digest, base64.
    assert_eq!(
        field(&|m| m.enhanced_setup_flow_tc_digest = Some(base64_encode(&[0; 48]))),
        Some("EnhancedSetupFlowTCDigest")
    );
    // Bit 0 clear: none of the terms fields.
    assert_eq!(
        field(&|m| m.enhanced_setup_flow_options = Some(2)),
        Some("EnhancedSetupFlowTCUrl")
    );
    let mut bare = model();
    bare.enhanced_setup_flow_options = Some(0b1110);
    bare.validate(0xFFF1, 0x8000).unwrap();
    bare.enhanced_setup_flow_tc_revision = Some(1);
    assert_eq!(
        bare.validate(0xFFF1, 0x8000).unwrap_err().field,
        "EnhancedSetupFlowTCRevision"
    );
}

// A software version record restates its key, carries the version
// string as well as the number, and with an OtaUrl carries the size,
// checksum and checksum type, the checksum being base64 of a digest of
// that type; the applicable range is a range.
// req: CORE-11.23.8.3-003, CORE-11.23.8.9-005, CORE-11.23.8.9-006, CORE-11.23.8.9-007, CORE-11.23.8.9-008
// req: CORE-11.23.8.9-009, CORE-11.23.8.9-010
#[test]
fn model_version_record() {
    let v = version(3);
    v.validate(0xFFF1, 0x8000, 3).unwrap();
    assert_eq!(
        v.validate(0xFFF1, 0x8000, 4).unwrap_err().field,
        "SoftwareVersion"
    );
    let field = |f: &dyn Fn(&mut ModelVersion)| {
        let mut v = version(3);
        v.ota_url = Some("https://acme.example.com/ota/3.bin".into());
        v.ota_file_size = Some(10);
        v.ota_checksum = Some(base64_encode(&[7; 32]));
        v.ota_checksum_type = Some(1);
        f(&mut v);
        v.validate(0xFFF1, 0x8000, 3).err().map(|e| e.field)
    };
    assert_eq!(field(&|_| {}), None);
    assert_eq!(
        field(&|v| v.software_version_string.clear()),
        Some("SoftwareVersionString")
    );
    assert_eq!(
        field(&|v| v.software_version_string = "x".repeat(65)),
        Some("SoftwareVersionString")
    );
    assert_eq!(field(&|v| v.ota_file_size = None), Some("OtaFileSize"));
    assert_eq!(field(&|v| v.ota_checksum = None), Some("OtaChecksum"));
    assert_eq!(
        field(&|v| v.ota_checksum_type = None),
        Some("OtaChecksumType")
    );
    assert_eq!(
        field(&|v| v.ota_checksum_type = Some(2)),
        Some("OtaChecksumType")
    );
    assert_eq!(
        field(&|v| v.ota_checksum = Some(base64_encode(&[7; 48]))),
        Some("OtaChecksum")
    );
    assert_eq!(
        field(&|v| {
            v.ota_checksum_type = Some(7);
            v.ota_checksum = Some(base64_encode(&[7; 48]));
        }),
        None
    );
    assert_eq!(
        field(&|v| {
            v.ota_checksum_type = Some(12);
            v.ota_checksum = Some(base64_encode(&[7; 64]));
        }),
        None
    );
    assert_eq!(
        field(&|v| v.min_applicable_software_version = 5),
        Some("MinApplicableSoftwareVersion")
    );
}

// Compliance records: a certificate ID of the CD's form, a known
// certification program, a status from the enumeration, RFC 3339 dates,
// and the optional fields in the forms 11.23.10 gives them.
// req: CORE-11.23.10.1-001, CORE-11.23.10.2-001, CORE-11.23.10.4-001, CORE-11.23.10.6-001, CORE-11.23.10.9-001
// req: CORE-11.23.10.10-001, CORE-11.23.10.11-001, CORE-11.23.10.11-002, CORE-11.23.10.12-001, CORE-11.23.10.13-001
// req: CORE-11.23.10.14-001, CORE-11.23.10.16-001, CORE-11.23.10.17-001
#[test]
fn compliance_record() {
    let c = compliance(3, 2);
    c.validate(0xFFF1, 0x8000, 3).unwrap();
    assert_eq!(
        c.status(),
        Some(SoftwareVersionCertificationStatus::Certified)
    );
    assert_eq!(
        c.supported_cluster_ids().unwrap(),
        vec![3, 4, 6, 8, 0x62, 0x300]
    );
    let field = |f: &dyn Fn(&mut Compliance)| {
        let mut c = compliance(3, 2);
        f(&mut c);
        c.validate(0xFFF1, 0x8000, 3).err().map(|e| e.field)
    };
    assert_eq!(
        field(&|c| c.cd_certificate_id = "short".into()),
        Some("CDCertificateID")
    );
    assert_eq!(
        field(&|c| c.certification_type = "thread".into()),
        Some("CertificationType")
    );
    for p in ["zigbee", "aliro"] {
        assert_eq!(field(&|c| c.certification_type = p.into()), None);
    }
    assert_eq!(
        field(&|c| c.software_version_certification_status = 4),
        Some("SoftwareVersionCertificationStatus")
    );
    assert_eq!(field(&|c| c.date = "2026-01-02".into()), Some("Date"));
    assert_eq!(
        field(&|c| c.history[0].date = "yesterday".into()),
        Some("Date")
    );
    assert_eq!(
        field(&|c| c.certification_route = Some("x".repeat(65))),
        Some("CertificationRoute")
    );
    // Routes may grow, so an unlisted one is kept.
    assert_eq!(
        field(&|c| c.certification_route = Some("newRoute".into())),
        None
    );
    assert_eq!(
        field(&|c| c.reason = Some("x".repeat(20481))),
        Some("Reason")
    );
    assert_eq!(
        field(&|c| c.transport = Some("wi-fi, thread".into())),
        Some("Transport")
    );
    assert_eq!(
        field(&|c| c.transport = Some("zigbee".into())),
        Some("Transport")
    );
    assert_eq!(field(&|c| c.transport = Some("nfc,bluetooth".into())), None);
    assert_eq!(
        field(&|c| c.family_id = Some("F".repeat(65))),
        Some("FamilyID")
    );
    assert_eq!(
        field(&|c| c.supported_clusters = Some("3,4".into())),
        Some("SupportedClusters")
    );
    assert_eq!(
        field(&|c| c.parent_child = Some("sibling".into())),
        Some("ParentChild")
    );
    assert_eq!(
        field(&|c| c.program_type = Some("module".into())),
        Some("ProgramType")
    );
    assert_eq!(
        field(&|c| c.program_type = None),
        Some("ProgramTypeVersion")
    );
    assert_eq!(
        field(&|c| {
            c.program_type = None;
            c.program_type_version = None;
        }),
        None
    );
    for ok in [
        "2026-12-18T10:00:00Z",
        "2024-02-29T23:59:60z",
        "2026-12-18t10:00:00.123-05:30",
    ] {
        assert!(rfc3339_date_time(ok), "{ok}");
    }
    for bad in [
        "2025-02-29T00:00:00Z",
        "2026-13-01T00:00:00Z",
        "2026-12-18 10:00:00Z",
        "2026-12-18T10:00:00",
        "2026-12-18T10:00:00.Z",
        "2026-12-18T24:00:00Z",
    ] {
        assert!(!rfc3339_date_time(bad), "{bad}");
    }
}

// The status enumeration's first three values are the Certification
// Declaration's certification_type values.
// req: CORE-11.23.10.5-001
#[test]
fn certification_status_values() {
    use SoftwareVersionCertificationStatus as S;
    for (v, s, cd) in [
        (0, S::DevTest, Some(0)),
        (1, S::Provisional, Some(1)),
        (2, S::Certified, Some(2)),
        (3, S::Revoked, None),
    ] {
        assert_eq!(S::from_u8(v), Some(s));
        assert_eq!(s.cd_certification_type(), cd);
    }
    assert_eq!(S::from_u8(4), None);
}

// Revocation point records on their own: the key identifier in strict
// uppercase hexadecimal, a Product ID only for a PAI, revocation type 0
// refused, a file size never for a CRL, and the digest fields together
// and well-formed.
// req: CORE-11.23.11.2-001, CORE-11.23.11.7-002, CORE-11.23.11.9-001, CORE-11.23.11.9-002, CORE-11.23.11.10-001
// req: CORE-11.23.11.10-002, CORE-11.23.11.10-003, CORE-11.23.11.11-001, CORE-11.23.11.11-002, CORE-11.23.11.12-002
#[test]
fn revocation_point_record() {
    let p = revocation_point();
    p.validate().unwrap();
    assert_eq!(p.issuer_key_id().unwrap().len(), 20);
    let field = |f: &dyn Fn(&mut RevocationPoint)| {
        let mut p = revocation_point();
        f(&mut p);
        p.validate().err().map(|e| e.field)
    };
    for bad in [
        "a303136d54a84be24c4887b341066dc270962f99",
        "A3:03:13:6D",
        "A30",
        "",
    ] {
        assert_eq!(
            field(&|p| p.issuer_subject_key_id = bad.into()),
            Some("IssuerSubjectKeyID")
        );
    }
    assert_eq!(field(&|p| p.product_id = Some(0x8000)), Some("ProductID"));
    assert_eq!(
        field(&|p| {
            p.is_paa = false;
            p.product_id = Some(0x8000);
        }),
        None
    );
    assert_eq!(field(&|p| p.revocation_type = 0), Some("RevocationType"));
    assert_eq!(field(&|p| p.label.clear()), Some("Label"));
    assert_eq!(field(&|p| p.label = "l".repeat(65)), Some("Label"));
    assert_eq!(
        field(&|p| p.data_file_size = Some(10)),
        Some("DataFileSize")
    );
    // For a type without its own signatures, size and digest go together.
    let other = |f: &dyn Fn(&mut RevocationPoint)| {
        let mut p = revocation_point();
        p.revocation_type = 2;
        p.data_file_size = Some(3);
        p.data_digest = Some(base64_encode(&DigestType::Sha256.digest(b"abc")));
        p.data_digest_type = Some(1);
        f(&mut p);
        (p.validate().err().map(|e| e.field), p.file_matches(b"abc"))
    };
    assert_eq!(other(&|_| {}), (None, true));
    assert_eq!(other(&|p| p.data_digest = None).0, Some("DataDigest"));
    assert_eq!(
        other(&|p| p.data_digest_type = None).0,
        Some("DataDigestType")
    );
    assert_eq!(
        other(&|p| p.data_digest_type = Some(6)).0,
        Some("DataDigestType")
    );
    assert_eq!(
        other(&|p| p.data_digest = Some(base64_encode(&[0; 20]))).0,
        Some("DataDigest")
    );
    assert_eq!(other(&|p| p.data_file_size = Some(4)), (None, false));
    assert_eq!(
        other(&|p| p.data_digest = Some(base64_encode(&[0; 32]))),
        (None, false)
    );
    assert_eq!(
        other(&|p| {
            p.data_digest_type = Some(10);
            p.data_digest = Some(base64_encode(&DigestType::Sha3_256.digest(b"abc")));
        }),
        (None, true)
    );
}
