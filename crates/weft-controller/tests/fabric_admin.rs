//! The Administrator as client of the Node Operational Credentials cluster
//! (Core 11.18) and the security practices of 13.6 and 13.7.

#[path = "dcl_support/mod.rs"]
mod support;

use support::*;
use weft_cert::chain::ChainTime;
use weft_cert::dn;
use weft_cert::vid::{
    FABRIC_BINDING_VERSION_1, FabricReference, VerificationRequest, sign_verification,
};
use weft_controller::dcl::vid::{Response, verify};
use weft_controller::fabric_admin::*;
use weft_tlv::{Element, Tag, Value};

fn el(tag: Tag, value: Value) -> Element {
    Element { tag, value }
}

fn structure(members: Vec<Element>) -> Vec<u8> {
    el(Tag::Anonymous, Value::Structure(members))
        .encode()
        .unwrap()
}

fn ctx(t: u8, v: Value) -> Element {
    el(Tag::Context(t), v)
}

// Attestation and NOCSR Elements: the defined fields in order, context
// tags the schema does not define ignored, and vendor-specific fields
// kept.
// req: CORE-11.18.4.6-001, CORE-11.18.4.8-001
#[test]
fn elements_with_unknown_tags() {
    let vendor = el(
        Tag::FullyQualified {
            vendor_id: 0xFFF1,
            profile: 1,
            tag: 7,
        },
        Value::Unsigned(3),
    );
    let att = structure(vec![
        ctx(1, Value::Bytes(vec![0x30, 0x00])),
        ctx(2, Value::Bytes(vec![7; 32])),
        ctx(3, Value::Unsigned(0)),
        ctx(9, Value::Utf8("from the future".into())),
        ctx(4, Value::Bytes(vec![1, 2])),
        ctx(200, Value::Bool(true)),
        vendor.clone(),
    ]);
    let a = AttestationElements::parse(&att).unwrap();
    assert_eq!(a.attestation_nonce, [7; 32]);
    assert_eq!(a.firmware_information, Some(vec![1, 2]));
    assert_eq!(a.vendor, vec![vendor]);
    let swapped = structure(vec![
        ctx(2, Value::Bytes(vec![7; 32])),
        ctx(1, Value::Bytes(vec![0x30, 0x00])),
        ctx(3, Value::Unsigned(0)),
    ]);
    assert_eq!(
        AttestationElements::parse(&swapped),
        Err(ElementsError::Field("tag order"))
    );
    let missing = structure(vec![
        ctx(1, Value::Bytes(vec![])),
        ctx(3, Value::Unsigned(0)),
    ]);
    assert_eq!(
        AttestationElements::parse(&missing),
        Err(ElementsError::Field("attestation_nonce"))
    );

    let csr = structure(vec![
        ctx(1, Value::Bytes(vec![0x30, 0x00])),
        ctx(2, Value::Bytes(vec![9; 32])),
        ctx(4, Value::Bytes(vec![4])),
        ctx(6, Value::Bytes(vec![6])),
        ctx(77, Value::Signed(-1)),
    ]);
    let n = NocsrElements::parse(&csr).unwrap();
    assert_eq!(n.csr_nonce, [9; 32]);
    assert_eq!(n.vendor_reserved, [None, Some(vec![4]), None]);
    let short = structure(vec![
        ctx(1, Value::Bytes(vec![0x30, 0x00])),
        ctx(2, Value::Bytes(vec![9; 31])),
    ]);
    assert_eq!(
        NocsrElements::parse(&short),
        Err(ElementsError::Field("CSRNonce"))
    );
    assert_eq!(NocsrElements::parse(&[0x15]), Err(ElementsError::Encoding));
}

// Whether to rely on Vendor ID Verification: by the cluster revision or
// by the command lists.
// req: CORE-11.18.6-001
#[test]
fn feature_support() {
    use command::*;
    let acc = [
        SET_VID_VERIFICATION_STATEMENT,
        SIGN_VID_VERIFICATION_REQUEST,
        ADD_NOC,
    ];
    let gen_ = [SIGN_VID_VERIFICATION_RESPONSE];
    assert!(supports_vid_verification(None, Some(&acc), Some(&gen_)));
    assert!(supports_vid_verification(None, Some(&acc), None));
    assert!(!supports_vid_verification(None, Some(&acc), Some(&[])));
    assert!(!supports_vid_verification(None, Some(&[ADD_NOC]), None));
    assert!(supports_vid_verification(Some(2), None, None));
    assert!(!supports_vid_verification(Some(1), None, None));
    assert!(!supports_vid_verification(None, None, None));
}

fn csr_elements(nonce: [u8; 32]) -> Vec<u8> {
    structure(vec![
        ctx(1, Value::Bytes(vec![0x30, 0x00])),
        ctx(2, Value::Bytes(nonce.to_vec())),
    ])
}

fn args() -> NocArgs {
    NocArgs {
        noc: vec![0; 300],
        icac: None,
        ipk: [0; 16],
        case_admin_subject: 0x1122,
        admin_vendor_id: 0xFFF1,
    }
}

// AddNOC and UpdateNOC come after a CSRResponse that answers the nonce
// sent, and after the Attestation Procedure; AddNOC carries the issuing
// entity's own, unreserved, Vendor ID and preferably an admin subject of
// its own; a new fabric gets a label the user can recognize before
// commissioning completes.
// req: CORE-11.18.6.8-003, CORE-11.18.6.8-004, CORE-11.18.6.8-010, CORE-11.18.6.8-011, CORE-11.18.6.8-027
// req: CORE-11.18.6.9-003, CORE-11.18.6.9-004, CORE-11.18.6.11-002
#[test]
fn credential_command_order() {
    for update in [false, true] {
        let mut s = NocSequence::new(update);
        assert_eq!(s.noc_command(&args()), Err(SequenceError::NoCsrResponse));
        s.csr_requested([1; 32]);
        assert_eq!(s.noc_command(&args()), Err(SequenceError::NoCsrResponse));
        assert_eq!(
            s.csr_response(&csr_elements([2; 32])).err(),
            Some(SequenceError::CsrNonce)
        );
        s.csr_response(&csr_elements([1; 32])).unwrap();
        assert_eq!(s.noc_command(&args()), Err(SequenceError::NotAttested));
        s.attested();
        let want = if update {
            command::UPDATE_NOC
        } else {
            command::ADD_NOC
        };
        assert_eq!(s.noc_command(&args()), Ok(want));
        let mut long = args();
        long.noc = vec![0; 401];
        assert_eq!(s.noc_command(&long), Err(SequenceError::CertificateLength));
        // A new CSR request voids the old response.
        s.csr_requested([3; 32]);
        assert_eq!(s.noc_command(&args()), Err(SequenceError::NoCsrResponse));
        let mut t = NocSequence::without_attestation(update);
        t.csr_requested([1; 32]);
        t.csr_response(&csr_elements([1; 32])).unwrap();
        assert_eq!(t.noc_command(&args()), Ok(want));
    }
    // AdminVendorID.
    let mut s = NocSequence::new(false);
    s.attested();
    s.csr_requested([1; 32]);
    s.csr_response(&csr_elements([1; 32])).unwrap();
    for (v, ok) in [
        (0x0000, false),
        (0x0001, true),
        (0xFFF4, true),
        (0xFFF5, false),
        (0xFFFF, false),
    ] {
        let mut a = args();
        a.admin_vendor_id = v;
        assert_eq!(s.noc_command(&a).is_ok(), ok, "{v:#x}");
        assert_eq!(admin_vendor_id_allowed(v), ok);
    }
    assert!(args().admin_subject_is_ours(&[0x1122, 0x3344]));
    assert!(!args().admin_subject_is_ours(&[0x3344]));
    // The label.
    assert_eq!(s.ready_to_complete(), Err(SequenceError::NoLabel));
    assert_eq!(
        s.fabric_label(&"x".repeat(33)),
        Err(SequenceError::LabelLength)
    );
    assert_eq!(
        s.fabric_label("Living room hub").unwrap(),
        "Living room hub"
    );
    s.ready_to_complete().unwrap();
    NocSequence::new(true).ready_to_complete().unwrap();
}

// A NOCResponse's DebugText goes to diagnostics, never to the user.
// req: CORE-11.18.6.10-004
#[test]
fn noc_response_debug_text() {
    let r = NocResponse::parse(&structure(vec![
        ctx(0, Value::Unsigned(9)),
        ctx(2, Value::Utf8("secret internals".into())),
    ]))
    .unwrap();
    assert_eq!(r.status, NocStatus::FabricConflict);
    assert!(!r.user_message().contains("secret"));
    assert!(r.diagnostics().contains("secret internals"));
    let ok = NocResponse::parse(&structure(vec![
        ctx(0, Value::Unsigned(0)),
        ctx(1, Value::Unsigned(3)),
    ]))
    .unwrap();
    assert_eq!((ok.status, ok.fabric_index), (NocStatus::Ok, Some(3)));
    assert_eq!(NocStatus::from_u8(42), NocStatus::Unknown(42));
    assert!(
        NocResponse::parse(&structure(vec![
            ctx(0, Value::Unsigned(0)),
            ctx(1, Value::Unsigned(0))
        ]))
        .is_err()
    );
    assert!(NocResponse::parse(&structure(vec![ctx(2, Value::Utf8(String::new()))])).is_err());
}

fn entry(index: u8, vendor: u16, label: &str) -> FabricEntry {
    FabricEntry {
        fabric_index: index,
        root_public_key: vec![index; 65],
        vendor_id: vendor,
        fabric_id: u64::from(index) * 100,
        node_id: 1,
        label: label.into(),
        vid_verification_statement: None,
    }
}

// Removing a fabric: another administrator's fabric only with the user's
// explicit consent, asked for with every fabric's label and Vendor ID
// claim (the vendor's name only once verified); RevokeCommissioning
// before and after over CASE; no response awaited when the removal ends
// the session; and the other administrator told when the application can.
// req: CORE-11.18.6.11-003, CORE-11.18.6.12-002, CORE-11.18.6.12-003, CORE-11.18.6.12-004, CORE-11.18.6.12-005
// req: CORE-11.18.6.12-013, CORE-11.18.6.12-023
#[test]
fn removing_fabrics() {
    let ours = entry(1, 0xFFF1, "Our hub");
    let theirs = entry(2, 0xFFF2, "Their hub");
    let all = [ours.clone(), theirs.clone()];
    let claims = |f: &FabricEntry| {
        if f.fabric_index == 2 {
            VendorClaim::Verified(f.vendor_id)
        } else {
            VendorClaim::Unverified(f.vendor_id)
        }
    };
    let prompt = plan_removal(
        &theirs,
        &all,
        Some(1),
        true,
        None,
        &claims,
        Some("Other Co".into()),
    )
    .unwrap_err();
    assert_eq!(prompt.target, theirs);
    assert_eq!(prompt.vendor, VendorClaim::Verified(0xFFF2));
    assert_eq!(prompt.vendor_name.as_deref(), Some("Other Co"));
    assert_eq!(
        prompt.others,
        vec![("Our hub".to_string(), VendorClaim::Unverified(0xFFF1))]
    );
    let consent = prompt.accept();
    let steps = plan_removal(&theirs, &all, Some(1), true, Some(&consent), &claims, None).unwrap();
    assert_eq!(
        steps,
        vec![
            RemovalStep::RevokeCommissioning,
            RemovalStep::RemoveFabric {
                fabric_index: 2,
                await_response: true
            },
            RemovalStep::RevokeCommissioningAfterSuccess,
            RemovalStep::NotifyOtherAdministrator {
                vendor: VendorClaim::Verified(0xFFF2),
                label: "Their hub".into()
            },
        ]
    );
    // Consent is for that fabric, as it was shown.
    let mut changed = theirs.clone();
    changed.fabric_id = 999;
    assert!(plan_removal(&changed, &all, Some(1), true, Some(&consent), &claims, None).is_err());
    // An unverified vendor is shown without a name.
    let unverified = |f: &FabricEntry| VendorClaim::Unverified(f.vendor_id);
    let p = plan_removal(
        &theirs,
        &all,
        Some(1),
        false,
        None,
        &unverified,
        Some("Other Co".into()),
    )
    .unwrap_err();
    assert_eq!(p.vendor_name, None);
    // Our own fabric: the session ends with it.
    let steps = plan_removal(&ours, &all, Some(1), true, None, &claims, None).unwrap();
    assert_eq!(
        steps,
        vec![
            RemovalStep::RevokeCommissioning,
            RemovalStep::RemoveFabric {
                fabric_index: 1,
                await_response: false
            },
        ]
    );
    // The node's last fabric, over PASE.
    let only = [theirs.clone()];
    let steps = plan_removal(&theirs, &only, None, false, Some(&consent), &claims, None).unwrap();
    assert_eq!(
        steps[0],
        RemovalStep::RemoveFabric {
            fabric_index: 2,
            await_response: false
        }
    );
}

// A fabric's Vendor ID is a claim until the verification procedure has
// run on that fabric as it reads now.
// req: CORE-11.18.4.5-005
#[test]
fn vendor_claims() {
    let rk = key(130);
    let nk = key(131);
    let r = vec![id(dn::RCAC_ID, 1), id(dn::FABRIC_ID, 77)];
    let rcac = matter_cert(r.clone(), r.clone(), &rk, &rk, "ca");
    let noc = matter_cert(
        r,
        vec![id(dn::NODE_ID, 5), id(dn::FABRIC_ID, 77)],
        &nk,
        &rk,
        "noc",
    );
    let (rcac_tlv, noc_tlv) = (rcac.encode(), noc.encode());
    let mut e = entry(3, 0xFFF1, "Hub");
    e.root_public_key = point(&rk).to_vec();
    e.fabric_id = 77;
    let chain = NocChain {
        noc: &noc_tlv,
        icac: None,
        vvsc: None,
        rcac: &rcac_tlv,
    };
    assert_eq!(e.vendor(None, &chain), VendorClaim::Unverified(0xFFF1));
    let c = e.candidate(&chain);
    let client = [1; 32];
    let att = [2; 16];
    let req = VerificationRequest {
        version: FABRIC_BINDING_VERSION_1,
        client_challenge: &client,
        attestation_challenge: &att,
        fabric_index: 3,
        fabric: FabricReference {
            root_public_key: &e.root_public_key,
            fabric_id: 77,
            vendor_id: 0xFFF1,
        },
        statement: None,
    };
    let resp = Response {
        fabric_index: 3,
        fabric_binding_version: FABRIC_BINDING_VERSION_1,
        signature: sign_verification(&nk, &mut drbg(), &req).unwrap(),
    };
    let records = [noc_record(&rcac.to_x509(), 0xFFF1, 1)];
    let v = verify(
        &c,
        &client,
        &att,
        &resp,
        &records,
        ChainTime::Trusted(800_000_000),
    )
    .unwrap();
    assert_eq!(e.vendor(Some(&v), &chain), VendorClaim::Verified(0xFFF1));
    // The fabric's VendorID changed since.
    let mut later = e.clone();
    later.vendor_id = 0xFFF2;
    assert_eq!(
        later.vendor(Some(&v), &chain),
        VendorClaim::Unverified(0xFFF2)
    );
    let mut later = e.clone();
    later.vid_verification_statement = Some(vec![0x21; 85]);
    assert_eq!(
        later.vendor(Some(&v), &chain),
        VendorClaim::Unverified(0xFFF1)
    );
}

// Only roots the Administrator trusts go to a node; privileges that let a
// node operate safety-critical devices, or that a bridge would pass on to
// every device behind it, are confirmed with the user; devices set up
// over NFC that never appear on the network are reported.
// req: CORE-13.6.2-005, CORE-13.6.2-007, CORE-13.6.9-001, CORE-13.7-001
#[test]
fn security_practices() {
    let rk = key(140);
    let r = vec![id(dn::RCAC_ID, 9)];
    let rcac = matter_cert(r.clone(), r.clone(), &rk, &rk, "ca").encode();
    assert_eq!(root_to_add(&rcac, std::slice::from_ref(&rcac)), Ok(()));
    assert_eq!(root_to_add(&rcac, &[]), Err(RootRefusal::NotTrusted));
    assert_eq!(root_to_add(&[0x15, 0x18], &[]), Err(RootRefusal::Invalid));
    let nk = key(141);
    let noc = matter_cert(
        r,
        vec![id(dn::NODE_ID, 1), id(dn::FABRIC_ID, 1)],
        &nk,
        &rk,
        "noc",
    )
    .encode();
    assert_eq!(
        root_to_add(&noc, std::slice::from_ref(&noc)),
        Err(RootRefusal::Invalid)
    );

    const DOOR_LOCK: u32 = 0x000A;
    const LIGHT: u32 = 0x0100;
    assert_eq!(
        review_grant(Privilege::View, &[DOOR_LOCK], &[]),
        Review::Fine
    );
    assert_eq!(
        review_grant(Privilege::Operate, &[LIGHT], &[LIGHT]),
        Review::Fine
    );
    for p in [Privilege::Operate, Privilege::Manage, Privilege::Administer] {
        assert_eq!(
            review_grant(p, &[DOOR_LOCK], &[]),
            Review::Confirm(vec![Concern::SafetyCritical])
        );
    }
    assert_eq!(
        review_grant(Privilege::Operate, &[LIGHT], &[AGGREGATOR_DEVICE_TYPE]),
        Review::Confirm(vec![Concern::WholeBridge])
    );
    assert_eq!(
        review_grant(Privilege::Administer, &[0x0076], &[AGGREGATOR_DEVICE_TYPE]),
        Review::Confirm(vec![Concern::SafetyCritical, Concern::WholeBridge])
    );

    let mut nfc = NfcFollowUp::default();
    nfc.first_phase_done(10);
    nfc.first_phase_done(11);
    nfc.first_phase_done(11);
    nfc.appeared(10);
    assert_eq!(nfc.second_phase_over(), vec![11]);
    assert!(nfc.second_phase_over().is_empty());
}
