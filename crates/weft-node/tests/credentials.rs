//! The Operational Credentials commands (11.18.6) on the node core.

mod support;

use std::time::Instant;

use support::*;
use weft_cert::vid::{self, FABRIC_BINDING_VERSION_1, FabricReference, VerificationRequest};
use weft_crypto::{KeyPair, PublicKey, Signature};
use weft_node::core::{Action, Refused};
use weft_node::{CommissioningError as E, NocStatus as S};
use weft_tlv::{Element, Tag, Value};

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(char::is_ascii_hexdigit).collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// attestation_elements_message of Appendix F.2.
const F2_ELEMENTS: &str = "15310111013082010d06092a864886f70d010702a081ff3081fc020103310d300b0609608648016503040201306906092a864886f70d010701a05c045a152400012501f2ff360205018005028018250334122c04135a494732303134325a423333303030322d3234240500240600250794262408002509f1ff250a0080360b1014785ce705b86b8f4e6fc793aa60cb43ea696882d51818317d307b020103801462fa823359acfaa9963e1cfa140addf504f37160300b0609608648016503040201300a06082a8648ce3d0403020447304502204ae9c9b7f8aa68610add84e41291fc8f4dc533fca29dc1fff2253c09cd32f7750221009c0a5fdef9e008d1cc8bb7c3959cdb65c46125cb7295081e47b5c131e4d1f48c300220e0421b91c6fdcdb40e2a4d2cf31db2b4e18b411b1d3ad4d12a9d90aa8e52fae22603fdc65b28d0f1ff3e0001001773616d706c655f76656e646f725f726573657276656431d0f1ff3e0003001876656e646f725f7265736572766564335f6578616d706c6518";
const F2_KEY: &str = "38f3e0a1f145ba1bf3e44b552def65273d1d8e276aa314ac742eb128933ba64b";
const F2_CHALLENGE: &str = "7a495305d07779a494dd39a0851b660d";
const F2_NONCE: &str = "e0421b91c6fdcdb40e2a4d2cf31db2b4e18b411b1d3ad4d12a9d90aa8e52fae2";
const F2_SIGNATURE: &str = "7982535d24cfe14a71ab0424cf0bacf1e345487ed50f1ac0bc259eccfb39081ed7a752188d9f76f9063703eb240f9cd14b0a43e741fe60ef2a81635aea5b484d";
/// nocsr_elements_message of Appendix F.3.
const F3_ELEMENTS: &str = "153001dd3081da308181020100300e310c300a060355040a0c034353413059301306072a8648ce3d020106082a8648ce3d030107034200045ca279e36682c2d46ce7d4cf8967846708b5b9f85b9cdafd8ca8852612cb0f0c7a71314ec8dc9c9634ddeefee9f63f0e8bd7dacfc3b6a4532aadd89a9651cd6ea011300f06092a864886f70d01090e31023000300a06082a8648ce3d040302034800304502200e675ee1b3bbfe152a174af535e22d55ce10c150cac01b3118de05e8fd9f1048022100d88c57cc6e74f0e5488a26167a07fd6dbef1aaad721c580b6eae21be5e6d0c72300220814a4d4c1c4a8ebbeadb0ae282f991eb13ac5f9fce94309319aa94096c8cd4b830031773616d706c655f76656e646f725f72657365727665643130051876656e646f725f7265736572766564335f6578616d706c6518";

fn sig(b: &[u8]) -> Signature {
    Signature(b.try_into().unwrap())
}

fn struct_fields(elements: &[u8]) -> Vec<(Tag, Value)> {
    let Value::Structure(m) = Element::decode(elements).unwrap().value else {
        panic!("structure")
    };
    m.into_iter().map(|e| (e.tag, e.value)).collect()
}

// req: CORE-11.18.4.7-001, CORE-11.18.4.7-003, CORE-11.18.4.7-004, CORE-11.18.4.7-005, CORE-11.18.4.7-008, CORE-11.18.6.1-001, CORE-11.18.6.1-003, CORE-11.18.6.2-002, CORE-11.18.6.2-003, CORE-6.2.3-006, CORE-6.3.1-023, CORE-6.3.2-008, CORE-6.3.2-011, CORE-11.18.4.7-007
#[test]
fn attestation_information_matches_appendix_f2() {
    let f2 = hex(F2_ELEMENTS);
    // The F.2 signature is over elements || challenge with the example
    // DAC key.
    let dac = KeyPair::from_private_bytes(&hex(F2_KEY)).unwrap();
    let tbs = [&f2[..], &hex(F2_CHALLENGE)].concat();
    dac.public_key()
        .verify(&tbs, &sig(&hex(F2_SIGNATURE)))
        .unwrap();

    // The same inputs here: the F.2 elements without its vendor-specific
    // fields, and no firmware_information.
    let mut c = core_with(None, Instant::now());
    let cd = match &struct_fields(&f2)[0] {
        (Tag::Context(1), Value::Bytes(b)) => b.clone(),
        _ => panic!(),
    };
    c.attestation.certification_declaration = cd;
    c.attestation.dac_key = dac.clone();
    c.utc_now = Some(677_103_357);
    let mut x = case(1, 1);
    x.session.as_mut().unwrap().attestation_challenge = hex(F2_CHALLENGE).try_into().unwrap();
    let (elements, signature) = c.attestation_request(&x, &hex(F2_NONCE)).unwrap();
    let vendor = f2.len() - 1 - (0x17e - 0x13f);
    assert_eq!(elements, [&f2[..vendor], &[0x18]].concat());
    assert!(elements.len() <= weft_node::core::RESP_MAX);
    assert!(
        struct_fields(&elements)
            .iter()
            .all(|(t, _)| *t != Tag::Context(4))
    );
    let tbs = [&elements[..], &hex(F2_CHALLENGE)].concat();
    dac.public_key()
        .verify(&tbs, &Signature(signature))
        .unwrap();
    // The challenge is in no payload.
    assert!(!elements.windows(16).any(|w| w == hex(F2_CHALLENGE)));
}

// req: CORE-11.18.6.1-002, CORE-11.18.6.5-003
#[test]
fn malformed_nonces_are_invalid_command() {
    let mut c = core_with(None, Instant::now());
    let x = case(1, 1);
    for n in [&[0u8; 31][..], &[0; 33], &[]] {
        assert_eq!(c.attestation_request(&x, n), Err(Refused::InvalidCommand));
    }
    assert_eq!(c.arm_fail_safe(&x, 60, 0), E::Ok);
    assert_eq!(
        c.csr_request(&x, &[0; 31], false),
        Err(Refused::InvalidCommand)
    );
}

// req: CORE-11.18.6.3-001, CORE-11.18.6.4-001, CORE-11.18.6.4-002, CORE-6.2.3-002
#[test]
fn certificate_chain_request() {
    let c = core_with(None, Instant::now());
    assert_eq!(c.certificate_chain(1).unwrap(), vector("dac.der"));
    assert_eq!(c.certificate_chain(2).unwrap(), vector("pai.der"));
    for t in [0, 3, 255] {
        assert_eq!(c.certificate_chain(t), Err(Refused::InvalidCommand));
    }
}

// req: CORE-11.18.4.9-001, CORE-11.18.4.9-002, CORE-11.18.4.9-003, CORE-11.18.4.9-004, CORE-11.18.4.9-005, CORE-11.18.6.5-001, CORE-11.18.6.5-002, CORE-11.18.6.6-001, CORE-11.18.6.6-002, CORE-11.18.6.6-003, CORE-6.4.6.1-009, CORE-6.4.6.1-011, CORE-11.18.4.1-001
#[test]
fn nocsr_information_has_the_shape_of_appendix_f3() {
    // F.3's elements: csr(1) and CSRNonce(2), then vendor fields.
    let f3 = struct_fields(&hex(F3_ELEMENTS));
    assert_eq!(f3[0].0, Tag::Context(1));
    assert_eq!(f3[1].0, Tag::Context(2));
    let mut c = core_with(None, Instant::now());
    let x = pase(4, 0);
    c.open_initial_window();
    c.pase_established();
    let nonce = [0x81; 32];
    let (elements, signature) = c.csr_request(&x, &nonce, false).unwrap();
    let f = struct_fields(&elements);
    assert_eq!(f.len(), 2);
    let (Tag::Context(1), Value::Bytes(csr)) = &f[0] else {
        panic!()
    };
    assert_eq!(f[1], (Tag::Context(2), Value::Bytes(nonce.to_vec())));
    weft_cert::csr::verify(csr).unwrap();
    assert!(elements.len() <= weft_node::core::RESP_MAX);
    assert!(!elements.windows(16).any(|w| w == [4u8; 16]));
    // Signed by the DAC key over elements || the session's challenge.
    let tbs = [&elements[..], &[4u8; 16]].concat();
    attestation()
        .dac_key
        .public_key()
        .verify(&tbs, &Signature(signature))
        .unwrap();
}

// req: CORE-11.18.6.5-004, CORE-11.18.6.5-006, CORE-11.18.6.5-007
#[test]
fn csr_request_preconditions() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    assert_eq!(
        c.csr_request(&case(1, 1), &[0; 32], false),
        Err(Refused::FailsafeRequired)
    );
    c.open_initial_window();
    c.pase_established();
    assert_eq!(
        c.csr_request(&pase(1, 0), &[0; 32], true),
        Err(Refused::InvalidCommand)
    );
    commission_to_add_noc(&mut c, &mut d, 1);
    assert_eq!(
        c.csr_request(&pase(1, 1), &[0; 32], false),
        Err(Refused::ConstraintError)
    );
}

// req: CORE-11.18.6.5-005, CORE-11.18.6.8-014, CORE-11.18.6.9-008, CORE-11.18.6.9-007
#[test]
fn the_csr_is_tagged_for_add_or_update() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    let f = commissioned(&mut c, &mut d);
    let x = case(5, f);
    assert_eq!(c.arm_fail_safe(&x, 60, 0), E::Ok);
    let (el, _) = c.csr_request(&x, &[2; 32], true).unwrap();
    c.add_trusted_root(&rcac()).unwrap();
    let noc = issue_noc(&csr_key(&el), NODE + 1, &mut d);
    assert_eq!(
        c.add_noc(&x, &noc, Some(&icac()), IPK, ADMIN, 0xFFF1),
        Err(Refused::ConstraintError)
    );
    // UpdateNOC after AddTrustedRootCertificate in the same context.
    assert_eq!(
        c.update_noc(&x, &noc, Some(&icac())),
        Err(Refused::ConstraintError)
    );
    c.expire_fail_safe();
    assert_eq!(c.arm_fail_safe(&x, 60, 0), E::Ok);
    let (el, _) = c.csr_request(&x, &[2; 32], false).unwrap();
    let noc = issue_noc(&csr_key(&el), NODE + 1, &mut d);
    assert_eq!(
        c.update_noc(&x, &noc, Some(&icac())),
        Err(Refused::ConstraintError)
    );
}

// req: CORE-11.18.6.8-001, CORE-11.18.6.8-002, CORE-11.18.6.8-019, CORE-11.18.6.8-020, CORE-11.18.6.8-021, CORE-11.18.6.8-022, CORE-11.18.6.8-023, CORE-11.18.6.8-024, CORE-11.18.6.8-026, CORE-11.18.6.8-009, CORE-11.18.6.8-028, CORE-11.18.6.8-007, CORE-11.18.6.8-008, CORE-11.18.6.8-029, CORE-11.18.6.8-030, CORE-11.18.6.8-031, CORE-11.18.6.13-001, CORE-11.18.4.5-001, CORE-11.18.4.5-002, CORE-11.18.4.5-003, CORE-11.18.4.5-004, CORE-11.18.4.5-006, CORE-11.18.4.5-007, CORE-11.18.4.5-008, CORE-11.18.4.5-009, CORE-11.18.5.1-002, CORE-6.4.5.3-002, CORE-6.4.5.3-003
#[test]
fn add_noc_joins_a_fabric() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    c.open_initial_window();
    c.pase_established();
    let x = pase(1, 0);
    let (el, _) = c.csr_request(&x, &[1; 32], false).unwrap();
    let key = csr_key(&el);
    c.add_trusted_root(&rcac()).unwrap();
    assert_eq!(c.trusted_roots(), vec![rcac()]);
    c.take_actions();
    let noc = issue_noc(&key, NODE, &mut d);
    let (s, i) = c
        .add_noc(&x, &noc, Some(&icac()), IPK, ADMIN, 0xFFF1)
        .unwrap();
    assert_eq!((s, i), (S::Ok, Some(1)));
    let f = c.fabrics.get(1).unwrap();
    assert_eq!(f.noc, noc);
    assert_eq!(f.icac, Some(icac()));
    assert_eq!(f.rcac, rcac());
    assert_eq!(f.fabric_id, FABRIC_ID);
    assert_eq!(f.node_id, NODE);
    assert_eq!(f.vendor_id, 0xFFF1);
    // Only the operational key is kept, never the epoch key.
    assert_eq!(
        f.ipks,
        vec![(
            0,
            weft_session::fabric::operational_group_key(&IPK, &f.compressed_fabric_id())
        )]
    );
    assert_eq!(f.key.public_key().to_uncompressed(), key);
    let root = weft_cert::MatterCert::decode(&rcac()).unwrap();
    assert_eq!(f.root_public_key, root.public_key);
    assert_eq!(c.fail_safe_fabric(), Some(1));
    let acts = c.take_actions();
    let Some(Action::AddAdminEntry(e)) =
        acts.iter().find(|a| matches!(a, Action::AddAdminEntry(_)))
    else {
        panic!("entry")
    };
    assert_eq!(e.fabric_index, 1);
    assert_eq!(e.privilege, weft_im::model::cluster::Privilege::Administer);
    assert_eq!(e.auth_mode, weft_im::acl::AuthMode::Case);
    assert_eq!(e.subjects, vec![ADMIN]);
    assert!(e.targets.is_empty());
    assert!(has(
        &acts,
        &Action::BindSession {
            session: 1,
            fabric: 1
        }
    ));
    assert!(has(&acts, &Action::FabricsChanged));
    // The IPK goes to CASE as epoch key 0 of Group Key Set 0, start 0.
    let creds = c.fabrics.get(1).unwrap().credentials();
    let cfid = creds.compressed_fabric_id();
    assert_eq!(
        creds.ipks(),
        &[weft_session::fabric::operational_group_key(&IPK, &cfid)]
    );
}

// req: CORE-11.18.6.8-012, CORE-11.18.6.13-003
#[test]
fn add_noc_needs_the_fail_safe() {
    let mut c = core_with(None, Instant::now());
    let x = case(1, 1);
    assert_eq!(
        c.add_noc(&x, &[], None, IPK, ADMIN, 1),
        Err(Refused::FailsafeRequired)
    );
    assert_eq!(c.add_trusted_root(&rcac()), Err(Refused::FailsafeRequired));
}

// req: CORE-11.18.6.8-013, CORE-11.18.6.9-006, CORE-11.18.6.13-005
#[test]
fn one_noc_per_fail_safe() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    let f = commission_to_add_noc(&mut c, &mut d, 1);
    let x = pase(1, f);
    assert_eq!(
        c.add_noc(&x, &[], None, IPK, ADMIN, 1),
        Err(Refused::ConstraintError)
    );
    assert_eq!(c.update_noc(&x, &[], None), Err(Refused::ConstraintError));
    assert_eq!(c.add_trusted_root(&rcac()), Err(Refused::ConstraintError));
}

// req: CORE-11.18.6.13-002, CORE-11.18.6.13-004, CORE-11.18.6.13-006
#[test]
fn add_trusted_root_rules() {
    let mut c = core_with(None, Instant::now());
    c.open_initial_window();
    c.pase_established();
    let mut bad = rcac();
    bad.truncate(bad.len() - 3);
    assert_eq!(c.add_trusted_root(&bad), Err(Refused::InvalidCommand));
    // A NOC is not a root.
    assert_eq!(
        c.add_trusted_root(&vector("noc.tlv")),
        Err(Refused::InvalidCommand)
    );
    c.add_trusted_root(&rcac()).unwrap();
    assert_eq!(c.add_trusted_root(&rcac()), Err(Refused::ConstraintError));
    // Already installed: success with no change to the list.
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    let f = commissioned(&mut c, &mut d);
    assert_eq!(c.arm_fail_safe(&case(3, f), 60, 0), E::Ok);
    c.add_trusted_root(&rcac()).unwrap();
    assert_eq!(c.trusted_roots(), vec![rcac()]);
}

// req: CORE-11.18.6.7-002, CORE-11.18.6.7-003, CORE-11.18.6.7-008, CORE-11.18.6.7-009, CORE-11.18.6.7-010, CORE-11.18.6.7-011, CORE-11.18.6.8-015, CORE-11.18.6.7-001
#[test]
fn add_noc_chain_errors_leave_the_csr() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    c.open_initial_window();
    c.pase_established();
    let x = pase(1, 0);
    let (el, _) = c.csr_request(&x, &[1; 32], false).unwrap();
    let key = csr_key(&el);
    let noc = issue_noc(&key, NODE, &mut d);
    // No root in this fail-safe.
    assert_eq!(
        c.add_noc(&x, &noc, Some(&icac()), IPK, ADMIN, 1).unwrap().0,
        S::InvalidNoc
    );
    c.add_trusted_root(&rcac()).unwrap();
    // Without its ICAC the chain does not verify; a garbled NOC neither.
    assert_eq!(
        c.add_noc(&x, &noc, None, IPK, ADMIN, 1).unwrap().0,
        S::InvalidNoc
    );
    assert_eq!(
        c.add_noc(&x, &noc[..noc.len() - 2], Some(&icac()), IPK, ADMIN, 1)
            .unwrap()
            .0,
        S::InvalidNoc
    );
    assert!(c.fabrics.is_empty());
    // The CSR state survived: a valid AddNOC still works.
    assert_eq!(
        c.add_noc(&x, &noc, Some(&icac()), IPK, ADMIN, 1).unwrap().0,
        S::Ok
    );
}

// req: CORE-11.18.6.7-004, CORE-11.18.6.7-005
#[test]
fn a_noc_for_another_key_is_invalid_public_key() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    c.open_initial_window();
    c.pase_established();
    let x = pase(1, 0);
    c.csr_request(&x, &[1; 32], false).unwrap();
    c.add_trusted_root(&rcac()).unwrap();
    let other = KeyPair::generate(&mut d).public_key().to_uncompressed();
    let noc = issue_noc(&other, NODE, &mut d);
    assert_eq!(
        c.add_noc(&x, &noc, Some(&icac()), IPK, ADMIN, 1).unwrap().0,
        S::InvalidPublicKey
    );
}

// req: CORE-11.18.6.7-006, CORE-11.18.6.7-007
#[test]
fn a_non_operational_node_id_is_invalid_node_op_id() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    c.open_initial_window();
    c.pase_established();
    let x = pase(1, 0);
    let (el, _) = c.csr_request(&x, &[1; 32], false).unwrap();
    c.add_trusted_root(&rcac()).unwrap();
    for id in [0, 0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFD_0000_0001] {
        let noc = issue_noc_raw(&csr_key(&el), id, &mut d);
        assert_eq!(
            c.add_noc(&x, &noc, Some(&icac()), IPK, ADMIN, 1).unwrap().0,
            S::InvalidNodeOpId,
            "{id:#x}"
        );
    }
}

// req: CORE-11.18.6.7-013, CORE-6.4.6.1-011
#[test]
fn the_csr_belongs_to_its_session() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    c.open_initial_window();
    c.pase_established();
    let (el, _) = c.csr_request(&pase(1, 0), &[1; 32], false).unwrap();
    c.add_trusted_root(&rcac()).unwrap();
    let noc = issue_noc(&csr_key(&el), NODE, &mut d);
    assert_eq!(
        c.add_noc(&pase(2, 0), &noc, Some(&icac()), IPK, ADMIN, 1)
            .unwrap()
            .0,
        S::MissingCsr
    );
}

// req: CORE-11.18.6.8-018
#[test]
fn an_invalid_admin_subject_is_refused() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    c.open_initial_window();
    c.pase_established();
    let x = pase(1, 0);
    let (el, _) = c.csr_request(&x, &[1; 32], false).unwrap();
    c.add_trusted_root(&rcac()).unwrap();
    let noc = issue_noc(&csr_key(&el), NODE, &mut d);
    // A group ID, a PAKE key ID and zero are no CASE subjects.
    for s in [0xFFFF_FFFF_FFFF_0001, 0xFFFF_FFFB_0000_0001, 0] {
        assert_eq!(
            c.add_noc(&x, &noc, Some(&icac()), IPK, s, 1).unwrap().0,
            S::InvalidAdminSubject
        );
    }
    // A CAT subject is fine.
    assert_eq!(
        c.add_noc(&x, &noc, Some(&icac()), IPK, 0xFFFF_FFFD_0001_0001, 1)
            .unwrap()
            .0,
        S::Ok
    );
}

// req: CORE-11.18.6.8-016
#[test]
fn the_same_root_and_fabric_id_is_a_conflict() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    let f = commissioned(&mut c, &mut d);
    let x = case(7, f);
    assert_eq!(c.arm_fail_safe(&x, 60, 0), E::Ok);
    let (el, _) = c.csr_request(&x, &[1; 32], false).unwrap();
    c.add_trusted_root(&rcac()).unwrap();
    let noc = issue_noc(&csr_key(&el), NODE + 5, &mut d);
    assert_eq!(
        c.add_noc(&x, &noc, Some(&icac()), IPK, ADMIN, 1).unwrap().0,
        S::FabricConflict
    );
}

// req: CORE-11.18.6.8-017, CORE-11.18.6.7-012
#[test]
fn a_full_table_is_table_full() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    let f = commissioned(&mut c, &mut d);
    let filler = c.fabrics.get(f).unwrap().clone();
    for i in 2..=5 {
        let mut x = filler.clone();
        x.index = i;
        x.fabric_id += u64::from(i);
        c.fabrics.insert(x);
    }
    let x = case(7, f);
    assert_eq!(c.arm_fail_safe(&x, 60, 0), E::Ok);
    let (el, _) = c.csr_request(&x, &[1; 32], false).unwrap();
    c.add_trusted_root(&rcac()).unwrap();
    let noc = issue_noc(&csr_key(&el), NODE, &mut d);
    assert_eq!(
        c.add_noc(&x, &noc, Some(&icac()), IPK, ADMIN, 1).unwrap().0,
        S::TableFull
    );
}

// req: CORE-11.18.6.9-001, CORE-11.18.6.9-002, CORE-11.18.6.9-010, CORE-11.18.6.9-011, CORE-11.18.6.9-012, CORE-11.18.6.9-014, CORE-11.18.6.9-015, CORE-11.18.6.9-005, CORE-11.18.4.4-001, CORE-11.18.4.4-008
#[test]
fn update_noc_replaces_the_identity() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    let f = commissioned(&mut c, &mut d);
    c.fabrics.get_mut(f).unwrap().vvsc = Some(vec![1, 2, 3]);
    let x = case(9, f);
    assert_eq!(c.update_noc(&x, &[], None), Err(Refused::FailsafeRequired));
    assert_eq!(c.arm_fail_safe(&x, 60, 0), E::Ok);
    let (el, _) = c.csr_request(&x, &[3; 32], true).unwrap();
    let key = csr_key(&el);
    let noc = issue_noc(&key, NODE + 9, &mut d);
    c.take_actions();
    assert_eq!(
        c.update_noc(&x, &noc, Some(&icac())).unwrap(),
        (S::Ok, Some(f))
    );
    let fb = c.fabrics.get(f).unwrap();
    assert_eq!(fb.noc, noc);
    assert_eq!(fb.node_id, NODE + 9);
    assert_eq!(fb.key.public_key().to_uncompressed(), key);
    assert_eq!(fb.vvsc, None, "an ICAC means no VVSC");
    let acts = c.take_actions();
    assert!(has(
        &acts,
        &Action::CloseFabricSessions {
            fabric: f,
            except: Some(9)
        }
    ));
    assert!(has(&acts, &Action::FabricsChanged));
    // Committed by CommissioningComplete.
    assert_eq!(c.commissioning_complete(&x), E::Ok);
    assert_eq!(c.fabrics.get(f).unwrap().node_id, NODE + 9);
}

// req: CORE-11.10.7.2-012, CORE-11.18.6.11-008, CORE-11.18.6.14-011
#[test]
fn expiry_reverts_update_noc_and_what_followed() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    let f = commissioned(&mut c, &mut d);
    let before = c.fabrics.get(f).unwrap().clone();
    let x = case(9, f);
    assert_eq!(c.arm_fail_safe(&x, 60, 0), E::Ok);
    let (el, _) = c.csr_request(&x, &[3; 32], true).unwrap();
    let noc = issue_noc(&csr_key(&el), NODE + 9, &mut d);
    c.update_noc(&x, &noc, Some(&icac())).unwrap();
    assert_eq!(c.update_fabric_label(&x, "after").0, S::Ok);
    c.set_vid_verification_statement(&x, Some(0xFFF2), Some(&[5; 85]), None)
        .unwrap();
    c.take_actions();
    c.expire_fail_safe();
    let now = c.fabrics.get(f).unwrap();
    assert_eq!(now.noc, before.noc);
    assert_eq!(now.node_id, NODE);
    assert_eq!(now.label, before.label);
    assert_eq!(now.vendor_id, before.vendor_id);
    assert_eq!(now.vid_statement, None);
    assert_eq!(
        now.key.public_key().to_uncompressed(),
        before.key.public_key().to_uncompressed()
    );
    let acts = c.take_actions();
    assert!(has(
        &acts,
        &Action::CloseFabricSessions {
            fabric: f,
            except: None
        }
    ));
}

// req: CORE-11.18.6.9-009
#[test]
fn update_noc_must_stay_on_the_fabric() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    let f = commissioned(&mut c, &mut d);
    c.fabrics.get_mut(f).unwrap().fabric_id = 1;
    let x = case(9, f);
    assert_eq!(c.arm_fail_safe(&x, 60, 0), E::Ok);
    let (el, _) = c.csr_request(&x, &[3; 32], true).unwrap();
    let noc = issue_noc(&csr_key(&el), NODE, &mut d);
    assert_eq!(
        c.update_noc(&x, &noc, Some(&icac())).unwrap().0,
        S::InvalidNoc
    );
}

// req: CORE-11.18.6.11-001, CORE-11.18.6.11-004, CORE-11.18.6.11-005, CORE-11.18.6.11-006, CORE-11.18.6.11-007, CORE-11.18.4.5-010
#[test]
fn update_fabric_label() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    let f = commissioned(&mut c, &mut d);
    let mut other = c.fabrics.get(f).unwrap().clone();
    other.index = 2;
    other.label = "kitchen".into();
    c.fabrics.insert(other);
    assert_eq!(
        c.update_fabric_label(&case(1, f), "kitchen"),
        (S::LabelConflict, None)
    );
    assert_eq!(c.fabrics.get(f).unwrap().label, "");
    assert_eq!(c.update_fabric_label(&case(1, f), "hall"), (S::Ok, Some(f)));
    assert_eq!(c.fabrics.get(f).unwrap().label, "hall");
    // Its own label again, and empty labels, never conflict.
    assert_eq!(c.update_fabric_label(&case(1, 2), "kitchen").0, S::Ok);
    assert_eq!(c.update_fabric_label(&case(1, 2), "").0, S::Ok);
    assert_eq!(c.update_fabric_label(&case(1, f), "").0, S::Ok);
}

// req: CORE-11.18.6.12-006, CORE-11.18.6.12-007, CORE-11.18.6.12-008, CORE-11.18.6.12-014, CORE-11.18.6.12-015, CORE-11.18.6.12-017, CORE-11.18.6.12-018, CORE-11.18.6.12-019, CORE-11.18.6.12-020, CORE-11.18.6.12-022, CORE-11.18.6.12-001, CORE-11.18.6.10-003, CORE-11.18.5.1-002, CORE-11.18.6.10-001
#[test]
fn remove_fabric() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    let f = commissioned(&mut c, &mut d);
    assert_eq!(c.remove_fabric(9), (S::InvalidFabricIndex, None));
    assert_eq!(c.fabrics.len(), 1);
    let mut other = c.fabrics.get(f).unwrap().clone();
    other.index = 2;
    other.rcac = vec![1, 2, 3];
    c.fabrics.insert(other);
    assert_eq!(c.trusted_roots().len(), 2);
    assert_eq!(c.remove_fabric(2), (S::Ok, Some(2)));
    assert_eq!(c.take_leaving(), vec![2]);
    let acts = c.take_actions();
    assert!(has(&acts, &Action::FabricRemoved(2)));
    assert!(has(
        &acts,
        &Action::CloseFabricSessions {
            fabric: 2,
            except: None
        }
    ));
    assert!(!has(&acts, &Action::LastFabricRemoved));
    // Its root went with it.
    assert_eq!(c.trusted_roots(), vec![rcac()]);
}

// req: CORE-11.18.6.12-009, CORE-11.18.6.12-010, CORE-11.18.6.12-012
#[test]
fn removing_the_last_fabric_removes_everything() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    let f = commissioned(&mut c, &mut d);
    assert_eq!(c.remove_fabric(f), (S::Ok, Some(f)));
    assert!(c.fabrics.is_empty());
    assert!(c.trusted_roots().is_empty());
    assert!(has(&c.take_actions(), &Action::LastFabricRemoved));
    // Nothing of it is stored any more.
    let record = c.snapshot();
    let mut again = core_with(None, Instant::now());
    again.restore(&record).unwrap();
    assert!(again.fabrics.is_empty());
}

// req: CORE-11.19.7.2-002, CORE-11.19.7.3-003
#[test]
fn removing_the_window_opener_nulls_admin_fabric_only() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    let f = commissioned(&mut c, &mut d);
    let mut other = c.fabrics.get(f).unwrap().clone();
    other.index = 2;
    other.vendor_id = 0xFFF4;
    c.fabrics.insert(other);
    let v = weft_crypto::spake2p::VerifierValues::derive(34567890, &pbkdf()).unwrap();
    c.open_commissioning_window(&case(1, 2), 300, &v.to_bytes()[..], 7, 1000, &pbkdf().salt)
        .unwrap();
    assert_eq!(c.window().unwrap().admin_fabric, Some(2));
    assert_eq!(c.window().unwrap().admin_vendor, Some(0xFFF4));
    c.remove_fabric(2);
    assert_eq!(c.window().unwrap().admin_fabric, None);
    assert_eq!(c.window().unwrap().admin_vendor, Some(0xFFF4));
}

// req: CORE-11.18.6.14-001, CORE-11.18.6.14-002, CORE-11.18.6.14-003, CORE-11.18.6.14-004, CORE-11.18.6.14-005, CORE-11.18.6.14-006, CORE-11.18.6.14-007, CORE-11.18.6.14-008, CORE-11.18.6.14-009, CORE-11.18.4.5-011, CORE-11.18.4.4-002, CORE-11.18.4.4-006, CORE-11.18.4.4-007
#[test]
fn set_vid_verification_statement() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    let f = commissioned(&mut c, &mut d);
    let x = case(1, f);
    assert_eq!(
        c.set_vid_verification_statement(&x, None, None, None),
        Err(Refused::InvalidCommand)
    );
    // This fabric has an ICAC.
    assert_eq!(
        c.set_vid_verification_statement(&x, None, None, Some(&[1; 10])),
        Err(Refused::InvalidCommand)
    );
    assert_eq!(
        c.set_vid_verification_statement(&x, None, Some(&[1; 84]), None),
        Err(Refused::ConstraintError)
    );
    c.set_vid_verification_statement(&x, Some(0xFFF3), Some(&[1; 85]), None)
        .unwrap();
    let fb = c.fabrics.get(f).unwrap();
    assert_eq!((fb.vendor_id, fb.vid_statement), (0xFFF3, Some([1; 85])));
    c.set_vid_verification_statement(&x, None, Some(&[]), None)
        .unwrap();
    assert_eq!(c.fabrics.get(f).unwrap().vid_statement, None);
    // Without an ICAC a VVSC can be set and erased.
    c.fabrics.get_mut(f).unwrap().icac = None;
    c.set_vid_verification_statement(&x, None, None, Some(&[9; 20]))
        .unwrap();
    assert_eq!(c.fabrics.get(f).unwrap().vvsc, Some(vec![9; 20]));
    c.set_vid_verification_statement(&x, None, None, Some(&[]))
        .unwrap();
    assert_eq!(c.fabrics.get(f).unwrap().vvsc, None);
}

// req: CORE-11.18.6.15-001, CORE-11.18.6.15-002, CORE-11.18.6.15-003, CORE-11.18.6.15-004, CORE-11.18.6.15-005, CORE-11.18.6.16-001, CORE-11.18.6.16-002, CORE-11.18.6.16-003, CORE-11.18.6.16-004, CORE-11.18.6.16-005
#[test]
fn sign_vid_verification_request() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    let f = commissioned(&mut c, &mut d);
    let x = case(6, f);
    assert_eq!(
        c.sign_vid_verification(&x, 9, &[1; 32]),
        Err(Refused::ConstraintError)
    );
    let check = |c: &mut weft_node::NodeCore, statement: Option<[u8; 85]>| {
        let (version, signature) = c.sign_vid_verification(&x, f, &[1; 32]).unwrap();
        assert_eq!(version, FABRIC_BINDING_VERSION_1);
        let fb = c.fabrics.get(f).unwrap();
        let req = VerificationRequest {
            version,
            client_challenge: &[1; 32],
            attestation_challenge: &[6; 16],
            fabric_index: f,
            fabric: FabricReference {
                root_public_key: &fb.root_public_key,
                fabric_id: fb.fabric_id,
                vendor_id: fb.vendor_id,
            },
            statement: statement.as_ref().map(|s| &s[..]),
        };
        let pk = PublicKey::from_sec1(&fb.key.public_key().to_uncompressed()).unwrap();
        vid::verify_verification(&pk, &req, &Signature(signature)).unwrap();
    };
    check(&mut c, None);
    c.set_vid_verification_statement(&x, None, Some(&[4; 85]), None)
        .unwrap();
    check(&mut c, Some([4; 85]));
}

// req: CORE-11.18.6.8-020
#[test]
fn fabric_indices_increase_and_wrap_after_254() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    c.fabrics.set_last_index(253);
    let f = commissioned(&mut c, &mut d);
    assert_eq!(f, 254);
    c.remove_fabric(f);
    let f = commissioned(&mut c, &mut d);
    assert_eq!(f, 1);
}

// AdminVendorID, and the VendorID a fabric can be given later, take only
// values that Table 1 does not reserve; anything else is a constraint
// violation and leaves the fabric table as it was.
// req: CORE-11.18.4.5-004, CORE-11.18.6.14-003, CORE-11.18.6.8-005
#[test]
fn reserved_vendor_ids_are_refused() {
    use weft_node::core::admin_vendor_allowed;
    for v in [0x0000, 0xFFF5, 0xFFFE, 0xFFFF] {
        assert!(!admin_vendor_allowed(v), "{v:#x}");
    }
    for v in [0x0001, 0x6A01, 0xFFF0, 0xFFF1, 0xFFF4] {
        assert!(admin_vendor_allowed(v), "{v:#x}");
    }
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    c.open_initial_window();
    c.pase_established();
    let x = pase(1, 0);
    let (el, _) = c.csr_request(&x, &[1; 32], false).unwrap();
    c.add_trusted_root(&rcac()).unwrap();
    let noc = issue_noc(&csr_key(&el), NODE, &mut d);
    for v in [0x0000, 0xFFF5] {
        assert_eq!(
            c.add_noc(&x, &noc, Some(&icac()), IPK, ADMIN, v),
            Err(Refused::ConstraintError)
        );
    }
    assert_eq!(
        c.add_noc(&x, &noc, Some(&icac()), IPK, ADMIN, 0xFFF1)
            .unwrap(),
        (S::Ok, Some(1))
    );

    let mut c = core_with(None, Instant::now());
    let f = commissioned(&mut c, &mut d);
    let x = case(1, f);
    let before = c.fabrics.get(f).unwrap().vendor_id;
    for v in [0x0000, 0xFFF5, 0xFFFF] {
        assert_eq!(
            c.set_vid_verification_statement(&x, Some(v), Some(&[1; 85]), None),
            Err(Refused::ConstraintError)
        );
    }
    let fb = c.fabrics.get(f).unwrap();
    assert_eq!((fb.vendor_id, fb.vid_statement), (before, None));
}
