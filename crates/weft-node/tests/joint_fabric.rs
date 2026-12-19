//! The steps of the Joint Fabric (Core 12.2) that run on the
//! controller's side, which Weft offers as functions in
//! `weft_node::joint_fabric` until it has a controller: the anchor's
//! certificates, cross-signing, the checks on peers, Node ID allocation,
//! and moving a node onto the Joint Fabric with the cross-signed ICAC.

mod support;

use support::wire::*;
use support::*;
use weft_cert::MatterCert;
use weft_cert::cert::{Extension, key_identifier};
use weft_cert::dn::{self, AttrValue};
use weft_crypto::{Drbg, KeyPair};
use weft_im::clusters::access_control as acl;
use weft_im::path::AttributePath;
use weft_im::*;
use weft_node::clusters::operational_credentials as oc;
use weft_node::joint_fabric::{self as jf, AnchorCa, FabricRef, JcmError, Validity, cat};
use weft_onboarding::CommissioningFlow;
use weft_session::fabric::{EpochKey, OperationalCredentials};
use weft_tlv::{Element, Value};

const ANCHOR_FABRIC: u64 = 0x0000_0000_0000_A0A0;
const VALIDITY: Validity = Validity {
    not_before: 600_000_000,
    not_after: 0,
};

fn root(d: &mut Drbg) -> (Vec<u8>, KeyPair) {
    let key = KeyPair::generate(d);
    let mut c = MatterCert::decode(&rcac()).unwrap();
    c.public_key = key.public_key().to_uncompressed();
    c.subject.0.retain(|a| a.tag != dn::FABRIC_ID);
    c.issuer = c.subject.clone();
    let id = key_identifier(&c.public_key);
    for e in c.extensions.iter_mut() {
        match e {
            Extension::SubjectKeyId(k) | Extension::AuthorityKeyId(k) => *k = id,
            _ => {}
        }
    }
    c.sign(&key, d);
    (c.encode(), key)
}

fn admin_cat() -> u32 {
    cat(jf::ADMINISTRATOR_CAT_ID, 1)
}

fn anchor_cat() -> u32 {
    cat(jf::ANCHOR_CAT_ID, 1)
}

/// The Anchor ICAC carries the reserved org-unit-name and chains to the
/// Anchor CA; NOCs with the Anchor CAT under it pass the anchor check,
/// others do not.
// req: CORE-12.2.3-001, CORE-12.2.3-002, CORE-12.2.3-003, CORE-12.2.4.2-003, CORE-12.2.4.2-004, CORE-12.2.4.2-005, CORE-12.2.4.2-006, CORE-6.6.2.1.2-008, CORE-12.2.5-003
#[test]
fn anchor_icac_and_check() {
    let mut d = drbg();
    let (rcac, key) = root(&mut d);
    let ca = AnchorCa {
        rcac: &rcac,
        key: &key,
        fabric_id: ANCHOR_FABRIC,
    };
    let ica = KeyPair::generate(&mut d);
    let icac = jf::issue_anchor_icac(
        &ca,
        &ica.public_key().to_uncompressed(),
        1,
        VALIDITY,
        &mut d,
    )
    .unwrap();
    let c = MatterCert::decode(&icac).unwrap();
    assert!(jf::is_anchor_icac(&c));
    assert!(
        c.subject
            .0
            .iter()
            .any(|a| a.tag == jf::ORG_UNIT_NAME
                && a.value == AttrValue::Text("jf-anchor-icac".into()))
    );
    weft_cert::chain::verify_icac_chain_at(&icac, &rcac, weft_cert::ChainTime::Trusted(AT))
        .unwrap();
    // A NOC of the anchor, under the Anchor ICAC, verifies as a chain.
    let me = KeyPair::generate(&mut d);
    let noc = jf::issue_noc(
        &icac,
        &ica,
        &me.public_key().to_uncompressed(),
        0x10,
        &[anchor_cat(), admin_cat()],
        VALIDITY,
        &mut d,
    )
    .unwrap();
    let id = weft_cert::chain::verify_noc_chain(&noc, Some(&icac), &rcac, AT).unwrap();
    assert_eq!(jf::check_anchor(&id.cats, Some(&icac)), Ok(()));
    // Without the Anchor CAT, or under an ordinary ICAC, it is no anchor.
    assert_eq!(
        jf::check_anchor(&[admin_cat()], Some(&icac)),
        Err(JcmError::NotAnchor)
    );
    assert_eq!(
        jf::check_anchor(&id.cats, Some(&support::icac())),
        Err(JcmError::NotAnchor)
    );
    assert_eq!(jf::check_anchor(&id.cats, None), Err(JcmError::NotAnchor));
    assert!(!jf::is_anchor_icac(
        &MatterCert::decode(&support::icac()).unwrap()
    ));
}

/// The Administrator CAT check on a peer, and the search for its Joint
/// Fabric Administrator endpoint.
// req: CORE-12.2.4.1-004, CORE-12.2.4.1-005, CORE-12.2.5-010, CORE-12.2.5-011, CORE-12.2.5-012, CORE-12.2.5-013
#[test]
fn peer_checks() {
    assert_eq!(jf::check_administrator(&[admin_cat()]), Ok(()));
    assert_eq!(
        jf::check_administrator(&[anchor_cat(), cat(0x0001, 1)]),
        Err(JcmError::NotAdministrator)
    );
    // Version 0 is not a valid CAT.
    assert_eq!(
        jf::check_administrator(&[cat(jf::ADMINISTRATOR_CAT_ID, 0)]),
        Err(JcmError::NotAdministrator)
    );
    let eps = vec![(1, vec![0x0100]), (3, vec![0x000E, jf::DEVICE_TYPE])];
    assert_eq!(jf::find_joint_endpoint(&eps), Ok(3));
    assert_eq!(
        jf::find_joint_endpoint(&eps[..1]),
        Err(JcmError::NoJointFabricAdministrator)
    );
    // From ISD subjects.
    let subjects = [0x1234, jf::administrator_subject(2), jf::anchor_subject(1)];
    assert_eq!(
        jf::cat_version(&jf::subject_cats(&subjects), jf::ADMINISTRATOR_CAT_ID),
        Some(2)
    );
}

/// The joining administrator compares the announced fabric with the one
/// it was reached over.
// req: CORE-12.2.5-031, CORE-12.2.5-032
#[test]
fn anchor_fabric_check() {
    let a = FabricRef {
        root_public_key: [4; 65],
        fabric_id: 1,
    };
    assert_eq!(jf::check_anchor_fabric(&a, &a), Ok(()));
    let mut other = a;
    other.fabric_id = 2;
    assert_eq!(
        jf::check_anchor_fabric(&a, &other),
        Err(JcmError::FabricMismatch)
    );
    let mut other = a;
    other.root_public_key[1] = 5;
    assert_eq!(
        jf::check_anchor_fabric(&a, &other),
        Err(JcmError::FabricMismatch)
    );
}

/// Cross-signing checks the CSR against the trusted key and issues an
/// ICAC under the anchor's root naming the Anchor Fabric.
// req: CORE-12.2.5-017, CORE-12.2.5-034, CORE-12.2.5.4-003, CORE-12.2.5.4-009, CORE-12.2.5.4-010, CORE-12.2.5.4-011, CORE-12.2.5.4-012, CORE-12.2.5.4-013, CORE-12.2.5.4-015
#[test]
fn cross_signing() {
    let mut d = drbg();
    let (rcac, key) = root(&mut d);
    let ca = AnchorCa {
        rcac: &rcac,
        key: &key,
        fabric_id: ANCHOR_FABRIC,
    };
    let ica = vector_key("icac");
    let trusted = jf::trusted_icac_key(&icac()).unwrap();
    assert_eq!(trusted, ica.public_key().to_uncompressed());
    let csr = weft_cert::csr::generate(&ica, &mut d);
    let x = jf::cross_sign_icac(&ca, &csr, &trusted, 5, VALIDITY, &mut d).unwrap();
    let c = MatterCert::decode(&x).unwrap();
    assert_eq!(c.public_key, trusted);
    assert_eq!(c.subject.fabric_id(), Some(ANCHOR_FABRIC));
    weft_cert::chain::verify_icac_chain_at(&x, &rcac, weft_cert::ChainTime::Trusted(AT)).unwrap();
    // A CSR for another key.
    let other = KeyPair::generate(&mut d);
    let csr2 = weft_cert::csr::generate(&other, &mut d);
    assert_eq!(
        jf::cross_sign_icac(&ca, &csr2, &trusted, 5, VALIDITY, &mut d),
        Err(JcmError::UntrustedKey)
    );
    // A CSR whose signature does not verify.
    let mut bad = csr.clone();
    let n = bad.len();
    bad[n - 3] ^= 1;
    assert_eq!(
        jf::cross_sign_icac(&ca, &bad, &trusted, 5, VALIDITY, &mut d),
        Err(JcmError::Csr)
    );
    assert_eq!(
        jf::cross_sign_icac(&ca, &[0x30, 0x00], &trusted, 5, VALIDITY, &mut d),
        Err(JcmError::Csr)
    );
}

/// New Node IDs are random, operational, and not taken.
// req: CORE-12.2.2-001, CORE-12.2.2-002, CORE-12.2.2-003
#[test]
fn node_ids() {
    let mut d = drbg();
    let first = jf::allocate_node_id(&mut d, |_| false);
    assert!(weft_message::ids::is_operational_node_id(first));
    let mut d = drbg();
    let second = jf::allocate_node_id(&mut d, |id| id == first);
    assert_ne!(first, second);
    assert!(weft_message::ids::is_operational_node_id(second));
    // The CAT version moves up until it cannot.
    assert_eq!(jf::next_cat_version(1), Some(2));
    assert_eq!(jf::next_cat_version(u16::MAX), None);
}

/// After the Joint Commissioning Method, the joining administrator moves
/// one of its nodes onto the Joint Fabric: a NOC under the cross-signed
/// ICAC, the Joint Fabric's IPK, the Administrator CAT as
/// CaseAdminSubject and the Joint Fabric's VendorID. The node takes it,
/// and an administrator with the Administrator CAT may administer it.
// req: CORE-12.2.5-039, CORE-12.2.5-040, CORE-12.2.5-041, CORE-12.2.5-042, CORE-12.2.5-043, CORE-12.2.5-044, CORE-12.2.4.1-001, CORE-12.2.4.1-002, CORE-6.6.2.1.2-005
#[test]
fn moving_a_node() {
    let mut d = drbg();
    let (rcac, key) = root(&mut d);
    let ca = AnchorCa {
        rcac: &rcac,
        key: &key,
        fabric_id: ANCHOR_FABRIC,
    };
    // The joining administrator's ICA, cross-signed.
    let ica = vector_key("icac");
    let csr = weft_cert::csr::generate(&ica, &mut d);
    let trusted = jf::trusted_icac_key(&icac()).unwrap();
    let x = jf::cross_sign_icac(&ca, &csr, &trusted, 5, VALIDITY, &mut d).unwrap();

    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let p = w.pase(a, PASSCODE).unwrap();
    let r = w
        .invoke(
            a,
            p,
            weft_node::clusters::general_commissioning::ID,
            0x00,
            fields(&[(0, u(120)), (1, u(1))]),
            Some(0x01),
        )
        .unwrap();
    assert_eq!(field(&response(&r).unwrap().1, 0), Some(&u(0)));
    let r = w
        .invoke(
            a,
            p,
            oc::ID,
            oc::cmd::CSR_REQUEST,
            fields(&[(0, b(&[9; 32]))]),
            Some(oc::cmd::CSR_RESPONSE),
        )
        .unwrap();
    let (_, f) = response(&r).unwrap();
    let Some(Value::Bytes(el)) = field(&f, 0) else {
        panic!()
    };
    let node_key = csr_key(el);
    let r = w
        .invoke(
            a,
            p,
            oc::ID,
            oc::cmd::ADD_TRUSTED_ROOT_CERTIFICATE,
            fields(&[(0, b(&rcac))]),
            None,
        )
        .unwrap();
    assert_eq!(status(&r), StatusIB::SUCCESS);
    let m =
        jf::move_credentials(&x, &ica, &node_key, NODE, 1, IPK, 0xFFF2, VALIDITY, &mut d).unwrap();
    assert_eq!(m.icac, x);
    assert_eq!(m.case_admin_subject, jf::administrator_subject(1));
    let id = weft_cert::chain::verify_noc_chain(&m.noc, Some(&m.icac), &rcac, AT).unwrap();
    assert_eq!(id.fabric_id, ANCHOR_FABRIC);
    let r = w
        .invoke(
            a,
            p,
            oc::ID,
            oc::cmd::ADD_NOC,
            fields(&[
                (0, b(&m.noc)),
                (1, b(&m.icac)),
                (2, b(&m.ipk)),
                (3, u(m.case_admin_subject)),
                (4, u(m.admin_vendor_id.into())),
            ]),
            Some(oc::cmd::NOC_RESPONSE),
        )
        .unwrap();
    let (_, f) = response(&r).unwrap();
    assert_eq!(field(&f, 0), Some(&u(0)), "AddNOC");
    // Any administrator of the Joint Fabric now reaches it: one with the
    // Administrator CAT, under the anchor's own ICAC.
    let anchor_ica = KeyPair::generate(&mut d);
    let anchor_icac = jf::issue_anchor_icac(
        &ca,
        &anchor_ica.public_key().to_uncompressed(),
        2,
        VALIDITY,
        &mut d,
    )
    .unwrap();
    let k = KeyPair::generate(&mut d);
    let noc = jf::issue_noc(
        &anchor_icac,
        &anchor_ica,
        &k.public_key().to_uncompressed(),
        0x0B0B,
        &[admin_cat()],
        VALIDITY,
        &mut d,
    )
    .unwrap();
    let c = OperationalCredentials::new(
        1,
        rcac.clone(),
        Some(anchor_icac),
        noc,
        k,
        &[EpochKey {
            start_time: 0,
            key: IPK,
        }],
    )
    .unwrap();
    let a2 = w.admin();
    w.admins[a2].sm.set_fabrics(vec![c]);
    let s = w.case(a2, NODE).expect("CASE");
    // Reading the ACL needs Administer.
    assert!(w.read(a2, s, 0x001F, 0).is_ok());
    assert_eq!(w.complete(a2, s), 0);
}

/// Revoking an administrator: the anchor moves the Administrator CAT to a
/// new version, issues new NOCs to the administrators that stay, itself
/// included, and rewrites the ACL subjects; a holder of the old version
/// loses Administer.
// req: CORE-12.2.4.1-007, CORE-12.2.4.1-008, CORE-12.2.6-011, CORE-12.2.7-006, CORE-12.2.7-007
#[test]
fn revocation_by_cat_version() {
    let mut d = drbg();
    let (rcac, key) = root(&mut d);
    let ca = AnchorCa {
        rcac: &rcac,
        key: &key,
        fabric_id: ANCHOR_FABRIC,
    };
    let ica = KeyPair::generate(&mut d);
    let icac = jf::issue_anchor_icac(
        &ca,
        &ica.public_key().to_uncompressed(),
        1,
        VALIDITY,
        &mut d,
    )
    .unwrap();
    // A node of the Joint Fabric, granting Administer to the
    // Administrator CAT, version 1.
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let p = w.pase(a, PASSCODE).unwrap();
    let r = w
        .invoke(
            a,
            p,
            weft_node::clusters::general_commissioning::ID,
            0x00,
            fields(&[(0, u(120)), (1, u(1))]),
            Some(0x01),
        )
        .unwrap();
    assert!(response(&r).is_ok());
    let r = w
        .invoke(
            a,
            p,
            oc::ID,
            oc::cmd::CSR_REQUEST,
            fields(&[(0, b(&[9; 32]))]),
            Some(oc::cmd::CSR_RESPONSE),
        )
        .unwrap();
    let (_, f) = response(&r).unwrap();
    let Some(Value::Bytes(el)) = field(&f, 0) else {
        panic!()
    };
    let node_key = csr_key(el);
    let r = w
        .invoke(
            a,
            p,
            oc::ID,
            oc::cmd::ADD_TRUSTED_ROOT_CERTIFICATE,
            fields(&[(0, b(&rcac))]),
            None,
        )
        .unwrap();
    assert_eq!(status(&r), StatusIB::SUCCESS);
    let noc = jf::issue_noc(&icac, &ica, &node_key, NODE, &[], VALIDITY, &mut d).unwrap();
    let r = w
        .invoke(
            a,
            p,
            oc::ID,
            oc::cmd::ADD_NOC,
            fields(&[
                (0, b(&noc)),
                (1, b(&icac)),
                (2, b(&IPK)),
                (3, u(jf::administrator_subject(1))),
                (4, u(0xFFF2)),
            ]),
            Some(oc::cmd::NOC_RESPONSE),
        )
        .unwrap();
    assert_eq!(field(&response(&r).unwrap().1, 0), Some(&u(0)));
    let join = |w: &mut World, node: u64, version: u16, d: &mut Drbg| {
        let k = KeyPair::generate(d);
        let noc = jf::issue_noc(
            &icac,
            &ica,
            &k.public_key().to_uncompressed(),
            node,
            &[cat(jf::ADMINISTRATOR_CAT_ID, version)],
            VALIDITY,
            d,
        )
        .unwrap();
        let c = OperationalCredentials::new(
            1,
            rcac.clone(),
            Some(icac.clone()),
            noc,
            k,
            &[EpochKey {
                start_time: 0,
                key: IPK,
            }],
        )
        .unwrap();
        let x = w.admin();
        w.admins[x].sm.set_fabrics(vec![c]);
        let s = w.case(x, NODE).expect("CASE");
        (x, s)
    };
    // The anchor and an administrator to be revoked, both on version 1.
    let (anchor, s1) = join(&mut w, 0x0A01, 1, &mut d);
    assert_eq!(w.complete(anchor, s1), 0);
    let (revoked, s2) = join(&mut w, 0x0A02, 1, &mut d);
    assert!(w.read(revoked, s2, acl::ID, acl::attr::ACL).is_ok());
    // The new version, and the ACL rewritten to it.
    let v2 = jf::next_cat_version(1).unwrap();
    let subjects = jf::replace_cat_subjects(&[jf::administrator_subject(1)], 0xFFFF, v2);
    assert_eq!(subjects, vec![jf::administrator_subject(v2)]);
    let entries = Value::Array(vec![Element::anonymous(fields(&[
        (1, u(5)),
        (2, u(2)),
        (
            3,
            Value::Array(subjects.iter().map(|s| Element::anonymous(u(*s))).collect()),
        ),
        (4, Value::Null),
    ]))]);
    let st = w
        .write(
            anchor,
            s1,
            AttributePath::new(0, acl::ID, acl::attr::ACL),
            entries,
        )
        .unwrap();
    assert!(st.iter().all(|s| *s == Status::SUCCESS));
    // The anchor issued itself a NOC with version 2 and keeps access.
    let (anchor2, s3) = join(&mut w, 0x0A01, v2, &mut d);
    assert!(w.read(anchor2, s3, acl::ID, acl::attr::ACL).is_ok());
    // The revoked administrator, on version 1, has lost it.
    assert_eq!(
        w.read(revoked, s2, acl::ID, acl::attr::ACL),
        Err(Status::UNSUPPORTED_ACCESS)
    );
}
