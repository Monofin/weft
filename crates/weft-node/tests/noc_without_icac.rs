//! A chain with no ICAC, sent with a zero-length ICACValue as some
//! commissioners do, is taken as a chain without an ICAC.

mod support;

use support::wire::*;
use support::*;
use weft_crypto::KeyPair;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::clusters::{general_commissioning as gc, operational_credentials as oc};
use weft_onboarding::CommissioningFlow;
use weft_session::fabric::{EpochKey, OperationalCredentials};
use weft_tlv::Value;

/// Arms the fail-safe and runs CSRRequest on `s`; the key to certify.
fn csr(w: &mut World, s: SessionHandle, update: bool) -> [u8; 65] {
    let r = w
        .invoke(
            0,
            s,
            gc::ID,
            gc::cmd::ARM_FAIL_SAFE,
            fields(&[(0, u(120)), (1, u(1))]),
            Some(gc::cmd::ARM_FAIL_SAFE_RESPONSE),
        )
        .unwrap();
    assert_eq!(field(&response(&r).unwrap().1, 0), Some(&u(0)));
    let r = w
        .invoke(
            0,
            s,
            oc::ID,
            oc::cmd::CSR_REQUEST,
            fields(&[(0, b(&[5; 32])), (1, Value::Bool(update))]),
            Some(oc::cmd::CSR_RESPONSE),
        )
        .unwrap();
    let (_, f) = response(&r).unwrap();
    let Some(Value::Bytes(el)) = field(&f, 0) else {
        panic!("NOCSRElements")
    };
    csr_key(el)
}

/// The NOCResponse status of `command` with `noc` and an empty ICACValue.
fn send_noc(w: &mut World, s: SessionHandle, command: u32, noc: &[u8]) -> Option<Value> {
    let admin = w.admins[0].node_id;
    let f = if command == oc::cmd::ADD_NOC {
        fields(&[
            (0, b(noc)),
            (1, b(&[])),
            (2, b(&IPK)),
            (3, u(admin)),
            (4, u(0xFFF1)),
        ])
    } else {
        fields(&[(0, b(noc)), (1, b(&[]))])
    };
    let r = w
        .invoke(0, s, oc::ID, command, f, Some(oc::cmd::NOC_RESPONSE))
        .unwrap();
    field(&response(&r).unwrap().1, 0).cloned()
}

/// A node commissioned by a root that issues NOCs directly, AddNOC
/// carrying an empty ICACValue; the CASE session on the new fabric.
fn commissioned_without_icac() -> (World, OtherRoot, SessionHandle) {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let root = OtherRoot::new(&mut w.drbg);
    let p = w.pase(a, PASSCODE).expect("PASE");
    let key = csr(&mut w, p, false);
    let r = w
        .invoke(
            a,
            p,
            oc::ID,
            oc::cmd::ADD_TRUSTED_ROOT_CERTIFICATE,
            fields(&[(0, b(&root.rcac))]),
            None,
        )
        .unwrap();
    assert_eq!(status(&r), StatusIB::SUCCESS);
    let noc = root.issue(&key, NODE, &mut w.drbg);
    assert_eq!(send_noc(&mut w, p, oc::cmd::ADD_NOC, &noc), Some(u(0)));

    // The administrator's own credentials under the same root.
    let k = KeyPair::generate(&mut w.drbg);
    let own = root.issue(
        &k.public_key().to_uncompressed(),
        w.admins[a].node_id,
        &mut w.drbg,
    );
    let creds = OperationalCredentials::new(
        1,
        root.rcac.clone(),
        None,
        own,
        k,
        &[EpochKey {
            start_time: 0,
            key: IPK,
        }],
    )
    .unwrap();
    w.admins[a].sm.set_fabrics(vec![creds.clone()]);
    w.admins[a].creds = Some(creds);
    let c = w.case(a, NODE).expect("CASE on the new fabric");
    assert_eq!(w.complete(a, c), 0);
    (w, root, c)
}

// req: CORE-11.18.6.7-001, CORE-11.18.6.7-002, CORE-11.18.6.8-001
#[test]
fn add_noc_with_an_empty_icac_value_has_no_icac() {
    let (mut w, _, c) = commissioned_without_icac();
    // The fabric's NOCs entry records no ICAC.
    let Ok(Value::Array(nocs)) = w.read(0, c, oc::ID, oc::attr::NOCS) else {
        panic!("NOCs")
    };
    assert_eq!(nocs.len(), 1);
    let Value::Structure(m) = &nocs[0].value else {
        panic!()
    };
    let icac = m.iter().find(|f| f.tag == weft_tlv::Tag::Context(2));
    assert_eq!(icac.map(|f| &f.value), Some(&Value::Null));
}

// req: CORE-11.18.6.9-001
#[test]
fn update_noc_with_an_empty_icac_value_has_no_icac() {
    let (mut w, root, c) = commissioned_without_icac();
    let key = csr(&mut w, c, true);
    let noc = root.issue(&key, NODE + 1, &mut w.drbg);
    assert_eq!(send_noc(&mut w, c, oc::cmd::UPDATE_NOC, &noc), Some(u(0)));
    assert_eq!(w.operational().len(), 1);
}
