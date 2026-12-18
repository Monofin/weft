//! The root node clusters served by the Interaction Model engine.

mod support;

use std::time::Instant;

use support::*;
use weft_im::*;
use weft_node::clusters::{
    administrator_commissioning as ac, basic_information as bi, general_commissioning as gc,
    network_commissioning as nc, operational_credentials as oc,
};
use weft_node::{CommissioningError as E, Terms};
use weft_tlv::Value;

const REVISION: u32 = 0xFFFD;
const FEATURE_MAP: u32 = 0xFFFC;

fn s(v: &str) -> Value {
    Value::Utf8(v.into())
}

fn items(v: Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a.into_iter().map(|e| e.value).collect(),
        x => panic!("list, not {x:?}"),
    }
}

/// Commissions through the engine over PASE session 1, as a commissioner
/// does; returns the fabric index.
fn commission(fx: &mut Fx) -> u8 {
    fx.core().open_initial_window();
    fx.core().pase_established();
    let p = pase_peer(1, 0);
    let r = fx.invoke(
        &p,
        gc::ID,
        gc::cmd::ARM_FAIL_SAFE,
        fields(&[(0, u(120)), (1, u(1))]),
    );
    let (id, f) = response(&r).unwrap();
    assert_eq!(
        (id, field(&f, 0)),
        (gc::cmd::ARM_FAIL_SAFE_RESPONSE, Some(&u(0)))
    );
    let r = fx.invoke(
        &p,
        oc::ID,
        oc::cmd::CSR_REQUEST,
        fields(&[(0, b(&[9; 32]))]),
    );
    let (id, f) = response(&r).unwrap();
    assert_eq!(id, oc::cmd::CSR_RESPONSE);
    let Some(Value::Bytes(el)) = field(&f, 0) else {
        panic!()
    };
    let key = csr_key(el);
    let r = fx.invoke(
        &p,
        oc::ID,
        oc::cmd::ADD_TRUSTED_ROOT_CERTIFICATE,
        fields(&[(0, b(&rcac()))]),
    );
    assert_eq!(status(&r), StatusIB::SUCCESS);
    let noc = issue_noc(&key, NODE, &mut fx.drbg);
    let r = fx.invoke(
        &p,
        oc::ID,
        oc::cmd::ADD_NOC,
        fields(&[
            (0, b(&noc)),
            (1, b(&icac())),
            (2, b(&IPK)),
            (3, u(ADMIN)),
            (4, u(0xFFF1)),
        ]),
    );
    let (id, f) = response(&r).unwrap();
    assert_eq!(id, oc::cmd::NOC_RESPONSE);
    assert_eq!(field(&f, 0), Some(&u(0)));
    let Some(Value::Unsigned(fi)) = field(&f, 1) else {
        panic!()
    };
    let fi = *fi as u8;
    let c = case_peer(2, ADMIN, fi);
    let r = fx.invoke(&c, gc::ID, gc::cmd::COMMISSIONING_COMPLETE, fields(&[]));
    let (id, f) = response(&r).unwrap();
    assert_eq!(
        (id, field(&f, 0)),
        (gc::cmd::COMMISSIONING_COMPLETE_RESPONSE, Some(&u(0)))
    );
    fi
}

// req: CORE-11.1.1-001, CORE-11.10.1-001, CORE-11.9.1-001, CORE-11.18.1-001, CORE-11.19.1-001, CORE-11.10.4-001, CORE-11.9.4-001, CORE-11.19.4-001, CORE-11.19-001, CORE-12.5-001, CORE-5.5-013, CORE-5.5-014, CORE-11.9.8-003, CORE-11.9.8.1-001, CORE-5.6.3-001, CORE-12.4-002
#[test]
fn the_root_clusters_and_their_revisions() {
    let mut fx = Fx::new();
    let p = pase_peer(1, 0);
    for (cl, rev, fm) in [
        (bi::ID, 6, 0),
        (gc::ID, 2, 0),
        (nc::ID, 2, nc::feature::ETHERNET),
        (oc::ID, 2, 0),
        (ac::ID, 1, ac::feature::BASIC),
    ] {
        assert_eq!(fx.read(&p, cl, REVISION), Ok(u(rev)), "{cl:#x}");
        assert_eq!(fx.read(&p, cl, FEATURE_MAP), Ok(u(fm.into())), "{cl:#x}");
    }
    // With terms the TC feature is on.
    let mut fx = Fx::with(Some(Terms::new(1, 1)));
    assert_eq!(
        fx.read(&p, gc::ID, FEATURE_MAP),
        Ok(u(gc::feature::TERMS_AND_CONDITIONS.into()))
    );
}

// req: CORE-11.1.5.1-001, CORE-11.1.5.1-002, CORE-11.1.5.2-001, CORE-11.1.5.3-001, CORE-11.1.5.4-001, CORE-11.1.5.5-001, CORE-11.1.5.8-001, CORE-11.1.5.9-001, CORE-11.1.5.9-002, CORE-11.1.5.10-001, CORE-11.1.5.11-001, CORE-11.1.5.12-001, CORE-11.1.5.12-002, CORE-11.1.5.14-001, CORE-11.1.5.14-003, CORE-11.1.5.16-001, CORE-11.1.5.22-001, CORE-11.1.5.22-002, CORE-11.1.5.23-001, CORE-11.1.5.13-001, CORE-11.1.5.15-001, CORE-11.1.5.24-001, CORE-11.1.5.20-001, CORE-11.1.4.4-001, CORE-11.1.4.4-002, CORE-11.1.4.4-003, CORE-11.1.4.4-004, CORE-11.1.4.4-005, CORE-11.1.4.4-006, CORE-11.1.4.4-007, CORE-11.1.4.4-008
#[test]
fn basic_information_attributes() {
    let mut fx = Fx::new();
    let p = pase_peer(1, 0);
    let i = info();
    let mut r = |a| fx.read(&p, bi::ID, a);
    assert_eq!(r(bi::attr::DATA_MODEL_REVISION), Ok(u(21)));
    assert_eq!(r(bi::attr::VENDOR_NAME), Ok(s(&i.vendor_name)));
    assert_eq!(r(bi::attr::VENDOR_ID), Ok(u(i.vendor_id.into())));
    assert_eq!(r(bi::attr::PRODUCT_NAME), Ok(s(&i.product_name)));
    assert_eq!(r(bi::attr::PRODUCT_ID), Ok(u(i.product_id.into())));
    assert_eq!(r(bi::attr::HARDWARE_VERSION), Ok(u(1)));
    assert_eq!(r(bi::attr::HARDWARE_VERSION_STRING), Ok(s("1")));
    assert_eq!(r(bi::attr::SOFTWARE_VERSION), Ok(u(7)));
    assert_eq!(r(bi::attr::SOFTWARE_VERSION_STRING), Ok(s("0.7")));
    assert_eq!(r(bi::attr::MANUFACTURING_DATE), Ok(s("20261218")));
    assert_eq!(
        r(bi::attr::PRODUCT_URL),
        Ok(s("https://example.com/bridge"))
    );
    assert_eq!(r(bi::attr::SERIAL_NUMBER), Ok(s("SN-0001")));
    assert_eq!(r(bi::attr::SPECIFICATION_VERSION), Ok(u(0x0106_0100)));
    assert_eq!(r(bi::attr::MAX_PATHS_PER_INVOKE), Ok(u(1)));
    assert_eq!(r(bi::attr::CONFIGURATION_VERSION), Ok(u(1)));
    // Absent optional attributes.
    for a in [
        bi::attr::PART_NUMBER,
        bi::attr::PRODUCT_LABEL,
        bi::attr::REACHABLE,
    ] {
        assert_eq!(r(a), Err(Status::UNSUPPORTED_ATTRIBUTE), "{a:#x}");
    }
    let m = r(bi::attr::CAPABILITY_MINIMA).unwrap();
    for (t, v) in [(0, 3), (1, 3), (2, 1), (3, 1), (4, 9), (5, 3)] {
        assert_eq!(field(&m, t), Some(&u(v)), "{t}");
    }
    let mut c = core_with(None, Instant::now());
    c.info.part_number = Some("BR-1".into());
    c.info.product_label = Some("Bridge One".into());
    let mut fx = Fx::from_core(c);
    assert_eq!(fx.read(&p, bi::ID, bi::attr::PART_NUMBER), Ok(s("BR-1")));
    assert_eq!(
        fx.read(&p, bi::ID, bi::attr::PRODUCT_LABEL),
        Ok(s("Bridge One"))
    );
}

// req: CORE-11.1.4.4-002, CORE-11.1.4.4-004
#[test]
fn capability_minima_below_the_spec_minimum_are_refused() {
    use weft_node::clusters::basic_information::CapabilityMinima;
    let ok = CapabilityMinima {
        case_sessions_per_fabric: 3,
        subscriptions_per_fabric: 3,
        simultaneous_invocations: 1,
        simultaneous_writes: 1,
        read_paths: 9,
        subscribe_paths: 3,
    };
    assert!(ok.validate().is_ok());
    for bad in [
        CapabilityMinima {
            case_sessions_per_fabric: 2,
            ..ok
        },
        CapabilityMinima {
            subscriptions_per_fabric: 2,
            ..ok
        },
    ] {
        assert!(bad.validate().is_err());
    }
}

// req: CORE-11.1.4.3-001, CORE-11.1.4.3-002, CORE-11.1.5.21-001
#[test]
fn product_appearance() {
    let mut c = core_with(None, Instant::now());
    c.info.product_appearance = Some(weft_node::ProductAppearance {
        finish: 2,
        primary_color: None,
    });
    let mut fx = Fx::from_core(c);
    let a = fx.read(&pase_peer(1, 0), bi::ID, bi::attr::PRODUCT_APPEARANCE);
    let a = a.unwrap();
    assert_eq!(field(&a, 0), Some(&u(2)));
    assert_eq!(field(&a, 1), Some(&Value::Null));
}

// req: CORE-11.1.5.6-001, CORE-11.1.5.7-001, CORE-11.1.5.7-003, CORE-11.1.5.7-004, CORE-11.1.5.7-005, CORE-11.1.5.17-001
#[test]
fn writable_basic_information() {
    let mut fx = Fx::new();
    let f = commission(&mut fx);
    let c = case_peer(2, ADMIN, f);
    // Location starts region-agnostic.
    assert_eq!(fx.read(&c, bi::ID, bi::attr::LOCATION), Ok(s("XX")));
    assert_eq!(
        fx.write(&c, bi::ID, bi::attr::NODE_LABEL, s("hall")),
        Status::SUCCESS
    );
    assert_eq!(fx.read(&c, bi::ID, bi::attr::NODE_LABEL), Ok(s("hall")));
    assert_eq!(
        fx.write(&c, bi::ID, bi::attr::NODE_LABEL, s(&"x".repeat(33))),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        fx.write(&c, bi::ID, bi::attr::LOCATION, s("gb")),
        Status::SUCCESS
    );
    assert_eq!(fx.read(&c, bi::ID, bi::attr::LOCATION), Ok(s("gb")));
    for bad in ["G", "GBR"] {
        assert_eq!(
            fx.write(&c, bi::ID, bi::attr::LOCATION, s(bad)),
            Status::CONSTRAINT_ERROR
        );
    }
    assert_eq!(
        fx.write(
            &c,
            bi::ID,
            bi::attr::LOCAL_CONFIG_DISABLED,
            Value::Bool(true)
        ),
        Status::SUCCESS
    );
    assert!(fx.core().local_config_disabled);
}

// req: CORE-11.1.5.19-001, CORE-11.1.5.19-002, CORE-11.1.5.19-004, CORE-11.1.5.19-006
#[test]
fn unique_id_is_random_and_not_the_serial() {
    let mut fx = Fx::new();
    let a = fx
        .read(&pase_peer(1, 0), bi::ID, bi::attr::UNIQUE_ID)
        .unwrap();
    let Value::Utf8(a) = a else { panic!() };
    assert!(!a.is_empty() && a.len() <= 32);
    assert_ne!(a, "SN-0001");
    let b = Fx::new().core().unique_id.clone();
    assert_ne!(a, b);
}

// req: CORE-11.1.6.3-003, CORE-11.1.6.3-004, CORE-11.1.6.3-002
#[test]
fn remove_fabric_emits_leave_first() {
    let mut fx = Fx::new();
    let f = commission(&mut fx);
    let c = case_peer(2, ADMIN, f);
    let r = fx.invoke(
        &c,
        oc::ID,
        oc::cmd::REMOVE_FABRIC,
        fields(&[(0, u(f.into()))]),
    );
    let (id, x) = response(&r).unwrap();
    assert_eq!(id, oc::cmd::NOC_RESPONSE);
    assert_eq!(field(&x, 0), Some(&u(0)));
    assert_eq!(field(&x, 1), Some(&u(f.into())));
    let ev =
        fx.n.events
            .records()
            .filter(|e| (e.endpoint, e.cluster, e.event) == (0, bi::ID, bi::event::LEAVE))
            .last()
            .expect("a Leave event");
    assert_eq!(field(&ev.data, 0), Some(&u(f.into())));
    // Leave is not fabric-sensitive (11.1.6).
    assert_eq!(ev.fabric, None);
}

// req: CORE-11.1.6.1-001, CORE-11.1.6.1-003, CORE-11.1.6.1-004
#[test]
fn start_up_data() {
    let d = bi::start_up_data(7);
    assert_eq!(field(&d, 0), Some(&u(7)));
}

// req: CORE-11.10.6.2-001, CORE-11.10.5.4-001, CORE-11.10.5.4-004, CORE-11.10.5.4-005, CORE-11.10.6.4-001, CORE-11.10.6.5-001
#[test]
fn general_commissioning_attributes() {
    let mut fx = Fx::new();
    let p = pase_peer(1, 0);
    let i = fx
        .read(&p, gc::ID, gc::attr::BASIC_COMMISSIONING_INFO)
        .unwrap();
    assert_eq!(field(&i, 0), Some(&u(60)));
    assert_eq!(field(&i, 1), Some(&u(900)));
    assert_eq!(fx.read(&p, gc::ID, gc::attr::LOCATION_CAPABILITY), Ok(u(2)));
    assert_eq!(fx.read(&p, gc::ID, gc::attr::REGULATORY_CONFIG), Ok(u(2)));
    assert_eq!(
        fx.read(&p, gc::ID, gc::attr::SUPPORTS_CONCURRENT_CONNECTION),
        Ok(Value::Bool(true))
    );
    // Ethernet only: IndoorOutdoor, and a cumulative limit not below the
    // expiry length.
    let mut c = commissioning();
    c.location_capability = 0;
    assert!(c.validate().is_err());
    let mut c = commissioning();
    c.max_cumulative_failsafe = 59;
    assert!(c.validate().is_err());
}

// req: CORE-11.10.6.10-001, CORE-5.7.4.2.1-012, CORE-5.7.4.2.1-014
#[test]
fn terms_update_deadline() {
    let mut fx = Fx::with(Some(Terms::new(1, 1)));
    let p = pase_peer(1, 0);
    assert_eq!(
        fx.read(&p, gc::ID, gc::attr::TC_UPDATE_DEADLINE),
        Ok(Value::Null)
    );
    {
        let mut c = fx.core();
        let t = c.terms.as_mut().unwrap();
        t.accepted_version = 1;
        t.acknowledgements = 1;
        t.update(2, 1);
        t.update_deadline = Some(5000);
    }
    assert_eq!(
        fx.read(&p, gc::ID, gc::attr::TC_UPDATE_DEADLINE),
        Ok(u(5000))
    );
    let c = fx.core();
    assert!(!c.terms_limit(4999));
    assert!(c.terms_limit(5000));
    drop(c);
    assert_eq!(fx.core().set_tc_acknowledgements(2, 1), E::Ok);
    assert!(!fx.core().terms_limit(6000));
}

// req: CORE-11.10.7.2-001, CORE-11.10.7.3-001, CORE-11.10.7.4-002, CORE-11.10.7.5-001, CORE-11.10.7.6-001, CORE-11.10.7.7-001, CORE-11.10.7.9-001, CORE-5.5-028, CORE-11.1.5.7-002
#[test]
fn general_commissioning_commands_through_the_engine() {
    let mut fx = Fx::with(Some(Terms::new(1, 1)));
    fx.core().open_initial_window();
    fx.core().pase_established();
    let p = pase_peer(1, 0);
    let r = fx.invoke(
        &p,
        gc::ID,
        gc::cmd::ARM_FAIL_SAFE,
        fields(&[(0, u(100)), (1, u(5))]),
    );
    let (id, f) = response(&r).unwrap();
    assert_eq!(id, gc::cmd::ARM_FAIL_SAFE_RESPONSE);
    assert_eq!(field(&f, 0), Some(&u(0)));
    assert!(matches!(field(&f, 1), Some(Value::Utf8(t)) if t.len() <= 128));
    assert_eq!(fx.read(&p, gc::ID, gc::attr::BREADCRUMB), Ok(u(5)));
    let r = fx.invoke(
        &p,
        gc::ID,
        gc::cmd::SET_REGULATORY_CONFIG,
        fields(&[(0, u(1)), (1, s("GB")), (2, u(6))]),
    );
    let (id, f) = response(&r).unwrap();
    assert_eq!(
        (id, field(&f, 0)),
        (gc::cmd::SET_REGULATORY_CONFIG_RESPONSE, Some(&u(0)))
    );
    assert_eq!(fx.read(&p, gc::ID, gc::attr::BREADCRUMB), Ok(u(6)));
    // Location is set during commissioning.
    assert_eq!(fx.read(&p, bi::ID, bi::attr::LOCATION), Ok(s("GB")));
    // A three-letter country code is a constraint error.
    let r = fx.invoke(
        &p,
        gc::ID,
        gc::cmd::SET_REGULATORY_CONFIG,
        fields(&[(0, u(1)), (1, s("GBR")), (2, u(6))]),
    );
    assert_eq!(status(&r).status, Status::CONSTRAINT_ERROR);
    let r = fx.invoke(
        &p,
        gc::ID,
        gc::cmd::SET_TC_ACKNOWLEDGEMENTS,
        fields(&[(0, u(1)), (1, u(1))]),
    );
    let (id, f) = response(&r).unwrap();
    assert_eq!(
        (id, field(&f, 0)),
        (gc::cmd::SET_TC_ACKNOWLEDGEMENTS_RESPONSE, Some(&u(0)))
    );
    // Fabric-scoped, so refused before any fabric exists.
    let r = fx.invoke(&p, gc::ID, gc::cmd::COMMISSIONING_COMPLETE, fields(&[]));
    assert_eq!(status(&r).status, Status::UNSUPPORTED_ACCESS);
    // ExpiryLengthSeconds is a uint16.
    let r = fx.invoke(
        &p,
        gc::ID,
        gc::cmd::ARM_FAIL_SAFE,
        fields(&[(0, u(70_000)), (1, u(0))]),
    );
    assert_eq!(status(&r).status, Status::CONSTRAINT_ERROR);
}

// req: CORE-11.9.5.5-002, CORE-11.9.6.1-001, CORE-11.9.6.1-002, CORE-11.9.6.2-001, CORE-11.9.6.2-005, CORE-11.9.6.2-006, CORE-11.9.6.2-007, CORE-11.9.6.5-001, CORE-11.9.6.5-002, CORE-11.9.6.5-003, CORE-11.9.6.5-004, CORE-11.9.6.5-005, CORE-11.9.6.6-001, CORE-11.9.6.6-002, CORE-11.9.6.7-001, CORE-11.9.6.7-002, CORE-11.9.6.8-001, CORE-11.9.6.8-002, CORE-11.9.6.8-003
#[test]
fn ethernet_network_commissioning() {
    let mut fx = Fx::new();
    let f = commission(&mut fx);
    let c = case_peer(2, ADMIN, f);
    assert_eq!(fx.read(&c, nc::ID, nc::attr::MAX_NETWORKS), Ok(u(1)));
    let n = items(fx.read(&c, nc::ID, nc::attr::NETWORKS).unwrap());
    assert_eq!(n.len(), 1);
    assert_eq!(field(&n[0], 0), Some(&b(b"eth0")));
    assert_eq!(field(&n[0], 1), Some(&Value::Bool(true)));
    fx.core().link_up = false;
    let n = items(fx.read(&c, nc::ID, nc::attr::NETWORKS).unwrap());
    assert_eq!(field(&n[0], 1), Some(&Value::Bool(false)));
    assert_eq!(
        fx.read(&c, nc::ID, nc::attr::INTERFACE_ENABLED),
        Ok(Value::Bool(true))
    );
    assert_eq!(
        fx.write(&c, nc::ID, nc::attr::INTERFACE_ENABLED, Value::Bool(false)),
        Status::INVALID_ACTION
    );
    fx.core().link_up = true;
    assert_eq!(
        fx.read(&c, nc::ID, nc::attr::INTERFACE_ENABLED),
        Ok(Value::Bool(true))
    );
    for a in [
        nc::attr::LAST_NETWORKING_STATUS,
        nc::attr::LAST_NETWORK_ID,
        nc::attr::LAST_CONNECT_ERROR_VALUE,
    ] {
        assert_eq!(fx.read(&c, nc::ID, a), Ok(Value::Null));
    }
    // No commands to add, update or remove networks.
    let r = fx.invoke(&c, nc::ID, 0x06, fields(&[]));
    assert_eq!(status(&r).status, Status::UNSUPPORTED_COMMAND);
}

// req: CORE-11.18.5.1-001, CORE-11.18.5.1-004, CORE-11.18.5.2-001, CORE-11.18.5.2-003, CORE-11.18.5.3-001, CORE-11.18.5.4-001, CORE-11.18.5.4-002, CORE-11.18.5.5-001, CORE-11.18.5.6-001, CORE-11.18.4.4-003, CORE-11.18.4.4-004, CORE-11.18.4.4-005, CORE-6.4.5.3-001
#[test]
fn operational_credentials_attributes() {
    let mut fx = Fx::new();
    let p = pase_peer(1, 0);
    assert!(
        items(
            fx.read(&p, oc::ID, oc::attr::TRUSTED_ROOT_CERTIFICATES)
                .unwrap()
        )
        .is_empty()
    );
    assert_eq!(
        fx.read(&p, oc::ID, oc::attr::CURRENT_FABRIC_INDEX),
        Ok(u(0))
    );
    let f = commission(&mut fx);
    let c = case_peer(2, ADMIN, f);
    assert_eq!(fx.read(&c, oc::ID, oc::attr::SUPPORTED_FABRICS), Ok(u(5)));
    assert_eq!(
        fx.read(&c, oc::ID, oc::attr::COMMISSIONED_FABRICS),
        Ok(u(1))
    );
    assert_eq!(
        fx.read(&c, oc::ID, oc::attr::CURRENT_FABRIC_INDEX),
        Ok(u(f.into()))
    );
    let nocs = items(fx.read(&c, oc::ID, oc::attr::NOCS).unwrap());
    let fabrics = items(fx.read(&c, oc::ID, oc::attr::FABRICS).unwrap());
    assert_eq!((nocs.len(), fabrics.len()), (1, 1));
    let fb = fx.core().fabrics.get(f).unwrap().clone();
    assert_eq!(field(&nocs[0], 1), Some(&b(&fb.noc)));
    assert_eq!(field(&nocs[0], 2), Some(&b(&icac())));
    assert_eq!(field(&fabrics[0], 1), Some(&b(&fb.root_public_key)));
    assert_eq!(field(&fabrics[0], 2), Some(&u(0xFFF1)));
    assert_eq!(field(&fabrics[0], 3), Some(&u(FABRIC_ID)));
    assert_eq!(field(&fabrics[0], 4), Some(&u(NODE)));
    assert_eq!(
        items(
            fx.read(&c, oc::ID, oc::attr::TRUSTED_ROOT_CERTIFICATES)
                .unwrap()
        ),
        vec![b(&rcac())]
    );
    // Without an ICAC the field is null.
    fx.core().fabrics.get_mut(f).unwrap().icac = None;
    let nocs = items(fx.read(&c, oc::ID, oc::attr::NOCS).unwrap());
    assert_eq!(field(&nocs[0], 2), Some(&Value::Null));
}

// req: CORE-11.18.6.8-005, CORE-11.18.6.8-006, CORE-11.18.6.10-002, CORE-11.18.6.2-001
#[test]
fn operational_credentials_fields_through_the_engine() {
    let mut fx = Fx::new();
    fx.core().open_initial_window();
    fx.core().pase_established();
    let p = pase_peer(1, 0);
    let r = fx.invoke(
        &p,
        oc::ID,
        oc::cmd::ATTESTATION_REQUEST,
        fields(&[(0, b(&[5; 32]))]),
    );
    let (id, f) = response(&r).unwrap();
    assert_eq!(id, oc::cmd::ATTESTATION_RESPONSE);
    assert!(matches!(field(&f, 1), Some(Value::Bytes(s)) if s.len() == 64));
    let r = fx.invoke(
        &p,
        oc::ID,
        oc::cmd::CSR_REQUEST,
        fields(&[(0, b(&[9; 32]))]),
    );
    let (_, f) = response(&r).unwrap();
    let Some(Value::Bytes(el)) = field(&f, 0) else {
        panic!()
    };
    let noc = issue_noc(&csr_key(el), NODE, &mut fx.drbg);
    let r = fx.invoke(
        &p,
        oc::ID,
        oc::cmd::ADD_TRUSTED_ROOT_CERTIFICATE,
        fields(&[(0, b(&rcac()))]),
    );
    assert_eq!(status(&r), StatusIB::SUCCESS);
    let add = |ipk: &[u8], noc: &[u8]| {
        fields(&[
            (0, b(noc)),
            (1, b(&icac())),
            (2, b(ipk)),
            (3, u(ADMIN)),
            (4, u(0xFFF1)),
        ])
    };
    for ipk in [&[7u8; 15][..], &[7; 17]] {
        let r = fx.invoke(&p, oc::ID, oc::cmd::ADD_NOC, add(ipk, &noc));
        assert_eq!(status(&r).status, Status::CONSTRAINT_ERROR);
    }
    let r = fx.invoke(&p, oc::ID, oc::cmd::ADD_NOC, add(&IPK, &[0; 401]));
    assert_eq!(status(&r).status, Status::CONSTRAINT_ERROR);
    // An error NOCResponse has no FabricIndex.
    let r = fx.invoke(
        &p,
        oc::ID,
        oc::cmd::ADD_NOC,
        add(&IPK, &noc[..noc.len() - 1]),
    );
    let (id, f) = response(&r).unwrap();
    assert_eq!(id, oc::cmd::NOC_RESPONSE);
    assert_eq!(
        field(&f, 0),
        Some(&u(weft_node::NocStatus::InvalidNoc as u64))
    );
    assert_eq!(field(&f, 1), None);
}

// req: CORE-11.19.7.2-003, CORE-11.19.7.3-004, CORE-12.5-002, CORE-5.6.2-002
#[test]
fn administrator_commissioning_through_the_engine() {
    let mut fx = Fx::new();
    let f = commission(&mut fx);
    let c = case_peer(2, ADMIN, f);
    assert_eq!(fx.read(&c, ac::ID, ac::attr::WINDOW_STATUS), Ok(u(0)));
    assert_eq!(
        fx.read(&c, ac::ID, ac::attr::ADMIN_FABRIC_INDEX),
        Ok(Value::Null)
    );
    assert_eq!(
        fx.read(&c, ac::ID, ac::attr::ADMIN_VENDOR_ID),
        Ok(Value::Null)
    );
    // Timed invoke required.
    let open = fields(&[(0, u(180))]);
    let r = fx.invoke(
        &c,
        ac::ID,
        ac::cmd::OPEN_BASIC_COMMISSIONING_WINDOW,
        open.clone(),
    );
    assert_eq!(status(&r).status, Status::NEEDS_TIMED_INTERACTION);
    let r = fx.invoke_timed(
        &c,
        ac::ID,
        ac::cmd::OPEN_BASIC_COMMISSIONING_WINDOW,
        open,
        true,
    );
    assert_eq!(status(&r), StatusIB::SUCCESS);
    assert_eq!(fx.read(&c, ac::ID, ac::attr::WINDOW_STATUS), Ok(u(2)));
    assert_eq!(
        fx.read(&c, ac::ID, ac::attr::ADMIN_FABRIC_INDEX),
        Ok(u(f.into()))
    );
    assert_eq!(
        fx.read(&c, ac::ID, ac::attr::ADMIN_VENDOR_ID),
        Ok(u(0xFFF1))
    );
    // Opening a window is for CASE only.
    fx.core().close_window();
    let r = fx.invoke_timed(
        &pase_peer(3, f),
        ac::ID,
        ac::cmd::OPEN_BASIC_COMMISSIONING_WINDOW,
        fields(&[(0, u(180))]),
        true,
    );
    assert_eq!(status(&r).status, Status::UNSUPPORTED_ACCESS);
    let r = fx.invoke_timed(
        &c,
        ac::ID,
        ac::cmd::OPEN_BASIC_COMMISSIONING_WINDOW,
        fields(&[(0, u(180))]),
        true,
    );
    assert_eq!(status(&r), StatusIB::SUCCESS);
    let r = fx.invoke_timed(&c, ac::ID, ac::cmd::REVOKE_COMMISSIONING, fields(&[]), true);
    assert_eq!(status(&r), StatusIB::SUCCESS);
    assert_eq!(fx.read(&c, ac::ID, ac::attr::WINDOW_STATUS), Ok(u(0)));
    let r = fx.invoke_timed(&c, ac::ID, ac::cmd::REVOKE_COMMISSIONING, fields(&[]), true);
    assert_eq!(
        status(&r),
        StatusIB::cluster(weft_node::core::admin_status::WINDOW_NOT_OPEN)
    );
}

// req: CORE-5.1.7-006, CORE-5.1.7-009, CORE-5.1.7-010, CORE-6.4.11-001, CORE-6.4.11-002, CORE-6.4.11-003
#[test]
fn no_secret_is_readable() {
    let mut fx = Fx::new();
    let f = commission(&mut fx);
    let c = case_peer(2, ADMIN, f);
    let req = ReadRequest {
        attribute_requests: vec![AttributePath::default()],
        fabric_filtered: false,
        ..Default::default()
    };
    fx.send(9, &c, &req);
    let mut all = Vec::new();
    for m in fx.net.sent.drain(..) {
        all.extend(m.payload);
    }
    let key = fx.core().fabrics.get(f).unwrap().key.private_bytes();
    let dac = attestation().dac_key.private_bytes();
    let w0 = commissioning().verifier.to_bytes();
    for secret in [
        &key[..],
        &dac[..],
        &w0[..32],
        &IPK[..],
        &PASSCODE.to_le_bytes()[..],
    ] {
        assert!(!all.windows(secret.len()).any(|w| w == secret));
    }
    assert!(!String::from_utf8_lossy(&all).contains(&PASSCODE.to_string()));
}

// req: CORE-3.5.6.1-001, CORE-3.5.6.1-003, CORE-3.5.6.1-004, CORE-3.5.6.1-005
#[test]
fn last_known_good_time() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    assert_eq!(c.last_known_good, info().build_time);
    commissioned(&mut c, &mut d);
    // The latest notBefore of the chain, which is after the build time.
    let nb = c.fabrics.iter().map(|f| f.not_before()).max().unwrap();
    assert!(nb > info().build_time);
    assert_eq!(c.last_known_good, nb);
    // Never moved back, and stored.
    let mut again = core_with(None, Instant::now());
    again.restore(&c.snapshot()).unwrap();
    assert_eq!(again.last_known_good, nb);
    again.info.build_time = nb + 10;
    assert!(again.last_known_good >= nb);
}

// req: CORE-11.18.6.5-008, CORE-6.4.6.1-004, CORE-6.4.6.1-005
#[test]
fn a_colliding_operational_key_fails_the_csr() {
    use weft_crypto::Drbg;
    use weft_node::core::Refused;
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    c.open_initial_window();
    c.pase_established();
    *c.drbg() = Drbg::instantiate(&[1; 32], &[2; 16], b"");
    let x = pase(1, 0);
    let (el, _) = c.csr_request(&x, &[1; 32], false).unwrap();
    c.add_trusted_root(&rcac()).unwrap();
    let noc = issue_noc(&csr_key(&el), NODE, &mut d);
    c.add_noc(&x, &noc, Some(&icac()), IPK, ADMIN, 0xFFF1)
        .unwrap();
    assert_eq!(c.commissioning_complete(&case(2, 1)), E::Ok);
    assert_eq!(c.arm_fail_safe(&case(2, 1), 60, 0), E::Ok);
    // The same DRBG state gives the same key pair.
    *c.drbg() = Drbg::instantiate(&[1; 32], &[2; 16], b"");
    assert_eq!(
        c.csr_request(&case(2, 1), &[1; 32], true),
        Err(Refused::Failure)
    );
}

// req: CORE-2.5.3-004
#[test]
fn product_id_zero_is_refused() {
    let mut i = info();
    i.product_id = 0;
    assert!(i.validate().is_err());
}
