//! The node runtime end to end: commissioners talk to it in datagrams over
//! an in-memory network, through discovery, PASE, the commissioning
//! clusters, CASE and the store.

mod support;

use std::time::Duration;

use support::wire::*;
use support::*;
use weft_cert::attestation::verify_dac_chain;
use weft_crypto::{PublicKey, Signature};
use weft_dnssd::matter::{CommissioningMode, operational_instance_name};
use weft_im::ib::EventReport;
use weft_im::*;
use weft_message::Establishment;
use weft_node::clusters::{
    administrator_commissioning as ac, basic_information as bi, general_commissioning as gc,
    network_commissioning as nc, operational_credentials as oc,
};
use weft_onboarding::CommissioningFlow;
use weft_session::SessionEvent;
use weft_tlv::Value;

const FEATURE_MAP: u32 = 0xFFFC;

/// The Operational instance name of `node_id` on the example fabric.
fn cfid_instance(node_id: u64) -> String {
    let root = weft_cert::MatterCert::decode(&rcac()).unwrap();
    let cfid = weft_session::fabric::compressed_fabric_id(&root.public_key, FABRIC_ID);
    operational_instance_name(u64::from_be_bytes(cfid), node_id)
}

// req: CORE-5.5-001, CORE-5.5-005, CORE-5.5-019, CORE-5.5-023, CORE-5.5-025, CORE-5.5-026, CORE-5.5-029, CORE-5.5-034, CORE-5.5-035, CORE-5.5-036, CORE-5.5-039, CORE-5.5-040, CORE-5.5-045, CORE-5.5-057, CORE-5.5-059, CORE-11.18.6.8-025, CORE-5.7.1-002
#[test]
fn a_commissioner_commissions_the_node_end_to_end() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    // Initial phase, steps 1 and 2: a factory-new Standard Flow device
    // announces at power-on, and the commissioner finds it by its
    // discriminator.
    let (svc, txt) = w.commissionable().expect("announced at power-on");
    assert_eq!(txt.discriminator, Some(3840));
    assert_eq!(txt.mode, CommissioningMode::Basic);
    assert!(svc.subtypes.contains(&"_L3840".to_string()));
    // Steps 3 to 5: the commissioning channel, keys from PASE, with the
    // first commissioner that asks.
    let p = w.pase(a, PASSCODE).expect("PASE");
    // The fail-safe is armed, and re-armed within 60 seconds to the
    // commissioning timeout (CORE-5.5-025).
    assert!(w.node.core().fail_safe_armed());
    w.advance(Duration::from_secs(5));
    let r = w
        .invoke(
            a,
            p,
            gc::ID,
            gc::cmd::ARM_FAIL_SAFE,
            fields(&[(0, u(300)), (1, u(1))]),
            Some(gc::cmd::ARM_FAIL_SAFE_RESPONSE),
        )
        .unwrap();
    assert_eq!(field(&response(&r).unwrap().1, 0), Some(&u(0)));
    // Ethernet only: no Wi-Fi or Thread feature, so no regulatory setup
    // (CORE-5.5-026), no network to configure (CORE-5.5-039) and no
    // ConnectNetwork, as the node is on the operational network already
    // (CORE-5.5-040).
    let fm = w.read(a, p, nc::ID, FEATURE_MAP).unwrap();
    assert_eq!(fm, u(nc::feature::ETHERNET.into()));
    // Device attestation (CORE-5.5-029): the chain verifies to the PAA,
    // and the signature covers the elements and the session's challenge.
    let r = w
        .invoke(
            a,
            p,
            oc::ID,
            oc::cmd::CERTIFICATE_CHAIN_REQUEST,
            fields(&[(0, u(1))]),
            Some(oc::cmd::CERTIFICATE_CHAIN_RESPONSE),
        )
        .unwrap();
    let Some(Value::Bytes(dac)) = field(&response(&r).unwrap().1, 0).cloned() else {
        panic!()
    };
    let r = w
        .invoke(
            a,
            p,
            oc::ID,
            oc::cmd::CERTIFICATE_CHAIN_REQUEST,
            fields(&[(0, u(2))]),
            Some(oc::cmd::CERTIFICATE_CHAIN_RESPONSE),
        )
        .unwrap();
    let Some(Value::Bytes(pai)) = field(&response(&r).unwrap().1, 0).cloned() else {
        panic!()
    };
    let info = verify_dac_chain(&dac, &pai, &vector("paa.der")).expect("DAC chain");
    let r = w
        .invoke(
            a,
            p,
            oc::ID,
            oc::cmd::ATTESTATION_REQUEST,
            fields(&[(0, b(&[5; 32]))]),
            Some(oc::cmd::ATTESTATION_RESPONSE),
        )
        .unwrap();
    let (_, f) = response(&r).unwrap();
    let (Some(Value::Bytes(el)), Some(Value::Bytes(sig))) = (field(&f, 0), field(&f, 1)) else {
        panic!()
    };
    let challenge = w.admins[a].sm.attestation_challenge(p).unwrap();
    PublicKey::from_sec1(&info.public_key)
        .unwrap()
        .verify(
            &[&el[..], &challenge[..]].concat(),
            &Signature(sig[..].try_into().unwrap()),
        )
        .expect("attestation signature");
    // CSR, NOC and root (CORE-5.5-034, -035, -036).
    let fi = w.add_noc(a, p, NODE);
    let r = w
        .invoke(
            a,
            p,
            oc::ID,
            oc::cmd::UPDATE_FABRIC_LABEL,
            fields(&[(0, Value::Utf8("Home".into()))]),
            Some(oc::cmd::NOC_RESPONSE),
        )
        .unwrap();
    assert_eq!(field(&response(&r).unwrap().1, 0), Some(&u(0)));
    // The new operational identity is discoverable at once
    // (CORE-11.18.6.8-025, CORE-5.5-045).
    assert_eq!(w.operational(), vec![cfid_instance(NODE)]);
    // Setup phase: CASE over the operational network, then
    // CommissioningComplete.
    let mut d = drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).expect("CASE");
    assert_eq!(w.complete(a, c), 0);
    assert_eq!(fi, 1);
    // The fail-safe is disarmed in time (CORE-5.5-001), and the
    // commissioning channel is gone with its keys (CORE-5.5-057,
    // CORE-5.5-059).
    assert!(!w.node.core().fail_safe_armed());
    assert!(
        w.node
            .sessions()
            .sessions()
            .all(|(_, i)| i.establishment != Establishment::Pase)
    );
    assert!(w.admins[a].session_of(Establishment::Pase).is_none());
    assert!(w.commissionable().is_none());
    // The administrator works over CASE.
    assert_eq!(w.read(a, c, bi::ID, bi::attr::VENDOR_ID), Ok(u(0xFFF1)));
}

/// OpenCommissioningWindow fields for `passcode`.
/// A node commissioned by admin 0 as NODE; the CASE session.
fn commissioned() -> (World, weft_message::SessionHandle) {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    (w, c)
}

// req: CORE-5.5-006, CORE-5.5-008
#[test]
fn pase_is_held_off_while_one_is_established() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let b2 = w.admin();
    let p = w.pase(a, PASSCODE).expect("first commissioner");
    // A second commissioner is turned away while the first holds PASE.
    assert!(w.pase(b2, PASSCODE).is_none());
    assert!(
        w.admins[b2]
            .events
            .iter()
            .any(|e| matches!(e, SessionEvent::PaseFailed(_)))
    );
    // The first ends its session with CloseSession: the window is still
    // open, so the node listens again.
    let now = w.now;
    w.admins[a].sm.close_session(p, now);
    w.pump();
    assert!(!w.node.core().fail_safe_armed());
    assert!(w.commissionable().is_some());
    assert!(w.pase(b2, PASSCODE).is_some());
}

// req: CORE-5.5-011
#[test]
fn pase_not_finished_within_60_seconds_ends_with_invalid_parameter() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let b2 = w.admin();
    let now = w.now;
    // PBKDFParamRequest and its response go through, and the
    // acknowledgements; Pake1 never arrives.
    w.drop_opcode = Some(weft_message::status::opcode::PASE_PAKE1);
    w.admins[a]
        .sm
        .start_pase(node_addr(), PASSCODE, None, now)
        .unwrap();
    w.pump();
    w.sniff.clear();
    w.advance(Duration::from_secs(59));
    assert!(status_reports(&w.sniff).is_empty());
    w.advance(Duration::from_secs(2));
    let reports = status_reports(&w.sniff);
    assert!(
        reports
            .iter()
            .any(|r| r.general == weft_message::GeneralCode::FAILURE
                && r.protocol == weft_message::ProtocolId::SECURE_CHANNEL
                && r.code == weft_message::status::secure_channel_code::INVALID_PARAMETER),
        "{reports:?}"
    );
    // The node is no longer locked: another commissioner gets in.
    w.drop_opcode = None;
    assert!(w.pase(b2, PASSCODE).is_some());
}

// req: CORE-5.5.1-014
#[test]
fn a_commissioned_node_takes_pase_only_in_commissioning_mode() {
    let (mut w, c) = commissioned();
    let b2 = w.admin();
    assert!(w.pase(b2, PASSCODE).is_none());
    // The device enters Commissioning Mode.
    let r = w
        .invoke_timed(
            0,
            c,
            ac::ID,
            ac::cmd::OPEN_BASIC_COMMISSIONING_WINDOW,
            fields(&[(0, u(180))]),
        )
        .unwrap();
    assert_eq!(status(&r), StatusIB::SUCCESS);
    assert!(w.pase(b2, PASSCODE).is_some());
}

// req: CORE-5.5.1-014, CORE-13.4-001
#[test]
fn a_factory_reset_node_takes_pase_again() {
    let (mut w, _) = commissioned();
    let now = w.now;
    w.node.factory_reset(now).unwrap();
    assert!(w.node.core().fabrics.is_empty());
    assert!(w.operational().is_empty());
    // At its next power-on the device is factory-new again.
    let mut w = w.restart();
    let a = w.admin();
    assert!(w.commissionable().is_some());
    assert!(w.pase(a, PASSCODE).is_some());
}

// req: CORE-5.5.1-007
#[test]
fn a_failure_before_step_15_starts_again_from_discovery() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let p = w.pase(a, PASSCODE).unwrap();
    let r = w
        .invoke(
            a,
            p,
            gc::ID,
            gc::cmd::ARM_FAIL_SAFE,
            fields(&[(0, u(120)), (1, u(1))]),
            Some(gc::cmd::ARM_FAIL_SAFE_RESPONSE),
        )
        .unwrap();
    assert_eq!(field(&response(&r).unwrap().1, 0), Some(&u(0)));
    // AddNOC with a NOC for no CSR fails (step 13).
    let r = w
        .invoke(
            a,
            p,
            oc::ID,
            oc::cmd::ADD_TRUSTED_ROOT_CERTIFICATE,
            fields(&[(0, b(&rcac()))]),
            None,
        )
        .unwrap();
    assert_eq!(status(&r), StatusIB::SUCCESS);
    let mut d = drbg();
    let stray = weft_crypto::KeyPair::generate(&mut d);
    let noc = issue_noc(&stray.public_key().to_uncompressed(), NODE, &mut d);
    let r = w
        .invoke(
            a,
            p,
            oc::ID,
            oc::cmd::ADD_NOC,
            fields(&[
                (0, b(&noc)),
                (1, b(&icac())),
                (2, b(&IPK)),
                (3, u(ADMIN)),
                (4, u(0xFFF1)),
            ]),
            Some(oc::cmd::NOC_RESPONSE),
        )
        .unwrap();
    assert_ne!(field(&response(&r).unwrap().1, 0), Some(&u(0)));
    // Back to step 2: the commissioner expires the fail-safe, which ends
    // the PASE session, and starts over from discovery.
    let r = w
        .invoke(
            a,
            p,
            gc::ID,
            gc::cmd::ARM_FAIL_SAFE,
            fields(&[(0, u(0)), (1, u(0))]),
            Some(gc::cmd::ARM_FAIL_SAFE_RESPONSE),
        )
        .unwrap();
    assert_eq!(field(&response(&r).unwrap().1, 0), Some(&u(0)));
    w.pump();
    assert!(w.admins[a].session_of(Establishment::Pase).is_none());
    assert!(w.node.core().trusted_roots().is_empty());
    let (_, txt) = w.commissionable().expect("still announced");
    assert_eq!(txt.discriminator, Some(3840));
    let (f, _) = w.commission(a, NODE);
    assert_eq!(f, 1);
}

// req: CORE-5.5.1-008, CORE-5.5.1-009
#[test]
fn a_failure_after_step_15_goes_on_over_the_same_pase_keys() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let p = w.pase(a, PASSCODE).unwrap();
    w.add_noc(a, p, NODE);
    let mut d = drbg();
    w.admins[a].join_fabric(&mut d);
    // The first CASE attempt (setup phase step 1) fails: wrong node.
    assert!(w.case(a, NODE + 1).is_none());
    // Back to step 15 over the same PASE session: its keys still work,
    // and nothing before step 15 is repeated.
    assert_eq!(w.admins[a].session_of(Establishment::Pase), Some(p));
    assert_eq!(w.read(a, p, gc::ID, gc::attr::BREADCRUMB), Ok(u(1)));
    assert_eq!(w.node.core().fabrics.len(), 1);
    let c = w.case(a, NODE).expect("CASE");
    assert_eq!(w.complete(a, c), 0);
}

// req: CORE-5.6.3-004, CORE-11.19.8.1-016, CORE-11.19.8.1-021
#[test]
fn open_commissioning_window_advertises_its_discriminator_for_its_timeout() {
    let (mut w, c) = commissioned();
    assert!(w.commissionable().is_none());
    let r = w
        .invoke_timed(
            0,
            c,
            ac::ID,
            ac::cmd::OPEN_COMMISSIONING_WINDOW,
            ocw_fields(180, 34567890, 1234),
        )
        .unwrap();
    assert_eq!(status(&r), StatusIB::SUCCESS);
    let (svc, txt) = w.commissionable().expect("advertising");
    assert_eq!(txt.discriminator, Some(1234));
    assert_eq!(txt.mode, CommissioningMode::Enhanced);
    assert!(svc.subtypes.contains(&"_L1234".to_string()));
    assert!(svc.subtypes.contains(&"_CM".to_string()));
    w.advance(Duration::from_secs(179));
    assert!(w.commissionable().is_some());
    w.advance(Duration::from_secs(2));
    assert!(w.commissionable().is_none());
}

// req: CORE-11.19.8.2-008
#[test]
fn open_basic_commissioning_window_advertises_for_its_timeout() {
    let (mut w, c) = commissioned();
    let r = w
        .invoke_timed(
            0,
            c,
            ac::ID,
            ac::cmd::OPEN_BASIC_COMMISSIONING_WINDOW,
            fields(&[(0, u(200))]),
        )
        .unwrap();
    assert_eq!(status(&r), StatusIB::SUCCESS);
    let (_, txt) = w.commissionable().expect("advertising");
    assert_eq!(txt.discriminator, Some(3840));
    assert_eq!(txt.mode, CommissioningMode::Basic);
    w.advance(Duration::from_secs(199));
    assert!(w.commissionable().is_some());
    w.advance(Duration::from_secs(2));
    assert!(w.commissionable().is_none());
}

// req: CORE-11.19.8.3-008
#[test]
fn revoke_commissioning_stops_the_advertising() {
    let (mut w, c) = commissioned();
    let r = w
        .invoke_timed(
            0,
            c,
            ac::ID,
            ac::cmd::OPEN_COMMISSIONING_WINDOW,
            ocw_fields(600, 34567890, 1234),
        )
        .unwrap();
    assert_eq!(status(&r), StatusIB::SUCCESS);
    assert!(w.commissionable().is_some());
    let r = w
        .invoke_timed(0, c, ac::ID, ac::cmd::REVOKE_COMMISSIONING, fields(&[]))
        .unwrap();
    assert_eq!(status(&r), StatusIB::SUCCESS);
    assert!(w.commissionable().is_none());
    let b2 = w.admin();
    assert!(w.pase(b2, 34567890).is_none());
}

// req: CORE-11.19.8.1-011
#[test]
fn a_commissioning_session_outlives_the_window_timeout() {
    let (mut w, c) = commissioned();
    let r = w
        .invoke_timed(
            0,
            c,
            ac::ID,
            ac::cmd::OPEN_COMMISSIONING_WINDOW,
            ocw_fields(180, 34567890, 1234),
        )
        .unwrap();
    assert_eq!(status(&r), StatusIB::SUCCESS);
    let b2 = w.admin();
    let p = w.pase(b2, 34567890).expect("PASE in the window");
    let r = w
        .invoke(
            b2,
            p,
            gc::ID,
            gc::cmd::ARM_FAIL_SAFE,
            fields(&[(0, u(600)), (1, u(7))]),
            Some(gc::cmd::ARM_FAIL_SAFE_RESPONSE),
        )
        .unwrap();
    assert_eq!(field(&response(&r).unwrap().1, 0), Some(&u(0)));
    w.advance(Duration::from_secs(200));
    // The window is over: no announcement, no new sessions.
    assert!(w.commissionable().is_none());
    let c3 = w.admin();
    assert!(w.pase(c3, 34567890).is_none());
    // The commissioning session goes on.
    assert_eq!(w.read(b2, p, gc::ID, gc::attr::BREADCRUMB), Ok(u(7)));
    let root = OtherRoot::new(&mut w.drbg);
    let f = w.add_noc_other(b2, p, &root, NODE + 5);
    assert_eq!(f, 2);
}

// req: CORE-12.5-003
#[test]
fn existing_fabrics_keep_working_while_a_window_is_open() {
    let (mut w, c) = commissioned();
    let before = w.operational();
    let r = w
        .invoke_timed(
            0,
            c,
            ac::ID,
            ac::cmd::OPEN_COMMISSIONING_WINDOW,
            ocw_fields(300, 34567890, 1234),
        )
        .unwrap();
    assert_eq!(status(&r), StatusIB::SUCCESS);
    // Its operational identity and sessions stay as they were.
    assert_eq!(w.operational(), before);
    assert_eq!(w.read(0, c, bi::ID, bi::attr::VENDOR_ID), Ok(u(0xFFF1)));
    // A second administrator joins through the window.
    let b2 = w.admin();
    let p = w.pase(b2, 34567890).unwrap();
    assert_eq!(w.read(0, c, bi::ID, bi::attr::VENDOR_ID), Ok(u(0xFFF1)));
    let root = OtherRoot::new(&mut w.drbg);
    let f = w.add_noc_other(b2, p, &root, NODE + 1);
    assert_eq!(f, 2);
    assert_eq!(w.operational().len(), 2);
    assert_eq!(w.read(0, c, bi::ID, bi::attr::PRODUCT_ID), Ok(u(0x8000)));
}

/// Arms the fail-safe and runs CSRRequest and UpdateNOC on session `c`
/// for a NOC naming `node_id`.
fn update_noc(w: &mut World, c: weft_message::SessionHandle, node_id: u64) {
    let r = w
        .invoke(
            0,
            c,
            gc::ID,
            gc::cmd::ARM_FAIL_SAFE,
            fields(&[(0, u(60)), (1, u(0))]),
            Some(gc::cmd::ARM_FAIL_SAFE_RESPONSE),
        )
        .unwrap();
    assert_eq!(field(&response(&r).unwrap().1, 0), Some(&u(0)));
    let r = w
        .invoke(
            0,
            c,
            oc::ID,
            oc::cmd::CSR_REQUEST,
            fields(&[(0, b(&[3; 32])), (1, Value::Bool(true))]),
            Some(oc::cmd::CSR_RESPONSE),
        )
        .unwrap();
    let (_, f) = response(&r).unwrap();
    let Some(Value::Bytes(el)) = field(&f, 0) else {
        panic!()
    };
    let key = csr_key(el);
    let noc = issue_noc(&key, node_id, &mut w.drbg);
    let r = w
        .invoke(
            0,
            c,
            oc::ID,
            oc::cmd::UPDATE_NOC,
            fields(&[(0, b(&noc)), (1, b(&icac()))]),
            Some(oc::cmd::NOC_RESPONSE),
        )
        .unwrap();
    assert_eq!(field(&response(&r).unwrap().1, 0), Some(&u(0)));
}

// req: CORE-11.18.6.9-013
#[test]
fn update_noc_moves_the_operational_identity_at_once() {
    let (mut w, c) = commissioned();
    assert_eq!(w.operational(), vec![cfid_instance(NODE)]);
    update_noc(&mut w, c, NODE + 9);
    assert_eq!(w.operational(), vec![cfid_instance(NODE + 9)]);
}

/// The CASE opcodes the node sent since `sniff` was cleared.
fn sigma2_opcodes(w: &World) -> Vec<u8> {
    w.sniff
        .iter()
        .filter_map(|d| unsecured_opcode(d))
        .filter(|&o| o == 0x31 || o == 0x33)
        .collect()
}

// A resumed session carries traffic, and UpdateNOC revokes the
// resumption state of the prior identity, so the next CASE runs in full
// and is usable at once.
// req: CORE-11.18.6.9-014, CORE-4.14.2.6-016, CORE-4.14.2.3-105
#[test]
fn case_after_update_noc_runs_in_full() {
    let (mut w, _) = commissioned();
    w.sniff.clear();
    let c = w.case(0, NODE).expect("resumed CASE");
    assert_eq!(sigma2_opcodes(&w), vec![0x33]);
    assert_eq!(w.read(0, c, bi::ID, bi::attr::VENDOR_ID), Ok(u(0xFFF1)));
    update_noc(&mut w, c, NODE);
    w.sniff.clear();
    let c = w.case(0, NODE).expect("CASE after UpdateNOC");
    assert_eq!(sigma2_opcodes(&w), vec![0x31]);
    assert_eq!(w.read(0, c, bi::ID, bi::attr::VENDOR_ID), Ok(u(0xFFF1)));
}

// req: CORE-11.1.6.1-002
#[test]
fn start_up_is_the_first_event_after_every_boot() {
    let (w, _) = commissioned();
    let first = w.node.engine.events.records().next().unwrap().clone();
    assert_eq!((first.cluster, first.event), (bi::ID, bi::event::START_UP));
    let last = w.node.engine.events.next_number();
    let w = w.restart();
    let first = w.node.engine.events.records().next().unwrap().clone();
    assert_eq!((first.cluster, first.event), (bi::ID, bi::event::START_UP));
    // StartUp, then the BootReason of General Diagnostics (11.12.8.4).
    let kinds: Vec<_> = w
        .node
        .engine
        .events
        .records()
        .map(|r| (r.cluster, r.event))
        .collect();
    assert_eq!(kinds, vec![(bi::ID, bi::event::START_UP), (0x0033, 0x03)]);
    assert!(first.number >= last);
}

// req: CORE-11.1.6.2-001, CORE-11.1.6.2-002, CORE-11.1.6.2-003
#[test]
fn shut_down_is_the_last_event_and_reaches_subscribers_at_once() {
    let (mut w, c) = commissioned();
    w.subscribe_events(0, c, bi::ID, 3600)
        .expect("subscription");
    w.take_event_reports(0);
    let now = w.now;
    w.sniff.clear();
    w.node.shut_down(now).unwrap();
    // No time passes: the report goes out now, not at the max interval.
    w.pump();
    let last = w.node.engine.events.records().last().unwrap().clone();
    assert_eq!((last.cluster, last.event), (bi::ID, bi::event::SHUT_DOWN));
    let got = w.take_event_reports(0);
    assert!(
        got.iter().any(|e| matches!(e, EventReport::Data(d)
            if d.path.cluster == Some(bi::ID) && d.path.event == Some(bi::event::SHUT_DOWN))),
        "{got:?}"
    );
}

// req: CORE-11.1.5.24-002
#[test]
fn configuration_version_only_grows_and_survives_a_restart() {
    let (mut w, c) = commissioned();
    let Ok(Value::Unsigned(v1)) = w.read(0, c, bi::ID, bi::attr::CONFIGURATION_VERSION) else {
        panic!()
    };
    w.node
        .engine
        .configuration_changed(&[(0, bi::ID, bi::attr::VENDOR_NAME)]);
    let now = w.now;
    w.node.handle_timeout(now).unwrap();
    let Ok(Value::Unsigned(v2)) = w.read(0, c, bi::ID, bi::attr::CONFIGURATION_VERSION) else {
        panic!()
    };
    assert!(v2 > v1);
    let mut w = w.restart();
    let a = w.admin();
    let mut d = drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).expect("CASE after restart");
    assert_eq!(
        w.read(a, c, bi::ID, bi::attr::CONFIGURATION_VERSION),
        Ok(u(v2))
    );
}

// req: CORE-6.6.2.1.2-022
#[test]
fn the_interaction_model_sees_who_sent_each_message() {
    let (mut w, c) = commissioned();
    // Over CASE, as the administrator in the ACL.
    assert!(
        w.read(0, c, weft_im::clusters::access_control::ID, 0)
            .is_ok()
    );
    // Another node of the same fabric, not in the ACL.
    let b2 = w.admin();
    let mut d = drbg();
    w.admins[b2].join_fabric(&mut d);
    let c2 = w.case(b2, NODE).expect("CASE");
    assert_eq!(
        w.read(b2, c2, weft_im::clusters::access_control::ID, 0),
        Err(Status::UNSUPPORTED_ACCESS)
    );
    // Over PASE in a window, before any fabric: the commissioning subject.
    let r = w
        .invoke_timed(
            0,
            c,
            ac::ID,
            ac::cmd::OPEN_BASIC_COMMISSIONING_WINDOW,
            fields(&[(0, u(180))]),
        )
        .unwrap();
    assert_eq!(status(&r), StatusIB::SUCCESS);
    let b3 = w.admin();
    let p = w.pase(b3, PASSCODE).unwrap();
    assert!(
        w.read(b3, p, weft_im::clusters::access_control::ID, 0)
            .is_ok()
    );
}

// req: CORE-11.18.6.12-012
#[test]
fn removing_the_last_fabric_clears_logs_sessions_and_discovery() {
    let (mut w, c) = commissioned();
    assert!(w.node.engine.events.records().count() > 0);
    let r = w.invoke(
        0,
        c,
        oc::ID,
        oc::cmd::REMOVE_FABRIC,
        fields(&[(0, u(1))]),
        Some(oc::cmd::NOC_RESPONSE),
    );
    // The session that carried the command may be gone before the
    // response (11.18.6.12), so whether one arrives is not checked.
    let _ = r;
    assert_eq!(w.node.engine.events.records().count(), 0);
    assert_eq!(w.node.sessions().sessions().count(), 0);
    assert!(w.operational().is_empty());
    assert!(w.node.engine.access_control.state.acl.is_empty());
}

// The node keeps as many subscriptions per fabric as CapabilityMinima
// reports, which is above the floor of three, and refuses one more.
// req: CORE-2.11.2.2-001, CORE-11.1.4.4-003
#[test]
fn subscriptions_per_fabric_match_capability_minima() {
    use weft_node::clusters::basic_information as bi;
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let minima = w.read(a, c, bi::ID, bi::attr::CAPABILITY_MINIMA).unwrap();
    let Value::Structure(f) = minima else {
        panic!("{minima:?}")
    };
    let per_fabric = f
        .iter()
        .find(|e| e.tag == weft_tlv::Tag::Context(1))
        .and_then(|e| match e.value {
            Value::Unsigned(n) => Some(n),
            _ => None,
        })
        .unwrap();
    assert!(per_fabric > 3);
    assert_eq!(
        per_fabric,
        weft_node::runtime::SUBSCRIPTIONS_PER_FABRIC as u64
    );
    let path = AttributePath::new(0, bi::ID, bi::attr::CONFIGURATION_VERSION);
    for i in 0..per_fabric {
        assert!(
            w.subscribe_attributes(a, c, vec![path], 3600).is_some(),
            "subscription {i}"
        );
    }
    assert!(w.subscribe_attributes(a, c, vec![path], 3600).is_none());
}

// A node whose engine could not keep the CapabilityMinima it would
// report does not start.
// req: CORE-11.1.4.4-003, CORE-11.1.4.4-008
#[test]
fn engine_limits_below_reported_minima_are_refused() {
    use weft_node::runtime::{Config, MemoryStore, Node, StartError};
    let mut cfg = Config::new("eth0");
    cfg.engine.subscriptions_per_fabric = 3;
    let r = Node::new(
        factory(CommissioningFlow::Standard),
        cfg,
        MemoryStore::default(),
        None,
        std::time::Instant::now(),
    );
    assert!(matches!(r, Err(StartError::Limits)));
    let mut cfg = Config::new("eth0");
    cfg.engine.paths_per_subscription = 2;
    cfg.root.minima.subscribe_paths = 3;
    let r = Node::new(
        factory(CommissioningFlow::Standard),
        cfg,
        MemoryStore::default(),
        None,
        std::time::Instant::now(),
    );
    assert!(matches!(r, Err(StartError::Limits)));
}

// AddNOC adds the new fabric's admin entry on the commissioner's behalf:
// a change to the ACL by an Administrator, reported as an
// AccessControlEntryChanged event of the new fabric, over PASE.
// req: CORE-9.10.9.1-001, CORE-9.10.9.1-002, CORE-11.18.6.8-026
#[test]
fn the_admin_entry_of_add_noc_is_an_access_control_event() {
    use weft_im::clusters::access_control as ac;
    let (mut w, c) = commissioned();
    let ours: Vec<_> = w
        .node
        .engine
        .events
        .records()
        .filter(|r| r.cluster == ac::ID && r.event == ac::event::ENTRY_CHANGED)
        .cloned()
        .collect();
    assert_eq!(ours.len(), 1, "{ours:?}");
    let r = &ours[0];
    assert_eq!(r.fabric, Some(1));
    let Value::Structure(m) = &r.data else {
        panic!("{:?}", r.data)
    };
    let field = |n: u8| {
        m.iter()
            .find(|e| e.tag == weft_tlv::Tag::Context(n))
            .map(|e| e.value.clone())
    };
    // Over PASE: AdminPasscodeID is the passcode's ID 0, AdminNodeID null.
    assert_eq!(field(1), Some(Value::Null));
    assert_eq!(field(2), Some(Value::Unsigned(0)));
    assert_eq!(field(3), Some(Value::Unsigned(1)));
    let acl = w.read(0, c, ac::ID, ac::attr::ACL).unwrap();
    let Value::Array(entries) = acl else { panic!() };
    assert_eq!(entries.len(), 1);
    assert_eq!(field(4), Some(entries[0].value.clone()));
}

// A firmware update that changes what the root endpoint offers raises
// ConfigurationVersion at the next start; a restart on the same firmware
// does not.
// req: CORE-9.2.11-002
#[test]
fn a_firmware_update_that_changes_the_root_endpoint_is_a_configuration_change() {
    use weft_node::runtime::{Config as NodeConfig, MemoryStore, Node};
    let store = MemoryStore::default();
    let now = std::time::Instant::now();
    let boot = |f: weft_node::factory::FactoryData| {
        Node::new(f, NodeConfig::new("eth0"), store.clone(), None, now)
            .unwrap()
            .engine
            .model
            .configuration_version
    };
    let v1 = boot(factory(CommissioningFlow::Standard));
    assert_eq!(boot(factory(CommissioningFlow::Standard)), v1);
    let mut f = factory(CommissioningFlow::Standard);
    f.info.software_version += 1;
    assert_eq!(boot(f.clone()), v1, "a new version that changes nothing");
    f.info.part_number = Some("PN-2".into());
    let v2 = boot(f.clone());
    assert_eq!(v2, v1 + 1);
    assert_eq!(boot(f), v2);
}

// During commissioning the node already shows every endpoint it supports,
// each with its Descriptor.
// req: CORE-5.5-012
#[test]
fn endpoints_are_there_during_commissioning() {
    use weft_im::clusters::descriptor;
    use weft_im::engine::model::Endpoint;
    let mut w = World::new(CommissioningFlow::Standard);
    let now = w.now;
    let e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    let n = w.node.expose(b"x", e, now).unwrap();
    let a = w.admin();
    let p = w.pase(a, PASSCODE).unwrap();
    let Ok(Value::Array(parts)) = w.read(a, p, descriptor::ID, descriptor::attr::PARTS_LIST) else {
        panic!("PartsList")
    };
    assert!(parts.iter().any(|e| e.value == Value::Unsigned(n.into())));
    let Ok(Value::Array(servers)) =
        w.read_at(a, p, n, descriptor::ID, descriptor::attr::SERVER_LIST)
    else {
        panic!("ServerList")
    };
    assert!(
        servers
            .iter()
            .any(|e| e.value == Value::Unsigned(descriptor::ID.into()))
    );
}

// A node configured with Terms and Conditions offers the TC feature and
// requires their acknowledgement before commissioning completes; without
// them, General Commissioning has no features.
// req: CORE-11.10.4-001, CORE-11.10.6.7-001, CORE-11.10.6.9-001
#[test]
fn configured_terms_offer_the_tc_feature() {
    use weft_node::runtime::{Config, MemoryStore};
    let mut cfg = Config::new("eth0");
    cfg.terms = Some((2, 0b11));
    let mut w = World::configured(
        CommissioningFlow::Standard,
        cfg,
        MemoryStore::default(),
        std::time::Instant::now(),
    );
    let a = w.admin();
    let p = w.pase(a, PASSCODE).expect("PASE");
    assert_eq!(w.read(a, p, gc::ID, FEATURE_MAP), Ok(u(1)));
    assert_eq!(
        w.read(a, p, gc::ID, gc::attr::TC_MIN_REQUIRED_VERSION),
        Ok(u(2))
    );
    assert_eq!(
        w.read(a, p, gc::ID, gc::attr::TC_ACKNOWLEDGEMENTS_REQUIRED),
        Ok(Value::Bool(true))
    );
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let p = w.pase(a, PASSCODE).expect("PASE");
    assert_eq!(w.read(a, p, gc::ID, FEATURE_MAP), Ok(u(0)));
}

// A bridge carries many clusters: a subscription naming forty of them, one
// path each, is taken (the floor is three paths, 2.11.2.2; past it the
// number is the node's).
// req: CORE-2.11.2.2-001
#[test]
fn a_subscription_may_name_many_clusters() {
    let (mut w, c) = commissioned();
    let paths: Vec<AttributePath> = (0..40u32)
        .map(|i| AttributePath {
            cluster: Some(0x0028 + i),
            ..AttributePath::default()
        })
        .collect();
    assert!(w.subscribe_attributes(0, c, paths, 60).is_some());
}

// Delivery to each operational peer is counted: acknowledged messages,
// and, once the peer stops answering, retransmissions and a report MRP
// gave up on, which ends its subscription.
// req: CORE-4.12.2.1-002, CORE-8.5-015
#[test]
fn delivery_outcomes_are_counted_per_peer() {
    let (mut w, c) = commissioned();
    let path = AttributePath::new(0, bi::ID, bi::attr::CONFIGURATION_VERSION);
    assert!(w.subscribe_attributes(0, c, vec![path], 60).is_some());
    let before = w.node.peer_delivery();
    assert_eq!(before.len(), 1, "{before:?}");
    let d = &before[0];
    assert_eq!(d.fabric_index, 1);
    assert!(d.acknowledged > 0);
    assert_eq!(
        (d.failed, d.reports_failed, d.subscriptions_ended),
        (0, 0, 0)
    );
    assert!(d.mean_ack().is_some());
    w.cut_to_node = true;
    w.advance(Duration::from_secs(3600));
    let after = w.node.peer_delivery();
    let d = &after[0];
    // An empty report goes at each MaxInterval and asks for no answer, so
    // its failure leaves the subscription in place.
    assert!(d.failed > 1, "{d:?}");
    assert_eq!(d.reports_failed, d.failed);
    assert_eq!(d.subscriptions_ended, 0);
    let per = u64::from(weft_message::mrp::MRP_MAX_TRANSMISSIONS - 1);
    assert_eq!(
        d.retransmissions,
        before[0].retransmissions + per * d.failed
    );
    assert!(d.last_failed.is_some());
    assert_eq!(d.acknowledged, before[0].acknowledged);
}
