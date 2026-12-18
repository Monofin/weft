//! Administrator Commissioning (11.19) and factory reset on the node core.

mod support;

use std::time::{Duration, Instant};

use support::*;
use weft_crypto::spake2p::VerifierValues;
use weft_node::core::{Action, Refused, WindowKind, admin_status};
use weft_node::{CommissioningError as E, Terms};

const EPHEMERAL: u32 = 34_567_890;

fn verifier() -> Vec<u8> {
    VerifierValues::derive(EPHEMERAL, &pbkdf())
        .unwrap()
        .to_bytes()
        .to_vec()
}

fn open(c: &mut weft_node::NodeCore, f: u8) -> Result<(), Refused> {
    let p = pbkdf();
    c.open_commissioning_window(&case(1, f), 300, &verifier(), 0x0ABC, p.iterations, &p.salt)
}

// req: CORE-11.19.8.1-003, CORE-11.19.8.1-009, CORE-11.19.8.1-012, CORE-11.19.8.1-017, CORE-11.19.8.1-019, CORE-11.19.7.1-001, CORE-11.19.7.2-001, CORE-11.19.7.3-001, CORE-11.19.7.3-002, CORE-11.19-002, CORE-11.19-003
#[test]
fn open_commissioning_window_uses_the_given_verifier() {
    let mut d = drbg();
    let now = Instant::now();
    let mut c = core_with(None, now);
    let f = commissioned(&mut c, &mut d);
    c.fabrics.get_mut(f).unwrap().vendor_id = 0xFFF2;
    c.take_actions();
    let p = pbkdf();
    c.open_commissioning_window(&case(1, f), 300, &verifier(), 0x0ABC, 2000, &p.salt[..16])
        .unwrap();
    let w = c.window().unwrap();
    assert_eq!(w.kind, WindowKind::Enhanced);
    assert_eq!(w.discriminator, 0x0ABC);
    assert_eq!(w.deadline, now + Duration::from_secs(300));
    assert_eq!(&w.pase.verifier.to_bytes()[..], &verifier()[..]);
    assert_eq!(w.pase.pbkdf.iterations, 2000);
    assert_eq!(w.pase.pbkdf.salt, p.salt[..16]);
    assert_eq!((w.admin_fabric, w.admin_vendor), (Some(f), Some(0xFFF2)));
    assert_eq!(c.window_status(), 1);
    assert!(has(&c.take_actions(), &Action::WindowChanged));
    // The vendor ID is the one at opening.
    c.fabrics.get_mut(f).unwrap().vendor_id = 0xFFF3;
    assert_eq!(c.window().unwrap().admin_vendor, Some(0xFFF2));
}

// req: CORE-11.19.8.1-005, CORE-11.19.8.1-013, CORE-11.19.8.1-018, CORE-11.19.8.1-020, CORE-13.3-004
#[test]
fn bad_pake_parameters_are_pake_parameter_error() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    let f = commissioned(&mut c, &mut d);
    let p = pbkdf();
    let v = verifier();
    let err = Err(Refused::Cluster(admin_status::PAKE_PARAMETER_ERROR));
    let x = case(1, f);
    assert_eq!(
        c.open_commissioning_window(&x, 300, &v[..96], 1, 1000, &p.salt),
        err
    );
    assert_eq!(
        c.open_commissioning_window(&x, 300, &[&v[..], &[0]].concat(), 1, 1000, &p.salt),
        err
    );
    // L is not a point.
    let mut bad = v.clone();
    bad[40] ^= 0xFF;
    assert_eq!(
        c.open_commissioning_window(&x, 300, &bad, 1, 1000, &p.salt),
        err
    );
    for (it, salt) in [(999, 16), (100_001, 16), (1000, 15), (1000, 33)] {
        assert_eq!(
            c.open_commissioning_window(&x, 300, &v, 1, it, &[1; 64][..salt]),
            err,
            "{it} {salt}"
        );
    }
    for (it, salt) in [(1000, 16), (100_000, 32)] {
        c.open_commissioning_window(&x, 300, &v, 1, it, &[1; 64][..salt])
            .unwrap();
        c.close_window();
    }
    assert!(c.window().is_none());
}

// req: CORE-11.19.8.1-008, CORE-11.19.8.1-010, CORE-11.19.8.2-004, CORE-11.19.8.2-006, CORE-11.19.8.2-007
#[test]
fn other_bad_parameters_are_invalid_command() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    let f = commissioned(&mut c, &mut d);
    let x = case(1, f);
    let p = pbkdf();
    let v = verifier();
    for t in [0, 179, 901] {
        assert_eq!(
            c.open_commissioning_window(&x, t, &v, 1, 1000, &p.salt),
            Err(Refused::InvalidCommand)
        );
        assert_eq!(
            c.open_basic_commissioning_window(&x, t),
            Err(Refused::InvalidCommand)
        );
    }
    assert_eq!(
        c.open_commissioning_window(&x, 300, &v, 0x1000, 1000, &p.salt),
        Err(Refused::InvalidCommand)
    );
    for t in [180, 900] {
        c.open_commissioning_window(&x, t, &v, 0xFFF, 1000, &p.salt)
            .unwrap();
        c.close_window();
        c.open_basic_commissioning_window(&x, t).unwrap();
        c.close_window();
    }
}

// req: CORE-11.19.8-001, CORE-11.19.8.1-006, CORE-11.19.8.1-007, CORE-11.19.8.2-002, CORE-11.19.8.2-003
#[test]
fn one_window_at_a_time_and_none_while_armed() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    let f = commissioned(&mut c, &mut d);
    let busy = Err(Refused::Cluster(admin_status::BUSY));
    open(&mut c, f).unwrap();
    assert_eq!(open(&mut c, f), busy);
    assert_eq!(c.open_basic_commissioning_window(&case(1, f), 300), busy);
    c.close_window();
    c.open_basic_commissioning_window(&case(1, f), 300).unwrap();
    assert_eq!(open(&mut c, f), busy);
    c.close_window();
    // The device's own window counts.
    c.open_initial_window();
    assert_eq!(open(&mut c, f), busy);
    c.close_window();
    assert_eq!(c.arm_fail_safe(&case(1, f), 60, 0), E::Ok);
    assert_eq!(open(&mut c, f), busy);
    assert_eq!(c.open_basic_commissioning_window(&case(1, f), 300), busy);
}

// req: CORE-11.19.8.2-006, CORE-11.19.7.1-001
#[test]
fn basic_window_uses_the_onboarding_passcode() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    let f = commissioned(&mut c, &mut d);
    c.open_basic_commissioning_window(&case(1, f), 200).unwrap();
    let w = c.window().unwrap();
    assert_eq!(w.kind, WindowKind::Basic);
    assert_eq!(w.discriminator, 3840);
    let own = VerifierValues::derive(PASSCODE, &pbkdf()).unwrap();
    assert_eq!(&w.pase.verifier.to_bytes()[..], &own.to_bytes()[..]);
    assert_eq!(c.window_status(), 2);
}

// req: CORE-11.19.7.1-002, CORE-11.19.7.2-003, CORE-11.19.7.3-004, CORE-11.19.8.1-002, CORE-11.19.8.1-015
#[test]
fn the_window_expires_and_takes_the_verifier() {
    let mut d = drbg();
    let now = Instant::now();
    let mut c = core_with(None, now);
    let f = commissioned(&mut c, &mut d);
    open(&mut c, f).unwrap();
    assert_eq!(c.poll_timeout(), Some(now + Duration::from_secs(300)));
    c.take_actions();
    c.handle_timeout(now + Duration::from_secs(299));
    assert!(c.window().is_some());
    c.handle_timeout(now + Duration::from_secs(300));
    assert!(c.window().is_none() && c.pase_window().is_none());
    assert_eq!(c.window_status(), 0);
    assert!(has(&c.take_actions(), &Action::WindowChanged));
    // Commissioning completing closes it too.
    let mut c = core_with(None, now);
    c.open_initial_window();
    commissioned(&mut c, &mut d);
    assert!(c.window().is_none() && c.pase_window().is_none());
}

// req: CORE-11.19.7.1-003
#[test]
fn the_initial_window_is_window_not_open() {
    let mut c = core_with(None, Instant::now());
    c.open_initial_window();
    assert!(c.window().is_some());
    assert_eq!(c.window_status(), 0);
}

// req: CORE-11.19.8.3-001, CORE-11.19.8.3-002, CORE-11.19.8.3-003, CORE-11.19.8.3-006, CORE-11.19.8.3-007, CORE-11.19.8.3-009
#[test]
fn revoke_closes_the_window() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    let f = commissioned(&mut c, &mut d);
    open(&mut c, f).unwrap();
    c.take_actions();
    c.revoke_commissioning().unwrap();
    assert!(c.window().is_none() && c.pase_window().is_none());
    assert_eq!(c.window_status(), 0);
    let acts = c.take_actions();
    assert!(has(&acts, &Action::ClosePaseSessions));
    assert!(has(&acts, &Action::WindowChanged));
}

// req: CORE-11.19.8.3-004, CORE-11.19.8.3-005, CORE-11.19.8.3-001
#[test]
fn revoke_without_a_window_still_clears_pase() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    let f = commissioned(&mut c, &mut d);
    // A PASE fail-safe outlives a window closed by timeout.
    open(&mut c, f).unwrap();
    c.pase_established();
    c.close_window();
    c.take_actions();
    assert_eq!(
        c.revoke_commissioning(),
        Err(Refused::Cluster(admin_status::WINDOW_NOT_OPEN))
    );
    assert!(!c.fail_safe_armed());
    assert!(has(&c.take_actions(), &Action::ClosePaseSessions));
    // A CASE fail-safe is untouched.
    assert_eq!(c.arm_fail_safe(&case(1, f), 60, 0), E::Ok);
    assert!(c.revoke_commissioning().is_err());
    assert!(c.fail_safe_armed());
}

// req: CORE-11.1.5.19-003, CORE-11.10.6.6-002, CORE-11.10.6.8-003, CORE-11.10.6.9-002, CORE-11.18.5.1-003, CORE-11.18.5.2-002, CORE-11.18.5.4-003, CORE-11.18.5.5-002, CORE-6.4.11-005, CORE-11.1.6.3-001, CORE-11.1.5.17-003, CORE-13.4-001, CORE-13.4-002
#[test]
fn factory_reset_restores_the_factory_state() {
    let mut d = drbg();
    let mut c = core_with(Some(Terms::new(1, 1)), Instant::now());
    let id = c.unique_id.clone();
    c.open_initial_window();
    c.pase_established();
    assert_eq!(c.set_tc_acknowledgements(1, 1), E::Ok);
    let f = commission_to_add_noc(&mut c, &mut d, 1);
    assert_eq!(c.commissioning_complete(&case(2, f)), E::Ok);
    c.set_node_label("hall".into());
    c.set_location("GB".into());
    c.set_local_config_disabled(true);
    c.set_vid_verification_statement(&case(1, f), None, Some(&[1; 85]), None)
        .unwrap();
    c.take_actions();
    c.take_leaving();

    c.factory_reset();
    assert_eq!(c.take_leaving(), vec![f]);
    assert!(c.fabrics.is_empty());
    assert!(c.trusted_roots().is_empty());
    assert_eq!(c.fabrics.last_index(), 0);
    let t = c.terms.as_ref().unwrap();
    assert_eq!((t.accepted_version, t.acknowledgements), (0, 0));
    assert!(t.acknowledgements_required);
    assert_ne!(c.unique_id, id);
    assert_eq!(c.node_label, "");
    assert_eq!(c.location, "XX");
    assert!(!c.local_config_disabled);
    let acts = c.take_actions();
    assert!(has(&acts, &Action::LastFabricRemoved));
    assert!(has(&acts, &Action::FabricRemoved(f)));
    assert!(has(&acts, &Action::Persist));
    // And so is the stored record.
    let mut again = core_with(Some(Terms::new(1, 1)), Instant::now());
    again.restore(&c.snapshot()).unwrap();
    assert!(again.fabrics.is_empty());
    assert_eq!(again.unique_id, c.unique_id);
    assert!(again.terms.unwrap().acknowledgements_required);
}
