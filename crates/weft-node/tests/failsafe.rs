//! The fail-safe (11.10.7.2) and the General Commissioning commands that
//! drive it (11.10.7).

mod support;

use std::time::{Duration, Instant};

use support::*;
use weft_node::core::{Action, PASE_FAIL_SAFE};
use weft_node::{CommissioningError as E, NocStatus, Terms};

// req: CORE-11.10.7.2-003, CORE-11.10.7.2-005, CORE-11.10.7.2-006, CORE-11.10.7.2-007, CORE-11.10.7.2-009, CORE-11.10.7.2-011, CORE-11.10.7.2-012, CORE-5.5.1-005
#[test]
fn arm_rearm_and_breadcrumb() {
    let now = Instant::now();
    let mut c = core_with(None, now);
    let x = case(1, 1);
    // Expiry 0 when not armed: OK with no effect, but the breadcrumb is
    // still written on success.
    assert_eq!(c.arm_fail_safe(&x, 0, 5), E::Ok);
    assert!(!c.fail_safe_armed());
    assert_eq!(c.breadcrumb, 5);
    assert_eq!(c.arm_fail_safe(&x, 60, 6), E::Ok);
    assert!(c.fail_safe_armed());
    assert_eq!(c.fail_safe_fabric(), Some(1));
    assert_eq!(c.breadcrumb, 6);
    assert_eq!(c.poll_timeout(), Some(now + Duration::from_secs(60)));
    // Re-arm from the same fabric moves the expiry.
    c.set_now(now + Duration::from_secs(30));
    assert_eq!(c.arm_fail_safe(&x, 100, 7), E::Ok);
    assert_eq!(c.poll_timeout(), Some(now + Duration::from_secs(130)));
}

// req: CORE-11.10.7.2-008
#[test]
fn another_fabric_is_busy_and_nothing_changes() {
    let mut c = core_with(None, Instant::now());
    assert_eq!(c.arm_fail_safe(&case(1, 1), 60, 1), E::Ok);
    let due = c.poll_timeout();
    assert_eq!(c.arm_fail_safe(&case(2, 2), 120, 9), E::BusyWithOtherAdmin);
    assert_eq!(c.arm_fail_safe(&case(2, 2), 0, 9), E::BusyWithOtherAdmin);
    assert!(c.fail_safe_armed());
    assert_eq!(c.poll_timeout(), due);
    assert_eq!(c.breadcrumb, 1);
}

// req: CORE-11.10.7.2-002
#[test]
fn case_cannot_take_the_fail_safe_while_a_window_is_open() {
    let mut c = core_with(None, Instant::now());
    c.open_initial_window();
    assert_eq!(c.arm_fail_safe(&case(1, 1), 60, 3), E::BusyWithOtherAdmin);
    assert!(!c.fail_safe_armed());
    assert_eq!(c.breadcrumb, 0);
    // PASE may.
    assert_eq!(c.arm_fail_safe(&pase(2, 0), 60, 3), E::Ok);
}

// req: CORE-11.10.7.2-004, CORE-11.10.7.2-017, CORE-11.10.7.2-020, CORE-11.10.7.2-021, CORE-5.5-003
#[test]
fn expiry_with_zero_runs_the_cleanup_steps_in_order() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    let f = commission_to_add_noc(&mut c, &mut d, 1);
    c.take_actions();
    c.write_breadcrumb(9);
    assert_eq!(c.arm_fail_safe(&pase(1, f), 0, 0), E::Ok);
    assert!(!c.fail_safe_armed());
    let acts = c.take_actions();
    let pos = |a: &Action| acts.iter().position(|x| x == a).expect("action");
    // 2, 3: PASE sessions and their privileges; 4: CASE sessions of the
    // fabric; 7: the fabric added by AddNOC goes.
    assert!(pos(&Action::ClosePaseSessions) < pos(&Action::FabricRemoved(f)));
    assert!(has(
        &acts,
        &Action::CloseFabricSessions {
            fabric: f,
            except: None
        }
    ));
    assert!(has(&acts, &Action::LastFabricRemoved));
    assert!(c.fabrics.is_empty());
    assert_eq!(c.take_leaving(), vec![f]);
    // 9: the root added in the context is no longer listed.
    assert!(c.trusted_roots().is_empty());
    // 10.
    assert_eq!(c.breadcrumb, 0);
}

// req: CORE-11.10.7.2-013, CORE-11.10.7.2-014, CORE-11.10.7.2-015, CORE-11.10.5.4-003
#[test]
fn the_cumulative_timer_is_not_extended() {
    let now = Instant::now();
    let mut c = core_with(None, now);
    let x = case(1, 1);
    assert_eq!(c.arm_fail_safe(&x, 600, 0), E::Ok);
    for i in 1..=2u64 {
        let t = now + Duration::from_secs(i * 300);
        c.handle_timeout(t);
        assert!(c.fail_safe_armed(), "re-armed in time");
        assert_eq!(c.arm_fail_safe(&x, 600, 0), E::Ok);
    }
    // MaxCumulativeFailsafeSeconds (900) after creation, whatever the
    // re-arms.
    assert_eq!(c.poll_timeout(), Some(now + Duration::from_secs(900)));
    c.handle_timeout(now + Duration::from_secs(900));
    assert!(!c.fail_safe_armed());
}

// req: CORE-11.10.7.2-016
#[test]
fn a_new_context_gets_a_new_cumulative_timer() {
    let now = Instant::now();
    let mut c = core_with(None, now);
    let x = case(1, 1);
    assert_eq!(c.arm_fail_safe(&x, 600, 0), E::Ok);
    assert_eq!(c.arm_fail_safe(&x, 0, 0), E::Ok);
    c.set_now(now + Duration::from_secs(800));
    assert_eq!(c.arm_fail_safe(&x, 600, 0), E::Ok);
    assert_eq!(c.poll_timeout(), Some(now + Duration::from_secs(1400)));
}

// req: CORE-5.5-024, CORE-5.5-007, CORE-5.5-002
#[test]
fn pase_arms_for_sixty_seconds_and_its_loss_expires_the_fail_safe() {
    let now = Instant::now();
    let mut c = core_with(None, now);
    c.open_initial_window();
    c.pase_established();
    assert_eq!(c.poll_timeout(), Some(now + PASE_FAIL_SAFE));
    // A second PASE does not re-arm.
    c.set_now(now + Duration::from_secs(10));
    c.pase_established();
    assert_eq!(c.poll_timeout(), Some(now + PASE_FAIL_SAFE));
    c.pase_closed();
    assert!(!c.fail_safe_armed());
    assert!(c.take_actions().contains(&Action::ClosePaseSessions));
}

// req: CORE-5.5.1-013, CORE-13.3-005
#[test]
fn twenty_failed_pase_attempts_close_the_window() {
    let mut c = core_with(None, Instant::now());
    c.open_initial_window();
    for _ in 0..19 {
        c.pase_failed();
    }
    assert!(c.window().is_some());
    c.pase_failed();
    assert!(c.window().is_none());
    assert!(c.pase_window().is_none());
}

// req: CORE-11.10.7.4-001, CORE-11.10.7.4-003, CORE-11.10.7.4-006, CORE-11.10.7.4-007, CORE-11.10.7.4-008, CORE-11.10.6.3-001
#[test]
fn set_regulatory_config_sets_it_and_location() {
    let mut c = core_with(None, Instant::now());
    assert_eq!(c.regulatory_config, 2);
    assert_eq!(c.set_regulatory_config(0, "GB", 4), E::Ok);
    assert_eq!(c.regulatory_config, 0);
    assert_eq!(c.location, "GB");
    assert_eq!(c.breadcrumb, 4);
}

// req: CORE-11.10.7.4-004, CORE-11.10.7.4-009, CORE-5.5.1-006
#[test]
fn an_unsupported_location_is_value_outside_range_but_sets_location() {
    // An Ethernet-only node is IndoorOutdoor (11.10.6.4); a node limited to
    // Indoor exercises the refusal.
    let mut c = core_with(None, Instant::now());
    c.commissioning.location_capability = 0;
    c.regulatory_config = 0;
    assert_eq!(c.set_regulatory_config(1, "FR", 4), E::ValueOutsideRange);
    assert_eq!(c.regulatory_config, 0);
    assert_eq!(c.location, "FR");
    assert_eq!(c.breadcrumb, 0);
    assert_eq!(c.set_regulatory_config(0, "FR", 4), E::Ok);
}

// req: CORE-11.10.7.2-023
#[test]
fn expiry_rolls_back_regulatory_config_and_location() {
    let mut c = core_with(None, Instant::now());
    assert_eq!(c.arm_fail_safe(&case(1, 1), 60, 0), E::Ok);
    assert_eq!(c.set_regulatory_config(1, "DE", 1), E::Ok);
    c.expire_fail_safe();
    assert_eq!(c.regulatory_config, 2);
    assert_eq!(c.location, "XX");
}

// req: CORE-11.10.7.6-002, CORE-11.10.7.6-004, CORE-11.10.7.6-005
#[test]
fn commissioning_complete_errors() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    assert_eq!(c.commissioning_complete(&case(1, 1)), E::NoFailSafe);
    let f = commission_to_add_noc(&mut c, &mut d, 1);
    // PASE after AddNOC, and CASE on another fabric.
    assert_eq!(
        c.commissioning_complete(&pase(1, f)),
        E::InvalidAuthentication
    );
    assert_eq!(
        c.commissioning_complete(&case(2, f + 1)),
        E::InvalidAuthentication
    );
    assert!(c.fail_safe_armed());
}

// req: CORE-11.10.7.6-006, CORE-11.10.7.6-007, CORE-11.10.7.6-008, CORE-11.10.7.6-009, CORE-11.10.7.6-010, CORE-11.10.7.6-011, CORE-11.19.8.1-002, CORE-11.19.8.1-015, CORE-3.5.6.1-002, CORE-5.5-004, CORE-5.5-060
#[test]
fn commissioning_complete_commits() {
    let mut d = drbg();
    let mut c = core_with(None, Instant::now());
    let f = commission_to_add_noc(&mut c, &mut d, 1);
    c.take_actions();
    c.write_breadcrumb(3);
    let lkg = c.last_known_good;
    assert_eq!(c.commissioning_complete(&case(2, f)), E::Ok);
    assert!(!c.fail_safe_armed());
    assert!(c.window().is_none() && c.pase_window().is_none());
    let acts = c.take_actions();
    assert!(has(&acts, &Action::ClosePaseSessions));
    assert!(has(&acts, &Action::WindowChanged));
    assert_eq!(c.breadcrumb, 0);
    // Nothing is undone by a later expiry.
    c.expire_fail_safe();
    assert_eq!(c.fabrics.len(), 1);
    // Last Known Good UTC Time moved to the certificates' notBefore.
    assert!(c.last_known_good >= lkg);
    assert_eq!(
        c.last_known_good,
        c.fabrics
            .iter()
            .map(|f| f.not_before())
            .max()
            .unwrap()
            .max(lkg)
    );
}

// req: CORE-11.10.7.2-010, CORE-11.10.6.1-001
#[test]
fn a_restart_undoes_what_the_fail_safe_left() {
    let mut d = drbg();
    let now = Instant::now();
    let mut c = core_with(None, now);
    let f = commission_to_add_noc(&mut c, &mut d, 1);
    c.write_breadcrumb(8);
    let record = c.snapshot();
    let mut after = core_with(None, now);
    after.restore(&record).unwrap();
    assert!(after.fabrics.get(f).is_none(), "the added fabric is gone");
    assert!(after.take_actions().contains(&Action::FabricRemoved(f)));
    assert_eq!(after.breadcrumb, 0);
}

// req: CORE-11.10.7.2-022, CORE-6.4.6.1-006
#[test]
fn expiry_drops_the_candidate_key() {
    let mut c = core_with(None, Instant::now());
    c.open_initial_window();
    c.pase_established();
    let x = pase(1, 0);
    let (elements, _) = c.csr_request(&x, &[1; 32], false).unwrap();
    c.expire_fail_safe();
    c.pase_established();
    c.add_trusted_root(&rcac()).unwrap();
    let mut d = drbg();
    let noc = issue_noc(&csr_key(&elements), NODE, &mut d);
    assert_eq!(
        c.add_noc(&x, &noc, Some(&icac()), IPK, ADMIN, 0xFFF1)
            .unwrap()
            .0,
        NocStatus::MissingCsr
    );
}

// req: CORE-11.10.7.8-001, CORE-11.10.7.8-002, CORE-11.10.7.8-003, CORE-11.10.7.8-004, CORE-11.10.7.8-005, CORE-11.10.7.8-006, CORE-11.10.6.6-001, CORE-11.10.6.8-001, CORE-11.10.6.8-002, CORE-11.10.6.9-001
#[test]
fn tc_acknowledgements() {
    let mut c = core_with(Some(Terms::new(2, 0b101)), Instant::now());
    let t = || c.terms.clone().unwrap();
    assert!(t().acknowledgements_required);
    assert_eq!(c.set_tc_acknowledgements(1, 0b111), E::TcMinVersionNotMet);
    assert_eq!(c.terms.as_ref().unwrap().acknowledgements, 0);
    assert_eq!(
        c.set_tc_acknowledgements(2, 0b011),
        E::RequiredTcNotAccepted
    );
    assert_eq!(c.terms.as_ref().unwrap().acknowledgements, 0);
    assert_eq!(c.set_tc_acknowledgements(3, 0b1101), E::Ok);
    let t = c.terms.clone().unwrap();
    assert_eq!((t.accepted_version, t.acknowledgements), (3, 0b1101));
    assert!(!t.acknowledgements_required);
}

// req: CORE-11.10.7.6-003
#[test]
fn commissioning_complete_needs_the_terms() {
    let mut d = drbg();
    let mut c = core_with(Some(Terms::new(1, 1)), Instant::now());
    let f = commission_to_add_noc(&mut c, &mut d, 1);
    assert_eq!(
        c.commissioning_complete(&case(2, f)),
        E::TcAcknowledgementsNotReceived
    );
    assert_eq!(c.set_tc_acknowledgements(1, 1), E::Ok);
    assert_eq!(c.commissioning_complete(&case(2, f)), E::Ok);
}

// req: CORE-11.10.6.7-001, CORE-11.10.6.7-002
#[test]
fn a_new_minimum_version_requires_acknowledgements_again() {
    let mut t = Terms::new(1, 1);
    t.accepted_version = 1;
    t.acknowledgements = 1;
    t.acknowledgements_required = false;
    t.update(1, 1);
    assert!(!t.acknowledgements_required);
    t.update(2, 1);
    assert_eq!(t.min_required_version, 2);
    assert!(t.acknowledgements_required);
}

// Disarming with a breadcrumb: the expiry's cleanup runs last and leaves
// Breadcrumb at zero, so a commissioner that comes back finds no progress
// to resume.
// req: CORE-11.10.7.2-005, CORE-11.10.7.2-010, CORE-11.10.7.2-018
#[test]
fn disarming_leaves_the_breadcrumb_at_zero() {
    let now = Instant::now();
    let mut c = core_with(None, now);
    let x = case(1, 1);
    assert_eq!(c.arm_fail_safe(&x, 900, 1), E::Ok);
    assert_eq!(c.breadcrumb, 1);
    assert_eq!(c.arm_fail_safe(&x, 0, 1), E::Ok);
    assert!(!c.fail_safe_armed());
    assert_eq!(c.breadcrumb, 0);
}
