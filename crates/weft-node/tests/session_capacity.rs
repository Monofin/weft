//! The node's cap on established secure sessions comes from its
//! configuration, and it evicts only past that cap.

mod support;

use std::time::Instant;

use support::wire::*;
use support::*;
use weft_message::Establishment;
use weft_node::runtime::{Config as NodeConfig, MemoryStore, Node, StartError};
use weft_onboarding::CommissioningFlow;

/// The CASE sessions admin `a` still holds with the node.
fn case_sessions(w: &World, a: usize) -> usize {
    w.admins[a]
        .sm
        .sessions()
        .filter(|(_, i)| i.establishment == Establishment::Case)
        .count()
}

/// A commissioned node with `max` secure sessions, and `n` CASE sessions
/// opened to it after commissioning; how many the admin still holds.
fn kept(max: Option<usize>, n: usize) -> usize {
    let mut cfg = NodeConfig::new("eth0");
    if let Some(m) = max {
        cfg.max_secure_sessions = m;
    }
    let mut w = World::configured(
        CommissioningFlow::Standard,
        cfg,
        MemoryStore::default(),
        Instant::now(),
    );
    let a = w.admin();
    // The controller side keeps whatever it opens.
    w.admins[a].sm.set_max_secure_sessions(1000);
    w.commission(a, NODE);
    for _ in 0..n {
        assert!(w.case(a, NODE).is_some());
    }
    case_sessions(&w, a)
}

// req: CORE-4.11.1.1-001
#[test]
fn a_bridge_keeps_as_many_sessions_as_configured() {
    // 40 CASE sessions (the commissioning one and 39 more) all stay with
    // a cap of 48: nothing is evicted below the cap.
    assert_eq!(kept(Some(48), 39), 40);
}

// req: CORE-4.11.1.1-001
#[test]
fn past_the_cap_the_least_recently_used_go() {
    // The default cap holds 16 secure sessions: of 40 opened, the node
    // closed the oldest and the admin was told.
    assert_eq!(kept(None, 39), 16);
    assert_eq!(kept(Some(20), 39), 20);
}

// req: CORE-4.14.2.8-001
#[test]
fn a_cap_below_the_promised_case_sessions_is_refused() {
    // Three CASE sessions per fabric for each of five fabrics, plus one
    // for PASE: 16 at least.
    let mut cfg = NodeConfig::new("eth0");
    cfg.max_secure_sessions = 15;
    let r = Node::new(
        factory(CommissioningFlow::Standard),
        cfg,
        MemoryStore::default(),
        None,
        Instant::now(),
    );
    assert!(matches!(r, Err(StartError::Limits)));
}
