//! Lifecycle diagnostics: sessions and subscriptions as they start and
//! end, with their peer.

mod support;

use std::sync::{Arc, Mutex};

use support::wire::*;
use support::*;
use weft_im::*;
use weft_node::lifecycle::{
    LifecycleEvent as E, SessionCloseReason, SessionKind, SubscriptionEndReason,
};
use weft_onboarding::CommissioningFlow;

fn observed(w: &mut World) -> Arc<Mutex<Vec<E>>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = seen.clone();
    w.node
        .set_lifecycle_observer(Some(Box::new(move |e: &E| sink.lock().unwrap().push(*e))));
    seen
}

fn take(seen: &Arc<Mutex<Vec<E>>>) -> Vec<E> {
    std::mem::take(&mut *seen.lock().unwrap())
}

// Each session and subscription is reported with its fabric, peer Node ID
// and Local Session ID: established, created, replaced under
// KeepSubscriptions false, and ended with its session when the peer closes
// it. A second CASE from the same peer leaves the first session and its
// subscription alone.
// req: CORE-8.5.2.3-001, CORE-4.11.1.4-003
#[test]
fn sessions_and_subscriptions_are_reported_with_their_peer() {
    let mut w = World::new(CommissioningFlow::Standard);
    let seen = observed(&mut w);
    let a = w.admin();
    let (f, c) = w.commission(a, NODE);
    let events = take(&seen);
    let pase = events.iter().find_map(|e| match e {
        E::SessionEstablished {
            peer,
            kind: SessionKind::Pase,
        } => Some(*peer),
        _ => None,
    });
    assert_eq!(pase.map(|p| p.node_id), Some(0));
    let case = events
        .iter()
        .find_map(|e| match e {
            E::SessionEstablished {
                peer,
                kind: SessionKind::Case | SessionKind::CaseResumed,
            } => Some(*peer),
            _ => None,
        })
        .expect("CASE established");
    assert_eq!(case.fabric_index, f);
    assert_ne!(case.node_id, 0);
    assert_ne!(case.session_id, 0);

    let path = AttributePath::new(0, 0x0028, 0x0000);
    let first = w.subscribe_attributes(a, c, vec![path], 60).unwrap();
    assert_eq!(
        take(&seen),
        vec![E::SubscriptionCreated {
            subscription_id: first,
            peer: case,
            max_interval: 60,
        }]
    );

    // Another CASE session from the same peer: the first keeps its
    // subscription.
    let c2 = w.case(a, NODE).expect("CASE again");
    let events = take(&seen);
    assert!(
        matches!(
            events.as_slice(),
            [E::SessionEstablished {
                kind: SessionKind::Case | SessionKind::CaseResumed,
                ..
            }]
        ),
        "{events:?}"
    );

    // KeepSubscriptions false on the new session replaces it.
    let second = w
        .subscribe_attributes_keeping(a, c2, vec![path], 60, false)
        .unwrap();
    let events = take(&seen);
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(
        events[0],
        E::SubscriptionEnded {
            subscription_id: first,
            peer: case,
            reason: SubscriptionEndReason::Replaced,
            was_active: true,
        }
    );
    let E::SubscriptionCreated {
        subscription_id,
        peer,
        ..
    } = events[1]
    else {
        panic!("{events:?}")
    };
    assert_eq!(subscription_id, second);
    assert_ne!(peer.session_id, case.session_id);

    // The peer closes the second session: its subscription moves to the
    // first, the peer's remaining session, and then the session closes.
    let now = w.now;
    w.admins[a].sm.close_session(c2, now);
    w.pump();
    assert_eq!(
        take(&seen),
        vec![
            E::SubscriptionMoved {
                subscription_id: second,
                peer: case,
                from_session_id: peer.session_id,
            },
            E::SessionClosed {
                peer,
                reason: SessionCloseReason::ByPeer,
            },
        ]
    );
    // With no session left, it ends with the last one.
    let now = w.now;
    w.admins[a].sm.close_session(c, now);
    w.pump();
    assert_eq!(
        take(&seen),
        vec![
            E::SubscriptionEnded {
                subscription_id: second,
                peer: case,
                reason: SubscriptionEndReason::SessionClosed,
                was_active: true,
            },
            E::SessionClosed {
                peer: case,
                reason: SessionCloseReason::ByPeer,
            },
        ]
    );
}

// A subscriber that establishes a new CASE session and acts on it (a
// controller that restarted and reconnected, say) gets its subscription's reports there:
// the subscription is the subscriber's, and the publisher picks the session
// that last heard from it. The report says so with SubscriptionMoved.
// req: CORE-8.5-002, CORE-8.5-007
#[test]
fn reports_follow_the_subscriber_to_its_new_session() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let seen = observed(&mut w);
    let label = AttributePath::new(0, 0x0028, 0x0005);
    let id = w.subscribe_attributes(a, c, vec![label], 3600).unwrap();
    w.take_attribute_reports(a);
    let c2 = w.case(a, NODE).expect("CASE again");
    let _ = take(&seen);
    // The subscriber forgets the old session without a word, as a
    // controller that restarted does.
    w.admins[a].sm.layer().remove_session(c);
    // The write arrives on the new session; the change is reported on it.
    let st = w
        .write(a, c2, label, weft_tlv::Value::Utf8("Hall".into()))
        .unwrap();
    assert_eq!(st, vec![Status::SUCCESS]);
    w.advance(std::time::Duration::from_millis(1));
    let reports = w.take_attribute_reports(a);
    assert_eq!(
        reports,
        vec![vec![(label, weft_tlv::Value::Utf8("Hall".into()))]]
    );
    let events = take(&seen);
    assert!(
        matches!(
            events.as_slice(),
            [E::SubscriptionMoved { subscription_id, .. }] if *subscription_id == id
        ),
        "{events:?}"
    );
}
