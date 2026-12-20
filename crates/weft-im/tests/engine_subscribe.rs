//! The Subscribe interaction and Report transactions on the publisher
//! (8.5, 8.6, 2.11.2.2).

mod support;

use std::time::Duration;

use support::*;
use weft_im::engine::{Config, Notice};
use weft_im::model::event::{NewEvent, Timestamp};
use weft_im::*;
use weft_tlv::{Element, Value};

type Peer = weft_im::engine::Peer<u8>;

fn sub(
    paths: Vec<AttributePath>,
    events: Vec<EventPath>,
    floor: u16,
    ceiling: u16,
) -> SubscribeRequest {
    SubscribeRequest {
        keep_subscriptions: true,
        min_interval_floor: floor,
        max_interval_ceiling: ceiling,
        attribute_requests: paths,
        event_requests: events,
        fabric_filtered: true,
        ..Default::default()
    }
}

/// Subscribes and completes priming; returns the SubscriptionId and the
/// priming reports.
fn establish(fx: &mut Fx, x: u32, peer: &Peer, r: &SubscribeRequest) -> (u32, Vec<ReportData>) {
    fx.send(x, peer, r);
    let mut reports = Vec::new();
    loop {
        let m: ReportData = fx.net.only();
        let more = m.more_chunked_messages;
        reports.push(m);
        fx.send(
            x,
            peer,
            &StatusResponse {
                status: Status::SUCCESS,
            },
        );
        if !more {
            break;
        }
    }
    let resp: SubscribeResponse = fx.net.only();
    (resp.subscription_id, reports)
}

fn values(r: &ReportData) -> Vec<(u16, u32, u32, Value)> {
    r.attribute_reports
        .iter()
        .filter_map(|a| match a {
            AttributeReport::Data(d) => Some((
                d.path.endpoint.unwrap(),
                d.path.cluster.unwrap(),
                d.path.attribute.unwrap(),
                d.data.clone(),
            )),
            _ => None,
        })
        .collect()
}

fn set(fx: &mut Fx, endpoint: u16, a: u32, v: Value) {
    fx.probe(endpoint).values.insert(a, v);
    fx.n.changed(endpoint, PROBE, a);
}

fn tick(fx: &mut Fx, by: Duration) {
    fx.now += by;
    fx.n.handle_timeout(&mut fx.net, fx.now);
}

fn ping(fx: &mut Fx, endpoint: u16) -> u64 {
    fx.n.emit(NewEvent {
        priority: Priority::Info,
        endpoint,
        cluster: PROBE,
        event: ev::PING,
        timestamp: Timestamp::System(1),
        fabric: None,
        data: Value::Structure(vec![]),
    })
    .unwrap()
}

// req: CORE-8.5-001, CORE-8.5.2.3-002, CORE-8.5.3.2-001, CORE-8.5.3.2-002, CORE-8.5.3.2-003, CORE-8.5.3.2-004, CORE-8.5.3.2-005, CORE-8.5.3.2-006, CORE-8.4.3.2-041, CORE-8.4.3.3-004, CORE-8.5.2.2-001, CORE-8.5.2.2-002, CORE-8.5.2.2-003, CORE-8.5.2.2-004, CORE-8.5.2.2-005, CORE-8.5.2.2-007, CORE-8.5.2.2-008, CORE-8.5.2.2-009, CORE-8.5.2.2-010, CORE-8.5.3.4-004, CORE-8.4.2.3-001
#[test]
fn priming_then_subscribe_response_activates() {
    let mut fx = Fx::new();
    let peer = case(OPERATOR, 1);
    fx.send(
        20,
        &peer,
        &sub(
            vec![AttributePath::new(1, PROBE, attr::LIMIT)],
            vec![],
            2,
            30,
        ),
    );
    let prime: ReportData = fx.net.only();
    let id = prime.subscription_id.expect("SubscriptionId on priming");
    assert!(!prime.suppress_response);
    assert_eq!(
        values(&prime),
        vec![(1, PROBE, attr::LIMIT, Value::Unsigned(3))]
    );
    // Not active until the subscriber acknowledges priming.
    assert!(fx.n.subscriptions().is_empty());
    fx.send(
        20,
        &peer,
        &StatusResponse {
            status: Status::SUCCESS,
        },
    );
    let resp: SubscribeResponse = fx.net.only();
    assert_eq!(resp.subscription_id, id);
    assert!((2..=3600).contains(&resp.max_interval));
    assert_eq!(fx.n.subscriptions(), vec![id]);
    assert_eq!(
        fx.n.take_notices(),
        vec![Notice::SubscriptionActive {
            id,
            max_interval: resp.max_interval
        }]
    );
    assert_eq!(fx.net.closed, vec![20]);
}

// req: CORE-8.4.3.2-039, CORE-8.5.2.2-007
#[test]
fn a_subscription_to_nothing_is_invalid() {
    let mut fx = Fx::new();
    fx.send(1, &case(OPERATOR, 1), &sub(vec![], vec![], 0, 10));
    assert_eq!(fx.net.status(), Status::INVALID_ACTION);
    // Paths that all fail leave nothing to subscribe to.
    fx.send(
        2,
        &case(OPERATOR, 1),
        &sub(vec![AttributePath::new(1, PROBE, 0x0F00)], vec![], 0, 10),
    );
    assert_eq!(fx.net.status(), Status::INVALID_ACTION);
    assert!(fx.n.subscriptions().is_empty());
}

// req: CORE-8.4.3.2-040
#[test]
fn a_floor_above_the_ceiling_is_invalid() {
    let mut fx = Fx::new();
    fx.send(
        1,
        &case(OPERATOR, 1),
        &sub(
            vec![AttributePath::new(1, PROBE, attr::LIMIT)],
            vec![],
            11,
            10,
        ),
    );
    assert_eq!(fx.net.status(), Status::INVALID_ACTION);
}

// req: CORE-8.5.2.3-001
#[test]
fn keep_subscriptions_false_ends_the_subscribers_others() {
    let mut fx = Fx::new();
    let peer = case(OPERATOR, 1);
    let r = sub(
        vec![AttributePath::new(1, PROBE, attr::LIMIT)],
        vec![],
        0,
        10,
    );
    let (a, _) = establish(&mut fx, 1, &peer, &r);
    let (b, _) = establish(&mut fx, 2, &peer, &r);
    let (other, _) = establish(&mut fx, 3, &case(ADMIN, 1), &r);
    let (c, _) = establish(
        &mut fx,
        4,
        &peer,
        &SubscribeRequest {
            keep_subscriptions: false,
            ..r.clone()
        },
    );
    let mut left = fx.n.subscriptions();
    left.sort();
    assert_eq!(left, vec![other, c]);
    assert!(![a, b].contains(&c));
}

// req: CORE-8.5-002, CORE-8.5-003, CORE-8.5-004, CORE-8.5-006, CORE-8.5-007, CORE-8.5.3.4-002
#[test]
fn changes_are_reported_after_the_min_interval() {
    let mut fx = Fx::new();
    let peer = case(OPERATOR, 1);
    let r = sub(
        vec![AttributePath {
            attribute: None,
            ..AttributePath::new(1, PROBE, 0)
        }],
        vec![],
        5,
        60,
    );
    let (id, _) = establish(&mut fx, 1, &peer, &r);
    set(&mut fx, 1, attr::LIMIT, Value::Unsigned(8));
    // Changes Omitted data is not reported as a delta.
    set(&mut fx, 1, attr::LEVEL, Value::Unsigned(99));
    // Not before the min interval.
    tick(&mut fx, Duration::from_secs(4));
    assert!(fx.net.sent.is_empty());
    tick(&mut fx, Duration::from_secs(1));
    let s = fx.net.sent.last().unwrap().clone();
    // On a new exchange, from the publisher.
    assert_eq!(fx.net.opened.last().unwrap().1, s.exchange);
    let m: ReportData = fx.net.only();
    assert_eq!(m.subscription_id, Some(id));
    assert!(!m.suppress_response);
    assert_eq!(
        values(&m),
        vec![(1, PROBE, attr::LIMIT, Value::Unsigned(8))]
    );
    // With the latest data version.
    let AttributeReport::Data(d) = &m.attribute_reports[0] else {
        panic!()
    };
    assert_eq!(d.data_version, Some(fx.version(1, PROBE)));
    fx.send(
        s.exchange,
        &peer,
        &StatusResponse {
            status: Status::SUCCESS,
        },
    );
    assert!(fx.net.closed.contains(&s.exchange));
}

// req: CORE-8.5-005
#[test]
fn one_report_transaction_at_a_time() {
    let mut fx = Fx::new();
    let peer = case(OPERATOR, 1);
    let (_, _) = establish(
        &mut fx,
        1,
        &peer,
        &sub(
            vec![AttributePath::new(1, PROBE, attr::LIMIT)],
            vec![],
            0,
            60,
        ),
    );
    set(&mut fx, 1, attr::LIMIT, Value::Unsigned(1));
    tick(&mut fx, Duration::from_secs(1));
    let x = fx.net.only::<ReportData>();
    let ex = fx.net.opened.last().unwrap().1;
    let _ = x;
    set(&mut fx, 1, attr::LIMIT, Value::Unsigned(2));
    tick(&mut fx, Duration::from_secs(1));
    assert!(
        fx.net.sent.is_empty(),
        "the first report is not yet complete"
    );
    fx.send(
        ex,
        &peer,
        &StatusResponse {
            status: Status::SUCCESS,
        },
    );
    tick(&mut fx, Duration::from_millis(1));
    assert_eq!(
        values(&fx.net.only()),
        vec![(1, PROBE, attr::LIMIT, Value::Unsigned(2))]
    );
}

// req: CORE-8.5-008, CORE-8.5-009, CORE-8.5-010
#[test]
fn events_wait_for_the_max_interval_and_keepalives_are_empty() {
    let mut fx = Fx::new();
    let peer = case(OPERATOR, 1);
    let (id, _) = establish(
        &mut fx,
        1,
        &peer,
        &sub(vec![], vec![EventPath::new(1, PROBE, ev::PING)], 0, 20),
    );
    let a = ping(&mut fx, 1);
    let b = ping(&mut fx, 1);
    let _ = ping(&mut fx, 2);
    tick(&mut fx, Duration::from_secs(19));
    assert!(fx.net.sent.is_empty(), "non-urgent events wait");
    tick(&mut fx, Duration::from_secs(1));
    let m: ReportData = fx.net.only();
    let nums: Vec<u64> = m
        .event_reports
        .iter()
        .map(|e| {
            if let EventReport::Data(d) = e {
                d.event_number.unwrap()
            } else {
                panic!()
            }
        })
        .collect();
    assert_eq!(nums, vec![a, b]);
    let ex = fx.net.opened.last().unwrap().1;
    fx.send(
        ex,
        &peer,
        &StatusResponse {
            status: Status::SUCCESS,
        },
    );
    // Nothing new: an empty keepalive at the next max interval, which
    // needs no answer.
    tick(&mut fx, Duration::from_secs(20));
    let k: ReportData = fx.net.only();
    assert_eq!(k.subscription_id, Some(id));
    assert!(k.attribute_reports.is_empty() && k.event_reports.is_empty());
    assert!(k.suppress_response);
    tick(&mut fx, Duration::from_secs(20));
    let _: ReportData = fx.net.only();
}

// req: CORE-8.5-011
#[test]
fn an_urgent_event_triggers_a_report() {
    let mut fx = Fx::new();
    let peer = case(OPERATOR, 1);
    let urgent = EventPath {
        is_urgent: Some(true),
        ..EventPath::new(1, PROBE, ev::PING)
    };
    let _ = establish(&mut fx, 1, &peer, &sub(vec![], vec![urgent], 3, 600));
    ping(&mut fx, 1);
    // Still subject to the min interval.
    tick(&mut fx, Duration::from_secs(2));
    assert!(fx.net.sent.is_empty());
    tick(&mut fx, Duration::from_secs(1));
    let m: ReportData = fx.net.only();
    assert_eq!(m.event_reports.len(), 1);
}

// req: CORE-8.5-014, CORE-8.5-016
#[test]
fn an_error_status_ends_the_subscription() {
    let mut fx = Fx::new();
    let peer = case(OPERATOR, 1);
    let (id, _) = establish(
        &mut fx,
        1,
        &peer,
        &sub(
            vec![AttributePath::new(1, PROBE, attr::LIMIT)],
            vec![],
            0,
            60,
        ),
    );
    set(&mut fx, 1, attr::LIMIT, Value::Unsigned(1));
    tick(&mut fx, Duration::from_secs(1));
    let _: ReportData = fx.net.only();
    let ex = fx.net.opened.last().unwrap().1;
    fx.n.take_notices();
    fx.send(
        ex,
        &peer,
        &StatusResponse {
            status: Status::INVALID_SUBSCRIPTION,
        },
    );
    assert!(fx.n.subscriptions().is_empty());
    assert_eq!(fx.n.take_notices(), vec![Notice::SubscriptionEnded(id)]);
    set(&mut fx, 1, attr::LIMIT, Value::Unsigned(2));
    tick(&mut fx, Duration::from_secs(100));
    assert!(fx.net.sent.is_empty());
}

// req: CORE-8.5-015, CORE-8.5-016
#[test]
fn a_report_that_is_not_delivered_ends_the_subscription() {
    let mut fx = Fx::new();
    let peer = case(OPERATOR, 1);
    let _ = establish(
        &mut fx,
        1,
        &peer,
        &sub(
            vec![AttributePath::new(1, PROBE, attr::LIMIT)],
            vec![],
            0,
            60,
        ),
    );
    set(&mut fx, 1, attr::LIMIT, Value::Unsigned(1));
    tick(&mut fx, Duration::from_secs(1));
    let _: ReportData = fx.net.only();
    let ex = fx.net.opened.last().unwrap().1;
    assert_eq!(fx.n.exchange_failed(&mut fx.net, ex), 1);
    assert!(fx.n.subscriptions().is_empty());
    // A closed session takes its subscriptions with it.
    let _ = establish(
        &mut fx,
        2,
        &peer,
        &sub(
            vec![AttributePath::new(1, PROBE, attr::LIMIT)],
            vec![],
            0,
            60,
        ),
    );
    fx.n.session_closed(peer.session);
    assert!(fx.n.subscriptions().is_empty());
}

// req: CORE-2.11.2.2-001, CORE-8.2.5.3-005, CORE-8.2.5.3-006
#[test]
fn every_fabric_gets_three_subscriptions_of_three_paths() {
    let mut fx = Fx::with(Config {
        subscriptions_per_fabric: 3,
        paths_per_subscription: 3,
        ..Config::default()
    });
    let three = vec![
        AttributePath::new(1, PROBE, attr::LIMIT),
        AttributePath::new(1, PROBE, attr::ON_OFF),
        AttributePath::new(2, PROBE, attr::LIMIT),
    ];
    for (x, peer) in [
        (1, case(OPERATOR, 1)),
        (2, case(ADMIN, 1)),
        (3, case(VIEWER, 1)),
    ] {
        let paths = if peer.peer_node == Some(VIEWER) {
            vec![AttributePath::new(1, PROBE, attr::LIMIT); 3]
        } else {
            three.clone()
        };
        establish(&mut fx, x, &peer, &sub(paths, vec![], 0, 60));
    }
    // The other fabric still gets its three.
    for x in 4..7 {
        establish(
            &mut fx,
            x,
            &case(STRANGER, 2),
            &sub(three.clone(), vec![], 0, 60),
        );
    }
    assert_eq!(fx.n.subscriptions().len(), 6);
    // A fourth on fabric 1: no room.
    fx.send(9, &case(OPERATOR, 1), &sub(three.clone(), vec![], 0, 60));
    assert_eq!(fx.net.status(), Status::RESOURCE_EXHAUSTED);
    // More paths than supported, past the guaranteed three.
    let mut four = three.clone();
    four.push(AttributePath::new(2, PROBE, attr::ON_OFF));
    fx.send(10, &case(STRANGER, 2), &sub(four, vec![], 0, 60));
    assert_eq!(fx.net.status(), Status::PATHS_EXHAUSTED);
}

// req: CORE-2.11.2.2-003, CORE-8.5.3.2-005
#[test]
fn the_max_interval_respects_the_publisher_limit() {
    assert_eq!(Config::default().max_interval_limit, 3600);
    let mut fx = Fx::new();
    let peer = case(OPERATOR, 1);
    for (floor, ceiling) in [(0, 0), (0, 10), (10, 10), (5, 7200)] {
        let r = SubscribeRequest {
            keep_subscriptions: false,
            ..sub(
                vec![AttributePath::new(1, PROBE, attr::LIMIT)],
                vec![],
                floor,
                ceiling,
            )
        };
        fx.send(1, &peer, &r);
        let _: ReportData = fx.net.only();
        fx.send(
            1,
            &peer,
            &StatusResponse {
                status: Status::SUCCESS,
            },
        );
        let r: SubscribeResponse = fx.net.only();
        assert!(
            floor <= r.max_interval && r.max_interval <= 3600.max(ceiling),
            "{floor} {ceiling} {}",
            r.max_interval
        );
    }
}

// req: CORE-8.5.3.4-001, CORE-8.5.3.4-003
#[test]
fn a_subscription_covers_its_existent_paths_with_its_filtering() {
    let mut fx = Fx::new();
    let peer = case(ADMIN, 1);
    let mut r = sub(
        vec![
            AttributePath::new(1, PROBE, attr::NOTES),
            AttributePath::new(1, PROBE, 0x0F00),
        ],
        vec![],
        0,
        60,
    );
    r.fabric_filtered = false;
    let (_, priming) = establish(&mut fx, 1, &peer, &r);
    assert_eq!(priming[0].attribute_reports.len(), 2);
    {
        let mut mine = note(1, 2);
        weft_im::model::fabric::load_accessing(&mut mine, accessing(1));
        let mut theirs = note(3, 4);
        weft_im::model::fabric::load_accessing(&mut theirs, accessing(2));
        fx.probe(1).notes = vec![Element::anonymous(mine), Element::anonymous(theirs)];
    }
    fx.n.changed(1, PROBE, attr::NOTES);
    tick(&mut fx, Duration::from_secs(1));
    let m: ReportData = fx.net.only();
    // Unfiltered as requested, with the other fabric's sensitive field
    // hidden; the failed path is not part of the subscription.
    assert_eq!(m.attribute_reports.len(), 1);
    let Value::Array(items) = &values(&m)[0].3 else {
        panic!()
    };
    assert_eq!(items.len(), 2);
    assert_eq!(field(&items[1].value, 2), None);
}

// req: CORE-8.5.3.4-002
#[test]
fn access_is_checked_again_at_each_report() {
    let mut fx = Fx::new();
    let peer = case(VIEWER, 1);
    let _ = establish(
        &mut fx,
        1,
        &peer,
        &sub(
            vec![AttributePath::new(1, PROBE, attr::LIMIT)],
            vec![],
            0,
            60,
        ),
    );
    // The viewer loses its entry.
    fx.n.access_control
        .state
        .acl
        .retain(|e| !e.subjects.contains(&VIEWER));
    set(&mut fx, 1, attr::LIMIT, Value::Unsigned(9));
    tick(&mut fx, Duration::from_secs(1));
    let m: ReportData = fx.net.only();
    assert!(m.attribute_reports.is_empty());
}

/// An endpoint like 1 and 2, with the test cluster, as endpoint 3.
fn third_endpoint(fx: &mut Fx) {
    use std::sync::{Arc, Mutex};
    use weft_im::engine::model::{Cluster, Endpoint};
    let mut data = probe_data();
    data.values.insert(attr::ON_OFF, Value::Bool(true));
    let mut ep = Endpoint {
        device_types: vec![(0x0100, 1)],
        ..Default::default()
    };
    ep.clusters.insert(
        PROBE,
        Cluster {
            instance: probe_instance(4000),
            server: Some(Box::new(Probe(Arc::new(Mutex::new(data))))),
        },
    );
    // The fixture leaves the root node endpoint without a device type.
    fx.n.model.endpoints.get_mut(&0).unwrap().device_types = vec![(0x0016, 1)];
    fx.n.add_endpoint(3, ep, true).unwrap();
}

// A wildcard path's expansion is the existent paths, so an endpoint added
// while the subscription runs brings its matching paths into the
// subscription data: they are reported with their current values, and its
// events are delivered. Paths the subscriber may not read stay out, and
// concrete paths are unaffected.
// req: CORE-8.2.1.6-004, CORE-8.5-004, CORE-8.5.3.4-001
#[test]
fn an_added_endpoint_joins_wildcard_subscriptions() {
    let mut fx = Fx::new();
    let operator = case(OPERATOR, 1);
    let viewer = case(VIEWER, 1);
    let wild = AttributePath {
        endpoint: None,
        ..AttributePath::new(0, PROBE, attr::ON_OFF)
    };
    let urgent = EventPath {
        endpoint: None,
        is_urgent: Some(true),
        ..EventPath::new(0, PROBE, ev::PING)
    };
    let _ = establish(&mut fx, 1, &operator, &sub(vec![wild], vec![urgent], 0, 60));
    let _ = establish(&mut fx, 2, &viewer, &sub(vec![wild], vec![], 0, 60));
    let concrete = case(ADMIN, 1);
    let _ = establish(
        &mut fx,
        3,
        &concrete,
        &sub(
            vec![AttributePath::new(1, PROBE, attr::LEVEL)],
            vec![],
            0,
            60,
        ),
    );
    third_endpoint(&mut fx);
    tick(&mut fx, Duration::from_secs(1));
    let sent = fx.net.take();
    let reports: Vec<ReportData> = sent
        .iter()
        .filter(|s| s.opcode == Opcode::ReportData)
        .map(|s| ReportData::decode(&s.payload).unwrap())
        .filter(|r| !r.attribute_reports.is_empty())
        .collect();
    assert_eq!(
        reports.len(),
        1,
        "only the operator's subscription gains a path"
    );
    assert_eq!(
        values(&reports[0]),
        vec![(3, PROBE, attr::ON_OFF, Value::Bool(true))]
    );
    // Later changes on the new endpoint are deltas like any other.
    for s in sent.iter().filter(|s| s.opcode == Opcode::ReportData) {
        fx.send(
            s.exchange,
            &operator,
            &StatusResponse {
                status: Status::SUCCESS,
            },
        );
    }
    let _ = fx.net.take();
    ping(&mut fx, 3);
    tick(&mut fx, Duration::from_secs(1));
    let m: ReportData = fx.net.only();
    assert_eq!(m.event_reports.len(), 1);
}

// With recording on, each subscription that becomes active or ends is
// kept with its session and subscriber, and why it ended.
// req: CORE-8.5-014, CORE-8.5-015
#[test]
fn subscription_changes_are_recorded_with_their_reason() {
    use weft_im::engine::{SubscriptionChange, SubscriptionChangeKind, SubscriptionEndReason};
    let mut fx = Fx::new();
    fx.n.record_subscription_changes(true);
    let peer = case(OPERATOR, 1);
    let r = sub(
        vec![AttributePath::new(1, PROBE, attr::LIMIT)],
        vec![],
        0,
        60,
    );
    let (id, _) = establish(&mut fx, 1, &peer, &r);
    let change = |id, kind| SubscriptionChange {
        id,
        session: 1u8,
        fabric_index: 1,
        peer_node: Some(OPERATOR),
        kind,
    };
    assert_eq!(
        fx.n.take_subscription_changes(),
        vec![change(
            id,
            SubscriptionChangeKind::Active { max_interval: 60 }
        )]
    );
    set(&mut fx, 1, attr::LIMIT, Value::Unsigned(1));
    tick(&mut fx, Duration::from_secs(1));
    let _: ReportData = fx.net.only();
    let ex = fx.net.opened.last().unwrap().1;
    fx.send(
        ex,
        &peer,
        &StatusResponse {
            status: Status::INVALID_SUBSCRIPTION,
        },
    );
    let _ = fx.net.take();
    assert_eq!(
        fx.n.take_subscription_changes(),
        vec![change(
            id,
            SubscriptionChangeKind::Ended {
                reason: SubscriptionEndReason::SubscriberStatus(Status::INVALID_SUBSCRIPTION),
                primed: true,
            }
        )]
    );
    // A report the message layer gives up on.
    let (id, _) = establish(&mut fx, 2, &peer, &r);
    let _ = fx.n.take_subscription_changes();
    set(&mut fx, 1, attr::LIMIT, Value::Unsigned(2));
    tick(&mut fx, Duration::from_secs(1));
    let _: ReportData = fx.net.only();
    let ex = fx.net.opened.last().unwrap().1;
    fx.n.exchange_failed(&mut fx.net, ex);
    assert_eq!(
        fx.n.take_subscription_changes(),
        vec![change(
            id,
            SubscriptionChangeKind::Ended {
                reason: SubscriptionEndReason::ReportFailed,
                primed: true,
            }
        )]
    );
}

// A report the subscriber leaves unacknowledged on one session, when it
// has moved to another, goes again there: the subscription is moved, not
// ended, and the next report re-synchronizes it with all its data.
// req: CORE-8.5-015
#[test]
fn an_unacknowledged_report_follows_the_subscriber_to_its_new_session() {
    use weft_im::engine::{SubscriptionChangeKind, SubscriptionEndReason};
    let mut fx = Fx::new();
    fx.n.record_subscription_changes(true);
    let peer = case(OPERATOR, 1);
    let r = sub(
        vec![
            AttributePath::new(1, PROBE, attr::LIMIT),
            AttributePath::new(1, PROBE, attr::LEVEL),
        ],
        vec![],
        0,
        60,
    );
    let (id, _) = establish(&mut fx, 1, &peer, &r);
    let _ = fx.n.take_subscription_changes();
    set(&mut fx, 1, attr::LIMIT, Value::Unsigned(1));
    tick(&mut fx, Duration::from_secs(1));
    let _: ReportData = fx.net.only();
    let ex = fx.net.opened.last().unwrap().1;
    fx.net.moved.insert(1, 2);
    assert_eq!(fx.n.exchange_failed(&mut fx.net, ex), 0);
    assert_eq!(fx.n.subscriptions().len(), 1);
    let changes = fx.n.take_subscription_changes();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].session, 2);
    assert_eq!(changes[0].kind, SubscriptionChangeKind::Moved { from: 1 });
    tick(&mut fx, Duration::from_secs(1));
    let m: ReportData = fx.net.only();
    assert_eq!(fx.net.opened.last().unwrap().0, 2);
    assert_eq!(m.subscription_id, Some(id));
    let mut got: Vec<u32> = values(&m).iter().map(|v| v.2).collect();
    got.sort_unstable();
    assert_eq!(got, vec![attr::LEVEL, attr::LIMIT]);
    // With nowhere to go, a failed report ends it.
    let ex = fx.net.opened.last().unwrap().1;
    assert_eq!(fx.n.exchange_failed(&mut fx.net, ex), 1);
    assert!(matches!(
        fx.n.take_subscription_changes()[0].kind,
        SubscriptionChangeKind::Ended {
            reason: SubscriptionEndReason::ReportFailed,
            ..
        }
    ));
}

// An endpoint hidden from a fabric leaves that fabric's subscriptions:
// neither its data nor its events reach them, while other fabrics' go on.
// Shown again, it rejoins their wildcard paths with its current values,
// as an added endpoint does.
// req: CORE-8.2.1.6-004, CORE-8.5-004, CORE-8.5.3.4-001
#[test]
fn a_hidden_endpoint_leaves_only_that_fabrics_subscriptions() {
    let mut fx = Fx::new();
    let mine = case(OPERATOR, 1);
    let theirs = case(STRANGER, 2);
    let wild = AttributePath {
        endpoint: None,
        ..AttributePath::new(0, PROBE, attr::LIMIT)
    };
    let pings = EventPath {
        endpoint: None,
        ..EventPath::new(0, PROBE, ev::PING)
    };
    let (hidden_from, primed) =
        establish(&mut fx, 1, &theirs, &sub(vec![wild], vec![pings], 0, 60));
    assert_eq!(values(&primed[0]).len(), 2);
    let (seeing, _) = establish(&mut fx, 2, &mine, &sub(vec![wild], vec![pings], 0, 60));
    assert!(fx.n.set_hidden(2, std::collections::BTreeSet::from([1])));
    // Each report by its SubscriptionId, acknowledged.
    let report_to = |fx: &mut Fx, by: Duration| -> Vec<(u32, ReportData)> {
        tick(fx, by);
        let sent = fx.net.take();
        let mut out = Vec::new();
        for s in sent.iter().filter(|s| s.opcode == Opcode::ReportData) {
            let r = ReportData::decode(&s.payload).unwrap();
            let id = r.subscription_id.unwrap();
            let peer = if id == hidden_from { &theirs } else { &mine };
            fx.send(
                s.exchange,
                peer,
                &StatusResponse {
                    status: Status::SUCCESS,
                },
            );
            out.push((id, r));
        }
        let _ = fx.net.take();
        out
    };
    let _ = report_to(&mut fx, Duration::from_secs(1));
    set(&mut fx, 1, attr::LIMIT, Value::Unsigned(7));
    ping(&mut fx, 1);
    let reports = report_to(&mut fx, Duration::from_secs(1));
    let with_data: Vec<_> = reports
        .iter()
        .filter(|(_, r)| !r.attribute_reports.is_empty() || !r.event_reports.is_empty())
        .collect();
    assert_eq!(with_data.len(), 1, "only fabric 1 hears of endpoint 1");
    assert_eq!(with_data[0].0, seeing);
    assert_eq!(
        values(&with_data[0].1),
        vec![(1, PROBE, attr::LIMIT, Value::Unsigned(7))]
    );
    assert_eq!(with_data[0].1.event_reports.len(), 1);
    // Shown again: fabric 2 gets the endpoint's current value.
    assert!(fx.n.set_hidden(2, std::collections::BTreeSet::new()));
    let reports = report_to(&mut fx, Duration::from_secs(1));
    assert!(reports.iter().any(|(id, r)| *id == hidden_from
        && values(r) == vec![(1, PROBE, attr::LIMIT, Value::Unsigned(7))]));
}
