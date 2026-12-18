//! The Read interaction on the server (8.4, 8.2.1, 8.9.2, 8.9.3, 10.7.3).

mod support;

use support::*;
use weft_im::acl::{Restriction, RestrictionEntry, RestrictionType};
use weft_im::clusters::access_control;
use weft_im::engine::Config;
use weft_im::model::cluster::global;
use weft_im::model::event::{NewEvent, Timestamp};
use weft_im::path::wildcard_flags as wf;
use weft_im::*;
use weft_tlv::{Element, Value};

fn read(paths: Vec<AttributePath>) -> ReadRequest {
    ReadRequest {
        attribute_requests: paths,
        fabric_filtered: true,
        ..Default::default()
    }
}

fn data(r: &ReportData) -> Vec<(u16, u32, u32, Value)> {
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

fn statuses(r: &ReportData) -> Vec<(AttributePath, Status)> {
    r.attribute_reports
        .iter()
        .filter_map(|a| match a {
            AttributeReport::Status(s) => Some((s.path, s.status.status)),
            _ => None,
        })
        .collect()
}

fn one_status(fx: &mut Fx, peer: &Peer, p: AttributePath) -> Status {
    fx.send(1, peer, &read(vec![p]));
    let r: ReportData = fx.net.only();
    let s = statuses(&r);
    assert_eq!(s.len(), 1, "{r:?}");
    s[0].1
}

type Peer = weft_im::engine::Peer<u8>;

// req: CORE-8.4.2.3-001, CORE-8.4.2.3-002, CORE-8.4.3.2-002, CORE-8.4.3.2-003, CORE-8.4.3.2-005, CORE-8.4.3.2-019, CORE-8.4.3.2-023, CORE-8.4.3.2-001, CORE-8.4.3.2-042, CORE-8.4.3.3-001, CORE-8.4.3.3-003, CORE-8.4.3.3-005, CORE-8.9.2.8-002, CORE-8.9.2.9-001, CORE-10.6.4.3-001, CORE-8.2.1.1-001, CORE-8.2.1.1-002, CORE-8.2.1.5-001, CORE-8.2.1.7-001, CORE-8.9.1-001, CORE-8.9.1-002, CORE-8.9.2.1-003, CORE-8.2.3.1-001, CORE-8.2.5.2-001, CORE-8.2.5.2-003, CORE-8.2.5.2-004, CORE-8.2.5.2-005, CORE-8.2.5.2-006, CORE-8.2.5.3-001, CORE-8.4.2.2-002
#[test]
fn a_concrete_read_reports_the_value_with_its_data_version() {
    let mut fx = Fx::new();
    let peer = case(VIEWER, 1);
    fx.send(
        41,
        &peer,
        &read(vec![AttributePath::new(1, PROBE, attr::LIMIT)]),
    );
    // The report goes back on the request's exchange: the same
    // transaction, to the requester.
    assert_eq!(fx.net.sent[0].exchange, 41);
    assert_eq!(fx.net.closed, vec![41]);
    let r: ReportData = fx.net.only();
    assert_eq!(r.subscription_id, None);
    assert!(r.suppress_response);
    assert!(!r.more_chunked_messages);
    let AttributeReport::Data(d) = &r.attribute_reports[0] else {
        panic!("data")
    };
    assert_eq!(d.path, AttributePath::new(1, PROBE, attr::LIMIT));
    assert_eq!(d.data, Value::Unsigned(3));
    assert_eq!(d.data_version, Some(fx.version(1, PROBE)));

    // A Node naming this node is the same path.
    let p = AttributePath {
        node: Some(LOCAL),
        ..AttributePath::new(1, PROBE, attr::LIMIT)
    };
    fx.send(42, &peer, &read(vec![p]));
    let r: ReportData = fx.net.only();
    assert_eq!(data(&r), vec![(1, PROBE, attr::LIMIT, Value::Unsigned(3))]);

    // A list is reported whole, with its entries.
    fx.probe(1).values.insert(
        attr::BIG,
        Value::Array(vec![Element::anonymous(Value::Bytes(vec![1; 4]))]),
    );
    fx.send(
        43,
        &peer,
        &read(vec![AttributePath::new(1, PROBE, attr::BIG)]),
    );
    let r: ReportData = fx.net.only();
    assert_eq!(
        data(&r)[0].3,
        Value::Array(vec![Element::anonymous(Value::Bytes(vec![1; 4]))])
    );
}

// req: CORE-8.4.3.2-008, CORE-8.4.3.2-009, CORE-8.4.3.2-010, CORE-8.4.3.2-011, CORE-8.4.3.2-012, CORE-8.4.3.2-015
#[test]
fn a_concrete_path_to_nothing_reports_why() {
    let mut fx = Fx::new();
    let peer = case(ADMIN, 1);
    let other = AttributePath {
        node: Some(0x99),
        ..AttributePath::new(1, PROBE, attr::LIMIT)
    };
    assert_eq!(one_status(&mut fx, &peer, other), Status::UNSUPPORTED_NODE);
    assert_eq!(
        one_status(&mut fx, &peer, AttributePath::new(9, PROBE, attr::LIMIT)),
        Status::UNSUPPORTED_ENDPOINT
    );
    assert_eq!(
        one_status(&mut fx, &peer, AttributePath::new(1, 0x0006, 0)),
        Status::UNSUPPORTED_CLUSTER
    );
    assert_eq!(
        one_status(&mut fx, &peer, AttributePath::new(1, PROBE, 0x0F00)),
        Status::UNSUPPORTED_ATTRIBUTE
    );
    assert_eq!(
        one_status(
            &mut fx,
            &peer,
            AttributePath::new(1, PROBE, attr::WRITE_ONLY)
        ),
        Status::UNSUPPORTED_READ
    );
    // The status path is the concrete path, and no data follows it.
    fx.send(
        1,
        &peer,
        &read(vec![
            AttributePath::new(1, PROBE, 0x0F00),
            AttributePath::new(1, PROBE, attr::LIMIT),
        ]),
    );
    let r: ReportData = fx.net.only();
    assert_eq!(
        statuses(&r),
        vec![(
            AttributePath::new(1, PROBE, 0x0F00),
            Status::UNSUPPORTED_ATTRIBUTE
        )]
    );
    assert_eq!(data(&r).len(), 1);
}

// req: CORE-8.4.3.2-006, CORE-8.4.3.2-013, CORE-8.4.3.2-007, CORE-8.4.3.2-014
#[test]
fn access_is_checked_at_view_then_at_the_attributes_privilege() {
    let mut fx = Fx::new();
    // No privilege at all on endpoint 2: denied before existence is
    // considered, even for a missing attribute.
    let viewer = case(VIEWER, 1);
    assert_eq!(
        one_status(&mut fx, &viewer, AttributePath::new(2, PROBE, attr::LIMIT)),
        Status::UNSUPPORTED_ACCESS
    );
    assert_eq!(
        one_status(&mut fx, &viewer, AttributePath::new(2, PROBE, 0x0F00)),
        Status::UNSUPPORTED_ACCESS
    );
    // View on endpoint 0 is not enough for the ACL attribute (Administer).
    let operator = case(OPERATOR, 1);
    assert_eq!(
        one_status(
            &mut fx,
            &operator,
            AttributePath::new(0, access_control::ID, access_control::attr::ACL)
        ),
        Status::UNSUPPORTED_ACCESS
    );
    // An ARL restriction makes it ACCESS_RESTRICTED. The ARL does not
    // depend on the privilege, so the first check already finds it.
    fx.n.model.restrictable.insert((2, PROBE));
    fx.n.access_control.feature_map |= access_control::feature::MANAGED_DEVICE;
    fx.n.access_control.set_arl(
        1,
        vec![RestrictionEntry {
            fabric_index: Some(1),
            endpoint: 2,
            cluster: PROBE,
            restrictions: vec![Restriction {
                kind: RestrictionType::AttributeAccessForbidden,
                id: Some(attr::LIMIT),
            }],
        }],
    );
    assert_eq!(
        one_status(
            &mut fx,
            &operator,
            AttributePath::new(2, PROBE, attr::LIMIT)
        ),
        Status::ACCESS_RESTRICTED
    );
    // Unrestricted elsewhere.
    fx.send(
        1,
        &operator,
        &read(vec![AttributePath::new(1, PROBE, attr::LIMIT)]),
    );
    assert_eq!(data(&fx.net.only()).len(), 1);
}

// req: CORE-8.2.1.4-001, CORE-8.2.1.4-002, CORE-8.2.1.6-003, CORE-8.2.1.6-004, CORE-8.9.2.1-001, CORE-8.4.3.2-016, CORE-8.4.3.2-017, CORE-8.4.2.2-003, CORE-8.9.2.1-002
#[test]
fn a_wildcard_expands_to_the_readable_accessible_existent_paths() {
    let mut fx = Fx::new();
    // All attributes of the cluster on endpoint 1, in ID order, without
    // the write-only one.
    let peer = case(OPERATOR, 1);
    fx.send(
        1,
        &peer,
        &read(vec![AttributePath {
            attribute: None,
            ..AttributePath::new(1, PROBE, 0)
        }]),
    );
    let r: ReportData = fx.net.only();
    assert!(statuses(&r).is_empty());
    let ids: Vec<u32> = data(&r).iter().map(|d| d.2).collect();
    let mut want: Vec<u32> =
        fx.n.model
            .cluster(1, PROBE)
            .unwrap()
            .instance
            .attributes
            .clone();
    want.retain(|a| *a != attr::WRITE_ONLY);
    assert_eq!(ids, want);
    // A viewer of endpoint 1 only gets endpoint 1 from a wildcard
    // endpoint: the rest is silently discarded.
    let viewer = case(VIEWER, 1);
    fx.send(
        2,
        &viewer,
        &read(vec![AttributePath {
            endpoint: None,
            ..AttributePath::new(0, PROBE, attr::LIMIT)
        }]),
    );
    let r: ReportData = fx.net.only();
    assert_eq!(data(&r), vec![(1, PROBE, attr::LIMIT, Value::Unsigned(3))]);
    // A wildcard that matches nothing reports nothing.
    fx.send(
        3,
        &peer,
        &read(vec![AttributePath {
            endpoint: None,
            ..AttributePath::new(0, 0x0006, 0)
        }]),
    );
    let r: ReportData = fx.net.only();
    assert!(r.attribute_reports.is_empty());
}

// req: CORE-8.4.3.2-004, CORE-8.4.2.2-003
#[test]
fn an_invalid_read_path_ends_the_interaction() {
    let mut fx = Fx::new();
    let peer = case(ADMIN, 1);
    // A wildcard cluster with a non-global attribute.
    let bad = AttributePath {
        cluster: None,
        ..AttributePath::new(1, 0, attr::LIMIT)
    };
    fx.send(
        5,
        &peer,
        &read(vec![AttributePath::new(1, PROBE, attr::LIMIT), bad]),
    );
    assert_eq!(fx.net.status(), Status::INVALID_ACTION);
    assert_eq!(fx.net.closed, vec![5]);
    // ListIndex has no meaning in a read.
    fx.send(
        6,
        &peer,
        &read(vec![AttributePath::new(1, PROBE, attr::BIG).append()]),
    );
    assert_eq!(fx.net.status(), Status::INVALID_ACTION);
    // A global attribute on a wildcard cluster is valid.
    let ok = AttributePath {
        endpoint: None,
        cluster: None,
        ..AttributePath::new(0, 0, global::CLUSTER_REVISION)
    };
    fx.send(7, &peer, &read(vec![ok]));
    let r: ReportData = fx.net.only();
    let revs: Vec<(u16, u32)> = data(&r).iter().map(|d| (d.0, d.1)).collect();
    assert_eq!(
        revs,
        vec![(0, access_control::ID), (1, PROBE), (2, PROBE), (2, CUSTOM)]
    );
}

fn flagged(flags: u32, version: Option<u32>) -> AttributePath {
    AttributePath {
        endpoint: None,
        cluster: None,
        attribute: None,
        wildcard_path_flags: Some(flags),
        wildcard_filter_configuration_version: version,
        ..Default::default()
    }
}

fn expand(fx: &mut Fx, p: AttributePath) -> Vec<(u16, u32, u32)> {
    fx.send(1, &case(ADMIN, 1), &read(vec![p]));
    let mut all = Vec::new();
    // Follow the chunks.
    loop {
        let r: ReportData = fx.net.only();
        all.extend(data(&r).into_iter().map(|d| (d.0, d.1, d.2)));
        if !r.more_chunked_messages {
            break;
        }
        fx.send(
            1,
            &case(ADMIN, 1),
            &StatusResponse {
                status: Status::SUCCESS,
            },
        );
    }
    all
}

// req: CORE-8.2.1.6-005, CORE-8.2.1.7-002, CORE-8.9.2.1-004, CORE-8.9.2.3-001, CORE-8.9.2.4-001, CORE-7.7.4-001
#[test]
fn wildcard_path_flags_omit_paths_from_an_expansion() {
    let mut fx = Fx::new();
    fx.net.budget = 1 << 16;
    let all = expand(&mut fx, flagged(0, None));
    // Absent flags are no flags.
    assert_eq!(
        all,
        expand(
            &mut fx,
            AttributePath {
                endpoint: None,
                cluster: None,
                attribute: None,
                ..Default::default()
            }
        )
    );
    let without = |pred: &dyn Fn(&(u16, u32, u32)) -> bool| {
        all.iter().copied().filter(|p| !pred(p)).collect::<Vec<_>>()
    };
    let lists = [
        global::GENERATED_COMMAND_LIST,
        global::ACCEPTED_COMMAND_LIST,
        global::ATTRIBUTE_LIST,
    ];
    assert_eq!(
        expand(&mut fx, flagged(wf::SKIP_ROOT_NODE, None)),
        without(&|p| p.0 == 0)
    );
    assert_eq!(
        expand(&mut fx, flagged(wf::SKIP_GLOBAL_ATTRIBUTES, None)),
        without(&|p| lists.contains(&p.2))
    );
    assert_eq!(
        expand(&mut fx, flagged(wf::SKIP_ATTRIBUTE_LIST, None)),
        without(&|p| p.2 == global::ATTRIBUTE_LIST)
    );
    assert_eq!(
        expand(&mut fx, flagged(wf::SKIP_COMMAND_LISTS, None)),
        without(&|p| p.2 == global::GENERATED_COMMAND_LIST || p.2 == global::ACCEPTED_COMMAND_LIST)
    );
    assert_eq!(
        expand(&mut fx, flagged(wf::SKIP_CUSTOM_ELEMENTS, None)),
        without(&|p| p.1 == CUSTOM || p.2 == attr::CUSTOM)
    );
    assert_eq!(
        expand(&mut fx, flagged(wf::SKIP_FIXED_ATTRIBUTES, None)),
        without(&|p| fx_quality(p, weft_im::model::cluster::quality::FIXED))
    );
    assert_eq!(
        expand(&mut fx, flagged(wf::SKIP_CHANGES_OMITTED_ATTRIBUTES, None)),
        without(&|p| p.1 == PROBE && p.2 == attr::LEVEL)
    );
    assert_eq!(
        expand(&mut fx, flagged(wf::SKIP_DIAGNOSTICS_CLUSTERS, None)),
        without(&|p| p.1 == CUSTOM)
    );
    // The flags apply while the filter version is at least the current
    // ConfigurationVersion (5); all ones means the current one.
    assert_eq!(
        expand(&mut fx, flagged(wf::SKIP_ROOT_NODE, Some(5))),
        without(&|p| p.0 == 0)
    );
    assert_eq!(
        expand(&mut fx, flagged(wf::SKIP_ROOT_NODE, Some(9))),
        without(&|p| p.0 == 0)
    );
    assert_eq!(
        expand(&mut fx, flagged(wf::SKIP_ROOT_NODE, Some(u32::MAX))),
        without(&|p| p.0 == 0)
    );
    assert_eq!(expand(&mut fx, flagged(wf::SKIP_ROOT_NODE, Some(4))), all);
    // A concrete path is not an expansion: flags do not apply.
    let concrete = AttributePath {
        wildcard_path_flags: Some(wf::SKIP_ROOT_NODE),
        ..AttributePath::new(0, access_control::ID, 2)
    };
    assert_eq!(expand(&mut fx, concrete), vec![(0, access_control::ID, 2)]);
}

fn fx_quality(p: &(u16, u32, u32), q: u16) -> bool {
    let def = if p.1 == PROBE {
        &PROBE_DEF
    } else if p.1 == CUSTOM {
        &CUSTOM_DEF
    } else {
        &access_control::DEF
    };
    def.attribute(p.2).is_some_and(|a| a.has(q))
}

// req: CORE-8.4.3.2-018, CORE-8.9.2.10-001
#[test]
fn data_version_filters_skip_clusters_whose_version_matches() {
    let mut fx = Fx::new();
    let peer = case(ADMIN, 1);
    let v1 = fx.version(1, PROBE);
    let p = AttributePath {
        endpoint: None,
        ..AttributePath::new(0, PROBE, attr::LIMIT)
    };
    let filter = |e: u16, v: u32| DataVersionFilter {
        path: ClusterPath::new(e, PROBE),
        data_version: v,
    };
    let mut r = read(vec![p]);
    r.data_version_filters = vec![filter(1, v1)];
    fx.send(1, &peer, &r);
    assert_eq!(
        data(&fx.net.only()).iter().map(|d| d.0).collect::<Vec<_>>(),
        vec![2]
    );
    // A stale version does not filter.
    r.data_version_filters = vec![filter(1, v1.wrapping_sub(1))];
    fx.send(2, &peer, &r);
    assert_eq!(
        data(&fx.net.only()).iter().map(|d| d.0).collect::<Vec<_>>(),
        vec![1, 2]
    );
    // All matching filters must match.
    r.data_version_filters = vec![filter(1, v1), filter(1, v1.wrapping_add(7))];
    fx.send(3, &peer, &r);
    assert_eq!(
        data(&fx.net.only()).iter().map(|d| d.0).collect::<Vec<_>>(),
        vec![1, 2]
    );
}

// req: CORE-8.4.3.2-020, CORE-8.4.3.2-021, CORE-8.4.3.2-022, CORE-8.4.3.3-002, CORE-8.5.3.4-003, CORE-7.5.3-004, CORE-7.5.3-005
#[test]
fn fabric_scoped_lists_are_filtered_or_masked() {
    let mut fx = Fx::new();
    {
        let mut p = fx.probe(1);
        let mut a = note(10, 11);
        weft_im::model::fabric::load_accessing(&mut a, accessing(1));
        let mut b = note(20, 21);
        weft_im::model::fabric::load_accessing(&mut b, accessing(2));
        p.notes = vec![Element::anonymous(a), Element::anonymous(b)];
    }
    let path = AttributePath::new(1, PROBE, attr::NOTES);
    let peer = case(ADMIN, 1);
    // Filtered: the accessing fabric's entries only.
    fx.send(1, &peer, &read(vec![path]));
    let Value::Array(items) = data(&fx.net.only())[0].3.clone() else {
        panic!()
    };
    assert_eq!(items.len(), 1);
    assert_eq!(field(&items[0].value, 1), Some(&Value::Unsigned(10)));
    assert_eq!(field(&items[0].value, 2), Some(&Value::Unsigned(11)));
    // Every entry carries its FabricIndex, never 0 or null.
    assert_eq!(field(&items[0].value, 0xFE), Some(&Value::Unsigned(1)));
    // Unfiltered: every entry, the other fabric's without its
    // fabric-sensitive field.
    let mut r = read(vec![path]);
    r.fabric_filtered = false;
    fx.send(2, &peer, &r);
    let Value::Array(items) = data(&fx.net.only())[0].3.clone() else {
        panic!()
    };
    assert_eq!(items.len(), 2);
    assert_eq!(field(&items[1].value, 1), Some(&Value::Unsigned(20)));
    assert_eq!(field(&items[1].value, 2), None);
    assert_eq!(field(&items[1].value, 0xFE), Some(&Value::Unsigned(2)));
    // A fabric-sensitive attribute is filtered regardless.
    let mut r = read(vec![AttributePath::new(1, PROBE, attr::SENSITIVE_NOTES)]);
    r.fabric_filtered = false;
    fx.send(3, &peer, &r);
    let Value::Array(items) = data(&fx.net.only())[0].3.clone() else {
        panic!()
    };
    assert_eq!(items.len(), 1, "fabric 1's entry only");
    // The ACL is fabric-scoped, not fabric-sensitive ("RW A F", 9.10.6):
    // unfiltered, the other fabric's entries show as FabricIndex alone.
    let mut r = read(vec![AttributePath::new(
        0,
        access_control::ID,
        access_control::attr::ACL,
    )]);
    r.fabric_filtered = false;
    fx.send(4, &peer, &r);
    let Value::Array(items) = data(&fx.net.only())[0].3.clone() else {
        panic!()
    };
    let others: Vec<_> = items
        .iter()
        .filter(|e| field(&e.value, 0xFE) != Some(&Value::Unsigned(1)))
        .collect();
    assert!(!others.is_empty() && items.len() > others.len());
    for e in others {
        let Value::Structure(m) = &e.value else {
            panic!()
        };
        assert_eq!(m.len(), 1, "FabricIndex only: {m:?}");
    }
}

fn event_read(paths: Vec<EventPath>) -> ReadRequest {
    ReadRequest {
        event_requests: paths,
        fabric_filtered: true,
        ..Default::default()
    }
}

fn event_statuses(r: &ReportData) -> Vec<Status> {
    r.event_reports
        .iter()
        .filter_map(|e| match e {
            EventReport::Status(s) => Some(s.status.status),
            _ => None,
        })
        .collect()
}

fn event_numbers(r: &ReportData) -> Vec<(u32, u64)> {
    r.event_reports
        .iter()
        .filter_map(|e| match e {
            EventReport::Data(d) => Some((d.path.event.unwrap(), d.event_number.unwrap())),
            _ => None,
        })
        .collect()
}

fn emit(fx: &mut Fx, endpoint: u16, event: u32, fabric: Option<u8>) -> u64 {
    let data = match fabric {
        Some(f) => Value::Structure(vec![Element::new(
            weft_tlv::Tag::Context(0xFE),
            Value::Unsigned(f.into()),
        )]),
        None => Value::Structure(vec![]),
    };
    let priority = if event == ev::AUDIT {
        Priority::Critical
    } else {
        Priority::Info
    };
    fx.n.emit(NewEvent {
        priority,
        endpoint,
        cluster: PROBE,
        event,
        timestamp: Timestamp::System(1),
        fabric,
        data,
    })
    .unwrap()
}

// req: CORE-8.4.3.2-024, CORE-8.4.3.2-025, CORE-8.4.3.2-028, CORE-8.4.3.2-029, CORE-8.4.3.2-030, CORE-8.4.3.2-031, CORE-8.4.3.2-034, CORE-8.4.3.2-026, CORE-8.4.3.2-032, CORE-8.4.3.2-027, CORE-8.4.3.2-033, CORE-8.2.1.9-001
#[test]
fn concrete_event_paths_report_why_they_fail() {
    let mut fx = Fx::new();
    let admin = case(ADMIN, 1);
    let one = |fx: &mut Fx, peer: &Peer, p: EventPath| {
        fx.send(1, peer, &event_read(vec![p]));
        event_statuses(&fx.net.only())
    };
    let other = EventPath {
        node: Some(0x99),
        ..EventPath::new(1, PROBE, ev::PING)
    };
    assert_eq!(one(&mut fx, &admin, other), vec![Status::UNSUPPORTED_NODE]);
    assert_eq!(
        one(&mut fx, &admin, EventPath::new(9, PROBE, ev::PING)),
        vec![Status::UNSUPPORTED_ENDPOINT]
    );
    assert_eq!(
        one(&mut fx, &admin, EventPath::new(1, 0x0006, 0)),
        vec![Status::UNSUPPORTED_CLUSTER]
    );
    assert_eq!(
        one(&mut fx, &admin, EventPath::new(1, PROBE, 0x40)),
        vec![Status::UNSUPPORTED_EVENT]
    );
    // View fails on endpoint 2 for the viewer; Administer fails for Audit.
    assert_eq!(
        one(
            &mut fx,
            &case(VIEWER, 1),
            EventPath::new(2, PROBE, ev::PING)
        ),
        vec![Status::UNSUPPORTED_ACCESS]
    );
    assert_eq!(
        one(
            &mut fx,
            &case(OPERATOR, 1),
            EventPath::new(1, PROBE, ev::AUDIT)
        ),
        vec![Status::UNSUPPORTED_ACCESS]
    );
    // ARL EventForbidden.
    fx.n.model.restrictable.insert((1, PROBE));
    fx.n.access_control.set_arl(
        1,
        vec![RestrictionEntry {
            fabric_index: Some(1),
            endpoint: 1,
            cluster: PROBE,
            restrictions: vec![Restriction {
                kind: RestrictionType::EventForbidden,
                id: None,
            }],
        }],
    );
    assert_eq!(
        one(&mut fx, &admin, EventPath::new(1, PROBE, ev::PING)),
        vec![Status::ACCESS_RESTRICTED]
    );
}

// req: CORE-8.4.3.2-035, CORE-8.4.2.2-004
#[test]
fn an_invalid_event_path_ends_the_interaction() {
    let mut fx = Fx::new();
    let bad = EventPath {
        cluster: None,
        ..EventPath::new(1, 0, ev::PING)
    };
    fx.send(1, &case(ADMIN, 1), &event_read(vec![bad]));
    assert_eq!(fx.net.status(), Status::INVALID_ACTION);
}

// req: CORE-8.4.3.2-036, CORE-8.4.3.2-037, CORE-8.4.3.2-038, CORE-8.9.3.4-001, CORE-8.9.3.4-002, CORE-8.9.3.4-003, CORE-8.9.3.5-001, CORE-8.5-009
#[test]
fn events_are_reported_in_order_and_filtered() {
    let mut fx = Fx::new();
    let a = emit(&mut fx, 1, ev::PING, None);
    let b = emit(&mut fx, 2, ev::PING, None);
    let c = emit(&mut fx, 1, ev::PRIVATE, Some(1));
    let d = emit(&mut fx, 1, ev::PRIVATE, Some(2));
    let e = emit(&mut fx, 1, ev::AUDIT, None);
    let all = EventPath {
        endpoint: None,
        cluster: None,
        event: None,
        ..Default::default()
    };
    // The admin of fabric 1 sees everything but fabric 2's private event.
    fx.send(1, &case(ADMIN, 1), &event_read(vec![all]));
    let r: ReportData = fx.net.only();
    assert_eq!(
        event_numbers(&r),
        vec![
            (ev::PING, a),
            (ev::PING, b),
            (ev::PRIVATE, c),
            (ev::AUDIT, e)
        ]
    );
    for x in &r.event_reports {
        let EventReport::Data(x) = x else { panic!() };
        assert_eq!(x.path.is_urgent, None);
        assert!(x.path.endpoint.is_some() && x.path.cluster.is_some());
    }
    // The viewer: endpoint 1 only (endpoint 2 silently discarded), and
    // not the Audit event.
    fx.send(2, &case(VIEWER, 1), &event_read(vec![all]));
    assert_eq!(
        event_numbers(&fx.net.only()),
        vec![(ev::PING, a), (ev::PRIVATE, c)]
    );
    // Fabric 2 sees its own private event.
    fx.send(
        3,
        &case(STRANGER, 2),
        &event_read(vec![EventPath::new(1, PROBE, ev::PRIVATE)]),
    );
    assert_eq!(event_numbers(&fx.net.only()), vec![(ev::PRIVATE, d)]);
    // EventMin for this node.
    let mut r = event_read(vec![all]);
    r.event_filters = vec![EventFilter {
        node: None,
        event_min: c,
    }];
    fx.send(4, &case(ADMIN, 1), &r);
    assert_eq!(
        event_numbers(&fx.net.only()),
        vec![(ev::PRIVATE, c), (ev::AUDIT, e)]
    );
    // A filter for another node does not apply.
    r.event_filters = vec![EventFilter {
        node: Some(0x99),
        event_min: e,
    }];
    fx.send(5, &case(ADMIN, 1), &r);
    assert_eq!(event_numbers(&fx.net.only()).len(), 4);
}

// req: CORE-8.4.2.2-001, CORE-8.4.2.2-005, CORE-8.3.1.2-001, CORE-8.3.1.2-002, CORE-8.2.1.9-002
#[test]
fn a_groupcast_read_is_not_answered() {
    let mut fx = Fx::new();
    fx.send(
        1,
        &group(1, GROUP),
        &read(vec![AttributePath::new(1, PROBE, attr::LIMIT)]),
    );
    fx.send(
        2,
        &group(1, GROUP),
        &event_read(vec![EventPath::new(1, PROBE, ev::PING)]),
    );
    assert!(fx.net.sent.is_empty());
}

// req: CORE-10.7.3-001, CORE-10.6.4.3.1-003, CORE-10.6.4.3.1-004, CORE-10.6.4.3.1-007, CORE-8.3.1.3-001
#[test]
fn a_large_report_is_chunked_with_lists_split() {
    let mut fx = Fx::new();
    fx.net.budget = 300;
    let entries: Vec<Element> = (0..40u8)
        .map(|i| Element::anonymous(Value::Bytes(vec![i; 20])))
        .collect();
    fx.probe(1)
        .values
        .insert(attr::BIG, Value::Array(entries.clone()));
    let peer = case(ADMIN, 1);
    fx.send(
        7,
        &peer,
        &read(vec![
            AttributePath::new(1, PROBE, attr::LIMIT),
            AttributePath::new(1, PROBE, attr::BIG),
        ]),
    );
    let mut chunks = Vec::new();
    loop {
        let s = fx.net.sent.last().unwrap().clone();
        assert!(s.payload.len() <= 300, "chunk of {} bytes", s.payload.len());
        let r: ReportData = fx.net.only();
        let more = r.more_chunked_messages;
        // SuppressResponse only on the last.
        assert_eq!(r.suppress_response, !more);
        chunks.push(r);
        if !more {
            break;
        }
        // The next chunk waits for the StatusResponse.
        assert!(fx.net.sent.is_empty());
        fx.send(
            7,
            &peer,
            &StatusResponse {
                status: Status::SUCCESS,
            },
        );
    }
    assert!(chunks.len() > 2);
    // A REPLACE with what fits, then one ADD per entry.
    let reports: Vec<AttributeData> = chunks
        .iter()
        .flat_map(|c| c.attribute_reports.iter())
        .map(|a| match a {
            AttributeReport::Data(d) => d.clone(),
            _ => panic!("data"),
        })
        .collect();
    assert_eq!(reports[0].path.attribute, Some(attr::LIMIT));
    let Value::Array(head) = &reports[1].data else {
        panic!("replace")
    };
    assert!(!reports[1].path.list_append);
    let mut got: Vec<Element> = head.clone();
    for r in &reports[2..] {
        assert!(r.path.list_append);
        assert!(r.data_version.is_some());
        got.push(Element::anonymous(r.data.clone()));
    }
    assert_eq!(got, entries);
    assert_eq!(fx.net.closed, vec![7]);
}

// req: CORE-10.6.4.3.1-003, CORE-10.6.4.3.1-004
#[test]
fn a_list_that_fits_is_reported_whole() {
    let mut fx = Fx::new();
    let entries: Vec<Element> = (0..5u8)
        .map(|i| Element::anonymous(Value::Bytes(vec![i; 4])))
        .collect();
    fx.probe(1)
        .values
        .insert(attr::BIG, Value::Array(entries.clone()));
    fx.send(
        1,
        &case(ADMIN, 1),
        &read(vec![AttributePath::new(1, PROBE, attr::BIG)]),
    );
    let r: ReportData = fx.net.only();
    assert_eq!(r.attribute_reports.len(), 1);
    assert_eq!(data(&r)[0].3, Value::Array(entries));
}

// req: CORE-8.3.1.3-002, CORE-8.3.1.2-004
#[test]
fn an_error_status_ends_a_chunked_read() {
    let mut fx = Fx::new();
    fx.net.budget = 200;
    let entries: Vec<Element> = (0..40u8)
        .map(|i| Element::anonymous(Value::Bytes(vec![i; 20])))
        .collect();
    fx.probe(1).values.insert(attr::BIG, Value::Array(entries));
    let peer = case(ADMIN, 1);
    fx.send(
        7,
        &peer,
        &read(vec![AttributePath::new(1, PROBE, attr::BIG)]),
    );
    let _: ReportData = fx.net.only();
    fx.send(
        7,
        &peer,
        &StatusResponse {
            status: Status::FAILURE,
        },
    );
    assert!(fx.net.sent.is_empty());
    assert_eq!(fx.net.closed, vec![7]);
    // The exchange is gone: a further status is not part of anything.
    fx.send(
        7,
        &peer,
        &StatusResponse {
            status: Status::SUCCESS,
        },
    );
    assert_eq!(fx.net.status(), Status::INVALID_ACTION);
}

// req: CORE-8.2.5.3-006, CORE-8.2.5.3-005, CORE-2.11.2.1-001
#[test]
fn a_fabric_gets_a_nine_path_read_and_further_chunked_reads_wait() {
    let mut fx = Fx::with(Config::default());
    fx.net.budget = 200;
    let entries: Vec<Element> = (0..40u8)
        .map(|i| Element::anonymous(Value::Bytes(vec![i; 20])))
        .collect();
    fx.probe(1).values.insert(attr::BIG, Value::Array(entries));
    let peer = case(ADMIN, 1);
    let nine: Vec<AttributePath> = (0..9)
        .map(|_| AttributePath::new(1, PROBE, attr::BIG))
        .collect();
    fx.send(1, &peer, &read(nine.clone()));
    let r: ReportData = fx.net.only();
    assert!(r.more_chunked_messages);
    // A second chunked read on the fabric while the first is in progress.
    fx.send(2, &peer, &read(nine.clone()));
    assert_eq!(fx.net.status(), Status::BUSY);
    // Another fabric is not affected.
    fx.send(3, &case(STRANGER, 2), &read(nine));
    let r: ReportData = fx.net.only();
    assert!(r.more_chunked_messages);
}

// req: CORE-8.2.5.3-002, CORE-8.2.5.3-003, CORE-8.2.5.3-004
#[test]
fn an_unexpected_or_malformed_action_ends_with_invalid_action() {
    let mut fx = Fx::new();
    let peer = case(ADMIN, 1);
    // A Status Response that begins nothing.
    fx.send(
        1,
        &peer,
        &StatusResponse {
            status: Status::SUCCESS,
        },
    );
    assert_eq!(fx.net.status(), Status::INVALID_ACTION);
    // A payload that does not decode.
    fx.n.receive(
        &mut fx.net,
        2,
        &peer,
        Opcode::ReadRequest as u8,
        &[0x15, 0x18],
        fx.now,
    );
    assert_eq!(fx.net.status(), Status::INVALID_ACTION);
    // An opcode the protocol does not define.
    fx.n.receive(&mut fx.net, 3, &peer, 0x77, &[0x15, 0x18], fx.now);
    assert_eq!(fx.net.status(), Status::INVALID_ACTION);
    // A Read in the middle of a chunked Write.
    fx.send(
        4,
        &peer,
        &WriteRequest {
            more_chunked_messages: true,
            write_requests: vec![AttributeData {
                data_version: None,
                path: AttributePath::new(1, PROBE, attr::LIMIT),
                data: Value::Unsigned(1),
            }],
            ..Default::default()
        },
    );
    let _: WriteResponse = fx.net.only();
    fx.send(
        4,
        &peer,
        &read(vec![AttributePath::new(1, PROBE, attr::LIMIT)]),
    );
    assert_eq!(fx.net.status(), Status::INVALID_ACTION);
    assert!(fx.net.closed.contains(&4));
    // A failed exchange simply ends.
    fx.n.exchange_failed(&mut fx.net, 4);
    assert!(fx.net.sent.is_empty());
}

// req: CORE-8.2.5.2-007, CORE-8.2.5.2-008, CORE-8.2.5.2-009
#[test]
fn a_report_that_cannot_be_conveyed_ends_the_interaction() {
    let mut fx = Fx::new();
    fx.net.budget = 200;
    let entries: Vec<Element> = (0..40u8)
        .map(|i| Element::anonymous(Value::Bytes(vec![i; 20])))
        .collect();
    fx.probe(1).values.insert(attr::BIG, Value::Array(entries));
    let peer = case(ADMIN, 1);
    fx.send(
        1,
        &peer,
        &read(vec![AttributePath::new(1, PROBE, attr::BIG)]),
    );
    let _: ReportData = fx.net.only();
    // The transport fails the next chunk: nothing more is attempted on
    // the exchange, which is closed.
    fx.net.fail = true;
    fx.send(
        1,
        &peer,
        &StatusResponse {
            status: Status::SUCCESS,
        },
    );
    fx.net.fail = false;
    assert!(fx.net.sent.is_empty());
    assert!(fx.net.closed.contains(&1));
}

// req: CORE-1.8.1-001
#[test]
fn reserved_values_are_refused() {
    let mut fx = Fx::new();
    // An undefined status code is not produced, and an undefined opcode is
    // an invalid action.
    fx.n.receive(&mut fx.net, 1, &case(ADMIN, 1), 0x0B, &[0x15, 0x18], fx.now);
    assert_eq!(fx.net.status(), Status::INVALID_ACTION);
    assert!(Opcode::from_u8(0x00).is_none());
    assert!(Opcode::from_u8(0x0B).is_none());
}
