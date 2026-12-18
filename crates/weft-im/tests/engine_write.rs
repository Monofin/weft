//! The Write interaction and Timed transactions on the server (8.7,
//! 8.9.2.7, 8.9.2.8, 10.7.6).

mod support;

use std::time::Duration;

use support::*;
use weft_im::acl::{AuthMode, Restriction, RestrictionEntry, RestrictionType};
use weft_im::clusters::access_control;
use weft_im::engine::Config;
use weft_im::path::wildcard_flags as wf;
use weft_im::*;
use weft_tlv::{Element, Value};

type Peer = weft_im::engine::Peer<u8>;

fn item(path: AttributePath, data: Value) -> AttributeData {
    AttributeData {
        data_version: None,
        path,
        data,
    }
}

fn write(items: Vec<AttributeData>) -> WriteRequest {
    WriteRequest {
        write_requests: items,
        ..Default::default()
    }
}

fn statuses(r: &WriteResponse) -> Vec<(AttributePath, Status)> {
    r.write_responses
        .iter()
        .map(|s| (s.path, s.status.status))
        .collect()
}

fn one(fx: &mut Fx, peer: &Peer, path: AttributePath, data: Value) -> Status {
    fx.send(1, peer, &write(vec![item(path, data)]));
    let r: WriteResponse = fx.net.only();
    assert_eq!(r.write_responses.len(), 1, "{r:?}");
    assert_eq!(r.write_responses[0].path, path);
    r.write_responses[0].status.status
}

fn limit(fx: &Fx, endpoint: u16) -> Value {
    fx.probe(endpoint).values[&attr::LIMIT].clone()
}

// req: CORE-7.10.3-004, CORE-8.7.1-001, CORE-8.7.2.2-001, CORE-8.7.2.2-002, CORE-8.7.2.3-005, CORE-8.7.3.2-001, CORE-8.7.3.2-002, CORE-8.7.3.2-004, CORE-8.7.3.3-002, CORE-8.7.3.3-004, CORE-8.7.3.3-005, CORE-8.7.3.4-001, CORE-8.9.2.8-012
#[test]
fn a_concrete_write_changes_the_data_and_reports_success() {
    let mut fx = Fx::new();
    let before = fx.version(1, PROBE);
    let p = AttributePath::new(1, PROBE, attr::LIMIT);
    fx.send(
        12,
        &case(OPERATOR, 1),
        &write(vec![item(p, Value::Unsigned(9))]),
    );
    assert_eq!(fx.net.sent[0].exchange, 12);
    let r: WriteResponse = fx.net.only();
    assert_eq!(statuses(&r), vec![(p, Status::SUCCESS)]);
    assert_eq!(limit(&fx, 1), Value::Unsigned(9));
    // CORE-7.10.3: the cluster's data version moved, once for the one
    // change, though both the server and the engine recorded it.
    assert_eq!(fx.version(1, PROBE), before.wrapping_add(1));
    assert_eq!(fx.net.closed, vec![12]);
}

// req: CORE-8.7.3.2-007, CORE-8.7.3.2-008, CORE-8.7.3.2-009, CORE-8.7.3.2-010, CORE-8.7.3.2-011, CORE-8.7.3.2-017
#[test]
fn a_concrete_path_to_nothing_writable_reports_why() {
    let mut fx = Fx::new();
    let admin = case(ADMIN, 1);
    let v = Value::Unsigned(1);
    let other = AttributePath {
        node: Some(0x99),
        ..AttributePath::new(1, PROBE, attr::LIMIT)
    };
    assert_eq!(
        one(&mut fx, &admin, other, v.clone()),
        Status::UNSUPPORTED_NODE
    );
    assert_eq!(
        one(
            &mut fx,
            &admin,
            AttributePath::new(9, PROBE, attr::LIMIT),
            v.clone()
        ),
        Status::UNSUPPORTED_ENDPOINT
    );
    assert_eq!(
        one(&mut fx, &admin, AttributePath::new(1, 0x0006, 0), v.clone()),
        Status::UNSUPPORTED_CLUSTER
    );
    assert_eq!(
        one(
            &mut fx,
            &admin,
            AttributePath::new(1, PROBE, 0x0F00),
            v.clone()
        ),
        Status::UNSUPPORTED_ATTRIBUTE
    );
    assert_eq!(
        one(
            &mut fx,
            &admin,
            AttributePath::new(1, PROBE, attr::FIXED),
            v.clone()
        ),
        Status::UNSUPPORTED_WRITE
    );
    assert_eq!(fx.probe(1).values[&attr::FIXED], Value::Unsigned(7));
}

// req: CORE-8.7.3.2-005, CORE-8.7.3.2-012, CORE-8.7.3.2-006, CORE-8.7.3.2-013, CORE-6.6.2.1.2-027
#[test]
fn access_is_checked_at_view_then_at_the_write_privilege() {
    let mut fx = Fx::new();
    let v = Value::Unsigned(1);
    // No access to endpoint 2 at all.
    assert_eq!(
        one(
            &mut fx,
            &case(VIEWER, 1),
            AttributePath::new(2, PROBE, attr::LIMIT),
            v.clone()
        ),
        Status::UNSUPPORTED_ACCESS
    );
    // View but not Operate.
    assert_eq!(
        one(
            &mut fx,
            &case(VIEWER, 1),
            AttributePath::new(1, PROBE, attr::LIMIT),
            v.clone()
        ),
        Status::UNSUPPORTED_ACCESS
    );
    // Operate but not Administer.
    assert_eq!(
        one(
            &mut fx,
            &case(OPERATOR, 1),
            AttributePath::new(1, PROBE, attr::ADMIN_ONLY),
            v.clone()
        ),
        Status::UNSUPPORTED_ACCESS
    );
    // The ACL itself needs Administer, like any other cluster's data.
    let acl = AttributePath::new(0, access_control::ID, access_control::attr::ACL);
    assert_eq!(
        one(&mut fx, &case(OPERATOR, 1), acl, Value::Array(vec![])),
        Status::UNSUPPORTED_ACCESS
    );
    // ARL AttributeWriteForbidden.
    fx.n.model.restrictable.insert((1, PROBE));
    fx.n.access_control.set_arl(
        1,
        vec![RestrictionEntry {
            fabric_index: Some(1),
            endpoint: 1,
            cluster: PROBE,
            restrictions: vec![Restriction {
                kind: RestrictionType::AttributeWriteForbidden,
                id: None,
            }],
        }],
    );
    assert_eq!(
        one(
            &mut fx,
            &case(ADMIN, 1),
            AttributePath::new(1, PROBE, attr::LIMIT),
            v
        ),
        Status::ACCESS_RESTRICTED
    );
    assert_eq!(limit(&fx, 1), Value::Unsigned(3));
}

// req: CORE-8.7.3.2-014
#[test]
fn a_timed_attribute_needs_a_timed_write() {
    let mut fx = Fx::new();
    let p = AttributePath::new(1, PROBE, attr::SECRET);
    assert_eq!(
        one(&mut fx, &case(OPERATOR, 1), p, Value::Unsigned(2)),
        Status::NEEDS_TIMED_INTERACTION
    );
    assert_eq!(fx.probe(1).values[&attr::SECRET], Value::Unsigned(1));
}

// req: CORE-8.7.3.2-015, CORE-7.5.2-002
#[test]
fn a_fabric_scoped_list_needs_an_accessing_fabric() {
    let mut fx = Fx::new();
    // PASE without a fabric: the implicit Administer applies, the fabric
    // does not.
    let p = AttributePath::new(1, PROBE, attr::NOTES);
    assert_eq!(
        one(&mut fx, &pase(), p, Value::Array(vec![])),
        Status::UNSUPPORTED_ACCESS
    );
}

// req: CORE-8.7.3.2-016
#[test]
fn a_stale_data_version_is_a_mismatch() {
    let mut fx = Fx::new();
    let p = AttributePath::new(1, PROBE, attr::LIMIT);
    let v = fx.version(1, PROBE);
    fx.send(
        1,
        &case(OPERATOR, 1),
        &write(vec![AttributeData {
            data_version: Some(v.wrapping_add(1)),
            path: p,
            data: Value::Unsigned(4),
        }]),
    );
    assert_eq!(
        statuses(&fx.net.only()),
        vec![(p, Status::DATA_VERSION_MISMATCH)]
    );
    fx.send(
        2,
        &case(OPERATOR, 1),
        &write(vec![AttributeData {
            data_version: Some(v),
            path: p,
            data: Value::Unsigned(4),
        }]),
    );
    assert_eq!(statuses(&fx.net.only()), vec![(p, Status::SUCCESS)]);
    assert_eq!(limit(&fx, 1), Value::Unsigned(4));
}

// req: CORE-8.7.3.3-003, CORE-13.5-003
#[test]
fn data_out_of_constraints_is_refused() {
    let mut fx = Fx::new();
    let p = AttributePath::new(1, PROBE, attr::LIMIT);
    assert_eq!(
        one(&mut fx, &case(OPERATOR, 1), p, Value::Unsigned(11)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        one(&mut fx, &case(OPERATOR, 1), p, Value::Bool(true)),
        Status::INVALID_DATA_TYPE
    );
    assert_eq!(limit(&fx, 1), Value::Unsigned(3));
}

// req: CORE-8.7.3.2-003, CORE-8.9.2.1-002
#[test]
fn an_invalid_write_path_ends_the_interaction_without_changes() {
    let mut fx = Fx::new();
    let good = item(
        AttributePath::new(1, PROBE, attr::LIMIT),
        Value::Unsigned(8),
    );
    let wildcard_attribute = item(
        AttributePath {
            attribute: None,
            ..AttributePath::new(1, PROBE, 0)
        },
        Value::Unsigned(1),
    );
    fx.send(3, &case(ADMIN, 1), &write(vec![good, wildcard_attribute]));
    assert_eq!(fx.net.status(), Status::INVALID_ACTION);
    assert_eq!(limit(&fx, 1), Value::Unsigned(3));
}

// req: CORE-8.7.3.2-018, CORE-8.7.3.2-019, CORE-8.7.3.2-020, CORE-8.2.1.6-006, CORE-8.2.1.7-003
#[test]
fn a_wildcard_endpoint_writes_where_it_may_and_skips_the_rest() {
    let mut fx = Fx::new();
    let all = |a| AttributePath {
        endpoint: None,
        ..AttributePath::new(0, PROBE, a)
    };
    // The operator writes both endpoints.
    fx.send(
        1,
        &case(OPERATOR, 1),
        &write(vec![item(all(attr::LIMIT), Value::Unsigned(6))]),
    );
    let r: WriteResponse = fx.net.only();
    assert_eq!(
        statuses(&r),
        vec![
            (AttributePath::new(1, PROBE, attr::LIMIT), Status::SUCCESS),
            (AttributePath::new(2, PROBE, attr::LIMIT), Status::SUCCESS)
        ]
    );
    // Not writable, not accessible, or needing a Timed Write: discarded.
    fx.send(
        2,
        &case(OPERATOR, 1),
        &write(vec![
            item(all(attr::FIXED), Value::Unsigned(1)),
            item(all(attr::ADMIN_ONLY), Value::Unsigned(1)),
            item(all(attr::SECRET), Value::Unsigned(1)),
        ]),
    );
    assert!(fx.net.only::<WriteResponse>().write_responses.is_empty());
    // WildcardPathFlags do not apply to a write: the ACL on endpoint 0
    // is still written under SkipRootNode.
    let acl = AttributePath {
        endpoint: None,
        wildcard_path_flags: Some(wf::SKIP_ROOT_NODE),
        ..AttributePath::new(0, access_control::ID, access_control::attr::ACL)
    };
    let entries = access_entries(&fx, 1);
    fx.send(
        3,
        &case(ADMIN, 1),
        &write(vec![item(acl, Value::Array(entries))]),
    );
    let r: WriteResponse = fx.net.only();
    assert_eq!(
        statuses(&r),
        vec![(
            AttributePath::new(0, access_control::ID, access_control::attr::ACL),
            Status::SUCCESS
        )]
    );
}

fn access_entries(fx: &Fx, fabric: u8) -> Vec<Element> {
    fx.n.access_control
        .state
        .acl
        .iter()
        .filter(|e| e.fabric_index == fabric)
        .map(|e| Element::anonymous(access_control::entry_to_value(e)))
        .collect()
}

// req: CORE-8.7.2.2-003, CORE-8.2.1.3-001, CORE-8.2.1.3-002, CORE-8.2.1.6-001, CORE-8.2.1.6-002, CORE-8.2.3-002, CORE-8.2.3.1-002
#[test]
fn a_group_write_reaches_the_members_and_is_not_answered() {
    let mut fx = Fx::new();
    let p = AttributePath {
        endpoint: None,
        ..AttributePath::new(0, PROBE, attr::LIMIT)
    };
    let mut w = write(vec![item(p, Value::Unsigned(2))]);
    w.suppress_response = true;
    fx.send(1, &group(1, GROUP), &w);
    assert!(fx.net.sent.is_empty());
    assert_eq!(limit(&fx, 1), Value::Unsigned(2));
    assert_eq!(limit(&fx, 2), Value::Unsigned(2));
    // A member endpoint without the cluster is removed from the
    // expansion; a group without members writes nothing.
    fx.n.model.groups.get_mut(&(1, GROUP)).unwrap().insert(0);
    fx.send(
        2,
        &group(1, GROUP),
        &write(vec![item(p, Value::Unsigned(5))]),
    );
    assert_eq!(limit(&fx, 2), Value::Unsigned(5));
    let other = group(1, 8);
    fx.send(3, &other, &write(vec![item(p, Value::Unsigned(1))]));
    assert_eq!(limit(&fx, 1), Value::Unsigned(5));
    // A group path naming an endpoint is not valid; nothing is written.
    fx.send(
        4,
        &group(1, GROUP),
        &write(vec![item(
            AttributePath::new(1, PROBE, attr::LIMIT),
            Value::Unsigned(1),
        )]),
    );
    assert_eq!(limit(&fx, 1), Value::Unsigned(5));
    assert!(fx.net.sent.is_empty());
}

// req: CORE-8.7.1.2-001, CORE-8.7.1.2-002, CORE-8.7.1.2-003, CORE-8.7.1.2-004, CORE-8.7.4-001, CORE-8.7.4.3-001, CORE-8.7.4.3-002
#[test]
fn a_timed_write_within_the_timeout_succeeds() {
    let mut fx = Fx::new();
    let peer = case(OPERATOR, 1);
    fx.send(5, &peer, &TimedRequest { timeout_ms: 500 });
    assert_eq!(fx.net.status(), Status::SUCCESS);
    fx.now += Duration::from_millis(500);
    let mut w = write(vec![
        item(
            AttributePath::new(1, PROBE, attr::SECRET),
            Value::Unsigned(9),
        ),
        item(
            AttributePath::new(1, PROBE, attr::LIMIT),
            Value::Unsigned(9),
        ),
    ]);
    w.timed_request = true;
    fx.send(5, &peer, &w);
    let r: WriteResponse = fx.net.only();
    assert!(
        r.write_responses
            .iter()
            .all(|s| s.status.status == Status::SUCCESS)
    );
    assert_eq!(fx.probe(1).values[&attr::SECRET], Value::Unsigned(9));
}

// req: CORE-8.7.2.3-002
#[test]
fn a_write_after_the_timeout_fails() {
    let mut fx = Fx::new();
    let peer = case(OPERATOR, 1);
    fx.send(5, &peer, &TimedRequest { timeout_ms: 100 });
    assert_eq!(fx.net.status(), Status::SUCCESS);
    fx.now += Duration::from_millis(101);
    let mut w = write(vec![item(
        AttributePath::new(1, PROBE, attr::SECRET),
        Value::Unsigned(9),
    )]);
    w.timed_request = true;
    fx.send(5, &peer, &w);
    assert_eq!(fx.net.status(), Status::TIMEOUT);
    assert_eq!(fx.probe(1).values[&attr::SECRET], Value::Unsigned(1));
}

// req: CORE-8.7.2.3-003, CORE-8.7.2.3-004
#[test]
fn the_timed_flag_must_match_the_transaction() {
    let mut fx = Fx::new();
    let peer = case(OPERATOR, 1);
    fx.send(5, &peer, &TimedRequest { timeout_ms: 500 });
    assert_eq!(fx.net.status(), Status::SUCCESS);
    fx.send(
        5,
        &peer,
        &write(vec![item(
            AttributePath::new(1, PROBE, attr::LIMIT),
            Value::Unsigned(9),
        )]),
    );
    assert_eq!(fx.net.status(), Status::TIMED_REQUEST_MISMATCH);
    let mut w = write(vec![item(
        AttributePath::new(1, PROBE, attr::LIMIT),
        Value::Unsigned(9),
    )]);
    w.timed_request = true;
    fx.send(6, &peer, &w);
    assert_eq!(fx.net.status(), Status::TIMED_REQUEST_MISMATCH);
    assert_eq!(limit(&fx, 1), Value::Unsigned(3));
}

// req: CORE-10.7.6.2-001, CORE-10.7.6.2-003, CORE-8.9.2.8-006, CORE-8.9.2.8-007, CORE-8.9.2.8-008, CORE-8.9.2.8-009, CORE-8.9.2.8-010, CORE-8.9.2.8-011, CORE-8.9.2.8-013, CORE-8.7.3.3-001, CORE-8.9.2.8-004
#[test]
fn a_chunked_write_replaces_then_adds_to_a_fabric_scoped_list() {
    let mut fx = Fx::new();
    {
        let mut other = note(90, 91);
        weft_im::model::fabric::load_accessing(&mut other, accessing(2));
        fx.probe(1).notes = vec![Element::anonymous(other)];
    }
    let p = AttributePath::new(1, PROBE, attr::NOTES);
    let peer = case(ADMIN, 1);
    let chunk1 = WriteRequest {
        write_requests: vec![item(p, Value::Array(vec![Element::anonymous(note(1, 2))]))],
        more_chunked_messages: true,
        ..Default::default()
    };
    fx.send(8, &peer, &chunk1);
    assert_eq!(statuses(&fx.net.only()), vec![(p, Status::SUCCESS)]);
    let chunk2 = WriteRequest {
        write_requests: vec![item(p.append(), note(3, 4)), item(p.append(), note(5, 6))],
        ..Default::default()
    };
    fx.send(8, &peer, &chunk2);
    assert_eq!(
        statuses(&fx.net.only()),
        vec![(p.append(), Status::SUCCESS), (p.append(), Status::SUCCESS)]
    );
    assert_eq!(fx.net.closed, vec![8]);
    // Fabric 2's entry is untouched; fabric 1's three carry its index.
    let notes = fx.probe(1).notes.clone();
    let owners: Vec<_> = notes
        .iter()
        .map(|e| (field(&e.value, 1).cloned(), field(&e.value, 0xFE).cloned()))
        .collect();
    assert_eq!(
        owners,
        vec![
            (Some(Value::Unsigned(90)), Some(Value::Unsigned(2))),
            (Some(Value::Unsigned(1)), Some(Value::Unsigned(1))),
            (Some(Value::Unsigned(3)), Some(Value::Unsigned(1))),
            (Some(Value::Unsigned(5)), Some(Value::Unsigned(1))),
        ]
    );
    // ADD carries an entry, not a list; REPLACE a list; ADD needs a list.
    assert_eq!(
        one(&mut fx, &peer, p.append(), Value::Array(vec![])),
        Status::INVALID_DATA_TYPE
    );
    assert_eq!(
        one(&mut fx, &peer, p, note(1, 1)),
        Status::INVALID_DATA_TYPE
    );
    assert_eq!(
        one(
            &mut fx,
            &peer,
            AttributePath::new(1, PROBE, attr::LIMIT).append(),
            Value::Unsigned(1)
        ),
        Status::INVALID_ACTION
    );
}

// req: CORE-8.7.2.3-001
#[test]
fn a_second_chunked_write_is_busy() {
    let mut fx = Fx::with(Config::default());
    let p = AttributePath::new(1, PROBE, attr::LIMIT);
    let chunk = WriteRequest {
        write_requests: vec![item(p, Value::Unsigned(1))],
        more_chunked_messages: true,
        ..Default::default()
    };
    fx.send(1, &case(ADMIN, 1), &chunk);
    let _: WriteResponse = fx.net.only();
    fx.send(2, &case(OPERATOR, 1), &chunk);
    assert_eq!(fx.net.status(), Status::BUSY);
}

// req: CORE-10.7.6.2-004
#[test]
fn a_timed_write_is_not_chunked() {
    let mut fx = Fx::new();
    let peer = case(OPERATOR, 1);
    fx.send(5, &peer, &TimedRequest { timeout_ms: 500 });
    assert_eq!(fx.net.status(), Status::SUCCESS);
    let w = WriteRequest {
        timed_request: true,
        more_chunked_messages: true,
        write_requests: vec![item(
            AttributePath::new(1, PROBE, attr::SECRET),
            Value::Unsigned(9),
        )],
        ..Default::default()
    };
    fx.send(5, &peer, &w);
    assert_eq!(fx.net.status(), Status::INVALID_ACTION);
    assert_eq!(fx.probe(1).values[&attr::SECRET], Value::Unsigned(1));
}

// req: CORE-8.7.2.3-005
#[test]
fn suppress_response_suppresses_the_write_response() {
    let mut fx = Fx::new();
    let mut w = write(vec![item(
        AttributePath::new(1, PROBE, attr::LIMIT),
        Value::Unsigned(2),
    )]);
    w.suppress_response = true;
    fx.send(1, &case(OPERATOR, 1), &w);
    assert!(fx.net.sent.is_empty());
    assert_eq!(limit(&fx, 1), Value::Unsigned(2));
    assert_eq!(fx.net.closed, vec![1]);
}

// req: CORE-6.6.2.1.2-027, CORE-10.6.4.3.1-005, CORE-10.6.4.3.1-008
#[test]
fn the_acl_is_written_through_the_interaction_model() {
    let mut fx = Fx::new();
    let p = AttributePath::new(0, access_control::ID, access_control::attr::ACL);
    let admin = case(ADMIN, 1);
    // REPLACE with the admin's entry, then ADD the operator's.
    let mut entries = access_entries(&fx, 1);
    let operator = entries.remove(1);
    entries.truncate(1);
    let before = fx.n.events.next_number();
    fx.send(
        1,
        &admin,
        &write(vec![
            item(p, Value::Array(entries)),
            item(p.append(), operator.value),
        ]),
    );
    assert!(
        fx.net
            .only::<WriteResponse>()
            .write_responses
            .iter()
            .all(|s| s.status.status == Status::SUCCESS)
    );
    let mine: Vec<_> =
        fx.n.access_control
            .state
            .acl
            .iter()
            .filter(|e| e.fabric_index == 1)
            .collect();
    assert_eq!(mine.len(), 2);
    assert_eq!(mine[1].auth_mode, AuthMode::Case);
    // AccessControlEntryChanged events were logged.
    assert!(fx.n.events.next_number() > before);
    // The viewer lost access at once.
    fx.send(
        2,
        &case(VIEWER, 1),
        &ReadRequest {
            attribute_requests: vec![AttributePath::new(1, PROBE, attr::LIMIT)],
            fabric_filtered: true,
            ..Default::default()
        },
    );
    let r: ReportData = fx.net.only();
    let AttributeReport::Status(s) = &r.attribute_reports[0] else {
        panic!()
    };
    assert_eq!(s.status.status, Status::UNSUPPORTED_ACCESS);
}

// An administrator rewrites the ACL by clearing it and adding the
// entries back, in one message and across chunks: the paths of the action
// are checked against the ACL as the action began, so the administrator's
// own entry going first does not lock out the rest. The new ACL governs
// the next action.
// req: CORE-10.6.4.3.1-008, CORE-8.7.3.2-002
#[test]
fn an_acl_cleared_and_rebuilt_in_one_write_takes_effect_after_it() {
    let mut fx = Fx::new();
    let p = AttributePath::new(0, access_control::ID, access_control::attr::ACL);
    let admin = case(ADMIN, 1);
    let entries = access_entries(&fx, 1);
    let mut items = vec![item(p, Value::Array(vec![]))];
    items.extend(entries.iter().map(|e| item(p.append(), e.value.clone())));
    fx.send(1, &admin, &write(items));
    let r: WriteResponse = fx.net.only();
    assert_eq!(r.write_responses.len(), entries.len() + 1);
    assert!(
        r.write_responses
            .iter()
            .all(|s| s.status.status == Status::SUCCESS),
        "{r:?}"
    );
    assert_eq!(access_entries(&fx, 1).len(), entries.len());
    // Across chunks: clear, then the entries in a second message.
    let chunk1 = WriteRequest {
        write_requests: vec![item(p, Value::Array(vec![]))],
        more_chunked_messages: true,
        ..Default::default()
    };
    fx.send(2, &admin, &chunk1);
    assert_eq!(statuses(&fx.net.only()), vec![(p, Status::SUCCESS)]);
    // Without the administrator's entry, only the others come back.
    let others: Vec<_> = entries[1..]
        .iter()
        .map(|e| item(p.append(), e.value.clone()))
        .collect();
    let n = others.len();
    let chunk2 = WriteRequest {
        write_requests: others,
        ..Default::default()
    };
    fx.send(2, &admin, &chunk2);
    assert_eq!(
        statuses(&fx.net.only()),
        vec![(p.append(), Status::SUCCESS); n]
    );
    assert_eq!(access_entries(&fx, 1).len(), n);
    // The action is over: the administrator has no entry now.
    assert_eq!(
        one(&mut fx, &admin, p.append(), entries[0].value.clone()),
        Status::UNSUPPORTED_ACCESS
    );
}

// req: CORE-8.9.2.8-003
#[test]
fn list_changes_apply_to_lists_only() {
    let mut fx = Fx::new();
    // REPLACE (no ListIndex) of a scalar is a plain write; ADD of a scalar
    // is not valid data for the attribute.
    let p = AttributePath::new(1, PROBE, attr::LIMIT);
    assert_eq!(
        one(&mut fx, &case(OPERATOR, 1), p, Value::Unsigned(1)),
        Status::SUCCESS
    );
    assert_eq!(
        one(&mut fx, &case(OPERATOR, 1), p.append(), Value::Unsigned(1)),
        Status::INVALID_ACTION
    );
}
