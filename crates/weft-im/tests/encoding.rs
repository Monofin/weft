//! Chapter 10 encoding of IM messages and information blocks.

use weft_im::*;
use weft_tlv::{Element, Tag, Value};

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

// req: CORE-10.2.1-001
#[test]
fn opcodes_are_unique_and_match_the_table() {
    let all = [
        (0x01, Opcode::StatusResponse),
        (0x02, Opcode::ReadRequest),
        (0x03, Opcode::SubscribeRequest),
        (0x04, Opcode::SubscribeResponse),
        (0x05, Opcode::ReportData),
        (0x06, Opcode::WriteRequest),
        (0x07, Opcode::WriteResponse),
        (0x08, Opcode::InvokeRequest),
        (0x09, Opcode::InvokeResponse),
        (0x0A, Opcode::TimedRequest),
    ];
    for (v, op) in all {
        assert_eq!(Opcode::from_u8(v), Some(op));
        assert_eq!(op as u8, v);
    }
    assert_eq!(Opcode::from_u8(0x00), None);
    assert_eq!(Opcode::from_u8(0x0B), None);
    assert_eq!(StatusResponse::OPCODE, Opcode::StatusResponse);
    assert_eq!(InvokeResponseMessage::OPCODE, Opcode::InvokeResponse);
}

// req: CORE-10.2.2-001, CORE-10.2.2.2-001, CORE-10.7-001
#[test]
fn every_message_carries_the_revision_last() {
    let sr = StatusResponse {
        status: Status::SUCCESS,
    }
    .encode();
    assert_eq!(sr, hex("15 24 00 00 24 FF 0D 18"));
    let msgs = [
        Message::StatusResponse(StatusResponse {
            status: Status::BUSY,
        }),
        Message::ReadRequest(ReadRequest::default()),
        Message::SubscribeRequest(SubscribeRequest::default()),
        Message::SubscribeResponse(SubscribeResponse {
            subscription_id: 7,
            max_interval: 60,
        }),
        Message::ReportData(ReportData::default()),
        Message::WriteRequest(WriteRequest::default()),
        Message::WriteResponse(WriteResponse::default()),
        Message::InvokeRequest(InvokeRequest::default()),
        Message::InvokeResponse(InvokeResponseMessage::default()),
        Message::TimedRequest(TimedRequest { timeout_ms: 500 }),
    ];
    for m in msgs {
        let b = m.encode();
        assert_eq!(peer_revision(&b), Some(INTERACTION_MODEL_REVISION));
        assert_eq!(
            &b[b.len() - 4..],
            &[0x24, 0xFF, INTERACTION_MODEL_REVISION, 0x18]
        );
        assert_eq!(Message::decode(m.opcode(), &b).unwrap(), m);
    }
    // A payload without the revision is invalid action information.
    assert_eq!(
        StatusResponse::decode(&hex("15 24 00 00 18")),
        Err(DecodeError::Missing("InteractionModelRevision"))
    );
}

// req: CORE-10.2.2-002
#[test]
fn unknown_context_tags_are_ignored() {
    // A StatusResponse with reserved tags 5 (in the message) and 9 (inside
    // an AttributePathIB of a ReadRequest).
    let b = hex("15 24 00 9C 24 05 01 24 FF 0C 18");
    assert_eq!(StatusResponse::decode(&b).unwrap().status, Status::BUSY);
    let b = hex("15 36 00 17 24 02 01 24 03 06 24 04 00 24 09 77 18 18 28 03 24 FF 0D 18");
    let r = ReadRequest::decode(&b).unwrap();
    assert_eq!(r.attribute_requests, vec![AttributePath::new(1, 6, 0)]);
    assert!(!r.fabric_filtered);
}

// req: CORE-10.6.1-001, CORE-10.3.1-002, CORE-10.3.1-003
#[test]
fn read_request_matches_hand_encoding() {
    let r = ReadRequest {
        attribute_requests: vec![AttributePath::new(0, 0x28, 0)],
        fabric_filtered: true,
        ..ReadRequest::default()
    };
    // Tags in schema order, integers at their narrowest width.
    assert_eq!(
        r.encode(),
        hex("15 36 00 17 24 02 00 24 03 28 24 04 00 18 18 29 03 24 FF 0D 18")
    );
    let r = ReadRequest {
        attribute_requests: vec![AttributePath {
            node: Some(0x018B_4300_0302_0203),
            endpoint: Some(0x1234),
            cluster: Some(0x0001_0002),
            ..AttributePath::default()
        }],
        ..ReadRequest::default()
    };
    assert_eq!(
        r.encode(),
        hex(
            "15 36 00 17 27 01 03 02 02 03 00 43 8B 01 25 02 34 12 26 03 02 00 01 00 18 18 28 03 24 FF 0D 18"
        )
    );
}

// req: CORE-10.7.2.1-001, CORE-10.7.2.2-001, CORE-10.7.2.3-001, CORE-10.7.2.4-001
#[test]
fn absent_request_lists_are_empty() {
    let r = ReadRequest::decode(&hex("15 28 03 24 FF 0D 18")).unwrap();
    assert!(r.attribute_requests.is_empty());
    assert!(r.event_requests.is_empty());
    assert!(r.event_filters.is_empty());
    assert!(r.data_version_filters.is_empty());
    // FabricFiltered is mandatory.
    assert_eq!(
        ReadRequest::decode(&hex("15 24 FF 0D 18")),
        Err(DecodeError::Missing("FabricFiltered"))
    );
}

// req: CORE-10.6.2.1-001
#[test]
fn attribute_path_tag_compression_follows_the_anchor() {
    // Example #1 and #3 of 10.6.2.5.
    let mut t = AttributePathTracker::new();
    let p1 = AttributePath {
        node: Some(0x018B_4300_0302_0203),
        endpoint: Some(10),
        cluster: Some(0xFFF1_FC01),
        attribute: Some(5),
        ..AttributePath::default()
    };
    assert_eq!(t.resolve(p1), p1);
    let p2 = AttributePath {
        enable_tag_compression: true,
        list_append: true,
        ..AttributePath::default()
    };
    let r2 = t.resolve(p2);
    assert_eq!(
        (r2.node, r2.endpoint, r2.cluster, r2.attribute),
        (p1.node, p1.endpoint, p1.cluster, p1.attribute)
    );
    assert!(r2.list_append && !r2.enable_tag_compression);
    let p4 = AttributePath {
        enable_tag_compression: true,
        attribute: Some(2),
        ..AttributePath::default()
    };
    let r4 = t.resolve(p4);
    assert_eq!(
        (r4.endpoint, r4.cluster, r4.attribute),
        (Some(10), Some(0xFFF1_FC01), Some(2))
    );
    // A new uncompressed path resets the anchor.
    let p5 = AttributePath {
        node: p1.node,
        endpoint: Some(20),
        cluster: Some(1),
        attribute: Some(3),
        ..AttributePath::default()
    };
    t.resolve(p5);
    let r6 = t.resolve(AttributePath {
        enable_tag_compression: true,
        attribute: Some(4),
        ..AttributePath::default()
    });
    assert_eq!(
        (r6.endpoint, r6.cluster, r6.attribute),
        (Some(20), Some(1), Some(4))
    );
    // Example #2: a wildcard endpoint in the anchor stays a wildcard.
    let mut t = AttributePathTracker::new();
    t.resolve(AttributePath {
        cluster: Some(6),
        attribute: Some(0),
        ..AttributePath::default()
    });
    let r = t.resolve(AttributePath {
        enable_tag_compression: true,
        ..AttributePath::default()
    });
    assert_eq!(
        (r.endpoint, r.cluster, r.attribute),
        (None, Some(6), Some(0))
    );
    // The flag round-trips on the wire.
    let rr = ReadRequest {
        attribute_requests: vec![p2],
        ..ReadRequest::default()
    };
    assert_eq!(ReadRequest::decode(&rr.encode()).unwrap(), rr);
}

// req: CORE-10.6.4.1-001, CORE-10.6.4.1-002
#[test]
fn data_version_follows_tag_compression() {
    let mut t = AttributePathTracker::new();
    assert_eq!(t.resolve_version(false, Some(7)), Some(7));
    assert_eq!(t.resolve_version(true, None), Some(7));
    assert_eq!(t.resolve_version(true, Some(9)), Some(9));
    // An uncompressed IB without a version clears it for later compressed ones.
    assert_eq!(t.resolve_version(false, None), None);
    assert_eq!(t.resolve_version(true, None), None);
}

// req: CORE-10.6.2.4-001, CORE-10.6.4.3.1-001, CORE-10.6.4.3.1-002, CORE-8.9.2.8-005
#[test]
fn list_index_is_null_or_absent() {
    let d = AttributeData {
        data_version: Some(1),
        path: AttributePath::new(10, 6, 2).append(),
        data: Value::Unsigned(5),
    };
    let w = WriteRequest {
        write_requests: vec![d.clone()],
        ..WriteRequest::default()
    };
    let b = w.encode();
    // ListIndex null is context tag 5 with the null element type.
    assert!(b.windows(2).any(|x| x == [0x34, 0x05]));
    assert_eq!(WriteRequest::decode(&b).unwrap().write_requests[0], d);
    // Any other ListIndex value is an error.
    let bad = hex(
        "15 28 00 29 01 36 02 15 24 00 01 37 01 24 02 0A 24 03 06 24 04 02 24 05 03 18 24 02 05 18 18 24 FF 0D 18",
    );
    assert_eq!(
        WriteRequest::decode(&bad),
        Err(DecodeError::Invalid("ListIndex other than null"))
    );
}

// req: CORE-10.6.4.2-001
#[test]
fn attribute_data_needs_cluster_and_attribute() {
    let no_attr =
        hex("15 28 00 28 01 36 02 15 37 01 24 02 0A 24 03 06 18 24 02 05 18 18 24 FF 0D 18");
    assert!(matches!(
        WriteRequest::decode(&no_attr),
        Err(DecodeError::Invalid(_))
    ));
    let no_cluster =
        hex("15 28 00 28 01 36 02 15 37 01 24 02 0A 24 04 06 18 24 02 05 18 18 24 FF 0D 18");
    assert!(matches!(
        WriteRequest::decode(&no_cluster),
        Err(DecodeError::Invalid(_))
    ));
}

// req: CORE-10.6.9.1-001, CORE-10.6.9.2-001, CORE-10.6.9.1-002, CORE-10.6.9.2-002, CORE-10.6.9.3-002
#[test]
fn event_data_has_exactly_one_timestamp() {
    let e = EventData {
        path: EventPath::new(10, 0xFFF1_FC01, 0),
        event_number: Some(1001),
        priority: Priority::Info,
        timestamp: EventTimestamp::Epoch(102_340_234_293),
        data: Value::Structure(vec![]),
    };
    let r = ReportData {
        event_reports: vec![EventReport::Data(e.clone())],
        ..ReportData::default()
    };
    let b = r.encode();
    assert_eq!(ReportData::decode(&b).unwrap(), r);
    // Two timestamps.
    let two = hex(
        "15 36 02 15 35 01 37 00 24 01 0A 18 24 01 01 24 02 01 24 03 05 24 04 06 35 07 18 18 18 18 24 FF 0D 18",
    );
    assert!(matches!(
        ReportData::decode(&two),
        Err(DecodeError::Invalid(_))
    ));
    // None.
    let none =
        hex("15 36 02 15 35 01 37 00 24 01 0A 18 24 01 01 24 02 01 35 07 18 18 18 18 24 FF 0D 18");
    assert!(matches!(
        ReportData::decode(&none),
        Err(DecodeError::Missing(_))
    ));
}

// req: CORE-10.7.3.1-001, CORE-10.7.3.1-002, CORE-10.7.3.1-003, CORE-10.7.3.1-004, CORE-10.6.8-001
#[test]
fn event_report_compressions_resolve() {
    // The 10.7.3.1.1 example.
    let mk = |path: EventPath, n: Option<u64>, ts| EventData {
        path,
        event_number: n,
        priority: Priority::Info,
        timestamp: ts,
        data: Value::Structure(vec![]),
    };
    let mut events = vec![
        mk(
            EventPath::new(10, 0xFFF1_FC01, 0),
            Some(1001),
            EventTimestamp::Epoch(102_340_234_293),
        ),
        mk(
            EventPath {
                event: Some(2),
                ..EventPath::default()
            },
            None,
            EventTimestamp::DeltaEpoch(1000),
        ),
        mk(
            EventPath::default(),
            None,
            EventTimestamp::DeltaEpoch(900_000_000),
        ),
    ];
    let mut t = EventReportTracker::new();
    for e in &mut events {
        t.resolve(e).unwrap();
    }
    assert_eq!(events[1].path, EventPath::new(10, 0xFFF1_FC01, 2));
    assert_eq!(events[1].event_number, Some(1002));
    assert_eq!(events[1].timestamp, EventTimestamp::Epoch(102_340_235_293));
    assert_eq!(events[2].path, EventPath::new(10, 0xFFF1_FC01, 2));
    assert_eq!(events[2].event_number, Some(1003));
    assert_eq!(events[2].timestamp, EventTimestamp::Epoch(103_240_235_293));
    // The first element has nothing to lean on.
    let mut t = EventReportTracker::new();
    let mut e = mk(EventPath::new(1, 2, 3), None, EventTimestamp::System(5));
    assert!(t.resolve(&mut e).is_err());
    let mut e = mk(
        EventPath::new(1, 2, 3),
        Some(1),
        EventTimestamp::DeltaSystem(5),
    );
    assert!(t.resolve(&mut e).is_err());
}

// req: CORE-10.6.12.1-001, CORE-10.6.12.1-002, CORE-10.6.12.1-003, CORE-10.6.12.2-001, CORE-10.6.14.1-001, CORE-8.2.1.8-001
#[test]
fn command_data_and_status_round_trip() {
    let req = InvokeRequest {
        suppress_response: false,
        timed_request: false,
        invoke_requests: vec![CommandData {
            path: CommandPath::new(1, 6, 2),
            fields: Some(Value::Structure(vec![
                ctx(0, Value::Unsigned(1)),
                ctx(1, Value::Utf8("x".into())),
            ])),
            command_ref: Some(17),
        }],
    };
    assert_eq!(
        req.encode(),
        hex(
            "15 28 00 28 01 36 02 15 37 00 24 00 01 24 01 06 24 02 02 18 35 01 24 00 01 2C 01 01 78 18 24 02 11 18 18 24 FF 0D 18"
        )
    );
    assert_eq!(InvokeRequest::decode(&req.encode()).unwrap(), req);
    // CommandFields that are not a structure are rejected.
    let bad = hex(
        "15 28 00 28 01 36 02 15 37 00 24 00 01 24 01 06 24 02 02 18 24 01 05 18 18 24 FF 0D 18",
    );
    assert_eq!(
        InvokeRequest::decode(&bad),
        Err(DecodeError::WrongType("CommandDataIB.CommandFields"))
    );
    let resp = InvokeResponseMessage {
        suppress_response: false,
        invoke_responses: vec![
            InvokeResponse::Status(CommandStatus {
                path: CommandPath::new(1, 6, 2),
                status: StatusIB::cluster(3),
                command_ref: Some(17),
            }),
            InvokeResponse::Command(CommandData {
                path: CommandPath::new(1, 6, 9),
                fields: Some(Value::Structure(vec![])),
                command_ref: Some(18),
            }),
        ],
        more_chunked_messages: false,
    };
    let d = InvokeResponseMessage::decode(&resp.encode()).unwrap();
    assert_eq!(d, resp);
    assert_eq!(d.invoke_responses[0].command_ref(), Some(17));
}

// req: CORE-10.7.10.2-001, CORE-10.7.10.1-001, CORE-10.7.10.1-002, CORE-10.7.10.3-001
#[test]
fn invoke_response_chunk_flags() {
    let single = InvokeResponseMessage {
        suppress_response: false,
        invoke_responses: vec![],
        more_chunked_messages: false,
    };
    // InvokeResponses always present, MoreChunkedMessages absent.
    assert_eq!(single.encode(), hex("15 28 00 36 01 18 24 FF 0D 18"));
    let chunk = InvokeResponseMessage {
        suppress_response: true,
        invoke_responses: vec![],
        more_chunked_messages: true,
    };
    assert_eq!(chunk.encode(), hex("15 28 00 36 01 18 29 02 24 FF 0D 18"));
    let last = InvokeResponseMessage {
        suppress_response: true,
        invoke_responses: vec![],
        more_chunked_messages: false,
    };
    assert_eq!(last.encode(), hex("15 29 00 36 01 18 24 FF 0D 18"));
}

// req: CORE-10.2.3-001, CORE-10.7.3-002, CORE-10.7.3-004, CORE-10.7.3-005, CORE-10.7.6.1-001, CORE-10.7.6.1-002, CORE-10.7.6.2-002
#[test]
fn chunk_flags_and_suppress_response() {
    let r = ReportData {
        more_chunked_messages: true,
        suppress_response: true,
        ..ReportData::default()
    };
    // More chunks: SuppressResponse is not sent (false).
    assert_eq!(r.encode(), hex("15 29 03 24 FF 0D 18"));
    let r = ReportData {
        suppress_response: true,
        ..ReportData::default()
    };
    assert_eq!(r.encode(), hex("15 29 04 24 FF 0D 18"));
    let r = ReportData::default();
    assert_eq!(r.encode(), hex("15 24 FF 0D 18"));
    let w = WriteRequest {
        suppress_response: true,
        more_chunked_messages: true,
        ..WriteRequest::default()
    };
    assert_eq!(w.encode(), hex("15 28 01 36 02 18 29 03 24 FF 0D 18"));
    let w = WriteRequest {
        suppress_response: true,
        ..WriteRequest::default()
    };
    assert_eq!(w.encode(), hex("15 29 00 28 01 36 02 18 24 FF 0D 18"));
}

// req: CORE-10.3.1-001, CORE-10.3.2-001, CORE-10.3.3-001, CORE-10.3.4-001, CORE-10.3.5-001, CORE-10.3.6-001, CORE-10.3.7-001, CORE-10.3.8-001, CORE-10.3.9-001, CORE-10.6.4.3-002, CORE-10.6.9.3-001
#[test]
fn attribute_values_use_their_tlv_types() {
    let cases: Vec<(Value, &str)> = vec![
        (Value::Signed(-1), "00 FF"),
        (Value::Signed(300), "01 2C 01"),
        (Value::Unsigned(0xFFFF_FFFF), "06 FF FF FF FF"),
        (Value::F32(1.0), "0A 00 00 80 3F"),
        (Value::F64(1.0), "0B 00 00 00 00 00 00 F0 3F"),
        (Value::Utf8("hi".into()), "0C 02 68 69"),
        (Value::Bytes(vec![1, 2]), "10 02 01 02"),
        (
            Value::Structure(vec![ctx(0, Value::Bool(true))]),
            "15 29 00 18",
        ),
        (
            Value::Array(vec![Element::anonymous(Value::Unsigned(1))]),
            "16 04 01 18",
        ),
    ];
    for (v, body) in cases {
        let r = ReportData {
            attribute_reports: vec![AttributeReport::Data(AttributeData {
                data_version: Some(1),
                path: AttributePath::new(1, 6, 0),
                data: v.clone(),
            })],
            ..ReportData::default()
        };
        let b = r.encode();
        // The value under context tag 2 of the AttributeDataIB.
        let mut body = hex(body);
        body[0] |= 0x20;
        let enc_body = {
            let mut x = vec![body[0], 0x02];
            x.extend_from_slice(&body[1..]);
            x
        };
        assert!(
            b.windows(enc_body.len()).any(|w| w == enc_body.as_slice()),
            "{v:?}"
        );
        assert_eq!(ReportData::decode(&b).unwrap(), r);
        assert_eq!(encoded_len(&v), enc_body.len());
    }
}

// req: CORE-8.10-001, CORE-8.10-002, CORE-8.10-003
#[test]
fn status_codes_and_reserved_values() {
    assert_eq!(Status::INVALID_ACTION.0, 0x80);
    assert_eq!(Status::INVALID_TRANSPORT_TYPE.0, 0xD1);
    assert_eq!(
        Status::NEEDS_TIMED_INTERACTION.name(),
        Some("NEEDS_TIMED_INTERACTION")
    );
    assert!(Status::SUCCESS.may_send() && Status::FAILURE.may_send());
    assert!(Status(0x05).may_send() && !Status(0x05).is_common());
    for reserved in [0x11u8, 0x70, 0x82, 0x8A, 0x90, 0xD2, 0xFF] {
        assert!(!Status(reserved).may_send(), "{reserved:#x}");
    }
    let s = StatusIB::cluster(4);
    assert_eq!(s.status, Status::FAILURE);
    let w = WriteResponse {
        write_responses: vec![AttributeStatus {
            path: AttributePath::new(1, 6, 0),
            status: s,
        }],
    };
    assert_eq!(WriteResponse::decode(&w.encode()).unwrap(), w);
}

// req: CORE-8.9.2.3-002, CORE-8.9.2.4-002
#[test]
fn subscribe_round_trip_and_optional_filters() {
    let s = SubscribeRequest {
        keep_subscriptions: true,
        min_interval_floor: 1,
        max_interval_ceiling: 60,
        attribute_requests: vec![AttributePath {
            wildcard_path_flags: Some(wildcard_flags::SKIP_ROOT_NODE),
            ..AttributePath::default()
        }],
        event_requests: vec![EventPath {
            is_urgent: Some(true),
            ..EventPath::default()
        }],
        event_filters: vec![EventFilter {
            node: None,
            event_min: 4,
        }],
        fabric_filtered: true,
        data_version_filters: vec![DataVersionFilter {
            path: ClusterPath::new(1, 6),
            data_version: 9,
        }],
    };
    assert_eq!(SubscribeRequest::decode(&s.encode()).unwrap(), s);
    // Filters are only sent alongside their requests.
    let lone = SubscribeRequest {
        event_filters: s.event_filters.clone(),
        data_version_filters: s.data_version_filters.clone(),
        ..SubscribeRequest::default()
    };
    let d = SubscribeRequest::decode(&lone.encode()).unwrap();
    assert!(d.event_filters.is_empty() && d.data_version_filters.is_empty());
    // A zero WildcardPathFlags is omitted.
    let z = ReadRequest {
        attribute_requests: vec![AttributePath {
            wildcard_path_flags: Some(0),
            ..AttributePath::default()
        }],
        ..ReadRequest::default()
    };
    assert_eq!(z.encode(), hex("15 36 00 17 18 18 28 03 24 FF 0D 18"));
    // So is a WildcardFilterConfigurationVersion without flags.
    let v = ReadRequest {
        attribute_requests: vec![AttributePath {
            wildcard_path_flags: Some(0),
            wildcard_filter_configuration_version: Some(5),
            ..AttributePath::default()
        }],
        ..ReadRequest::default()
    };
    assert_eq!(v.encode(), z.encode());
    // Missing MinIntervalFloor is invalid.
    assert!(SubscribeRequest::decode(&hex("15 28 00 24 02 3C 28 07 24 FF 0D 18")).is_err());
}

#[test]
fn malformed_payloads_are_errors() {
    for b in [
        "",
        "15 24 00 00",
        "16 18",
        "15 25 00 00 01 24 FF 0D 18", // status too wide
        "15 2C 00 01 41 24 FF 0D 18", // status a string
        "15 36 00 17 24 02 01 24 02 02 18 18 28 03 24 FF 0D 18", // duplicate tag in a list path
    ] {
        assert!(
            StatusResponse::decode(&hex(b)).is_err() || ReadRequest::decode(&hex(b)).is_err(),
            "{b}"
        );
    }
    assert_eq!(
        StatusResponse::decode(&hex("15 25 00 00 01 24 FF 0D 18")),
        Err(DecodeError::OutOfRange("StatusResponse.Status"))
    );
    assert_eq!(
        ReadRequest::decode(&hex(
            "15 36 00 17 24 02 01 24 02 02 18 18 28 03 24 FF 0D 18"
        )),
        Err(DecodeError::Duplicate("AttributePathIB"))
    );
}
