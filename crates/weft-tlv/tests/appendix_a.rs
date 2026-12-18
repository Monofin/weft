//! Tests of the TLV encoding rules and the examples of Appendix A.12.

use weft_tlv::{
    ContainerKind, Element, ErrorKind, IntWidth, ItemValue, ProfileId, Reader, Tag, Value, Writer,
};

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

fn anon(v: Value) -> Element {
    Element::anonymous(v)
}

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

/// Checks that `e` encodes to `bytes` and decodes back to `e`.
fn round_trip(e: &Element, bytes: &str) {
    let b = hex(bytes);
    assert_eq!(e.encode().unwrap(), b, "encoding of {e:?}");
    let d = Element::decode(&b).unwrap();
    match (&d.value, &e.value) {
        (Value::F32(a), Value::F32(b)) => assert_eq!(a.to_bits(), b.to_bits()),
        (Value::F64(a), Value::F64(b)) => assert_eq!(a.to_bits(), b.to_bits()),
        _ => assert_eq!(&d, e),
    }
}

// Table 127: sample encoding of primitive types.
#[test]
fn table_127_primitives() {
    round_trip(&anon(Value::Bool(false)), "08");
    round_trip(&anon(Value::Bool(true)), "09");
    round_trip(&anon(Value::Signed(42)), "00 2a");
    round_trip(&anon(Value::Signed(-17)), "00 ef");
    round_trip(&anon(Value::Unsigned(42)), "04 2a");
    round_trip(&anon(Value::Signed(-170000)), "02 f0 67 fd ff");
    round_trip(
        &anon(Value::Signed(40000000000)),
        "03 00 90 2f 50 09 00 00 00",
    );
    round_trip(
        &anon(Value::Utf8("Hello!".into())),
        "0c 06 48 65 6c 6c 6f 21",
    );
    round_trip(
        &anon(Value::Utf8("Tschüs".into())),
        "0c 07 54 73 63 68 c3 bc 73",
    );
    round_trip(
        &anon(Value::Bytes(vec![0, 1, 2, 3, 4])),
        "10 05 00 01 02 03 04",
    );
    round_trip(&anon(Value::Null), "14");
    round_trip(&anon(Value::F32(0.0)), "0a 00 00 00 00");
    round_trip(&anon(Value::F32(1.0 / 3.0)), "0a ab aa aa 3e");
    round_trip(&anon(Value::F32(17.9)), "0a 33 33 8f 41");
    round_trip(&anon(Value::F32(f32::INFINITY)), "0a 00 00 80 7f");
    round_trip(&anon(Value::F32(f32::NEG_INFINITY)), "0a 00 00 80 ff");
    round_trip(&anon(Value::F64(0.0)), "0b 00 00 00 00 00 00 00 00");
    round_trip(&anon(Value::F64(1.0 / 3.0)), "0b 55 55 55 55 55 55 d5 3f");
    round_trip(&anon(Value::F64(17.9)), "0b 66 66 66 66 66 e6 31 40");
    round_trip(
        &anon(Value::F64(f64::INFINITY)),
        "0b 00 00 00 00 00 00 f0 7f",
    );
    round_trip(
        &anon(Value::F64(f64::NEG_INFINITY)),
        "0b 00 00 00 00 00 00 f0 ff",
    );
}

// Table 128: containers.
#[test]
fn table_128_containers() {
    round_trip(&anon(Value::Structure(vec![])), "15 18");
    round_trip(&anon(Value::Array(vec![])), "16 18");
    round_trip(&anon(Value::List(vec![])), "17 18");
    round_trip(
        &anon(Value::Structure(vec![
            ctx(0, Value::Signed(42)),
            ctx(1, Value::Signed(-17)),
        ])),
        "15 20 00 2a 20 01 ef 18",
    );
    round_trip(
        &anon(Value::Array(
            (0..5).map(|i| anon(Value::Signed(i))).collect(),
        )),
        "16 00 00 00 01 00 02 00 03 00 04 18",
    );
    round_trip(
        &anon(Value::List(vec![
            anon(Value::Signed(1)),
            ctx(0, Value::Signed(42)),
            anon(Value::Signed(2)),
            anon(Value::Signed(3)),
            ctx(0, Value::Signed(-17)),
        ])),
        "17 00 01 20 00 2a 00 02 00 03 20 00 ef 18",
    );
    round_trip(
        &anon(Value::Array(vec![
            anon(Value::Signed(42)),
            anon(Value::Signed(-170000)),
            anon(Value::Structure(vec![])),
            anon(Value::F32(17.9)),
            anon(Value::Utf8("Hello!".into())),
        ])),
        "16 00 2a 02 f0 67 fd ff 15 18 0a 33 33 8f 41 0c 06 48 65 6c 6c 6f 21 18",
    );
}

// Table 129: tag types.
#[test]
fn table_129_tags() {
    let fq = |tag| Tag::FullyQualified {
        vendor_id: 0xFFF1,
        profile: 0xDEED,
        tag,
    };
    round_trip(&anon(Value::Unsigned(42)), "04 2a");
    // A context tag cannot be the outermost element (A.2.2), so the example
    // "1 = 42U" is checked inside a list.
    round_trip(
        &anon(Value::List(vec![ctx(1, Value::Unsigned(42))])),
        "17 24 01 2a 18",
    );
    round_trip(
        &Element::new(Tag::CommonProfile(1), Value::Unsigned(42)),
        "44 01 00 2a",
    );
    round_trip(
        &Element::new(Tag::CommonProfile(100000), Value::Unsigned(42)),
        "64 a0 86 01 00 2a",
    );
    // req: CORE-A.8.1-001
    round_trip(
        &Element::new(fq(1), Value::Unsigned(42)),
        "c4 f1 ff ed de 01 00 2a",
    );
    round_trip(
        &Element::new(fq(0xAA55FEED), Value::Unsigned(42)),
        "e4 f1 ff ed de ed fe 55 aa 2a",
    );
    round_trip(
        &Element::new(
            fq(1),
            Value::Structure(vec![Element::new(fq(0xAA55), Value::Unsigned(42))]),
        ),
        "d5 f1 ff ed de 01 00 c4 f1 ff ed de 55 aa 2a 18",
    );
}

#[test]
fn implicit_profile_tags_use_the_narrow_form_when_they_fit() {
    // req: CORE-A.8.1-001
    round_trip(
        &Element::new(Tag::ImplicitProfile(0xFFFF), Value::Null),
        "94 ff ff",
    );
    round_trip(
        &Element::new(Tag::ImplicitProfile(0x1_0000), Value::Null),
        "b4 00 00 01 00",
    );
}

#[test]
fn wider_fields_are_accepted_on_read() {
    // A.9 and A.11.1: the sender chooses integer and length widths.
    let e = Element::decode(&hex("07 2a 00 00 00 00 00 00 00")).unwrap();
    assert_eq!(e.value, Value::Unsigned(42));
    let e = Element::decode(&hex("03 ef ff ff ff ff ff ff ff")).unwrap();
    assert_eq!(e.value, Value::Signed(-17));
    let e = Element::decode(&hex("0d 02 00 68 69")).unwrap();
    assert_eq!(e.value, Value::Utf8("hi".into()));
    let e = Element::decode(&hex("13 01 00 00 00 00 00 00 00 ff")).unwrap();
    assert_eq!(e.value, Value::Bytes(vec![0xFF]));

    let mut w = Writer::new();
    w.unsigned_width(Tag::Anonymous, 42, IntWidth::W8).unwrap();
    assert_eq!(w.finish().unwrap(), hex("07 2a 00 00 00 00 00 00 00"));
}

#[test]
fn reserved_element_types_are_rejected() {
    for ty in 0x19..=0x1F {
        let err = Element::decode(&[ty]).unwrap_err();
        assert_eq!(err.kind, ErrorKind::ReservedElementType, "type {ty:#x}");
    }
}

#[test]
fn end_of_container_never_has_a_tag() {
    // req: CORE-A.10-001
    let err = Element::decode(&hex("15 38")).unwrap_err();
    assert_eq!(err.kind, ErrorKind::TaggedEndOfContainer);
    let mut w = Writer::new();
    w.start_structure(Tag::Anonymous).unwrap();
    w.end_container().unwrap();
    assert_eq!(w.finish().unwrap(), hex("15 18"));
}

#[test]
fn end_of_container_is_always_present() {
    // req: CORE-A.11.4-001
    let err = Element::decode(&hex("15 20 00 2a")).unwrap_err();
    assert_eq!(err.kind, ErrorKind::Truncated);
    let mut w = Writer::new();
    w.start_array(Tag::Anonymous).unwrap();
    assert_eq!(w.finish().unwrap_err().kind, ErrorKind::UnclosedContainer);
    let err = Element::decode(&hex("18")).unwrap_err();
    assert_eq!(err.kind, ErrorKind::UnexpectedEndOfContainer);
}

#[test]
fn array_members_are_anonymous() {
    // req: CORE-A.5.2-001
    let err = Element::decode(&hex("16 20 00 2a 18")).unwrap_err();
    assert_eq!(err.kind, ErrorKind::TaggedInArray);
    let mut w = Writer::new();
    w.start_array(Tag::Anonymous).unwrap();
    assert_eq!(
        w.signed(Tag::Context(0), 1).unwrap_err().kind,
        ErrorKind::TaggedInArray
    );
}

#[test]
fn structure_members_are_tagged_and_unique() {
    // req: CORE-A.5.1-001
    let err = Element::decode(&hex("15 00 2a 18")).unwrap_err();
    assert_eq!(err.kind, ErrorKind::AnonymousInStructure);
    let err = Element::decode(&hex("15 20 00 2a 20 00 2b 18")).unwrap_err();
    assert_eq!(err.kind, ErrorKind::DuplicateTag);
    let mut w = Writer::new();
    w.start_structure(Tag::Anonymous).unwrap();
    w.signed(Tag::Context(0), 1).unwrap();
    assert_eq!(
        w.signed(Tag::Context(0), 2).unwrap_err().kind,
        ErrorKind::DuplicateTag
    );
    assert_eq!(
        w.signed(Tag::Anonymous, 2).unwrap_err().kind,
        ErrorKind::AnonymousInStructure
    );
    // The same tag in two different structures is fine.
    let e = anon(Value::Structure(vec![
        ctx(0, Value::Structure(vec![ctx(0, Value::Null)])),
        ctx(1, Value::Structure(vec![ctx(0, Value::Null)])),
    ]));
    Element::decode(&e.encode().unwrap()).unwrap();
}

#[test]
fn list_members_may_repeat_tags() {
    // A.5.3: tags in a list need not be unique.
    let e = Element::decode(&hex("17 20 00 01 20 00 02 18")).unwrap();
    assert!(matches!(e.value, Value::List(ref m) if m.len() == 2));
}

#[test]
fn context_tag_is_not_allowed_on_the_outermost_element() {
    let err = Element::decode(&hex("24 01 2a")).unwrap_err();
    assert_eq!(err.kind, ErrorKind::ContextTagOutsideContainer);
    let mut w = Writer::new();
    assert_eq!(
        w.null(Tag::Context(1)).unwrap_err().kind,
        ErrorKind::ContextTagOutsideContainer
    );
}

#[test]
fn utf8_strings_are_valid_and_unterminated() {
    // req: CORE-A.11.2-001
    let err = Element::decode(&hex("0c 02 c3 28")).unwrap_err();
    assert_eq!(err.kind, ErrorKind::InvalidUtf8);
    // Octet strings carry any octets.
    assert_eq!(
        Element::decode(&hex("10 02 c3 28")).unwrap().value,
        Value::Bytes(vec![0xc3, 0x28])
    );
    // req: CORE-A.11.2-002
    let mut w = Writer::new();
    assert_eq!(
        w.utf8(Tag::Anonymous, "abc\0").unwrap_err().kind,
        ErrorKind::TerminatingNull
    );
}

#[test]
fn a_single_top_level_element() {
    // A.1: a valid encoding is a single top-level element.
    assert_eq!(
        Element::decode(&hex("08 08")).unwrap_err().kind,
        ErrorKind::TrailingData
    );
    assert_eq!(Element::decode(&[]).unwrap_err().kind, ErrorKind::Empty);
    let mut w = Writer::new();
    w.bool(Tag::Anonymous, true).unwrap();
    assert_eq!(
        w.bool(Tag::Anonymous, true).unwrap_err().kind,
        ErrorKind::MultipleTopLevel
    );
}

#[test]
fn truncated_input_is_reported() {
    for s in [
        "01 2a",
        "0c 06 48 65",
        "c4 f1 ff",
        "0b 00 00",
        "15",
        "16 00 2a",
    ] {
        let err = Element::decode(&hex(s)).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Truncated, "{s}");
    }
}

#[test]
fn canonical_ordering_of_tags() {
    // req: CORE-A.2.4-001, CORE-A.2.4-002, CORE-A.2.4-003, CORE-A.2.4-004
    // req: CORE-A.2.4-005, CORE-A.2.4-006, CORE-A.2.4-007, CORE-A.2.4-008
    // req: CORE-A.5.1-002
    let fq = |vendor_id, profile, tag| Tag::FullyQualified {
        vendor_id,
        profile,
        tag,
    };
    let ordered = [
        Tag::Anonymous,
        Tag::Context(0),
        Tag::Context(7),
        Tag::Context(255),
        Tag::CommonProfile(5),
        fq(0x0001, 0x0000, 0),
        fq(0x0001, 0x0002, 0),
        fq(0x0001, 0x0002, 9),
        fq(0xFFF1, 0x0000, 0),
    ];
    for (i, a) in ordered.iter().enumerate() {
        for (j, b) in ordered.iter().enumerate() {
            assert_eq!(a.canonical_cmp(b, None), i.cmp(&j), "{a:?} vs {b:?}");
        }
    }
    // Implicit tags resolve against the protocol's profile.
    let p = ProfileId {
        vendor_id: 0x0001,
        profile: 0x0002,
    };
    assert!(
        Tag::ImplicitProfile(5)
            .canonical_cmp(&fq(0x0001, 0x0002, 9), Some(p))
            .is_lt()
    );
    assert!(
        Tag::ImplicitProfile(5)
            .canonical_cmp(&fq(0x0001, 0x0002, 4), Some(p))
            .is_gt()
    );

    // Members are ordered within each structure, at every depth; list and
    // array order is kept.
    let mut e = anon(Value::Structure(vec![
        Element::new(fq(1, 0, 0), Value::Null),
        ctx(
            3,
            Value::List(vec![ctx(9, Value::Null), ctx(1, Value::Null)]),
        ),
        ctx(
            1,
            Value::Structure(vec![ctx(2, Value::Null), ctx(0, Value::Null)]),
        ),
    ]));
    e.canonicalize(None);
    let expect = anon(Value::Structure(vec![
        ctx(
            1,
            Value::Structure(vec![ctx(0, Value::Null), ctx(2, Value::Null)]),
        ),
        ctx(
            3,
            Value::List(vec![ctx(9, Value::Null), ctx(1, Value::Null)]),
        ),
        Element::new(fq(1, 0, 0), Value::Null),
    ]));
    assert_eq!(e, expect);
}

#[test]
fn reader_streams_and_skips() {
    let b = hex("15 20 00 2a 35 01 24 00 01 18 24 02 03 18");
    let mut r = Reader::new(&b);
    assert_eq!(
        r.next().unwrap().unwrap().value,
        ItemValue::Start(ContainerKind::Structure)
    );
    assert_eq!(r.next().unwrap().unwrap().value, ItemValue::Signed(42));
    let s = r.next().unwrap().unwrap();
    assert_eq!(s.tag, Tag::Context(1));
    r.skip_container().unwrap();
    let last = r.next().unwrap().unwrap();
    assert_eq!(
        (last.tag, last.value),
        (Tag::Context(2), ItemValue::Unsigned(3))
    );
    assert_eq!(r.next().unwrap().unwrap().value, ItemValue::End);
    assert!(r.next().unwrap().is_none());
    assert_eq!(r.finish().unwrap(), b.len());
}

#[test]
fn text_representation() {
    // req: CORE-C.2.3-001, CORE-C.2.4-001, CORE-C.2.6-001, CORE-C.2.7-001
    // req: CORE-C.2.7-002, CORE-C.2.8-001, CORE-C.2.8-002
    let fq = Tag::FullyQualified {
        vendor_id: 0x00ef,
        profile: 0x00aa,
        tag: 0x01,
    };
    let e = anon(Value::Structure(vec![
        ctx(
            1,
            Value::Array(vec![anon(Value::Signed(20)), anon(Value::Signed(30))]),
        ),
        ctx(
            2,
            Value::List(vec![
                ctx(0, Value::Unsigned(20)),
                Element::new(fq, Value::Utf8("x".into())),
            ]),
        ),
        ctx(3, Value::Bytes(vec![0x2f, 0x2a])),
        ctx(4, Value::F64(72.0)),
        ctx(5, Value::Null),
        ctx(6, Value::Bool(false)),
        Element::new(Tag::CommonProfile(1), Value::Signed(10)),
    ]));
    assert_eq!(
        e.to_string(),
        "{ 1 = [ 20, 30 ], 2 = [[ 0 = 20U, 0x00ef::0x00aa:0x01 = \"x\" ]], 3 = 2f 2a, 4 = 72.0, \
         5 = null, 6 = false, 0x0000::0x0000:0x01 = 10 }"
    );
    assert_eq!(anon(Value::Utf8("hello".into())).to_string(), "\"hello\"");
}
