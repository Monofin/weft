//! Property tests: every element the writer accepts decodes back to itself,
//! and the reader never panics on arbitrary input.

use proptest::prelude::*;
use weft_tlv::{Element, Reader, Tag, Value};

fn tag() -> impl Strategy<Value = Tag> {
    prop_oneof![
        any::<u8>().prop_map(Tag::Context),
        any::<u32>().prop_map(Tag::CommonProfile),
        any::<u32>().prop_map(Tag::ImplicitProfile),
        (any::<u16>(), any::<u16>(), any::<u32>()).prop_map(|(vendor_id, profile, tag)| {
            Tag::FullyQualified {
                vendor_id,
                profile,
                tag,
            }
        }),
    ]
}

fn leaf() -> impl Strategy<Value = Value> {
    prop_oneof![
        any::<i64>().prop_map(Value::Signed),
        any::<u64>().prop_map(Value::Unsigned),
        any::<bool>().prop_map(Value::Bool),
        any::<f64>()
            .prop_filter("NaN compares unequal", |f| !f.is_nan())
            .prop_map(Value::F64),
        "[^\u{0}]{0,40}".prop_map(Value::Utf8),
        proptest::collection::vec(any::<u8>(), 0..300).prop_map(Value::Bytes),
        Just(Value::Null),
    ]
}

fn value() -> impl Strategy<Value = Value> {
    leaf().prop_recursive(4, 64, 8, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..6)
                .prop_map(|v| Value::Array(v.into_iter().map(Element::anonymous).collect())),
            proptest::collection::vec((tag(), inner.clone()), 0..6).prop_map(|v| {
                let mut seen = Vec::new();
                let m = v
                    .into_iter()
                    .filter(|(t, _)| {
                        if seen.contains(t) {
                            false
                        } else {
                            seen.push(*t);
                            true
                        }
                    })
                    .map(|(t, x)| Element::new(t, x))
                    .collect();
                Value::Structure(m)
            }),
            proptest::collection::vec((proptest::option::of(tag()), inner), 0..6).prop_map(|v| {
                Value::List(
                    v.into_iter()
                        .map(|(t, x)| Element::new(t.unwrap_or(Tag::Anonymous), x))
                        .collect(),
                )
            }),
        ]
    })
}

proptest! {
    #[test]
    fn round_trip(v in value()) {
        let e = Element::anonymous(v);
        let bytes = e.encode().unwrap();
        prop_assert_eq!(Element::decode(&bytes).unwrap(), e);
    }

    #[test]
    fn reader_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        let mut r = Reader::new(&bytes);
        while let Ok(Some(_)) = r.next() {}
        let _ = Element::decode(&bytes);
    }
}
