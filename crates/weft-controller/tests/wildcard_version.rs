//! WildcardPathFlags always go out with a WildcardFilterConfigurationVersion
//! (Core 8.9.2.3): the version the client read, or the value that means
//! the server's current one.

use weft_controller::im::filter_against;
use weft_im::{ActionMessage, AttributePath, CURRENT_CONFIGURATION, ReadRequest, wildcard_flags};
use weft_tlv::{Element, Tag, Value};

/// The fields of the first AttributePathIB of an encoded ReadRequest.
fn first_path_fields(encoded: &[u8]) -> Vec<(Tag, Value)> {
    let e = Element::decode(encoded).unwrap();
    let Value::Structure(top) = e.value else {
        panic!()
    };
    let paths = top
        .iter()
        .find(|e| e.tag == Tag::Context(0))
        .expect("AttributeRequests");
    let Value::Array(list) = &paths.value else {
        panic!()
    };
    let Value::List(fields) = &list[0].value else {
        panic!()
    };
    fields.iter().map(|f| (f.tag, f.value.clone())).collect()
}

fn version_sent(p: AttributePath) -> Option<Value> {
    let r = ReadRequest {
        attribute_requests: vec![p],
        ..ReadRequest::default()
    };
    first_path_fields(&r.encode())
        .into_iter()
        .find(|(t, _)| *t == Tag::Context(7))
        .map(|(_, v)| v)
}

// req: CORE-8.9.2.3-003
#[test]
fn flags_carry_a_version() {
    let flagged = AttributePath {
        wildcard_path_flags: Some(wildcard_flags::SKIP_ROOT_NODE),
        ..AttributePath::default()
    };
    // No version known: the one meaning the server's current version.
    assert_eq!(
        version_sent(flagged),
        Some(Value::Unsigned(u64::from(CURRENT_CONFIGURATION)))
    );
    // The client stamps the version it read from Basic Information.
    let mut paths = vec![
        flagged,
        AttributePath::new(1, 6, 0),
        AttributePath {
            wildcard_filter_configuration_version: Some(3),
            ..flagged
        },
    ];
    filter_against(&mut paths, 7);
    assert_eq!(paths[0].wildcard_filter_configuration_version, Some(7));
    assert_eq!(
        paths[1].wildcard_filter_configuration_version, None,
        "no flags, no version"
    );
    assert_eq!(paths[2].wildcard_filter_configuration_version, Some(3));
    assert_eq!(version_sent(paths[0]), Some(Value::Unsigned(7)));
    assert_eq!(version_sent(paths[1]), None);
    // Read back, the stand-in value is the same as none.
    let r = ReadRequest {
        attribute_requests: vec![flagged],
        ..ReadRequest::default()
    };
    let back = ReadRequest::decode(&r.encode()).unwrap();
    assert_eq!(back.attribute_requests, vec![flagged]);
}
