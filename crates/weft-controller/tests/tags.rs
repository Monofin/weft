//! Semantic tags from a TagList as a client uses them (Core 9.5.6.5).

use weft_controller::tags::{
    COMMON_POSITION, SWITCHES, describe, describe_all, endpoints_with, endpoints_with_all,
    from_value, namespace_name, tag_name, words,
};
use weft_im::model::common::SemanticTag;
use weft_tlv::{Element, Value};

fn std_tag(namespace: u8, tag: u8) -> SemanticTag {
    SemanticTag {
        mfg_code: None,
        namespace,
        tag,
        label: None,
    }
}

fn list(tags: &[SemanticTag]) -> Value {
    Value::Array(
        tags.iter()
            .map(|t| Element::anonymous(t.to_value()))
            .collect(),
    )
}

// What the user is shown for an endpoint comes from its tags: a label
// when the server gave one, else the standard tag's name, and numbers for
// a manufacturer tag nobody named.
// req: CORE-9.5.6.5-002
#[test]
fn tags_are_shown_to_the_user() {
    assert_eq!(namespace_name(COMMON_POSITION), Some("Common Position"));
    assert_eq!(namespace_name(0x10), Some("Common Area"));
    assert_eq!(namespace_name(0x4B), Some("Identified Human Activity"));
    assert_eq!(tag_name(COMMON_POSITION, 0x00), Some("Left"));
    assert_eq!(tag_name(0x10, 0x2F), Some("Kitchen"));
    assert_eq!(tag_name(0x07, 0x1E), Some("Thirty"));
    assert_eq!(
        tag_name(0x01, 0x02),
        Some("Stop"),
        "deprecated, still known"
    );
    assert_eq!(tag_name(0x10, 0x28), Some("GuestRestroom"), "retired ID");
    assert_eq!(tag_name(COMMON_POSITION, 0x40), None);
    assert_eq!(words("FrontDoor"), "Front Door");
    assert_eq!(words("ACPhase1"), "AC Phase 1");
    assert_eq!(words("RVC"), "RVC");

    let tags = vec![
        std_tag(COMMON_POSITION, 0x00),
        std_tag(SWITCHES, 0x03),
        SemanticTag {
            mfg_code: Some(0xFFF1),
            namespace: 0x80,
            tag: 0x01,
            label: Some(Some("Hall".into())),
        },
        SemanticTag {
            mfg_code: Some(0xFFF1),
            namespace: 0x80,
            tag: 0x02,
            label: Some(None),
        },
        SemanticTag {
            label: Some(Some("Garden gate".into())),
            ..std_tag(0x10, 0x25)
        },
        std_tag(0x10, 0x1F),
        std_tag(0x3F, 0x01),
    ];
    let read = from_value(&list(&tags));
    assert_eq!(read, tags);
    assert_eq!(
        read.iter().map(describe).collect::<Vec<_>>(),
        vec![
            "Left",
            "Up",
            "Hall",
            "FFF1:80:02",
            "Garden gate",
            "Front Door",
            "3F:01"
        ]
    );
    assert_eq!(describe_all(&read[..2]), "Left, Up");
}

// A client picks endpoints by their tags: which sibling is the left
// rocker's up button, which is the freezer.
// req: CORE-9.5.6.5-003
#[test]
fn tags_drive_decisions() {
    let eps = vec![
        (
            1,
            vec![std_tag(COMMON_POSITION, 0x00), std_tag(SWITCHES, 0x03)],
        ),
        (
            2,
            vec![std_tag(COMMON_POSITION, 0x00), std_tag(SWITCHES, 0x04)],
        ),
        (
            3,
            vec![std_tag(COMMON_POSITION, 0x01), std_tag(SWITCHES, 0x03)],
        ),
        (
            4,
            vec![SemanticTag {
                mfg_code: Some(0xFFF1),
                ..std_tag(COMMON_POSITION, 0x00)
            }],
        ),
        (5, vec![std_tag(0x41, 0x01)]),
    ];
    assert_eq!(endpoints_with(&eps, COMMON_POSITION, 0x00), vec![1, 2]);
    assert_eq!(
        endpoints_with_all(&eps, &[(COMMON_POSITION, 0x00), (SWITCHES, 0x03)]),
        vec![1]
    );
    assert_eq!(endpoints_with(&eps, 0x41, 0x01), vec![5], "the freezer");
    assert!(endpoints_with(&eps, COMMON_POSITION, 0x02).is_empty());
}
