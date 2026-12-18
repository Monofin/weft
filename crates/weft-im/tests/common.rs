//! SemanticTagStruct and LocationDescriptorStruct (7.19.2.46, 7.19.2.49).

use weft_im::model::common::*;
use weft_im::model::conformance::{Context, Value as CV};
use weft_im::model::types::*;
use weft_tlv::{Element, Tag, Value};

struct None_;
impl Context for None_ {
    fn feature(&self, _: &str) -> Option<bool> {
        None
    }
    fn element(&self, _: &str) -> bool {
        false
    }
    fn value(&self, _: &str) -> Option<CV> {
        None
    }
    fn revision(&self) -> u16 {
        1
    }
}

fn ty(s: &'static StructDef) -> DataType {
    DataType {
        kind: Kind::Struct(s),
        nullable: false,
        constraint: Constraint::All,
    }
}

fn std_tag(ns: u8, tag: u8) -> SemanticTag {
    SemanticTag {
        mfg_code: None,
        namespace: ns,
        tag,
        label: None,
    }
}

fn mfg_tag(label: Option<Option<String>>) -> SemanticTag {
    SemanticTag {
        mfg_code: Some(0xFFF1),
        namespace: 0x80,
        tag: 1,
        label,
    }
}

fn standard(ns: u8) -> bool {
    ns < 0x80
}

fn known(_: Option<u16>, _: u8, tag: u8) -> bool {
    tag < 0x40
}

// req: CORE-7.19.2.46-001, CORE-7.19.2.46-002, CORE-7.19.2.48-001
#[test]
fn semantic_tag_struct_shape() {
    let t = ty(&SEMANTIC_TAG);
    let c = Check { ctx: &None_ };
    assert!(t.validate(&std_tag(7, 3).to_value(), &c).is_ok());
    assert!(
        t.validate(&mfg_tag(Some(Some("Den".into()))).to_value(), &c)
            .is_ok()
    );
    let long = mfg_tag(Some(Some("x".repeat(65))));
    assert!(t.validate(&long.to_value(), &c).is_err());
    // Tag is required.
    let missing = Value::Structure(vec![
        Element {
            tag: Tag::Context(0),
            value: Value::Null,
        },
        Element {
            tag: Tag::Context(1),
            value: Value::Unsigned(7),
        },
    ]);
    assert!(t.validate(&missing, &c).is_err());
}

// req: CORE-7.19.2.46-003, CORE-7.19.2.46-004, CORE-7.19.2.46-005, CORE-7.19.2.46-006, CORE-7.19.2.46-007, CORE-7.19.2.46-008, CORE-7.19.2.46-009
#[test]
fn tag_lists_follow_the_rules() {
    assert_eq!(check_tag_list(&[std_tag(7, 3)], standard, known), Ok(()));
    assert_eq!(
        check_tag_list(&[std_tag(0x90, 3)], standard, known),
        Err(TagListError::NotStandard(0))
    );
    assert_eq!(
        check_tag_list(&[std_tag(7, 0x50)], standard, known),
        Err(TagListError::UnknownTag(0))
    );
    let m = mfg_tag(Some(Some("Den".into())));
    assert_eq!(
        check_tag_list(std::slice::from_ref(&m), standard, known),
        Err(TagListError::NoStandardTag)
    );
    assert_eq!(check_tag_list(&[m, std_tag(7, 3)], standard, known), Ok(()));
    assert_eq!(
        check_tag_list(&[mfg_tag(None), std_tag(7, 3)], standard, known),
        Err(TagListError::MissingLabel(0))
    );
    assert_eq!(
        check_tag_list(&[mfg_tag(Some(None)), std_tag(7, 3)], standard, known),
        Err(TagListError::MissingLabel(0))
    );
    // A standard tag may carry a qualifying label.
    let mut room = std_tag(7, 3);
    room.label = Some(Some("2b".into()));
    assert_eq!(check_tag_list(&[room], standard, known), Ok(()));
}

// req: CORE-7.19.2.49-001, CORE-7.19.2.49-002, CORE-7.19.2.49-004, CORE-7.19.2.49-010
#[test]
fn location_descriptor_shape() {
    let t = ty(&LOCATION_DESCRIPTOR);
    let c = Check { ctx: &None_ };
    let loc = |name: &str, floor: Value, area: Value| {
        Value::Structure(vec![
            Element {
                tag: Tag::Context(0),
                value: Value::Utf8(name.into()),
            },
            Element {
                tag: Tag::Context(1),
                value: floor,
            },
            Element {
                tag: Tag::Context(2),
                value: area,
            },
        ])
    };
    assert!(
        t.validate(&loc("blue room", Value::Signed(-1), Value::Unsigned(3)), &c)
            .is_ok()
    );
    assert!(
        t.validate(&loc("blue room", Value::Null, Value::Null), &c)
            .is_ok()
    );
    assert!(
        t.validate(&loc(&"x".repeat(129), Value::Null, Value::Null), &c)
            .is_err()
    );
}
