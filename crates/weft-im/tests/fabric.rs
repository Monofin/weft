//! Fabric-scoped and fabric-sensitive data (7.5, 7.6.5, 7.13.6, 7.19.1.8,
//! 7.19.1.9).

use weft_im::Status;
use weft_im::model::fabric::*;
use weft_im::model::types::*;
use weft_tlv::{Element, Tag, Value};

static U8: DataType = t::UINT8;
static FIELDS: [Field; 2] = [
    Field {
        id: 1,
        name: "Public",
        ty: &U8,
        conformance: "M",
        fabric_sensitive: false,
    },
    Field {
        id: 2,
        name: "Private",
        ty: &U8,
        conformance: "M",
        fabric_sensitive: true,
    },
];
static ENTRY: StructDef = StructDef {
    name: "Entry",
    fields: &FIELDS,
    fabric_scoped: true,
};

fn entry(public: u64, private: u64, fabric: Option<u64>) -> Value {
    let mut m = vec![
        Element {
            tag: Tag::Context(1),
            value: Value::Unsigned(public),
        },
        Element {
            tag: Tag::Context(2),
            value: Value::Unsigned(private),
        },
    ];
    if let Some(f) = fabric {
        m.push(Element {
            tag: FABRIC_INDEX_TAG,
            value: Value::Unsigned(f),
        });
    }
    Value::Structure(m)
}

fn field(v: &Value, tag: u8) -> Option<&Value> {
    let Value::Structure(m) = v else { panic!() };
    m.iter()
        .find(|e| e.tag == Tag::Context(tag))
        .map(|e| &e.value)
}

fn list() -> Vec<Element> {
    vec![
        Element::anonymous(entry(10, 11, Some(1))),
        Element::anonymous(entry(20, 21, Some(2))),
        Element::anonymous(entry(30, 31, Some(1))),
        Element::anonymous(entry(40, 41, None)),
    ]
}

// req: CORE-7.5.1-001, CORE-7.5.2-001, CORE-7.5.2-003
#[test]
fn no_accessing_fabric_matches_nothing() {
    assert!(Accessing(1).is(Some(1)));
    assert!(!Accessing(1).is(Some(2)));
    assert!(!Accessing::NONE.is(None));
    assert!(!Accessing::NONE.is(Some(1)));
    assert!(!Accessing(1).is(None));
    assert_eq!(Accessing::NONE.fabric(), None);
    // FabricIndex 0 or null is no fabric.
    assert_eq!(associated(&entry(0, 0, Some(0))), None);
    let mut n = entry(0, 0, None);
    load_accessing(&mut n, Accessing::NONE);
    assert_eq!(field(&n, 0xFE), Some(&Value::Null));
    assert_eq!(associated(&n), None);
}

// req: CORE-7.19.1.8-013, CORE-7.19.1.8-014, CORE-7.19.1.8-015, CORE-7.19.1.8-016, CORE-7.19.1.8-019, CORE-7.19.1.8-006
#[test]
fn fabric_filtered_reads_index_from_zero_in_order() {
    let l = list();
    let f = filtered(&l, Accessing(1));
    assert_eq!(f.iter().map(|(i, _)| *i).collect::<Vec<_>>(), vec![0, 2]);
    let r = read_list(&l, &ENTRY, Accessing(1), true);
    assert_eq!(r.len(), 2);
    assert_eq!(field(&r[0], 1), Some(&Value::Unsigned(10)));
    assert_eq!(field(&r[1], 1), Some(&Value::Unsigned(30)));
    // Unfiltered: the full list, all entries.
    let r = read_list(&l, &ENTRY, Accessing(1), false);
    assert_eq!(r.len(), 4);
    // No accessing fabric sees nothing when filtered.
    assert!(read_list(&l, &ENTRY, Accessing::NONE, true).is_empty());
}

// req: CORE-7.13.6-001, CORE-7.13.6-004, CORE-7.19.1.9-009, CORE-7.19.1.9-017, CORE-7.6.5-001, CORE-7.6.5-002
#[test]
fn reports_carry_fabric_index_and_hide_sensitive_fields() {
    let l = list();
    let r = read_list(&l, &ENTRY, Accessing(1), false);
    // Own entry: everything.
    assert_eq!(field(&r[0], 2), Some(&Value::Unsigned(11)));
    assert_eq!(field(&r[0], 0xFE), Some(&Value::Unsigned(1)));
    // Another fabric's entry: sensitive field omitted, index kept.
    assert_eq!(field(&r[1], 1), Some(&Value::Unsigned(20)));
    assert_eq!(field(&r[1], 2), None);
    assert_eq!(field(&r[1], 0xFE), Some(&Value::Unsigned(2)));
    // No associated fabric: nothing to hide; FabricIndex is null.
    assert_eq!(field(&r[3], 2), Some(&Value::Unsigned(41)));
    assert_eq!(field(&r[3], 0xFE), Some(&Value::Null));
    // FabricIndex is last.
    let Value::Structure(m) = &r[0] else { panic!() };
    assert_eq!(m.last().unwrap().tag, FABRIC_INDEX_TAG);
}

// req: CORE-7.13.6-002, CORE-7.13.6-003, CORE-7.19.1.9-012, CORE-7.19.1.9-014, CORE-7.19.1.9-015, CORE-7.19.1.9-016
#[test]
fn incoming_fabric_index_is_replaced_by_the_accessing_fabric() {
    let mut v = entry(1, 2, Some(9));
    load_accessing(&mut v, Accessing(3));
    assert_eq!(associated(&v), Some(3));
    let Value::Structure(m) = &v else { panic!() };
    assert_eq!(m.iter().filter(|e| e.tag == FABRIC_INDEX_TAG).count(), 1);
    // Also when the client sent none.
    let mut v = entry(1, 2, None);
    load_accessing(&mut v, Accessing(4));
    assert_eq!(associated(&v), Some(4));
}

// req: CORE-7.19.1.8-017, CORE-7.19.1.8-018, CORE-7.19.1.8-008, CORE-7.19.1.8-011, CORE-7.5.3-006
#[test]
fn list_writes_touch_only_the_accessing_fabric() {
    let mut l = list();
    assert_eq!(
        ListWrite::new(&mut l, Accessing::NONE).err(),
        Some(Status::UNSUPPORTED_ACCESS)
    );
    ListWrite::new(&mut l, Accessing(1))
        .unwrap()
        .replace(vec![entry(50, 51, Some(2))]);
    // Fabric 2's and the unassociated entries survive, in order.
    assert_eq!(l.len(), 3);
    assert_eq!(associated(&l[0].value), Some(2));
    assert_eq!(associated(&l[1].value), None);
    // The new entry belongs to the writer, whatever it claimed.
    assert_eq!(associated(&l[2].value), Some(1));
    assert_eq!(field(&l[2].value, 1), Some(&Value::Unsigned(50)));
    ListWrite::new(&mut l, Accessing(1))
        .unwrap()
        .append(entry(60, 61, None));
    assert_eq!(filtered(&l, Accessing(1)).len(), 2);
    assert!(!may_modify(Some(2), Accessing(1)));
    assert!(may_modify(Some(1), Accessing(1)));
    assert!(!may_modify(None, Accessing(1)));
}

// req: CORE-7.19.1.8-009, CORE-7.19.1.8-010, CORE-7.19.1.8-007
#[test]
fn entries_update_and_delete_by_filtered_index() {
    let mut l = list();
    {
        let mut w = ListWrite::new(&mut l, Accessing(1)).unwrap();
        w.update(1, entry(99, 98, Some(2))).unwrap();
        assert_eq!(w.update(2, entry(0, 0, None)), Err(Status::NOT_FOUND));
        w.delete(0).unwrap();
    }
    assert_eq!(l.len(), 3);
    assert_eq!(field(&l[1].value, 1), Some(&Value::Unsigned(99)));
    assert_eq!(associated(&l[1].value), Some(1));
    assert_eq!(associated(&l[0].value), Some(2));
}
