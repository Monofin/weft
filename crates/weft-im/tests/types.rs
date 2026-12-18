//! Data types, constraints and value validation (7.18, 7.19).

use weft_im::model::conformance::{Context, Value as CV};
use weft_im::model::types::*;
use weft_tlv::{Element, Tag, Value};

struct Features(&'static [&'static str]);

impl Context for Features {
    fn feature(&self, n: &str) -> Option<bool> {
        Some(self.0.contains(&n))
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

fn ok(t: &DataType, v: Value) -> Result<(), Invalid> {
    t.validate(
        &v,
        &Check {
            ctx: &Features(&["LT"]),
        },
    )
}

fn is_cons(r: Result<(), Invalid>) -> bool {
    matches!(r, Err(Invalid::Constraint(_)))
}

// req: CORE-7.18.3.7-001
#[test]
fn unsigned_ranges_and_nullable() {
    assert!(ok(&t::UINT8, Value::Unsigned(255)).is_ok());
    assert!(is_cons(ok(&t::UINT8, Value::Unsigned(256))));
    let n = t::UINT8.nullable();
    assert!(is_cons(ok(&n, Value::Unsigned(255))));
    assert!(ok(&n, Value::Unsigned(254)).is_ok());
    assert!(ok(&n, Value::Null).is_ok());
    assert!(matches!(
        ok(&t::UINT8, Value::Null),
        Err(Invalid::WrongType(_))
    ));
    assert_eq!(uint_max(3, false), 0xFF_FFFF);
    assert_eq!(uint_max(8, true), 0xFFFF_FFFF_FFFF_FFFE);
    assert!(ok(&t::UINT24, Value::Unsigned(0x100_0000)).is_err());
    assert!(matches!(
        ok(&t::UINT16, Value::Signed(1)),
        Err(Invalid::WrongType(_))
    ));
}

// req: CORE-7.18.1-001
#[test]
fn signed_ranges() {
    assert_eq!(int_range(1, false), (-128, 127));
    assert_eq!(int_range(1, true), (-127, 127));
    assert_eq!(int_range(8, true), (-(i64::MAX as i128), i64::MAX as i128));
    assert!(ok(&t::INT8, Value::Signed(-128)).is_ok());
    assert!(is_cons(ok(&t::INT8.nullable(), Value::Signed(-128))));
    assert!(is_cons(ok(&t::INT16, Value::Signed(40000))));
    assert!(ok(&t::TEMPERATURE, Value::Signed(-27315)).is_ok());
    assert!(is_cons(ok(&t::TEMPERATURE, Value::Signed(-27316))));
}

// req: CORE-7.19.1.1-001, CORE-7.19.1.1-002, CORE-7.19-003
#[test]
fn bool_float_and_derived() {
    assert!(ok(&t::BOOL, Value::Bool(true)).is_ok());
    assert!(ok(&t::BOOL, Value::Unsigned(1)).is_err());
    assert!(ok(&t::SINGLE, Value::F32(1.5)).is_ok());
    assert!(ok(&t::DOUBLE, Value::F32(1.5)).is_err());
    assert!(ok(&t::PERCENT, Value::Unsigned(100)).is_ok());
    assert!(is_cons(ok(&t::PERCENT, Value::Unsigned(101))));
    assert!(is_cons(ok(&t::PERCENT100THS, Value::Unsigned(10001))));
    assert_eq!(t::BOOL.fallback(), Value::Bool(false));
}

// req: CORE-7.19.2.27-001
#[test]
fn endpoint_numbers_exclude_ffff() {
    assert!(ok(&t::ENDPOINT_NO, Value::Unsigned(0xFFFE)).is_ok());
    assert!(is_cons(ok(&t::ENDPOINT_NO, Value::Unsigned(0xFFFF))));
}

// req: CORE-7.19.1.2-003, CORE-7.19.1.2-004
#[test]
fn bitmaps_reject_reserved_and_msb() {
    static BITS: [Bit; 2] = [
        Bit {
            bit: 0,
            width: 1,
            name: "A",
            conformance: "M",
        },
        Bit {
            bit: 1,
            width: 2,
            name: "B",
            conformance: "LT",
        },
    ];
    static OFF: [Bit; 1] = [Bit {
        bit: 3,
        width: 1,
        name: "C",
        conformance: "XX",
    }];
    let m = DataType {
        kind: Kind::Bitmap {
            bytes: 1,
            bits: &BITS,
        },
        nullable: false,
        constraint: Constraint::All,
    };
    assert!(ok(&m, Value::Unsigned(0b111)).is_ok());
    assert!(is_cons(ok(&m, Value::Unsigned(0b1000))));
    assert!(is_cons(ok(&m, Value::Unsigned(0x100))));
    let m2 = DataType {
        kind: Kind::Bitmap {
            bytes: 1,
            bits: &OFF,
        },
        nullable: false,
        constraint: Constraint::All,
    };
    // A bit whose feature is unsupported is not settable.
    assert!(is_cons(ok(&m2, Value::Unsigned(0b1000))));
    static TOP: [Bit; 1] = [Bit {
        bit: 7,
        width: 1,
        name: "T",
        conformance: "M",
    }];
    let n = DataType {
        kind: Kind::Bitmap {
            bytes: 1,
            bits: &TOP,
        },
        nullable: true,
        constraint: Constraint::All,
    };
    assert!(is_cons(ok(&n, Value::Unsigned(0x80))));
}

// req: CORE-7.19.2.19-002, CORE-7.19.2.19-005, CORE-7.19.2.19-006, CORE-7.18.3.8-001
#[test]
fn enumerations_accept_only_supported_values() {
    static V: [EnumValue; 3] = [
        EnumValue {
            value: 0,
            name: "Off",
            conformance: "",
        },
        EnumValue {
            value: 1,
            name: "On",
            conformance: "M",
        },
        EnumValue {
            value: 2,
            name: "Lit",
            conformance: "XX",
        },
    ];
    let e = DataType {
        kind: Kind::Enum {
            bytes: 1,
            values: &V,
        },
        nullable: false,
        constraint: Constraint::All,
    };
    assert!(ok(&e, Value::Unsigned(0)).is_ok());
    assert!(ok(&e, Value::Unsigned(1)).is_ok());
    assert!(is_cons(ok(&e, Value::Unsigned(2))));
    assert!(is_cons(ok(&e, Value::Unsigned(3))));
}

// req: CORE-7.18.3.5-001, CORE-7.18.3.5-002, CORE-7.18.3.5-003, CORE-7.18.3.5-004, CORE-7.18.3.5-007, CORE-7.18.3.5-008, CORE-7.18.3.5-009, CORE-7.18.3.6-001, CORE-7.18.3.6-002
#[test]
fn string_constraints() {
    // The 7.18.3.5 example: 5 to 7.
    let s = t::STRING.constrained(Constraint::Range(5, 7));
    for (w, good) in [
        ("bear", false),
        ("bison", true),
        ("beaver", true),
        ("buffalo", true),
        ("bontebok", false),
    ] {
        assert_eq!(ok(&s, Value::Utf8(w.into())).is_ok(), good, "{w}");
    }
    // Minimum is 0 unless redefined.
    assert!(
        ok(
            &t::STRING.constrained(Constraint::Max(4)),
            Value::Utf8(String::new())
        )
        .is_ok()
    );
    // max 128{32}: 128 bytes, 32 code points.
    let cp = DataType {
        kind: Kind::String(Some(32)),
        nullable: false,
        constraint: Constraint::Max(128),
    };
    assert!(ok(&cp, Value::Utf8("é".repeat(32))).is_ok());
    assert!(is_cons(ok(&cp, Value::Utf8("é".repeat(33)))));
    assert!(is_cons(ok(
        &t::OCTSTR.constrained(Constraint::Exact(4)),
        Value::Bytes(vec![1, 2, 3])
    )));
    assert!(ok(&t::IPV4ADR, Value::Bytes(vec![192, 168, 2, 235])).is_ok());
    assert!(ok(&t::IPADR, Value::Bytes(vec![0; 16])).is_ok());
    assert!(is_cons(ok(&t::IPADR, Value::Bytes(vec![0; 5]))));
    assert!(ok(&t::HWADR, Value::Bytes(vec![0; 8])).is_ok());
    assert!(is_cons(ok(&t::HWADR, Value::Bytes(vec![0; 7]))));
}

// req: CORE-7.18.3.5-005, CORE-7.18.3.5-006
#[test]
fn union_constraints_are_well_formed() {
    assert!(Constraint::Union(&[Constraint::Min(2), Constraint::Exact(5)]).well_formed());
    assert!(!Constraint::Union(&[Constraint::Min(2), Constraint::Min(3)]).well_formed());
    assert!(!Constraint::Union(&[Constraint::Max(9), Constraint::Max(8)]).well_formed());
    assert!(!Constraint::Union(&[Constraint::Min(2), Constraint::Range(0, 3)]).well_formed());
    assert!(!Constraint::Union(&[Constraint::Max(5), Constraint::Exact(6)]).well_formed());
    let u = Constraint::Union(&[Constraint::Range(1, 3), Constraint::Exact(7)]);
    assert!(u.allows(2) && u.allows(7) && !u.allows(5));
}

// req: CORE-7.18.1-004, CORE-7.18.1-005, CORE-7.18.3.7-002, CORE-7.18.3.7-003, CORE-7.18.1-001
#[test]
fn nullable_lengths_allow_empty() {
    let s = t::OCTSTR.constrained(Constraint::Range(4, 8)).nullable();
    assert!(ok(&s, Value::Bytes(vec![])).is_ok());
    assert!(ok(&s, Value::Null).is_ok());
    assert!(is_cons(ok(
        &t::OCTSTR.constrained(Constraint::Range(4, 8)),
        Value::Bytes(vec![])
    )));
    static E: DataType = t::UINT8;
    let l = DataType {
        kind: Kind::List(&E),
        nullable: true,
        constraint: Constraint::Min(2),
    };
    assert!(ok(&l, Value::Array(vec![])).is_ok());
}

// req: CORE-7.19.1.8-001, CORE-7.19.1.8-005, CORE-7.19.1.7-001, CORE-10.3.8-002
#[test]
fn lists() {
    static E: DataType = t::UINT16;
    let l = DataType {
        kind: Kind::List(&E),
        nullable: false,
        constraint: Constraint::Max(3),
    };
    let arr = |v: Vec<Value>| Value::Array(v.into_iter().map(Element::anonymous).collect());
    assert!(ok(&l, arr(vec![Value::Unsigned(1), Value::Unsigned(2)])).is_ok());
    assert!(is_cons(ok(&l, arr(vec![Value::Unsigned(1); 4]))));
    assert!(matches!(
        ok(&l, arr(vec![Value::Null])),
        Err(Invalid::WrongType(_))
    ));
    assert!(is_cons(ok(&l, arr(vec![Value::Unsigned(70000)]))));
    assert_eq!(MAX_COUNT, 65534);
    let big = DataType {
        kind: Kind::List(&E),
        nullable: false,
        constraint: Constraint::All,
    };
    assert!(is_cons(ok(&big, arr(vec![Value::Unsigned(0); 65535]))));
}

// req: CORE-7.19.1.9-003, CORE-7.19.1.9-004, CORE-7.4.1-001, CORE-7.4.1-002, CORE-7.4.1-003, CORE-7.18.2-001
#[test]
fn structs() {
    static U8: DataType = t::UINT8;
    static S: StringT = StringT(t::STRING);
    struct StringT(DataType);
    static FIELDS: [Field; 3] = [
        Field {
            id: 0,
            name: "A",
            ty: &U8,
            conformance: "M",
            fabric_sensitive: false,
        },
        Field {
            id: 1,
            name: "B",
            ty: &S.0,
            conformance: "O",
            fabric_sensitive: false,
        },
        Field {
            id: 2,
            name: "C",
            ty: &U8,
            conformance: "LT",
            fabric_sensitive: false,
        },
    ];
    static DEF: StructDef = StructDef {
        name: "S",
        fields: &FIELDS,
        fabric_scoped: false,
    };
    let st = DataType {
        kind: Kind::Struct(&DEF),
        nullable: false,
        constraint: Constraint::All,
    };
    let s = |m: Vec<(u8, Value)>| {
        Value::Structure(
            m.into_iter()
                .map(|(t, v)| Element::new(Tag::Context(t), v))
                .collect(),
        )
    };
    assert!(
        ok(
            &st,
            s(vec![(0, Value::Unsigned(1)), (2, Value::Unsigned(2))])
        )
        .is_ok()
    );
    // Optional field absent: fine. Unknown field 9: ignored.
    assert!(
        ok(
            &st,
            s(vec![
                (0, Value::Unsigned(1)),
                (2, Value::Unsigned(2)),
                (9, Value::Bool(true))
            ])
        )
        .is_ok()
    );
    // Mandatory A missing; C mandatory under LT missing.
    assert!(matches!(
        ok(&st, s(vec![(2, Value::Unsigned(2))])),
        Err(Invalid::MissingField(_))
    ));
    assert!(matches!(
        ok(&st, s(vec![(0, Value::Unsigned(2))])),
        Err(Invalid::MissingField(_))
    ));
    // Wrong type nested.
    assert!(
        matches!(ok(&st, s(vec![(0, Value::Unsigned(1)), (1, Value::Unsigned(2)), (2, Value::Unsigned(2))])), Err(Invalid::WrongType(p)) if p == ".B")
    );
    assert_eq!(
        st.fallback(),
        s(vec![
            (0, Value::Unsigned(0)),
            (1, Value::Utf8(String::new())),
            (2, Value::Unsigned(0))
        ])
    );
}

// req: CORE-7.18.4-002, CORE-7.18.4-003
#[test]
fn fallbacks() {
    assert_eq!(t::UINT8.nullable().fallback(), Value::Null);
    assert_eq!(t::INT16.fallback(), Value::Signed(0));
    assert_eq!(t::OCTSTR.fallback(), Value::Bytes(vec![]));
    assert_eq!(t::TEMPERATURE.fallback(), Value::Signed(0));
}

// req: CORE-7.19.2.40-001, CORE-7.19.2.40-002, CORE-7.19.2.40-006
#[test]
fn character_strings() {
    assert_eq!(textual("Kitchen\u{1F}future"), "Kitchen");
    assert!(producible("Kitchen") && !producible("a\u{1F}b"));
    // Invalid UTF-8 or a truncated code point never reaches validation: the
    // TLV reader rejects it.
    assert!(weft_tlv::Element::decode(&[0x0C, 0x02, 0xC3, 0x28]).is_err());
    assert!(weft_tlv::Element::decode(&[0x0C, 0x01, 0xC3]).is_err());
}

// req: CORE-7.19.2.42-001, CORE-7.19.2.43-001, CORE-7.19.2.43-002, CORE-7.19.2.44-001, CORE-7.19.2.44-002, CORE-7.19.2.44-003, CORE-7.19.2.44-004, CORE-7.19.2.45-001
#[test]
fn addresses_and_prefixes() {
    let a: std::net::Ipv6Addr = "2001:db8:0:cd30::".parse().unwrap();
    assert_eq!(
        encode_ipv6_prefix(a.octets(), 60),
        vec![0x3C, 0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0xCD, 0x30]
    );
    let b: std::net::Ipv6Addr = "2001:db8:bb00::".parse().unwrap();
    assert_eq!(
        encode_ipv6_prefix(b.octets(), 40),
        vec![0x28, 0x20, 0x01, 0x0D, 0xB8, 0xBB]
    );
    assert_eq!(
        decode_ipv6_prefix(&[0x28, 0x20, 0x01, 0x0D, 0xB8, 0xBB, 0x00]),
        Some((b.octets(), 40))
    );
    assert_eq!(decode_ipv6_prefix(&[0x81]), None);
    assert_eq!(decode_ipv6_prefix(&[0x28, 0x20]), None);
    let v4: std::net::Ipv4Addr = "10.4.200.75".parse().unwrap();
    assert_eq!(v4.octets(), [0x0A, 0x04, 0xC8, 0x4B]);
    let v6: std::net::Ipv6Addr = "2001:DB8:0:0:8:800:200C:417A".parse().unwrap();
    assert!(ok(&t::IPV6ADR, Value::Bytes(v6.octets().to_vec())).is_ok());
}

// req: CORE-10.3.10-001, CORE-10.3.10-002
#[test]
fn manufacturer_field_ids_are_fully_qualified_tags() {
    use weft_im::model::mei::{field_id, field_tag};
    assert_eq!(field_tag(3), Some(Tag::Context(3)));
    assert_eq!(field_tag(0xFE), Some(Tag::Context(0xFE)));
    let mc = 0x1234_0005;
    let tag = Tag::FullyQualified {
        vendor_id: 0x1234,
        profile: 0,
        tag: 5,
    };
    assert_eq!(field_tag(mc), Some(tag));
    assert_eq!(
        field_tag(0xFFF1_0001),
        Some(Tag::FullyQualified {
            vendor_id: 0xFFF1,
            profile: 0,
            tag: 1
        })
    );
    assert_eq!(field_tag(0xFFF5_0001), None);
    for id in [3, 0xFE, mc, 0xFFF1_0001] {
        assert_eq!(field_id(field_tag(id).unwrap()), Some(id));
    }
    // A fully-qualified tag in another profile is no field.
    assert_eq!(
        field_id(Tag::FullyQualified {
            vendor_id: 0x1234,
            profile: 1,
            tag: 5
        }),
        None
    );
    // A struct with a manufacturer's field finds it under that tag only.
    static FIELDS: [Field; 2] = [
        Field {
            id: 0,
            name: "Std",
            ty: &t::UINT8,
            conformance: "M",
            fabric_sensitive: false,
        },
        Field {
            id: 0x1234_0005,
            name: "Mc",
            ty: &t::UINT8,
            conformance: "M",
            fabric_sensitive: false,
        },
    ];
    let check = Check {
        ctx: &Features(&[]),
    };
    let good = Value::Structure(vec![
        Element::new(Tag::Context(0), Value::Unsigned(1)),
        Element::new(tag, Value::Unsigned(2)),
    ]);
    assert!(validate_fields(&FIELDS, &good, &check).is_ok());
    let as_context = Value::Structure(vec![
        Element::new(Tag::Context(0), Value::Unsigned(1)),
        Element::new(Tag::Context(5), Value::Unsigned(2)),
    ]);
    assert!(matches!(
        validate_fields(&FIELDS, &as_context, &check),
        Err(Invalid::MissingField(_))
    ));
    let wrong = Value::Structure(vec![
        Element::new(Tag::Context(0), Value::Unsigned(1)),
        Element::new(tag, Value::Bool(true)),
    ]);
    assert!(validate_fields(&FIELDS, &wrong, &check).is_err());
}
