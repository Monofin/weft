//! TLV Schema definitions (Appendix B): parsing, the checks on a schema,
//! and validating elements against it. The schemas are the appendix's own
//! examples where it gives one.

use weft_tlv::schema::Schema;
use weft_tlv::{Element, Tag, Value};

fn ok(src: &str) -> Schema {
    let s = Schema::parse(src).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(s.check(), Vec::<String>::new(), "{src}");
    s
}

/// The schema parses but breaks a rule; `what` is in the problem.
fn bad(src: &str, what: &str) {
    let s = Schema::parse(src).unwrap_or_else(|e| panic!("{e}"));
    let p = s.check();
    assert!(
        p.iter().any(|l| l.contains(what)),
        "expected {what:?} in {p:?}"
    );
}

fn no_parse(src: &str) {
    assert!(Schema::parse(src).is_err(), "{src} parsed");
}

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

fn st(m: Vec<Element>) -> Element {
    Element::anonymous(Value::Structure(m))
}

// req: CORE-B.1.3-001
#[test]
fn names_start_with_a_letter_or_underscore() {
    ok("_x => STRING, a-b_9 => BOOLEAN");
    no_parse("9x => STRING");
    no_parse("-x => STRING");
    // A keyword is not a name.
    no_parse("STRING => BOOLEAN");
    // Keywords are case-insensitive (B.1.2).
    ok("x => structure { a [1] : unsigned integer }");
}

// req: CORE-B.1.4-001
#[test]
fn names_are_unique_in_their_scope() {
    bad("x => STRING\nx => BOOLEAN", "already defined");
    // The appendix's namespaces example: the same name in two namespaces,
    // and a scoped reference between them.
    let s = ok("namespace a { x => STRING, other-x => b.x }\nnamespace b { x => SIGNED INTEGER }");
    assert!(
        s.validate("a.other-x", &Element::anonymous(Value::Signed(-3)))
            .is_ok()
    );
    assert!(
        s.validate("a.x", &Element::anonymous(Value::Utf8("s".into())))
            .is_ok()
    );
    // A reference that resolves nowhere.
    bad("y => nowhere", "no type");
}

// req: CORE-B.1.5-001, CORE-B.5.8-001
#[test]
fn qualifiers_are_separated_by_commas_and_tags_written_bare() {
    ok("s => STRUCTURE { f [3, optional] : STRING [ length 0..4, nullable ] }");
    no_parse("s => STRUCTURE { f [3 optional] : STRING }");
    no_parse("s => STRING [ length 2 nullable ]");
    no_parse("s => STRUCTURE { f [tag 3] : STRING }");
}

// req: CORE-B.2.2-001, CORE-B.3.9.3-001, CORE-B.3.9.3-002, CORE-B.3.9.3-003, CORE-B.5.1-002
#[test]
fn field_groups_are_included_once_with_distinct_names_and_tags() {
    let s = ok("common-sensor-sample-fields => FIELD GROUP
         {
              timestamp [1] : UNSIGNED INTEGER [ range 32-bits ],
         }
         temperature-sensor-sample => STRUCTURE [tag-order]
         {
              includes common-sensor-sample-fields,
              value [2] : FLOAT64,
         }
         ordered => STRUCTURE [schema-order]
         {
              first [5] : BOOLEAN,
              includes common-sensor-sample-fields,
              last [0] : BOOLEAN,
         }");
    let sample = st(vec![ctx(1, Value::Unsigned(1)), ctx(2, Value::F64(20.0))]);
    assert!(s.validate("temperature-sensor-sample", &sample).is_ok());
    // An included field is still required.
    assert!(
        s.validate(
            "temperature-sensor-sample",
            &st(vec![ctx(2, Value::F64(20.0))])
        )
        .is_err()
    );
    // Schema order puts included fields where the includes statement is.
    let b = |v| Value::Bool(v);
    let good = st(vec![
        ctx(5, b(true)),
        ctx(1, Value::Unsigned(1)),
        ctx(0, b(false)),
    ]);
    assert!(s.validate("ordered", &good).is_ok());
    let wrong = st(vec![
        ctx(1, Value::Unsigned(1)),
        ctx(5, b(true)),
        ctx(0, b(false)),
    ]);
    assert!(s.validate("ordered", &wrong).is_err());
    // A FIELD GROUP field needs a tag of its own.
    bad("g => FIELD GROUP { f : STRING }", "has no tag");
    // Twice, or clashing names or tags.
    bad(
        "g => FIELD GROUP { a [1] : STRING }\ns => STRUCTURE { includes g, includes g }",
        "included twice",
    );
    bad(
        "g => FIELD GROUP { a [1] : STRING }\ns => STRUCTURE { includes g, a [2] : STRING }",
        "field name a repeated",
    );
    bad(
        "g => FIELD GROUP { a [1] : STRING }\ns => STRUCTURE { includes g, b [1] : STRING }",
        "not unique",
    );
    // Nested includes count too.
    bad(
        "g => FIELD GROUP { a [1] : STRING }\nh => FIELD GROUP { includes g }\ns => STRUCTURE { includes h, includes g }",
        "included twice",
    );
}

// req: CORE-B.2.3-001, CORE-B.2.3-002, CORE-B.2.4-001, CORE-B.2.4-002, CORE-B.2.4-003, CORE-B.2.4-004
#[test]
fn namespaces_and_protocols() {
    // The appendix's namespace example; a scoped namespace name.
    let s = ok("namespace abc
         {
              property => FLOAT32 [ range 0..50 ],
              point => STRUCTURE
              {
                   day [0] : UNSIGNED INTEGER,
                   prop [1] : property
              }
         }
         namespace matter.protocols.aaa
         {
              config => STRUCTURE
              {
                   points [0] : ARRAY OF abc.point,
              }
         }");
    let point = Value::Structure(vec![ctx(0, Value::Unsigned(1)), ctx(1, Value::F32(10.0))]);
    let cfg = st(vec![ctx(0, Value::Array(vec![Element::anonymous(point)]))]);
    assert!(s.validate("matter.protocols.aaa.config", &cfg).is_ok());
    let hot = Value::Structure(vec![ctx(0, Value::Unsigned(1)), ctx(1, Value::F32(99.0))]);
    let cfg = st(vec![ctx(0, Value::Array(vec![Element::anonymous(hot)]))]);
    assert!(s.validate("matter.protocols.aaa.config", &cfg).is_err());
    // Separated by commas inside a namespace or PROTOCOL.
    no_parse("namespace n { a => STRING b => STRING }");
    no_parse("p => PROTOCOL [0x00AB0008] { a => STRING b => STRING }");
    // Namespaces of one name merge.
    ok("namespace n { a => STRING }\nnamespace n { b => a }");
    // A PROTOCOL needs an id, unique among PROTOCOLs, and is never nested.
    bad("p => PROTOCOL { a => STRING }", "has no id");
    bad(
        "p => PROTOCOL [0x00AB0008] { a => STRING }\nq => PROTOCOL [0x00AB:0x0008] { b => STRING }",
        "used by",
    );
    bad(
        "p => PROTOCOL [0x00AB0008] { namespace n { q => PROTOCOL [0x00AB0009] { a => STRING } } }",
        "nested",
    );
    // The same PROTOCOL continued is allowed.
    ok("p => PROTOCOL [0x00AB0008] { a => STRING }\np => PROTOCOL [0x00AB0008] { b => STRING }");
}

// req: CORE-B.2.5-001, CORE-B.2.5-002, CORE-B.2.5-003, CORE-B.5.3-001
#[test]
fn vendors() {
    // The appendix's id qualifier examples: three equivalent forms.
    for id in [
        "0x00AB0008",
        "0x00AB:0x0008",
        "MATTER-VENDOR-AB:8",
        "id 0x00AB0008",
    ] {
        let s = ok(&format!(
            "MATTER-VENDOR-AB => VENDOR [ 0x00AB ]\nvendor-ab-prot8 => PROTOCOL [ {id} ] {{ x [*:1] => BOOLEAN }}"
        ));
        let t = Tag::FullyQualified {
            vendor_id: 0xAB,
            profile: 8,
            tag: 1,
        };
        assert!(
            s.validate("vendor-ab-prot8.x", &Element::new(t, Value::Bool(true)))
                .is_ok(),
            "{id}"
        );
    }
    bad("v => VENDOR", "has no id");
    bad("namespace n { v => VENDOR [1] }", "not at the global scope");
    bad("v => VENDOR [1]\nw => VENDOR [1]", "share Vendor ID");
    bad("v => VENDOR [1]\nv => VENDOR [2]", "defined twice");
    ok("v => VENDOR [1]\nv => VENDOR [1]");
    // The Matter vendor is implicit, and may be written out.
    ok("Matter => VENDOR [ 0x0000 ]");
    bad("m => VENDOR [0]", "share Vendor ID");
    // A vendor name in an id SHALL exist.
    bad("p => PROTOCOL [ NOBODY:8 ] { a => STRING }", "no VENDOR");
}

// req: CORE-B.3.1-001, CORE-B.3.1.2-001, CORE-B.3.1.2-002, CORE-B.3.1.2-003
#[test]
fn arrays() {
    let s = ok(
        "supported-country-codes => ARRAY [ length 0..10 ] OF STRING [ length 2 ]
         weather-tuple => ARRAY
         {
              timestamp : UNSIGNED INTEGER [ range 32-bits ],
              temperature : FLOAT64,
              relative-humidity : UNSIGNED INTEGER [ range 0..100 ],
              precipitation : UNSIGNED INTEGER [ range 0..100 ],
         }
         named-vector => ARRAY
         {
              name : STRING,
                     FLOAT64 *,
         }",
    );
    let arr = |v: Vec<Value>| {
        Element::anonymous(Value::Array(
            v.into_iter().map(Element::anonymous).collect(),
        ))
    };
    let s2 = |x: &str| Value::Utf8(x.into());
    assert!(
        s.validate("supported-country-codes", &arr(vec![s2("GB"), s2("NZ")]))
            .is_ok()
    );
    assert!(
        s.validate("supported-country-codes", &arr(vec![s2("GBR")]))
            .is_err()
    );
    assert!(
        s.validate("supported-country-codes", &arr(vec![s2("GB"); 11]))
            .is_err()
    );
    let w = vec![
        Value::Unsigned(1),
        Value::F64(20.5),
        Value::Unsigned(40),
        Value::Unsigned(0),
    ];
    assert!(s.validate("weather-tuple", &arr(w.clone())).is_ok());
    assert!(s.validate("weather-tuple", &arr(w[..3].to_vec())).is_err());
    assert!(s.validate("named-vector", &arr(vec![s2("v")])).is_ok());
    assert!(
        s.validate(
            "named-vector",
            &arr(vec![s2("v"), Value::F64(1.0), Value::F64(2.0)])
        )
        .is_ok()
    );
    assert!(
        s.validate("named-vector", &arr(vec![s2("v"), Value::Unsigned(1)]))
            .is_err()
    );
    // Items of an array carry no tag.
    let tagged = Element::anonymous(Value::Array(vec![ctx(1, s2("GB"))]));
    assert!(s.validate("supported-country-codes", &tagged).is_err());
    bad("a => ARRAY { x [1] : STRING }", "has no tag");
    // Item names unique; the length within the pattern's.
    bad(
        "a => ARRAY { x : STRING, x : STRING }",
        "item name x repeated",
    );
    bad(
        "a => ARRAY [ length 0..5 ] { x : STRING, y : STRING }",
        "outside what the pattern allows",
    );
    bad(
        "a => ARRAY [ length 1.. ] { x : STRING {0..3} }",
        "outside what the pattern allows",
    );
    ok("a => ARRAY [ length 1..2 ] { x : STRING {0..3} }");
}

// req: CORE-B.3.2-001, CORE-B.3.3-001, CORE-B.3.3-002, CORE-B.3.7-001
#[test]
fn booleans_floats_and_null() {
    let s = ok("pathlight-enabled => BOOLEAN
         set-value => FLOAT32 [ range 0..50 ]
         wide => FLOAT64 [ range 64-bits, nullable ]
         serial-num => CHOICE OF { STRING, UNSIGNED INTEGER, NULL }");
    let a = Element::anonymous;
    assert!(
        s.validate("pathlight-enabled", &a(Value::Bool(true)))
            .is_ok()
    );
    assert!(
        s.validate("pathlight-enabled", &a(Value::Unsigned(1)))
            .is_err()
    );
    assert!(s.validate("pathlight-enabled", &a(Value::Null)).is_err());
    assert!(s.validate("set-value", &a(Value::F32(49.5))).is_ok());
    assert!(s.validate("set-value", &a(Value::F32(50.5))).is_err());
    // FLOAT32 is the 4-octet form, FLOAT64 the 8-octet one.
    assert!(s.validate("set-value", &a(Value::F64(1.0))).is_err());
    assert!(s.validate("wide", &a(Value::F64(1.0))).is_ok());
    assert!(s.validate("wide", &a(Value::F32(1.0))).is_err());
    assert!(s.validate("wide", &a(Value::Null)).is_ok());
    assert!(s.validate("serial-num", &a(Value::Null)).is_ok());
    assert!(s.validate("serial-num", &a(Value::Bool(false))).is_err());
    bad("f => FLOAT32 [ range 64-bits ]", "range on a FLOAT32");
}

// req: CORE-B.3.4-001, CORE-B.3.4-002, CORE-B.3.4-003, CORE-B.3.4-004
#[test]
fn integers() {
    let s = ok("sensor-value => SIGNED INTEGER [ range -100..100 ]
         counter => UNSIGNED INTEGER [ range 32-bits ]
         mode => UNSIGNED INTEGER [ range 8-bits ] { off = 0, on = 1 }");
    let a = Element::anonymous;
    assert!(s.validate("sensor-value", &a(Value::Signed(-100))).is_ok());
    assert!(s.validate("sensor-value", &a(Value::Signed(101))).is_err());
    // The sign is the element type's.
    assert!(s.validate("sensor-value", &a(Value::Unsigned(5))).is_err());
    assert!(s.validate("counter", &a(Value::Signed(5))).is_err());
    assert!(
        s.validate("counter", &a(Value::Unsigned(u64::from(u32::MAX))))
            .is_ok()
    );
    assert!(s.validate("counter", &a(Value::Unsigned(1 << 32))).is_err());
    // Enumerated values name values; they do not restrict them.
    assert!(s.validate("mode", &a(Value::Unsigned(7))).is_ok());
    bad(
        "m => UNSIGNED INTEGER [ range 8-bits ] { big = 256 }",
        "out of range",
    );
    bad("m => UNSIGNED INTEGER { minus = -1 }", "out of range");
    bad(
        "m => SIGNED INTEGER [ range 0..10 ] { x = 11 }",
        "out of range",
    );
}

// req: CORE-B.3.5-001, CORE-B.3.5.1-001, CORE-B.3.5.2-001
#[test]
fn lists() {
    let s = ok("p => PROTOCOL [0x00AB0008] {
              step [*:7] => STRING,
              path => LIST [ length 1..4 ] { root [anonymous] : STRING, step *, leaf [9] : UNSIGNED INTEGER {0..1} }
         }
         bag => LIST OF CHOICE OF { n [1] : UNSIGNED INTEGER, s [2] : STRING }");
    let step = Tag::FullyQualified {
        vendor_id: 0xAB,
        profile: 8,
        tag: 7,
    };
    let l = |v: Vec<Element>| Element::anonymous(Value::List(v));
    let s2 = |x: &str| Value::Utf8(x.into());
    let good = l(vec![
        Element::anonymous(s2("/")),
        Element::new(step, s2("a")),
        ctx(9, Value::Unsigned(1)),
    ]);
    assert!(s.validate("p.path", &good).is_ok());
    // An item's tag is the one its tag qualifier, or its type, gives.
    let wrong = l(vec![Element::anonymous(s2("/")), ctx(7, s2("a"))]);
    assert!(s.validate("p.path", &wrong).is_err());
    let rooted = l(vec![ctx(1, s2("/"))]);
    assert!(s.validate("p.path", &rooted).is_err());
    assert!(
        s.validate("p.path", &l(vec![Element::anonymous(s2("/"))]))
            .is_ok()
    );
    // A uniform list of a CHOICE OF: each alternate's default tag.
    assert!(
        s.validate("bag", &l(vec![ctx(1, Value::Unsigned(3)), ctx(2, s2("x"))]))
            .is_ok()
    );
    assert!(
        s.validate("bag", &l(vec![ctx(2, Value::Unsigned(3))]))
            .is_err()
    );
    bad(
        "l => LIST { x : STRING, x : BOOLEAN }",
        "item name x repeated",
    );
    bad(
        "l => LIST [ length 0..3 ] { x : STRING + }",
        "outside what the pattern allows",
    );
}

// req: CORE-B.3.9-001, CORE-B.3.9.1-001, CORE-B.3.9.1-002, CORE-B.3.9.1-003, CORE-B.3.9.1-004, CORE-B.3.9.1-005, CORE-B.5.2-001, CORE-B.5.2-002, CORE-B.5.6-001
#[test]
fn structures() {
    let s = ok("/** Sensor sample structure */
         sensor-sample => STRUCTURE
         {
              timestamp [1] : UNSIGNED INTEGER, /**< Unix timestamp */
              value [2] : FLOAT64 [ nullable ],   // may be null, never absent
         }
         user-information => STRUCTURE [ extensible ]
         {
              user-id [1] : UNSIGNED INTEGER,
              first-name [2] : STRING,
              middle-name [3, optional] : STRING,
              last-name [4] : STRING,
              email-address [5, optional] : STRING,
              /* TODO: additional fields to be added later */
         }
         stamped [7] => UNSIGNED INTEGER
         carrier => STRUCTURE { when : stamped }");
    let u = |n| Value::Unsigned(n);
    let s2 = |x: &str| Value::Utf8(x.into());
    assert!(
        s.validate(
            "sensor-sample",
            &st(vec![ctx(1, u(1)), ctx(2, Value::Null)])
        )
        .is_ok()
    );
    // A nullable field still appears.
    assert!(
        s.validate("sensor-sample", &st(vec![ctx(1, u(1))]))
            .is_err()
    );
    // Not extensible: nothing beyond the definition.
    assert!(
        s.validate(
            "sensor-sample",
            &st(vec![ctx(1, u(1)), ctx(2, Value::F64(1.0)), ctx(3, u(0))])
        )
        .is_err()
    );
    // A tag twice.
    assert!(
        s.validate(
            "sensor-sample",
            &st(vec![ctx(1, u(1)), ctx(1, u(1)), ctx(2, Value::Null)])
        )
        .is_err()
    );
    // Optional fields may go; extensions with new tags may come.
    let user = st(vec![
        ctx(1, u(9)),
        ctx(2, s2("Ada")),
        ctx(4, s2("L")),
        ctx(30, Value::Bool(true)),
    ]);
    assert!(s.validate("user-information", &user).is_ok());
    // A field with no tag takes its type's default tag.
    assert!(s.validate("carrier", &st(vec![ctx(7, u(1))])).is_ok());
    assert!(s.validate("carrier", &st(vec![ctx(1, u(1))])).is_err());
    no_parse("s => STRUCTURE { a [1] : STRING b [2] : STRING }");
    bad(
        "s => STRUCTURE { a [1] : STRING, a [2] : STRING }",
        "field name a repeated",
    );
    bad(
        "s => STRUCTURE { a [1] : STRING, b [1] : STRING }",
        "not unique",
    );
    bad("s => STRUCTURE { a : STRING }", "its type gives none");
    bad("s => STRUCTURE { a [anonymous] : STRING }", "not anonymous");
    bad(
        "t [1] => STRING\ns => STRUCTURE { a : t, b [1] : STRING }",
        "not unique",
    );
}

// req: CORE-B.3.9.2-001, CORE-B.3.9.2-002, CORE-B.3.9.2-003
#[test]
fn choice_fields() {
    let s = ok("explicit => STRUCTURE [ extensible ]
         {
              user-id [1] : CHOICE OF { UNSIGNED INTEGER, STRING }
         }
         by-default => STRUCTURE [ extensible ]
         {
              user-id : CHOICE OF { id [1] : UNSIGNED INTEGER, name [2] : STRING }
         }");
    let u = Value::Unsigned(5);
    let n = Value::Utf8("ada".into());
    // An explicit tag holds whichever alternate is sent.
    assert!(s.validate("explicit", &st(vec![ctx(1, u.clone())])).is_ok());
    assert!(s.validate("explicit", &st(vec![ctx(1, n.clone())])).is_ok());
    // Without one, the alternate's default tag goes with it.
    assert!(
        s.validate("by-default", &st(vec![ctx(1, u.clone())]))
            .is_ok()
    );
    assert!(
        s.validate("by-default", &st(vec![ctx(2, n.clone())]))
            .is_ok()
    );
    assert!(s.validate("by-default", &st(vec![ctx(2, u)])).is_err());
    bad(
        "s => STRUCTURE { a : CHOICE OF { x [1] : STRING, y [2] : BOOLEAN }, b [2] : STRING }",
        "not unique",
    );
}

// req: CORE-B.4.2.1-001, CORE-B.4.2.2-001, CORE-B.5.8.2-001
#[test]
fn choice_alternates() {
    // The appendix's invalid and valid merge examples.
    bad(
        "c => CHOICE OF {
              CHOICE OF { foo: STRING, bar: UNSIGNED INTEGER },
              CHOICE OF { foo: BOOLEAN, bar: FLOAT64 }
         }",
        "not unique once merged",
    );
    let s = ok("c => CHOICE OF {
              alt1: CHOICE OF { foo: STRING, bar: UNSIGNED INTEGER },
              alt2: CHOICE OF { foo: BOOLEAN, bar: FLOAT64 }
         }");
    assert!(
        s.validate("c", &Element::anonymous(Value::F64(1.0)))
            .is_ok()
    );
    assert!(
        s.validate("c", &Element::anonymous(Value::Signed(1)))
            .is_err()
    );
    bad(
        "c => CHOICE OF { a : STRING, a : BOOLEAN }",
        "not unique once merged",
    );
    // anonymous is never a default tag.
    bad("t [anonymous] => STRING", "not a default tag");
    bad(
        "c => CHOICE OF { a [anonymous] : STRING }",
        "not a default tag",
    );
}

// req: CORE-B.5.1-001, CORE-B.5.1-003
#[test]
fn order_qualifiers() {
    let s = ok(
        "in-schema => STRUCTURE [ schema-order ] { b [2] : BOOLEAN, a [1] : BOOLEAN }
         in-tags => STRUCTURE [ tag-order ] { b [2] : BOOLEAN, a [1] : BOOLEAN }
         loose => STRUCTURE [ any-order ] { b [2] : BOOLEAN, a [1] : BOOLEAN }",
    );
    let b = Value::Bool(true);
    let two_one = st(vec![ctx(2, b.clone()), ctx(1, b.clone())]);
    let one_two = st(vec![ctx(1, b.clone()), ctx(2, b)]);
    assert!(s.validate("in-schema", &two_one).is_ok());
    assert!(s.validate("in-schema", &one_two).is_err());
    assert!(s.validate("in-tags", &one_two).is_ok());
    assert!(s.validate("in-tags", &two_one).is_err());
    assert!(s.validate("loose", &one_two).is_ok() && s.validate("loose", &two_one).is_ok());
    no_parse("s => STRUCTURE [ tag-order, schema-order ] { a [1] : BOOLEAN }");
}

// req: CORE-B.5.8-002, CORE-B.5.8.2-001
#[test]
fn default_and_protocol_tags() {
    // The appendix's default tag example.
    let s = ok("vendor-ab-prot8 => PROTOCOL [ id 0x00AB0008 ]
         {
              ec-pub-key [0x00AB0008:1] => OCTET STRING,
              ec-priv-key [vendor-ab-prot8:2] => STRUCTURE
              {
                   priv-key [1] : OCTET STRING,
                   pub-key [2, optional] : ec-pub-key,
                   curve : CHOICE OF { id [3] : UNSIGNED INTEGER, name [4] : STRING }
              },
              ecdsa-sig [*:3] => STRUCTURE { r [1] : OCTET STRING, s [2] : OCTET STRING }
         }");
    let pt = |n| Tag::FullyQualified {
        vendor_id: 0xAB,
        profile: 8,
        tag: n,
    };
    let key = Element::new(
        pt(2),
        Value::Structure(vec![
            ctx(1, Value::Bytes(vec![1])),
            ctx(2, Value::Bytes(vec![2])),
            ctx(4, Value::Utf8("p256".into())),
        ]),
    );
    assert!(s.validate("vendor-ab-prot8.ec-priv-key", &key).is_ok());
    // The type's default tag is checked on the element.
    let mut untagged = key.clone();
    untagged.tag = Tag::Anonymous;
    assert!(
        s.validate("vendor-ab-prot8.ec-priv-key", &untagged)
            .is_err()
    );
    let sig = Element::new(
        pt(3),
        Value::Structure(vec![
            ctx(1, Value::Bytes(vec![])),
            ctx(2, Value::Bytes(vec![])),
        ]),
    );
    assert!(s.validate("vendor-ab-prot8.ecdsa-sig", &sig).is_ok());
    assert!(
        s.validate(
            "vendor-ab-prot8.ec-pub-key",
            &Element::new(pt(1), Value::Bytes(vec![]))
        )
        .is_ok()
    );
    // The Matter Common Profile.
    let c = ok("x [0:5] => BOOLEAN");
    assert!(
        c.validate("x", &Element::new(Tag::CommonProfile(5), Value::Bool(true)))
            .is_ok()
    );
    // `*` outside a PROTOCOL resolves to nothing.
    bad("x [*:5] => BOOLEAN", "does not resolve");
}

#[test]
fn malformed_schemas_do_not_parse() {
    no_parse("x => STRUCTURE { a [1] : STRING");
    no_parse("x => ");
    no_parse("/* unterminated");
}
