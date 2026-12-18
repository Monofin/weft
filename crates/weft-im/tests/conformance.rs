//! Conformance notation and evaluation (7.3).

use std::collections::{HashMap, HashSet};

use weft_im::model::conformance::*;

#[derive(Default)]
struct Ctx {
    features: HashMap<&'static str, bool>,
    elements: HashSet<&'static str>,
    values: HashMap<&'static str, Value>,
    rev: u16,
}

impl Context for Ctx {
    fn feature(&self, n: &str) -> Option<bool> {
        self.features.get(n).copied()
    }
    fn element(&self, n: &str) -> bool {
        self.elements.contains(n)
    }
    fn value(&self, n: &str) -> Option<Value> {
        self.values.get(n).cloned()
    }
    fn revision(&self) -> u16 {
        self.rev
    }
}

fn ctx(features: &[(&'static str, bool)], elements: &[&'static str]) -> Ctx {
    Ctx {
        features: features.iter().copied().collect(),
        elements: elements.iter().copied().collect(),
        rev: 1,
        ..Ctx::default()
    }
}

fn st(text: &str, c: &Ctx) -> Status {
    Conformance::parse(text).unwrap().evaluate(c).unwrap()
}

fn bad(text: &str) {
    assert!(
        Conformance::parse(text).is_err(),
        "{text} should be rejected"
    );
}

// req: CORE-7.3-001, CORE-7.3.2-001, CORE-7.3.3-001, CORE-7.3.6-001, CORE-7.3.7-001, CORE-7.3.8-001
#[test]
fn tags_and_operands() {
    let c = ctx(&[("LT", true), ("AB", false)], &["MinLevel"]);
    assert_eq!(st("M", &c), Status::Mandatory);
    assert_eq!(st("O", &c), Status::Optional(None));
    assert_eq!(st("P", &c), Status::Provisional);
    assert_eq!(st("D", &c), Status::Deprecated);
    assert_eq!(st("X", &c), Status::Disallowed);
    // A feature code is its support; an element name its existence.
    assert_eq!(st("LT", &c), Status::Mandatory);
    assert_eq!(st("AB", &c), Status::Disallowed);
    assert_eq!(st("MinLevel", &c), Status::Mandatory);
    assert_eq!(st("MaxLevel", &c), Status::Disallowed);
    assert!(!Status::Deprecated.allowed() && !Status::Disallowed.allowed());
    assert!(Status::Provisional.allowed());
    // A blank column inherits (7.3.15).
    assert_eq!(Conformance::parse("").unwrap().evaluate(&c), None);
}

// req: CORE-7.3.15-001
#[test]
fn blank_conformance_inherits() {
    let c = Conformance::parse("  ").unwrap();
    assert!(c.items.is_empty());
    assert_eq!(c.evaluate(&ctx(&[], &[])), None);
}

// req: CORE-7.3.13-001, CORE-7.3.13-002
#[test]
fn boolean_operators_and_precedence() {
    let c = ctx(&[("AA", true), ("BB", false), ("CC", true)], &[]);
    assert_eq!(st("AA & BB", &c), Status::Disallowed);
    assert_eq!(st("AA | BB", &c), Status::Mandatory);
    assert_eq!(st("AA ^ CC", &c), Status::Disallowed);
    assert_eq!(st("AA ^ BB", &c), Status::Mandatory);
    assert_eq!(st("!BB", &c), Status::Mandatory);
    assert_eq!(st("!AA & CC", &c), Status::Disallowed);
    assert_eq!(st("!(AA & BB)", &c), Status::Mandatory);
    // A false optional expression is not optional, but excluded.
    assert_eq!(st("[AA & BB]", &c), Status::Disallowed);
    assert_eq!(st("[!BB & AA]", &c), Status::Optional(None));
}

// req: CORE-7.3.4-001, CORE-7.3.4-002
#[test]
fn optionality_covers_whole_expressions() {
    bad("[AA] & BB");
    bad("AA | [BB]");
    bad("O, M");
    bad("O & AA");
    assert!(Conformance::parse("[AA & BB]").is_ok());
    assert!(Conformance::parse("AA, [BB]").is_ok());
    assert!(Conformance::parse("AA, O").is_ok());
}

// req: CORE-7.3.6-001, CORE-7.3.7-001, CORE-7.3.8-002
#[test]
fn tags_alone_or_last() {
    bad("M, AA");
    bad("M & AA");
    bad("X, O");
    bad("AA, X");
    bad("D, AA");
    assert!(Conformance::parse("AA, M").is_ok());
    assert!(Conformance::parse("AA, D").is_ok());
    let c = ctx(&[("AA", false)], &[]);
    assert_eq!(st("AA, D", &c), Status::Deprecated);
    assert_eq!(st("AA, M", &c), Status::Mandatory);
}

// req: CORE-7.3-001
#[test]
fn otherwise_lists() {
    let ab = ctx(&[("AB", true), ("CD", false)], &[]);
    let cd = ctx(&[("AB", false), ("CD", true)], &[]);
    let none = ctx(&[("AB", false), ("CD", false)], &[]);
    assert_eq!(st("AB, O", &ab), Status::Mandatory);
    assert_eq!(st("AB, O", &none), Status::Optional(None));
    assert_eq!(st("AB, [CD]", &cd), Status::Optional(None));
    assert_eq!(st("AB, [CD]", &none), Status::Disallowed);
    assert_eq!(st("!AB, O", &ab), Status::Optional(None));
    assert_eq!(st("[AB], M", &none), Status::Mandatory);
    assert_eq!(st("[AB], [CD], [EF]", &cd), Status::Optional(None));
    assert_eq!(st("P, M", &none), Status::Provisional);
    assert_eq!(st("[AB], P", &ab), Status::Optional(None));
    assert_eq!(st("[AB], P", &none), Status::Provisional);
}

// req: CORE-7.3.9-001, CORE-7.3.9.1-001, CORE-7.3.9.2-001, CORE-7.3.9.2-002
#[test]
fn value_conformance() {
    let mut c = ctx(&[], &[]);
    c.values.insert("AttributeX", Value::Number(10));
    c.values.insert("AttributeX.MinValue", Value::Number(10));
    c.values.insert("Flag", Value::Bool(true));
    c.values.insert("Maybe", Value::Null);
    assert_eq!(st("AttributeX == 10", &c), Status::Mandatory);
    assert_eq!(st("AttributeX != 10", &c), Status::Disallowed);
    assert_eq!(st("AttributeX.MinValue == 10", &c), Status::Mandatory);
    assert_eq!(st("Flag == TRUE", &c), Status::Mandatory);
    assert_eq!(st("Maybe == NULL", &c), Status::Mandatory);
    assert_eq!(
        st("5 <= AttributeX & AttributeX <= 20", &c),
        Status::Mandatory
    );
    assert_eq!(st("AttributeX > 10", &c), Status::Disallowed);
    assert_eq!(st("[AttributeX >= 0x0A]", &c), Status::Optional(None));
    // An unresolvable operand compares false.
    assert_eq!(st("Unknown == 1", &c), Status::Disallowed);
    // Equal bounds SHALL use ==.
    bad("3 <= EF & EF <= 3");
}

// req: CORE-7.3.9.3-001, CORE-7.3.9.3-002, CORE-7.3.9.3-003, CORE-7.3.9.3-004, CORE-7.3.9.3-005
#[test]
fn revision_conformance() {
    let mut c = ctx(&[], &[]);
    c.rev = 3;
    assert_eq!(st("Rev >= v3", &c), Status::Mandatory);
    assert_eq!(st("Rev >= v4, [Rev >= v2]", &c), Status::Optional(None));
    c.rev = 4;
    assert_eq!(st("Rev >= v4, [Rev >= v2]", &c), Status::Mandatory);
    c.rev = 1;
    // False revision conformance is disallowed.
    assert_eq!(st("Rev >= v4, [Rev >= v2]", &c), Status::Disallowed);
    bad("Rev");
    bad("Rev > v2");
    bad("Rev == v2");
    bad("Rev >= 2");
    bad("Rev >= v1");
    bad("v2 <= Rev");
}

// req: CORE-7.3.14-001, CORE-7.3.14-004, CORE-7.3.14-005, CORE-7.3.14-011
#[test]
fn choice_notation() {
    let ch = |t: &str| Conformance::parse(t).unwrap().choices();
    assert_eq!(
        ch("O.a"),
        vec![Choice {
            set: 'a',
            min: 1,
            max: Some(1),
            n: 1
        }]
    );
    assert_eq!(
        ch("O.a2"),
        vec![Choice {
            set: 'a',
            min: 2,
            max: Some(2),
            n: 2
        }]
    );
    assert_eq!(
        ch("O.a2+"),
        vec![Choice {
            set: 'a',
            min: 2,
            max: None,
            n: 2
        }]
    );
    assert_eq!(
        ch("O.a+"),
        vec![Choice {
            set: 'a',
            min: 1,
            max: None,
            n: 1
        }]
    );
    assert_eq!(
        ch("O.a2-"),
        vec![Choice {
            set: 'a',
            min: 0,
            max: Some(2),
            n: 2
        }]
    );
    assert_eq!(
        ch("O.a-"),
        vec![Choice {
            set: 'a',
            min: 0,
            max: Some(1),
            n: 1
        }]
    );
    assert_eq!(
        ch("O.a2-4"),
        vec![Choice {
            set: 'a',
            min: 2,
            max: Some(4),
            n: 4
        }]
    );
    assert_eq!(
        ch("[AB].a+"),
        [Choice {
            set: b'b' as char,
            min: 1,
            max: None,
            n: 1
        }]
        .iter()
        .map(|c| Choice { set: 'a', ..*c })
        .collect::<Vec<_>>()
    );
    assert_eq!(ch("AB, O.a1+").len(), 1);
    assert_eq!(ch("([AB], [CD]).b").len(), 1);
    // Mandatory forms cannot carry a choice.
    bad("M.a");
    bad("AB.a+");
    bad("!AB.a-");
    bad("X.a");
    bad("P.a");
    // A conformance list with a choice is parenthesised and optional.
    bad("(AB, M).a");
    // + and - never together; a range takes neither.
    bad("O.a2+-");
    bad("O.a2-4+");
    bad("O.A");
    bad("O.a0");
}

// req: CORE-7.3.14-002, CORE-7.3.14-003, CORE-7.3.14-006, CORE-7.3.14-007, CORE-7.3.14-008, CORE-7.3.14-009, CORE-7.3.14-010, CORE-7.3.14-014, CORE-7.3.14-015, CORE-7.3.14-016, CORE-7.3.14-017, CORE-7.3.14-018, CORE-7.3.14-019, CORE-7.3.14-020, CORE-7.3.14-021
#[test]
fn choice_counts() {
    let c = |t: &str| Conformance::parse(t).unwrap().choices()[0];
    assert!(c("O.a").satisfied_by(1) && !c("O.a").satisfied_by(0) && !c("O.a").satisfied_by(2));
    assert!(c("O.a2").satisfied_by(2) && !c("O.a2").satisfied_by(3));
    assert!(c("O.a2+").satisfied_by(5) && !c("O.a2+").satisfied_by(1));
    assert!(c("O.a+").satisfied_by(1) && !c("O.a+").satisfied_by(0));
    assert!(
        c("O.a2-").satisfied_by(0) && c("O.a2-").satisfied_by(2) && !c("O.a2-").satisfied_by(3)
    );
    assert!(c("O.a-").satisfied_by(0) && !c("O.a-").satisfied_by(2));
    for k in 2..=4 {
        assert!(c("O.a2-4").satisfied_by(k));
    }
    assert!(!c("O.a2-4").satisfied_by(5));
    // An optional element within a choice evaluates to Optional with its
    // choice; when a preceding expression holds it is mandatory (and still
    // counts toward the set, checked by the cluster instance).
    let ab = ctx(&[("AB", true)], &[]);
    assert_eq!(st("AB, O.a1+", &ab), Status::Mandatory);
    let no = ctx(&[("AB", false)], &[]);
    assert_eq!(st("AB, O.a1+", &no), Status::Optional(Some(c("O.a1+"))));
    assert_eq!(st("[AB].a", &no), Status::Disallowed);
}

// req: CORE-7.3.3-002
#[test]
fn names_and_literals() {
    bad("1");
    bad("NULL");
    bad("9AB");
    assert!(Conformance::parse("_Private").is_ok());
    assert!(Conformance::parse("ReferenceToRequest.InputField == 2").is_ok());
}
