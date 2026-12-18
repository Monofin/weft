//! TLV Schema definitions (Matter 1.6.1 Core, Appendix B): a parser for the
//! schema language, the checks the appendix puts on a schema, and a
//! validator of TLV elements against a schema's types.
//!
//! ```
//! use weft_tlv::schema::Schema;
//! use weft_tlv::{Element, Tag, Value};
//!
//! let s = Schema::parse(
//!     "sensor-sample => STRUCTURE {
//!          timestamp [1] : UNSIGNED INTEGER [ range 32-bits ],
//!          value [2] : FLOAT64,
//!      }",
//! )
//! .unwrap();
//! assert!(s.check().is_empty());
//! let v = Value::Structure(vec![
//!     Element::new(Tag::Context(1), Value::Unsigned(7)),
//!     Element::new(Tag::Context(2), Value::F64(21.5)),
//! ]);
//! assert!(s.validate("sensor-sample", &Element::anonymous(v)).is_ok());
//! ```

mod check;
mod lex;
mod parse;
mod validate;

use std::collections::BTreeMap;
use std::fmt;

/// A syntax error, with the line it is on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchemaError {
    /// The line, from 1.
    pub line: usize,
    /// What is wrong.
    pub message: String,
}

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for SchemaError {}

/// A name with its enclosing namespaces, as written: `a.b.c`.
pub type ScopedName = Vec<String>;

/// A definition (B.2).
#[derive(Clone, Debug, PartialEq)]
pub enum Def {
    /// `name [tag] => type` (B.2.1).
    Type {
        /// The name.
        name: String,
        /// The default tag (B.5.8.2).
        tag: Option<TagQ>,
        /// The type.
        ty: Ty,
        /// The line it starts on.
        line: usize,
    },
    /// `name => FIELD GROUP { … }` (B.2.2).
    FieldGroup {
        /// The name.
        name: String,
        /// Its fields and includes.
        members: Vec<Member>,
        /// The line it starts on.
        line: usize,
    },
    /// `namespace a.b { … }` (B.2.3).
    Namespace {
        /// The name, maybe scoped.
        path: ScopedName,
        /// The definitions inside.
        defs: Vec<Def>,
        /// The line it starts on.
        line: usize,
    },
    /// `name => PROTOCOL [id] { … }` (B.2.4).
    Protocol {
        /// The name.
        name: String,
        /// The id qualifier.
        id: Option<IdQ>,
        /// The definitions inside.
        defs: Vec<Def>,
        /// The line it starts on.
        line: usize,
    },
    /// `name => VENDOR [id]` (B.2.5).
    Vendor {
        /// The name.
        name: String,
        /// The Vendor ID.
        id: Option<u16>,
        /// The line it starts on.
        line: usize,
    },
}

/// A PROTOCOL id qualifier (B.5.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdQ {
    /// A 32-bit id: Vendor ID high, protocol low.
    Number(u32),
    /// `vendor:protocol`.
    Pair(u16, u16),
    /// `vendor-name:protocol`.
    Vendor(ScopedName, u16),
}

/// A tag qualifier (B.5.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TagQ {
    /// `anonymous`.
    Anonymous,
    /// `[n]`: context-specific.
    Context(u64),
    /// `[protocol:n]`: protocol-specific.
    Protocol(ProtocolRef, u32),
}

/// The protocol of a protocol-specific tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProtocolRef {
    /// A numeric protocol id.
    Id(u32),
    /// A PROTOCOL definition's name.
    Name(ScopedName),
    /// `*`: the PROTOCOL the tag appears in.
    Current,
}

/// A number in a range qualifier.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Num {
    /// An integer.
    Int(i128),
    /// A number with a fraction.
    Float(f64),
}

impl Num {
    fn as_f64(self) -> f64 {
        match self {
            Num::Int(i) => i as f64,
            Num::Float(f) => f,
        }
    }
}

/// A range qualifier (B.5.7).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Range {
    /// `range min..max`, inclusive.
    Explicit(Num, Num),
    /// `range 8-bits` and the like.
    Width(u8),
}

/// A length qualifier or quantifier: at least `min`, at most `max`
/// (B.5.4, B.3.1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Count {
    /// The minimum.
    pub min: u64,
    /// The maximum; `None` for no limit.
    pub max: Option<u64>,
}

/// An order qualifier (B.5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    /// `any-order`.
    Any,
    /// `schema-order`.
    Schema,
    /// `tag-order`.
    Tag,
}

/// A type or pseudo-type (B.3, B.4).
#[derive(Clone, Debug, PartialEq)]
pub enum Ty {
    /// `ANY`.
    Any,
    /// `NULL`.
    Null,
    /// `BOOLEAN`.
    Bool {
        /// `nullable`.
        nullable: bool,
    },
    /// `FLOAT32` or `FLOAT64`.
    Float {
        /// FLOAT64.
        double: bool,
        /// `range`.
        range: Option<Range>,
        /// `nullable`.
        nullable: bool,
    },
    /// `SIGNED INTEGER` or `UNSIGNED INTEGER`.
    Int {
        /// SIGNED.
        signed: bool,
        /// `range`.
        range: Option<Range>,
        /// `nullable`.
        nullable: bool,
        /// Enumerated values: names for noteworthy values.
        enums: Vec<(String, i128)>,
    },
    /// `STRING`.
    Str {
        /// `length`, in bytes.
        length: Option<Count>,
        /// `nullable`.
        nullable: bool,
    },
    /// `OCTET STRING`.
    Bytes {
        /// `length`.
        length: Option<Count>,
        /// `nullable`.
        nullable: bool,
    },
    /// `ARRAY` or `ARRAY OF`.
    Array {
        /// `length`.
        length: Option<Count>,
        /// `nullable`.
        nullable: bool,
        /// The items.
        body: Body,
    },
    /// `LIST` or `LIST OF`.
    List {
        /// `length`.
        length: Option<Count>,
        /// `nullable`.
        nullable: bool,
        /// The items.
        body: Body,
    },
    /// `STRUCTURE`.
    Struct {
        /// `extensible`.
        extensible: bool,
        /// An order qualifier.
        order: Option<Order>,
        /// `nullable`.
        nullable: bool,
        /// Fields and includes.
        members: Vec<Member>,
    },
    /// `CHOICE OF`.
    Choice {
        /// `nullable`.
        nullable: bool,
        /// The alternates.
        alts: Vec<Alt>,
    },
    /// A reference to a type definition.
    Ref(ScopedName),
}

/// The items of an ARRAY or LIST.
#[derive(Clone, Debug, PartialEq)]
pub enum Body {
    /// `OF type`: every item the same.
    Uniform(Box<Ty>),
    /// A linear type pattern (B.3.1.1).
    Pattern(Vec<Item>),
}

/// An item of a type pattern.
#[derive(Clone, Debug, PartialEq)]
pub struct Item {
    /// Its name, if any.
    pub name: Option<String>,
    /// Its tag (LIST only, B.3.5.2).
    pub tag: Option<TagQ>,
    /// Its type.
    pub ty: Ty,
    /// How many times it repeats.
    pub quantity: Count,
    /// The line it is on.
    pub line: usize,
}

/// A member of a STRUCTURE or FIELD GROUP.
#[derive(Clone, Debug, PartialEq)]
pub enum Member {
    /// A field.
    Field {
        /// Its name.
        name: String,
        /// Its tag.
        tag: Option<TagQ>,
        /// `optional`.
        optional: bool,
        /// Its type.
        ty: Ty,
        /// The line it is on.
        line: usize,
    },
    /// `includes field-group`.
    Includes(ScopedName, usize),
}

/// An alternate of a CHOICE OF.
#[derive(Clone, Debug, PartialEq)]
pub struct Alt {
    /// Its name, if any.
    pub name: Option<String>,
    /// Its default tag.
    pub tag: Option<TagQ>,
    /// Its type.
    pub ty: Ty,
}

/// What a name in the schema stands for.
#[derive(Clone, Debug)]
enum Entry {
    Type { tag: Option<TagQ>, ty: Ty },
    FieldGroup(Vec<Member>),
    Namespace,
    Protocol(Option<u32>),
    Vendor(u16),
}

/// A defined name: what it is, the scope it is in, and the PROTOCOL it
/// is inside, if any.
#[derive(Clone, Debug)]
struct Named {
    entry: Entry,
    scope: ScopedName,
    protocol: Option<ScopedName>,
}

/// A parsed TLV Schema.
#[derive(Clone, Debug)]
pub struct Schema {
    /// The definitions, as written.
    pub defs: Vec<Def>,
    names: BTreeMap<ScopedName, Named>,
    problems: Vec<String>,
}

impl Schema {
    /// Parses schema text. Syntax errors fail; the rules of Appendix B
    /// that a parse cannot see are [`Schema::check`]ed.
    pub fn parse(src: &str) -> Result<Self, SchemaError> {
        let toks = lex::lex(src)?;
        let defs = parse::Parser::new(toks).schema()?;
        let mut s = Schema {
            defs,
            names: BTreeMap::new(),
            problems: Vec::new(),
        };
        s.index();
        Ok(s)
    }

    /// The breaches of Appendix B's rules, one line each; empty for a valid
    /// schema.
    pub fn check(&self) -> Vec<String> {
        let mut p = self.problems.clone();
        check::check(self, &mut p);
        p
    }

    /// Checks an element against the type definition named `name` (a
    /// scoped name such as `a.b.c`): its tag, where the definition gives a
    /// default tag, and its value.
    pub fn validate(&self, name: &str, e: &crate::Element) -> Result<(), String> {
        let path: ScopedName = name.split('.').map(str::to_string).collect();
        let Some(Named {
            entry: Entry::Type { tag, ty },
            scope,
            protocol,
        }) = self.names.get(&path)
        else {
            return Err(format!("no type {name}"));
        };
        let cx = validate::Cx {
            schema: self,
            scope: scope.clone(),
            protocol: protocol.clone(),
            depth: 0,
        };
        if let Some(t) = tag {
            let want = cx.tag(t).ok_or("unresolvable tag")?;
            if !validate::same_tag(want, e.tag) {
                return Err(format!("{name}: tag {:?}, not {want:?}", e.tag));
            }
        }
        cx.value(ty, &e.value, name)
    }
}
