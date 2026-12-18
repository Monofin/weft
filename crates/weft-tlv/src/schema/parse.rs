//! The grammar of B.2 to B.5.

use super::lex::Tok;
use super::*;

/// Words of the schema language that cannot be names (B.1.3). Qualifier
/// words (length, range, id, optional…) are only keywords inside square
/// brackets: the appendix's own examples use `id` and `name` as alternate
/// names.
const RESERVED: &[&str] = &[
    "ANY",
    "ARRAY",
    "BOOLEAN",
    "CHOICE",
    "FLOAT32",
    "FLOAT64",
    "LIST",
    "NULL",
    "OCTET",
    "STRING",
    "SIGNED",
    "UNSIGNED",
    "INTEGER",
    "STRUCTURE",
    "FIELD",
    "GROUP",
    "NAMESPACE",
    "PROTOCOL",
    "VENDOR",
    "INCLUDES",
    "OF",
];

/// A qualifier as written, before its context gives it a meaning.
#[derive(Clone, Debug)]
enum Q {
    Anonymous,
    Optional,
    Nullable,
    Extensible,
    Order(Order),
    Length(Count),
    Range(Range),
    /// `id …`.
    Id(Box<Q>),
    /// A bare number: a context tag or an id.
    Number(u64),
    /// `x:n`: a protocol tag or a vendor:protocol id.
    Pair(Lhs, u64),
}

#[derive(Clone, Debug)]
enum Lhs {
    Num(u64),
    Name(ScopedName),
    Star,
}

pub(super) struct Parser {
    toks: Vec<(Tok, usize)>,
    at: usize,
}

type R<T> = Result<T, SchemaError>;

impl Parser {
    pub(super) fn new(toks: Vec<(Tok, usize)>) -> Self {
        Self { toks, at: 0 }
    }

    fn peek(&self) -> &Tok {
        &self.toks[self.at].0
    }

    fn peek_at(&self, n: usize) -> &Tok {
        &self.toks[(self.at + n).min(self.toks.len() - 1)].0
    }

    fn line(&self) -> usize {
        self.toks[self.at].1
    }

    fn next(&mut self) -> Tok {
        let t = self.toks[self.at].0.clone();
        if self.at + 1 < self.toks.len() {
            self.at += 1;
        }
        t
    }

    fn err<T>(&self, m: impl Into<String>) -> R<T> {
        Err(SchemaError {
            line: self.line(),
            message: m.into(),
        })
    }

    fn expect(&mut self, t: Tok, what: &str) -> R<()> {
        if *self.peek() == t {
            self.next();
            Ok(())
        } else {
            self.err(format!("expected {what}, found {:?}", self.peek()))
        }
    }

    fn is_kw(&self, kw: &str) -> bool {
        matches!(self.peek(), Tok::Name(n) if n.eq_ignore_ascii_case(kw))
    }

    fn kw(&mut self, kw: &str) -> R<()> {
        if self.is_kw(kw) {
            self.next();
            Ok(())
        } else {
            self.err(format!("expected {kw}"))
        }
    }

    /// A name that is not a keyword (B.1.3).
    fn name(&mut self) -> R<String> {
        match self.peek().clone() {
            Tok::Name(n) if !reserved(&n) => {
                self.next();
                Ok(n)
            }
            Tok::Name(n) => self.err(format!("{n} is a keyword, not a name")),
            t => self.err(format!("expected a name, found {t:?}")),
        }
    }

    fn scoped_name(&mut self) -> R<ScopedName> {
        let mut v = vec![self.name()?];
        while *self.peek() == Tok::Dot {
            self.next();
            v.push(self.name()?);
        }
        Ok(v)
    }

    fn int(&mut self) -> R<i128> {
        match self.next() {
            Tok::Int(i) => Ok(i),
            t => self.err(format!("expected an integer, found {t:?}")),
        }
    }

    fn uint(&mut self) -> R<u64> {
        let i = self.int()?;
        u64::try_from(i).or_else(|_| self.err("expected an unsigned integer"))
    }

    /// The whole schema: definitions at the global scope.
    pub(super) fn schema(&mut self) -> R<Vec<Def>> {
        let defs = self.defs(false)?;
        if *self.peek() != Tok::Eof {
            return self.err(format!("unexpected {:?}", self.peek()));
        }
        Ok(defs)
    }

    /// Definitions up to a closing brace or the end. Inside a namespace or
    /// PROTOCOL they SHALL be separated by commas (CORE-B.2.3-001,
    /// CORE-B.2.4-001).
    fn defs(&mut self, nested: bool) -> R<Vec<Def>> {
        let mut defs = Vec::new();
        loop {
            match self.peek() {
                Tok::RBrace | Tok::Eof => return Ok(defs),
                Tok::Comma if !nested => {
                    self.next();
                    continue;
                }
                _ => {}
            }
            defs.push(self.def()?);
            if nested {
                match self.peek() {
                    Tok::Comma => {
                        self.next();
                    }
                    Tok::RBrace => return Ok(defs),
                    _ => {
                        return self
                            .err("definitions in a namespace or PROTOCOL are separated by commas");
                    }
                }
            }
        }
    }

    fn def(&mut self) -> R<Def> {
        let line = self.line();
        if self.is_kw("namespace") {
            self.next();
            let path = self.scoped_name()?;
            self.expect(Tok::LBrace, "{")?;
            let defs = self.defs(true)?;
            self.expect(Tok::RBrace, "}")?;
            return Ok(Def::Namespace { path, defs, line });
        }
        let name = self.name()?;
        let quals = self.quals()?;
        self.expect(Tok::Arrow, "=>")?;
        if self.is_kw("FIELD") {
            self.next();
            self.kw("GROUP")?;
            if !quals.is_empty() {
                return self.err("a FIELD GROUP takes no qualifier");
            }
            self.expect(Tok::LBrace, "{")?;
            let members = self.members()?;
            return Ok(Def::FieldGroup {
                name,
                members,
                line,
            });
        }
        if self.is_kw("PROTOCOL") {
            self.next();
            if !quals.is_empty() {
                return self.err("a PROTOCOL's id goes after the keyword");
            }
            let q = self.quals()?;
            let id = match q.as_slice() {
                [] => None,
                [q] => Some(self.protocol_id(q)?),
                _ => return self.err("a PROTOCOL takes only an id qualifier"),
            };
            self.expect(Tok::LBrace, "{")?;
            let defs = self.defs(true)?;
            self.expect(Tok::RBrace, "}")?;
            return Ok(Def::Protocol {
                name,
                id,
                defs,
                line,
            });
        }
        if self.is_kw("VENDOR") {
            self.next();
            let q = self.quals()?;
            let id = match q.as_slice() {
                [] => None,
                [Q::Number(n)] => Some(*n),
                [Q::Id(b)] if matches!(**b, Q::Number(_)) => match **b {
                    Q::Number(n) => Some(n),
                    _ => unreachable!(),
                },
                _ => return self.err("a VENDOR takes only an id qualifier"),
            };
            let id = match id {
                Some(n) => Some(u16::try_from(n).or_else(|_| self.err("a Vendor ID is 16 bits"))?),
                None => None,
            };
            return Ok(Def::Vendor { name, id, line });
        }
        let tag = self.only_tag(&quals, false)?;
        let ty = self.ty()?;
        Ok(Def::Type {
            name,
            tag,
            ty,
            line,
        })
    }

    fn protocol_id(&self, q: &Q) -> R<IdQ> {
        let q = match q {
            Q::Id(b) => &**b,
            q => q,
        };
        match q {
            Q::Number(n) => Ok(IdQ::Number(
                u32::try_from(*n).or_else(|_| self.err("a protocol id is 32 bits"))?,
            )),
            Q::Pair(Lhs::Num(v), p) => {
                let v = u16::try_from(*v).or_else(|_| self.err("a Vendor ID is 16 bits"))?;
                let p = u16::try_from(*p).or_else(|_| self.err("a protocol number is 16 bits"))?;
                Ok(IdQ::Pair(v, p))
            }
            Q::Pair(Lhs::Name(n), p) => {
                let p = u16::try_from(*p).or_else(|_| self.err("a protocol number is 16 bits"))?;
                Ok(IdQ::Vendor(n.clone(), p))
            }
            _ => self.err("not a protocol id"),
        }
    }

    /// The tag among qualifiers that may only hold a tag (and, for
    /// fields, `optional`).
    fn only_tag(&self, quals: &[Q], optional_ok: bool) -> R<Option<TagQ>> {
        let mut tag = None;
        for q in quals {
            let t = match q {
                Q::Anonymous => TagQ::Anonymous,
                Q::Number(n) => TagQ::Context(*n),
                Q::Pair(l, n) => {
                    let n = u32::try_from(*n).or_else(|_| self.err("a tag number is 32 bits"))?;
                    TagQ::Protocol(
                        match l {
                            Lhs::Num(p) => ProtocolRef::Id(
                                u32::try_from(*p)
                                    .or_else(|_| self.err("a protocol id is 32 bits"))?,
                            ),
                            Lhs::Name(s) => ProtocolRef::Name(s.clone()),
                            Lhs::Star => ProtocolRef::Current,
                        },
                        n,
                    )
                }
                Q::Optional if optional_ok => continue,
                q => return self.err(format!("qualifier {q:?} not allowed here")),
            };
            if tag.replace(t).is_some() {
                return self.err("two tags");
            }
        }
        Ok(tag)
    }

    /// `[ q, q, … ]`, or nothing. Qualifiers SHALL be separated by commas
    /// (CORE-B.1.5-001).
    fn quals(&mut self) -> R<Vec<Q>> {
        if *self.peek() != Tok::LBrack {
            return Ok(Vec::new());
        }
        self.next();
        let mut v = Vec::new();
        loop {
            v.push(self.qual()?);
            match self.next() {
                Tok::Comma => continue,
                Tok::RBrack => return Ok(v),
                t => return self.err(format!("qualifiers are separated by commas, found {t:?}")),
            }
        }
    }

    fn qual(&mut self) -> R<Q> {
        let word = match self.peek() {
            Tok::Name(n) => Some(n.to_ascii_lowercase()),
            _ => None,
        };
        match word.as_deref() {
            Some("anonymous") => {
                self.next();
                return Ok(Q::Anonymous);
            }
            Some("optional") => {
                self.next();
                return Ok(Q::Optional);
            }
            Some("nullable") => {
                self.next();
                return Ok(Q::Nullable);
            }
            Some("extensible") => {
                self.next();
                return Ok(Q::Extensible);
            }
            Some("any-order") => {
                self.next();
                return Ok(Q::Order(Order::Any));
            }
            Some("schema-order") => {
                self.next();
                return Ok(Q::Order(Order::Schema));
            }
            Some("tag-order") => {
                self.next();
                return Ok(Q::Order(Order::Tag));
            }
            // CORE-B.5.8-001: the tag keyword SHALL be omitted.
            Some("tag") => return self.err("the tag keyword is omitted in a tag qualifier"),
            Some("length") => {
                self.next();
                return Ok(Q::Length(self.count()?));
            }
            Some("range") => {
                self.next();
                if let Tok::Width(w) = *self.peek() {
                    self.next();
                    return Ok(Q::Range(Range::Width(w)));
                }
                let lo = self.num()?;
                self.expect(Tok::DotDot, "..")?;
                let hi = self.num()?;
                return Ok(Q::Range(Range::Explicit(lo, hi)));
            }
            Some("id") if matches!(self.peek_at(1), Tok::Int(_) | Tok::Name(_)) => {
                self.next();
                return Ok(Q::Id(Box::new(self.qual()?)));
            }
            _ => {}
        }
        let lhs = match self.peek().clone() {
            Tok::Int(_) => Lhs::Num(self.uint()?),
            Tok::Star => {
                self.next();
                Lhs::Star
            }
            Tok::Name(_) => Lhs::Name(self.scoped_name()?),
            t => return self.err(format!("unexpected {t:?} in a qualifier")),
        };
        if *self.peek() == Tok::Colon {
            self.next();
            let n = self.uint()?;
            return Ok(Q::Pair(lhs, n));
        }
        match lhs {
            Lhs::Num(n) => Ok(Q::Number(n)),
            _ => self.err("a protocol tag needs a tag number"),
        }
    }

    fn num(&mut self) -> R<Num> {
        match self.next() {
            Tok::Int(i) => Ok(Num::Int(i)),
            Tok::Float(f) => Ok(Num::Float(f)),
            t => self.err(format!("expected a number, found {t:?}")),
        }
    }

    /// `n`, `min..max` or `min..`.
    fn count(&mut self) -> R<Count> {
        let min = self.uint()?;
        if *self.peek() != Tok::DotDot {
            return Ok(Count {
                min,
                max: Some(min),
            });
        }
        self.next();
        let max = if matches!(self.peek(), Tok::Int(_)) {
            Some(self.uint()?)
        } else {
            None
        };
        Ok(Count { min, max })
    }

    fn ty(&mut self) -> R<Ty> {
        let line = self.line();
        let Tok::Name(word) = self.peek().clone() else {
            return self.err(format!("expected a type, found {:?}", self.peek()));
        };
        let up = word.to_ascii_uppercase();
        if !reserved(&up) {
            return Ok(Ty::Ref(self.scoped_name()?));
        }
        self.next();
        let ty = match up.as_str() {
            "ANY" => Ty::Any,
            "NULL" => Ty::Null,
            "BOOLEAN" => {
                let q = self.quals()?;
                let f = self.flags(&q, &["nullable"])?;
                Ty::Bool {
                    nullable: f.nullable,
                }
            }
            "FLOAT32" | "FLOAT64" => {
                let q = self.quals()?;
                let f = self.flags(&q, &["nullable", "range"])?;
                Ty::Float {
                    double: up == "FLOAT64",
                    range: f.range,
                    nullable: f.nullable,
                }
            }
            "SIGNED" | "UNSIGNED" => {
                self.kw("INTEGER")?;
                let q = self.quals()?;
                let f = self.flags(&q, &["nullable", "range"])?;
                let mut enums = Vec::new();
                if *self.peek() == Tok::LBrace
                    && matches!(self.peek_at(1), Tok::Name(_))
                    && *self.peek_at(2) == Tok::Eq
                {
                    self.next();
                    loop {
                        if *self.peek() == Tok::RBrace {
                            break;
                        }
                        let n = self.name()?;
                        self.expect(Tok::Eq, "=")?;
                        enums.push((n, self.int()?));
                        if *self.peek() == Tok::Comma {
                            self.next();
                        } else {
                            break;
                        }
                    }
                    self.expect(Tok::RBrace, "}")?;
                }
                Ty::Int {
                    signed: up == "SIGNED",
                    range: f.range,
                    nullable: f.nullable,
                    enums,
                }
            }
            "OCTET" => {
                self.kw("STRING")?;
                let q = self.quals()?;
                let f = self.flags(&q, &["nullable", "length"])?;
                Ty::Bytes {
                    length: f.length,
                    nullable: f.nullable,
                }
            }
            "STRING" => {
                let q = self.quals()?;
                let f = self.flags(&q, &["nullable", "length"])?;
                Ty::Str {
                    length: f.length,
                    nullable: f.nullable,
                }
            }
            "ARRAY" | "LIST" => {
                let q = self.quals()?;
                let f = self.flags(&q, &["nullable", "length"])?;
                let body = if self.is_kw("OF") {
                    self.next();
                    Body::Uniform(Box::new(self.ty()?))
                } else {
                    self.expect(Tok::LBrace, "OF or {")?;
                    Body::Pattern(self.pattern()?)
                };
                if up == "ARRAY" {
                    Ty::Array {
                        length: f.length,
                        nullable: f.nullable,
                        body,
                    }
                } else {
                    Ty::List {
                        length: f.length,
                        nullable: f.nullable,
                        body,
                    }
                }
            }
            "STRUCTURE" => {
                let q = self.quals()?;
                let f = self.flags(&q, &["nullable", "extensible", "order"])?;
                self.expect(Tok::LBrace, "{")?;
                Ty::Struct {
                    extensible: f.extensible,
                    order: f.order,
                    nullable: f.nullable,
                    members: self.members()?,
                }
            }
            "CHOICE" => {
                let q = self.quals()?;
                let f = self.flags(&q, &["nullable"])?;
                self.kw("OF")?;
                self.expect(Tok::LBrace, "{")?;
                Ty::Choice {
                    nullable: f.nullable,
                    alts: self.alts()?,
                }
            }
            _ => {
                return Err(SchemaError {
                    line,
                    message: format!("{word} is not a type"),
                });
            }
        };
        Ok(ty)
    }

    /// The type qualifiers allowed on a type (B.5).
    fn flags(&self, quals: &[Q], allowed: &[&str]) -> R<Flags> {
        let mut f = Flags::default();
        let ok = |k: &str| allowed.contains(&k);
        for q in quals {
            match q {
                Q::Nullable if ok("nullable") => f.nullable = true,
                Q::Extensible if ok("extensible") => f.extensible = true,
                Q::Order(o) if ok("order") => {
                    // Only a single ordering qualifier (B.5.1).
                    if f.order.replace(*o).is_some() {
                        return self.err("only one order qualifier");
                    }
                }
                Q::Length(c) if ok("length") => {
                    if f.length.replace(*c).is_some() {
                        return self.err("two length qualifiers");
                    }
                }
                Q::Range(r) if ok("range") => {
                    // Only one form (B.5.7).
                    if f.range.replace(*r).is_some() {
                        return self.err("two range qualifiers");
                    }
                }
                q => return self.err(format!("qualifier {q:?} not allowed on this type")),
            }
        }
        Ok(f)
    }

    /// A linear type pattern, after its opening brace.
    fn pattern(&mut self) -> R<Vec<Item>> {
        let mut items = Vec::new();
        loop {
            if *self.peek() == Tok::RBrace {
                self.next();
                return Ok(items);
            }
            let line = self.line();
            let named = matches!(self.peek(), Tok::Name(n) if !reserved(n))
                && matches!(self.peek_at(1), Tok::Colon | Tok::LBrack);
            let (name, tag) = if named {
                let n = self.name()?;
                let q = self.quals()?;
                let t = self.only_tag(&q, false)?;
                self.expect(Tok::Colon, ":")?;
                (Some(n), t)
            } else {
                (None, None)
            };
            let ty = self.ty()?;
            let quantity = match self.peek() {
                Tok::Star => {
                    self.next();
                    Count { min: 0, max: None }
                }
                Tok::Plus => {
                    self.next();
                    Count { min: 1, max: None }
                }
                Tok::LBrace => {
                    self.next();
                    let c = self.count()?;
                    self.expect(Tok::RBrace, "}")?;
                    c
                }
                _ => Count {
                    min: 1,
                    max: Some(1),
                },
            };
            items.push(Item {
                name,
                tag,
                ty,
                quantity,
                line,
            });
            match self.peek() {
                Tok::Comma => {
                    self.next();
                }
                Tok::RBrace => {}
                t => {
                    return self.err(format!(
                        "pattern items are separated by commas, found {t:?}"
                    ));
                }
            }
        }
    }

    /// STRUCTURE or FIELD GROUP members, after the opening brace. They
    /// SHALL be separated by commas (CORE-B.3.9-001).
    fn members(&mut self) -> R<Vec<Member>> {
        let mut v = Vec::new();
        loop {
            if *self.peek() == Tok::RBrace {
                self.next();
                return Ok(v);
            }
            let line = self.line();
            if self.is_kw("includes") {
                self.next();
                v.push(Member::Includes(self.scoped_name()?, line));
            } else {
                let name = self.name()?;
                let q = self.quals()?;
                let optional = q.iter().any(|q| matches!(q, Q::Optional));
                let tag = self.only_tag(&q, true)?;
                self.expect(Tok::Colon, ":")?;
                let ty = self.ty()?;
                v.push(Member::Field {
                    name,
                    tag,
                    optional,
                    ty,
                    line,
                });
            }
            match self.peek() {
                Tok::Comma => {
                    self.next();
                }
                Tok::RBrace => {}
                t => return self.err(format!("fields are separated by commas, found {t:?}")),
            }
        }
    }

    /// CHOICE OF alternates, after the opening brace.
    fn alts(&mut self) -> R<Vec<Alt>> {
        let mut v = Vec::new();
        loop {
            if *self.peek() == Tok::RBrace {
                self.next();
                return Ok(v);
            }
            let named = matches!(self.peek(), Tok::Name(n) if !reserved(n))
                && matches!(self.peek_at(1), Tok::Colon | Tok::LBrack);
            let (name, tag) = if named {
                let n = self.name()?;
                let q = self.quals()?;
                let t = self.only_tag(&q, false)?;
                self.expect(Tok::Colon, ":")?;
                (Some(n), t)
            } else {
                (None, None)
            };
            v.push(Alt {
                name,
                tag,
                ty: self.ty()?,
            });
            match self.peek() {
                Tok::Comma => {
                    self.next();
                }
                Tok::RBrace => {}
                t => return self.err(format!("alternates are separated by commas, found {t:?}")),
            }
        }
    }
}

#[derive(Default)]
struct Flags {
    nullable: bool,
    extensible: bool,
    order: Option<Order>,
    length: Option<Count>,
    range: Option<Range>,
}

fn reserved(n: &str) -> bool {
    RESERVED.iter().any(|k| k.eq_ignore_ascii_case(n))
}
