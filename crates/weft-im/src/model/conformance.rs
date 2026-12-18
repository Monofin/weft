//! Conformance expressions (7.3): parsing with the notation rules, and
//! evaluation against a cluster instance.
//!
//! Weft's cluster definitions carry their Conformance column text verbatim
//! from the specification. Parsing it strictly catches transcription errors,
//! and evaluating it gives each element's status for a given FeatureMap,
//! set of supported elements and cluster revision.

use core::fmt;

/// A choice set suffix (7.3.14), for example `.a`, `.a2+`, `.a2-4`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Choice {
    /// The set's identifier, a lower case letter.
    pub set: char,
    /// The number of elements required, as an inclusive range.
    pub min: u8,
    /// Upper bound; `None` for "or more" (`+`).
    pub max: Option<u8>,
    /// The `n` written (or 1 when omitted), for the 1..set size-1 check.
    pub n: u8,
}

impl Choice {
    /// Whether `count` supported elements satisfy the choice.
    pub fn satisfied_by(&self, count: usize) -> bool {
        count >= self.min as usize && self.max.is_none_or(|m| count <= m as usize)
    }
}

/// An operand or value in an expression.
#[derive(Clone, Debug, PartialEq)]
pub enum Term {
    /// A feature code or element name, possibly dotted (`Attr.Field`).
    Name(String),
    /// A numeric literal.
    Number(i128),
    /// NULL.
    Null,
    /// TRUE or FALSE.
    Bool(bool),
    /// The cluster or device type revision, `Rev`.
    Rev,
    /// A revision literal such as `v2`.
    Version(u16),
}

/// A comparison operator in value conformance (7.3.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cmp {
    /// ==
    Eq,
    /// !=
    Ne,
    /// <
    Lt,
    /// <=
    Le,
    /// >
    Gt,
    /// >=
    Ge,
}

/// A boolean conformance expression (7.3.13).
#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    /// An operand evaluated as a boolean: a feature's support or an
    /// element's existence (7.3.2, 7.3.3).
    Term(Term),
    /// `!e`
    Not(Box<Expr>),
    /// `a & b`
    And(Box<Expr>, Box<Expr>),
    /// `a | b`
    Or(Box<Expr>, Box<Expr>),
    /// `a ^ b`
    Xor(Box<Expr>, Box<Expr>),
    /// A value comparison.
    Compare(Term, Cmp, Term),
}

/// One entry of a conformance list.
#[derive(Clone, Debug, PartialEq)]
pub enum Item {
    /// M
    Mandatory,
    /// O, with an optional choice suffix.
    Optional(Option<Choice>),
    /// P
    Provisional,
    /// D
    Deprecated,
    /// X
    Disallowed,
    /// `expr`: mandatory when true.
    When(Expr),
    /// `[expr]`, with an optional choice suffix: optional when true.
    OptionalWhen(Expr, Option<Choice>),
    /// `(list).a…`: a parenthesised optional list with a choice (7.3.14).
    Group(Vec<Item>, Choice),
}

/// A parsed Conformance column.
#[derive(Clone, Debug, PartialEq)]
pub struct Conformance {
    /// The entries, evaluated left to right (7.3.11). Empty for a blank
    /// column, which inherits from the parent element (7.3.15).
    pub items: Vec<Item>,
}

/// Why a conformance string was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    /// What rule was broken.
    pub reason: &'static str,
    /// Byte offset in the text.
    pub at: usize,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at {}", self.reason, self.at)
    }
}

impl std::error::Error for ParseError {}

/// The outcome of evaluating a conformance (7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// The element SHALL be supported.
    Mandatory,
    /// The element MAY be supported, possibly within a choice set.
    Optional(Option<Choice>),
    /// Provisional: not required; Weft treats it as may-support.
    Provisional,
    /// Deprecated: disallowed for this revision (7.3.8).
    Deprecated,
    /// Disallowed, or no entry of the list applied (7.3.13: a false
    /// expression gives no general optionality).
    Disallowed,
}

impl Status {
    /// Whether an implementation may support the element.
    pub fn allowed(self) -> bool {
        matches!(
            self,
            Self::Mandatory | Self::Optional(_) | Self::Provisional
        )
    }
}

/// A value an element resolves to in value conformance.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    /// A number.
    Number(i128),
    /// A boolean.
    Bool(bool),
    /// NULL.
    Null,
}

/// What an expression is evaluated against.
pub trait Context {
    /// `Some(supported)` if `name` is a feature code of the cluster.
    fn feature(&self, name: &str) -> Option<bool>;
    /// Whether the element `name` exists on the instance (7.3.3).
    fn element(&self, name: &str) -> bool;
    /// The value of a Fixed attribute, a field of one, or a command field
    /// (7.3.9.2). `None` if it cannot be resolved.
    fn value(&self, name: &str) -> Option<Value>;
    /// The cluster or device type revision (7.3.9.3).
    fn revision(&self) -> u16;
}

impl Conformance {
    /// Parses a Conformance column, enforcing the notation rules of 7.3.
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        let mut p = Parser {
            s: text.as_bytes(),
            i: 0,
        };
        p.ws();
        if p.i == p.s.len() {
            return Ok(Self { items: Vec::new() });
        }
        let items = p.list(true)?;
        p.ws();
        if p.i != p.s.len() {
            return Err(p.err("unexpected text"));
        }
        Ok(Self { items })
    }

    /// The choice sets this conformance refers to.
    pub fn choices(&self) -> Vec<Choice> {
        fn walk(items: &[Item], out: &mut Vec<Choice>) {
            for i in items {
                match i {
                    Item::Optional(Some(c)) | Item::OptionalWhen(_, Some(c)) => out.push(*c),
                    Item::Group(inner, c) => {
                        out.push(*c);
                        walk(inner, out);
                    }
                    _ => {}
                }
            }
        }
        let mut v = Vec::new();
        walk(&self.items, &mut v);
        v
    }

    /// Evaluates the list left to right (7.3.11); `None` for a blank column
    /// (the caller applies the parent's conformance, 7.3.15).
    pub fn evaluate(&self, ctx: &dyn Context) -> Option<Status> {
        if self.items.is_empty() {
            return None;
        }
        Some(eval_list(&self.items, ctx).unwrap_or(Status::Disallowed))
    }
}

fn eval_list(items: &[Item], ctx: &dyn Context) -> Option<Status> {
    for item in items {
        let r = match item {
            Item::Mandatory => Some(Status::Mandatory),
            Item::Optional(c) => Some(Status::Optional(*c)),
            Item::Provisional => Some(Status::Provisional),
            Item::Deprecated => Some(Status::Deprecated),
            Item::Disallowed => Some(Status::Disallowed),
            Item::When(e) => eval(e, ctx).then_some(Status::Mandatory),
            Item::OptionalWhen(e, c) => eval(e, ctx).then_some(Status::Optional(*c)),
            Item::Group(inner, c) => match eval_list(inner, ctx) {
                Some(Status::Optional(_)) | Some(Status::Mandatory) => {
                    Some(Status::Optional(Some(*c)))
                }
                other => other,
            },
        };
        if r.is_some() {
            return r;
        }
    }
    None
}

/// Evaluates a boolean expression.
pub fn eval(e: &Expr, ctx: &dyn Context) -> bool {
    match e {
        Expr::Term(Term::Name(n)) => ctx.feature(n).unwrap_or_else(|| ctx.element(n)),
        Expr::Term(Term::Bool(b)) => *b,
        Expr::Term(_) => false,
        Expr::Not(a) => !eval(a, ctx),
        Expr::And(a, b) => eval(a, ctx) && eval(b, ctx),
        Expr::Or(a, b) => eval(a, ctx) || eval(b, ctx),
        Expr::Xor(a, b) => eval(a, ctx) ^ eval(b, ctx),
        Expr::Compare(l, op, r) => {
            let (Some(l), Some(r)) = (term_value(l, ctx), term_value(r, ctx)) else {
                return false;
            };
            match (l, r) {
                (Value::Number(a), Value::Number(b)) => match op {
                    Cmp::Eq => a == b,
                    Cmp::Ne => a != b,
                    Cmp::Lt => a < b,
                    Cmp::Le => a <= b,
                    Cmp::Gt => a > b,
                    Cmp::Ge => a >= b,
                },
                (a, b) => match op {
                    Cmp::Eq => a == b,
                    Cmp::Ne => a != b,
                    _ => false,
                },
            }
        }
    }
}

fn term_value(t: &Term, ctx: &dyn Context) -> Option<Value> {
    match t {
        Term::Number(n) => Some(Value::Number(*n)),
        Term::Null => Some(Value::Null),
        Term::Bool(b) => Some(Value::Bool(*b)),
        Term::Rev => Some(Value::Number(ctx.revision().into())),
        Term::Version(v) => Some(Value::Number((*v).into())),
        Term::Name(n) => ctx.value(n),
    }
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn err(&self, reason: &'static str) -> ParseError {
        ParseError { reason, at: self.i }
    }

    fn ws(&mut self) {
        while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.ws();
        self.s.get(self.i).copied()
    }

    fn eat(&mut self, c: u8) -> bool {
        if self.peek() == Some(c) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    /// A comma-separated list. `top` is false inside a choice group.
    fn list(&mut self, top: bool) -> Result<Vec<Item>, ParseError> {
        let mut items = Vec::new();
        loop {
            let start = self.i;
            let item = self.item()?;
            items.push((item, start));
            if !self.eat(b',') {
                break;
            }
        }
        let n = items.len();
        for (k, (item, at)) in items.iter().enumerate() {
            let last = k + 1 == n;
            let alone = n == 1;
            let e = |reason| Err(ParseError { reason, at: *at });
            match item {
                // CORE-7.3.6-001: M alone or ending a list.
                Item::Mandatory if !last => return e("M only alone or last in a list"),
                // CORE-7.3.4-002: O alone or ending a list.
                Item::Optional(_) if !last => return e("O only alone or last in a list"),
                // CORE-7.3.7-001: X only by itself.
                Item::Disallowed if !alone => return e("X only by itself"),
                // CORE-7.3.8-002: D alone or ending a list.
                Item::Deprecated if !last => return e("D only alone or last in a list"),
                _ => {}
            }
        }
        if !top
            && items
                .iter()
                .any(|(i, _)| !matches!(i, Item::Optional(_) | Item::OptionalWhen(..)))
        {
            return Err(self.err("a choice list holds only optional entries"));
        }
        Ok(items.into_iter().map(|(i, _)| i).collect())
    }

    fn item(&mut self) -> Result<Item, ParseError> {
        let at = self.i;
        match self.peek() {
            Some(b'[') => {
                self.i += 1;
                let e = self.expr()?;
                if !self.eat(b']') {
                    return Err(self.err("missing ]"));
                }
                let c = self.choice()?;
                self.no_operator_after_optional()?;
                Ok(Item::OptionalWhen(e, c))
            }
            Some(b'(') => {
                // A parenthesised conformance list with a choice, or a
                // parenthesised expression.
                let save = self.i;
                self.i += 1;
                if let Ok(inner) = self.list(false)
                    && self.eat(b')')
                    && self.peek() == Some(b'.')
                {
                    let c = self.choice()?.ok_or(self.err("choice expected"))?;
                    return Ok(Item::Group(inner, c));
                }
                self.i = save;
                let e = self.expr()?;
                self.reject_choice_on_mandatory()?;
                Ok(Item::When(e))
            }
            _ => {
                let word = self.word_at();
                match word.as_deref() {
                    Some("M") | Some("O") | Some("P") | Some("D") | Some("X") => {
                        let w = word.unwrap();
                        self.i += 1;
                        let c = self.choice()?;
                        // CORE-7.3.14-001: choice only on optional
                        // conformance, never M, X, D or P.
                        if c.is_some() && w != "O" {
                            return Err(ParseError {
                                reason: "choice only on optional conformance",
                                at,
                            });
                        }
                        if matches!(
                            self.peek(),
                            Some(b'&' | b'|' | b'^' | b'=' | b'!' | b'<' | b'>')
                        ) {
                            return Err(ParseError {
                                reason: "M, O, P, D and X take no operators",
                                at,
                            });
                        }
                        Ok(match w.as_str() {
                            "M" => Item::Mandatory,
                            "O" => Item::Optional(c),
                            "P" => Item::Provisional,
                            "D" => Item::Deprecated,
                            _ => Item::Disallowed,
                        })
                    }
                    _ => {
                        let e = self.expr()?;
                        self.reject_choice_on_mandatory()?;
                        Ok(Item::When(e))
                    }
                }
            }
        }
    }

    /// CORE-7.3.4-001: "[AA] & BB" and "AA | [BB]" are illegal; optionality
    /// covers a whole expression.
    fn no_operator_after_optional(&mut self) -> Result<(), ParseError> {
        match self.peek() {
            Some(b'&' | b'|' | b'^' | b'=' | b'!' | b'<' | b'>') => {
                Err(self.err("[] must enclose the entire expression"))
            }
            _ => Ok(()),
        }
    }

    /// "AB.a+" is invalid: choice on mandatory conformance (7.3.14).
    fn reject_choice_on_mandatory(&mut self) -> Result<(), ParseError> {
        if self.peek() == Some(b'.') {
            return Err(self.err("choice only on optional conformance"));
        }
        if self.peek() == Some(b'[') {
            return Err(self.err("[] must enclose the entire expression"));
        }
        Ok(())
    }

    /// The bare word at the cursor if it is exactly one of the tags.
    fn word_at(&mut self) -> Option<String> {
        self.ws();
        let start = self.i;
        let mut j = start;
        while j < self.s.len() && (self.s[j].is_ascii_alphanumeric() || self.s[j] == b'_') {
            j += 1;
        }
        let w = core::str::from_utf8(&self.s[start..j]).ok()?;
        matches!(w, "M" | "O" | "P" | "D" | "X").then(|| w.to_string())
    }

    fn choice(&mut self) -> Result<Option<Choice>, ParseError> {
        if self.s.get(self.i) != Some(&b'.') {
            return Ok(None);
        }
        self.i += 1;
        let set = match self.s.get(self.i) {
            Some(c) if c.is_ascii_lowercase() => *c as char,
            _ => return Err(self.err("choice set is a lower case letter")),
        };
        self.i += 1;
        let n = self.digits();
        let mut min = n.unwrap_or(1);
        let mut max = Some(min);
        match self.s.get(self.i) {
            Some(b'+') => {
                self.i += 1;
                max = None;
            }
            Some(b'-') => {
                self.i += 1;
                if let Some(hi) = self.digits() {
                    // CORE-7.3.14-011: a range takes no trailing + or -.
                    if matches!(self.s.get(self.i), Some(b'+' | b'-')) {
                        return Err(self.err("range with + or -"));
                    }
                    if n.is_none() || hi < min {
                        return Err(self.err("bad choice range"));
                    }
                    max = Some(hi);
                } else {
                    max = Some(min);
                    min = 0;
                }
            }
            _ => {}
        }
        // CORE-7.3.14-005: + and - never together.
        if matches!(self.s.get(self.i), Some(b'+' | b'-')) {
            return Err(self.err("+ and - together"));
        }
        let n = n.unwrap_or(1);
        if n == 0 {
            return Err(self.err("choice n is at least 1"));
        }
        Ok(Some(Choice {
            set,
            min,
            max,
            n: max.unwrap_or(n).max(n),
        }))
    }

    fn digits(&mut self) -> Option<u8> {
        let start = self.i;
        while self.i < self.s.len() && self.s[self.i].is_ascii_digit() {
            self.i += 1;
        }
        core::str::from_utf8(&self.s[start..self.i])
            .ok()?
            .parse()
            .ok()
    }

    // Precedence. 7.3.13 lists "!" first, then "&", "|", "^", then "==",
    // "!=". Comparisons are parsed binding tighter than the boolean
    // operators: the specification's own range form "x<=EF & EF<=y" (7.3.9.1)
    // only reads that way. See the development notes.
    fn expr(&mut self) -> Result<Expr, ParseError> {
        let mut l = self.unary()?;
        loop {
            let op = match self.peek() {
                Some(b'&') => b'&',
                Some(b'|') => b'|',
                Some(b'^') => b'^',
                _ => break,
            };
            self.i += 1;
            let r = self.unary()?;
            l = match op {
                b'&' => Expr::And(Box::new(l), Box::new(r)),
                b'|' => Expr::Or(Box::new(l), Box::new(r)),
                _ => Expr::Xor(Box::new(l), Box::new(r)),
            };
        }
        check_range(&l, self.i)?;
        Ok(l)
    }

    fn unary(&mut self) -> Result<Expr, ParseError> {
        if self.peek() == Some(b'!') && self.s.get(self.i + 1) != Some(&b'=') {
            self.i += 1;
            return Ok(Expr::Not(Box::new(self.unary()?)));
        }
        if self.eat(b'(') {
            let e = self.expr()?;
            if !self.eat(b')') {
                return Err(self.err("missing )"));
            }
            return Ok(e);
        }
        if self.peek() == Some(b'[') {
            return Err(self.err("[] must enclose the entire expression"));
        }
        let at = self.i;
        let l = self.term()?;
        let op = match (self.peek(), self.s.get(self.i + 1)) {
            (Some(b'='), Some(b'=')) => Some((Cmp::Eq, 2)),
            (Some(b'!'), Some(b'=')) => Some((Cmp::Ne, 2)),
            (Some(b'<'), Some(b'=')) => Some((Cmp::Le, 2)),
            (Some(b'>'), Some(b'=')) => Some((Cmp::Ge, 2)),
            (Some(b'<'), _) => Some((Cmp::Lt, 1)),
            (Some(b'>'), _) => Some((Cmp::Gt, 1)),
            _ => None,
        };
        let Some((op, len)) = op else {
            if matches!(l, Term::Rev | Term::Version(_)) {
                return Err(ParseError {
                    reason: "Rev only in a value conformance",
                    at,
                });
            }
            if matches!(l, Term::Number(_) | Term::Null) {
                return Err(ParseError {
                    reason: "a literal is not a boolean",
                    at,
                });
            }
            return Ok(Expr::Term(l));
        };
        self.i += len;
        let r = self.term()?;
        // CORE-7.3.9.3-001..004: Rev only as "Rev >= vN" with N > 1.
        let rev = matches!(l, Term::Rev) || matches!(r, Term::Rev);
        let ver = matches!(l, Term::Version(_)) || matches!(r, Term::Version(_));
        if rev || ver {
            match (&l, op, &r) {
                (Term::Rev, Cmp::Ge, Term::Version(v)) if *v > 1 => {}
                (Term::Rev, Cmp::Ge, Term::Version(_)) => {
                    return Err(ParseError {
                        reason: "Rev SHALL NOT use v1",
                        at,
                    });
                }
                (Term::Rev, Cmp::Ge, _) => {
                    return Err(ParseError {
                        reason: "Rev compares with a vN literal",
                        at,
                    });
                }
                (Term::Rev, _, _) => {
                    return Err(ParseError {
                        reason: "Rev only with >=",
                        at,
                    });
                }
                _ => {
                    return Err(ParseError {
                        reason: "vN only after Rev >=",
                        at,
                    });
                }
            }
        }
        Ok(Expr::Compare(l, op, r))
    }

    fn term(&mut self) -> Result<Term, ParseError> {
        self.ws();
        let start = self.i;
        if self.s.get(self.i) == Some(&b'-')
            || self.s.get(self.i).is_some_and(|c| c.is_ascii_digit())
        {
            let neg = self.s[self.i] == b'-';
            if neg {
                self.i += 1;
            }
            let hex = self.s[self.i..].starts_with(b"0x") || self.s[self.i..].starts_with(b"0X");
            if hex {
                self.i += 2;
            }
            let ds = self.i;
            while self.i < self.s.len()
                && (self.s[self.i].is_ascii_hexdigit() || self.s[self.i] == b'_')
            {
                if !hex && !self.s[self.i].is_ascii_digit() {
                    break;
                }
                self.i += 1;
            }
            let txt: String = core::str::from_utf8(&self.s[ds..self.i])
                .unwrap()
                .chars()
                .filter(|c| *c != '_')
                .collect();
            let v = i128::from_str_radix(&txt, if hex { 16 } else { 10 })
                .map_err(|_| self.err("bad number"))?;
            return Ok(Term::Number(if neg { -v } else { v }));
        }
        while self.i < self.s.len()
            && (self.s[self.i].is_ascii_alphanumeric() || matches!(self.s[self.i], b'_' | b'.'))
        {
            // A '.' followed by a lower case letter and then a non-name
            // character is a choice suffix, not a dotted name.
            if self.s[self.i] == b'.' {
                let next = self.s.get(self.i + 1);
                if !next.is_some_and(|c| c.is_ascii_uppercase()) {
                    break;
                }
            }
            self.i += 1;
        }
        let w = core::str::from_utf8(&self.s[start..self.i]).unwrap();
        if w.is_empty() {
            return Err(self.err("operand expected"));
        }
        if !(w.as_bytes()[0].is_ascii_alphabetic() || w.as_bytes()[0] == b'_') {
            return Err(self.err("names begin with a letter"));
        }
        Ok(match w {
            "NULL" | "null" => Term::Null,
            "TRUE" | "true" | "True" => Term::Bool(true),
            "FALSE" | "false" | "False" => Term::Bool(false),
            "Rev" => Term::Rev,
            _ if w.len() > 1
                && w.starts_with('v')
                && w[1..].bytes().all(|b| b.is_ascii_digit()) =>
            {
                Term::Version(w[1..].parse().map_err(|_| self.err("bad revision"))?)
            }
            _ => Term::Name(w.to_string()),
        })
    }
}

/// CORE-7.3.9.1-001: "x<=EF & EF<=y" with x == y SHALL use "==" instead.
fn check_range(e: &Expr, at: usize) -> Result<(), ParseError> {
    if let Expr::And(a, b) = e
        && let (
            Expr::Compare(Term::Number(x), Cmp::Le, Term::Name(n1)),
            Expr::Compare(Term::Name(n2), Cmp::Le, Term::Number(y)),
        ) = (a.as_ref(), b.as_ref())
        && n1 == n2
        && x == y
    {
        return Err(ParseError {
            reason: "a range with equal bounds SHALL use ==",
            at,
        });
    }
    Ok(())
}
