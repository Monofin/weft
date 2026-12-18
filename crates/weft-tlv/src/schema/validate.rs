//! Checking TLV elements against a schema's types (B.3 to B.5).

use std::cmp::Ordering;
use std::collections::BTreeSet;

use super::check::int_bounds;
use super::*;
use crate::{Element, Tag, Value};

const DEPTH: usize = 64;

/// Where a type sits: the scope its names resolve in and the PROTOCOL it
/// is inside.
pub(super) struct Cx<'a> {
    pub schema: &'a Schema,
    pub scope: ScopedName,
    pub protocol: Option<ScopedName>,
    pub depth: usize,
}

/// Tags compared as the TLV encoding sees them: the Matter Common Profile
/// in its fully-qualified form is the common profile tag.
pub(super) fn same_tag(a: Tag, b: Tag) -> bool {
    let n = |t: Tag| match t {
        Tag::FullyQualified {
            vendor_id: 0,
            profile: 0,
            tag,
        } => Tag::CommonProfile(tag),
        t => t,
    };
    n(a) == n(b)
}

fn within(c: &Count, n: usize) -> bool {
    let n = n as u64;
    n >= c.min && c.max.is_none_or(|m| n <= m)
}

impl Cx<'_> {
    fn at(&self, scope: ScopedName, protocol: Option<ScopedName>) -> Cx<'_> {
        Cx {
            schema: self.schema,
            scope,
            protocol,
            depth: self.depth + 1,
        }
    }

    pub(super) fn tag(&self, t: &TagQ) -> Option<Tag> {
        self.schema.tag_of(t, &self.scope, self.protocol.as_ref())
    }

    /// Checks a value against a type, ignoring the value's own tag.
    pub(super) fn value(&self, ty: &Ty, v: &Value, at: &str) -> Result<(), String> {
        if self.depth > DEPTH {
            return Err(format!("{at}: types nest too deep"));
        }
        let wrong = || {
            Err(format!(
                "{at}: {} where the schema has {}",
                kind(v),
                name(ty)
            ))
        };
        let null_ok = matches!(
            ty,
            Ty::Bool { nullable: true }
                | Ty::Float { nullable: true, .. }
                | Ty::Int { nullable: true, .. }
                | Ty::Str { nullable: true, .. }
                | Ty::Bytes { nullable: true, .. }
                | Ty::Array { nullable: true, .. }
                | Ty::List { nullable: true, .. }
                | Ty::Struct { nullable: true, .. }
                | Ty::Choice { nullable: true, .. }
                | Ty::Null
                | Ty::Any
        );
        // CORE-B.5.6-001: a nullable value may be a Null.
        if *v == Value::Null && null_ok {
            return Ok(());
        }
        match ty {
            Ty::Any => Ok(()),
            // CORE-B.3.7-001.
            Ty::Null => wrong(),
            // CORE-B.3.2-001.
            Ty::Bool { .. } => match v {
                Value::Bool(_) => Ok(()),
                _ => wrong(),
            },
            // CORE-B.3.3-001, -002.
            Ty::Float { double, range, .. } => {
                let f = match (v, double) {
                    (Value::F32(f), false) => f64::from(*f),
                    (Value::F64(f), true) => *f,
                    _ => return wrong(),
                };
                match range {
                    Some(Range::Explicit(lo, hi)) if f < lo.as_f64() || f > hi.as_f64() => {
                        Err(format!("{at}: {f} out of range"))
                    }
                    _ => Ok(()),
                }
            }
            // CORE-B.3.4-001, -002; enumerated values do not restrict the
            // value (CORE-B.3.4-004).
            Ty::Int { signed, range, .. } => {
                let i = match (v, signed) {
                    (Value::Signed(i), true) => i128::from(*i),
                    (Value::Unsigned(u), false) => i128::from(*u),
                    _ => return wrong(),
                };
                let (lo, hi) = int_bounds(*signed, range.as_ref());
                if i < lo || i > hi {
                    Err(format!("{at}: {i} out of range"))
                } else {
                    Ok(())
                }
            }
            Ty::Str { length, .. } => match v {
                Value::Utf8(s) if length.is_none_or(|l| within(&l, s.len())) => Ok(()),
                Value::Utf8(_) => Err(format!("{at}: string length out of range")),
                _ => wrong(),
            },
            Ty::Bytes { length, .. } => match v {
                Value::Bytes(b) if length.is_none_or(|l| within(&l, b.len())) => Ok(()),
                Value::Bytes(_) => Err(format!("{at}: octet string length out of range")),
                _ => wrong(),
            },
            Ty::Array { length, body, .. } => {
                let Value::Array(items) = v else {
                    return wrong();
                };
                if length.is_some_and(|l| !within(&l, items.len())) {
                    return Err(format!("{at}: {} items, outside the length", items.len()));
                }
                if items.iter().any(|e| e.tag != Tag::Anonymous) {
                    return Err(format!("{at}: an array item has a tag"));
                }
                self.items(body, items, false, at)
            }
            Ty::List { length, body, .. } => {
                let Value::List(items) = v else {
                    return wrong();
                };
                if length.is_some_and(|l| !within(&l, items.len())) {
                    return Err(format!("{at}: {} items, outside the length", items.len()));
                }
                self.items(body, items, true, at)
            }
            Ty::Struct {
                extensible,
                order,
                members,
                ..
            } => {
                let Value::Structure(m) = v else {
                    return wrong();
                };
                self.structure(*extensible, *order, members, m, at)
            }
            Ty::Choice { .. } => {
                let leaves =
                    self.schema
                        .leaves(ty, &self.scope, self.protocol.as_ref(), None, self.depth);
                if leaves.iter().any(|l| {
                    self.at(l.scope.clone(), l.protocol.clone())
                        .value(l.ty, v, at)
                        .is_ok()
                }) {
                    Ok(())
                } else {
                    Err(format!("{at}: {} fits no alternate", kind(v)))
                }
            }
            Ty::Ref(_) => {
                match self
                    .schema
                    .deref(ty, &self.scope, self.protocol.as_ref(), self.depth)
                {
                    Some((t, s, p)) => self.at(s, p).value(t, v, at),
                    None => Err(format!("{at}: unresolved type")),
                }
            }
        }
    }

    /// Checks a member of a list or structure that has no explicit tag:
    /// its tag is its type's default tag, or for a CHOICE OF the default
    /// tag of the alternate it is (CORE-B.3.9.2-002). With no default tag,
    /// any tag goes (B.3.5.2).
    fn untagged(&self, ty: &Ty, e: &Element, at: &str) -> Result<(), String> {
        let leaves = self
            .schema
            .leaves(ty, &self.scope, self.protocol.as_ref(), None, self.depth);
        let fits = leaves.iter().any(|l| {
            l.tag.is_none_or(|t| same_tag(t, e.tag))
                && self
                    .at(l.scope.clone(), l.protocol.clone())
                    .value(l.ty, &e.value, at)
                    .is_ok()
        });
        if fits {
            Ok(())
        } else {
            Err(format!(
                "{at}: {} with tag {:?} fits no alternate",
                kind(&e.value),
                e.tag
            ))
        }
    }

    fn items(&self, body: &Body, items: &[Element], list: bool, at: &str) -> Result<(), String> {
        match body {
            Body::Uniform(t) => {
                for (i, e) in items.iter().enumerate() {
                    let at = format!("{at}[{i}]");
                    if list {
                        self.untagged(t, e, &at)?
                    } else {
                        self.value(t, &e.value, &at)?
                    }
                }
                Ok(())
            }
            Body::Pattern(p) => {
                if self.pattern(p, items, list, at) {
                    Ok(())
                } else {
                    Err(format!("{at}: the items do not follow the pattern"))
                }
            }
        }
    }

    /// Whether `items` follow a linear type pattern (B.3.1.1), anchored at
    /// both ends; quantifiers backtrack.
    fn pattern(&self, p: &[Item], items: &[Element], list: bool, at: &str) -> bool {
        let Some((first, rest)) = p.split_first() else {
            return items.is_empty();
        };
        let one = |e: &Element| match (&first.tag, list) {
            // CORE-B.3.5.2-001: an item's tag qualifier is its tag.
            (Some(t), true) => {
                self.tag(t).is_some_and(|t| same_tag(t, e.tag))
                    && self.value(&first.ty, &e.value, at).is_ok()
            }
            (None, true) => self.untagged(&first.ty, e, at).is_ok(),
            (_, false) => self.value(&first.ty, &e.value, at).is_ok(),
        };
        let most = first
            .quantity
            .max
            .map_or(items.len(), |m| (m as usize).min(items.len()));
        let mut n = 0;
        while n < first.quantity.min as usize {
            if n >= items.len() || !one(&items[n]) {
                return false;
            }
            n += 1;
        }
        loop {
            if self.pattern(rest, &items[n..], list, at) {
                return true;
            }
            if n >= most || !one(&items[n]) {
                return false;
            }
            n += 1;
        }
    }

    fn structure(
        &self,
        extensible: bool,
        order: Option<Order>,
        members: &[Member],
        m: &[Element],
        at: &str,
    ) -> Result<(), String> {
        let fields = self.schema.fields(
            members,
            &self.scope,
            self.protocol.as_ref(),
            &mut BTreeSet::new(),
            &mut Vec::new(),
            0,
        );
        let tags: Vec<Option<Vec<Tag>>> = fields
            .iter()
            .map(|f| match f.tag {
                Some(t) => self
                    .schema
                    .tag_of(t, &f.scope, f.protocol.as_ref())
                    .map(|t| vec![t]),
                None => self
                    .schema
                    .default_tags(f.ty, &f.scope, f.protocol.as_ref(), 0),
            })
            .collect();
        let mut seen = vec![false; fields.len()];
        let mut positions = Vec::new();
        for e in m {
            let i = tags.iter().position(|t| {
                t.as_ref()
                    .is_some_and(|v| v.iter().any(|t| same_tag(*t, e.tag)))
            });
            let Some(i) = i else {
                // CORE-B.5.2-002; an extension's tag is new by definition
                // (CORE-B.5.2-001).
                if extensible {
                    continue;
                }
                return Err(format!(
                    "{at}: field with tag {:?} is not in the structure",
                    e.tag
                ));
            };
            // CORE-B.3.9.1-002: one field per tag.
            if std::mem::replace(&mut seen[i], true) {
                return Err(format!("{at}: tag {:?} appears twice", e.tag));
            }
            positions.push(i);
            let f = &fields[i];
            let cx = self.at(f.scope.clone(), f.protocol.clone());
            let fat = format!("{at}.{}", f.name);
            // CORE-B.3.9.2-001: an explicit tag holds for any alternate.
            if f.tag.is_some() {
                cx.value(f.ty, &e.value, &fat)?
            } else {
                cx.untagged(f.ty, e, &fat)?
            }
        }
        // CORE-B.5.6-001: only optional fields may be left out.
        for (f, s) in fields.iter().zip(&seen) {
            if !s && !f.optional {
                return Err(format!("{at}: field {} missing", f.name));
            }
        }
        match order {
            // CORE-B.5.1-001, -002: definition order, includes in place.
            Some(Order::Schema) if positions.windows(2).any(|w| w[0] > w[1]) => {
                Err(format!("{at}: fields out of schema order"))
            }
            // CORE-B.5.1-003: canonical tag order (A.2.4).
            Some(Order::Tag)
                if m.windows(2)
                    .any(|w| w[0].tag.canonical_cmp(&w[1].tag, None) != Ordering::Less) =>
            {
                Err(format!("{at}: fields out of tag order"))
            }
            _ => Ok(()),
        }
    }
}

fn kind(v: &Value) -> &'static str {
    match v {
        Value::Signed(_) => "a signed integer",
        Value::Unsigned(_) => "an unsigned integer",
        Value::Bool(_) => "a boolean",
        Value::F32(_) => "a single-precision float",
        Value::F64(_) => "a double-precision float",
        Value::Utf8(_) => "a UTF-8 string",
        Value::Bytes(_) => "an octet string",
        Value::Null => "a null",
        Value::Structure(_) => "a structure",
        Value::Array(_) => "an array",
        Value::List(_) => "a list",
    }
}

fn name(t: &Ty) -> &'static str {
    match t {
        Ty::Any => "ANY",
        Ty::Null => "NULL",
        Ty::Bool { .. } => "BOOLEAN",
        Ty::Float { double: false, .. } => "FLOAT32",
        Ty::Float { double: true, .. } => "FLOAT64",
        Ty::Int { signed: true, .. } => "SIGNED INTEGER",
        Ty::Int { signed: false, .. } => "UNSIGNED INTEGER",
        Ty::Str { .. } => "STRING",
        Ty::Bytes { .. } => "OCTET STRING",
        Ty::Array { .. } => "ARRAY",
        Ty::List { .. } => "LIST",
        Ty::Struct { .. } => "STRUCTURE",
        Ty::Choice { .. } => "CHOICE OF",
        Ty::Ref(_) => "a type reference",
    }
}
