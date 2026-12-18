//! The rules of Appendix B that a parse cannot see: names and scopes,
//! PROTOCOL and VENDOR ids, tags, patterns, fields and alternates.

use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::Tag;

/// A STRUCTURE or FIELD GROUP field with its includes resolved, and the
/// scope its type names resolve in.
pub(super) struct Field<'a> {
    pub name: &'a str,
    pub tag: Option<&'a TagQ>,
    pub optional: bool,
    pub ty: &'a Ty,
    pub scope: ScopedName,
    pub protocol: Option<ScopedName>,
    pub line: usize,
}

/// A CHOICE OF alternate after merging nested CHOICE OFs (B.4.2.2).
pub(super) struct Leaf<'a> {
    pub name: Option<String>,
    pub tag: Option<Tag>,
    pub ty: &'a Ty,
    pub scope: ScopedName,
    pub protocol: Option<ScopedName>,
}

const DEPTH: usize = 64;

impl Schema {
    /// Builds the name table, recording clashes and id problems.
    pub(super) fn index(&mut self) {
        let mut problems = Vec::new();
        let mut protocols = Vec::new();
        let defs = std::mem::take(&mut self.defs);
        self.walk(&defs, &[], None, &mut protocols, &mut problems);
        self.defs = defs;
        // The Matter vendor is implicit (B.2.5).
        let matter = vec!["Matter".to_string()];
        match self.names.get(&matter) {
            None => {
                self.names.insert(
                    matter,
                    Named {
                        entry: Entry::Vendor(0),
                        scope: vec![],
                        protocol: None,
                    },
                );
            }
            Some(Named {
                entry: Entry::Vendor(0),
                ..
            }) => {}
            Some(_) => problems.push("Matter is the Matter vendor, Vendor ID 0".into()),
        }
        // CORE-B.2.5-003: vendor ids unique across vendor names.
        let mut ids: BTreeMap<u16, &ScopedName> = BTreeMap::new();
        for (n, d) in &self.names {
            if let Entry::Vendor(id) = d.entry
                && let Some(other) = ids.insert(id, n)
            {
                problems.push(format!(
                    "vendors {} and {} share Vendor ID {id:#06x}",
                    other.join("."),
                    n.join(".")
                ));
            }
        }
        // Protocol ids, now that vendors are known.
        let mut by_id: BTreeMap<u32, ScopedName> = BTreeMap::new();
        for (path, id, line) in protocols {
            let Some(id) = id else { continue };
            let n = match &id {
                IdQ::Number(n) => Some(*n),
                IdQ::Pair(v, p) => Some(u32::from(*v) << 16 | u32::from(*p)),
                // CORE-B.5.3-001: the vendor name SHALL exist.
                IdQ::Vendor(v, p) => match self.resolve(&[], v) {
                    Some((
                        _,
                        Named {
                            entry: Entry::Vendor(vid),
                            ..
                        },
                    )) => Some(u32::from(*vid) << 16 | u32::from(*p)),
                    _ => {
                        problems.push(format!("line {line}: no VENDOR {}", v.join(".")));
                        None
                    }
                },
            };
            let Some(n) = n else { continue };
            if let Some(Named {
                entry: Entry::Protocol(slot),
                ..
            }) = self.names.get_mut(&path)
            {
                match slot {
                    Some(old) if *old != n => {
                        problems.push(format!(
                            "line {line}: PROTOCOL {} given two ids",
                            path.join(".")
                        ));
                    }
                    _ => *slot = Some(n),
                }
            }
            // CORE-B.2.4-004: unique among PROTOCOLs, unless it is the same
            // PROTOCOL continued.
            match by_id.get(&n) {
                Some(p) if *p != path => problems.push(format!(
                    "line {line}: PROTOCOL id {n:#010x} used by {} and {}",
                    p.join("."),
                    path.join(".")
                )),
                _ => {
                    by_id.insert(n, path);
                }
            }
        }
        self.problems = problems;
    }

    fn walk(
        &mut self,
        defs: &[Def],
        scope: &[String],
        protocol: Option<&ScopedName>,
        protocols: &mut Vec<(ScopedName, Option<IdQ>, usize)>,
        problems: &mut Vec<String>,
    ) {
        let at = |name: &str| -> ScopedName {
            let mut p = scope.to_vec();
            p.push(name.to_string());
            p
        };
        for d in defs {
            match d {
                Def::Namespace { path, defs, line } => {
                    let mut s = scope.to_vec();
                    for part in path {
                        s.push(part.clone());
                        match self.names.get(&s) {
                            None => {
                                self.names.insert(
                                    s.clone(),
                                    Named {
                                        entry: Entry::Namespace,
                                        scope: s[..s.len() - 1].to_vec(),
                                        protocol: protocol.cloned(),
                                    },
                                );
                            }
                            // Namespaces of one name merge (B.2.3).
                            Some(Named {
                                entry: Entry::Namespace,
                                ..
                            }) => {}
                            Some(_) => problems
                                .push(format!("line {line}: {} is already defined", s.join("."))),
                        }
                    }
                    self.walk(defs, &s, protocol, protocols, problems);
                }
                Def::Protocol {
                    name,
                    id,
                    defs,
                    line,
                } => {
                    let full = at(name);
                    // CORE-B.2.3-002, CORE-B.2.4-002.
                    if protocol.is_some() {
                        problems.push(format!(
                            "line {line}: PROTOCOL {name} is nested in another PROTOCOL"
                        ));
                    }
                    // CORE-B.2.4-003.
                    if id.is_none() {
                        problems.push(format!("line {line}: PROTOCOL {name} has no id"));
                    }
                    match self.names.get(&full) {
                        None => {
                            self.names.insert(
                                full.clone(),
                                Named {
                                    entry: Entry::Protocol(None),
                                    scope: scope.to_vec(),
                                    protocol: protocol.cloned(),
                                },
                            );
                        }
                        Some(Named {
                            entry: Entry::Protocol(_),
                            ..
                        }) => {}
                        Some(_) => problems.push(format!(
                            "line {line}: {} is already defined",
                            full.join(".")
                        )),
                    }
                    protocols.push((full.clone(), id.clone(), *line));
                    self.walk(defs, &full, Some(&full), protocols, problems);
                }
                Def::Vendor { name, id, line } => {
                    // CORE-B.2.5-002.
                    if !scope.is_empty() {
                        problems.push(format!(
                            "line {line}: VENDOR {name} is not at the global scope"
                        ));
                    }
                    // CORE-B.2.5-001.
                    let Some(id) = id else {
                        problems.push(format!("line {line}: VENDOR {name} has no id"));
                        continue;
                    };
                    let key = vec![name.clone()];
                    match self.names.get(&key) {
                        None => {
                            self.names.insert(
                                key,
                                Named {
                                    entry: Entry::Vendor(*id),
                                    scope: vec![],
                                    protocol: None,
                                },
                            );
                        }
                        // A repeat with the same id is allowed (B.2.5).
                        Some(Named {
                            entry: Entry::Vendor(old),
                            ..
                        }) if old == id => {}
                        Some(_) => {
                            problems.push(format!("line {line}: VENDOR {name} defined twice"))
                        }
                    }
                }
                Def::Type {
                    name,
                    tag,
                    ty,
                    line,
                } => {
                    self.define(
                        at(name),
                        Entry::Type {
                            tag: tag.clone(),
                            ty: ty.clone(),
                        },
                        scope,
                        protocol,
                        *line,
                        problems,
                    );
                }
                Def::FieldGroup {
                    name,
                    members,
                    line,
                } => {
                    self.define(
                        at(name),
                        Entry::FieldGroup(members.clone()),
                        scope,
                        protocol,
                        *line,
                        problems,
                    );
                }
            }
        }
    }

    /// CORE-B.1.4-001: one construct per name in a scope.
    fn define(
        &mut self,
        full: ScopedName,
        entry: Entry,
        scope: &[String],
        protocol: Option<&ScopedName>,
        line: usize,
        problems: &mut Vec<String>,
    ) {
        if self.names.contains_key(&full) {
            problems.push(format!(
                "line {line}: {} is already defined",
                full.join(".")
            ));
            return;
        }
        self.names.insert(
            full,
            Named {
                entry,
                scope: scope.to_vec(),
                protocol: protocol.cloned(),
            },
        );
    }

    /// A name as seen from a scope: the innermost enclosing scope that
    /// defines it (B.1.4).
    pub(super) fn resolve(
        &self,
        scope: &[String],
        name: &[String],
    ) -> Option<(ScopedName, &Named)> {
        for k in (0..=scope.len()).rev() {
            let mut p = scope[..k].to_vec();
            p.extend_from_slice(name);
            if let Some(n) = self.names.get(&p) {
                return Some((p, n));
            }
        }
        None
    }

    /// The TLV tag a tag qualifier stands for.
    pub(super) fn tag_of(
        &self,
        t: &TagQ,
        scope: &[String],
        protocol: Option<&ScopedName>,
    ) -> Option<Tag> {
        let id = match t {
            TagQ::Anonymous => return Some(Tag::Anonymous),
            TagQ::Context(n) => return u8::try_from(*n).ok().map(Tag::Context),
            TagQ::Protocol(ProtocolRef::Id(p), _) => *p,
            TagQ::Protocol(ProtocolRef::Name(n), _) => match self.resolve(scope, n)?.1.entry {
                Entry::Protocol(id) => id?,
                _ => return None,
            },
            TagQ::Protocol(ProtocolRef::Current, _) => match self.names.get(protocol?)?.entry {
                Entry::Protocol(id) => id?,
                _ => return None,
            },
        };
        let TagQ::Protocol(_, n) = t else {
            unreachable!()
        };
        Some(profile_tag(id, *n))
    }

    /// The default tags a type gives a field or item with no tag of its
    /// own: a referenced type definition's tag, or the tags of every
    /// alternate of a CHOICE OF (B.5.8.2). `None` if there is none, or a
    /// CHOICE OF alternate lacks one.
    pub(super) fn default_tags(
        &self,
        ty: &Ty,
        scope: &[String],
        protocol: Option<&ScopedName>,
        depth: usize,
    ) -> Option<Vec<Tag>> {
        if depth > DEPTH {
            return None;
        }
        match ty {
            Ty::Ref(n) => {
                let (_, d) = self.resolve(scope, n)?;
                let Entry::Type { tag, ty } = &d.entry else {
                    return None;
                };
                match tag {
                    Some(t) => Some(vec![self.tag_of(t, &d.scope, d.protocol.as_ref())?]),
                    None => self.default_tags(ty, &d.scope, d.protocol.as_ref(), depth + 1),
                }
            }
            Ty::Choice { .. } => {
                let mut v = Vec::new();
                for l in self.leaves(ty, scope, protocol, None, depth) {
                    v.push(l.tag?);
                }
                Some(v)
            }
            _ => None,
        }
    }

    /// The alternates of a CHOICE OF with nested CHOICE OFs merged in
    /// (B.4.2.2). A merged alternate's name follows its outer alternate's
    /// name, if that has one.
    pub(super) fn leaves<'a>(
        &'a self,
        ty: &'a Ty,
        scope: &[String],
        protocol: Option<&ScopedName>,
        outer_tag: Option<Tag>,
        depth: usize,
    ) -> Vec<Leaf<'a>> {
        let mut out = Vec::new();
        if depth > DEPTH {
            return out;
        }
        // A reference to a type definition with a default tag gives that
        // tag to the alternate, if nothing outside gave one.
        let outer_tag = outer_tag.or_else(|| match ty {
            Ty::Ref(_) => {
                self.default_tags(ty, scope, protocol, depth)
                    .and_then(|v| match v.as_slice() {
                        [t] => Some(*t),
                        _ => None,
                    })
            }
            _ => None,
        });
        let (ty, scope, protocol) = match self.deref(ty, scope, protocol, depth) {
            Some(x) => x,
            None => return out,
        };
        let Ty::Choice { nullable, alts } = ty else {
            out.push(Leaf {
                name: None,
                tag: outer_tag,
                ty,
                scope,
                protocol,
            });
            return out;
        };
        if *nullable {
            out.push(Leaf {
                name: None,
                tag: outer_tag,
                ty: &Ty::Null,
                scope: scope.clone(),
                protocol: protocol.clone(),
            });
        }
        for a in alts {
            let tag = a
                .tag
                .as_ref()
                .and_then(|t| self.tag_of(t, &scope, protocol.as_ref()))
                .or(outer_tag);
            for mut l in self.leaves(&a.ty, &scope, protocol.as_ref(), tag, depth + 1) {
                // A merged alternate keeps its name, after its outer
                // alternate's name if that has one.
                l.name = match (&a.name, l.name.take()) {
                    (Some(o), Some(i)) => Some(format!("{o}.{i}")),
                    (Some(o), None) => Some(o.clone()),
                    (None, i) => i,
                };
                out.push(l);
            }
        }
        out
    }

    /// Follows type references to the type they name, with its scope.
    pub(super) fn deref<'a>(
        &'a self,
        ty: &'a Ty,
        scope: &[String],
        protocol: Option<&ScopedName>,
        depth: usize,
    ) -> Option<(&'a Ty, ScopedName, Option<ScopedName>)> {
        let mut ty = ty;
        let mut scope = scope.to_vec();
        let mut protocol = protocol.cloned();
        for _ in depth..DEPTH {
            let Ty::Ref(n) = ty else {
                return Some((ty, scope, protocol));
            };
            let (_, d) = self.resolve(&scope, n)?;
            let Entry::Type { ty: t, .. } = &d.entry else {
                return None;
            };
            ty = t;
            scope = d.scope.clone();
            protocol = d.protocol.clone();
        }
        None
    }

    /// The fields of a STRUCTURE or FIELD GROUP with its includes resolved.
    /// A FIELD GROUP included twice, or not found, is reported to
    /// `problems` and its fields taken once.
    pub(super) fn fields<'a>(
        &'a self,
        members: &'a [Member],
        scope: &[String],
        protocol: Option<&ScopedName>,
        seen: &mut BTreeSet<ScopedName>,
        problems: &mut Vec<String>,
        depth: usize,
    ) -> Vec<Field<'a>> {
        let mut out = Vec::new();
        if depth > DEPTH {
            problems.push("FIELD GROUP includes nest too deep".into());
            return out;
        }
        for m in members {
            match m {
                Member::Field {
                    name,
                    tag,
                    optional,
                    ty,
                    line,
                } => out.push(Field {
                    name,
                    tag: tag.as_ref(),
                    optional: *optional,
                    ty,
                    scope: scope.to_vec(),
                    protocol: protocol.cloned(),
                    line: *line,
                }),
                Member::Includes(n, line) => match self.resolve(scope, n) {
                    Some((
                        path,
                        Named {
                            entry: Entry::FieldGroup(ms),
                            scope: s,
                            protocol: p,
                        },
                    )) => {
                        // CORE-B.3.9.3-001.
                        if !seen.insert(path.clone()) {
                            problems.push(format!(
                                "line {line}: FIELD GROUP {} included twice",
                                path.join(".")
                            ));
                            continue;
                        }
                        out.extend(self.fields(ms, s, p.as_ref(), seen, problems, depth + 1));
                    }
                    _ => problems.push(format!("line {line}: no FIELD GROUP {}", n.join("."))),
                },
            }
        }
        out
    }
}

/// A protocol-specific tag: Vendor ID and protocol number from the 32-bit
/// protocol id. The Matter Common Profile is vendor 0, profile 0.
pub(super) fn profile_tag(id: u32, n: u32) -> Tag {
    let (vendor_id, profile) = ((id >> 16) as u16, id as u16);
    if vendor_id == 0 && profile == 0 {
        Tag::CommonProfile(n)
    } else {
        Tag::FullyQualified {
            vendor_id,
            profile,
            tag: n,
        }
    }
}

/// The checks on every type and FIELD GROUP in the schema.
pub(super) fn check(s: &Schema, p: &mut Vec<String>) {
    for (path, d) in &s.names {
        let name = path.join(".");
        let pr = d.protocol.as_ref();
        match &d.entry {
            Entry::Type { tag, ty } => {
                if let Some(t) = tag {
                    // CORE-B.5.8.2-001.
                    if *t == TagQ::Anonymous {
                        p.push(format!("{name}: anonymous is not a default tag"));
                    } else if s.tag_of(t, &d.scope, pr).is_none() {
                        p.push(format!("{name}: tag {t:?} does not resolve"));
                    }
                }
                check_ty(s, ty, &d.scope, pr, &name, p);
            }
            Entry::FieldGroup(members) => {
                // CORE-B.2.2-001: a FIELD GROUP field's tag SHALL be
                // present.
                for m in members {
                    if let Member::Field {
                        name: f,
                        tag: None,
                        line,
                        ..
                    } = m
                    {
                        p.push(format!("line {line}: {name}.{f} has no tag"));
                    }
                }
                check_fields(s, members, &d.scope, pr, &name, p);
            }
            _ => {}
        }
    }
}

fn check_ty(
    s: &Schema,
    ty: &Ty,
    scope: &[String],
    pr: Option<&ScopedName>,
    at: &str,
    p: &mut Vec<String>,
) {
    match ty {
        Ty::Any | Ty::Null | Ty::Bool { .. } | Ty::Str { .. } | Ty::Bytes { .. } => {}
        Ty::Float { double, range, .. } => match range {
            // Only 32-bits on FLOAT32, 64-bits on FLOAT64 (B.5.7).
            Some(Range::Width(w)) if *w != if *double { 64 } else { 32 } => {
                p.push(format!(
                    "{at}: a {w}-bits range on a FLOAT{}",
                    if *double { 64 } else { 32 }
                ));
            }
            Some(Range::Explicit(lo, hi)) if lo.as_f64() > hi.as_f64() => {
                p.push(format!("{at}: empty range"))
            }
            _ => {}
        },
        Ty::Int {
            signed,
            range,
            enums,
            ..
        } => {
            let (lo, hi) = int_bounds(*signed, range.as_ref());
            if let Some(Range::Width(w)) = range
                && ![8, 16, 32, 64].contains(w)
            {
                p.push(format!("{at}: no {w}-bits width"));
            }
            if let Some(Range::Explicit(a, b)) = range {
                if !matches!((a, b), (Num::Int(_), Num::Int(_))) {
                    p.push(format!("{at}: an integer range of non-integers"));
                }
                if a.as_f64() > b.as_f64() {
                    p.push(format!("{at}: empty range"));
                }
            }
            // CORE-B.3.4-003.
            for (n, v) in enums {
                if *v < lo || *v > hi {
                    p.push(format!("{at}: enumerated value {n} = {v} is out of range"));
                }
            }
            let mut names = BTreeSet::new();
            for (n, _) in enums {
                if !names.insert(n) {
                    p.push(format!("{at}: enumerated name {n} repeated"));
                }
            }
        }
        Ty::Array { length, body, .. } | Ty::List { length, body, .. } => {
            let array = matches!(ty, Ty::Array { .. });
            match body {
                Body::Uniform(t) => check_ty(s, t, scope, pr, at, p),
                Body::Pattern(items) => {
                    let mut names = BTreeSet::new();
                    let (mut min, mut max) = (0u64, Some(0u64));
                    for i in items {
                        // CORE-B.3.1.2-001, CORE-B.3.5.1-001.
                        if let Some(n) = &i.name
                            && !names.insert(n)
                        {
                            p.push(format!("line {}: {at}: item name {n} repeated", i.line));
                        }
                        if let Some(t) = &i.tag {
                            // CORE-B.3.1.2-002, -003.
                            if array {
                                p.push(format!("line {}: {at}: an ARRAY item has no tag", i.line));
                            } else if s.tag_of(t, scope, pr).is_none() {
                                p.push(format!(
                                    "line {}: {at}: tag {t:?} does not resolve",
                                    i.line
                                ));
                            }
                        }
                        if i.quantity.max.is_some_and(|m| m < i.quantity.min) {
                            p.push(format!("line {}: {at}: empty quantifier", i.line));
                        }
                        min += i.quantity.min;
                        max = max.zip(i.quantity.max).map(|(a, b)| a + b);
                        check_ty(s, &i.ty, scope, pr, at, p);
                    }
                    // CORE-B.3.1-001, CORE-B.3.5-001.
                    if let Some(l) = length {
                        let within_max = match (l.max, max) {
                            (_, None) => true,
                            (Some(a), Some(b)) => a <= b,
                            (None, Some(_)) => false,
                        };
                        if l.min < min || !within_max {
                            p.push(format!(
                                "{at}: length {l:?} outside what the pattern allows"
                            ));
                        }
                    }
                }
            }
            if let Some(l) = length
                && l.max.is_some_and(|m| m < l.min)
            {
                p.push(format!("{at}: empty length"));
            }
        }
        Ty::Struct { members, .. } => check_fields(s, members, scope, pr, at, p),
        Ty::Choice { alts, .. } => {
            for a in alts {
                match &a.tag {
                    // CORE-B.5.8.2-001.
                    Some(TagQ::Anonymous) => {
                        p.push(format!("{at}: anonymous is not a default tag"))
                    }
                    Some(t) if s.tag_of(t, scope, pr).is_none() => {
                        p.push(format!("{at}: tag {t:?} does not resolve"))
                    }
                    _ => {}
                }
                check_ty(s, &a.ty, scope, pr, at, p);
            }
            // CORE-B.4.2.1-001, CORE-B.4.2.2-001.
            let mut names = BTreeSet::new();
            for l in s.leaves(ty, scope, pr, None, 0) {
                if let Some(n) = l.name
                    && !names.insert(n.clone())
                {
                    p.push(format!("{at}: alternate name {n} not unique once merged"));
                }
            }
        }
        Ty::Ref(n) => match s.resolve(scope, n) {
            Some((
                _,
                Named {
                    entry: Entry::Type { .. },
                    ..
                },
            )) => {}
            _ => p.push(format!("{at}: no type {}", n.join("."))),
        },
    }
}

/// The checks on the fields of a STRUCTURE or FIELD GROUP (B.3.9.1 to
/// B.3.9.3).
fn check_fields(
    s: &Schema,
    members: &[Member],
    scope: &[String],
    pr: Option<&ScopedName>,
    at: &str,
    p: &mut Vec<String>,
) {
    let fields = s.fields(members, scope, pr, &mut BTreeSet::new(), p, 0);
    let mut names = BTreeSet::new();
    let mut tags: Vec<Tag> = Vec::new();
    for f in &fields {
        // CORE-B.3.9.1-001, CORE-B.3.9.3-002.
        if !names.insert(f.name) {
            p.push(format!(
                "line {}: {at}: field name {} repeated",
                f.line, f.name
            ));
        }
        let own = match f.tag {
            // CORE-B.3.9.1-005.
            Some(TagQ::Anonymous) => {
                p.push(format!(
                    "line {}: {at}.{}: a field's tag is not anonymous",
                    f.line, f.name
                ));
                continue;
            }
            Some(t) => match s.tag_of(t, &f.scope, f.protocol.as_ref()) {
                Some(t) => vec![t],
                None => {
                    p.push(format!(
                        "line {}: {at}.{}: tag {t:?} does not resolve",
                        f.line, f.name
                    ));
                    continue;
                }
            },
            // CORE-B.3.9.1-003: else the type SHALL give a default tag.
            None => match s.default_tags(f.ty, &f.scope, f.protocol.as_ref(), 0) {
                Some(v) if !v.contains(&Tag::Anonymous) => v,
                _ => {
                    p.push(format!(
                        "line {}: {at}.{}: no tag, and its type gives none",
                        f.line, f.name
                    ));
                    continue;
                }
            },
        };
        // CORE-B.3.9.1-002, -004, CORE-B.3.9.2-003, CORE-B.3.9.3-003.
        let mut mine: Vec<Tag> = Vec::new();
        for t in own {
            if tags.contains(&t) || mine.contains(&t) {
                p.push(format!(
                    "line {}: {at}.{}: tag {t:?} not unique in the structure",
                    f.line, f.name
                ));
            }
            mine.push(t);
        }
        tags.extend(mine);
        check_ty(
            s,
            f.ty,
            &f.scope,
            f.protocol.as_ref(),
            &format!("{at}.{}", f.name),
            p,
        );
    }
}

/// The values an integer type allows: its sign, narrowed by its range.
pub(super) fn int_bounds(signed: bool, range: Option<&Range>) -> (i128, i128) {
    let (lo, hi) = if signed {
        (i128::from(i64::MIN), i128::from(i64::MAX))
    } else {
        (0, i128::from(u64::MAX))
    };
    match range {
        Some(Range::Width(w)) if (1..=64).contains(w) => {
            let w = u32::from(*w);
            if signed {
                (-(1i128 << (w - 1)), (1i128 << (w - 1)) - 1)
            } else {
                (0, (1i128 << w) - 1)
            }
        }
        Some(Range::Explicit(Num::Int(a), Num::Int(b))) => ((*a).max(lo), (*b).min(hi)),
        _ => (lo, hi),
    }
}
