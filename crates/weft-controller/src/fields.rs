//! Small helpers for command fields and attribute values in TLV.

use std::collections::BTreeMap;

use weft_im::{AttributeReport, InvokeResponse};
use weft_tlv::{Element, Tag, Value};

/// A structure of context-tagged fields.
pub fn structure(f: Vec<(u8, Value)>) -> Value {
    Value::Structure(
        f.into_iter()
            .map(|(t, v)| Element::new(Tag::Context(t), v))
            .collect(),
    )
}

/// The field with context tag `t` of a structure.
pub fn field(v: &Value, t: u8) -> Option<&Value> {
    match v {
        Value::Structure(m) => m
            .iter()
            .find(|e| e.tag == Tag::Context(t))
            .map(|e| &e.value),
        _ => None,
    }
}

/// An unsigned field.
pub fn uint(v: &Value, t: u8) -> Option<u64> {
    match field(v, t) {
        Some(Value::Unsigned(n)) => Some(*n),
        _ => None,
    }
}

/// An octet string field.
pub fn bytes(v: &Value, t: u8) -> Option<&[u8]> {
    match field(v, t) {
        Some(Value::Bytes(b)) => Some(b),
        _ => None,
    }
}

/// A boolean value.
pub fn as_bool(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        _ => None,
    }
}

/// An unsigned value.
pub fn as_uint(v: &Value) -> Option<u64> {
    match v {
        Value::Unsigned(n) => Some(*n),
        _ => None,
    }
}

/// The response command's fields, or `None` for a status response.
pub fn response_fields(r: &InvokeResponse) -> Option<&Value> {
    match r {
        InvokeResponse::Command(c) => c.fields.as_ref(),
        InvokeResponse::Status(_) => None,
    }
}

/// Attribute values read, by endpoint, cluster and attribute. List
/// entries reported one by one are gathered into their list.
#[derive(Clone, Debug, Default)]
pub struct Attributes(pub BTreeMap<(u16, u32, u32), Value>);

impl Attributes {
    /// Adds a batch of reports.
    pub fn extend(&mut self, reports: &[AttributeReport]) {
        for r in reports {
            let AttributeReport::Data(d) = r else {
                continue;
            };
            let (Some(e), Some(c), Some(a)) = (d.path.endpoint, d.path.cluster, d.path.attribute)
            else {
                continue;
            };
            if d.path.list_append {
                match self.0.entry((e, c, a)).or_insert(Value::Array(Vec::new())) {
                    Value::Array(items) => items.push(Element::anonymous(d.data.clone())),
                    other => *other = Value::Array(vec![Element::anonymous(d.data.clone())]),
                }
            } else {
                self.0.insert((e, c, a), d.data.clone());
            }
        }
    }

    /// One value.
    pub fn get(&self, endpoint: u16, cluster: u32, attribute: u32) -> Option<&Value> {
        self.0.get(&(endpoint, cluster, attribute))
    }

    /// Every endpoint that reported `cluster`'s `attribute`, with the value.
    pub fn on_all(&self, cluster: u32, attribute: u32) -> Vec<(u16, &Value)> {
        self.0
            .iter()
            .filter(|((_, c, a), _)| *c == cluster && *a == attribute)
            .map(|((e, _, _), v)| (*e, v))
            .collect()
    }
}

/// The elements of a list value.
pub fn items(v: &Value) -> Vec<&Value> {
    match v {
        Value::Array(m) | Value::List(m) => m.iter().map(|e| &e.value).collect(),
        _ => Vec::new(),
    }
}
