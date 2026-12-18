//! Reading command fields.

use weft_tlv::{Tag, Value};

/// The value of the field with context tag `id` in a command's fields.
pub fn get(v: &Value, id: u8) -> Option<&Value> {
    match v {
        Value::Structure(m) => m
            .iter()
            .find(|e| e.tag == Tag::Context(id))
            .map(|e| &e.value),
        _ => None,
    }
}

/// An unsigned integer field.
pub fn uint(v: &Value, id: u8) -> Option<u64> {
    match get(v, id)? {
        Value::Unsigned(n) => Some(*n),
        _ => None,
    }
}

/// An octet string field.
pub fn bytes(v: &Value, id: u8) -> Option<&[u8]> {
    match get(v, id)? {
        Value::Bytes(b) => Some(b),
        _ => None,
    }
}

/// A character string field.
pub fn string(v: &Value, id: u8) -> Option<&str> {
    match get(v, id)? {
        Value::Utf8(s) => Some(s),
        _ => None,
    }
}

/// A boolean field.
pub fn boolean(v: &Value, id: u8) -> Option<bool> {
    match get(v, id)? {
        Value::Bool(b) => Some(*b),
        _ => None,
    }
}
