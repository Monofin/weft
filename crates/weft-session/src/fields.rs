//! Reading the members of a TLV structure by context tag, ignoring tags a
//! schema does not list (CORE-4.14.1.2-006).

use weft_tlv::{Element, Tag, Value};

/// Why a message payload did not match its schema.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchemaError(pub &'static str);

impl core::fmt::Display for SchemaError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "schema: {}", self.0)
    }
}

impl std::error::Error for SchemaError {}

/// The members of a structure.
pub struct Fields<'a>(pub &'a [Element]);

impl<'a> Fields<'a> {
    /// Decodes `buf` as one anonymous structure.
    pub fn top(el: &'a Element) -> Result<Self, SchemaError> {
        match (&el.tag, &el.value) {
            (Tag::Anonymous, Value::Structure(m)) => Ok(Self(m)),
            _ => Err(SchemaError("expected an anonymous structure")),
        }
    }

    fn get(&self, tag: u8) -> Option<&'a Value> {
        self.0
            .iter()
            .find(|e| e.tag == Tag::Context(tag))
            .map(|e| &e.value)
    }

    /// Whether the tag is present.
    pub fn has(&self, tag: u8) -> bool {
        self.get(tag).is_some()
    }

    /// An unsigned integer no larger than `max`.
    pub fn uint(&self, tag: u8, max: u64, what: &'static str) -> Result<Option<u64>, SchemaError> {
        match self.get(tag) {
            None => Ok(None),
            Some(Value::Unsigned(v)) if *v <= max => Ok(Some(*v)),
            Some(_) => Err(SchemaError(what)),
        }
    }

    /// A mandatory unsigned integer no larger than `max`.
    pub fn req_uint(&self, tag: u8, max: u64, what: &'static str) -> Result<u64, SchemaError> {
        self.uint(tag, max, what)?.ok_or(SchemaError(what))
    }

    /// An octet string with a length in `len`.
    pub fn bytes(
        &self,
        tag: u8,
        len: core::ops::RangeInclusive<usize>,
        what: &'static str,
    ) -> Result<Option<&'a [u8]>, SchemaError> {
        match self.get(tag) {
            None => Ok(None),
            Some(Value::Bytes(b)) if len.contains(&b.len()) => Ok(Some(b)),
            Some(_) => Err(SchemaError(what)),
        }
    }

    /// A mandatory octet string with a length in `len`.
    pub fn req_bytes(
        &self,
        tag: u8,
        len: core::ops::RangeInclusive<usize>,
        what: &'static str,
    ) -> Result<&'a [u8], SchemaError> {
        self.bytes(tag, len, what)?.ok_or(SchemaError(what))
    }

    /// A mandatory Boolean.
    pub fn req_bool(&self, tag: u8, what: &'static str) -> Result<bool, SchemaError> {
        match self.get(tag) {
            Some(Value::Bool(b)) => Ok(*b),
            _ => Err(SchemaError(what)),
        }
    }

    /// A nested structure.
    pub fn structure(
        &self,
        tag: u8,
        what: &'static str,
    ) -> Result<Option<Fields<'a>>, SchemaError> {
        match self.get(tag) {
            None => Ok(None),
            Some(Value::Structure(m)) => Ok(Some(Fields(m))),
            Some(_) => Err(SchemaError(what)),
        }
    }
}

/// Decodes a payload as a TLV element.
pub fn decode(buf: &[u8]) -> Result<Element, SchemaError> {
    Element::decode(buf).map_err(|_| SchemaError("malformed TLV"))
}
