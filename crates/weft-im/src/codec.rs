//! Field access over decoded TLV containers (internal; public only because
//! [`crate::ActionMessage`] names it). Shared by every information
//! block and message.

use weft_tlv::{Tag, Value};

use crate::DecodeError;

/// The context-tagged members of a structure or list.
///
/// Members with any other kind of tag, and context tags the schema does not
/// list, are ignored (CORE-10.2.2-002: unlisted context tags are reserved and
/// silently ignored).
pub struct Fields<'a> {
    members: Vec<(u8, &'a Value)>,
}

impl<'a> Fields<'a> {
    /// The members of a structure.
    pub fn structure(v: &'a Value, what: &'static str) -> Result<Self, DecodeError> {
        match v {
            Value::Structure(m) => Ok(Self::collect(m, what)?),
            _ => Err(DecodeError::WrongType(what)),
        }
    }

    /// The members of a list (used for paths).
    pub fn list(v: &'a Value, what: &'static str) -> Result<Self, DecodeError> {
        match v {
            Value::List(m) => Ok(Self::collect(m, what)?),
            _ => Err(DecodeError::WrongType(what)),
        }
    }

    fn collect(m: &'a [weft_tlv::Element], what: &'static str) -> Result<Self, DecodeError> {
        let mut members: Vec<(u8, &Value)> = Vec::with_capacity(m.len());
        for e in m {
            if let Tag::Context(t) = e.tag {
                // A structure cannot repeat a tag (the TLV reader enforces
                // A.5.1); a list can, and a path with a repeated field is
                // ambiguous.
                if members.iter().any(|(x, _)| *x == t) {
                    return Err(DecodeError::Duplicate(what));
                }
                members.push((t, &e.value));
            }
        }
        Ok(Self { members })
    }

    /// The member with this context tag.
    pub fn get(&self, tag: u8) -> Option<&'a Value> {
        self.members
            .iter()
            .find(|(t, _)| *t == tag)
            .map(|(_, v)| *v)
    }

    /// A mandatory member.
    pub fn required(&self, tag: u8, name: &'static str) -> Result<&'a Value, DecodeError> {
        self.get(tag).ok_or(DecodeError::Missing(name))
    }

    /// An optional unsigned member no larger than `max`.
    pub fn uint(&self, tag: u8, max: u64, name: &'static str) -> Result<Option<u64>, DecodeError> {
        match self.get(tag) {
            None => Ok(None),
            Some(v) => uint(v, max, name).map(Some),
        }
    }

    /// A mandatory unsigned member no larger than `max`.
    pub fn uint_req(&self, tag: u8, max: u64, name: &'static str) -> Result<u64, DecodeError> {
        uint(self.required(tag, name)?, max, name)
    }

    /// An optional boolean member.
    pub fn boolean(&self, tag: u8, name: &'static str) -> Result<Option<bool>, DecodeError> {
        match self.get(tag) {
            None => Ok(None),
            Some(Value::Bool(b)) => Ok(Some(*b)),
            Some(_) => Err(DecodeError::WrongType(name)),
        }
    }

    /// An optional array member.
    pub fn array(
        &self,
        tag: u8,
        name: &'static str,
    ) -> Result<Option<&'a [weft_tlv::Element]>, DecodeError> {
        match self.get(tag) {
            None => Ok(None),
            Some(Value::Array(m)) => Ok(Some(m)),
            Some(_) => Err(DecodeError::WrongType(name)),
        }
    }
}

/// An unsigned integer no larger than `max`.
pub fn uint(v: &Value, max: u64, name: &'static str) -> Result<u64, DecodeError> {
    match v {
        Value::Unsigned(n) if *n <= max => Ok(*n),
        Value::Unsigned(_) => Err(DecodeError::OutOfRange(name)),
        _ => Err(DecodeError::WrongType(name)),
    }
}

/// Decodes every member of an array with `f`.
pub fn each<T>(
    m: Option<&[weft_tlv::Element]>,
    f: impl Fn(&Value) -> Result<T, DecodeError>,
) -> Result<Vec<T>, DecodeError> {
    m.unwrap_or(&[]).iter().map(|e| f(&e.value)).collect()
}

/// u8 maximum.
pub const U8: u64 = u8::MAX as u64;
/// u16 maximum.
pub const U16: u64 = u16::MAX as u64;
/// u32 maximum.
pub const U32: u64 = u32::MAX as u64;
/// u64 maximum.
pub const U64: u64 = u64::MAX;

/// Context tag `n`.
pub fn ctx(n: u8) -> Tag {
    Tag::Context(n)
}
