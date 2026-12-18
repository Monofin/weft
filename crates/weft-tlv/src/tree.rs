use crate::ContainerKind;
use crate::error::{Error, ErrorKind};
use crate::reader::{ItemValue, Reader};
use crate::tag::{ProfileId, Tag};
use crate::writer::Writer;

/// An owned TLV element: a tag and a value.
#[derive(Clone, Debug, PartialEq)]
pub struct Element {
    /// The element's tag.
    pub tag: Tag,
    /// The element's value.
    pub value: Value,
}

/// An owned TLV value.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    /// Signed integer.
    Signed(i64),
    /// Unsigned integer.
    Unsigned(u64),
    /// Boolean.
    Bool(bool),
    /// Single-precision float.
    F32(f32),
    /// Double-precision float.
    F64(f64),
    /// UTF-8 string.
    Utf8(String),
    /// Octet string.
    Bytes(Vec<u8>),
    /// Null.
    Null,
    /// Structure members.
    Structure(Vec<Element>),
    /// Array members (all anonymous).
    Array(Vec<Element>),
    /// List members.
    List(Vec<Element>),
}

impl Value {
    /// Writes the value into a writer under the given tag.
    pub fn write(&self, t: Tag, w: &mut Writer) -> Result<(), Error> {
        match self {
            Value::Signed(v) => w.signed(t, *v),
            Value::Unsigned(v) => w.unsigned(t, *v),
            Value::Bool(v) => w.bool(t, *v),
            Value::F32(v) => w.f32(t, *v),
            Value::F64(v) => w.f64(t, *v),
            Value::Utf8(s) => w.utf8(t, s),
            Value::Bytes(b) => w.bytes(t, b),
            Value::Null => w.null(t),
            Value::Structure(m) | Value::Array(m) | Value::List(m) => {
                let kind = match self {
                    Value::Structure(_) => ContainerKind::Structure,
                    Value::Array(_) => ContainerKind::Array,
                    _ => ContainerKind::List,
                };
                w.start(t, kind)?;
                for e in m {
                    e.write(w)?;
                }
                w.end_container()
            }
        }
    }
}

impl Element {
    /// An element with the given tag.
    pub fn new(tag: Tag, value: Value) -> Self {
        Self { tag, value }
    }

    /// An anonymous element.
    pub fn anonymous(value: Value) -> Self {
        Self {
            tag: Tag::Anonymous,
            value,
        }
    }

    /// Decodes exactly one top-level element; trailing data is an error.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        let e = Self::read(&mut r)?;
        r.finish()?;
        Ok(e)
    }

    /// Reads one element (and, for a container, all its members) from a
    /// reader positioned at its control octet.
    pub fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let item = r
            .next()?
            .ok_or(Error::new(ErrorKind::Truncated, r.position()))?;
        let value = match item.value {
            ItemValue::Signed(v) => Value::Signed(v),
            ItemValue::Unsigned(v) => Value::Unsigned(v),
            ItemValue::Bool(v) => Value::Bool(v),
            ItemValue::F32(v) => Value::F32(v),
            ItemValue::F64(v) => Value::F64(v),
            ItemValue::Utf8(s) => Value::Utf8(s.to_owned()),
            ItemValue::Bytes(b) => Value::Bytes(b.to_vec()),
            ItemValue::Null => Value::Null,
            ItemValue::End => {
                return Err(Error::new(ErrorKind::UnexpectedEndOfContainer, item.offset));
            }
            ItemValue::Start(kind) => {
                let mut members = Vec::new();
                while !take_end(r)? {
                    members.push(Self::read(r)?);
                }
                match kind {
                    ContainerKind::Structure => Value::Structure(members),
                    ContainerKind::Array => Value::Array(members),
                    ContainerKind::List => Value::List(members),
                }
            }
        };
        Ok(Self {
            tag: item.tag,
            value,
        })
    }

    /// Encodes the element as a complete TLV encoding.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut w = Writer::new();
        self.write(&mut w)?;
        w.finish()
    }

    /// Writes the element into a writer.
    pub fn write(&self, w: &mut Writer) -> Result<(), Error> {
        self.value.write(self.tag, w)
    }

    /// Reorders the members of every structure, at every depth, into
    /// canonical tag order (A.2.4; CORE-A.5.1-002, CORE-A.2.4-008: the rules
    /// apply among members of the same container).
    ///
    /// Arrays and lists keep their order: their members' positions carry
    /// meaning (A.5.2, A.5.3).
    pub fn canonicalize(&mut self, implicit: Option<ProfileId>) {
        match &mut self.value {
            Value::Structure(m) => {
                for e in m.iter_mut() {
                    e.canonicalize(implicit);
                }
                m.sort_by(|a, b| a.tag.canonical_cmp(&b.tag, implicit));
            }
            Value::Array(m) | Value::List(m) => {
                for e in m.iter_mut() {
                    e.canonicalize(implicit);
                }
            }
            _ => {}
        }
    }
}

/// Consumes an end-of-container if one is next, returning whether it did.
/// A malformed end-of-container is reported by the reader.
fn take_end(r: &mut Reader<'_>) -> Result<bool, Error> {
    match r.remaining().first() {
        Some(&b) if b & 0x1F == crate::element_type::END_OF_CONTAINER => {
            r.next()?;
            Ok(true)
        }
        Some(_) => Ok(false),
        None => Err(Error::new(ErrorKind::Truncated, r.position())),
    }
}
