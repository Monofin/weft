use crate::ContainerKind;
use crate::element_type as et;
use crate::error::{Error, ErrorKind};
use crate::tag::Tag;

/// Width of an integer value field (A.11.1) or a string length field (A.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum IntWidth {
    /// One octet.
    W1 = 0,
    /// Two octets.
    W2 = 1,
    /// Four octets.
    W4 = 2,
    /// Eight octets.
    W8 = 3,
}

impl IntWidth {
    fn octets(self) -> usize {
        1 << (self as usize)
    }

    fn for_unsigned(v: u64) -> Self {
        if v <= u8::MAX.into() {
            Self::W1
        } else if v <= u16::MAX.into() {
            Self::W2
        } else if v <= u32::MAX.into() {
            Self::W4
        } else {
            Self::W8
        }
    }

    fn for_signed(v: i64) -> Self {
        if i8::try_from(v).is_ok() {
            Self::W1
        } else if i16::try_from(v).is_ok() {
            Self::W2
        } else if i32::try_from(v).is_ok() {
            Self::W4
        } else {
            Self::W8
        }
    }
}

struct Open {
    kind: ContainerKind,
    tags: Vec<Tag>,
}

/// An encoder for one TLV element (A.1), enforcing the rules of Appendix A.
///
/// Integers and string lengths use the narrowest width that holds the value;
/// A.9 and A.11.1 leave the width to the sender, and the `*_width` methods
/// allow a wider one.
#[derive(Default)]
pub struct Writer {
    out: Vec<u8>,
    stack: Vec<Open>,
    top_level_done: bool,
}

impl Writer {
    /// An empty writer.
    pub fn new() -> Self {
        Self::default()
    }

    /// The number of containers currently open.
    pub fn depth(&self) -> usize {
        self.stack.len()
    }

    /// The number of bytes written so far.
    pub fn len(&self) -> usize {
        self.out.len()
    }

    /// Whether nothing has been written yet.
    pub fn is_empty(&self) -> bool {
        self.out.is_empty()
    }

    /// The encoding once the top-level element is complete.
    pub fn finish(self) -> Result<Vec<u8>, Error> {
        if !self.stack.is_empty() {
            return Err(Error::new(ErrorKind::UnclosedContainer, self.out.len()));
        }
        if !self.top_level_done {
            return Err(Error::new(ErrorKind::Empty, 0));
        }
        Ok(self.out)
    }

    /// Writes a signed integer in the narrowest width.
    pub fn signed(&mut self, tag: Tag, v: i64) -> Result<(), Error> {
        self.signed_width(tag, v, IntWidth::for_signed(v))
    }

    /// Writes a signed integer in a chosen width.
    pub fn signed_width(&mut self, tag: Tag, v: i64, w: IntWidth) -> Result<(), Error> {
        if IntWidth::for_signed(v) > w {
            return Err(Error::new(ErrorKind::OutOfRange, self.out.len()));
        }
        self.head(tag, et::SIGNED_1 | w as u8)?;
        self.out.extend_from_slice(&v.to_le_bytes()[..w.octets()]);
        self.leaf_done();
        Ok(())
    }

    /// Writes an unsigned integer in the narrowest width.
    pub fn unsigned(&mut self, tag: Tag, v: u64) -> Result<(), Error> {
        self.unsigned_width(tag, v, IntWidth::for_unsigned(v))
    }

    /// Writes an unsigned integer in a chosen width.
    pub fn unsigned_width(&mut self, tag: Tag, v: u64, w: IntWidth) -> Result<(), Error> {
        if IntWidth::for_unsigned(v) > w {
            return Err(Error::new(ErrorKind::OutOfRange, self.out.len()));
        }
        self.head(tag, et::UNSIGNED_1 | w as u8)?;
        self.out.extend_from_slice(&v.to_le_bytes()[..w.octets()]);
        self.leaf_done();
        Ok(())
    }

    /// Writes a Boolean (A.11.3).
    pub fn bool(&mut self, tag: Tag, v: bool) -> Result<(), Error> {
        self.head(tag, if v { et::TRUE } else { et::FALSE })?;
        self.leaf_done();
        Ok(())
    }

    /// Writes a single-precision float (A.11.5).
    pub fn f32(&mut self, tag: Tag, v: f32) -> Result<(), Error> {
        self.head(tag, et::FLOAT_4)?;
        self.out.extend_from_slice(&v.to_le_bytes());
        self.leaf_done();
        Ok(())
    }

    /// Writes a double-precision float (A.11.5).
    pub fn f64(&mut self, tag: Tag, v: f64) -> Result<(), Error> {
        self.head(tag, et::FLOAT_8)?;
        self.out.extend_from_slice(&v.to_le_bytes());
        self.leaf_done();
        Ok(())
    }

    /// Writes Null (A.11.6).
    pub fn null(&mut self, tag: Tag) -> Result<(), Error> {
        self.head(tag, et::NULL)?;
        self.leaf_done();
        Ok(())
    }

    /// Writes a UTF-8 string (A.11.2).
    ///
    /// CORE-A.11.2-002: senders SHALL NOT include a terminating null, so a
    /// string ending in U+0000 is refused.
    pub fn utf8(&mut self, tag: Tag, s: &str) -> Result<(), Error> {
        if s.ends_with('\0') {
            return Err(Error::new(ErrorKind::TerminatingNull, self.out.len()));
        }
        self.string(tag, et::UTF8_1, s.as_bytes(), None)
    }

    /// Writes a UTF-8 string with a chosen length-field width.
    pub fn utf8_width(&mut self, tag: Tag, s: &str, w: IntWidth) -> Result<(), Error> {
        if s.ends_with('\0') {
            return Err(Error::new(ErrorKind::TerminatingNull, self.out.len()));
        }
        self.string(tag, et::UTF8_1, s.as_bytes(), Some(w))
    }

    /// Writes an octet string (A.11.2).
    pub fn bytes(&mut self, tag: Tag, b: &[u8]) -> Result<(), Error> {
        self.string(tag, et::BYTES_1, b, None)
    }

    /// Writes an octet string with a chosen length-field width.
    pub fn bytes_width(&mut self, tag: Tag, b: &[u8], w: IntWidth) -> Result<(), Error> {
        self.string(tag, et::BYTES_1, b, Some(w))
    }

    /// Opens a structure (A.5.1).
    pub fn start_structure(&mut self, tag: Tag) -> Result<(), Error> {
        self.start(tag, ContainerKind::Structure)
    }

    /// Opens an array (A.5.2).
    pub fn start_array(&mut self, tag: Tag) -> Result<(), Error> {
        self.start(tag, ContainerKind::Array)
    }

    /// Opens a list (A.5.3).
    pub fn start_list(&mut self, tag: Tag) -> Result<(), Error> {
        self.start(tag, ContainerKind::List)
    }

    /// Opens a container of the given kind.
    pub fn start(&mut self, tag: Tag, kind: ContainerKind) -> Result<(), Error> {
        let ty = match kind {
            ContainerKind::Structure => et::STRUCTURE,
            ContainerKind::Array => et::ARRAY,
            ContainerKind::List => et::LIST,
        };
        self.head(tag, ty)?;
        self.stack.push(Open {
            kind,
            tags: Vec::new(),
        });
        Ok(())
    }

    /// Closes the innermost container with an end-of-container element
    /// (CORE-A.11.4-001; CORE-A.10-001: its tag control bits are zero).
    pub fn end_container(&mut self) -> Result<(), Error> {
        if self.stack.pop().is_none() {
            return Err(Error::new(ErrorKind::NoOpenContainer, self.out.len()));
        }
        self.out.push(et::END_OF_CONTAINER);
        if self.stack.is_empty() {
            self.top_level_done = true;
        }
        Ok(())
    }

    /// Appends an already-encoded element verbatim, after checking it is a
    /// single valid element and that its tag fits here.
    pub fn raw_element(&mut self, encoded: &[u8]) -> Result<(), Error> {
        let mut r = crate::Reader::new(encoded);
        let first = r.next()?.ok_or(Error::new(ErrorKind::Empty, 0))?;
        // The reader checked the inner structure; check the tag against our
        // own context, then copy.
        self.check_tag(first.tag)?;
        while r.next()?.is_some() {}
        r.finish()?;
        self.out.extend_from_slice(encoded);
        if self.stack.is_empty() {
            self.top_level_done = true;
        }
        Ok(())
    }

    fn string(&mut self, tag: Tag, base: u8, b: &[u8], w: Option<IntWidth>) -> Result<(), Error> {
        let len = b.len() as u64;
        let need = IntWidth::for_unsigned(len);
        let w = w.unwrap_or(need);
        if need > w {
            return Err(Error::new(ErrorKind::OutOfRange, self.out.len()));
        }
        self.head(tag, base | w as u8)?;
        self.out.extend_from_slice(&len.to_le_bytes()[..w.octets()]);
        self.out.extend_from_slice(b);
        self.leaf_done();
        Ok(())
    }

    fn check_tag(&mut self, tag: Tag) -> Result<(), Error> {
        let at = self.out.len();
        match self.stack.last_mut() {
            None => {
                if self.top_level_done {
                    return Err(Error::new(ErrorKind::MultipleTopLevel, at));
                }
                if matches!(tag, Tag::Context(_)) {
                    return Err(Error::new(ErrorKind::ContextTagOutsideContainer, at));
                }
            }
            Some(open) => match open.kind {
                ContainerKind::Structure => {
                    if tag == Tag::Anonymous {
                        return Err(Error::new(ErrorKind::AnonymousInStructure, at));
                    }
                    if open.tags.contains(&tag) {
                        return Err(Error::new(ErrorKind::DuplicateTag, at));
                    }
                    open.tags.push(tag);
                }
                ContainerKind::Array => {
                    if tag != Tag::Anonymous {
                        return Err(Error::new(ErrorKind::TaggedInArray, at));
                    }
                }
                ContainerKind::List => {}
            },
        }
        Ok(())
    }

    fn head(&mut self, tag: Tag, ty: u8) -> Result<(), Error> {
        self.check_tag(tag)?;
        self.out.push((tag.control() << 5) | ty);
        tag.write(&mut self.out);
        Ok(())
    }

    fn leaf_done(&mut self) {
        if self.stack.is_empty() {
            self.top_level_done = true;
        }
    }
}
