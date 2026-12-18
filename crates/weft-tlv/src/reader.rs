use crate::ContainerKind;
use crate::element_type as et;
use crate::error::{Error, ErrorKind};
use crate::tag::Tag;

/// The value carried by one element as read, borrowing from the input.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ItemValue<'a> {
    /// A signed integer (A.11.1), widened to 64 bits.
    Signed(i64),
    /// An unsigned integer (A.11.1), widened to 64 bits.
    Unsigned(u64),
    /// A Boolean (A.11.3).
    Bool(bool),
    /// A single-precision float (A.11.5).
    F32(f32),
    /// A double-precision float (A.11.5).
    F64(f64),
    /// A UTF-8 string (A.11.2), already checked for validity.
    Utf8(&'a str),
    /// An octet string (A.11.2).
    Bytes(&'a [u8]),
    /// Null (A.11.6).
    Null,
    /// The start of a container (A.11.4); its members follow.
    Start(ContainerKind),
    /// The end-of-container element (A.10).
    End,
}

/// One element as read: its tag, value and the offset of its control octet.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Item<'a> {
    /// The element's tag. Always [`Tag::Anonymous`] for an end-of-container.
    pub tag: Tag,
    /// The element's value.
    pub value: ItemValue<'a>,
    /// Offset of the element's control octet in the input.
    pub offset: usize,
}

struct Open {
    kind: ContainerKind,
    /// Tags seen so far in a structure, for the uniqueness check (A.5.1).
    tags: Vec<Tag>,
}

/// A zero-copy pull parser over one TLV encoding.
///
/// The reader checks, as it goes, every rule Appendix A places on an
/// encoding: reserved element types, tagged end-of-container elements,
/// context tags at the top level, anonymous structure members, tagged array
/// members, duplicate structure tags, invalid UTF-8, missing end-of-container
/// elements and trailing data after the single top-level element.
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    stack: Vec<Open>,
    top_level_done: bool,
}

impl<'a> Reader<'a> {
    /// A reader positioned at the start of `buf`.
    pub fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            stack: Vec::new(),
            top_level_done: false,
        }
    }

    /// Offset of the next unread octet.
    pub fn position(&self) -> usize {
        self.pos
    }

    /// The number of containers currently open.
    pub fn depth(&self) -> usize {
        self.stack.len()
    }

    /// The input not yet read.
    pub fn remaining(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }

    /// Whether the single top-level element has been read in full.
    pub fn is_complete(&self) -> bool {
        self.top_level_done
    }

    /// Reads the next element, or `None` once the top-level element is
    /// complete.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<Option<Item<'a>>, Error> {
        if self.top_level_done {
            return Ok(None);
        }
        let offset = self.pos;
        let control = *self.buf.get(offset).ok_or_else(|| {
            let kind = if offset == 0 {
                ErrorKind::Empty
            } else {
                ErrorKind::Truncated
            };
            Error::new(kind, offset)
        })?;
        let tag_control = control >> 5;
        let ty = control & 0x1F;
        let err = |kind| Error::new(kind, offset);

        if ty == et::END_OF_CONTAINER {
            // CORE-A.10-001: the end-of-container element never has a tag.
            if tag_control != 0 {
                return Err(err(ErrorKind::TaggedEndOfContainer));
            }
            if self.stack.pop().is_none() {
                return Err(err(ErrorKind::UnexpectedEndOfContainer));
            }
            self.pos += 1;
            if self.stack.is_empty() {
                self.top_level_done = true;
            }
            return Ok(Some(Item {
                tag: Tag::Anonymous,
                value: ItemValue::End,
                offset,
            }));
        }
        if ty > et::END_OF_CONTAINER {
            return Err(err(ErrorKind::ReservedElementType));
        }

        let tag_len = Tag::encoded_len(tag_control);
        let tag_bytes = self.take(offset + 1, tag_len, offset)?;
        let tag = Tag::read(tag_control, tag_bytes);
        let mut p = offset + 1 + tag_len;

        // Tag rules for the containing context.
        match self.stack.last_mut() {
            None => {
                // CORE-A.2.2: a context-specific tag cannot appear on the
                // outermost element.
                if matches!(tag, Tag::Context(_)) {
                    return Err(err(ErrorKind::ContextTagOutsideContainer));
                }
            }
            Some(open) => match open.kind {
                ContainerKind::Structure => {
                    // A.5.1: anonymous members are not allowed in structures.
                    if tag == Tag::Anonymous {
                        return Err(err(ErrorKind::AnonymousInStructure));
                    }
                    // CORE-A.5.1-001: member tags are unique.
                    if open.tags.contains(&tag) {
                        return Err(err(ErrorKind::DuplicateTag));
                    }
                    open.tags.push(tag);
                }
                // CORE-A.5.2-001: array members are anonymous.
                ContainerKind::Array => {
                    if tag != Tag::Anonymous {
                        return Err(err(ErrorKind::TaggedInArray));
                    }
                }
                ContainerKind::List => {}
            },
        }

        let value = match ty {
            0x00..=0x03 => {
                let n = 1usize << (ty & 0x03);
                let b = self.take(p, n, offset)?;
                p += n;
                ItemValue::Signed(sign_extend(b))
            }
            0x04..=0x07 => {
                let n = 1usize << (ty & 0x03);
                let b = self.take(p, n, offset)?;
                p += n;
                ItemValue::Unsigned(le_u64(b))
            }
            et::FALSE => ItemValue::Bool(false),
            et::TRUE => ItemValue::Bool(true),
            et::FLOAT_4 => {
                let b = self.take(p, 4, offset)?;
                p += 4;
                ItemValue::F32(f32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            }
            et::FLOAT_8 => {
                let b = self.take(p, 8, offset)?;
                p += 8;
                let mut a = [0u8; 8];
                a.copy_from_slice(b);
                ItemValue::F64(f64::from_le_bytes(a))
            }
            0x0C..=0x13 => {
                let n = 1usize << (ty & 0x03);
                let lb = self.take(p, n, offset)?;
                p += n;
                let len =
                    usize::try_from(le_u64(lb)).map_err(|_| err(ErrorKind::LengthTooLarge))?;
                let data = self.take(p, len, offset)?;
                p += len;
                if ty < et::BYTES_1 {
                    // CORE-A.11.2-001: UTF-8 strings hold valid UTF-8.
                    let s = core::str::from_utf8(data).map_err(|_| err(ErrorKind::InvalidUtf8))?;
                    ItemValue::Utf8(s)
                } else {
                    ItemValue::Bytes(data)
                }
            }
            et::NULL => ItemValue::Null,
            et::STRUCTURE | et::ARRAY | et::LIST => {
                let kind = match ty {
                    et::STRUCTURE => ContainerKind::Structure,
                    et::ARRAY => ContainerKind::Array,
                    _ => ContainerKind::List,
                };
                self.stack.push(Open {
                    kind,
                    tags: Vec::new(),
                });
                ItemValue::Start(kind)
            }
            _ => unreachable!("element types above 0x17 are handled earlier"),
        };
        self.pos = p;
        if self.stack.is_empty() {
            self.top_level_done = true;
        }
        Ok(Some(Item { tag, value, offset }))
    }

    /// Skips the rest of the innermost open container, including its
    /// end-of-container element. Every skipped element is still validated.
    pub fn skip_container(&mut self) -> Result<(), Error> {
        let target = self
            .stack
            .len()
            .checked_sub(1)
            .ok_or_else(|| Error::new(ErrorKind::NoOpenContainer, self.pos))?;
        while self.stack.len() > target {
            if self.next()?.is_none() {
                return Err(Error::new(ErrorKind::Truncated, self.pos));
            }
        }
        Ok(())
    }

    /// Reads the whole top-level element and checks nothing follows it.
    /// Returns the offset just past the element.
    pub fn validate(mut self) -> Result<usize, Error> {
        while self.next()?.is_some() {}
        self.finish()
    }

    /// Checks the top-level element is complete (CORE-A.11.4-001: every
    /// container is closed by its end-of-container element) and that no data
    /// follows it (A.1).
    pub fn finish(&self) -> Result<usize, Error> {
        if !self.top_level_done {
            let kind = if self.pos == 0 && self.buf.is_empty() {
                ErrorKind::Empty
            } else {
                ErrorKind::Truncated
            };
            return Err(Error::new(kind, self.pos));
        }
        if self.pos != self.buf.len() {
            return Err(Error::new(ErrorKind::TrailingData, self.pos));
        }
        Ok(self.pos)
    }

    fn take(&self, at: usize, n: usize, offset: usize) -> Result<&'a [u8], Error> {
        let end = at
            .checked_add(n)
            .ok_or_else(|| Error::new(ErrorKind::LengthTooLarge, offset))?;
        self.buf
            .get(at..end)
            .ok_or_else(|| Error::new(ErrorKind::Truncated, offset))
    }
}

fn le_u64(b: &[u8]) -> u64 {
    let mut a = [0u8; 8];
    a[..b.len()].copy_from_slice(b);
    u64::from_le_bytes(a)
}

fn sign_extend(b: &[u8]) -> i64 {
    let fill = if b.last().is_some_and(|x| x & 0x80 != 0) {
        0xFF
    } else {
        0x00
    };
    let mut a = [fill; 8];
    a[..b.len()].copy_from_slice(b);
    i64::from_le_bytes(a)
}
