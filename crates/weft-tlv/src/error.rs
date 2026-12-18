use core::fmt;

/// What went wrong while reading or writing TLV.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The input ended inside an element or inside an open container.
    Truncated,
    /// The element type field holds a reserved value (A.7.1).
    ReservedElementType,
    /// An end-of-container element carries non-zero tag control bits (A.10).
    TaggedEndOfContainer,
    /// An end-of-container element appears with no container open.
    UnexpectedEndOfContainer,
    /// A context-specific tag outside a structure or list (A.2.2).
    ContextTagOutsideContainer,
    /// An anonymous member inside a structure (A.5.1).
    AnonymousInStructure,
    /// A tagged member inside an array (A.5.2).
    TaggedInArray,
    /// Two members of one structure share a tag (A.5.1).
    DuplicateTag,
    /// A UTF-8 string element whose value is not valid UTF-8 (A.11.2).
    InvalidUtf8,
    /// A UTF-8 string ending in a terminating null character (A.11.2).
    TerminatingNull,
    /// A string length that does not fit this platform's address space.
    LengthTooLarge,
    /// Bytes follow the single top-level element (A.1).
    TrailingData,
    /// The encoding holds no element at all (A.1).
    Empty,
    /// A writer call made with no container open where one is needed.
    NoOpenContainer,
    /// The writer was finished with containers still open.
    UnclosedContainer,
    /// A second top-level element was written (A.1).
    MultipleTopLevel,
    /// The element read is not of the type the caller asked for.
    UnexpectedType,
    /// An integer value does not fit the width the caller asked for.
    OutOfRange,
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Truncated => "input ends inside an element or container",
            Self::ReservedElementType => "reserved element type",
            Self::TaggedEndOfContainer => "end-of-container with a tag",
            Self::UnexpectedEndOfContainer => "end-of-container with no open container",
            Self::ContextTagOutsideContainer => "context-specific tag outside a structure or list",
            Self::AnonymousInStructure => "anonymous member in a structure",
            Self::TaggedInArray => "tagged member in an array",
            Self::DuplicateTag => "duplicate tag in a structure",
            Self::InvalidUtf8 => "UTF-8 string is not valid UTF-8",
            Self::TerminatingNull => "UTF-8 string carries a terminating null",
            Self::LengthTooLarge => "length does not fit in memory",
            Self::TrailingData => "data after the top-level element",
            Self::Empty => "no element",
            Self::NoOpenContainer => "no container is open",
            Self::UnclosedContainer => "a container is still open",
            Self::MultipleTopLevel => "more than one top-level element",
            Self::UnexpectedType => "unexpected element type",
            Self::OutOfRange => "value out of range",
        };
        f.write_str(s)
    }
}

/// A TLV error and the offset of the control octet it concerns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    /// What went wrong.
    pub kind: ErrorKind,
    /// Offset into the encoding (for the writer, into the output so far).
    pub offset: usize,
}

impl Error {
    pub(crate) fn new(kind: ErrorKind, offset: usize) -> Self {
        Self { kind, offset }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TLV error at offset {}: {}", self.offset, self.kind)
    }
}

impl std::error::Error for Error {}
