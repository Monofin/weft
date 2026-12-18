//! Matter TLV, as defined in Appendix A of the Matter 1.6.1 Core Specification.
//!
//! The crate offers three layers:
//!
//! * [`Reader`]: a zero-copy pull parser that validates the encoding rules of
//!   Appendix A as it reads (container nesting, tag rules per container kind,
//!   unique structure tags, UTF-8 validity, reserved element types).
//! * [`Writer`]: an encoder that enforces the same rules on the sending side and
//!   picks the narrowest widths (which A.9 and A.11.1 leave to the sender).
//! * [`Element`] / [`Value`]: an owned tree, convenient for tests, for
//!   canonical ordering (A.2.4) and for small payloads.
//!
//! Requirement IDs (for example `CORE-A.5.2-001`) refer to rows of
//! `docs/requirements/requirements.csv`.

#![forbid(unsafe_code)]

mod error;
mod reader;
pub mod schema;
mod tag;
mod text;
mod tree;
mod writer;

pub use error::{Error, ErrorKind};
pub use reader::{Item, ItemValue, Reader};
pub use tag::{ProfileId, Tag};
pub use tree::{Element, Value};
pub use writer::{IntWidth, Writer};

/// The kind of a TLV container (A.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContainerKind {
    /// A collection of uniquely tagged, non-anonymous members (A.5.1).
    Structure,
    /// An ordered collection of anonymous members (A.5.2).
    Array,
    /// An ordered collection of members with any tags (A.5.3).
    List,
}

/// Element type field values (A.7.1), the lower five bits of the control octet.
pub(crate) mod element_type {
    pub const SIGNED_1: u8 = 0x00;
    pub const UNSIGNED_1: u8 = 0x04;
    pub const FALSE: u8 = 0x08;
    pub const TRUE: u8 = 0x09;
    pub const FLOAT_4: u8 = 0x0A;
    pub const FLOAT_8: u8 = 0x0B;
    pub const UTF8_1: u8 = 0x0C;
    pub const BYTES_1: u8 = 0x10;
    pub const NULL: u8 = 0x14;
    pub const STRUCTURE: u8 = 0x15;
    pub const ARRAY: u8 = 0x16;
    pub const LIST: u8 = 0x17;
    pub const END_OF_CONTAINER: u8 = 0x18;
}

/// Tag control field values (A.7.2), the upper three bits of the control octet.
pub(crate) mod tag_control {
    pub const ANONYMOUS: u8 = 0b000;
    pub const CONTEXT: u8 = 0b001;
    pub const COMMON_2: u8 = 0b010;
    pub const COMMON_4: u8 = 0b011;
    pub const IMPLICIT_2: u8 = 0b100;
    pub const IMPLICIT_4: u8 = 0b101;
    pub const FULLY_QUALIFIED_6: u8 = 0b110;
    pub const FULLY_QUALIFIED_8: u8 = 0b111;
}
