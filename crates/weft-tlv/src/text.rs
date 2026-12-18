//! The TLV text representation of Appendix C, used for logs and test output.

use core::fmt;

use crate::tag::Tag;
use crate::tree::{Element, Value};

impl fmt::Display for Tag {
    /// C.2.2 to C.2.4. A context tag is its number; a profile-specific tag is
    /// fully qualified, `0xVVVV::0xPPPP:0xTT` (CORE-C.2.3-001), with common
    /// profile tags under Vendor ID and profile 0. An implicit profile tag
    /// has no Vendor ID or profile in the encoding and Appendix C gives no
    /// form for it, so it prints as `implicit:0xTT`. Anonymous prints nothing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Tag::Anonymous => Ok(()),
            Tag::Context(n) => write!(f, "{n}"),
            Tag::CommonProfile(n) => write!(f, "0x0000::0x0000:{n:#04x}"),
            Tag::ImplicitProfile(n) => write!(f, "implicit:{n:#04x}"),
            Tag::FullyQualified {
                vendor_id,
                profile,
                tag,
            } => {
                write!(f, "{vendor_id:#06x}::{profile:#06x}:{tag:#04x}")
            }
        }
    }
}

impl fmt::Display for Value {
    /// C.2.5 to C.2.8, on one line.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Signed(v) => write!(f, "{v}"),
            Value::Unsigned(v) => write!(f, "{v}U"),
            Value::Bool(v) => write!(f, "{v}"),
            Value::F32(v) => write!(f, "{v:?}"),
            Value::F64(v) => write!(f, "{v:?}"),
            Value::Utf8(s) => write!(f, "{s:?}"),
            Value::Bytes(b) => {
                for (i, x) in b.iter().enumerate() {
                    if i > 0 {
                        f.write_str(" ")?;
                    }
                    write!(f, "{x:02x}")?;
                }
                Ok(())
            }
            Value::Null => f.write_str("null"),
            // CORE-C.2.6-001: braces for structure scope, members separated by commas.
            Value::Structure(m) => members(f, "{", "}", m),
            // CORE-C.2.7-001, CORE-C.2.7-002: square brackets, values alone.
            Value::Array(m) => members(f, "[", "]", m),
            // CORE-C.2.8-001, CORE-C.2.8-002: double square brackets, tags stated.
            Value::List(m) => members(f, "[[", "]]", m),
        }
    }
}

fn members(f: &mut fmt::Formatter<'_>, open: &str, close: &str, m: &[Element]) -> fmt::Result {
    f.write_str(open)?;
    for (i, e) in m.iter().enumerate() {
        f.write_str(if i == 0 { " " } else { ", " })?;
        write!(f, "{e}")?;
    }
    if !m.is_empty() {
        f.write_str(" ")?;
    }
    f.write_str(close)
}

impl fmt::Display for Element {
    /// `tag = value` (C.2.1); an anonymous element shows the value alone
    /// (CORE-C.2.4-001). C.2.8 asks for tags to be stated in lists, but an
    /// anonymous list member has no tag to state, so it too shows its value
    /// alone; see the development notes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.tag {
            Tag::Anonymous => write!(f, "{}", self.value),
            t => write!(f, "{t} = {}", self.value),
        }
    }
}
