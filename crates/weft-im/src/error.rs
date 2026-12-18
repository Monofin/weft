use core::fmt;

/// Why an Interaction Model payload could not be decoded.
///
/// Every decode failure of an incoming action is "invalid action
/// information" in the sense of 8.2.5.3 step 2, which answers with an
/// INVALID_ACTION Status Response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// The payload is not valid TLV (Appendix A).
    Tlv(weft_tlv::Error),
    /// A mandatory field is absent.
    Missing(&'static str),
    /// A field has the wrong TLV type.
    WrongType(&'static str),
    /// An integer field does not fit its declared width.
    OutOfRange(&'static str),
    /// A field appears twice in a TLV list.
    Duplicate(&'static str),
    /// The fields are individually valid but break a rule of chapter 10.
    Invalid(&'static str),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tlv(e) => write!(f, "TLV: {e}"),
            Self::Missing(n) => write!(f, "missing field {n}"),
            Self::WrongType(n) => write!(f, "wrong type for {n}"),
            Self::OutOfRange(n) => write!(f, "{n} out of range"),
            Self::Duplicate(n) => write!(f, "duplicate {n}"),
            Self::Invalid(n) => write!(f, "invalid: {n}"),
        }
    }
}

impl std::error::Error for DecodeError {}

impl From<weft_tlv::Error> for DecodeError {
    fn from(e: weft_tlv::Error) -> Self {
        Self::Tlv(e)
    }
}
