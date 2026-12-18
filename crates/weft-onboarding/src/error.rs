use core::fmt;

/// Why an onboarding payload or one of its elements was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The QR code string does not start with `MT:`.
    Prefix,
    /// A character outside the Base-38 alphabet, a chunk whose value does
    /// not fit its byte count, or a length no chunking produces.
    Base38,
    /// The packed data is shorter than the Packed Binary Data Structure.
    Length,
    /// A version this implementation does not know (only 0 is defined).
    Version,
    /// The reserved Custom Flow value 3.
    Flow,
    /// A discriminator wider than 12 bits.
    Discriminator,
    /// A passcode out of range or one of the invalid passcodes (5.1.7.1).
    Passcode,
    /// The TLV section breaks 5.1.5 or Appendix A.
    Tlv(String),
    /// A Manual Pairing Code with the wrong number of digits or a
    /// character other than a digit, dash or space.
    Digits,
    /// The Verhoeff check digit of a Manual Pairing Code does not match.
    CheckDigit,
    /// A QR code string for one product longer than 255 characters, or an
    /// NFC URI too long for a short NDEF record.
    TooLong,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Prefix => f.write_str("QR code string does not start with MT:"),
            Self::Base38 => f.write_str("invalid Base-38 content"),
            Self::Length => f.write_str("packed payload too short"),
            Self::Version => f.write_str("unsupported payload version"),
            Self::Flow => f.write_str("reserved commissioning flow value"),
            Self::Discriminator => f.write_str("discriminator exceeds 12 bits"),
            Self::Passcode => f.write_str("invalid passcode"),
            Self::Tlv(m) => write!(f, "invalid TLV section: {m}"),
            Self::Digits => f.write_str("malformed Manual Pairing Code"),
            Self::CheckDigit => f.write_str("Manual Pairing Code check digit mismatch"),
            Self::TooLong => f.write_str("payload too long"),
        }
    }
}

impl std::error::Error for Error {}
