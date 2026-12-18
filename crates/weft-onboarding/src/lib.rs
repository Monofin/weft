//! The Matter Onboarding Payload (Core Specification 5.1).
//!
//! [`Payload`] holds the onboarding elements (5.1.1). It encodes to and
//! from the QR code string `MT:<base-38>` (5.1.3), including concatenated
//! payloads (5.1.6), and to the NFC NDEF URI record (5.1.8). [`ManualCode`]
//! is the 11 or 21 digit Manual Pairing Code (5.1.4). [`Passcode`] and
//! [`Discriminator`] enforce their ranges and provide generation that
//! follows 5.1.7 and 5.1.1.5. [`qr::render`] draws the QR code symbol
//! (5.1.3.2).

pub mod base38;
mod error;
mod manual;
pub mod nfc;
mod passcode;
mod payload;
pub mod qr;
mod tlv;
mod verhoeff;

pub use error::Error;
pub use manual::{ManualCode, ManualFlow};
pub use passcode::{Discriminator, Passcode};
pub use payload::{
    Capabilities, CommissioningFlow, Payload, QR_MAX_CHARS, QR_PREFIX, concat_qr, parse_qr,
};
pub use tlv::{Extensions, SerialNumber};
pub use verhoeff::{check_digit, verhoeff_valid};
