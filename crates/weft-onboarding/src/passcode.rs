use core::fmt;

use weft_crypto::Drbg;
use weft_crypto::spake2p::passcode_valid;

use crate::Error;

/// The setup Passcode (5.1.1.6): a 27-bit value from 00000001 to 99999998
/// that is not one of the invalid passcodes of 5.1.7.1.
///
/// `Debug` does not show the value, so a passcode does not end up in logs.
#[derive(Clone, PartialEq, Eq)]
pub struct Passcode(u32);

impl Passcode {
    /// Checks the range of 5.1.1.6 and the list of 5.1.7.1.
    pub fn new(value: u32) -> Result<Self, Error> {
        if passcode_valid(value) {
            Ok(Self(value))
        } else {
            Err(Error::Passcode)
        }
    }

    /// Generates a passcode as 5.1.7 requires: 27 bits drawn from the
    /// cryptographically secure DRBG, redrawn whole while the value is out
    /// of range or invalid. Nothing about the device goes into it.
    pub fn generate(drbg: &mut Drbg) -> Self {
        loop {
            let mut b = [0u8; 4];
            drbg.generate(&mut b, &[]);
            let v = u32::from_le_bytes(b) & 0x07FF_FFFF;
            if let Ok(p) = Self::new(v) {
                return p;
            }
        }
    }

    /// The numeric value.
    pub fn value(&self) -> u32 {
        self.0
    }
}

impl fmt::Debug for Passcode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Passcode(..)")
    }
}

/// The 12-bit Discriminator (5.1.1.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Discriminator(u16);

impl Discriminator {
    /// The largest value: 12 bits.
    pub const MAX: u16 = 0x0FFF;

    /// Rejects values wider than 12 bits.
    pub fn new(value: u16) -> Result<Self, Error> {
        if value <= Self::MAX {
            Ok(Self(value))
        } else {
            Err(Error::Discriminator)
        }
    }

    /// A random discriminator, so devices do not share one value
    /// (5.1.1.5).
    pub fn random(drbg: &mut Drbg) -> Self {
        let mut b = [0u8; 2];
        drbg.generate(&mut b, &[]);
        Self(u16::from_le_bytes(b) & Self::MAX)
    }

    /// `count` discriminators in sequence from `first`, rolling over from
    /// 0xFFF to 0: what 5.1.1.5 recommends for devices sold together.
    pub fn sequence(first: Self, count: usize) -> impl Iterator<Item = Self> {
        (0..count).map(move |i| Self(((first.0 as usize + i) & Self::MAX as usize) as u16))
    }

    /// The full 12-bit value.
    pub fn value(self) -> u16 {
        self.0
    }

    /// The upper 4 bits, which the Manual Pairing Code carries.
    pub fn short(self) -> u8 {
        (self.0 >> 8) as u8
    }
}
