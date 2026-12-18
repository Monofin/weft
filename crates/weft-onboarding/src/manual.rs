//! The Manual Pairing Code (5.1.4).

use core::fmt;

use crate::payload::{CommissioningFlow, Payload};
use crate::{Error, Passcode, check_digit, verhoeff_valid};

/// What a Manual Pairing Code says about the commissioning flow
/// (5.1.4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManualFlow {
    /// The 11-digit form: a commissioner assumes the standard flow.
    Standard,
    /// The 21-digit form: user-intent or custom flow, which the
    /// commissioner looks up by Vendor ID and Product ID.
    UserIntentOrCustom,
}

/// A Manual Pairing Code (Table 62).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManualCode {
    /// The upper 4 bits of the discriminator.
    pub short_discriminator: u8,
    /// The setup passcode.
    pub passcode: Passcode,
    /// Vendor ID and Product ID, present for the user-intent and custom
    /// flows.
    pub vendor_product: Option<(u16, u16)>,
}

impl ManualCode {
    /// The code for a payload: Vendor ID and Product ID are included
    /// exactly when the flow is not the standard one (5.1.4.1).
    pub fn from_payload(p: &Payload) -> Self {
        Self {
            short_discriminator: p.discriminator.short(),
            passcode: p.passcode.clone(),
            vendor_product: (p.flow != CommissioningFlow::Standard)
                .then_some((p.vendor_id, p.product_id)),
        }
    }

    /// The flow the code's form implies.
    pub fn flow(&self) -> ManualFlow {
        match self.vendor_product {
            None => ManualFlow::Standard,
            Some(_) => ManualFlow::UserIntentOrCustom,
        }
    }

    /// The 11 or 21 digits, check digit last (Tables 63 and 64).
    pub fn encode(&self) -> String {
        let d = u32::from(self.short_discriminator & 0x0F);
        let pc = self.passcode.value();
        let vp = u32::from(self.vendor_product.is_some());
        let mut s = format!(
            "{}{:05}{:04}",
            (vp << 2) | (d >> 2),
            ((d & 0x3) << 14) | (pc & 0x3FFF),
            pc >> 14
        );
        if let Some((v, p)) = self.vendor_product {
            s.push_str(&format!("{v:05}{p:05}"));
        }
        let c = check_digit(&s).expect("digits");
        s.push(c);
        s
    }

    /// Parses a code, ignoring dashes and white space added for
    /// readability (5.1.4.2).
    pub fn parse(s: &str) -> Result<Self, Error> {
        let mut digits = String::with_capacity(21);
        for c in s.chars() {
            if c.is_ascii_digit() {
                digits.push(c);
            } else if !(c.is_whitespace() || c == '-') {
                return Err(Error::Digits);
            }
        }
        let first = digits.as_bytes().first().ok_or(Error::Digits)? - b'0';
        if first > 7 {
            // 8 and 9 would mean a later version.
            return Err(Error::Version);
        }
        let long = first & 0x4 != 0;
        if digits.len() != if long { 21 } else { 11 } {
            return Err(Error::Digits);
        }
        if !verhoeff_valid(&digits) {
            return Err(Error::CheckDigit);
        }
        let n = |a: usize, b: usize| digits[a..b].parse::<u32>().map_err(|_| Error::Digits);
        let chunk2 = n(1, 6)?;
        let chunk3 = n(6, 10)?;
        if chunk2 > 0xFFFF || chunk3 > 0x1FFF {
            return Err(Error::Digits);
        }
        let short_discriminator = (((first & 0x3) << 2) as u32 | (chunk2 >> 14)) as u8;
        let passcode = Passcode::new((chunk3 << 14) | (chunk2 & 0x3FFF))?;
        let vendor_product = if long {
            let v = n(10, 15)?;
            let p = n(15, 20)?;
            if v > 0xFFFF || p > 0xFFFF {
                return Err(Error::Digits);
            }
            Some((v as u16, p as u16))
        } else {
            None
        };
        Ok(Self {
            short_discriminator,
            passcode,
            vendor_product,
        })
    }
}

impl fmt::Display for ManualCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}
