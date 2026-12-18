//! The Onboarding Payload and its QR code string (5.1.1, 5.1.3, 5.1.6).

use crate::tlv::Extensions;
use crate::{Discriminator, Error, Passcode, base38};

/// The prefix of a QR code string (5.1.3.1).
pub const QR_PREFIX: &str = "MT:";
/// The most characters the QR code string of one product may have
/// (5.1.3.2).
pub const QR_MAX_CHARS: usize = 255;
/// The separator between concatenated payloads (5.1.6).
const CONCAT: char = '*';
/// Bytes in the Packed Binary Data Structure before any TLV data: 84 bits
/// plus 4 bits of padding.
const PACKED_BYTES: usize = 11;

/// The Device Commissioning Flow (5.1.1.3, Table 59).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommissioningFlow {
    /// 0: no steps beyond powering the device.
    Standard,
    /// 1: a user action puts the device into commissioning mode.
    UserIntent,
    /// 2: a vendor-specified interaction is needed first (5.7.3).
    Custom,
}

impl CommissioningFlow {
    fn bits(self) -> u64 {
        match self {
            Self::Standard => 0,
            Self::UserIntent => 1,
            Self::Custom => 2,
        }
    }
}

/// The Discovery Capabilities Bitmask (Table 60).
///
/// Bits 0, 6 and 7 are reserved and always 0. Bit 5 (Thread
/// Commissioning Protocol) is provisional and treated as reserved, as the
/// NOTE under Table 60 recommends, so it is neither set nor reported.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Capabilities(u8);

impl Capabilities {
    /// Bit 1: BLE for discovery when not commissioned.
    pub const BLE: Self = Self(1 << 1);
    /// Bit 2: already on the IP network.
    pub const ON_NETWORK: Self = Self(1 << 2);
    /// Bit 3: Wi-Fi PAF, discovery by an uncommissioned device.
    pub const WIFI_PAF: Self = Self(1 << 3);
    /// Bit 4: NFC Transport Layer for commissioning when not commissioned.
    pub const NFC: Self = Self(1 << 4);
    /// The bits with a certifiable meaning.
    const KNOWN: u8 = 0b0001_1110;

    /// The bitmask from raw bits; reserved and provisional bits are
    /// dropped.
    pub fn from_bits(bits: u8) -> Self {
        Self(bits & Self::KNOWN)
    }

    /// The raw bitmask.
    pub fn bits(self) -> u8 {
        self.0
    }

    /// Whether every bit of `other` is set.
    pub fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl core::ops::BitOr for Capabilities {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

/// The Onboarding Payload (5.1.1). The version is always 0.
#[derive(Clone, Debug, PartialEq)]
pub struct Payload {
    /// Vendor ID.
    pub vendor_id: u16,
    /// Product ID.
    pub product_id: u16,
    /// Custom Flow.
    pub flow: CommissioningFlow,
    /// Discovery Capabilities Bitmask.
    pub capabilities: Capabilities,
    /// The 12-bit discriminator.
    pub discriminator: Discriminator,
    /// The setup passcode.
    pub passcode: Passcode,
    /// The optional TLV section.
    pub extensions: Extensions,
}

/// Writes fields least significant bit first.
struct BitWriter {
    bits: Vec<u8>,
    pos: usize,
}

impl BitWriter {
    fn put(&mut self, value: u64, width: usize) {
        for i in 0..width {
            if self.pos.is_multiple_of(8) {
                self.bits.push(0);
            }
            if value >> i & 1 == 1 {
                *self.bits.last_mut().expect("pushed") |= 1 << (self.pos % 8);
            }
            self.pos += 1;
        }
    }
}

fn get(data: &[u8], pos: &mut usize, width: usize) -> u64 {
    let mut v = 0;
    for i in 0..width {
        let p = *pos + i;
        v |= u64::from(data[p / 8] >> (p % 8) & 1) << i;
    }
    *pos += width;
    v
}

impl Payload {
    /// The Packed Binary Data Structure (Table 59), padded with zero bits to
    /// a byte boundary, with any TLV data after it.
    pub fn pack(&self) -> Result<Vec<u8>, Error> {
        let mut w = BitWriter {
            bits: Vec::new(),
            pos: 0,
        };
        w.put(0, 3);
        w.put(self.vendor_id.into(), 16);
        w.put(self.product_id.into(), 16);
        w.put(self.flow.bits(), 2);
        w.put(self.capabilities.bits().into(), 8);
        w.put(self.discriminator.value().into(), 12);
        w.put(self.passcode.value().into(), 27);
        w.put(0, 4);
        debug_assert_eq!(w.bits.len(), PACKED_BYTES);
        let mut out = w.bits;
        out.extend(self.extensions.encode()?);
        Ok(out)
    }

    /// Reads a Packed Binary Data Structure and its TLV data.
    pub fn unpack(data: &[u8]) -> Result<Self, Error> {
        if data.len() < PACKED_BYTES {
            return Err(Error::Length);
        }
        let mut p = 0;
        if get(data, &mut p, 3) != 0 {
            return Err(Error::Version);
        }
        let vendor_id = get(data, &mut p, 16) as u16;
        let product_id = get(data, &mut p, 16) as u16;
        let flow = match get(data, &mut p, 2) {
            0 => CommissioningFlow::Standard,
            1 => CommissioningFlow::UserIntent,
            2 => CommissioningFlow::Custom,
            _ => return Err(Error::Flow),
        };
        let capabilities = Capabilities::from_bits(get(data, &mut p, 8) as u8);
        let discriminator = Discriminator::new(get(data, &mut p, 12) as u16)?;
        let passcode = Passcode::new(get(data, &mut p, 27) as u32)?;
        let extensions = Extensions::decode(&data[PACKED_BYTES..])?;
        Ok(Self {
            vendor_id,
            product_id,
            flow,
            capabilities,
            discriminator,
            passcode,
            extensions,
        })
    }

    /// The Base-38 content of this payload, without the prefix.
    pub fn base38(&self) -> Result<String, Error> {
        Ok(base38::encode(&self.pack()?))
    }

    /// The QR code string `MT:<base-38-content>` (5.1.3.1). Fails if it
    /// would exceed 255 characters (5.1.3.2).
    pub fn to_qr_string(&self) -> Result<String, Error> {
        let s = format!("{QR_PREFIX}{}", self.base38()?);
        if s.len() > QR_MAX_CHARS {
            return Err(Error::TooLong);
        }
        Ok(s)
    }
}

/// Parses a QR code string. A string with `*` separators holds several
/// concatenated payloads (5.1.6); they are returned in their order.
pub fn parse_qr(s: &str) -> Result<Vec<Payload>, Error> {
    let body = s.strip_prefix(QR_PREFIX).ok_or(Error::Prefix)?;
    body.split(CONCAT)
        .map(|part| Payload::unpack(&base38::decode(part)?))
        .collect()
}

/// Concatenates payloads into one QR code string (5.1.6). Each product's
/// own part stays within the 255-character limit; the whole may exceed it.
pub fn concat_qr(payloads: &[Payload]) -> Result<String, Error> {
    let mut parts = Vec::with_capacity(payloads.len());
    for p in payloads {
        let b = p.base38()?;
        if QR_PREFIX.len() + b.len() > QR_MAX_CHARS {
            return Err(Error::TooLong);
        }
        parts.push(b);
    }
    Ok(format!("{QR_PREFIX}{}", parts.join("*")))
}
