//! The optional TLV section of the onboarding payload (5.1.5).

use weft_crypto::PbkdfParams;
use weft_tlv::{Element, Tag, Value};

use crate::Error;

/// kTag_SerialNumber.
const TAG_SERIAL_NUMBER: u8 = 0x00;
/// PBKDFIterations.
const TAG_PBKDF_ITERATIONS: u8 = 0x01;
/// PBKDFSalt.
const TAG_PBKDF_SALT: u8 = 0x02;
/// kTag_NumberOfDevices.
const TAG_NUMBER_OF_DEVICES: u8 = 0x03;
/// kTag_CommissioningTimeout.
const TAG_COMMISSIONING_TIMEOUT: u8 = 0x04;
/// The first manufacturer-specific tag; below it are Matter-common tags.
const FIRST_VENDOR_TAG: u8 = 0x80;

/// The device serial number element: a UTF-8 string of 1 to 32 bytes or
/// an unsigned integer (Table 65).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SerialNumber {
    /// A string serial number.
    Text(String),
    /// A numeric serial number.
    Number(u64),
}

/// The TLV section (5.1.5): the Matter-common elements of Table 65 and
/// any manufacturer-specific elements.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Extensions {
    /// kTag_SerialNumber.
    pub serial_number: Option<SerialNumber>,
    /// PBKDFIterations and PBKDFSalt, which appear together or not at all.
    pub pbkdf: Option<PbkdfParams>,
    /// kTag_NumberOfDevices: 1 to 255.
    pub number_of_devices: Option<u8>,
    /// kTag_CommissioningTimeout, in seconds.
    pub commissioning_timeout: Option<u32>,
    /// Manufacturer-specific elements, each with a context tag from 0x80
    /// to 0xFF (5.1.5.1).
    pub vendor: Vec<Element>,
}

fn bad(m: &str) -> Error {
    Error::Tlv(m.into())
}

impl Extensions {
    /// Whether there is nothing to encode.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Encodes the section as an anonymous structure (5.1.5), Matter-common
    /// elements first, or nothing when empty.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.is_empty() {
            return Ok(Vec::new());
        }
        let mut m = Vec::new();
        match &self.serial_number {
            Some(SerialNumber::Text(s)) => {
                if !(1..=32).contains(&s.len()) {
                    return Err(bad("serial number must be 1 to 32 bytes"));
                }
                m.push(ctx(TAG_SERIAL_NUMBER, Value::Utf8(s.clone())));
            }
            Some(SerialNumber::Number(n)) => {
                m.push(ctx(TAG_SERIAL_NUMBER, Value::Unsigned(*n)));
            }
            None => {}
        }
        if let Some(p) = &self.pbkdf {
            p.validate()
                .map_err(|_| bad("PBKDF parameters out of range"))?;
            m.push(ctx(
                TAG_PBKDF_ITERATIONS,
                Value::Unsigned(p.iterations.into()),
            ));
            m.push(ctx(TAG_PBKDF_SALT, Value::Bytes(p.salt.clone())));
        }
        if let Some(n) = self.number_of_devices {
            if n == 0 {
                return Err(bad("number of devices must be 1 to 255"));
            }
            m.push(ctx(TAG_NUMBER_OF_DEVICES, Value::Unsigned(n.into())));
        }
        if let Some(t) = self.commissioning_timeout {
            m.push(ctx(TAG_COMMISSIONING_TIMEOUT, Value::Unsigned(t.into())));
        }
        for e in &self.vendor {
            match e.tag {
                Tag::Context(t) if t >= FIRST_VENDOR_TAG => m.push(e.clone()),
                _ => return Err(bad("manufacturer elements use context tags 0x80 to 0xFF")),
            }
        }
        Element::anonymous(Value::Structure(m))
            .encode()
            .map_err(|e| Error::Tlv(e.to_string()))
    }

    /// Decodes a section: one anonymous structure holding only
    /// context-tagged elements, read under Appendix A. Matter-common tags
    /// this version does not define (0x05 to 0x7F) are skipped.
    pub fn decode(data: &[u8]) -> Result<Self, Error> {
        if data.is_empty() {
            return Ok(Self::default());
        }
        let root = Element::decode(data).map_err(|e| Error::Tlv(e.to_string()))?;
        let Element {
            tag: Tag::Anonymous,
            value: Value::Structure(members),
        } = root
        else {
            return Err(bad("the section must be an anonymous structure"));
        };
        let mut x = Self::default();
        let (mut iterations, mut salt) = (None, None);
        for e in members {
            let Tag::Context(t) = e.tag else {
                return Err(bad("elements must have context tags"));
            };
            match (t, &e.value) {
                (TAG_SERIAL_NUMBER, Value::Utf8(s)) if (1..=32).contains(&s.len()) => {
                    x.serial_number = Some(SerialNumber::Text(s.clone()))
                }
                (TAG_SERIAL_NUMBER, Value::Unsigned(n)) => {
                    x.serial_number = Some(SerialNumber::Number(*n))
                }
                (TAG_PBKDF_ITERATIONS, Value::Unsigned(n)) => {
                    iterations = Some(u32::try_from(*n).map_err(|_| bad("PBKDF iterations"))?)
                }
                (TAG_PBKDF_SALT, Value::Bytes(b)) => salt = Some(b.clone()),
                (TAG_NUMBER_OF_DEVICES, Value::Unsigned(n)) if (1..=255).contains(n) => {
                    x.number_of_devices = Some(*n as u8)
                }
                (TAG_COMMISSIONING_TIMEOUT, Value::Unsigned(n)) => {
                    x.commissioning_timeout =
                        Some(u32::try_from(*n).map_err(|_| bad("commissioning timeout"))?)
                }
                (
                    TAG_SERIAL_NUMBER
                    | TAG_PBKDF_ITERATIONS
                    | TAG_PBKDF_SALT
                    | TAG_NUMBER_OF_DEVICES
                    | TAG_COMMISSIONING_TIMEOUT,
                    _,
                ) => {
                    return Err(Error::Tlv(format!(
                        "element 0x{t:02X} has the wrong type or range"
                    )));
                }
                (t, _) if t >= FIRST_VENDOR_TAG => x.vendor.push(e),
                _ => {}
            }
        }
        x.pbkdf = match (iterations, salt) {
            (Some(iterations), Some(salt)) => {
                let p = PbkdfParams { iterations, salt };
                p.validate()
                    .map_err(|_| bad("PBKDF parameters out of range"))?;
                Some(p)
            }
            (None, None) => None,
            _ => return Err(bad("PBKDF iterations and salt appear together")),
        };
        Ok(x)
    }
}

fn ctx(t: u8, v: Value) -> Element {
    Element::new(Tag::Context(t), v)
}
