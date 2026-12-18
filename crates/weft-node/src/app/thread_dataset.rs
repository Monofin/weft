//! Thread Operational Datasets as the network infrastructure clusters
//! carry them (App 10.3, 10.4): the raw MeshCoP TLVs of the Thread
//! specification. The node reads the few sub-TLVs it shows in attributes
//! and checks the framing and the lengths of the sub-TLVs it knows; it
//! keeps the bytes as given, unknown sub-TLVs included.

/// The longest dataset a command carries (App 10.3.6.3, 10.4.6.1).
pub const MAX_LEN: usize = 254;

/// MeshCoP sub-TLV types this module knows.
pub mod tlv {
    #![allow(missing_docs)]
    pub const CHANNEL: u8 = 0;
    pub const PAN_ID: u8 = 1;
    pub const EXTENDED_PAN_ID: u8 = 2;
    pub const NETWORK_NAME: u8 = 3;
    pub const PSKC: u8 = 4;
    pub const NETWORK_KEY: u8 = 5;
    pub const MESH_LOCAL_PREFIX: u8 = 7;
    pub const SECURITY_POLICY: u8 = 12;
    pub const ACTIVE_TIMESTAMP: u8 = 14;
    pub const PENDING_TIMESTAMP: u8 = 51;
    pub const DELAY_TIMER: u8 = 52;
    pub const CHANNEL_MASK: u8 = 53;
}

/// The sub-TLVs a complete active dataset has, as the Thread Network
/// Directory requires of AddNetwork (App 10.4.6.1.1).
pub const COMPLETE: [u8; 10] = [
    tlv::ACTIVE_TIMESTAMP,
    tlv::CHANNEL,
    tlv::CHANNEL_MASK,
    tlv::EXTENDED_PAN_ID,
    tlv::NETWORK_KEY,
    tlv::MESH_LOCAL_PREFIX,
    tlv::NETWORK_NAME,
    tlv::PAN_ID,
    tlv::PSKC,
    tlv::SECURITY_POLICY,
];

/// A dataset whose framing and known sub-TLVs are sound.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dataset {
    raw: Vec<u8>,
    /// Each sub-TLV: type, offset of its value in `raw`, length.
    items: Vec<(u8, usize, usize)>,
}

/// Whether a known sub-TLV has a length it may have.
fn length_ok(ty: u8, value: &[u8]) -> bool {
    let n = value.len();
    match ty {
        tlv::CHANNEL => n == 3,
        tlv::PAN_ID => n == 2,
        tlv::EXTENDED_PAN_ID | tlv::MESH_LOCAL_PREFIX => n == 8,
        // The Directory's struct needs a name of 1 to 16 bytes, in UTF-8.
        tlv::NETWORK_NAME => (1..=16).contains(&n) && std::str::from_utf8(value).is_ok(),
        tlv::PSKC => (1..=16).contains(&n),
        tlv::NETWORK_KEY => n == 16,
        tlv::SECURITY_POLICY => n >= 3,
        tlv::ACTIVE_TIMESTAMP | tlv::PENDING_TIMESTAMP => n == 8,
        tlv::DELAY_TIMER => n == 4,
        tlv::CHANNEL_MASK => mask_ok(value),
        _ => true,
    }
}

/// A Channel Mask: one or more entries of page, mask length, mask.
fn mask_ok(mut v: &[u8]) -> bool {
    if v.is_empty() {
        return false;
    }
    while !v.is_empty() {
        let [_, len, rest @ ..] = v else {
            return false;
        };
        let len = usize::from(*len);
        if rest.len() < len {
            return false;
        }
        v = &rest[len..];
    }
    true
}

impl Dataset {
    /// Reads a dataset; `None` when the framing is broken, a known
    /// sub-TLV has a wrong length or comes twice, or it is longer than a
    /// command may carry.
    pub fn parse(raw: &[u8]) -> Option<Self> {
        if raw.len() > MAX_LEN {
            return None;
        }
        let mut items: Vec<(u8, usize, usize)> = Vec::new();
        let mut i = 0;
        while i < raw.len() {
            let ty = raw[i];
            let mut len = usize::from(*raw.get(i + 1)?);
            let mut at = i + 2;
            // A length of 0xFF announces a two-byte length that follows.
            if len == 0xFF {
                let hi = *raw.get(at)?;
                let lo = *raw.get(at + 1)?;
                len = usize::from(u16::from_be_bytes([hi, lo]));
                at += 2;
            }
            let value = raw.get(at..at + len)?;
            if !length_ok(ty, value) || items.iter().any(|(t, ..)| *t == ty) {
                return None;
            }
            items.push((ty, at, len));
            i = at + len;
        }
        Some(Self {
            raw: raw.to_vec(),
            items,
        })
    }

    /// The dataset as given.
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// The value of a sub-TLV.
    pub fn get(&self, ty: u8) -> Option<&[u8]> {
        self.items
            .iter()
            .find(|(t, ..)| *t == ty)
            .map(|(_, at, len)| &self.raw[*at..*at + *len])
    }

    /// Whether every one of `types` is present.
    pub fn has_all(&self, types: &[u8]) -> bool {
        types.iter().all(|t| self.get(*t).is_some())
    }

    fn u64_of(&self, ty: u8) -> Option<u64> {
        self.get(ty)
            .and_then(|v| <[u8; 8]>::try_from(v).ok())
            .map(u64::from_be_bytes)
    }

    /// The Active Timestamp, as the 64-bit number the clusters show.
    pub fn active_timestamp(&self) -> Option<u64> {
        self.u64_of(tlv::ACTIVE_TIMESTAMP)
    }

    /// The Pending Timestamp.
    pub fn pending_timestamp(&self) -> Option<u64> {
        self.u64_of(tlv::PENDING_TIMESTAMP)
    }

    /// The Extended PAN ID.
    pub fn extended_pan_id(&self) -> Option<[u8; 8]> {
        self.get(tlv::EXTENDED_PAN_ID)
            .and_then(|v| <[u8; 8]>::try_from(v).ok())
    }

    /// The Network Name.
    pub fn network_name(&self) -> Option<&str> {
        self.get(tlv::NETWORK_NAME)
            .and_then(|v| std::str::from_utf8(v).ok())
    }

    /// The channel number (without its page).
    pub fn channel(&self) -> Option<u16> {
        self.get(tlv::CHANNEL)
            .map(|v| u16::from_be_bytes([v[1], v[2]]))
    }

    /// A complete active dataset (see [`COMPLETE`]).
    pub fn complete(&self) -> bool {
        self.has_all(&COMPLETE)
    }

    /// A pending dataset: one with a Pending Timestamp and a Delay Timer.
    pub fn pending(&self) -> bool {
        self.has_all(&[tlv::PENDING_TIMESTAMP, tlv::DELAY_TIMER])
    }
}

/// A dataset from its parts, for applications and tests: each sub-TLV
/// in order, with one-byte lengths.
pub fn encode(items: &[(u8, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (ty, v) in items {
        out.push(*ty);
        out.push(u8::try_from(v.len()).unwrap_or(0xFE));
        out.extend_from_slice(v);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full(xpan: [u8; 8], ts: u64) -> Vec<u8> {
        encode(&[
            (tlv::ACTIVE_TIMESTAMP, &ts.to_be_bytes()),
            (tlv::CHANNEL, &[0, 0, 15]),
            (tlv::CHANNEL_MASK, &[0, 4, 0x07, 0xFF, 0xF8, 0x00]),
            (tlv::EXTENDED_PAN_ID, &xpan),
            (tlv::NETWORK_KEY, &[0x11; 16]),
            (tlv::MESH_LOCAL_PREFIX, &[0xFD, 0, 0, 0, 0, 0, 0, 0]),
            (tlv::NETWORK_NAME, b"Home"),
            (tlv::PAN_ID, &[0x12, 0x34]),
            (tlv::PSKC, &[0x22; 16]),
            (tlv::SECURITY_POLICY, &[0x02, 0xA0, 0xF7, 0xF8]),
        ])
    }

    // req: APP-10.4.6.1.1-001, APP-10.4.6.1.1-002, APP-10.4.6.1.2-002
    #[test]
    fn complete_dataset_reads() {
        let mut raw = full([1, 2, 3, 4, 5, 6, 7, 8], 0x10000);
        // An unknown sub-TLV, with an extended length, is kept.
        raw.extend_from_slice(&[0x80, 0xFF, 0x00, 0x02, 0xAA, 0xBB]);
        let d = Dataset::parse(&raw).unwrap();
        assert!(d.complete());
        assert_eq!(d.active_timestamp(), Some(0x10000));
        assert_eq!(d.extended_pan_id(), Some([1, 2, 3, 4, 5, 6, 7, 8]));
        assert_eq!(d.network_name(), Some("Home"));
        assert_eq!(d.channel(), Some(15));
        assert_eq!(d.raw(), &raw[..]);
    }

    // req: APP-10.4.6.1.2-001
    #[test]
    fn broken_datasets_are_refused() {
        let raw = full([1; 8], 1);
        // Cut short.
        assert!(Dataset::parse(&raw[..raw.len() - 1]).is_none());
        // A known sub-TLV with the wrong length.
        assert!(Dataset::parse(&encode(&[(tlv::PAN_ID, &[1])])).is_none());
        // Twice the same sub-TLV.
        let twice = encode(&[(tlv::PAN_ID, &[1, 2]), (tlv::PAN_ID, &[1, 2])]);
        assert!(Dataset::parse(&twice).is_none());
        // A broken channel mask.
        assert!(Dataset::parse(&encode(&[(tlv::CHANNEL_MASK, &[0, 4, 1])])).is_none());
        // Too long for a command.
        assert!(Dataset::parse(&[0x80; 256]).is_none());
        // Sound, but not complete.
        let d = Dataset::parse(&encode(&[(tlv::PAN_ID, &[1, 2])])).unwrap();
        assert!(!d.complete());
    }
}
