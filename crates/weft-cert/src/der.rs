//! Just enough ASN.1 DER (X.690) for X.509 certificates: a writer for the
//! forms Matter certificates convert to, and a reader for parsing.

/// Universal tags used here.
pub mod tag {
    /// BOOLEAN.
    pub const BOOLEAN: u8 = 0x01;
    /// INTEGER.
    pub const INTEGER: u8 = 0x02;
    /// BIT STRING.
    pub const BIT_STRING: u8 = 0x03;
    /// OCTET STRING.
    pub const OCTET_STRING: u8 = 0x04;
    /// NULL.
    pub const NULL: u8 = 0x05;
    /// OBJECT IDENTIFIER.
    pub const OID: u8 = 0x06;
    /// UTF8String.
    pub const UTF8_STRING: u8 = 0x0C;
    /// PrintableString.
    pub const PRINTABLE_STRING: u8 = 0x13;
    /// IA5String.
    pub const IA5_STRING: u8 = 0x16;
    /// UTCTime.
    pub const UTC_TIME: u8 = 0x17;
    /// GeneralizedTime.
    pub const GENERALIZED_TIME: u8 = 0x18;
    /// SEQUENCE (constructed).
    pub const SEQUENCE: u8 = 0x30;
    /// SET (constructed).
    pub const SET: u8 = 0x31;
    /// `[n]` context-specific, constructed.
    pub const fn context_constructed(n: u8) -> u8 {
        0xA0 | n
    }
    /// `[n]` context-specific, primitive.
    pub const fn context_primitive(n: u8) -> u8 {
        0x80 | n
    }
}

/// Appends one DER element: identifier, definite length, contents.
pub fn element(out: &mut Vec<u8>, tag: u8, contents: &[u8]) {
    out.push(tag);
    let n = contents.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let bytes = (n as u64).to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (8 - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(contents);
}

/// A DER element as a new vector.
pub fn wrap(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(contents.len() + 4);
    element(&mut v, tag, contents);
    v
}

/// The contents of a non-negative INTEGER whose big-endian magnitude is
/// `magnitude`: leading zero octets dropped, one put back if the top bit
/// is set.
pub fn unsigned_integer_contents(magnitude: &[u8]) -> Vec<u8> {
    let skip = magnitude.iter().take_while(|b| **b == 0).count();
    let m = &magnitude[skip..];
    let mut v = Vec::with_capacity(m.len() + 1);
    if m.is_empty() || m[0] & 0x80 != 0 {
        v.push(0);
    }
    v.extend_from_slice(m);
    v
}

/// Encodes an OBJECT IDENTIFIER's contents from its arcs.
pub fn oid_contents(arcs: &[u64]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut push = |mut v: u64| {
        let mut tmp = [0u8; 10];
        let mut i = tmp.len();
        loop {
            i -= 1;
            tmp[i] = (v & 0x7F) as u8;
            v >>= 7;
            if v == 0 {
                break;
            }
        }
        let n = tmp.len();
        for (k, b) in tmp[i..].iter().enumerate() {
            out.push(if i + k + 1 < n { b | 0x80 } else { *b });
        }
    };
    push(arcs[0] * 40 + arcs[1]);
    for a in &arcs[2..] {
        push(*a);
    }
    out
}

/// Why DER could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DerError;

/// One element read from DER.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tlv<'a> {
    /// The identifier octet (single-octet tags only).
    pub tag: u8,
    /// The contents.
    pub contents: &'a [u8],
    /// The whole element, identifier and length included.
    pub raw: &'a [u8],
}

/// Reads consecutive DER elements from a buffer.
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    /// A reader over `buf`.
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    /// Whether everything was read.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// The next element, which must exist. Only the definite, minimal
    /// length forms of DER are accepted.
    pub fn read(&mut self) -> Result<Tlv<'a>, DerError> {
        let b = self.buf;
        if b.len() < 2 || b[0] & 0x1F == 0x1F {
            return Err(DerError);
        }
        let (len, hdr): (usize, usize) = match b[1] {
            n if n < 0x80 => (n as usize, 2),
            0x81 => {
                let n = *b.get(2).ok_or(DerError)? as usize;
                if n < 0x80 {
                    return Err(DerError);
                }
                (n, 3)
            }
            0x82 => {
                let n = u16::from_be_bytes([*b.get(2).ok_or(DerError)?, *b.get(3).ok_or(DerError)?])
                    as usize;
                if n < 0x100 {
                    return Err(DerError);
                }
                (n, 4)
            }
            // Longer forms appear in large CRLs; certificates never need them.
            0x83 | 0x84 => {
                let k = usize::from(b[1] & 0x7F);
                let bytes = b.get(2..2 + k).ok_or(DerError)?;
                if bytes[0] == 0 {
                    return Err(DerError);
                }
                let n = bytes.iter().fold(0usize, |a, x| a << 8 | usize::from(*x));
                (n, 2 + k)
            }
            _ => return Err(DerError),
        };
        let end = hdr.checked_add(len).ok_or(DerError)?;
        if b.len() < end {
            return Err(DerError);
        }
        self.buf = &b[end..];
        Ok(Tlv {
            tag: b[0],
            contents: &b[hdr..end],
            raw: &b[..end],
        })
    }

    /// The next element, which must have `tag`.
    pub fn expect(&mut self, tag: u8) -> Result<Tlv<'a>, DerError> {
        let t = self.read()?;
        if t.tag == tag { Ok(t) } else { Err(DerError) }
    }

    /// The next element if it has `tag`.
    pub fn optional(&mut self, tag: u8) -> Result<Option<Tlv<'a>>, DerError> {
        if self.buf.first() == Some(&tag) {
            self.read().map(Some)
        } else {
            Ok(None)
        }
    }

    /// Fails unless everything was read.
    pub fn finish(&self) -> Result<(), DerError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(DerError)
        }
    }
}

/// Reads a single element that must fill `buf`.
pub fn single(buf: &[u8], tag: u8) -> Result<Tlv<'_>, DerError> {
    let mut r = Reader::new(buf);
    let t = r.expect(tag)?;
    r.finish()?;
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oids_and_integers() {
        // 1.2.840.10045.4.3.2, ecdsa-with-SHA256
        assert_eq!(
            oid_contents(&[1, 2, 840, 10045, 4, 3, 2]),
            [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]
        );
        // 1.3.6.1.4.1.37244.1.1, matter-node-id
        assert_eq!(
            oid_contents(&[1, 3, 6, 1, 4, 1, 37244, 1, 1]),
            [0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0xA2, 0x7C, 0x01, 0x01]
        );
        assert_eq!(unsigned_integer_contents(&[0, 0, 0x80]), [0, 0x80]);
        assert_eq!(unsigned_integer_contents(&[0, 0, 0x7F]), [0x7F]);
        assert_eq!(unsigned_integer_contents(&[0, 0]), [0]);
    }

    #[test]
    fn lengths() {
        for n in [0usize, 1, 127, 128, 255, 256, 600] {
            let v = wrap(tag::OCTET_STRING, &vec![0xAB; n]);
            let t = single(&v, tag::OCTET_STRING).unwrap();
            assert_eq!(t.contents.len(), n);
        }
        // Non-minimal length forms are not DER.
        assert!(single(&[0x04, 0x81, 0x01, 0x00], tag::OCTET_STRING).is_err());
        assert!(single(&[0x04, 0x80], tag::OCTET_STRING).is_err());
    }
}
