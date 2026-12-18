//! The OTA Software Image file format (Core 11.21): a fixed prefix, a TLV
//! header that says what the image is for, and an opaque payload.
//!
//! [`build`] makes a file from a header and a payload, [`Reader`] takes a
//! file in pieces (as a download brings it) and checks it at the end, and
//! [`verify`] checks a whole file at once. The node never changes a file
//! it serves or keeps: these only read and check.

use weft_crypto::{Digest, Sha256, Sha384, Sha512};
use weft_tlv::{Element, Tag, Value};

/// FileIdentifier (11.21.2.1), the file's first four bytes, little-endian.
pub const FILE_IDENTIFIER: u32 = 0x1BEE_F11E;
/// The bytes before the header: FileIdentifier, TotalSize, HeaderSize.
pub const PREFIX_LEN: usize = 4 + 8 + 4;
/// The largest header the node reads. The header's own fields are
/// bounded (strings of 64 and 256 bytes, a digest of 64): this leaves
/// room for fields added later without reading without end.
pub const MAX_HEADER_LEN: usize = 4096;

/// Why a file is not a usable OTA Software Image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImageError {
    /// The first four bytes are not [`FILE_IDENTIFIER`].
    NotAnImage,
    /// The file ended before its prefix, header or payload did.
    Truncated,
    /// HeaderSize is 0 or above [`MAX_HEADER_LEN`].
    HeaderSize,
    /// The header is not well-formed: which field is wrong.
    Header(&'static str),
    /// TotalSize does not match the prefix, header and payload sizes, or
    /// the file holds more than TotalSize bytes.
    TotalSize,
    /// The digest type is not one the node can compute.
    UnsupportedDigest(u8),
    /// The digest does not match the payload.
    DigestMismatch,
}

/// The digest algorithms of the IANA Named Information Hash Algorithm
/// Registry the node computes (11.21.2.4): the SHA-2 family. The SHA-3
/// entries (9 to 12) are not among them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DigestType {
    /// 1: sha-256.
    Sha256,
    /// 2: sha-256-128 (truncated to 16 bytes).
    Sha256_128,
    /// 3: sha-256-120 (15 bytes).
    Sha256_120,
    /// 4: sha-256-96 (12 bytes).
    Sha256_96,
    /// 5: sha-256-64 (8 bytes).
    Sha256_64,
    /// 6: sha-256-32 (4 bytes).
    Sha256_32,
    /// 7: sha-384.
    Sha384,
    /// 8: sha-512.
    Sha512,
}

impl DigestType {
    /// The registry's numeric identifier.
    pub fn id(self) -> u8 {
        match self {
            Self::Sha256 => 1,
            Self::Sha256_128 => 2,
            Self::Sha256_120 => 3,
            Self::Sha256_96 => 4,
            Self::Sha256_64 => 5,
            Self::Sha256_32 => 6,
            Self::Sha384 => 7,
            Self::Sha512 => 8,
        }
    }

    /// The type with registry identifier `id`, if the node computes it.
    pub fn from_id(id: u8) -> Option<Self> {
        Some(match id {
            1 => Self::Sha256,
            2 => Self::Sha256_128,
            3 => Self::Sha256_120,
            4 => Self::Sha256_96,
            5 => Self::Sha256_64,
            6 => Self::Sha256_32,
            7 => Self::Sha384,
            8 => Self::Sha512,
            _ => return None,
        })
    }

    /// The digest's length in bytes.
    pub fn len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha256_128 => 16,
            Self::Sha256_120 => 15,
            Self::Sha256_96 => 12,
            Self::Sha256_64 => 8,
            Self::Sha256_32 => 4,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// Whether the digest is empty; never.
    pub fn is_empty(self) -> bool {
        false
    }

    /// The digest of `data`.
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        let mut h = Hasher::new(self);
        h.update(data);
        h.finish()
    }
}

/// A digest computed in pieces.
#[derive(Clone)]
pub struct Hasher {
    kind: DigestType,
    state: HashState,
}

#[derive(Clone)]
enum HashState {
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
}

impl Hasher {
    /// A new digest of type `kind`.
    pub fn new(kind: DigestType) -> Self {
        let state = match kind {
            DigestType::Sha384 => HashState::Sha384(Sha384::new()),
            DigestType::Sha512 => HashState::Sha512(Sha512::new()),
            _ => HashState::Sha256(Sha256::new()),
        };
        Self { kind, state }
    }

    /// Takes the next bytes.
    pub fn update(&mut self, data: &[u8]) {
        match &mut self.state {
            HashState::Sha256(h) => h.update(data),
            HashState::Sha384(h) => h.update(data),
            HashState::Sha512(h) => h.update(data),
        }
    }

    /// The digest, truncated as the type says.
    pub fn finish(self) -> Vec<u8> {
        let full: Vec<u8> = match self.state {
            HashState::Sha256(h) => h.finalize().to_vec(),
            HashState::Sha384(h) => h.finalize().to_vec(),
            HashState::Sha512(h) => h.finalize().to_vec(),
        };
        full[..self.kind.len()].to_vec()
    }
}

/// The header of an OTA Software Image (11.21.2.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageHeader {
    /// VendorID; 0 for an image that may apply to several vendors.
    pub vendor_id: u16,
    /// ProductID; 0 for an image that may apply to several products.
    pub product_id: u16,
    /// SoftwareVersion of the software in the file.
    pub software_version: u32,
    /// SoftwareVersionString, 1 to 64 bytes.
    pub software_version_string: String,
    /// PayloadSize: the bytes after the header.
    pub payload_size: u64,
    /// MinApplicableSoftwareVersion.
    pub min_applicable_version: Option<u32>,
    /// MaxApplicableSoftwareVersion.
    pub max_applicable_version: Option<u32>,
    /// ReleaseNotesURL: an https URL of 1 to 256 characters.
    pub release_notes_url: Option<String>,
    /// ImageDigestType: an IANA registry identifier.
    pub image_digest_type: u8,
    /// ImageDigest, 0 to 64 bytes.
    pub image_digest: Vec<u8>,
}

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

/// Whether `s` is an https URL with a host, in the spirit of RFC 1738.
fn https_url(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    !host.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'<' | b'>' | b'"' | b'\\'))
}

impl ImageHeader {
    /// The header as the TLV structure of 11.21.2.4.
    pub fn to_value(&self) -> Value {
        let mut m = vec![
            ctx(0, Value::Unsigned(self.vendor_id.into())),
            ctx(1, Value::Unsigned(self.product_id.into())),
            ctx(2, Value::Unsigned(self.software_version.into())),
            ctx(3, Value::Utf8(self.software_version_string.clone())),
            ctx(4, Value::Unsigned(self.payload_size)),
        ];
        if let Some(v) = self.min_applicable_version {
            m.push(ctx(5, Value::Unsigned(v.into())));
        }
        if let Some(v) = self.max_applicable_version {
            m.push(ctx(6, Value::Unsigned(v.into())));
        }
        if let Some(u) = &self.release_notes_url {
            m.push(ctx(7, Value::Utf8(u.clone())));
        }
        m.push(ctx(8, Value::Unsigned(self.image_digest_type.into())));
        m.push(ctx(9, Value::Bytes(self.image_digest.clone())));
        Value::Structure(m)
    }

    /// The encoded header: an anonymous TLV structure.
    pub fn encode(&self) -> Vec<u8> {
        Element::anonymous(self.to_value())
            .encode()
            .expect("a header always encodes")
    }

    /// A header from its TLV structure, its fields checked: in tag order,
    /// within their ranges and lengths. Context tags past 9 are skipped.
    pub fn from_value(v: &Value) -> Result<Self, ImageError> {
        let Value::Structure(m) = v else {
            return Err(ImageError::Header("not a structure"));
        };
        let mut last: Option<u8> = None;
        for e in m {
            let Tag::Context(n) = e.tag else {
                return Err(ImageError::Header("tag"));
            };
            if last.is_some_and(|l| l >= n) {
                return Err(ImageError::Header("tag order"));
            }
            last = Some(n);
        }
        let get = |n: u8| {
            m.iter()
                .find(|e| e.tag == Tag::Context(n))
                .map(|e| &e.value)
        };
        let uint = |n: u8, max: u64, what: &'static str| -> Result<Option<u64>, ImageError> {
            match get(n) {
                None => Ok(None),
                Some(Value::Unsigned(x)) if *x <= max => Ok(Some(*x)),
                Some(_) => Err(ImageError::Header(what)),
            }
        };
        let need = |o: Option<u64>, what: &'static str| o.ok_or(ImageError::Header(what));
        let text = |n: u8, max: usize, what: &'static str| -> Result<Option<String>, ImageError> {
            match get(n) {
                None => Ok(None),
                Some(Value::Utf8(s)) if !s.is_empty() && s.len() <= max => Ok(Some(s.clone())),
                Some(_) => Err(ImageError::Header(what)),
            }
        };
        let u16max = u64::from(u16::MAX);
        let u32max = u64::from(u32::MAX);
        let h = Self {
            vendor_id: need(uint(0, u16max, "VendorID")?, "VendorID")? as u16,
            product_id: need(uint(1, u16max, "ProductID")?, "ProductID")? as u16,
            software_version: need(uint(2, u32max, "SoftwareVersion")?, "SoftwareVersion")? as u32,
            software_version_string: text(3, 64, "SoftwareVersionString")?
                .ok_or(ImageError::Header("SoftwareVersionString"))?,
            payload_size: need(uint(4, u64::MAX, "PayloadSize")?, "PayloadSize")?,
            min_applicable_version: uint(5, u32max, "MinApplicableSoftwareVersion")?
                .map(|v| v as u32),
            max_applicable_version: uint(6, u32max, "MaxApplicableSoftwareVersion")?
                .map(|v| v as u32),
            release_notes_url: text(7, 256, "ReleaseNotesURL")?,
            image_digest_type: need(uint(8, 0xFF, "ImageDigestType")?, "ImageDigestType")? as u8,
            image_digest: match get(9) {
                Some(Value::Bytes(b)) if b.len() <= 64 => b.clone(),
                _ => return Err(ImageError::Header("ImageDigest")),
            },
        };
        if h.release_notes_url
            .as_deref()
            .is_some_and(|u| !https_url(u))
        {
            return Err(ImageError::Header("ReleaseNotesURL"));
        }
        Ok(h)
    }

    /// Decodes a header from exactly its HeaderSize bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ImageError> {
        let e = Element::decode(bytes).map_err(|_| ImageError::Header("not TLV"))?;
        if e.tag != Tag::Anonymous {
            return Err(ImageError::Header("outer tag"));
        }
        Self::from_value(&e.value)
    }

    /// Whether the image is meant for a node of `vendor_id` and
    /// `product_id` now running `version`, by the header alone: the
    /// vendor and product match (or the header names none), and the
    /// running version is within the applicable range (11.21.2.4). Newer
    /// or not is the caller's question.
    pub fn applies_to(&self, vendor_id: u16, product_id: u16, version: u32) -> bool {
        (self.vendor_id == 0 || self.vendor_id == vendor_id)
            && (self.product_id == 0 || self.product_id == product_id)
            && self.min_applicable_version.is_none_or(|m| m <= version)
            && self.max_applicable_version.is_none_or(|m| m >= version)
    }

    /// The size the whole file has with this header.
    pub fn total_size(&self) -> u64 {
        PREFIX_LEN as u64 + self.encode().len() as u64 + self.payload_size
    }
}

/// An OTA Software Image file of `payload` under `header`. PayloadSize
/// and ImageDigest are set from the payload, with the header's digest
/// type, which must be one the node computes.
pub fn build(mut header: ImageHeader, payload: &[u8]) -> Result<Vec<u8>, ImageError> {
    let kind = DigestType::from_id(header.image_digest_type)
        .ok_or(ImageError::UnsupportedDigest(header.image_digest_type))?;
    header.payload_size = payload.len() as u64;
    header.image_digest = kind.digest(payload);
    // A header that does not read back is refused rather than written.
    let h = header.encode();
    ImageHeader::decode(&h)?;
    let total = (PREFIX_LEN + h.len()) as u64 + header.payload_size;
    let mut out = Vec::with_capacity(total as usize);
    out.extend_from_slice(&FILE_IDENTIFIER.to_le_bytes());
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(&(h.len() as u32).to_le_bytes());
    out.extend_from_slice(&h);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Reads a file in pieces, as a transfer brings it: the prefix and header
/// first, then the payload through its digest.
#[derive(Clone)]
pub struct Reader {
    buf: Vec<u8>,
    header: Option<ImageHeader>,
    total: Option<u64>,
    read: u64,
    hasher: Option<Hasher>,
    payload: u64,
    error: Option<ImageError>,
}

impl Default for Reader {
    fn default() -> Self {
        Self::new()
    }
}

impl Reader {
    /// A reader at the start of a file.
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            header: None,
            total: None,
            read: 0,
            hasher: None,
            payload: 0,
            error: None,
        }
    }

    /// The header, once read.
    pub fn header(&self) -> Option<&ImageHeader> {
        self.header.as_ref()
    }

    /// TotalSize, once the prefix is read.
    pub fn total_size(&self) -> Option<u64> {
        self.total
    }

    /// The bytes taken so far.
    pub fn read(&self) -> u64 {
        self.read
    }

    /// The first error found, if any: later bytes are ignored.
    pub fn error(&self) -> Option<&ImageError> {
        self.error.as_ref()
    }

    /// Takes the next bytes of the file. An error is kept and returned
    /// again by [`Reader::finish`].
    pub fn feed(&mut self, mut data: &[u8]) -> Result<(), ImageError> {
        if let Some(e) = &self.error {
            return Err(e.clone());
        }
        self.read += data.len() as u64;
        if self.total.is_some_and(|t| self.read > t) {
            return self.fail(ImageError::TotalSize);
        }
        if self.header.is_none() {
            let want = match self.total {
                None => PREFIX_LEN,
                Some(_) => PREFIX_LEN + self.header_len(),
            };
            let take = want.saturating_sub(self.buf.len()).min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() < want {
                return Ok(());
            }
            if self.total.is_none() {
                if u32::from_le_bytes(self.buf[0..4].try_into().expect("4 bytes"))
                    != FILE_IDENTIFIER
                {
                    return self.fail(ImageError::NotAnImage);
                }
                let total = u64::from_le_bytes(self.buf[4..12].try_into().expect("8 bytes"));
                let hlen = self.header_len();
                if hlen == 0 || hlen > MAX_HEADER_LEN {
                    return self.fail(ImageError::HeaderSize);
                }
                self.total = Some(total);
                if self.read > total {
                    return self.fail(ImageError::TotalSize);
                }
                // The rest of this piece may hold the header.
                let rest = data.to_vec();
                self.read -= rest.len() as u64;
                return self.feed(&rest);
            }
            let header = match ImageHeader::decode(&self.buf[PREFIX_LEN..]) {
                Ok(h) => h,
                Err(e) => return self.fail(e),
            };
            let expected = (PREFIX_LEN + self.header_len()) as u64 + header.payload_size;
            if Some(expected) != self.total {
                return self.fail(ImageError::TotalSize);
            }
            match DigestType::from_id(header.image_digest_type) {
                Some(kind) if kind.len() == header.image_digest.len() => {
                    self.hasher = Some(Hasher::new(kind))
                }
                Some(_) => return self.fail(ImageError::Header("ImageDigest")),
                None => return self.fail(ImageError::UnsupportedDigest(header.image_digest_type)),
            }
            self.header = Some(header);
        }
        if let Some(h) = &mut self.hasher {
            h.update(data);
        }
        self.payload += data.len() as u64;
        Ok(())
    }

    fn header_len(&self) -> usize {
        u32::from_le_bytes(self.buf[12..16].try_into().expect("4 bytes")) as usize
    }

    fn fail(&mut self, e: ImageError) -> Result<(), ImageError> {
        self.error = Some(e.clone());
        Err(e)
    }

    /// The file ended: the header, once every byte TotalSize promises came
    /// and the payload matches its digest.
    pub fn finish(self) -> Result<ImageHeader, ImageError> {
        if let Some(e) = self.error {
            return Err(e);
        }
        let (Some(header), Some(total), Some(h)) = (self.header, self.total, self.hasher) else {
            return Err(ImageError::Truncated);
        };
        if self.read != total || self.payload != header.payload_size {
            return Err(ImageError::Truncated);
        }
        if h.finish() != header.image_digest {
            return Err(ImageError::DigestMismatch);
        }
        Ok(header)
    }
}

/// Checks a whole file: identifier, sizes, header and digest.
pub fn verify(file: &[u8]) -> Result<ImageHeader, ImageError> {
    let mut r = Reader::new();
    r.feed(file)?;
    r.finish()
}

/// The header of a file from its first bytes, when they hold it; `None`
/// when more bytes are needed.
pub fn peek_header(prefix: &[u8]) -> Result<Option<(ImageHeader, u64)>, ImageError> {
    let mut r = Reader::new();
    r.feed(prefix)?;
    Ok(r.header().cloned().zip(r.total_size()))
}
