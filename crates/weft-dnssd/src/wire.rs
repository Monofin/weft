//! The DNS message format (RFC 1035) with the Multicast DNS uses of the
//! class field (RFC 6762, 10.2 and 5.4), for the record types DNS-SD
//! needs: A, AAAA, PTR, SRV, TXT and NSEC. Any other type is kept as
//! opaque data.

use std::collections::HashMap;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Record type A.
pub const TYPE_A: u16 = 1;
/// Record type PTR.
pub const TYPE_PTR: u16 = 12;
/// Record type TXT.
pub const TYPE_TXT: u16 = 16;
/// Record type AAAA.
pub const TYPE_AAAA: u16 = 28;
/// Record type SRV.
pub const TYPE_SRV: u16 = 33;
/// Record type NSEC.
pub const TYPE_NSEC: u16 = 47;
/// Query type ANY.
pub const TYPE_ANY: u16 = 255;
/// Class IN.
pub const CLASS_IN: u16 = 1;
/// Class ANY, in questions.
pub const CLASS_ANY: u16 = 255;

const FLAG_QR: u16 = 0x8000;
const FLAG_AA: u16 = 0x0400;
const FLAG_TC: u16 = 0x0200;
const OPCODE_MASK: u16 = 0x7800;
const RCODE_MASK: u16 = 0x000f;
const TOP_BIT: u16 = 0x8000;

/// The longest name, in octets of its wire form (RFC 1035, 3.1).
pub const MAX_NAME_LEN: usize = 255;
/// The longest label (RFC 1035, 2.3.4).
pub const MAX_LABEL_LEN: usize = 63;

/// A wire format error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    /// The message ended inside a field.
    Truncated,
    /// A name is longer than 255 octets, a label longer than 63, or a
    /// compression pointer does not point backwards.
    BadName,
    /// A label type other than a plain label or a pointer.
    BadLabel,
    /// Record data does not match its type.
    BadRdata,
    /// A name or record is too large to encode.
    TooLarge,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "message truncated",
            Self::BadName => "malformed name",
            Self::BadLabel => "unsupported label type",
            Self::BadRdata => "malformed record data",
            Self::TooLarge => "too large to encode",
        })
    }
}

impl std::error::Error for WireError {}

/// A domain name: a sequence of labels, compared without regard to ASCII
/// case (RFC 1035, 2.3.3; RFC 6762, 16).
#[derive(Clone, Default)]
pub struct Name {
    labels: Vec<Vec<u8>>,
}

impl Name {
    /// The root name.
    pub fn root() -> Self {
        Self::default()
    }

    /// A name from its labels.
    pub fn from_labels<I, L>(labels: I) -> Result<Self, WireError>
    where
        I: IntoIterator<Item = L>,
        L: AsRef<[u8]>,
    {
        let mut n = Self::root();
        for l in labels {
            n = n.child_of_self(l.as_ref())?;
        }
        Ok(n)
    }

    /// Parses dotted text, such as `_matterc._udp.local`. A trailing dot
    /// is allowed. Labels holding a dot are not expressible this way: use
    /// [`Name::prepend`].
    pub fn parse(text: &str) -> Result<Self, WireError> {
        let t = text.strip_suffix('.').unwrap_or(text);
        if t.is_empty() {
            return Ok(Self::root());
        }
        Self::from_labels(t.split('.').map(str::as_bytes))
    }

    fn child_of_self(mut self, label: &[u8]) -> Result<Self, WireError> {
        if label.is_empty() || label.len() > MAX_LABEL_LEN {
            return Err(WireError::BadName);
        }
        self.labels.push(label.to_vec());
        if self.wire_len() > MAX_NAME_LEN {
            return Err(WireError::BadName);
        }
        Ok(self)
    }

    /// This name with `label` put in front, as `label.self`.
    pub fn prepend(&self, label: &[u8]) -> Result<Self, WireError> {
        let mut labels = Vec::with_capacity(self.labels.len() + 1);
        labels.push(label);
        labels.extend(self.labels.iter().map(Vec::as_slice));
        Self::from_labels(labels)
    }

    /// The labels, most specific first.
    pub fn labels(&self) -> &[Vec<u8>] {
        &self.labels
    }

    /// The first label, if any.
    pub fn first(&self) -> Option<&[u8]> {
        self.labels.first().map(Vec::as_slice)
    }

    /// The name with its first label removed.
    pub fn parent(&self) -> Option<Self> {
        (!self.labels.is_empty()).then(|| Self {
            labels: self.labels[1..].to_vec(),
        })
    }

    /// Whether `self` is `other` or lies under it.
    pub fn ends_with(&self, other: &Name) -> bool {
        let (a, b) = (&self.labels, &other.labels);
        b.len() <= a.len()
            && a[a.len() - b.len()..]
                .iter()
                .zip(b)
                .all(|(x, y)| x.eq_ignore_ascii_case(y))
    }

    /// The length of the uncompressed wire form.
    pub fn wire_len(&self) -> usize {
        1 + self.labels.iter().map(|l| l.len() + 1).sum::<usize>()
    }

    fn lower(&self) -> Vec<Vec<u8>> {
        self.labels.iter().map(|l| l.to_ascii_lowercase()).collect()
    }

    /// The canonical wire form (uncompressed, lower case), used to order
    /// names and records (RFC 4034, 6.2; RFC 6762, 8.2).
    pub fn canonical(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.wire_len());
        for l in self.lower() {
            out.push(l.len() as u8);
            out.extend_from_slice(&l);
        }
        out.push(0);
        out
    }
}

impl PartialEq for Name {
    fn eq(&self, other: &Self) -> bool {
        self.labels.len() == other.labels.len()
            && self
                .labels
                .iter()
                .zip(&other.labels)
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }
}

impl Eq for Name {}

impl Hash for Name {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for l in &self.labels {
            l.len().hash(state);
            for b in l {
                b.to_ascii_lowercase().hash(state);
            }
        }
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.labels.is_empty() {
            return f.write_str(".");
        }
        for (i, l) in self.labels.iter().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            for &b in l {
                match b {
                    b'.' | b'\\' => write!(f, "\\{}", b as char)?,
                    0x21..=0x7e => write!(f, "{}", b as char)?,
                    _ => write!(f, "\\{b:03}")?,
                }
            }
        }
        Ok(())
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Name({self})")
    }
}

/// A question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// The name asked about.
    pub name: Name,
    /// The type asked for.
    pub qtype: u16,
    /// The class, without its top bit.
    pub qclass: u16,
    /// The top bit of the class: the QU bit, asking for a unicast
    /// response (RFC 6762, 5.4).
    pub unicast_response: bool,
}

impl Question {
    /// A class IN question asking for a multicast response.
    pub fn new(name: Name, qtype: u16) -> Self {
        Self {
            name,
            qtype,
            qclass: CLASS_IN,
            unicast_response: false,
        }
    }

    /// Whether `record` answers this question.
    pub fn matches(&self, record: &Record) -> bool {
        (self.qclass == CLASS_ANY || self.qclass == record.class)
            && (self.qtype == TYPE_ANY || self.qtype == record.rtype())
            && self.name == record.name
    }
}

/// Record data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rdata {
    /// An IPv4 address.
    A(Ipv4Addr),
    /// An IPv6 address.
    Aaaa(Ipv6Addr),
    /// A pointer to another name.
    Ptr(Name),
    /// A service location (RFC 2782).
    Srv {
        /// Priority.
        priority: u16,
        /// Weight.
        weight: u16,
        /// Port.
        port: u16,
        /// Target host.
        target: Name,
    },
    /// Character strings (RFC 6763, 6). Never empty: a TXT record with
    /// no strings is sent as one empty string (RFC 6763, 6.1).
    Txt(Vec<Vec<u8>>),
    /// The types a name has (RFC 4034, 4; RFC 6762, 6.1), with types
    /// below 256 only, as Multicast DNS uses it.
    Nsec {
        /// The next name: the record's own name in Multicast DNS.
        next: Name,
        /// The types present, ascending.
        types: Vec<u16>,
    },
    /// Any other type, as raw data.
    Other {
        /// The type.
        rtype: u16,
        /// The data.
        data: Vec<u8>,
    },
}

impl Rdata {
    /// The record type.
    pub fn rtype(&self) -> u16 {
        match self {
            Self::A(_) => TYPE_A,
            Self::Aaaa(_) => TYPE_AAAA,
            Self::Ptr(_) => TYPE_PTR,
            Self::Srv { .. } => TYPE_SRV,
            Self::Txt(_) => TYPE_TXT,
            Self::Nsec { .. } => TYPE_NSEC,
            Self::Other { rtype, .. } => *rtype,
        }
    }

    /// The canonical form of the data: uncompressed, with names in lower
    /// case, for comparing records (RFC 6762, 8.2).
    pub fn canonical(&self) -> Vec<u8> {
        let mut e = Encoder::uncompressed();
        // Canonical names are lower case; encode through a lowered copy.
        let lowered = match self {
            Self::Ptr(n) => Self::Ptr(lower(n)),
            Self::Srv {
                priority,
                weight,
                port,
                target,
            } => Self::Srv {
                priority: *priority,
                weight: *weight,
                port: *port,
                target: lower(target),
            },
            Self::Nsec { next, types } => Self::Nsec {
                next: lower(next),
                types: types.clone(),
            },
            other => other.clone(),
        };
        // Encoding a record we built cannot fail for lack of room.
        let _ = e.rdata(&lowered);
        e.buf
    }
}

fn lower(n: &Name) -> Name {
    Name { labels: n.lower() }
}

/// A resource record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// The owner name.
    pub name: Name,
    /// The class, without its top bit.
    pub class: u16,
    /// The top bit of the class: the cache-flush bit, marking a record
    /// of a unique record set (RFC 6762, 10.2).
    pub cache_flush: bool,
    /// Time to live, in seconds.
    pub ttl: u32,
    /// The data.
    pub data: Rdata,
}

impl Record {
    /// A class IN record.
    pub fn new(name: Name, ttl: u32, data: Rdata) -> Self {
        Self {
            name,
            class: CLASS_IN,
            cache_flush: false,
            ttl,
            data,
        }
    }

    /// The same record with the cache-flush bit set.
    pub fn unique(mut self) -> Self {
        self.cache_flush = true;
        self
    }

    /// The record type.
    pub fn rtype(&self) -> u16 {
        self.data.rtype()
    }

    /// Whether `self` and `other` are the same record, regardless of TTL
    /// and cache-flush bit.
    pub fn same_as(&self, other: &Record) -> bool {
        self.name == other.name
            && self.class == other.class
            && self.rtype() == other.rtype()
            && self.data.canonical() == other.data.canonical()
    }

    /// Whether `self` and `other` belong to the same record set: same
    /// name, class and type.
    pub fn same_set(&self, other: &Record) -> bool {
        self.name == other.name && self.class == other.class && self.rtype() == other.rtype()
    }
}

/// A DNS message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Message {
    /// The ID: zero in Multicast DNS, except in legacy unicast replies
    /// (RFC 6762, 18.1, 6.7).
    pub id: u16,
    /// Whether this is a response.
    pub response: bool,
    /// The authoritative answer bit, set in Multicast DNS responses
    /// (RFC 6762, 18.4).
    pub authoritative: bool,
    /// The truncation bit: in a Multicast DNS query, more known answers
    /// follow (RFC 6762, 18.5).
    pub truncated: bool,
    /// The opcode.
    pub opcode: u8,
    /// The response code.
    pub rcode: u8,
    /// Questions.
    pub questions: Vec<Question>,
    /// Answers, or known answers in a query.
    pub answers: Vec<Record>,
    /// Authority records: proposed records in a probe.
    pub authorities: Vec<Record>,
    /// Additional records.
    pub additionals: Vec<Record>,
}

impl Message {
    /// An empty Multicast DNS query.
    pub fn query() -> Self {
        Self::default()
    }

    /// An empty Multicast DNS response.
    pub fn response() -> Self {
        Self {
            response: true,
            authoritative: true,
            ..Self::default()
        }
    }

    /// Whether the message holds no question or record.
    pub fn is_empty(&self) -> bool {
        self.questions.is_empty()
            && self.answers.is_empty()
            && self.authorities.is_empty()
            && self.additionals.is_empty()
    }

    /// Encodes the message with name compression.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut e = Encoder::new();
        e.u16(self.id);
        let mut flags = u16::from(self.opcode & 0x0f) << 11 | u16::from(self.rcode & 0x0f);
        if self.response {
            flags |= FLAG_QR;
        }
        if self.authoritative {
            flags |= FLAG_AA;
        }
        if self.truncated {
            flags |= FLAG_TC;
        }
        e.u16(flags);
        for n in [
            self.questions.len(),
            self.answers.len(),
            self.authorities.len(),
            self.additionals.len(),
        ] {
            e.u16(u16::try_from(n).map_err(|_| WireError::TooLarge)?);
        }
        for q in &self.questions {
            e.name(&q.name)?;
            e.u16(q.qtype);
            e.u16(q.qclass | if q.unicast_response { TOP_BIT } else { 0 });
        }
        for r in self
            .answers
            .iter()
            .chain(&self.authorities)
            .chain(&self.additionals)
        {
            e.record(r)?;
        }
        Ok(e.buf)
    }

    /// Decodes a message.
    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        let mut d = Decoder { buf, pos: 0 };
        let id = d.u16()?;
        let flags = d.u16()?;
        let counts = [d.u16()?, d.u16()?, d.u16()?, d.u16()?];
        let mut m = Message {
            id,
            response: flags & FLAG_QR != 0,
            authoritative: flags & FLAG_AA != 0,
            truncated: flags & FLAG_TC != 0,
            opcode: ((flags & OPCODE_MASK) >> 11) as u8,
            rcode: (flags & RCODE_MASK) as u8,
            ..Self::default()
        };
        for _ in 0..counts[0] {
            let name = d.name()?;
            let qtype = d.u16()?;
            let c = d.u16()?;
            m.questions.push(Question {
                name,
                qtype,
                qclass: c & !TOP_BIT,
                unicast_response: c & TOP_BIT != 0,
            });
        }
        for _ in 0..counts[1] {
            m.answers.push(d.record()?);
        }
        for _ in 0..counts[2] {
            m.authorities.push(d.record()?);
        }
        for _ in 0..counts[3] {
            m.additionals.push(d.record()?);
        }
        Ok(m)
    }
}

/// Builds the wire form, compressing names against those already written.
struct Encoder {
    buf: Vec<u8>,
    compress: Option<HashMap<Vec<Vec<u8>>, u16>>,
}

impl Encoder {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(512),
            compress: Some(HashMap::new()),
        }
    }

    fn uncompressed() -> Self {
        Self {
            buf: Vec::new(),
            compress: None,
        }
    }

    fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn name(&mut self, n: &Name) -> Result<(), WireError> {
        let lower = n.lower();
        for i in 0..n.labels.len() {
            if let Some(map) = &mut self.compress {
                let suffix = &lower[i..];
                if let Some(&off) = map.get(suffix) {
                    self.u16(0xc000 | off);
                    return Ok(());
                }
                // Pointers reach only the first 16 KiB.
                if self.buf.len() < 0x4000 {
                    map.insert(suffix.to_vec(), self.buf.len() as u16);
                }
            }
            let l = &n.labels[i];
            self.buf.push(l.len() as u8);
            self.buf.extend_from_slice(l);
        }
        self.buf.push(0);
        Ok(())
    }

    fn name_uncompressed(&mut self, n: &Name) {
        for l in &n.labels {
            self.buf.push(l.len() as u8);
            self.buf.extend_from_slice(l);
        }
        self.buf.push(0);
    }

    fn record(&mut self, r: &Record) -> Result<(), WireError> {
        self.name(&r.name)?;
        self.u16(r.rtype());
        self.u16(r.class | if r.cache_flush { TOP_BIT } else { 0 });
        self.buf.extend_from_slice(&r.ttl.to_be_bytes());
        let at = self.buf.len();
        self.u16(0);
        self.rdata(&r.data)?;
        let len = u16::try_from(self.buf.len() - at - 2).map_err(|_| WireError::TooLarge)?;
        self.buf[at..at + 2].copy_from_slice(&len.to_be_bytes());
        Ok(())
    }

    fn rdata(&mut self, d: &Rdata) -> Result<(), WireError> {
        match d {
            Rdata::A(a) => self.buf.extend_from_slice(&a.octets()),
            Rdata::Aaaa(a) => self.buf.extend_from_slice(&a.octets()),
            // RFC 6762, 18.14: names in PTR and SRV data may be compressed.
            Rdata::Ptr(n) => self.name(n)?,
            Rdata::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                self.u16(*priority);
                self.u16(*weight);
                self.u16(*port);
                self.name(target)?;
            }
            Rdata::Txt(strings) => {
                if strings.is_empty() {
                    self.buf.push(0);
                }
                for s in strings {
                    let len = u8::try_from(s.len()).map_err(|_| WireError::TooLarge)?;
                    self.buf.push(len);
                    self.buf.extend_from_slice(s);
                }
            }
            Rdata::Nsec { next, types } => {
                self.name_uncompressed(next);
                let mut bitmap = [0u8; 32];
                let mut len = 0;
                for &t in types {
                    let t = u8::try_from(t).map_err(|_| WireError::TooLarge)?;
                    bitmap[usize::from(t / 8)] |= 0x80 >> (t % 8);
                    len = len.max(usize::from(t / 8) + 1);
                }
                if len > 0 {
                    self.buf.push(0);
                    self.buf.push(len as u8);
                    self.buf.extend_from_slice(&bitmap[..len]);
                }
            }
            Rdata::Other { data, .. } => self.buf.extend_from_slice(data),
        }
        Ok(())
    }
}

struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl Decoder<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], WireError> {
        let end = self.pos.checked_add(n).ok_or(WireError::Truncated)?;
        let s = self.buf.get(self.pos..end).ok_or(WireError::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, WireError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, WireError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Reads a name, following compression pointers. Every pointer must
    /// point before the label that holds it, so following them ends.
    fn name(&mut self) -> Result<Name, WireError> {
        let mut labels = Vec::new();
        let mut len = 1;
        let mut at = self.pos;
        let mut resume = None;
        loop {
            let b = *self.buf.get(at).ok_or(WireError::Truncated)?;
            match b & 0xc0 {
                0x00 if b == 0 => {
                    at += 1;
                    break;
                }
                0x00 => {
                    let l = usize::from(b);
                    let label = self
                        .buf
                        .get(at + 1..at + 1 + l)
                        .ok_or(WireError::Truncated)?;
                    len += l + 1;
                    if len > MAX_NAME_LEN {
                        return Err(WireError::BadName);
                    }
                    labels.push(label.to_vec());
                    at += l + 1;
                }
                0xc0 => {
                    let lo = *self.buf.get(at + 1).ok_or(WireError::Truncated)?;
                    let target = usize::from(u16::from_be_bytes([b & 0x3f, lo]));
                    if target >= at {
                        return Err(WireError::BadName);
                    }
                    resume.get_or_insert(at + 2);
                    at = target;
                }
                _ => return Err(WireError::BadLabel),
            }
        }
        self.pos = resume.unwrap_or(at);
        Ok(Name { labels })
    }

    fn record(&mut self) -> Result<Record, WireError> {
        let name = self.name()?;
        let rtype = self.u16()?;
        let c = self.u16()?;
        let ttl = self.u32()?;
        let len = usize::from(self.u16()?);
        let start = self.pos;
        let end = start.checked_add(len).ok_or(WireError::Truncated)?;
        if end > self.buf.len() {
            return Err(WireError::Truncated);
        }
        let data = match rtype {
            TYPE_A => {
                let b: [u8; 4] = self
                    .take(len)?
                    .try_into()
                    .map_err(|_| WireError::BadRdata)?;
                Rdata::A(Ipv4Addr::from(b))
            }
            TYPE_AAAA => {
                let b: [u8; 16] = self
                    .take(len)?
                    .try_into()
                    .map_err(|_| WireError::BadRdata)?;
                Rdata::Aaaa(Ipv6Addr::from(b))
            }
            TYPE_PTR => Rdata::Ptr(self.name()?),
            TYPE_SRV => Rdata::Srv {
                priority: self.u16()?,
                weight: self.u16()?,
                port: self.u16()?,
                target: self.name()?,
            },
            TYPE_TXT => {
                let mut strings = Vec::new();
                while self.pos < end {
                    let l = usize::from(self.u8()?);
                    strings.push(self.take(l)?.to_vec());
                }
                Rdata::Txt(strings)
            }
            TYPE_NSEC => {
                let next = self.name()?;
                let mut types = Vec::new();
                while self.pos < end {
                    let window = u16::from(self.u8()?);
                    let blen = usize::from(self.u8()?);
                    if blen == 0 || blen > 32 {
                        return Err(WireError::BadRdata);
                    }
                    for (i, &byte) in self.take(blen)?.iter().enumerate() {
                        for bit in 0..8 {
                            if byte & (0x80 >> bit) != 0 {
                                types.push(window * 256 + (i as u16) * 8 + bit);
                            }
                        }
                    }
                }
                Rdata::Nsec { next, types }
            }
            _ => Rdata::Other {
                rtype,
                data: self.take(len)?.to_vec(),
            },
        };
        if self.pos != end {
            return Err(WireError::BadRdata);
        }
        Ok(Record {
            name,
            class: c & !TOP_BIT,
            cache_flush: c & TOP_BIT != 0,
            ttl,
            data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    #[test]
    fn names_compare_without_case() {
        assert_eq!(n("ABC.local"), n("abc.LOCAL."));
        assert!(n("_L840._sub._matterc._udp.local").ends_with(&n("_matterc._udp.local")));
        assert_eq!(n("a.b").to_string(), "a.b");
        assert!(Name::parse(&"x".repeat(64)).is_err());
    }

    #[test]
    fn round_trip_with_compression() {
        let svc = n("_matterc._udp.local");
        let inst = svc.prepend(b"DD200C20D25AE5F7").unwrap();
        let host = n("B75AFB458ECD.local");
        let mut m = Message::response();
        m.answers
            .push(Record::new(svc.clone(), 4500, Rdata::Ptr(inst.clone())));
        m.additionals.push(
            Record::new(
                inst.clone(),
                120,
                Rdata::Srv {
                    priority: 0,
                    weight: 0,
                    port: 5540,
                    target: host.clone(),
                },
            )
            .unique(),
        );
        m.additionals.push(
            Record::new(
                inst.clone(),
                4500,
                Rdata::Txt(vec![b"D=840".to_vec(), b"CM=2".to_vec()]),
            )
            .unique(),
        );
        m.additionals
            .push(Record::new(host.clone(), 120, Rdata::Aaaa("fe80::1".parse().unwrap())).unique());
        m.additionals.push(
            Record::new(
                host.clone(),
                120,
                Rdata::Nsec {
                    next: host.clone(),
                    types: vec![TYPE_AAAA],
                },
            )
            .unique(),
        );
        let wire = m.encode().unwrap();
        // The instance name and host each appear once in full.
        assert_eq!(
            wire.windows(16)
                .filter(|w| w == b"DD200C20D25AE5F7")
                .count(),
            1
        );
        let back = Message::decode(&wire).unwrap();
        assert_eq!(back, m);
    }

    #[test]
    fn empty_txt_is_one_empty_string() {
        let mut m = Message::response();
        m.answers
            .push(Record::new(n("x.local"), 1, Rdata::Txt(vec![])));
        let wire = m.encode().unwrap();
        let back = Message::decode(&wire).unwrap();
        assert_eq!(back.answers[0].data, Rdata::Txt(vec![vec![]]));
    }

    #[test]
    fn forward_pointers_are_refused() {
        // Header with one question whose name is a pointer to itself.
        let mut wire = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        wire.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
        assert_eq!(Message::decode(&wire), Err(WireError::BadName));
        // And a truncated message.
        assert_eq!(Message::decode(&wire[..5]), Err(WireError::Truncated));
    }

    #[test]
    fn qu_and_cache_flush_bits() {
        let mut m = Message::query();
        let mut q = Question::new(n("a.local"), TYPE_ANY);
        q.unicast_response = true;
        m.questions.push(q);
        m.authorities
            .push(Record::new(n("a.local"), 120, Rdata::Aaaa(Ipv6Addr::LOCALHOST)).unique());
        let back = Message::decode(&m.encode().unwrap()).unwrap();
        assert!(back.questions[0].unicast_response);
        assert_eq!(back.questions[0].qclass, CLASS_IN);
        assert!(back.authorities[0].cache_flush);
        assert_eq!(back.authorities[0].class, CLASS_IN);
    }
}
