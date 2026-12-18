//! Distinguished names (6.5.6, 6.1.1).

use weft_tlv::{Element, Tag, Value, Writer};

use crate::CertError;
use crate::der::{self, tag};

/// matter-node-id.
pub const NODE_ID: u8 = 17;
/// matter-firmware-signing-id.
pub const FIRMWARE_SIGNING_ID: u8 = 18;
/// matter-icac-id.
pub const ICAC_ID: u8 = 19;
/// matter-rcac-id.
pub const RCAC_ID: u8 = 20;
/// matter-fabric-id.
pub const FABRIC_ID: u8 = 21;
/// matter-noc-cat.
pub const NOC_CAT: u8 = 22;
/// matter-vvs-id.
pub const VVS_ID: u8 = 23;
/// common-name.
pub const COMMON_NAME: u8 = 1;
/// domain-component, an IA5String in X.509.
pub const DOMAIN_COMPONENT: u8 = 16;
/// OR-ed into a standard attribute's tag for PrintableString (Table 87).
pub const PRINTABLE: u8 = 0x80;

/// The most RDNs a DN may have (6.5.6.3).
pub const MAX_RDNS: usize = 5;

/// The last arc of the standard attribute types 1 to 15 under
/// joint-iso-ccitt(2) ds(5) attributeType(4) (Table 87).
const STANDARD_ARCS: [u64; 15] = [3, 4, 5, 6, 7, 8, 10, 11, 12, 41, 42, 43, 44, 46, 65];

/// The value of a DN attribute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttrValue {
    /// A standard attribute's string.
    Text(String),
    /// A Matter-specific attribute's scalar.
    Id(u64),
}

/// One DN attribute, which is one RDN in a Matter certificate (6.5.6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attribute {
    /// The TLV tag: 1 to 23, or 0x81 to 0x8F for PrintableString forms.
    pub tag: u8,
    /// The value.
    pub value: AttrValue,
}

/// The octet length of a Matter-specific attribute's scalar (Table 85).
fn id_len(tag: u8) -> usize {
    if tag == NOC_CAT { 4 } else { 8 }
}

fn printable(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&b))
}

impl Attribute {
    /// The tag without the PrintableString flag.
    pub fn base(&self) -> u8 {
        self.tag & !PRINTABLE
    }

    /// The scalar of a Matter-specific attribute.
    pub fn id(&self) -> Option<u64> {
        match self.value {
            AttrValue::Id(v) => Some(v),
            AttrValue::Text(_) => None,
        }
    }

    fn from_element(el: &Element) -> Result<Self, CertError> {
        let Tag::Context(t) = el.tag else {
            return Err(CertError::Invalid("DN attribute tag"));
        };
        let value = match (t, &el.value) {
            (1..=16 | 0x81..=0x8F, Value::Utf8(s)) => {
                if t & PRINTABLE != 0 && !printable(s) {
                    return Err(CertError::Invalid("PrintableString characters"));
                }
                if t == DOMAIN_COMPONENT && !s.is_ascii() {
                    return Err(CertError::Invalid("IA5String characters"));
                }
                AttrValue::Text(s.clone())
            }
            (NODE_ID..=VVS_ID, Value::Unsigned(v)) => {
                if id_len(t) == 4 && *v > u64::from(u32::MAX) {
                    return Err(CertError::Invalid("matter-noc-cat range"));
                }
                AttrValue::Id(*v)
            }
            _ => return Err(CertError::Invalid("DN attribute")),
        };
        Ok(Self { tag: t, value })
    }

    fn oid(&self) -> Vec<u8> {
        let b = self.base();
        match b {
            1..=15 => der::oid_contents(&[2, 5, 4, STANDARD_ARCS[usize::from(b) - 1]]),
            DOMAIN_COMPONENT => der::oid_contents(&[0, 9, 2342, 19_200_300, 100, 1, 25]),
            _ => der::oid_contents(&[1, 3, 6, 1, 4, 1, 37244, 1, u64::from(b - 16)]),
        }
    }

    /// The X.509 RelativeDistinguishedName: a SET of one
    /// AttributeTypeAndValue. Matter-specific scalars become fixed-width
    /// uppercase hexadecimal UTF8String (6.1.1).
    fn to_der(&self) -> Vec<u8> {
        let value = match &self.value {
            AttrValue::Id(v) => {
                let w = id_len(self.tag) * 2;
                der::wrap(tag::UTF8_STRING, format!("{v:0w$X}").as_bytes())
            }
            AttrValue::Text(s) => {
                let t = if self.tag & PRINTABLE != 0 {
                    tag::PRINTABLE_STRING
                } else if self.tag == DOMAIN_COMPONENT {
                    tag::IA5_STRING
                } else {
                    tag::UTF8_STRING
                };
                der::wrap(t, s.as_bytes())
            }
        };
        let mut atv = der::wrap(tag::OID, &self.oid());
        atv.extend_from_slice(&value);
        der::wrap(tag::SET, &der::wrap(tag::SEQUENCE, &atv))
    }

    fn write(&self, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        match &self.value {
            AttrValue::Id(v) => w.unsigned(Tag::Context(self.tag), *v),
            AttrValue::Text(s) => w.utf8(Tag::Context(self.tag), s),
        }
    }
}

/// A distinguished name: a list of single-attribute RDNs.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Dn(pub Vec<Attribute>);

impl Dn {
    /// Parses the members of an issuer or subject list: 1 to 5 RDNs
    /// (6.5.6.3).
    pub fn from_elements(els: &[Element]) -> Result<Self, CertError> {
        if els.is_empty() || els.len() > MAX_RDNS {
            return Err(CertError::Invalid("number of RDNs"));
        }
        els.iter()
            .map(Attribute::from_element)
            .collect::<Result<_, _>>()
            .map(Dn)
    }

    /// Writes the DN as a list with `tag`.
    pub fn write(&self, w: &mut Writer, tag: Tag) -> Result<(), weft_tlv::Error> {
        w.start_list(tag)?;
        for a in &self.0 {
            a.write(w)?;
        }
        w.end_container()
    }

    /// The X.509 Name, RDNs in the same order (6.5.6.3).
    pub fn to_der(&self) -> Vec<u8> {
        let inner: Vec<u8> = self.0.iter().flat_map(Attribute::to_der).collect();
        der::wrap(tag::SEQUENCE, &inner)
    }

    /// The values of every attribute with base tag `t`.
    pub fn all(&self, t: u8) -> impl Iterator<Item = &Attribute> {
        self.0.iter().filter(move |a| a.base() == t)
    }

    /// How many attributes have base tag `t`.
    pub fn count(&self, t: u8) -> usize {
        self.all(t).count()
    }

    /// The scalar of the one attribute with tag `t`, if there is exactly
    /// one.
    pub fn id(&self, t: u8) -> Option<u64> {
        let mut it = self.all(t);
        match (it.next(), it.next()) {
            (Some(a), None) => a.id(),
            _ => None,
        }
    }

    /// matter-node-id.
    pub fn node_id(&self) -> Option<u64> {
        self.id(NODE_ID)
    }

    /// matter-fabric-id.
    pub fn fabric_id(&self) -> Option<u64> {
        self.id(FABRIC_ID)
    }

    /// The CASE Authenticated Tags, in order.
    pub fn cats(&self) -> Vec<u32> {
        self.all(NOC_CAT)
            .filter_map(|a| a.id())
            .map(|v| v as u32)
            .collect()
    }

    /// Two DNs match when they have the same RDNs in the same order
    /// (6.5.6.1). A UTF8String and a PrintableString with the same text
    /// match, as in X.509.
    pub fn matches(&self, other: &Dn) -> bool {
        self.0.len() == other.0.len()
            && self
                .0
                .iter()
                .zip(&other.0)
                .all(|(a, b)| a.base() == b.base() && a.value == b.value)
    }
}
