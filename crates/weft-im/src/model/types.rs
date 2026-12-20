//! Data types (7.19), constraints (7.18.3) and validation of TLV values
//! against them.

use weft_tlv::{Element, Tag, Value};

use super::conformance::{Conformance, Context, Status};
use super::mei;

/// A numeric bound or length constraint (7.18.3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Constraint {
    /// `all`: no constraint beyond the type's own range.
    All,
    /// `desc`: defined in prose; checked by the cluster's own code.
    Desc,
    /// `x`: exactly x.
    Exact(i128),
    /// `x to y`, inclusive.
    Range(i128, i128),
    /// `min x`.
    Min(i128),
    /// `max y`.
    Max(i128),
    /// `constraint, constraint…`: a union of ranges.
    Union(&'static [Constraint]),
}

impl Constraint {
    /// Whether `v` satisfies the constraint. `Desc` always does here.
    pub fn allows(&self, v: i128) -> bool {
        match *self {
            Self::All | Self::Desc => true,
            Self::Exact(x) => v == x,
            Self::Range(x, y) => x <= v && v <= y,
            Self::Min(x) => v >= x,
            Self::Max(y) => v <= y,
            Self::Union(u) => u.iter().any(|c| c.allows(v)),
        }
    }

    /// CORE-7.18.3.5-005 / -006: a union has at most one `min` and one
    /// `max`, and no range below its `min` or above its `max`.
    pub fn well_formed(&self) -> bool {
        let Self::Union(u) = *self else { return true };
        let mins: Vec<i128> = u
            .iter()
            .filter_map(|c| if let Self::Min(x) = c { Some(*x) } else { None })
            .collect();
        let maxs: Vec<i128> = u
            .iter()
            .filter_map(|c| if let Self::Max(y) = c { Some(*y) } else { None })
            .collect();
        if mins.len() > 1 || maxs.len() > 1 {
            return false;
        }
        u.iter().all(|c| {
            let (lo, hi) = match *c {
                Self::Exact(x) => (x, x),
                Self::Range(x, y) => (x, y),
                _ => return true,
            };
            mins.first().is_none_or(|m| lo >= *m) && maxs.first().is_none_or(|m| hi <= *m)
        })
    }
}

/// A bit or bit field of a bitmap.
#[derive(Clone, Copy, Debug)]
pub struct Bit {
    /// Lowest bit position.
    pub bit: u8,
    /// Width in bits (1 for a single flag).
    pub width: u8,
    /// Name.
    pub name: &'static str,
    /// Conformance (7.19.1.2: mandatory or dependent on a discoverable
    /// element, never purely optional).
    pub conformance: &'static str,
}

/// One value of an enumeration.
#[derive(Clone, Copy, Debug)]
pub struct EnumValue {
    /// The value.
    pub value: u16,
    /// Name.
    pub name: &'static str,
    /// Conformance; empty means mandatory (CORE-7.19.2.19-003).
    pub conformance: &'static str,
}

/// A field of a struct, command or event.
#[derive(Clone, Copy, Debug)]
pub struct Field {
    /// Field ID (its context tag).
    pub id: u32,
    /// Name.
    pub name: &'static str,
    /// Type.
    pub ty: &'static DataType,
    /// Conformance; blank inherits from the parent (taken as mandatory).
    pub conformance: &'static str,
    /// Fabric-sensitive access (S): only visible to the associated fabric.
    pub fabric_sensitive: bool,
}

/// A struct definition (7.19.1.9).
#[derive(Clone, Copy, Debug)]
pub struct StructDef {
    /// Name.
    pub name: &'static str,
    /// Fields, without the implicit FabricIndex of a fabric-scoped struct.
    pub fields: &'static [Field],
    /// Fabric-scoped (F): carries the global FabricIndex field 0xFE.
    pub fabric_scoped: bool,
}

/// The kind of a data type.
#[derive(Clone, Copy, Debug)]
pub enum Kind {
    /// bool
    Bool,
    /// mapN with its defined bits.
    Bitmap {
        /// Width in bytes: 1, 2, 4 or 8.
        bytes: u8,
        /// The defined bits; any other bit is reserved.
        bits: &'static [Bit],
    },
    /// uintN, N = 8 × bytes.
    UInt(u8),
    /// intN, N = 8 × bytes.
    Int(u8),
    /// single
    Single,
    /// double
    Double,
    /// octstr
    OctStr,
    /// string, with the `{z}` codepoint limit if any (7.18.3.6).
    String(Option<u32>),
    /// enum8 or enum16 with the defined values.
    Enum {
        /// Width in bytes: 1 or 2.
        bytes: u8,
        /// The defined values.
        values: &'static [EnumValue],
    },
    /// list[X]
    List(&'static DataType),
    /// A struct.
    Struct(&'static StructDef),
}

/// A data type with its nullability and constraint, as in a field row.
#[derive(Clone, Copy, Debug)]
pub struct DataType {
    /// The kind.
    pub kind: Kind,
    /// Nullable (X).
    pub nullable: bool,
    /// The value constraint, or for strings and lists the length
    /// constraint.
    pub constraint: Constraint,
}

macro_rules! simple {
    ($($name:ident = $kind:expr, $c:expr;)*) => {
        $(
            #[allow(missing_docs)]
            pub const $name: DataType = DataType { kind: $kind, nullable: false, constraint: $c };
        )*
    };
}

/// The base and derived data types of 7.19, ready to use in definitions.
pub mod t {
    use super::{Constraint, DataType, Kind};
    simple! {
        BOOL = Kind::Bool, Constraint::All;
        UINT8 = Kind::UInt(1), Constraint::All;
        UINT16 = Kind::UInt(2), Constraint::All;
        UINT24 = Kind::UInt(3), Constraint::All;
        UINT32 = Kind::UInt(4), Constraint::All;
        UINT40 = Kind::UInt(5), Constraint::All;
        UINT48 = Kind::UInt(6), Constraint::All;
        UINT56 = Kind::UInt(7), Constraint::All;
        UINT64 = Kind::UInt(8), Constraint::All;
        INT8 = Kind::Int(1), Constraint::All;
        INT16 = Kind::Int(2), Constraint::All;
        INT24 = Kind::Int(3), Constraint::All;
        INT32 = Kind::Int(4), Constraint::All;
        INT40 = Kind::Int(5), Constraint::All;
        INT48 = Kind::Int(6), Constraint::All;
        INT56 = Kind::Int(7), Constraint::All;
        INT64 = Kind::Int(8), Constraint::All;
        SINGLE = Kind::Single, Constraint::All;
        DOUBLE = Kind::Double, Constraint::All;
        OCTSTR = Kind::OctStr, Constraint::All;
        STRING = Kind::String(None), Constraint::All;
        // 7.19.2 derived types.
        PERCENT = Kind::UInt(1), Constraint::Range(0, 100);
        PERCENT100THS = Kind::UInt(2), Constraint::Range(0, 10000);
        EPOCH_US = Kind::UInt(8), Constraint::All;
        EPOCH_S = Kind::UInt(4), Constraint::All;
        POSIX_MS = Kind::UInt(8), Constraint::All;
        SYSTIME_US = Kind::UInt(8), Constraint::All;
        SYSTIME_MS = Kind::UInt(8), Constraint::All;
        ELAPSED_S = Kind::UInt(4), Constraint::All;
        // -273.15 °C to 327.67 °C (7.19.2.9).
        TEMPERATURE = Kind::Int(2), Constraint::Range(-27315, 32767);
        POWER_MW = Kind::Int(8), Constraint::All;
        AMPERAGE_MA = Kind::Int(8), Constraint::All;
        VOLTAGE_MV = Kind::Int(8), Constraint::All;
        ENERGY_MWH = Kind::Int(8), Constraint::All;
        MONEY = Kind::Int(8), Constraint::All;
        STATUS = Kind::UInt(1), Constraint::All;
        GROUP_ID = Kind::UInt(2), Constraint::All;
        // CORE-7.19.2.27-001: endpoint numbers are never 0xFFFF.
        ENDPOINT_NO = Kind::UInt(2), Constraint::Max(0xFFFE);
        VENDOR_ID = Kind::UInt(2), Constraint::All;
        DEVTYPE_ID = Kind::UInt(4), Constraint::All;
        FABRIC_ID = Kind::UInt(8), Constraint::All;
        // In fabric-scoped data the index is 1 to 254 (Table 96).
        FABRIC_IDX = Kind::UInt(1), Constraint::Range(1, 254);
        CLUSTER_ID = Kind::UInt(4), Constraint::All;
        ATTRIB_ID = Kind::UInt(4), Constraint::All;
        FIELD_ID = Kind::UInt(4), Constraint::All;
        EVENT_ID = Kind::UInt(4), Constraint::All;
        COMMAND_ID = Kind::UInt(4), Constraint::All;
        ACTION_ID = Kind::UInt(1), Constraint::All;
        TRANS_ID = Kind::UInt(4), Constraint::All;
        NODE_ID = Kind::UInt(8), Constraint::All;
        SUBJECT_ID = Kind::UInt(8), Constraint::All;
        ENTRY_IDX = Kind::UInt(2), Constraint::All;
        DATA_VER = Kind::UInt(4), Constraint::All;
        EVENT_NO = Kind::UInt(8), Constraint::All;
        NAMESPACE = Kind::UInt(1), Constraint::All;
        TAG = Kind::UInt(1), Constraint::All;
        IPADR = Kind::OctStr, Constraint::Union(&[Constraint::Exact(4), Constraint::Exact(16)]);
        IPV4ADR = Kind::OctStr, Constraint::Exact(4);
        IPV6ADR = Kind::OctStr, Constraint::Exact(16);
        IPV6PRE = Kind::OctStr, Constraint::Range(1, 17);
        HWADR = Kind::OctStr, Constraint::Union(&[Constraint::Exact(6), Constraint::Exact(8)]);
    }
}

impl DataType {
    /// The same type, nullable.
    pub const fn nullable(self) -> Self {
        Self {
            nullable: true,
            ..self
        }
    }

    /// The same type with a constraint.
    pub const fn constrained(self, c: Constraint) -> Self {
        Self {
            constraint: c,
            ..self
        }
    }

    /// The fallback value when none is defined (7.18.4): NULL when nullable,
    /// otherwise false / 0 / empty, and for a struct each field's fallback.
    /// Enumerations have a manufacturer-specific fallback; their first
    /// defined value is used.
    pub fn fallback(&self) -> Value {
        if self.nullable {
            return Value::Null;
        }
        match self.kind {
            Kind::Bool => Value::Bool(false),
            Kind::Bitmap { .. } | Kind::UInt(_) => Value::Unsigned(0),
            Kind::Int(_) => Value::Signed(0),
            Kind::Single => Value::F32(0.0),
            Kind::Double => Value::F64(0.0),
            Kind::OctStr => Value::Bytes(Vec::new()),
            Kind::String(_) => Value::Utf8(String::new()),
            Kind::Enum { values, .. } => {
                Value::Unsigned(values.first().map_or(0, |v| v.value.into()))
            }
            Kind::List(_) => Value::Array(Vec::new()),
            Kind::Struct(s) => Value::Structure(
                s.fields
                    .iter()
                    .filter_map(|f| {
                        Some(weft_tlv::Element::new(
                            mei::field_tag(f.id)?,
                            f.ty.fallback(),
                        ))
                    })
                    .collect(),
            ),
        }
    }
}

/// The maximum count of a list and size of an octet string (7.19.1.7,
/// 7.19.1.8).
pub const MAX_COUNT: usize = 65534;

/// INFORMATION SEPARATOR 1 (7.19.2.40).
pub const INFORMATION_SEPARATOR_1: char = '\u{1F}';

/// The global FabricIndex field (Table 96).
pub const FABRIC_INDEX_FIELD: u32 = 0xFE;

/// Why a value does not fit its type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// The TLV type does not match the data type, or a list holds a NULL
    /// entry: the value cannot be mapped to the type.
    WrongType(String),
    /// A mandatory field is missing.
    MissingField(String),
    /// The value is outside the constraint, the type's range, or a reserved
    /// bit or enumeration value (7.18.3.8, 7.19.2.19).
    Constraint(String),
}

/// What validation needs from the cluster instance.
pub struct Check<'a> {
    /// Conformance context for struct fields and enumeration values.
    pub ctx: &'a dyn Context,
}

impl DataType {
    /// Validates a value received for this type.
    pub fn validate(&self, v: &Value, c: &Check<'_>) -> Result<(), Invalid> {
        self.check(v, c, "")
    }

    fn check(&self, v: &Value, c: &Check<'_>, at: &str) -> Result<(), Invalid> {
        let wrong = || Invalid::WrongType(at.to_string());
        let cons = || Invalid::Constraint(at.to_string());
        if matches!(v, Value::Null) {
            // CORE-7.18.3.7-001: NULL is valid for nullable data.
            return if self.nullable { Ok(()) } else { Err(wrong()) };
        }
        match self.kind {
            Kind::Bool => matches!(v, Value::Bool(_)).then_some(()).ok_or_else(wrong),
            Kind::UInt(bytes) => {
                let Value::Unsigned(n) = *v else {
                    return Err(wrong());
                };
                let max = uint_max(bytes, self.nullable);
                if n as u128 > max || !self.constraint.allows(n as i128) {
                    return Err(cons());
                }
                Ok(())
            }
            Kind::Int(bytes) => {
                let n = match *v {
                    Value::Signed(n) => n as i128,
                    // A non-negative value may arrive as a TLV unsigned
                    // integer; the TLV integer form is the sender's choice
                    // only in width, but tolerate it as the same number.
                    Value::Unsigned(n) => n as i128,
                    _ => return Err(wrong()),
                };
                let (lo, hi) = int_range(bytes, self.nullable);
                if n < lo || n > hi || !self.constraint.allows(n) {
                    return Err(cons());
                }
                Ok(())
            }
            Kind::Single => matches!(v, Value::F32(_)).then_some(()).ok_or_else(wrong),
            Kind::Double => matches!(v, Value::F64(_)).then_some(()).ok_or_else(wrong),
            Kind::Bitmap { bytes, bits } => {
                let Value::Unsigned(n) = *v else {
                    return Err(wrong());
                };
                let width = 8 * bytes as u32;
                if width < 64 && n >> width != 0 {
                    return Err(cons());
                }
                // CORE-7.19.1.2-004: a nullable bitmap never uses its MSB.
                if self.nullable && n >> (width - 1) & 1 == 1 {
                    return Err(cons());
                }
                let mut defined: u64 = 0;
                for b in bits {
                    if bit_allowed(b.conformance, c) {
                        let mask = if b.width >= 64 {
                            u64::MAX
                        } else {
                            (1u64 << b.width) - 1
                        };
                        defined |= mask << b.bit;
                    }
                }
                if n & !defined != 0 {
                    return Err(cons());
                }
                Ok(())
            }
            Kind::Enum { bytes, values } => {
                let Value::Unsigned(n) = *v else {
                    return Err(wrong());
                };
                if n as u128 > uint_max(bytes, self.nullable) {
                    return Err(cons());
                }
                // CORE-7.19.2.19-006 / CORE-7.18.3.8-001: an undefined or
                // unsupported value is a constraint error.
                let ok = values
                    .iter()
                    .any(|e| u64::from(e.value) == n && enum_value_allowed(e.conformance, c));
                if !ok {
                    return Err(cons());
                }
                Ok(())
            }
            Kind::OctStr => {
                let Value::Bytes(b) = v else {
                    return Err(wrong());
                };
                self.length(b.len(), at)
            }
            Kind::String(max_cp) => {
                // CORE-7.19.2.40-001 / -002: UTF-8 without truncated code
                // points; the TLV reader has already checked validity.
                let Value::Utf8(s) = v else {
                    return Err(wrong());
                };
                self.length(s.len(), at)?;
                // CORE-7.18.3.6-002: no more than z code points.
                if max_cp.is_some_and(|z| s.chars().count() > z as usize) {
                    return Err(cons());
                }
                Ok(())
            }
            Kind::List(entry) => {
                let Value::Array(m) = v else {
                    return Err(wrong());
                };
                self.length(m.len(), at)?;
                for (i, e) in m.iter().enumerate() {
                    // CORE-7.19.1.8-005: an entry SHALL NOT be NULL.
                    if matches!(e.value, Value::Null) {
                        return Err(Invalid::WrongType(format!("{at}[{i}]")));
                    }
                    entry.check(&e.value, c, &format!("{at}[{i}]"))?;
                }
                Ok(())
            }
            Kind::Struct(s) => {
                let Value::Structure(m) = v else {
                    return Err(wrong());
                };
                s.check(m, c, at)
            }
        }
    }

    fn length(&self, len: usize, at: &str) -> Result<(), Invalid> {
        if len > MAX_COUNT {
            return Err(Invalid::Constraint(at.to_string()));
        }
        // CORE-7.18.1-005 / CORE-7.18.3.7-002 / -003: a zero length is
        // always allowed for nullable strings and lists.
        if len == 0 && self.nullable {
            return Ok(());
        }
        if !self.constraint.allows(len as i128) {
            return Err(Invalid::Constraint(at.to_string()));
        }
        Ok(())
    }
}

/// The conformance context inside a struct: a field's conformance may
/// name a sibling field (7.3.3), which exists when the value carries it.
struct FieldsCtx<'a> {
    def: &'a StructDef,
    m: &'a [weft_tlv::Element],
    outer: &'a dyn Context,
}

impl Context for FieldsCtx<'_> {
    fn feature(&self, name: &str) -> Option<bool> {
        self.outer.feature(name)
    }
    fn element(&self, name: &str) -> bool {
        match self.def.fields.iter().find(|f| f.name == name) {
            Some(f) => self.m.iter().any(|e| Some(e.tag) == mei::field_tag(f.id)),
            None => self.outer.element(name),
        }
    }
    fn value(&self, name: &str) -> Option<super::conformance::Value> {
        self.outer.value(name)
    }
    fn revision(&self) -> u16 {
        self.outer.revision()
    }
}

impl StructDef {
    fn check(&self, m: &[weft_tlv::Element], c: &Check<'_>, at: &str) -> Result<(), Invalid> {
        let fields = FieldsCtx {
            def: self,
            m,
            outer: c.ctx,
        };
        let inner = Check { ctx: &fields };
        for f in self.fields {
            let present = m.iter().find(|e| Some(e.tag) == mei::field_tag(f.id));
            let path = format!("{at}.{}", f.name);
            match present {
                Some(e) => f.ty.check(&e.value, c, &path)?,
                None => {
                    if field_required(f.conformance, &inner) {
                        return Err(Invalid::MissingField(path));
                    }
                }
            }
        }
        // CORE-7.4.1-001: unknown fields are ignored. The FabricIndex of a
        // fabric-scoped struct, if present, is checked for its type only;
        // the server replaces it (7.19.1.9).
        if self.fabric_scoped
            && let Some(e) = m
                .iter()
                .find(|e| e.tag == Tag::Context(FABRIC_INDEX_FIELD as u8))
            && !matches!(e.value, Value::Unsigned(_) | Value::Null)
        {
            return Err(Invalid::WrongType(format!("{at}.FabricIndex")));
        }
        Ok(())
    }
}

fn field_required(conf: &str, c: &Check<'_>) -> bool {
    match Conformance::parse(conf)
        .ok()
        .and_then(|x| x.evaluate(c.ctx))
    {
        // Blank inherits from the parent: present when the parent is.
        None => true,
        Some(s) => s == Status::Mandatory,
    }
}

fn bit_allowed(conf: &str, c: &Check<'_>) -> bool {
    match Conformance::parse(conf)
        .ok()
        .and_then(|x| x.evaluate(c.ctx))
    {
        None => true,
        Some(s) => s.allowed(),
    }
}

fn enum_value_allowed(conf: &str, c: &Check<'_>) -> bool {
    bit_allowed(conf, c)
}

/// `minOf(x, y, …)` (7.18.3.2): the smallest of the values. `None` if there
/// are none, or one is not a numerical value (a boolean or NULL), which an
/// expression may not use.
pub fn min_of(values: &[super::conformance::Value]) -> Option<i128> {
    numerical(values)?.into_iter().min()
}

/// `maxOf(x, y, …)` (7.18.3.2): the largest of the values, under the rules
/// of [`min_of`].
pub fn max_of(values: &[super::conformance::Value]) -> Option<i128> {
    numerical(values)?.into_iter().max()
}

fn numerical(values: &[super::conformance::Value]) -> Option<Vec<i128>> {
    values
        .iter()
        .map(|v| match v {
            super::conformance::Value::Number(n) => Some(*n),
            _ => None,
        })
        .collect()
}

/// The largest value of an unsigned type of `bytes` bytes (7.19.1.3): one
/// less when nullable, the top value being NULL's.
pub fn uint_max(bytes: u8, nullable: bool) -> u128 {
    let max = (1u128 << (8 * bytes as u32)) - 1;
    if nullable { max - 1 } else { max }
}

/// The range of a signed type of `bytes` bytes (7.19.1.4): the lowest value
/// is NULL's when nullable.
pub fn int_range(bytes: u8, nullable: bool) -> (i128, i128) {
    let half = 1i128 << (8 * bytes as u32 - 1);
    (if nullable { -half + 1 } else { -half }, half - 1)
}

/// The textual part of a character string: the code points before the
/// first INFORMATION SEPARATOR 1 (7.19.2.40).
pub fn textual(s: &str) -> &str {
    s.split(INFORMATION_SEPARATOR_1).next().unwrap_or("")
}

/// Whether Weft may produce this string (CORE-7.19.2.40-006: no
/// INFORMATION SEPARATOR 1).
pub fn producible(s: &str) -> bool {
    !s.contains(INFORMATION_SEPARATOR_1)
}

/// Encodes an IPv6 prefix (7.19.2.44): the length octet then the minimal
/// number of prefix octets.
pub fn encode_ipv6_prefix(addr: [u8; 16], len: u8) -> Vec<u8> {
    let len = len.min(128);
    let n = (len as usize).div_ceil(8);
    let mut v = Vec::with_capacity(1 + n);
    v.push(len);
    v.extend_from_slice(&addr[..n]);
    if !len.is_multiple_of(8) {
        let last = v.len() - 1;
        v[last] &= 0xFFu8 << (8 - len % 8);
    }
    v
}

/// Decodes an IPv6 prefix, allowing unused trailing zero octets.
pub fn decode_ipv6_prefix(b: &[u8]) -> Option<([u8; 16], u8)> {
    let (&len, rest) = b.split_first()?;
    if len > 128 || rest.len() > 16 || rest.len() < (len as usize).div_ceil(8) {
        return None;
    }
    let mut a = [0u8; 16];
    a[..rest.len()].copy_from_slice(rest);
    Some((a, len))
}

impl DataType {
    /// The value with each integer in the TLV element type its declared
    /// type takes: a signed integer for an int type, an unsigned one for
    /// uint, enum and bitmap types, whatever the number's sign (Core A.7,
    /// A.11.1). A strict reader refuses the other kind. Lists and structs
    /// are walked; anything that does not fit is left alone.
    pub fn conform(&self, v: Value) -> Value {
        match (&self.kind, v) {
            (Kind::Int(_), Value::Unsigned(n)) => match i64::try_from(n) {
                Ok(n) => Value::Signed(n),
                Err(_) => Value::Unsigned(n),
            },
            (Kind::UInt(_) | Kind::Enum { .. } | Kind::Bitmap { .. }, Value::Signed(n)) => {
                match u64::try_from(n) {
                    Ok(n) => Value::Unsigned(n),
                    Err(_) => Value::Signed(n),
                }
            }
            (Kind::List(entry), Value::Array(items)) => Value::Array(
                items
                    .into_iter()
                    .map(|e| Element {
                        tag: e.tag,
                        value: entry.conform(e.value),
                    })
                    .collect(),
            ),
            (Kind::Struct(sd), v @ Value::Structure(_)) => conform_fields(sd.fields, v),
            (_, v) => v,
        }
    }

    /// Whether every integer in the value has the TLV element type its
    /// declared type takes ([`DataType::conform`]); the path of the first
    /// that does not, if any.
    pub fn integer_kinds(&self, v: &Value) -> Result<(), String> {
        self.kinds_at(v, "")
    }

    fn kinds_at(&self, v: &Value, at: &str) -> Result<(), String> {
        match (&self.kind, v) {
            (Kind::Int(_), Value::Unsigned(_)) => Err(format!("{at}: int sent unsigned")),
            (Kind::UInt(_) | Kind::Enum { .. } | Kind::Bitmap { .. }, Value::Signed(_)) => {
                Err(format!("{at}: uint sent signed"))
            }
            (Kind::List(entry), Value::Array(items)) => items
                .iter()
                .enumerate()
                .try_for_each(|(i, e)| entry.kinds_at(&e.value, &format!("{at}[{i}]"))),
            (Kind::Struct(sd), Value::Structure(m)) => fields_kinds(sd.fields, m, at),
            _ => Ok(()),
        }
    }
}

/// [`DataType::conform`] for a struct's or a command's or event's fields.
pub fn conform_fields(fields: &[Field], v: Value) -> Value {
    let Value::Structure(m) = v else { return v };
    Value::Structure(
        m.into_iter()
            .map(|e| {
                let def =
                    super::mei::field_id(e.tag).and_then(|id| fields.iter().find(|f| f.id == id));
                match def {
                    Some(f) => Element {
                        tag: e.tag,
                        value: f.ty.conform(e.value),
                    },
                    None => e,
                }
            })
            .collect(),
    )
}

/// [`DataType::integer_kinds`] for fields.
pub fn integer_kinds_of_fields(fields: &[Field], v: &Value) -> Result<(), String> {
    match v {
        Value::Structure(m) => fields_kinds(fields, m, ""),
        _ => Ok(()),
    }
}

fn fields_kinds(fields: &[Field], m: &[Element], at: &str) -> Result<(), String> {
    for e in m {
        let def = super::mei::field_id(e.tag).and_then(|id| fields.iter().find(|f| f.id == id));
        if let Some(f) = def {
            f.ty.kinds_at(&e.value, &format!("{at}.{}", f.name))?;
        }
    }
    Ok(())
}

/// Validates command fields against their definitions (8.8.2.3 Invoke
/// Execution): `v` is the CommandFields structure.
pub fn validate_fields(fields: &'static [Field], v: &Value, c: &Check<'_>) -> Result<(), Invalid> {
    let Value::Structure(m) = v else {
        return Err(Invalid::WrongType(String::new()));
    };
    StructDef {
        name: "CommandFields",
        fields,
        fabric_scoped: false,
    }
    .check(m, c, "")
}

#[cfg(test)]
mod expression_tests {
    use super::super::conformance::Value as V;
    use super::{max_of, min_of};

    // minOf and maxOf take numerical values only.
    // req: CORE-7.18.3.2-001
    #[test]
    fn min_of_and_max_of() {
        assert_eq!(
            min_of(&[V::Number(5), V::Number(-3), V::Number(9)]),
            Some(-3)
        );
        assert_eq!(max_of(&[V::Number(10), V::Number(4)]), Some(10));
        assert_eq!(max_of(&[V::Number(10), V::Number(12)]), Some(12));
        assert_eq!(min_of(&[]), None);
        assert_eq!(max_of(&[V::Number(1), V::Null]), None);
        assert_eq!(min_of(&[V::Bool(true), V::Number(2)]), None);
    }
}
