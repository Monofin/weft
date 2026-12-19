//! Matter's use of DNS-SD (4.3): service types and subtypes, instance and
//! host names, the TXT keys of Commissionable Node, Operational and
//! Commissioner Discovery, the Rotating Device Identifier and the
//! Extended Data that carries it (5.4.2.4.4).
//!
//! Every TXT key is written as the spec says and read strictly: a value
//! that breaks its format is dropped as though the key were absent, which
//! for each key is what the spec asks of a reader (CORE-4.3.1.5,
//! CORE-4.3.4-001, -004, -007, -010, -018). Keys a reader does not know
//! are ignored (CORE-4.3.1.4, CORE-4.3.2.6-002, CORE-4.3.3-010).

use std::fmt;
use std::time::Duration;

use weft_crypto::{Drbg, kdf};
use weft_message::MrpParameters;
use weft_tlv::{Element, Tag, Value, Writer};

use crate::wire::{Name, WireError};

/// The Multicast DNS service domain (CORE-4.3.1-008, CORE-4.3.2.4-001,
/// CORE-4.3.3-004).
pub const LOCAL_DOMAIN: &str = "local";
/// The Commissionable Node Discovery service type (4.3.1).
pub const COMMISSIONABLE_SERVICE: &str = "_matterc._udp";
/// The Operational Discovery service type (4.3.2.3).
pub const OPERATIONAL_SERVICE: &str = "_matter._tcp";
/// The Commissioner Discovery service type (4.3.3).
pub const COMMISSIONER_SERVICE: &str = "_matterd._udp";

/// The largest SII and SAI value, one hour (CORE-4.3.4-003, -006).
pub const MAX_INTERVAL_MS: u32 = 3_600_000;
/// The largest SAT value (CORE-4.3.4-009).
pub const MAX_ACTIVE_THRESHOLD_MS: u32 = 65_535;
/// The longest DN value, in octets (4.3.1.9).
pub const MAX_DEVICE_NAME_LEN: usize = 32;
/// The longest PI value, in octets (4.3.1.12).
pub const MAX_PAIRING_INSTRUCTION_LEN: usize = 128;
/// The longest Rotating Device Identifier the RI key carries: 100
/// hexadecimal characters (4.3.1.10).
pub const MAX_ROTATING_ID_LEN: usize = 50;
/// The largest discriminator: 12 bits (4.3.1.5).
pub const MAX_DISCRIMINATOR: u16 = 0x0fff;

/// Why a Matter record could not be built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatterTxtError {
    /// The discriminator does not fit in 12 bits.
    Discriminator,
    /// DN is longer than 32 octets.
    DeviceName,
    /// RI is longer than 50 octets.
    RotatingId,
    /// PH is 0, PI is longer than 128 octets, PI is given without a PH
    /// bit that uses it, PH has a bit that needs PI and no PI is given, or
    /// PH has more than one bit that needs it.
    PairingInstruction,
    /// A JF value that Table 6 does not allow, or JF without VP.
    JointFabric,
    /// SII or SAI above one hour, or SAT above 65535 ms.
    Mrp,
    /// A link-layer address that is neither 48 nor 64 bits.
    LinkAddress,
    /// A name could not be formed.
    Name(WireError),
}

impl fmt::Display for MatterTxtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Discriminator => f.write_str("discriminator exceeds 12 bits"),
            Self::DeviceName => f.write_str("DN exceeds 32 octets"),
            Self::RotatingId => f.write_str("RI exceeds 50 octets"),
            Self::PairingInstruction => f.write_str("PI does not match PH"),
            Self::JointFabric => f.write_str("invalid JF value"),
            Self::Mrp => f.write_str("MRP value out of range"),
            Self::LinkAddress => f.write_str("link-layer address must be 6 or 8 octets"),
            Self::Name(e) => write!(f, "name: {e}"),
        }
    }
}

impl std::error::Error for MatterTxtError {}

impl From<WireError> for MatterTxtError {
    fn from(e: WireError) -> Self {
        Self::Name(e)
    }
}

/// A service type name in the `.local` domain, such as
/// `_matterc._udp.local`.
pub fn service_name(service: &str) -> Name {
    // The service type constants are valid names.
    Name::parse(&format!("{service}.{LOCAL_DOMAIN}")).expect("valid service type")
}

/// The name of a subtype of a service: `<subtype>._sub.<service>`.
pub fn subtype_name(subtype: &str, service: &Name) -> Result<Name, WireError> {
    service.prepend(b"_sub")?.prepend(subtype.as_bytes())
}

/// The host name built from a 48-bit MAC address or a 64-bit MAC
/// Extended Address: twelve or sixteen upper-case hexadecimal characters
/// in `.local` (4.3.1.1, CORE-4.3.2.4-003).
pub fn host_name(link_address: &[u8]) -> Result<Name, MatterTxtError> {
    if link_address.len() != 6 && link_address.len() != 8 {
        return Err(MatterTxtError::LinkAddress);
    }
    Ok(Name::from_labels([
        hex_upper(link_address).as_bytes(),
        LOCAL_DOMAIN.as_bytes(),
    ])?)
}

/// A fresh Commissionable Node instance name: a pseudo-random 64-bit
/// value as sixteen upper-case hexadecimal characters (CORE-4.3.1-001).
pub fn random_instance_name(drbg: &mut Drbg) -> String {
    let mut b = [0u8; 8];
    drbg.generate(&mut b, b"instance name");
    hex_upper(&b)
}

/// The Operational Discovery instance name: compressed fabric ID and node
/// ID, each as sixteen upper-case hexadecimal characters, joined by a
/// hyphen (4.3.2.1).
pub fn operational_instance_name(compressed_fabric_id: u64, node_id: u64) -> String {
    format!("{compressed_fabric_id:016X}-{node_id:016X}")
}

/// Reads an Operational Discovery instance name back into its compressed
/// fabric ID and node ID.
pub fn parse_operational_instance_name(name: &str) -> Option<(u64, u64)> {
    let (c, n) = name.split_once('-')?;
    let hex16 = |s: &str| {
        (s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| u64::from_str_radix(s, 16).ok())
            .flatten()
    };
    Some((hex16(c)?, hex16(n)?))
}

/// The `_I<hhhh>` subtype for a compressed fabric ID (4.3.2.3).
pub fn fabric_subtype(compressed_fabric_id: u64) -> String {
    format!("_I{compressed_fabric_id:016X}")
}

fn hex_upper(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

/// Reads a variable-length decimal number with no leading zeroes and at
/// most `max_digits` digits.
fn decimal(v: &[u8], max_digits: usize) -> Option<u64> {
    if v.is_empty() || v.len() > max_digits || !v.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if v.len() > 1 && v[0] == b'0' {
        return None;
    }
    std::str::from_utf8(v).ok()?.parse().ok()
}

fn pair(key: &str, value: impl fmt::Display) -> Vec<u8> {
    format!("{key}={value}").into_bytes()
}

/// Splits TXT strings into keys and values. A string without `=` is a key
/// with no value (RFC 6763, 6.4); only the first instance of a key counts
/// (RFC 6763, 6.4). Keys compare without regard to case.
fn entries(txt: &[Vec<u8>]) -> Vec<(String, Option<&[u8]>)> {
    let mut out: Vec<(String, Option<&[u8]>)> = Vec::new();
    for s in txt {
        let (k, v) = match s.iter().position(|&b| b == b'=') {
            Some(i) => (&s[..i], Some(&s[i + 1..])),
            None => (&s[..], None),
        };
        if k.is_empty() {
            continue;
        }
        let k = String::from_utf8_lossy(k).to_ascii_uppercase();
        if !out.iter().any(|(e, _)| *e == k) {
            out.push((k, v));
        }
    }
    out
}

fn value<'a>(e: &[(String, Option<&'a [u8]>)], key: &str) -> Option<&'a [u8]> {
    e.iter().find(|(k, _)| k == key).and_then(|(_, v)| *v)
}

/// The VP key: a Vendor ID, optionally with a Product ID (4.3.1.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VendorProduct {
    /// Vendor ID.
    pub vendor_id: u16,
    /// Product ID, if given.
    pub product_id: Option<u16>,
}

impl VendorProduct {
    fn encode(&self) -> String {
        match self.product_id {
            Some(p) => format!("{}+{p}", self.vendor_id),
            None => self.vendor_id.to_string(),
        }
    }

    fn parse(v: &[u8]) -> Option<Self> {
        let num = |s: &[u8]| decimal(s, 5).and_then(|n| u16::try_from(n).ok());
        match v.iter().position(|&b| b == b'+') {
            Some(i) => Some(Self {
                vendor_id: num(&v[..i])?,
                product_id: Some(num(&v[i + 1..])?),
            }),
            None => Some(Self {
                vendor_id: num(v)?,
                product_id: None,
            }),
        }
    }
}

/// The keys common to every discovery method (4.3.4) apart from T, which
/// only Operational Discovery uses (CORE-4.3.4-012).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CommonTxt {
    /// SII: SESSION_IDLE_INTERVAL in milliseconds.
    pub idle_interval_ms: Option<u32>,
    /// SAI: SESSION_ACTIVE_INTERVAL in milliseconds.
    pub active_interval_ms: Option<u32>,
    /// SAT: SESSION_ACTIVE_THRESHOLD in milliseconds.
    pub active_threshold_ms: Option<u32>,
    /// ICD: whether a Long Idle Time capable ICD is operating as one.
    /// `None` for a Node without the Long Idle Time mode, which must not
    /// publish the key (CORE-4.3.4-017).
    pub long_idle_time: Option<bool>,
}

impl CommonTxt {
    /// The keys advertising `mrp`. Every value is published, defaults
    /// included, so a reader need not know the defaults it is spared.
    pub fn from_mrp(mrp: &MrpParameters) -> Self {
        let ms = |d: Duration| u32::try_from(d.as_millis()).unwrap_or(u32::MAX);
        Self {
            idle_interval_ms: Some(ms(mrp.idle_interval)),
            active_interval_ms: Some(ms(mrp.active_interval)),
            active_threshold_ms: Some(ms(mrp.active_threshold)),
            long_idle_time: None,
        }
    }

    /// The MRP parameters a reader uses: each advertised value, or the
    /// default where the key is absent or invalid (CORE-4.3.4-001, -004,
    /// -007).
    pub fn mrp(&self) -> MrpParameters {
        let d = MrpParameters::default();
        let ms = |v: Option<u32>, dflt| v.map_or(dflt, |v| Duration::from_millis(v.into()));
        MrpParameters {
            idle_interval: ms(self.idle_interval_ms, d.idle_interval),
            active_interval: ms(self.active_interval_ms, d.active_interval),
            active_threshold: ms(self.active_threshold_ms, d.active_threshold),
        }
    }

    fn check(&self) -> Result<(), MatterTxtError> {
        let over = |v: Option<u32>, max| v.is_some_and(|v| v > max);
        if over(self.idle_interval_ms, MAX_INTERVAL_MS)
            || over(self.active_interval_ms, MAX_INTERVAL_MS)
            || over(self.active_threshold_ms, MAX_ACTIVE_THRESHOLD_MS)
        {
            return Err(MatterTxtError::Mrp);
        }
        Ok(())
    }

    fn write(&self, out: &mut Vec<Vec<u8>>) {
        if let Some(v) = self.idle_interval_ms {
            out.push(pair("SII", v));
        }
        if let Some(v) = self.active_interval_ms {
            out.push(pair("SAI", v));
        }
        if let Some(v) = self.active_threshold_ms {
            out.push(pair("SAT", v));
        }
        if let Some(v) = self.long_idle_time {
            out.push(pair("ICD", u8::from(v)));
        }
    }

    fn read(e: &[(String, Option<&[u8]>)]) -> Self {
        let num = |k, max: u32| {
            value(e, k)
                .and_then(|v| decimal(v, 7))
                .and_then(|n| u32::try_from(n).ok())
                .filter(|&n| n <= max)
        };
        Self {
            idle_interval_ms: num("SII", MAX_INTERVAL_MS),
            active_interval_ms: num("SAI", MAX_INTERVAL_MS),
            active_threshold_ms: num("SAT", MAX_ACTIVE_THRESHOLD_MS),
            long_idle_time: match value(e, "ICD") {
                Some(b"0") => Some(false),
                Some(b"1") => Some(true),
                _ => None,
            },
        }
    }
}

/// The CM key (4.3.1.7).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CommissioningMode {
    /// CM=0: not in Commissioning Mode (Extended Discovery).
    #[default]
    Off,
    /// CM=1: in Commissioning Mode with the Commissionee's own Passcode.
    Basic,
    /// CM=2: in Commissioning Mode with a Passcode whose verifier came
    /// with OpenCommissioningWindow.
    Enhanced,
    /// CM=3: in Joint Fabric Commissioning Mode.
    JointFabric,
}

impl CommissioningMode {
    fn code(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Basic => 1,
            Self::Enhanced => 2,
            Self::JointFabric => 3,
        }
    }
}

/// PH bits whose meaning needs the PI key (PI Dependency M in Table 5).
pub const PH_NEEDS_PI: u32 =
    1 << 4 | 1 << 8 | 1 << 10 | 1 << 12 | 1 << 15 | 1 << 17 | 1 << 19 | 1 << 20 | 1 << 21 | 1 << 22;
/// PH bits whose meaning may use the PI key (PI Dependency O in Table 5).
pub const PH_MAY_USE_PI: u32 = 1 << 9 | 1 << 11 | 1 << 16 | 1 << 18;

/// Whether `pi` has the form Table 5 sets for the PH bit that needs it:
/// a number N for bits 8, 10, 12, 15, 17 and 19 (CORE-4.3.1.11-007 to
/// -012), `N,X,Y,Z` for bit 20 (CORE-4.3.1.11-013), `N,Z` or `N,Z,A` for
/// bit 21 (CORE-4.3.1.11-014) and `X,Y,Z,M[,N]` for bit 22
/// (CORE-4.3.1.11-015). A custom instruction (bit 4), or a PI serving only
/// optional bits, is free text. The spec's own examples leave some fields
/// blank (`5,,0x46`, `0,0,0,sequence`), so a blank field is accepted
/// wherever the text says a blank or zero leaves that aspect unspecified.
pub fn pairing_instruction_valid(ph: u32, pi: &str) -> bool {
    let num = |s: &str| decimal(s.as_bytes(), 10).is_some();
    let num_or_blank = |s: &str| s.is_empty() || num(s);
    let cec = |s: &str| {
        s.is_empty()
            || s.split(['&', '|']).all(|k| {
                k.strip_prefix("0x").is_some_and(|h| {
                    (1..=2).contains(&h.len()) && h.bytes().all(|b| b.is_ascii_hexdigit())
                })
            })
    };
    let f: Vec<&str> = pi.split(',').collect();
    let bit = (0..32).find(|b| ph & PH_NEEDS_PI & (1 << b) != 0);
    match bit {
        Some(8 | 10 | 12 | 15 | 17 | 19) => num(pi),
        Some(20) => f.len() == 4 && f.iter().all(|x| num(x)),
        Some(21) => {
            (f.len() == 2 || f.len() == 3)
                && num(f[0])
                && num_or_blank(f[1])
                && f.get(2).is_none_or(|a| cec(a))
        }
        Some(22) => {
            (f.len() == 4 || f.len() == 5)
                && f[..3].iter().all(|x| num_or_blank(x))
                && f[3].bytes().all(|b| b.is_ascii_alphabetic() || b == b' ')
                && f.get(4).is_none_or(|n| matches!(*n, "" | "ON" | "OFF"))
        }
        _ => true,
    }
}

/// The JF bits of Table 6.
pub mod joint_fabric {
    /// Capable of acting as a Joint Fabric Administrator.
    pub const AVAILABLE: u8 = 1 << 0;
    /// Acting as a Joint Fabric Administrator.
    pub const ADMINISTRATOR: u8 = 1 << 1;
    /// Acting as the Joint Fabric Anchor Administrator.
    pub const ANCHOR: u8 = 1 << 2;
    /// Acting as the Joint Fabric Datastore.
    pub const DATASTORE: u8 = 1 << 3;
}

/// Whether `jf` is a combination Table 6 and its notes allow: Available
/// alone, or Administrator with optionally Anchor, and Datastore only with
/// both. No bit at all is a node on a Joint Fabric that stopped
/// advertising its roles, as the anchor does while handing them over
/// (12.2.6 step 2.e); it is still capable, so the key stays (4.3.1.13).
fn joint_fabric_valid(jf: u8) -> bool {
    use joint_fabric::*;
    matches!(
        jf,
        0 | AVAILABLE
            | ADMINISTRATOR
            | 0x06 // ADMINISTRATOR | ANCHOR
            | 0x0e // ADMINISTRATOR | ANCHOR | DATASTORE
    )
}

/// The TXT record of Commissionable Node Discovery (4.3.1.4 to 4.3.1.13
/// and 4.3.4).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommissionableTxt {
    /// D: the full 12-bit discriminator, required (4.3.1.5). `None` only
    /// when read from a record with no valid D.
    pub discriminator: Option<u16>,
    /// VP.
    pub vendor_product: Option<VendorProduct>,
    /// CM.
    pub mode: CommissioningMode,
    /// DT: the primary device type.
    pub device_type: Option<u32>,
    /// DN: the advertisement name.
    pub device_name: Option<String>,
    /// RI: the Rotating Device Identifier.
    pub rotating_id: Option<Vec<u8>>,
    /// PH: the pairing hint bitmap.
    pub pairing_hint: Option<u32>,
    /// PI: the pairing instruction.
    pub pairing_instruction: Option<String>,
    /// JF: the Joint Fabric bitmap, present only on a Node able to be a
    /// Joint Fabric Administrator (CORE-4.3.1.13-001).
    pub joint_fabric: Option<u8>,
    /// The common keys.
    pub common: CommonTxt,
}

impl CommissionableTxt {
    /// Checks the record against the rules of 4.3.1.
    pub fn check(&self) -> Result<(), MatterTxtError> {
        if self.discriminator.is_none_or(|d| d > MAX_DISCRIMINATOR) {
            return Err(MatterTxtError::Discriminator);
        }
        if self
            .device_name
            .as_ref()
            .is_some_and(|n| n.len() > MAX_DEVICE_NAME_LEN)
        {
            return Err(MatterTxtError::DeviceName);
        }
        if self
            .rotating_id
            .as_ref()
            .is_some_and(|r| r.len() > MAX_ROTATING_ID_LEN)
        {
            return Err(MatterTxtError::RotatingId);
        }
        // PH=0 is illegal (CORE-4.3.1.11-017).
        if self.pairing_hint == Some(0) {
            return Err(MatterTxtError::PairingInstruction);
        }
        let ph = self.pairing_hint.unwrap_or(0);
        if (ph & PH_NEEDS_PI).count_ones() > 1 {
            return Err(MatterTxtError::PairingInstruction);
        }
        match &self.pairing_instruction {
            Some(pi) if pi.len() > MAX_PAIRING_INSTRUCTION_LEN => {
                return Err(MatterTxtError::PairingInstruction);
            }
            Some(_) if ph & (PH_NEEDS_PI | PH_MAY_USE_PI) == 0 => {
                return Err(MatterTxtError::PairingInstruction);
            }
            None if ph & PH_NEEDS_PI != 0 => return Err(MatterTxtError::PairingInstruction),
            Some(pi) if !pairing_instruction_valid(ph, pi) => {
                return Err(MatterTxtError::PairingInstruction);
            }
            _ => {}
        }
        if let Some(jf) = self.joint_fabric
            && (!joint_fabric_valid(jf) || self.vendor_product.is_none())
        {
            return Err(MatterTxtError::JointFabric);
        }
        self.common.check()
    }

    /// The TXT strings, after [`check`](Self::check).
    pub fn to_txt(&self) -> Result<Vec<Vec<u8>>, MatterTxtError> {
        self.check()?;
        let mut out = Vec::new();
        if let Some(d) = self.discriminator {
            out.push(pair("D", d));
        }
        if let Some(vp) = &self.vendor_product {
            out.push(pair("VP", vp.encode()));
        }
        out.push(pair("CM", self.mode.code()));
        if let Some(dt) = self.device_type {
            out.push(pair("DT", dt));
        }
        if let Some(dn) = &self.device_name {
            out.push(pair("DN", dn));
        }
        if let Some(ri) = &self.rotating_id {
            out.push(pair("RI", hex_upper(ri)));
        }
        if let Some(ph) = self.pairing_hint {
            out.push(pair("PH", ph));
        }
        if let Some(pi) = &self.pairing_instruction {
            out.push(pair("PI", pi));
        }
        if let Some(jf) = self.joint_fabric {
            out.push(pair("JF", jf));
        }
        self.common.write(&mut out);
        Ok(out)
    }

    /// Reads a TXT record, keeping each key whose value is valid.
    pub fn parse(txt: &[Vec<u8>]) -> Self {
        let e = entries(txt);
        let utf8 = |k, max| {
            value(&e, k)
                .filter(|v| v.len() <= max)
                .and_then(|v| std::str::from_utf8(v).ok())
                .map(str::to_owned)
        };
        Self {
            discriminator: value(&e, "D")
                .and_then(|v| decimal(v, 4))
                .and_then(|n| u16::try_from(n).ok())
                .filter(|&d| d <= MAX_DISCRIMINATOR),
            vendor_product: value(&e, "VP").and_then(VendorProduct::parse),
            mode: match value(&e, "CM") {
                Some(b"1") => CommissioningMode::Basic,
                Some(b"2") => CommissioningMode::Enhanced,
                Some(b"3") => CommissioningMode::JointFabric,
                _ => CommissioningMode::Off,
            },
            device_type: value(&e, "DT")
                .and_then(|v| decimal(v, 10))
                .and_then(|n| u32::try_from(n).ok()),
            device_name: utf8("DN", MAX_DEVICE_NAME_LEN),
            rotating_id: value(&e, "RI").and_then(|v| {
                (v.len() % 2 == 0
                    && v.len() <= 2 * MAX_ROTATING_ID_LEN
                    && v.iter()
                        .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(b)))
                .then(|| {
                    v.chunks(2)
                        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap_or("00"), 16))
                        .collect::<Result<Vec<u8>, _>>()
                        .ok()
                })
                .flatten()
            }),
            pairing_hint: value(&e, "PH")
                .and_then(|v| decimal(v, 10))
                .and_then(|n| u32::try_from(n).ok())
                .filter(|&n| n != 0),
            pairing_instruction: utf8("PI", MAX_PAIRING_INSTRUCTION_LEN),
            joint_fabric: value(&e, "JF")
                .and_then(|v| decimal(v, 3))
                .and_then(|n| u8::try_from(n).ok()),
            common: CommonTxt::read(&e),
        }
    }

    /// The subtypes to publish with this record (4.3.1.3): `_L` and `_S`
    /// always, `_V` with a Vendor ID, `_T` with a device type, and `_CM`
    /// only in Commissioning Mode.
    pub fn subtypes(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(d) = self.discriminator {
            out.push(format!("_L{d}"));
            out.push(format!("_S{}", d >> 8));
        }
        if let Some(vp) = &self.vendor_product {
            out.push(format!("_V{}", vp.vendor_id));
        }
        if let Some(dt) = self.device_type {
            out.push(format!("_T{dt}"));
        }
        if self.mode != CommissioningMode::Off {
            out.push("_CM".into());
        }
        out
    }
}

/// The T key bitmap (Table 7).
pub mod transport {
    /// Deprecated: always 0 when sent, ignored when read
    /// (CORE-4.3.4-013).
    pub const RESERVED: u16 = 1 << 0;
    /// TCP Client.
    pub const TCP_CLIENT: u16 = 1 << 1;
    /// TCP Server.
    pub const TCP_SERVER: u16 = 1 << 2;
}

/// The TXT record of Operational Discovery (4.3.2.6, 4.3.2.7, 4.3.4).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OperationalTxt {
    /// The common keys.
    pub common: CommonTxt,
    /// T: additional transports. Bit 0 is never sent and never read.
    pub transports: u16,
    /// IC: whether the Node is waiting for CommissioningComplete during
    /// NFC-based commissioning. `None` publishes no IC key.
    pub incomplete_commissioning: Option<bool>,
}

impl OperationalTxt {
    /// The TXT strings. T is sent only when some transport bit is set, as
    /// its absence means T=0 (CORE-4.3.4-010).
    pub fn to_txt(&self) -> Result<Vec<Vec<u8>>, MatterTxtError> {
        self.common.check()?;
        let mut out = Vec::new();
        self.common.write(&mut out);
        let t = self.transports & !transport::RESERVED;
        if t != 0 {
            out.push(pair("T", t));
        }
        if let Some(ic) = self.incomplete_commissioning {
            out.push(pair("IC", u8::from(ic)));
        }
        Ok(out)
    }

    /// Reads a TXT record, keeping each key whose value is valid.
    pub fn parse(txt: &[Vec<u8>]) -> Self {
        let e = entries(txt);
        Self {
            common: CommonTxt::read(&e),
            transports: value(&e, "T")
                .and_then(|v| decimal(v, 5))
                .and_then(|n| u16::try_from(n).ok())
                .map_or(0, |t| t & !transport::RESERVED),
            incomplete_commissioning: match value(&e, "IC") {
                Some(b"0") => Some(false),
                Some(b"1") => Some(true),
                _ => None,
            },
        }
    }

    /// The subtypes to publish: `_I<cfid>`, and `_IC` while IC=1
    /// (CORE-4.3.2.7-001).
    pub fn subtypes(&self, compressed_fabric_id: u64) -> Vec<String> {
        let mut out = vec![fabric_subtype(compressed_fabric_id)];
        if self.incomplete_commissioning == Some(true) {
            out.push("_IC".into());
        }
        out
    }
}

/// The TXT record of Commissioner Discovery (4.3.3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommissionerTxt {
    /// VP.
    pub vendor_product: Option<VendorProduct>,
    /// DT.
    pub device_type: Option<u32>,
    /// DN.
    pub device_name: Option<String>,
    /// CP: support for the Commissioner Passcode feature; absent means
    /// no (CORE-4.3.3-008, -009).
    pub commissioner_passcode: bool,
    /// The common keys.
    pub common: CommonTxt,
}

impl CommissionerTxt {
    /// The TXT strings.
    pub fn to_txt(&self) -> Result<Vec<Vec<u8>>, MatterTxtError> {
        self.common.check()?;
        if self
            .device_name
            .as_ref()
            .is_some_and(|n| n.len() > MAX_DEVICE_NAME_LEN)
        {
            return Err(MatterTxtError::DeviceName);
        }
        let mut out = Vec::new();
        if let Some(vp) = &self.vendor_product {
            out.push(pair("VP", vp.encode()));
        }
        if let Some(dt) = self.device_type {
            out.push(pair("DT", dt));
        }
        if let Some(dn) = &self.device_name {
            out.push(pair("DN", dn));
        }
        if self.commissioner_passcode {
            out.push(pair("CP", 1));
        }
        self.common.write(&mut out);
        Ok(out)
    }

    /// Reads a TXT record.
    pub fn parse(txt: &[Vec<u8>]) -> Self {
        let e = entries(txt);
        Self {
            vendor_product: value(&e, "VP").and_then(VendorProduct::parse),
            device_type: value(&e, "DT")
                .and_then(|v| decimal(v, 10))
                .and_then(|n| u32::try_from(n).ok()),
            device_name: value(&e, "DN")
                .filter(|v| v.len() <= MAX_DEVICE_NAME_LEN)
                .and_then(|v| std::str::from_utf8(v).ok())
                .map(str::to_owned),
            commissioner_passcode: value(&e, "CP") == Some(b"1"),
            common: CommonTxt::read(&e),
        }
    }

    /// The subtypes: `_T` with a device type (4.3.3).
    pub fn subtypes(&self) -> Vec<String> {
        self.device_type
            .map(|dt| format!("_T{dt}"))
            .into_iter()
            .collect()
    }
}

/// The shortest persistent unique ID for the Rotating Device Identifier:
/// 128 bits (CORE-5.4.2.3.3-014).
pub const MIN_ROTATING_UNIQUE_ID_LEN: usize = 16;
/// The length of a Rotating Device Identifier from the algorithm of
/// 5.4.2.4.4.1: the 2-octet counter and 16 octets of KDF output.
pub const ROTATING_ID_LEN: usize = 18;

/// The Rotating Device Identifier Algorithm (5.4.2.4.4.1):
/// `counter ‖ KDF(uniqueId, counter, "RotatingDeviceID", 128)`, with the
/// counter little-endian in both places. `None` when the unique ID is
/// shorter than 128 bits.
pub fn rotating_device_id(unique_id: &[u8], counter: u16) -> Option<[u8; ROTATING_ID_LEN]> {
    if unique_id.len() < MIN_ROTATING_UNIQUE_ID_LEN {
        return None;
    }
    let salt = counter.to_le_bytes();
    let mut out = [0u8; ROTATING_ID_LEN];
    out[..2].copy_from_slice(&salt);
    kdf(unique_id, &salt, b"RotatingDeviceID", &mut out[2..]).ok()?;
    Some(out)
}

const ROTATING_ID_TAG: u8 = 0x00;

/// The Extended Data structure (5.4.2.4.4): an anonymous structure with
/// the Rotating Device Identifier under context tag 0.
pub fn extended_data(rotating_id: Option<&[u8]>) -> Vec<u8> {
    let mut w = Writer::new();
    // Writing a structure of one short octet string cannot fail.
    let _ = w.start_structure(Tag::Anonymous);
    if let Some(r) = rotating_id {
        let _ = w.bytes(Tag::Context(ROTATING_ID_TAG), r);
    }
    let _ = w.end_container();
    w.finish().unwrap_or_default()
}

/// Reads the Rotating Device Identifier from Extended Data, ignoring
/// members it does not know.
pub fn parse_extended_data(data: &[u8]) -> Option<Vec<u8>> {
    let top = Element::decode(data).ok()?;
    let Value::Structure(members) = top.value else {
        return None;
    };
    if top.tag != Tag::Anonymous {
        return None;
    }
    members.into_iter().find_map(|m| match m {
        Element {
            tag: Tag::Context(ROTATING_ID_TAG),
            value: Value::Bytes(b),
        } => Some(b),
        _ => None,
    })
}
