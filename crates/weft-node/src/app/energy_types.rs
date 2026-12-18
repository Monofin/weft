//! The data types the Energy Management clusters share (App 9.1.3 to
//! 9.1.6): the unit a tariff is in, where a price comes from, and a power
//! threshold with its source.

use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_tlv::Value;

use super::ctx;
use super::quiet::{int, members};
use crate::clusters::{enum8, ev, f};

/// TariffUnitEnum (App 9.1.3).
pub mod tariff_unit {
    #![allow(missing_docs)]
    pub const KWH: u8 = 0;
    pub const KVAH: u8 = 1;
}

/// PowerThresholdSourceEnum (App 9.1.4).
pub mod power_threshold_source {
    #![allow(missing_docs)]
    pub const CONTRACT: u8 = 0x00;
    pub const REGULATOR: u8 = 0x01;
    pub const EQUIPMENT: u8 = 0x02;
}

/// TariffPriceTypeEnum (App 9.1.5): where a price comes from.
pub mod tariff_price_type {
    /// A standard tariff rate (App 9.1.5.1).
    pub const STANDARD: u8 = 0x00;
    /// A critical peak pricing event (9.1.5.2).
    pub const CRITICAL: u8 = 0x01;
    /// A virtual power plant event (9.1.5.3).
    pub const VIRTUAL: u8 = 0x02;
    /// An incentive event (9.1.5.4).
    pub const INCENTIVE: u8 = 0x03;
    /// Made from something other than a tariff, a carbon intensity say
    /// (9.1.5.5).
    pub const INCENTIVE_SIGNAL: u8 = 0x04;
}

static TARIFF_UNIT_VALUES: [EnumValue; 2] = [ev(0, "kWh", "M"), ev(1, "kVAh", "M")];
/// TariffUnitEnum.
pub(crate) static TARIFF_UNIT: DataType = enum8(&TARIFF_UNIT_VALUES);
/// TariffUnitEnum, nullable.
pub(crate) static TARIFF_UNIT_N: DataType = TARIFF_UNIT.nullable();

static SOURCE_VALUES: [EnumValue; 3] = [
    ev(0, "Contract", "M"),
    ev(1, "Regulator", "M"),
    ev(2, "Equipment", "M"),
];
static SOURCE_N: DataType = enum8(&SOURCE_VALUES).nullable();

static PRICE_TYPE_VALUES: [EnumValue; 5] = [
    ev(0, "Standard", "M"),
    ev(1, "Critical", "M"),
    ev(2, "Virtual", "M"),
    ev(3, "Incentive", "M"),
    ev(4, "IncentiveSignal", "M"),
];
/// TariffPriceTypeEnum.
pub(crate) static TARIFF_PRICE_TYPE: DataType = enum8(&PRICE_TYPE_VALUES);

static POWER_MVA: DataType = t::INT64;
static THRESHOLD_FIELDS: [Field; 3] = [
    f(0, "PowerThreshold", &t::POWER_MW, "O.b"),
    f(1, "ApparentPowerThreshold", &POWER_MVA, "O.b"),
    f(2, "PowerThresholdSource", &SOURCE_N, "M"),
];
static THRESHOLD_STRUCT: StructDef = StructDef {
    name: "PowerThresholdStruct",
    fields: &THRESHOLD_FIELDS,
    fabric_scoped: false,
};
/// PowerThresholdStruct, nullable.
pub(crate) static POWER_THRESHOLD_N: DataType = DataType {
    kind: Kind::Struct(&THRESHOLD_STRUCT),
    nullable: true,
    constraint: Constraint::All,
};

/// Whether `v` is a TariffUnitEnum value.
pub(crate) fn is_tariff_unit(v: u64) -> bool {
    v <= u64::from(tariff_unit::KVAH)
}

/// Whether `v` is a TariffPriceTypeEnum value.
pub(crate) fn is_price_type(v: u64) -> bool {
    v <= u64::from(tariff_price_type::INCENTIVE_SIGNAL)
}

/// A power threshold (PowerThresholdStruct, App 9.1.6): the most power
/// that can be drawn without overload, as real power in mW or apparent
/// power in mVA (one of the two), and why it is what it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Threshold {
    /// PowerThreshold, in mW.
    Power(i64),
    /// ApparentPowerThreshold, in mVA.
    Apparent(i64),
}

/// A PowerThresholdStruct.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowerThreshold {
    /// The threshold.
    pub threshold: Threshold,
    /// PowerThresholdSource; `None` when the reason is not known.
    pub source: Option<u8>,
}

impl PowerThreshold {
    /// The struct's value.
    pub fn value(&self) -> Value {
        let t = match self.threshold {
            Threshold::Power(p) => ctx(0, Value::Signed(p)),
            Threshold::Apparent(p) => ctx(1, Value::Signed(p)),
        };
        let s = self
            .source
            .map_or(Value::Null, |s| Value::Unsigned(s.into()));
        Value::Structure(vec![t, ctx(2, s)])
    }

    /// From a value: one threshold of the two, and a source of the enum
    /// or null.
    pub fn parse(v: &Value) -> Option<Self> {
        let m = members(v)?;
        if m.keys().any(|k| *k > 2) {
            return None;
        }
        let threshold = match (m.get(&0), m.get(&1)) {
            (Some(p), None) => Threshold::Power(int(p)?),
            (None, Some(p)) => Threshold::Apparent(int(p)?),
            _ => return None,
        };
        let source = match super::nullable(m.get(&2)?)? {
            None => None,
            Some(s) if s <= u64::from(power_threshold_source::EQUIPMENT) => Some(s as u8),
            Some(_) => return None,
        };
        Some(Self { threshold, source })
    }
}

/// A string of at most `max` bytes, or null.
pub(crate) fn nullable_string(v: &Value, max: usize) -> Option<Option<String>> {
    match v {
        Value::Null => Some(None),
        Value::Utf8(s) if s.len() <= max => Some(Some(s.clone())),
        _ => None,
    }
}
