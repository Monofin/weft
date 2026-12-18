//! The measurement accuracy types shared by the measurement clusters that
//! use them (App 2.1.3): MeasurementTypeEnum,
//! MeasurementAccuracyRangeStruct and MeasurementAccuracyStruct.

use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_tlv::{Element, Value};

use super::ctx;
use crate::clusters::{ev, f};

/// MeasurementTypeEnum values (App 2.1.3.1).
pub mod measurement_type {
    #![allow(missing_docs)]
    pub const UNSPECIFIED: u16 = 0;
    pub const VOLTAGE: u16 = 1;
    pub const ACTIVE_CURRENT: u16 = 2;
    pub const REACTIVE_CURRENT: u16 = 3;
    pub const APPARENT_CURRENT: u16 = 4;
    pub const ACTIVE_POWER: u16 = 5;
    pub const REACTIVE_POWER: u16 = 6;
    pub const APPARENT_POWER: u16 = 7;
    pub const RMS_VOLTAGE: u16 = 8;
    pub const RMS_CURRENT: u16 = 9;
    pub const RMS_POWER: u16 = 10;
    pub const FREQUENCY: u16 = 11;
    pub const POWER_FACTOR: u16 = 12;
    pub const NEUTRAL_CURRENT: u16 = 13;
    pub const ELECTRICAL_ENERGY: u16 = 14;
    pub const REACTIVE_ENERGY: u16 = 15;
    pub const APPARENT_ENERGY: u16 = 16;
    pub const SOIL_MOISTURE: u16 = 17;
}

/// The bounds of RangeMin, RangeMax, MinMeasuredValue and
/// MaxMeasuredValue: -2^62 to 2^62.
pub const LIMIT: i64 = 1 << 62;

static TYPE_VALUES: [EnumValue; 18] = [
    ev(0, "Unspecified", "M"),
    ev(1, "Voltage", "M"),
    ev(2, "ActiveCurrent", "M"),
    ev(3, "ReactiveCurrent", "M"),
    ev(4, "ApparentCurrent", "M"),
    ev(5, "ActivePower", "M"),
    ev(6, "ReactivePower", "M"),
    ev(7, "ApparentPower", "M"),
    ev(8, "RMSVoltage", "M"),
    ev(9, "RMSCurrent", "M"),
    ev(10, "RMSPower", "M"),
    ev(11, "Frequency", "M"),
    ev(12, "PowerFactor", "M"),
    ev(13, "NeutralCurrent", "M"),
    ev(14, "ElectricalEnergy", "M"),
    ev(15, "ReactiveEnergy", "M"),
    ev(16, "ApparentEnergy", "M"),
    ev(17, "SoilMoisture", "M"),
];
/// MeasurementTypeEnum.
pub static MEASUREMENT_TYPE: DataType = DataType {
    kind: Kind::Enum {
        bytes: 2,
        values: &TYPE_VALUES,
    },
    nullable: false,
    constraint: Constraint::All,
};
static BOUNDED: DataType = t::INT64.constrained(Constraint::Range(-(1 << 62), 1 << 62));
static FIXED: DataType = t::UINT64.constrained(Constraint::Max((1 << 62) - 1));
static RANGE_FIELDS: [Field; 8] = [
    f(0, "RangeMin", &BOUNDED, "M"),
    f(1, "RangeMax", &BOUNDED, "M"),
    f(2, "PercentMax", &t::PERCENT100THS, "O.a+"),
    f(3, "PercentMin", &t::PERCENT100THS, "[PercentMax]"),
    f(4, "PercentTypical", &t::PERCENT100THS, "[PercentMin]"),
    f(5, "FixedMax", &FIXED, "O.a+"),
    f(6, "FixedMin", &t::UINT64, "[FixedMax]"),
    f(7, "FixedTypical", &t::UINT64, "[FixedMin]"),
];
static RANGE_STRUCT: StructDef = StructDef {
    name: "MeasurementAccuracyRangeStruct",
    fields: &RANGE_FIELDS,
    fabric_scoped: false,
};
static RANGE: DataType = DataType {
    kind: Kind::Struct(&RANGE_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static RANGES: DataType = DataType {
    kind: Kind::List(&RANGE),
    nullable: false,
    constraint: Constraint::Min(1),
};
static ACCURACY_FIELDS: [Field; 5] = [
    f(0, "MeasurementType", &MEASUREMENT_TYPE, "M"),
    f(1, "Measured", &t::BOOL, "M"),
    f(2, "MinMeasuredValue", &BOUNDED, "M"),
    f(3, "MaxMeasuredValue", &BOUNDED, "M"),
    f(4, "AccuracyRanges", &RANGES, "M"),
];
static ACCURACY_STRUCT: StructDef = StructDef {
    name: "MeasurementAccuracyStruct",
    fields: &ACCURACY_FIELDS,
    fabric_scoped: false,
};
/// MeasurementAccuracyStruct.
pub static ACCURACY: DataType = DataType {
    kind: Kind::Struct(&ACCURACY_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};

/// An accuracy over a range of values (MeasurementAccuracyRangeStruct,
/// App 2.1.3.2): a percentage of the true value, a fixed amount in the
/// measurement's unit, or both.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AccuracyRange {
    /// RangeMin.
    pub min: i64,
    /// RangeMax.
    pub max: i64,
    /// PercentMax, PercentMin and PercentTypical, in 0.01%; a lower one
    /// only with the one above it.
    pub percent: [Option<u16>; 3],
    /// FixedMax, FixedMin and FixedTypical; a lower one only with the one
    /// above it.
    pub fixed: [Option<u64>; 3],
}

impl AccuracyRange {
    /// Over `min` to `max`, within `percent_max` (0.01%).
    pub fn percent(min: i64, max: i64, percent_max: u16) -> Self {
        Self {
            min,
            max,
            percent: [Some(percent_max), None, None],
            fixed: [None; 3],
        }
    }

    /// Over `min` to `max`, within `fixed_max` of the true value.
    pub fn fixed(min: i64, max: i64, fixed_max: u64) -> Self {
        Self {
            min,
            max,
            percent: [None; 3],
            fixed: [Some(fixed_max), None, None],
        }
    }

    /// The field constraints and conformance (App 2.1.3.2): PercentMax or
    /// FixedMax or both; Min at most Typical at most Max; each lower one
    /// only with the one above.
    fn valid(&self) -> bool {
        let [pmax, pmin, ptyp] = self.percent;
        let [fmax, fmin, ftyp] = self.fixed;
        let chain = |max: Option<u64>, min: Option<u64>, typ: Option<u64>| {
            (min.is_none() || max.is_some())
                && (typ.is_none() || min.is_some())
                && match (max, min, typ) {
                    (Some(a), Some(b), Some(c)) => b <= c && c <= a,
                    (Some(a), Some(b), None) => b <= a,
                    _ => true,
                }
        };
        let p = |v: Option<u16>| v.map(u64::from);
        (pmax.is_some() || fmax.is_some())
            && self.percent.iter().flatten().all(|v| *v <= 10_000)
            && fmax.is_none_or(|v| v < (1 << 62))
            && chain(p(pmax), p(pmin), p(ptyp))
            && chain(fmax, fmin, ftyp)
            && self.min < self.max
    }

    fn value(&self) -> Value {
        let mut v = vec![
            ctx(0, Value::Signed(self.min)),
            ctx(1, Value::Signed(self.max)),
        ];
        for (i, p) in self.percent.iter().enumerate() {
            if let Some(p) = p {
                v.push(ctx(2 + i as u8, Value::Unsigned((*p).into())));
            }
        }
        for (i, x) in self.fixed.iter().enumerate() {
            if let Some(x) = x {
                v.push(ctx(5 + i as u8, Value::Unsigned(*x)));
            }
        }
        Value::Structure(v)
    }
}

/// The accuracy of a measurement (MeasurementAccuracyStruct, App
/// 2.1.3.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accuracy {
    /// MeasurementType ([`measurement_type`]).
    pub measurement_type: u16,
    /// Measured: directly measured, not estimated.
    pub measured: bool,
    /// MinMeasuredValue.
    pub min: i64,
    /// MaxMeasuredValue.
    pub max: i64,
    /// AccuracyRanges, in increasing order without gaps.
    pub ranges: Vec<AccuracyRange>,
}

impl Accuracy {
    /// Whether the struct keeps to App 2.1.3: values within -2^62 to 2^62,
    /// at least one range, each range valid and within the measured
    /// limits, the first starting at MinMeasuredValue, each next one
    /// starting one above the last one's end, the last ending at or
    /// below MaxMeasuredValue.
    pub fn valid(&self) -> bool {
        let bounded = |v: i64| (-LIMIT..=LIMIT).contains(&v);
        let (Some(first), Some(last)) = (self.ranges.first(), self.ranges.last()) else {
            return false;
        };
        usize::from(self.measurement_type) < TYPE_VALUES.len()
            && bounded(self.min)
            && bounded(self.max)
            && self.min < self.max
            && first.min == self.min
            && last.max <= self.max
            && self
                .ranges
                .iter()
                .all(|r| r.valid() && r.min >= self.min && r.max <= self.max && bounded(r.max))
            && self
                .ranges
                .windows(2)
                .all(|w| w[0].max.checked_add(1) == Some(w[1].min))
    }

    /// The struct's value.
    pub fn value(&self) -> Value {
        Value::Structure(vec![
            ctx(0, Value::Unsigned(self.measurement_type.into())),
            ctx(1, Value::Bool(self.measured)),
            ctx(2, Value::Signed(self.min)),
            ctx(3, Value::Signed(self.max)),
            ctx(
                4,
                Value::Array(
                    self.ranges
                        .iter()
                        .map(|r| Element::anonymous(r.value()))
                        .collect(),
                ),
            ),
        ])
    }
}
