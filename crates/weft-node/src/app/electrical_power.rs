//! The Electrical Power Measurement cluster (App 2.13): the power, voltage
//! and current the thing measures, and their ranges over its measurement
//! periods.
//!
//! The configuration lists the accuracy of each measurement type the
//! thing measures; each one brings its attribute (Voltage for Voltage,
//! and so on), ActivePower always. The application reports each reading
//! as it reads the thing, or null when it cannot; the node marks each
//! ready for report at most once a second. Reporting Ranges ends a
//! measurement period, with a MeasurementPeriodRanges event.

use std::collections::{BTreeMap, BTreeSet};

use weft_im::Status;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, EventDef, FeatureDef, InstanceConfig, quality,
};
use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_tlv::{Element, Value};

use super::accuracy::{Accuracy, AccuracyRange, LIMIT, MEASUREMENT_TYPE, measurement_type as mt};
use super::quiet::{Quiet, int, members, nullable_int};
use super::{Out, Part, ctx};
use crate::clusters::basic_information::event_def;
use crate::clusters::{ev, f};

/// Cluster ID.
pub const ID: u32 = 0x0090;
/// ClusterRevision (App 2.13.1).
pub const REVISION: u16 = 3;

/// Feature bits (App 2.13.4).
pub mod feature {
    /// DirectCurrent.
    pub const DIRC: u32 = 1 << 0;
    /// AlternatingCurrent.
    pub const ALTC: u32 = 1 << 1;
    /// PolyphasePower.
    pub const POLY: u32 = 1 << 2;
    /// Harmonics.
    pub const HARM: u32 = 1 << 3;
    /// PowerQuality.
    pub const PWRQ: u32 = 1 << 4;
}

/// Attribute IDs (App 2.13.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const POWER_MODE: u32 = 0x0000;
    pub const NUMBER_OF_MEASUREMENT_TYPES: u32 = 0x0001;
    pub const ACCURACY: u32 = 0x0002;
    pub const RANGES: u32 = 0x0003;
    pub const VOLTAGE: u32 = 0x0004;
    pub const ACTIVE_CURRENT: u32 = 0x0005;
    pub const REACTIVE_CURRENT: u32 = 0x0006;
    pub const APPARENT_CURRENT: u32 = 0x0007;
    pub const ACTIVE_POWER: u32 = 0x0008;
    pub const REACTIVE_POWER: u32 = 0x0009;
    pub const APPARENT_POWER: u32 = 0x000A;
    pub const RMS_VOLTAGE: u32 = 0x000B;
    pub const RMS_CURRENT: u32 = 0x000C;
    pub const RMS_POWER: u32 = 0x000D;
    pub const FREQUENCY: u32 = 0x000E;
    pub const HARMONIC_CURRENTS: u32 = 0x000F;
    pub const HARMONIC_PHASES: u32 = 0x0010;
    pub const POWER_FACTOR: u32 = 0x0011;
    pub const NEUTRAL_CURRENT: u32 = 0x0012;
}

/// Event IDs (App 2.13.7).
pub mod event {
    #![allow(missing_docs)]
    pub const MEASUREMENT_PERIOD_RANGES: u32 = 0x00;
}

/// PowerModeEnum (App 2.13.5.1).
pub mod power_mode {
    #![allow(missing_docs)]
    pub const UNKNOWN: u8 = 0;
    pub const DC: u8 = 1;
    pub const AC: u8 = 2;
}

/// Each measurement type with the attribute that carries its readings,
/// the feature the attribute needs beyond its own conformance, and the
/// attribute's range (App 2.13.6).
const READINGS: [(u16, u32, u32, i64, i64); 13] = [
    (mt::VOLTAGE, attr::VOLTAGE, 0, -LIMIT, LIMIT),
    (mt::ACTIVE_CURRENT, attr::ACTIVE_CURRENT, 0, -LIMIT, LIMIT),
    (
        mt::REACTIVE_CURRENT,
        attr::REACTIVE_CURRENT,
        feature::ALTC,
        -LIMIT,
        LIMIT,
    ),
    (
        mt::APPARENT_CURRENT,
        attr::APPARENT_CURRENT,
        feature::ALTC,
        -LIMIT,
        LIMIT,
    ),
    (mt::ACTIVE_POWER, attr::ACTIVE_POWER, 0, -LIMIT, LIMIT),
    (
        mt::REACTIVE_POWER,
        attr::REACTIVE_POWER,
        feature::ALTC,
        -LIMIT,
        LIMIT,
    ),
    (
        mt::APPARENT_POWER,
        attr::APPARENT_POWER,
        feature::ALTC,
        -LIMIT,
        LIMIT,
    ),
    (
        mt::RMS_VOLTAGE,
        attr::RMS_VOLTAGE,
        feature::ALTC,
        -LIMIT,
        LIMIT,
    ),
    (
        mt::RMS_CURRENT,
        attr::RMS_CURRENT,
        feature::ALTC,
        -LIMIT,
        LIMIT,
    ),
    (mt::RMS_POWER, attr::RMS_POWER, feature::ALTC, -LIMIT, LIMIT),
    (mt::FREQUENCY, attr::FREQUENCY, feature::ALTC, 0, 1_000_000),
    (
        mt::POWER_FACTOR,
        attr::POWER_FACTOR,
        feature::ALTC,
        -10_000,
        10_000,
    ),
    (
        mt::NEUTRAL_CURRENT,
        attr::NEUTRAL_CURRENT,
        feature::POLY,
        -LIMIT,
        LIMIT,
    ),
];

fn reading(measurement_type: u16) -> Option<&'static (u16, u32, u32, i64, i64)> {
    READINGS.iter().find(|r| r.0 == measurement_type)
}

fn reading_of(attribute: u32) -> Option<&'static (u16, u32, u32, i64, i64)> {
    READINGS.iter().find(|r| r.1 == attribute)
}

static FEATURES: [FeatureDef; 5] = [
    FeatureDef {
        bit: 0,
        code: "DIRC",
        name: "DirectCurrent",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 1,
        code: "ALTC",
        name: "AlternatingCurrent",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 2,
        code: "POLY",
        name: "PolyphasePower",
        conformance: "[ALTC]",
    },
    FeatureDef {
        bit: 3,
        code: "HARM",
        name: "Harmonics",
        conformance: "[ALTC]",
    },
    FeatureDef {
        bit: 4,
        code: "PWRQ",
        name: "PowerQuality",
        conformance: "[ALTC]",
    },
];

static MODE_VALUES: [EnumValue; 3] = [ev(0, "Unknown", "M"), ev(1, "DC", "M"), ev(2, "AC", "M")];
static POWER_MODE: DataType = DataType {
    kind: Kind::Enum {
        bytes: 1,
        values: &MODE_VALUES,
    },
    nullable: false,
    constraint: Constraint::All,
};
static COUNT: DataType = t::UINT8.constrained(Constraint::Max(32));
static ACCURACIES: DataType = DataType {
    kind: Kind::List(&super::accuracy::ACCURACY),
    nullable: false,
    constraint: Constraint::Desc,
};

static BOUNDED: DataType = t::INT64.constrained(Constraint::Range(-(1 << 62), 1 << 62));
static END_TIMESTAMP: DataType = t::EPOCH_S.constrained(Constraint::Desc);
static END_SYSTIME: DataType = t::SYSTIME_MS.constrained(Constraint::Desc);
static RANGE_FIELDS: [Field; 11] = [
    f(0, "MeasurementType", &MEASUREMENT_TYPE, "M"),
    f(1, "Min", &BOUNDED, "M"),
    f(2, "Max", &BOUNDED, "M"),
    f(3, "StartTimestamp", &t::EPOCH_S, "EndTimestamp"),
    f(4, "EndTimestamp", &END_TIMESTAMP, "desc"),
    f(5, "MinTimestamp", &t::EPOCH_S, "EndTimestamp"),
    f(6, "MaxTimestamp", &END_TIMESTAMP, "EndTimestamp"),
    f(7, "StartSystime", &t::SYSTIME_MS, "EndSystime"),
    f(8, "EndSystime", &END_SYSTIME, "desc"),
    f(9, "MinSystime", &t::SYSTIME_MS, "EndSystime"),
    f(10, "MaxSystime", &END_SYSTIME, "EndSystime"),
];
static RANGE_STRUCT: StructDef = StructDef {
    name: "MeasurementRangeStruct",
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
    constraint: Constraint::Desc,
};
static BOUNDED_N: DataType = BOUNDED.nullable();
static HARMONIC_FIELDS: [Field; 2] = [
    f(0, "Order", &t::UINT8.constrained(Constraint::Min(1)), "M"),
    f(1, "Measurement", &BOUNDED_N, "M"),
];
static HARMONIC_STRUCT: StructDef = StructDef {
    name: "HarmonicMeasurementStruct",
    fields: &HARMONIC_FIELDS,
    fabric_scoped: false,
};
static HARMONIC: DataType = DataType {
    kind: Kind::Struct(&HARMONIC_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static HARMONICS_N: DataType = DataType {
    kind: Kind::List(&HARMONIC),
    nullable: true,
    constraint: Constraint::Max(25),
};
static VOLTAGE_N: DataType = t::VOLTAGE_MV
    .constrained(Constraint::Range(-(1 << 62), 1 << 62))
    .nullable();
static AMPERAGE_N: DataType = t::AMPERAGE_MA
    .constrained(Constraint::Range(-(1 << 62), 1 << 62))
    .nullable();
static POWER_N: DataType = t::POWER_MW
    .constrained(Constraint::Range(-(1 << 62), 1 << 62))
    .nullable();
static FREQUENCY_N: DataType = t::INT64
    .constrained(Constraint::Range(0, 1_000_000))
    .nullable();
static FACTOR_N: DataType = t::INT64
    .constrained(Constraint::Range(-10_000, 10_000))
    .nullable();

const F: u16 = quality::FIXED;
const Q: u16 = quality::QUIETER_REPORTING;

static ATTRIBUTES: [AttributeDef; 19] = [
    AttributeDef::ro(attr::POWER_MODE, "PowerMode", &POWER_MODE, "M"),
    AttributeDef::ro(
        attr::NUMBER_OF_MEASUREMENT_TYPES,
        "NumberOfMeasurementTypes",
        &COUNT,
        "M",
    )
    .q(F),
    AttributeDef::ro(attr::ACCURACY, "Accuracy", &ACCURACIES, "M").q(F),
    AttributeDef::ro(attr::RANGES, "Ranges", &RANGES, "O").q(Q),
    AttributeDef::ro(attr::VOLTAGE, "Voltage", &VOLTAGE_N, "O").q(Q),
    AttributeDef::ro(attr::ACTIVE_CURRENT, "ActiveCurrent", &AMPERAGE_N, "O").q(Q),
    AttributeDef::ro(
        attr::REACTIVE_CURRENT,
        "ReactiveCurrent",
        &AMPERAGE_N,
        "[ALTC]",
    )
    .q(Q),
    AttributeDef::ro(
        attr::APPARENT_CURRENT,
        "ApparentCurrent",
        &AMPERAGE_N,
        "[ALTC]",
    )
    .q(Q),
    AttributeDef::ro(attr::ACTIVE_POWER, "ActivePower", &POWER_N, "M").q(Q),
    AttributeDef::ro(attr::REACTIVE_POWER, "ReactivePower", &POWER_N, "[ALTC]").q(Q),
    AttributeDef::ro(attr::APPARENT_POWER, "ApparentPower", &POWER_N, "[ALTC]").q(Q),
    AttributeDef::ro(attr::RMS_VOLTAGE, "RMSVoltage", &VOLTAGE_N, "[ALTC]").q(Q),
    AttributeDef::ro(attr::RMS_CURRENT, "RMSCurrent", &AMPERAGE_N, "[ALTC]").q(Q),
    AttributeDef::ro(attr::RMS_POWER, "RMSPower", &POWER_N, "[ALTC]").q(Q),
    AttributeDef::ro(attr::FREQUENCY, "Frequency", &FREQUENCY_N, "[ALTC]").q(Q),
    AttributeDef::ro(
        attr::HARMONIC_CURRENTS,
        "HarmonicCurrents",
        &HARMONICS_N,
        "HARM",
    )
    .q(Q),
    AttributeDef::ro(
        attr::HARMONIC_PHASES,
        "HarmonicPhases",
        &HARMONICS_N,
        "PWRQ",
    )
    .q(Q),
    AttributeDef::ro(attr::POWER_FACTOR, "PowerFactor", &FACTOR_N, "[ALTC]").q(Q),
    AttributeDef::ro(
        attr::NEUTRAL_CURRENT,
        "NeutralCurrent",
        &AMPERAGE_N,
        "[POLY]",
    )
    .q(Q),
];

static RANGES_EVENT: DataType = DataType {
    kind: Kind::List(&RANGE),
    nullable: false,
    constraint: Constraint::Desc,
};
static PERIOD_FIELDS: [Field; 1] = [f(0, "Ranges", &RANGES_EVENT, "M")];
static EVENTS: [EventDef; 1] = [event_def(
    event::MEASUREMENT_PERIOD_RANGES,
    "MeasurementPeriodRanges",
    Priority::Info,
    &PERIOD_FIELDS,
    "Ranges",
)];

/// The cluster definition (App 2.13).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Electrical Power Measurement",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &[],
    events: &EVENTS,
};

/// An Electrical Power Measurement cluster's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// DirectCurrent.
    pub direct: bool,
    /// AlternatingCurrent.
    pub alternating: bool,
    /// PolyphasePower, with AlternatingCurrent: NeutralCurrent may be
    /// measured.
    pub polyphase: bool,
    /// Harmonics, with AlternatingCurrent: HarmonicCurrents.
    pub harmonics: bool,
    /// PowerQuality, with AlternatingCurrent: HarmonicPhases.
    pub power_quality: bool,
    /// The accuracy of each measurement type measured, one each,
    /// ActivePower among them; each brings its attribute. At most 32.
    pub accuracy: Vec<Accuracy>,
    /// Ranges, and MeasurementPeriodRanges with it.
    pub ranges: bool,
}

impl Config {
    /// Single-phase AC with `accuracy` (0.01%) over each measurement's
    /// range: a smart plug. `measurements` are (MeasurementType, min,
    /// max); ActivePower among them.
    pub fn ac(measurements: &[(u16, i64, i64)], percent_max: u16) -> Self {
        Self {
            direct: false,
            alternating: true,
            polyphase: false,
            harmonics: false,
            power_quality: false,
            accuracy: measurements
                .iter()
                .map(|&(measurement_type, min, max)| Accuracy {
                    measurement_type,
                    measured: true,
                    min,
                    max,
                    ranges: vec![AccuracyRange::percent(min, max, percent_max)],
                })
                .collect(),
            ranges: false,
        }
    }

    fn features(&self) -> u32 {
        [
            (self.direct, feature::DIRC),
            (self.alternating, feature::ALTC),
            (self.polyphase, feature::POLY),
            (self.harmonics, feature::HARM),
            (self.power_quality, feature::PWRQ),
        ]
        .into_iter()
        .filter(|(on, _)| *on)
        .fold(0, |m, (_, b)| m | b)
    }
}

/// A MeasurementRangeStruct as reported: its type and the period's
/// bounds (App 2.13.5.3).
struct Range {
    measurement_type: u16,
    min: i64,
    max: i64,
    /// Start, End, Min and Max timestamps (epoch-s).
    utc: Option<[u64; 4]>,
    /// Start, End, Min and Max systimes (ms).
    sys: Option<[u64; 4]>,
}

impl Range {
    fn parse(v: &Value) -> Option<Self> {
        let m = members(v)?;
        if m.keys().any(|k| *k > 10) {
            return None;
        }
        let u = |n: u8| -> Option<Option<u64>> {
            m.get(&n).map_or(Some(None), |v| super::uint(v).map(Some))
        };
        // Each set of times is all there with its end, or not at all.
        let set = |first: u8, epoch: bool| -> Option<Option<[u64; 4]>> {
            let t = [u(first)?, u(first + 1)?, u(first + 2)?, u(first + 3)?];
            match t {
                [Some(s), Some(e), Some(lo), Some(hi)] => {
                    let fits = !epoch || [s, e, lo, hi].iter().all(|x| *x <= u32::MAX.into());
                    fits.then_some(Some([s, e, lo, hi]))
                }
                [None, None, None, None] => Some(None),
                _ => None,
            }
        };
        Some(Self {
            measurement_type: u16::try_from(super::uint(m.get(&0)?)?).ok()?,
            min: int(m.get(&1)?)?,
            max: int(m.get(&2)?)?,
            utc: set(3, true)?,
            sys: set(7, false)?,
        })
    }

    /// The constraints (App 2.13.5.3): values within -2^62 to 2^62, Min
    /// at most Max, an end, each end after its start, MaxTimestamp after
    /// MinTimestamp, and the Min and Max times within the period.
    fn valid(&self) -> bool {
        let times = |t: Option<[u64; 4]>| {
            t.is_none_or(|[s, e, lo, hi]| {
                e > s && hi > lo && (s..=e).contains(&lo) && (s..=e).contains(&hi)
            })
        };
        let bounded = |v: i64| (-LIMIT..=LIMIT).contains(&v);
        bounded(self.min)
            && bounded(self.max)
            && self.min <= self.max
            && (self.utc.is_some() || self.sys.is_some())
            && times(self.utc)
            && times(self.sys)
    }
}

#[derive(Clone)]
pub(crate) struct ElectricalPower {
    config: Config,
    mode: u8,
    readings: BTreeMap<u32, Value>,
    ranges: Vec<Element>,
    quiet: Quiet,
}

impl ElectricalPower {
    fn types(&self) -> BTreeSet<u16> {
        self.config
            .accuracy
            .iter()
            .map(|a| a.measurement_type)
            .collect()
    }

    fn supports(&self, attribute: u32) -> bool {
        let c = &self.config;
        match attribute {
            attr::POWER_MODE | attr::NUMBER_OF_MEASUREMENT_TYPES | attr::ACCURACY => true,
            attr::RANGES => c.ranges,
            attr::HARMONIC_CURRENTS => c.harmonics,
            attr::HARMONIC_PHASES => c.power_quality,
            a => reading_of(a).is_some_and(|r| self.types().contains(&r.0)),
        }
    }

    /// A HarmonicCurrents or HarmonicPhases list, or null (App
    /// 2.13.5.4): at most 25 entries, each an Order of at least 1 and a
    /// measurement within -2^62 to 2^62 or null.
    fn harmonics(v: &Value) -> Result<(), Status> {
        let Value::Array(list) = v else {
            return if *v == Value::Null {
                Ok(())
            } else {
                Err(Status::INVALID_DATA_TYPE)
            };
        };
        if list.len() > 25 {
            return Err(Status::CONSTRAINT_ERROR);
        }
        for e in list {
            let m = members(&e.value).ok_or(Status::INVALID_DATA_TYPE)?;
            let order = m
                .get(&0)
                .and_then(|v| super::uint(v))
                .ok_or(Status::INVALID_DATA_TYPE)?;
            let measurement = m
                .get(&1)
                .and_then(|v| nullable_int(v))
                .ok_or(Status::INVALID_DATA_TYPE)?;
            if m.keys().any(|k| *k > 1)
                || !(1..=255).contains(&order)
                || measurement.is_some_and(|x| !(-LIMIT..=LIMIT).contains(&x))
            {
                return Err(Status::CONSTRAINT_ERROR);
            }
        }
        Ok(())
    }

    /// A Ranges list (App 2.13.6.4): at most one entry for each
    /// measurement type the cluster measures.
    fn ranges(&self, v: &Value) -> Result<Vec<Element>, Status> {
        let Value::Array(list) = v else {
            return Err(Status::INVALID_DATA_TYPE);
        };
        let types = self.types();
        let mut seen = BTreeSet::new();
        for e in list {
            let r = Range::parse(&e.value).ok_or(Status::INVALID_DATA_TYPE)?;
            if !r.valid()
                || !types.contains(&r.measurement_type)
                || !seen.insert(r.measurement_type)
            {
                return Err(Status::CONSTRAINT_ERROR);
            }
        }
        Ok(list.clone())
    }

    fn mark(&self, attribute: u32, out: &mut Out) {
        out.changed.push((ID, attribute));
    }
}

impl Part for ElectricalPower {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut c = InstanceConfig {
            feature_map: self.config.features(),
            ..Default::default()
        };
        c.attributes.extend(
            [attr::RANGES, attr::VOLTAGE, attr::ACTIVE_CURRENT]
                .into_iter()
                .chain(READINGS.iter().filter(|r| r.2 != 0).map(|r| r.1))
                .filter(|a| self.supports(*a)),
        );
        c
    }

    /// The features' own conformance is checked with the cluster's; here
    /// the measurement types: each one with an attribute (App 2.13.6),
    /// that attribute's feature, ActivePower among them, one entry each,
    /// at most 32, each accuracy valid.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let features = c.features();
        let types = self.types();
        let ok = c.accuracy.len() <= 32
            && types.len() == c.accuracy.len()
            && types.contains(&mt::ACTIVE_POWER)
            && c.accuracy.iter().all(|a| {
                a.valid()
                    && reading(a.measurement_type).is_some_and(|r| r.2 == 0 || features & r.2 != 0)
            });
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        if !self.supports(attribute) {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        Ok(match attribute {
            attr::POWER_MODE => Value::Unsigned(self.mode.into()),
            attr::NUMBER_OF_MEASUREMENT_TYPES => Value::Unsigned(self.config.accuracy.len() as u64),
            attr::ACCURACY => Value::Array(
                self.config
                    .accuracy
                    .iter()
                    .map(|a| Element::anonymous(a.value()))
                    .collect(),
            ),
            attr::RANGES => Value::Array(self.ranges.clone()),
            a => self.readings.get(&a).cloned().unwrap_or(Value::Null),
        })
    }

    /// A reading, or null when the thing cannot measure it (App 2.13.6);
    /// the mode the thing is in; the ranges over the period just ended.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        if !self.supports(attribute)
            || matches!(
                attribute,
                attr::NUMBER_OF_MEASUREMENT_TYPES | attr::ACCURACY
            )
        {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        match attribute {
            attr::POWER_MODE => {
                let m = super::uint(value).ok_or(Status::INVALID_DATA_TYPE)?;
                if m > u64::from(power_mode::AC) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                if m as u8 != self.mode {
                    self.mode = m as u8;
                    out.changed.push((ID, attribute));
                }
                return Ok(());
            }
            attr::RANGES => {
                let ranges = self.ranges(value)?;
                // The end of a measurement period (App 2.13.7.1).
                if !ranges.is_empty() {
                    out.events.push((
                        ID,
                        event::MEASUREMENT_PERIOD_RANGES,
                        Priority::Info,
                        Value::Structure(vec![ctx(0, Value::Array(ranges.clone()))]),
                    ));
                }
                if ranges == self.ranges {
                    return Ok(());
                }
                self.ranges = ranges;
            }
            attr::HARMONIC_CURRENTS | attr::HARMONIC_PHASES => {
                Self::harmonics(value)?;
                if self.readings.get(&attribute).unwrap_or(&Value::Null) == value {
                    return Ok(());
                }
                self.readings.insert(attribute, value.clone());
            }
            a => {
                let &(_, _, _, lo, hi) = reading_of(a).ok_or(Status::UNSUPPORTED_ATTRIBUTE)?;
                let v = nullable_int(value).ok_or(Status::INVALID_DATA_TYPE)?;
                if v.is_some_and(|v| v < lo || v > hi) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                let v = v.map_or(Value::Null, Value::Signed);
                if self.readings.get(&a).unwrap_or(&Value::Null) == &v {
                    return Ok(());
                }
                self.readings.insert(a, v);
            }
        }
        if self.quiet.change(attribute, now) {
            self.mark(attribute, out);
        }
        Ok(())
    }

    fn next_due(&self) -> Option<u64> {
        self.quiet.next_due()
    }

    fn tick(&mut self, now: u64, out: &mut Out) {
        for a in self.quiet.due(now) {
            self.mark(a, out);
        }
    }
}

impl super::Device {
    /// With an Electrical Power Measurement cluster (App 2.13).
    pub fn with_electrical_power(self, config: Config) -> Self {
        let mode = match (config.direct, config.alternating) {
            (true, false) => power_mode::DC,
            (false, true) => power_mode::AC,
            _ => power_mode::UNKNOWN,
        };
        self.with_part(ElectricalPower {
            config,
            mode,
            readings: BTreeMap::new(),
            ranges: Vec::new(),
            quiet: Quiet::default(),
        })
    }
}
