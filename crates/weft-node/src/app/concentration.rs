//! The Concentration Measurement clusters (App 2.10): the concentration
//! of a substance as a number, a level, or both, used through one of the
//! aliases in [`substance`].
//!
//! The application reports MeasuredValue and LevelValue as it reads the
//! thing. PeakMeasuredValue and AverageMeasuredValue are reported by the
//! thing, or worked out by the node over their window from the
//! MeasuredValue reports ([`Window::by_node`]).

use std::collections::VecDeque;

use weft_im::Status;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, FeatureDef, InstanceConfig, quality,
};
use weft_im::model::types::{Constraint, DataType, EnumValue, t};
use weft_tlv::Value;

use super::{Out, Part};
use crate::clusters::{enum8, ev};

/// ClusterRevision (App 2.10.1).
pub const REVISION: u16 = 5;

/// The cluster IDs of the aliases (App 2.10.3).
pub mod substance {
    #![allow(missing_docs)]
    pub const CARBON_MONOXIDE: u32 = 0x040C;
    pub const CARBON_DIOXIDE: u32 = 0x040D;
    pub const NITROGEN_DIOXIDE: u32 = 0x0413;
    pub const OZONE: u32 = 0x0415;
    pub const PM2_5: u32 = 0x042A;
    pub const FORMALDEHYDE: u32 = 0x042B;
    pub const PM1: u32 = 0x042C;
    pub const PM10: u32 = 0x042D;
    pub const TVOC: u32 = 0x042E;
    pub const RADON: u32 = 0x042F;
}

/// Feature bits (App 2.10.4).
pub mod feature {
    /// NumericMeasurement.
    pub const MEA: u32 = 1 << 0;
    /// LevelIndication.
    pub const LEV: u32 = 1 << 1;
    /// MediumLevel.
    pub const MED: u32 = 1 << 2;
    /// CriticalLevel.
    pub const CRI: u32 = 1 << 3;
    /// PeakMeasurement.
    pub const PEA: u32 = 1 << 4;
    /// AverageMeasurement.
    pub const AVG: u32 = 1 << 5;
}

/// Attribute IDs (App 2.10.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const MEASURED_VALUE: u32 = 0x0000;
    pub const MIN_MEASURED_VALUE: u32 = 0x0001;
    pub const MAX_MEASURED_VALUE: u32 = 0x0002;
    pub const PEAK_MEASURED_VALUE: u32 = 0x0003;
    pub const PEAK_MEASURED_VALUE_WINDOW: u32 = 0x0004;
    pub const AVERAGE_MEASURED_VALUE: u32 = 0x0005;
    pub const AVERAGE_MEASURED_VALUE_WINDOW: u32 = 0x0006;
    pub const UNCERTAINTY: u32 = 0x0007;
    pub const MEASUREMENT_UNIT: u32 = 0x0008;
    pub const MEASUREMENT_MEDIUM: u32 = 0x0009;
    pub const LEVEL_VALUE: u32 = 0x000A;
}

/// MeasurementUnitEnum (App 2.10.5.1).
pub mod unit {
    #![allow(missing_docs)]
    pub const PPM: u8 = 0;
    pub const PPB: u8 = 1;
    pub const PPT: u8 = 2;
    pub const MGM3: u8 = 3;
    pub const UGM3: u8 = 4;
    pub const NGM3: u8 = 5;
    pub const PM3: u8 = 6;
    pub const BQM3: u8 = 7;
}

/// MeasurementMediumEnum (App 2.10.5.2).
pub mod medium {
    #![allow(missing_docs)]
    pub const AIR: u8 = 0;
    pub const WATER: u8 = 1;
    pub const SOIL: u8 = 2;
}

/// LevelValueEnum (App 2.10.5.3).
pub mod level {
    #![allow(missing_docs)]
    pub const UNKNOWN: u8 = 0;
    pub const LOW: u8 = 1;
    pub const MEDIUM: u8 = 2;
    pub const HIGH: u8 = 3;
    pub const CRITICAL: u8 = 4;
}

/// The longest peak or average window, one week (App 2.10.6).
pub const MAX_WINDOW: u32 = 604_800;

static FEATURES: [FeatureDef; 6] = [
    FeatureDef {
        bit: 0,
        code: "MEA",
        name: "NumericMeasurement",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 1,
        code: "LEV",
        name: "LevelIndication",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 2,
        code: "MED",
        name: "MediumLevel",
        conformance: "[LEV]",
    },
    FeatureDef {
        bit: 3,
        code: "CRI",
        name: "CriticalLevel",
        conformance: "[LEV]",
    },
    FeatureDef {
        bit: 4,
        code: "PEA",
        name: "PeakMeasurement",
        conformance: "[MEA]",
    },
    FeatureDef {
        bit: 5,
        code: "AVG",
        name: "AverageMeasurement",
        conformance: "[MEA]",
    },
];

static UNIT_VALUES: [EnumValue; 8] = [
    ev(0, "PPM", "MEA"),
    ev(1, "PPB", "MEA"),
    ev(2, "PPT", "MEA"),
    ev(3, "MGM3", "MEA"),
    ev(4, "UGM3", "MEA"),
    ev(5, "NGM3", "MEA"),
    ev(6, "PM3", "MEA"),
    ev(7, "BQM3", "MEA"),
];
static MEDIUM_VALUES: [EnumValue; 3] = [ev(0, "Air", "M"), ev(1, "Water", "M"), ev(2, "Soil", "M")];
static LEVEL_VALUES: [EnumValue; 5] = [
    ev(0, "Unknown", "M"),
    ev(1, "Low", "M"),
    ev(2, "Medium", "MED"),
    ev(3, "High", "M"),
    ev(4, "Critical", "CRI"),
];
static UNIT: DataType = enum8(&UNIT_VALUES);
static MEDIUM: DataType = enum8(&MEDIUM_VALUES);
static LEVEL: DataType = enum8(&LEVEL_VALUES);
static SINGLE_N: DataType = t::SINGLE.nullable().constrained(Constraint::Desc);
static WINDOW: DataType = t::ELAPSED_S.constrained(Constraint::Max(MAX_WINDOW as i128));

static ATTRIBUTES: [AttributeDef; 11] = [
    AttributeDef::ro(attr::MEASURED_VALUE, "MeasuredValue", &SINGLE_N, "MEA"),
    AttributeDef::ro(
        attr::MIN_MEASURED_VALUE,
        "MinMeasuredValue",
        &SINGLE_N,
        "MEA",
    )
    .q(quality::FIXED),
    AttributeDef::ro(
        attr::MAX_MEASURED_VALUE,
        "MaxMeasuredValue",
        &SINGLE_N,
        "MEA",
    )
    .q(quality::FIXED),
    AttributeDef::ro(
        attr::PEAK_MEASURED_VALUE,
        "PeakMeasuredValue",
        &SINGLE_N,
        "PEA",
    ),
    AttributeDef::ro(
        attr::PEAK_MEASURED_VALUE_WINDOW,
        "PeakMeasuredValueWindow",
        &WINDOW,
        "PEA",
    ),
    AttributeDef::ro(
        attr::AVERAGE_MEASURED_VALUE,
        "AverageMeasuredValue",
        &SINGLE_N,
        "AVG",
    ),
    AttributeDef::ro(
        attr::AVERAGE_MEASURED_VALUE_WINDOW,
        "AverageMeasuredValueWindow",
        &WINDOW,
        "AVG",
    ),
    AttributeDef::ro(attr::UNCERTAINTY, "Uncertainty", &t::SINGLE, "[MEA]").q(quality::FIXED),
    AttributeDef::ro(attr::MEASUREMENT_UNIT, "MeasurementUnit", &UNIT, "MEA").q(quality::FIXED),
    AttributeDef::ro(attr::MEASUREMENT_MEDIUM, "MeasurementMedium", &MEDIUM, "M").q(quality::FIXED),
    AttributeDef::ro(attr::LEVEL_VALUE, "LevelValue", &LEVEL, "LEV"),
];

const fn def(id: u32, name: &'static str) -> ClusterDef {
    ClusterDef {
        id,
        name,
        revision: REVISION,
        classification: Classification::Application,
        quality: 0,
        features: &FEATURES,
        attributes: &ATTRIBUTES,
        commands: &[],
        events: &[],
    }
}

/// The cluster definitions, one for each alias (App 2.10.3).
pub static DEFS: [ClusterDef; 10] = [
    def(
        substance::CARBON_MONOXIDE,
        "Carbon Monoxide Concentration Measurement",
    ),
    def(
        substance::CARBON_DIOXIDE,
        "Carbon Dioxide Concentration Measurement",
    ),
    def(
        substance::NITROGEN_DIOXIDE,
        "Nitrogen Dioxide Concentration Measurement",
    ),
    def(substance::OZONE, "Ozone Concentration Measurement"),
    def(substance::PM2_5, "PM2.5 Concentration Measurement"),
    def(
        substance::FORMALDEHYDE,
        "Formaldehyde Concentration Measurement",
    ),
    def(substance::PM1, "PM1 Concentration Measurement"),
    def(substance::PM10, "PM10 Concentration Measurement"),
    def(
        substance::TVOC,
        "Total Volatile Organic Compounds Concentration Measurement",
    ),
    def(substance::RADON, "Radon Concentration Measurement"),
];

/// A peak or average window (App 2.10.6.5, 2.10.6.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    /// The window in seconds, at most [`MAX_WINDOW`].
    pub seconds: u32,
    /// The node works the value out from the MeasuredValue reports;
    /// otherwise the thing reports it.
    pub by_node: bool,
}

/// NumericMeasurement (MEA): the unit, range and windows.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Numeric {
    /// MeasurementUnit, a value of [`unit`].
    pub unit: u8,
    /// MinMeasuredValue, or None for null (not defined).
    pub min: Option<f32>,
    /// MaxMeasuredValue, or None for null; at least `min`.
    pub max: Option<f32>,
    /// Uncertainty, a +/- value in the unit, if served.
    pub uncertainty: Option<f32>,
    /// PeakMeasurement (PEA).
    pub peak: Option<Window>,
    /// AverageMeasurement (AVG).
    pub average: Option<Window>,
}

impl Numeric {
    /// A measurement in `unit` from `min` to `max`, with no peak or
    /// average.
    pub fn new(unit: u8, min: f32, max: f32) -> Self {
        Self {
            unit,
            min: Some(min),
            max: Some(max),
            uncertainty: None,
            peak: None,
            average: None,
        }
    }
}

/// LevelIndication (LEV): the optional levels supported.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Levels {
    /// MediumLevel (MED).
    pub medium: bool,
    /// CriticalLevel (CRI).
    pub critical: bool,
}

/// A Concentration Measurement cluster's configuration.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Config {
    /// The alias: a cluster ID from [`substance`].
    pub substance: u32,
    /// MeasurementMedium, a value of [`medium`].
    pub medium: u8,
    /// NumericMeasurement, if supported.
    pub numeric: Option<Numeric>,
    /// LevelIndication, if supported.
    pub levels: Option<Levels>,
}

impl Config {
    /// A numeric measurement in air.
    pub fn numeric(substance: u32, numeric: Numeric) -> Self {
        Self {
            substance,
            medium: medium::AIR,
            numeric: Some(numeric),
            levels: None,
        }
    }

    /// A level indication in air.
    pub fn levels(substance: u32, levels: Levels) -> Self {
        Self {
            substance,
            medium: medium::AIR,
            numeric: None,
            levels: Some(levels),
        }
    }

    fn features(&self) -> u32 {
        let mut f = 0;
        if let Some(n) = &self.numeric {
            f |= feature::MEA;
            if n.peak.is_some() {
                f |= feature::PEA;
            }
            if n.average.is_some() {
                f |= feature::AVG;
            }
        }
        if let Some(l) = &self.levels {
            f |= feature::LEV;
            if l.medium {
                f |= feature::MED;
            }
            if l.critical {
                f |= feature::CRI;
            }
        }
        f
    }
}

/// A number as a single, or null.
fn single(v: &Value) -> Option<Option<f32>> {
    match v {
        Value::Null => Some(None),
        Value::F32(f) if f.is_finite() => Some(Some(*f)),
        Value::F64(f) if f.is_finite() && f.abs() <= f64::from(f32::MAX) => Some(Some(*f as f32)),
        Value::Unsigned(n) => Some(Some(*n as f32)),
        Value::Signed(n) => Some(Some(*n as f32)),
        _ => None,
    }
}

fn value(v: Option<f32>) -> Value {
    v.map_or(Value::Null, Value::F32)
}

#[derive(Clone)]
pub(crate) struct Concentration {
    config: Config,
    def: &'static ClusterDef,
    measured: Option<f32>,
    peak: Option<f32>,
    average: Option<f32>,
    level: u8,
    /// MeasuredValue since the start of the longer by-node window: when
    /// each value began, in ms.
    history: VecDeque<(u64, Option<f32>)>,
    /// The last time the by-node values were worked out.
    seen: u64,
}

impl Concentration {
    /// Within MinMeasuredValue and MaxMeasuredValue, and never below
    /// zero: no concentration is negative (App 2.1.5.1).
    fn in_range(&self, v: f32) -> bool {
        let n = self.config.numeric.as_ref();
        v >= 0.0
            && n.and_then(|n| n.min).is_none_or(|m| v >= m)
            && n.and_then(|n| n.max).is_none_or(|m| v <= m)
    }

    fn windows(&self) -> [Option<Window>; 2] {
        let n = self.config.numeric.as_ref();
        [n.and_then(|n| n.peak), n.and_then(|n| n.average)]
    }

    /// The longest by-node window, in ms.
    fn span(&self) -> Option<u64> {
        self.windows()
            .into_iter()
            .flatten()
            .filter(|w| w.by_node)
            .map(|w| u64::from(w.seconds) * 1000)
            .max()
    }

    /// The pieces of the history within `ms` before `now`: each known
    /// value with how long it held.
    fn pieces(&self, ms: u64, now: u64) -> Vec<(f32, u64)> {
        let start = now.saturating_sub(ms);
        let mut out = Vec::new();
        for (i, (t, v)) in self.history.iter().enumerate() {
            let end = self.history.get(i + 1).map_or(now, |n| n.0);
            let from = (*t).max(start);
            // A value counts if it held at any time in the window; the one
            // holding now counts even at the instant it began.
            if let Some(v) = v
                && (end > from || (i + 1 == self.history.len() && from <= now))
            {
                out.push((*v, end.saturating_sub(from)));
            }
        }
        out
    }

    /// Work out the by-node peak and average, dropping history no window
    /// needs; marks what changed.
    fn derive(&mut self, now: u64, out: &mut Out) {
        let Some(span) = self.span() else {
            return;
        };
        self.seen = now;
        let start = now.saturating_sub(span);
        while self.history.len() > 1 && self.history[1].0 <= start {
            self.history.pop_front();
        }
        let id = self.def.id;
        let [peak, average] = self.windows();
        if let Some(w) = peak.filter(|w| w.by_node) {
            let p = self
                .pieces(u64::from(w.seconds) * 1000, now)
                .into_iter()
                .map(|(v, _)| v)
                .reduce(f32::max);
            if p != self.peak {
                self.peak = p;
                out.changed.push((id, attr::PEAK_MEASURED_VALUE));
            }
        }
        if let Some(w) = average.filter(|w| w.by_node) {
            let pieces = self.pieces(u64::from(w.seconds) * 1000, now);
            let total: u64 = pieces.iter().map(|p| p.1).sum();
            let a = if pieces.is_empty() {
                None
            } else if total == 0 {
                pieces.last().map(|p| p.0)
            } else {
                let sum: f64 = pieces.iter().map(|(v, d)| f64::from(*v) * *d as f64).sum();
                Some((sum / total as f64) as f32)
            };
            if a != self.average {
                self.average = a;
                out.changed.push((id, attr::AVERAGE_MEASURED_VALUE));
            }
        }
    }
}

impl Part for Concentration {
    fn def(&self) -> &'static ClusterDef {
        self.def
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut i = InstanceConfig {
            feature_map: self.config.features(),
            ..Default::default()
        };
        if self.config.numeric.is_some_and(|n| n.uncertainty.is_some()) {
            i.attributes.insert(attr::UNCERTAINTY);
        }
        i
    }

    /// At least one of MEA and LEV; a known unit and medium; Max at least
    /// Min; windows within a week; an uncertainty not negative.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let numeric = c.numeric.is_none_or(|n| {
            n.unit <= unit::BQM3
                && n.min.is_none_or(|m| m.is_finite() && m >= 0.0)
                && n.max.is_none_or(|m| m.is_finite() && m >= 0.0)
                && match (n.min, n.max) {
                    (Some(lo), Some(hi)) => hi >= lo,
                    _ => true,
                }
                && n.uncertainty.is_none_or(|u| u.is_finite() && u >= 0.0)
                && [n.peak, n.average]
                    .into_iter()
                    .flatten()
                    .all(|w| w.seconds <= MAX_WINDOW)
        });
        let ok = self.def.id == c.substance
            && (c.numeric.is_some() || c.levels.is_some())
            && c.medium <= medium::SOIL
            && numeric;
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        let none = Err(Status::UNSUPPORTED_ATTRIBUTE);
        let n = self.config.numeric.as_ref();
        let [peak, average] = self.windows();
        let window = |w: Option<Window>| w.map(|w| Value::Unsigned(w.seconds.into()));
        let r = match attribute {
            attr::MEASUREMENT_MEDIUM => Some(Value::Unsigned(self.config.medium.into())),
            attr::LEVEL_VALUE if self.config.levels.is_some() => {
                Some(Value::Unsigned(self.level.into()))
            }
            attr::MEASURED_VALUE => n.map(|_| value(self.measured)),
            attr::MIN_MEASURED_VALUE => n.map(|n| value(n.min)),
            attr::MAX_MEASURED_VALUE => n.map(|n| value(n.max)),
            attr::UNCERTAINTY => n.and_then(|n| n.uncertainty).map(Value::F32),
            attr::MEASUREMENT_UNIT => n.map(|n| Value::Unsigned(n.unit.into())),
            attr::PEAK_MEASURED_VALUE => peak.map(|_| value(self.peak)),
            attr::PEAK_MEASURED_VALUE_WINDOW => window(peak),
            attr::AVERAGE_MEASURED_VALUE => average.map(|_| value(self.average)),
            attr::AVERAGE_MEASURED_VALUE_WINDOW => window(average),
            _ => None,
        };
        r.map_or(none, Ok)
    }

    /// A reading: MeasuredValue (null when unknown or outside the range,
    /// else within MinMeasuredValue to MaxMeasuredValue), a supported
    /// LevelValue, or a peak or average the thing works out.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        let id = self.def.id;
        let [peak, average] = self.windows();
        let reading = |s: &Self| {
            let v = single(value).ok_or(Status::INVALID_DATA_TYPE)?;
            if v.is_some_and(|v| !s.in_range(v)) {
                return Err(Status::CONSTRAINT_ERROR);
            }
            Ok(v)
        };
        match attribute {
            attr::MEASURED_VALUE if self.config.numeric.is_some() => {
                let v = reading(self)?;
                if v != self.measured {
                    self.measured = v;
                    out.changed.push((id, attribute));
                }
                if self.span().is_some() {
                    if self.history.back().is_none_or(|b| b.1 != v) {
                        self.history.push_back((now, v));
                    }
                    self.derive(now, out);
                }
            }
            attr::PEAK_MEASURED_VALUE if peak.is_some_and(|w| !w.by_node) => {
                let v = reading(self)?;
                if v != self.peak {
                    self.peak = v;
                    out.changed.push((id, attribute));
                }
            }
            attr::AVERAGE_MEASURED_VALUE if average.is_some_and(|w| !w.by_node) => {
                let v = reading(self)?;
                if v != self.average {
                    self.average = v;
                    out.changed.push((id, attribute));
                }
            }
            attr::LEVEL_VALUE => {
                let Some(l) = self.config.levels else {
                    return Err(Status::UNSUPPORTED_ATTRIBUTE);
                };
                let v = super::uint(value)
                    .and_then(|n| u8::try_from(n).ok())
                    .filter(|v| match *v {
                        level::UNKNOWN | level::LOW | level::HIGH => true,
                        level::MEDIUM => l.medium,
                        level::CRITICAL => l.critical,
                        _ => false,
                    })
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                if v != self.level {
                    self.level = v;
                    out.changed.push((id, attribute));
                }
            }
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
        Ok(())
    }

    /// When a value leaves a by-node window.
    fn next_due(&self) -> Option<u64> {
        let [peak, average] = self.windows();
        let lens = [peak, average]
            .into_iter()
            .flatten()
            .filter(|w| w.by_node)
            .map(|w| u64::from(w.seconds) * 1000);
        // Each value's end leaving each window; the first value's end is
        // the second's start.
        let mut due = None::<u64>;
        for len in lens {
            for pair in self.history.iter().zip(self.history.iter().skip(1)) {
                let leaves = pair.1.0 + len;
                if leaves > self.seen {
                    due = Some(due.map_or(leaves, |d| d.min(leaves)));
                }
            }
        }
        due
    }

    fn tick(&mut self, now: u64, out: &mut Out) {
        self.derive(now, out);
    }
}

impl super::Device {
    /// With a Concentration Measurement cluster (App 2.10), on the alias
    /// `config.substance`. A substance not among [`substance`] makes the
    /// device invalid.
    pub fn with_concentration(self, config: Config) -> Self {
        let def = DEFS
            .iter()
            .find(|d| d.id == config.substance)
            .unwrap_or(&INVALID);
        self.with_part(Concentration {
            config,
            def,
            measured: None,
            peak: None,
            average: None,
            level: level::UNKNOWN,
            history: VecDeque::new(),
            seen: 0,
        })
    }
}

// The definition behind an unknown alias: check() refuses it.
static INVALID: ClusterDef = def(0xFFFF_FFFF, "Unknown Concentration Measurement");
