//! The measurement clusters with MeasuredValue, MinMeasuredValue and
//! MaxMeasuredValue (App 2.1.4): Illuminance (2.2), Temperature (2.3),
//! Pressure (2.4), Flow (2.5) and Relative Humidity (2.6) Measurement.
//!
//! The application reports MeasuredValue (and Pressure's ScaledValue) as
//! it reads the thing; the limits and the tolerance are fixed.

use weft_im::Status;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, FeatureDef, InstanceConfig, quality,
};
use weft_im::model::types::{Constraint, DataType, EnumValue, Kind};
use weft_tlv::Value;

use super::{Out, Part};
use crate::clusters::ev;

/// What is measured, and so which cluster.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Measure {
    /// Illuminance Measurement (App 2.2): 10,000 × log10(lx) + 1.
    Illuminance,
    /// Temperature Measurement (App 2.3): 0.01 °C.
    Temperature,
    /// Pressure Measurement (App 2.4): 0.1 kPa.
    Pressure,
    /// Flow Measurement (App 2.5): 0.1 m³/h.
    Flow,
    /// Relative Humidity Measurement (App 2.6): 0.01 %.
    RelativeHumidity,
}

/// Cluster IDs.
pub mod id {
    #![allow(missing_docs)]
    pub const ILLUMINANCE: u32 = 0x0400;
    pub const TEMPERATURE: u32 = 0x0402;
    pub const PRESSURE: u32 = 0x0403;
    pub const FLOW: u32 = 0x0404;
    pub const RELATIVE_HUMIDITY: u32 = 0x0405;
}

/// Attribute IDs, common to the clusters, and Illuminance's and Pressure's
/// own.
pub mod attr {
    #![allow(missing_docs)]
    pub const MEASURED_VALUE: u32 = 0x0000;
    pub const MIN_MEASURED_VALUE: u32 = 0x0001;
    pub const MAX_MEASURED_VALUE: u32 = 0x0002;
    pub const TOLERANCE: u32 = 0x0003;
    pub const LIGHT_SENSOR_TYPE: u32 = 0x0004;
    pub const SCALED_VALUE: u32 = 0x0010;
    pub const MIN_SCALED_VALUE: u32 = 0x0011;
    pub const MAX_SCALED_VALUE: u32 = 0x0012;
    pub const SCALED_TOLERANCE: u32 = 0x0013;
    pub const SCALE: u32 = 0x0014;
}

/// Pressure Measurement's feature bits (App 2.4.4).
pub mod feature {
    /// Extended range and resolution.
    pub const EXT: u32 = 1 << 0;
}

const F: u16 = quality::FIXED;

const fn ty(kind: Kind, nullable: bool, constraint: Constraint) -> DataType {
    DataType {
        kind,
        nullable,
        constraint,
    }
}
static U16_X: DataType = ty(Kind::UInt(2), true, Constraint::Desc);
static I16_X: DataType = ty(Kind::Int(2), true, Constraint::Desc);
static TOLERANCE: DataType = ty(Kind::UInt(2), false, Constraint::Max(2048));
static ILL_MIN: DataType = ty(Kind::UInt(2), true, Constraint::Range(1, 65533));
static TEMP_MIN: DataType = ty(Kind::Int(2), true, Constraint::Range(-27315, 32766));
static I16_MIN: DataType = ty(Kind::Int(2), true, Constraint::Max(32766));
static FLOW_MIN: DataType = ty(Kind::UInt(2), true, Constraint::Max(65533));
static RH_MIN: DataType = ty(Kind::UInt(2), true, Constraint::Max(9999));
static SCALE: DataType = ty(Kind::Int(1), false, Constraint::Min(-127));
static LIGHT_SENSOR_VALUES: [EnumValue; 2] = [ev(0, "Photodiode", "M"), ev(1, "CMOS", "M")];
// 64 to 254 are manufacturer specific (App 2.2.4.1): "desc" lets them by.
static LIGHT_SENSOR: DataType = ty(
    Kind::Enum {
        bytes: 1,
        values: &LIGHT_SENSOR_VALUES,
    },
    true,
    Constraint::Desc,
);

const fn value(ty: &'static DataType) -> AttributeDef {
    AttributeDef::ro(attr::MEASURED_VALUE, "MeasuredValue", ty, "M")
}
const fn min(ty: &'static DataType) -> AttributeDef {
    AttributeDef::ro(attr::MIN_MEASURED_VALUE, "MinMeasuredValue", ty, "M").q(F)
}
const fn max(ty: &'static DataType) -> AttributeDef {
    AttributeDef::ro(attr::MAX_MEASURED_VALUE, "MaxMeasuredValue", ty, "M").q(F)
}
const TOLERANCE_ATTR: AttributeDef =
    AttributeDef::ro(attr::TOLERANCE, "Tolerance", &TOLERANCE, "O").q(F);

static ILL_ATTRIBUTES: [AttributeDef; 5] = [
    value(&U16_X),
    min(&ILL_MIN),
    max(&U16_X),
    TOLERANCE_ATTR,
    AttributeDef::ro(
        attr::LIGHT_SENSOR_TYPE,
        "LightSensorType",
        &LIGHT_SENSOR,
        "O",
    )
    .q(F),
];
static TEMP_ATTRIBUTES: [AttributeDef; 4] =
    [value(&I16_X), min(&TEMP_MIN), max(&I16_X), TOLERANCE_ATTR];
static PRESSURE_ATTRIBUTES: [AttributeDef; 9] = [
    value(&I16_X),
    min(&I16_MIN),
    max(&I16_X),
    TOLERANCE_ATTR,
    AttributeDef::ro(attr::SCALED_VALUE, "ScaledValue", &I16_X, "EXT"),
    AttributeDef::ro(attr::MIN_SCALED_VALUE, "MinScaledValue", &I16_MIN, "EXT").q(F),
    AttributeDef::ro(attr::MAX_SCALED_VALUE, "MaxScaledValue", &I16_X, "EXT").q(F),
    AttributeDef::ro(
        attr::SCALED_TOLERANCE,
        "ScaledTolerance",
        &TOLERANCE,
        "[EXT]",
    )
    .q(F),
    AttributeDef::ro(attr::SCALE, "Scale", &SCALE, "EXT").q(F),
];
static FLOW_ATTRIBUTES: [AttributeDef; 4] =
    [value(&U16_X), min(&FLOW_MIN), max(&U16_X), TOLERANCE_ATTR];
static RH_ATTRIBUTES: [AttributeDef; 4] =
    [value(&U16_X), min(&RH_MIN), max(&U16_X), TOLERANCE_ATTR];
static PRESSURE_FEATURES: [FeatureDef; 1] = [FeatureDef {
    bit: 0,
    code: "EXT",
    name: "Extended",
    conformance: "O",
}];

const fn def(
    id: u32,
    name: &'static str,
    revision: u16,
    features: &'static [FeatureDef],
    attributes: &'static [AttributeDef],
) -> ClusterDef {
    ClusterDef {
        id,
        name,
        revision,
        classification: Classification::Application,
        quality: 0,
        features,
        attributes,
        commands: &[],
        events: &[],
    }
}

/// Illuminance Measurement (App 2.2), revision 5.
pub static ILLUMINANCE: ClusterDef = def(
    id::ILLUMINANCE,
    "Illuminance Measurement",
    5,
    &[],
    &ILL_ATTRIBUTES,
);
/// Temperature Measurement (App 2.3), revision 6.
pub static TEMPERATURE: ClusterDef = def(
    id::TEMPERATURE,
    "Temperature Measurement",
    6,
    &[],
    &TEMP_ATTRIBUTES,
);
/// Pressure Measurement (App 2.4), revision 5.
pub static PRESSURE: ClusterDef = def(
    id::PRESSURE,
    "Pressure Measurement",
    5,
    &PRESSURE_FEATURES,
    &PRESSURE_ATTRIBUTES,
);
/// Flow Measurement (App 2.5), revision 5.
pub static FLOW: ClusterDef = def(id::FLOW, "Flow Measurement", 5, &[], &FLOW_ATTRIBUTES);
/// Relative Humidity Measurement (App 2.6), revision 5.
pub static RELATIVE_HUMIDITY: ClusterDef = def(
    id::RELATIVE_HUMIDITY,
    "Relative Humidity Measurement",
    5,
    &[],
    &RH_ATTRIBUTES,
);

/// A range of measured values: `None` where a limit is unknown
/// (App 2.1.4.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Range {
    /// MinMeasuredValue.
    pub min: Option<i32>,
    /// MaxMeasuredValue.
    pub max: Option<i32>,
}

/// Pressure's extended range (App 2.4.4, EXT).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scaled {
    /// MinScaledValue and MaxScaledValue.
    pub range: Range,
    /// ScaledTolerance, if given.
    pub tolerance: Option<u16>,
    /// Scale: ScaledValue = 10^Scale × Pa.
    pub scale: i8,
}

/// A measurement cluster's configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// What is measured.
    pub measure: Measure,
    /// The limits of MeasuredValue.
    pub range: Range,
    /// Tolerance, if given (App 2.1.5.1).
    pub tolerance: Option<u16>,
    /// Illuminance: LightSensorType, if given; `Some(None)` for unknown.
    pub light_sensor_type: Option<Option<u8>>,
    /// Pressure: the Extended feature.
    pub scaled: Option<Scaled>,
}

impl Config {
    /// A measurement of `measure` between `min` and `max`, without the
    /// optional attributes.
    pub fn new(measure: Measure, min: Option<i32>, max: Option<i32>) -> Self {
        Self {
            measure,
            range: Range { min, max },
            tolerance: None,
            light_sensor_type: None,
            scaled: None,
        }
    }
}

/// The type's limits of a value, the null value left out: (lowest,
/// highest).
fn bounds(measure: Measure) -> (i32, i32) {
    match measure {
        // MeasuredValue 0 is "too low to be measured" (App 2.2.5.1).
        Measure::Illuminance | Measure::Flow => (0, 0xFFFE),
        Measure::Temperature => (-27315, 32767),
        Measure::Pressure => (-32767, 32767),
        Measure::RelativeHumidity => (0, 10000),
    }
}

/// The limits a Min/MaxMeasuredValue must keep to: (min's lowest, min's
/// highest, max's highest).
fn limit_bounds(measure: Measure) -> (i32, i32, i32) {
    match measure {
        Measure::Illuminance => (1, 65533, 65534),
        Measure::Temperature => (-27315, 32766, 32767),
        Measure::Pressure => (-32767, 32766, 32767),
        Measure::Flow => (0, 65533, 65534),
        Measure::RelativeHumidity => (0, 9999, 10000),
    }
}

/// Whether a range keeps to its type and to App 2.1.4.1.
fn range_ok(r: Range, (lo, min_hi, hi): (i32, i32, i32)) -> bool {
    let min_ok = r.min.is_none_or(|m| (lo..=min_hi).contains(&m));
    let max_ok = match (r.min, r.max) {
        (_, None) => true,
        (Some(m), Some(x)) => x > m && x <= hi,
        (None, Some(x)) => (lo + 1..=hi).contains(&x),
    };
    min_ok && max_ok
}

/// Whether a reading fits the range; Illuminance's 0 always does.
fn fits(measure: Measure, r: Range, v: i32) -> bool {
    let (lo, hi) = bounds(measure);
    if !(lo..=hi).contains(&v) {
        return false;
    }
    if measure == Measure::Illuminance && v == 0 {
        return true;
    }
    r.min.is_none_or(|m| v >= m) && r.max.is_none_or(|x| v <= x)
}

/// A number, or null, as its attribute's declared type says: a TLV signed
/// integer for an int type, unsigned otherwise, whatever its sign (Core
/// A.7, A.11.1). A strict reader refuses the other kind.
fn encode(ty: &DataType, v: Option<i32>) -> Value {
    match (v, ty.kind) {
        (None, _) => Value::Null,
        (Some(n), Kind::Int(_)) => Value::Signed(n.into()),
        (Some(n), _) => Value::Unsigned(u64::try_from(n).unwrap_or_default()),
    }
}

fn reading(v: &Value) -> Result<Option<i32>, Status> {
    match v {
        Value::Null => Ok(None),
        Value::Unsigned(n) => i32::try_from(*n)
            .map(Some)
            .map_err(|_| Status::CONSTRAINT_ERROR),
        Value::Signed(n) => i32::try_from(*n)
            .map(Some)
            .map_err(|_| Status::CONSTRAINT_ERROR),
        _ => Err(Status::INVALID_DATA_TYPE),
    }
}

#[derive(Clone)]
pub(crate) struct Measurement {
    config: Config,
    value: Option<i32>,
    scaled: Option<i32>,
}

impl Measurement {
    pub(crate) fn new(config: Config) -> Self {
        Self {
            config,
            value: None,
            scaled: None,
        }
    }
}

impl Part for Measurement {
    fn def(&self) -> &'static ClusterDef {
        match self.config.measure {
            Measure::Illuminance => &ILLUMINANCE,
            Measure::Temperature => &TEMPERATURE,
            Measure::Pressure => &PRESSURE,
            Measure::Flow => &FLOW,
            Measure::RelativeHumidity => &RELATIVE_HUMIDITY,
        }
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut c = InstanceConfig::default();
        if self.config.tolerance.is_some() {
            c.attributes.insert(attr::TOLERANCE);
        }
        if self.config.light_sensor_type.is_some() {
            c.attributes.insert(attr::LIGHT_SENSOR_TYPE);
        }
        if let Some(s) = &self.config.scaled {
            c.feature_map = feature::EXT;
            if s.tolerance.is_some() {
                c.attributes.insert(attr::SCALED_TOLERANCE);
            }
        }
        c
    }

    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let ok = range_ok(c.range, limit_bounds(c.measure))
            && c.tolerance.is_none_or(|t| t <= 2048)
            && (c.light_sensor_type.is_none() || c.measure == Measure::Illuminance)
            // Not a reserved value (App 2.2.5.5).
            && c
                .light_sensor_type
                .flatten()
                .is_none_or(|t| t <= 1 || (64..=254).contains(&t))
            && (c.scaled.is_none() || c.measure == Measure::Pressure)
            && c.scaled.is_none_or(|s| {
                range_ok(s.range, limit_bounds(Measure::Pressure))
                    && s.tolerance.is_none_or(|t| t <= 2048)
                    && s.scale >= -127
            });
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        let c = &self.config;
        let s = c.scaled.as_ref();
        let n = match attribute {
            attr::MEASURED_VALUE => self.value,
            attr::MIN_MEASURED_VALUE => c.range.min,
            attr::MAX_MEASURED_VALUE => c.range.max,
            attr::TOLERANCE => c.tolerance.map(i32::from),
            attr::LIGHT_SENSOR_TYPE => c.light_sensor_type.flatten().map(i32::from),
            attr::SCALED_VALUE if s.is_some() => self.scaled,
            attr::MIN_SCALED_VALUE => s.and_then(|s| s.range.min),
            attr::MAX_SCALED_VALUE => s.and_then(|s| s.range.max),
            attr::SCALED_TOLERANCE => s.and_then(|s| s.tolerance).map(i32::from),
            attr::SCALE => match s {
                Some(s) => Some(s.scale.into()),
                None => return Err(Status::UNSUPPORTED_ATTRIBUTE),
            },
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        };
        let def = self
            .def()
            .attribute(attribute)
            .ok_or(Status::UNSUPPORTED_ATTRIBUTE)?;
        Ok(encode(def.ty, n))
    }

    /// A reading of MeasuredValue (or ScaledValue); one outside the
    /// limits is refused (App 2.1.4.1).
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        let id = self.def().id;
        let v = reading(value)?;
        let (slot, ok) = match attribute {
            attr::MEASURED_VALUE => (
                &mut self.value,
                v.is_none_or(|v| fits(self.config.measure, self.config.range, v)),
            ),
            attr::SCALED_VALUE => match &self.config.scaled {
                Some(s) => (
                    &mut self.scaled,
                    v.is_none_or(|v| fits(Measure::Pressure, s.range, v)),
                ),
                None => return Err(Status::UNSUPPORTED_ATTRIBUTE),
            },
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        };
        if !ok {
            return Err(Status::CONSTRAINT_ERROR);
        }
        if *slot != v {
            *slot = v;
            out.changed.push((id, attribute));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The limits keep to the type and to each other.
    // req: APP-2.2.5.2-001, APP-2.2.5.3-001, APP-2.3.4.2-001, APP-2.4.5.2-001, APP-2.4.5.3-001, APP-2.5.4.2-001, APP-2.5.4.3-001
    #[test]
    fn limits_are_checked() {
        let ok = |m, lo, hi| Measurement::new(Config::new(m, lo, hi)).check().is_ok();
        assert!(ok(Measure::Illuminance, Some(1), Some(0xFFFE)));
        assert!(!ok(Measure::Illuminance, Some(0), Some(10)));
        assert!(!ok(Measure::Illuminance, Some(10), Some(10)));
        assert!(ok(Measure::Temperature, Some(-27315), Some(32767)));
        assert!(!ok(Measure::Temperature, Some(-27316), None));
        assert!(ok(Measure::Temperature, None, None));
        assert!(ok(Measure::RelativeHumidity, Some(0), Some(10000)));
        assert!(!ok(Measure::RelativeHumidity, Some(0), Some(10001)));
        assert!(!ok(Measure::Flow, Some(65534), None));
        assert!(ok(Measure::Pressure, None, Some(-5)));
    }

    // Each value goes as its declared type's TLV element type: Temperature
    // and Pressure readings and limits are signed integers even when
    // positive, the others unsigned (App 2.3.4.1, 2.4.5.1; Core A.7). A
    // strict reader, such as a radiator valve's, refuses the other kind.
    // req: APP-2.3.4.1-001, APP-2.4.5.1-001
    #[test]
    fn values_go_as_their_declared_type() {
        let cases = [
            (Measure::Temperature, 1990, Some(-500), Some(5000)),
            (Measure::Pressure, 1013, Some(100), Some(2000)),
            (Measure::Illuminance, 20000, Some(1), Some(40000)),
            (Measure::Flow, 12, Some(0), Some(100)),
            (Measure::RelativeHumidity, 4500, Some(0), Some(10000)),
        ];
        for (measure, value, lo, hi) in cases {
            let mut cfg = Config::new(measure, lo, hi);
            if measure == Measure::Pressure {
                cfg.scaled = Some(Scaled {
                    range: Range {
                        min: Some(1000),
                        max: Some(20000),
                    },
                    tolerance: Some(1),
                    scale: -1,
                });
            }
            let mut m = Measurement::new(cfg);
            m.value = Some(value);
            m.scaled = cfg.scaled.map(|_| value * 10);
            let def = m.def();
            for a in def.attributes {
                let Ok(v) = m.read(a.id, 0) else { continue };
                assert!(
                    a.ty.integer_kinds(&v).is_ok(),
                    "{measure:?} {}: {v:?}",
                    a.name
                );
            }
            let signed = matches!(measure, Measure::Temperature | Measure::Pressure);
            let v = m.read(attr::MEASURED_VALUE, 0).unwrap();
            assert_eq!(matches!(v, Value::Signed(_)), signed, "{measure:?}: {v:?}");
        }
    }
}
