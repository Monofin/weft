//! The Soil Measurement cluster (App 2.15): the water content of the
//! soil, in percent, with the limits and accuracy of the sensor.
//!
//! The application reports SoilMoistureMeasuredValue as it reads the
//! thing; the limits are fixed.

use weft_im::Status;
use weft_im::model::cluster::{AttributeDef, Classification, ClusterDef, InstanceConfig, quality};
use weft_im::model::types::{DataType, t};
use weft_tlv::Value;

use super::accuracy::{Accuracy, AccuracyRange, measurement_type};
use super::{Out, Part};

/// Cluster ID.
pub const ID: u32 = 0x0430;
/// ClusterRevision (App 2.15.1).
pub const REVISION: u16 = 1;

/// Attribute IDs (App 2.15.4).
pub mod attr {
    #![allow(missing_docs)]
    pub const SOIL_MOISTURE_MEASUREMENT_LIMITS: u32 = 0x0000;
    pub const SOIL_MOISTURE_MEASURED_VALUE: u32 = 0x0001;
}

static PERCENT_N: DataType = t::PERCENT.nullable();

static ATTRIBUTES: [AttributeDef; 2] = [
    AttributeDef::ro(
        attr::SOIL_MOISTURE_MEASUREMENT_LIMITS,
        "SoilMoistureMeasurementLimits",
        &super::accuracy::ACCURACY,
        "M",
    )
    .q(quality::FIXED),
    AttributeDef::ro(
        attr::SOIL_MOISTURE_MEASURED_VALUE,
        "SoilMoistureMeasuredValue",
        &PERCENT_N,
        "M",
    ),
];

/// The cluster definition (App 2.15).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Soil Measurement",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &[],
    attributes: &ATTRIBUTES,
    commands: &[],
    events: &[],
};

/// A Soil Measurement cluster's configuration: what the sensor measures
/// and how well (App 2.15.4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// The lowest moisture the sensor measures, 0 to 99 percent.
    pub min: u8,
    /// The highest, above `min` and at most 100 percent.
    pub max: u8,
    /// The accuracy over the whole range, in 0.01%, at most 10.00%.
    pub percent_max: u16,
    /// Directly measured rather than estimated.
    pub measured: bool,
}

impl Default for Config {
    /// 0 to 100 percent, within 10.00%, measured.
    fn default() -> Self {
        Self {
            min: 0,
            max: 100,
            percent_max: 1000,
            measured: true,
        }
    }
}

impl Config {
    /// SoilMoistureMeasurementLimits: a single range covering the whole
    /// measurement range with PercentMax only (App 2.15.4.1).
    fn limits(&self) -> Accuracy {
        let (min, max) = (i64::from(self.min), i64::from(self.max));
        Accuracy {
            measurement_type: measurement_type::SOIL_MOISTURE,
            measured: self.measured,
            min,
            max,
            ranges: vec![AccuracyRange::percent(min, max, self.percent_max)],
        }
    }
}

#[derive(Clone)]
pub(crate) struct Soil {
    config: Config,
    value: Option<u8>,
}

impl Part for Soil {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        InstanceConfig::default()
    }

    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let ok = c.min <= 99
            && c.max > c.min
            && c.max <= 100
            && c.percent_max <= 1000
            && c.limits().valid();
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        match attribute {
            attr::SOIL_MOISTURE_MEASUREMENT_LIMITS => Ok(self.config.limits().value()),
            attr::SOIL_MOISTURE_MEASURED_VALUE => Ok(self
                .value
                .map_or(Value::Null, |v| Value::Unsigned(v.into()))),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    /// A reading: null when unknown, else within the limits (App 2.1.4.1,
    /// 2.15.4).
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        if attribute != attr::SOIL_MOISTURE_MEASURED_VALUE {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        let v = super::nullable(value).ok_or(Status::INVALID_DATA_TYPE)?;
        let (lo, hi) = (u64::from(self.config.min), u64::from(self.config.max));
        if v.is_some_and(|v| v < lo || v > hi) {
            return Err(Status::CONSTRAINT_ERROR);
        }
        let v = v.map(|v| v as u8);
        if v != self.value {
            self.value = v;
            out.changed.push((ID, attr::SOIL_MOISTURE_MEASURED_VALUE));
        }
        Ok(())
    }
}

impl super::Device {
    /// With a Soil Measurement cluster (App 2.15).
    pub fn with_soil_measurement(self, config: Config) -> Self {
        self.with_part(Soil {
            config,
            value: None,
        })
    }
}
