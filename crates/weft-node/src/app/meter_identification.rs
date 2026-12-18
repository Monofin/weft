//! The Meter Identification cluster (App 9.10): who a utility meter is,
//! what kind it is, and how much power it lets through.
//!
//! Every attribute is the meter's to tell: the application reports each
//! one as it reads it from the meter, or null when the meter cannot say.
//! They start null.

use std::collections::BTreeMap;

use weft_im::Status;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, FeatureDef, InstanceConfig,
};
use weft_im::model::types::{DataType, EnumValue};
use weft_tlv::Value;

use super::energy_types::{POWER_THRESHOLD_N, PowerThreshold, nullable_string};
use super::{Out, Part};
use crate::clusters::{enum8, ev, string};

/// Cluster ID.
pub const ID: u32 = 0x0B06;
/// ClusterRevision (App 9.10.1).
pub const REVISION: u16 = 1;

/// Feature bits (App 9.10.4).
pub mod feature {
    /// PowerThreshold.
    pub const PWRTHLD: u32 = 1 << 0;
}

/// Attribute IDs (App 9.10.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const METER_TYPE: u32 = 0x0000;
    pub const POINT_OF_DELIVERY: u32 = 0x0001;
    pub const METER_SERIAL_NUMBER: u32 = 0x0002;
    pub const PROTOCOL_VERSION: u32 = 0x0003;
    pub const POWER_THRESHOLD: u32 = 0x0004;
}

/// MeterTypeEnum (App 9.10.5.1).
pub mod meter_type {
    #![allow(missing_docs)]
    pub const UTILITY: u8 = 0x00;
    pub const PRIVATE: u8 = 0x01;
    pub const GENERIC: u8 = 0x02;
}

/// The longest PointOfDelivery, MeterSerialNumber and ProtocolVersion.
pub const MAX_STRING: usize = 64;

static FEATURES: [FeatureDef; 1] = [FeatureDef {
    bit: 0,
    code: "PWRTHLD",
    name: "PowerThreshold",
    conformance: "O",
}];

static TYPE_VALUES: [EnumValue; 3] = [
    ev(0, "Utility", "M"),
    ev(1, "Private", "M"),
    ev(2, "Generic", "M"),
];
static METER_TYPE_N: DataType = enum8(&TYPE_VALUES).nullable();
static STRING_N: DataType = string(MAX_STRING as i128).nullable();

static ATTRIBUTES: [AttributeDef; 5] = [
    AttributeDef::ro(attr::METER_TYPE, "MeterType", &METER_TYPE_N, "M"),
    AttributeDef::ro(attr::POINT_OF_DELIVERY, "PointOfDelivery", &STRING_N, "M"),
    AttributeDef::ro(
        attr::METER_SERIAL_NUMBER,
        "MeterSerialNumber",
        &STRING_N,
        "M",
    ),
    AttributeDef::ro(attr::PROTOCOL_VERSION, "ProtocolVersion", &STRING_N, "O"),
    AttributeDef::ro(
        attr::POWER_THRESHOLD,
        "PowerThreshold",
        &POWER_THRESHOLD_N,
        "PWRTHLD",
    ),
];

/// The cluster definition (App 9.10).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Meter Identification",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &[],
    events: &[],
};

/// A Meter Identification cluster's configuration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// PowerThreshold feature: the meter tells the most power it lets
    /// through.
    pub power_threshold: bool,
    /// ProtocolVersion: the meter tells the protocol version it speaks.
    pub protocol_version: bool,
}

impl Config {
    /// Everything the cluster can tell.
    pub fn all() -> Self {
        Self {
            power_threshold: true,
            protocol_version: true,
        }
    }
}

#[derive(Clone)]
pub(crate) struct MeterIdentification {
    config: Config,
    /// The values reported, by attribute; absent is null.
    values: BTreeMap<u32, Value>,
}

impl MeterIdentification {
    fn supports(&self, attribute: u32) -> bool {
        match attribute {
            attr::METER_TYPE | attr::POINT_OF_DELIVERY | attr::METER_SERIAL_NUMBER => true,
            attr::PROTOCOL_VERSION => self.config.protocol_version,
            attr::POWER_THRESHOLD => self.config.power_threshold,
            _ => false,
        }
    }
}

impl Part for MeterIdentification {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut i = InstanceConfig::default();
        if self.config.power_threshold {
            i.feature_map |= feature::PWRTHLD;
        }
        if self.config.protocol_version {
            i.attributes.insert(attr::PROTOCOL_VERSION);
        }
        i
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        if !self.supports(attribute) {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        Ok(self.values.get(&attribute).cloned().unwrap_or(Value::Null))
    }

    /// A value the meter told, or null when it cannot tell it (App
    /// 9.10.6.1 to 9.10.6.4.1).
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        if !self.supports(attribute) {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        let new = match attribute {
            attr::METER_TYPE => match super::nullable(value) {
                Some(None) => None,
                Some(Some(t)) if t <= u64::from(meter_type::GENERIC) => Some(value.clone()),
                _ => return Err(Status::CONSTRAINT_ERROR),
            },
            attr::POWER_THRESHOLD => match value {
                Value::Null => None,
                v => Some(
                    PowerThreshold::parse(v)
                        .ok_or(Status::CONSTRAINT_ERROR)?
                        .value(),
                ),
            },
            _ => nullable_string(value, MAX_STRING)
                .ok_or(Status::CONSTRAINT_ERROR)?
                .map(Value::Utf8),
        };
        if new.as_ref() != self.values.get(&attribute) {
            match new {
                Some(v) => self.values.insert(attribute, v),
                None => self.values.remove(&attribute),
            };
            out.changed.push((ID, attribute));
        }
        Ok(())
    }
}

impl super::Device {
    /// With a Meter Identification cluster (App 9.10).
    pub fn with_meter_identification(self, config: Config) -> Self {
        self.with_part(MeterIdentification {
            config,
            values: BTreeMap::new(),
        })
    }
}
