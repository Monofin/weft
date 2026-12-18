//! The Air Quality cluster (App 2.9): the quality of the air as a level.
//!
//! The application reports AirQuality as the thing classifies it; the
//! mapping from measurements to levels is the thing's (App 2.9.5.1).

use weft_im::Status;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, FeatureDef, InstanceConfig,
};
use weft_im::model::types::{DataType, EnumValue};
use weft_tlv::Value;

use super::{Out, Part};
use crate::clusters::{enum8, ev};

/// Cluster ID.
pub const ID: u32 = 0x005B;
/// ClusterRevision (App 2.9.1).
pub const REVISION: u16 = 1;

/// Feature bits (App 2.9.4).
pub mod feature {
    /// Fair.
    pub const FAIR: u32 = 1 << 0;
    /// Moderate.
    pub const MOD: u32 = 1 << 1;
    /// VeryPoor.
    pub const VPOOR: u32 = 1 << 2;
    /// ExtremelyPoor.
    pub const XPOOR: u32 = 1 << 3;
}

/// Attribute IDs (App 2.9.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const AIR_QUALITY: u32 = 0x0000;
}

/// AirQualityEnum (App 2.9.5.1).
pub mod quality {
    #![allow(missing_docs)]
    pub const UNKNOWN: u8 = 0;
    pub const GOOD: u8 = 1;
    pub const FAIR: u8 = 2;
    pub const MODERATE: u8 = 3;
    pub const POOR: u8 = 4;
    pub const VERY_POOR: u8 = 5;
    pub const EXTREMELY_POOR: u8 = 6;
}

static FEATURES: [FeatureDef; 4] = [
    FeatureDef {
        bit: 0,
        code: "FAIR",
        name: "Fair",
        conformance: "O",
    },
    FeatureDef {
        bit: 1,
        code: "MOD",
        name: "Moderate",
        conformance: "O",
    },
    FeatureDef {
        bit: 2,
        code: "VPOOR",
        name: "VeryPoor",
        conformance: "O",
    },
    FeatureDef {
        bit: 3,
        code: "XPOOR",
        name: "ExtremelyPoor",
        conformance: "O",
    },
];

static VALUES: [EnumValue; 7] = [
    ev(0, "Unknown", "M"),
    ev(1, "Good", "M"),
    ev(2, "Fair", "FAIR"),
    ev(3, "Moderate", "MOD"),
    ev(4, "Poor", "M"),
    ev(5, "VeryPoor", "VPOOR"),
    ev(6, "ExtremelyPoor", "XPOOR"),
];
static AIR_QUALITY: DataType = enum8(&VALUES);

static ATTRIBUTES: [AttributeDef; 1] = [AttributeDef::ro(
    attr::AIR_QUALITY,
    "AirQuality",
    &AIR_QUALITY,
    "M",
)];

/// The cluster definition (App 2.9).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Air Quality",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &[],
    events: &[],
};

/// An Air Quality cluster's configuration: the optional levels the thing
/// tells apart, as [`feature`] bits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// FeatureMap.
    pub features: u32,
}

impl Config {
    /// Every level.
    pub fn all() -> Self {
        Self { features: 0b1111 }
    }

    fn supports(&self, q: u8) -> bool {
        let f = |b| self.features & b != 0;
        match q {
            quality::UNKNOWN | quality::GOOD | quality::POOR => true,
            quality::FAIR => f(feature::FAIR),
            quality::MODERATE => f(feature::MOD),
            quality::VERY_POOR => f(feature::VPOOR),
            quality::EXTREMELY_POOR => f(feature::XPOOR),
            _ => false,
        }
    }
}

#[derive(Clone)]
pub(crate) struct AirQuality {
    config: Config,
    value: u8,
}

impl Part for AirQuality {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        InstanceConfig {
            feature_map: self.config.features,
            ..Default::default()
        }
    }

    fn check(&self) -> Result<(), ()> {
        (self.config.features & !0b1111 == 0)
            .then_some(())
            .ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        match attribute {
            attr::AIR_QUALITY => Ok(Value::Unsigned(self.value.into())),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    /// The level the thing classified, one its features support.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        if attribute != attr::AIR_QUALITY {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        let v = super::uint(value)
            .and_then(|n| u8::try_from(n).ok())
            .filter(|q| self.config.supports(*q))
            .ok_or(Status::CONSTRAINT_ERROR)?;
        if v != self.value {
            self.value = v;
            out.changed.push((ID, attr::AIR_QUALITY));
        }
        Ok(())
    }
}

impl super::Device {
    /// With an Air Quality cluster (App 2.9).
    pub fn with_air_quality(self, config: Config) -> Self {
        self.with_part(AirQuality {
            config,
            value: quality::UNKNOWN,
        })
    }
}
