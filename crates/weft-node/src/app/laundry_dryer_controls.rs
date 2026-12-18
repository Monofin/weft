//! The Laundry Dryer Controls cluster (App 8.9): the dryness level of a
//! dryer's cycle.
//!
//! SelectedDrynessLevel is written by clients, which the application
//! learns as [`Effect::Written`](super::Effect::Written); the levels on
//! offer depend on the mode, and the thing reports them when they change,
//! along with the level it takes itself. An [`Interlock`] tells when the
//! dryer cannot take a new level (App 8.9.5.2).

use weft_im::Status;
use weft_im::model::cluster::{AttributeDef, Classification, ClusterDef, InstanceConfig};
use weft_im::model::types::{Constraint, DataType, EnumValue, Kind};
use weft_tlv::{Element, Value};

use super::appliance::{Interlock, Lock};
use super::{Out, Part, ctx};
use crate::clusters::ev;

/// Cluster ID.
pub const ID: u32 = 0x004A;
/// ClusterRevision (App 8.9.1).
pub const REVISION: u16 = 1;

/// Attribute IDs (App 8.9.5).
pub mod attr {
    #![allow(missing_docs)]
    pub const SUPPORTED_DRYNESS_LEVELS: u32 = 0x0000;
    pub const SELECTED_DRYNESS_LEVEL: u32 = 0x0001;
}

/// DrynessLevelEnum (App 8.9.4.1).
pub mod dryness {
    #![allow(missing_docs)]
    pub const LOW: u8 = 0;
    pub const NORMAL: u8 = 1;
    pub const EXTRA: u8 = 2;
    pub const MAX: u8 = 3;
}

static LEVEL_VALUES: [EnumValue; 4] = [
    ev(0, "Low", "M"),
    ev(1, "Normal", "M"),
    ev(2, "Extra", "M"),
    ev(3, "Max", "M"),
];
static LEVEL: DataType = DataType {
    kind: Kind::Enum {
        bytes: 1,
        values: &LEVEL_VALUES,
    },
    nullable: false,
    constraint: Constraint::Desc,
};
static SELECTED: DataType = DataType {
    nullable: true,
    ..LEVEL
};
static LEVELS: DataType = DataType {
    kind: Kind::List(&LEVEL),
    nullable: false,
    constraint: Constraint::Range(1, 4),
};

static ATTRIBUTES: [AttributeDef; 2] = [
    AttributeDef::ro(
        attr::SUPPORTED_DRYNESS_LEVELS,
        "SupportedDrynessLevels",
        &LEVELS,
        "M",
    ),
    AttributeDef::rw(
        attr::SELECTED_DRYNESS_LEVEL,
        "SelectedDrynessLevel",
        &SELECTED,
        "M",
    ),
];

/// The cluster definition (App 8.9).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Laundry Dryer Controls",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &[],
    attributes: &ATTRIBUTES,
    commands: &[],
    events: &[],
};

/// A Laundry Dryer Controls cluster's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// SupportedDrynessLevels in the mode the dryer starts in: 1 to 4
    /// distinct DrynessLevelEnum values.
    pub supported: Vec<u8>,
    /// SelectedDrynessLevel at first start: one of `supported`, or None
    /// for no dryness setting.
    pub selected: Option<u8>,
    /// When the dryer cannot take a new level, if ever.
    pub interlock: Option<Interlock>,
}

#[derive(Clone)]
pub(crate) struct LaundryDryerControls {
    config: Config,
    supported: Vec<u8>,
    selected: Option<u8>,
    lock: Lock,
}

fn levels_ok(l: &[u8]) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    (1..=4).contains(&l.len()) && l.iter().all(|v| *v <= dryness::MAX && seen.insert(*v))
}

fn parse_levels(v: &Value) -> Result<Vec<u8>, Status> {
    let Value::Array(a) = v else {
        return Err(Status::INVALID_DATA_TYPE);
    };
    let l = a
        .iter()
        .map(|e| {
            super::uint(&e.value)
                .and_then(|n| u8::try_from(n).ok())
                .ok_or(Status::CONSTRAINT_ERROR)
        })
        .collect::<Result<Vec<_>, _>>()?;
    levels_ok(&l).then_some(l).ok_or(Status::CONSTRAINT_ERROR)
}

fn levels_value(l: &[u8]) -> Value {
    Value::Array(
        l.iter()
            .map(|v| Element::anonymous(Value::Unsigned((*v).into())))
            .collect(),
    )
}

impl LaundryDryerControls {
    pub(crate) fn new(config: Config) -> Self {
        Self {
            supported: config.supported.clone(),
            selected: config.selected,
            lock: Lock::new(config.interlock.clone()),
            config,
        }
    }

    /// Null, or a level among those supported.
    fn level(&self, v: &Value) -> Result<Option<u8>, Status> {
        match super::nullable(v).ok_or(Status::INVALID_DATA_TYPE)? {
            None => Ok(None),
            Some(n) => u8::try_from(n)
                .ok()
                .filter(|n| self.supported.contains(n))
                .map(Some)
                .ok_or(Status::CONSTRAINT_ERROR),
        }
    }

    fn set(&mut self, l: Option<u8>, out: &mut Out) {
        if l != self.selected {
            self.selected = l;
            out.changed.push((ID, attr::SELECTED_DRYNESS_LEVEL));
            out.persist = true;
        }
    }
}

impl Part for LaundryDryerControls {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        InstanceConfig::default()
    }

    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        (levels_ok(&c.supported) && c.selected.is_none_or(|s| c.supported.contains(&s)))
            .then_some(())
            .ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        match attribute {
            attr::SUPPORTED_DRYNESS_LEVELS => Ok(levels_value(&self.supported)),
            attr::SELECTED_DRYNESS_LEVEL => Ok(super::opt_u(self.selected)),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    /// SelectedDrynessLevel: null or a supported level, else
    /// CONSTRAINT_ERROR; INVALID_IN_STATE while the dryer cannot take it
    /// (App 8.9.5.2).
    fn write(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        if attribute != attr::SELECTED_DRYNESS_LEVEL {
            return Err(Status::UNSUPPORTED_WRITE);
        }
        let l = self.level(value)?;
        if self.lock.locked() {
            return Err(Status::INVALID_IN_STATE);
        }
        self.set(l, out);
        Ok(())
    }

    /// The levels of the mode the dryer is now in, and the level it took
    /// itself. A selection no longer offered becomes null.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::SUPPORTED_DRYNESS_LEVELS => {
                let l = parse_levels(value)?;
                if l != self.supported {
                    self.supported = l;
                    out.changed.push((ID, attr::SUPPORTED_DRYNESS_LEVELS));
                    out.persist = true;
                    if self.selected.is_some_and(|s| !self.supported.contains(&s)) {
                        self.set(None, out);
                    }
                }
                Ok(())
            }
            attr::SELECTED_DRYNESS_LEVEL => {
                let l = self.level(value)?;
                self.set(l, out);
                Ok(())
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn watches(&self) -> Option<(u32, u32)> {
        self.lock.watches()
    }

    fn watched(&mut self, value: &Value, _out: &mut Out) {
        self.lock.watched(value);
    }

    fn save(&self) -> Option<Value> {
        Some(Value::Structure(vec![
            ctx(0, levels_value(&self.supported)),
            ctx(1, super::opt_u(self.selected)),
        ]))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        if let Some(l) = crate::fields::get(saved, 0).and_then(|v| parse_levels(v).ok()) {
            self.supported = l;
        }
        self.selected = crate::fields::get(saved, 1)
            .and_then(|v| self.level(v).ok())
            .unwrap_or(None);
        Ok(())
    }
}

impl super::Device {
    /// With a Laundry Dryer Controls cluster (App 8.9). An interlock
    /// needs its Operational State cluster on the device.
    pub fn with_laundry_dryer_controls(self, config: Config) -> Self {
        self.with_part(LaundryDryerControls::new(config))
    }
}
