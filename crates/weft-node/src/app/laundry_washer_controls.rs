//! The Laundry Washer Controls cluster (App 8.6): the spin speed (SPIN)
//! and the number of rinses (RINSE) of a washer's cycle.
//!
//! SpinSpeedCurrent and NumberOfRinses are written by clients, which the
//! application learns as [`Effect::Written`](super::Effect::Written); the
//! choices on offer (SpinSpeeds, SupportedRinses) depend on the mode the
//! washer is in, and the thing reports them when they change, along with
//! the settings it takes itself. An [`Interlock`] tells when the washer
//! cannot take a new setting (App 8.6.6.3).

use weft_im::Status;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, FeatureDef, InstanceConfig,
};
use weft_im::model::types::{Constraint, DataType, EnumValue, Kind, t};
use weft_tlv::{Element, Value};

use super::appliance::{Interlock, Lock};
use super::{Out, Part, ctx};
use crate::clusters::{ev, string};

/// Cluster ID.
pub const ID: u32 = 0x0053;
/// ClusterRevision (App 8.6.1).
pub const REVISION: u16 = 2;

/// Feature bits (App 8.6.4).
pub mod feature {
    /// Spin (SPIN).
    pub const SPIN: u32 = 1 << 0;
    /// Rinse (RINSE).
    pub const RINSE: u32 = 1 << 1;
}

/// Attribute IDs (App 8.6.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const SPIN_SPEEDS: u32 = 0x0000;
    pub const SPIN_SPEED_CURRENT: u32 = 0x0001;
    pub const NUMBER_OF_RINSES: u32 = 0x0002;
    pub const SUPPORTED_RINSES: u32 = 0x0003;
}

/// NumberOfRinsesEnum (App 8.6.5.1).
pub mod rinses {
    #![allow(missing_docs)]
    pub const NONE: u8 = 0;
    pub const NORMAL: u8 = 1;
    pub const EXTRA: u8 = 2;
    pub const MAX: u8 = 3;
}

/// The most spin speeds, and the longest name of one.
pub const MAX_SPIN_SPEEDS: usize = 16;
/// The longest spin speed name, in bytes.
pub const MAX_SPIN_SPEED_NAME: usize = 64;

static FEATURES: [FeatureDef; 2] = [
    FeatureDef {
        bit: 0,
        code: "SPIN",
        name: "Spin",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 1,
        code: "RINSE",
        name: "Rinse",
        conformance: "O.a+",
    },
];

static RINSE_VALUES: [EnumValue; 4] = [
    ev(0, "None", "RINSE"),
    ev(1, "Normal", "RINSE"),
    ev(2, "Extra", "RINSE"),
    ev(3, "Max", "RINSE"),
];
static RINSES: DataType = DataType {
    kind: Kind::Enum {
        bytes: 1,
        values: &RINSE_VALUES,
    },
    nullable: false,
    constraint: Constraint::Desc,
};
static RINSE_LIST: DataType = DataType {
    kind: Kind::List(&RINSES),
    nullable: false,
    constraint: Constraint::Max(4),
};
static SPEED_NAME: DataType = string(MAX_SPIN_SPEED_NAME as i128);
static SPEEDS: DataType = DataType {
    kind: Kind::List(&SPEED_NAME),
    nullable: false,
    constraint: Constraint::Max(MAX_SPIN_SPEEDS as i128),
};
static SPEED: DataType = t::UINT8.nullable().constrained(Constraint::Max(15));

static ATTRIBUTES: [AttributeDef; 4] = [
    AttributeDef::ro(attr::SPIN_SPEEDS, "SpinSpeeds", &SPEEDS, "SPIN"),
    AttributeDef::rw(attr::SPIN_SPEED_CURRENT, "SpinSpeedCurrent", &SPEED, "SPIN"),
    AttributeDef::rw(attr::NUMBER_OF_RINSES, "NumberOfRinses", &RINSES, "RINSE"),
    AttributeDef::ro(
        attr::SUPPORTED_RINSES,
        "SupportedRinses",
        &RINSE_LIST,
        "RINSE",
    ),
];

/// The cluster definition (App 8.6).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Laundry Washer Controls",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &[],
    events: &[],
};

/// Spin speeds (SPIN).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spin {
    /// SpinSpeeds in the mode the washer starts in: 1 to 16 names of at
    /// most 64 bytes.
    pub speeds: Vec<String>,
    /// SpinSpeedCurrent at first start: an index into `speeds`, or None
    /// for no spin.
    pub current: Option<u8>,
}

/// Rinses (RINSE).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rinse {
    /// SupportedRinses in the mode the washer starts in: distinct
    /// NumberOfRinsesEnum values, at most 4.
    pub supported: Vec<u8>,
    /// NumberOfRinses at first start, one of `supported`.
    pub current: u8,
}

/// A Laundry Washer Controls cluster's configuration: one feature at
/// least.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// SPIN.
    pub spin: Option<Spin>,
    /// RINSE.
    pub rinse: Option<Rinse>,
    /// When the washer cannot take a new setting, if ever.
    pub interlock: Option<Interlock>,
}

#[derive(Clone)]
pub(crate) struct LaundryWasherControls {
    config: Config,
    speeds: Vec<String>,
    speed: Option<u8>,
    supported: Vec<u8>,
    rinses: u8,
    lock: Lock,
}

fn speeds_ok(s: &[String]) -> bool {
    !s.is_empty() && s.len() <= MAX_SPIN_SPEEDS && s.iter().all(|n| n.len() <= MAX_SPIN_SPEED_NAME)
}

fn rinses_ok(r: &[u8]) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    r.len() <= 4 && r.iter().all(|v| *v <= rinses::MAX && seen.insert(*v))
}

fn parse_speeds(v: &Value) -> Result<Vec<String>, Status> {
    let Value::Array(a) = v else {
        return Err(Status::INVALID_DATA_TYPE);
    };
    let s = a
        .iter()
        .map(|e| match &e.value {
            Value::Utf8(s) => Ok(s.clone()),
            _ => Err(Status::INVALID_DATA_TYPE),
        })
        .collect::<Result<Vec<_>, _>>()?;
    speeds_ok(&s).then_some(s).ok_or(Status::CONSTRAINT_ERROR)
}

fn parse_rinses(v: &Value) -> Result<Vec<u8>, Status> {
    let Value::Array(a) = v else {
        return Err(Status::INVALID_DATA_TYPE);
    };
    let r = a
        .iter()
        .map(|e| {
            super::uint(&e.value)
                .and_then(|n| u8::try_from(n).ok())
                .ok_or(Status::CONSTRAINT_ERROR)
        })
        .collect::<Result<Vec<_>, _>>()?;
    rinses_ok(&r).then_some(r).ok_or(Status::CONSTRAINT_ERROR)
}

fn list<T>(items: &[T], f: impl Fn(&T) -> Value) -> Value {
    Value::Array(items.iter().map(|i| Element::anonymous(f(i))).collect())
}

impl LaundryWasherControls {
    pub(crate) fn new(config: Config) -> Self {
        Self {
            speeds: config
                .spin
                .as_ref()
                .map(|s| s.speeds.clone())
                .unwrap_or_default(),
            speed: config.spin.as_ref().and_then(|s| s.current),
            supported: config
                .rinse
                .as_ref()
                .map(|r| r.supported.clone())
                .unwrap_or_default(),
            rinses: config.rinse.as_ref().map_or(0, |r| r.current),
            lock: Lock::new(config.interlock.clone()),
            config,
        }
    }

    fn speed_value(&self, v: &Value) -> Result<Option<u8>, Status> {
        let s = super::nullable(v).ok_or(Status::INVALID_DATA_TYPE)?;
        match s {
            None => Ok(None),
            Some(n) => u8::try_from(n)
                .ok()
                .filter(|n| *n <= 15 && usize::from(*n) < self.speeds.len())
                .map(Some)
                .ok_or(Status::CONSTRAINT_ERROR),
        }
    }

    fn rinse_value(&self, v: &Value) -> Result<u8, Status> {
        super::uint(v)
            .and_then(|n| u8::try_from(n).ok())
            .filter(|n| self.supported.contains(n))
            .ok_or(Status::CONSTRAINT_ERROR)
    }

    fn set_speed(&mut self, s: Option<u8>, out: &mut Out) {
        if s != self.speed {
            self.speed = s;
            out.changed.push((ID, attr::SPIN_SPEED_CURRENT));
            out.persist = true;
        }
    }

    fn set_rinses(&mut self, r: u8, out: &mut Out) {
        if r != self.rinses {
            self.rinses = r;
            out.changed.push((ID, attr::NUMBER_OF_RINSES));
            out.persist = true;
        }
    }
}

impl Part for LaundryWasherControls {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut i = InstanceConfig::default();
        if self.config.spin.is_some() {
            i.feature_map |= feature::SPIN;
        }
        if self.config.rinse.is_some() {
            i.feature_map |= feature::RINSE;
        }
        i
    }

    /// One feature at least; the speeds and rinses within their limits,
    /// the settings among them.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let spin = c.spin.as_ref().is_none_or(|s| {
            speeds_ok(&s.speeds)
                && s.current
                    .is_none_or(|n| n <= 15 && usize::from(n) < s.speeds.len())
        });
        let rinse = c
            .rinse
            .as_ref()
            .is_none_or(|r| rinses_ok(&r.supported) && r.supported.contains(&r.current));
        ((c.spin.is_some() || c.rinse.is_some()) && spin && rinse)
            .then_some(())
            .ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        let spin = self.config.spin.is_some();
        let rinse = self.config.rinse.is_some();
        match attribute {
            attr::SPIN_SPEEDS if spin => Ok(list(&self.speeds, |s| Value::Utf8(s.clone()))),
            attr::SPIN_SPEED_CURRENT if spin => Ok(super::opt_u(self.speed)),
            attr::NUMBER_OF_RINSES if rinse => Ok(Value::Unsigned(self.rinses.into())),
            attr::SUPPORTED_RINSES if rinse => {
                Ok(list(&self.supported, |r| Value::Unsigned((*r).into())))
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    /// SpinSpeedCurrent: null or an index into SpinSpeeds (App
    /// 8.6.6.2). NumberOfRinses: one of SupportedRinses (App 8.6.6.3,
    /// 8.6.6.4). Either refused while the washer cannot take it.
    fn write(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::SPIN_SPEED_CURRENT if self.config.spin.is_some() => {
                let s = self.speed_value(value)?;
                if self.lock.locked() {
                    return Err(Status::INVALID_IN_STATE);
                }
                self.set_speed(s, out);
                Ok(())
            }
            attr::NUMBER_OF_RINSES if self.config.rinse.is_some() => {
                let r = self.rinse_value(value)?;
                if self.lock.locked() {
                    return Err(Status::INVALID_IN_STATE);
                }
                self.set_rinses(r, out);
                Ok(())
            }
            attr::SPIN_SPEED_CURRENT | attr::NUMBER_OF_RINSES => Err(Status::UNSUPPORTED_ATTRIBUTE),
            _ => Err(Status::UNSUPPORTED_WRITE),
        }
    }

    /// The choices of the mode the washer is now in, and the settings it
    /// took itself. A setting no longer among the choices goes: no spin,
    /// or the first rinse choice.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::SPIN_SPEEDS if self.config.spin.is_some() => {
                let s = parse_speeds(value)?;
                if s != self.speeds {
                    self.speeds = s;
                    out.changed.push((ID, attr::SPIN_SPEEDS));
                    out.persist = true;
                    if self
                        .speed
                        .is_some_and(|n| usize::from(n) >= self.speeds.len())
                    {
                        self.set_speed(None, out);
                    }
                }
                Ok(())
            }
            attr::SPIN_SPEED_CURRENT if self.config.spin.is_some() => {
                let s = self.speed_value(value)?;
                self.set_speed(s, out);
                Ok(())
            }
            attr::SUPPORTED_RINSES if self.config.rinse.is_some() => {
                let r = parse_rinses(value)?;
                if r.is_empty() {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                if r != self.supported {
                    self.supported = r;
                    out.changed.push((ID, attr::SUPPORTED_RINSES));
                    out.persist = true;
                    if !self.supported.contains(&self.rinses) {
                        let first = self.supported[0];
                        self.set_rinses(first, out);
                    }
                }
                Ok(())
            }
            attr::NUMBER_OF_RINSES if self.config.rinse.is_some() => {
                let r = self.rinse_value(value)?;
                self.set_rinses(r, out);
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
            ctx(0, list(&self.speeds, |s| Value::Utf8(s.clone()))),
            ctx(1, super::opt_u(self.speed)),
            ctx(2, list(&self.supported, |r| Value::Unsigned((*r).into()))),
            ctx(3, Value::Unsigned(self.rinses.into())),
        ]))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let get = |i| crate::fields::get(saved, i);
        if self.config.spin.is_some() {
            if let Some(s) = get(0).and_then(|v| parse_speeds(v).ok()) {
                self.speeds = s;
            }
            self.speed = get(1)
                .and_then(|v| self.speed_value(v).ok())
                .unwrap_or(None);
        }
        if self.config.rinse.is_some() {
            if let Some(r) = get(2).and_then(|v| parse_rinses(v).ok())
                && !r.is_empty()
            {
                self.supported = r;
            }
            if let Some(r) = get(3).and_then(|v| self.rinse_value(v).ok()) {
                self.rinses = r;
            } else if !self.supported.contains(&self.rinses) {
                self.rinses = self.supported[0];
            }
        }
        Ok(())
    }
}

impl super::Device {
    /// With a Laundry Washer Controls cluster (App 8.6). An interlock
    /// needs its Operational State cluster on the device.
    pub fn with_laundry_washer_controls(self, config: Config) -> Self {
        self.with_part(LaundryWasherControls::new(config))
    }
}
