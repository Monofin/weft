//! The Energy Preference cluster (App 9.7): the user's choice of how a
//! device balances energy against another priority (EnergyBalance), and
//! of when it goes to a low power mode (LowPowerModeSensitivity).
//!
//! The two Current attributes are written by clients and kept across
//! restarts; a write is also handed to the application as an
//! [`Effect::Written`](super::Effect). The application may report a
//! choice made at the thing itself, and new scales or priorities after
//! the thing's firmware changed: the node then moves the choice to the
//! nearest step, keeping a choice at either end of the energy balance
//! scale at that end (App 9.7.6.2), and back to its default when the
//! priorities change (App 9.7.6.3).

use weft_im::Status;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, FeatureDef, InstanceConfig, quality,
};
use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_tlv::{Element, Value};

use super::quiet::members;
use super::{Out, Part, ctx};
use crate::clusters::{ev, f, string};

/// Cluster ID.
pub const ID: u32 = 0x009B;
/// ClusterRevision (App 9.7.1).
pub const REVISION: u16 = 1;

/// Feature bits (App 9.7.4).
pub mod feature {
    /// EnergyBalance (BALA).
    pub const BALA: u32 = 1 << 0;
    /// LowPowerModeSensitivity (LPMS).
    pub const LPMS: u32 = 1 << 1;
}

/// Attribute IDs (App 9.7.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const ENERGY_BALANCES: u32 = 0x0000;
    pub const CURRENT_ENERGY_BALANCE: u32 = 0x0001;
    pub const ENERGY_PRIORITIES: u32 = 0x0002;
    pub const LOW_POWER_MODE_SENSITIVITIES: u32 = 0x0003;
    pub const CURRENT_LOW_POWER_MODE_SENSITIVITY: u32 = 0x0004;
}

/// EnergyPriorityEnum (App 9.7.5.1).
pub mod priority {
    #![allow(missing_docs)]
    pub const COMFORT: u8 = 0;
    pub const SPEED: u8 = 1;
    pub const EFFICIENCY: u8 = 2;
    pub const WATER_CONSUMPTION: u8 = 3;
}

static FEATURES: [FeatureDef; 2] = [
    FeatureDef {
        bit: 0,
        code: "BALA",
        name: "EnergyBalance",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 1,
        code: "LPMS",
        name: "LowPowerModeSensitivity",
        conformance: "O.a+",
    },
];

static LABEL: DataType = string(64);
static BALANCE_FIELDS: [Field; 2] = [f(0, "Step", &t::PERCENT, "M"), f(1, "Label", &LABEL, "O")];
static BALANCE_STRUCT: StructDef = StructDef {
    name: "BalanceStruct",
    fields: &BALANCE_FIELDS,
    fabric_scoped: false,
};
static BALANCE: DataType = DataType {
    kind: Kind::Struct(&BALANCE_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static BALANCES: DataType = DataType {
    kind: Kind::List(&BALANCE),
    nullable: false,
    constraint: Constraint::Range(2, 10),
};
static PRIORITY_VALUES: [EnumValue; 4] = [
    ev(0, "Comfort", "M"),
    ev(1, "Speed", "M"),
    ev(2, "Efficiency", "M"),
    ev(3, "WaterConsumption", "M"),
];
static PRIORITY: DataType = DataType {
    kind: Kind::Enum {
        bytes: 1,
        values: &PRIORITY_VALUES,
    },
    nullable: false,
    constraint: Constraint::All,
};
static PRIORITIES: DataType = DataType {
    kind: Kind::List(&PRIORITY),
    nullable: false,
    constraint: Constraint::Exact(2),
};

const F: u16 = quality::FIXED;
const N: u16 = quality::NON_VOLATILE;

static ATTRIBUTES: [AttributeDef; 5] = [
    AttributeDef::ro(attr::ENERGY_BALANCES, "EnergyBalances", &BALANCES, "BALA").q(F),
    AttributeDef::rw(
        attr::CURRENT_ENERGY_BALANCE,
        "CurrentEnergyBalance",
        &t::UINT8,
        "BALA",
    )
    .q(N),
    AttributeDef::ro(
        attr::ENERGY_PRIORITIES,
        "EnergyPriorities",
        &PRIORITIES,
        "BALA",
    )
    .q(F),
    AttributeDef::ro(
        attr::LOW_POWER_MODE_SENSITIVITIES,
        "LowPowerModeSensitivities",
        &BALANCES,
        "LPMS",
    )
    .q(F),
    AttributeDef::rw(
        attr::CURRENT_LOW_POWER_MODE_SENSITIVITY,
        "CurrentLowPowerModeSensitivity",
        &t::UINT8,
        "LPMS",
    )
    .q(N),
];

/// The cluster definition (App 9.7).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Energy Preference",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &[],
    events: &[],
};

/// A step along a scale of preferences (BalanceStruct, App 9.7.5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Balance {
    /// Step, 0 to 100.
    pub step: u8,
    /// Label, at most 64 bytes: what the device does at this step.
    pub label: Option<String>,
}

impl Balance {
    /// A step with a label.
    pub fn new(step: u8, label: &str) -> Self {
        Self {
            step,
            label: Some(label.into()),
        }
    }

    fn value(&self) -> Value {
        let mut m = vec![ctx(0, Value::Unsigned(self.step.into()))];
        if let Some(l) = &self.label {
            m.push(ctx(1, Value::Utf8(l.clone())));
        }
        Value::Structure(m)
    }

    /// A list of steps, as the application reports one: 2 to 10 steps
    /// within 0 to 100, each above the one before.
    fn parse_list(v: &Value) -> Result<Vec<Self>, Status> {
        let Value::Array(l) = v else {
            return Err(Status::INVALID_DATA_TYPE);
        };
        let list = l
            .iter()
            .map(|e| {
                let m = members(&e.value).ok_or(Status::INVALID_DATA_TYPE)?;
                let step = m
                    .get(&0)
                    .and_then(|v| super::uint(v))
                    .ok_or(Status::INVALID_DATA_TYPE)?;
                let label = match m.get(&1) {
                    None => None,
                    Some(Value::Utf8(s)) => Some(s.clone()),
                    Some(_) => return Err(Status::INVALID_DATA_TYPE),
                };
                Ok(Self {
                    step: u8::try_from(step).map_err(|_| Status::CONSTRAINT_ERROR)?,
                    label,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        scale_ok(&list)
            .then_some(list)
            .ok_or(Status::CONSTRAINT_ERROR)
    }
}

fn scale_ok(l: &[Balance]) -> bool {
    (2..=10).contains(&l.len())
        && l.iter()
            .all(|b| b.step <= 100 && b.label.as_ref().is_none_or(|s| s.len() <= 64))
        && l.windows(2).all(|w| w[1].step > w[0].step)
}

/// The EnergyBalance feature's settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnergyBalance {
    /// EnergyBalances: 2 to 10 steps, rising from 0 to 100.
    pub balances: Vec<Balance>,
    /// EnergyPriorities: the priority favoured at step 0, and the one at
    /// step 100 (EnergyPriorityEnum), opposed to each other.
    pub priorities: [u8; 2],
    /// CurrentEnergyBalance at first start, and its default.
    pub current: u8,
}

/// The LowPowerModeSensitivity feature's settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LowPower {
    /// LowPowerModeSensitivities: 2 to 10 steps, rising.
    pub sensitivities: Vec<Balance>,
    /// CurrentLowPowerModeSensitivity at first start.
    pub current: u8,
}

/// An Energy Preference cluster's configuration: one feature or both.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// EnergyBalance.
    pub energy_balance: Option<EnergyBalance>,
    /// LowPowerModeSensitivity.
    pub low_power: Option<LowPower>,
}

#[derive(Clone)]
pub(crate) struct EnergyPreference {
    config: Config,
    balances: Vec<Balance>,
    priorities: [u8; 2],
    current_balance: u8,
    sensitivities: Vec<Balance>,
    current_sensitivity: u8,
}

/// The index in `new` that best keeps the choice `old` made in `prev`:
/// the nearest step, the lower one on a tie.
fn nearest(prev: &[Balance], old: u8, new: &[Balance]) -> u8 {
    let step = prev.get(usize::from(old)).map_or(0, |b| b.step);
    new.iter()
        .enumerate()
        .min_by_key(|(_, b)| b.step.abs_diff(step))
        .map_or(0, |(i, _)| i as u8)
}

impl EnergyPreference {
    fn bala(&self) -> bool {
        self.config.energy_balance.is_some()
    }

    fn lpms(&self) -> bool {
        self.config.low_power.is_some()
    }

    fn index(v: &Value, len: usize) -> Result<u8, Status> {
        let n = super::uint(v).ok_or(Status::INVALID_DATA_TYPE)?;
        u8::try_from(n)
            .ok()
            .filter(|n| usize::from(*n) < len)
            .ok_or(Status::CONSTRAINT_ERROR)
    }

    fn set(&mut self, attribute: u32, value: &Value, out: &mut Out) -> Result<(), Status> {
        let (slot, len) = match attribute {
            attr::CURRENT_ENERGY_BALANCE if self.bala() => {
                (&mut self.current_balance, self.balances.len())
            }
            attr::CURRENT_LOW_POWER_MODE_SENSITIVITY if self.lpms() => {
                (&mut self.current_sensitivity, self.sensitivities.len())
            }
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        };
        let n = Self::index(value, len)?;
        if n != *slot {
            *slot = n;
            out.changed.push((ID, attribute));
            out.persist = true;
        }
        Ok(())
    }
}

fn balances_value(l: &[Balance]) -> Value {
    Value::Array(l.iter().map(|b| Element::anonymous(b.value())).collect())
}

impl Part for EnergyPreference {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut i = InstanceConfig::default();
        if self.bala() {
            i.feature_map |= feature::BALA;
        }
        if self.lpms() {
            i.feature_map |= feature::LPMS;
        }
        i
    }

    /// Each scale valid and starting where App 9.7.6.1 says, two
    /// distinct priorities, each choice within its scale.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let bala = c.energy_balance.as_ref().is_none_or(|b| {
            scale_ok(&b.balances)
                && b.balances.first().is_some_and(|x| x.step == 0)
                && b.balances.last().is_some_and(|x| x.step == 100)
                && b.priorities[0] != b.priorities[1]
                && b.priorities
                    .iter()
                    .all(|p| *p <= priority::WATER_CONSUMPTION)
                && usize::from(b.current) < b.balances.len()
        });
        let lpms = c.low_power.as_ref().is_none_or(|l| {
            scale_ok(&l.sensitivities) && usize::from(l.current) < l.sensitivities.len()
        });
        (bala && lpms).then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        match attribute {
            attr::ENERGY_BALANCES if self.bala() => Ok(balances_value(&self.balances)),
            attr::CURRENT_ENERGY_BALANCE if self.bala() => {
                Ok(Value::Unsigned(self.current_balance.into()))
            }
            attr::ENERGY_PRIORITIES if self.bala() => Ok(Value::Array(
                self.priorities
                    .iter()
                    .map(|p| Element::anonymous(Value::Unsigned((*p).into())))
                    .collect(),
            )),
            attr::LOW_POWER_MODE_SENSITIVITIES if self.lpms() => {
                Ok(balances_value(&self.sensitivities))
            }
            attr::CURRENT_LOW_POWER_MODE_SENSITIVITY if self.lpms() => {
                Ok(Value::Unsigned(self.current_sensitivity.into()))
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    /// A choice within its scale, else CONSTRAINT_ERROR (App 9.7.6.2,
    /// 9.7.6.5).
    fn write(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::CURRENT_ENERGY_BALANCE | attr::CURRENT_LOW_POWER_MODE_SENSITIVITY => {
                self.set(attribute, value, out)
            }
            _ => Err(Status::UNSUPPORTED_WRITE),
        }
    }

    /// A choice made at the thing, or a scale or priorities the thing
    /// now has.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::CURRENT_ENERGY_BALANCE | attr::CURRENT_LOW_POWER_MODE_SENSITIVITY => {
                self.set(attribute, value, out)
            }
            attr::ENERGY_BALANCES if self.bala() => {
                let new = Balance::parse_list(value)?;
                if new.first().is_none_or(|b| b.step != 0)
                    || new.last().is_none_or(|b| b.step != 100)
                {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                if new == self.balances {
                    return Ok(());
                }
                let old = self.current_balance;
                let last = self.balances.len().saturating_sub(1) as u8;
                let moved = if old == 0 {
                    0
                } else if old == last {
                    (new.len() - 1) as u8
                } else {
                    nearest(&self.balances, old, &new)
                };
                self.balances = new;
                out.changed.push((ID, attribute));
                if moved != old {
                    self.current_balance = moved;
                    out.changed.push((ID, attr::CURRENT_ENERGY_BALANCE));
                    out.persist = true;
                }
                Ok(())
            }
            attr::ENERGY_PRIORITIES if self.bala() => {
                let Value::Array(l) = value else {
                    return Err(Status::INVALID_DATA_TYPE);
                };
                let p: Vec<u8> = l
                    .iter()
                    .map(|e| {
                        super::uint(&e.value)
                            .and_then(|n| u8::try_from(n).ok())
                            .ok_or(Status::INVALID_DATA_TYPE)
                    })
                    .collect::<Result<_, _>>()?;
                let [a, b] = p[..] else {
                    return Err(Status::CONSTRAINT_ERROR);
                };
                if a == b || a > priority::WATER_CONSUMPTION || b > priority::WATER_CONSUMPTION {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                if [a, b] == self.priorities {
                    return Ok(());
                }
                self.priorities = [a, b];
                out.changed.push((ID, attribute));
                let default = self
                    .config
                    .energy_balance
                    .as_ref()
                    .map_or(0, |e| e.current)
                    .min(self.balances.len().saturating_sub(1) as u8);
                if default != self.current_balance {
                    self.current_balance = default;
                    out.changed.push((ID, attr::CURRENT_ENERGY_BALANCE));
                    out.persist = true;
                }
                Ok(())
            }
            attr::LOW_POWER_MODE_SENSITIVITIES if self.lpms() => {
                let new = Balance::parse_list(value)?;
                if new == self.sensitivities {
                    return Ok(());
                }
                let moved = nearest(&self.sensitivities, self.current_sensitivity, &new);
                self.sensitivities = new;
                out.changed.push((ID, attribute));
                if moved != self.current_sensitivity {
                    self.current_sensitivity = moved;
                    out.changed
                        .push((ID, attr::CURRENT_LOW_POWER_MODE_SENSITIVITY));
                    out.persist = true;
                }
                Ok(())
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn save(&self) -> Option<Value> {
        Some(Value::Structure(vec![
            ctx(0, Value::Unsigned(self.current_balance.into())),
            ctx(1, Value::Unsigned(self.current_sensitivity.into())),
        ]))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let get = |i| crate::fields::uint(saved, i).and_then(|n| u8::try_from(n).ok());
        if let Some(n) = get(0).filter(|n| usize::from(*n) < self.balances.len()) {
            self.current_balance = n;
        }
        if let Some(n) = get(1).filter(|n| usize::from(*n) < self.sensitivities.len()) {
            self.current_sensitivity = n;
        }
        Ok(())
    }
}

impl super::Device {
    /// With an Energy Preference cluster (App 9.7).
    pub fn with_energy_preference(self, config: Config) -> Self {
        let (balances, priorities, current_balance) = config
            .energy_balance
            .as_ref()
            .map_or((Vec::new(), [0, 0], 0), |e| {
                (e.balances.clone(), e.priorities, e.current)
            });
        let (sensitivities, current_sensitivity) = config
            .low_power
            .as_ref()
            .map_or((Vec::new(), 0), |l| (l.sensitivities.clone(), l.current));
        self.with_part(EnergyPreference {
            config,
            balances,
            priorities,
            current_balance,
            sensitivities,
            current_sensitivity,
        })
    }
}
