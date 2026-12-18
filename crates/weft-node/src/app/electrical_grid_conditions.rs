//! The Electrical Grid Conditions cluster (App 9.13): how much carbon the
//! electricity of the grid, and of the premises' own supply, carries now
//! and as forecast.
//!
//! The application reports CurrentConditions and, with Forecasting,
//! ForecastConditions as its source tells them, and
//! LocalGenerationAvailable when it knows; a client may write
//! LocalGenerationAvailable too, and the node keeps it across restarts. A
//! change of CurrentConditions brings CurrentConditionsChanged.
//!
//! Where the premises are known to have no local generation
//! (LocalGenerationAvailable false), the local intensity and level are
//! the grid's (App 9.13.5.2.5, 9.13.5.2.6): the node shows the grid's
//! values in the local fields of every period it holds, whatever the
//! source said. It keeps what the source said, and shows it again once
//! local generation is known of or unknown. A forecast out of time order is refused (App 9.13.6.3).

use weft_im::Status;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, EventDef, FeatureDef, InstanceConfig,
};
use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_tlv::{Element, Tag, Value};

use super::commodity_price::in_time_order;
use super::quiet::{int, members};
use super::{Out, Part, ctx};
use crate::clusters::basic_information::event_def;
use crate::clusters::{enum8, ev, f};

/// Cluster ID.
pub const ID: u32 = 0x00A0;
/// ClusterRevision (App 9.13.1).
pub const REVISION: u16 = 1;

/// Feature bits (App 9.13.4).
pub mod feature {
    /// Forecasting.
    pub const FORE: u32 = 1 << 0;
}

/// Attribute IDs (App 9.13.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const LOCAL_GENERATION_AVAILABLE: u32 = 0x0000;
    pub const CURRENT_CONDITIONS: u32 = 0x0001;
    pub const FORECAST_CONDITIONS: u32 = 0x0002;
}

/// Event IDs (App 9.13.7).
pub mod event {
    #![allow(missing_docs)]
    pub const CURRENT_CONDITIONS_CHANGED: u32 = 0x00;
}

/// ThreeLevelEnum (App 9.13.5.1).
pub mod level {
    #![allow(missing_docs)]
    pub const LOW: u8 = 0;
    pub const MEDIUM: u8 = 1;
    pub const HIGH: u8 = 2;
}

/// The most entries of a forecast.
pub const MAX_FORECAST: usize = 56;

static FEATURES: [FeatureDef; 1] = [FeatureDef {
    bit: 0,
    code: "FORE",
    name: "Forecasting",
    conformance: "O",
}];

static LEVEL_VALUES: [EnumValue; 3] = [ev(0, "Low", "M"), ev(1, "Medium", "M"), ev(2, "High", "M")];
static LEVEL: DataType = enum8(&LEVEL_VALUES);
static PERIOD_END: DataType = t::EPOCH_S.nullable().constrained(Constraint::Desc);
static CONDITIONS_FIELDS: [Field; 6] = [
    f(0, "PeriodStart", &t::EPOCH_S, "M"),
    f(1, "PeriodEnd", &PERIOD_END, "M"),
    f(2, "GridCarbonIntensity", &t::INT16, "M"),
    f(3, "GridCarbonLevel", &LEVEL, "M"),
    f(4, "LocalCarbonIntensity", &t::INT16, "M"),
    f(5, "LocalCarbonLevel", &LEVEL, "M"),
];
static CONDITIONS_STRUCT: StructDef = StructDef {
    name: "ElectricalGridConditionsStruct",
    fields: &CONDITIONS_FIELDS,
    fabric_scoped: false,
};
static CONDITIONS: DataType = DataType {
    kind: Kind::Struct(&CONDITIONS_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static CONDITIONS_N: DataType = CONDITIONS.nullable();
static FORECAST: DataType = DataType {
    kind: Kind::List(&CONDITIONS),
    nullable: false,
    constraint: Constraint::Max(MAX_FORECAST as i128),
};
static BOOL_N: DataType = t::BOOL.nullable();

static ATTRIBUTES: [AttributeDef; 3] = [
    AttributeDef::rw(
        attr::LOCAL_GENERATION_AVAILABLE,
        "LocalGenerationAvailable",
        &BOOL_N,
        "M",
    ),
    AttributeDef::ro(
        attr::CURRENT_CONDITIONS,
        "CurrentConditions",
        &CONDITIONS_N,
        "M",
    ),
    AttributeDef::ro(
        attr::FORECAST_CONDITIONS,
        "ForecastConditions",
        &FORECAST,
        "FORE",
    ),
];

static CHANGED_FIELDS: [Field; 1] = [f(0, "CurrentConditions", &CONDITIONS_N, "M")];
static EVENTS: [EventDef; 1] = [event_def(
    event::CURRENT_CONDITIONS_CHANGED,
    "CurrentConditionsChanged",
    Priority::Info,
    &CHANGED_FIELDS,
    "O",
)];

/// The cluster definition (App 9.13).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Electrical Grid Conditions",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &[],
    events: &EVENTS,
};

/// The carbon intensity over a period (ElectricalGridConditionsStruct,
/// App 9.13.5.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GridConditions {
    /// PeriodStart, UTC in epoch-s.
    pub period_start: u32,
    /// PeriodEnd, after PeriodStart; `None` for no definite end.
    pub period_end: Option<u32>,
    /// GridCarbonIntensity, g CO2e per kWh of the grid.
    pub grid_carbon_intensity: i16,
    /// GridCarbonLevel: a [`level`].
    pub grid_carbon_level: u8,
    /// LocalCarbonIntensity, g CO2e per kWh of the premises' supply, local
    /// generation counted.
    pub local_carbon_intensity: i16,
    /// LocalCarbonLevel: a [`level`].
    pub local_carbon_level: u8,
}

impl GridConditions {
    /// The struct's value.
    pub fn value(&self) -> Value {
        Value::Structure(vec![
            ctx(0, Value::Unsigned(self.period_start.into())),
            ctx(1, super::opt_u(self.period_end)),
            ctx(2, Value::Signed(self.grid_carbon_intensity.into())),
            ctx(3, Value::Unsigned(self.grid_carbon_level.into())),
            ctx(4, Value::Signed(self.local_carbon_intensity.into())),
            ctx(5, Value::Unsigned(self.local_carbon_level.into())),
        ])
    }

    /// From a value, within the struct's rules: the end after the start,
    /// the levels of the enum.
    pub fn parse(v: &Value) -> Option<Self> {
        let m = members(v)?;
        if m.len() != 6 || m.keys().any(|k| *k > 5) {
            return None;
        }
        let ts = |v: &Value| super::uint(v).and_then(|n| u32::try_from(n).ok());
        let i = |v: &Value| int(v).and_then(|n| i16::try_from(n).ok());
        let l = |v: &Value| {
            super::uint(v)
                .filter(|l| *l <= u64::from(level::HIGH))
                .map(|l| l as u8)
        };
        let c = Self {
            period_start: ts(m.get(&0)?)?,
            period_end: match m.get(&1)? {
                Value::Null => None,
                v => Some(ts(v)?),
            },
            grid_carbon_intensity: i(m.get(&2)?)?,
            grid_carbon_level: l(m.get(&3)?)?,
            local_carbon_intensity: i(m.get(&4)?)?,
            local_carbon_level: l(m.get(&5)?)?,
        };
        c.period_end.is_none_or(|e| e > c.period_start).then_some(c)
    }

    /// The same, the premises having no generation of their own.
    fn without_local(mut self) -> Self {
        self.local_carbon_intensity = self.grid_carbon_intensity;
        self.local_carbon_level = self.grid_carbon_level;
        self
    }
}

/// An Electrical Grid Conditions cluster's configuration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// Forecasting: ForecastConditions.
    pub forecasting: bool,
    /// The CurrentConditionsChanged event.
    pub changed_event: bool,
}

impl Config {
    /// Every element.
    pub fn all() -> Self {
        Self {
            forecasting: true,
            changed_event: true,
        }
    }
}

#[derive(Clone)]
pub(crate) struct ElectricalGridConditions {
    config: Config,
    local_generation: Option<bool>,
    /// The current conditions as shown, local generation applied.
    current: Option<GridConditions>,
    /// The forecast as shown, local generation applied.
    forecast: Vec<GridConditions>,
    /// The current conditions as the source told them; kept so that the
    /// source's local values come back when local generation does.
    told_current: Option<GridConditions>,
    /// The forecast as the source told it.
    told_forecast: Vec<GridConditions>,
}

impl ElectricalGridConditions {
    fn current_value(&self) -> Value {
        self.current.map_or(Value::Null, |c| c.value())
    }

    fn forecast_value(&self) -> Value {
        Value::Array(
            self.forecast
                .iter()
                .map(|c| Element::new(Tag::Anonymous, c.value()))
                .collect(),
        )
    }

    /// The conditions as the premises' generation makes them.
    fn local(&self, c: GridConditions) -> GridConditions {
        if self.local_generation == Some(false) {
            c.without_local()
        } else {
            c
        }
    }

    /// Shows the conditions the source told, local generation applied.
    fn set_current(&mut self, c: Option<GridConditions>, out: &mut Out) {
        self.told_current = c;
        let c = c.map(|c| self.local(c));
        if c == self.current {
            return;
        }
        self.current = c;
        out.changed.push((ID, attr::CURRENT_CONDITIONS));
        if self.config.changed_event {
            out.events.push((
                ID,
                event::CURRENT_CONDITIONS_CHANGED,
                Priority::Info,
                Value::Structure(vec![ctx(0, self.current_value())]),
            ));
        }
    }

    /// Shows the forecast the source told, local generation applied.
    fn set_forecast(&mut self, f: Vec<GridConditions>, out: &mut Out) {
        let shown: Vec<_> = f.iter().map(|c| self.local(*c)).collect();
        self.told_forecast = f;
        let f = shown;
        if f != self.forecast {
            self.forecast = f;
            out.changed.push((ID, attr::FORECAST_CONDITIONS));
        }
    }

    /// LocalGenerationAvailable became `v`, by a client or the source.
    fn set_local_generation(&mut self, v: Option<bool>, out: &mut Out) {
        if v == self.local_generation {
            return;
        }
        self.local_generation = v;
        out.changed.push((ID, attr::LOCAL_GENERATION_AVAILABLE));
        out.persist = true;
        let (current, forecast) = (self.told_current, self.told_forecast.clone());
        self.set_current(current, out);
        self.set_forecast(forecast, out);
    }
}

fn local_generation(v: &Value) -> Result<Option<bool>, Status> {
    match v {
        Value::Null => Ok(None),
        Value::Bool(b) => Ok(Some(*b)),
        _ => Err(Status::CONSTRAINT_ERROR),
    }
}

impl Part for ElectricalGridConditions {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut i = InstanceConfig::default();
        if self.config.forecasting {
            i.feature_map |= feature::FORE;
        }
        if self.config.changed_event {
            i.events.insert(event::CURRENT_CONDITIONS_CHANGED);
        }
        i
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        match attribute {
            attr::LOCAL_GENERATION_AVAILABLE => {
                Ok(self.local_generation.map_or(Value::Null, Value::Bool))
            }
            attr::CURRENT_CONDITIONS => Ok(self.current_value()),
            attr::FORECAST_CONDITIONS if self.config.forecasting => Ok(self.forecast_value()),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn write(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::LOCAL_GENERATION_AVAILABLE => {
                let v = local_generation(value)?;
                self.set_local_generation(v, out);
                Ok(())
            }
            attr::CURRENT_CONDITIONS => Err(Status::UNSUPPORTED_WRITE),
            attr::FORECAST_CONDITIONS if self.config.forecasting => Err(Status::UNSUPPORTED_WRITE),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    /// What the source tells (App 9.13.6).
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::LOCAL_GENERATION_AVAILABLE => {
                let v = local_generation(value)?;
                self.set_local_generation(v, out);
            }
            attr::CURRENT_CONDITIONS => {
                let c = match value {
                    Value::Null => None,
                    v => Some(GridConditions::parse(v).ok_or(Status::CONSTRAINT_ERROR)?),
                };
                self.set_current(c, out);
            }
            attr::FORECAST_CONDITIONS if self.config.forecasting => {
                let Value::Array(a) = value else {
                    return Err(Status::CONSTRAINT_ERROR);
                };
                let f = a
                    .iter()
                    .map(|e| GridConditions::parse(&e.value))
                    .collect::<Option<Vec<_>>>()
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                if f.len() > MAX_FORECAST || !in_time_order(&f, |c| (c.period_start, c.period_end))
                {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.set_forecast(f, out);
            }
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
        Ok(())
    }

    fn save(&self) -> Option<Value> {
        Some(Value::Structure(vec![ctx(
            0,
            self.local_generation.map_or(Value::Null, Value::Bool),
        )]))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let v = super::member(saved, 0).ok_or(Status::FAILURE)?;
        self.local_generation = local_generation(v).map_err(|_| Status::FAILURE)?;
        Ok(())
    }
}

impl super::Device {
    /// With an Electrical Grid Conditions cluster (App 9.13).
    pub fn with_electrical_grid_conditions(self, config: Config) -> Self {
        self.with_part(ElectricalGridConditions {
            config,
            local_generation: None,
            current: None,
            forecast: Vec::new(),
            told_current: None,
            told_forecast: Vec::new(),
        })
    }
}
