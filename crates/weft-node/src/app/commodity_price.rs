//! The Commodity Price cluster (App 9.9): the price of gas, electricity
//! or water now, and as forecast.
//!
//! The application reports the price as the supplier or the meter tells
//! it: TariffUnit, Currency, CurrentPrice and, with Forecasting,
//! PriceForecast. It reports each price in full, with its description and
//! components ([`CommodityPrice`]); the attributes show the prices without
//! those (App 9.9.6.3, 9.9.6.4), and the GetDetailed commands give them
//! to a client that asks. A change of CurrentPrice brings PriceChange.
//!
//! The node keeps PriceForecast in time order and empty while the
//! current price has no end (App 9.9.6.4): a forecast that breaks the
//! rules is refused, and a current price without an end empties it.

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, EventDef, FeatureDef, InstanceConfig,
    Response,
};
use weft_im::model::money::{CURRENCY_STRUCT, Currency};
use weft_im::model::types::{Bit, Constraint, DataType, Field, Kind, StructDef, t};
use weft_tlv::{Element, Tag, Value};

use super::energy_types::{TARIFF_PRICE_TYPE, TARIFF_UNIT, is_price_type, is_tariff_unit};
use super::quiet::{int, members};
use super::{Call, Out, Part, ctx, status};
use crate::clusters::basic_information::event_def;
use crate::clusters::{f, string};

/// Cluster ID.
pub const ID: u32 = 0x0095;
/// ClusterRevision (App 9.9.1).
pub const REVISION: u16 = 4;

/// Feature bits (App 9.9.4).
pub mod feature {
    /// Forecasting.
    pub const FORE: u32 = 1 << 0;
}

/// Attribute IDs (App 9.9.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const TARIFF_UNIT: u32 = 0x0000;
    pub const CURRENCY: u32 = 0x0001;
    pub const CURRENT_PRICE: u32 = 0x0002;
    pub const PRICE_FORECAST: u32 = 0x0003;
}

/// Command IDs (App 9.9.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const GET_DETAILED_PRICE_REQUEST: u32 = 0x00;
    pub const GET_DETAILED_PRICE_RESPONSE: u32 = 0x01;
    pub const GET_DETAILED_FORECAST_REQUEST: u32 = 0x02;
    pub const GET_DETAILED_FORECAST_RESPONSE: u32 = 0x03;
}

/// Event IDs (App 9.9.8).
pub mod event {
    #![allow(missing_docs)]
    pub const PRICE_CHANGE: u32 = 0x00;
}

/// CommodityPriceDetailBitmap (App 9.9.5.1): what a GetDetailed command
/// asks for besides the prices.
pub mod detail {
    /// The Description fields.
    pub const DESCRIPTION: u16 = 1 << 0;
    /// The Components fields.
    pub const COMPONENTS: u16 = 1 << 1;
}

/// The longest description.
pub const MAX_DESCRIPTION: usize = 32;
/// The most components of a price.
pub const MAX_COMPONENTS: usize = 10;
/// The most entries of a forecast.
pub const MAX_FORECAST: usize = 56;

static FEATURES: [FeatureDef; 1] = [FeatureDef {
    bit: 0,
    code: "FORE",
    name: "Forecasting",
    conformance: "O",
}];

static DETAIL_BITS: [Bit; 2] = [
    Bit {
        bit: 0,
        width: 1,
        name: "Description",
        conformance: "M",
    },
    Bit {
        bit: 1,
        width: 1,
        name: "Components",
        conformance: "M",
    },
];
static DETAILS: DataType = DataType {
    kind: Kind::Bitmap {
        bytes: 2,
        bits: &DETAIL_BITS,
    },
    nullable: false,
    constraint: Constraint::All,
};

static DESCRIPTION: DataType = string(MAX_DESCRIPTION as i128);
static COMPONENT_FIELDS: [Field; 4] = [
    f(0, "Price", &t::MONEY, "M"),
    f(1, "Source", &TARIFF_PRICE_TYPE, "M"),
    f(2, "Description", &DESCRIPTION, "O"),
    f(3, "TariffComponentID", &t::UINT32, "O"),
];
static COMPONENT_STRUCT: StructDef = StructDef {
    name: "CommodityPriceComponentStruct",
    fields: &COMPONENT_FIELDS,
    fabric_scoped: false,
};
static COMPONENT: DataType = DataType {
    kind: Kind::Struct(&COMPONENT_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static COMPONENTS: DataType = DataType {
    kind: Kind::List(&COMPONENT),
    nullable: false,
    constraint: Constraint::Max(MAX_COMPONENTS as i128),
};
static PERIOD_END: DataType = t::EPOCH_S.nullable().constrained(Constraint::Desc);
static PRICE_FIELDS: [Field; 6] = [
    f(0, "PeriodStart", &t::EPOCH_S, "M"),
    f(1, "PeriodEnd", &PERIOD_END, "M"),
    f(2, "Price", &t::MONEY, "O.b+"),
    f(3, "PriceLevel", &t::INT16, "O.b+"),
    f(4, "Description", &DESCRIPTION, "O"),
    f(5, "Components", &COMPONENTS, "[Price]"),
];
static PRICE_STRUCT: StructDef = StructDef {
    name: "CommodityPriceStruct",
    fields: &PRICE_FIELDS,
    fabric_scoped: false,
};
static PRICE: DataType = DataType {
    kind: Kind::Struct(&PRICE_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static PRICE_N: DataType = PRICE.nullable();
static FORECAST: DataType = DataType {
    kind: Kind::List(&PRICE),
    nullable: false,
    constraint: Constraint::Max(MAX_FORECAST as i128),
};
static CURRENCY_N: DataType = DataType {
    kind: Kind::Struct(&CURRENCY_STRUCT),
    nullable: true,
    constraint: Constraint::All,
};

static ATTRIBUTES: [AttributeDef; 4] = [
    AttributeDef::ro(attr::TARIFF_UNIT, "TariffUnit", &TARIFF_UNIT, "M"),
    AttributeDef::ro(attr::CURRENCY, "Currency", &CURRENCY_N, "M"),
    AttributeDef::ro(attr::CURRENT_PRICE, "CurrentPrice", &PRICE_N, "M"),
    AttributeDef::ro(attr::PRICE_FORECAST, "PriceForecast", &FORECAST, "FORE"),
];

static DETAILS_FIELDS: [Field; 1] = [f(0, "Details", &DETAILS, "M")];
static PRICE_RESPONSE_FIELDS: [Field; 1] = [f(0, "CurrentPrice", &PRICE_N, "M")];
static FORECAST_RESPONSE_FIELDS: [Field; 1] = [f(0, "PriceForecast", &FORECAST, "M")];
static COMMANDS: [CommandDef; 4] = [
    CommandDef::request(
        cmd::GET_DETAILED_PRICE_REQUEST,
        "GetDetailedPriceRequest",
        Response::Command(cmd::GET_DETAILED_PRICE_RESPONSE),
        &DETAILS_FIELDS,
        "O",
    ),
    CommandDef::response(
        cmd::GET_DETAILED_PRICE_RESPONSE,
        "GetDetailedPriceResponse",
        &PRICE_RESPONSE_FIELDS,
        "GetDetailedPriceRequest",
    ),
    CommandDef::request(
        cmd::GET_DETAILED_FORECAST_REQUEST,
        "GetDetailedForecastRequest",
        Response::Command(cmd::GET_DETAILED_FORECAST_RESPONSE),
        &DETAILS_FIELDS,
        "[FORE]",
    )
    .large(),
    CommandDef::response(
        cmd::GET_DETAILED_FORECAST_RESPONSE,
        "GetDetailedForecastResponse",
        &FORECAST_RESPONSE_FIELDS,
        "GetDetailedForecastRequest",
    )
    .large(),
];

static CHANGE_FIELDS: [Field; 1] = [f(0, "CurrentPrice", &PRICE_N, "M")];
static EVENTS: [EventDef; 1] = [event_def(
    event::PRICE_CHANGE,
    "PriceChange",
    Priority::Info,
    &CHANGE_FIELDS,
    "O",
)];

/// The cluster definition (App 9.9).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Commodity Price",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

/// A component of a price (CommodityPriceComponentStruct, App 9.9.5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PriceComponent {
    /// Price: the component's part of the price, per TariffUnit, in the
    /// cluster's Currency.
    pub price: i64,
    /// Source: a [`super::energy_types::tariff_price_type`].
    pub source: u8,
    /// Description, at most 32 bytes.
    pub description: Option<String>,
    /// TariffComponentID; `None` when the component has no tariff
    /// component.
    pub tariff_component_id: Option<u32>,
}

impl PriceComponent {
    fn value(&self) -> Value {
        let mut v = vec![
            ctx(0, Value::Signed(self.price)),
            ctx(1, Value::Unsigned(self.source.into())),
        ];
        if let Some(d) = &self.description {
            v.push(ctx(2, Value::Utf8(d.clone())));
        }
        if let Some(i) = self.tariff_component_id {
            v.push(ctx(3, Value::Unsigned(i.into())));
        }
        Value::Structure(v)
    }

    fn parse(v: &Value) -> Option<Self> {
        let m = members(v)?;
        if m.keys().any(|k| *k > 3) {
            return None;
        }
        let source = super::uint(m.get(&1)?).filter(|s| is_price_type(*s))?;
        Some(Self {
            price: int(m.get(&0)?)?,
            source: source as u8,
            description: match m.get(&2) {
                None => None,
                Some(v) => Some(description(v)?),
            },
            tariff_component_id: match m.get(&3) {
                None => None,
                Some(v) => Some(u32::try_from(super::uint(v)?).ok()?),
            },
        })
    }

    fn valid(&self) -> bool {
        self.description
            .as_ref()
            .is_none_or(|d| d.len() <= MAX_DESCRIPTION)
            && is_price_type(self.source.into())
    }
}

fn description(v: &Value) -> Option<String> {
    match v {
        Value::Utf8(s) if s.len() <= MAX_DESCRIPTION => Some(s.clone()),
        _ => None,
    }
}

/// A price over a period (CommodityPriceStruct, App 9.9.5.3), with its
/// description and components.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommodityPrice {
    /// PeriodStart, UTC in epoch-s.
    pub period_start: u32,
    /// PeriodEnd, after PeriodStart; `None` for a period with no end.
    pub period_end: Option<u32>,
    /// Price per TariffUnit, in the cluster's Currency.
    pub price: Option<i64>,
    /// PriceLevel. A price, a level or both.
    pub price_level: Option<i16>,
    /// Description, at most 32 bytes: the name of the rate plan, say.
    pub description: Option<String>,
    /// Components: at most 10, only with a price, and their prices sum
    /// to it.
    pub components: Vec<PriceComponent>,
}

impl CommodityPrice {
    /// The struct's value, with the description and components that
    /// `details` (a [`detail`] bitmap) asks for.
    pub fn value(&self, details: u16) -> Value {
        let mut v = vec![
            ctx(0, Value::Unsigned(self.period_start.into())),
            ctx(1, super::opt_u(self.period_end)),
        ];
        if let Some(p) = self.price {
            v.push(ctx(2, Value::Signed(p)));
        }
        if let Some(l) = self.price_level {
            v.push(ctx(3, Value::Signed(l.into())));
        }
        if details & detail::DESCRIPTION != 0
            && let Some(d) = &self.description
        {
            v.push(ctx(4, Value::Utf8(d.clone())));
        }
        if details & detail::COMPONENTS != 0 && self.price.is_some() {
            let c = self
                .components
                .iter()
                .map(|c| Element::new(Tag::Anonymous, c.value()))
                .collect();
            v.push(ctx(5, Value::Array(c)));
        }
        Value::Structure(v)
    }

    /// From a value; `None` if it is not a CommodityPriceStruct.
    pub fn parse(v: &Value) -> Option<Self> {
        let m = members(v)?;
        if m.keys().any(|k| *k > 5) {
            return None;
        }
        let ts = |v: &Value| super::uint(v).and_then(|n| u32::try_from(n).ok());
        Some(Self {
            period_start: ts(m.get(&0)?)?,
            period_end: match m.get(&1)? {
                Value::Null => None,
                v => Some(ts(v)?),
            },
            price: match m.get(&2) {
                None => None,
                Some(v) => Some(int(v)?),
            },
            price_level: match m.get(&3) {
                None => None,
                Some(v) => Some(i16::try_from(int(v)?).ok()?),
            },
            description: match m.get(&4) {
                None => None,
                Some(v) => Some(description(v)?),
            },
            components: match m.get(&5) {
                None => Vec::new(),
                Some(Value::Array(a)) => a
                    .iter()
                    .map(|e| PriceComponent::parse(&e.value))
                    .collect::<Option<Vec<_>>>()?,
                Some(_) => return None,
            },
        })
    }

    /// The struct's rules (App 9.9.5.3): the end after the start, a price
    /// or a level, components only of a price and summing to it.
    pub fn valid(&self) -> bool {
        let sum = self
            .components
            .iter()
            .try_fold(0i64, |s, c| s.checked_add(c.price));
        self.period_end.is_none_or(|e| e > self.period_start)
            && (self.price.is_some() || self.price_level.is_some())
            && self
                .description
                .as_ref()
                .is_none_or(|d| d.len() <= MAX_DESCRIPTION)
            && self.components.len() <= MAX_COMPONENTS
            && self.components.iter().all(PriceComponent::valid)
            && (self.components.is_empty() || (self.price.is_some() && sum == self.price))
    }

    /// A list of prices as a value.
    pub fn list(prices: &[CommodityPrice], details: u16) -> Value {
        Value::Array(
            prices
                .iter()
                .map(|p| Element::new(Tag::Anonymous, p.value(details)))
                .collect(),
        )
    }
}

/// Whether a forecast keeps its order (App 9.9.6.4): every entry but the
/// last ends, and each starts after the one before ends.
pub(crate) fn in_time_order<T>(entries: &[T], period: impl Fn(&T) -> (u32, Option<u32>)) -> bool {
    let n = entries.len();
    entries.iter().enumerate().all(|(i, e)| {
        let (start, end) = period(e);
        (i + 1 == n || end.is_some())
            && (i == 0 || period(&entries[i - 1]).1.is_some_and(|prev| start > prev))
    })
}

/// A Commodity Price cluster's configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// TariffUnit at the start: a [`super::energy_types::tariff_unit`].
    pub tariff_unit: u8,
    /// Forecasting: PriceForecast.
    pub forecasting: bool,
    /// GetDetailedPriceRequest.
    pub detailed_price: bool,
    /// GetDetailedForecastRequest, with Forecasting only.
    pub detailed_forecast: bool,
    /// The PriceChange event.
    pub price_change: bool,
}

impl Config {
    /// Every element, prices in `tariff_unit`.
    pub fn all(tariff_unit: u8) -> Self {
        Self {
            tariff_unit,
            forecasting: true,
            detailed_price: true,
            detailed_forecast: true,
            price_change: true,
        }
    }

    /// Only the mandatory elements.
    pub fn basic(tariff_unit: u8) -> Self {
        Self {
            tariff_unit,
            forecasting: false,
            detailed_price: false,
            detailed_forecast: false,
            price_change: false,
        }
    }
}

#[derive(Clone)]
pub(crate) struct CommodityPriceCluster {
    config: Config,
    tariff_unit: u8,
    currency: Option<Currency>,
    current: Option<CommodityPrice>,
    forecast: Vec<CommodityPrice>,
}

impl CommodityPriceCluster {
    fn current_value(&self, details: u16) -> Value {
        self.current
            .as_ref()
            .map_or(Value::Null, |p| p.value(details))
    }

    /// Whether the forecast may be `f` with the current price as it is.
    fn forecast_fits(&self, f: &[CommodityPrice]) -> bool {
        let open = self
            .current
            .as_ref()
            .is_some_and(|c| c.period_end.is_none());
        f.len() <= MAX_FORECAST
            && !(open && !f.is_empty())
            && in_time_order(f, |p| (p.period_start, p.period_end))
    }
}

impl Part for CommodityPriceCluster {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let c = &self.config;
        let mut i = InstanceConfig::default();
        if c.forecasting {
            i.feature_map |= feature::FORE;
        }
        if c.detailed_price {
            i.commands.insert(cmd::GET_DETAILED_PRICE_REQUEST);
        }
        if c.detailed_forecast {
            i.commands.insert(cmd::GET_DETAILED_FORECAST_REQUEST);
        }
        if c.price_change {
            i.events.insert(event::PRICE_CHANGE);
        }
        i
    }

    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        (is_tariff_unit(c.tariff_unit.into()) && (!c.detailed_forecast || c.forecasting))
            .then_some(())
            .ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        match attribute {
            attr::TARIFF_UNIT => Ok(Value::Unsigned(self.tariff_unit.into())),
            attr::CURRENCY => Ok(self.currency.map_or(Value::Null, |c| c.to_value())),
            attr::CURRENT_PRICE => Ok(self.current_value(0)),
            attr::PRICE_FORECAST if self.config.forecasting => {
                Ok(CommodityPrice::list(&self.forecast, 0))
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn invoke(&mut self, command: u32, fields: &Value, _call: &Call, _out: &mut Out) -> Invoked {
        let Some(details) = super::member(fields, 0)
            .and_then(super::uint)
            .and_then(|d| u16::try_from(d).ok())
        else {
            return status(Status::INVALID_COMMAND);
        };
        match command {
            cmd::GET_DETAILED_PRICE_REQUEST if self.config.detailed_price => Invoked::Response(
                cmd::GET_DETAILED_PRICE_RESPONSE,
                Value::Structure(vec![ctx(0, self.current_value(details))]),
            ),
            cmd::GET_DETAILED_FORECAST_REQUEST if self.config.detailed_forecast => {
                Invoked::Response(
                    cmd::GET_DETAILED_FORECAST_RESPONSE,
                    Value::Structure(vec![ctx(0, CommodityPrice::list(&self.forecast, details))]),
                )
            }
            _ => status(Status::UNSUPPORTED_COMMAND),
        }
    }

    /// What the supplier or the meter tells (App 9.9.6): the unit, the
    /// currency or null, the current price in full or null, the forecast
    /// in full.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        let bad = Err(Status::CONSTRAINT_ERROR);
        match attribute {
            attr::TARIFF_UNIT => {
                let u = super::uint(value)
                    .filter(|u| is_tariff_unit(*u))
                    .ok_or(Status::CONSTRAINT_ERROR)? as u8;
                if u != self.tariff_unit {
                    self.tariff_unit = u;
                    out.changed.push((ID, attribute));
                }
            }
            attr::CURRENCY => {
                let c = match value {
                    Value::Null => None,
                    v => Some(Currency::from_value(v).ok_or(Status::CONSTRAINT_ERROR)?),
                };
                if c != self.currency {
                    self.currency = c;
                    out.changed.push((ID, attribute));
                }
            }
            attr::CURRENT_PRICE => {
                let p = match value {
                    Value::Null => None,
                    v => match CommodityPrice::parse(v) {
                        Some(p) if p.valid() => Some(p),
                        _ => return bad,
                    },
                };
                let before = self.current_value(0);
                self.current = p;
                let now = self.current_value(0);
                if now != before {
                    out.changed.push((ID, attribute));
                    if self.config.price_change {
                        out.events.push((
                            ID,
                            event::PRICE_CHANGE,
                            Priority::Info,
                            Value::Structure(vec![ctx(0, now)]),
                        ));
                    }
                }
                // A price with no end leaves nothing to forecast.
                if self
                    .current
                    .as_ref()
                    .is_some_and(|c| c.period_end.is_none())
                    && !self.forecast.is_empty()
                {
                    self.forecast.clear();
                    out.changed.push((ID, attr::PRICE_FORECAST));
                }
            }
            attr::PRICE_FORECAST if self.config.forecasting => {
                let Value::Array(a) = value else {
                    return bad;
                };
                let f = a
                    .iter()
                    .map(|e| CommodityPrice::parse(&e.value).filter(CommodityPrice::valid))
                    .collect::<Option<Vec<_>>>()
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                if !self.forecast_fits(&f) {
                    return bad;
                }
                let before = CommodityPrice::list(&self.forecast, 0);
                self.forecast = f;
                if CommodityPrice::list(&self.forecast, 0) != before {
                    out.changed.push((ID, attribute));
                }
            }
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
        Ok(())
    }
}

impl super::Device {
    /// With a Commodity Price cluster (App 9.9).
    pub fn with_commodity_price(self, config: Config) -> Self {
        self.with_part(CommodityPriceCluster {
            tariff_unit: config.tariff_unit,
            config,
            currency: None,
            current: None,
            forecast: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn price(start: u32, end: Option<u32>, p: i64) -> CommodityPrice {
        CommodityPrice {
            period_start: start,
            period_end: end,
            price: Some(p),
            price_level: None,
            description: Some("Peak".into()),
            components: vec![
                PriceComponent {
                    price: p - 5,
                    source: 0,
                    description: Some("Energy".into()),
                    tariff_component_id: Some(7),
                },
                PriceComponent {
                    price: 5,
                    source: 1,
                    description: None,
                    tariff_component_id: None,
                },
            ],
        }
    }

    fn cluster() -> CommodityPriceCluster {
        CommodityPriceCluster {
            config: Config::all(0),
            tariff_unit: 0,
            currency: None,
            current: None,
            forecast: Vec::new(),
        }
    }

    fn call() -> Call {
        Call {
            now: 0,
            fabric: Some(1),
            group: false,
            writer: None,
            granted: Default::default(),
            fail_safe: None,
            completing: false,
        }
    }

    // The forecast request answers with the forecast, with or without
    // the descriptions and components the Details field asks for; the
    // attribute never holds them. (Over the wire the request needs a
    // transport for large messages, which the node does not offer.)
    // req: APP-9.9.7.1.1-006, APP-9.9.7.1.1-007, APP-9.9.7.1.1-008, APP-9.9.7.1.1-009, APP-9.9.7.1.1-010, APP-9.9.7.1.1-011, APP-9.9.6.4-006
    #[test]
    fn detailed_forecast() {
        let mut c = cluster();
        let mut out = Out::default();
        let f = vec![price(100, Some(200), 30), price(201, None, 20)];
        c.report(
            attr::PRICE_FORECAST,
            &CommodityPrice::list(&f, 3),
            0,
            &mut out,
        )
        .unwrap();
        let ask = |c: &mut CommodityPriceCluster, d: u64| {
            let fields = Value::Structure(vec![ctx(0, Value::Unsigned(d))]);
            match c.invoke(
                cmd::GET_DETAILED_FORECAST_REQUEST,
                &fields,
                &call(),
                &mut Out::default(),
            ) {
                Invoked::Response(id, v) => {
                    assert_eq!(id, cmd::GET_DETAILED_FORECAST_RESPONSE);
                    super::super::member(&v, 0).unwrap().clone()
                }
                _ => panic!("no response"),
            }
        };
        for d in 0..4u16 {
            assert_eq!(ask(&mut c, d.into()), CommodityPrice::list(&f, d));
        }
        // Each entry in full when both are asked for.
        let full = ask(&mut c, 3);
        let Value::Array(a) = &full else { panic!() };
        assert_eq!(CommodityPrice::parse(&a[0].value), Some(f[0].clone()));
        // The attribute holds neither.
        assert_eq!(
            c.read(attr::PRICE_FORECAST, 0).unwrap(),
            CommodityPrice::list(&f, 0)
        );
        // An empty forecast when none can be made.
        c.report(attr::PRICE_FORECAST, &Value::Array(vec![]), 0, &mut out)
            .unwrap();
        assert_eq!(ask(&mut c, 3), Value::Array(vec![]));
    }
}
