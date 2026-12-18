//! The Resource Monitoring clusters (App 2.8): the state of a part of the
//! thing that is replaced, refilled or emptied, such as a filter. The
//! cluster only exists through its aliases (App 2.8.3): HEPA Filter
//! Monitoring, Activated Carbon Filter Monitoring and Water Tank Level
//! Monitoring, which may sit side by side on one endpoint.
//!
//! The application reports Condition, ChangeIndication and
//! InPlaceIndicator as the thing measures them. ResetCondition sets the
//! resource back to full and hands the reset to the application as an
//! [`Effect::ResetCondition`](super::Effect::ResetCondition); a device that
//! follows its thing's reports leaves Condition and ChangeIndication to
//! the thing's reports. LastChangedTime is the node's own: clients may
//! write it, and a reset sets it from the wall clock when the node has
//! one.

use std::collections::BTreeSet;

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, InstanceConfig, Response,
    quality,
};
use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_tlv::{Element, Value};

use super::{Call, Effect, Out, Part, WallClock, ctx, status};
use crate::clusters::{enum8, ev, f, string};

/// HEPA Filter Monitoring cluster ID (App 2.8.3).
pub const HEPA_FILTER: u32 = 0x0071;
/// Activated Carbon Filter Monitoring cluster ID.
pub const ACTIVATED_CARBON_FILTER: u32 = 0x0072;
/// Water Tank Level Monitoring cluster ID.
pub const WATER_TANK_LEVEL: u32 = 0x0079;
/// ClusterRevision (App 2.8.1).
pub const REVISION: u16 = 1;

/// Feature bits (App 2.8.4).
pub mod feature {
    /// Condition.
    pub const CON: u32 = 1 << 0;
    /// Warning.
    pub const WRN: u32 = 1 << 1;
    /// ReplacementProductList.
    pub const REP: u32 = 1 << 2;
}

/// Attribute IDs (App 2.8.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const CONDITION: u32 = 0x0000;
    pub const DEGRADATION_DIRECTION: u32 = 0x0001;
    pub const CHANGE_INDICATION: u32 = 0x0002;
    pub const IN_PLACE_INDICATOR: u32 = 0x0003;
    pub const LAST_CHANGED_TIME: u32 = 0x0004;
    pub const REPLACEMENT_PRODUCT_LIST: u32 = 0x0005;
}

/// Command IDs (App 2.8.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const RESET_CONDITION: u32 = 0x00;
}

/// ChangeIndicationEnum (App 2.8.5.2).
pub mod change {
    #![allow(missing_docs)]
    pub const OK: u8 = 0;
    pub const WARNING: u8 = 1;
    pub const CRITICAL: u8 = 2;
}

/// ProductIdentifierTypeEnum (App 2.8.5.3).
pub mod product {
    #![allow(missing_docs)]
    pub const UPC: u8 = 0;
    pub const GTIN_8: u8 = 1;
    pub const EAN: u8 = 2;
    pub const GTIN_14: u8 = 3;
    pub const OEM: u8 = 4;
}

static FEATURES: [FeatureDef; 3] = [
    FeatureDef {
        bit: 0,
        code: "CON",
        name: "Condition",
        conformance: "O",
    },
    FeatureDef {
        bit: 1,
        code: "WRN",
        name: "Warning",
        conformance: "O",
    },
    FeatureDef {
        bit: 2,
        code: "REP",
        name: "ReplacementProductList",
        conformance: "O",
    },
];

static DIRECTION_VALUES: [EnumValue; 2] = [ev(0, "Up", "M"), ev(1, "Down", "M")];
static DIRECTION: DataType = enum8(&DIRECTION_VALUES).constrained(Constraint::Desc);
static CHANGE_VALUES: [EnumValue; 3] = [
    ev(0, "OK", "M"),
    ev(1, "Warning", "WRN"),
    ev(2, "Critical", "M"),
];
static CHANGE: DataType = enum8(&CHANGE_VALUES);
static PRODUCT_VALUES: [EnumValue; 5] = [
    ev(0, "UPC", "M"),
    ev(1, "GTIN-8", "M"),
    ev(2, "EAN", "M"),
    ev(3, "GTIN-14", "M"),
    ev(4, "OEM", "M"),
];
static PRODUCT_TYPE: DataType = enum8(&PRODUCT_VALUES).constrained(Constraint::Desc);
static PRODUCT_VALUE: DataType = string(20);
static PRODUCT_FIELDS: [Field; 2] = [
    f(0, "ProductIdentifierType", &PRODUCT_TYPE, "M"),
    f(1, "ProductIdentifierValue", &PRODUCT_VALUE, "M"),
];
static PRODUCT_STRUCT: StructDef = StructDef {
    name: "ReplacementProductStruct",
    fields: &PRODUCT_FIELDS,
    fabric_scoped: false,
};
static PRODUCT: DataType = DataType {
    kind: Kind::Struct(&PRODUCT_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static PRODUCTS: DataType = DataType {
    kind: Kind::List(&PRODUCT),
    nullable: false,
    constraint: Constraint::Max(5),
};
static LAST_CHANGED: DataType = t::EPOCH_S.nullable();

static ATTRIBUTES: [AttributeDef; 6] = [
    AttributeDef::ro(attr::CONDITION, "Condition", &t::PERCENT, "CON"),
    AttributeDef::ro(
        attr::DEGRADATION_DIRECTION,
        "DegradationDirection",
        &DIRECTION,
        "CON",
    )
    .q(quality::FIXED),
    AttributeDef::ro(attr::CHANGE_INDICATION, "ChangeIndication", &CHANGE, "M"),
    AttributeDef::ro(attr::IN_PLACE_INDICATOR, "InPlaceIndicator", &t::BOOL, "O"),
    AttributeDef::rw(
        attr::LAST_CHANGED_TIME,
        "LastChangedTime",
        &LAST_CHANGED,
        "O",
    )
    .q(quality::NON_VOLATILE),
    AttributeDef::ro(
        attr::REPLACEMENT_PRODUCT_LIST,
        "ReplacementProductList",
        &PRODUCTS,
        "REP",
    )
    .q(quality::FIXED),
];

static COMMANDS: [CommandDef; 1] = [CommandDef::request(
    cmd::RESET_CONDITION,
    "ResetCondition",
    Response::Status,
    &[],
    "O",
)];

const fn def(id: u32, name: &'static str) -> ClusterDef {
    ClusterDef {
        id,
        name,
        revision: REVISION,
        classification: Classification::Application,
        quality: 0,
        features: &FEATURES,
        attributes: &ATTRIBUTES,
        commands: &COMMANDS,
        events: &[],
    }
}

/// HEPA Filter Monitoring (App 2.8, 0x0071).
pub static HEPA_FILTER_DEF: ClusterDef = def(HEPA_FILTER, "HEPA Filter Monitoring");
/// Activated Carbon Filter Monitoring (App 2.8, 0x0072).
pub static ACTIVATED_CARBON_FILTER_DEF: ClusterDef = def(
    ACTIVATED_CARBON_FILTER,
    "Activated Carbon Filter Monitoring",
);
/// Water Tank Level Monitoring (App 2.8, 0x0079).
pub static WATER_TANK_LEVEL_DEF: ClusterDef = def(WATER_TANK_LEVEL, "Water Tank Level Monitoring");

/// The kind of resource: which alias of the cluster serves it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resource {
    /// A HEPA filter.
    HepaFilter,
    /// An activated carbon filter.
    ActivatedCarbonFilter,
    /// A water tank.
    WaterTankLevel,
}

impl Resource {
    /// The alias's cluster ID.
    pub fn cluster(self) -> u32 {
        self.def().id
    }

    fn def(self) -> &'static ClusterDef {
        match self {
            Resource::HepaFilter => &HEPA_FILTER_DEF,
            Resource::ActivatedCarbonFilter => &ACTIVATED_CARBON_FILTER_DEF,
            Resource::WaterTankLevel => &WATER_TANK_LEVEL_DEF,
        }
    }
}

/// Which way Condition moves as the resource wears (App 2.8.5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Up: 0 is a fresh resource, 100 a spent one.
    Up = 0,
    /// Down: 100 is a fresh resource, 0 a spent one.
    Down = 1,
}

impl Direction {
    /// The Condition of a fresh resource.
    pub fn full(self) -> u8 {
        match self {
            Direction::Up => 0,
            Direction::Down => 100,
        }
    }
}

/// A product that may replace the resource (App 2.8.5.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplacementProduct {
    /// ProductIdentifierType ([`product`]).
    pub kind: u8,
    /// ProductIdentifierValue, at most 20 bytes.
    pub value: String,
}

impl ReplacementProduct {
    /// A product of identifier type `kind`.
    pub fn new(kind: u8, value: &str) -> Self {
        Self {
            kind,
            value: value.into(),
        }
    }

    /// Whether the value is an identifier of its type: the numbering
    /// schemes are all digits of a set length; an OEM part number is free
    /// text.
    fn valid(&self) -> bool {
        let digits =
            |n: usize| self.value.len() == n && self.value.bytes().all(|b| b.is_ascii_digit());
        self.value.len() <= 20
            && match self.kind {
                product::UPC => digits(12),
                product::GTIN_8 => digits(8),
                product::EAN => digits(13),
                product::GTIN_14 => digits(14),
                product::OEM => !self.value.is_empty(),
                _ => false,
            }
    }
}

/// A Resource Monitoring cluster's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The alias.
    pub resource: Resource,
    /// CON: the Condition at start, and DegradationDirection.
    pub condition: Option<(u8, Direction)>,
    /// WRN: ChangeIndication may be Warning.
    pub warning: bool,
    /// REP: ReplacementProductList, at most 5.
    pub replacement_products: Option<Vec<ReplacementProduct>>,
    /// InPlaceIndicator, when served: its value at start.
    pub in_place: Option<bool>,
    /// Whether LastChangedTime is served.
    pub last_changed_time: bool,
    /// Whether ResetCondition is accepted.
    pub reset_condition: bool,
}

impl Config {
    /// ChangeIndication alone.
    pub fn new(resource: Resource) -> Self {
        Self {
            resource,
            condition: None,
            warning: false,
            replacement_products: None,
            in_place: None,
            last_changed_time: false,
            reset_condition: false,
        }
    }

    /// Every feature, attribute and command: a fresh resource whose
    /// Condition counts down from 100, installed, with the products given.
    pub fn all(resource: Resource, products: Vec<ReplacementProduct>) -> Self {
        Self {
            resource,
            condition: Some((100, Direction::Down)),
            warning: true,
            replacement_products: Some(products),
            in_place: Some(true),
            last_changed_time: true,
            reset_condition: true,
        }
    }

    fn features(&self) -> u32 {
        let mut f = 0;
        if self.condition.is_some() {
            f |= feature::CON;
        }
        if self.warning {
            f |= feature::WRN;
        }
        if self.replacement_products.is_some() {
            f |= feature::REP;
        }
        f
    }
}

pub(crate) struct ResourceMonitoring {
    config: Config,
    condition: u8,
    change: u8,
    in_place: bool,
    last_changed: Option<u32>,
    clock: Option<WallClock>,
    follows: bool,
}

impl ResourceMonitoring {
    fn new(config: Config) -> Self {
        Self {
            condition: config.condition.map_or(0, |(c, _)| c),
            change: change::OK,
            in_place: config.in_place.unwrap_or(false),
            last_changed: None,
            clock: None,
            follows: false,
            config,
        }
    }

    fn id(&self) -> u32 {
        self.config.resource.cluster()
    }

    fn mark(&self, attribute: u32, out: &mut Out) {
        out.changed.push((self.id(), attribute));
    }

    fn set_condition(&mut self, v: u8, out: &mut Out) {
        if v != self.condition {
            self.condition = v;
            self.mark(attr::CONDITION, out);
        }
    }

    fn set_change(&mut self, v: u8, out: &mut Out) {
        if v != self.change {
            self.change = v;
            self.mark(attr::CHANGE_INDICATION, out);
        }
    }

    fn set_last_changed(&mut self, v: Option<u32>, out: &mut Out) {
        if v != self.last_changed {
            self.last_changed = v;
            self.mark(attr::LAST_CHANGED_TIME, out);
            out.persist = true;
        }
    }

    fn change_allowed(&self, v: u8) -> bool {
        match v {
            change::OK | change::CRITICAL => true,
            change::WARNING => self.config.warning,
            _ => false,
        }
    }

    fn last_changed_value(v: &Value) -> Result<Option<u32>, Status> {
        super::nullable(v)
            .ok_or(Status::CONSTRAINT_ERROR)?
            .map(|n| u32::try_from(n).map_err(|_| Status::CONSTRAINT_ERROR))
            .transpose()
    }
}

impl Part for ResourceMonitoring {
    fn def(&self) -> &'static ClusterDef {
        self.config.resource.def()
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut attributes = BTreeSet::new();
        if self.config.in_place.is_some() {
            attributes.insert(attr::IN_PLACE_INDICATOR);
        }
        if self.config.last_changed_time {
            attributes.insert(attr::LAST_CHANGED_TIME);
        }
        let mut commands = BTreeSet::new();
        if self.config.reset_condition {
            commands.insert(cmd::RESET_CONDITION);
        }
        InstanceConfig {
            feature_map: self.config.features(),
            attributes,
            commands,
            ..Default::default()
        }
    }

    /// A Condition in percent, and at most 5 replacement products, each a
    /// well-formed identifier of its type and none listed twice (App
    /// 2.8.6.6).
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let unique = |p: &[ReplacementProduct]| {
            p.iter()
                .enumerate()
                .all(|(i, a)| p[..i].iter().all(|b| b != a))
        };
        let ok = c.condition.is_none_or(|(v, _)| v <= 100)
            && c.replacement_products.as_ref().is_none_or(|p| {
                p.len() <= 5 && p.iter().all(ReplacementProduct::valid) && unique(p)
            });
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        let c = &self.config;
        match attribute {
            attr::CONDITION if c.condition.is_some() => Ok(Value::Unsigned(self.condition.into())),
            attr::DEGRADATION_DIRECTION => c
                .condition
                .map(|(_, d)| Value::Unsigned(d as u64))
                .ok_or(Status::UNSUPPORTED_ATTRIBUTE),
            attr::CHANGE_INDICATION => Ok(Value::Unsigned(self.change.into())),
            attr::IN_PLACE_INDICATOR if c.in_place.is_some() => Ok(Value::Bool(self.in_place)),
            attr::LAST_CHANGED_TIME if c.last_changed_time => Ok(super::opt_u(self.last_changed)),
            attr::REPLACEMENT_PRODUCT_LIST => c
                .replacement_products
                .as_ref()
                .map(|p| {
                    Value::Array(
                        p.iter()
                            .map(|p| {
                                Element::anonymous(Value::Structure(vec![
                                    ctx(0, Value::Unsigned(p.kind.into())),
                                    ctx(1, Value::Utf8(p.value.clone())),
                                ]))
                            })
                            .collect(),
                    )
                })
                .ok_or(Status::UNSUPPORTED_ATTRIBUTE),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    /// LastChangedTime: null, or a time in epoch-s (App 2.8.6.5).
    fn write(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::LAST_CHANGED_TIME if self.config.last_changed_time => {
                let v = Self::last_changed_value(value)?;
                self.set_last_changed(v, out);
                Ok(())
            }
            attr::LAST_CHANGED_TIME => Err(Status::UNSUPPORTED_ATTRIBUTE),
            _ => Err(Status::UNSUPPORTED_WRITE),
        }
    }

    /// ResetCondition (App 2.8.7.1): the resource is fresh again.
    fn invoke(&mut self, command: u32, _fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        if command != cmd::RESET_CONDITION || !self.config.reset_condition {
            return status(Status::UNSUPPORTED_COMMAND);
        }
        if !self.follows {
            if let Some((_, d)) = self.config.condition {
                self.set_condition(d.full(), out);
            }
            self.set_change(change::OK, out);
        }
        if self.config.last_changed_time
            && let Some(clock) = self.clock
        {
            let utc = u32::try_from(clock.utc_s(call.now)).ok();
            if utc.is_some() {
                self.set_last_changed(utc, out);
            }
        }
        out.effects
            .push(Effect::ResetCondition { cluster: self.id() });
        status(Status::SUCCESS)
    }

    /// What the thing measures, and a change of resource it noticed
    /// itself (LastChangedTime).
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        let small = |v: &Value| super::uint(v).and_then(|n| u8::try_from(n).ok());
        match attribute {
            attr::CONDITION if self.config.condition.is_some() => {
                let v = small(value)
                    .filter(|v| *v <= 100)
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                self.set_condition(v, out);
            }
            attr::CHANGE_INDICATION => {
                let v = small(value)
                    .filter(|v| self.change_allowed(*v))
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                self.set_change(v, out);
            }
            attr::IN_PLACE_INDICATOR if self.config.in_place.is_some() => {
                let Value::Bool(b) = value else {
                    return Err(Status::CONSTRAINT_ERROR);
                };
                if *b != self.in_place {
                    self.in_place = *b;
                    self.mark(attr::IN_PLACE_INDICATOR, out);
                }
            }
            attr::LAST_CHANGED_TIME if self.config.last_changed_time => {
                let v = Self::last_changed_value(value)?;
                self.set_last_changed(v, out);
            }
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
        Ok(())
    }

    fn follow_reports(&mut self) {
        self.follows = true;
    }

    fn set_clock(&mut self, clock: Option<WallClock>, _now: Option<u64>, _out: &mut Out) {
        self.clock = clock;
    }

    fn save(&self) -> Option<Value> {
        self.config
            .last_changed_time
            .then(|| Value::Structure(vec![ctx(0, super::opt_u(self.last_changed))]))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        if let Some(v) = crate::fields::get(saved, 0).and_then(|v| Self::last_changed_value(v).ok())
        {
            self.last_changed = v;
        }
        Ok(())
    }

    fn undo_point(&self, _now: u64) -> Option<Value> {
        Some(Value::Structure(vec![ctx(
            0,
            super::opt_u(self.last_changed),
        )]))
    }

    /// The thing failed a reset: LastChangedTime goes back.
    fn command_failed(
        &mut self,
        _command: u32,
        before: &Value,
        _after: &Value,
        _now: u64,
        out: &mut Out,
    ) {
        if let Some(v) =
            crate::fields::get(before, 0).and_then(|v| Self::last_changed_value(v).ok())
        {
            self.set_last_changed(v, out);
        }
    }
}

impl super::Device {
    /// With a Resource Monitoring cluster (App 2.8), under the alias of
    /// its resource; one endpoint may have one of each alias.
    pub fn with_resource_monitoring(self, config: Config) -> Self {
        self.with_part(ResourceMonitoring::new(config))
    }
}
