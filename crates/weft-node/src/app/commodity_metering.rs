//! The Commodity Metering cluster (App 9.11): the quantities of a
//! commodity a meter has counted, by the tariff components they were
//! counted under.
//!
//! The meter tells everything: the application reports
//! MaximumMeteredQuantities, TariffUnit, MeteredQuantity and
//! MeteredQuantityTimestamp as it reads them, each null while the meter
//! has no data. A MeteredQuantity list holds no more entries than
//! MaximumMeteredQuantities, so the maximum is known before the list.

use std::collections::BTreeMap;

use weft_im::Status;
use weft_im::model::cluster::{AttributeDef, Classification, ClusterDef, InstanceConfig};
use weft_im::model::types::{Constraint, DataType, Field, Kind, StructDef, t};
use weft_tlv::{Element, Tag, Value};

use super::energy_types::{TARIFF_UNIT_N, is_tariff_unit};
use super::quiet::{int, members};
use super::{Out, Part, ctx};
use crate::clusters::f;

/// Cluster ID.
pub const ID: u32 = 0x0B07;
/// ClusterRevision (App 9.11.1).
pub const REVISION: u16 = 1;

/// Attribute IDs (App 9.11.5).
pub mod attr {
    #![allow(missing_docs)]
    pub const METERED_QUANTITY: u32 = 0x0000;
    pub const METERED_QUANTITY_TIMESTAMP: u32 = 0x0001;
    pub const TARIFF_UNIT: u32 = 0x0002;
    pub const MAXIMUM_METERED_QUANTITIES: u32 = 0x0003;
}

/// The most tariff components one quantity is counted under.
pub const MAX_TARIFF_COMPONENTS: usize = 128;

static COMPONENT_ID: DataType = t::UINT32;
static COMPONENT_IDS: DataType = DataType {
    kind: Kind::List(&COMPONENT_ID),
    nullable: false,
    constraint: Constraint::Max(MAX_TARIFF_COMPONENTS as i128),
};
static QUANTITY_FIELDS: [Field; 2] = [
    f(0, "TariffComponentIDs", &COMPONENT_IDS, "M"),
    f(1, "Quantity", &t::INT64, "M"),
];
static QUANTITY_STRUCT: StructDef = StructDef {
    name: "MeteredQuantityStruct",
    fields: &QUANTITY_FIELDS,
    fabric_scoped: false,
};
static QUANTITY: DataType = DataType {
    kind: Kind::Struct(&QUANTITY_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static QUANTITIES_N: DataType = DataType {
    kind: Kind::List(&QUANTITY),
    nullable: true,
    constraint: Constraint::Desc,
};
static EPOCH_N: DataType = t::EPOCH_S.nullable();
static MAXIMUM_N: DataType = t::UINT16.nullable().constrained(Constraint::Min(1));

static ATTRIBUTES: [AttributeDef; 4] = [
    AttributeDef::ro(
        attr::METERED_QUANTITY,
        "MeteredQuantity",
        &QUANTITIES_N,
        "M",
    ),
    AttributeDef::ro(
        attr::METERED_QUANTITY_TIMESTAMP,
        "MeteredQuantityTimestamp",
        &EPOCH_N,
        "M",
    ),
    AttributeDef::ro(attr::TARIFF_UNIT, "TariffUnit", &TARIFF_UNIT_N, "M"),
    AttributeDef::ro(
        attr::MAXIMUM_METERED_QUANTITIES,
        "MaximumMeteredQuantities",
        &MAXIMUM_N,
        "M",
    ),
];

/// The cluster definition (App 9.11).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Commodity Metering",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &[],
    attributes: &ATTRIBUTES,
    commands: &[],
    events: &[],
};

/// A MeteredQuantityStruct (App 9.11.4.1): a quantity of the commodity
/// counted under some tariff components, in the cluster's TariffUnit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MeteredQuantity {
    /// TariffComponentIDs: at most 128.
    pub tariff_component_ids: Vec<u32>,
    /// Quantity.
    pub quantity: i64,
}

impl MeteredQuantity {
    /// The struct's value.
    pub fn value(&self) -> Value {
        let ids = self
            .tariff_component_ids
            .iter()
            .map(|i| Element::new(Tag::Anonymous, Value::Unsigned((*i).into())))
            .collect();
        Value::Structure(vec![
            ctx(0, Value::Array(ids)),
            ctx(1, Value::Signed(self.quantity)),
        ])
    }

    /// From a value, within its constraints.
    pub fn parse(v: &Value) -> Option<Self> {
        let m = members(v)?;
        if m.len() != 2 {
            return None;
        }
        let Value::Array(ids) = m.get(&0)? else {
            return None;
        };
        if ids.len() > MAX_TARIFF_COMPONENTS {
            return None;
        }
        let tariff_component_ids = ids
            .iter()
            .map(|e| super::uint(&e.value).and_then(|n| u32::try_from(n).ok()))
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            tariff_component_ids,
            quantity: int(m.get(&1)?)?,
        })
    }

    /// A MeteredQuantity value of these quantities.
    pub fn list(q: &[MeteredQuantity]) -> Value {
        Value::Array(
            q.iter()
                .map(|q| Element::new(Tag::Anonymous, q.value()))
                .collect(),
        )
    }
}

#[derive(Clone)]
pub(crate) struct CommodityMetering {
    /// The values reported, by attribute; absent is null.
    values: BTreeMap<u32, Value>,
}

impl CommodityMetering {
    fn maximum(&self) -> Option<usize> {
        self.values
            .get(&attr::MAXIMUM_METERED_QUANTITIES)
            .and_then(super::uint)
            .map(|n| n as usize)
    }

    fn count(&self) -> usize {
        match self.values.get(&attr::METERED_QUANTITY) {
            Some(Value::Array(a)) => a.len(),
            _ => 0,
        }
    }
}

impl Part for CommodityMetering {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        InstanceConfig::default()
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        if !(attr::METERED_QUANTITY..=attr::MAXIMUM_METERED_QUANTITIES).contains(&attribute) {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        Ok(self.values.get(&attribute).cloned().unwrap_or(Value::Null))
    }

    /// A reading of the meter, or null when it has none (App 9.11.5).
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        let bad = Err(Status::CONSTRAINT_ERROR);
        let new = match (attribute, value) {
            (
                attr::METERED_QUANTITY
                | attr::METERED_QUANTITY_TIMESTAMP
                | attr::TARIFF_UNIT
                | attr::MAXIMUM_METERED_QUANTITIES,
                Value::Null,
            ) => {
                // Without a maximum, a list cannot be held to it.
                if attribute == attr::MAXIMUM_METERED_QUANTITIES && self.count() > 0 {
                    return bad;
                }
                None
            }
            (attr::METERED_QUANTITY, Value::Array(a)) => {
                if a.len() > self.maximum().unwrap_or(0) {
                    return bad;
                }
                let q = a
                    .iter()
                    .map(|e| MeteredQuantity::parse(&e.value))
                    .collect::<Option<Vec<_>>>()
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                Some(MeteredQuantity::list(&q))
            }
            (attr::METERED_QUANTITY_TIMESTAMP, v) => match super::uint(v) {
                Some(n) if u32::try_from(n).is_ok() => Some(v.clone()),
                _ => return bad,
            },
            (attr::TARIFF_UNIT, v) => match super::uint(v) {
                Some(n) if is_tariff_unit(n) => Some(v.clone()),
                _ => return bad,
            },
            (attr::MAXIMUM_METERED_QUANTITIES, v) => match super::uint(v) {
                Some(n) if (1..=u64::from(u16::MAX)).contains(&n) && self.count() <= n as usize => {
                    Some(v.clone())
                }
                _ => return bad,
            },
            (attr::METERED_QUANTITY, _) => return bad,
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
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
    /// With a Commodity Metering cluster (App 9.11).
    pub fn with_commodity_metering(self) -> Self {
        self.with_part(CommodityMetering {
            values: BTreeMap::new(),
        })
    }
}
