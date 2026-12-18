//! The Power Topology cluster (11.8), on an application endpoint that
//! provides or consumes power: which endpoints its power flows to or
//! from.

use weft_im::Status;
use weft_im::engine::model::{Cluster, ClusterServer, Request};
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, ClusterInstance, ConfigError, FeatureDef,
    InstanceConfig, quality,
};
use weft_im::model::types::{Constraint, DataType, Kind, t};
use weft_tlv::{Element, Value};

/// Cluster ID.
pub const ID: u32 = 0x009C;
/// ClusterRevision (11.8.1).
pub const REVISION: u16 = 1;

/// Feature bits (11.8.4).
pub mod feature {
    /// NodeTopology.
    pub const NODE: u32 = 1 << 0;
    /// TreeTopology.
    pub const TREE: u32 = 1 << 1;
    /// SetTopology.
    pub const SET: u32 = 1 << 2;
    /// DynamicPowerFlow.
    pub const DYPF: u32 = 1 << 3;
}

/// Attribute IDs (11.8.5).
pub mod attr {
    /// AvailableEndpoints.
    pub const AVAILABLE_ENDPOINTS: u32 = 0x0000;
    /// ActiveEndpoints.
    pub const ACTIVE_ENDPOINTS: u32 = 0x0001;
}

static FEATURES: [FeatureDef; 4] = [
    FeatureDef {
        bit: 0,
        code: "NODE",
        name: "NodeTopology",
        conformance: "O.a",
    },
    FeatureDef {
        bit: 1,
        code: "TREE",
        name: "TreeTopology",
        conformance: "O.a",
    },
    FeatureDef {
        bit: 2,
        code: "SET",
        name: "SetTopology",
        conformance: "O.a",
    },
    FeatureDef {
        bit: 3,
        code: "DYPF",
        name: "DynamicPowerFlow",
        conformance: "[SET]",
    },
];

static ENDPOINT: DataType = t::ENDPOINT_NO;
static ENDPOINTS: DataType = DataType {
    kind: Kind::List(&ENDPOINT),
    nullable: false,
    constraint: Constraint::Max(20),
};

static ATTRIBUTES: [AttributeDef; 2] = [
    AttributeDef::ro(
        attr::AVAILABLE_ENDPOINTS,
        "AvailableEndpoints",
        &ENDPOINTS,
        "SET",
    )
    .q(quality::FIXED),
    AttributeDef::ro(
        attr::ACTIVE_ENDPOINTS,
        "ActiveEndpoints",
        &ENDPOINTS,
        "DYPF",
    )
    .q(quality::NON_VOLATILE),
];

/// The cluster definition (11.8).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "PowerTopology",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &[],
    events: &[],
};

/// Why a topology was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TopologyError {
    /// More than 20 endpoints, or one listed twice.
    Endpoints,
    /// An active endpoint that is not available (CORE-11.8.5.2-002).
    NotAvailable,
    /// The cluster configuration.
    Config(ConfigError),
}

/// The Power Topology server.
pub struct PowerTopology {
    available: Vec<u16>,
    active: Vec<u16>,
}

fn distinct(v: &[u16]) -> bool {
    let mut s = v.to_vec();
    s.sort_unstable();
    s.dedup();
    s.len() == v.len() && v.len() <= 20
}

/// A Power Topology cluster: `available` is AvailableEndpoints with the
/// SetTopology feature, and the active ones start as all of them.
pub fn cluster(feature_map: u32, available: Vec<u16>) -> Result<Cluster, TopologyError> {
    if !distinct(&available) {
        return Err(TopologyError::Endpoints);
    }
    let ic = InstanceConfig {
        feature_map,
        ..Default::default()
    };
    let instance = ClusterInstance::new(&DEF, &ic, 0).map_err(TopologyError::Config)?;
    Ok(Cluster {
        instance,
        server: Some(Box::new(PowerTopology {
            active: available.clone(),
            available,
        })),
    })
}

fn list(v: &[u16]) -> Value {
    Value::Array(
        v.iter()
            .map(|e| Element::anonymous(Value::Unsigned((*e).into())))
            .collect(),
    )
}

impl PowerTopology {
    /// Sets ActiveEndpoints: a subset of AvailableEndpoints
    /// (CORE-11.8.5.2-002). Whether it changed.
    pub fn set_active(&mut self, active: Vec<u16>) -> Result<bool, TopologyError> {
        if !distinct(&active) {
            return Err(TopologyError::Endpoints);
        }
        if active.iter().any(|e| !self.available.contains(e)) {
            return Err(TopologyError::NotAvailable);
        }
        if active == self.active {
            return Ok(false);
        }
        self.active = active;
        Ok(true)
    }
}

impl ClusterServer for PowerTopology {
    fn read(&self, _req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        match attribute {
            attr::AVAILABLE_ENDPOINTS => Ok(list(&self.available)),
            attr::ACTIVE_ENDPOINTS => Ok(list(&self.active)),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn save(&self) -> Option<Value> {
        Some(list(&self.active))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let Value::Array(items) = saved else {
            return Err(Status::FAILURE);
        };
        let v: Vec<u16> = items
            .iter()
            .filter_map(|e| match e.value {
                Value::Unsigned(n) => u16::try_from(n).ok(),
                _ => None,
            })
            .collect();
        self.set_active(v).map_err(|_| Status::FAILURE)?;
        Ok(())
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
        Some(self)
    }
}
