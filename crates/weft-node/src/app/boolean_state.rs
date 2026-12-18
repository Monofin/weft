//! The Boolean State cluster (App 1.7): a contact, a leak, a rain sensor's
//! state, as the device type defines it.

use weft_im::Status;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, EventDef, FeatureDef, InstanceConfig,
};
use weft_im::model::types::{Field, t};
use weft_tlv::Value;

use super::{Out, Part, ctx};
use crate::clusters::basic_information::event_def;
use crate::clusters::f;

/// Cluster ID.
pub const ID: u32 = 0x0045;
/// ClusterRevision (App 1.7.1).
pub const REVISION: u16 = 3;

/// Feature bits (App 1.7.4).
pub mod feature {
    /// ChangeEvent: StateChange events.
    pub const CHGEVENT: u32 = 1 << 0;
}

/// Attribute IDs (App 1.7.5).
pub mod attr {
    #![allow(missing_docs)]
    pub const STATE_VALUE: u32 = 0x0000;
}

/// Event IDs (App 1.7.6).
pub mod event {
    #![allow(missing_docs)]
    pub const STATE_CHANGE: u32 = 0x00;
}

static FEATURES: [FeatureDef; 1] = [FeatureDef {
    bit: 0,
    code: "CHGEVENT",
    name: "ChangeEvent",
    conformance: "[Rev >= v3]",
}];
static ATTRIBUTES: [AttributeDef; 1] = [AttributeDef::ro(
    attr::STATE_VALUE,
    "StateValue",
    &t::BOOL,
    "M",
)];
static STATE_FIELDS: [Field; 1] = [f(0, "StateValue", &t::BOOL, "M")];
static EVENTS: [EventDef; 1] = [event_def(
    event::STATE_CHANGE,
    "StateChange",
    Priority::Info,
    &STATE_FIELDS,
    "CHGEVENT, O",
)];

/// The cluster definition (App 1.7).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Boolean State",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &[],
    events: &EVENTS,
};

/// A Boolean State cluster's configuration.
#[derive(Clone, Copy, Debug, Default)]
pub struct Config {
    /// ChangeEvent: a StateChange event on every change.
    pub change_event: bool,
    /// StateValue until the application reports one.
    pub state: bool,
}

#[derive(Clone)]
pub(crate) struct BooleanState {
    config: Config,
    state: bool,
}

impl BooleanState {
    pub(crate) fn new(config: Config) -> Self {
        Self {
            config,
            state: config.state,
        }
    }
}

impl Part for BooleanState {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        InstanceConfig {
            feature_map: if self.config.change_event {
                feature::CHGEVENT
            } else {
                0
            },
            ..Default::default()
        }
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        match attribute {
            attr::STATE_VALUE => Ok(Value::Bool(self.state)),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        if attribute != attr::STATE_VALUE {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        let Value::Bool(v) = *value else {
            return Err(Status::INVALID_DATA_TYPE);
        };
        if v != self.state {
            self.state = v;
            out.changed.push((ID, attr::STATE_VALUE));
            // App 1.7.4.1, 1.7.6.1.
            if self.config.change_event {
                out.events.push((
                    ID,
                    event::STATE_CHANGE,
                    Priority::Info,
                    Value::Structure(vec![ctx(0, Value::Bool(v))]),
                ));
            }
        }
        Ok(())
    }
}
