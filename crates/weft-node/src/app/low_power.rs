//! The Low Power cluster (App 1.11): a client asks the thing to go into
//! its low power mode. Waking it again is another protocol's business
//! (Wake On LAN, App 1.12), so the cluster has no command for it.

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{ClusterDef, CommandDef, InstanceConfig, Response};
use weft_tlv::Value;

use super::{Call, Effect, Out, Part, status};

/// Cluster ID.
pub const ID: u32 = 0x0508;
/// ClusterRevision (App 1.11.1).
pub const REVISION: u16 = 1;

/// Command IDs (App 1.11.4).
pub mod cmd {
    #![allow(missing_docs)]
    pub const SLEEP: u32 = 0x00;
}

static COMMANDS: [CommandDef; 1] = [CommandDef::request(
    cmd::SLEEP,
    "Sleep",
    Response::Status,
    &[],
    "M",
)];

/// The cluster definition (App 1.11).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Low Power",
    revision: REVISION,
    classification: weft_im::model::cluster::Classification::Application,
    quality: 0,
    features: &[],
    attributes: &[],
    commands: &COMMANDS,
    events: &[],
};

#[derive(Clone)]
pub(crate) struct LowPower;

impl Part for LowPower {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        InstanceConfig::default()
    }

    fn read(&self, _attribute: u32, _now: u64) -> Result<Value, Status> {
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    }

    fn invoke(&mut self, command: u32, _fields: &Value, _call: &Call, out: &mut Out) -> Invoked {
        match command {
            // App 1.11.4.1: the thing goes to sleep; on a device that
            // follows its thing, the answer waits for the thing.
            cmd::SLEEP => {
                out.effects.push(Effect::Sleep);
                status(Status::SUCCESS)
            }
            _ => status(Status::UNSUPPORTED_COMMAND),
        }
    }

    fn report(
        &mut self,
        _attribute: u32,
        _value: &Value,
        _now: u64,
        _out: &mut Out,
    ) -> Result<(), Status> {
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    }
}
