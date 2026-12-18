//! The Oven Cavity Operational State cluster (App 8.10): Operational
//! State (App 1.14) for one cavity of an oven. It adds no states or
//! errors of its own; Pause and Resume are disallowed, and the phases are
//! limited to "pre-heating", "pre-heated" and "cooling down".
//!
//! It behaves as the base cluster does (see
//! [`operational_state`](super::operational_state)): its effects are
//! [`Effect::Operation`](super::Effect::Operation) naming this cluster,
//! and the thing reports the same attributes.

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{Classification, ClusterDef, CommandDef, InstanceConfig, Response};
use weft_tlv::Value;

use super::operational_state::{
    self as os, ATTRIBUTES, Config, EVENTS, Flavour, OperationalState, RESPONSE_FIELDS, attr, cmd,
};
use super::{Call, Out, Part};

/// Cluster ID.
pub const ID: u32 = 0x0048;
/// ClusterRevision (App 8.10.1).
pub const REVISION: u16 = 2;

/// The phase names the cluster allows (App 8.10.4.1).
pub const PHASES: [&str; 3] = ["pre-heating", "pre-heated", "cooling down"];

static COMMANDS: [CommandDef; 5] = [
    CommandDef::request(
        cmd::PAUSE,
        "Pause",
        Response::Command(cmd::OPERATIONAL_COMMAND_RESPONSE),
        &[],
        "X",
    ),
    CommandDef::request(
        cmd::STOP,
        "Stop",
        Response::Command(cmd::OPERATIONAL_COMMAND_RESPONSE),
        &[],
        "Start, O",
    ),
    CommandDef::request(
        cmd::START,
        "Start",
        Response::Command(cmd::OPERATIONAL_COMMAND_RESPONSE),
        &[],
        "O",
    ),
    CommandDef::request(
        cmd::RESUME,
        "Resume",
        Response::Command(cmd::OPERATIONAL_COMMAND_RESPONSE),
        &[],
        "X",
    ),
    CommandDef::response(
        cmd::OPERATIONAL_COMMAND_RESPONSE,
        "OperationalCommandResponse",
        &RESPONSE_FIELDS,
        "Stop | Start",
    ),
];

/// The cluster definition (App 8.10).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Oven Cavity Operational State",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &[],
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

/// The flavour: no derived states or errors.
pub static FLAVOUR: Flavour = Flavour {
    def: &DEF,
    states: &[],
    errors: &[],
    idle: &[os::state::STOPPED],
};

/// Whether a PhaseList holds only the names the cluster allows.
fn phases_allowed(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Array(a) => a
            .iter()
            .all(|e| matches!(&e.value, Value::Utf8(s) if PHASES.contains(&s.as_str()))),
        _ => true,
    }
}

#[derive(Clone)]
pub(crate) struct OvenCavity {
    base: OperationalState,
    config: Config,
}

impl Part for OvenCavity {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        self.base.instance_config()
    }

    /// As the base cluster's, without Pause and Resume, and with only the
    /// phases allowed.
    fn check(&self) -> Result<(), ()> {
        let phases_ok = self
            .config
            .phases
            .iter()
            .flatten()
            .all(|p| PHASES.contains(&p.as_str()));
        if self.config.pause_resume || !phases_ok {
            return Err(());
        }
        self.base.check()
    }

    fn read(&self, attribute: u32, now: u64) -> Result<Value, Status> {
        self.base.read(attribute, now)
    }

    fn invoke(&mut self, command: u32, fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        self.base.invoke(command, fields, call, out)
    }

    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        if attribute == attr::PHASE_LIST && !phases_allowed(value) {
            return Err(Status::CONSTRAINT_ERROR);
        }
        self.base.report(attribute, value, now, out)
    }

    fn next_due(&self) -> Option<u64> {
        self.base.next_due()
    }

    fn tick(&mut self, now: u64, out: &mut Out) {
        self.base.tick(now, out)
    }

    fn follow_reports(&mut self) {
        self.base.follow_reports()
    }

    fn save(&self) -> Option<Value> {
        self.base.save()
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        self.base.restore(saved)
    }

    fn keeps(&self, command: u32) -> bool {
        self.base.keeps(command)
    }

    fn base(&self) -> Option<u32> {
        Some(os::ID)
    }

    fn keep_pending(&mut self, ran: &dyn Part) {
        if let Some(r) = ran.as_any().downcast_ref::<Self>() {
            self.base.keep_pending(&r.base);
        }
    }

    fn command_failed(&mut self, command: u32, now: u64, out: &mut Out) {
        self.base.command_failed(command, now, out)
    }
}

impl super::Device {
    /// With an Oven Cavity Operational State cluster (App 8.10). The
    /// configuration is the base cluster's, without Pause and Resume
    /// (`pause_resume` false) and with phases among [`PHASES`].
    pub fn with_oven_cavity_operational_state(self, config: Config) -> Self {
        self.with_part(OvenCavity {
            base: OperationalState::new(&FLAVOUR, config.clone()),
            config,
        })
    }
}

impl Config {
    /// For an oven cavity: the four general states, Stopped at first,
    /// CountdownTime, Stop and Start and the completion event; no Pause or
    /// Resume.
    pub fn oven_cavity() -> Self {
        Self {
            pause_resume: false,
            ..Self::new()
        }
    }
}
