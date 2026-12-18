//! The Software Diagnostics cluster (11.13), on the root endpoint when
//! the node has it: the platform's software metrics, with the watermarks
//! the node keeps over them.

use weft_im::engine::model::{ClusterServer, Invoked, Request};
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, EventDef, FeatureDef, Privilege,
    Response, quality,
};
use weft_im::model::event::{NewEvent, Timestamp};
use weft_im::model::types::{Constraint, DataType, Field, Kind, StructDef, t};
use weft_im::{Status, StatusIB};
use weft_tlv::{Element, Tag, Value};

use super::{Shared, f, lock};
use crate::diagnostics::{SoftwareFeatures, ThreadMetrics};

/// Cluster ID.
pub const ID: u32 = 0x0034;
/// ClusterRevision (11.13.1).
pub const REVISION: u16 = 1;

/// Feature bits (11.13.4).
pub mod feature {
    /// Watermarks.
    pub const WTRMRK: u32 = 1 << 0;
}

/// Attribute IDs (11.13.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const THREAD_METRICS: u32 = 0x0000;
    pub const CURRENT_HEAP_FREE: u32 = 0x0001;
    pub const CURRENT_HEAP_USED: u32 = 0x0002;
    pub const CURRENT_HEAP_HIGH_WATERMARK: u32 = 0x0003;
}

/// Command IDs (11.13.7).
pub mod cmd {
    /// ResetWatermarks.
    pub const RESET_WATERMARKS: u32 = 0x00;
}

/// Event IDs (11.13.8).
pub mod event {
    /// SoftwareFault.
    pub const SOFTWARE_FAULT: u32 = 0x00;
}

static FEATURES: [FeatureDef; 1] = [FeatureDef {
    bit: 0,
    code: "WTRMRK",
    name: "Watermarks",
    conformance: "O",
}];

const fn st(kind: Kind, constraint: Constraint) -> DataType {
    DataType {
        kind,
        nullable: false,
        constraint,
    }
}

static U32: DataType = t::UINT32;
static U64: DataType = t::UINT64;
static NAME8: DataType = st(Kind::String(None), Constraint::Max(8));
static THREAD_FIELDS: [Field; 5] = [
    f(0, "ID", &U64, "M"),
    f(1, "Name", &NAME8, "O"),
    f(2, "StackFreeCurrent", &U32, "O"),
    f(3, "StackFreeMinimum", &U32, "O"),
    f(4, "StackSize", &U32, "O"),
];
/// ThreadMetricsStruct (11.13.5.1).
pub static THREAD_METRICS: StructDef = StructDef {
    name: "ThreadMetricsStruct",
    fields: &THREAD_FIELDS,
    fabric_scoped: false,
};
static THREAD: DataType = st(Kind::Struct(&THREAD_METRICS), Constraint::All);
static THREADS: DataType = st(Kind::List(&THREAD), Constraint::Max(64));

const C: u16 = quality::CHANGES_OMITTED;

static ATTRIBUTES: [AttributeDef; 4] = [
    AttributeDef::ro(attr::THREAD_METRICS, "ThreadMetrics", &THREADS, "O").q(C),
    AttributeDef::ro(attr::CURRENT_HEAP_FREE, "CurrentHeapFree", &U64, "O").q(C),
    AttributeDef::ro(attr::CURRENT_HEAP_USED, "CurrentHeapUsed", &U64, "O").q(C),
    AttributeDef::ro(
        attr::CURRENT_HEAP_HIGH_WATERMARK,
        "CurrentHeapHighWatermark",
        &U64,
        "WTRMRK",
    )
    .q(C),
];

static COMMANDS: [CommandDef; 1] = [CommandDef::request(
    cmd::RESET_WATERMARKS,
    "ResetWatermarks",
    Response::Status,
    &[],
    "WTRMRK",
)
.privilege(Privilege::Manage)];

static RECORDING: DataType = st(Kind::OctStr, Constraint::Max(1024));
static FAULT_FIELDS: [Field; 3] = [
    f(0, "ID", &U64, "M"),
    f(1, "Name", &NAME8, "O"),
    f(2, "FaultRecording", &RECORDING, "O"),
];

static EVENTS: [EventDef; 1] = [EventDef {
    id: event::SOFTWARE_FAULT,
    name: "SoftwareFault",
    priority: Priority::Info,
    read: Privilege::View,
    fabric_sensitive: false,
    fields: &FAULT_FIELDS,
    conformance: "O",
}];

/// The cluster definition (11.13).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "SoftwareDiagnostics",
    revision: REVISION,
    classification: Classification::Utility,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

/// The FeatureMap and optional attributes of a configuration.
pub fn config(s: &SoftwareFeatures) -> (u32, Vec<u32>) {
    let mut a = Vec::new();
    if s.threads {
        a.push(attr::THREAD_METRICS);
    }
    if s.heap_free {
        a.push(attr::CURRENT_HEAP_FREE);
    }
    if s.heap_used {
        a.push(attr::CURRENT_HEAP_USED);
    }
    (if s.watermarks { feature::WTRMRK } else { 0 }, a)
}

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

fn name8(s: &str) -> String {
    let mut n = s.to_string();
    while n.len() > 8 {
        n.pop();
    }
    n
}

/// A software fault, as the application reports it (11.13.8.1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SoftwareFault {
    /// The ID of the thread the fault occurred in.
    pub id: u64,
    /// The thread's name, at most 8 bytes reported.
    pub name: Option<String>,
    /// A manufacturer-specified recording, at most 1024 bytes reported.
    pub recording: Option<Vec<u8>>,
}

/// The SoftwareFault event (11.13.8.1).
pub fn fault_event(fault: &SoftwareFault, timestamp: Timestamp) -> NewEvent {
    let mut m = vec![ctx(0, Value::Unsigned(fault.id))];
    if let Some(n) = &fault.name {
        m.push(ctx(1, Value::Utf8(name8(n))));
    }
    if let Some(r) = &fault.recording {
        m.push(ctx(2, Value::Bytes(r[..r.len().min(1024)].to_vec())));
    }
    NewEvent {
        priority: Priority::Info,
        endpoint: super::ROOT,
        cluster: ID,
        event: event::SOFTWARE_FAULT,
        timestamp,
        fabric: None,
        data: Value::Structure(m),
    }
}

/// The Software Diagnostics server.
pub struct SoftwareDiagnostics {
    core: Shared,
    features: SoftwareFeatures,
}

impl SoftwareDiagnostics {
    /// A server over the node core.
    pub fn new(core: Shared, features: SoftwareFeatures) -> Self {
        Self { core, features }
    }
}

fn thread(t: &ThreadMetrics, min: Option<u32>) -> Value {
    let mut m = vec![ctx(0, Value::Unsigned(t.id))];
    if let Some(n) = &t.name {
        m.push(ctx(1, Value::Utf8(name8(n))));
    }
    if let Some(v) = t.stack_free_current {
        m.push(ctx(2, Value::Unsigned(v.into())));
    }
    if let Some(v) = min {
        m.push(ctx(3, Value::Unsigned(v.into())));
    }
    if let Some(v) = t.stack_size {
        m.push(ctx(4, Value::Unsigned(v.into())));
    }
    Value::Structure(m)
}

impl ClusterServer for SoftwareDiagnostics {
    fn read(&self, _req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        let mut c = lock(&self.core);
        let d = &mut c.diagnostics;
        d.refresh_software();
        let s = &d.software;
        Ok(match attribute {
            attr::THREAD_METRICS => Value::Array(
                s.metrics
                    .threads
                    .iter()
                    .take(64)
                    .map(|t| {
                        let min = self
                            .features
                            .watermarks
                            .then(|| s.stack_free_min.get(&t.id).copied())
                            .flatten();
                        Element::anonymous(thread(t, min))
                    })
                    .collect(),
            ),
            attr::CURRENT_HEAP_FREE => Value::Unsigned(s.metrics.heap_free),
            attr::CURRENT_HEAP_USED => Value::Unsigned(s.metrics.heap_used),
            attr::CURRENT_HEAP_HIGH_WATERMARK => Value::Unsigned(s.heap_high),
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    fn invoke(&mut self, _req: &mut Request<'_>, command: u32, _fv: &Value) -> Invoked {
        match command {
            cmd::RESET_WATERMARKS => {
                let mut c = lock(&self.core);
                let d = &mut c.diagnostics;
                d.refresh_software();
                d.software.reset_watermarks();
                Invoked::Status(StatusIB::new(Status::SUCCESS))
            }
            _ => Invoked::Status(StatusIB::new(Status::UNSUPPORTED_COMMAND)),
        }
    }
}
