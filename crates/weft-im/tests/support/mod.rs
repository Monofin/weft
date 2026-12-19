//! A node for the engine tests: a test cluster on endpoints 1 and 2, the
//! Access Control cluster on endpoint 0, and a transport that records
//! what is sent.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use weft_im::acl::{AuthMode, Entry, Limits, SubjectDescriptor, Target};
use weft_im::clusters::access_control::{self, AccessControlCluster};
use weft_im::engine::model::{
    Cluster, ClusterServer, DataModel, Endpoint, Invoked, Request, WriteOp,
};
use weft_im::engine::{Config, Engine, Peer, SendFailed, Transport};
use weft_im::model::cluster::*;
use weft_im::model::event::EventLog;
use weft_im::model::fabric::{Accessing, ListWrite};
use weft_im::model::types::*;
use weft_im::{ActionMessage, Opcode, Priority, Status, StatusIB};
use weft_tlv::{Element, Tag, Value};

pub const PROBE: u32 = 0x0042;
/// A manufacturer-specific cluster.
pub const CUSTOM: u32 = 0xFFF1_FC01;
pub const LOCAL: u64 = 0x0000_0000_0000_00AA;
pub const ADMIN: u64 = 0x1111;
pub const OPERATOR: u64 = 0x2222;
pub const VIEWER: u64 = 0x3333;
pub const STRANGER: u64 = 0x4444;
pub const GROUP: u16 = 7;

pub mod attr {
    pub const ON_OFF: u32 = 0x0000;
    pub const LEVEL: u32 = 0x0001;
    pub const SECRET: u32 = 0x0002;
    pub const NOTES: u32 = 0x0003;
    pub const LIMIT: u32 = 0x0004;
    pub const WRITE_ONLY: u32 = 0x0005;
    pub const ADMIN_ONLY: u32 = 0x0006;
    pub const FIXED: u32 = 0x0007;
    pub const BIG: u32 = 0x0008;
    pub const SENSITIVE_NOTES: u32 = 0x0009;
    pub const CUSTOM: u32 = 0xFFF1_0000;
}

pub mod cmd {
    pub const TOGGLE: u32 = 0x00;
    pub const QUERY: u32 = 0x01;
    pub const QUERY_RESPONSE: u32 = 0x02;
    pub const ARM: u32 = 0x03;
    pub const MINE: u32 = 0x04;
    pub const BULK: u32 = 0x05;
    pub const MANAGE: u32 = 0x06;
}

pub mod ev {
    pub const PING: u32 = 0x00;
    pub const PRIVATE: u32 = 0x01;
    pub const AUDIT: u32 = 0x02;
}

static BOOL: DataType = t::BOOL;
static U8: DataType = t::UINT8;
static U8_MAX10: DataType = t::UINT8.constrained(Constraint::Max(10));
static U8_MAX100: DataType = t::UINT8.constrained(Constraint::Max(100));
static OCTSTR: DataType = t::OCTSTR;
static FABRIC_IDX: DataType = t::FABRIC_IDX;

static NOTE_FIELDS: [Field; 3] = [
    Field {
        id: 1,
        name: "Text",
        ty: &U8,
        conformance: "M",
        fabric_sensitive: false,
    },
    Field {
        id: 2,
        name: "Hidden",
        ty: &U8,
        conformance: "O",
        fabric_sensitive: true,
    },
    Field {
        id: 0xFE,
        name: "FabricIndex",
        ty: &FABRIC_IDX,
        conformance: "M",
        fabric_sensitive: false,
    },
];
pub static NOTE: StructDef = StructDef {
    name: "NoteStruct",
    fields: &NOTE_FIELDS,
    fabric_scoped: true,
};
static NOTE_TY: DataType = DataType {
    kind: Kind::Struct(&NOTE),
    nullable: false,
    constraint: Constraint::All,
};
static NOTES_TY: DataType = DataType {
    kind: Kind::List(&NOTE_TY),
    nullable: false,
    constraint: Constraint::All,
};
static BIG_TY: DataType = DataType {
    kind: Kind::List(&OCTSTR),
    nullable: false,
    constraint: Constraint::All,
};

static ATTRS: [AttributeDef; 11] = [
    AttributeDef::rw(attr::ON_OFF, "OnOff", &BOOL, "M"),
    AttributeDef::ro(attr::LEVEL, "Level", &U8, "M").q(quality::CHANGES_OMITTED),
    AttributeDef::rw(attr::SECRET, "Secret", &U8, "M").timed(),
    AttributeDef::rw(attr::NOTES, "Notes", &NOTES_TY, "M").fabric(false),
    AttributeDef::rw(attr::LIMIT, "Limit", &U8_MAX10, "M"),
    AttributeDef::rw(attr::WRITE_ONLY, "WriteOnly", &U8, "M")
        .access(None, Some(Privilege::Operate)),
    AttributeDef::rw(attr::ADMIN_ONLY, "AdminOnly", &U8, "M")
        .access(Some(Privilege::View), Some(Privilege::Administer)),
    AttributeDef::ro(attr::FIXED, "Fixed", &U8, "M").q(quality::FIXED),
    AttributeDef::ro(attr::BIG, "Big", &BIG_TY, "M"),
    // The notes again, as a fabric-sensitive attribute (7.6.5.1).
    AttributeDef::ro(attr::SENSITIVE_NOTES, "SensitiveNotes", &NOTES_TY, "M").fabric(true),
    AttributeDef::ro(attr::CUSTOM, "Custom", &U8, "M"),
];

static QUERY_FIELDS: [Field; 1] = [Field {
    id: 0,
    name: "Value",
    ty: &U8_MAX100,
    conformance: "M",
    fabric_sensitive: false,
}];
static QUERY_RESPONSE_FIELDS: [Field; 1] = [Field {
    id: 0,
    name: "Value",
    ty: &U8,
    conformance: "M",
    fabric_sensitive: false,
}];
static NO_FIELDS: [Field; 0] = [];

static COMMANDS: [CommandDef; 7] = [
    CommandDef::request(cmd::TOGGLE, "Toggle", Response::Status, &NO_FIELDS, "M"),
    CommandDef::request(
        cmd::QUERY,
        "Query",
        Response::Command(cmd::QUERY_RESPONSE),
        &QUERY_FIELDS,
        "M",
    ),
    CommandDef::response(
        cmd::QUERY_RESPONSE,
        "QueryResponse",
        &QUERY_RESPONSE_FIELDS,
        "M",
    ),
    CommandDef::request(cmd::ARM, "Arm", Response::Status, &NO_FIELDS, "M").timed(),
    CommandDef::request(cmd::MINE, "Mine", Response::Status, &NO_FIELDS, "M").fabric(),
    CommandDef::request(cmd::BULK, "Bulk", Response::Status, &NO_FIELDS, "M").large(),
    CommandDef::request(cmd::MANAGE, "Manage", Response::Status, &NO_FIELDS, "M")
        .privilege(Privilege::Administer),
];

static PRIVATE_FIELDS: [Field; 1] = [Field {
    id: 0xFE,
    name: "FabricIndex",
    ty: &FABRIC_IDX,
    conformance: "M",
    fabric_sensitive: false,
}];

static EVENTS: [EventDef; 3] = [
    EventDef {
        id: ev::PING,
        name: "Ping",
        priority: Priority::Info,
        read: Privilege::View,
        fabric_sensitive: false,
        fields: &NO_FIELDS,
        conformance: "M",
    },
    EventDef {
        id: ev::PRIVATE,
        name: "Private",
        priority: Priority::Info,
        read: Privilege::View,
        fabric_sensitive: true,
        fields: &PRIVATE_FIELDS,
        conformance: "M",
    },
    EventDef {
        id: ev::AUDIT,
        name: "Audit",
        priority: Priority::Critical,
        read: Privilege::Administer,
        fabric_sensitive: false,
        fields: &NO_FIELDS,
        conformance: "M",
    },
];

pub static PROBE_DEF: ClusterDef = ClusterDef {
    id: PROBE,
    name: "Probe",
    revision: 2,
    classification: Classification::Application,
    quality: 0,
    features: &[],
    attributes: &ATTRS,
    commands: &COMMANDS,
    events: &EVENTS,
};

static CUSTOM_ATTRS: [AttributeDef; 1] = [AttributeDef::ro(0x0000, "Thing", &U8, "M")];

pub static CUSTOM_DEF: ClusterDef = ClusterDef {
    id: CUSTOM,
    name: "Custom",
    revision: 1,
    classification: Classification::Application,
    quality: quality::DIAGNOSTICS,
    features: &[],
    attributes: &CUSTOM_ATTRS,
    commands: &[],
    events: &[],
};

/// The test cluster's data: values by attribute ID.
#[derive(Default)]
pub struct ProbeData {
    pub values: BTreeMap<u32, Value>,
    pub notes: Vec<Element>,
    pub invoked: Vec<(u16, u32, bool)>,
    /// What Query answers instead of its QueryResponse, when set.
    pub reply: Option<(u32, Value)>,
}

/// The test cluster's server, sharing its data with the test.
pub struct Probe(pub Arc<Mutex<ProbeData>>);

impl ClusterServer for Probe {
    fn read(&self, _req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        let d = self.0.lock().unwrap();
        match attribute {
            attr::NOTES | attr::SENSITIVE_NOTES => Ok(Value::Array(d.notes.clone())),
            a => d.values.get(&a).cloned().ok_or(Status::FAILURE),
        }
    }

    fn write(
        &mut self,
        req: &mut Request<'_>,
        attribute: u32,
        op: WriteOp,
    ) -> Result<(), StatusIB> {
        let d = &mut *self.0.lock().unwrap();
        match (attribute, op) {
            (attr::NOTES, op) => {
                let mut w = ListWrite::new(&mut d.notes, req.accessing()).map_err(StatusIB::new)?;
                match op {
                    WriteOp::Replace(Value::Array(items)) => {
                        w.replace(items.into_iter().map(|e| e.value).collect())
                    }
                    WriteOp::Append(v) => w.append(v),
                    _ => return Err(StatusIB::new(Status::INVALID_DATA_TYPE)),
                }
            }
            (a, WriteOp::Replace(v)) => {
                d.values.insert(a, v);
                // As servers whose data changes elsewhere too do; the
                // engine records the write's change as well.
                req.changed(req.endpoint, PROBE, a);
            }
            _ => return Err(StatusIB::new(Status::INVALID_ACTION)),
        }
        Ok(())
    }

    fn invoke(&mut self, req: &mut Request<'_>, command: u32, fields: &Value) -> Invoked {
        let d = &mut *self.0.lock().unwrap();
        d.invoked.push((req.endpoint, command, req.timed));
        match command {
            cmd::TOGGLE => {
                let on = matches!(d.values.get(&attr::ON_OFF), Some(Value::Bool(true)));
                d.values.insert(attr::ON_OFF, Value::Bool(!on));
                req.changed(req.endpoint, PROBE, attr::ON_OFF);
                let e = req.new_event(
                    PROBE,
                    ev::PING,
                    Priority::Info,
                    None,
                    Value::Structure(vec![]),
                );
                req.event(e);
                Invoked::Status(StatusIB::new(Status::SUCCESS))
            }
            cmd::QUERY if d.reply.is_some() => {
                let (id, v) = d.reply.clone().unwrap();
                Invoked::Response(id, v)
            }
            cmd::QUERY => {
                let v = match fields {
                    Value::Structure(m) => m
                        .iter()
                        .find(|e| e.tag == Tag::Context(0))
                        .map(|e| e.value.clone()),
                    _ => None,
                };
                Invoked::Response(
                    cmd::QUERY_RESPONSE,
                    Value::Structure(vec![Element::new(
                        Tag::Context(0),
                        v.unwrap_or(Value::Null),
                    )]),
                )
            }
            _ => Invoked::Status(StatusIB::new(Status::SUCCESS)),
        }
    }
}

pub struct Custom;

impl ClusterServer for Custom {
    fn read(&self, _req: &Request<'_>, _attribute: u32) -> Result<Value, Status> {
        Ok(Value::Unsigned(9))
    }
}

pub fn probe_instance(version: u32) -> ClusterInstance {
    let cfg = InstanceConfig {
        writable: [attr::LIMIT].into_iter().collect(),
        ..Default::default()
    };
    ClusterInstance::new(&PROBE_DEF, &cfg, version).expect("probe instance")
}

pub fn probe_data() -> ProbeData {
    let mut p = ProbeData::default();
    p.values.insert(attr::ON_OFF, Value::Bool(false));
    p.values.insert(attr::LEVEL, Value::Unsigned(5));
    p.values.insert(attr::SECRET, Value::Unsigned(1));
    p.values.insert(attr::LIMIT, Value::Unsigned(3));
    p.values.insert(attr::WRITE_ONLY, Value::Unsigned(0));
    p.values.insert(attr::ADMIN_ONLY, Value::Unsigned(0));
    p.values.insert(attr::FIXED, Value::Unsigned(7));
    p.values.insert(attr::BIG, Value::Array(Vec::new()));
    p.values.insert(attr::CUSTOM, Value::Unsigned(1));
    p
}

/// Fabric 1: ADMIN administers, OPERATOR operates everything, VIEWER
/// views endpoint 1 only; group 7 operates. Fabric 2: STRANGER
/// administers.
pub fn acl() -> AccessControlCluster {
    let mut ac = AccessControlCluster::new(
        Limits {
            subjects_per_entry: 4,
            targets_per_entry: 3,
            entries_per_fabric: 8,
        },
        0,
    );
    let e = |fabric, privilege, auth_mode, subjects: &[u64], targets: Vec<Target>| Entry {
        fabric_index: fabric,
        privilege,
        auth_mode,
        subjects: subjects.to_vec(),
        targets,
        auxiliary: None,
    };
    ac.state.acl = vec![
        e(1, Privilege::Administer, AuthMode::Case, &[ADMIN], vec![]),
        e(1, Privilege::Operate, AuthMode::Case, &[OPERATOR], vec![]),
        e(
            1,
            Privilege::View,
            AuthMode::Case,
            &[VIEWER],
            vec![Target {
                cluster: None,
                endpoint: Some(1),
                device_type: None,
            }],
        ),
        e(
            1,
            Privilege::Operate,
            AuthMode::Group,
            &[u64::from(GROUP)],
            vec![],
        ),
        e(
            2,
            Privilege::Administer,
            AuthMode::Case,
            &[STRANGER],
            vec![],
        ),
    ];
    ac
}

pub fn model() -> (DataModel, [Arc<Mutex<ProbeData>>; 2]) {
    let shared = [
        Arc::new(Mutex::new(probe_data())),
        Arc::new(Mutex::new(probe_data())),
    ];
    let mut m = DataModel::default();
    let ac = ClusterInstance::new(&access_control::DEF, &InstanceConfig::default(), 100)
        .expect("acl instance");
    let mut ep0 = Endpoint::default();
    ep0.clusters.insert(
        access_control::ID,
        Cluster {
            instance: ac,
            server: None,
        },
    );
    m.endpoints.insert(0, ep0);
    for (i, (e, v)) in [(1u16, 1000u32), (2, 2000)].into_iter().enumerate() {
        let mut ep = Endpoint {
            device_types: vec![(0x0100, 1)],
            ..Default::default()
        };
        let server = Probe(shared[i].clone());
        ep.clusters.insert(
            PROBE,
            Cluster {
                instance: probe_instance(v),
                server: Some(Box::new(server)),
            },
        );
        m.endpoints.insert(e, ep);
    }
    let custom =
        ClusterInstance::new(&CUSTOM_DEF, &InstanceConfig::default(), 3000).expect("custom");
    m.endpoints.get_mut(&2).unwrap().clusters.insert(
        CUSTOM,
        Cluster {
            instance: custom,
            server: Some(Box::new(Custom)),
        },
    );
    m.groups.insert((1, GROUP), BTreeSet::from([1, 2]));
    m.configuration_version = 5;
    (m, shared)
}

pub type Node = Engine<u32, u8>;

/// A node, its transport, the time, and the test clusters' data on
/// endpoints 1 and 2.
pub struct Fx {
    pub n: Node,
    pub net: Net,
    pub now: Instant,
    pub probes: [Arc<Mutex<ProbeData>>; 2],
}

impl Fx {
    pub fn new() -> Self {
        Self::with(Config::default())
    }

    pub fn with(config: Config) -> Self {
        let now = Instant::now();
        let (log, _) = EventLog::new(0, 1000, 64 * 1024);
        let (m, probes) = model();
        Self {
            n: Engine::new(m, acl(), log, config, now),
            net: Net::default(),
            now,
            probes,
        }
    }

    /// The test cluster's data on an endpoint (1 or 2).
    pub fn probe(&self, endpoint: u16) -> std::sync::MutexGuard<'_, ProbeData> {
        self.probes[usize::from(endpoint) - 1].lock().unwrap()
    }

    pub fn send<M: ActionMessage>(&mut self, x: u32, peer: &Peer<u8>, m: &M) {
        self.n.receive(
            &mut self.net,
            x,
            peer,
            M::OPCODE as u8,
            &m.encode(),
            self.now,
        );
    }

    pub fn version(&self, endpoint: u16, cluster: u32) -> u32 {
        self.n
            .model
            .cluster(endpoint, cluster)
            .unwrap()
            .instance
            .data_version
    }
}

#[derive(Debug, Clone)]
pub struct Sent {
    pub exchange: u32,
    pub opcode: Opcode,
    pub payload: Vec<u8>,
}

/// A transport that records.
pub struct Net {
    pub sent: Vec<Sent>,
    pub closed: Vec<u32>,
    pub opened: Vec<(u8, u32)>,
    pub next: u32,
    pub budget: usize,
    pub fail: bool,
    /// Sessions a subscriber moved to, for preferred_session.
    pub moved: BTreeMap<u8, u8>,
}

impl Default for Net {
    fn default() -> Self {
        Self {
            sent: Vec::new(),
            closed: Vec::new(),
            opened: Vec::new(),
            next: 1000,
            budget: 1024,
            fail: false,
            moved: BTreeMap::new(),
        }
    }
}

impl Transport<u32, u8> for Net {
    fn send(&mut self, exchange: u32, opcode: Opcode, payload: Vec<u8>) -> Result<(), SendFailed> {
        if self.fail {
            return Err(SendFailed);
        }
        self.sent.push(Sent {
            exchange,
            opcode,
            payload,
        });
        Ok(())
    }
    fn open(&mut self, session: u8) -> Option<u32> {
        self.next += 1;
        self.opened.push((session, self.next));
        Some(self.next)
    }
    fn close(&mut self, exchange: u32) {
        self.closed.push(exchange);
    }
    fn max_payload(&self, _exchange: u32) -> usize {
        self.budget
    }
    fn preferred_session(&self, session: u8) -> u8 {
        self.moved.get(&session).copied().unwrap_or(session)
    }
}

impl Net {
    pub fn take(&mut self) -> Vec<Sent> {
        std::mem::take(&mut self.sent)
    }
    pub fn last<M: ActionMessage>(&self) -> M {
        let s = self.sent.last().expect("something sent");
        assert_eq!(s.opcode, M::OPCODE, "opcode of last message");
        M::decode(&s.payload).expect("decodes")
    }
    pub fn only<M: ActionMessage>(&mut self) -> M {
        assert_eq!(
            self.sent.len(),
            1,
            "one message sent: {:?}",
            self.sent.iter().map(|s| s.opcode).collect::<Vec<_>>()
        );
        let m = self.last();
        self.sent.clear();
        m
    }
    pub fn status(&mut self) -> Status {
        self.only::<weft_im::StatusResponse>().status
    }
}

pub fn case(node: u64, fabric: u8) -> Peer<u8> {
    Peer {
        session: 1,
        isd: SubjectDescriptor::case(node, &[], fabric, None),
        local_node: Some(LOCAL),
        peer_node: Some(node),
        large_transport: false,
        group: None,
        context: None,
    }
}

pub fn group(fabric: u8, g: u16) -> Peer<u8> {
    Peer {
        session: 9,
        isd: SubjectDescriptor::group(g, fabric, true),
        local_node: Some(LOCAL),
        peer_node: None,
        large_transport: false,
        group: Some(g),
        context: None,
    }
}

pub fn pase() -> Peer<u8> {
    Peer {
        session: 3,
        isd: SubjectDescriptor::pase(0),
        local_node: None,
        peer_node: None,
        large_transport: false,
        group: None,
        context: None,
    }
}

pub fn note(text: u64, hidden: u64) -> Value {
    Value::Structure(vec![
        Element::new(Tag::Context(1), Value::Unsigned(text)),
        Element::new(Tag::Context(2), Value::Unsigned(hidden)),
    ])
}

pub fn field(v: &Value, tag: u8) -> Option<&Value> {
    match v {
        Value::Structure(m) => m
            .iter()
            .find(|e| e.tag == Tag::Context(tag))
            .map(|e| &e.value),
        _ => None,
    }
}

pub fn accessing(f: u8) -> Accessing {
    Accessing(f)
}
