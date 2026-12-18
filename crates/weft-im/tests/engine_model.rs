//! Chapter 7 data model rules as the engine applies them: privileges,
//! timed access, data versions, cluster-specific status codes, Node
//! Configuration Changes.

mod support;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use support::*;
use weft_im::acl::{AuthMode, Entry};
use weft_im::engine::Notice;
use weft_im::engine::model::{Cluster, ClusterServer, Invoked, Request, WriteOp};
use weft_im::model::cluster::*;
use weft_im::model::types::{Constraint, DataType, Field, Kind, StructDef, t};
use weft_im::model::{DATA_MODEL_REVISION, effective_data_model_revision};
use weft_im::*;
use weft_tlv::{Element, Tag, Value};

const LEVELS: u32 = 0x0043;
const EP: u16 = 3;
const MANAGER: u64 = 0x5555;
const LOOKER: u64 = 0x6666;

const LEVEL: [Privilege; 4] = [
    Privilege::View,
    Privilege::Operate,
    Privilege::Manage,
    Privilege::Administer,
];

/// Attribute n and command n need privilege LEVEL[n]; an attribute that
/// needs View to read needs Operate to write (CORE-7.6-009).
static PAIR_FIELDS: [Field; 2] = [
    Field {
        id: 0,
        name: "Left",
        ty: &t::UINT8,
        conformance: "M",
        fabric_sensitive: false,
    },
    Field {
        id: 1,
        name: "Right",
        ty: &t::UINT8,
        conformance: "M",
        fabric_sensitive: false,
    },
];
static PAIR: StructDef = StructDef {
    name: "Pair",
    fields: &PAIR_FIELDS,
    fabric_scoped: false,
};
static PAIR_T: DataType = DataType {
    kind: Kind::Struct(&PAIR),
    nullable: false,
    constraint: Constraint::All,
};

static ATTRS: [AttributeDef; 5] = [
    AttributeDef::rw(0, "A0", &t::UINT8, "M")
        .access(Some(Privilege::View), Some(Privilege::Operate)),
    AttributeDef::rw(1, "A1", &t::UINT8, "M")
        .access(Some(Privilege::Operate), Some(Privilege::Operate)),
    AttributeDef::rw(2, "A2", &t::UINT8, "M")
        .access(Some(Privilege::Manage), Some(Privilege::Manage)),
    AttributeDef::rw(3, "A3", &t::UINT8, "M")
        .access(Some(Privilege::Administer), Some(Privilege::Administer)),
    AttributeDef::rw(4, "Pair", &PAIR_T, "M"),
];

static COMMANDS: [CommandDef; 5] = [
    CommandDef::request(0, "C0", Response::Status, &[], "M").privilege(Privilege::View),
    CommandDef::request(1, "C1", Response::Status, &[], "M"),
    CommandDef::request(2, "C2", Response::Status, &[], "M").privilege(Privilege::Manage),
    CommandDef::request(3, "C3", Response::Status, &[], "M").privilege(Privilege::Administer),
    CommandDef::request(4, "Refuse", Response::Status, &[], "M"),
];

static DEF: ClusterDef = ClusterDef {
    id: LEVELS,
    name: "Levels",
    revision: 1,
    classification: Classification::Application,
    quality: 0,
    features: &[],
    attributes: &ATTRS,
    commands: &COMMANDS,
    events: &[],
};

struct Levels(Arc<Mutex<BTreeMap<u32, Value>>>);

impl ClusterServer for Levels {
    fn read(&self, _: &Request<'_>, a: u32) -> Result<Value, Status> {
        self.0
            .lock()
            .unwrap()
            .get(&a)
            .cloned()
            .ok_or(Status::FAILURE)
    }
    fn write(&mut self, req: &mut Request<'_>, a: u32, op: WriteOp) -> Result<(), StatusIB> {
        let WriteOp::Replace(v) = op else {
            return Err(StatusIB::new(Status::INVALID_ACTION));
        };
        // The engine records the change of a written attribute itself.
        let _ = req;
        self.0.lock().unwrap().insert(a, v);
        Ok(())
    }
    fn invoke(&mut self, _: &mut Request<'_>, c: u32, _: &Value) -> Invoked {
        match c {
            // A cluster-specific code, associated with FAILURE by default.
            4 => Invoked::Status(StatusIB::cluster(0x02)),
            _ => Invoked::Status(StatusIB::new(Status::SUCCESS)),
        }
    }
}

fn fx() -> Fx {
    let mut fx = Fx::new();
    let mut values: BTreeMap<u32, Value> = (0..4).map(|a| (a, Value::Unsigned(1))).collect();
    values.insert(4, pair(1, 2));
    let values = Arc::new(Mutex::new(values));
    let mut ep = weft_im::engine::model::Endpoint {
        device_types: vec![(0x0100, 1)],
        ..Default::default()
    };
    let instance = ClusterInstance::new(&DEF, &InstanceConfig::default(), 77).unwrap();
    ep.clusters.insert(
        LEVELS,
        Cluster {
            instance,
            server: Some(Box::new(Levels(values))),
        },
    );
    fx.n.model.endpoints.insert(EP, ep);
    let e = |privilege, subject| Entry {
        fabric_index: 1,
        privilege,
        auth_mode: AuthMode::Case,
        subjects: vec![subject],
        targets: vec![],
        auxiliary: None,
    };
    fx.n.access_control
        .state
        .acl
        .push(e(Privilege::Manage, MANAGER));
    fx.n.access_control
        .state
        .acl
        .push(e(Privilege::View, LOOKER));
    fx
}

fn read_status(fx: &mut Fx, subject: u64, a: u32) -> Status {
    let req = ReadRequest {
        attribute_requests: vec![AttributePath::new(EP, LEVELS, a)],
        fabric_filtered: true,
        ..Default::default()
    };
    fx.send(1, &case(subject, 1), &req);
    let r: ReportData = fx.net.only();
    match &r.attribute_reports[0] {
        AttributeReport::Data(_) => Status::SUCCESS,
        AttributeReport::Status(s) => s.status.status,
    }
}

fn write_status(fx: &mut Fx, subject: u64, a: u32, timed: bool) -> Status {
    let req = WriteRequest {
        timed_request: timed,
        write_requests: vec![AttributeData {
            data_version: None,
            path: AttributePath::new(EP, LEVELS, a),
            data: Value::Unsigned(2),
        }],
        ..Default::default()
    };
    fx.send(2, &case(subject, 1), &req);
    let r: WriteResponse = fx.net.only();
    r.write_responses[0].status.status
}

fn invoke(fx: &mut Fx, subject: u64, c: u32) -> CommandStatus {
    let req = InvokeRequest {
        invoke_requests: vec![CommandData {
            path: CommandPath::new(EP, LEVELS, c),
            fields: None,
            command_ref: None,
        }],
        ..Default::default()
    };
    fx.send(3, &case(subject, 1), &req);
    let r: InvokeResponseMessage = fx.net.only();
    match &r.invoke_responses[0] {
        InvokeResponse::Status(s) => *s,
        d => panic!("{d:?}"),
    }
}

// req: CORE-7.6.1-001, CORE-7.6.3-001, CORE-7.6.6-001, CORE-7.6.7-001, CORE-7.6.8-001, CORE-7.6.9-001, CORE-7.6-007, CORE-7.6-008
#[test]
fn each_privilege_grants_the_elements_that_need_it() {
    let mut fx = fx();
    assert_eq!(DEF.check(), Vec::<String>::new());
    // Subjects granted View, Operate, Manage and Administer on endpoint 3.
    let subjects = [LOOKER, OPERATOR, MANAGER, ADMIN];
    for (held, &s) in subjects.iter().enumerate() {
        for (needed, _) in LEVEL.iter().enumerate() {
            let ok = held >= needed;
            let want = |ok| {
                if ok {
                    Status::SUCCESS
                } else {
                    Status::UNSUPPORTED_ACCESS
                }
            };
            assert_eq!(
                read_status(&mut fx, s, needed as u32),
                want(ok),
                "read {needed} as {held}"
            );
            // Writing A0 needs Operate.
            let w = held >= needed.max(1);
            assert_eq!(
                write_status(&mut fx, s, needed as u32, false),
                want(w),
                "write {needed} as {held}"
            );
            // Invoke first needs Operate whatever the command's own
            // privilege (8.8.2.3 step 5.b.i); see the development notes on
            // CORE-7.6.6-001.
            let i = held >= needed.max(1);
            assert_eq!(
                invoke(&mut fx, s, needed as u32).status.status,
                want(i),
                "invoke {needed} as {held}"
            );
        }
    }
}

// req: CORE-7.6.10-001, CORE-7.6.10-003, CORE-7.6.10-004
#[test]
fn timed_elements_refuse_untimed_interactions() {
    // The Probe cluster's Secret attribute and Arm command are timed.
    let mut fx = Fx::new();
    let op = case(OPERATOR, 1);
    let w = WriteRequest {
        write_requests: vec![AttributeData {
            data_version: None,
            path: AttributePath::new(1, PROBE, attr::SECRET),
            data: Value::Unsigned(2),
        }],
        ..Default::default()
    };
    fx.send(1, &op, &w);
    let r: WriteResponse = fx.net.only();
    assert_eq!(
        r.write_responses[0].status.status,
        Status::NEEDS_TIMED_INTERACTION
    );
    let i = InvokeRequest {
        invoke_requests: vec![CommandData {
            path: CommandPath::new(1, PROBE, cmd::ARM),
            fields: None,
            command_ref: None,
        }],
        ..Default::default()
    };
    fx.send(2, &op, &i);
    let r: InvokeResponseMessage = fx.net.only();
    let InvokeResponse::Status(s) = &r.invoke_responses[0] else {
        panic!()
    };
    assert_eq!(s.status.status, Status::NEEDS_TIMED_INTERACTION);
    // Within a Timed interaction both go through.
    fx.send(3, &op, &TimedRequest { timeout_ms: 500 });
    assert_eq!(fx.net.status(), Status::SUCCESS);
    fx.send(
        3,
        &op,
        &WriteRequest {
            timed_request: true,
            ..w
        },
    );
    let r: WriteResponse = fx.net.only();
    assert_eq!(r.write_responses[0].status.status, Status::SUCCESS);
}

// req: CORE-7.10.3-004, CORE-7.19.1.8-004
#[test]
fn any_change_of_attribute_data_moves_the_data_version() {
    let mut fx = fx();
    let v0 = fx.version(EP, LEVELS);
    assert_eq!(write_status(&mut fx, ADMIN, 0, false), Status::SUCCESS);
    let v1 = fx.version(EP, LEVELS);
    assert_ne!(v0, v1);
    // A read changes nothing.
    read_status(&mut fx, ADMIN, 0);
    assert_eq!(fx.version(EP, LEVELS), v1);
    // A list's entries changing moves it too.
    let before = fx.version(1, PROBE);
    let w = WriteRequest {
        write_requests: vec![AttributeData {
            data_version: None,
            path: AttributePath::new(1, PROBE, attr::NOTES),
            data: Value::Array(vec![]),
        }],
        ..Default::default()
    };
    fx.send(4, &case(ADMIN, 1), &w);
    let _: WriteResponse = fx.net.only();
    assert_ne!(fx.version(1, PROBE), before);
    // So does a change the device makes itself.
    let before = fx.version(1, PROBE);
    fx.n.changed(1, PROBE, attr::ON_OFF);
    assert_ne!(fx.version(1, PROBE), before);
}

// req: CORE-7.10.7-001, CORE-7.10.7-002, CORE-7.10.7-003, CORE-7.10.7-004, CORE-7.10.7-006, CORE-7.10.7-008, CORE-7.10.7-009
#[test]
fn a_cluster_specific_status_comes_with_its_path_and_failure() {
    let mut fx = fx();
    let s = invoke(&mut fx, ADMIN, 4);
    // The path to the cluster instance, FAILURE, and the code; the global
    // and cluster-specific codes are separate fields of the StatusIB.
    assert_eq!(s.path, CommandPath::new(EP, LEVELS, 4));
    assert_eq!(s.status.status, Status::FAILURE);
    assert_eq!(s.status.cluster_status, Some(0x02));
    assert_eq!(StatusIB::cluster_success(0x03).status, Status::SUCCESS);
    // A condition common to all clusters is a global code.
    assert_eq!(
        invoke(&mut fx, LOOKER, 4).status,
        StatusIB::new(Status::UNSUPPORTED_ACCESS)
    );
    // Status Response actions carry a global code only.
    fx.send(
        5,
        &case(ADMIN, 1),
        &StatusResponse {
            status: Status::SUCCESS,
        },
    );
    assert_eq!(fx.net.status(), Status::INVALID_ACTION);
}

// req: CORE-7.7.2-002, CORE-7.7.2-004
#[test]
fn a_configuration_change_to_fixed_data_moves_configuration_version_once() {
    let mut fx = Fx::new();
    let v = fx.n.model.configuration_version;
    fx.n.take_notices();
    // Non-Fixed data: no configuration change.
    fx.n.configuration_changed(&[(1, PROBE, attr::ON_OFF)]);
    assert_eq!(fx.n.model.configuration_version, v);
    fx.n.take_notices();
    // Fixed data on two endpoints, one change.
    fx.n.configuration_changed(&[
        (1, PROBE, attr::FIXED),
        (2, PROBE, attr::FIXED),
        (1, PROBE, attr::LEVEL),
    ]);
    assert_eq!(fx.n.model.configuration_version, v + 1);
    assert_eq!(
        fx.n.take_notices(),
        vec![Notice::ConfigurationVersion(v + 1)]
    );
}

// req: CORE-7.12.1-001
#[test]
fn configuration_and_nonvolatile_data_is_handed_over_to_persist() {
    let mut fx = fx();
    fx.n.take_notices();
    // A write to a writable attribute: configuration data.
    assert_eq!(write_status(&mut fx, ADMIN, 2, false), Status::SUCCESS);
    assert_eq!(
        fx.n.take_notices(),
        vec![Notice::Persist {
            endpoint: EP,
            cluster: LEVELS,
            attribute: 2
        }]
    );
    // Device state that is neither writable nor N: nothing to persist.
    fx.n.changed(1, PROBE, attr::LEVEL);
    assert!(fx.n.take_notices().is_empty());
}

// req: CORE-7.10.3-003
#[test]
fn publishing_starts_each_data_version_at_random() {
    let mut fx = Fx::new();
    let mut next = 0x1234_5678u32;
    fx.n.model.publish(|| {
        next = next.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        next
    });
    let versions: std::collections::BTreeSet<u32> =
        fx.n.model
            .endpoints
            .values()
            .flat_map(|e| e.clusters.values().map(|c| c.instance.data_version))
            .collect();
    // Four cluster instances, four values from the source.
    assert_eq!(versions.len(), 4);
    assert!(!versions.contains(&1000) && !versions.contains(&2000));
}

// req: CORE-7.1.1-001
#[test]
fn data_model_revision_one_is_sixteen() {
    assert_eq!(effective_data_model_revision(1), 16);
    assert_eq!(effective_data_model_revision(17), 17);
    assert_eq!(DATA_MODEL_REVISION, 21);
}

fn pair(l: u64, r: u64) -> Value {
    Value::Structure(vec![
        Element::new(Tag::Context(0), Value::Unsigned(l)),
        Element::new(Tag::Context(1), Value::Unsigned(r)),
    ])
}

// req: CORE-7.19.1.9-005, CORE-7.19.1.9-006, CORE-7.19.1.9-007, CORE-7.6-004, CORE-7.6-005
#[test]
fn a_struct_is_written_whole_and_its_field_changes_are_reported() {
    let mut fx = fx();
    let op = case(OPERATOR, 1);
    let sub = SubscribeRequest {
        min_interval_floor: 0,
        max_interval_ceiling: 60,
        attribute_requests: vec![AttributePath::new(EP, LEVELS, 4)],
        fabric_filtered: true,
        ..Default::default()
    };
    fx.send(9, &op, &sub);
    let _: ReportData = fx.net.only();
    fx.send(
        9,
        &op,
        &StatusResponse {
            status: Status::SUCCESS,
        },
    );
    let _: SubscribeResponse = fx.net.only();
    // One field updated: the struct is written whole with it changed.
    let w = WriteRequest {
        write_requests: vec![AttributeData {
            data_version: None,
            path: AttributePath::new(EP, LEVELS, 4),
            data: pair(1, 9),
        }],
        ..Default::default()
    };
    fx.send(10, &op, &w);
    let r: WriteResponse = fx.net.only();
    assert_eq!(r.write_responses[0].status.status, Status::SUCCESS);
    // A struct missing a field is not a struct of this type.
    let half = Value::Structure(vec![Element::new(Tag::Context(0), Value::Unsigned(1))]);
    fx.send(
        11,
        &op,
        &WriteRequest {
            write_requests: vec![AttributeData {
                data: half,
                ..w.write_requests[0].clone()
            }],
            ..Default::default()
        },
    );
    let r: WriteResponse = fx.net.only();
    assert_ne!(r.write_responses[0].status.status, Status::SUCCESS);
    // The subscriber hears of the field's change.
    fx.n.handle_timeout(&mut fx.net, fx.now);
    let r: ReportData = fx.net.only();
    let AttributeReport::Data(d) = &r.attribute_reports[0] else {
        panic!("{r:?}")
    };
    assert_eq!(d.data, pair(1, 9));
}
