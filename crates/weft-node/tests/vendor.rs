//! Manufacturer-specific clusters and elements (Core 7.17, 7.21) on an
//! application endpoint, end to end: described at run time, served like
//! the standard clusters, and held to Core's identifier rules.

mod support;

use support::NODE;
use support::wire::*;
use weft_im::engine::client::{ClientEvent, Interaction};
use weft_im::model::cluster::{Privilege, quality};
use weft_im::model::types::Constraint;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::on_off::{self as oo};
use weft_node::app::vendor::{
    VendorAttribute, VendorCluster, VendorCommand, VendorElements, VendorEvent, VendorExtension,
    VendorFeature, VendorField, VendorKind, VendorResponse, VendorType,
};
use weft_node::app::{Device, DeviceError, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const KEY: &[u8] = b"gadget";
/// A test vendor's cluster.
const CL: u32 = 0xFFF1_FC00;
const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;
const ACCEPTED: u32 = 0xFFF9;
const GENERATED: u32 = 0xFFF8;

mod a {
    pub const SENSITIVITY: u32 = 0x0000;
    pub const RAW: u32 = 0x0001;
    pub const NOTES: u32 = 0x0002;
    pub const OWN: u32 = 0xFFF1_0003;
    pub const UPTIME: u32 = 0x0004;
}

fn t(kind: VendorKind) -> VendorType {
    VendorType::of(kind)
}

fn mode() -> VendorType {
    t(VendorKind::Enum {
        bytes: 1,
        values: vec![(0, "Fast".into()), (1, "Slow".into())],
    })
}

fn cluster() -> VendorCluster {
    let note = t(VendorKind::Struct {
        name: "NoteStruct".into(),
        fields: vec![VendorField::new(
            0,
            "Text",
            t(VendorKind::String).constrained(Constraint::Max(32)),
        )],
        fabric_scoped: true,
    });
    VendorCluster {
        id: CL,
        name: "Gadget Extras".into(),
        revision: 2,
        features: vec![VendorFeature {
            bit: 0,
            code: "XTRA".into(),
            name: "Extras".into(),
        }],
        feature_map: 1,
        elements: VendorElements {
            attributes: vec![
                VendorAttribute::writable(
                    a::SENSITIVITY,
                    "Sensitivity",
                    t(VendorKind::UInt(1)).constrained(Constraint::Range(1, 10)),
                )
                .value(Value::Unsigned(5))
                .quality(quality::NON_VOLATILE),
                VendorAttribute::read_only(a::RAW, "Raw", t(VendorKind::UInt(2))),
                VendorAttribute {
                    fabric_scoped: true,
                    ..VendorAttribute::writable(
                        a::NOTES,
                        "Notes",
                        t(VendorKind::List(Box::new(note))),
                    )
                    .access(Some(Privilege::View), Some(Privilege::Manage))
                },
                VendorAttribute::read_only(a::OWN, "Own", t(VendorKind::Bool)),
                VendorAttribute::read_only(a::UPTIME, "Uptime", t(VendorKind::UInt(4)))
                    .quality(quality::CHANGES_OMITTED),
            ],
            commands: vec![
                VendorCommand::new(0x00, "Reset", vec![]),
                VendorCommand::new(
                    0x01,
                    "Measure",
                    vec![
                        VendorField::new(0, "Mode", mode()),
                        VendorField::new(0xFFF1_0001, "Extra", t(VendorKind::Bool)).optional(),
                    ],
                )
                .answered_by(0x02),
            ],
            responses: vec![VendorResponse::new(
                0x02,
                "MeasureResponse",
                vec![VendorField::new(0, "Value", t(VendorKind::Int(4)))],
            )],
            events: vec![
                VendorEvent::new(
                    0x00,
                    "Tamper",
                    weft_im::ib::Priority::Critical,
                    vec![VendorField::new(0, "Count", t(VendorKind::UInt(1)))],
                ),
                VendorEvent {
                    fabric_sensitive: true,
                    ..VendorEvent::new(
                        0x01,
                        "Hello",
                        weft_im::ib::Priority::Info,
                        vec![VendorField::new(0, "Text", t(VendorKind::String))],
                    )
                },
            ],
        },
    }
}

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn expose(w: &mut World, d: Device) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(KEY, e, now).unwrap()
}

fn setup(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let n = expose(&mut w, d);
    w.node.take_effects();
    T { w, a, c, n }
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

fn c(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

fn list(v: Value) -> Vec<u64> {
    let Value::Array(m) = v else { panic!("{v:?}") };
    m.into_iter()
        .map(|e| match e.value {
            Value::Unsigned(n) => n,
            v => panic!("{v:?}"),
        })
        .collect()
}

impl T {
    fn rd(&mut self, cl: u32, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, cl, at)
    }

    fn wr(&mut self, cl: u32, at: u32, v: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .write(a, c, AttributePath::new(n, cl, at), v)
            .unwrap()[0]
    }

    fn start(&mut self, cl: u32, cmd: u32, fields: Value) -> Interaction {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.start_invoke_at(a, c, n, cl, cmd, fields, None)
    }

    fn answer(&mut self, i: Interaction) -> InvokeResponse {
        let a = self.a;
        self.w
            .events_of(a, i)
            .into_iter()
            .find_map(|e| match e {
                ClientEvent::InvokeResponse(_, r) => Some(r),
                _ => None,
            })
            .expect("answered")
    }

    fn report(&mut self, cl: u32, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(KEY, cl, at, v, now).is_ok();
        self.w.pump();
        r
    }

    fn event(&mut self, cl: u32, ev: u32, fields: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_event(KEY, cl, ev, fields, now).is_ok();
        self.w.pump();
        r
    }
}

// The described cluster is served: its ID shows in the Descriptor, its
// global attributes list exactly the described elements, and every
// attribute reads its starting value or its type's fallback.
// req: CORE-7.19.2.30-001, CORE-7.19.2.31-001, CORE-7.19.2.34-001, CORE-7.21.2.2-001, CORE-7.21.2.2-002
#[test]
fn a_vendor_cluster_is_served() {
    let mut t = setup(Device::new().with_vendor_cluster(&cluster()));
    let servers = list(t.rd(0x001D, 0x0001).unwrap());
    assert!(servers.contains(&u64::from(CL)));
    assert_eq!(t.rd(CL, CLUSTER_REVISION), Ok(u(2)));
    assert_eq!(t.rd(CL, FEATURE_MAP), Ok(u(1)));
    let attrs = list(t.rd(CL, ATTRIBUTE_LIST).unwrap());
    for id in [a::SENSITIVITY, a::RAW, a::NOTES, a::OWN, a::UPTIME] {
        assert!(attrs.contains(&u64::from(id)), "{id:#x}");
    }
    assert_eq!(list(t.rd(CL, ACCEPTED).unwrap()), vec![0, 1]);
    assert_eq!(list(t.rd(CL, GENERATED).unwrap()), vec![2]);
    assert_eq!(t.rd(CL, a::SENSITIVITY), Ok(u(5)));
    assert_eq!(t.rd(CL, a::RAW), Ok(u(0)));
    assert_eq!(t.rd(CL, a::OWN), Ok(Value::Bool(false)));
    assert_eq!(t.rd(CL, a::NOTES), Ok(Value::Array(vec![])));
    assert_eq!(t.rd(CL, 0x0009), Err(Status::UNSUPPORTED_ATTRIBUTE));
    // A description that comes back with other starting values or
    // another FeatureMap (a bridged device rejoining in another state)
    // is served from the definition made the first time, so the node does
    // not grow with each return; one with other elements gets its own.
    let w = World::new(CommissioningFlow::Standard);
    let def = |c: &VendorCluster| {
        let (_, clusters) = w.node.device(Device::new().with_vendor_cluster(c)).unwrap();
        let cl = clusters.into_iter().find(|(id, _)| *id == CL).unwrap().1;
        cl.instance.def as *const weft_im::model::cluster::ClusterDef
    };
    let first = def(&cluster());
    let mut again = cluster();
    again.elements.attributes[0].value = Some(u(9));
    again.feature_map = 0;
    assert_eq!(def(&again), first);
    let mut other = cluster();
    other.elements.attributes[1].name = "Cooked".into();
    assert_ne!(def(&other), first);
}

// A client's write is checked against the described type, access and
// constraint, kept, and handed to the application; the thing's own
// values come by report_attribute, checked the same way. A fabric-scoped
// list keeps each fabric's entries apart.
// req: CORE-9.12.4.1-001, CORE-9.12.4.2-001
#[test]
fn writes_and_reports() {
    let mut t = setup(Device::new().with_vendor_cluster(&cluster()));
    assert_eq!(t.wr(CL, a::SENSITIVITY, u(7)), Status::SUCCESS);
    assert_eq!(
        t.w.node.take_effects(),
        vec![(
            t.n,
            Effect::Written {
                cluster: CL,
                attribute: a::SENSITIVITY,
                value: u(7)
            }
        )]
    );
    assert_eq!(t.rd(CL, a::SENSITIVITY), Ok(u(7)));
    assert_eq!(t.wr(CL, a::SENSITIVITY, u(11)), Status::CONSTRAINT_ERROR);
    assert_eq!(t.wr(CL, a::RAW, u(1)), Status::UNSUPPORTED_WRITE);
    assert_eq!(t.rd(CL, a::SENSITIVITY), Ok(u(7)));
    // The thing's own values.
    assert!(t.report(CL, a::RAW, u(1234)));
    assert_eq!(t.rd(CL, a::RAW), Ok(u(1234)));
    assert!(!t.report(CL, a::RAW, u(70000)));
    assert!(!t.report(CL, a::RAW, Value::Bool(true)));
    assert!(t.report(CL, a::SENSITIVITY, u(3)));
    assert_eq!(t.rd(CL, a::SENSITIVITY), Ok(u(3)));
    assert!(t.report(CL, a::UPTIME, u(99)));
    assert_eq!(t.rd(CL, a::UPTIME), Ok(u(99)));
    // A fabric-scoped list.
    let note = |s: &str| Element::anonymous(Value::Structure(vec![c(0, Value::Utf8(s.into()))]));
    assert_eq!(
        t.wr(CL, a::NOTES, Value::Array(vec![note("one"), note("two")])),
        Status::SUCCESS
    );
    let Ok(Value::Array(notes)) = t.rd(CL, a::NOTES) else {
        panic!()
    };
    assert_eq!(notes.len(), 2);
    assert_eq!(support::field(&notes[0].value, 0xFE), Some(&u(1)));
}

// Commands go to the application as DeviceCommands with their fields,
// a manufacturer's field under its fully-qualified tag, whether or not
// the device follows its thing; the client's answer waits for the
// application: a status, or the response command with the fields the
// application gives.
// req: CORE-10.3.10-002, CORE-7.19.2.32-001
#[test]
fn commands_reach_the_application() {
    let mut t = setup(Device::new().with_vendor_cluster(&cluster()));
    let i = t.start(CL, 0x00, Value::Structure(vec![]));
    let cmds = t.w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    assert_eq!((cmds[0].1.cluster, cmds[0].1.command), (CL, 0x00));
    let now = t.w.now;
    assert!(
        t.w.node
            .complete_command(cmds[0].1.ticket, Ok(()), now)
            .unwrap()
    );
    t.w.pump();
    assert_eq!(support::status(&t.answer(i)), StatusIB::SUCCESS);
    // Measure, with the manufacturer's own field.
    let extra = Element::new(
        Tag::FullyQualified {
            vendor_id: 0xFFF1,
            profile: 0,
            tag: 1,
        },
        Value::Bool(true),
    );
    let (a, s, n) = (t.a, t.c, t.n);
    let i = t.w.start_invoke_at(
        a,
        s,
        n,
        CL,
        0x01,
        Value::Structure(vec![c(0, u(1)), extra.clone()]),
        Some(0x02),
    );
    let cmds = t.w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    assert_eq!(cmds[0].1.fields, Value::Structure(vec![c(0, u(1)), extra]));
    let now = t.w.now;
    assert!(
        t.w.node
            .complete_command_response(
                cmds[0].1.ticket,
                Value::Structure(vec![c(0, Value::Signed(-12))]),
                now
            )
            .unwrap()
    );
    t.w.pump();
    let r = support::response(&t.answer(i)).unwrap();
    assert_eq!(r.0, 0x02);
    assert_eq!(support::field(&r.1, 0), Some(&Value::Signed(-12)));
    // A field outside its type never reaches the application.
    let i = t.start(CL, 0x01, Value::Structure(vec![c(0, u(5))]));
    assert!(t.w.node.take_commands().is_empty());
    assert_eq!(
        support::status(&t.answer(i)).status,
        Status::CONSTRAINT_ERROR
    );
    // The thing failing a command fails it.
    let i = t.start(CL, 0x00, Value::Structure(vec![]));
    let cmds = t.w.node.take_commands();
    let now = t.w.now;
    t.w.node
        .complete_command(cmds[0].1.ticket, Err(Status::BUSY), now)
        .unwrap();
    t.w.pump();
    assert_eq!(support::status(&t.answer(i)).status, Status::BUSY);
}

// The thing's events are checked against their definitions and logged
// with their priority; a fabric-sensitive one goes to its fabric only.
// req: CORE-7.19.2.33-001
#[test]
fn events_from_the_thing() {
    let mut t = setup(Device::new().with_vendor_cluster(&cluster()));
    let (a, s, n) = (t.a, t.c, t.n);
    let path = EventPath {
        node: None,
        endpoint: Some(n),
        cluster: Some(CL),
        event: None,
        is_urgent: Some(true),
    };
    t.w.subscribe_event_paths(a, s, vec![path], 60).unwrap();
    t.w.take_event_reports(a);
    assert!(t.event(CL, 0x00, Value::Structure(vec![c(0, u(3))])));
    // Wrong type, unknown event, missing fabric, fabric where none goes.
    assert!(!t.event(CL, 0x00, Value::Structure(vec![c(0, Value::Bool(true))])));
    assert!(!t.event(CL, 0x07, Value::Structure(vec![])));
    let hello = Value::Structure(vec![c(0, Value::Utf8("hi".into()))]);
    assert!(!t.event(CL, 0x01, hello.clone()));
    assert!(!t.event(CL, 0x00, Value::Structure(vec![c(0, u(3)), c(0xFE, u(1))])));
    let mut mine = hello.clone();
    if let Value::Structure(m) = &mut mine {
        m.push(c(0xFE, u(1)));
    }
    assert!(t.event(CL, 0x01, mine));
    let mut theirs = hello;
    if let Value::Structure(m) = &mut theirs {
        m.push(c(0xFE, u(2)));
    }
    assert!(t.event(CL, 0x01, theirs));
    t.w.advance(std::time::Duration::ZERO);
    let got: Vec<(u32, Priority)> =
        t.w.take_event_reports(a)
            .into_iter()
            .filter_map(|r| match r {
                EventReport::Data(d) => Some((d.path.event.unwrap(), d.priority)),
                _ => None,
            })
            .collect();
    assert_eq!(
        got,
        vec![(0x00, Priority::Critical), (0x01, Priority::Info)]
    );
}

// A Non-Volatile attribute keeps its value across a restart.
// req: CORE-7.12.1-002
#[test]
fn non_volatile_values_survive_a_restart() {
    let mut t = setup(Device::new().with_vendor_cluster(&cluster()));
    assert_eq!(t.wr(CL, a::SENSITIVITY, u(9)), Status::SUCCESS);
    assert!(t.report(CL, a::RAW, u(4)));
    let T { w, .. } = t;
    let mut w = w.restart();
    let n = expose(&mut w, Device::new().with_vendor_cluster(&cluster()));
    let now = w.now;
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = support::drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).expect("case");
    let mut t = T { w, a, c, n };
    assert_eq!(t.rd(CL, a::SENSITIVITY), Ok(u(9)));
    assert_eq!(t.rd(CL, a::RAW), Ok(u(0)));
}

type Change = Box<dyn FnOnce(&mut VendorCluster)>;

fn problems(f: impl FnOnce(&mut VendorCluster)) -> Vec<String> {
    let mut c = cluster();
    f(&mut c);
    c.problems()
}

// Every identifier range of Core 7.21.2.2 is enforced for a
// manufacturer's cluster: the cluster carries a manufacturer code and
// a suffix from 0xFC00; attributes stay below 0x5000, outside the
// global range; scoped commands below 0xE0, the manufacturer's within a
// byte; events within a byte; fields below 0xE0. Elements are scoped
// or the owner's, never another manufacturer's.
// req: CORE-7.21.2.1-001, CORE-7.21.2.2-001, CORE-7.21.2.2-002, CORE-7.21.3-001, CORE-7.21.3-002, CORE-7.19.2.30-001, CORE-7.19.2.31-001, CORE-7.19.2.32-001, CORE-7.19.2.33-001, CORE-7.19.2.34-001
#[test]
fn identifier_ranges_are_enforced() {
    assert!(
        cluster().problems().is_empty(),
        "{:?}",
        cluster().problems()
    );
    let bad: Vec<Change> = vec![
        Box::new(|c| c.id = 0x0000_FC00),
        Box::new(|c| c.id = 0xFFF1_7000),
        Box::new(|c| c.id = 0xFFF5_FC00),
        Box::new(|c| c.id = 0xFFF1_FFFF),
        Box::new(|c| c.elements.attributes[1].id = 0x5000),
        Box::new(|c| c.elements.attributes[1].id = 0xFFF8),
        Box::new(|c| c.elements.attributes[1].id = 0x1234_0001),
        Box::new(|c| c.elements.attributes[1].id = a::SENSITIVITY),
        Box::new(|c| c.elements.commands[0].id = 0xE0),
        Box::new(|c| c.elements.commands[0].id = 0xFFF1_0100),
        Box::new(|c| c.elements.events[0].id = 0x0100),
        Box::new(|c| c.elements.events[0].id = 0x0002_0001),
        Box::new(|c| c.elements.commands[1].fields[0].id = 0xFE),
        Box::new(|c| c.elements.commands[1].fields[0].id = 0xE0),
        Box::new(|c| c.elements.commands[1].response = Some(0x09)),
        Box::new(|c| c.feature_map = 0b10),
        Box::new(|c| c.revision = 0),
        Box::new(|c| {
            c.elements.attributes[0].quality = quality::ATOMIC;
        }),
        // Scenes take only booleans and small unsigned values.
        Box::new(|c| {
            c.elements.attributes[2].quality = quality::SCENE;
        }),
        Box::new(|c| {
            c.elements.attributes[1].write = Some(Privilege::View);
        }),
    ];
    for (i, f) in bad.into_iter().enumerate() {
        assert!(!problems(f).is_empty(), "case {i}");
    }
    // A manufacturer's own commands use the whole byte.
    assert!(problems(|c| c.elements.commands[0].id = 0xFFF1_00E0).is_empty());
    // The node refuses to build a device with a bad description.
    let w = World::new(CommissioningFlow::Standard);
    let mut c = cluster();
    c.elements.attributes[1].id = 0x5000;
    assert!(matches!(
        w.node.device(Device::new().with_vendor_cluster(&c)),
        Err(DeviceError::Setting(CL))
    ));
}

fn extension(mc: u32) -> VendorExtension {
    VendorExtension {
        cluster: oo::ID,
        elements: VendorElements {
            attributes: vec![
                VendorAttribute::writable(mc << 16, "Glow", t(VendorKind::Bool))
                    .quality(quality::NON_VOLATILE),
            ],
            commands: vec![VendorCommand::new(
                mc << 16 | 0xE5,
                "Blink",
                vec![VendorField::new(0, "Times", t(VendorKind::UInt(1)))],
            )],
            responses: vec![],
            events: vec![VendorEvent::new(
                mc << 16,
                "Overheat",
                weft_im::ib::Priority::Critical,
                vec![],
            )],
        },
    }
}

fn light() -> Device {
    Device::new().with_on_off(oo::Config::default())
}

// Manufacturers' attributes, commands and events extend a standard
// cluster, two manufacturers on the same one; the cluster's own elements
// work as before, and the extension's are listed and served beside them.
// req: CORE-7.21.3-001, CORE-7.21.3-002
#[test]
fn extensions_of_a_standard_cluster() {
    let mut t = setup(
        light()
            .with_vendor_extension(extension(0xFFF1))
            .with_vendor_extension(extension(0xFFF2)),
    );
    let attrs = list(t.rd(oo::ID, ATTRIBUTE_LIST).unwrap());
    assert!(attrs.contains(&0xFFF1_0000) && attrs.contains(&0xFFF2_0000));
    let accepted = list(t.rd(oo::ID, ACCEPTED).unwrap());
    assert!(accepted.contains(&0xFFF1_00E5) && accepted.contains(&0x01));
    assert_eq!(
        t.wr(oo::ID, 0xFFF1_0000, Value::Bool(true)),
        Status::SUCCESS
    );
    assert_eq!(t.rd(oo::ID, 0xFFF1_0000), Ok(Value::Bool(true)));
    assert_eq!(t.rd(oo::ID, 0xFFF2_0000), Ok(Value::Bool(false)));
    assert!(t.report(oo::ID, 0xFFF2_0000, Value::Bool(true)));
    assert_eq!(t.rd(oo::ID, 0xFFF2_0000), Ok(Value::Bool(true)));
    t.w.node.take_effects();
    // The standard On command acts as ever.
    let i = t.start(oo::ID, 0x01, Value::Structure(vec![]));
    assert_eq!(support::status(&t.answer(i)), StatusIB::SUCCESS);
    assert!(
        t.w.node
            .take_effects()
            .iter()
            .any(|(_, e)| matches!(e, Effect::OnOff { on: true, .. }))
    );
    // The manufacturer's command goes to the application.
    let i = t.start(oo::ID, 0xFFF2_00E5, Value::Structure(vec![c(0, u(3))]));
    let cmds = t.w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    assert_eq!(cmds[0].1.command, 0xFFF2_00E5);
    let now = t.w.now;
    t.w.node
        .complete_command(cmds[0].1.ticket, Ok(()), now)
        .unwrap();
    t.w.pump();
    assert_eq!(support::status(&t.answer(i)), StatusIB::SUCCESS);
    assert!(t.event(oo::ID, 0xFFF1_0000, Value::Structure(vec![])));
}

// An extension's elements carry a manufacturer code, and only a standard
// cluster the device has takes one.
// req: CORE-7.21.3-001, CORE-7.21.3-002
#[test]
fn extension_rules_are_enforced() {
    assert!(extension(0xFFF1).problems().is_empty());
    let mut scoped = extension(0xFFF1);
    scoped.elements.attributes[0].id = 0x0000_0100;
    assert!(!scoped.problems().is_empty());
    let mut of_vendor = extension(0xFFF1);
    of_vendor.cluster = CL;
    assert!(!of_vendor.problems().is_empty());
    let mut high = extension(0xFFF1);
    high.elements.attributes[0].id = 0xFFF1_5000;
    assert!(!high.problems().is_empty());
    let w = World::new(CommissioningFlow::Standard);
    assert!(matches!(
        w.node.device(light().with_vendor_extension(scoped)),
        Err(DeviceError::Setting(oo::ID))
    ));
    // A cluster the device lacks.
    let mut absent = extension(0xFFF1);
    absent.cluster = 0x0008;
    assert!(matches!(
        w.node.device(light().with_vendor_extension(absent)),
        Err(DeviceError::Setting(0x0008))
    ));
}

// A manufacturer's attribute with the Scene quality takes part in the
// endpoint's scenes: stored with the standard clusters' attributes, and
// set back, for the thing to follow, when the scene is recalled.
// req: CORE-7.7.9-001
#[test]
fn scene_attributes_of_a_vendor_cluster() {
    use weft_node::app::identify::{self as idf, IdentifyType};
    use weft_node::app::scenes::{self as sc, cmd as scmd};
    let mut cl = cluster();
    cl.elements.attributes.push(
        VendorAttribute::writable(0x0010, "Glow", t(VendorKind::UInt(1))).quality(quality::SCENE),
    );
    let d = Device::new()
        .with_identify(idf::Config {
            identify_type: IdentifyType::LightOutput,
            trigger_effect: false,
        })
        .with_on_off(oo::Config::default())
        .with_groups(true)
        .with_scenes(sc::Config::default())
        .with_vendor_cluster(&cl);
    let mut t = setup(d);
    assert_eq!(t.wr(CL, 0x0010, u(40)), Status::SUCCESS);
    let (a, s, n) = (t.a, t.c, t.n);
    let ids = Value::Structure(vec![c(0, u(0)), c(1, u(1))]);
    let r =
        t.w.invoke_at(
            a,
            s,
            n,
            sc::ID,
            scmd::STORE_SCENE,
            ids.clone(),
            Some(scmd::STORE_SCENE),
        )
        .unwrap();
    let (_, v) = support::response(&r).unwrap();
    assert_eq!(support::field(&v, 0), Some(&u(0)));
    // The stored scene lists the vendor cluster's field set.
    let r =
        t.w.invoke_at(
            a,
            s,
            n,
            sc::ID,
            scmd::VIEW_SCENE,
            ids.clone(),
            Some(scmd::VIEW_SCENE),
        )
        .unwrap();
    let (_, v) = support::response(&r).unwrap();
    let Some(Value::Array(sets)) = support::field(&v, 5) else {
        panic!("{v:?}")
    };
    assert!(
        sets.iter()
            .any(|e| support::field(&e.value, 0) == Some(&u(CL.into())))
    );
    assert_eq!(t.wr(CL, 0x0010, u(90)), Status::SUCCESS);
    t.w.node.take_effects();
    let r =
        t.w.invoke_at(a, s, n, sc::ID, scmd::RECALL_SCENE, ids, None)
            .unwrap();
    assert_eq!(support::status(&r), StatusIB::SUCCESS);
    assert_eq!(t.rd(CL, 0x0010), Ok(u(40)));
    assert!(t.w.node.take_effects().contains(&(
        n,
        Effect::Written {
            cluster: CL,
            attribute: 0x0010,
            value: u(40)
        }
    )));
    // An extension takes no scene attributes.
    let mut x = extension(0xFFF1);
    x.elements.attributes[0].quality = quality::SCENE;
    assert!(!x.problems().is_empty());
}

// The node refuses to expose an endpoint whose device type or cluster
// IDs are not valid identifiers: a device type suffix above 0xBFFF, a
// manufacturer's cluster outside 0xFC00 to 0xFFFE, an invalid prefix.
// req: CORE-7.19.2.29-001, CORE-7.19.2.30-001, CORE-7.21.2.2-002
#[test]
fn endpoint_identifiers_are_checked() {
    use weft_node::device_types::Violation;
    use weft_node::runtime::ExposeError;
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    w.commission(a, NODE);
    let try_expose = |w: &mut World, dt: u32, client: Option<u32>| {
        let (_, clusters) = w
            .node
            .device(Device::new().with_vendor_cluster(&cluster()))
            .unwrap();
        let mut e = weft_im::engine::model::Endpoint {
            device_types: vec![(dt, 1)],
            ..Default::default()
        };
        e.clusters.extend(clusters);
        e.client_clusters.extend(client);
        let now = w.now;
        w.node.expose(KEY, e, now)
    };
    match try_expose(&mut w, 0xFFF1_C000, None) {
        Err(ExposeError::DeviceType(v)) => {
            assert!(v.contains(&Violation::DeviceTypeId(0xFFF1_C000)))
        }
        r => panic!("{r:?}"),
    }
    match try_expose(&mut w, 0xFFF6_0001, None) {
        Err(ExposeError::DeviceType(v)) => {
            assert!(v.contains(&Violation::DeviceTypeId(0xFFF6_0001)))
        }
        r => panic!("{r:?}"),
    }
    match try_expose(&mut w, 0xFFF1_0001, Some(0xFFF1_0006)) {
        Err(ExposeError::DeviceType(v)) => {
            assert!(v.contains(&Violation::ClusterId(0xFFF1_0006)))
        }
        r => panic!("{r:?}"),
    }
    assert!(try_expose(&mut w, 0xFFF1_BFFF, Some(0xFFF2_FC01)).is_ok());
}

// A manufacturer's own cluster holds no other manufacturer's fields:
// in its commands, responses, events or the structs of its attributes,
// a field is scoped or carries the owner's code, as other elements do.
// req: CORE-7.21.3-002, CORE-7.21.2.2-001
#[test]
fn fields_of_another_manufacturer_are_refused() {
    assert!(problems(|c| c.elements.commands[1].fields[1].id = 0xFFF2_0001).len() == 1);
    assert!(!problems(|c| c.elements.responses[0].fields[0].id = 0x0002_0000).is_empty());
    assert!(!problems(|c| c.elements.events[0].fields[0].id = 0xFFF3_0000).is_empty());
    assert!(
        !problems(|c| {
            let VendorKind::List(e) = &mut c.elements.attributes[2].ty.kind else {
                panic!()
            };
            let VendorKind::Struct { fields, .. } = &mut e.kind else {
                panic!()
            };
            fields[0].id = 0xFFF4_0000;
        })
        .is_empty()
    );
    // The owner's own code is fine.
    assert!(problems(|c| c.elements.events[0].fields[0].id = 0xFFF1_0000).is_empty());
}

// A fabric-scoped list of a manufacturer's cluster or extension keeps each
// fabric's entries apart, and a fabric that leaves takes its entries.
// req: CORE-11.10.7.2-020, CORE-7.5.3-004
#[test]
fn a_leaving_fabric_takes_its_vendor_entries() {
    // The same list on a manufacturer's cluster and on an extension.
    let mut notes = cluster().elements.attributes[2].clone();
    notes.id = 0xFFF1_0100;
    let ext = VendorExtension {
        cluster: oo::ID,
        elements: VendorElements {
            attributes: vec![notes],
            ..Default::default()
        },
    };
    let mut t = setup(
        light()
            .with_vendor_cluster(&cluster())
            .with_vendor_extension(ext),
    );
    let lists = [(CL, a::NOTES), (oo::ID, 0xFFF1_0100)];
    let note = |s: &str| Element::anonymous(Value::Structure(vec![c(0, Value::Utf8(s.into()))]));
    for (cl, at) in lists {
        assert_eq!(
            t.wr(cl, at, Value::Array(vec![note("one")])),
            Status::SUCCESS
        );
    }
    // A second fabric.
    let (a1, c1) = (t.a, t.c);
    let r =
        t.w.invoke_timed(
            a1,
            c1,
            weft_node::clusters::administrator_commissioning::ID,
            weft_node::clusters::administrator_commissioning::cmd::OPEN_COMMISSIONING_WINDOW,
            ocw_fields(300, 34567890, 1234),
        )
        .unwrap();
    assert_eq!(support::status(&r), StatusIB::SUCCESS);
    let b = t.w.admin();
    let p = t.w.pase(b, 34567890).unwrap();
    let root = OtherRoot::new(&mut t.w.drbg);
    assert_eq!(t.w.add_noc_other(b, p, &root, NODE + 1), 2);
    t.a = b;
    t.c = p;
    let (a2, c2, n) = (t.a, t.c, t.n);
    for (cl, at) in lists {
        assert_eq!(
            t.wr(cl, at, Value::Array(vec![note("two"), note("three")])),
            Status::SUCCESS
        );
        let Ok(Value::Array(mine)) = t.rd(cl, at) else {
            panic!()
        };
        assert_eq!(mine.len(), 2);
        let Ok(Value::Array(all)) = t.w.read_unfiltered_at(a2, c2, n, cl, at) else {
            panic!()
        };
        assert_eq!(all.len(), 3);
    }
    // Fabric 1 removes fabric 2.
    let _ = t.w.invoke(
        a1,
        c1,
        weft_node::clusters::operational_credentials::ID,
        weft_node::clusters::operational_credentials::cmd::REMOVE_FABRIC,
        Value::Structure(vec![c(0, u(2))]),
        Some(weft_node::clusters::operational_credentials::cmd::NOC_RESPONSE),
    );
    t.w.pump();
    for (cl, at) in lists {
        let Ok(Value::Array(left)) = t.w.read_unfiltered_at(a1, c1, n, cl, at) else {
            panic!()
        };
        assert_eq!(left.len(), 1);
        assert_eq!(support::field(&left[0].value, 0xFE), Some(&u(1)));
    }
}

// An attribute starts with a value of its type: a given starting value,
// or the type's fallback, outside the constraint refuses the
// description, on a manufacturer's cluster and on an extension.
// req: CORE-7.18.4-003, CORE-7.18.3.5-007
#[test]
fn starting_values_are_checked() {
    assert!(!problems(|c| c.elements.attributes[0].value = Some(u(11))).is_empty());
    assert!(!problems(|c| c.elements.attributes[0].value = None).is_empty());
    assert!(!problems(|c| c.elements.attributes[1].value = Some(Value::Bool(true))).is_empty());
    let long = Element::anonymous(Value::Structure(vec![
        c(0, Value::Utf8("x".repeat(33))),
        c(0xFE, u(1)),
    ]));
    assert!(
        !problems(|c| c.elements.attributes[2].value = Some(Value::Array(vec![long]))).is_empty()
    );
    let fits = Element::anonymous(Value::Structure(vec![
        c(0, Value::Utf8("x".repeat(32))),
        c(0xFE, u(1)),
    ]));
    assert!(
        problems(|c| c.elements.attributes[2].value = Some(Value::Array(vec![fits]))).is_empty()
    );
    let mut ext = extension(0xFFF1);
    ext.elements.attributes[0].value = Some(u(1));
    let w = World::new(CommissioningFlow::Standard);
    assert!(matches!(
        w.node.device(light().with_vendor_extension(ext)),
        Err(DeviceError::Setting(oo::ID))
    ));
}
