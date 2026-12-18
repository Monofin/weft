//! Mode Select (App 1.9) on an application endpoint, end to end, and the
//! Mode Select device type (DEV 11.1).

mod support;

use support::NODE;
use support::wire::*;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::mode_select::{
    self as ms, Config, ModeOption, SemanticTag, attr, cmd, feature,
};
use weft_node::app::on_off::{self as oo, feature as oof};
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn endpoint(w: &mut World, d: Device, dt: (u32, u16)) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![dt],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(b"thing", e, now).unwrap()
}

fn setup(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, s) = w.commission(a, NODE);
    let n = endpoint(&mut w, d, (0x0027, 1));
    w.node.take_effects();
    T { w, a, c: s, n }
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

impl T {
    fn rd(&mut self, cl: u32, at: u32) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, cl, at).expect("readable")
    }

    fn wr(&mut self, at: u32, v: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .write(a, c, AttributePath::new(n, ms::ID, at), v)
            .unwrap()[0]
    }

    fn invoke(&mut self, cl: u32, command: u32, fields: Vec<Element>) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self
            .w
            .invoke_at(a, c, n, cl, command, Value::Structure(fields), None)
            .expect("response");
        support::status(&r).status
    }

    fn change(&mut self, m: u64) -> Status {
        self.invoke(
            ms::ID,
            cmd::CHANGE_TO_MODE,
            vec![Element::new(Tag::Context(0), u(m))],
        )
    }

    fn report(&mut self, cl: u32, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"thing", cl, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    fn modes(&mut self) -> Vec<u8> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::Mode { cluster, mode } if cluster == ms::ID => Some(mode),
                _ => None,
            })
            .collect()
    }
}

fn wash() -> Config {
    let mut c = Config::new("Wash cycle", &["Normal", "Quick", "Delicate"]);
    c.standard_namespace = Some(0x0007);
    c.modes[1].tags = vec![
        SemanticTag {
            mfg_code: 0xFFF1,
            value: 3,
        },
        SemanticTag {
            mfg_code: 0,
            value: 1,
        },
    ];
    c.modes.push(ModeOption::new("Eco", 9));
    c
}

// The description, namespace and modes; ChangeToMode to a supported mode
// sets CurrentMode and tells the application, and anything else is an
// INVALID_COMMAND.
// req: APP-1.9-001, APP-1.9.1-001, APP-1.9.4-001, APP-1.9.5.1.1-001, APP-1.9.5.1.2-001, APP-1.9.5.1.2-002, APP-1.9.5.1.2-003, APP-1.9.6.2-001, APP-1.9.6.2-002, APP-1.9.6.3-001, APP-1.9.7.1-001, DEV-11.1.4-001, DEV-11.1.4-T001
#[test]
fn modes_and_change_to_mode() {
    let mut t = setup(Device::new().with_mode_select(wash()));
    assert_eq!(t.rd(ms::ID, CLUSTER_REVISION), u(2));
    assert_eq!(t.rd(ms::ID, FEATURE_MAP), u(0));
    assert_eq!(
        t.rd(ms::ID, attr::DESCRIPTION),
        Value::Utf8("Wash cycle".into())
    );
    assert_eq!(t.rd(ms::ID, attr::STANDARD_NAMESPACE), u(7));
    let Value::Array(modes) = t.rd(ms::ID, attr::SUPPORTED_MODES) else {
        panic!()
    };
    assert_eq!(modes.len(), 4);
    let Value::Structure(quick) = &modes[1].value else {
        panic!()
    };
    assert_eq!(quick[0].value, Value::Utf8("Quick".into()));
    assert_eq!(quick[1].value, u(1));
    let Value::Array(tags) = &quick[2].value else {
        panic!()
    };
    assert_eq!(tags.len(), 2);
    let Value::Array(attrs) = t.rd(ms::ID, ATTRIBUTE_LIST) else {
        panic!()
    };
    let attrs: Vec<_> = attrs.iter().map(|e| e.value.clone()).collect();
    assert!(!attrs.contains(&u(4)) && !attrs.contains(&u(5)));
    assert_eq!(t.rd(ms::ID, attr::CURRENT_MODE), u(0));
    assert_eq!(t.change(9), Status::SUCCESS);
    assert_eq!(t.rd(ms::ID, attr::CURRENT_MODE), u(9));
    assert_eq!(t.modes(), vec![9]);
    assert_eq!(t.change(3), Status::INVALID_COMMAND);
    assert_eq!(t.rd(ms::ID, attr::CURRENT_MODE), u(9));
    assert!(t.modes().is_empty());
    // The thing changed mode itself.
    assert!(t.report(ms::ID, attr::CURRENT_MODE, u(2)));
    assert_eq!(t.rd(ms::ID, attr::CURRENT_MODE), u(2));
    assert!(!t.report(ms::ID, attr::CURRENT_MODE, u(5)));
    assert_eq!(
        t.wr(attr::START_UP_MODE, u(1)),
        Status::UNSUPPORTED_ATTRIBUTE
    );
}

// StartUpMode: null or a supported mode, applied when the thing is
// powered up; CurrentMode is kept across a restart of the node.
// req: APP-1.9.6.5-001, APP-1.9.6.5-002, APP-1.9.6.5-003, APP-1.9.6.5-004, CORE-7.12.1-002
#[test]
fn start_up_mode() {
    let mut c = wash();
    c.start_up = Some(None);
    let mut t = setup(
        Device::new()
            .with_mode_select(c.clone())
            .powered_by_application(),
    );
    assert_eq!(t.rd(ms::ID, attr::START_UP_MODE), Value::Null);
    assert_eq!(t.wr(attr::START_UP_MODE, u(4)), Status::CONSTRAINT_ERROR);
    assert_eq!(t.wr(attr::START_UP_MODE, u(9)), Status::SUCCESS);
    assert_eq!(t.rd(ms::ID, attr::START_UP_MODE), u(9));
    assert_eq!(t.change(1), Status::SUCCESS);
    t.modes();
    let now = t.w.now;
    t.w.node.powered_up(b"thing", now).unwrap();
    assert_eq!(t.rd(ms::ID, attr::CURRENT_MODE), u(9));
    assert_eq!(t.modes(), vec![9]);
    assert_eq!(t.wr(attr::START_UP_MODE, Value::Null), Status::SUCCESS);
    assert_eq!(t.change(2), Status::SUCCESS);
    let now = t.w.now;
    t.w.node.powered_up(b"thing", now).unwrap();
    assert_eq!(t.rd(ms::ID, attr::CURRENT_MODE), u(2));
    // A restart of the node (as after an OTA) is no power-up: CurrentMode
    // and StartUpMode are as they were.
    assert_eq!(t.wr(attr::START_UP_MODE, u(0)), Status::SUCCESS);
    let T { w, .. } = t;
    let mut w = w.restart();
    let n = endpoint(
        &mut w,
        Device::new().with_mode_select(c).powered_by_application(),
        (0x0027, 1),
    );
    let now = w.now;
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = support::drbg();
    w.admins[a].join_fabric(&mut d);
    let s = w.case(a, NODE).expect("case");
    let mut t = T { w, a, c: s, n };
    assert_eq!(t.rd(ms::ID, attr::CURRENT_MODE), u(2));
    assert_eq!(t.rd(ms::ID, attr::START_UP_MODE), u(0));
}

fn with_on_off(mut c: Config) -> Device {
    c.on_mode = Some(None);
    c.start_up = Some(Some(1));
    Device::new()
        .with_on_off(oo::Config {
            features: oof::LT,
            on: false,
        })
        .with_mode_select(c)
}

// DEPONOFF: OnMode applies each time the On/Off cluster turns on, and at
// power-up when StartUpOnOff is On, ahead of StartUpMode.
// req: APP-1.9.4-001, APP-1.9.6.6-001, APP-1.9.6.6-002, APP-1.9.6.6-003, APP-1.9.6.6.1-001
#[test]
fn on_mode_follows_on_off() {
    let mut t = setup(with_on_off(wash()).powered_by_application());
    assert_eq!(t.rd(ms::ID, FEATURE_MAP), u(feature::DEPONOFF.into()));
    assert_eq!(t.rd(ms::ID, attr::ON_MODE), Value::Null);
    // Null: no effect.
    assert_eq!(t.invoke(oo::ID, oo::cmd::ON, vec![]), Status::SUCCESS);
    assert_eq!(t.rd(ms::ID, attr::CURRENT_MODE), u(0));
    assert_eq!(t.wr(attr::ON_MODE, u(7)), Status::CONSTRAINT_ERROR);
    assert_eq!(t.wr(attr::ON_MODE, u(2)), Status::SUCCESS);
    // On to on: no change.
    assert_eq!(t.invoke(oo::ID, oo::cmd::ON, vec![]), Status::SUCCESS);
    assert_eq!(t.rd(ms::ID, attr::CURRENT_MODE), u(0));
    assert_eq!(t.invoke(oo::ID, oo::cmd::OFF, vec![]), Status::SUCCESS);
    assert_eq!(t.rd(ms::ID, attr::CURRENT_MODE), u(0));
    t.modes();
    assert_eq!(t.invoke(oo::ID, oo::cmd::ON, vec![]), Status::SUCCESS);
    assert_eq!(t.rd(ms::ID, attr::CURRENT_MODE), u(2));
    assert_eq!(t.modes(), vec![2]);
    // Turned on at the thing.
    assert_eq!(t.change(0), Status::SUCCESS);
    assert!(t.report(oo::ID, oo::attr::ON_OFF, Value::Bool(false)));
    assert!(t.report(oo::ID, oo::attr::ON_OFF, Value::Bool(true)));
    assert_eq!(t.rd(ms::ID, attr::CURRENT_MODE), u(2));
    // Power-up: StartUpOnOff On, so OnMode over StartUpMode (1).
    let (a, c, n) = (t.a, t.c, t.n);
    let r =
        t.w.write(
            a,
            c,
            AttributePath::new(n, oo::ID, oo::attr::START_UP_ON_OFF),
            u(1),
        )
        .unwrap()[0];
    assert_eq!(r, Status::SUCCESS);
    assert_eq!(t.change(0), Status::SUCCESS);
    let now = t.w.now;
    t.w.node.powered_up(b"thing", now).unwrap();
    assert_eq!(t.rd(ms::ID, attr::CURRENT_MODE), u(2));
    // StartUpOnOff Off: StartUpMode.
    let r =
        t.w.write(
            a,
            c,
            AttributePath::new(n, oo::ID, oo::attr::START_UP_ON_OFF),
            u(0),
        )
        .unwrap()[0];
    assert_eq!(r, Status::SUCCESS);
    let now = t.w.now;
    t.w.node.powered_up(b"thing", now).unwrap();
    assert_eq!(t.rd(ms::ID, attr::CURRENT_MODE), u(1));
    // DEPONOFF without an On/Off cluster is refused.
    let mut c = wash();
    c.on_mode = Some(None);
    assert!(t.w.node.device(Device::new().with_mode_select(c)).is_err());
}

// On a device that follows its thing's reports, ChangeToMode goes to the
// thing and CurrentMode is what the thing reports.
// req: CORE-9.12.4.1-001, CORE-9.12.4.2-001
#[test]
fn a_following_device_reports_its_mode() {
    let mut t = setup(Device::new().with_mode_select(wash()).following_reports());
    let (a, c, n) = (t.a, t.c, t.n);
    let f = Value::Structure(vec![Element::new(Tag::Context(0), u(1))]);
    let i =
        t.w.start_invoke_at(a, c, n, ms::ID, cmd::CHANGE_TO_MODE, f, None);
    let cmds = t.w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    let command = &cmds[0].1;
    assert!(matches!(
        command.effects[..],
        [Effect::Mode {
            cluster: ms::ID,
            mode: 1
        }]
    ));
    assert_eq!(t.rd(ms::ID, attr::CURRENT_MODE), u(0));
    assert!(t.report(ms::ID, attr::CURRENT_MODE, u(1)));
    let now = t.w.now;
    assert!(
        t.w.node
            .complete_command(command.ticket, Ok(()), now)
            .unwrap()
    );
    let done = t.w.events_of(a, i).into_iter().any(|e| {
        matches!(e, weft_im::engine::client::ClientEvent::InvokeResponse(_, r)
            if support::status(&r).status == Status::SUCCESS)
    });
    assert!(done);
    assert_eq!(t.rd(ms::ID, attr::CURRENT_MODE), u(1));
    // An unsupported mode is refused at once, without the thing.
    assert_eq!(t.change(7), Status::INVALID_COMMAND);
    assert!(t.w.node.take_commands().is_empty());
}

// Configurations the cluster cannot have are refused.
// req: APP-1.9.6.3-001, APP-1.9.5.1.2-002
#[test]
fn bad_mode_select_configs() {
    let w = World::new(CommissioningFlow::Standard);
    let bad = |c: Config| w.node.device(Device::new().with_mode_select(c)).is_err();
    assert!(!bad(wash()));
    let mut c = wash();
    c.modes[1].mode = 0;
    assert!(bad(c));
    assert!(bad(Config::new("Empty", &[])));
    let mut c = wash();
    c.current = 4;
    assert!(bad(c));
    let mut c = wash();
    c.start_up = Some(Some(4));
    assert!(bad(c));
    let mut c = wash();
    c.description = "x".repeat(65);
    assert!(bad(c));
}
