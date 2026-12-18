//! The Administrator Commissioning cluster (Core 11.19) on the Bridged
//! Node of a Synchronized Device (Core 12.6.3.2): the window is the
//! represented node's, opened and closed by the application, and the
//! attributes show what it reports of that node.

mod support;

use support::wire::*;
use support::*;
use weft_im::engine::client::{ClientEvent, Interaction};
use weft_im::engine::model::Endpoint;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::Device;
use weft_node::app::bridged_commissioning::{Config, ID, window};
use weft_node::clusters::administrator_commissioning::{attr, cmd, feature};
use weft_node::clusters::bridged_device::{self as bd, BridgedInfo};
use weft_node::clusters::commissioner_control::{self as cc, Config as CcConfig};
use weft_node::clusters::ecosystem_information as eco;
use weft_node::device_types::Violation;
use weft_node::runtime::ExposeError;
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

const BUSY: u8 = 0x02;
const PAKE_PARAMETER_ERROR: u8 = 0x03;
const WINDOW_NOT_OPEN: u8 = 0x04;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn aggregator(w: &World) -> Endpoint {
    let mut e = Endpoint {
        device_types: vec![(0x000E, 2)],
        full_family: true,
        ..Default::default()
    };
    e.conditions.insert("FabricSynchronization".into());
    e.clusters.insert(
        cc::ID,
        w.node.commissioner_control(CcConfig::default()).unwrap(),
    );
    e
}

/// The Bridged Node of a Synchronized Device, with the window cluster
/// when `device` is given.
fn synchronized(w: &mut World, parent: u16, device: Option<Device>) -> Endpoint {
    let mut e = Endpoint {
        device_types: vec![(0x0013, 3)],
        parent,
        ..Default::default()
    };
    e.conditions.insert("FabricSynchronizedNode".into());
    let info = BridgedInfo {
        reachable: true,
        ..Default::default()
    };
    e.clusters.insert(bd::ID, bd::cluster(info).unwrap());
    e.clusters.insert(eco::ID, eco::cluster().unwrap());
    if let Some(d) = device {
        let (_, clusters) = w.node.device(d).unwrap();
        e.clusters.extend(clusters);
    }
    e
}

fn setup(basic: bool) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let now = w.now;
    let agg = aggregator(&w);
    let g = w.node.expose(b"agg", agg, now).unwrap();
    let d = Device::new().with_bridged_commissioning(Config { basic });
    let e = synchronized(&mut w, g, Some(d));
    let n = w.node.expose(b"dev", e, now).unwrap();
    T { w, a, c, n }
}

impl T {
    fn rd(&mut self, attribute: u32) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, ID, attribute).unwrap()
    }

    fn start(&mut self, command: u32, f: Value) -> Interaction {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.start_invoke_timed_at(a, c, n, ID, command, f, None)
    }

    fn answers(&mut self, i: Interaction) -> Vec<StatusIB> {
        let a = self.a;
        self.w
            .events_of(a, i)
            .into_iter()
            .filter_map(|e| match e {
                ClientEvent::InvokeResponse(_, r) => Some(status(&r)),
                _ => None,
            })
            .collect()
    }

    /// The tickets of the commands handed to the application.
    fn handed(&mut self) -> Vec<(u32, u32)> {
        let n = self.n;
        self.w
            .node
            .take_commands()
            .into_iter()
            .map(|(e, c)| {
                assert_eq!((e, c.cluster), (n, ID));
                (c.command, c.ticket)
            })
            .collect()
    }

    fn report(&mut self, attribute: u32, v: Value) -> Result<(), ExposeError> {
        let now = self.w.now;
        self.w.node.report_attribute(b"dev", ID, attribute, v, now)
    }

    fn state(&mut self) -> (Value, Value, Value) {
        (
            self.rd(attr::WINDOW_STATUS),
            self.rd(attr::ADMIN_FABRIC_INDEX),
            self.rd(attr::ADMIN_VENDOR_ID),
        )
    }
}

fn closed() -> (Value, Value, Value) {
    (u(0), Value::Null, Value::Null)
}

// A Synchronized Device's Bridged Node needs the cluster; with it, the
// node shows the represented node's window, closed at first, with the
// Basic feature when that node has it.
// req: CORE-12.6.3.2-004, DEV-2.5.5-T004, CORE-11.19-005
#[test]
fn a_synchronized_device_carries_the_cluster() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let now = w.now;
    let agg = aggregator(&w);
    let g = w.node.expose(b"agg", agg, now).unwrap();
    let e = synchronized(&mut w, g, None);
    match w.node.expose(b"dev", e, now) {
        Err(ExposeError::DeviceType(v)) => assert!(
            v.contains(&Violation::Cluster {
                device_type: 0x0013,
                cluster: ID,
                server: true
            }),
            "{v:?}"
        ),
        r => panic!("{r:?}"),
    }
    let d = Device::new().with_bridged_commissioning(Config { basic: true });
    let e = synchronized(&mut w, g, Some(d));
    let n = w.node.expose(b"dev", e, now).unwrap();
    assert_eq!(w.read_at(a, c, n, ID, 0xFFFD).unwrap(), u(1));
    assert_eq!(
        w.read_at(a, c, n, ID, 0xFFFC).unwrap(),
        u(feature::BASIC.into())
    );
    let mut t = T { w, a, c, n };
    assert_eq!(t.state(), closed());
    // Without the Basic feature.
    let mut t2 = setup(false);
    assert_eq!(t2.rd(0xFFFC), u(0));
}

// OpenCommissioningWindow goes to the application, to open the window on
// the represented node; nothing changes until it reports the window, and
// the client is answered when it completes the command. A failure of the
// represented node's own (Busy) comes back as the cluster's status.
// req: CORE-11.19-004, CORE-11.19-005
#[test]
fn the_window_opens_on_the_represented_node() {
    let mut t = setup(false);
    // Timed only.
    let (a, c, n) = (t.a, t.c, t.n);
    let r =
        t.w.invoke_at(
            a,
            c,
            n,
            ID,
            cmd::OPEN_COMMISSIONING_WINDOW,
            ocw_fields(300, 20202021, 3840),
            None,
        )
        .unwrap();
    assert_eq!(status(&r).status, Status::NEEDS_TIMED_INTERACTION);
    assert!(t.handed().is_empty());
    let i = t.start(
        cmd::OPEN_COMMISSIONING_WINDOW,
        ocw_fields(300, 20202021, 3840),
    );
    assert!(t.answers(i).is_empty());
    let handed = t.handed();
    let [(command, ticket)] = handed[..] else {
        panic!("{handed:?}");
    };
    assert_eq!(command, cmd::OPEN_COMMISSIONING_WINDOW);
    assert_eq!(t.state(), closed());
    // The represented node opened its window for fabric 1 of vendor 0xFFF1.
    t.report(attr::WINDOW_STATUS, u(window::ENHANCED.into()))
        .unwrap();
    t.report(attr::ADMIN_FABRIC_INDEX, u(1)).unwrap();
    t.report(attr::ADMIN_VENDOR_ID, u(0xFFF1)).unwrap();
    let now = t.w.now;
    assert!(t.w.node.complete_command(ticket, Ok(()), now).unwrap());
    assert_eq!(t.answers(i), vec![StatusIB::SUCCESS]);
    assert_eq!(t.state(), (u(1), u(1), u(0xFFF1)));
    // A second window: the represented node is busy.
    let i = t.start(
        cmd::OPEN_COMMISSIONING_WINDOW,
        ocw_fields(300, 20202021, 3840),
    );
    let [(_, ticket)] = t.handed()[..] else {
        panic!()
    };
    let now = t.w.now;
    assert!(
        t.w.node
            .complete_command_status(ticket, StatusIB::cluster(BUSY), now)
            .unwrap()
    );
    assert_eq!(t.answers(i), vec![StatusIB::cluster(BUSY)]);
    assert_eq!(t.state(), (u(1), u(1), u(0xFFF1)));
    // Values out of range are refused.
    assert!(t.report(attr::WINDOW_STATUS, u(3)).is_err());
    assert!(
        t.report(attr::WINDOW_STATUS, u(window::BASIC.into()))
            .is_err()
    );
    assert!(t.report(attr::ADMIN_FABRIC_INDEX, u(0)).is_err());
    assert!(t.report(attr::ADMIN_VENDOR_ID, Value::Bool(true)).is_err());
}

// The command's own parameters are checked before anything is handed on:
// malformed PAKE parameters give PAKEParameterError, a timeout outside
// the announcement duration or a discriminator over 12 bits give
// INVALID_COMMAND.
// req: CORE-11.19-004
#[test]
fn malformed_parameters_never_leave_the_node() {
    let mut t = setup(true);
    let mut short_salt = ocw_fields(300, 20202021, 3840);
    if let Value::Structure(m) = &mut short_salt {
        m[4].value = Value::Bytes(vec![0; 8]);
    }
    let mut short_verifier = ocw_fields(300, 20202021, 3840);
    if let Value::Structure(m) = &mut short_verifier {
        m[1].value = Value::Bytes(vec![0; 96]);
    }
    for (f, want) in [
        (short_salt, StatusIB::cluster(PAKE_PARAMETER_ERROR)),
        (short_verifier, StatusIB::cluster(PAKE_PARAMETER_ERROR)),
        (
            ocw_fields(179, 20202021, 3840),
            StatusIB::new(Status::INVALID_COMMAND),
        ),
        (
            ocw_fields(300, 20202021, 4096),
            StatusIB::new(Status::INVALID_COMMAND),
        ),
    ] {
        let i = t.start(cmd::OPEN_COMMISSIONING_WINDOW, f);
        assert_eq!(t.answers(i), vec![want]);
    }
    let i = t.start(cmd::OPEN_BASIC_COMMISSIONING_WINDOW, fields(&[(0, u(901))]));
    assert_eq!(t.answers(i), vec![StatusIB::new(Status::INVALID_COMMAND)]);
    assert!(t.handed().is_empty());
    assert_eq!(t.state(), closed());
}

// A basic window and its revocation, on the represented node: once it
// reports the window closed, the administrator's fabric and vendor read
// null. Revoking with no window open is the represented node's to refuse
// (WindowNotOpen).
// req: CORE-11.19-004, CORE-11.19-005
#[test]
fn basic_windows_and_revocation() {
    let mut t = setup(true);
    let i = t.start(cmd::OPEN_BASIC_COMMISSIONING_WINDOW, fields(&[(0, u(600))]));
    let [(command, ticket)] = t.handed()[..] else {
        panic!()
    };
    assert_eq!(command, cmd::OPEN_BASIC_COMMISSIONING_WINDOW);
    t.report(attr::WINDOW_STATUS, u(window::BASIC.into()))
        .unwrap();
    t.report(attr::ADMIN_FABRIC_INDEX, u(1)).unwrap();
    t.report(attr::ADMIN_VENDOR_ID, u(0xFFF1)).unwrap();
    let now = t.w.now;
    t.w.node.complete_command(ticket, Ok(()), now).unwrap();
    assert_eq!(t.answers(i), vec![StatusIB::SUCCESS]);
    assert_eq!(t.state(), (u(2), u(1), u(0xFFF1)));
    let i = t.start(cmd::REVOKE_COMMISSIONING, fields(&[]));
    let [(command, ticket)] = t.handed()[..] else {
        panic!()
    };
    assert_eq!(command, cmd::REVOKE_COMMISSIONING);
    // Still open until the represented node says otherwise.
    assert_eq!(t.state(), (u(2), u(1), u(0xFFF1)));
    t.report(attr::WINDOW_STATUS, u(0)).unwrap();
    let now = t.w.now;
    t.w.node.complete_command(ticket, Ok(()), now).unwrap();
    assert_eq!(t.answers(i), vec![StatusIB::SUCCESS]);
    assert_eq!(t.state(), closed());
    let i = t.start(cmd::REVOKE_COMMISSIONING, fields(&[]));
    let [(_, ticket)] = t.handed()[..] else {
        panic!()
    };
    let now = t.w.now;
    t.w.node
        .complete_command_status(ticket, StatusIB::cluster(WINDOW_NOT_OPEN), now)
        .unwrap();
    assert_eq!(t.answers(i), vec![StatusIB::cluster(WINDOW_NOT_OPEN)]);
}
