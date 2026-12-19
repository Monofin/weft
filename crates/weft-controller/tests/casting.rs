//! A Casting Video Player granting and removing Content App access, end
//! to end against weft-node. The node plays both other parts: one of its
//! endpoints is the commissioned Client (a Binding server and a Content
//! App Observer server), another stands for the player's own Content App
//! endpoint with Account Login.

mod support;

use std::collections::BTreeSet;
use std::time::Duration;

use support::*;
use weft_controller::admin::{AclEntry, AuthMode, Privilege, write_acl};
use weft_controller::attestation::{Failure, Report};
use weft_controller::casting::{CastingAccess, Client, ContentApp, Step};
use weft_controller::commissioner::{Event, Target};
use weft_controller::commissioning::{Commissioned, Reply, Request};
use weft_controller::discovery::{Discriminator, Filter};
use weft_controller::fields::{self, Attributes};
use weft_controller::ids::{access_control as ac, account_login as al, binding};
use weft_im::engine::client::ClientEvent;
use weft_im::engine::model::Endpoint;
use weft_im::model::cluster::InstanceConfig;
use weft_im::{AttributePath, EventReport, InvokeResponse, Status};
use weft_message::SessionHandle;
use weft_node::app::Device;
use weft_node::app::account_login::Config as LoginConfig;
use weft_node::clusters::binding::{BindingServer, BindingTable};
use weft_tlv::Value;

const APP_KEY: &[u8] = b"content app";
const OTHER_VENDOR: u16 = 0x1234;

fn commission(w: &mut World) -> Commissioned {
    let now = w.now;
    let p = w.admins[0].params(ADMIN_VENDOR);
    let f = Filter {
        discriminator: Discriminator::Long(DISCRIMINATOR),
        vendor_product: None,
    };
    assert!(w.admins[0].commission(Target::Discover(f), PASSCODE, p, now));
    let Some(Event::Done(r)) = w.until(0, Duration::from_secs(120), is_done) else {
        panic!("no outcome")
    };
    match *r {
        Ok(c) => c,
        Err(f) => panic!("failed: {f:?}"),
    }
}

fn connect(w: &mut World, node: u64) -> SessionHandle {
    let now = w.now;
    w.admins[0].connect(node, now);
    match w.until(0, Duration::from_secs(30), |e| {
        matches!(e, Event::Connected { .. } | Event::ConnectFailed { .. })
    }) {
        Some(Event::Connected { session, .. }) => session,
        e => panic!("not connected: {e:?}"),
    }
}

/// Sends a request; a command the node hands to its application is
/// carried out with success, as a Content App would.
fn request(w: &mut World, s: SessionHandle, r: Request) -> (Reply, Vec<(u32, Value)>) {
    let now = w.now;
    let id = w.admins[0].request(s, r, now).expect("sent");
    let mut seen = Vec::new();
    let end = w.now + Duration::from_secs(40);
    loop {
        w.pump();
        for (_, cmd) in w.node.take_commands() {
            seen.push((cmd.command, cmd.fields.clone()));
            let now = w.now;
            assert!(w.node.complete_command(cmd.ticket, Ok(()), now).unwrap());
        }
        if let Some(k) = w.events[0]
            .iter()
            .position(|e| matches!(e, Event::Reply(j, _) if *j == id))
        {
            let Event::Reply(_, r) = w.events[0].remove(k) else {
                unreachable!()
            };
            return (r, seen);
        }
        assert!(w.now < end, "no reply");
        w.advance(Duration::from_millis(50));
    }
}

fn status_of(r: &Reply) -> Option<Status> {
    match r {
        Reply::Invoke(Some(InvokeResponse::Status(s))) => Some(s.status.status),
        Reply::Invoke(Some(InvokeResponse::Command(_))) => Some(Status::SUCCESS),
        Reply::Write(st) => st
            .iter()
            .copied()
            .find(|s| *s != Status::SUCCESS)
            .or(Some(Status::SUCCESS)),
        Reply::Failed(s) => *s,
        _ => None,
    }
}

fn read(w: &mut World, s: SessionHandle, p: AttributePath) -> Attributes {
    match request(w, s, Request::Read(vec![p])).0 {
        Reply::Read(reports) => {
            let mut a = Attributes::default();
            a.extend(&reports);
            a
        }
        r => panic!("{r:?}"),
    }
}

/// Exposes the Client endpoint and the Content App endpoint.
fn expose(w: &mut World) -> (u16, u16) {
    let now = w.now;
    let (_, clusters) = w
        .node
        .device(Device::new().with_content_app_observer())
        .unwrap();
    let clients = [0x0506u32, 0x050A];
    let server = BindingServer::new(
        BindingTable::default(),
        clients.iter().copied().collect::<BTreeSet<_>>(),
        3,
        9,
    );
    let b = weft_node::clusters::cluster(
        &weft_node::clusters::binding::DEF,
        &InstanceConfig::default(),
        server,
    )
    .unwrap();
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    e.clusters.insert(binding::ID, b);
    e.client_clusters.extend(clients);
    let client = w.node.expose(b"client", e, now).unwrap();

    let (_, clusters) = w
        .node
        .device(Device::new().with_account_login(LoginConfig { logged_out: true }))
        .unwrap();
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0002, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let app = w.node.expose(APP_KEY, e, now).unwrap();
    w.node.take_effects();
    (client, app)
}

struct Setup {
    w: World,
    s: SessionHandle,
    client: Client,
    access: CastingAccess,
    app: u16,
    other_app: u16,
}

fn setup() -> Setup {
    let mut w = World::new();
    let (client_ep, app) = expose(&mut w);
    let c = commission(&mut w);
    let s = connect(&mut w, c.node_id);
    let mut client = Client::attested(c.node_id, &c.attestation).expect("attested");
    client.observer_endpoint = Some(client_ep);
    client.binding_endpoint = Some(client_ep);
    let vid = client.vendor_id;
    let other_app = app + 40;
    let player = w.c().node_id();
    let access = CastingAccess::new(
        player,
        vec![
            ContentApp {
                endpoint: app,
                allowed_vendors: vec![OTHER_VENDOR, vid],
                account_login: true,
                observer_client: true,
            },
            ContentApp {
                endpoint: other_app,
                allowed_vendors: vec![OTHER_VENDOR],
                account_login: true,
                observer_client: true,
            },
        ],
    );
    Setup {
        w,
        s,
        client,
        access,
        app,
        other_app,
    }
}

/// Carries out the steps that reach the node, returning the local
/// binding changes and the commands the Content App was given.
fn run(t: &mut Setup, steps: Vec<Step>) -> (Vec<Step>, Vec<(u32, Value)>) {
    let mut local = Vec::new();
    let mut cmds = Vec::new();
    for st in steps {
        match st {
            Step::Local(r) | Step::ToClient(_, r) => {
                let (reply, seen) = request(&mut t.w, t.s, r);
                assert_eq!(status_of(&reply), Some(Status::SUCCESS), "{reply:?}");
                cmds.extend(seen);
            }
            other => local.push(other),
        }
    }
    (local, cmds)
}

// The Client's attested Vendor ID decides: it gets only the app whose
// allowed list holds it. The app is told by Login (temporary account, the
// passcode, the Node), a binding to the Client's observer is made on the
// app's endpoint, the Client's Binding table lists the app on the player,
// and the ACL grants Operate on that endpoint alone.
// req: DEV-10.1.4-002, DEV-10.1.4-003, DEV-10.1.4-004, DEV-10.1.4-007, DEV-10.1.4-008, DEV-10.1.4-009, DEV-10.1.4-010, DEV-10.1.4-011, DEV-10.1.4-012, DEV-10.1.4-014, DEV-10.1.4-015
#[test]
fn a_client_gets_the_apps_its_vendor_is_allowed() {
    let mut t = setup();
    let c = t.client.clone();
    assert_eq!(t.access.allowed(OTHER_VENDOR), vec![t.app, t.other_app]);
    let steps = t.access.grant(&c, PASSCODE);
    assert_eq!(t.access.granted(c.node_id), &[t.app]);
    let (local, cmds) = run(&mut t, steps);
    assert_eq!(cmds.len(), 1);
    let (command, f) = &cmds[0];
    assert_eq!(*command, al::LOGIN);
    assert_eq!(
        fields::field(f, 1),
        Some(&Value::Utf8(format!("{PASSCODE:08}")))
    );
    assert_eq!(fields::uint(f, 2), Some(c.node_id));
    match fields::field(f, 0) {
        Some(Value::Utf8(id)) => assert!(id.len() >= 16),
        v => panic!("{v:?}"),
    }
    let [Step::AddLocalBinding { endpoint, target }] = local.as_slice() else {
        panic!("{local:?}")
    };
    assert_eq!(*endpoint, t.app);
    assert_eq!(fields::uint(target, 1), Some(c.node_id));
    assert_eq!(fields::uint(target, 3), c.observer_endpoint.map(u64::from));
    assert_eq!(fields::uint(target, 4), Some(0x0510));

    let ep = c.binding_endpoint.unwrap();
    let a = read(
        &mut t.w,
        t.s,
        AttributePath::new(ep, binding::ID, binding::BINDING),
    );
    let list = fields::items(a.get(ep, binding::ID, binding::BINDING).unwrap());
    assert_eq!(list.len(), 1);
    let player = t.w.c().node_id();
    assert_eq!(fields::uint(list[0], 1), Some(player));
    assert_eq!(fields::uint(list[0], 3), Some(u64::from(t.app)));

    // The ACL entries are accepted as they are written beside the
    // administrator's own.
    let mut acl = vec![AclEntry {
        privilege: Privilege::Administer,
        auth_mode: AuthMode::Case,
        subjects: vec![player],
        targets: vec![],
    }];
    let granted = t.access.acl();
    assert_eq!(granted.len(), 1);
    assert_eq!(granted[0].privilege, Privilege::Operate);
    assert_eq!(granted[0].subjects, vec![c.node_id]);
    assert_eq!(granted[0].targets.len(), 1);
    assert_eq!(granted[0].targets[0].endpoint, Some(t.app));
    acl.extend(granted);
    let r = request(&mut t.w, t.s, write_acl(&acl, player, false).unwrap()).0;
    assert_eq!(status_of(&r), Some(Status::SUCCESS), "{r:?}");
    let a = read(&mut t.w, t.s, AttributePath::new(0, ac::ID, ac::attr::ACL));
    assert_eq!(
        fields::items(a.get(0, ac::ID, ac::attr::ACL).unwrap()).len(),
        2
    );
}

// A Client that was not attested has no Vendor ID to go by and gets
// nothing.
// req: DEV-10.1.4-004
#[test]
fn an_unattested_client_gets_nothing() {
    let r = Report {
        failures: vec![Failure::PaaNotTrusted],
        notices: vec![],
        device: None,
    };
    assert_eq!(Client::attested(7, &r), None);
}

// Removing access: Logout to the app with the Node, and the observer
// binding the player made is removed. The list of Clients with access
// shows who may control the screen, and is empty afterwards.
// req: DEV-10.1.4-017, DEV-10.1.4-018, DEV-10.1.5-001
#[test]
fn removing_access_logs_the_client_out() {
    let mut t = setup();
    let c = t.client.clone();
    let steps = t.access.grant(&c, PASSCODE);
    run(&mut t, steps);
    assert_eq!(t.access.clients(), vec![(c.node_id, t.app)]);
    let steps = t.access.revoke(c.node_id, t.app);
    let (local, cmds) = run(&mut t, steps);
    assert_eq!(cmds.len(), 1);
    assert_eq!(cmds[0].0, al::LOGOUT);
    assert_eq!(fields::uint(&cmds[0].1, 0), Some(c.node_id));
    assert!(matches!(
        local.as_slice(),
        [Step::RemoveLocalBinding { endpoint, .. }] if *endpoint == t.app
    ));
    assert!(t.access.clients().is_empty());
    assert!(t.access.acl().is_empty());
    // Nothing is left to revoke.
    assert!(t.access.revoke(c.node_id, t.app).is_empty());
}

// The app reports its user logged out, naming the Client's Node: the
// player removes that Client's access to the app (without a Logout back).
// A LoggedOut with no Node removes every Client's access to the app.
// req: DEV-10.1.4-019
#[test]
fn a_logged_out_event_removes_access() {
    let mut t = setup();
    let c = t.client.clone();
    let steps = t.access.grant(&c, PASSCODE);
    run(&mut t, steps);
    let now = t.w.now;
    let paths = t.access.logged_out_paths();
    assert_eq!(paths.len(), 2);
    t.w.c().subscribe_events(t.s, paths, 0, 60, now).unwrap();
    t.w.until(0, Duration::from_secs(10), |e| {
        matches!(e, Event::Client(ClientEvent::SubscriptionActive { .. }))
    })
    .expect("subscribed");
    t.w.take(0);
    let now = t.w.now;
    for fields in [
        fields::structure(vec![]),
        fields::structure(vec![(0, Value::Unsigned(c.node_id))]),
    ] {
        t.w.node
            .report_event(APP_KEY, al::ID, al::LOGGED_OUT, fields, now)
            .unwrap();
    }
    let mut events = Vec::new();
    let end = t.w.now + Duration::from_secs(10);
    while events.len() < 2 && t.w.now < end {
        t.w.advance(Duration::from_millis(50));
        for e in t.w.take(0) {
            if let Event::Client(ClientEvent::Report { events: ev, .. }) = e {
                events.extend(ev.into_iter().filter_map(|r| match r {
                    EventReport::Data(d) => Some(d),
                    _ => None,
                }));
            }
        }
    }
    assert_eq!(events.len(), 2);
    // Named: only that Client goes.
    let mut named = t.access.clone();
    let steps = named.event(&events[1]);
    assert!(matches!(
        steps.as_slice(),
        [Step::RemoveLocalBinding { endpoint, .. }] if *endpoint == t.app
    ));
    assert!(named.granted(c.node_id).is_empty());
    // Not named: every Client of the app goes, a second one included.
    let mut second = c.clone();
    second.node_id = c.node_id + 1;
    second.observer_endpoint = None;
    second.binding_endpoint = None;
    t.access.grant(&second, PASSCODE);
    assert_eq!(t.access.granted(second.node_id), &[t.app]);
    let steps = t.access.event(&events[0]);
    assert!(matches!(
        steps.as_slice(),
        [Step::RemoveLocalBinding { endpoint, .. }] if *endpoint == t.app
    ));
    assert!(t.access.granted(c.node_id).is_empty());
    assert!(t.access.granted(second.node_id).is_empty());
    assert!(t.access.acl().is_empty());
}

// A Content App's message reaches the Client's Content App Observer and
// is answered with a ContentAppMessageResponse.
// req: DEV-10.1.4-016
#[test]
fn a_content_app_message_reaches_the_client() {
    let mut t = setup();
    let c = t.client.clone();
    let step = t
        .access
        .content_app_message(&c, "{\"play\":1}", Some("json"))
        .unwrap();
    let Step::ToClient(node, r) = step else {
        panic!()
    };
    assert_eq!(node, c.node_id);
    let (reply, _) = request(&mut t.w, t.s, r);
    let Reply::Invoke(Some(InvokeResponse::Command(d))) = reply else {
        panic!("{reply:?}")
    };
    assert_eq!(d.path.command, Some(0x01));
    assert_eq!(fields::uint(d.fields.as_ref().unwrap(), 0), Some(0));
}
