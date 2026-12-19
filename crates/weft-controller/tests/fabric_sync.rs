//! Fabric Synchronization (Core 12.6) and the Commissioner Control client
//! (Core 11.26), against a Weft node that serves both the Aggregator and
//! the device to commission.

#[path = "../../weft-node/tests/support/mod.rs"]
mod support;

use std::time::Duration;

use support::wire::*;
use support::*;
use weft_controller::aac::{Ecm, TIMED_INVOKE_MS};
use weft_controller::composition::{Composition, Config};
use weft_controller::fabric_sync::{
    Consent, ControlClient, ControlError, ControlEvent, KnownDevice, LocationDescriptor, PaseCheck,
    SyncedNames, Synchronizer, UNIQUE_ID_CACHE, Wanted, attested_matches, category,
    ecosystem_directory,
};
use weft_controller::im::subscribe_request;
use weft_im::engine::client::ClientEvent;
use weft_im::engine::model::Endpoint;
use weft_im::ib::EventReport;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::Device;
use weft_node::app::bridged_commissioning::Config as WindowConfig;
use weft_node::clusters::administrator_commissioning as ac;
use weft_node::clusters::bridged_device::{self as bd, BridgedInfo};
use weft_node::clusters::commissioner_control::{
    self as cc, Approval, CommissionerRequest, Config as CcConfig,
};
use weft_node::clusters::ecosystem_information as eco;
use weft_onboarding::{CommissioningFlow, Discriminator};
use weft_tlv::Value;

const BASIC: u32 = 0x0028;
const OPERATIONAL_CREDENTIALS: u32 = 0x003E;
const FABRICS: u32 = 0x0001;

struct Fx {
    w: World,
    a: usize,
    c: SessionHandle,
    agg: u16,
}

fn setup() -> Fx {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let now = w.now;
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
    let agg = w.node.expose(b"agg", e, now).unwrap();
    w.node.take_effects();
    Fx { w, a, c, agg }
}

fn synchronized(f: &mut Fx, key: &[u8], unique: &str, product: u16, icd: bool) -> u16 {
    let mut e = Endpoint {
        device_types: vec![(0x0013, 3)],
        parent: f.agg,
        ..Default::default()
    };
    e.conditions.insert("FabricSynchronizedNode".into());
    let info = BridgedInfo {
        vendor_id: Some(0xFFF1),
        product_id: Some(product),
        unique_id: Some(unique.into()),
        reachable: true,
        keep_active: icd,
        ..Default::default()
    };
    e.clusters.insert(bd::ID, bd::cluster(info).unwrap());
    e.clusters.insert(eco::ID, eco::cluster().unwrap());
    let d = Device::new().with_bridged_commissioning(WindowConfig { basic: false });
    let (_, clusters) = f.w.node.device(d).unwrap();
    e.clusters.extend(clusters);
    let now = f.w.now;
    let n = f.w.node.expose(key, e, now).unwrap();
    f.w.node.take_effects();
    n
}

fn invoke(f: &mut Fx, cmd: weft_im::engine::client::Command) -> Vec<ClientEvent> {
    let (a, c) = (f.a, f.c);
    f.w.invoke_commands(a, c, vec![cmd], None)
}

fn status_of(ev: &[ClientEvent]) -> Option<Status> {
    ev.iter().find_map(|e| match e {
        ClientEvent::InvokeResponse(_, InvokeResponse::Status(s)) => Some(s.status.status),
        _ => None,
    })
}

fn response_of(ev: &[ClientEvent]) -> Option<Value> {
    ev.iter().find_map(|e| match e {
        ClientEvent::InvokeResponse(_, InvokeResponse::Command(d)) => d.fields.clone(),
        _ => None,
    })
}

fn results(f: &mut Fx) -> Vec<Value> {
    let a = f.a;
    f.w.take_event_reports(a)
        .into_iter()
        .filter_map(|r| match r {
            EventReport::Data(d) if d.path.cluster == Some(cc::ID) => Some(d.data),
            _ => None,
        })
        .collect()
}

// CommissioningRequestResult is acted on at once, so the client asks for
// it urgently.
fn subscribe_results(f: &mut Fx) {
    let path = EventPath {
        node: None,
        endpoint: Some(f.agg),
        cluster: Some(cc::ID),
        event: Some(cc::event::COMMISSIONING_REQUEST_RESULT),
        is_urgent: Some(true),
    };
    let (a, c) = (f.a, f.c);
    f.w.subscribe_event_paths(a, c, vec![path], 3600).unwrap();
}

fn basic_ids(w: &mut World, a: usize, s: SessionHandle) -> (Value, Value) {
    (
        w.read_at(a, s, 0, BASIC, 0x0002).unwrap(),
        w.read_at(a, s, 0, BASIC, 0x0004).unwrap(),
    )
}

// The whole reverse step: the client checks the server's categories,
// asks approval with a fresh RequestID, the node's VendorID and ProductID
// and a label, sends CommissionNode with the same RequestID as soon as
// the approval event arrives, and opens on the matching device the window
// the server returns in time. The server's commissioner then joins the
// device and checks it is the one asked for.
// req: CORE-11.26.5.1-002, CORE-11.26.6.1-003, CORE-11.26.6.2-001, CORE-11.26.6.3-001, CORE-11.26.6.4-001, CORE-11.26.6.6-001, CORE-11.26.6.7-001, CORE-11.26.6.8-001, CORE-11.26.6.8-002, CORE-11.26.6.8-003, CORE-11.26.7.1-002, CORE-12.6.3.2-002, CORE-12.6.8.4-007
#[test]
fn reverse_commissioning_through_commissioner_control() {
    let mut f = setup();
    let (a, c, agg) = (f.a, f.c, f.agg);
    let categories = match f
        .w
        .read_at(a, c, agg, cc::ID, cc::attr::SUPPORTED_DEVICE_CATEGORIES)
    {
        Ok(Value::Unsigned(v)) => v as u32,
        other => panic!("{other:?}"),
    };
    assert_eq!(categories, category::FABRIC_SYNCHRONIZATION);
    let (vid, pid) = basic_ids(&mut f.w, a, c);
    let (Value::Unsigned(vid), Value::Unsigned(pid)) = (vid, pid) else {
        panic!()
    };
    let wanted = Wanted {
        vendor_id: vid as u16,
        product_id: pid as u16,
        label: Some("Living room hub".into()),
        categories: category::FABRIC_SYNCHRONIZATION,
    };
    let mut client = ControlClient::new(agg, 60).unwrap();
    assert_eq!(
        ControlClient::new(agg, 29).err(),
        Some(ControlError::Timeout)
    );
    let mut d = drbg();
    assert_eq!(
        client.request_approval(&mut d, 0, wanted.clone()).err(),
        Some(ControlError::CategoryUnsupported),
        "a server without the category is not asked"
    );

    subscribe_results(&mut f);
    let (id, cmd) = client
        .request_approval(&mut d, categories, wanted.clone())
        .unwrap();
    let (id2, _) = client
        .request_approval(&mut d, categories, wanted.clone())
        .unwrap();
    assert_ne!(id, id2, "each request its own ID");
    assert_eq!(status_of(&invoke(&mut f, cmd)), Some(Status::SUCCESS));
    let asked = f.w.node.take_commissioner_requests();
    let [(_, CommissionerRequest::Approve { key, wanted: w })] = asked.as_slice() else {
        panic!("{asked:?}")
    };
    assert_eq!(key.request_id, id);
    assert_eq!(
        (w.vendor_id, w.product_id),
        (wanted.vendor_id, wanted.product_id)
    );
    assert_eq!(w.label.as_deref(), Some("Living room hub"));

    let now = f.w.now;
    f.w.node
        .commissioning_approval(b"agg", *key, Approval::Approved, now)
        .unwrap();
    f.w.advance(Duration::from_secs(1));
    let r = results(&mut f);
    assert_eq!(r.len(), 1, "{r:?}");
    let now = f.w.now;
    assert!(
        client.on_result(&r[0], ADMIN + 1, now).is_none(),
        "not ours"
    );
    let commission = client.on_result(&r[0], ADMIN, now).expect("CommissionNode");
    assert_eq!(client.poll_timeout(), Some(now + Duration::from_secs(60)));
    let ev = invoke(&mut f, commission);
    let rocw = response_of(&ev).expect("ReverseOpenCommissioningWindow");
    let window = client.on_reverse_window(id, &rocw, f.w.now).unwrap();
    assert!(window.matches(wanted.vendor_id, wanted.product_id));
    assert_eq!(
        client.on_reverse_window(id, &rocw, f.w.now).err(),
        Some(ControlError::UnknownRequest),
        "used once"
    );

    // The node itself is the device asked for: open its window.
    let ev =
        f.w.invoke_commands(a, c, vec![window.open_window(0)], Some(TIMED_INVOKE_MS));
    assert_eq!(status_of(&ev), Some(Status::SUCCESS), "{ev:?}");
    let req = f.w.node.take_commissioner_requests();
    let [
        (
            _,
            CommissionerRequest::Commission {
                passcode,
                wanted: w,
                ..
            },
        ),
    ] = req.as_slice()
    else {
        panic!("{req:?}")
    };
    let b = f.w.admin();
    let p =
        f.w.pase(b, *passcode)
            .expect("PASE through the reverse window");
    let (v, pr) = basic_ids(&mut f.w, b, p);
    assert!(attested_matches((w.vendor_id, w.product_id), &v, &pr));
    assert!(
        !attested_matches((w.vendor_id, w.product_id.wrapping_add(1)), &v, &pr),
        "another product is not completed"
    );
    let root = OtherRoot::new(&mut f.w.drbg);
    assert!(f.w.add_noc_other(b, p, &root, 0x3333) >= 2);
}

// A refusal ends the request; a window that does not come within the
// response timeout, or comes after it, is not used.
// req: CORE-11.26.6.7-001
#[test]
fn refusals_and_late_windows() {
    let mut f = setup();
    let agg = f.agg;
    subscribe_results(&mut f);
    let mut client = ControlClient::new(agg, 30).unwrap();
    let mut d = drbg();
    let wanted = Wanted {
        vendor_id: 0xFFF1,
        product_id: 0x8000,
        label: None,
        categories: category::FABRIC_SYNCHRONIZATION,
    };
    let mut ask = |f: &mut Fx, approval| {
        let (id, cmd) = client
            .request_approval(&mut d, category::FABRIC_SYNCHRONIZATION, wanted.clone())
            .unwrap();
        assert_eq!(status_of(&invoke(f, cmd)), Some(Status::SUCCESS));
        let r = f.w.node.take_commissioner_requests();
        let (_, CommissionerRequest::Approve { key, .. }) = &r[0] else {
            panic!()
        };
        let now = f.w.now;
        f.w.node
            .commissioning_approval(b"agg", *key, approval, now)
            .unwrap();
        f.w.advance(Duration::from_secs(1));
        (id, results(f).pop().unwrap())
    };
    let (refused, r) = ask(&mut f, Approval::Failed);
    let (late, r2) = ask(&mut f, Approval::Approved);
    let (never, r3) = ask(&mut f, Approval::Approved);
    let now = f.w.now;
    assert!(client.on_result(&r, ADMIN, now).is_none());
    assert_eq!(
        client.take_events(),
        vec![ControlEvent::Refused {
            request_id: refused,
            status: Status::FAILURE.0
        }]
    );
    let cmd = client.on_result(&r2, ADMIN, now).unwrap();
    let rocw = response_of(&invoke(&mut f, cmd)).unwrap();
    assert_eq!(
        client
            .on_reverse_window(late, &rocw, now + Duration::from_secs(31))
            .err(),
        Some(ControlError::Expired)
    );
    client.on_result(&r3, ADMIN, now).unwrap();
    let t = client.poll_timeout().unwrap();
    assert_eq!(t, now + Duration::from_secs(30));
    client.handle_timeout(t);
    assert_eq!(
        client.take_events(),
        vec![ControlEvent::Expired { request_id: never }]
    );
}

fn composition(f: &mut Fx) -> Composition {
    let mut comp = Composition::new(Config {
        holdoff: Duration::from_secs(5),
    });
    let req = subscribe_request(Composition::watch_paths(), vec![], false, 0, 3600);
    let (a, c) = (f.a, f.c);
    f.w.subscribe_request(a, c, &req).unwrap();
    let now = f.w.now;
    for e in std::mem::take(&mut f.w.admins[a].client) {
        comp.take(&e, now);
    }
    comp
}

// With the user's consent, the synchronizing Administrator finds the
// devices to commission through the Aggregator's PartsList, notes which
// can be kept active, leaves out those already on its fabric, and opens
// each one's window on its Bridged Node endpoint for the Enhanced method.
// Without consent it does nothing; consent is the Administrator's own.
// req: CORE-12.6.4-001, CORE-12.6.4-002, CORE-12.6.4-003, CORE-12.6.8.2-001, CORE-12.6.8.2-002, CORE-12.6.8.4-009, CORE-12.6.8.4-010
#[test]
fn candidates_follow_consent_and_skip_duplicates() {
    let mut f = setup();
    let lamp = synchronized(&mut f, b"lamp", "uid-lamp", 0x8001, true);
    let plug = synchronized(&mut f, b"plug", "uid-plug", 0x8002, false);
    let dup = synchronized(&mut f, b"dup", "uid-known", 0x8003, false);
    let same_id_other_product = synchronized(&mut f, b"other", "uid-other", 0x8004, false);
    let comp = composition(&mut f);

    let mut s = Synchronizer::new();
    s.known = vec![
        KnownDevice {
            unique_id: Some("uid-known".into()),
            vendor_id: Some(0xFFF1),
            product_id: Some(0x8003),
        },
        KnownDevice {
            unique_id: Some("uid-other".into()),
            vendor_id: Some(0xFFF1),
            product_id: Some(0x9999),
        },
    ];
    assert!(s.candidates(&comp).is_empty(), "no consent, nothing");
    let other_ecosystem = Synchronizer::new();
    s.consent = Consent::All;
    assert_eq!(other_ecosystem.consent, Consent::None, "asked separately");

    let c = s.candidates(&comp);
    let eps: Vec<u16> = c.iter().map(|x| x.endpoint).collect();
    assert!(eps.contains(&lamp) && eps.contains(&plug));
    assert!(!eps.contains(&dup), "already on this fabric");
    assert!(
        eps.contains(&same_id_other_product),
        "not every value matches"
    );
    let l = c.iter().find(|x| x.endpoint == lamp).unwrap();
    assert!(l.icd_support);
    assert!(!c.iter().find(|x| x.endpoint == plug).unwrap().icd_support);

    s.consent = Consent::Some(["uid-plug".to_string()].into());
    let c = s.candidates(&comp);
    assert_eq!(c.iter().map(|x| x.endpoint).collect::<Vec<_>>(), vec![plug]);

    // The window of the chosen device, on its own endpoint.
    let ecm = Ecm::new(
        &mut f.w.drbg,
        Discriminator::new(0x0321).unwrap(),
        300,
        1000,
    )
    .unwrap();
    let cmd = Synchronizer::open_window(&c[0], &ecm);
    assert_eq!(cmd.data.path.endpoint, Some(plug));
    let (a, cs) = (f.a, f.c);
    f.w.invoke_commands(a, cs, vec![cmd], Some(TIMED_INVOKE_MS));
    let handed = f.w.node.take_commands();
    assert!(
        handed.iter().any(|(e, x)| *e == plug
            && x.cluster == ac::ID
            && x.command == ac::cmd::OPEN_COMMISSIONING_WINDOW),
        "{handed:?}"
    );
}

// Over the PASE session the Administrator reads the device's fabric
// table: its own fabric already there stops commissioning and the
// UniqueID is not tried again; once commissioned, the UniqueID stays
// associated with the Node ID across restarts.
// req: CORE-12.6.4.1-001, CORE-12.6.4.2-001, CORE-12.6.4.2-002, CORE-12.6.4.2-003
#[test]
fn pase_fabric_check_and_association() {
    let mut f = setup();
    synchronized(&mut f, b"lamp", "uid-lamp", 0x8001, false);
    let comp = composition(&mut f);
    let mut s = Synchronizer::new();
    s.consent = Consent::All;
    assert_eq!(s.candidates(&comp).len(), 1);
    let root_key = weft_cert::MatterCert::decode(&rcac()).unwrap().public_key;

    // The node is already on the example fabric: open a window and look.
    let (a, c) = (f.a, f.c);
    let ecm = Ecm::new(
        &mut f.w.drbg,
        Discriminator::new(0x0456).unwrap(),
        300,
        1000,
    )
    .unwrap();
    let ev =
        f.w.invoke_commands(a, c, vec![ecm.open_window(0)], Some(TIMED_INVOKE_MS));
    assert_eq!(status_of(&ev), Some(Status::SUCCESS));
    let b = f.w.admin();
    let p = f.w.pase(b, ecm.passcode().value()).unwrap();
    let fabrics =
        f.w.read_unfiltered_at(b, p, 0, OPERATIONAL_CREDENTIALS, FABRICS)
            .unwrap();
    let other = OtherRoot::new(&mut f.w.drbg);
    let other_key = weft_cert::MatterCert::decode(&other.rcac)
        .unwrap()
        .public_key;
    assert_eq!(
        s.check_fabrics(Some("uid-lamp"), &fabrics, &other_key, FABRIC_ID),
        PaseCheck::Proceed
    );
    assert_eq!(s.candidates(&comp).len(), 1);
    assert_eq!(
        s.check_fabrics(Some("uid-lamp"), &fabrics, &root_key, FABRIC_ID),
        PaseCheck::AlreadyOnFabric
    );
    assert!(s.candidates(&comp).is_empty(), "not tried again");

    // Commissioning onto another fabric: the association is kept.
    let mut s2 = Synchronizer::new();
    s2.consent = Consent::All;
    let fabric = f.w.add_noc_other(b, p, &other, 0x4444);
    assert!(fabric >= 2);
    s2.commissioned("uid-lamp", 0x4444);
    assert!(s2.candidates(&comp).is_empty());
    let back = Synchronizer::from_tlv(&s2.to_tlv()).unwrap();
    assert_eq!(back.node_of("uid-lamp"), Some(0x4444));
    let back = Synchronizer::from_tlv(&s.to_tlv()).unwrap();
    let mut back = back;
    back.consent = Consent::All;
    assert!(back.candidates(&comp).is_empty(), "avoidance survives too");
}

// After a duplicate is found, prior UniqueIDs are cached per Node ID (at
// least five), and seeing a cached one that is not the one presented makes
// the Administrator present the smallest.
// req: CORE-12.6.4.2-004, CORE-12.6.4.2-005, CORE-12.6.4.2-006, CORE-12.6.4.2-007
#[test]
fn unique_id_cache_converges() {
    let mut s = Synchronizer::new();
    const { assert!(UNIQUE_ID_CACHE >= 5) };
    for u in ["m", "k", "z", "q", "b"] {
        s.remember(7, u);
    }
    s.remember(8, "a");
    assert_eq!(s.prior(7), ["m", "k", "z", "q", "b"]);
    assert_eq!(s.unique_id_to_present(7, "z", "m"), Some("b".into()));
    assert_eq!(s.unique_id_to_present(7, "m", "m"), None, "already shown");
    assert_eq!(s.unique_id_to_present(7, "x", "m"), None, "not cached");
    assert_eq!(s.unique_id_to_present(7, "z", "b"), None, "smallest shown");
    for i in 0..10 {
        s.remember(7, &format!("n{i}"));
    }
    assert_eq!(s.prior(7).len(), UNIQUE_ID_CACHE);
    assert_eq!(s.prior(8), ["a"]);
}

// The Administrator shares what its user named a synchronized device and
// where it is through the device's Ecosystem Information cluster; a
// client following the composition sees the names and changes to them.
// req: CORE-12.6.5-001, CORE-12.6.5-003, CORE-12.6.5-004
#[test]
fn names_and_locations_are_shared() {
    let mut f = setup();
    let lamp = synchronized(&mut f, b"lamp", "uid-lamp", 0x8001, false);
    let mut comp = composition(&mut f);
    let names = SyncedNames {
        bridged_endpoint: lamp,
        name: Some("Reading lamp".into()),
        locations: vec![(
            "loc-1".into(),
            LocationDescriptor {
                name: "Study".into(),
                floor: Some(1),
                area_type: None,
            },
        )],
    };
    assert_eq!(ecosystem_directory(&names, false), Default::default());
    let now = f.w.now;
    f.w.node
        .set_ecosystem_directory(b"lamp", 1, ecosystem_directory(&names, true), now)
        .unwrap();
    f.w.advance(Duration::from_secs(2));
    let now = f.w.now;
    let a = f.a;
    for e in std::mem::take(&mut f.w.admins[a].client) {
        comp.take(&e, now);
    }
    let devs = comp.ecosystem_devices();
    let d = devs.iter().find(|d| d.endpoint == lamp).expect("{devs:?}");
    assert_eq!(d.name.as_deref(), Some("Reading lamp"));
    assert_eq!(d.locations, vec!["Study".to_string()]);
    assert!(comp.take_changes().iter().any(
        |c| matches!(c, weft_controller::composition::Change::EcosystemChanged(e) if *e == lamp)
    ));
}

fn located(endpoint: u16, name: &str, edited: u64) -> eco::EcosystemDirectory {
    let mut d = ecosystem_directory(
        &SyncedNames {
            bridged_endpoint: endpoint,
            name: Some("Lamp".into()),
            locations: vec![(
                "loc-1".into(),
                LocationDescriptor {
                    name: name.into(),
                    floor: None,
                    area_type: None,
                },
            )],
        },
        true,
    );
    d.devices[0].device_name_last_edit = Some(1);
    d.devices[0].unique_location_ids_last_edit = Some(1);
    d.locations[0].descriptor_last_edit = Some(edited);
    d
}

// The same location ID on two Ecosystem Information instances is not the
// same location: an edit is judged against the history of the instance
// that shows it, and the client uses the names and rooms to organize the
// devices.
// req: CORE-9.17.4.3-002, CORE-9.17-001
#[test]
fn location_history_is_per_instance() {
    let mut f = setup();
    let lamp = synchronized(&mut f, b"lamp", "uid-lamp", 0x8001, false);
    let plug = synchronized(&mut f, b"plug", "uid-plug", 0x8002, false);
    let now = f.w.now;
    f.w.node
        .set_ecosystem_directory(b"lamp", 1, located(lamp, "Study", 100), now)
        .unwrap();
    f.w.node
        .set_ecosystem_directory(b"plug", 1, located(plug, "Hall", 300), now)
        .unwrap();
    let mut comp = composition(&mut f);
    comp.take_changes();
    let devs = comp.ecosystem_devices();
    let rooms: Vec<(u16, Vec<String>)> = devs
        .iter()
        .map(|d| (d.endpoint, d.locations.clone()))
        .collect();
    assert!(rooms.contains(&(lamp, vec!["Study".to_string()])));
    assert!(rooms.contains(&(plug, vec!["Hall".to_string()])));

    // The lamp's location is edited at 200: older than the plug's 300, but
    // newer than the lamp instance's own last edit.
    let now = f.w.now;
    f.w.node
        .set_ecosystem_directory(b"lamp", 1, located(lamp, "Library", 200), now)
        .unwrap();
    f.w.advance(Duration::from_secs(2));
    let now = f.w.now;
    let a = f.a;
    for e in std::mem::take(&mut f.w.admins[a].client) {
        comp.take(&e, now);
    }
    let edits: Vec<_> = comp
        .take_changes()
        .into_iter()
        .filter_map(|c| match c {
            weft_controller::composition::Change::LocationEdited { endpoint, id } => {
                Some((endpoint, id))
            }
            _ => None,
        })
        .collect();
    assert_eq!(edits, vec![(lamp, "loc-1".to_string())]);
}

// A device in several categories may be asked for when the server
// supports any one of them; a ReverseOpenCommissioningWindow whose
// iterations or salt are outside the PBKDF ranges is not used.
// req: CORE-11.26.5.1-002, CORE-11.26.6.8-001
#[test]
fn categories_overlap_and_window_ranges() {
    let mut d = drbg();
    let mut client = ControlClient::new(1, 30).unwrap();
    let wanted = Wanted {
        vendor_id: 0xFFF1,
        product_id: 0x8000,
        label: None,
        categories: category::FABRIC_SYNCHRONIZATION | 1 << 5,
    };
    assert_eq!(
        client
            .request_approval(
                &mut d,
                1 << 5 | 1 << 6,
                Wanted {
                    categories: 1 << 6,
                    ..wanted.clone()
                }
            )
            .err(),
        None
    );
    assert_eq!(
        client
            .request_approval(&mut d, 1 << 7, wanted.clone())
            .err(),
        Some(ControlError::CategoryUnsupported)
    );
    let now = std::time::Instant::now();
    let window = |iterations: u64, salt: usize| {
        Value::Structure(
            [
                (0u8, Value::Unsigned(300)),
                (1, Value::Bytes(vec![0; 97])),
                (2, Value::Unsigned(0x0F00)),
                (3, Value::Unsigned(iterations)),
                (4, Value::Bytes(vec![0; salt])),
            ]
            .into_iter()
            .map(|(t, v)| weft_tlv::Element::new(weft_tlv::Tag::Context(t), v))
            .collect(),
        )
    };
    for (iterations, salt, ok) in [
        (999, 16, false),
        (100_001, 16, false),
        (1000, 15, false),
        (1000, 33, false),
        (1000, 16, true),
        (100_000, 32, true),
    ] {
        let (id, _) = client
            .request_approval(&mut d, category::FABRIC_SYNCHRONIZATION, wanted.clone())
            .unwrap();
        let result = Value::Structure(
            [(0u8, id), (1, ADMIN), (2, 0)]
                .into_iter()
                .map(|(t, v)| weft_tlv::Element::new(weft_tlv::Tag::Context(t), Value::Unsigned(v)))
                .collect(),
        );
        assert!(client.on_result(&result, ADMIN, now).is_some());
        let r = client.on_reverse_window(id, &window(iterations, salt), now);
        assert_eq!(r.is_ok(), ok, "{iterations} {salt}: {r:?}");
        if !ok {
            assert_eq!(r.err(), Some(ControlError::Malformed));
        }
    }
}
