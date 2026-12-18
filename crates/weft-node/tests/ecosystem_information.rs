//! The Ecosystem Information cluster (Core 9.17) on a Bridged Node: what
//! each fabric is shown of the names and locations of the devices behind
//! it.

mod support;

use std::time::{Duration, SystemTime};

use support::wire::*;
use support::*;
use weft_im::engine::model::Endpoint;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::clusters::administrator_commissioning as ac;
use weft_node::clusters::bridged_device::{self as bd, BridgedInfo};
use weft_node::clusters::ecosystem_information::{
    self as eco, DirectoryError, EcosystemDevice, EcosystemDirectory, EcosystemLocation,
    LocationDescriptor, attr,
};
use weft_node::clusters::operational_credentials as oc;
use weft_node::runtime::ExposeError;
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const AGGREGATOR: (u32, u16) = (0x000E, 2);
const BRIDGED_NODE: (u32, u16) = (0x0013, 3);

fn aggregator() -> Endpoint {
    Endpoint {
        device_types: vec![AGGREGATOR],
        full_family: true,
        ..Default::default()
    }
}

/// A Bridged Node for a light, with the Ecosystem Information cluster.
fn node(parent: u16) -> Endpoint {
    let mut e = Endpoint {
        device_types: vec![BRIDGED_NODE],
        parent,
        ..Default::default()
    };
    let info = BridgedInfo {
        reachable: true,
        ..Default::default()
    };
    e.clusters.insert(bd::ID, bd::cluster(info).unwrap());
    e.clusters.insert(eco::ID, eco::cluster().unwrap());
    e
}

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    agg: u16,
    n: u16,
}

fn setup() -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let now = w.now;
    let agg = w.node.expose(b"agg", aggregator(), now).unwrap();
    let n = w.node.expose(b"node", node(agg), now).unwrap();
    T { w, a, c, agg, n }
}

fn room(id: &str, name: &str) -> EcosystemLocation {
    EcosystemLocation {
        unique_location_id: id.into(),
        descriptor: LocationDescriptor {
            name: name.into(),
            floor: Some(0),
            area_type: None,
        },
        descriptor_last_edit: None,
    }
}

fn lamp(endpoint: Option<u16>, locations: &[&str]) -> EcosystemDevice {
    EcosystemDevice {
        device_name: Some("Lamp".into()),
        bridged_endpoint: endpoint,
        unique_location_ids: locations.iter().map(|s| s.to_string()).collect(),
        ..Default::default()
    }
}

fn why(r: Result<(), ExposeError>) -> DirectoryError {
    match r {
        Err(ExposeError::Ecosystem(Some(e))) => e,
        r => panic!("{r:?}"),
    }
}

fn get(v: &Value, n: u8) -> Option<&Value> {
    let Value::Structure(m) = v else { return None };
    m.iter()
        .find(|e| e.tag == Tag::Context(n))
        .map(|e| &e.value)
}

fn entries(v: Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a.into_iter().map(|e| e.value).collect(),
        v => panic!("list: {v:?}"),
    }
}

fn s(v: &str) -> Value {
    Value::Utf8(v.into())
}

fn u(v: u64) -> Value {
    Value::Unsigned(v)
}

impl T {
    fn set(&mut self, fabric: u8, dir: EcosystemDirectory) -> Result<(), ExposeError> {
        let now = self.w.now;
        self.w
            .node
            .set_ecosystem_directory(b"node", fabric, dir, now)
    }

    fn rd(&mut self, at: u32) -> Vec<Value> {
        entries(self.w.read_at(self.a, self.c, self.n, eco::ID, at).unwrap())
    }
}

// The cluster's revision, and the two lists as the first fabric reads
// them: the devices behind the Bridged Node with name, endpoint, device
// types and locations, and the locations they are in, each with the
// fabric's index. Device types default to those of the device's endpoint
// on the node.
// req: CORE-9.17.1-001, CORE-9.17.4.1-001, CORE-9.17.4.2-001, CORE-9.17.4.2-002, CORE-9.17.4.2-003, CORE-9.17.4.2-005, CORE-9.17.4.2-006, CORE-9.17.4.2-008, CORE-9.17.4.3-001, CORE-9.17.4.3-005, CORE-9.17.5.1-001, CORE-9.17.5.2-001
#[test]
fn directories_are_read() {
    let mut t = setup();
    assert_eq!(t.w.read_at(t.a, t.c, t.n, eco::ID, 0xFFFD).unwrap(), u(1));
    // Nothing until the ecosystem says.
    assert!(t.rd(attr::DEVICE_DIRECTORY).is_empty());
    assert!(t.rd(attr::LOCATION_DIRECTORY).is_empty());
    let n = t.n;
    let dir = EcosystemDirectory {
        devices: vec![
            lamp(Some(n), &["living"]),
            EcosystemDevice {
                device_name: None,
                original_endpoint: Some(3),
                device_types: vec![(0x0100, 3)],
                unique_location_ids: vec!["living".into(), "first".into()],
                ..Default::default()
            },
        ],
        locations: vec![room("living", "Living Room"), room("first", "First Floor")],
    };
    t.set(1, dir).unwrap();
    let devices = t.rd(attr::DEVICE_DIRECTORY);
    assert_eq!(devices.len(), 2);
    let d = &devices[0];
    assert_eq!(get(d, 0), Some(&s("Lamp")));
    assert_eq!(get(d, 1), Some(&u(0)));
    assert_eq!(get(d, 2), Some(&u(n.into())));
    assert_eq!(get(d, 3), None);
    // The Bridged Node's own device types.
    assert_eq!(
        get(d, 4),
        Some(&Value::Array(vec![Element::anonymous(Value::Structure(
            vec![
                Element::new(Tag::Context(0), u(0x0013)),
                Element::new(Tag::Context(1), u(3)),
            ]
        ))]))
    );
    assert_eq!(
        get(d, 5),
        Some(&Value::Array(vec![Element::anonymous(s("living"))]))
    );
    assert_eq!(get(d, 6), Some(&u(0)));
    assert_eq!(get(d, 0xFE), Some(&u(1)));
    let d = &devices[1];
    assert_eq!(get(d, 0), None);
    assert_eq!(get(d, 1), None);
    assert_eq!(get(d, 2), None);
    assert_eq!(get(d, 3), Some(&u(3)));
    let locations = t.rd(attr::LOCATION_DIRECTORY);
    assert_eq!(locations.len(), 2);
    let l = &locations[0];
    assert_eq!(get(l, 0), Some(&s("living")));
    let desc = get(l, 1).unwrap();
    assert_eq!(get(desc, 0), Some(&s("Living Room")));
    assert_eq!(get(desc, 1), Some(&Value::Signed(0)));
    assert_eq!(get(desc, 2), Some(&Value::Null));
    assert_eq!(get(l, 2), Some(&u(0)));
    assert_eq!(get(l, 0xFE), Some(&u(1)));
}

// What the node refuses: a BridgedEndpoint that is no endpoint of the
// node, device types not those of that endpoint, an invalid device type
// or revision, an OriginalEndpoint out of range, a location no entry of
// the LocationDirectory has, two locations with one ID, strings and lists
// over their limits, and a fabric that does not exist.
// req: CORE-9.17.4.2-004, CORE-9.17.4.2-007, CORE-9.17.4.2-009, CORE-9.17.4.2-010
#[test]
fn bad_directories_are_refused() {
    let mut t = setup();
    let n = t.n;
    let one = |d: EcosystemDevice| EcosystemDirectory {
        devices: vec![d],
        locations: vec![room("living", "Living Room")],
    };
    assert_eq!(
        why(t.set(1, one(lamp(Some(999), &[])))),
        DirectoryError::Endpoint(999)
    );
    let wrong_types = EcosystemDevice {
        device_types: vec![(0x0100, 3)],
        ..lamp(Some(n), &[])
    };
    assert_eq!(why(t.set(1, one(wrong_types))), DirectoryError::DeviceType);
    for types in [
        vec![(0x0100, 0)],
        vec![(0x0000_C000, 1)],
        vec![(0xFFFF_0001, 1)],
    ] {
        let d = EcosystemDevice {
            device_types: types,
            ..lamp(None, &[])
        };
        assert_eq!(why(t.set(1, one(d))), DirectoryError::DeviceType);
    }
    let d = EcosystemDevice {
        original_endpoint: Some(0xFFFF),
        ..lamp(None, &[])
    };
    assert_eq!(why(t.set(1, one(d))), DirectoryError::Endpoint(0xFFFF));
    assert_eq!(
        why(t.set(1, one(lamp(None, &["garage"])))),
        DirectoryError::UnknownLocation("garage".into())
    );
    let twice = EcosystemDirectory {
        devices: vec![lamp(None, &["living"])],
        locations: vec![room("living", "A"), room("living", "B")],
    };
    assert_eq!(
        why(t.set(1, twice)),
        DirectoryError::DuplicateLocation("living".into())
    );
    let long = "x".repeat(65);
    let d = EcosystemDevice {
        device_name: Some(long.clone()),
        ..lamp(None, &[])
    };
    assert_eq!(why(t.set(1, one(d))), DirectoryError::TooLong);
    let mut many = one(lamp(None, &[]));
    many.devices[0].unique_location_ids = vec!["living".into(); 65];
    assert_eq!(why(t.set(1, many)), DirectoryError::TooLong);
    let mut far = one(lamp(None, &["living"]));
    far.locations[0].descriptor.name = "y".repeat(129);
    assert_eq!(why(t.set(1, far)), DirectoryError::TooLong);
    assert_eq!(why(t.set(9, one(lamp(None, &[])))), DirectoryError::Fabric);
    // An endpoint without the cluster.
    let now = t.w.now;
    assert!(matches!(
        t.w.node
            .set_ecosystem_directory(b"agg", 1, EcosystemDirectory::default(), now),
        Err(ExposeError::Ecosystem(None))
    ));
    assert!(t.rd(attr::DEVICE_DIRECTORY).is_empty());
}

// Locations no device is in are not shown, and go when the last device
// in them moves out.
// req: CORE-9.17.5.2-002
#[test]
fn unused_locations_are_dropped() {
    let mut t = setup();
    let dir = |rooms: &[&str]| EcosystemDirectory {
        devices: vec![lamp(None, rooms)],
        locations: vec![room("living", "Living Room"), room("hall", "Hall")],
    };
    t.set(1, dir(&["living"])).unwrap();
    let l = t.rd(attr::LOCATION_DIRECTORY);
    assert_eq!(l.len(), 1);
    assert_eq!(get(&l[0], 0), Some(&s("living")));
    t.set(1, dir(&["hall"])).unwrap();
    let l = t.rd(attr::LOCATION_DIRECTORY);
    assert_eq!(l.len(), 1);
    assert_eq!(get(&l[0], 0), Some(&s("hall")));
    t.set(1, dir(&[])).unwrap();
    assert!(t.rd(attr::LOCATION_DIRECTORY).is_empty());
}

// The edit times: the ecosystem's own when it gives them; otherwise the
// node's UTC time when a name, a device's locations or a location's
// descriptor changes, kept while they stay the same. A room renamed keeps
// its ID and only its descriptor's time moves; a device moved to another
// room changes its locations' time.
// req: CORE-9.17.4.2-011, CORE-9.17.4.3-003, CORE-9.17.4.3-004, CORE-9.17.4.3-006
#[test]
fn edit_times_follow_the_changes() {
    let mut t = setup();
    let now = t.w.now;
    let utc = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    t.w.node.set_wall_clock(Some((utc, 0)), now).unwrap();
    let epoch_us = (1_800_000_000 - 946_684_800) * 1_000_000;
    let dir = |name: &str, rooms: &[&str], hall: &str| EcosystemDirectory {
        devices: vec![EcosystemDevice {
            device_name: Some(name.into()),
            ..lamp(None, rooms)
        }],
        locations: vec![room("living", "Living Room"), room("hall", hall)],
    };
    t.set(1, dir("Lamp", &["living"], "Hall")).unwrap();
    let times = |t: &mut T| {
        let d = t.rd(attr::DEVICE_DIRECTORY);
        let l = t.rd(attr::LOCATION_DIRECTORY);
        let n = |v: Option<&Value>| match v {
            Some(Value::Unsigned(x)) => *x,
            v => panic!("{v:?}"),
        };
        (
            n(get(&d[0], 1)),
            n(get(&d[0], 6)),
            l.iter().map(|l| n(get(l, 2))).collect::<Vec<_>>(),
        )
    };
    assert_eq!(times(&mut t), (epoch_us, epoch_us, vec![epoch_us]));
    // Ten seconds on, the same directory: nothing moves.
    t.w.advance(Duration::from_secs(10));
    t.set(1, dir("Lamp", &["living"], "Hall")).unwrap();
    assert_eq!(times(&mut t), (epoch_us, epoch_us, vec![epoch_us]));
    // Moved to the hall: the device's locations changed, and the hall is
    // shown from now.
    let later = epoch_us + 10_000_000;
    t.set(1, dir("Lamp", &["hall"], "Hall")).unwrap();
    assert_eq!(times(&mut t), (epoch_us, later, vec![later]));
    // The hall renamed: same ID, its descriptor's time moves.
    t.w.advance(Duration::from_secs(5));
    let latest = later + 5_000_000;
    t.set(1, dir("Lamp", &["hall"], "Entrance Hall")).unwrap();
    assert_eq!(times(&mut t), (epoch_us, later, vec![latest]));
    let l = t.rd(attr::LOCATION_DIRECTORY);
    assert_eq!(get(&l[0], 0), Some(&s("hall")));
    // Renamed device.
    t.set(1, dir("Desk Lamp", &["hall"], "Entrance Hall"))
        .unwrap();
    assert_eq!(times(&mut t), (latest, later, vec![latest]));
    // The ecosystem's own times win.
    let mut d = dir("Desk Lamp", &["hall"], "Entrance Hall");
    d.devices[0].device_name_last_edit = Some(42);
    d.devices[0].unique_location_ids_last_edit = Some(43);
    d.locations[1].descriptor_last_edit = Some(44);
    t.set(1, d).unwrap();
    assert_eq!(times(&mut t), (42, 43, vec![44]));
    let kept = t.w.node.ecosystem_directory(b"node", 1).unwrap();
    assert_eq!(kept.devices[0].device_name_last_edit, Some(42));
}

// Each fabric is shown its own directory. Read unfiltered, another
// fabric's entries show only their fabric index; the lists need Manage.
// A fabric's directory leaves with the fabric, and directories are kept
// across a restart.
// req: CORE-9.17.4.2-001, CORE-9.17.4.3-001
#[test]
fn directories_are_per_fabric() {
    let mut t = setup();
    t.set(
        1,
        EcosystemDirectory {
            devices: vec![lamp(None, &["living"])],
            locations: vec![room("living", "Living Room")],
        },
    )
    .unwrap();
    // A second fabric.
    let (a, c0) = (t.a, t.c);
    let r =
        t.w.invoke_timed(
            a,
            c0,
            ac::ID,
            ac::cmd::OPEN_COMMISSIONING_WINDOW,
            ocw_fields(300, 34567890, 1234),
        )
        .unwrap();
    assert_eq!(support::status(&r), StatusIB::SUCCESS);
    let b = t.w.admin();
    let p = t.w.pase(b, 34567890).unwrap();
    let root = OtherRoot::new(&mut t.w.drbg);
    assert_eq!(t.w.add_noc_other(b, p, &root, NODE + 1), 2);
    let n = t.n;
    let read2 = |t: &mut T, at, filtered: bool| {
        entries(if filtered {
            t.w.read_at(b, p, n, eco::ID, at).unwrap()
        } else {
            t.w.read_unfiltered_at(b, p, n, eco::ID, at).unwrap()
        })
    };
    assert!(read2(&mut t, attr::DEVICE_DIRECTORY, true).is_empty());
    let other = read2(&mut t, attr::DEVICE_DIRECTORY, false);
    assert_eq!(
        other,
        vec![Value::Structure(vec![Element::new(
            Tag::Context(0xFE),
            u(1)
        )])]
    );
    let other = read2(&mut t, attr::LOCATION_DIRECTORY, false);
    assert_eq!(
        other,
        vec![Value::Structure(vec![Element::new(
            Tag::Context(0xFE),
            u(1)
        )])]
    );
    // The second fabric's own.
    t.set(
        2,
        EcosystemDirectory {
            devices: vec![EcosystemDevice {
                device_name: Some("Reading light".into()),
                ..lamp(None, &[])
            }],
            locations: vec![],
        },
    )
    .unwrap();
    let mine = read2(&mut t, attr::DEVICE_DIRECTORY, true);
    assert_eq!(mine.len(), 1);
    assert_eq!(get(&mine[0], 0), Some(&s("Reading light")));
    assert_eq!(get(&mine[0], 0xFE), Some(&u(2)));
    let first = t.rd(attr::DEVICE_DIRECTORY);
    assert_eq!(first.len(), 1);
    assert_eq!(get(&first[0], 0), Some(&s("Lamp")));
    // The read privilege.
    let d = eco::DEF.attributes[0];
    assert_eq!(d.read, Some(weft_im::model::cluster::Privilege::Manage));
    assert!(d.fabric_scoped && d.write.is_none());
    // Fabric 2 leaves.
    let r =
        t.w.invoke(
            a,
            c0,
            oc::ID,
            oc::cmd::REMOVE_FABRIC,
            fields(&[(0, u(2))]),
            Some(oc::cmd::NOC_RESPONSE),
        )
        .unwrap();
    assert!(support::response(&r).is_ok());
    assert_eq!(
        t.w.node.ecosystem_directory(b"node", 2).unwrap(),
        EcosystemDirectory::default()
    );
    // A restart keeps fabric 1's.
    let agg = t.agg;
    let mut w = t.w.restart();
    let now = w.now;
    w.node.expose(b"agg", aggregator(), now).unwrap();
    assert_eq!(w.node.expose(b"node", node(agg), now).unwrap(), n);
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).unwrap();
    let back = entries(w.read_at(a, c, n, eco::ID, attr::DEVICE_DIRECTORY).unwrap());
    assert_eq!(back.len(), 1);
    assert_eq!(get(&back[0], 0), Some(&s("Lamp")));
    let l = entries(
        w.read_at(a, c, n, eco::ID, attr::LOCATION_DIRECTORY)
            .unwrap(),
    );
    assert_eq!(l.len(), 1);
}
