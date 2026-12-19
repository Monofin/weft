//! The camera device types (DEV 16): Camera, Floodlight Camera, Video
//! Doorbell, Intercom, Audio Doorbell, Snapshot Camera, Chime, Camera
//! Controller and Doorbell, checked against synthetic endpoints (the
//! Camera AV Stream Management and Zone Management clusters stand in by
//! their IDs and feature names).

use std::collections::BTreeSet;

use weft_im::clusters::descriptor;
use weft_im::engine::model::{Cluster, DataModel, Endpoint};
use weft_im::model::cluster::{
    Classification, ClusterDef, ClusterInstance, FeatureDef, InstanceConfig,
};
use weft_node::device_types::{self as dt, Violation};
use weft_node::runtime::NODE_PROTOCOLS;

const IDENTIFY: u32 = 0x0003;
const BINDING: u32 = 0x001E;
const SWITCH: u32 = 0x003B;
const TIME_SYNC: u32 = 0x0038;
const TLS_CERTIFICATES: u32 = 0x0801;
const TLS_CLIENT: u32 = 0x0802;
const ZONES: u32 = 0x0550;
const CAVSM: u32 = 0x0551;
const PROVIDER: u32 = 0x0553;
const REQUESTOR: u32 = 0x0554;
const PUSH_AV: u32 = 0x0555;
const CHIME_CLUSTER: u32 = 0x0556;

const CAMERA: u32 = 0x0142;
const FLOODLIGHT: u32 = 0x0144;
const VIDEO_DOORBELL: u32 = 0x0143;
const INTERCOM: u32 = 0x0140;
const AUDIO_DOORBELL: u32 = 0x0141;
const SNAPSHOT: u32 = 0x0145;
const CHIME: u32 = 0x0146;
const CONTROLLER: u32 = 0x0147;
const DOORBELL: u32 = 0x0148;
const ON_OFF_LIGHT: u32 = 0x0100;
const DIMMABLE_LIGHT: u32 = 0x0101;
const GENERIC_SWITCH: u32 = 0x000F;
const SPEAKER: u32 = 0x0022;
const POWER_SOURCE: u32 = 0x0011;

/// A stand-in cluster with these features, by name, bit by bit.
fn def(id: u32, features: &[&'static str]) -> &'static ClusterDef {
    let features: Vec<FeatureDef> = features
        .iter()
        .enumerate()
        .map(|(i, &name)| FeatureDef {
            bit: i as u8,
            code: name,
            name,
            conformance: "O",
        })
        .collect();
    Box::leak(Box::new(ClusterDef {
        id,
        name: "Test",
        revision: 1,
        classification: Classification::Application,
        quality: 0,
        features: Box::leak(features.into_boxed_slice()),
        attributes: &[],
        commands: &[],
        events: &[],
    }))
}

fn cluster(id: u32, features: &[&'static str], on: &[&str]) -> Cluster {
    let d = def(id, features);
    let map = features
        .iter()
        .enumerate()
        .filter(|(_, f)| on.contains(f))
        .fold(0, |m, (i, _)| m | 1 << i);
    let config = InstanceConfig {
        feature_map: map,
        ..Default::default()
    };
    Cluster {
        instance: ClusterInstance::new(d, &config, 0).unwrap(),
        server: None,
    }
}

const AV_FEATURES: [&str; 3] = ["Video", "Audio", "Snapshot"];

fn av(on: &[&str]) -> Cluster {
    cluster(CAVSM, &AV_FEATURES, on)
}

struct E {
    e: Endpoint,
}

impl E {
    fn new(types: &[(u32, u16)]) -> Self {
        Self {
            e: Endpoint {
                device_types: types.to_vec(),
                ..Default::default()
            },
        }
    }

    fn server(mut self, c: Cluster) -> Self {
        self.e.clusters.insert(c.instance.def.id, c);
        self
    }

    fn plain(self, id: u32) -> Self {
        self.server(cluster(id, &[], &[]))
    }

    /// A client cluster, and the Binding cluster a simple device type
    /// with one carries (DEV 1.1).
    fn client(mut self, id: u32) -> Self {
        self.e.client_clusters.insert(id);
        if !self.e.clusters.contains_key(&BINDING) {
            self = self.plain(BINDING);
        }
        self
    }

    fn parent(mut self, p: u16) -> Self {
        self.e.parent = p;
        self
    }

    fn done(mut self) -> Endpoint {
        descriptor::install(&mut self.e, 0).unwrap();
        self.e
    }
}

fn node() -> BTreeSet<String> {
    NODE_PROTOCOLS.iter().map(|p| p.to_string()).collect()
}

/// A root node with what the camera device types ask of it, or without
/// the TLS clusters, or without Power Source.
fn model(tls: bool, power_source: bool) -> DataModel {
    let mut m = DataModel::default();
    let mut types = vec![(0x0016, 5)];
    if power_source {
        types.push((POWER_SOURCE, 1));
    }
    let mut root = E::new(&types)
        .server(cluster(
            TIME_SYNC,
            &["TimeZone", "NTPClient", "NTPServer", "TimeSyncClient"],
            &["TimeZone", "NTPClient", "TimeSyncClient"],
        ))
        .client(TIME_SYNC);
    if tls {
        root = root.plain(TLS_CERTIFICATES).plain(TLS_CLIENT);
    }
    m.endpoints.insert(0, root.e);
    m
}

fn check(m: &DataModel, n: u16, e: &Endpoint) -> Vec<Violation> {
    dt::check(m, n, e, &node())
}

fn camera() -> E {
    E::new(&[(CAMERA, 1)])
        .server(av(&AV_FEATURES))
        .plain(PROVIDER)
        .client(REQUESTOR)
}

fn missing(device_type: u32, cluster: u32, server: bool) -> Violation {
    Violation::Cluster {
        device_type,
        cluster,
        server,
    }
}

fn element(device_type: u32, cluster: u32, name: &'static str) -> Violation {
    Violation::Element {
        device_type,
        cluster,
        name,
    }
}

fn disallowed(device_type: u32, cluster: u32, name: &'static str) -> Violation {
    Violation::DisallowedElement {
        device_type,
        cluster,
        name,
    }
}

// The device types are in the tables, at their revisions, and a Camera
// carries Camera AV Stream Management with video, audio and snapshots, a
// WebRTC Transport Provider server and Requestor client, and the
// optional clusters at will; a Zone Management cluster has
// two-dimensional zones.
// req: DEV-16.1.6-001, DEV-16.1.6-T001, DEV-16.1.6-T002, DEV-16.1.6-T003, DEV-16.1.6-T004, DEV-16.1.6-T005, DEV-16.1.6-T006, DEV-16.1.6-T008, DEV-16.1.7-T001, DEV-16.1.7-T002, DEV-16.1.7-T003, DEV-16.1.7-T004
#[test]
fn camera_clusters() {
    for (id, rev) in [
        (CAMERA, 1),
        (FLOODLIGHT, 1),
        (VIDEO_DOORBELL, 1),
        (INTERCOM, 2),
        (AUDIO_DOORBELL, 2),
        (SNAPSHOT, 1),
        (CHIME, 2),
        (CONTROLLER, 1),
        (DOORBELL, 2),
    ] {
        let d = dt::lookup(id).unwrap_or_else(|| panic!("{id:#06x}"));
        assert_eq!(d.revision, rev, "{}", d.name);
        assert_eq!(d.class, dt::Class::Simple);
        assert_eq!(d.scope, dt::Scope::Endpoint);
    }
    let m = model(true, true);
    assert_eq!(check(&m, 1, &camera().done()), vec![]);
    let e = E::new(&[(CAMERA, 1)]).server(av(&AV_FEATURES)).done();
    assert_eq!(
        check(&m, 1, &e),
        vec![
            missing(CAMERA, PROVIDER, true),
            missing(CAMERA, REQUESTOR, false)
        ]
    );
    let e = E::new(&[(CAMERA, 1)])
        .server(av(&["Video", "Audio"]))
        .plain(PROVIDER)
        .client(REQUESTOR)
        .done();
    assert_eq!(check(&m, 1, &e), vec![element(CAMERA, CAVSM, "Snapshot")]);
    let e = camera()
        .server(cluster(ZONES, &["TwoDimensionalCartesianZone"], &[]))
        .done();
    assert_eq!(
        check(&m, 1, &e),
        vec![element(CAMERA, ZONES, "TwoDimensionalCartesianZone")]
    );
    let e = camera()
        .server(cluster(
            ZONES,
            &["TwoDimensionalCartesianZone"],
            &["TwoDimensionalCartesianZone"],
        ))
        .plain(PUSH_AV)
        .plain(REQUESTOR)
        .client(PROVIDER)
        .done();
    assert_eq!(check(&m, 1, &e), vec![]);
}

// A Camera's conditions on the root node: the TLS clusters, time
// synchronization, and Power Source.
// req: DEV-2.1.5-002
#[test]
fn camera_root_conditions() {
    let e = camera().done();
    let v = check(&model(false, true), 1, &e);
    assert!(
        v.contains(&missing(0x0016, TLS_CERTIFICATES, true)),
        "{v:?}"
    );
    assert!(v.contains(&missing(0x0016, TLS_CLIENT, true)), "{v:?}");
    assert_eq!(
        check(&model(true, false), 1, &e),
        vec![Violation::DeviceType {
            device_type: CAMERA,
            needs: POWER_SOURCE
        }]
    );
    // Without the time synchronization the conditions call for.
    let mut m = model(true, true);
    m.endpoints.get_mut(&0).unwrap().clusters.remove(&TIME_SYNC);
    let v = check(&m, 1, &e);
    assert!(v.contains(&missing(0x0016, TIME_SYNC, true)), "{v:?}");
}

// A Floodlight Camera has an On/Off Light (or a superset) and one Camera
// below it; a Video Doorbell one Camera and a Doorbell.
// req: DEV-16.2.4-001, DEV-16.3.3-001
#[test]
fn composed_cameras() {
    let mut m = model(true, true);
    m.endpoints.insert(1, E::new(&[(FLOODLIGHT, 1)]).done());
    assert_eq!(
        dt::check_parts(&m, 1, &node()),
        vec![
            Violation::Parts {
                device_type: FLOODLIGHT,
                any_of: &[ON_OFF_LIGHT]
            },
            Violation::Parts {
                device_type: FLOODLIGHT,
                any_of: &[CAMERA]
            },
        ]
    );
    m.endpoints
        .insert(2, E::new(&[(DIMMABLE_LIGHT, 4)]).parent(1).done());
    m.endpoints.insert(3, camera().parent(1).done());
    assert_eq!(dt::check_parts(&m, 1, &node()), vec![]);
    m.endpoints.insert(4, camera().parent(1).done());
    assert_eq!(
        dt::check_parts(&m, 1, &node()),
        vec![Violation::PartCount {
            device_type: FLOODLIGHT,
            part: CAMERA,
            condition: None
        }]
    );
    let mut m = model(true, true);
    m.endpoints.insert(1, E::new(&[(VIDEO_DOORBELL, 1)]).done());
    m.endpoints.insert(2, camera().parent(1).done());
    assert_eq!(
        dt::check_parts(&m, 1, &node()),
        vec![Violation::Parts {
            device_type: VIDEO_DOORBELL,
            any_of: &[DOORBELL]
        }]
    );
    m.endpoints.insert(3, doorbell().parent(1).done());
    assert_eq!(dt::check_parts(&m, 1, &node()), vec![]);
}

fn doorbell() -> E {
    E::new(&[(DOORBELL, 2)])
        .plain(IDENTIFY)
        .server(cluster(
            SWITCH,
            &["LatchingSwitch", "MomentarySwitch"],
            &["MomentarySwitch"],
        ))
        .client(CHIME_CLUSTER)
}

// A Doorbell: Identify, a momentary Switch, a Chime client.
// req: DEV-16.9.2.1-001, DEV-16.9.2.1-T001, DEV-16.9.2.1-T002, DEV-16.9.2.1-T003, DEV-16.9.2.2-T001
#[test]
fn doorbell_clusters() {
    let m = model(true, true);
    assert_eq!(check(&m, 1, &doorbell().done()), vec![]);
    let e = E::new(&[(DOORBELL, 2)])
        .plain(IDENTIFY)
        .server(cluster(
            SWITCH,
            &["LatchingSwitch", "MomentarySwitch"],
            &["LatchingSwitch"],
        ))
        .done();
    assert_eq!(
        check(&m, 1, &e),
        vec![
            missing(DOORBELL, CHIME_CLUSTER, false),
            element(DOORBELL, SWITCH, "MomentarySwitch")
        ]
    );
}

fn intercom() -> E {
    E::new(&[(INTERCOM, 2)])
        .server(av(&["Audio"]))
        .plain(PROVIDER)
        .client(PROVIDER)
        .plain(REQUESTOR)
        .client(REQUESTOR)
}

// An Intercom: audio (video optional, no snapshots), both WebRTC
// clusters as server and client, and a momentary Generic Switch below
// it; its conditions on the root node.
// req: DEV-16.4.4-001, DEV-16.4.4-002, DEV-16.4.6-001, DEV-16.4.6-T002, DEV-16.4.6-T004, DEV-16.4.6-T005, DEV-16.4.6-T006, DEV-16.4.6-T007, DEV-16.4.7-T001, DEV-16.4.7-T002, DEV-16.4.7-T003, DEV-16.4.8-T001, DEV-2.1.5-002
#[test]
fn intercom_clusters_and_parts() {
    let mut m = model(true, true);
    assert_eq!(check(&m, 1, &intercom().done()), vec![]);
    let e = intercom().server(av(&["Audio", "Video"])).done();
    assert_eq!(check(&m, 1, &e), vec![]);
    let e = intercom().server(av(&["Video"])).done();
    assert_eq!(check(&m, 1, &e), vec![element(INTERCOM, CAVSM, "Audio")]);
    let e = intercom().server(av(&AV_FEATURES)).done();
    assert_eq!(
        check(&m, 1, &e),
        vec![disallowed(INTERCOM, CAVSM, "Snapshot")]
    );
    let e = E::new(&[(INTERCOM, 2)])
        .server(av(&["Audio"]))
        .plain(PROVIDER)
        .done();
    assert_eq!(
        check(&m, 1, &e),
        vec![
            missing(INTERCOM, PROVIDER, false),
            missing(INTERCOM, REQUESTOR, true),
            missing(INTERCOM, REQUESTOR, false)
        ]
    );
    assert_eq!(
        check(&model(true, false), 1, &intercom().done()),
        vec![Violation::DeviceType {
            device_type: INTERCOM,
            needs: POWER_SOURCE
        }]
    );
    m.endpoints.insert(1, intercom().done());
    assert_eq!(
        dt::check_parts(&m, 1, &node()),
        vec![Violation::Parts {
            device_type: INTERCOM,
            any_of: &[GENERIC_SWITCH]
        }]
    );
    let switch = |on: &str| {
        E::new(&[(GENERIC_SWITCH, 3)])
            .server(cluster(
                SWITCH,
                &["LatchingSwitch", "MomentarySwitch"],
                &[on],
            ))
            .parent(1)
            .done()
    };
    m.endpoints.insert(2, switch("LatchingSwitch"));
    assert_eq!(
        dt::check_parts(&m, 1, &node()),
        vec![element(GENERIC_SWITCH, SWITCH, "MomentarySwitch")]
    );
    m.endpoints.insert(2, switch("MomentarySwitch"));
    assert_eq!(dt::check_parts(&m, 1, &node()), vec![]);
}

// An Audio Doorbell: Identify, Switch, audio only, a Provider server, a
// Requestor client and a Chime client; the TLS certificates and Power
// Source on the root node.
// req: DEV-16.5.4-001, DEV-16.5.4-T001, DEV-16.5.4-T002, DEV-16.5.4-T003, DEV-16.5.4-T004, DEV-16.5.4-T007, DEV-16.5.4-T009, DEV-16.5.5-T001, DEV-16.5.5-T002, DEV-16.5.5-T003, DEV-2.1.5-002
#[test]
fn audio_doorbell_clusters() {
    let m = model(true, true);
    let ok = || {
        E::new(&[(AUDIO_DOORBELL, 2)])
            .plain(IDENTIFY)
            .plain(SWITCH)
            .server(av(&["Audio"]))
            .plain(PROVIDER)
            .client(REQUESTOR)
            .client(CHIME_CLUSTER)
    };
    assert_eq!(check(&m, 1, &ok().done()), vec![]);
    let e = ok().server(av(&["Audio", "Video"])).done();
    assert_eq!(
        check(&m, 1, &e),
        vec![disallowed(AUDIO_DOORBELL, CAVSM, "Video")]
    );
    let e = ok().server(av(&["Audio", "Snapshot"])).done();
    assert_eq!(
        check(&m, 1, &e),
        vec![disallowed(AUDIO_DOORBELL, CAVSM, "Snapshot")]
    );
    let e = ok().server(av(&["Video"])).done();
    assert_eq!(
        check(&m, 1, &e),
        vec![
            element(AUDIO_DOORBELL, CAVSM, "Audio"),
            disallowed(AUDIO_DOORBELL, CAVSM, "Video")
        ]
    );
    let e = E::new(&[(AUDIO_DOORBELL, 2)]).server(av(&["Audio"])).done();
    assert_eq!(
        check(&m, 1, &e),
        vec![
            missing(AUDIO_DOORBELL, IDENTIFY, true),
            missing(AUDIO_DOORBELL, SWITCH, true),
            missing(AUDIO_DOORBELL, PROVIDER, true),
            missing(AUDIO_DOORBELL, REQUESTOR, false),
            missing(AUDIO_DOORBELL, CHIME_CLUSTER, false)
        ]
    );
    let v = check(&model(false, false), 1, &ok().done());
    assert!(
        v.contains(&missing(0x0016, TLS_CERTIFICATES, true)),
        "{v:?}"
    );
    // TLSClientCond is optional for it.
    assert!(!v.contains(&missing(0x0016, TLS_CLIENT, true)), "{v:?}");
    assert!(v.contains(&Violation::DeviceType {
        device_type: AUDIO_DOORBELL,
        needs: POWER_SOURCE
    }));
}

// A Snapshot Camera: snapshots only; two-dimensional zones; Power Source
// and the time zone on the root node.
// req: DEV-16.6.6-001, DEV-16.6.6-T003, DEV-16.6.6-T004, DEV-16.6.7-T001, DEV-16.6.7-T002, DEV-16.6.7-T003, DEV-16.6.7-T004, DEV-2.1.5-002
#[test]
fn snapshot_camera_clusters() {
    let m = model(true, true);
    let e = E::new(&[(SNAPSHOT, 1)]).server(av(&["Snapshot"])).done();
    assert_eq!(check(&m, 1, &e), vec![]);
    let e = E::new(&[(SNAPSHOT, 1)])
        .server(av(&["Snapshot", "Video"]))
        .server(cluster(ZONES, &["TwoDimensionalCartesianZone"], &[]))
        .done();
    assert_eq!(
        check(&m, 1, &e),
        vec![
            element(SNAPSHOT, ZONES, "TwoDimensionalCartesianZone"),
            disallowed(SNAPSHOT, CAVSM, "Video")
        ]
    );
    let e = E::new(&[(SNAPSHOT, 1)]).server(av(&["Audio"])).done();
    assert_eq!(
        check(&m, 1, &e),
        vec![
            element(SNAPSHOT, CAVSM, "Snapshot"),
            disallowed(SNAPSHOT, CAVSM, "Audio")
        ]
    );
    let e = E::new(&[(SNAPSHOT, 1)]).done();
    assert_eq!(check(&m, 1, &e), vec![missing(SNAPSHOT, CAVSM, true)]);
    let mut m = model(true, false);
    m.endpoints.get_mut(&0).unwrap().clusters.remove(&TIME_SYNC);
    let v = check(
        &m,
        1,
        &E::new(&[(SNAPSHOT, 1)]).server(av(&["Snapshot"])).done(),
    );
    assert!(v.contains(&missing(0x0016, TIME_SYNC, true)), "{v:?}");
    assert!(v.contains(&Violation::DeviceType {
        device_type: SNAPSHOT,
        needs: POWER_SOURCE
    }));
}

// A Chime: a Chime server; one Speaker below it at most.
// req: DEV-16.7.5-001, DEV-16.7.5-T001
#[test]
fn chime_clusters() {
    let mut m = model(true, true);
    let e = E::new(&[(CHIME, 2)]).done();
    assert_eq!(check(&m, 1, &e), vec![missing(CHIME, CHIME_CLUSTER, true)]);
    m.endpoints
        .insert(1, E::new(&[(CHIME, 2)]).plain(CHIME_CLUSTER).done());
    assert_eq!(check(&m, 1, &m.endpoints[&1]), vec![]);
    m.endpoints
        .insert(2, E::new(&[(SPEAKER, 1)]).parent(1).done());
    assert_eq!(dt::check_parts(&m, 1, &node()), vec![]);
    m.endpoints
        .insert(3, E::new(&[(SPEAKER, 1)]).parent(1).done());
    assert_eq!(
        dt::check_parts(&m, 1, &node()),
        vec![Violation::PartCount {
            device_type: CHIME,
            part: SPEAKER,
            condition: None
        }]
    );
}

// A Camera Controller: a Requestor server and a Provider client; one on
// a node at most, and its required clusters on one endpoint of the node.
// req: DEV-16.8.3-001, DEV-16.8.3-002, DEV-16.8.3-T007, DEV-16.8.3-T008
#[test]
fn camera_controller_clusters() {
    let mut m = model(true, true);
    let ok = || {
        E::new(&[(CONTROLLER, 1)])
            .plain(REQUESTOR)
            .client(PROVIDER)
            .done()
    };
    assert_eq!(check(&m, 1, &ok()), vec![]);
    let e = E::new(&[(CONTROLLER, 1)]).done();
    assert_eq!(
        check(&m, 1, &e),
        vec![
            missing(CONTROLLER, PROVIDER, false),
            missing(CONTROLLER, REQUESTOR, true)
        ]
    );
    m.endpoints.insert(1, ok());
    // Two of them are duplicates too, which their tags would tell apart.
    let v = check(&m, 2, &ok());
    assert!(v.contains(&element(0, 0x001D, "TagList")), "{v:?}");
    assert_eq!(
        v.into_iter()
            .filter(|v| !matches!(v, Violation::Element { .. }))
            .collect::<Vec<_>>(),
        vec![
            Violation::PartCount {
                device_type: CONTROLLER,
                part: CONTROLLER,
                condition: None
            },
            disallowed_instance(REQUESTOR, true),
            disallowed_instance(PROVIDER, false),
        ]
    );
    // The controller's clusters once on the node: a second Requestor
    // server or Provider client elsewhere on it is refused, wherever it is
    // checked.
    let camera_requestor = camera().plain(REQUESTOR).done();
    assert_eq!(
        check(&m, 2, &camera_requestor),
        vec![disallowed_instance(REQUESTOR, true)]
    );
    let other = E::new(&[(0x0107, 4)])
        .plain(0x0406)
        .plain(IDENTIFY)
        .client(PROVIDER)
        .done();
    assert_eq!(
        check(&m, 2, &other),
        vec![disallowed_instance(PROVIDER, false)]
    );
    let mut m = model(true, true);
    m.endpoints.insert(2, camera_requestor);
    assert_eq!(
        check(&m, 1, &ok()),
        vec![disallowed_instance(REQUESTOR, true)]
    );
    // Without a controller on the node, any number may be.
    let mut m = model(true, true);
    m.endpoints.insert(1, camera().plain(REQUESTOR).done());
    let v = check(&m, 2, &camera().plain(REQUESTOR).done());
    assert!(
        v.iter().all(|v| matches!(v, Violation::Element { .. })),
        "{v:?}"
    );
}

fn disallowed_instance(cluster: u32, server: bool) -> Violation {
    Violation::DisallowedCluster {
        device_type: CONTROLLER,
        cluster,
        server,
    }
}

// A camera's own occupancy sensing is no Occupancy Sensor device type on
// its endpoint; an Occupancy Sensor below it is.
// req: DEV-16.1.4-002, DEV-16.1.4-003, DEV-16.6.4-002, DEV-16.6.4-003
#[test]
fn occupancy_sensor_beside_a_camera() {
    let mut m = model(true, true);
    m.endpoints.insert(1, camera().done());
    let child = E::new(&[(0x0107, 4)])
        .plain(0x0406)
        .plain(IDENTIFY)
        .parent(1)
        .done();
    assert_eq!(check(&m, 2, &child), vec![]);
    let m = model(true, true);
    let mut e = camera().plain(0x0406).done();
    assert_eq!(check(&m, 1, &e), vec![]);
    e.device_types.push((0x0107, 4));
    assert!(check(&m, 1, &e).contains(&Violation::ExcludedDeviceType {
        device_type: CAMERA,
        excluded: 0x0107
    }));
    let mut e = E::new(&[(SNAPSHOT, 1)]).server(av(&["Snapshot"])).done();
    e.device_types.push((0x0107, 4));
    assert!(check(&m, 1, &e).contains(&Violation::ExcludedDeviceType {
        device_type: SNAPSHOT,
        excluded: 0x0107
    }));
}

// The optional clusters of each device type may be there: none is
// refused.
// req: DEV-16.1.6-T007, DEV-16.1.6-T009, DEV-16.1.6-T010, DEV-16.4.6-T001, DEV-16.4.6-T003, DEV-16.4.6-T008, DEV-16.5.4-T005, DEV-16.5.4-T006, DEV-16.5.4-T008, DEV-16.6.6-T001, DEV-16.6.6-T002, DEV-16.6.6-T005, DEV-16.7.5-T002, DEV-16.8.3-T001, DEV-16.8.3-T002, DEV-16.8.3-T003, DEV-16.8.3-T004, DEV-16.8.3-T005, DEV-16.8.3-T006, DEV-16.8.3-T009, DEV-16.8.3-T010, DEV-16.8.3-T011
#[test]
fn optional_clusters() {
    let m = model(true, true);
    let e = camera().plain(0x0552).plain(0x0406).plain(IDENTIFY).done();
    assert_eq!(check(&m, 1, &e), vec![]);
    let e = intercom()
        .plain(IDENTIFY)
        .plain(0x0552)
        .client(CHIME_CLUSTER)
        .done();
    assert_eq!(check(&m, 1, &e), vec![]);
    let e = E::new(&[(AUDIO_DOORBELL, 2)])
        .plain(IDENTIFY)
        .plain(SWITCH)
        .server(av(&["Audio"]))
        .plain(PROVIDER)
        .client(PROVIDER)
        .plain(REQUESTOR)
        .client(REQUESTOR)
        .plain(PUSH_AV)
        .client(CHIME_CLUSTER)
        .done();
    assert_eq!(check(&m, 1, &e), vec![]);
    let e = E::new(&[(SNAPSHOT, 1)])
        .server(av(&["Snapshot"]))
        .plain(IDENTIFY)
        .plain(0x0406)
        .plain(0x0552)
        .done();
    assert_eq!(check(&m, 1, &e), vec![]);
    let e = E::new(&[(CHIME, 2)])
        .plain(CHIME_CLUSTER)
        .plain(IDENTIFY)
        .done();
    assert_eq!(check(&m, 1, &e), vec![]);
    let mut e = E::new(&[(CONTROLLER, 1)]).plain(REQUESTOR).client(PROVIDER);
    for c in [
        IDENTIFY,
        0x002F,
        0x0406,
        ZONES,
        CAVSM,
        0x0552,
        PUSH_AV,
        TLS_CERTIFICATES,
        TLS_CLIENT,
    ] {
        e = e.client(c);
    }
    assert_eq!(check(&m, 1, &e.done()), vec![]);
}

/// An Occupancy Sensor below endpoint `parent`, tagged by Position
/// (namespace 0x08) with `tags`.
fn occupancy_part(parent: u16, tags: &[u8]) -> Endpoint {
    let mut e = E::new(&[(0x0107, 4)])
        .plain(0x0406)
        .plain(IDENTIFY)
        .parent(parent);
    e.e.tags = tags
        .iter()
        .map(|&tag| weft_im::model::common::SemanticTag {
            mfg_code: None,
            namespace: 0x08,
            tag,
            label: None,
        })
        .collect();
    e.done()
}

// Composed cameras, intercoms, snapshot cameras and chimes keep to the
// System Model's disambiguation: two parts of the same device type side
// by side are told apart by their tags, and refused without them.
// req: DEV-16.1.4-001, DEV-16.4.4-003, DEV-16.6.4-001, DEV-16.7.3-001
#[test]
fn composed_parts_are_told_apart() {
    let parents = [
        camera(),
        intercom(),
        E::new(&[(SNAPSHOT, 1)]).server(av(&["Snapshot"])),
        E::new(&[(CHIME, 2)]).plain(CHIME_CLUSTER),
    ];
    for parent in parents {
        let mut m = model(true, true);
        m.endpoints.insert(1, parent.done());
        m.endpoints.insert(2, occupancy_part(1, &[]));
        assert_eq!(check(&m, 2, &m.endpoints[&2]), vec![]);
        let twin = occupancy_part(1, &[]);
        assert!(check(&m, 3, &twin).contains(&element(0, 0x001D, "TagList")));
        m.endpoints.insert(2, occupancy_part(1, &[0]));
        let twin = occupancy_part(1, &[1]);
        assert_eq!(check(&m, 3, &twin), vec![]);
        assert_eq!(check(&m, 2, &m.endpoints[&2]), vec![]);
    }
}

// An intercom part that lists a superset device type beside its subset
// has the superset as its primary device type (the superset rules of
// the System Model the Intercom's composition keeps to).
// req: DEV-16.4.4-003
#[test]
fn intercom_parts_keep_the_superset_rules() {
    let mut m = model(true, true);
    m.endpoints.insert(1, intercom().done());
    let light = E::new(&[(DIMMABLE_LIGHT, 4), (ON_OFF_LIGHT, 3)])
        .parent(1)
        .done();
    assert_eq!(
        dt::check_primary(ON_OFF_LIGHT, &light),
        Some(Violation::PrimaryIsSubset {
            primary: ON_OFF_LIGHT,
            superset: DIMMABLE_LIGHT
        })
    );
    assert_eq!(dt::check_primary(DIMMABLE_LIGHT, &light), None);
}
