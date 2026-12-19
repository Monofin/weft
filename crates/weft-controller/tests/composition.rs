//! A controller reading a bridge's composition and following its changes
//! (Core 9.2.10, 9.2.11, 9.12, 9.13, 9.17, 12.6.5), against a Weft node.

#[path = "../../weft-node/tests/support/mod.rs"]
mod support;

use std::time::Duration;

use support::wire::*;
use support::*;
use weft_controller::composition::{Change, Composition, Config, ids};
use weft_controller::im::subscribe_request;
use weft_controller::location::{Region, location_name};
use weft_im::engine::model::Endpoint;
use weft_im::model::cluster::InstanceConfig;
use weft_message::SessionHandle;
use weft_node::clusters::actions::{self as act, ActionsInfo, EndpointList, EndpointListType};
use weft_node::clusters::bridged_device::{self as bd, BridgedInfo};
use weft_node::clusters::power_source as ps;
use weft_onboarding::CommissioningFlow;

const AGGREGATOR: (u32, u16) = (0x000E, 2);
const BRIDGED_NODE: (u32, u16) = (0x0013, 3);
const POWER_SOURCE: (u32, u16) = (0x0011, 1);
// A test vendor's device type: composition is read the same whatever the
// bridged devices are.
const LIGHT: (u32, u16) = (0xFFF1_0001, 1);

fn bridged(label: Option<&str>, unique: &str) -> BridgedInfo {
    BridgedInfo {
        vendor_name: Some("Acme".into()),
        vendor_id: Some(0x1234),
        product_name: Some("Bulb".into()),
        product_id: Some(0x42),
        node_label: label.map(Into::into),
        unique_id: Some(unique.into()),
        configuration_version: true,
        reachable: true,
        ..Default::default()
    }
}

fn device(parent: u16, info: BridgedInfo, battery: bool) -> Endpoint {
    let mut e = Endpoint {
        device_types: vec![BRIDGED_NODE, LIGHT],
        parent,
        ..Default::default()
    };
    e.clusters.insert(bd::ID, bd::cluster(info).unwrap());
    if battery {
        e.device_types.push(POWER_SOURCE);
        let ic = InstanceConfig {
            feature_map: ps::feature::BAT,
            attributes: [ps::attr::BAT_PERCENT_REMAINING].into_iter().collect(),
            ..Default::default()
        };
        e.clusters.insert(ps::ID, ps::cluster(&ic).unwrap());
    }
    e
}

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
        device_types: vec![AGGREGATOR],
        full_family: true,
        ..Default::default()
    };
    e.clusters.insert(
        act::ID,
        act::cluster(ActionsInfo {
            actions: vec![],
            endpoint_lists: vec![],
            setup_url: None,
            commands: 0,
        })
        .unwrap(),
    );
    let agg = w.node.expose(b"agg", e, now).unwrap();
    Fx { w, a, c, agg }
}

fn feed(f: &mut Fx, comp: &mut Composition) {
    let now = f.w.now;
    for e in std::mem::take(&mut f.w.admins[f.a].client) {
        if std::env::var("DBG").is_ok() {
            eprintln!("EV {e:?}");
        }
        comp.take(&e, now);
    }
}

// The client walks PartsList from the root to find the aggregator and the
// bridged devices, names each by its NodeLabel (or product name), reads
// battery state from their Power Source cluster like a native node's, and
// derives rooms from the Actions EndpointLists. It subscribes to the
// Descriptor, both Basic clusters, Actions and Ecosystem Information to
// learn of devices added or removed and of renames.
// req: CORE-9.12.3-001, CORE-9.12.3-002, CORE-9.12.3-003, CORE-9.12.3-004, CORE-9.12.2.1-002, CORE-9.12.6-002, CORE-9.12.7-004, CORE-9.12.5-002, CORE-9.2.10-004
#[test]
fn bridged_devices_are_discovered_named_and_followed() {
    let mut f = setup();
    let now = f.w.now;
    let kitchen =
        f.w.node
            .expose(
                b"k",
                device(f.agg, bridged(Some("Kitchen"), "u-k"), true),
                now,
            )
            .unwrap();
    let hall =
        f.w.node
            .expose(b"h", device(f.agg, bridged(Some(""), "u-h"), false), now)
            .unwrap();
    f.w.node
        .set_power_source(
            b"k",
            ps::attr::BAT_PERCENT_REMAINING,
            weft_tlv::Value::Unsigned(150),
            now,
        )
        .unwrap();
    f.w.node
        .set_actions(
            b"agg",
            vec![],
            vec![EndpointList {
                id: 0xE001,
                name: "Kitchen area".into(),
                list_type: EndpointListType::Room,
                endpoints: vec![kitchen],
            }],
            now,
        )
        .unwrap();

    let mut comp = Composition::new(Config {
        holdoff: Duration::from_secs(120),
    });
    let req = subscribe_request(Composition::watch_paths(), vec![], false, 0, 3600);
    f.w.subscribe_request(f.a, f.c, &req).unwrap();
    feed(&mut f, &mut comp);
    assert!(comp.walk().contains(&kitchen) && comp.walk().contains(&hall));
    assert_eq!(comp.aggregators(), vec![f.agg]);
    let devs = comp.bridged_devices();
    let k = devs.iter().find(|d| d.endpoint == kitchen).unwrap();
    assert_eq!(k.label, "Kitchen");
    assert_eq!(k.unique_id.as_deref(), Some("u-k"));
    assert_eq!((k.vendor_id, k.product_id), (Some(0x1234), Some(0x42)));
    assert_eq!(k.device_types, vec![LIGHT.0, POWER_SOURCE.0]);
    assert_eq!(k.power.unwrap().battery_half_percent, Some(150));
    let h = devs.iter().find(|d| d.endpoint == hall).unwrap();
    assert_eq!(h.label, "Bulb", "no NodeLabel: the product name");
    assert!(h.power.is_none());
    let g = comp.groupings();
    assert_eq!(g.len(), 1);
    assert_eq!(
        (g[0].name.as_str(), g[0].endpoints.clone()),
        ("Kitchen area", vec![kitchen])
    );
    comp.take_changes();

    // A rename is reported and noticed.
    f.w.node
        .set_bridged_node_label(b"h", "Hall", f.w.now)
        .unwrap();
    f.w.advance(Duration::from_secs(2));
    feed(&mut f, &mut comp);
    assert!(comp.take_changes().contains(&Change::NamesChanged(hall)));
    assert_eq!(
        comp.bridged_devices()
            .iter()
            .find(|d| d.endpoint == hall)
            .unwrap()
            .label,
        "Hall"
    );

    // A device withdrawn: its endpoint goes, and with it all the client
    // knew of it.
    let now = f.w.now;
    f.w.node.withdraw(b"h", now).unwrap();
    f.w.advance(Duration::from_secs(2));
    feed(&mut f, &mut comp);
    let ch = comp.take_changes();
    assert!(ch.contains(&Change::EndpointsRemoved(vec![hall])), "{ch:?}");
    assert!(
        comp.cache()
            .get(hall, ids::BRIDGED_BASIC, ids::NODE_LABEL)
            .is_none()
    );
    assert!(comp.bridged_devices().iter().all(|d| d.endpoint != hall));

    // Added again: noticed as new.
    let now = f.w.now;
    let again =
        f.w.node
            .expose(
                b"n",
                device(f.agg, bridged(Some("Porch"), "u-n"), false),
                now,
            )
            .unwrap();
    f.w.advance(Duration::from_secs(2));
    feed(&mut f, &mut comp);
    assert!(
        comp.take_changes()
            .contains(&Change::EndpointsAdded(vec![again]))
    );
}

// A ConfigurationVersion change of a bridged device (and the bridge's own)
// is acted on only once the whole report is in, and then only after a
// hold-off the client chose, restarted by each further change.
// req: CORE-9.2.11-004, CORE-9.2.11-006, CORE-9.2.11-007
#[test]
fn configuration_changes_are_acted_on_after_the_whole_report_and_a_holdoff() {
    let mut f = setup();
    let now = f.w.now;
    let k =
        f.w.node
            .expose(
                b"k",
                device(f.agg, bridged(Some("Kitchen"), "u-k"), false),
                now,
            )
            .unwrap();
    let hold = Duration::from_secs(300);
    let mut comp = Composition::new(Config { holdoff: hold });
    let req = subscribe_request(Composition::watch_paths(), vec![], false, 0, 3600);
    f.w.subscribe_request(f.a, f.c, &req).unwrap();
    // The priming report runs over several chunks: nothing is acted on
    // until the last.
    let events = std::mem::take(&mut f.w.admins[f.a].client);
    let reports: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, weft_im::engine::client::ClientEvent::Report { .. }))
        .collect();
    assert!(reports.len() > 1, "a chunked priming report");
    let now = f.w.now;
    for e in &reports[..reports.len() - 1] {
        comp.take(e, now);
        assert!(comp.walk() == vec![0], "nothing applied before the end");
    }
    for e in &events {
        comp.take(e, now);
    }
    assert!(comp.walk().contains(&k));
    assert!(comp.take_changes().is_empty());

    f.w.node
        .bridged_configuration_changed(b"k", f.w.now)
        .unwrap();
    f.w.advance(Duration::from_secs(2));
    feed(&mut f, &mut comp);
    let ch = comp.take_changes();
    assert!(ch.contains(&Change::ConfigurationChanged(k)), "{ch:?}");
    assert!(
        ch.contains(&Change::ConfigurationChanged(0)),
        "the bridge's too"
    );
    let due = comp.poll_timeout().unwrap();
    assert_eq!(due, f.w.now + hold);
    // A second change within the hold-off pushes it out.
    f.w.advance(Duration::from_secs(100));
    f.w.node
        .bridged_configuration_changed(b"k", f.w.now)
        .unwrap();
    f.w.advance(Duration::from_secs(2));
    feed(&mut f, &mut comp);
    comp.handle_timeout(due);
    let ch = comp.take_changes();
    assert!(
        ch.iter().all(|c| !matches!(c, Change::Reevaluate(_))),
        "{ch:?}"
    );
    let due = comp.poll_timeout().unwrap();
    comp.handle_timeout(due);
    let ch = comp.take_changes();
    assert!(
        ch.iter()
            .any(|c| matches!(c, Change::Reevaluate(e) if e.contains(&k) && e.contains(&0))),
        "{ch:?}"
    );
}

// Names a client shows for locations: the user's, else one made of the
// area type and floor in the region's numbering, never an opaque ID; and
// floors offered for choice labelled the region's way.
// req: CORE-7.19.2.49-003, CORE-7.19.2.49-005, CORE-7.19.2.49-006, CORE-7.19.2.49-007, CORE-7.19.2.49-008, CORE-7.19.2.49-009
#[test]
fn locations_are_named_and_floors_numbered_by_region() {
    let na = Region::NorthAmerica;
    let eu = Region::Europe;
    assert_eq!(eu.floor_number(1), 1);
    assert_eq!(na.floor_number(1), 0);
    assert_eq!(na.floor_number(2), 1);
    assert_eq!(na.floor_number(-1), -1);
    assert_eq!(eu.floor_number(0), 0);
    let labels = |r: Region| -> Vec<(String, i16)> { r.floor_choices(-1, 1) };
    assert_eq!(
        labels(na),
        vec![
            ("basement".to_string(), -1),
            ("first".to_string(), 0),
            ("second".to_string(), 1)
        ]
    );
    assert_eq!(
        labels(eu),
        vec![
            ("basement".to_string(), -1),
            ("ground".to_string(), 0),
            ("first".to_string(), 1)
        ]
    );
    assert_eq!(
        location_name(Some("Blue room"), Some(0x07), Some(1), eu).as_deref(),
        Some("Blue room")
    );
    assert_eq!(
        location_name(None, Some(0x07), Some(1), eu).as_deref(),
        Some("Bedroom, first floor")
    );
    assert_eq!(
        location_name(None, Some(0x34), Some(0), na).as_deref(),
        Some("Living room, first floor")
    );
    assert_eq!(
        location_name(Some(" "), None, Some(-1), na).as_deref(),
        Some("Basement")
    );
    assert_eq!(location_name(None, None, None, na), None);
}

// A client that knows only general tags of the Identified Object
// namespace takes a specific one for the nearest general tag it knows: a
// dog as a pet or an animal, a child as a person.
// req: NS-28-002, NS-28-004
#[test]
fn specific_object_tags_fall_back_to_general_ones() {
    use weft_controller::location::identified_object::*;
    assert_eq!(recognize(DOG, &[PET, ANIMAL, PERSON]), PET);
    assert_eq!(recognize(CAT, &[ANIMAL, PERSON]), ANIMAL);
    assert_eq!(recognize(CHILD, &[PERSON]), PERSON);
    assert_eq!(recognize(ADULT, &[ADULT, PERSON]), ADULT);
    assert_eq!(recognize(DOG, &[PERSON]), UNKNOWN);
    assert_eq!(recognize(CAR, &[VEHICLE]), VEHICLE);
}
