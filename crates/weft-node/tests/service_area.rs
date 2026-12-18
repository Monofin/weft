//! Service Area (App 1.17) on an application endpoint, end to end.

mod support;

use std::time::Duration;

use support::wire::*;
use support::{NODE, drbg};
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::operational_state::{self as os, state};
use weft_node::app::service_area::{
    self as sa, Action, Area, AreaInfo, Config, Landmark, Location, Map, attr, cmd, feature,
    select_status, skip_status, status,
};
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;
const ACCEPTED: u32 = 0xFFF9;
const GENERATED: u32 = 0xFFF8;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn endpoint(w: &mut World, d: Device) -> Result<u16, String> {
    let (_, clusters) = w.node.device(d).map_err(|e| format!("{e:?}"))?;
    let mut e = weft_im::engine::model::Endpoint {
        // A manufacturer's device type: the cluster is under test here,
        // not a robot's composition.
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node
        .expose(b"thing", e, now)
        .map_err(|e| format!("{e:?}"))
}

fn setup(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let n = endpoint(&mut w, d).unwrap();
    w.node.take_effects();
    T { w, a, c, n }
}

fn builds(config: Config) -> bool {
    let w = World::new(CommissioningFlow::Standard);
    w.node
        .device(Device::new().with_service_area(config))
        .is_ok()
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

fn list(v: Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a.into_iter().map(|e| e.value).collect(),
        v => panic!("not a list: {v:?}"),
    }
}

fn array(items: Vec<Value>) -> Value {
    Value::Array(items.into_iter().map(Element::anonymous).collect())
}

fn ids(items: &[u32]) -> Value {
    array(items.iter().map(|a| u((*a).into())).collect())
}

fn get(v: &Value, tag: u8) -> Option<&Value> {
    support::field(v, tag)
}

/// A kitchen, a hall and a bedroom on the ground floor (map 1), and a
/// study upstairs (map 2).
fn house() -> (Vec<Map>, Vec<Area>) {
    let maps = vec![Map::new(1, "Ground floor"), Map::new(2, "First floor")];
    let areas = vec![
        Area::named(10, "Kitchen").on(1),
        Area::named(11, "Hall").on(1),
        Area::named(12, "Bedroom").on(1),
        Area::named(20, "Study").on(2),
    ];
    (maps, areas)
}

/// Every element, the device's state read from an Operational State
/// cluster beside it.
fn robot() -> Device {
    let (maps, areas) = house();
    let mut c = Config::all(maps, areas);
    c.operation = Some(os::ID);
    Device::new()
        .with_operational_state(os::Config::new())
        .with_service_area(c)
}

/// The same, without SelectWhileRunning.
fn plain_robot() -> Device {
    let (maps, areas) = house();
    let mut c = Config::all(maps, areas);
    c.operation = Some(os::ID);
    c.select_while_running = false;
    Device::new()
        .with_operational_state(os::Config::new())
        .with_service_area(c)
}

fn area_value(id: u32, map: Option<u32>, info: Value) -> Value {
    support::fields(&[
        (0, u(id.into())),
        (1, map.map_or(Value::Null, |m| u(m.into()))),
        (2, info),
    ])
}

fn named(name: &str) -> Value {
    support::fields(&[
        (
            0,
            support::fields(&[
                (0, Value::Utf8(name.into())),
                (1, Value::Null),
                (2, Value::Null),
            ]),
        ),
        (1, Value::Null),
    ])
}

fn progress(area: u32, st: u8, total: Value) -> Value {
    support::fields(&[
        (0, u(area.into())),
        (1, u(st.into())),
        (2, total),
        (3, Value::Null),
    ])
}

impl T {
    fn rd(&mut self, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, sa::ID, at)
    }

    fn val(&mut self, at: u32) -> Value {
        self.rd(at).expect("readable")
    }

    fn selected(&mut self) -> Vec<u64> {
        list(self.val(attr::SELECTED_AREAS))
            .into_iter()
            .map(|v| match v {
                Value::Unsigned(n) => n,
                v => panic!("{v:?}"),
            })
            .collect()
    }

    /// (AreaID, Status) of each Progress entry.
    fn progress(&mut self) -> Vec<(u64, u64)> {
        list(self.val(attr::PROGRESS))
            .iter()
            .map(|p| match (get(p, 0), get(p, 1)) {
                (Some(Value::Unsigned(a)), Some(Value::Unsigned(s))) => (*a, *s),
                _ => panic!("{p:?}"),
            })
            .collect()
    }

    /// Whether the node took the thing's report.
    fn report(&mut self, at: u32, v: Value) -> Result<(), ()> {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"thing", sa::ID, at, v, now);
        self.w.pump();
        r.map_err(|_| ())
    }

    /// The thing's operational state; an error comes with the error
    /// that caused it.
    fn set_state(&mut self, s: u8) {
        let now = self.w.now;
        let (at, v) = if s == state::ERROR {
            let e = os::ErrorState::new(os::error::UNABLE_TO_COMPLETE_OPERATION);
            (os::attr::OPERATIONAL_ERROR, e.to_value())
        } else {
            (os::attr::OPERATIONAL_STATE, u(s.into()))
        };
        self.w
            .node
            .report_attribute(b"thing", os::ID, at, v, now)
            .unwrap();
        self.w.pump();
    }

    /// The response's Status and StatusText.
    fn invoke(&mut self, command: u32, response: u32, fields: Value) -> (u64, String) {
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self
            .w
            .invoke_at(a, c, n, sa::ID, command, fields, Some(response))
            .expect("response");
        let (id, f) = support::response(&r).expect("a response");
        assert_eq!(id, response);
        match (get(&f, 0), get(&f, 1)) {
            (Some(Value::Unsigned(s)), Some(Value::Utf8(t))) => (*s, t.clone()),
            _ => panic!("{f:?}"),
        }
    }

    fn select(&mut self, areas: &[u32]) -> (u64, String) {
        self.invoke(
            cmd::SELECT_AREAS,
            cmd::SELECT_AREAS_RESPONSE,
            support::fields(&[(0, ids(areas))]),
        )
    }

    fn skip(&mut self, area: u32) -> (u64, String) {
        self.invoke(
            cmd::SKIP_AREA,
            cmd::SKIP_AREA_RESPONSE,
            support::fields(&[(0, u(area.into()))]),
        )
    }

    fn actions(&mut self) -> Vec<Action> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::ServiceArea(a) => Some(a),
                _ => None,
            })
            .collect()
    }

    fn subscribe(&mut self, attrs: &[u32]) {
        let paths = attrs
            .iter()
            .map(|at| AttributePath::new(self.n, sa::ID, *at))
            .collect();
        let (a, c) = (self.a, self.c);
        self.w
            .subscribe_attributes(a, c, paths, 3600)
            .expect("subscribed");
        self.w.take_attribute_reports(a);
    }

    fn reported(&mut self) -> Vec<(u32, Value)> {
        self.w.advance(Duration::ZERO);
        let a = self.a;
        self.w
            .take_attribute_reports(a)
            .into_iter()
            .flatten()
            .filter(|(p, _)| p.cluster == Some(sa::ID))
            .map(|(p, v)| (p.attribute.unwrap(), v))
            .collect()
    }
}

// The revision, the features, the optional attributes and commands as
// configured, and the areas and maps as structures.
// req: APP-1.17-001, APP-1.17.1-001, APP-1.17.4-001, APP-1.17.6.1-001, APP-1.17.6.2-001, APP-1.17.6.3-001, APP-1.17.6.4-003, APP-1.17.6.4-004, APP-1.17.5.1.2-008, APP-1.17.5.1.2-009, APP-1.17.5.1.2-010, APP-1.17.5.1.2-011, APP-1.17.5.1.2-012, APP-1.17.5.1.2-013, APP-1.17.5.1.2-016, APP-1.17.5.1.1-001, APP-1.17.5.1.1-002, APP-1.17.5.1.2-001, APP-1.17.5.1.2-002
#[test]
fn attributes_features_and_structures() {
    // A sensor watching rooms at once: no current area, no SkipArea.
    let mut t = setup(Device::new().with_service_area(Config::new(vec![
        Area::named(1, "Garage"),
        Area {
            id: 2,
            map: None,
            info: AreaInfo {
                location: Some(Location {
                    name: String::new(),
                    floor: Some(-1),
                    area_type: Some(0x0E),
                }),
                landmark: Some(Landmark {
                    tag: 0x05,
                    position: Some(0x02),
                }),
            },
        },
    ])));
    assert_eq!(t.val(CLUSTER_REVISION), u(2));
    assert_eq!(t.val(FEATURE_MAP), u(0));
    assert_eq!(
        list(t.val(ATTRIBUTE_LIST))
            .into_iter()
            .filter(|v| matches!(v, Value::Unsigned(n) if *n < 0xF000))
            .collect::<Vec<_>>(),
        vec![u(0), u(2)]
    );
    assert_eq!(t.rd(attr::CURRENT_AREA), Err(Status::UNSUPPORTED_ATTRIBUTE));
    assert_eq!(
        t.rd(attr::SUPPORTED_MAPS),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    assert_eq!(list(t.val(ACCEPTED)), vec![u(0)]);
    assert_eq!(list(t.val(GENERATED)), vec![u(1)]);
    let areas = list(t.val(attr::SUPPORTED_AREAS));
    assert_eq!(areas[0], area_value(1, None, named("Garage")));
    assert_eq!(
        areas[1],
        area_value(
            2,
            None,
            support::fields(&[
                (
                    0,
                    support::fields(&[
                        (0, Value::Utf8(String::new())),
                        (1, Value::Signed(-1)),
                        (2, u(0x0E)),
                    ])
                ),
                (1, support::fields(&[(0, u(0x05)), (1, u(0x02))])),
            ])
        )
    );
    assert_eq!(t.selected(), Vec::<u64>::new());

    // Every element: the three features, the maps, CurrentArea,
    // EstimatedEndTime, Progress and SkipArea.
    let mut t = setup(robot());
    assert_eq!(
        t.val(FEATURE_MAP),
        u((feature::SELRUN | feature::PROG | feature::MAPS).into())
    );
    assert_eq!(
        list(t.val(ATTRIBUTE_LIST))
            .into_iter()
            .filter(|v| matches!(v, Value::Unsigned(n) if *n < 0xF000))
            .collect::<Vec<_>>(),
        (0..6).map(u).collect::<Vec<_>>()
    );
    assert_eq!(
        list(t.val(attr::SUPPORTED_MAPS))[1],
        support::fields(&[(0, u(2)), (1, Value::Utf8("First floor".into()))])
    );
    assert_eq!(
        list(t.val(attr::SUPPORTED_AREAS))[3],
        area_value(20, Some(2), named("Study"))
    );
    assert_eq!(t.val(attr::CURRENT_AREA), Value::Null);
    assert_eq!(t.val(attr::ESTIMATED_END_TIME), Value::Null);
    assert_eq!(t.val(attr::PROGRESS), array(vec![]));
    assert_eq!(list(t.val(ACCEPTED)), vec![u(0), u(2)]);
    assert_eq!(list(t.val(GENERATED)), vec![u(1), u(3)]);
}

// A configuration that breaks the rules on areas, maps, the selection or
// the optional elements does not build.
// req: APP-1.17.5.1.1-002, APP-1.17.5.1.2-002, APP-1.17.5.1.2-003, APP-1.17.5.1.2-004, APP-1.17.5.1.2-005, APP-1.17.5.1.2-006, APP-1.17.5.1.2-007, APP-1.17.5.1.2-014, APP-1.17.5.1.2-015, APP-1.17.6.1-002, APP-1.17.6.1-003, APP-1.17.6.1-004, APP-1.17.6.2-002, APP-1.17.6.2-003, APP-1.17.6.3-002, APP-1.17.6.3-003
#[test]
fn configurations_keep_the_rules() {
    let (maps, areas) = house();
    assert!(builds(Config::all(maps.clone(), areas.clone())));
    assert!(builds(Config::new(vec![Area::named(1, "A")])));
    // Unique AreaIDs.
    assert!(!builds(Config::new(vec![
        Area::named(1, "A"),
        Area::named(1, "B")
    ])));
    // Without maps, unique descriptions and no MapID.
    assert!(!builds(Config::new(vec![
        Area::named(1, "A"),
        Area::named(2, "A")
    ])));
    assert!(!builds(Config::new(vec![Area::named(1, "A").on(1)])));
    // With maps, a known MapID, and unique by map and description: the
    // same name on two floors is fine.
    let mut other = areas.clone();
    other.push(Area::named(30, "Loft").on(3));
    assert!(!builds(Config::all(maps.clone(), other)));
    let mut other = areas.clone();
    other.push(Area::named(30, "Kitchen"));
    assert!(!builds(Config::all(maps.clone(), other)));
    let mut other = areas.clone();
    other.push(Area::named(30, "Kitchen").on(1));
    assert!(!builds(Config::all(maps.clone(), other)));
    let mut other = areas.clone();
    other.push(Area::named(30, "Kitchen").on(2));
    assert!(builds(Config::all(maps.clone(), other)));
    // Maps: unique IDs and unique names.
    assert!(!builds(Config::all(
        vec![Map::new(1, "A"), Map::new(1, "B")],
        vec![Area::named(1, "X").on(1)]
    )));
    assert!(!builds(Config::all(
        vec![Map::new(1, "A"), Map::new(2, "A")],
        vec![Area::named(1, "X").on(1)]
    )));
    // An area must mean something: not both null, not an empty name
    // with nothing else.
    let info = |location: Option<Location>, landmark: Option<Landmark>| {
        Config::new(vec![Area {
            id: 1,
            map: None,
            info: AreaInfo { location, landmark },
        }])
    };
    let place = |name: &str, floor, area_type| {
        Some(Location {
            name: name.into(),
            floor,
            area_type,
        })
    };
    let sofa = Some(Landmark {
        tag: 0x1F,
        position: None,
    });
    assert!(!builds(info(None, None)));
    assert!(builds(info(None, sofa)));
    assert!(!builds(info(place("", None, None), None)));
    assert!(builds(info(place("", Some(0), None), None)));
    assert!(builds(info(place("", None, Some(0x0E)), None)));
    assert!(builds(info(place("", None, None), sofa)));
    // Tags within their namespaces.
    assert!(!builds(info(place("", None, Some(0x60)), None)));
    assert!(!builds(info(
        None,
        Some(Landmark {
            tag: 0x33,
            position: None
        })
    )));
    assert!(!builds(info(
        None,
        Some(Landmark {
            tag: 0x05,
            position: Some(0x07)
        })
    )));
    // The selection: supported areas, each once.
    let mut c = Config::all(maps.clone(), areas.clone());
    c.selected = vec![10, 11];
    assert!(builds(c.clone()));
    c.selected = vec![10, 10];
    assert!(!builds(c.clone()));
    c.selected = vec![99];
    assert!(!builds(c));
    // EstimatedEndTime needs CurrentArea; SkipArea needs CurrentArea or
    // Progress.
    let mut c = Config::new(vec![Area::named(1, "A")]);
    c.estimated_end_time = true;
    assert!(!builds(c.clone()));
    c.current_area = true;
    assert!(builds(c));
    let mut c = Config::new(vec![Area::named(1, "A")]);
    c.skip_area = true;
    assert!(!builds(c.clone()));
    c.progress = true;
    assert!(builds(c));
}

// SelectAreas: repeats count once, an unknown area is refused with its
// ID, the same selection succeeds at once, a device that is operating
// takes a new one only with SelectWhileRunning, a device that cannot
// reach every area says so, and an accepted selection is handed over.
// req: APP-1.17-002, APP-1.17.7.1-001, APP-1.17.7.1-002, APP-1.17.7.1.1-001, APP-1.17.7.1.2-001, APP-1.17.7.1.2-002, APP-1.17.7.1.2-003, APP-1.17.7.1.2-004, APP-1.17.7.1.2-005, APP-1.17.7.1.2-006, APP-1.17.7.1.2-007, APP-1.17.7.1.2-008, APP-1.17.7.1.2-009, APP-1.17.7.1.2-010, APP-1.17.6.3-001
#[test]
fn select_areas() {
    let mut t = setup(plain_robot());
    assert_eq!(t.select(&[10, 11, 10]), (0, String::new()));
    assert_eq!(t.selected(), vec![10, 11]);
    assert_eq!(t.actions(), vec![Action::Select(vec![10, 11])]);
    let (s, text) = t.select(&[10, 99]);
    assert_eq!(s, u64::from(select_status::UNSUPPORTED_AREA));
    assert!(text.contains("99"), "{text}");
    assert_eq!(t.selected(), vec![10, 11]);
    assert!(t.actions().is_empty());
    // The same areas: success, nothing to do.
    assert_eq!(t.select(&[10, 11]).0, 0);
    assert!(t.actions().is_empty());
    // Operating: refused with a reason, without SelectWhileRunning.
    t.set_state(state::RUNNING);
    let (s, text) = t.select(&[12]);
    assert_eq!(s, u64::from(select_status::INVALID_IN_MODE));
    assert!(!text.is_empty());
    // The same selection is still a success.
    assert_eq!(
        t.select(&[11, 10]).0,
        u64::from(select_status::INVALID_IN_MODE)
    );
    assert_eq!(t.select(&[10, 11]).0, 0);
    t.set_state(state::PAUSED);
    assert_eq!(t.select(&[12]).0, u64::from(select_status::INVALID_IN_MODE));
    t.set_state(state::STOPPED);
    // Anywhere: an empty list.
    assert_eq!(t.select(&[]).0, 0);
    assert_eq!(t.selected(), Vec::<u64>::new());
    assert_eq!(t.actions(), vec![Action::Select(vec![])]);

    // With SelectWhileRunning, a new selection while running.
    let mut t = setup(robot());
    t.set_state(state::RUNNING);
    assert_eq!(t.select(&[12, 20]).0, 0);
    assert_eq!(t.selected(), vec![12, 20]);

    // A device that works one floor at a time.
    let (maps, areas) = house();
    let mut c = Config::all(maps, areas);
    c.one_map_per_selection = true;
    let mut t = setup(Device::new().with_service_area(c));
    let (s, text) = t.select(&[10, 20]);
    assert_eq!(s, u64::from(select_status::INVALID_SET));
    assert!(!text.is_empty());
    assert_eq!(t.select(&[10, 12]).0, 0);
}

// SkipArea: refused with an empty selection, an unknown area, or a device
// not operating or not knowing where it is; else the area is marked
// skipped, and the application is told which areas remain, none when all
// are done.
// req: APP-1.17.7.1.2-011, APP-1.17.7.1.2-012, APP-1.17.7.1.2-013, APP-1.17.7.1.2-014, APP-1.17.7.1.2-015, APP-1.17.7.1.2-016, APP-1.17.7.1.2-017, APP-1.17.7.1.2-018, APP-1.17.7.1.2-019, APP-1.17.7.1.2-020, APP-1.17.7.1.2-021, APP-1.17.7.1.2-022, APP-1.17.7.1.2-023, APP-1.17.7.1.2-024
#[test]
fn skip_area() {
    let mut t = setup(robot());
    assert_eq!(t.skip(10).0, u64::from(skip_status::INVALID_AREA_LIST));
    assert_eq!(t.select(&[10, 11, 12]).0, 0);
    t.actions();
    let (s, text) = t.skip(99);
    assert_eq!(s, u64::from(skip_status::INVALID_SKIPPED_AREA));
    assert!(!text.is_empty());
    let (s, text) = t.skip(10);
    assert_eq!(s, u64::from(skip_status::INVALID_IN_MODE));
    assert!(!text.is_empty());
    t.set_state(state::RUNNING);
    // Running, but where?
    assert_eq!(t.skip(10).0, u64::from(skip_status::INVALID_IN_MODE));
    t.report(attr::CURRENT_AREA, u(10)).unwrap();
    t.report(
        attr::PROGRESS,
        array(vec![
            progress(10, status::OPERATING, Value::Null),
            progress(11, status::COMPLETED, u(300)),
            progress(12, status::PENDING, Value::Null),
        ]),
    )
    .unwrap();
    assert!(t.actions().is_empty());
    // Skip where it is: the rest is the bedroom.
    assert_eq!(t.skip(10), (0, String::new()));
    assert_eq!(
        t.actions(),
        vec![Action::Skip {
            area: 10,
            remaining: vec![12]
        }]
    );
    assert_eq!(
        t.progress(),
        vec![
            (10, status::SKIPPED.into()),
            (11, status::COMPLETED.into()),
            (12, status::PENDING.into())
        ]
    );
    t.report(attr::CURRENT_AREA, u(12)).unwrap();
    // Skip the bedroom too: nothing remains, the device stops.
    assert_eq!(t.skip(12).0, 0);
    assert_eq!(
        t.actions(),
        vec![Action::Skip {
            area: 12,
            remaining: vec![]
        }]
    );
    assert_eq!(t.progress()[2], (12, status::SKIPPED.into()));

    // Without CurrentArea or an Operational State cluster, SkipArea
    // goes by the progress alone.
    let mut c = Config::new(vec![Area::named(1, "A"), Area::named(2, "B")]);
    c.progress = true;
    c.skip_area = true;
    c.selected = vec![1, 2];
    let mut t = setup(Device::new().with_service_area(c));
    assert_eq!(t.skip(1).0, 0);
    assert_eq!(
        t.actions(),
        vec![Action::Skip {
            area: 1,
            remaining: vec![2]
        }]
    );
}

// What the thing reports is checked: supported areas and maps by their
// rules, a selection of supported areas, a current area that is
// supported, an end time only with a current area, progress entries of
// supported areas, each once, with a total time only when finished.
// req: APP-1.17.6.1-002, APP-1.17.6.2-002, APP-1.17.6.3-002, APP-1.17.6.3-003, APP-1.17.6.4-001, APP-1.17.6.4-002, APP-1.17.6.4-005, APP-1.17.6.5-001, APP-1.17.6.5-002, APP-1.17.6.6-001, APP-1.17.6.6-002, APP-1.17.6.6-003, APP-1.17.5.1.2-018, APP-1.17.5.1.2-019, APP-1.17.5.1.2-020, APP-1.17.5.1.2-022, APP-1.17.5.1.2-023
#[test]
fn reports_are_checked() {
    let mut t = setup(robot());
    let dup = array(vec![
        area_value(10, Some(1), named("Kitchen")),
        area_value(10, Some(1), named("Hall")),
    ]);
    assert_eq!(t.report(attr::SUPPORTED_AREAS, dup), Err(()));
    let maps = array(vec![
        support::fields(&[(0, u(1)), (1, Value::Utf8("A".into()))]),
        support::fields(&[(0, u(1)), (1, Value::Utf8("B".into()))]),
    ]);
    assert_eq!(t.report(attr::SUPPORTED_MAPS, maps), Err(()));
    assert_eq!(t.report(attr::SELECTED_AREAS, ids(&[10, 10])), Err(()));
    assert_eq!(t.report(attr::SELECTED_AREAS, ids(&[99])), Err(()));
    assert_eq!(t.report(attr::SELECTED_AREAS, ids(&[11])), Ok(()));
    assert_eq!(t.selected(), vec![11]);
    assert_eq!(t.report(attr::CURRENT_AREA, u(99)), Err(()));
    // No end time while nowhere.
    assert_eq!(t.report(attr::ESTIMATED_END_TIME, u(1_000_000)), Err(()));
    // Travelling through the hall, idle.
    t.report(attr::CURRENT_AREA, u(11)).unwrap();
    t.report(attr::ESTIMATED_END_TIME, u(1_000_000)).unwrap();
    assert_eq!(t.val(attr::ESTIMATED_END_TIME), u(1_000_000));
    // Lost: the end time goes too.
    t.report(attr::CURRENT_AREA, Value::Null).unwrap();
    assert_eq!(t.val(attr::ESTIMATED_END_TIME), Value::Null);
    // Progress.
    let bad = [
        array(vec![progress(99, status::PENDING, Value::Null)]),
        array(vec![
            progress(10, status::PENDING, Value::Null),
            progress(10, status::PENDING, Value::Null),
        ]),
        array(vec![progress(10, status::PENDING, u(5))]),
        array(vec![progress(10, 4, Value::Null)]),
    ];
    for v in bad {
        assert_eq!(t.report(attr::PROGRESS, v.clone()), Err(()), "{v:?}");
    }
    let good = array(vec![
        progress(10, status::COMPLETED, u(600)),
        support::fields(&[(0, u(11)), (1, u(status::OPERATING.into())), (3, u(120))]),
        progress(12, status::SKIPPED, Value::Null),
    ]);
    t.report(attr::PROGRESS, good.clone()).unwrap();
    assert_eq!(t.val(attr::PROGRESS), good);
}

// EstimatedEndTime is reported only when it goes to or from 0 or null,
// or comes sooner.
// req: APP-1.17.6.5-003
#[test]
fn estimated_end_time_is_reported_quietly() {
    let mut t = setup(robot());
    t.report(attr::CURRENT_AREA, u(10)).unwrap();
    t.subscribe(&[attr::ESTIMATED_END_TIME]);
    let step = |t: &mut T, v: Value| {
        t.report(attr::ESTIMATED_END_TIME, v).unwrap();
        t.reported().into_iter().map(|(_, v)| v).collect::<Vec<_>>()
    };
    assert_eq!(step(&mut t, u(1000)), vec![u(1000)]);
    assert_eq!(step(&mut t, u(900)), vec![u(900)]);
    // Later than thought: kept, not reported.
    assert_eq!(step(&mut t, u(950)), Vec::<Value>::new());
    assert_eq!(t.val(attr::ESTIMATED_END_TIME), u(950));
    assert_eq!(step(&mut t, u(0)), vec![u(0)]);
    assert_eq!(step(&mut t, u(2000)), vec![u(2000)]);
    assert_eq!(step(&mut t, Value::Null), vec![Value::Null]);
}

// Areas and maps change only while the device is not operating; a removed
// map takes its areas, and a removed area leaves the selection, the
// current area and the progress.
// req: APP-1.17.6.1-005, APP-1.17.6.1-006, APP-1.17.6.2-004, APP-1.17.6.2-005
#[test]
fn removing_areas_and_maps() {
    let mut t = setup(robot());
    assert_eq!(t.select(&[10, 11, 20]).0, 0);
    t.set_state(state::RUNNING);
    t.report(attr::CURRENT_AREA, u(11)).unwrap();
    t.report(
        attr::PROGRESS,
        array(vec![
            progress(10, status::COMPLETED, u(60)),
            progress(11, status::OPERATING, Value::Null),
            progress(20, status::PENDING, Value::Null),
        ]),
    )
    .unwrap();
    let fewer = array(vec![
        area_value(10, Some(1), named("Kitchen")),
        area_value(20, Some(2), named("Study")),
    ]);
    assert_eq!(t.report(attr::SUPPORTED_AREAS, fewer.clone()), Err(()));
    let one_map = array(vec![support::fields(&[
        (0, u(2)),
        (1, Value::Utf8("First floor".into())),
    ])]);
    assert_eq!(t.report(attr::SUPPORTED_MAPS, one_map.clone()), Err(()));
    t.set_state(state::STOPPED);
    // The hall goes.
    t.report(attr::SUPPORTED_AREAS, fewer).unwrap();
    assert_eq!(t.selected(), vec![10, 20]);
    assert_eq!(t.val(attr::CURRENT_AREA), Value::Null);
    assert_eq!(
        t.progress(),
        vec![(10, status::COMPLETED.into()), (20, status::PENDING.into())]
    );
    // The ground floor goes, and the kitchen with it.
    t.report(attr::SUPPORTED_MAPS, one_map).unwrap();
    assert_eq!(
        list(t.val(attr::SUPPORTED_AREAS)),
        vec![area_value(20, Some(2), named("Study"))]
    );
    assert_eq!(t.selected(), vec![20]);
    assert_eq!(t.progress(), vec![(20, status::PENDING.into())]);
    // No maps at all: areas on a map cannot stay.
    t.report(attr::SUPPORTED_MAPS, array(vec![])).unwrap();
    assert_eq!(t.val(attr::SUPPORTED_AREAS), array(vec![]));
    assert_eq!(t.selected(), Vec::<u64>::new());
    assert_eq!(t.val(attr::PROGRESS), array(vec![]));
    // Areas without a map are welcome now.
    t.report(
        attr::SUPPORTED_AREAS,
        array(vec![area_value(1, None, named("Everywhere"))]),
    )
    .unwrap();
}

// When the device starts operating on selected areas the progress lists
// each, pending; an operation that ends in an error skips what was not
// done; one that ends normally leaves the progress as it was.
// req: APP-1.17.6.6-004, APP-1.17.6.6-005, APP-1.17.6.6-006, APP-1.17.6.6-007
#[test]
fn progress_follows_the_operation() {
    let mut t = setup(robot());
    t.subscribe(&[attr::PROGRESS]);
    // Nothing selected: no progress laid out.
    t.set_state(state::RUNNING);
    assert_eq!(t.val(attr::PROGRESS), array(vec![]));
    t.set_state(state::STOPPED);
    assert_eq!(t.select(&[12, 10]).0, 0);
    t.set_state(state::RUNNING);
    assert_eq!(
        t.val(attr::PROGRESS),
        array(vec![
            progress(12, status::PENDING, Value::Null),
            progress(10, status::PENDING, Value::Null),
        ])
    );
    assert!(t.reported().iter().any(|(a, _)| *a == attr::PROGRESS));
    t.report(
        attr::PROGRESS,
        array(vec![
            progress(12, status::COMPLETED, u(100)),
            progress(10, status::OPERATING, Value::Null),
        ]),
    )
    .unwrap();
    // Paused and resumed: the same operation.
    t.set_state(state::PAUSED);
    t.set_state(state::RUNNING);
    assert_eq!(
        t.progress(),
        vec![
            (12, status::COMPLETED.into()),
            (10, status::OPERATING.into())
        ]
    );
    t.set_state(state::ERROR);
    assert_eq!(
        t.progress(),
        vec![(12, status::COMPLETED.into()), (10, status::SKIPPED.into())]
    );
    // Finished normally: as it was.
    t.set_state(state::STOPPED);
    assert_eq!(t.select(&[11]).0, 0);
    t.set_state(state::RUNNING);
    t.report(
        attr::PROGRESS,
        array(vec![progress(11, status::COMPLETED, u(30))]),
    )
    .unwrap();
    t.set_state(state::STOPPED);
    assert_eq!(t.progress(), vec![(11, status::COMPLETED.into())]);
}

// On a device that follows its thing, an accepted selection goes to the
// thing and shows once the thing reports it; the thing may refuse with
// its own status and text.
// req: APP-1.17.7.1.2-006, APP-1.17.7.1.2-009
#[test]
fn a_following_device_waits_for_its_thing() {
    let mut t = setup(robot().following_reports());
    let (a, c, n) = (t.a, t.c, t.n);
    let i = t.w.start_invoke_at(
        a,
        c,
        n,
        sa::ID,
        cmd::SELECT_AREAS,
        support::fields(&[(0, ids(&[10]))]),
        Some(cmd::SELECT_AREAS_RESPONSE),
    );
    let command = t.w.node.take_commands().remove(0).1;
    assert_eq!(
        command.effects,
        vec![Effect::ServiceArea(Action::Select(vec![10]))]
    );
    assert_eq!(t.selected(), Vec::<u64>::new());
    t.report(attr::SELECTED_AREAS, ids(&[10])).unwrap();
    let now = t.w.now;
    assert!(
        t.w.node
            .complete_command(command.ticket, Ok(()), now)
            .unwrap()
    );
    let answer = |t: &mut T, i| {
        t.w.events_of(a, i).into_iter().find_map(|e| match e {
            weft_im::engine::client::ClientEvent::InvokeResponse(_, r) => {
                let (id, f) = support::response(&r).expect("a response");
                assert_eq!(id, cmd::SELECT_AREAS_RESPONSE);
                match (get(&f, 0), get(&f, 1)) {
                    (Some(Value::Unsigned(s)), Some(Value::Utf8(t))) => Some((*s, t.clone())),
                    _ => None,
                }
            }
            _ => None,
        })
    };
    assert_eq!(answer(&mut t, i), Some((0, String::new())));
    assert_eq!(t.selected(), vec![10]);
    // The thing cannot reach the study from here.
    let i = t.w.start_invoke_at(
        a,
        c,
        n,
        sa::ID,
        cmd::SELECT_AREAS,
        support::fields(&[(0, ids(&[10, 20]))]),
        Some(cmd::SELECT_AREAS_RESPONSE),
    );
    let command = t.w.node.take_commands().remove(0).1;
    let now = t.w.now;
    let refused = sa::select_response(select_status::INVALID_SET, "the stairs are in the way");
    assert!(
        t.w.node
            .complete_command_response(command.ticket, refused, now)
            .unwrap()
    );
    assert_eq!(
        answer(&mut t, i),
        Some((3, "the stairs are in the way".to_string()))
    );
    assert_eq!(t.selected(), vec![10]);
    // An unknown area is refused by the node at once.
    assert_eq!(
        t.select(&[99]).0,
        u64::from(select_status::UNSUPPORTED_AREA)
    );
    assert!(t.w.node.take_commands().is_empty());
}

// The areas, maps, selection and progress the thing reported are kept
// across a restart.
// req: APP-1.17.6.3-001
#[test]
fn kept_across_a_restart() {
    let mut t = setup(robot());
    t.report(
        attr::SUPPORTED_AREAS,
        array(vec![
            area_value(10, Some(1), named("Kitchen")),
            area_value(20, Some(2), named("Study")),
        ]),
    )
    .unwrap();
    assert_eq!(t.select(&[20, 10]).0, 0);
    t.set_state(state::RUNNING);
    let areas = t.val(attr::SUPPORTED_AREAS);
    let progress = t.val(attr::PROGRESS);
    let mut w = t.w.restart();
    let a = w.admin();
    let mut d = drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).unwrap();
    let n = endpoint(&mut w, robot()).unwrap();
    let mut t = T { w, a, c, n };
    assert_eq!(t.val(attr::SUPPORTED_AREAS), areas);
    assert_eq!(t.selected(), vec![20, 10]);
    assert_eq!(t.val(attr::PROGRESS), progress);
}
