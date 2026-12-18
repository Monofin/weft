//! Zone Management (App 2.14) on an application endpoint, end to end.

mod support;

use std::time::Duration;

use support::wire::*;
use support::{NODE, drbg};
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::zone_management::{
    self as zm, Change, Config, Trigger, Vertex, Zone, ZoneInfo, attr, cmd, event, feature, source,
    stopped, zone_use,
};
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;
const ACCEPTED: u32 = 0xFFF9;
const GENERATED: u32 = 0xFFF8;

const MAX: Vertex = Vertex { x: 1919, y: 1079 };

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn endpoint(w: &mut World, d: Device) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        // A manufacturer's device type: the cluster is under test here,
        // not a camera's composition.
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(b"thing", e, now).unwrap()
}

fn setup(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let n = endpoint(&mut w, d);
    w.node.take_effects();
    T { w, a, c, n }
}

fn builds(config: Config) -> bool {
    let w = World::new(CommissioningFlow::Standard);
    w.node
        .device(Device::new().with_zone_management(config))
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

fn get(v: &Value, tag: u8) -> Option<&Value> {
    support::field(v, tag)
}

/// The maker's zone: the doorstep, for motion.
fn doorstep() -> Zone {
    let mut z = Zone::new(
        zone_use::MOTION,
        &[(100, 600), (500, 600), (500, 1000), (100, 1000)],
    );
    z.name = "Doorstep".into();
    z
}

fn square(x: u16, y: u16, side: u16, use_: u8) -> Zone {
    Zone::new(
        use_,
        &[(x, y), (x + side, y), (x + side, y + side), (x, y + side)],
    )
}

fn zone_value(z: &Zone) -> Value {
    let mut f = vec![
        (0, Value::Utf8(z.name.clone())),
        (1, u(z.use_.into())),
        (
            2,
            Value::Array(
                z.vertices
                    .iter()
                    .map(|p| {
                        Element::anonymous(support::fields(&[
                            (0, u(p.x.into())),
                            (1, u(p.y.into())),
                        ]))
                    })
                    .collect(),
            ),
        ),
    ];
    if let Some(c) = &z.color {
        f.push((3, Value::Utf8(c.clone())));
    }
    support::fields(&f)
}

fn trigger_value(t: &Trigger) -> Value {
    let mut f = vec![
        (0, u(t.zone.into())),
        (1, u(t.initial.into())),
        (2, u(t.augmentation.into())),
        (3, u(t.max.into())),
        (4, u(t.blind.into())),
    ];
    if let Some(s) = t.sensitivity {
        f.push((5, u(s.into())));
    }
    support::fields(&f)
}

fn trigger(zone: u16, initial: u32, augmentation: u32, max: u32, blind: u32) -> Trigger {
    Trigger {
        zone,
        initial,
        augmentation,
        max,
        blind,
        sensitivity: None,
    }
}

/// Every feature: the doorstep from the maker, five user zones.
fn camera() -> Device {
    Device::new().with_zone_management(Config::all(MAX, vec![doorstep()], 5))
}

/// User zones, without Focus zones or per-zone sensitivity.
fn plain_camera() -> Device {
    let mut c = Config::all(MAX, vec![doorstep()], 5);
    c.per_zone_sensitivity = false;
    c.focus_zones = false;
    Device::new().with_zone_management(c)
}

impl T {
    fn rd(&mut self, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, zm::ID, at)
    }

    fn val(&mut self, at: u32) -> Value {
        self.rd(at).expect("readable")
    }

    /// The command's status, or the ZoneID of a CreateTwoDCartesianZone.
    fn invoke(&mut self, command: u32, fields: Value) -> Result<u64, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        let response = (command == cmd::CREATE_TWO_D_CARTESIAN_ZONE)
            .then_some(cmd::CREATE_TWO_D_CARTESIAN_ZONE_RESPONSE);
        let r = self
            .w
            .invoke_at(a, c, n, zm::ID, command, fields, response)
            .expect("response");
        match support::response(&r) {
            Ok((id, f)) => {
                assert_eq!(id, cmd::CREATE_TWO_D_CARTESIAN_ZONE_RESPONSE);
                match get(&f, 0) {
                    Some(Value::Unsigned(n)) => Ok(*n),
                    _ => panic!("{f:?}"),
                }
            }
            Err(s) if s.status == Status::SUCCESS => Ok(0),
            Err(s) => Err(s.status),
        }
    }

    fn create(&mut self, z: &Zone) -> Result<u64, Status> {
        self.invoke(
            cmd::CREATE_TWO_D_CARTESIAN_ZONE,
            support::fields(&[(0, zone_value(z))]),
        )
    }

    fn update(&mut self, id: u16, z: &Zone) -> Result<u64, Status> {
        self.invoke(
            cmd::UPDATE_TWO_D_CARTESIAN_ZONE,
            support::fields(&[(0, u(id.into())), (1, zone_value(z))]),
        )
    }

    fn remove(&mut self, id: u16) -> Result<u64, Status> {
        self.invoke(cmd::REMOVE_ZONE, support::fields(&[(0, u(id.into()))]))
    }

    fn set_trigger(&mut self, t: &Trigger) -> Result<u64, Status> {
        self.invoke(
            cmd::CREATE_OR_UPDATE_TRIGGER,
            support::fields(&[(0, trigger_value(t))]),
        )
    }

    fn remove_trigger(&mut self, id: u16) -> Result<u64, Status> {
        self.invoke(cmd::REMOVE_TRIGGER, support::fields(&[(0, u(id.into()))]))
    }

    fn zone_ids(&mut self) -> Vec<u64> {
        list(self.val(attr::ZONES))
            .iter()
            .map(|z| match get(z, 0) {
                Some(Value::Unsigned(n)) => *n,
                _ => panic!("{z:?}"),
            })
            .collect()
    }

    fn changes(&mut self) -> Vec<Change> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::ZoneManagement(c) => Some(c),
                _ => None,
            })
            .collect()
    }

    /// Activity the thing detected in `zone`.
    fn activity(&mut self, zone: u16) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_event(
            b"thing",
            zm::ID,
            event::ZONE_TRIGGERED,
            zm::activity(zone),
            now,
        );
        self.w.pump();
        r.is_ok()
    }

    /// The cluster's events so far: (event, zone, reason).
    fn events(&self) -> Vec<(u32, u64, u64)> {
        self.w
            .node
            .engine
            .events
            .records()
            .filter(|r| r.endpoint == self.n && r.cluster == zm::ID)
            .map(|r| {
                assert_eq!(r.priority, weft_im::ib::Priority::Info);
                match (get(&r.data, 0), get(&r.data, 1)) {
                    (Some(Value::Unsigned(z)), Some(Value::Unsigned(why))) => (r.event, *z, *why),
                    _ => panic!("{:?}", r.data),
                }
            })
            .collect()
    }

    fn secs(&mut self, s: u64) {
        self.w.advance(Duration::from_secs(s));
    }
}

// The revision, the features, MaxZones as the maker's zones plus the user
// ones, the zones as ZoneInformationStructs, TwoDCartesianMax, the
// sensitivity attributes and the commands each feature brings.
// req: APP-2.14.1-001, APP-2.14.4-001, APP-2.14.4.1-001, APP-2.14.4.1-002, APP-2.14.4.2-001, APP-2.14.4.2-002, APP-2.14.5.2.3-001, APP-2.14.5.2.3-002, APP-2.14.5.2.3-003, APP-2.14.5.2.3-004, APP-2.14.5.2.3-005, APP-2.14.5.2.3-009, APP-2.14.5.2.3-010, APP-2.14.5.2.3-011, APP-2.14.5.2.3-012, APP-2.14.6.1-001, APP-2.14.6.2-001, APP-2.14.6.2-002, APP-2.14.6.3-001, APP-2.14.6.4-001, APP-2.14.6.5-001, APP-2.14.6.6-001, APP-2.14.6.7-001
#[test]
fn attributes_and_features() {
    let mut t = setup(camera());
    assert_eq!(t.val(CLUSTER_REVISION), u(1));
    assert_eq!(t.val(FEATURE_MAP), u(0b1111));
    assert_eq!(t.val(attr::MAX_USER_DEFINED_ZONES), u(5));
    assert_eq!(t.val(attr::MAX_ZONES), u(6));
    assert_eq!(t.val(attr::SENSITIVITY_MAX), u(5));
    assert_eq!(t.rd(attr::SENSITIVITY), Err(Status::UNSUPPORTED_ATTRIBUTE));
    assert_eq!(
        t.val(attr::TWO_D_CARTESIAN_MAX),
        support::fields(&[(0, u(1919)), (1, u(1079))])
    );
    assert_eq!(
        t.val(attr::ZONES),
        Value::Array(vec![Element::anonymous(support::fields(&[
            (0, u(0)),
            (1, u(zm::TWO_D_CART_ZONE.into())),
            (2, u(source::MFG.into())),
            (3, zone_value(&doorstep())),
        ]))])
    );
    assert_eq!(t.val(attr::TRIGGERS), Value::Array(vec![]));
    assert_eq!(list(t.val(ACCEPTED)), vec![u(0), u(2), u(3), u(4), u(5)]);
    assert_eq!(list(t.val(GENERATED)), vec![u(1)]);

    // Zones from the maker alone, one sensitivity for all.
    let mut t = setup(Device::new().with_zone_management(Config::new(MAX, vec![doorstep()])));
    assert_eq!(t.val(FEATURE_MAP), u(feature::TWODCART.into()));
    assert_eq!(t.val(attr::MAX_ZONES), u(1));
    assert_eq!(
        t.rd(attr::MAX_USER_DEFINED_ZONES),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    assert_eq!(t.val(attr::SENSITIVITY), u(3));
    assert_eq!(list(t.val(ACCEPTED)), vec![u(4), u(5)]);
    assert_eq!(list(t.val(GENERATED)), Vec::<Value>::new());
    assert!(
        list(t.val(ATTRIBUTE_LIST)).contains(&u(attr::SENSITIVITY.into())),
        "Sensitivity without PerZoneSensitivity"
    );
}

// A configuration out of the cluster's constraints does not build: the
// features' dependencies, at least five user zones, two to ten
// sensitivity levels, the maker's zones by the rules user zones keep.
// req: APP-2.14.4.1-003, APP-2.14.6.1-001, APP-2.14.6.5-001
#[test]
fn configurations_keep_the_rules() {
    assert!(builds(Config::all(MAX, vec![doorstep()], 5)));
    assert!(builds(Config::all(MAX, vec![], 5)));
    // No zones possible at all.
    assert!(!builds(Config::new(MAX, vec![])));
    let mut c = Config::all(MAX, vec![], 5);
    c.max_user_zones = Some(4);
    assert!(!builds(c));
    let mut c = Config::all(MAX, vec![doorstep()], 5);
    c.max_user_zones = None;
    assert!(!builds(c), "FocusZones needs UserDefined");
    let mut c = Config::all(MAX, vec![doorstep()], 5);
    c.two_d_max = None;
    assert!(!builds(c), "UserDefined needs TwoDCartesianZone");
    for (max, ok) in [(1, false), (2, true), (10, true), (11, false)] {
        let mut c = Config::new(MAX, vec![doorstep()]);
        c.sensitivity_max = max;
        c.sensitivity = 1;
        assert_eq!(builds(c), ok, "{max}");
    }
    let mut c = Config::new(MAX, vec![doorstep()]);
    c.sensitivity = 6;
    assert!(!builds(c));
    // The maker's zones: within the plane, whose origin is the top left,
    // no copies, no crossing edges.
    let beyond = square(1900, 0, 20, zone_use::MOTION);
    assert!(!builds(Config::new(MAX, vec![beyond])));
    assert!(!builds(Config::new(MAX, vec![doorstep(), doorstep()])));
    let bow = Zone::new(zone_use::MOTION, &[(0, 0), (10, 10), (10, 0), (0, 10)]);
    assert!(!builds(Config::new(MAX, vec![bow])));
    // A first trigger on a Motion zone of the maker.
    let mut c = Config::new(MAX, vec![doorstep()]);
    c.triggers = vec![trigger(0, 10, 5, 60, 0)];
    assert!(builds(c.clone()));
    c.triggers = vec![trigger(1, 10, 5, 60, 0)];
    assert!(!builds(c));
}

// CreateTwoDCartesianZone: each check in the order the cluster gives,
// then a new user zone with the next ZoneID, returned in the response.
// req: APP-2.14.7.1-001, APP-2.14.7.1.1-001, APP-2.14.7.1.2-001, APP-2.14.7.1.2-002, APP-2.14.7.1.2-003, APP-2.14.5.2.3-006, APP-2.14.5.2.3-007, APP-2.14.5.2.3-009
#[test]
fn create_zones() {
    let mut t = setup(plain_camera());
    // Focus zones need FocusZones.
    assert_eq!(
        t.create(&square(0, 0, 10, zone_use::FOCUS)),
        Err(Status::CONSTRAINT_ERROR)
    );
    // Beyond TwoDCartesianMax.
    assert_eq!(
        t.create(&square(1910, 0, 10, zone_use::MOTION)),
        Err(Status::DYNAMIC_CONSTRAINT_ERROR)
    );
    // The doorstep again, for the same use; another use is a new zone.
    let mut copy = doorstep();
    copy.name = "Step".into();
    assert_eq!(t.create(&copy), Err(Status::ALREADY_EXISTS));
    // Crossing edges.
    let bow = Zone::new(zone_use::PRIVACY, &[(0, 0), (10, 10), (10, 0), (0, 10)]);
    assert_eq!(t.create(&bow), Err(Status::DYNAMIC_CONSTRAINT_ERROR));
    assert!(t.changes().is_empty());
    assert_eq!(t.zone_ids(), vec![0]);
    // Field constraints: the colour's format, the corners' count.
    let mut z = square(0, 0, 10, zone_use::PRIVACY);
    for bad in ["00FFFF", "#00FFF", "#00FFFG", "#00FFFF8"] {
        z.color = Some(bad.into());
        assert_eq!(t.create(&z), Err(Status::CONSTRAINT_ERROR), "{bad}");
    }
    let two = Zone::new(zone_use::MOTION, &[(0, 0), (5, 5)]);
    assert_eq!(t.create(&two), Err(Status::CONSTRAINT_ERROR));
    let mut privacy = doorstep();
    privacy.use_ = zone_use::PRIVACY;
    privacy.color = Some("#000000FF".into());
    assert_eq!(t.create(&privacy), Ok(1));
    assert_eq!(
        t.changes(),
        vec![Change::Zone(ZoneInfo {
            id: 1,
            source: source::USER,
            zone: privacy.clone()
        })]
    );
    assert_eq!(
        list(t.val(attr::ZONES))[1],
        support::fields(&[
            (0, u(1)),
            (1, u(0)),
            (2, u(source::USER.into())),
            (3, zone_value(&privacy)),
        ])
    );
    let mut z = square(0, 0, 10, zone_use::MOTION);
    z.color = Some("#00ffff".into());
    assert_eq!(t.create(&z), Ok(2));
    for i in 0..3 {
        assert_eq!(
            t.create(&square(20 * i + 100, 0, 10, zone_use::MOTION)),
            Ok(3 + u64::from(i))
        );
    }
    // Five user zones: full, before any other check.
    assert_eq!(
        t.create(&square(1910, 0, 10, zone_use::MOTION)),
        Err(Status::RESOURCE_EXHAUSTED)
    );
    assert_eq!(t.zone_ids(), vec![0, 1, 2, 3, 4, 5]);
}

// UpdateTwoDCartesianZone: an unknown zone, a maker's zone, then the
// shape's checks; the zone keeps its ID.
// req: APP-2.14.7.1.2-004, APP-2.14.7.1.2-005, APP-2.14.7.1.2-006, APP-2.14.7.1.2-007, APP-2.14.5.2.3-029
#[test]
fn update_zones() {
    let mut t = setup(camera());
    let a = square(0, 0, 10, zone_use::MOTION);
    let b = square(100, 100, 10, zone_use::MOTION);
    assert_eq!(t.create(&a), Ok(1));
    assert_eq!(t.create(&b), Ok(2));
    t.changes();
    assert_eq!(t.update(9, &a), Err(Status::NOT_FOUND));
    assert_eq!(t.update(0, &a), Err(Status::CONSTRAINT_ERROR));
    assert_eq!(
        t.update(1, &square(1910, 0, 10, zone_use::MOTION)),
        Err(Status::DYNAMIC_CONSTRAINT_ERROR)
    );
    assert_eq!(t.update(1, &b), Err(Status::ALREADY_EXISTS));
    let bow = Zone::new(zone_use::MOTION, &[(0, 0), (10, 10), (10, 0), (0, 10)]);
    assert_eq!(t.update(1, &bow), Err(Status::DYNAMIC_CONSTRAINT_ERROR));
    // Itself, renamed: fine.
    let mut renamed = a.clone();
    renamed.name = "Drive".into();
    assert_eq!(t.update(1, &renamed), Ok(0));
    let focus = square(500, 500, 50, zone_use::FOCUS);
    assert_eq!(t.update(1, &focus), Ok(0));
    assert_eq!(t.zone_ids(), vec![0, 1, 2]);
    assert_eq!(
        t.changes(),
        vec![
            Change::Zone(ZoneInfo {
                id: 1,
                source: source::USER,
                zone: renamed
            }),
            Change::Zone(ZoneInfo {
                id: 1,
                source: source::USER,
                zone: focus.clone()
            })
        ]
    );
    assert_eq!(
        get(&list(t.val(attr::ZONES))[1], 3),
        Some(&zone_value(&focus))
    );
}

// RemoveZone: an unknown zone, a maker's zone, a zone a trigger uses; then
// the zone goes.
// req: APP-2.14.7.1.2-008, APP-2.14.7.1.2-009, APP-2.14.7.1.2-010
#[test]
fn remove_zones() {
    let mut t = setup(camera());
    assert_eq!(t.create(&square(0, 0, 10, zone_use::MOTION)), Ok(1));
    assert_eq!(t.remove(7), Err(Status::NOT_FOUND));
    assert_eq!(t.remove(0), Err(Status::CONSTRAINT_ERROR));
    let mut tr = trigger(1, 10, 5, 60, 0);
    tr.sensitivity = Some(2);
    assert_eq!(t.set_trigger(&tr), Ok(0));
    assert_eq!(t.remove(1), Err(Status::INVALID_IN_STATE));
    assert_eq!(t.remove_trigger(1), Ok(0));
    t.changes();
    assert_eq!(t.remove(1), Ok(0));
    assert_eq!(t.changes(), vec![Change::ZoneRemoved(1)]);
    assert_eq!(t.zone_ids(), vec![0]);
    // The next zone does not reuse the ID.
    assert_eq!(t.create(&square(0, 0, 10, zone_use::MOTION)), Ok(2));
}

// CreateOrUpdateTrigger and RemoveTrigger: the zone must exist and be for
// motion, the durations and the sensitivity within their constraints; a
// trigger is added, then replaced, then removed.
// req: APP-2.14.7.1.2-011, APP-2.14.7.1.2-012, APP-2.14.7.1.2-013, APP-2.14.7.1.2-014, APP-2.14.7.1.2-015, APP-2.14.5.2.3-020, APP-2.14.5.2.3-021, APP-2.14.5.2.3-022, APP-2.14.5.2.3-023, APP-2.14.5.2.3-024, APP-2.14.5.2.3-025, APP-2.14.4.2-001
#[test]
fn triggers() {
    let mut t = setup(camera());
    assert_eq!(t.create(&square(0, 0, 10, zone_use::PRIVACY)), Ok(1));
    t.changes();
    let with = |mut tr: Trigger, s: u8| {
        tr.sensitivity = Some(s);
        tr
    };
    assert_eq!(
        t.set_trigger(&with(trigger(9, 10, 5, 60, 0), 3)),
        Err(Status::NOT_FOUND)
    );
    assert_eq!(
        t.set_trigger(&with(trigger(1, 10, 5, 60, 0), 3)),
        Err(Status::CONSTRAINT_ERROR)
    );
    for bad in [
        trigger(0, 0, 0, 60, 0),
        trigger(0, 10, 11, 60, 0),
        trigger(0, 10, 5, 9, 0),
        trigger(0, 65536, 5, 70000, 0),
    ] {
        assert_eq!(
            t.set_trigger(&with(bad, 3)),
            Err(Status::CONSTRAINT_ERROR),
            "{bad:?}"
        );
    }
    assert_eq!(
        t.set_trigger(&with(trigger(0, 10, 5, 60, 0), 6)),
        Err(Status::CONSTRAINT_ERROR)
    );
    assert_eq!(
        t.set_trigger(&with(trigger(0, 10, 5, 60, 0), 0)),
        Err(Status::CONSTRAINT_ERROR)
    );
    // PerZoneSensitivity: the trigger carries one.
    assert_eq!(
        t.set_trigger(&trigger(0, 10, 5, 60, 0)),
        Err(Status::INVALID_COMMAND)
    );
    assert!(t.changes().is_empty());
    let first = with(trigger(0, 10, 5, 60, 30), 4);
    assert_eq!(t.set_trigger(&first), Ok(0));
    assert_eq!(
        t.val(attr::TRIGGERS),
        Value::Array(vec![Element::anonymous(trigger_value(&first))])
    );
    let second = with(trigger(0, 20, 20, 20, 0), 1);
    assert_eq!(t.set_trigger(&second), Ok(0));
    assert_eq!(list(t.val(attr::TRIGGERS)), vec![trigger_value(&second)]);
    assert_eq!(
        t.changes(),
        vec![Change::Trigger(first), Change::Trigger(second)]
    );
    assert_eq!(t.remove_trigger(1), Err(Status::NOT_FOUND));
    assert_eq!(t.remove_trigger(0), Ok(0));
    assert_eq!(t.changes(), vec![Change::TriggerRemoved(0)]);
    assert_eq!(t.val(attr::TRIGGERS), Value::Array(vec![]));
}

// The trigger's timing: the first activity generates ZoneTriggered; more
// activity extends the triggered state once per period; past it,
// ZoneStopped (ActionStopped), then the zone is blind for a while; past
// MaxDuration, ZoneStopped (Timeout).
// req: APP-2.14.5.2.3-013, APP-2.14.5.2.3-014, APP-2.14.5.2.3-015, APP-2.14.5.2.3-016, APP-2.14.5.2.3-017, APP-2.14.5.2.3-018, APP-2.14.5.2.3-019, APP-2.14.8.1-001, APP-2.14.8.1.1-001, APP-2.14.8.1.2-001, APP-2.14.8.1.2-002, APP-2.14.8.1.2-003, APP-2.14.8.1.2-004
#[test]
fn trigger_timing() {
    let mut c = Config::new(MAX, vec![doorstep(), square(0, 0, 50, zone_use::MOTION)]);
    // Initial 10 s, extended by 5 s, at most 30 s, blind 20 s after.
    c.triggers = vec![trigger(0, 10, 5, 30, 20)];
    let mut t = setup(Device::new().with_zone_management(c));
    let trig = (event::ZONE_TRIGGERED, 0, 0);
    let stop = |why: u8| (event::ZONE_STOPPED, 0, u64::from(why));
    // Activity in a zone without a trigger: nothing.
    assert!(t.activity(1));
    assert!(t.events().is_empty());
    // Nor in a zone that does not exist.
    assert!(!t.activity(9));
    assert!(t.activity(0));
    assert_eq!(t.events(), vec![trig]);
    // At 3 s: extended to 15 s. At 7 s: not again, 10 s not yet past.
    t.secs(3);
    assert!(t.activity(0));
    t.secs(4);
    assert!(t.activity(0));
    // At 12 s: past 10 s, extended to 20 s.
    t.secs(5);
    assert!(t.activity(0));
    assert_eq!(t.events(), vec![trig]);
    t.secs(7);
    assert_eq!(t.events(), vec![trig], "19 s: still triggered");
    t.secs(1);
    assert_eq!(t.events(), vec![trig, stop(stopped::ACTION_STOPPED)]);
    // Blind until 40 s.
    t.secs(10);
    assert!(t.activity(0));
    t.secs(9);
    assert!(t.activity(0));
    assert_eq!(t.events().len(), 2);
    t.secs(1);
    assert!(t.activity(0));
    assert_eq!(t.events().len(), 3);
    assert_eq!(t.events()[2], trig);
    // Activity every 3 s: extended at 3, 12, 18, 21 and 27 s past the
    // start, to 35 s, beyond MaxDuration: stopped at 30 s.
    for _ in 0..9 {
        t.secs(3);
        assert!(t.activity(0));
    }
    assert_eq!(t.events().len(), 3, "27 s: still triggered");
    t.secs(3);
    assert_eq!(t.events()[3], stop(stopped::TIMEOUT));
    assert_eq!(t.events().len(), 4);
}

// Sensitivity, without PerZoneSensitivity: written within 1 to
// SensitivityMax, kept, and handed to the thing.
// req: APP-2.14.4.2-002, APP-2.14.6.6-001
#[test]
fn sensitivity() {
    let mut t = setup(plain_camera());
    let (a, c, n) = (t.a, t.c, t.n);
    let path = AttributePath::new(n, zm::ID, attr::SENSITIVITY);
    for bad in [0, 6] {
        assert_eq!(
            t.w.write(a, c, path, u(bad)).unwrap(),
            vec![Status::CONSTRAINT_ERROR]
        );
    }
    assert_eq!(t.w.write(a, c, path, u(5)).unwrap(), vec![Status::SUCCESS]);
    assert_eq!(t.val(attr::SENSITIVITY), u(5));
    assert!(t.w.node.take_effects().iter().any(|(_, e)| matches!(
        e,
        Effect::Written {
            cluster: zm::ID,
            attribute: attr::SENSITIVITY,
            ..
        }
    )));
}

// On a device that follows its thing, a zone created shows once the thing
// completed the command, with the ZoneID the client got.
// req: APP-2.14.7.1-001, APP-2.14.7.1.2-002
#[test]
fn a_following_device_keeps_the_zones() {
    let mut t = setup(camera().following_reports());
    let (a, c, n) = (t.a, t.c, t.n);
    let z = square(0, 0, 10, zone_use::MOTION);
    let i = t.w.start_invoke_at(
        a,
        c,
        n,
        zm::ID,
        cmd::CREATE_TWO_D_CARTESIAN_ZONE,
        support::fields(&[(0, zone_value(&z))]),
        Some(cmd::CREATE_TWO_D_CARTESIAN_ZONE_RESPONSE),
    );
    let command = t.w.node.take_commands().remove(0).1;
    assert_eq!(
        command.effects,
        vec![Effect::ZoneManagement(Change::Zone(ZoneInfo {
            id: 1,
            source: source::USER,
            zone: z
        }))]
    );
    assert_eq!(t.zone_ids(), vec![0]);
    let now = t.w.now;
    assert!(
        t.w.node
            .complete_command(command.ticket, Ok(()), now)
            .unwrap()
    );
    let id = t.w.events_of(a, i).into_iter().find_map(|e| match e {
        weft_im::engine::client::ClientEvent::InvokeResponse(_, r) => {
            let (_, f) = support::response(&r).expect("a response");
            get(&f, 0).cloned()
        }
        _ => None,
    });
    assert_eq!(id, Some(u(1)));
    assert_eq!(t.zone_ids(), vec![0, 1]);
}

// User zones, triggers and the sensitivity survive a restart, and IDs go
// on from the last one given.
// req: APP-2.14.5.2.3-029, APP-2.14.6.3-001, APP-2.14.6.4-001
#[test]
fn kept_across_a_restart() {
    let mut t = setup(plain_camera());
    assert_eq!(t.create(&square(0, 0, 10, zone_use::MOTION)), Ok(1));
    assert_eq!(t.create(&square(50, 0, 10, zone_use::MOTION)), Ok(2));
    assert_eq!(t.remove(2), Ok(0));
    assert_eq!(t.set_trigger(&trigger(1, 10, 5, 60, 0)), Ok(0));
    let (a, c, n) = (t.a, t.c, t.n);
    t.w.write(a, c, AttributePath::new(n, zm::ID, attr::SENSITIVITY), u(1))
        .unwrap();
    let zones = t.val(attr::ZONES);
    let triggers = t.val(attr::TRIGGERS);
    let mut w = t.w.restart();
    let a = w.admin();
    let mut d = drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).unwrap();
    let n = endpoint(&mut w, plain_camera());
    let mut t = T { w, a, c, n };
    assert_eq!(t.val(attr::ZONES), zones);
    assert_eq!(t.val(attr::TRIGGERS), triggers);
    assert_eq!(t.val(attr::SENSITIVITY), u(1));
    assert_eq!(t.create(&square(50, 0, 10, zone_use::MOTION)), Ok(3));
}

// A full list of user zones is refused before anything else: even a
// Focus zone on a camera without FocusZones gets RESOURCE_EXHAUSTED,
// not CONSTRAINT_ERROR; and with room, the Focus zone is refused.
// req: APP-2.14.7.1.2-001
#[test]
fn a_full_list_comes_before_the_focus_check() {
    let mut t = setup(plain_camera());
    assert_eq!(
        t.create(&square(0, 0, 10, zone_use::FOCUS)),
        Err(Status::CONSTRAINT_ERROR)
    );
    for i in 0..5 {
        assert!(
            t.create(&square(20 * i + 100, 0, 10, zone_use::MOTION))
                .is_ok()
        );
    }
    assert_eq!(
        t.create(&square(0, 0, 10, zone_use::FOCUS)),
        Err(Status::RESOURCE_EXHAUSTED)
    );
    // An update to a Focus zone is still refused without FocusZones.
    assert_eq!(
        t.update(1, &square(0, 0, 10, zone_use::FOCUS)),
        Err(Status::CONSTRAINT_ERROR)
    );
}
