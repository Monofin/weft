//! The Mode Base cluster (App 1.10) and the clusters derived from it
//! (App 8.3, 8.5, 8.7, 8.11, 8.12, 9.4, 9.6, 9.8) on an application
//! endpoint, end to end.

mod support;

use support::NODE;
use support::wire::*;
use weft_im::model::cluster::ClusterDef;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::mode_base::{
    self as mb, Config, Kind, ModeOption, ModeTag, attr, change_status, cmd,
    device_energy_management, dishwasher, energy_evse, laundry_washer, microwave_oven, oven,
    refrigerator, tag, water_heater,
};
use weft_node::app::on_off::{self as oo, feature as oof};
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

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

fn endpoint(w: &mut World, d: Device) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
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
    let (_, s) = w.commission(a, NODE);
    let n = endpoint(&mut w, d);
    w.node.take_effects();
    T { w, a, c: s, n }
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

fn new_mode(m: u64) -> Value {
    Value::Structure(vec![Element::new(Tag::Context(0), u(m))])
}

impl T {
    fn rd(&mut self, cl: u32, at: u32) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, cl, at).expect("readable")
    }

    fn wr(&mut self, cl: u32, at: u32, v: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .write(a, c, AttributePath::new(n, cl, at), v)
            .unwrap()[0]
    }

    /// ChangeToMode: the response's Status and StatusText, or the status
    /// the command failed with.
    fn change(&mut self, cl: u32, m: u64) -> Result<(u64, Option<String>), Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self
            .w
            .invoke_at(
                a,
                c,
                n,
                cl,
                cmd::CHANGE_TO_MODE,
                new_mode(m),
                Some(cmd::CHANGE_TO_MODE_RESPONSE),
            )
            .expect("response");
        let (id, f) = support::response(&r).map_err(|s| s.status)?;
        assert_eq!(id, cmd::CHANGE_TO_MODE_RESPONSE);
        Ok(answer(&f))
    }

    fn report(&mut self, cl: u32, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"thing", cl, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    fn modes(&mut self, cl: u32) -> Vec<u8> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::Mode { cluster, mode } if cluster == cl => Some(mode),
                _ => None,
            })
            .collect()
    }
}

fn answer(f: &Value) -> (u64, Option<String>) {
    let s = match get(f, 0) {
        Some(Value::Unsigned(s)) => *s,
        v => panic!("no Status: {v:?}"),
    };
    let text = match get(f, 1) {
        Some(Value::Utf8(t)) => Some(t.clone()),
        None => None,
        v => panic!("bad StatusText: {v:?}"),
    };
    (s, text)
}

fn m(label: &str, mode: u8, tags: &[u16]) -> ModeOption {
    ModeOption::new(label, mode, tags)
}

fn dishwasher_modes() -> Config {
    let mut quick = m("Quick", 1, &[tag::QUICK, dishwasher::tag::LIGHT]);
    quick.tags.push(ModeTag::manufacturer(0xFFF1, 0x8001));
    Config::new(vec![
        m("Normal", 0, &[dishwasher::tag::NORMAL]),
        quick,
        m("Intensive", 2, &[dishwasher::tag::HEAVY, tag::MAX]),
        m("Night", 3, &[tag::NIGHT, tag::QUIET, tag::LOW_NOISE]),
        m("Day", 4, &[tag::DAY, tag::AUTO]),
        m("Eco", 5, &[tag::LOW_ENERGY, tag::VACATION, tag::MIN]),
    ])
}

/// A valid configuration of each standard kind.
fn every_kind() -> Vec<(&'static Kind, Config)> {
    vec![
        (&mb::DISHWASHER, dishwasher_modes()),
        (
            &mb::LAUNDRY_WASHER,
            Config::new(vec![
                m("Normal", 0, &[laundry_washer::tag::NORMAL]),
                m("Delicate", 1, &[laundry_washer::tag::DELICATE]),
                m(
                    "Heavy Wash, Whites",
                    2,
                    &[laundry_washer::tag::HEAVY, laundry_washer::tag::WHITES],
                ),
                m("Fast", 3, &[tag::QUICK, laundry_washer::tag::NORMAL]),
            ]),
        ),
        (
            &mb::REFRIGERATOR,
            Config::new(vec![
                m("Normal", 0, &[tag::AUTO]),
                m("Energy Save", 1, &[tag::LOW_ENERGY]),
                m("Rapid Cool", 2, &[refrigerator::tag::RAPID_COOL]),
                m("Rapid Freeze", 3, &[refrigerator::tag::RAPID_FREEZE]),
            ]),
        ),
        (
            &mb::OVEN,
            Config::new(
                [
                    oven::tag::BAKE,
                    oven::tag::CONVECTION,
                    oven::tag::GRILL,
                    oven::tag::ROAST,
                    oven::tag::CLEAN,
                    oven::tag::CONVECTION_BAKE,
                    oven::tag::CONVECTION_ROAST,
                    oven::tag::WARMING,
                    oven::tag::PROOFING,
                    oven::tag::STEAM,
                    oven::tag::AIR_FRY,
                    oven::tag::AIR_SOUS_VIDE,
                    oven::tag::FROZEN_FOOD,
                ]
                .into_iter()
                .enumerate()
                .map(|(i, t)| m(&format!("Oven {i}"), i as u8, &[t]))
                .collect(),
            ),
        ),
        (
            &mb::MICROWAVE_OVEN,
            Config::new(vec![
                m("Normal", 0, &[microwave_oven::tag::NORMAL]),
                m("Defrost", 1, &[microwave_oven::tag::DEFROST]),
            ]),
        ),
        (
            &mb::ENERGY_EVSE,
            Config::new(vec![
                m("Manual", 0, &[energy_evse::tag::MANUAL]),
                m("Auto-scheduled", 1, &[energy_evse::tag::TIME_OF_USE]),
                m("Solar", 2, &[energy_evse::tag::SOLAR_CHARGING]),
                m(
                    "Vehicle-to-home",
                    3,
                    &[energy_evse::tag::SOLAR_CHARGING, energy_evse::tag::V2X],
                ),
            ]),
        ),
        (
            &mb::WATER_HEATER,
            Config::new(vec![
                m("Off", 0, &[water_heater::tag::OFF]),
                m("Manual", 1, &[water_heater::tag::MANUAL]),
                m("Timed", 2, &[water_heater::tag::TIMED]),
            ]),
        ),
        (
            &mb::DEVICE_ENERGY_MANAGEMENT,
            Config::new(vec![
                m(
                    "No DEM",
                    0,
                    &[device_energy_management::tag::NO_OPTIMIZATION],
                ),
                m(
                    "Home",
                    1,
                    &[
                        device_energy_management::tag::DEVICE_OPTIMIZATION,
                        device_energy_management::tag::LOCAL_OPTIMIZATION,
                    ],
                ),
                m(
                    "Grid",
                    2,
                    &[device_energy_management::tag::GRID_OPTIMIZATION],
                ),
            ]),
        ),
    ]
}

fn all_kinds() -> Device {
    every_kind()
        .into_iter()
        .fold(Device::new(), |d, (k, c)| d.with_mode(k, c))
}

// Each derived cluster's ID, revision, FeatureMap (OnOff disallowed),
// attributes (StartUpMode and OnMode disallowed) and commands (none for
// Microwave Oven Mode); each takes the common tags and its own.
// req: APP-1.10-001, APP-8.3.1-001, APP-8.3.4-001, APP-8.5.1-001, APP-8.5.4-001, APP-8.7.1-001, APP-8.7.4-001, APP-8.11.1-001, APP-8.11.4-001, APP-8.12.1-001, APP-9.4.1-001, APP-9.4.4-001, APP-9.6.1-001, APP-9.8.1-001, APP-1.10.8.9-001, APP-1.10.8.10-001
#[test]
fn derived_clusters() {
    let mut t = setup(all_kinds());
    let expected: [(u32, u64, bool); 8] = [
        (0x0059, 3, true),
        (0x0051, 3, true),
        (0x0052, 3, true),
        (0x0049, 2, true),
        (0x005E, 2, false),
        (0x009D, 2, true),
        (0x009E, 1, true),
        (0x009F, 2, true),
    ];
    for ((k, _), (id, revision, change)) in every_kind().into_iter().zip(expected) {
        assert_eq!(k.id(), id);
        let defs: [&ClusterDef; 8] = [
            &dishwasher::DEF,
            &laundry_washer::DEF,
            &refrigerator::DEF,
            &oven::DEF,
            &microwave_oven::DEF,
            &energy_evse::DEF,
            &water_heater::DEF,
            &device_energy_management::DEF,
        ];
        let def = defs.iter().find(|d| d.id == id).unwrap();
        assert!(def.check().is_empty(), "{:?}", def.check());
        assert_eq!(t.rd(id, CLUSTER_REVISION), u(revision));
        assert_eq!(t.rd(id, FEATURE_MAP), u(0));
        let attrs = list(t.rd(id, ATTRIBUTE_LIST));
        assert!(attrs.contains(&u(0)) && attrs.contains(&u(1)));
        assert!(!attrs.contains(&u(2)) && !attrs.contains(&u(3)));
        let accepted = list(t.rd(id, ACCEPTED));
        let generated = list(t.rd(id, GENERATED));
        if change {
            assert_eq!((accepted, generated), (vec![u(0)], vec![u(1)]));
        } else {
            assert!(accepted.is_empty() && generated.is_empty());
        }
    }
    // Microwave Oven Mode takes no ChangeToMode; its thing reports.
    assert_eq!(
        t.change(microwave_oven::ID, 1),
        Err(Status::UNSUPPORTED_COMMAND)
    );
    assert!(t.report(microwave_oven::ID, attr::CURRENT_MODE, u(1)));
    assert_eq!(t.rd(microwave_oven::ID, attr::CURRENT_MODE), u(1));
    // None of them may have StartUpMode, OnMode or the OnOff feature.
    let w = &t.w;
    for (k, c) in every_kind() {
        let mut s = c.clone();
        s.start_up = Some(None);
        assert!(w.node.device(Device::new().with_mode(k, s)).is_err());
        let mut o = c;
        o.on_mode = Some(None);
        let d = Device::new()
            .with_on_off(oo::Config {
                features: oof::LT,
                on: false,
            })
            .with_mode(k, o);
        assert!(w.node.device(d).is_err());
    }
}

// SupportedModes with labels and tags (a manufacturer's tag with its
// Vendor ID); ChangeToMode answers with a ChangeToModeResponse: Success
// and the new CurrentMode, UnsupportedMode with an empty text, Success
// for the mode already current; a mode the thing took itself.
// req: APP-1.10.5.1.1-002, APP-1.10.5.1.2-001, APP-1.10.5.1.2-002, APP-1.10.5.1.2-003, APP-1.10.6.1-001, APP-1.10.6.2-001, APP-1.10.6.2-002, APP-1.10.7.1-001, APP-1.10.7.1-002, APP-1.10.7.1.1-001, APP-1.10.7.1.1-003, APP-1.10.7.1.1-004, APP-1.10.7.1.1-005, APP-1.10.7.1.1-006, APP-1.10.7.1.1-008
#[test]
fn change_to_mode() {
    let mut t = setup(Device::new().with_mode(&mb::DISHWASHER, dishwasher_modes()));
    let id = dishwasher::ID;
    let modes = list(t.rd(id, attr::SUPPORTED_MODES));
    assert_eq!(modes.len(), 6);
    let quick = &modes[1];
    assert_eq!(get(quick, 0), Some(&Value::Utf8("Quick".into())));
    assert_eq!(get(quick, 1), Some(&u(1)));
    let tags = list(get(quick, 2).unwrap().clone());
    assert_eq!(tags.len(), 3);
    assert_eq!(get(&tags[0], 0), None);
    assert_eq!(get(&tags[0], 1), Some(&u(tag::QUICK.into())));
    assert_eq!(get(&tags[2], 0), Some(&u(0xFFF1)));
    assert_eq!(get(&tags[2], 1), Some(&u(0x8001)));
    assert_eq!(t.rd(id, attr::CURRENT_MODE), u(0));
    // To a supported mode.
    assert_eq!(t.change(id, 2), Ok((0, Some(String::new()))));
    assert_eq!(t.rd(id, attr::CURRENT_MODE), u(2));
    assert_eq!(t.modes(id), vec![2]);
    // Not supported: nothing changes.
    assert_eq!(
        t.change(id, 9),
        Ok((change_status::UNSUPPORTED_MODE.into(), Some(String::new())))
    );
    // Not even a uint8: the command's own constraint.
    assert_eq!(t.change(id, 300), Err(Status::CONSTRAINT_ERROR));
    assert_eq!(t.rd(id, attr::CURRENT_MODE), u(2));
    assert!(t.modes(id).is_empty());
    // The mode already current.
    assert_eq!(t.change(id, 2), Ok((0, Some(String::new()))));
    assert!(t.modes(id).is_empty());
    // Without NewMode.
    let (a, c, n) = (t.a, t.c, t.n);
    let r =
        t.w.invoke_at(
            a,
            c,
            n,
            id,
            cmd::CHANGE_TO_MODE,
            Value::Structure(vec![]),
            Some(cmd::CHANGE_TO_MODE_RESPONSE),
        )
        .unwrap();
    assert_eq!(support::status(&r).status, Status::INVALID_COMMAND);
    // The thing changed mode itself; only to a supported mode.
    assert!(t.report(id, attr::CURRENT_MODE, u(4)));
    assert_eq!(t.rd(id, attr::CURRENT_MODE), u(4));
    assert!(!t.report(id, attr::CURRENT_MODE, u(9)));
    assert!(!t.report(id, attr::SUPPORTED_MODES, Value::Array(vec![])));
    assert_eq!(
        t.wr(id, attr::START_UP_MODE, u(1)),
        Status::UNSUPPORTED_ATTRIBUTE
    );
    assert_eq!(
        t.wr(id, attr::CURRENT_MODE, u(1)),
        Status::UNSUPPORTED_WRITE
    );
}

// On a device that follows its thing's reports, ChangeToMode goes to the
// thing, CurrentMode is what the thing reports, and the application
// answers with the thing's refusal and its reason.
// req: CORE-9.12.4.1-001, CORE-9.12.4.2-001, APP-1.10.6.2-001, APP-1.10.7.1.1-002, APP-1.10.7.1.1-006, APP-1.10.7.1.1-009, APP-1.10.7.1.1-010
#[test]
fn a_following_device() {
    let mut t = setup(
        Device::new()
            .with_mode(&mb::LAUNDRY_WASHER, every_kind().remove(1).1)
            .following_reports(),
    );
    let id = laundry_washer::ID;
    let (a, c, n) = (t.a, t.c, t.n);
    let start = |t: &mut T, mode| {
        let i = t.w.start_invoke_at(
            a,
            c,
            n,
            id,
            cmd::CHANGE_TO_MODE,
            new_mode(mode),
            Some(cmd::CHANGE_TO_MODE_RESPONSE),
        );
        let mut cmds = t.w.node.take_commands();
        assert_eq!(cmds.len(), 1);
        (i, cmds.remove(0).1)
    };
    let answered = |t: &mut T, i| {
        t.w.events_of(a, i).into_iter().find_map(|e| match e {
            weft_im::engine::client::ClientEvent::InvokeResponse(_, r) => {
                let (rid, f) = support::response(&r).expect("a response");
                assert_eq!(rid, cmd::CHANGE_TO_MODE_RESPONSE);
                Some(answer(&f))
            }
            _ => None,
        })
    };
    // Taken: CurrentMode follows the thing's report.
    let (i, command) = start(&mut t, 2);
    assert_eq!(
        command.effects,
        vec![Effect::Mode {
            cluster: id,
            mode: 2
        }]
    );
    assert_eq!(t.rd(id, attr::CURRENT_MODE), u(0));
    assert!(t.report(id, attr::CURRENT_MODE, u(2)));
    let now = t.w.now;
    assert!(
        t.w.node
            .complete_command(command.ticket, Ok(()), now)
            .unwrap()
    );
    assert_eq!(answered(&mut t, i), Some((0, Some(String::new()))));
    assert_eq!(t.rd(id, attr::CURRENT_MODE), u(2));
    // Refused while the thing is running a cycle.
    let (i, command) = start(&mut t, 1);
    let f = mb::LAUNDRY_WASHER
        .response(change_status::INVALID_IN_MODE, "Cycle running")
        .unwrap();
    let now = t.w.now;
    assert!(
        t.w.node
            .complete_command_response(command.ticket, f, now)
            .unwrap()
    );
    assert_eq!(answered(&mut t, i), Some((3, Some("Cycle running".into()))));
    assert_eq!(t.rd(id, attr::CURRENT_MODE), u(2));
    // A failure in the manufacturer's own code.
    let (i, command) = start(&mut t, 3);
    let f = mb::LAUNDRY_WASHER.response(0x80, "Door open").unwrap();
    let now = t.w.now;
    t.w.node
        .complete_command_response(command.ticket, f, now)
        .unwrap();
    assert_eq!(answered(&mut t, i), Some((0x80, Some("Door open".into()))));
    // The answers the cluster allows.
    let k = &mb::LAUNDRY_WASHER;
    assert!(k.response(change_status::SUCCESS, "").is_some());
    assert!(k.response(change_status::SUCCESS, "Done").is_some());
    assert!(
        k.response(change_status::GENERIC_FAILURE, "Fault")
            .is_some()
    );
    assert!(k.response(change_status::GENERIC_FAILURE, "").is_none());
    assert!(k.response(change_status::INVALID_IN_MODE, "").is_none());
    assert!(k.response(change_status::UNSUPPORTED_MODE, "").is_none());
    assert!(k.response(0x40, "Own").is_none());
    assert!(k.response(0x04, "Common").is_none());
    assert!(k.response(0xBF, "Mfg").is_some());
    assert!(k.response(0xC0, "Mfg").is_none());
    assert!(k.response(0x80, &"x".repeat(65)).is_none());
    // Unsupported, and the mode already current: answered at once.
    assert_eq!(t.change(id, 7), Ok((1, Some(String::new()))));
    assert_eq!(t.change(id, 2), Ok((0, Some(String::new()))));
    assert!(t.w.node.take_commands().is_empty());
}

// SupportedModes as App 1.10.6.1 asks: 2 to 255 modes with unique values
// and labels, each with 1 to 8 distinct tags of which at least one is
// standard (so no mode is anonymous), a manufacturer's tag in its range,
// and no two modes with the same set of tags in any order.
// req: APP-1.10-003, APP-1.10.5.1.1-001, APP-1.10.5.1.1-002, APP-1.10.5.1.2-004, APP-1.10.5.1.2-005, APP-1.10.5.1.2-006, APP-1.10.6.1-002, APP-1.10.6.1-003, APP-1.10.6.1-004, APP-1.10.6.1-005, APP-1.10.6.1-006, APP-1.10.6.2-002
#[test]
fn bad_supported_modes() {
    let w = World::new(CommissioningFlow::Standard);
    let k = &mb::DISHWASHER;
    let bad = |c: Config| w.node.device(Device::new().with_mode(k, c)).is_err();
    let normal = || m("Normal", 0, &[dishwasher::tag::NORMAL]);
    let with = |o: ModeOption| Config::new(vec![normal(), o]);
    assert!(!bad(dishwasher_modes()));
    assert!(!bad(with(m("Heavy", 1, &[dishwasher::tag::HEAVY]))));
    // Fewer than 2 modes.
    assert!(bad(Config::new(vec![normal()])));
    // A mode or a label twice.
    assert!(bad(with(m("Heavy", 0, &[dishwasher::tag::HEAVY]))));
    assert!(bad(with(m("Normal", 1, &[dishwasher::tag::HEAVY]))));
    assert!(bad(with(m(&"x".repeat(65), 1, &[dishwasher::tag::HEAVY]))));
    // No tag, or more than 8.
    assert!(bad(with(m("Heavy", 1, &[]))));
    assert!(bad(with(m("Heavy", 1, &[0, 1, 2, 3, 4, 5, 6, 7, 8]))));
    assert!(!bad(with(m("Heavy", 1, &[0, 1, 2, 3, 4, 5, 6, 7]))));
    // A tag twice in a mode.
    assert!(bad(with(m("Heavy", 1, &[tag::AUTO, tag::AUTO]))));
    // Only a manufacturer's tag: an anonymous mode.
    let mut o = m("Mine", 1, &[]);
    o.tags.push(ModeTag::manufacturer(0xFFF1, 0x8000));
    assert!(bad(with(o.clone())));
    o.tags.push(ModeTag::standard(tag::QUICK));
    assert!(!bad(with(o)));
    // A manufacturer's tag out of its range.
    let mut o = m("Mine", 1, &[tag::QUICK]);
    o.tags.push(ModeTag::manufacturer(0xFFF1, 0x4000));
    assert!(bad(with(o)));
    // A MfgCode that is no vendor: the standard's own 0x0000, or above
    // the test vendors.
    for vendor in [0x0000, 0xFFF5, 0xFFFF] {
        let mut o = m("Mine", 1, &[tag::QUICK]);
        o.tags.push(ModeTag::manufacturer(vendor, 0x8000));
        assert!(bad(with(o)), "{vendor:#x}");
    }
    let mut o = m("Mine", 1, &[tag::QUICK]);
    o.tags.push(ModeTag::manufacturer(0x0001, 0x8000));
    assert!(!bad(with(o)));
    // A standard tag no namespace of the cluster defines.
    assert!(bad(with(m("Heavy", 1, &[0x000A]))));
    assert!(bad(with(m("Heavy", 1, &[0x4003]))));
    assert!(bad(with(m("Heavy", 1, &[0x8000]))));
    // The same tags as another mode, in another order; a subset, or a
    // set made distinct by a manufacturer's tag, is fine.
    let two = |a: &[u16], b: &[u16]| Config::new(vec![normal(), m("A", 1, a), m("B", 2, b)]);
    assert!(bad(two(&[tag::QUICK, tag::MAX], &[tag::MAX, tag::QUICK])));
    assert!(bad(with(m("Normal 2", 1, &[dishwasher::tag::NORMAL]))));
    assert!(!bad(two(&[tag::QUICK], &[tag::QUICK, tag::MAX])));
    let mut a = m("A", 1, &[tag::QUICK]);
    a.tags.push(ModeTag::manufacturer(0xFFF1, 0x8000));
    let mut b = m("B", 2, &[tag::QUICK]);
    b.tags.push(ModeTag::manufacturer(0xFFF1, 0x8001));
    assert!(!bad(Config::new(vec![normal(), a.clone(), b])));
    // The same manufacturer value from another vendor is another tag.
    let mut c = m("C", 2, &[tag::QUICK]);
    c.tags.push(ModeTag::manufacturer(0xFFF2, 0x8000));
    assert!(!bad(Config::new(vec![normal(), a, c])));
    // CurrentMode not among them.
    let mut c = dishwasher_modes();
    c.current = 9;
    assert!(bad(c));
}

// Each derived cluster's own rules on SupportedModes.
// req: APP-8.3.6.1-001, APP-8.5.6.1-001, APP-8.7.6.1-001, APP-8.11.6.1-001, APP-8.12.5.1-001, APP-8.12.5.1-002, APP-9.4.6.1-001, APP-9.4.6.1-003, APP-9.6.6.1-001, APP-9.6.6.1-002, APP-9.6.6.1-003, APP-9.8.6.1-001, APP-9.8.6.1-002, APP-9.8.6.1-003, APP-9.8.6.1-004
#[test]
fn derived_rules() {
    let w = World::new(CommissioningFlow::Standard);
    let ok = |k: &'static Kind, modes: Vec<ModeOption>| {
        w.node
            .device(Device::new().with_mode(k, Config::new(modes)))
            .is_ok()
    };
    for (k, c) in every_kind() {
        assert!(ok(k, c.modes), "{:#x}", k.id());
    }
    // Some mode Normal, Auto or Bake.
    for (k, needed) in [
        (&mb::DISHWASHER, dishwasher::tag::NORMAL),
        (&mb::LAUNDRY_WASHER, laundry_washer::tag::NORMAL),
        (&mb::REFRIGERATOR, tag::AUTO),
        (&mb::OVEN, oven::tag::BAKE),
    ] {
        assert!(!ok(
            k,
            vec![m("A", 0, &[tag::QUICK]), m("B", 1, &[tag::MAX])]
        ));
        assert!(ok(
            k,
            vec![m("A", 0, &[tag::QUICK]), m("B", 1, &[needed, tag::MAX])]
        ));
    }
    // Microwave: exactly one Normal, never with Defrost.
    let (normal, defrost) = (microwave_oven::tag::NORMAL, microwave_oven::tag::DEFROST);
    let k = &mb::MICROWAVE_OVEN;
    assert!(!ok(
        k,
        vec![m("A", 0, &[tag::QUICK]), m("B", 1, &[defrost])]
    ));
    assert!(!ok(
        k,
        vec![m("A", 0, &[normal]), m("B", 1, &[normal, tag::QUICK])]
    ));
    assert!(!ok(
        k,
        vec![m("A", 0, &[normal, defrost]), m("B", 1, &[tag::QUICK])]
    ));
    assert!(ok(
        k,
        vec![m("A", 0, &[normal, tag::QUICK]), m("B", 1, &[defrost])]
    ));
    // EVSE: some Manual, never with TimeOfUse or SolarCharging.
    let k = &mb::ENERGY_EVSE;
    let e = |v: &[u16]| vec![m("A", 0, &[energy_evse::tag::MANUAL]), m("B", 1, v)];
    assert!(!ok(
        k,
        vec![m("A", 0, &[energy_evse::tag::V2X]), m("B", 1, &[tag::AUTO])]
    ));
    assert!(!ok(
        k,
        e(&[energy_evse::tag::MANUAL, energy_evse::tag::TIME_OF_USE])
    ));
    assert!(!ok(
        k,
        e(&[energy_evse::tag::MANUAL, energy_evse::tag::SOLAR_CHARGING])
    ));
    assert!(ok(k, e(&[energy_evse::tag::MANUAL, energy_evse::tag::V2X])));
    // Water heater: some Manual, some Off, at most one of Off, Manual
    // and Timed a mode.
    let k = &mb::WATER_HEATER;
    let (off, manual, timed) = (
        water_heater::tag::OFF,
        water_heater::tag::MANUAL,
        water_heater::tag::TIMED,
    );
    assert!(!ok(k, vec![m("A", 0, &[off]), m("B", 1, &[timed])]));
    assert!(!ok(k, vec![m("A", 0, &[manual]), m("B", 1, &[timed])]));
    let h = |v: &[u16]| vec![m("A", 0, &[off]), m("B", 1, &[manual]), m("C", 2, v)];
    assert!(!ok(k, h(&[manual, timed])));
    assert!(!ok(k, h(&[off, timed])));
    assert!(ok(k, h(&[timed, tag::LOW_ENERGY])));
    // DEM: some No, some Local and some Grid optimization; No never with
    // another.
    use device_energy_management::tag as d;
    let k = &mb::DEVICE_ENERGY_MANAGEMENT;
    let dem = |v: &[u16]| {
        vec![
            m("No", 0, &[d::NO_OPTIMIZATION]),
            m("Local", 1, &[d::LOCAL_OPTIMIZATION]),
            m("Grid", 2, &[d::GRID_OPTIMIZATION]),
            m("X", 3, v),
        ]
    };
    assert!(ok(k, dem(&[d::DEVICE_OPTIMIZATION])));
    assert!(!ok(k, dem(&[d::NO_OPTIMIZATION, d::DEVICE_OPTIMIZATION])));
    assert!(!ok(k, dem(&[d::NO_OPTIMIZATION, d::LOCAL_OPTIMIZATION])));
    assert!(!ok(k, dem(&[d::NO_OPTIMIZATION, d::GRID_OPTIMIZATION])));
    assert!(ok(k, dem(&[d::NO_OPTIMIZATION, tag::QUIET])));
    for missing in [
        d::NO_OPTIMIZATION,
        d::LOCAL_OPTIMIZATION,
        d::GRID_OPTIMIZATION,
    ] {
        let modes: Vec<_> = dem(&[d::DEVICE_OPTIMIZATION])
            .into_iter()
            .filter(|o| !o.tags.contains(&ModeTag::standard(missing)))
            .collect();
        assert!(!ok(k, modes));
    }
}

/// A manufacturer's derivation, with the base cluster's optional
/// elements.
static SUGAR_DEF: ClusterDef = mb::manufacturer_def(0xFFF1_FC20, "Sugar Mode");
static SUGAR: Kind = Kind::manufacturer(&SUGAR_DEF, &[0x4000], &[0x40]);
static NOT_MS_DEF: ClusterDef = mb::manufacturer_def(0x0000_0700, "Not Mine");
static NOT_MS: Kind = Kind::manufacturer(&NOT_MS_DEF, &[], &[]);

/// Manufacturer derivations the base does not allow: a prefix no vendor
/// has, a tag outside the derived range, a status code outside the
/// derived range.
static BAD_PREFIX_DEF: ClusterDef = mb::manufacturer_def(0xFFF5_FC20, "Bad Prefix");
static BAD_PREFIX: Kind = Kind::manufacturer(&BAD_PREFIX_DEF, &[0x4000], &[]);
static BAD_TAG: Kind = Kind::manufacturer(&SUGAR_DEF, &[0x4000, 0x000A], &[]);
static BAD_STATUS: Kind = Kind::manufacturer(&SUGAR_DEF, &[0x4000], &[0x40, 0x80]);

fn sugar() -> Config {
    let mut pinch = m("Pinch", 2, &[tag::MIN]);
    pinch.tags.push(ModeTag::manufacturer(0xFFF1, 0x8000));
    Config::new(vec![
        m("None", 0, &[0x4000]),
        m("Some", 1, &[tag::AUTO]),
        pinch,
        m("Lots", 3, &[tag::MAX]),
    ])
}

// A manufacturer's cluster derived from Mode Base: the base revision and
// its own codes; StartUpMode, null or a supported mode, applied when the
// thing is powered up and not on a restart of the node.
// req: APP-1.10.1-001, APP-1.10.6.3-001, APP-1.10.6.3-002, APP-1.10.6.3-003, APP-1.10.6.3-004, APP-1.10.6.3-005, CORE-7.12.1-002
#[test]
fn start_up_mode() {
    let id = SUGAR.id();
    let mut c = sugar();
    c.start_up = Some(None);
    let mut t = setup(
        Device::new()
            .with_mode(&SUGAR, c.clone())
            .powered_by_application(),
    );
    assert!(SUGAR_DEF.check().is_empty());
    assert_eq!(t.rd(id, CLUSTER_REVISION), u(mb::REVISION.into()));
    assert_eq!(t.rd(id, FEATURE_MAP), u(0));
    assert!(SUGAR.response(0x40, "Too sweet").is_some());
    assert!(SUGAR.response(0x41, "Too sweet").is_none());
    assert_eq!(t.rd(id, attr::START_UP_MODE), Value::Null);
    // Null: a power-up changes nothing.
    assert_eq!(t.change(id, 1), Ok((0, Some(String::new()))));
    t.modes(id);
    let now = t.w.now;
    t.w.node.powered_up(b"thing", now).unwrap();
    assert_eq!(t.rd(id, attr::CURRENT_MODE), u(1));
    assert!(t.modes(id).is_empty());
    assert_eq!(
        t.wr(id, attr::START_UP_MODE, u(4)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(t.wr(id, attr::START_UP_MODE, u(3)), Status::SUCCESS);
    assert_eq!(t.rd(id, attr::START_UP_MODE), u(3));
    let now = t.w.now;
    t.w.node.powered_up(b"thing", now).unwrap();
    assert_eq!(t.rd(id, attr::CURRENT_MODE), u(3));
    assert_eq!(t.modes(id), vec![3]);
    // A restart of the node (as after an OTA) is no power-up.
    assert_eq!(t.change(id, 2), Ok((0, Some(String::new()))));
    let T { w, .. } = t;
    let mut w = w.restart();
    let n = endpoint(
        &mut w,
        Device::new().with_mode(&SUGAR, c).powered_by_application(),
    );
    let now = w.now;
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = support::drbg();
    w.admins[a].join_fabric(&mut d);
    let s = w.case(a, NODE).expect("case");
    let mut t = T { w, a, c: s, n };
    assert_eq!(t.rd(id, attr::CURRENT_MODE), u(2));
    assert_eq!(t.rd(id, attr::START_UP_MODE), u(3));
    // Only a manufacturer-specific cluster ID.
    let w = &t.w;
    assert!(
        w.node
            .device(Device::new().with_mode(&SUGAR, sugar()))
            .is_ok()
    );
    assert!(
        w.node
            .device(Device::new().with_mode(&NOT_MS, sugar()))
            .is_err()
    );
}

// A manufacturer's own derivation keeps to the base's ranges: a cluster ID
// with a vendor's prefix, its own tags in the derived-cluster range and its
// own status codes in theirs.
// req: APP-1.10-001
#[test]
fn manufacturer_ranges() {
    let w = World::new(CommissioningFlow::Standard);
    let ok = |k: &'static Kind| w.node.device(Device::new().with_mode(k, sugar())).is_ok();
    assert!(ok(&SUGAR));
    assert!(!ok(&BAD_PREFIX));
    assert!(!ok(&BAD_TAG));
    assert!(!ok(&BAD_STATUS));
}

// The OnOff feature: OnMode applies each time the On/Off cluster turns
// on, and at power-up when StartUpOnOff is On, ahead of StartUpMode.
// req: APP-1.10.4-001, APP-1.10.6.4-001, APP-1.10.6.4-002, APP-1.10.6.4-003, APP-1.10.6.4.1-001
#[test]
fn on_mode_follows_on_off() {
    let id = SUGAR.id();
    let mut c = sugar();
    c.on_mode = Some(None);
    c.start_up = Some(Some(1));
    let d = Device::new()
        .with_on_off(oo::Config {
            features: oof::LT,
            on: false,
        })
        .with_mode(&SUGAR, c.clone())
        .powered_by_application();
    let mut t = setup(d);
    assert_eq!(t.rd(id, FEATURE_MAP), u(mb::feature::DEPONOFF.into()));
    assert_eq!(t.rd(id, attr::ON_MODE), Value::Null);
    // Null: no dependency.
    let on = |t: &mut T, c: u32| {
        let (a, s, n) = (t.a, t.c, t.n);
        let r =
            t.w.invoke_at(a, s, n, oo::ID, c, Value::Structure(vec![]), None)
                .unwrap();
        assert_eq!(support::status(&r).status, Status::SUCCESS);
    };
    on(&mut t, oo::cmd::ON);
    assert_eq!(t.rd(id, attr::CURRENT_MODE), u(0));
    assert_eq!(t.wr(id, attr::ON_MODE, u(7)), Status::CONSTRAINT_ERROR);
    assert_eq!(t.wr(id, attr::ON_MODE, u(2)), Status::SUCCESS);
    // On to on, on to off: no change.
    on(&mut t, oo::cmd::ON);
    assert_eq!(t.rd(id, attr::CURRENT_MODE), u(0));
    on(&mut t, oo::cmd::OFF);
    assert_eq!(t.rd(id, attr::CURRENT_MODE), u(0));
    on(&mut t, oo::cmd::OFF);
    assert_eq!(t.rd(id, attr::CURRENT_MODE), u(0));
    t.modes(id);
    // Off to on: OnMode.
    on(&mut t, oo::cmd::ON);
    assert_eq!(t.rd(id, attr::CURRENT_MODE), u(2));
    assert_eq!(t.modes(id), vec![2]);
    // Turned on at the thing.
    assert_eq!(t.change(id, 0), Ok((0, Some(String::new()))));
    assert!(t.report(oo::ID, oo::attr::ON_OFF, Value::Bool(false)));
    assert!(t.report(oo::ID, oo::attr::ON_OFF, Value::Bool(true)));
    assert_eq!(t.rd(id, attr::CURRENT_MODE), u(2));
    // Power-up with StartUpOnOff On: OnMode over StartUpMode.
    assert_eq!(
        t.wr(oo::ID, oo::attr::START_UP_ON_OFF, u(1)),
        Status::SUCCESS
    );
    assert_eq!(t.change(id, 0), Ok((0, Some(String::new()))));
    let now = t.w.now;
    t.w.node.powered_up(b"thing", now).unwrap();
    assert_eq!(t.rd(id, attr::CURRENT_MODE), u(2));
    // OnMode null: StartUpMode.
    assert_eq!(t.wr(id, attr::ON_MODE, Value::Null), Status::SUCCESS);
    let now = t.w.now;
    t.w.node.powered_up(b"thing", now).unwrap();
    assert_eq!(t.rd(id, attr::CURRENT_MODE), u(1));
    // StartUpOnOff Off: StartUpMode.
    assert_eq!(t.wr(id, attr::ON_MODE, u(3)), Status::SUCCESS);
    assert_eq!(
        t.wr(oo::ID, oo::attr::START_UP_ON_OFF, u(0)),
        Status::SUCCESS
    );
    assert_eq!(t.change(id, 0), Ok((0, Some(String::new()))));
    let now = t.w.now;
    t.w.node.powered_up(b"thing", now).unwrap();
    assert_eq!(t.rd(id, attr::CURRENT_MODE), u(1));
    // The OnOff feature without an On/Off cluster is refused.
    assert!(t.w.node.device(Device::new().with_mode(&SUGAR, c)).is_err());
}
