//! The provisional Frequency feature of Level Control (App 1.6).

#![cfg(feature = "provisional")]

mod support;

use std::time::Duration;

use support::wire::*;
use support::*;
use weft_im::engine::model::Endpoint;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::identify::{self as idf, IdentifyType};
use weft_node::app::level::{self as lvl, Frequency};
use weft_node::app::on_off::{self as oo, feature as oof};
use weft_node::app::scenes::{self as sc, cmd as scmd};
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

const FEATURE_MAP: u32 = 0xFFFC;
const ATTRIBUTE_LIST: u32 = 0xFFFB;
const ACCEPTED_COMMAND_LIST: u32 = 0xFFF9;

/// 50 to 400 Hz, approximating up to 20 Hz beyond either end.
fn hz() -> Frequency {
    Frequency {
        min: 50,
        max: 400,
        current: 0,
        reach: 20,
    }
}

fn device(f: Option<Frequency>) -> Device {
    let d = Device::new()
        .with_identify(idf::Config {
            identify_type: IdentifyType::Actuator,
            trigger_effect: false,
        })
        .with_on_off(oo::Config {
            features: oof::LT,
            on: true,
        })
        .with_level(lvl::Config::light())
        .with_groups(true)
        .with_scenes(sc::Config::default());
    match f {
        Some(f) => d.with_level_frequency(f),
        None => d,
    }
}

fn expose(w: &mut World, d: Device) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(b"motor", e, now).unwrap()
}

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn setup(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let n = expose(&mut w, d);
    w.node.take_effects();
    T { w, a, c, n }
}

fn listed(v: &Value, id: u32) -> bool {
    matches!(v, Value::Array(a) if a.iter().any(|e| e.value == u(id.into())))
}

impl T {
    fn rd(&mut self, cl: u32, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, cl, at)
    }

    fn freq(&mut self) -> Value {
        self.rd(lvl::ID, lvl::attr::CURRENT_FREQUENCY).unwrap()
    }

    fn invoke(&mut self, cl: u32, id: u32, f: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        status(
            &self
                .w
                .invoke_at(a, c, n, cl, id, f, None)
                .expect("a response"),
        )
        .status
    }

    fn closest(&mut self, f: u64) -> Status {
        self.invoke(
            lvl::ID,
            lvl::cmd::MOVE_TO_CLOSEST_FREQUENCY,
            fields(&[(0, u(f))]),
        )
    }

    fn effects(&mut self) -> Vec<Effect> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .map(|(_, e)| e)
            .filter(|e| matches!(e, Effect::Frequency { .. }))
            .collect()
    }

    fn report(&mut self, f: u64) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(
            b"motor",
            lvl::ID,
            lvl::attr::CURRENT_FREQUENCY,
            u(f),
            now,
        );
        self.w.pump();
        r.is_ok()
    }
}

// With the Frequency feature the cluster serves the current frequency and
// its limits, and takes MoveToClosestFrequency.
// req: APP-1.6.6.6-001, APP-1.6.6.7-001, APP-1.6.6.7-002, APP-1.6.6.8-001, APP-1.6.6.8-002
#[test]
fn attributes() {
    let mut t = setup(device(Some(hz())));
    let fm = lvl::feature::OO | lvl::feature::LT | lvl::feature::FQ;
    assert_eq!(t.rd(lvl::ID, FEATURE_MAP), Ok(u(fm.into())));
    assert_eq!(t.freq(), u(0));
    assert_eq!(t.rd(lvl::ID, lvl::attr::MIN_FREQUENCY), Ok(u(50)));
    assert_eq!(t.rd(lvl::ID, lvl::attr::MAX_FREQUENCY), Ok(u(400)));
    let al = t.rd(lvl::ID, ATTRIBUTE_LIST).unwrap();
    for a in [
        lvl::attr::CURRENT_FREQUENCY,
        lvl::attr::MIN_FREQUENCY,
        lvl::attr::MAX_FREQUENCY,
    ] {
        assert!(listed(&al, a));
    }
    let acl = t.rd(lvl::ID, ACCEPTED_COMMAND_LIST).unwrap();
    assert!(listed(&acl, lvl::cmd::MOVE_TO_CLOSEST_FREQUENCY));
    // Limits out of order are refused.
    let w = World::new(CommissioningFlow::Standard);
    let bad = Frequency {
        min: 400,
        max: 50,
        ..hz()
    };
    assert!(w.node.device(device(Some(bad))).is_err());
}

// Without the feature, none of it.
// req: APP-1.6.6.6-001
#[test]
fn not_without_the_feature() {
    let mut t = setup(device(None));
    let fm = lvl::feature::OO | lvl::feature::LT;
    assert_eq!(t.rd(lvl::ID, FEATURE_MAP), Ok(u(fm.into())));
    let al = t.rd(lvl::ID, ATTRIBUTE_LIST).unwrap();
    assert!(!listed(&al, lvl::attr::CURRENT_FREQUENCY));
    let acl = t.rd(lvl::ID, ACCEPTED_COMMAND_LIST).unwrap();
    assert!(!listed(&acl, lvl::cmd::MOVE_TO_CLOSEST_FREQUENCY));
}

// MoveToClosestFrequency goes to the frequency, or the nearest the thing
// can run at; one too far off is a CONSTRAINT_ERROR.
// req: APP-1.6.7.1.1-032, APP-1.6.7.1.1-033, APP-1.6.6.6-001
#[test]
fn move_to_closest_frequency() {
    let mut t = setup(device(Some(hz())));
    assert_eq!(t.closest(120), Status::SUCCESS);
    assert_eq!(t.freq(), u(120));
    assert_eq!(t.effects(), vec![Effect::Frequency { frequency: 120 }]);
    assert_eq!(t.closest(410), Status::SUCCESS);
    assert_eq!(t.freq(), u(400));
    assert_eq!(t.closest(35), Status::SUCCESS);
    assert_eq!(t.freq(), u(50));
    t.effects();
    for far in [29, 421, 0] {
        assert_eq!(t.closest(far), Status::CONSTRAINT_ERROR);
    }
    assert_eq!(t.freq(), u(50));
    assert!(t.effects().is_empty());
}

// A command's change is reported at once; the thing's own readings at
// most once a second, the last one held until its second is up.
// req: APP-1.6.6.6-002
#[test]
fn reported_quietly() {
    let mut t = setup(device(Some(hz())));
    let (a, c, n) = (t.a, t.c, t.n);
    t.w.subscribe_attributes(
        a,
        c,
        vec![AttributePath::new(n, lvl::ID, lvl::attr::CURRENT_FREQUENCY)],
        3600,
    )
    .expect("subscribed");
    t.w.take_attribute_reports(a);
    let seen = |t: &mut T| -> Vec<Value> {
        t.w.take_attribute_reports(a)
            .into_iter()
            .flatten()
            .filter(|(p, _)| p.cluster == Some(lvl::ID))
            .map(|(_, v)| v)
            .collect()
    };
    assert_eq!(t.closest(100), Status::SUCCESS);
    t.w.advance(Duration::from_millis(100));
    assert_eq!(seen(&mut t), vec![u(100)]);
    assert!(t.report(110));
    assert!(t.report(120));
    assert!(t.report(130));
    t.w.advance(Duration::from_millis(100));
    assert!(seen(&mut t).is_empty());
    t.w.advance(Duration::from_millis(900));
    assert_eq!(seen(&mut t), vec![u(130)]);
    // Outside the limits: refused.
    assert!(!t.report(500));
    assert!(t.report(0));
}

// CurrentFrequency is in the scene table: stored, and set again on recall.
// req: APP-1.6.6.6-001
#[test]
fn scenes_keep_the_frequency() {
    let mut t = setup(device(Some(hz())));
    assert_eq!(t.closest(220), Status::SUCCESS);
    let ids = fields(&[(0, u(0)), (1, u(1))]);
    let (a, c, n) = (t.a, t.c, t.n);
    let r =
        t.w.invoke_at(
            a,
            c,
            n,
            sc::ID,
            scmd::STORE_SCENE,
            ids.clone(),
            Some(scmd::STORE_SCENE),
        )
        .expect("a response");
    let (_, v) = response(&r).expect("StoreSceneResponse");
    assert_eq!(field(&v, 0), Some(&u(0)));
    assert_eq!(t.closest(90), Status::SUCCESS);
    t.effects();
    assert_eq!(t.invoke(sc::ID, scmd::RECALL_SCENE, ids), Status::SUCCESS);
    assert_eq!(t.freq(), u(220));
    assert_eq!(t.effects(), vec![Effect::Frequency { frequency: 220 }]);
}

// CurrentFrequency comes back after a restart.
// req: APP-1.6.6.6-001
#[test]
fn kept_across_a_restart() {
    let mut t = setup(device(Some(hz())));
    assert_eq!(t.closest(300), Status::SUCCESS);
    let mut w = t.w.restart();
    let n = expose(&mut w, device(Some(hz())));
    let now = w.now;
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).expect("CASE");
    let mut t = T { w, a, c, n };
    assert_eq!(t.freq(), u(300));
}

// On a device that follows its thing, the command goes to the thing and
// CurrentFrequency waits for its report.
// req: APP-1.6.7.1.1-032
#[test]
fn a_following_device_waits_for_the_thing() {
    let mut t = setup(device(Some(hz())).following_reports());
    let (a, c, n) = (t.a, t.c, t.n);
    let _ = t.w.start_invoke_at(
        a,
        c,
        n,
        lvl::ID,
        lvl::cmd::MOVE_TO_CLOSEST_FREQUENCY,
        fields(&[(0, u(120))]),
        None,
    );
    let cmds = t.w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    let command = cmds[0].1.clone();
    assert_eq!(command.effects, vec![Effect::Frequency { frequency: 120 }]);
    assert_eq!(t.freq(), u(0));
    assert!(t.report(120));
    let now = t.w.now;
    t.w.node
        .complete_command(command.ticket, Ok(()), now)
        .unwrap();
    assert_eq!(t.freq(), u(120));
}
