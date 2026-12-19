//! The Ambient Context Sensing cluster (App 2.16, provisional), end to
//! end: detections and their hold, the simultaneous limit, the events,
//! object counting, predicted activity and the writable settings.

#![cfg(feature = "provisional")]

mod support;

use std::time::Duration;

use support::NODE;
use support::wire::*;
use weft_im::engine::model::Endpoint;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::ambient_context_sensing::{
    Config, HoldTimeLimits, ID, ObjectCountConfig, attr, context, detection, event, feature,
    namespace as ns, tag,
};
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;

// Tags of the standard namespaces (Standard Namespaces 27 to 29).
fn fall() -> weft_im::model::common::SemanticTag {
    tag(ns::IDENTIFIED_HUMAN_ACTIVITY, 1)
}
fn run() -> weft_im::model::common::SemanticTag {
    tag(ns::IDENTIFIED_HUMAN_ACTIVITY, 3)
}
fn child() -> weft_im::model::common::SemanticTag {
    tag(ns::IDENTIFIED_OBJECT, 2)
}
fn person() -> weft_im::model::common::SemanticTag {
    tag(ns::IDENTIFIED_OBJECT, 0)
}
fn crying() -> weft_im::model::common::SemanticTag {
    tag(ns::IDENTIFIED_SOUND, 4)
}

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn every() -> Config {
    let mut c = Config::new(vec![fall(), run(), child(), person(), crying()]);
    c.features |= feature::OC | feature::PRED;
    c.simultaneous_limit = 3;
    c.hold_time_limits = HoldTimeLimits {
        min: 5,
        max: 60,
        default: 10,
    };
    c.hold_time = 10;
    c.object_count = true;
    c.object_count_config = Some(ObjectCountConfig {
        counting_object: person(),
        threshold: 3,
    });
    c
}

fn setup(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"thing", e, now).unwrap();
    w.node.take_effects();
    T { w, a, c, n }
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

fn s(fields: Vec<(u8, Value)>) -> Value {
    Value::Structure(
        fields
            .into_iter()
            .map(|(t, v)| Element::new(Tag::Context(t), v))
            .collect(),
    )
}

fn list(v: Vec<Value>) -> Value {
    Value::Array(v.into_iter().map(Element::anonymous).collect())
}

impl T {
    fn rd(&mut self, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, ID, at)
    }

    fn detect(&mut self, sensed: &[weft_im::model::common::SemanticTag]) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_event(
            b"thing",
            ID,
            event::AMBIENT_CONTEXT_DETECT_STARTED,
            detection(sensed),
            now,
        );
        r.is_ok()
    }

    fn report(&mut self, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"thing", ID, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    fn contexts(&mut self) -> Value {
        self.rd(attr::AMBIENT_CONTEXT_TYPE).unwrap()
    }

    fn wait(&mut self, s: u64) {
        self.w.advance(Duration::from_secs(s));
    }

    /// The events so far: (event, fields).
    fn events(&self) -> Vec<(u32, Value)> {
        self.w
            .node
            .engine
            .events
            .records()
            .filter(|r| r.endpoint == self.n && r.cluster == ID)
            .map(|r| (r.event, r.data.clone()))
            .collect()
    }

    fn write(&mut self, at: u32, v: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self.w.write(a, c, AttributePath::new(n, ID, at), v);
        r.map(|s| s[0]).unwrap_or_else(|s| s)
    }
}

/// A Started event of `every()`'s sensor, which counts objects: it
/// carries ObjectCountThresholdReached, here false.
fn started(sensed: &[weft_im::model::common::SemanticTag]) -> (u32, Value) {
    (
        event::AMBIENT_CONTEXT_DETECT_STARTED,
        s(vec![(0, context(sensed)), (1, Value::Bool(false))]),
    )
}

// The cluster with every feature: its revision, FeatureMap, the
// attributes, the supported contexts, the limits.
// req: APP-2.16.1-001, APP-2.16.5-001, APP-2.16.7.5-001, APP-2.16.7.5-002, APP-2.16.7.9-001, APP-2.16.7.11-001, APP-2.16.6.1.1-001, APP-2.16.6.1.2-001, APP-2.16.6.1.3-001
#[test]
fn every_feature() {
    let mut t = setup(Device::new().with_ambient_context_sensing(every()));
    assert_eq!(t.rd(CLUSTER_REVISION), Ok(u(1)));
    assert_eq!(t.rd(FEATURE_MAP), Ok(u(0x1F)));
    let Ok(Value::Array(list_)) = t.rd(ATTRIBUTE_LIST) else {
        panic!()
    };
    for a in 0..=0x0B {
        assert!(list_.iter().any(|e| e.value == u(a)), "{a:#x}");
    }
    assert_eq!(
        t.rd(attr::AMBIENT_CONTEXT_TYPE_SUPPORTED),
        Ok(list(
            [fall(), run(), child(), person(), crying()]
                .iter()
                .map(|x| x.to_value())
                .collect()
        ))
    );
    assert_eq!(t.rd(attr::SIMULTANEOUS_DETECTION_LIMIT), Ok(u(3)));
    assert_eq!(
        t.rd(attr::HOLD_TIME_LIMITS),
        Ok(s(vec![(0, u(5)), (1, u(60)), (2, u(10))]))
    );
    assert_eq!(t.rd(attr::HOLD_TIME), Ok(u(10)));
    for a in [
        attr::HUMAN_ACTIVITY_DETECTED,
        attr::OBJECT_IDENTIFIED,
        attr::AUDIO_CONTEXT_DETECTED,
        attr::OBJECT_COUNT_THRESHOLD_REACHED,
    ] {
        assert_eq!(t.rd(a), Ok(Value::Bool(false)));
    }
    assert_eq!(t.contexts(), list(vec![]));
    // A supported context outside the features' namespaces, a
    // manufacturer's tag or limits out of order are refused.
    let w = World::new(CommissioningFlow::Standard);
    let bad = |c: Config| {
        w.node
            .device(Device::new().with_ambient_context_sensing(c))
            .is_err()
    };
    let mut c = Config::new(vec![fall()]);
    c.supported.push(crying());
    assert!(bad(c));
    let mut c = Config::new(vec![fall()]);
    c.supported[0].mfg_code = Some(0xFFF1);
    assert!(bad(c));
    let mut c = Config::new(vec![fall()]);
    c.hold_time_limits.max = 9;
    assert!(bad(c));
    let mut c = Config::new(vec![fall()]);
    c.simultaneous_limit = 0;
    assert!(bad(c));
    assert!(!bad(Config::new(vec![fall()])));
}

// Only human activity: the object, sound, counting and prediction
// attributes are not served.
// req: APP-2.16.7.1-001, APP-2.16.7.9-004
#[test]
fn human_activity_only() {
    let mut t = setup(Device::new().with_ambient_context_sensing(Config::new(vec![fall()])));
    assert_eq!(t.rd(FEATURE_MAP), Ok(u(feature::HA.into())));
    for a in [
        attr::OBJECT_IDENTIFIED,
        attr::AUDIO_CONTEXT_DETECTED,
        attr::OBJECT_COUNT_THRESHOLD_REACHED,
        attr::OBJECT_COUNT_CONFIG,
        attr::OBJECT_COUNT,
        attr::PREDICTED_ACTIVITY,
    ] {
        assert_eq!(t.rd(a), Err(Status::UNSUPPORTED_ATTRIBUTE), "{a:#x}");
    }
    assert_eq!(t.rd(attr::SIMULTANEOUS_DETECTION_LIMIT), Ok(u(1)));
    assert!(t.detect(&[fall()]));
    assert_eq!(t.rd(attr::HUMAN_ACTIVITY_DETECTED), Ok(Value::Bool(true)));
    // An unsupported context is refused.
    assert!(!t.detect(&[run()]));
}

// Detections go into AmbientContextType newest first, each with its
// Started event and its flag; past SimultaneousDetectionLimit the oldest
// goes, with its Ended event. A combined context of two tags is one
// detection; three tags are refused.
// req: APP-2.16.4.1-001, APP-2.16.6.1.3-003, APP-2.16.6.1.3-004, APP-2.16.6.1.3-005, APP-2.16.7.1-001, APP-2.16.7.2-001, APP-2.16.7.3-001, APP-2.16.7.4-001, APP-2.16.7.9-002, APP-2.16.8.1-001, APP-2.16.8.1.1-001, APP-2.16.8.1.1-002, APP-2.16.8.1.3-002
#[test]
fn detections_newest_first() {
    let mut t = setup(Device::new().with_ambient_context_sensing(every()));
    assert!(t.detect(&[run()]));
    t.wait(1);
    assert!(t.detect(&[child(), fall()]));
    t.wait(1);
    assert!(t.detect(&[crying()]));
    assert_eq!(
        t.contexts(),
        list(vec![
            context(&[crying()]),
            context(&[child(), fall()]),
            context(&[run()])
        ])
    );
    for a in [
        attr::HUMAN_ACTIVITY_DETECTED,
        attr::OBJECT_IDENTIFIED,
        attr::AUDIO_CONTEXT_DETECTED,
    ] {
        assert_eq!(t.rd(a), Ok(Value::Bool(true)));
    }
    assert_eq!(
        t.events(),
        vec![
            started(&[run()]),
            started(&[child(), fall()]),
            started(&[crying()])
        ]
    );
    // A fourth: the oldest, Run, goes.
    assert!(t.detect(&[person()]));
    assert_eq!(
        t.contexts(),
        list(vec![
            context(&[person()]),
            context(&[crying()]),
            context(&[child(), fall()]),
        ])
    );
    let ev = t.events();
    assert_eq!(ev.len(), 5);
    assert_eq!(ev[3], started(&[person()]));
    assert_eq!(ev[4].0, event::AMBIENT_CONTEXT_DETECT_ENDED);
    // No more than two tags in one context.
    assert!(!t.detect(&[child(), fall(), run()]));
}

// A detection stays HoldTime after it is first seen; seen again within
// it, it stays one entry, extended by HoldTime once per HoldTime period,
// never past HoldTimeMax in all. Then it ends, with its Ended event
// giving its start in System Time when the time is not synchronized.
// req: APP-2.16.4.2-001, APP-2.16.4.2-002, APP-2.16.4.2-003, APP-2.16.4.3-001, APP-2.16.7.9-003, APP-2.16.7.10-001, APP-2.16.7.10-003, APP-2.16.6.1.2-001, APP-2.16.8.1.3-002, APP-2.16.8.1.3-003, APP-2.16.8.1.3-005
#[test]
fn hold_time() {
    let mut t = setup(Device::new().with_ambient_context_sensing(every()));
    let start = t.events().len();
    assert!(t.detect(&[run()]));
    // Seen again in the first period: held to 20 s; again in the same
    // period: no more.
    t.wait(2);
    assert!(t.detect(&[run()]));
    t.wait(2);
    assert!(t.detect(&[run()]));
    assert_eq!(t.contexts(), list(vec![context(&[run()])]));
    t.wait(15);
    // 19 s: still held.
    assert_eq!(t.contexts(), list(vec![context(&[run()])]));
    t.wait(2);
    // 21 s: gone.
    assert_eq!(t.contexts(), list(vec![]));
    assert_eq!(t.rd(attr::HUMAN_ACTIVITY_DETECTED), Ok(Value::Bool(false)));
    let ev: Vec<_> = t.events().into_iter().skip(start).collect();
    assert_eq!(ev.len(), 2);
    assert_eq!(ev[1].0, event::AMBIENT_CONTEXT_DETECT_ENDED);
    assert!(matches!(
        support::field(&ev[1].1, 1),
        Some(Value::Unsigned(_))
    ));
    assert!(support::field(&ev[1].1, 0).is_none());
    // Seen in every period: held to HoldTimeMax (60 s) and no longer.
    assert!(t.detect(&[fall()]));
    for _ in 0..12 {
        t.wait(5);
        if t.contexts() == list(vec![]) {
            break;
        }
        assert!(t.detect(&[fall()]));
    }
    t.wait(1);
    assert_eq!(t.contexts(), list(vec![]));
}

// HoldTime and ObjectCountConfig are written within their limits and go
// to the application; out of them the write fails.
// req: APP-2.16.7.10-001, APP-2.16.7.7-001, APP-2.16.6.1.3-002, APP-2.16.6.1.3-006, APP-2.16.6.1.3-007, APP-2.16.6.1.3-008, APP-2.16.6.1.3-001, APP-2.16.6.1.1-001
#[test]
fn settings() {
    let mut t = setup(Device::new().with_ambient_context_sensing(every()));
    assert_eq!(t.write(attr::HOLD_TIME, u(4)), Status::CONSTRAINT_ERROR);
    assert_eq!(t.write(attr::HOLD_TIME, u(61)), Status::CONSTRAINT_ERROR);
    assert_eq!(t.write(attr::HOLD_TIME, u(30)), Status::SUCCESS);
    assert_eq!(t.rd(attr::HOLD_TIME), Ok(u(30)));
    // A client going back to the default takes it from HoldTimeLimits.
    let limits = t.rd(attr::HOLD_TIME_LIMITS).unwrap();
    let default = support::field(&limits, 2).unwrap().clone();
    assert_eq!(t.write(attr::HOLD_TIME, default), Status::SUCCESS);
    assert_eq!(t.rd(attr::HOLD_TIME), Ok(u(10)));
    assert_eq!(t.write(attr::HOLD_TIME, u(30)), Status::SUCCESS);
    let cfg = s(vec![(0, child().to_value()), (1, u(2))]);
    assert_eq!(
        t.write(attr::OBJECT_COUNT_CONFIG, cfg.clone()),
        Status::SUCCESS
    );
    assert_eq!(t.rd(attr::OBJECT_COUNT_CONFIG), Ok(cfg));
    // Not an identified object, or not supported, or no threshold.
    for bad in [
        s(vec![(0, fall().to_value()), (1, u(2))]),
        s(vec![
            (0, tag(ns::IDENTIFIED_OBJECT, 9).to_value()),
            (1, u(2)),
        ]),
        s(vec![(0, child().to_value()), (1, u(0))]),
    ] {
        assert_ne!(t.write(attr::OBJECT_COUNT_CONFIG, bad), Status::SUCCESS);
    }
    let written: Vec<_> =
        t.w.node
            .take_effects()
            .into_iter()
            .filter(|(_, e)| matches!(e, Effect::Written { cluster: ID, .. }))
            .collect();
    assert_eq!(written.len(), 4);
}

// The count of the counted object reaching the threshold sets
// ObjectCountThresholdReached, shows ObjectCount and is a detection of
// the object, its Started event carrying the flag and the count; falling
// under it ends both.
// req: APP-2.16.7.6-001, APP-2.16.7.6-002, APP-2.16.7.8-001, APP-2.16.7.8-002, APP-2.16.8.1.1-003, APP-2.16.8.1.2-001, APP-2.16.8.1.3-001, APP-2.16.6.1.3-008
#[test]
fn object_counting() {
    let mut t = setup(Device::new().with_ambient_context_sensing(every()));
    assert!(t.report(attr::OBJECT_COUNT, u(2)));
    assert_eq!(
        t.rd(attr::OBJECT_COUNT_THRESHOLD_REACHED),
        Ok(Value::Bool(false))
    );
    assert_eq!(t.rd(attr::OBJECT_COUNT), Ok(u(0)));
    assert!(t.report(attr::OBJECT_COUNT, u(4)));
    assert_eq!(
        t.rd(attr::OBJECT_COUNT_THRESHOLD_REACHED),
        Ok(Value::Bool(true))
    );
    assert_eq!(t.rd(attr::OBJECT_COUNT), Ok(u(4)));
    assert_eq!(t.contexts(), list(vec![context(&[person()])]));
    assert_eq!(t.rd(attr::OBJECT_IDENTIFIED), Ok(Value::Bool(true)));
    assert_eq!(
        t.events(),
        vec![(
            event::AMBIENT_CONTEXT_DETECT_STARTED,
            s(vec![
                (0, context(&[person()])),
                (1, Value::Bool(true)),
                (2, u(4))
            ])
        )]
    );
    // Held while counted, whatever HoldTime.
    t.wait(100);
    assert_eq!(t.contexts(), list(vec![context(&[person()])]));
    assert!(t.report(attr::OBJECT_COUNT, u(1)));
    assert_eq!(
        t.rd(attr::OBJECT_COUNT_THRESHOLD_REACHED),
        Ok(Value::Bool(false))
    );
    assert_eq!(t.contexts(), list(vec![]));
    assert_eq!(t.events()[1].0, event::AMBIENT_CONTEXT_DETECT_ENDED);
}

// With object counting, every Started event carries
// ObjectCountThresholdReached (its conformance is OC & OI): another
// detection made while the threshold is reached tells true, one made
// below it false; without counting the field is left out.
// req: APP-2.16.8.1-001, APP-2.16.8.1.1-001
#[test]
fn started_events_carry_the_threshold_flag() {
    let mut t = setup(Device::new().with_ambient_context_sensing(every()));
    assert!(t.detect(&[run()]));
    assert!(t.report(attr::OBJECT_COUNT, u(3)));
    assert!(t.detect(&[crying()]));
    let ev = t.events();
    assert_eq!(ev.len(), 3);
    assert_eq!(ev[0], started(&[run()]));
    assert_eq!(support::field(&ev[1].1, 1), Some(&Value::Bool(true)));
    assert_eq!(
        ev[2],
        (
            event::AMBIENT_CONTEXT_DETECT_STARTED,
            s(vec![(0, context(&[crying()])), (1, Value::Bool(true))])
        )
    );
    let mut t = setup(Device::new().with_ambient_context_sensing(Config::new(vec![fall()])));
    assert!(t.detect(&[fall()]));
    assert_eq!(
        t.events(),
        vec![(
            event::AMBIENT_CONTEXT_DETECT_STARTED,
            s(vec![(0, context(&[fall()]))])
        )]
    );
}

// PredictedActivity: what the thing predicts, each entry ending before
// the next starts, with the fields its features call for.
// req: APP-2.16.7.12-001, APP-2.16.7.12-002, APP-2.16.6.1.3-009, APP-2.16.6.1.3-010, APP-2.16.6.1.3-011, APP-2.16.6.1.3-012, APP-2.16.6.1.3-013, APP-2.16.6.1.3-014, APP-2.16.6.1.3-015
#[test]
fn predicted_activity() {
    let mut t = setup(Device::new().with_ambient_context_sensing(every()));
    assert_eq!(t.rd(attr::PREDICTED_ACTIVITY), Ok(list(vec![])));
    let entry = |start: u64, end: u64, confidence: u64| {
        s(vec![
            (0, u(start)),
            (1, u(end)),
            (2, list(vec![run().to_value()])),
            (3, Value::Bool(true)),
            (4, u(5)),
            (5, u(confidence)),
        ])
    };
    let good = list(vec![entry(1000, 2000, 80), entry(2001, 3000, 100)]);
    assert!(t.report(attr::PREDICTED_ACTIVITY, good.clone()));
    assert_eq!(t.rd(attr::PREDICTED_ACTIVITY), Ok(good));
    for bad in [
        // Overlapping, out of order, ending before starting.
        list(vec![entry(1000, 2000, 80), entry(2000, 3000, 80)]),
        list(vec![entry(2000, 1000, 80)]),
        // Confidence over 100 %.
        list(vec![entry(1000, 2000, 101)]),
        // CrowdDetected missing with ObjectCounting.
        list(vec![s(vec![
            (0, u(1)),
            (1, u(2)),
            (2, list(vec![])),
            (5, u(1)),
        ])]),
    ] {
        assert!(!t.report(attr::PREDICTED_ACTIVITY, bad));
    }
}

// The time synchronized, the Ended event gives the detection's start in
// POSIX time instead.
// req: APP-2.16.8.1.3-003, APP-2.16.8.1.3-004
#[test]
fn ended_in_posix_time() {
    let mut t = setup(Device::new().with_ambient_context_sensing(Config::new(vec![fall()])));
    let now = t.w.now;
    let utc = std::time::UNIX_EPOCH + Duration::from_secs(1_900_000_000);
    t.w.node.set_wall_clock(Some((utc, 0)), now).unwrap();
    assert!(t.detect(&[fall()]));
    t.wait(31);
    let ev = t.events();
    let end = ev.last().unwrap();
    assert_eq!(end.0, event::AMBIENT_CONTEXT_DETECT_ENDED);
    assert_eq!(support::field(&end.1, 0), Some(&u(1_900_000_000_000)));
    assert!(support::field(&end.1, 1).is_none());
}

// On a device that follows its thing's reports a write changes nothing
// until the thing reports the value.
// req: APP-2.16.7.10-001, CORE-8.7.3.3-005
#[test]
fn a_following_device_waits_for_the_thing() {
    let mut t = setup(
        Device::new()
            .with_ambient_context_sensing(every())
            .following_reports(),
    );
    assert_eq!(t.write(attr::HOLD_TIME, u(20)), Status::SUCCESS);
    assert_eq!(t.rd(attr::HOLD_TIME), Ok(u(10)));
    assert!(t.report(attr::HOLD_TIME, u(20)));
    assert_eq!(t.rd(attr::HOLD_TIME), Ok(u(20)));
}
