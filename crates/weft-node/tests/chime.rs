//! The Chime cluster (App 11.8) on an application endpoint, end to end.

mod support;

use std::time::Duration;

use support::NODE;
use support::wire::*;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::camera::{Action, Activity};
use weft_node::app::chime::{self, Config, Play, Sound, attr, cmd, event};
use weft_node::app::{Device, Effect};
use weft_node::runtime::ExposeError;
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const CLUSTER_REVISION: u32 = 0xFFFD;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn sounds() -> Vec<Sound> {
    vec![
        Sound {
            id: 1,
            name: "Ding Dong".into(),
            duration_ms: Some(3000),
        },
        Sound {
            id: 4,
            name: "Westminster".into(),
            duration_ms: None,
        },
    ]
}

fn setup(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0x0146, 2)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"chime", e, now).unwrap();
    w.node.take_effects();
    T { w, a, c, n }
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

impl T {
    fn rd(&mut self, at: u32) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, chime::ID, at).expect("readable")
    }

    fn wr(&mut self, at: u32, v: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .write(a, c, AttributePath::new(n, chime::ID, at), v)
            .unwrap()[0]
    }

    fn play(&mut self, id: Option<u64>) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        let fields = id
            .map(|i| vec![Element::new(Tag::Context(0), u(i))])
            .unwrap_or_default();
        let r = self
            .w
            .invoke_at(
                a,
                c,
                n,
                chime::ID,
                cmd::PLAY_CHIME_SOUND,
                Value::Structure(fields),
                None,
            )
            .expect("response");
        support::status(&r).status
    }

    fn played(&mut self) -> Vec<u8> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::Camera(Action::Chime(Play { chime })) => Some(chime),
                _ => None,
            })
            .collect()
    }

    fn started(&self) -> Vec<Value> {
        self.w
            .node
            .engine
            .events
            .records()
            .filter(|r| r.endpoint == self.n && r.cluster == chime::ID)
            .map(|r| {
                assert_eq!(r.event, event::CHIME_STARTED_PLAYING);
                r.data.clone()
            })
            .collect()
    }

    fn finished(&mut self) {
        let now = self.w.now;
        self.w
            .node
            .camera_activity(b"chime", Activity::ChimeFinished, now)
            .unwrap();
    }
}

fn started(id: u64) -> Value {
    Value::Structure(vec![Element::new(Tag::Context(0), u(id))])
}

// The cluster's revision and attributes: the installed sounds, the one
// selected, Enabled.
// req: APP-11.8.1-001, APP-11.8.4.1.1-001, APP-11.8.4.1.2-001, APP-11.8.5.1-001, APP-11.8.5.2-001, APP-11.8.5.3-001
#[test]
fn attributes() {
    let mut t = setup(Device::new().with_chime(Config::new(sounds())));
    assert_eq!(t.rd(CLUSTER_REVISION), u(2));
    let entry = |id: u64, name: &str| {
        Element::anonymous(Value::Structure(vec![
            Element::new(Tag::Context(0), u(id)),
            Element::new(Tag::Context(1), Value::Utf8(name.into())),
        ]))
    };
    assert_eq!(
        t.rd(attr::INSTALLED_CHIME_SOUNDS),
        Value::Array(vec![entry(1, "Ding Dong"), entry(4, "Westminster")])
    );
    assert_eq!(t.rd(attr::SELECTED_CHIME), u(1));
    assert_eq!(t.rd(attr::ENABLED), Value::Bool(true));
}

// Sounds with a repeated ID or name, or none at all, are refused.
// req: APP-11.8.5.1-002
#[test]
fn sounds_are_unique() {
    let w = World::new(CommissioningFlow::Standard);
    let mut same_id = sounds();
    same_id[1].id = 1;
    let mut same_name = sounds();
    same_name[1].name = "Ding Dong".into();
    for s in [same_id, same_name, Vec::new()] {
        assert!(
            w.node
                .device(Device::new().with_chime(Config::new(s)))
                .is_err()
        );
    }
    let mut c = Config::new(sounds());
    c.selected = 9;
    assert!(w.node.device(Device::new().with_chime(c)).is_err());
}

// SelectedChime takes an installed sound only, NOT_FOUND otherwise; a
// write while a sound plays leaves it playing and applies to the next
// play. Enabled is writable.
// req: APP-11.8.5.2-001, APP-11.8.5.2-002, APP-11.8.5.2-003, APP-11.8.5.3-001
#[test]
fn selecting_a_sound() {
    let mut t = setup(Device::new().with_chime(Config::new(sounds())));
    assert_eq!(t.wr(attr::SELECTED_CHIME, u(3)), Status::NOT_FOUND);
    assert_eq!(t.rd(attr::SELECTED_CHIME), u(1));
    assert_eq!(t.play(None), Status::SUCCESS);
    assert_eq!(t.played(), vec![1]);
    assert_eq!(t.wr(attr::SELECTED_CHIME, u(4)), Status::SUCCESS);
    assert_eq!(t.rd(attr::SELECTED_CHIME), u(4));
    assert!(t.played().is_empty());
    t.w.advance(Duration::from_secs(3));
    assert_eq!(t.play(None), Status::SUCCESS);
    assert_eq!(t.played(), vec![4]);
    assert_eq!(t.started(), vec![started(1), started(4)]);
    assert_eq!(t.wr(attr::ENABLED, Value::Bool(false)), Status::SUCCESS);
    assert_eq!(t.rd(attr::ENABLED), Value::Bool(false));
}

// PlayChimeSound: disabled, or a sound playing, SUCCESS and nothing
// else; an unknown ChimeID NOT_FOUND; else the sound given, or the one
// selected, plays and ChimeStartedPlaying tells of it. A sound plays
// until its duration is over or the application says it finished.
// req: APP-11.8.6.1-001, APP-11.8.6.1.1-001, APP-11.8.6.1.2-001, APP-11.8.6.1.2-002, APP-11.8.6.1.2-003, APP-11.8.6.1.2-004, APP-11.8.7.1-001, APP-11.8.7.1-002, APP-11.8.7.1.1-001
#[test]
fn playing() {
    let mut t = setup(Device::new().with_chime(Config::new(sounds())));
    assert_eq!(t.wr(attr::ENABLED, Value::Bool(false)), Status::SUCCESS);
    assert_eq!(t.play(Some(9)), Status::SUCCESS);
    assert_eq!(t.play(None), Status::SUCCESS);
    assert!(t.played().is_empty());
    assert!(t.started().is_empty());
    assert_eq!(t.wr(attr::ENABLED, Value::Bool(true)), Status::SUCCESS);
    assert_eq!(t.play(Some(9)), Status::NOT_FOUND);
    assert!(t.played().is_empty());
    assert_eq!(t.play(Some(4)), Status::SUCCESS);
    assert_eq!(t.played(), vec![4]);
    // Playing: nothing more until the application says it finished.
    assert_eq!(t.play(Some(1)), Status::SUCCESS);
    t.w.advance(Duration::from_secs(60));
    assert_eq!(t.play(Some(1)), Status::SUCCESS);
    assert!(t.played().is_empty());
    t.finished();
    assert_eq!(t.play(Some(1)), Status::SUCCESS);
    assert_eq!(t.played(), vec![1]);
    // Sound 1 lasts 3 s.
    t.w.advance(Duration::from_secs(1));
    assert_eq!(t.play(None), Status::SUCCESS);
    assert!(t.played().is_empty());
    t.w.advance(Duration::from_secs(2));
    assert_eq!(t.play(None), Status::SUCCESS);
    assert_eq!(t.played(), vec![1]);
    assert_eq!(t.started(), vec![started(4), started(1), started(1)]);
}

// The selection and Enabled are kept across a restart.
// req: APP-11.8.5.2-001, APP-11.8.5.3-001
#[test]
fn settings_survive_a_restart() {
    let mut t = setup(Device::new().with_chime(Config::new(sounds())));
    assert_eq!(t.wr(attr::SELECTED_CHIME, u(4)), Status::SUCCESS);
    assert_eq!(t.wr(attr::ENABLED, Value::Bool(false)), Status::SUCCESS);
    let mut w = t.w.restart();
    let (_, clusters) = w
        .node
        .device(Device::new().with_chime(Config::new(sounds())))
        .unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0x0146, 2)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"chime", e, now).unwrap();
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = support::drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).expect("case");
    assert_eq!(
        w.read_at(a, c, n, chime::ID, attr::SELECTED_CHIME),
        Ok(u(4))
    );
    assert_eq!(
        w.read_at(a, c, n, chime::ID, attr::ENABLED),
        Ok(Value::Bool(false))
    );
}

// An activity for a cluster the endpoint lacks is refused.
// req: APP-11.8.6.1.2-001
#[test]
fn activity_without_its_cluster() {
    let mut t = setup(Device::new().with_chime(Config::new(sounds())));
    let now = t.w.now;
    assert!(matches!(
        t.w.node
            .camera_activity(b"chime", Activity::Standby(true), now),
        Err(ExposeError::InvalidValue)
    ));
}
