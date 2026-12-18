//! Scenes Management (App 1.4) on a light, end to end, with the Groups
//! cluster beside it (App 1.3).

mod support;

use std::time::Duration;

use support::wire::*;
use support::*;
use weft_im::engine::model::Endpoint;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::identify::{self as idf, IdentifyType};
use weft_node::app::level as lvl;
use weft_node::app::on_off::{self as oo, feature as oof};
use weft_node::app::scenes::{self as sc, cmd};
use weft_node::app::{Device, DeviceError};
use weft_node::clusters::administrator_commissioning as adc;
use weft_node::clusters::group_key_management as gkm;
use weft_node::clusters::groups as gr;
use weft_node::clusters::operational_credentials as oc;
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ACCEPTED_COMMAND_LIST: u32 = 0xFFF9;

fn light(config: sc::Config) -> Device {
    Device::new()
        .with_identify(idf::Config {
            identify_type: IdentifyType::LightOutput,
            trigger_effect: true,
        })
        .with_on_off(oo::Config {
            features: oof::LT,
            on: true,
        })
        .with_level(lvl::Config::light())
        .with_groups(true)
        .with_scenes(config)
}

fn expose(w: &mut World, key: &[u8], d: Device) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(0x0101, 4)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(key, e, now).unwrap()
}

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
    keyed: bool,
}

fn setup_with(config: sc::Config) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let n = expose(&mut w, b"lamp", light(config));
    T {
        w,
        a,
        c,
        n,
        keyed: false,
    }
}

fn setup() -> T {
    setup_with(sc::Config::default())
}

fn list(items: impl IntoIterator<Item = Value>) -> Value {
    Value::Array(items.into_iter().map(Element::anonymous).collect())
}

fn items(v: &Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a.iter().map(|e| e.value.clone()).collect(),
        v => panic!("list: {v:?}"),
    }
}

fn num(v: Option<&Value>) -> u64 {
    match v {
        Some(Value::Unsigned(n)) => *n,
        v => panic!("unsigned: {v:?}"),
    }
}

/// An AttributeValuePairStruct.
fn pair(attr: u32, tag: u8, v: Value) -> Value {
    fields(&[(0, u(attr.into())), (tag, v)])
}

/// An ExtensionFieldSetStruct.
fn set(cluster: u32, pairs: Vec<Value>) -> Value {
    fields(&[(0, u(cluster.into())), (1, list(pairs))])
}

fn lamp_sets(on: bool, level: u64) -> Value {
    list([
        set(oo::ID, vec![pair(0, 1, u(on.into()))]),
        set(lvl::ID, vec![pair(0, 1, u(level))]),
    ])
}

impl T {
    fn invoke(
        &mut self,
        id: u32,
        f: Value,
        response: Option<u32>,
    ) -> Result<(u32, Value), StatusIB> {
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self
            .w
            .invoke_at(a, c, n, sc::ID, id, f, response)
            .expect("a response");
        response_of(&r)
    }

    /// A command answered by its response: its Status and fields.
    fn ask(&mut self, id: u32, f: Value) -> (Status, Value) {
        let (rid, v) = self.invoke(id, f, Some(id)).expect("a response command");
        assert_eq!(rid, id);
        (Status(num(field(&v, 0)) as u8), v)
    }

    fn add(&mut self, group: u16, scene: u8, ms: u64, name: &str, sets: Value) -> Status {
        let f = fields(&[
            (0, u(group.into())),
            (1, u(scene.into())),
            (2, u(ms)),
            (3, Value::Utf8(name.into())),
            (4, sets),
        ]);
        let (s, v) = self.ask(cmd::ADD_SCENE, f);
        assert_eq!(num(field(&v, 1)), u64::from(group));
        assert_eq!(num(field(&v, 2)), u64::from(scene));
        s
    }

    fn ids(&mut self, id: u32, group: u16, scene: u8) -> (Status, Value) {
        self.ask(id, fields(&[(0, u(group.into())), (1, u(scene.into()))]))
    }

    fn recall(&mut self, group: u16, scene: u8, ms: Option<Value>) -> Status {
        let mut f = vec![(0, u(group.into())), (1, u(scene.into()))];
        if let Some(t) = ms {
            f.push((2, t));
        }
        match self.invoke(cmd::RECALL_SCENE, fields(&f), None) {
            Ok(_) => Status::SUCCESS,
            Err(s) => s.status,
        }
    }

    fn membership(&mut self, group: u16) -> (Status, Value) {
        self.ask(cmd::GET_SCENE_MEMBERSHIP, fields(&[(0, u(group.into()))]))
    }

    /// A key set and a key map for groups 1 to 3 on this fabric, so that
    /// they can be added (App 1.3.7.1.1).
    fn keys(&mut self) {
        let (a, c) = (self.a, self.c);
        let mut epoch = vec![(0, u(0x42)), (1, u(0)), (2, b(&[7; 16])), (3, u(10))];
        for t in 4..=7 {
            epoch.push((t, Value::Null));
        }
        let r = self
            .w
            .invoke(
                a,
                c,
                gkm::ID,
                gkm::cmd::KEY_SET_WRITE,
                fields(&[(0, fields(&epoch))]),
                None,
            )
            .unwrap();
        assert_eq!(status(&r), StatusIB::SUCCESS);
        let map = list((1..=3u64).map(|g| fields(&[(1, u(g)), (2, u(0x42))])));
        let st = self
            .w
            .write(
                a,
                c,
                AttributePath::new(0, gkm::ID, gkm::attr::GROUP_KEY_MAP),
                map,
            )
            .unwrap();
        assert!(st.iter().all(|s| *s == Status::SUCCESS), "{st:?}");
    }

    fn add_group(&mut self, group: u16) {
        if !self.keyed {
            self.keys();
            self.keyed = true;
        }
        let (a, c, n) = (self.a, self.c, self.n);
        let f = fields(&[(0, u(group.into())), (1, Value::Utf8("g".into()))]);
        let r = self
            .w
            .invoke_at(
                a,
                c,
                n,
                gr::ID,
                gr::cmd::ADD_GROUP,
                f,
                Some(gr::cmd::ADD_GROUP_RESPONSE),
            )
            .unwrap();
        assert_eq!(field(&response_of(&r).unwrap().1, 0), Some(&u(0)));
    }

    fn on_off(&mut self, id: u32) {
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self
            .w
            .invoke_at(a, c, n, oo::ID, id, fields(&[]), None)
            .unwrap();
        assert_eq!(status(&r), StatusIB::SUCCESS);
    }

    fn move_to(&mut self, level: u64) {
        let (a, c, n) = (self.a, self.c, self.n);
        let f = fields(&[(0, u(level)), (1, u(0)), (2, u(1)), (3, u(1))]);
        let r = self
            .w
            .invoke_at(a, c, n, lvl::ID, lvl::cmd::MOVE_TO_LEVEL, f, None)
            .unwrap();
        assert_eq!(status(&r), StatusIB::SUCCESS);
    }

    fn read(&mut self, cl: u32, at: u32) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, cl, at).expect("readable")
    }

    fn level(&mut self) -> u64 {
        num(Some(&self.read(lvl::ID, lvl::attr::CURRENT_LEVEL)))
    }

    fn on(&mut self) -> bool {
        self.read(oo::ID, oo::attr::ON_OFF) == Value::Bool(true)
    }

    /// This fabric's SceneInfoStruct: count, scene, group, valid,
    /// remaining.
    fn info(&mut self) -> (u64, u64, u64, bool, u64) {
        let v = self.read(sc::ID, sc::attr::FABRIC_SCENE_INFO);
        let all = items(&v);
        assert_eq!(all.len(), 1, "{v:?}");
        let i = &all[0];
        (
            num(field(i, 0)),
            num(field(i, 1)),
            num(field(i, 2)),
            field(i, 3) == Some(&Value::Bool(true)),
            num(field(i, 4)),
        )
    }
}

fn response_of(r: &InvokeResponse) -> Result<(u32, Value), StatusIB> {
    response(r)
}

// The cluster, its table size, and no access without a fabric; it needs
// Groups beside it.
// req: APP-1.4.1-001, APP-1.4.4-001, APP-1.4.5-001, APP-1.4.6-002, APP-1.4.8.1-001, APP-1.4.8.1-002, APP-1.4.8.2-001, APP-1.4.8.2-002
#[test]
fn scenes_need_groups_and_a_fabric() {
    let mut t = setup();
    assert_eq!(t.read(sc::ID, CLUSTER_REVISION), u(1));
    assert_eq!(t.read(sc::ID, FEATURE_MAP), u(1));
    assert_eq!(t.read(sc::ID, sc::attr::SCENE_TABLE_SIZE), u(16));
    assert_eq!(t.info(), (0, 0xFF, 0, false, 7));
    // Without Groups, or with fewer than 16 entries: no endpoint.
    let no_groups = Device::new()
        .with_on_off(oo::Config::default())
        .with_scenes(sc::Config::default());
    assert!(matches!(
        t.w.node.device(no_groups),
        Err(DeviceError::Setting(sc::ID))
    ));
    let small = light(sc::Config {
        table_size: 15,
        ..Default::default()
    });
    assert!(matches!(
        t.w.node.device(small),
        Err(DeviceError::Setting(sc::ID))
    ));
    // Over PASE before AddNOC there is no accessing fabric.
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let n = expose(&mut w, b"lamp", light(sc::Config::default()));
    let p = w.pase(a, PASSCODE).unwrap();
    assert_eq!(
        w.read_at(a, p, n, sc::ID, sc::attr::SCENE_TABLE_SIZE),
        Err(Status::UNSUPPORTED_ACCESS)
    );
    assert_eq!(
        w.read_at(a, p, n, sc::ID, sc::attr::FABRIC_SCENE_INFO),
        Err(Status::UNSUPPORTED_ACCESS)
    );
    let r = w
        .invoke_at(
            a,
            p,
            n,
            sc::ID,
            cmd::GET_SCENE_MEMBERSHIP,
            fields(&[(0, u(0))]),
            None,
        )
        .unwrap();
    assert_eq!(status(&r).status, Status::UNSUPPORTED_ACCESS);
}

// AddScene, ViewScene, RemoveScene and RemoveAllScenes, and what makes an
// extension field set invalid.
// req: APP-1.4.7.2.5-002, APP-1.4.7.2.5-003, APP-1.4.7.2.5-004, APP-1.4.7.2.5-005, APP-1.4.7.2.5-006, APP-1.4.7.2.5-007, APP-1.4.7.2.5-009, APP-1.4.7.2.5-015, APP-1.4.7.2.5-016, APP-1.4.7.2.5-022, APP-1.4.7.2.5-023, APP-1.4.7.2.5-024, APP-1.4.7.2.5-025, APP-1.4.7.2.5-027, APP-1.4.7.2.5-029, APP-1.4.9.2.1-001, APP-1.4.9.2.2-001, APP-1.4.9.2.3-001, APP-1.4.9.2.4-001, APP-1.4.9.2.5-001, APP-1.4.9.2.6-001, APP-1.4.9.2.6-002, APP-1.4.9.2.6-003, APP-1.4.9.2.6-004, APP-1.4.9.2.6-005, APP-1.4.9.2.6-007, APP-1.4.9.2.6-008, APP-1.4.9.2.6-009, APP-1.4.9.2.6-010, APP-1.4.9.2.6-011, APP-1.4.9.2.6-012, APP-1.4.9.2.6-013, APP-1.4.9.2.6-014, APP-1.4.9.2.6-015, APP-1.4.9.2.6-016, APP-1.4.9.2.6-017, APP-1.4.9.2.6-018, APP-1.4.9.2.6-019, APP-1.4.9.2.6-020, APP-1.4.9.2.6-021, APP-1.4.9.2.6-022, APP-1.4.9.2.6-023, APP-1.4.9.2.6-024, APP-1.4.9.2.6-025, APP-1.4.9.2.6-026, APP-1.4.9.2.6-027, APP-1.4.9.2.6-028, APP-1.4.9.2.6-029, APP-1.4.9.2.6-030, APP-1.4.9.2.6-031, APP-1.4.9.2.6-032, APP-1.4.9.2.6-033, APP-1.4.9.2.6-034, APP-1.4.9.2.6-035, APP-1.4.9.2.6-036, APP-1.4.9.2.6-037, APP-1.4.9.2.6-038, APP-1.4.9.2.6-039, APP-1.4.9.2.6-040, APP-1.4.9.2.6-041, APP-1.4.9.2.6-042, APP-1.4.9.2.6-043, APP-1.4.9.2.6-044, APP-1.6.6.1-002
#[test]
fn add_view_and_remove_scenes() {
    let mut t = setup();
    // Group 1 is not on the endpoint yet.
    assert_eq!(
        t.add(1, 1, 500, "dusk", lamp_sets(true, 100)),
        Status::INVALID_COMMAND
    );
    t.add_group(1);
    assert_eq!(
        t.add(1, 1, 500, "dusk", lamp_sets(true, 100)),
        Status::SUCCESS
    );
    let (s, v) = t.ids(cmd::VIEW_SCENE, 1, 1);
    assert_eq!(s, Status::SUCCESS);
    assert_eq!(num(field(&v, 3)), 500);
    assert_eq!(field(&v, 4), Some(&Value::Utf8("dusk".into())));
    let sets = items(field(&v, 5).unwrap());
    assert_eq!(sets.len(), 2);
    // A view of a scene not there; a group not on the endpoint.
    assert_eq!(t.ids(cmd::VIEW_SCENE, 1, 2).0, Status::NOT_FOUND);
    let (s, v) = t.ids(cmd::VIEW_SCENE, 2, 1);
    assert_eq!((s, field(&v, 3)), (Status::INVALID_COMMAND, None));
    // The same identifiers replace the scene; the last set of a cluster
    // and the last value of an attribute count; clusters not here and
    // CurrentFrequency (not supported, kept but ignored) are taken.
    let sets = list([
        set(lvl::ID, vec![pair(0, 1, u(10))]),
        set(0x0300, vec![pair(3, 3, u(1))]),
        set(
            lvl::ID,
            vec![pair(0, 1, u(20)), pair(0, 1, u(30)), pair(4, 3, u(50))],
        ),
    ]);
    assert_eq!(t.add(1, 1, 0, "", sets), Status::SUCCESS);
    let (_, v) = t.ids(cmd::VIEW_SCENE, 1, 1);
    let sets = items(field(&v, 5).unwrap());
    assert_eq!(sets.len(), 1);
    assert_eq!(num(field(&sets[0], 0)), u64::from(lvl::ID));
    let pairs = items(field(&sets[0], 1).unwrap());
    assert_eq!(pairs, vec![pair(0, 1, u(30)), pair(4, 3, u(50))]);
    // Invalid: the wrong field for the type, two fields, an attribute
    // without the S quality.
    for bad in [
        set(lvl::ID, vec![pair(0, 3, u(30))]),
        set(lvl::ID, vec![fields(&[(0, u(0)), (1, u(3)), (3, u(3))])]),
        set(oo::ID, vec![pair(oo::attr::ON_TIME, 3, u(3))]),
        set(oo::ID, vec![pair(oo::attr::ON_OFF, 2, Value::Signed(1))]),
    ] {
        assert_eq!(t.add(1, 2, 0, "", list([bad])), Status::INVALID_COMMAND);
    }
    assert_eq!(t.ids(cmd::VIEW_SCENE, 1, 2).0, Status::NOT_FOUND);
    // RemoveScene.
    assert_eq!(t.ids(cmd::REMOVE_SCENE, 1, 1).0, Status::SUCCESS);
    assert_eq!(t.ids(cmd::REMOVE_SCENE, 1, 1).0, Status::NOT_FOUND);
    assert_eq!(t.ids(cmd::REMOVE_SCENE, 2, 1).0, Status::INVALID_COMMAND);
    // RemoveAllScenes takes one group's.
    t.add_group(2);
    for (g, s) in [(1, 1), (1, 2), (2, 1)] {
        assert_eq!(t.add(g, s, 0, "", list([])), Status::SUCCESS);
    }
    let (s, v) = t.ask(cmd::REMOVE_ALL_SCENES, fields(&[(0, u(1))]));
    assert_eq!((s, num(field(&v, 1))), (Status::SUCCESS, 1));
    assert_eq!(t.info().0, 1);
    let (s, _) = t.ask(cmd::REMOVE_ALL_SCENES, fields(&[(0, u(3))]));
    assert_eq!(s, Status::INVALID_COMMAND);
}

// Without SceneNames, names are dropped and views give empty ones.
// req: APP-1.4.7.2.5-028
#[test]
fn names_need_the_feature() {
    let mut t = setup_with(sc::Config {
        names: false,
        ..Default::default()
    });
    assert_eq!(t.read(sc::ID, FEATURE_MAP), u(0));
    assert_eq!(t.add(0, 1, 0, "evening", list([])), Status::SUCCESS);
    let (_, v) = t.ids(cmd::VIEW_SCENE, 0, 1);
    assert_eq!(field(&v, 4), Some(&Value::Utf8(String::new())));
}

// StoreScene takes the current state; RecallScene sets it, over the
// scene's transition or the command's; FabricSceneInfo follows.
// req: APP-1.4.7.2.1-001, APP-1.4.7.2.2-001, APP-1.4.7.2.2-002, APP-1.4.7.2.3-001, APP-1.4.7.2.4-001, APP-1.4.7.2.4-002, APP-1.4.7.2.4-003, APP-1.4.7.2.4-004, APP-1.4.7.2.5-001, APP-1.4.9.2.6-045, APP-1.4.9.2.6-046, APP-1.4.9.2.6-047, APP-1.4.9.2.6-048, APP-1.4.9.2.6-049, APP-1.4.9.2.6-051, APP-1.4.9.2.6-052, APP-1.4.9.2.6-053, APP-1.4.9.2.6-054, APP-1.4.9.2.6-055, APP-1.4.9.2.6-056, APP-1.4.9.2.6-057, APP-1.4.9.2.6-058, APP-1.4.9.2.6-059, APP-1.4.9.2.6-060, APP-1.4.9.2.6-061, APP-1.4.9.2.6-062, APP-1.4.9.2.6-063, APP-1.4.9.2.6-064, APP-1.4.9.2.6-065, APP-1.4.9.2.6-066, APP-1.4.9.2.6-067, APP-1.4.9.2.6-068, APP-1.4.9.2.6-069, APP-1.4.9.2.6-070, APP-1.4.9.2.6-071, APP-1.4.9.2.6-072, APP-1.5.6.1-001, APP-1.4.7.2.5-026, APP-1.6.6.1-001, APP-1.6.6.1-002
#[test]
fn store_and_recall() {
    let mut t = setup();
    t.add_group(1);
    assert_eq!(t.info(), (0, 0xFF, 0, false, 7));
    t.move_to(60);
    assert_eq!(t.ids(cmd::STORE_SCENE, 1, 5).0, Status::SUCCESS);
    assert_eq!(t.info(), (1, 5, 1, true, 6));
    let (_, v) = t.ids(cmd::VIEW_SCENE, 1, 5);
    assert_eq!(num(field(&v, 3)), 0);
    assert_eq!(field(&v, 4), Some(&Value::Utf8(String::new())));
    // OnOff, CurrentLevel and the unsupported CurrentFrequency.
    let stored = items(field(&v, 5).unwrap());
    assert_eq!(
        stored,
        vec![
            set(oo::ID, vec![pair(0, 1, u(1))]),
            set(lvl::ID, vec![pair(0, 1, u(60)), pair(4, 3, u(0))]),
        ]
    );
    // A change to an S attribute: no longer valid.
    t.move_to(200);
    assert_eq!(t.info(), (1, 5, 1, false, 6));
    assert_eq!(t.recall(1, 5, None), Status::SUCCESS);
    assert_eq!(t.level(), 60);
    assert_eq!(t.info(), (1, 5, 1, true, 6));
    // StoreScene into an existing scene keeps its name and transition.
    assert_eq!(
        t.add(1, 6, 2000, "slow", lamp_sets(false, 150)),
        Status::SUCCESS
    );
    t.move_to(100);
    assert_eq!(t.ids(cmd::STORE_SCENE, 1, 6).0, Status::SUCCESS);
    let (_, v) = t.ids(cmd::VIEW_SCENE, 1, 6);
    assert_eq!(num(field(&v, 3)), 2000);
    assert_eq!(field(&v, 4), Some(&Value::Utf8("slow".into())));
    // Recall over the scene's transition.
    assert_eq!(t.add(1, 7, 2000, "", lamp_sets(true, 200)), Status::SUCCESS);
    assert_eq!(t.recall(1, 7, None), Status::SUCCESS);
    t.w.advance(Duration::from_millis(1000));
    assert_eq!(t.level(), 150);
    t.w.advance(Duration::from_millis(1000));
    assert_eq!(t.level(), 200);
    // The command's TransitionTime wins; null means the scene's.
    assert_eq!(t.recall(1, 5, Some(u(0))), Status::SUCCESS);
    assert_eq!(t.level(), 60);
    assert_eq!(t.recall(1, 7, Some(Value::Null)), Status::SUCCESS);
    t.w.advance(Duration::from_millis(1000));
    assert_eq!(t.level(), 130);
    // A scene that turns off; one with no field sets changes nothing.
    assert_eq!(t.add(1, 8, 0, "", lamp_sets(false, 30)), Status::SUCCESS);
    assert_eq!(t.recall(1, 8, None), Status::SUCCESS);
    assert!(!t.on());
    assert_eq!(t.level(), 30);
    assert_eq!(
        t.add(1, 9, 0, "", list([set(oo::ID, vec![])])),
        Status::SUCCESS
    );
    assert_eq!(t.recall(1, 9, None), Status::SUCCESS);
    assert!(!t.on());
    assert_eq!(t.level(), 30);
    // Not there; group not on the endpoint.
    assert_eq!(t.recall(1, 100, None), Status::NOT_FOUND);
    assert_eq!(t.recall(4, 5, None), Status::INVALID_COMMAND);
    assert_eq!(t.ids(cmd::STORE_SCENE, 4, 5).0, Status::INVALID_COMMAND);
}

// Values outside an attribute's type or range: null where it is
// nullable, the closest valid value where not; a null level is skipped.
// req: APP-1.4.7.2.5-017, APP-1.4.7.2.5-018, APP-1.4.7.2.5-019, APP-1.4.7.2.5-020, APP-1.4.7.2.5-021, APP-1.6.6.1-003
#[test]
fn scene_values_are_brought_into_range() {
    let mut t = setup();
    t.move_to(90);
    // OnOff 5 is FALSE; CurrentLevel 0xFF is null, so the level stays.
    assert_eq!(t.add(0, 1, 0, "", lamp_sets_raw(5, 0xFF)), Status::SUCCESS);
    assert_eq!(t.recall(0, 1, None), Status::SUCCESS);
    assert!(!t.on());
    assert_eq!(t.level(), 90);
    // OnOff 1 is TRUE; CurrentLevel 0 is clipped to MinLevel.
    assert_eq!(t.add(0, 2, 0, "", lamp_sets_raw(1, 0)), Status::SUCCESS);
    assert_eq!(t.recall(0, 2, None), Status::SUCCESS);
    assert!(t.on());
    assert_eq!(t.level(), 1);
}

fn lamp_sets_raw(on: u64, level: u64) -> Value {
    list([
        set(oo::ID, vec![pair(0, 1, u(on))]),
        set(lvl::ID, vec![pair(0, 1, u(level))]),
    ])
}

// The table capacity per fabric and RESOURCE_EXHAUSTED; GetSceneMembership.
// req: APP-1.4.6-005, APP-1.4.6-006, APP-1.4.7.2.5-001, APP-1.4.9.2.6-006, APP-1.4.9.2.6-050, APP-1.4.9.2.6-073, APP-1.4.9.2.6-074, APP-1.4.9.2.6-075, APP-1.4.9.2.6-076, APP-1.4.9.2.6-077, APP-1.4.9.2.6-078, APP-1.4.9.2.6-079, APP-1.4.9.2.6-080, APP-1.4.9.2.6-081
#[test]
fn capacity_and_membership() {
    let mut t = setup();
    t.add_group(1);
    for s in 1..=7 {
        assert_eq!(t.add(1, s, 0, "", list([])), Status::SUCCESS);
    }
    assert_eq!(t.add(1, 8, 0, "", list([])), Status::RESOURCE_EXHAUSTED);
    assert_eq!(t.ids(cmd::STORE_SCENE, 1, 8).0, Status::RESOURCE_EXHAUSTED);
    // Replacing one is not adding one.
    assert_eq!(t.add(1, 7, 0, "", list([])), Status::SUCCESS);
    assert_eq!(t.info(), (7, 0xFF, 0, false, 0));
    let (s, v) = t.membership(1);
    assert_eq!(s, Status::SUCCESS);
    assert_eq!(num(field(&v, 1)), 0);
    assert_eq!(num(field(&v, 2)), 1);
    let list: Vec<u64> = items(field(&v, 3).unwrap())
        .iter()
        .map(|x| num(Some(x)))
        .collect();
    assert_eq!(list, vec![1, 2, 3, 4, 5, 6, 7]);
    let (s, v) = t.membership(0);
    assert_eq!(s, Status::SUCCESS);
    assert_eq!(field(&v, 3), Some(&Value::Array(vec![])));
    let (s, v) = t.membership(9);
    assert_eq!(s, Status::INVALID_COMMAND);
    assert_eq!(field(&v, 3), None);
    assert_eq!(num(field(&v, 2)), 9);
}

// CopyScene, one or all of a group's, keeping what was copied before the
// table ran out.
// req: APP-1.4.9.2.6-082, APP-1.4.9.2.6-083, APP-1.4.9.2.6-084, APP-1.4.9.2.6-085, APP-1.4.9.2.6-086, APP-1.4.9.2.6-087, APP-1.4.9.2.6-088, APP-1.4.9.2.6-089, APP-1.4.9.2.6-090, APP-1.4.9.2.6-091, APP-1.4.9.2.6-092, APP-1.4.9.2.6-093, APP-1.4.9.2.6-094, APP-1.4.9.2.6-095, APP-1.4.9.2.6-096, APP-1.4.9.2.6-097, APP-1.4.9.2.6-098, APP-1.4.9.2.6-099, APP-1.4.9.2.6-100, APP-1.4.9.2.6-101
#[test]
fn copy_scenes() {
    let mut t = setup();
    let accepted = items(&t.read(sc::ID, ACCEPTED_COMMAND_LIST));
    assert!(accepted.contains(&u(cmd::COPY_SCENE.into())));
    t.add_group(1);
    t.add_group(2);
    assert_eq!(t.add(1, 1, 100, "a", lamp_sets(true, 10)), Status::SUCCESS);
    assert_eq!(t.add(1, 2, 200, "b", lamp_sets(true, 20)), Status::SUCCESS);
    let copy = |t: &mut T, all: bool, fg: u64, fs: u64, tg: u64, ts: u64| {
        let f = fields(&[
            (0, u(all.into())),
            (1, u(fg)),
            (2, u(fs)),
            (3, u(tg)),
            (4, u(ts)),
        ]);
        let (s, v) = t.ask(cmd::COPY_SCENE, f);
        assert_eq!((num(field(&v, 1)), num(field(&v, 2))), (fg, fs));
        s
    };
    assert_eq!(copy(&mut t, false, 1, 1, 2, 9), Status::SUCCESS);
    let (_, v) = t.ids(cmd::VIEW_SCENE, 2, 9);
    assert_eq!(field(&v, 4), Some(&Value::Utf8("a".into())));
    assert_eq!(copy(&mut t, false, 1, 3, 2, 9), Status::NOT_FOUND);
    assert_eq!(copy(&mut t, false, 1, 1, 3, 9), Status::INVALID_COMMAND);
    // All of group 1 into group 2, the scene IDs kept; the scene fields
    // are ignored.
    assert_eq!(copy(&mut t, true, 1, 99, 2, 98), Status::SUCCESS);
    let (_, v) = t.membership(2);
    let ids: Vec<u64> = items(field(&v, 3).unwrap())
        .iter()
        .map(|x| num(Some(x)))
        .collect();
    assert_eq!(ids, vec![9, 1, 2]);
    // Six used of seven: copying group 1's three to group 0 fits one,
    // which stays.
    assert_eq!(t.add(1, 3, 0, "", list([])), Status::SUCCESS);
    assert_eq!(copy(&mut t, true, 1, 0, 0, 0), Status::RESOURCE_EXHAUSTED);
    assert_eq!(t.info().0, 7);
    let (_, v) = t.membership(0);
    assert_eq!(field(&v, 3), Some(&list([u(1)])));
    // Copying over an existing scene replaces it.
    assert_eq!(copy(&mut t, false, 1, 2, 2, 9), Status::SUCCESS);
    let (_, v) = t.ids(cmd::VIEW_SCENE, 2, 9);
    assert_eq!(field(&v, 4), Some(&Value::Utf8("b".into())));
}

// Each fabric has its own scenes under the same identifiers and its own
// current scene; a recall by one invalidates the other's; RemoveFabric
// takes a fabric's scenes.
// req: APP-1.4.6-001, APP-1.4.6-003, APP-1.4.6-004
#[test]
fn fabrics_keep_their_own_scenes() {
    let mut t = setup();
    assert_eq!(t.add(0, 1, 0, "one", lamp_sets(true, 50)), Status::SUCCESS);
    let (a, c) = (t.a, t.c);
    let r =
        t.w.invoke_timed(
            a,
            c,
            adc::ID,
            adc::cmd::OPEN_COMMISSIONING_WINDOW,
            ocw_fields(180, 34567890, 1234),
        )
        .unwrap();
    assert_eq!(status(&r), StatusIB::SUCCESS);
    let b2 = t.w.admin();
    let p = t.w.pase(b2, 34567890).unwrap();
    let root = OtherRoot::new(&mut t.w.drbg);
    let f2 = t.w.add_noc_other(b2, p, &root, NODE + 1);
    let one = (a, c);
    let two = (b2, p);
    let as_ = |t: &mut T, who: (usize, SessionHandle)| {
        t.a = who.0;
        t.c = who.1;
    };
    // Fabric 2: the same identifiers, its own scene.
    as_(&mut t, two);
    assert_eq!(t.info(), (0, 0xFF, 0, false, 7));
    assert_eq!(t.add(0, 1, 0, "two", lamp_sets(true, 150)), Status::SUCCESS);
    let (_, v) = t.ids(cmd::VIEW_SCENE, 0, 1);
    assert_eq!(field(&v, 4), Some(&Value::Utf8("two".into())));
    assert_eq!(t.recall(0, 1, None), Status::SUCCESS);
    assert_eq!(t.level(), 150);
    assert_eq!(t.info(), (1, 1, 0, true, 6));
    as_(&mut t, one);
    let (_, v) = t.ids(cmd::VIEW_SCENE, 0, 1);
    assert_eq!(field(&v, 4), Some(&Value::Utf8("one".into())));
    assert_eq!(t.recall(0, 1, None), Status::SUCCESS);
    assert_eq!(t.level(), 50);
    assert_eq!(t.info(), (1, 1, 0, true, 6));
    // Fabric 2's scene is no longer the state.
    as_(&mut t, two);
    assert_eq!(t.info(), (1, 1, 0, false, 6));
    // Unfiltered, each fabric has its entry.
    let all = |t: &mut T| {
        let (a, c, n) = (t.a, t.c, t.n);
        t.w.read_unfiltered_at(a, c, n, sc::ID, sc::attr::FABRIC_SCENE_INFO)
            .map(|v| items(&v).len())
            .unwrap()
    };
    as_(&mut t, one);
    assert_eq!(all(&mut t), 2);
    // RemoveFabric of fabric 2 takes its entry; its scenes go with it
    // (the unit tests of the table show that).
    let r =
        t.w.invoke(
            a,
            c,
            oc::ID,
            oc::cmd::REMOVE_FABRIC,
            fields(&[(0, u(f2.into()))]),
            Some(oc::cmd::NOC_RESPONSE),
        )
        .unwrap();
    assert_eq!(field(&response_of(&r).unwrap().1, 0), Some(&u(0)));
    assert_eq!(all(&mut t), 1);
}

// Removing a group from the endpoint takes its scenes; removing all
// groups keeps the scenes of group 0.
// req: APP-1.3.7.1.3-028, APP-1.3.7.1.3-031
#[test]
fn removing_groups_removes_their_scenes() {
    let mut t = setup();
    t.add_group(1);
    t.add_group(2);
    for (g, s) in [(0, 1), (1, 1), (1, 2), (2, 1)] {
        assert_eq!(t.add(g, s, 0, "", list([])), Status::SUCCESS);
    }
    let (a, c, n) = (t.a, t.c, t.n);
    let r =
        t.w.invoke_at(
            a,
            c,
            n,
            gr::ID,
            gr::cmd::REMOVE_GROUP,
            fields(&[(0, u(1))]),
            Some(gr::cmd::REMOVE_GROUP_RESPONSE),
        )
        .unwrap();
    assert_eq!(field(&response_of(&r).unwrap().1, 0), Some(&u(0)));
    assert_eq!(t.info().0, 2);
    let r =
        t.w.invoke_at(
            a,
            c,
            n,
            gr::ID,
            gr::cmd::REMOVE_ALL_GROUPS,
            fields(&[]),
            None,
        )
        .unwrap();
    assert_eq!(status(&r), StatusIB::SUCCESS);
    assert_eq!(t.info().0, 1);
    assert_eq!(t.ids(cmd::VIEW_SCENE, 0, 1).0, Status::SUCCESS);
}

// The table survives a restart.
// req: CORE-7.12.1-002
#[test]
fn scenes_survive_a_restart() {
    let mut t = setup();
    assert_eq!(
        t.add(0, 3, 700, "kept", lamp_sets(true, 70)),
        Status::SUCCESS
    );
    let mut w = t.w.restart();
    let n = expose(&mut w, b"lamp", light(sc::Config::default()));
    let a = w.admin();
    let mut d = drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).expect("CASE");
    let mut t = T {
        w,
        a,
        c,
        n,
        keyed: false,
    };
    let (s, v) = t.ids(cmd::VIEW_SCENE, 0, 3);
    assert_eq!(s, Status::SUCCESS);
    assert_eq!(num(field(&v, 3)), 700);
    assert_eq!(t.info().0, 1);
}

// The global scene of OffWithEffect is the scene with group and scene 0.
// req: APP-1.5.7.1.1-016, APP-1.4.9.2.6-081
#[test]
fn the_global_scene_is_in_the_table() {
    let mut t = setup();
    t.move_to(42);
    let (a, c, n) = (t.a, t.c, t.n);
    let f = fields(&[(0, u(0)), (1, u(0))]);
    let r =
        t.w.invoke_at(a, c, n, oo::ID, oo::cmd::OFF_WITH_EFFECT, f, None)
            .unwrap();
    assert_eq!(status(&r), StatusIB::SUCCESS);
    let (_, v) = t.membership(0);
    assert_eq!(field(&v, 3), Some(&list([u(0)])));
    t.move_to(200);
    t.on_off(oo::cmd::ON_WITH_RECALL_GLOBAL_SCENE);
    assert_eq!(t.level(), 42);
    assert!(t.on());
}
