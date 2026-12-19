//! The provisional FingerCredentials and FaceCredentials features of the
//! Door Lock cluster (App 5.2.4.3, 5.2.4.6): biometric credentials the
//! lock enrols itself, kept for their users and told in events.

#![cfg(feature = "provisional")]

mod support;

use support::NODE;
use support::wire::*;
use weft_im::engine::model::Endpoint;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::Device;
use weft_node::app::door_lock::{
    self as dl, Activity, Config, cmd, credential, data_operation, data_type, event, feature,
    lock_state, operation, rule, source, user_status, user_type,
};
use weft_node::app::identify::{self as idf, IdentifyType};
use weft_node::runtime::{Config as NodeConfig, MemoryStore};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const DOOR_LOCK: u32 = 0x000A;
const KEY: &[u8] = b"lock";

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

/// A Door Lock device as its device type wants it: with Identify, and
/// the ACL extension.
fn setup(cfg: Config) -> T {
    let mut nc = NodeConfig::new("eth0");
    nc.acl_extension = true;
    let mut w = World::configured(
        CommissioningFlow::Standard,
        nc,
        MemoryStore::default(),
        std::time::Instant::now(),
    );
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let d = Device::new()
        .with_identify(idf::Config {
            identify_type: IdentifyType::AudibleBeep,
            trigger_effect: false,
        })
        .with_door_lock(cfg);
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(DOOR_LOCK, 4)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(KEY, e, now).unwrap();
    w.node.take_effects();
    T { w, a, c, n }
}

/// A lock with users and only biometric credentials: three slots of each
/// finger type, two faces.
fn biometric() -> Config {
    let mut c = Config::new(dl::lock_type::DEAD_BOLT);
    c.fingers = Some(3);
    c.faces = Some(2);
    c.users = Some(dl::Users::new(4, 3));
    c.lock_state = Some(lock_state::LOCKED);
    c
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

fn st(f: Vec<(u8, Value)>) -> Value {
    Value::Structure(
        f.into_iter()
            .map(|(t, v)| Element::new(Tag::Context(t), v))
            .collect(),
    )
}

impl T {
    fn rd(&mut self, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, dl::ID, at)
    }

    fn act(&mut self, activity: Activity) -> bool {
        let now = self.w.now;
        let r = self.w.node.door_lock_activity(KEY, activity, now);
        self.w.pump();
        r.is_ok()
    }

    fn enrol(&mut self, kind: u8, index: u16, data: &[u8]) -> bool {
        self.act(Activity::CredentialProgrammed {
            source: source::KEYPAD,
            kind,
            index,
            user: Some(1),
            data: data.to_vec(),
        })
    }

    fn status(&mut self, kind: u8, index: u64) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        let f = st(vec![(0, st(vec![(0, u(kind.into())), (1, u(index))]))]);
        let r = self
            .w
            .invoke_at(
                a,
                c,
                n,
                dl::ID,
                cmd::GET_CREDENTIAL_STATUS,
                f,
                Some(cmd::GET_CREDENTIAL_STATUS_RESPONSE),
            )
            .expect("response");
        support::response(&r)
            .expect("GetCredentialStatusResponse")
            .1
    }

    fn events(&self, id: u32) -> Vec<Value> {
        self.w
            .node
            .engine
            .events
            .records()
            .filter(|r| r.cluster == dl::ID && r.event == id)
            .map(|r| r.data.clone())
            .collect()
    }
}

// Both features show in the FeatureMap, and with them the User feature
// stands without PIN or RFID; without them neither bit is set.
// req: APP-5.2.4-001
#[test]
fn features() {
    let mut t = setup(biometric());
    let m = u64::from(feature::FGP | feature::FACE | feature::USR);
    assert!(matches!(t.rd(FEATURE_MAP), Ok(Value::Unsigned(f))
        if f & m == m && f & u64::from(feature::PIN | feature::RID) == 0));
    let mut c = Config::new(dl::lock_type::DEAD_BOLT);
    c.pin = Some(dl::Pin::new(5));
    c.users = Some(dl::Users::new(4, 2));
    let mut t = setup(c);
    assert!(matches!(t.rd(FEATURE_MAP), Ok(Value::Unsigned(f))
        if f & u64::from(feature::FGP | feature::FACE) == 0));
    // No slots is no feature at all.
    let mut c = biometric();
    c.faces = Some(0);
    let w = World::new(CommissioningFlow::Standard);
    assert!(w.node.device(Device::new().with_door_lock(c)).is_err());
}

// Biometric credentials are enrolled at the lock for a user, within the
// slots of their type, each told by a LockUserChange event with its
// LockDataType; GetCredentialStatus finds them. A client cannot create
// one with SetCredential: the cluster defines no data for it.
// req: APP-5.2.6.4.6-008, APP-5.2.10.10.5-150, APP-5.2.11.1.1-039, APP-5.2.11.1.1-051
#[test]
fn enrolled_at_the_lock() {
    let mut t = setup(biometric());
    assert!(t.act(Activity::UserProgrammed {
        source: source::KEYPAD,
        index: 1,
        name: "Ann".into(),
        unique_id: None,
        status: user_status::OCCUPIED_ENABLED,
        kind: user_type::UNRESTRICTED,
        rule: rule::SINGLE,
    }));
    assert!(t.enrol(credential::FINGERPRINT, 1, b"left thumb"));
    assert!(t.enrol(credential::FINGER_VEIN, 3, b"vein 1"));
    assert!(t.enrol(credential::FACE, 2, b"face 1"));
    // Past the slots, or with no reference at all.
    assert!(!t.enrol(credential::FACE, 3, b"face 2"));
    assert!(!t.enrol(credential::FINGERPRINT, 2, b""));
    let changes: Vec<(Value, Value)> = t
        .events(event::LOCK_USER_CHANGE)
        .iter()
        .map(|e| {
            (
                support::field(e, 0).cloned().unwrap(),
                support::field(e, 6).cloned().unwrap(),
            )
        })
        .collect();
    for (dt, index) in [
        (data_type::FINGERPRINT, 1),
        (data_type::FINGER_VEIN, 3),
        (data_type::FACE, 2),
    ] {
        assert!(changes.contains(&(u(dt.into()), u(index))), "{dt}");
    }
    let s = t.status(credential::FINGERPRINT, 1);
    assert_eq!(support::field(&s, 0), Some(&Value::Bool(true)));
    assert_eq!(support::field(&s, 1), Some(&u(1)));
    let s = t.status(credential::FACE, 1);
    assert_eq!(support::field(&s, 0), Some(&Value::Bool(false)));
    // SetCredential for a fingerprint: INVALID_COMMAND.
    let (a, c, n) = (t.a, t.c, t.n);
    let f = st(vec![
        (0, u(data_operation::ADD.into())),
        (
            1,
            st(vec![(0, u(credential::FINGERPRINT.into())), (1, u(2))]),
        ),
        (2, Value::Bytes(b"right thumb".to_vec())),
        (3, u(1)),
        (4, Value::Null),
        (5, Value::Null),
    ]);
    let r =
        t.w.invoke_timed_at(
            a,
            c,
            n,
            dl::ID,
            cmd::SET_CREDENTIAL,
            f,
            Some(cmd::SET_CREDENTIAL_RESPONSE),
        )
        .expect("response");
    let r = support::response(&r).expect("SetCredentialResponse").1;
    assert_eq!(
        support::field(&r, 0),
        Some(&u(Status::INVALID_COMMAND.0.into()))
    );
    let s = t.status(credential::FINGERPRINT, 2);
    assert_eq!(support::field(&s, 0), Some(&Value::Bool(false)));
}

// A lock operated by a biometric credential tells the source and the
// credential in its LockOperation event.
// req: APP-5.2.6.4.6-060, APP-5.2.6.4.6-061
#[test]
fn operated_by_a_face() {
    let mut t = setup(biometric());
    assert!(t.act(Activity::UserProgrammed {
        source: source::KEYPAD,
        index: 1,
        name: "Ann".into(),
        unique_id: None,
        status: user_status::OCCUPIED_ENABLED,
        kind: user_type::UNRESTRICTED,
        rule: rule::SINGLE,
    }));
    assert!(t.enrol(credential::FACE, 1, b"face 1"));
    assert!(t.act(Activity::Operated {
        operation: operation::UNLOCK,
        source: source::BIOMETRIC,
        user: Some(1),
        credentials: vec![(credential::FACE, 1)],
    }));
    let op = t
        .events(event::LOCK_OPERATION)
        .pop()
        .expect("LockOperation");
    assert_eq!(support::field(&op, 1), Some(&u(source::BIOMETRIC.into())));
    assert_eq!(support::field(&op, 2), Some(&u(1)));
    let creds = st(vec![(0, u(credential::FACE.into())), (1, u(1))]);
    assert_eq!(
        support::field(&op, 5),
        Some(&Value::Array(vec![Element::anonymous(creds)]))
    );
}
