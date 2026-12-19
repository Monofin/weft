//! The provisional RFIDCredential feature of the Door Lock cluster (App
//! 5.2.4.2).

#![cfg(feature = "provisional")]

mod support;

use support::NODE;
use support::wire::*;
use weft_im::engine::model::Endpoint;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::Device;
use weft_node::app::door_lock::{
    self as dl, Activity, Config, Rfid, attr, cmd, credential, data_operation, event, feature,
    lock_state, operating_mode, operation, source,
};
use weft_node::app::identify::{self as idf, IdentifyType};
use weft_node::runtime::{Config as NodeConfig, MemoryStore};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const ATTRIBUTE_LIST: u32 = 0xFFFB;
const DOOR_LOCK: u32 = 0x000A;
const KEY: &[u8] = b"lock";

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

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

/// An RFID lock with users: eight tags of 4 to 10 bytes.
fn rfid() -> Config {
    let mut c = Config::new(dl::lock_type::DEAD_BOLT);
    c.rfid = Some(Rfid {
        users: 8,
        min_length: 4,
        max_length: 10,
    });
    c.users = Some(dl::Users::new(4, 2));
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

fn listed(v: &Value, id: u32) -> bool {
    matches!(v, Value::Array(a) if a.iter().any(|e| e.value == u(id.into())))
}

impl T {
    fn rd(&mut self, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, dl::ID, at)
    }

    fn set_rfid(&mut self, index: u64, data: &[u8], user: Option<u64>) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        let f = st(vec![
            (0, u(data_operation::ADD.into())),
            (1, st(vec![(0, u(credential::RFID.into())), (1, u(index))])),
            (2, Value::Bytes(data.to_vec())),
            (3, user.map_or(Value::Null, u)),
            (4, Value::Null),
            (5, Value::Null),
        ]);
        let r = self
            .w
            .invoke_timed_at(
                a,
                c,
                n,
                dl::ID,
                cmd::SET_CREDENTIAL,
                f,
                Some(cmd::SET_CREDENTIAL_RESPONSE),
            )
            .expect("response");
        support::response(&r).expect("SetCredentialResponse").1
    }

    fn present(&mut self, tag: &[u8]) -> Value {
        let now = self.w.now;
        self.w
            .node
            .report_attribute(
                KEY,
                dl::ID,
                attr::LOCK_STATE,
                u(lock_state::LOCKED.into()),
                now,
            )
            .unwrap();
        let now = self.w.now;
        self.w
            .node
            .door_lock_activity(
                KEY,
                Activity::Presented {
                    operation: operation::UNLOCK,
                    source: source::RFID,
                    credentials: vec![(credential::RFID, tag.to_vec())],
                },
                now,
            )
            .unwrap();
        self.rd(attr::LOCK_STATE).unwrap()
    }
}

// The feature and its attributes: the number of RFID users, the code
// lengths, and the wrong code limit and lockout it shares with PINs.
// req: APP-5.2.9.10-001, APP-5.2.9.16-001, APP-5.2.9.16-002, APP-5.2.9.17-001, APP-5.2.9.17-002
#[test]
fn attributes() {
    let mut t = setup(rfid());
    let fm = t.rd(FEATURE_MAP).unwrap();
    assert!(matches!(fm, Value::Unsigned(m)
        if m & u64::from(feature::RID | feature::USR) == u64::from(feature::RID | feature::USR)
            && m & u64::from(feature::PIN) == 0));
    assert_eq!(t.rd(attr::NUMBER_OF_RFID_USERS_SUPPORTED), Ok(u(8)));
    assert_eq!(t.rd(attr::MIN_RFID_CODE_LENGTH), Ok(u(4)));
    assert_eq!(t.rd(attr::MAX_RFID_CODE_LENGTH), Ok(u(10)));
    assert!(t.rd(attr::WRONG_CODE_ENTRY_LIMIT).is_ok());
    assert!(t.rd(attr::USER_CODE_TEMPORARY_DISABLE_TIME).is_ok());
    assert!(t.rd(attr::NUMBER_OF_PIN_USERS_SUPPORTED).is_err());
    // Without RFID: none of them.
    let mut c = Config::new(dl::lock_type::DEAD_BOLT);
    c.pin = Some(dl::Pin::new(5));
    c.users = Some(dl::Users::new(4, 2));
    let mut t = setup(c);
    let al = t.rd(ATTRIBUTE_LIST).unwrap();
    for a in [
        attr::NUMBER_OF_RFID_USERS_SUPPORTED,
        attr::MIN_RFID_CODE_LENGTH,
        attr::MAX_RFID_CODE_LENGTH,
    ] {
        assert!(!listed(&al, a));
    }
    // Lengths out of order are refused.
    let mut c = rfid();
    c.rfid = Some(Rfid {
        users: 8,
        min_length: 11,
        max_length: 10,
    });
    let w = World::new(CommissioningFlow::Standard);
    assert!(w.node.device(Device::new().with_door_lock(c)).is_err());
}

// RFID credentials: ASCII within the code lengths, each with a user, a
// new one when none is given; a tag presented at the lock unlocks it for its
// user, and an unknown tag does not.
// req: APP-5.2.4.2-001, APP-5.2.9.16-001, APP-5.2.9.17-001, APP-5.2.8-001
#[test]
fn rfid_credentials() {
    let mut t = setup(rfid());
    // Too short, too long, not ASCII.
    for bad in [&b"abc"[..], &[b'7'; 11][..], &[0x04, 0xA2, 0x19, 0x7F][..]] {
        let r = t.set_rfid(1, bad, None);
        assert_ne!(r, st(vec![(0, u(0))]));
        assert_ne!(support::field(&r, 0), Some(&u(0)));
    }
    let r = t.set_rfid(1, b"04A2197F00", None);
    assert_eq!(support::field(&r, 0), Some(&u(0)));
    let user = support::field(&r, 1).cloned().expect("a new user");
    assert_eq!(user, u(1));
    assert_eq!(t.present(b"04A2197F00"), u(lock_state::UNLOCKED.into()));
    let ops: Vec<Value> =
        t.w.node
            .engine
            .events
            .records()
            .filter(|r| r.cluster == dl::ID && r.event == event::LOCK_OPERATION)
            .map(|r| r.data.clone())
            .collect();
    let last = ops.last().unwrap();
    assert_eq!(support::field(last, 1), Some(&u(source::RFID.into())));
    assert_eq!(support::field(last, 2), Some(&u(1)));
    assert_eq!(t.present(b"1234"), u(lock_state::LOCKED.into()));
}

// In Vacation mode the RFID reader is off.
// req: APP-5.2.4.2-001
#[test]
fn not_in_vacation_mode() {
    let mut c = rfid();
    c.supported_operating_modes &= !(1 << operating_mode::VACATION);
    let mut t = setup(c);
    let tag = *b"9999";
    let r = t.set_rfid(1, &tag, None);
    assert_eq!(support::field(&r, 0), Some(&u(0)));
    let (a, c, n) = (t.a, t.c, t.n);
    let s = t.w.write(
        a,
        c,
        AttributePath::new(n, dl::ID, attr::OPERATING_MODE),
        u(operating_mode::VACATION.into()),
    );
    assert_eq!(s.unwrap()[0], Status::SUCCESS);
    assert_eq!(t.present(&tag), u(lock_state::LOCKED.into()));
}
