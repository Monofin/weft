//! The Door Lock cluster (App 5.2) on an application endpoint, end to
//! end, and the Door Lock device types (DEV 8.1, 8.2).

mod support;

use std::time::{Duration, SystemTime};

use support::NODE;
use support::wire::*;
use weft_im::engine::model::Endpoint;
use weft_im::ib::Priority;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::door_lock::{
    self as dl, Activity, Config, DoorLockEffect, Operation, alarm, attr, cmd, credential,
    data_operation, data_type, door_state, error, event, feature, lock_state, operating_mode,
    operation, source, user_status, user_type,
};
use weft_node::app::identify::{self as idf, IdentifyType};
use weft_node::app::{Device, Effect};
use weft_node::device_types::Violation;
use weft_node::runtime::{Config as NodeConfig, ExposeError, MemoryStore};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;
const ACCEPTED: u32 = 0xFFF9;
const DOOR_LOCK: u32 = 0x000A;
const KEY: &[u8] = b"lock";

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
    admin: u64,
}

fn device(cfg: Config) -> Device {
    Device::new()
        .with_identify(idf::Config {
            identify_type: IdentifyType::AudibleBeep,
            trigger_effect: false,
        })
        .with_door_lock(cfg)
}

fn expose(w: &mut World, d: Device) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(DOOR_LOCK, 4)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(KEY, e, now).unwrap()
}

/// A node whose Access Control cluster has the Extension a Door Lock
/// needs.
fn world() -> World {
    let mut cfg = NodeConfig::new("eth0");
    cfg.acl_extension = true;
    World::configured(
        CommissioningFlow::Standard,
        cfg,
        MemoryStore::default(),
        std::time::Instant::now(),
    )
}

fn setup_with(d: Device) -> T {
    let mut w = world();
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let n = expose(&mut w, d);
    w.node.take_effects();
    let admin = w.admins[a].node_id;
    T { w, a, c, n, admin }
}

fn setup(cfg: Config) -> T {
    setup_with(device(cfg))
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

fn field(v: &Value, tag: u8) -> Value {
    let Value::Structure(m) = v else {
        panic!("not a structure: {v:?}")
    };
    m.iter()
        .find(|e| e.tag == Tag::Context(tag))
        .map(|e| e.value.clone())
        .unwrap_or_else(|| panic!("no field {tag} in {v:?}"))
}

fn has_field(v: &Value, tag: u8) -> bool {
    let Value::Structure(m) = v else { return false };
    m.iter().any(|e| e.tag == Tag::Context(tag))
}

fn st(f: Vec<(u8, Value)>) -> Value {
    Value::Structure(
        f.into_iter()
            .map(|(t, v)| Element::new(Tag::Context(t), v))
            .collect(),
    )
}

fn cred(kind: u8, index: u64) -> Value {
    st(vec![(0, u(kind.into())), (1, u(index))])
}

fn creds(list: &[(u8, u64)]) -> Value {
    Value::Array(
        list.iter()
            .map(|(k, i)| Element::anonymous(cred(*k, *i)))
            .collect(),
    )
}

fn pin(code: &[u8]) -> Value {
    st(vec![(0, Value::Bytes(code.to_vec()))])
}

fn ok(r: Result<(u32, Value), StatusIB>) -> Value {
    r.expect("a response").1
}

impl T {
    fn rd(&mut self, at: u32) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, dl::ID, at).expect("readable")
    }

    fn try_rd(&mut self, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, dl::ID, at)
    }

    fn wr(&mut self, at: u32, v: Value) -> Status {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .write(a, c, AttributePath::new(n, dl::ID, at), v)
            .unwrap()[0]
    }

    /// A timed invoke: the response command, or the status.
    fn call(&mut self, command: u32, fields: Value) -> Result<(u32, Value), StatusIB> {
        let (a, c, n) = (self.a, self.c, self.n);
        let response = match command {
            cmd::GET_WEEK_DAY_SCHEDULE | cmd::GET_YEAR_DAY_SCHEDULE | cmd::GET_HOLIDAY_SCHEDULE => {
                Some(command)
            }
            cmd::GET_USER => Some(cmd::GET_USER_RESPONSE),
            cmd::SET_CREDENTIAL => Some(cmd::SET_CREDENTIAL_RESPONSE),
            cmd::GET_CREDENTIAL_STATUS => Some(cmd::GET_CREDENTIAL_STATUS_RESPONSE),
            _ => None,
        };
        let r = self
            .w
            .invoke_timed_at(a, c, n, dl::ID, command, fields, response)
            .expect("response");
        support::response(&r)
    }

    fn status(&mut self, command: u32, fields: Value) -> Status {
        match self.call(command, fields) {
            Ok(_) => Status::SUCCESS,
            Err(s) => s.status,
        }
    }

    fn report(&mut self, at: u32, v: Value) {
        let now = self.w.now;
        self.w
            .node
            .report_attribute(KEY, dl::ID, at, v, now)
            .unwrap();
    }

    fn activity(&mut self, a: Activity) -> Result<(), ExposeError> {
        let now = self.w.now;
        self.w.node.door_lock_activity(KEY, a, now)
    }

    /// The events of the cluster so far, with their priorities.
    fn events(&self, ev: u32) -> Vec<(Priority, Value)> {
        self.w
            .node
            .engine
            .events
            .records()
            .filter(|r| r.endpoint == self.n && r.cluster == dl::ID && r.event == ev)
            .map(|r| (r.priority, r.data.clone()))
            .collect()
    }

    fn last(&self, ev: u32) -> Value {
        self.events(ev).last().expect("an event").1.clone()
    }

    fn effects(&mut self) -> Vec<DoorLockEffect> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::DoorLock(d) => Some(d),
                _ => None,
            })
            .collect()
    }

    fn lock_state(&mut self) -> Value {
        self.rd(attr::LOCK_STATE)
    }

    fn advance(&mut self, s: u64) {
        self.w.advance(Duration::from_secs(s));
    }

    fn add_user(&mut self, index: u64, kind: Option<u8>) {
        let r = self.status(
            cmd::SET_USER,
            st(vec![
                (0, u(data_operation::ADD.into())),
                (1, u(index)),
                (2, Value::Utf8(format!("user{index}"))),
                (3, Value::Null),
                (4, Value::Null),
                (5, kind.map_or(Value::Null, |k| u(k.into()))),
                (6, Value::Null),
            ]),
        );
        assert_eq!(r, Status::SUCCESS);
    }

    #[allow(clippy::too_many_arguments)]
    fn set_cred(
        &mut self,
        op: u8,
        kind: u8,
        index: u64,
        data: &[u8],
        user: Option<u64>,
        status: Option<u8>,
        ut: Option<u8>,
    ) -> Value {
        ok(self.call(
            cmd::SET_CREDENTIAL,
            st(vec![
                (0, u(op.into())),
                (1, cred(kind, index)),
                (2, Value::Bytes(data.to_vec())),
                (3, user.map_or(Value::Null, u)),
                (4, status.map_or(Value::Null, |s| u(s.into()))),
                (5, ut.map_or(Value::Null, |s| u(s.into()))),
            ]),
        ))
    }

    fn add_pin(&mut self, index: u64, code: &[u8], user: Option<u64>) -> Value {
        self.set_cred(
            data_operation::ADD,
            credential::PIN,
            index,
            code,
            user,
            None,
            None,
        )
    }

    fn get_user(&mut self, index: u64) -> Value {
        ok(self.call(cmd::GET_USER, st(vec![(0, u(index))])))
    }
}

/// A keypad lock with users, over-the-air PINs and a remote PIN required.
fn keypad() -> Config {
    let mut c = Config::new(dl::lock_type::DEAD_BOLT);
    let mut p = dl::Pin::new(5);
    p.over_the_air = true;
    p.require_for_remote = true;
    p.wrong_code_entry_limit = 3;
    p.temporary_disable_time = 30;
    c.pin = Some(p);
    c.users = Some(dl::Users::new(4, 2));
    c.programming_pin = Some(b"999999".to_vec());
    c.lock_state = Some(lock_state::LOCKED);
    c
}

fn lock_event(op: u8, src: u8, user: Option<u64>, who: Option<(u64, u64)>, cr: Value) -> Value {
    st(vec![
        (0, u(op.into())),
        (1, u(src.into())),
        (2, user.map_or(Value::Null, u)),
        (3, who.map_or(Value::Null, |w| u(w.0))),
        (4, who.map_or(Value::Null, |w| u(w.1))),
        (5, cr),
    ])
}

// ----- attributes ------------------------------------------------------

// Every feature, attribute and command the cluster defines but the
// provisional ones, as served by a fully equipped lock; and the mandatory
// ones alone on a plain lock.
// req: APP-5.2.1-001, APP-5.2.4-001, APP-5.2.9.2-001, APP-5.2.9.3-001, APP-5.2.9.4-002, APP-5.2.9.8-001, APP-5.2.9.9-001, APP-5.2.9.11-001, APP-5.2.9.12-001, APP-5.2.9.13-001, APP-5.2.9.14-001, APP-5.2.9.15-001, APP-5.2.9.18-001, APP-5.2.9.19-001, APP-5.2.9.20-001, APP-5.2.9.21-001, APP-5.2.9.23-001, APP-5.2.9.25-001, APP-5.2.9.25-002, APP-5.2.9.25-003, APP-5.2.9.25-004, APP-5.2.9.26-001, APP-5.2.9.26.1-001, APP-5.2.9.26.2-001, APP-5.2.9.26.3-001, APP-5.2.9.26.4-001, APP-5.2.9.26.5-001, APP-5.2.9.26.6-001, APP-5.2.9.26.6-003, APP-5.2.9.26.6-004, APP-5.2.9.26.6-005, APP-5.2.9.26.6-006, APP-5.2.9.26.6-033, APP-5.2.9.26.6-034, APP-5.2.6.4.1-001, APP-5.2.6.4.2-001, APP-5.2.6.4.3-001, APP-5.2.6.4.4-001, APP-5.2.6.4.5-001, APP-5.2.6.4.6-001
#[test]
fn a_full_lock_serves_every_element_and_a_plain_one_the_mandatory() {
    let mut t = setup(Config::full(dl::lock_type::MORTISE));
    assert_eq!(t.rd(CLUSTER_REVISION), u(10));
    let fm = feature::PIN
        | feature::WDSCH
        | feature::DPS
        | feature::COTA
        | feature::USR
        | feature::YDSCH
        | feature::HDSCH
        | feature::UBOLT
        | feature::ALIRO
        | feature::ALBU;
    assert_eq!(t.rd(FEATURE_MAP), u(fm.into()));
    assert_eq!(t.rd(attr::LOCK_STATE), Value::Null);
    assert_eq!(t.rd(attr::LOCK_TYPE), u(3));
    assert_eq!(t.rd(attr::ACTUATOR_ENABLED), Value::Bool(true));
    assert_eq!(t.rd(attr::DOOR_STATE), u(door_state::CLOSED.into()));
    assert_eq!(t.rd(attr::NUMBER_OF_TOTAL_USERS_SUPPORTED), u(10));
    assert_eq!(t.rd(attr::NUMBER_OF_PIN_USERS_SUPPORTED), u(10));
    assert_eq!(
        t.rd(attr::NUMBER_OF_WEEK_DAY_SCHEDULES_SUPPORTED_PER_USER),
        u(4)
    );
    assert_eq!(
        t.rd(attr::NUMBER_OF_YEAR_DAY_SCHEDULES_SUPPORTED_PER_USER),
        u(4)
    );
    assert_eq!(t.rd(attr::NUMBER_OF_HOLIDAY_SCHEDULES_SUPPORTED), u(4));
    assert_eq!(t.rd(attr::MAX_PIN_CODE_LENGTH), u(8));
    assert_eq!(t.rd(attr::MIN_PIN_CODE_LENGTH), u(4));
    assert_eq!(t.rd(attr::CREDENTIAL_RULES_SUPPORT), u(0b111));
    assert_eq!(t.rd(attr::NUMBER_OF_CREDENTIALS_SUPPORTED_PER_USER), u(5));
    assert_eq!(t.rd(attr::LANGUAGE), Value::Utf8("en".into()));
    assert_eq!(t.rd(attr::LED_SETTINGS), u(0));
    assert_eq!(t.rd(attr::AUTO_RELOCK_TIME), u(0));
    assert_eq!(t.rd(attr::SOUND_VOLUME), u(0));
    assert_eq!(t.rd(attr::OPERATING_MODE), u(0));
    // Every mode supported: only the undefined bits are set.
    assert_eq!(t.rd(attr::SUPPORTED_OPERATING_MODES), u(0xFFE0));
    // Local programming is on by default; sound, relocking and LEDs off.
    assert_eq!(t.rd(attr::DEFAULT_CONFIGURATION_REGISTER), u(1));
    assert_eq!(t.rd(attr::ENABLE_LOCAL_PROGRAMMING), Value::Bool(true));
    assert_eq!(t.rd(attr::ENABLE_ONE_TOUCH_LOCKING), Value::Bool(false));
    assert_eq!(t.rd(attr::ENABLE_INSIDE_STATUS_LED), Value::Bool(false));
    assert_eq!(t.rd(attr::ENABLE_PRIVACY_MODE_BUTTON), Value::Bool(false));
    assert_eq!(t.rd(attr::LOCAL_PROGRAMMING_FEATURES), u(0));
    assert_eq!(t.rd(attr::WRONG_CODE_ENTRY_LIMIT), u(5));
    assert_eq!(t.rd(attr::USER_CODE_TEMPORARY_DISABLE_TIME), u(60));
    assert_eq!(
        t.rd(attr::REQUIRE_PIN_FOR_REMOTE_OPERATION),
        Value::Bool(false)
    );
    assert_eq!(t.rd(attr::EXPIRING_USER_TIMEOUT), u(60));
    assert_eq!(t.rd(attr::ALIRO_READER_VERIFICATION_KEY), Value::Null);
    assert_eq!(t.rd(attr::ALIRO_READER_GROUP_IDENTIFIER), Value::Null);
    assert_eq!(
        t.rd(attr::ALIRO_READER_GROUP_SUB_IDENTIFIER),
        Value::Bytes(vec![0x5A; 16])
    );
    let versions = Value::Array(vec![Element::anonymous(Value::Bytes(vec![1, 0]))]);
    assert_eq!(
        t.rd(attr::ALIRO_EXPEDITED_TRANSACTION_SUPPORTED_PROTOCOL_VERSIONS),
        versions
    );
    assert_eq!(t.rd(attr::ALIRO_GROUP_RESOLVING_KEY), Value::Null);
    assert_eq!(
        t.rd(attr::ALIRO_SUPPORTED_BLEUWB_PROTOCOL_VERSIONS),
        versions
    );
    assert_eq!(t.rd(attr::ALIRO_BLE_ADVERTISING_VERSION), u(1));
    assert_eq!(
        t.rd(attr::NUMBER_OF_ALIRO_CREDENTIAL_ISSUER_KEYS_SUPPORTED),
        u(2)
    );
    assert_eq!(t.rd(attr::NUMBER_OF_ALIRO_ENDPOINT_KEYS_SUPPORTED), u(4));
    // SendPINOverTheAir is for locks without users; RFID is provisional.
    assert_eq!(
        t.try_rd(attr::SEND_PIN_OVER_THE_AIR),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    assert_eq!(
        t.try_rd(attr::NUMBER_OF_RFID_USERS_SUPPORTED),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    let Value::Array(accepted) = t.rd(ACCEPTED) else {
        panic!()
    };
    let accepted: Vec<u64> = accepted
        .iter()
        .map(|e| match e.value {
            Value::Unsigned(n) => n,
            _ => panic!(),
        })
        .collect();
    assert_eq!(
        accepted,
        vec![
            0x00, 0x01, 0x03, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x1A, 0x1B,
            0x1D, 0x22, 0x24, 0x26, 0x27, 0x28, 0x29
        ]
    );

    // A plain lock: the mandatory attributes, no features.
    let mut p = setup(Config::new(dl::lock_type::DEAD_BOLT));
    assert_eq!(p.rd(FEATURE_MAP), u(0));
    let Value::Array(list) = p.rd(ATTRIBUTE_LIST) else {
        panic!()
    };
    let ids: Vec<Value> = list.into_iter().map(|e| e.value).collect();
    for a in [0x00, 0x01, 0x02, 0x25, 0x26] {
        assert!(ids.contains(&u(a)), "{a:#x}");
    }
    for a in [0x03, 0x11, 0x12, 0x21, 0x23, 0x30, 0x80] {
        assert!(!ids.contains(&u(a)), "{a:#x}");
    }
    let Value::Array(accepted) = p.rd(ACCEPTED) else {
        panic!()
    };
    assert_eq!(accepted.len(), 2);
}

// The writable settings: ranges, CONSTRAINT_ERROR for 0 limits and
// unsupported modes, privileges, and a feature the lock cannot disable.
// req: APP-5.2.9.20-001, APP-5.2.9.22-001, APP-5.2.9.24-001, APP-5.2.9.25-005, APP-5.2.9.26.6-002, APP-5.2.9.26.6-007, APP-5.2.9.26.6-008, APP-5.2.9.26.6-009, APP-5.2.9.26.6-011, APP-5.2.9.26.6-013, APP-5.2.9.26.6-014, APP-5.2.9.26.6-015, APP-5.2.9.26.6-019, APP-5.2.9.26.6-020, APP-5.2.6.3-001, APP-5.2.6.4.6-026
#[test]
fn settings_are_written_within_their_constraints() {
    let mut c = Config::full(dl::lock_type::DEAD_BOLT);
    // Vacation and Passage not supported; AddUsers cannot be disabled.
    c.supported_operating_modes = 0b10010;
    c.local_programming_fixed = dl::local_programming::ADD;
    c.local_programming_features = Some(dl::local_programming::ADD);
    c.read_only.insert(attr::SOUND_VOLUME);
    let mut t = setup(c);
    assert_eq!(t.rd(attr::SUPPORTED_OPERATING_MODES), u(0xFFF2));
    assert_eq!(
        t.wr(attr::LANGUAGE, Value::Utf8("fr".into())),
        Status::SUCCESS
    );
    assert_eq!(
        t.wr(attr::LANGUAGE, Value::Utf8("fran".into())),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(t.wr(attr::LED_SETTINGS, u(2)), Status::SUCCESS);
    assert_eq!(t.wr(attr::LED_SETTINGS, u(3)), Status::CONSTRAINT_ERROR);
    assert_eq!(t.wr(attr::SOUND_VOLUME, u(1)), Status::UNSUPPORTED_WRITE);
    assert_eq!(t.wr(attr::AUTO_RELOCK_TIME, u(30)), Status::SUCCESS);
    assert_eq!(t.rd(attr::AUTO_RELOCK_TIME), u(30));
    assert_eq!(
        t.wr(attr::OPERATING_MODE, u(operating_mode::VACATION.into())),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(t.wr(attr::OPERATING_MODE, u(5)), Status::CONSTRAINT_ERROR);
    assert_eq!(
        t.wr(
            attr::OPERATING_MODE,
            u(operating_mode::NO_REMOTE_LOCK_UNLOCK.into())
        ),
        Status::SUCCESS
    );
    assert_eq!(
        t.wr(attr::WRONG_CODE_ENTRY_LIMIT, u(0)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(t.wr(attr::WRONG_CODE_ENTRY_LIMIT, u(9)), Status::SUCCESS);
    assert_eq!(
        t.wr(attr::USER_CODE_TEMPORARY_DISABLE_TIME, u(0)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.wr(attr::USER_CODE_TEMPORARY_DISABLE_TIME, u(10)),
        Status::SUCCESS
    );
    assert_eq!(
        t.wr(attr::EXPIRING_USER_TIMEOUT, u(0)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.wr(attr::EXPIRING_USER_TIMEOUT, u(2881)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(t.wr(attr::EXPIRING_USER_TIMEOUT, u(2880)), Status::SUCCESS);
    assert_eq!(
        t.wr(attr::REQUIRE_PIN_FOR_REMOTE_OPERATION, Value::Bool(true)),
        Status::SUCCESS
    );
    assert_eq!(
        t.wr(attr::ENABLE_LOCAL_PROGRAMMING, Value::Bool(false)),
        Status::SUCCESS
    );
    assert_eq!(
        t.wr(attr::ENABLE_ONE_TOUCH_LOCKING, Value::Bool(true)),
        Status::SUCCESS
    );
    assert_eq!(
        t.wr(attr::ENABLE_INSIDE_STATUS_LED, Value::Bool(true)),
        Status::SUCCESS
    );
    assert_eq!(
        t.wr(attr::ENABLE_PRIVACY_MODE_BUTTON, Value::Bool(true)),
        Status::SUCCESS
    );
    // Clearing the bit the lock cannot disable is refused.
    assert_eq!(
        t.wr(attr::LOCAL_PROGRAMMING_FEATURES, u(0)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.wr(attr::LOCAL_PROGRAMMING_FEATURES, u(0b1011)),
        Status::SUCCESS
    );
    assert_eq!(t.rd(attr::LOCAL_PROGRAMMING_FEATURES), u(0b1011));
    // Read-only ones stay so.
    assert_eq!(t.wr(attr::LOCK_TYPE, u(1)), Status::UNSUPPORTED_WRITE);
    // A written setting goes to the application too.
    let fx = t.w.node.take_effects();
    assert!(fx.iter().any(|(_, e)| matches!(
        e,
        Effect::Written {
            cluster: dl::ID,
            attribute: attr::AUTO_RELOCK_TIME,
            ..
        }
    )));
}

// ----- remote operation ------------------------------------------------

// LockDoor and UnlockDoor need a timed invoke; they set LockState, hand
// the operation to the application and tell it in LockOperation events
// carrying the fabric and node; a disabled actuator refuses them.
// req: APP-5.2.9.3-001, APP-5.2.11-001, APP-5.2.11-003, APP-5.2.11.1.1-004, APP-5.2.11.1.1-010, APP-5.2.11.1.1-011, APP-5.2.11.1.1-012, APP-5.2.11.1.1-013, APP-5.2.11.1.1-016, APP-5.2.11.1.1-018, APP-5.2.11.1.1-019, APP-5.2.11.1.1-021, APP-5.2.11.1.1-022, APP-5.2.11.1.1-023, APP-5.2.6.4.6-024, APP-5.2.6.4.6-031
#[test]
fn remote_lock_and_unlock_operate_the_lock() {
    let mut t = setup(Config::new(dl::lock_type::DEAD_BOLT));
    let (a, c, n) = (t.a, t.c, t.n);
    let r =
        t.w.invoke_at(a, c, n, dl::ID, cmd::LOCK_DOOR, st(vec![]), None)
            .unwrap();
    assert_eq!(support::status(&r).status, Status::NEEDS_TIMED_INTERACTION);
    assert_eq!(t.lock_state(), Value::Null);
    assert_eq!(t.status(cmd::LOCK_DOOR, st(vec![])), Status::SUCCESS);
    assert_eq!(t.lock_state(), u(lock_state::LOCKED.into()));
    assert_eq!(
        t.effects(),
        vec![DoorLockEffect::Operate {
            operation: Operation::Lock,
            source: source::REMOTE,
            user: None,
            credentials: vec![],
            pin: None,
        }]
    );
    let admin = t.admin;
    let evs = t.events(event::LOCK_OPERATION);
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].0, Priority::Info);
    // Without the User feature the Credentials field is absent.
    assert_eq!(field(&evs[0].1, 0), u(operation::LOCK.into()));
    assert_eq!(field(&evs[0].1, 1), u(source::REMOTE.into()));
    assert_eq!(field(&evs[0].1, 2), Value::Null);
    assert_eq!(field(&evs[0].1, 3), u(1));
    assert_eq!(field(&evs[0].1, 4), u(admin));
    assert!(!has_field(&evs[0].1, 5));
    assert_eq!(t.status(cmd::UNLOCK_DOOR, st(vec![])), Status::SUCCESS);
    assert_eq!(t.lock_state(), u(lock_state::UNLOCKED.into()));
    let evs = t.events(event::LOCK_OPERATION);
    assert_eq!(evs[1].0, Priority::Critical);
    assert_eq!(field(&evs[1].1, 0), u(operation::UNLOCK.into()));
    // UnlockWithTimeout and UnboltDoor are not offered here.
    assert_eq!(
        t.status(cmd::UNLOCK_WITH_TIMEOUT, st(vec![(0, u(5))])),
        Status::UNSUPPORTED_COMMAND
    );
    t.effects();
    // The actuator, disabled, refuses remote operation.
    t.report(attr::ACTUATOR_ENABLED, Value::Bool(false));
    assert_eq!(t.rd(attr::ACTUATOR_ENABLED), Value::Bool(false));
    assert_eq!(t.status(cmd::LOCK_DOOR, st(vec![])), Status::FAILURE);
    assert_eq!(t.lock_state(), u(lock_state::UNLOCKED.into()));
    assert!(t.effects().is_empty());
}

// The PIN in remote commands: required when RequirePINforRemoteOperation
// is set, checked whenever given; a valid one names its user and
// credential; wrong ones count to WrongCodeEntryLimit, which locks out
// every attempt for UserCodeTemporaryDisableTime with an alarm; a valid
// one resets the count.
// req: APP-5.2.10.1.1-001, APP-5.2.10.1.1-002, APP-5.2.10.1.1-003, APP-5.2.9.26.6-010, APP-5.2.9.26.6-012, APP-5.2.9.26.6-013, APP-5.2.9.26.6-019, APP-5.2.11-004, APP-5.2.11.1.1-014, APP-5.2.11.1.1-015, APP-5.2.11.1.1-024, APP-5.2.11.1.1-025, APP-5.2.11.1.1-026, APP-5.2.11.1.1-027, APP-5.2.11.1.1-028, APP-5.2.11.1.1-029, APP-5.2.11.1.1-030, APP-5.2.11.1.1-032, APP-5.2.11.1.1-033, APP-5.2.11.1.1-035, APP-5.2.11.1.1-036, APP-5.2.11.1.1-037, APP-5.2.11.1-001, APP-5.2.11.1.1-001, APP-5.2.6.4.6-006, APP-5.2.6.4.6-025, APP-5.2.6.4.6-034, APP-5.2.6.4.6-059, APP-5.2.6.4.6-060, APP-5.2.6.4.6-061, APP-5.2.8-001, APP-5.2.8-002, APP-5.2.4.1-001
#[test]
fn remote_pins_are_checked_and_wrong_ones_lock_out() {
    let mut t = setup(keypad());
    t.add_user(1, None);
    let r = t.add_pin(1, b"1234", Some(1));
    assert_eq!(field(&r, 0), u(0));
    assert_eq!(
        t.rd(attr::REQUIRE_PIN_FOR_REMOTE_OPERATION),
        Value::Bool(true)
    );
    // No PIN: refused.
    assert_eq!(t.status(cmd::UNLOCK_DOOR, st(vec![])), Status::FAILURE);
    let e = t.last(event::LOCK_OPERATION_ERROR);
    assert_eq!(field(&e, 0), u(operation::UNLOCK.into()));
    assert_eq!(field(&e, 1), u(source::REMOTE.into()));
    assert_eq!(field(&e, 2), u(error::INVALID_CREDENTIAL.into()));
    assert_eq!(field(&e, 3), Value::Null);
    assert_eq!(field(&e, 4), u(1));
    assert_eq!(field(&e, 6), Value::Null);
    // A wrong one, twice: refused, not yet locked out.
    assert_eq!(t.status(cmd::UNLOCK_DOOR, pin(b"0000")), Status::FAILURE);
    assert_eq!(t.status(cmd::UNLOCK_DOOR, pin(b"0000")), Status::FAILURE);
    // ASCII digits: the right one opens, with its user and credential.
    assert_eq!(
        t.status(cmd::UNLOCK_DOOR, pin(&[0x31, 0x32, 0x33, 0x34])),
        Status::SUCCESS
    );
    assert_eq!(t.lock_state(), u(lock_state::UNLOCKED.into()));
    let admin = t.admin;
    assert_eq!(
        t.last(event::LOCK_OPERATION),
        lock_event(
            operation::UNLOCK,
            source::REMOTE,
            Some(1),
            Some((1, admin)),
            creds(&[(credential::PIN, 1)])
        )
    );
    let fx = t.effects();
    assert!(matches!(
        &fx[1..],
        [DoorLockEffect::Operate { user: Some(1), credentials, pin: Some(p), .. }]
            if credentials == &vec![(credential::PIN, 1)] && p == b"1234"
    ));
    // The count started again: two more wrong codes do not lock out...
    assert_eq!(t.status(cmd::LOCK_DOOR, pin(b"0000")), Status::FAILURE);
    assert_eq!(t.status(cmd::LOCK_DOOR, pin(b"0000")), Status::FAILURE);
    assert!(t.events(event::DOOR_LOCK_ALARM).is_empty());
    // ...the third does: an alarm, and even the right code is refused.
    assert_eq!(t.status(cmd::LOCK_DOOR, pin(b"0000")), Status::FAILURE);
    let alarms = t.events(event::DOOR_LOCK_ALARM);
    assert_eq!(alarms.len(), 1);
    assert_eq!(alarms[0].0, Priority::Critical);
    assert_eq!(
        field(&alarms[0].1, 0),
        u(alarm::WRONG_CODE_ENTRY_LIMIT.into())
    );
    let errors = t.events(event::LOCK_OPERATION_ERROR).len();
    assert_eq!(t.status(cmd::LOCK_DOOR, pin(b"1234")), Status::FAILURE);
    assert_eq!(t.events(event::LOCK_OPERATION_ERROR).len(), errors);
    // A failed Lock is critical.
    assert_eq!(
        t.events(event::LOCK_OPERATION_ERROR)[errors - 1].0,
        Priority::Critical
    );
    t.advance(30);
    assert_eq!(t.status(cmd::LOCK_DOOR, pin(b"1234")), Status::SUCCESS);
    assert_eq!(t.lock_state(), u(lock_state::LOCKED.into()));
}

// The operating modes: no remote operation in Privacy or
// NoRemoteLockUnlock; Privacy only while locked, left on a manual
// unlock; Passage asks for no code; Vacation keeps the keypad for the
// programming user.
// req: APP-5.2.6.4.6-026, APP-5.2.6.4.6-027, APP-5.2.6.4.6-028, APP-5.2.6.4.6-029, APP-5.2.6.4.6-030, APP-5.2.9.24-001
#[test]
fn operating_modes_gate_the_interfaces() {
    let mut t = setup(keypad());
    t.add_user(1, None);
    t.add_pin(1, b"1234", Some(1));
    assert_eq!(
        t.wr(
            attr::OPERATING_MODE,
            u(operating_mode::NO_REMOTE_LOCK_UNLOCK.into())
        ),
        Status::SUCCESS
    );
    assert_eq!(t.status(cmd::UNLOCK_DOOR, pin(b"1234")), Status::FAILURE);
    // Other commands still work.
    let r = t.call(cmd::GET_USER, st(vec![(0, u(1))]));
    assert!(r.is_ok(), "{r:?}");
    // The keypad still works.
    t.activity(Activity::Presented {
        operation: operation::UNLOCK,
        source: source::KEYPAD,
        credentials: vec![(credential::PIN, b"1234".to_vec())],
    })
    .unwrap();
    assert_eq!(t.lock_state(), u(lock_state::UNLOCKED.into()));
    // Privacy only while locked.
    assert_eq!(
        t.wr(attr::OPERATING_MODE, u(operating_mode::PRIVACY.into())),
        Status::INVALID_IN_STATE
    );
    t.activity(Activity::Operated {
        operation: operation::LOCK,
        source: source::MANUAL,
        user: None,
        credentials: vec![],
    })
    .unwrap();
    assert_eq!(
        t.wr(attr::OPERATING_MODE, u(operating_mode::PRIVACY.into())),
        Status::SUCCESS
    );
    assert_eq!(t.status(cmd::UNLOCK_DOOR, pin(b"1234")), Status::FAILURE);
    // The keypad is off too.
    t.activity(Activity::Presented {
        operation: operation::UNLOCK,
        source: source::KEYPAD,
        credentials: vec![(credential::PIN, b"1234".to_vec())],
    })
    .unwrap();
    assert_eq!(t.lock_state(), u(lock_state::LOCKED.into()));
    // A manual unlock ends Privacy.
    t.activity(Activity::Operated {
        operation: operation::UNLOCK,
        source: source::MANUAL,
        user: None,
        credentials: vec![],
    })
    .unwrap();
    assert_eq!(t.rd(attr::OPERATING_MODE), u(operating_mode::NORMAL.into()));
    // Passage: no code asked for, even though one is required.
    assert_eq!(
        t.wr(attr::OPERATING_MODE, u(operating_mode::PASSAGE.into())),
        Status::SUCCESS
    );
    assert_eq!(t.status(cmd::LOCK_DOOR, st(vec![])), Status::SUCCESS);
    assert_eq!(t.lock_state(), u(lock_state::LOCKED.into()));
    // But a code given is checked all the same.
    assert_eq!(t.status(cmd::UNLOCK_DOOR, pin(b"000000")), Status::FAILURE);
    assert_eq!(t.lock_state(), u(lock_state::LOCKED.into()));
    // Vacation: remote works, the keypad only for the programming PIN.
    assert_eq!(
        t.wr(attr::OPERATING_MODE, u(operating_mode::VACATION.into())),
        Status::SUCCESS
    );
    t.activity(Activity::Presented {
        operation: operation::UNLOCK,
        source: source::KEYPAD,
        credentials: vec![(credential::PIN, b"1234".to_vec())],
    })
    .unwrap();
    assert_eq!(t.lock_state(), u(lock_state::LOCKED.into()));
    t.activity(Activity::Presented {
        operation: operation::UNLOCK,
        source: source::KEYPAD,
        credentials: vec![(credential::PIN, b"999999".to_vec())],
    })
    .unwrap();
    assert_eq!(t.lock_state(), u(lock_state::UNLOCKED.into()));
    let e = t.last(event::LOCK_OPERATION);
    assert_eq!(field(&e, 1), u(source::KEYPAD.into()));
    assert_eq!(field(&e, 5), creds(&[(credential::PROGRAMMING_PIN, 0)]));
    assert_eq!(t.status(cmd::LOCK_DOOR, pin(b"1234")), Status::SUCCESS);
}

// AutoRelockTime relocks an unlocked lock with source Auto; an
// UnlockWithTimeout relocks after its own timeout.
// req: APP-5.2.9.22-001, APP-5.2.10.1.1-005, APP-5.2.6.4.6-031
#[test]
fn the_lock_relocks_itself() {
    let mut c = Config::new(dl::lock_type::DEAD_BOLT);
    c.auto_relock_time = Some(10);
    c.unlock_with_timeout = true;
    let mut t = setup(c);
    assert_eq!(t.status(cmd::UNLOCK_DOOR, st(vec![])), Status::SUCCESS);
    t.advance(9);
    assert_eq!(t.lock_state(), u(lock_state::UNLOCKED.into()));
    t.effects();
    t.advance(1);
    assert_eq!(t.lock_state(), u(lock_state::LOCKED.into()));
    assert_eq!(
        t.last(event::LOCK_OPERATION),
        st(vec![
            (0, u(operation::LOCK.into())),
            (1, u(source::AUTO.into())),
            (2, Value::Null),
            (3, Value::Null),
            (4, Value::Null),
        ])
    );
    assert!(matches!(
        &t.effects()[..],
        [DoorLockEffect::Operate {
            operation: Operation::Lock,
            source: source::AUTO,
            ..
        }]
    ));
    assert_eq!(
        t.status(cmd::UNLOCK_WITH_TIMEOUT, st(vec![(0, u(3))])),
        Status::SUCCESS
    );
    t.advance(3);
    assert_eq!(t.lock_state(), u(lock_state::LOCKED.into()));
    // A manual unlock is timed too.
    t.activity(Activity::Operated {
        operation: operation::UNLOCK,
        source: source::MANUAL,
        user: None,
        credentials: vec![],
    })
    .unwrap();
    t.advance(10);
    assert_eq!(t.lock_state(), u(lock_state::LOCKED.into()));
}

// Unbolting: UnlockDoor pulls the latch (Unlatched, an Unlatch event)
// and Unlock follows when the latch is let go; UnboltDoor unlocks with an
// Unlock event.
// req: APP-5.2.11.1.1-005, APP-5.2.11.1.1-006, APP-5.2.6.4.6-024
#[test]
fn unbolting_pulls_the_latch_on_unlock_only() {
    let mut c = Config::new(dl::lock_type::EUROCYLINDER);
    c.unbolting = true;
    c.lock_state = Some(lock_state::LOCKED);
    let mut t = setup(c);
    assert_eq!(t.status(cmd::UNLOCK_DOOR, st(vec![])), Status::SUCCESS);
    assert_eq!(t.lock_state(), u(lock_state::UNLATCHED.into()));
    assert_eq!(
        field(&t.last(event::LOCK_OPERATION), 0),
        u(operation::UNLATCH.into())
    );
    t.report(attr::LOCK_STATE, u(lock_state::UNLOCKED.into()));
    let evs = t.events(event::LOCK_OPERATION);
    assert_eq!(evs.len(), 2);
    assert_eq!(field(&evs[1].1, 0), u(operation::UNLOCK.into()));
    assert_eq!(field(&evs[1].1, 1), u(source::REMOTE.into()));
    assert_eq!(t.status(cmd::LOCK_DOOR, st(vec![])), Status::SUCCESS);
    assert_eq!(t.status(cmd::UNBOLT_DOOR, st(vec![])), Status::SUCCESS);
    assert_eq!(t.lock_state(), u(lock_state::UNLOCKED.into()));
    assert_eq!(
        field(&t.last(event::LOCK_OPERATION), 0),
        u(operation::UNLOCK.into())
    );
    assert!(matches!(
        t.effects().last(),
        Some(DoorLockEffect::Operate {
            operation: Operation::Unbolt,
            ..
        })
    ));
}

// The door position sensor: DoorState changes with DoorStateChange
// events (critical unless closed), the open and closed counts, and
// OpenPeriod counting the minutes open.
// req: APP-5.2.9.4-001, APP-5.2.9.5-001, APP-5.2.9.6-001, APP-5.2.9.7-001, APP-5.2.11-002, APP-5.2.11.1.1-002, APP-5.2.11.1.1-003, APP-5.2.6.4.6-022
#[test]
fn the_door_sensor_counts_and_tells() {
    let mut c = Config::new(dl::lock_type::DEAD_BOLT);
    c.door = Some(dl::Door {
        state: Some(door_state::CLOSED),
        counters: true,
    });
    let mut t = setup(c);
    assert_eq!(t.rd(FEATURE_MAP), u(feature::DPS.into()));
    t.report(attr::DOOR_STATE, u(door_state::OPEN.into()));
    assert_eq!(t.rd(attr::DOOR_STATE), u(door_state::OPEN.into()));
    assert_eq!(t.rd(attr::DOOR_OPEN_EVENTS), u(1));
    let evs = t.events(event::DOOR_STATE_CHANGE);
    assert_eq!(evs[0].0, Priority::Critical);
    assert_eq!(evs[0].1, st(vec![(0, u(door_state::OPEN.into()))]));
    t.advance(125);
    assert_eq!(t.rd(attr::OPEN_PERIOD), u(2));
    t.report(attr::DOOR_STATE, u(door_state::CLOSED.into()));
    assert_eq!(t.rd(attr::DOOR_CLOSED_EVENTS), u(1));
    assert_eq!(t.events(event::DOOR_STATE_CHANGE)[1].0, Priority::Info);
    t.advance(120);
    assert_eq!(t.rd(attr::OPEN_PERIOD), u(2));
    // Opened again: OpenPeriod starts again from 0.
    t.report(attr::DOOR_STATE, u(door_state::AJAR.into()));
    t.report(attr::DOOR_STATE, u(door_state::OPEN.into()));
    assert_eq!(t.rd(attr::OPEN_PERIOD), u(0));
    assert_eq!(t.rd(attr::DOOR_OPEN_EVENTS), u(2));
    // The counts are zeroed by writing.
    assert_eq!(t.wr(attr::DOOR_OPEN_EVENTS, u(0)), Status::SUCCESS);
    assert_eq!(t.rd(attr::DOOR_OPEN_EVENTS), u(0));
    // Null only for an error reading the sensor.
    t.report(attr::DOOR_STATE, Value::Null);
    assert_eq!(t.rd(attr::DOOR_STATE), Value::Null);
    assert_eq!(t.events(event::DOOR_STATE_CHANGE).len(), 4);
}

// ----- users and credentials -------------------------------------------

fn user_change(
    data: u8,
    op: u8,
    user: Option<u64>,
    who: Option<(u64, u64)>,
    index: Option<u64>,
) -> Value {
    st(vec![
        (0, u(data.into())),
        (1, u(op.into())),
        (2, u(source::REMOTE.into())),
        (3, user.map_or(Value::Null, u)),
        (4, who.map_or(Value::Null, |w| u(w.0))),
        (5, who.map_or(Value::Null, |w| u(w.1))),
        (6, index.map_or(Value::Null, u)),
    ])
}

fn set_user(
    op: u8,
    index: u64,
    name: Value,
    uid: Value,
    status: Value,
    kind: Value,
    rule: Value,
) -> Value {
    st(vec![
        (0, u(op.into())),
        (1, u(index)),
        (2, name),
        (3, uid),
        (4, status),
        (5, kind),
        (6, rule),
    ])
}

const INVALID: u64 = 0x85;
const EXHAUSTED: u64 = 0x89;

// SetUser adds and modifies users with their defaults, refusing an
// occupied slot, a free one to modify and values out of their
// constraints; GetUser reads them, nulls for a free slot, with the next
// occupied index; ClearUser clears one or all with their credentials;
// each change is a LockUserChange event.
// req: APP-5.2.10.10.5-025, APP-5.2.10.10.5-026, APP-5.2.10.10.5-027, APP-5.2.10.10.5-028, APP-5.2.10.10.5-029, APP-5.2.10.10.5-030, APP-5.2.10.10.5-031, APP-5.2.10.10.5-032, APP-5.2.10.10.5-033, APP-5.2.10.10.5-034, APP-5.2.10.10.5-035, APP-5.2.10.10.5-040, APP-5.2.10.10.5-041, APP-5.2.10.10.5-042, APP-5.2.10.10.5-043, APP-5.2.10.10.5-044, APP-5.2.10.10.5-045, APP-5.2.10.10.5-046, APP-5.2.10.10.5-047, APP-5.2.10.10.5-048, APP-5.2.10.10.5-049, APP-5.2.10.10.5-050, APP-5.2.10.10.5-051, APP-5.2.10.10.5-052, APP-5.2.10.10.5-053, APP-5.2.10.10.5-054, APP-5.2.10.10.5-055, APP-5.2.10.10.5-056, APP-5.2.10.10.5-057, APP-5.2.10.10.5-058, APP-5.2.10.10.5-059, APP-5.2.10.10.5-060, APP-5.2.10.10.5-061, APP-5.2.10.10.5-062, APP-5.2.10.10.5-063, APP-5.2.10.10.5-064, APP-5.2.10.10.5-065, APP-5.2.10.10.5-066, APP-5.2.10.10.5-067, APP-5.2.10.10.5-068, APP-5.2.10.10.5-069, APP-5.2.10.10.5-070, APP-5.2.10.10.5-071, APP-5.2.10.10.5-072, APP-5.2.10.10.5-073, APP-5.2.10.10.5-074, APP-5.2.10.10.5-075, APP-5.2.10.10.5-076, APP-5.2.10.10.5-077, APP-5.2.10.10.5-078, APP-5.2.10.10.5-080, APP-5.2.10.10.5-081, APP-5.2.10.10.5-083, APP-5.2.10.10.5-084, APP-5.2.10.10.5-085, APP-5.2.10.10.5-086, APP-5.2.10.10.5-087, APP-5.2.11.1.1-038, APP-5.2.11.1.1-039, APP-5.2.11.1.1-040, APP-5.2.11.1.1-041, APP-5.2.11.1.1-042, APP-5.2.11.1.1-044, APP-5.2.11.1.1-045, APP-5.2.11.1.1-047, APP-5.2.11.1.1-048, APP-5.2.11.1.1-050, APP-5.2.11.1.1-051, APP-5.2.6.4.6-007, APP-5.2.6.4.6-021, APP-5.2.6.4.6-023, APP-5.2.6.4.6-032, APP-5.2.6.4.6-033, APP-5.2.5-001
#[test]
fn users_are_set_read_and_cleared() {
    let mut t = setup(keypad());
    let admin = t.admin;
    let who = Some((1, admin));
    let n = Value::Null;
    // Defaults for the null fields.
    assert_eq!(
        t.status(
            cmd::SET_USER,
            set_user(0, 2, n.clone(), n.clone(), n.clone(), n.clone(), n.clone())
        ),
        Status::SUCCESS
    );
    assert_eq!(
        t.last(event::LOCK_USER_CHANGE),
        user_change(
            data_type::USER_INDEX,
            data_operation::ADD,
            Some(2),
            who,
            Some(2)
        )
    );
    assert_eq!(t.events(event::LOCK_USER_CHANGE)[0].0, Priority::Info);
    let r = t.get_user(2);
    assert_eq!(field(&r, 0), u(2));
    assert_eq!(field(&r, 1), Value::Utf8(String::new()));
    assert_eq!(field(&r, 2), Value::Null);
    assert_eq!(field(&r, 3), u(user_status::OCCUPIED_ENABLED.into()));
    assert_eq!(field(&r, 4), u(user_type::UNRESTRICTED.into()));
    assert_eq!(field(&r, 5), u(dl::rule::SINGLE.into()));
    assert_eq!(field(&r, 6), Value::Array(vec![]));
    assert_eq!(field(&r, 7), u(1));
    assert_eq!(field(&r, 8), u(1));
    assert_eq!(field(&r, 9), Value::Null);
    // Given values.
    assert_eq!(
        t.status(
            cmd::SET_USER,
            set_user(
                0,
                1,
                Value::Utf8("alice".into()),
                u(77),
                u(user_status::OCCUPIED_DISABLED.into()),
                u(user_type::FORCED.into()),
                u(dl::rule::DUAL.into())
            )
        ),
        Status::SUCCESS
    );
    let r = t.get_user(1);
    assert_eq!(field(&r, 1), Value::Utf8("alice".into()));
    assert_eq!(field(&r, 2), u(77));
    assert_eq!(field(&r, 3), u(user_status::OCCUPIED_DISABLED.into()));
    assert_eq!(field(&r, 4), u(user_type::FORCED.into()));
    assert_eq!(field(&r, 5), u(dl::rule::DUAL.into()));
    // The next occupied index; a free slot reads null.
    assert_eq!(field(&r, 9), u(2));
    let r = t.get_user(3);
    for f in 1..=9 {
        assert_eq!(field(&r, f), Value::Null, "{f}");
    }
    assert_eq!(
        t.call(cmd::GET_USER, st(vec![(0, u(0))]))
            .unwrap_err()
            .status,
        Status::INVALID_COMMAND
    );
    assert_eq!(
        t.call(cmd::GET_USER, st(vec![(0, u(5))]))
            .unwrap_err()
            .status,
        Status::INVALID_COMMAND
    );
    // An occupied slot to add to.
    let e = t
        .call(
            cmd::SET_USER,
            set_user(0, 1, n.clone(), n.clone(), n.clone(), n.clone(), n.clone()),
        )
        .unwrap_err();
    assert_eq!(e, StatusIB::cluster(dl::cluster_status::OCCUPIED));
    // A free slot to modify, and values out of their constraints.
    for f in [
        set_user(2, 3, n.clone(), n.clone(), n.clone(), n.clone(), n.clone()),
        set_user(1, 3, n.clone(), n.clone(), n.clone(), n.clone(), n.clone()),
        set_user(0, 0, n.clone(), n.clone(), n.clone(), n.clone(), n.clone()),
        set_user(0, 5, n.clone(), n.clone(), n.clone(), n.clone(), n.clone()),
        set_user(
            0,
            3,
            Value::Utf8("elevenchars".into()),
            n.clone(),
            n.clone(),
            n.clone(),
            n.clone(),
        ),
        set_user(0, 3, n.clone(), n.clone(), u(0), n.clone(), n.clone()),
        set_user(
            0,
            3,
            n.clone(),
            n.clone(),
            n.clone(),
            u(user_type::WEEK_DAY_SCHEDULE.into()),
            n.clone(),
        ),
        set_user(0, 3, n.clone(), n.clone(), n.clone(), u(10), n.clone()),
        set_user(0, 3, n.clone(), n.clone(), n.clone(), n.clone(), u(3)),
    ] {
        assert_eq!(
            t.status(cmd::SET_USER, f.clone()),
            Status::INVALID_COMMAND,
            "{f:?}"
        );
    }
    // Modify: null fields stay as they were.
    assert_eq!(
        t.status(
            cmd::SET_USER,
            set_user(
                2,
                1,
                n.clone(),
                n.clone(),
                u(user_status::OCCUPIED_ENABLED.into()),
                n.clone(),
                n.clone()
            )
        ),
        Status::SUCCESS
    );
    let r = t.get_user(1);
    assert_eq!(field(&r, 1), Value::Utf8("alice".into()));
    assert_eq!(field(&r, 2), u(77));
    assert_eq!(field(&r, 3), u(user_status::OCCUPIED_ENABLED.into()));
    assert_eq!(field(&r, 4), u(user_type::FORCED.into()));
    assert_eq!(
        t.last(event::LOCK_USER_CHANGE),
        user_change(
            data_type::USER_INDEX,
            data_operation::MODIFY,
            Some(1),
            who,
            Some(1)
        )
    );
    // ClearUser takes the user's credentials with it.
    t.add_pin(1, b"1234", Some(1));
    assert_eq!(
        t.status(cmd::CLEAR_USER, st(vec![(0, u(1))])),
        Status::SUCCESS
    );
    assert_eq!(field(&t.get_user(1), 3), Value::Null);
    let r = ok(t.call(
        cmd::GET_CREDENTIAL_STATUS,
        st(vec![(0, cred(credential::PIN, 1))]),
    ));
    assert_eq!(field(&r, 0), Value::Bool(false));
    assert_eq!(
        t.last(event::LOCK_USER_CHANGE),
        user_change(
            data_type::USER_INDEX,
            data_operation::CLEAR,
            Some(1),
            who,
            Some(1)
        )
    );
    assert!(t.effects().contains(&DoorLockEffect::CredentialCleared {
        kind: credential::PIN,
        index: 1
    }));
    assert_eq!(
        t.status(cmd::CLEAR_USER, st(vec![(0, u(0))])),
        Status::INVALID_COMMAND
    );
    assert_eq!(
        t.status(cmd::CLEAR_USER, st(vec![(0, u(0xFFFE))])),
        Status::SUCCESS
    );
    assert_eq!(field(&t.get_user(2), 3), Value::Null);
    assert_eq!(
        t.last(event::LOCK_USER_CHANGE),
        user_change(
            data_type::USER_INDEX,
            data_operation::CLEAR,
            Some(0xFFFE),
            who,
            Some(0xFFFE)
        )
    );
}

// SetCredential: a new user with a new credential, a credential added to
// an existing user, a modification; Occupied, Duplicate,
// RESOURCE_EXHAUSTED and INVALID_COMMAND where the use cases say; the
// response's UserIndex and next free index; GetCredentialStatus.
// req: APP-5.2.10.10.5-088, APP-5.2.10.10.5-089, APP-5.2.10.10.5-090, APP-5.2.10.10.5-091, APP-5.2.10.10.5-092, APP-5.2.10.10.5-093, APP-5.2.10.10.5-094, APP-5.2.10.10.5-095, APP-5.2.10.10.5-096, APP-5.2.10.10.5-097, APP-5.2.10.10.5-098, APP-5.2.10.10.5-099, APP-5.2.10.10.5-100, APP-5.2.10.10.5-101, APP-5.2.10.10.5-103, APP-5.2.10.10.5-104, APP-5.2.10.10.5-105, APP-5.2.10.10.5-106, APP-5.2.10.10.5-107, APP-5.2.10.10.5-108, APP-5.2.10.10.5-109, APP-5.2.10.10.5-110, APP-5.2.10.10.5-111, APP-5.2.10.10.5-114, APP-5.2.10.10.5-115, APP-5.2.10.10.5-116, APP-5.2.10.10.5-117, APP-5.2.10.10.5-118, APP-5.2.10.10.5-119, APP-5.2.10.10.5-120, APP-5.2.10.10.5-121, APP-5.2.10.10.5-122, APP-5.2.10.10.5-123, APP-5.2.10.10.5-124, APP-5.2.10.10.5-125, APP-5.2.10.10.5-126, APP-5.2.10.10.5-130, APP-5.2.10.10.5-131, APP-5.2.10.10.5-132, APP-5.2.10.10.5-133, APP-5.2.10.10.5-134, APP-5.2.10.10.5-135, APP-5.2.10.10.5-136, APP-5.2.10.10.5-137, APP-5.2.10.10.5-138, APP-5.2.10.10.5-139, APP-5.2.10.10.5-140, APP-5.2.10.10.5-141, APP-5.2.10.10.5-142, APP-5.2.10.10.5-143, APP-5.2.10.10.5-144, APP-5.2.10.10.5-145, APP-5.2.10.10.5-146, APP-5.2.10.10.5-147, APP-5.2.10.10.5-148, APP-5.2.10.10.5-149, APP-5.2.10.10.5-150, APP-5.2.10.10.5-151, APP-5.2.10.10.5-152, APP-5.2.10.10.5-153, APP-5.2.10.10.5-154, APP-5.2.10.10.5-156, APP-5.2.10.10.5-157, APP-5.2.10.10.5-159, APP-5.2.10.10.5-160, APP-5.2.10.10.5-161, APP-5.2.10.10.5-163, APP-5.2.6.4.6-008, APP-5.2.6.4.6-062, APP-5.2.4.1-001, APP-5.2.11.1.1-043, APP-5.2.11.1.1-052
#[test]
fn credentials_are_set_and_read() {
    let mut t = setup(keypad());
    let admin = t.admin;
    let who = Some((1, admin));
    let add = data_operation::ADD;
    let modify = data_operation::MODIFY;
    // A new credential for a new user: the first free user slot.
    t.add_user(1, None);
    let r = t.set_cred(
        add,
        credential::PIN,
        1,
        b"1111",
        None,
        Some(user_status::OCCUPIED_DISABLED),
        Some(user_type::NON_ACCESS),
    );
    assert_eq!(r, st(vec![(0, u(0)), (1, u(2)), (2, u(2))]));
    assert_eq!(
        t.last(event::LOCK_USER_CHANGE),
        user_change(data_type::PIN, add, Some(2), who, Some(1))
    );
    let g = t.get_user(2);
    assert_eq!(field(&g, 3), u(user_status::OCCUPIED_DISABLED.into()));
    assert_eq!(field(&g, 4), u(user_type::NON_ACCESS.into()));
    assert_eq!(field(&g, 6), creds(&[(credential::PIN, 1)]));
    assert_eq!(field(&g, 7), u(1));
    // Defaults for a new user.
    let r = t.set_cred(add, credential::PIN, 3, b"3333", None, None, None);
    assert_eq!(field(&r, 1), u(3));
    let g = t.get_user(3);
    assert_eq!(field(&g, 3), u(user_status::OCCUPIED_ENABLED.into()));
    assert_eq!(field(&g, 4), u(user_type::UNRESTRICTED.into()));
    // Not as a programming user.
    let r = t.set_cred(
        add,
        credential::PIN,
        4,
        b"4444",
        None,
        None,
        Some(user_type::PROGRAMMING),
    );
    assert_eq!(field(&r, 0), u(INVALID));
    // Added to an existing user: UserIndex null in the response.
    let r = t.set_cred(add, credential::PIN, 2, b"2222", Some(1), None, None);
    assert_eq!(r, st(vec![(0, u(0)), (1, Value::Null), (2, u(4))]));
    assert_eq!(
        t.last(event::LOCK_USER_CHANGE),
        user_change(data_type::PIN, add, Some(1), who, Some(2))
    );
    // With a status or type for an existing user; an occupied slot; a
    // duplicate code; out of range; the wrong length.
    let r = t.set_cred(add, credential::PIN, 4, b"4444", Some(1), Some(1), None);
    assert_eq!(field(&r, 0), u(INVALID));
    let r = t.set_cred(add, credential::PIN, 1, b"4444", Some(1), None, None);
    assert_eq!(field(&r, 0), u(dl::cluster_status::OCCUPIED.into()));
    assert_eq!(field(&r, 1), Value::Null);
    let r = t.set_cred(add, credential::PIN, 4, b"1111", Some(1), None, None);
    assert_eq!(field(&r, 0), u(dl::cluster_status::DUPLICATE.into()));
    let r = t.set_cred(add, credential::PIN, 6, b"6666", Some(1), None, None);
    assert_eq!(field(&r, 0), u(INVALID));
    let r = t.set_cred(add, credential::PIN, 0, b"6666", Some(1), None, None);
    assert_eq!(field(&r, 0), u(INVALID));
    let r = t.set_cred(add, credential::PIN, 4, b"123", Some(1), None, None);
    assert_eq!(field(&r, 0), u(INVALID));
    let r = t.set_cred(add, credential::PIN, 4, b"123456789", Some(1), None, None);
    assert_eq!(field(&r, 0), u(INVALID));
    let r = t.set_cred(add, credential::RFID, 1, b"12345678", Some(1), None, None);
    assert_eq!(field(&r, 0), u(INVALID));
    let r = t.set_cred(add, credential::PIN, 4, b"4444", Some(4), None, None);
    assert_eq!(field(&r, 0), u(INVALID));
    // Up to NumberOfCredentialsSupportedPerUser (2) per user.
    t.set_cred(add, credential::PIN, 4, b"4444", Some(1), None, None);
    let r = t.set_cred(add, credential::PIN, 5, b"5555", Some(1), None, None);
    assert_eq!(field(&r, 0), u(EXHAUSTED));
    // Every user slot taken.
    t.add_user(4, None);
    let r = t.set_cred(add, credential::PIN, 5, b"5555", None, None, None);
    assert_eq!(field(&r, 0), u(EXHAUSTED));
    // Modify: the user's own slot, no status or type.
    let r = t.set_cred(modify, credential::PIN, 2, b"2020", Some(1), None, None);
    assert_eq!(r, st(vec![(0, u(0)), (1, Value::Null), (2, u(5))]));
    assert_eq!(
        t.last(event::LOCK_USER_CHANGE),
        user_change(data_type::PIN, modify, Some(1), who, Some(2))
    );
    let r = t.set_cred(modify, credential::PIN, 3, b"3030", Some(1), None, None);
    assert_eq!(field(&r, 0), u(dl::cluster_status::OCCUPIED.into()));
    let r = t.set_cred(modify, credential::PIN, 5, b"5050", Some(1), None, None);
    assert_eq!(field(&r, 0), u(INVALID));
    let r = t.set_cred(modify, credential::PIN, 2, b"2020", Some(1), Some(1), None);
    assert_eq!(field(&r, 0), u(INVALID));
    let r = t.set_cred(modify, credential::PIN, 2, b"2020", None, None, None);
    assert_eq!(field(&r, 0), u(INVALID));
    // The ProgrammingPIN was set at the lock: no fabric made it, so none
    // may change it; it is never added.
    let r = t.set_cred(
        modify,
        credential::PROGRAMMING_PIN,
        0,
        b"8888",
        None,
        None,
        Some(user_type::PROGRAMMING),
    );
    assert_eq!(field(&r, 0), u(INVALID));
    assert_eq!(field(&r, 2), Value::Null);
    let r = t.set_cred(
        add,
        credential::PROGRAMMING_PIN,
        0,
        b"8888",
        None,
        None,
        Some(user_type::PROGRAMMING),
    );
    assert_eq!(field(&r, 0), u(INVALID));
    let r = t.set_cred(
        modify,
        credential::PROGRAMMING_PIN,
        1,
        b"8888",
        None,
        None,
        Some(user_type::PROGRAMMING),
    );
    assert_eq!(field(&r, 0), u(INVALID));
    // GetCredentialStatus.
    let r = ok(t.call(
        cmd::GET_CREDENTIAL_STATUS,
        st(vec![(0, cred(credential::PIN, 2))]),
    ));
    assert_eq!(
        r,
        st(vec![
            (0, Value::Bool(true)),
            (1, u(1)),
            (2, u(1)),
            (3, u(1)),
            (4, u(3)),
        ])
    );
    let r = ok(t.call(
        cmd::GET_CREDENTIAL_STATUS,
        st(vec![(0, cred(credential::PIN, 5))]),
    ));
    assert_eq!(
        r,
        st(vec![
            (0, Value::Bool(false)),
            (1, Value::Null),
            (2, Value::Null),
            (3, Value::Null),
            (4, Value::Null),
        ])
    );
    let r = ok(t.call(
        cmd::GET_CREDENTIAL_STATUS,
        st(vec![(0, cred(credential::PROGRAMMING_PIN, 0))]),
    ));
    assert_eq!(
        r,
        st(vec![
            (0, Value::Bool(true)),
            (1, Value::Null),
            (2, Value::Null),
            (3, Value::Null),
            (4, Value::Null),
        ])
    );
    for c in [
        cred(credential::PIN, 6),
        cred(credential::RFID, 1),
        cred(credential::PROGRAMMING_PIN, 1),
    ] {
        assert_eq!(
            t.call(cmd::GET_CREDENTIAL_STATUS, st(vec![(0, c)]))
                .unwrap_err()
                .status,
            Status::INVALID_COMMAND
        );
    }
    // The thing hears of each credential set.
    assert!(t.effects().contains(&DoorLockEffect::CredentialSet {
        kind: credential::PIN,
        index: 2,
        user: Some(1),
        data: b"2020".to_vec(),
    }));
}

// ClearCredential: one, all of a type, all of every type but the
// ProgrammingPIN; a user left without credentials is cleared with an
// event of its own.
// req: APP-5.2.10.10.5-166, APP-5.2.10.10.5-167, APP-5.2.10.10.5-168, APP-5.2.10.10.5-169, APP-5.2.10.10.5-170, APP-5.2.10.10.5-171, APP-5.2.10.10.5-172, APP-5.2.10.10.5-173, APP-5.2.10.10.5-174, APP-5.2.10.10.5-175, APP-5.2.10.10.5-176, APP-5.2.10.10.5-177, APP-5.2.10.10.5-178, APP-5.2.10.10.5-179, APP-5.2.10.10.5-180, APP-5.2.10.10.5-181, APP-5.2.10.10.5-182, APP-5.2.10.10.5-183, APP-5.2.11.1.1-053
#[test]
fn credentials_are_cleared_with_users_left_without_any() {
    let mut t = setup(keypad());
    let who = Some((1, t.admin));
    let add = data_operation::ADD;
    let clear = data_operation::CLEAR;
    t.set_cred(add, credential::PIN, 1, b"1111", None, None, None);
    t.set_cred(add, credential::PIN, 2, b"2222", Some(1), None, None);
    t.set_cred(add, credential::PIN, 3, b"3333", None, None, None);
    let clear_one = |k: u8, i: u64| st(vec![(0, cred(k, i))]);
    assert_eq!(
        t.status(
            cmd::CLEAR_CREDENTIAL,
            clear_one(credential::PROGRAMMING_PIN, 0)
        ),
        Status::INVALID_COMMAND
    );
    assert_eq!(
        t.status(cmd::CLEAR_CREDENTIAL, clear_one(credential::PIN, 6)),
        Status::INVALID_COMMAND
    );
    // One of user 1's two: the user stays.
    let before = t.events(event::LOCK_USER_CHANGE).len();
    assert_eq!(
        t.status(cmd::CLEAR_CREDENTIAL, clear_one(credential::PIN, 2)),
        Status::SUCCESS
    );
    let evs = t.events(event::LOCK_USER_CHANGE);
    assert_eq!(evs.len(), before + 1);
    assert_eq!(
        evs[before].1,
        user_change(data_type::PIN, clear, Some(1), who, Some(2))
    );
    assert_eq!(field(&t.get_user(1), 6), creds(&[(credential::PIN, 1)]));
    // Its last: the user goes too.
    assert_eq!(
        t.status(cmd::CLEAR_CREDENTIAL, clear_one(credential::PIN, 1)),
        Status::SUCCESS
    );
    let evs = t.events(event::LOCK_USER_CHANGE);
    assert_eq!(evs.len(), before + 3);
    assert_eq!(
        evs[before + 1].1,
        user_change(data_type::PIN, clear, Some(1), who, Some(1))
    );
    assert_eq!(
        evs[before + 2].1,
        user_change(data_type::USER_INDEX, clear, Some(1), who, Some(1))
    );
    assert_eq!(field(&t.get_user(1), 3), Value::Null);
    // Every PIN.
    t.set_cred(add, credential::PIN, 4, b"4444", Some(2), None, None);
    assert_eq!(
        t.status(cmd::CLEAR_CREDENTIAL, clear_one(credential::PIN, 0xFFFE)),
        Status::SUCCESS
    );
    let evs = t.events(event::LOCK_USER_CHANGE);
    assert_eq!(
        evs[before + 4].1,
        user_change(data_type::PIN, clear, None, who, Some(0xFFFE))
    );
    assert_eq!(
        evs[before + 5].1,
        user_change(data_type::USER_INDEX, clear, Some(2), who, Some(2))
    );
    assert_eq!(evs.len(), before + 6);
    assert_eq!(field(&t.get_user(2), 3), Value::Null);
    // Every type: the ProgrammingPIN stays.
    t.set_cred(add, credential::PIN, 1, b"1111", None, None, None);
    assert_eq!(
        t.status(cmd::CLEAR_CREDENTIAL, st(vec![(0, Value::Null)])),
        Status::SUCCESS
    );
    let evs = t.events(event::LOCK_USER_CHANGE);
    assert_eq!(
        evs[before + 7].1,
        user_change(data_type::PIN, clear, None, who, Some(0xFFFE))
    );
    assert_eq!(
        evs[before + 8].1,
        user_change(data_type::USER_INDEX, clear, Some(1), who, Some(1))
    );
    let r = ok(t.call(
        cmd::GET_CREDENTIAL_STATUS,
        st(vec![(0, cred(credential::PROGRAMMING_PIN, 0))]),
    ));
    assert_eq!(field(&r, 0), Value::Bool(true));
}

// ----- schedules -------------------------------------------------------

/// Unix seconds of 2026-12-14 (a Monday) 10:00 UTC.
const MONDAY_10: u64 = 1_797_242_400;
const UNIX_TO_MATTER: u64 = 946_684_800;

fn clock(t: &mut T, unix: u64) {
    let now = t.w.now;
    t.w.node
        .set_wall_clock(
            Some((SystemTime::UNIX_EPOCH + Duration::from_secs(unix), 0)),
            now,
        )
        .unwrap();
}

fn scheduled() -> Config {
    let mut c = keypad();
    c.week_day_schedules = Some(2);
    c.year_day_schedules = Some(2);
    c.holiday_schedules = Some(2);
    c.pin.as_mut().unwrap().require_for_remote = false;
    c
}

fn week(i: u64, user: u64, days: u64, sh: u64, sm: u64, eh: u64, em: u64) -> Value {
    st(vec![
        (0, u(i)),
        (1, u(user)),
        (2, u(days)),
        (3, u(sh)),
        (4, u(sm)),
        (5, u(eh)),
        (6, u(em)),
    ])
}

fn keypad_unlock(t: &mut T, code: &[u8]) -> bool {
    t.report(attr::LOCK_STATE, u(lock_state::LOCKED.into()));
    t.activity(Activity::Presented {
        operation: operation::UNLOCK,
        source: source::KEYPAD,
        credentials: vec![(credential::PIN, code.to_vec())],
    })
    .unwrap();
    t.lock_state() == u(lock_state::UNLOCKED.into())
}

// Week day schedules: set, read, cleared; a schedule-restricted user
// gets in only inside one, up to 23:59:59 for a schedule ending 23:59,
// and never while the time is unknown.
// req: APP-5.2.10.1.1-006, APP-5.2.10.1.1-007, APP-5.2.10.1.1-008, APP-5.2.10.1.1-009, APP-5.2.10.1.1-010, APP-5.2.10.1.1-011, APP-5.2.10.1.1-012, APP-5.2.10.1.1-013, APP-5.2.10.1.1-014, APP-5.2.10.1.1-015, APP-5.2.10.1.1-016, APP-5.2.10.1.1-017, APP-5.2.10.1.1-018, APP-5.2.10.1.1-019, APP-5.2.10.1.1-020, APP-5.2.10.1.1-021, APP-5.2.10.1.1-022, APP-5.2.10.1.1-023, APP-5.2.10.1.1-024, APP-5.2.10.1.1-025, APP-5.2.10.1.1-026, APP-5.2.10.1.1-027, APP-5.2.10.1.1-028, APP-5.2.10.1.1-029, APP-5.2.10.1.1-030, APP-5.2.6.1-001, APP-5.2.6.4.6-052, APP-5.2.6.4.6-053, APP-5.2.6.4.6-054, APP-5.2.6.4.6-055
#[test]
fn week_day_schedules_restrict_their_users() {
    let mut t = setup(scheduled());
    let who = Some((1, t.admin));
    t.add_user(1, Some(user_type::SCHEDULE_RESTRICTED));
    t.add_pin(1, b"1234", Some(1));
    // No schedule yet: denied, Restricted.
    clock(&mut t, MONDAY_10);
    assert!(!keypad_unlock(&mut t, b"1234"));
    assert_eq!(
        field(&t.last(event::LOCK_OPERATION_ERROR), 2),
        u(error::RESTRICTED.into())
    );
    // Monday 09:00 to 17:00.
    assert_eq!(
        t.status(cmd::SET_WEEK_DAY_SCHEDULE, week(1, 1, 0b10, 9, 0, 17, 0)),
        Status::SUCCESS
    );
    assert_eq!(
        t.last(event::LOCK_USER_CHANGE),
        user_change(
            data_type::WEEK_DAY_SCHEDULE,
            data_operation::ADD,
            Some(1),
            who,
            Some(1)
        )
    );
    for bad in [
        week(0, 1, 0b10, 9, 0, 17, 0),
        week(3, 1, 0b10, 9, 0, 17, 0),
        week(1, 0, 0b10, 9, 0, 17, 0),
        week(1, 1, 0x80, 9, 0, 17, 0),
        week(1, 1, 0b10, 24, 0, 17, 0),
        week(1, 1, 0b10, 9, 60, 17, 0),
        week(1, 1, 0b10, 9, 0, 8, 0),
        week(1, 1, 0b10, 9, 30, 9, 30),
    ] {
        assert_eq!(
            t.status(cmd::SET_WEEK_DAY_SCHEDULE, bad.clone()),
            Status::INVALID_COMMAND,
            "{bad:?}"
        );
    }
    // A user that does not exist.
    assert_eq!(
        t.status(cmd::SET_WEEK_DAY_SCHEDULE, week(1, 2, 0b10, 9, 0, 17, 0)),
        Status::FAILURE
    );
    let r = ok(t.call(cmd::GET_WEEK_DAY_SCHEDULE, st(vec![(0, u(1)), (1, u(1))])));
    assert_eq!(
        r,
        st(vec![
            (0, u(1)),
            (1, u(1)),
            (2, u(0)),
            (3, u(0b10)),
            (4, u(9)),
            (5, u(0)),
            (6, u(17)),
            (7, u(0)),
        ])
    );
    let r = ok(t.call(cmd::GET_WEEK_DAY_SCHEDULE, st(vec![(0, u(2)), (1, u(1))])));
    assert_eq!(r, st(vec![(0, u(2)), (1, u(1)), (2, u(0x8B))]));
    let r = ok(t.call(cmd::GET_WEEK_DAY_SCHEDULE, st(vec![(0, u(1)), (1, u(2))])));
    assert_eq!(r, st(vec![(0, u(1)), (1, u(2)), (2, u(0x8B))]));
    let r = ok(t.call(cmd::GET_WEEK_DAY_SCHEDULE, st(vec![(0, u(3)), (1, u(1))])));
    assert_eq!(r, st(vec![(0, u(3)), (1, u(1)), (2, u(INVALID))]));
    // Inside, Monday 10:00: granted.
    assert!(keypad_unlock(&mut t, b"1234"));
    // Outside, Monday 18:00, and on Tuesday: denied.
    clock(&mut t, MONDAY_10 + 8 * 3600);
    assert!(!keypad_unlock(&mut t, b"1234"));
    clock(&mut t, MONDAY_10 + 24 * 3600);
    assert!(!keypad_unlock(&mut t, b"1234"));
    // A schedule ending at 23:59 runs to 23:59:59.
    assert_eq!(
        t.status(cmd::SET_WEEK_DAY_SCHEDULE, week(2, 1, 0b10, 20, 0, 23, 59)),
        Status::SUCCESS
    );
    clock(&mut t, MONDAY_10 + 13 * 3600 + 59 * 60 + 30);
    assert!(keypad_unlock(&mut t, b"1234"));
    // The time unknown: denied.
    let now = t.w.now;
    t.w.node.set_wall_clock(None, now).unwrap();
    assert!(!keypad_unlock(&mut t, b"1234"));
    // Cleared one, then all.
    assert_eq!(
        t.status(cmd::CLEAR_WEEK_DAY_SCHEDULE, st(vec![(0, u(1)), (1, u(1))])),
        Status::SUCCESS
    );
    let r = ok(t.call(cmd::GET_WEEK_DAY_SCHEDULE, st(vec![(0, u(1)), (1, u(1))])));
    assert_eq!(field(&r, 2), u(0x8B));
    assert_eq!(
        t.status(
            cmd::CLEAR_WEEK_DAY_SCHEDULE,
            st(vec![(0, u(0xFE)), (1, u(1))])
        ),
        Status::SUCCESS
    );
    assert_eq!(
        t.last(event::LOCK_USER_CHANGE),
        user_change(
            data_type::WEEK_DAY_SCHEDULE,
            data_operation::CLEAR,
            Some(1),
            who,
            Some(0xFFFE)
        )
    );
    let r = ok(t.call(cmd::GET_WEEK_DAY_SCHEDULE, st(vec![(0, u(2)), (1, u(1))])));
    assert_eq!(field(&r, 2), u(0x8B));
    assert_eq!(
        t.status(cmd::CLEAR_WEEK_DAY_SCHEDULE, st(vec![(0, u(0)), (1, u(1))])),
        Status::INVALID_COMMAND
    );
}

// Year day schedules, and the two kinds together for a
// schedule-restricted user: both must let the user in.
// req: APP-5.2.10.1.1-031, APP-5.2.10.1.1-032, APP-5.2.10.1.1-033, APP-5.2.10.1.1-034, APP-5.2.10.1.1-035, APP-5.2.10.1.1-036, APP-5.2.10.10.1-001, APP-5.2.10.10.2-001, APP-5.2.10.10.3-001, APP-5.2.10.10.3-002, APP-5.2.10.10.3-003, APP-5.2.10.10.4-001, APP-5.2.10.10.5-001, APP-5.2.10.10.5-002, APP-5.2.10.10.5-004, APP-5.2.10.10.5-005, APP-5.2.10.10.5-006, APP-5.2.6.4.6-056, APP-5.2.6.4.6-057
#[test]
fn year_day_schedules_restrict_their_users() {
    let mut t = setup(scheduled());
    let who = Some((1, t.admin));
    t.add_user(1, Some(user_type::SCHEDULE_RESTRICTED));
    t.add_pin(1, b"1234", Some(1));
    clock(&mut t, MONDAY_10);
    let local = MONDAY_10 - UNIX_TO_MATTER;
    let year =
        |i: u64, user: u64, s: u64, e: u64| st(vec![(0, u(i)), (1, u(user)), (2, u(s)), (3, u(e))]);
    assert_eq!(
        t.status(
            cmd::SET_YEAR_DAY_SCHEDULE,
            year(1, 1, local - 3600, local + 3600)
        ),
        Status::SUCCESS
    );
    assert_eq!(
        t.last(event::LOCK_USER_CHANGE),
        user_change(
            data_type::YEAR_DAY_SCHEDULE,
            data_operation::ADD,
            Some(1),
            who,
            Some(1)
        )
    );
    assert_eq!(
        t.status(cmd::SET_YEAR_DAY_SCHEDULE, year(1, 1, local, local)),
        Status::INVALID_COMMAND
    );
    assert_eq!(
        t.status(cmd::SET_YEAR_DAY_SCHEDULE, year(3, 1, local, local + 1)),
        Status::INVALID_COMMAND
    );
    let r = ok(t.call(cmd::GET_YEAR_DAY_SCHEDULE, st(vec![(0, u(1)), (1, u(1))])));
    assert_eq!(
        r,
        st(vec![
            (0, u(1)),
            (1, u(1)),
            (2, u(0)),
            (3, u(local - 3600)),
            (4, u(local + 3600))
        ])
    );
    let r = ok(t.call(cmd::GET_YEAR_DAY_SCHEDULE, st(vec![(0, u(2)), (1, u(1))])));
    assert_eq!(r, st(vec![(0, u(2)), (1, u(1)), (2, u(0x8B))]));
    let r = ok(t.call(cmd::GET_YEAR_DAY_SCHEDULE, st(vec![(0, u(0)), (1, u(1))])));
    assert_eq!(r, st(vec![(0, u(0)), (1, u(1)), (2, u(INVALID))]));
    // Inside the year day schedule only: granted.
    assert!(keypad_unlock(&mut t, b"1234"));
    // With a week day schedule too, both must hold: Tuesdays only.
    assert_eq!(
        t.status(cmd::SET_WEEK_DAY_SCHEDULE, week(1, 1, 0b100, 0, 0, 23, 59)),
        Status::SUCCESS
    );
    assert!(!keypad_unlock(&mut t, b"1234"));
    assert_eq!(
        t.status(cmd::SET_WEEK_DAY_SCHEDULE, week(1, 1, 0b110, 0, 0, 23, 59)),
        Status::SUCCESS
    );
    assert!(keypad_unlock(&mut t, b"1234"));
    // Two hours later the year day schedule is over.
    clock(&mut t, MONDAY_10 + 7200);
    assert!(!keypad_unlock(&mut t, b"1234"));
    assert_eq!(
        t.status(
            cmd::CLEAR_YEAR_DAY_SCHEDULE,
            st(vec![(0, u(0xFE)), (1, u(1))])
        ),
        Status::SUCCESS
    );
    assert_eq!(
        t.last(event::LOCK_USER_CHANGE),
        user_change(
            data_type::YEAR_DAY_SCHEDULE,
            data_operation::CLEAR,
            Some(1),
            who,
            Some(0xFFFE)
        )
    );
    let r = ok(t.call(cmd::GET_YEAR_DAY_SCHEDULE, st(vec![(0, u(1)), (1, u(1))])));
    assert_eq!(field(&r, 2), u(0x8B));
    // A cleared user takes its schedules with it.
    assert_eq!(
        t.status(cmd::CLEAR_USER, st(vec![(0, u(1))])),
        Status::SUCCESS
    );
    t.add_user(1, None);
    let r = ok(t.call(cmd::GET_WEEK_DAY_SCHEDULE, st(vec![(0, u(1)), (1, u(1))])));
    assert_eq!(field(&r, 2), u(0x8B));
}

// Holiday schedules set the operating mode while they last; set, read
// and cleared; FAILURE to read on a lock that holds none.
// req: APP-5.2.10.10.5-007, APP-5.2.10.10.5-008, APP-5.2.10.10.5-009, APP-5.2.10.10.5-010, APP-5.2.10.10.5-011, APP-5.2.10.10.5-012, APP-5.2.10.10.5-013, APP-5.2.10.10.5-014, APP-5.2.10.10.5-015, APP-5.2.10.10.5-016, APP-5.2.10.10.5-017, APP-5.2.10.10.5-019, APP-5.2.10.10.5-020, APP-5.2.10.10.5-022, APP-5.2.10.10.5-024
#[test]
fn holiday_schedules_set_the_operating_mode() {
    let mut t = setup(scheduled());
    clock(&mut t, MONDAY_10);
    let local = MONDAY_10 - UNIX_TO_MATTER;
    let holiday =
        |i: u64, s: u64, e: u64, m: u8| st(vec![(0, u(i)), (1, u(s)), (2, u(e)), (3, u(m.into()))]);
    // Starting in a minute, for an hour.
    assert_eq!(
        t.status(
            cmd::SET_HOLIDAY_SCHEDULE,
            holiday(1, local + 60, local + 3660, operating_mode::VACATION)
        ),
        Status::SUCCESS
    );
    assert_eq!(
        t.last(event::LOCK_USER_CHANGE),
        user_change(
            data_type::HOLIDAY_SCHEDULE,
            data_operation::ADD,
            None,
            Some((1, t.admin)),
            Some(1)
        )
    );
    assert_eq!(
        t.status(
            cmd::SET_HOLIDAY_SCHEDULE,
            holiday(1, local, local, operating_mode::VACATION)
        ),
        Status::INVALID_COMMAND
    );
    assert_eq!(
        t.status(cmd::SET_HOLIDAY_SCHEDULE, holiday(1, local, local + 1, 5)),
        Status::INVALID_COMMAND
    );
    assert_eq!(
        t.status(cmd::SET_HOLIDAY_SCHEDULE, holiday(3, local, local + 1, 0)),
        Status::INVALID_COMMAND
    );
    let r = ok(t.call(cmd::GET_HOLIDAY_SCHEDULE, st(vec![(0, u(1))])));
    assert_eq!(
        r,
        st(vec![
            (0, u(1)),
            (1, u(0)),
            (2, u(local + 60)),
            (3, u(local + 3660)),
            (4, u(operating_mode::VACATION.into())),
        ])
    );
    let r = ok(t.call(cmd::GET_HOLIDAY_SCHEDULE, st(vec![(0, u(2))])));
    assert_eq!(r, st(vec![(0, u(2)), (1, u(0x8B))]));
    let r = ok(t.call(cmd::GET_HOLIDAY_SCHEDULE, st(vec![(0, u(9))])));
    assert_eq!(r, st(vec![(0, u(9)), (1, u(INVALID))]));
    assert_eq!(t.rd(attr::OPERATING_MODE), u(0));
    t.advance(60);
    assert_eq!(
        t.rd(attr::OPERATING_MODE),
        u(operating_mode::VACATION.into())
    );
    t.advance(3600);
    assert_eq!(t.rd(attr::OPERATING_MODE), u(operating_mode::NORMAL.into()));
    // Cleared while in force: the mode returns.
    assert_eq!(
        t.status(
            cmd::SET_HOLIDAY_SCHEDULE,
            holiday(2, local, local + 7200, operating_mode::PASSAGE)
        ),
        Status::SUCCESS
    );
    assert_eq!(
        t.rd(attr::OPERATING_MODE),
        u(operating_mode::PASSAGE.into())
    );
    assert_eq!(
        t.status(cmd::CLEAR_HOLIDAY_SCHEDULE, st(vec![(0, u(0xFE))])),
        Status::SUCCESS
    );
    assert_eq!(t.rd(attr::OPERATING_MODE), u(operating_mode::NORMAL.into()));
    assert_eq!(field(&t.last(event::LOCK_USER_CHANGE), 6), u(0xFFFE));
    assert_eq!(
        t.status(cmd::CLEAR_HOLIDAY_SCHEDULE, st(vec![(0, u(0))])),
        Status::INVALID_COMMAND
    );
    // None held: FAILURE.
    let mut c = scheduled();
    c.holiday_schedules = Some(0);
    let mut z = setup(c);
    let r = ok(z.call(cmd::GET_HOLIDAY_SCHEDULE, st(vec![(0, u(1))])));
    assert_eq!(r, st(vec![(0, u(1)), (1, u(1))]));
}

// ----- user types ------------------------------------------------------

fn typed() -> Config {
    let mut c = scheduled();
    c.pin.as_mut().unwrap().users = 10;
    c.pin.as_mut().unwrap().require_for_remote = true;
    let mut us = dl::Users::new(10, 2);
    us.expiring_user_timeout = Some(1);
    c.users = Some(us);
    c
}

fn restarted(t: T, cfg: Config) -> T {
    let mut w = t.w.restart();
    let n = expose(&mut w, device(cfg));
    assert_eq!(n, t.n);
    let a = w.admin();
    w.admins[a].join_fabric(&mut support::drbg());
    let c = w.case(a, NODE).expect("CASE");
    assert_eq!(w.admins[a].node_id, t.admin);
    w.node.take_effects();
    T {
        w,
        a,
        c,
        n,
        admin: t.admin,
    }
}

fn status_of(t: &mut T, user: u64) -> Value {
    field(&t.get_user(user), 3)
}

// What each user type does at the keypad and remotely: non-access users
// are only noted, forced users open with a silent alarm, disposable users
// open once, expiring users for the timeout after first use (kept across
// a restart), remote-only users never at the keypad, and the deprecated-
// style schedule users only within their own kind of schedule. Events of
// local actions carry no fabric and no node.
// req: APP-5.2.6.4.6-035, APP-5.2.6.4.6-036, APP-5.2.6.4.6-037, APP-5.2.6.4.6-038, APP-5.2.6.4.6-039, APP-5.2.6.4.6-040, APP-5.2.6.4.6-041, APP-5.2.6.4.6-042, APP-5.2.6.4.6-043, APP-5.2.6.4.6-044, APP-5.2.6.4.6-045, APP-5.2.6.4.6-046, APP-5.2.6.4.6-047, APP-5.2.6.4.6-048, APP-5.2.6.4.6-049, APP-5.2.6.4.6-050, APP-5.2.6.4.6-051, APP-5.2.6.4.6-058, APP-5.2.9.26.6-021, APP-5.2.11.1.1-017, APP-5.2.11.1.1-020, APP-5.2.11.1.1-031, APP-5.2.11.1.1-034, APP-5.2.11.1.1-046, APP-5.2.11.1.1-049
#[test]
fn user_types_shape_access() {
    let mut t = setup(typed());
    clock(&mut t, MONDAY_10);
    let kinds = [
        (1, user_type::NON_ACCESS),
        (2, user_type::FORCED),
        (3, user_type::DISPOSABLE),
        (4, user_type::EXPIRING),
        (5, user_type::REMOTE_ONLY),
    ];
    for (i, k) in kinds {
        t.add_user(i, Some(k));
        t.add_pin(i, format!("{i}{i}{i}{i}").as_bytes(), Some(i));
    }
    // The year day, week day and programming types are outside SetUser's
    // constraint: they are made at the lock.
    let local = [
        (6, user_type::YEAR_DAY_SCHEDULE),
        (7, user_type::WEEK_DAY_SCHEDULE),
        (8, user_type::PROGRAMMING),
    ];
    for (i, k) in local {
        let f = vec![
            (0, u(data_operation::ADD.into())),
            (1, u(i)),
            (2, Value::Null),
            (3, Value::Null),
            (4, Value::Null),
            (5, u(k.into())),
            (6, Value::Null),
        ];
        assert_eq!(t.status(cmd::SET_USER, st(f)), Status::INVALID_COMMAND);
        t.activity(Activity::UserProgrammed {
            source: source::KEYPAD,
            index: i as u16,
            name: format!("local{i}"),
            unique_id: None,
            status: user_status::OCCUPIED_ENABLED,
            kind: k,
            rule: dl::rule::SINGLE,
        })
        .unwrap();
        t.activity(Activity::CredentialProgrammed {
            source: source::KEYPAD,
            kind: credential::PIN,
            index: i as u16,
            user: Some(i as u16),
            data: format!("{i}{i}{i}{i}").into_bytes(),
        })
        .unwrap();
        assert_eq!(field(&t.get_user(i), 4), u(k.into()));
    }
    // Non-access: noted, not opened; the event names no fabric or node.
    assert!(!keypad_unlock(&mut t, b"1111"));
    assert_eq!(
        t.last(event::LOCK_OPERATION),
        lock_event(
            operation::NON_ACCESS_USER_EVENT,
            source::KEYPAD,
            Some(1),
            None,
            creds(&[(credential::PIN, 1)])
        )
    );
    // Forced: opened, a forced-user event and alarm.
    assert!(keypad_unlock(&mut t, b"2222"));
    assert_eq!(
        field(&t.last(event::LOCK_OPERATION), 0),
        u(operation::FORCED_USER_EVENT.into())
    );
    assert_eq!(
        field(&t.last(event::DOOR_LOCK_ALARM), 0),
        u(alarm::FORCED_USER.into())
    );
    // Disposable: once, then disabled by the lock itself.
    assert!(keypad_unlock(&mut t, b"3333"));
    assert_eq!(
        status_of(&mut t, 3),
        u(user_status::OCCUPIED_DISABLED.into())
    );
    let ch = t.last(event::LOCK_USER_CHANGE);
    assert_eq!(field(&ch, 1), u(data_operation::MODIFY.into()));
    assert_eq!(field(&ch, 2), u(source::UNSPECIFIED.into()));
    assert_eq!(field(&ch, 3), u(3));
    assert_eq!(field(&ch, 4), Value::Null);
    assert_eq!(field(&ch, 5), Value::Null);
    assert!(!keypad_unlock(&mut t, b"3333"));
    let (p, e) = t
        .events(event::LOCK_OPERATION_ERROR)
        .last()
        .unwrap()
        .clone();
    assert_eq!(p, Priority::Critical);
    assert_eq!(field(&e, 2), u(error::DISABLED_USER_DENIED.into()));
    assert_eq!(field(&e, 4), Value::Null);
    assert_eq!(field(&e, 5), Value::Null);
    // Expiring: a minute from first use, the restart not counted.
    assert!(keypad_unlock(&mut t, b"4444"));
    t.advance(30);
    assert!(keypad_unlock(&mut t, b"4444"));
    // Off for ten seconds: the time it was off counts.
    let mut t = restarted(t, typed());
    clock(&mut t, MONDAY_10 + 40);
    t.advance(15);
    assert_eq!(
        status_of(&mut t, 4),
        u(user_status::OCCUPIED_ENABLED.into())
    );
    t.advance(10);
    assert_eq!(
        status_of(&mut t, 4),
        u(user_status::OCCUPIED_DISABLED.into())
    );
    assert!(!keypad_unlock(&mut t, b"4444"));
    // Remote only: refused at the keypad, served remotely.
    assert!(!keypad_unlock(&mut t, b"5555"));
    assert_eq!(
        field(&t.last(event::LOCK_OPERATION_ERROR), 2),
        u(error::INVALID_CREDENTIAL.into())
    );
    t.report(attr::LOCK_STATE, u(lock_state::LOCKED.into()));
    assert_eq!(t.status(cmd::UNLOCK_DOOR, pin(b"5555")), Status::SUCCESS);
    // Year day schedule user: a week day schedule does not count.
    assert_eq!(
        t.status(cmd::SET_WEEK_DAY_SCHEDULE, week(1, 6, 0x7F, 0, 0, 23, 59)),
        Status::SUCCESS
    );
    assert!(!keypad_unlock(&mut t, b"6666"));
    let local = MONDAY_10 + 65 - UNIX_TO_MATTER;
    let year = st(vec![
        (0, u(1)),
        (1, u(6)),
        (2, u(local - 60)),
        (3, u(local + 3600)),
    ]);
    assert_eq!(t.status(cmd::SET_YEAR_DAY_SCHEDULE, year), Status::SUCCESS);
    assert!(keypad_unlock(&mut t, b"6666"));
    // Week day schedule user: a year day schedule does not count.
    let year = st(vec![
        (0, u(1)),
        (1, u(7)),
        (2, u(local - 60)),
        (3, u(local + 3600)),
    ]);
    assert_eq!(t.status(cmd::SET_YEAR_DAY_SCHEDULE, year), Status::SUCCESS);
    assert!(!keypad_unlock(&mut t, b"7777"));
    assert_eq!(
        t.status(cmd::SET_WEEK_DAY_SCHEDULE, week(1, 7, 0b10, 9, 0, 17, 0)),
        Status::SUCCESS
    );
    assert!(keypad_unlock(&mut t, b"7777"));
    // Neither without the time.
    let now = t.w.now;
    t.w.node.set_wall_clock(None, now).unwrap();
    assert!(!keypad_unlock(&mut t, b"6666"));
    assert!(!keypad_unlock(&mut t, b"7777"));
    // The programming user, unlike others, opens in Vacation mode.
    assert_eq!(
        t.wr(attr::OPERATING_MODE, u(operating_mode::VACATION.into())),
        Status::SUCCESS
    );
    assert!(!keypad_unlock(&mut t, b"2222"));
    assert!(keypad_unlock(&mut t, b"8888"));
}

// With unbolting, a latch that fails after the bolt is back gives an
// Unlatch error and still an Unlock; a failure before that only an Unlock
// error; the latch pulled from outside gives an Unlatch event.
// req: APP-5.2.11.1.1-007, APP-5.2.11.1.1-008, APP-5.2.11.1.1-009
#[test]
fn unbolting_failures_are_told_by_how_far_they_got() {
    let mut c = Config::new(dl::lock_type::EUROCYLINDER);
    c.unbolting = true;
    c.lock_state = Some(lock_state::LOCKED);
    let mut t = setup(c);
    let admin = t.admin;
    assert_eq!(t.status(cmd::UNLOCK_DOOR, st(vec![])), Status::SUCCESS);
    assert_eq!(t.lock_state(), u(lock_state::UNLATCHED.into()));
    t.activity(Activity::Failed {
        operation: operation::UNLATCH,
        source: source::UNSPECIFIED,
        error: error::UNSPECIFIED,
        user: None,
        credentials: vec![],
    })
    .unwrap();
    let e = t.last(event::LOCK_OPERATION_ERROR);
    assert_eq!(field(&e, 0), u(operation::UNLATCH.into()));
    assert_eq!(field(&e, 1), u(source::REMOTE.into()));
    assert_eq!(field(&e, 4), u(1));
    assert_eq!(field(&e, 5), u(admin));
    assert_eq!(
        field(&t.last(event::LOCK_OPERATION), 0),
        u(operation::UNLOCK.into())
    );
    assert_eq!(t.lock_state(), u(lock_state::UNLOCKED.into()));
    // Failing before the bolt moved: only the Unlock error.
    t.report(attr::LOCK_STATE, u(lock_state::LOCKED.into()));
    let ops = t.events(event::LOCK_OPERATION).len();
    t.activity(Activity::Failed {
        operation: operation::UNLOCK,
        source: source::KEYPAD,
        error: error::UNSPECIFIED,
        user: None,
        credentials: vec![],
    })
    .unwrap();
    assert_eq!(
        field(&t.last(event::LOCK_OPERATION_ERROR), 0),
        u(operation::UNLOCK.into())
    );
    assert_eq!(t.events(event::LOCK_OPERATION).len(), ops);
    // Pulled from outside.
    t.activity(Activity::Operated {
        operation: operation::UNLATCH,
        source: source::MANUAL,
        user: None,
        credentials: vec![],
    })
    .unwrap();
    assert_eq!(
        t.last(event::LOCK_OPERATION),
        st(vec![
            (0, u(operation::UNLATCH.into())),
            (1, u(source::MANUAL.into())),
            (2, Value::Null),
            (3, Value::Null),
            (4, Value::Null),
        ])
    );
    assert_eq!(t.lock_state(), u(lock_state::UNLATCHED.into()));
}

// ----- Aliro -----------------------------------------------------------

fn key(b: u8) -> Vec<u8> {
    let mut k = vec![b; 65];
    k[0] = 0x04;
    k
}

fn reader(verification: Vec<u8>) -> Value {
    st(vec![
        (0, Value::Bytes(vec![1; 32])),
        (1, Value::Bytes(verification)),
        (2, Value::Bytes(vec![2; 16])),
        (3, Value::Bytes(vec![3; 16])),
    ])
}

// The Aliro reader configuration: null until set, set once, refused
// again until cleared; the keys handed to the thing. Aliro credentials
// are uncompressed EC points, returned in GetCredentialStatus; issuer
// keys never open the lock, endpoint keys do.
// req: APP-5.2.6.4.6-009, APP-5.2.6.4.6-010, APP-5.2.6.4.6-019, APP-5.2.6.4.6-020, APP-5.2.9.26.6-022, APP-5.2.9.26.6-023, APP-5.2.9.26.6-024, APP-5.2.9.26.6-025, APP-5.2.9.26.6-026, APP-5.2.9.26.6-027, APP-5.2.9.26.6-028, APP-5.2.9.26.6-029, APP-5.2.9.26.6-030, APP-5.2.9.26.6-031, APP-5.2.9.26.6-032, APP-5.2.10.10.5-162, APP-5.2.10.10.5-164, APP-5.2.10.10.5-165, APP-5.2.10.10.5-184, APP-5.2.10.10.5-185, APP-5.2.10.10.5-186, APP-5.2.10.10.5-187, APP-5.2.10.10.5-188, APP-5.2.10.10.5-189, APP-5.2.10.10.5-191, APP-5.2.10.10.5-192, APP-5.2.10.10.5-193, APP-5.2.10.10.5-194, APP-5.2.10.10.5-195, APP-5.2.10.10.5-197, APP-5.2.10.10.5-198, APP-5.2.10.10.5-199
#[test]
fn the_aliro_reader_is_configured_once_and_its_keys_kept() {
    let mut t = setup(Config::full(dl::lock_type::DEAD_BOLT));
    for a in [
        attr::ALIRO_READER_VERIFICATION_KEY,
        attr::ALIRO_READER_GROUP_IDENTIFIER,
        attr::ALIRO_GROUP_RESOLVING_KEY,
    ] {
        assert_eq!(t.rd(a), Value::Null);
    }
    assert_eq!(
        t.rd(attr::ALIRO_READER_GROUP_SUB_IDENTIFIER),
        Value::Bytes(vec![0x5A; 16])
    );
    let v10 = Value::Array(vec![Element::anonymous(Value::Bytes(vec![1, 0]))]);
    assert_eq!(
        t.rd(attr::ALIRO_EXPEDITED_TRANSACTION_SUPPORTED_PROTOCOL_VERSIONS),
        v10
    );
    assert_eq!(t.rd(attr::ALIRO_SUPPORTED_BLEUWB_PROTOCOL_VERSIONS), v10);
    assert_eq!(t.rd(attr::ALIRO_BLE_ADVERTISING_VERSION), u(1));
    // Not a point: refused.
    let mut bad = key(9);
    bad[0] = 0x02;
    assert_eq!(
        t.status(cmd::SET_ALIRO_READER_CONFIG, reader(bad)),
        Status::INVALID_COMMAND
    );
    t.effects();
    assert_eq!(
        t.status(cmd::SET_ALIRO_READER_CONFIG, reader(key(9))),
        Status::SUCCESS
    );
    assert_eq!(
        t.rd(attr::ALIRO_READER_VERIFICATION_KEY),
        Value::Bytes(key(9))
    );
    assert_eq!(
        t.rd(attr::ALIRO_READER_GROUP_IDENTIFIER),
        Value::Bytes(vec![2; 16])
    );
    assert_eq!(
        t.rd(attr::ALIRO_GROUP_RESOLVING_KEY),
        Value::Bytes(vec![3; 16])
    );
    assert!(matches!(
        t.effects().as_slice(),
        [DoorLockEffect::AliroReader(Some(r))] if r.signing_key == vec![1; 32]
    ));
    // Again: refused until cleared.
    assert_eq!(
        t.status(cmd::SET_ALIRO_READER_CONFIG, reader(key(8))),
        Status::INVALID_IN_STATE
    );
    assert_eq!(
        t.status(cmd::CLEAR_ALIRO_READER_CONFIG, st(vec![])),
        Status::SUCCESS
    );
    assert!(matches!(
        t.effects().as_slice(),
        [DoorLockEffect::AliroReader(None)]
    ));
    for a in [
        attr::ALIRO_READER_VERIFICATION_KEY,
        attr::ALIRO_READER_GROUP_IDENTIFIER,
        attr::ALIRO_GROUP_RESOLVING_KEY,
    ] {
        assert_eq!(t.rd(a), Value::Null);
    }
    assert_eq!(
        t.status(cmd::SET_ALIRO_READER_CONFIG, reader(key(8))),
        Status::SUCCESS
    );
    // Aliro credentials.
    t.add_user(1, None);
    for kind in [
        credential::ALIRO_CREDENTIAL_ISSUER_KEY,
        credential::ALIRO_EVICTABLE_ENDPOINT_KEY,
        credential::ALIRO_NON_EVICTABLE_ENDPOINT_KEY,
    ] {
        let r = t.set_cred(
            data_operation::ADD,
            kind,
            1,
            &[0x04; 33],
            Some(1),
            None,
            None,
        );
        assert_eq!(field(&r, 0), u(INVALID), "{kind}");
        let r = t.set_cred(
            data_operation::ADD,
            kind,
            1,
            &key(kind),
            Some(1),
            None,
            None,
        );
        assert_eq!(field(&r, 0), u(0), "{kind}");
        let r = ok(t.call(cmd::GET_CREDENTIAL_STATUS, st(vec![(0, cred(kind, 1))])));
        assert_eq!(field(&r, 0), Value::Bool(true));
        assert_eq!(field(&r, 5), Value::Bytes(key(kind)));
        let r = ok(t.call(cmd::GET_CREDENTIAL_STATUS, st(vec![(0, cred(kind, 2))])));
        assert_eq!(field(&r, 0), Value::Bool(false));
        assert_eq!(field(&r, 5), Value::Null);
    }
    // A PIN's status carries no data.
    let r = ok(t.call(
        cmd::GET_CREDENTIAL_STATUS,
        st(vec![(0, cred(credential::PIN, 1))]),
    ));
    assert!(!has_field(&r, 5));
    let present = |t: &mut T, kind: u8| {
        t.report(attr::LOCK_STATE, u(lock_state::LOCKED.into()));
        t.activity(Activity::Presented {
            operation: operation::UNLOCK,
            source: source::ALIRO,
            credentials: vec![(kind, key(kind))],
        })
        .unwrap();
        t.lock_state() == u(lock_state::UNLATCHED.into())
    };
    assert!(!present(&mut t, credential::ALIRO_CREDENTIAL_ISSUER_KEY));
    assert!(present(&mut t, credential::ALIRO_EVICTABLE_ENDPOINT_KEY));
    assert!(present(
        &mut t,
        credential::ALIRO_NON_EVICTABLE_ENDPOINT_KEY
    ));
    assert_eq!(
        field(&t.last(event::LOCK_OPERATION), 5),
        creds(&[(credential::ALIRO_NON_EVICTABLE_ENDPOINT_KEY, 1)])
    );
}

// ----- fabrics ---------------------------------------------------------

// A second fabric may change a user's status but not the name or unique
// ID another fabric gave it, nor add or change credentials of another
// fabric's user; when a fabric goes, the records it made or changed say
// fabric 0.
// req: APP-5.2.10.10.5-036, APP-5.2.10.10.5-037, APP-5.2.10.10.5-038, APP-5.2.10.10.5-039, APP-5.2.10.10.5-102, APP-5.2.10.10.5-112, APP-5.2.10.10.5-113, APP-5.2.10.10.5-079, APP-5.2.10.10.5-082, APP-5.2.10.10.5-155, APP-5.2.10.10.5-158
#[test]
fn fabrics_keep_to_their_own_records() {
    let mut t = setup(keypad());
    t.add_user(1, None);
    t.add_pin(1, b"1234", Some(1));
    // A second fabric, over its PASE session.
    let (a, c) = (t.a, t.c);
    let r =
        t.w.invoke_timed(
            a,
            c,
            weft_node::clusters::administrator_commissioning::ID,
            weft_node::clusters::administrator_commissioning::cmd::OPEN_COMMISSIONING_WINDOW,
            ocw_fields(300, 34567890, 1234),
        )
        .unwrap();
    assert_eq!(support::status(&r), StatusIB::SUCCESS);
    let b = t.w.admin();
    let p = t.w.pase(b, 34567890).unwrap();
    let root = OtherRoot::new(&mut t.w.drbg);
    let f2 = t.w.add_noc_other(b, p, &root, NODE + 1);
    assert_eq!(f2, 2);
    t.a = b;
    t.c = p;
    let n = Value::Null;
    let modify = |name: Value, uid: Value, status: Value| {
        set_user(
            data_operation::MODIFY,
            1,
            name,
            uid,
            status,
            Value::Null,
            Value::Null,
        )
    };
    assert_eq!(
        t.status(
            cmd::SET_USER,
            modify(Value::Utf8("x".into()), n.clone(), n.clone())
        ),
        Status::INVALID_COMMAND
    );
    assert_eq!(
        t.status(cmd::SET_USER, modify(n.clone(), u(7), n.clone())),
        Status::INVALID_COMMAND
    );
    assert_eq!(
        t.status(
            cmd::SET_USER,
            modify(
                n.clone(),
                n.clone(),
                u(user_status::OCCUPIED_DISABLED.into())
            )
        ),
        Status::SUCCESS
    );
    let r = t.get_user(1);
    assert_eq!(field(&r, 1), Value::Utf8("user1".into()));
    assert_eq!(field(&r, 3), u(user_status::OCCUPIED_DISABLED.into()));
    assert_eq!(field(&r, 7), u(1));
    assert_eq!(field(&r, 8), u(2));
    // Credentials of fabric 1's user.
    let r = t.add_pin(2, b"5678", Some(1));
    assert_eq!(field(&r, 0), u(INVALID));
    let r = t.set_cred(
        data_operation::MODIFY,
        credential::PIN,
        1,
        b"4321",
        Some(1),
        None,
        None,
    );
    assert_eq!(field(&r, 0), u(INVALID));
    // Its own.
    t.add_user(2, None);
    t.add_pin(2, b"5678", Some(2));
    t.a = a;
    t.c = c;
    t.w.node.engine.remove_fabric_data(2);
    let r = t.get_user(1);
    assert_eq!((field(&r, 7), field(&r, 8)), (u(1), u(0)));
    let r = t.get_user(2);
    assert_eq!((field(&r, 7), field(&r, 8)), (u(0), u(0)));
    let r = ok(t.call(
        cmd::GET_CREDENTIAL_STATUS,
        st(vec![(0, cred(credential::PIN, 2))]),
    ));
    assert_eq!((field(&r, 2), field(&r, 3)), (u(0), u(0)));
    let r = ok(t.call(
        cmd::GET_CREDENTIAL_STATUS,
        st(vec![(0, cred(credential::PIN, 1))]),
    ));
    assert_eq!((field(&r, 2), field(&r, 3)), (u(1), u(1)));
}

// ----- bridged locks, the application, settings -------------------------

// A bridged lock that follows its thing: a granted command goes to the
// thing with the user and the credential that passed, and its event waits
// for the thing to report the new state; a refused one never reaches it;
// a state change of its own is reported with no known source.
// req: APP-5.2.10.1.1-001, APP-5.2.10.1.1-002, APP-5.2.11.1.1-014, APP-5.2.11.1.1-015
#[test]
fn a_bridged_lock_waits_for_its_thing() {
    let mut t = setup_with(device(keypad()).following_reports());
    t.add_user(1, None);
    let (a, c, n) = (t.a, t.c, t.n);
    // The credential goes to the thing too, and is set once it took it.
    let fields = st(vec![
        (0, u(data_operation::ADD.into())),
        (1, cred(credential::PIN, 1)),
        (2, Value::Bytes(b"1234".to_vec())),
        (3, u(1)),
        (4, Value::Null),
        (5, Value::Null),
    ]);
    let i = t.w.start_invoke_timed_at(
        a,
        c,
        n,
        dl::ID,
        cmd::SET_CREDENTIAL,
        fields,
        Some(cmd::SET_CREDENTIAL_RESPONSE),
    );
    let cmds = t.w.node.take_commands();
    assert_eq!(
        cmds[0].1.effects,
        vec![Effect::DoorLock(DoorLockEffect::CredentialSet {
            kind: credential::PIN,
            index: 1,
            user: Some(1),
            data: b"1234".to_vec(),
        })]
    );
    let now = t.w.now;
    assert!(
        t.w.node
            .complete_command(cmds[0].1.ticket, Ok(()), now)
            .unwrap()
    );
    assert!(!t.w.events_of(a, i).is_empty());
    t.report(attr::LOCK_STATE, u(lock_state::LOCKED.into()));
    t.effects();
    let i =
        t.w.start_invoke_timed_at(a, c, n, dl::ID, cmd::UNLOCK_DOOR, pin(b"1234"), None);
    let cmds = t.w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    let dc = &cmds[0].1;
    assert_eq!(dc.command, cmd::UNLOCK_DOOR);
    assert_eq!(
        dc.effects,
        vec![Effect::DoorLock(DoorLockEffect::Operate {
            operation: Operation::Unlock,
            source: source::REMOTE,
            user: Some(1),
            credentials: vec![(credential::PIN, 1)],
            pin: Some(b"1234".to_vec()),
        })]
    );
    // Nothing happened yet.
    assert_eq!(t.lock_state(), u(lock_state::LOCKED.into()));
    assert!(t.events(event::LOCK_OPERATION).is_empty());
    let now = t.w.now;
    assert!(t.w.node.complete_command(dc.ticket, Ok(()), now).unwrap());
    let done = t.w.events_of(a, i).into_iter().any(|e| {
        matches!(e, weft_im::engine::client::ClientEvent::InvokeResponse(_, ref r) if support::status(r).status == Status::SUCCESS)
    });
    assert!(done);
    t.report(attr::LOCK_STATE, u(lock_state::UNLOCKED.into()));
    let admin = t.admin;
    assert_eq!(
        t.last(event::LOCK_OPERATION),
        lock_event(
            operation::UNLOCK,
            source::REMOTE,
            Some(1),
            Some((1, admin)),
            creds(&[(credential::PIN, 1)])
        )
    );
    // A wrong PIN: refused here, the thing not asked.
    assert_eq!(t.status(cmd::LOCK_DOOR, pin(b"0000")), Status::FAILURE);
    assert!(t.w.node.take_commands().is_empty());
    // Locked by hand at the thing.
    t.report(attr::LOCK_STATE, u(lock_state::LOCKED.into()));
    assert_eq!(
        t.last(event::LOCK_OPERATION),
        lock_event(
            operation::LOCK,
            source::UNSPECIFIED,
            None,
            None,
            Value::Null
        )
    );
}

// What the application tells: operations by hand, failures and alarms,
// each checked against what the lock supports.
// req: APP-5.2.11.1-001, APP-5.2.11.1.1-001
#[test]
fn the_application_tells_what_happened_at_the_lock() {
    let mut t = setup(keypad());
    t.activity(Activity::Operated {
        operation: operation::UNLOCK,
        source: source::MANUAL,
        user: None,
        credentials: vec![],
    })
    .unwrap();
    assert_eq!(t.lock_state(), u(lock_state::UNLOCKED.into()));
    assert_eq!(
        t.last(event::LOCK_OPERATION),
        lock_event(operation::UNLOCK, source::MANUAL, None, None, Value::Null)
    );
    t.activity(Activity::Alarm(alarm::LOCK_JAMMED)).unwrap();
    assert_eq!(
        t.last(event::DOOR_LOCK_ALARM),
        st(vec![(0, u(alarm::LOCK_JAMMED.into()))])
    );
    // No door sensor: no door alarms; no RFID source.
    assert!(t.activity(Activity::Alarm(alarm::DOOR_AJAR)).is_err());
    assert!(
        t.activity(Activity::Operated {
            operation: operation::LOCK,
            source: source::RFID,
            user: None,
            credentials: vec![],
        })
        .is_err()
    );
    t.activity(Activity::Failed {
        operation: operation::LOCK,
        source: source::MANUAL,
        error: error::INSUFFICIENT_BATTERY,
        user: None,
        credentials: vec![],
    })
    .unwrap();
    let (p, e) = t
        .events(event::LOCK_OPERATION_ERROR)
        .last()
        .unwrap()
        .clone();
    assert_eq!(p, Priority::Critical);
    assert_eq!(field(&e, 2), u(error::INSUFFICIENT_BATTERY.into()));
}

// A code the lock checked itself names a credential the database holds:
// the events name its user even when the application did not. PIN codes
// are ASCII: a code of other bytes is refused.
// req: APP-5.2.11.1.1-014, APP-5.2.11.1.1-015, APP-5.2.11.1.1-017, APP-5.2.8-001, APP-5.2.8-002
#[test]
fn a_known_credential_names_its_user() {
    let mut t = setup(keypad());
    t.add_user(2, None);
    let r = t.set_cred(
        data_operation::ADD,
        credential::PIN,
        3,
        &[0x31, 0x32, 0xB3, 0x34],
        Some(2),
        None,
        None,
    );
    assert_eq!(field(&r, 0), u(INVALID));
    t.add_pin(3, &[0x31, 0x32, 0x33, 0x34], Some(2));
    t.activity(Activity::Operated {
        operation: operation::UNLOCK,
        source: source::KEYPAD,
        user: None,
        credentials: vec![(credential::PIN, 3)],
    })
    .unwrap();
    assert_eq!(
        t.last(event::LOCK_OPERATION),
        lock_event(
            operation::UNLOCK,
            source::KEYPAD,
            Some(2),
            None,
            creds(&[(credential::PIN, 3)])
        )
    );
    t.activity(Activity::Failed {
        operation: operation::LOCK,
        source: source::KEYPAD,
        error: error::DISABLED_USER_DENIED,
        user: None,
        credentials: vec![(credential::PIN, 3)],
    })
    .unwrap();
    assert_eq!(field(&t.last(event::LOCK_OPERATION_ERROR), 3), u(2));
}

// Over-the-air PINs come with the PIN feature; UnlockWithTimeout only
// where the lock has it; the local programming bits written go to the
// thing, whose keypad they govern.
// req: APP-5.2.4.7-001, APP-5.2.10.1.1-004, APP-5.2.6.4.6-002, APP-5.2.6.4.6-003, APP-5.2.6.4.6-004, APP-5.2.6.4.6-005
#[test]
fn optional_parts_come_as_configured() {
    let mut t = setup(keypad());
    let fm = t.rd(FEATURE_MAP);
    let Value::Unsigned(fm) = fm else { panic!() };
    assert_eq!(
        fm & u64::from(feature::COTA | feature::PIN),
        u64::from(feature::COTA | feature::PIN)
    );
    assert_eq!(
        t.status(
            cmd::UNLOCK_WITH_TIMEOUT,
            st(vec![(0, u(10)), (1, Value::Bytes(b"999999".to_vec()))])
        ),
        Status::UNSUPPORTED_COMMAND
    );
    let mut c = Config::full(dl::lock_type::DEAD_BOLT);
    c.local_programming_features = Some(0);
    let mut t = setup(c);
    let Value::Array(acc) = t.rd(ACCEPTED) else {
        panic!()
    };
    assert!(
        acc.iter()
            .any(|e| e.value == u(cmd::UNLOCK_WITH_TIMEOUT.into()))
    );
    for bit in [
        dl::local_programming::ADD,
        dl::local_programming::MODIFY,
        dl::local_programming::CLEAR,
        dl::local_programming::ADJUST_SETTINGS,
    ] {
        assert_eq!(
            t.wr(attr::LOCAL_PROGRAMMING_FEATURES, u(bit.into())),
            Status::SUCCESS
        );
        let fx = t.w.node.take_effects();
        assert!(fx.iter().any(|(_, e)| *e
            == Effect::Written {
                cluster: dl::ID,
                attribute: attr::LOCAL_PROGRAMMING_FEATURES,
                value: u(bit.into()),
            }));
    }
}

// Users, credentials, schedules, the Aliro reader and the settings
// written are kept across a restart.
// req: APP-5.2.10.1.1-020, APP-5.2.10.10.3-002, APP-5.2.10.10.5-015, APP-5.2.10.10.5-192
#[test]
fn records_are_kept_across_a_restart() {
    let mut t = setup(Config::full(dl::lock_type::DEAD_BOLT));
    clock(&mut t, MONDAY_10);
    let local = MONDAY_10 - UNIX_TO_MATTER;
    t.add_user(1, Some(user_type::SCHEDULE_RESTRICTED));
    t.add_pin(1, b"1234", Some(1));
    assert_eq!(
        t.status(cmd::SET_WEEK_DAY_SCHEDULE, week(1, 1, 0b10, 9, 0, 17, 0)),
        Status::SUCCESS
    );
    let year = st(vec![
        (0, u(1)),
        (1, u(1)),
        (2, u(local)),
        (3, u(local + 60)),
    ]);
    assert_eq!(t.status(cmd::SET_YEAR_DAY_SCHEDULE, year), Status::SUCCESS);
    let holiday = st(vec![
        (0, u(1)),
        (1, u(local + 600)),
        (2, u(local + 900)),
        (3, u(1)),
    ]);
    assert_eq!(
        t.status(cmd::SET_HOLIDAY_SCHEDULE, holiday),
        Status::SUCCESS
    );
    assert_eq!(
        t.status(cmd::SET_ALIRO_READER_CONFIG, reader(key(9))),
        Status::SUCCESS
    );
    assert_eq!(t.wr(attr::AUTO_RELOCK_TIME, u(30)), Status::SUCCESS);
    let before: Vec<Value> = vec![
        t.get_user(1),
        ok(t.call(
            cmd::GET_CREDENTIAL_STATUS,
            st(vec![(0, cred(credential::PIN, 1))]),
        )),
        ok(t.call(cmd::GET_WEEK_DAY_SCHEDULE, st(vec![(0, u(1)), (1, u(1))]))),
        ok(t.call(cmd::GET_YEAR_DAY_SCHEDULE, st(vec![(0, u(1)), (1, u(1))]))),
        ok(t.call(cmd::GET_HOLIDAY_SCHEDULE, st(vec![(0, u(1))]))),
        t.rd(attr::ALIRO_READER_VERIFICATION_KEY),
        t.rd(attr::AUTO_RELOCK_TIME),
    ];
    let mut t = restarted(t, Config::full(dl::lock_type::DEAD_BOLT));
    let after: Vec<Value> = vec![
        t.get_user(1),
        ok(t.call(
            cmd::GET_CREDENTIAL_STATUS,
            st(vec![(0, cred(credential::PIN, 1))]),
        )),
        ok(t.call(cmd::GET_WEEK_DAY_SCHEDULE, st(vec![(0, u(1)), (1, u(1))]))),
        ok(t.call(cmd::GET_YEAR_DAY_SCHEDULE, st(vec![(0, u(1)), (1, u(1))]))),
        ok(t.call(cmd::GET_HOLIDAY_SCHEDULE, st(vec![(0, u(1))]))),
        t.rd(attr::ALIRO_READER_VERIFICATION_KEY),
        t.rd(attr::AUTO_RELOCK_TIME),
    ];
    assert_eq!(before, after);
    assert_eq!(field(&after[1], 0), Value::Bool(true));
    assert_eq!(field(&after[4], 1), u(0));
}

// ----- local programming -----------------------------------------------

fn local_change(data: u8, op: u8, src: u8, user: Option<u64>, index: Option<u64>) -> Value {
    st(vec![
        (0, u(data.into())),
        (1, u(op.into())),
        (2, u(src.into())),
        (3, user.map_or(Value::Null, u)),
        (4, Value::Null),
        (5, Value::Null),
        (6, index.map_or(Value::Null, u)),
    ])
}

fn local_user(index: u16, kind: u8) -> Activity {
    Activity::UserProgrammed {
        source: source::KEYPAD,
        index,
        name: "hall".into(),
        unique_id: Some(5),
        status: user_status::OCCUPIED_ENABLED,
        kind,
        rule: dl::rule::SINGLE,
    }
}

fn local_pin(index: u16, user: u16, code: &[u8]) -> Activity {
    Activity::CredentialProgrammed {
        source: source::KEYPAD,
        kind: credential::PIN,
        index,
        user: Some(user),
        data: code.to_vec(),
    }
}

// Users and credentials made at the lock itself join the database with
// no creating or modifying fabric and a LockUserChange event of source
// Keypad without fabric or node; with EnableLocalProgramming false only
// the abilities LocalProgrammingFeatures keeps are allowed; a record
// made locally may not be renamed by a fabric; an Aliro step-up's new
// endpoint key is told with source Aliro whatever local programming
// allows.
// req: APP-5.2.9.26.6-002, APP-5.2.9.26.6-003, APP-5.2.9.26.6-007, APP-5.2.9.26.6-009, APP-5.2.6.4.6-002, APP-5.2.6.4.6-003, APP-5.2.6.4.6-004, APP-5.2.6.4.6-016, APP-5.2.10.10.5-078, APP-5.2.10.10.5-081, APP-5.2.10.10.5-154, APP-5.2.10.10.5-157, APP-5.2.11.1.1-041, APP-5.2.11.1.1-042, APP-5.2.11.1.1-046, APP-5.2.11.1.1-049
#[test]
fn changes_made_at_the_lock_join_the_database() {
    let mut c = keypad();
    c.enable_local_programming = Some(true);
    c.local_programming_features = Some(0);
    c.aliro = Some(dl::Aliro {
        group_sub_identifier: [1; 16],
        expedited_versions: vec![],
        issuer_keys: 1,
        endpoint_keys: 2,
        ble_uwb: None,
    });
    let mut t = setup(c);
    // Enabled by default: add a user and a PIN.
    assert_eq!(t.rd(attr::ENABLE_LOCAL_PROGRAMMING), Value::Bool(true));
    t.activity(local_user(1, user_type::PROGRAMMING)).unwrap();
    assert_eq!(
        t.last(event::LOCK_USER_CHANGE),
        local_change(
            data_type::USER_INDEX,
            data_operation::ADD,
            source::KEYPAD,
            Some(1),
            Some(1)
        )
    );
    t.activity(local_pin(1, 1, b"4321")).unwrap();
    assert_eq!(
        t.last(event::LOCK_USER_CHANGE),
        local_change(
            data_type::PIN,
            data_operation::ADD,
            source::KEYPAD,
            Some(1),
            Some(1)
        )
    );
    // No fabric made them.
    let r = t.get_user(1);
    assert_eq!(field(&r, 1), Value::Utf8("hall".into()));
    assert_eq!(field(&r, 2), u(5));
    assert_eq!(field(&r, 4), u(user_type::PROGRAMMING.into()));
    assert_eq!(field(&r, 6), creds(&[(credential::PIN, 1)]));
    assert_eq!(field(&r, 7), Value::Null);
    assert_eq!(field(&r, 8), Value::Null);
    let r = ok(t.call(
        cmd::GET_CREDENTIAL_STATUS,
        st(vec![(0, cred(credential::PIN, 1))]),
    ));
    assert_eq!(field(&r, 1), u(1));
    assert_eq!(field(&r, 2), Value::Null);
    assert_eq!(field(&r, 3), Value::Null);
    // So no fabric may rename it; its status it may change.
    let n = Value::Null;
    assert_eq!(
        t.status(
            cmd::SET_USER,
            set_user(
                2,
                1,
                Value::Utf8("x".into()),
                n.clone(),
                n.clone(),
                n.clone(),
                n.clone()
            )
        ),
        Status::INVALID_COMMAND
    );
    assert_eq!(
        t.status(
            cmd::SET_USER,
            set_user(
                2,
                1,
                n.clone(),
                n.clone(),
                u(user_status::OCCUPIED_DISABLED.into()),
                n.clone(),
                n.clone()
            )
        ),
        Status::SUCCESS
    );
    let r = t.get_user(1);
    assert_eq!(field(&r, 7), Value::Null);
    assert_eq!(field(&r, 8), u(1));
    // Out of the constraints: refused.
    for bad in [
        local_user(0, user_type::UNRESTRICTED),
        local_user(5, user_type::UNRESTRICTED),
        local_user(2, 10),
        local_pin(1, 2, b"5555"),
        local_pin(6, 1, b"5555"),
        local_pin(2, 1, b"12"),
        local_pin(2, 1, b"4321"),
        Activity::UserCleared {
            source: source::REMOTE,
            index: 1,
        },
    ] {
        assert!(t.activity(bad.clone()).is_err(), "{bad:?}");
    }
    // Local programming off, every ability off: nothing may change.
    assert_eq!(
        t.wr(attr::ENABLE_LOCAL_PROGRAMMING, Value::Bool(false)),
        Status::SUCCESS
    );
    let events = t.events(event::LOCK_USER_CHANGE).len();
    assert!(t.activity(local_user(2, user_type::UNRESTRICTED)).is_err());
    assert!(t.activity(local_user(1, user_type::UNRESTRICTED)).is_err());
    assert!(t.activity(local_pin(2, 1, b"5555")).is_err());
    assert!(
        t.activity(Activity::UserCleared {
            source: source::KEYPAD,
            index: 1,
        })
        .is_err()
    );
    assert_eq!(t.events(event::LOCK_USER_CHANGE).len(), events);
    assert_eq!(field(&t.get_user(2), 3), Value::Null);
    // The Add ability kept: adding allowed, modifying not.
    assert_eq!(
        t.wr(
            attr::LOCAL_PROGRAMMING_FEATURES,
            u(dl::local_programming::ADD.into())
        ),
        Status::SUCCESS
    );
    t.activity(local_user(2, user_type::UNRESTRICTED)).unwrap();
    assert!(t.activity(local_user(2, user_type::FORCED)).is_err());
    // The Modify ability: a change of the user made locally.
    assert_eq!(
        t.wr(
            attr::LOCAL_PROGRAMMING_FEATURES,
            u(dl::local_programming::MODIFY.into())
        ),
        Status::SUCCESS
    );
    t.activity(local_user(2, user_type::FORCED)).unwrap();
    assert_eq!(
        t.last(event::LOCK_USER_CHANGE),
        local_change(
            data_type::USER_INDEX,
            data_operation::MODIFY,
            source::KEYPAD,
            Some(2),
            Some(2)
        )
    );
    assert_eq!(field(&t.get_user(2), 4), u(user_type::FORCED.into()));
    // The Clear ability: the user goes with its credentials.
    assert_eq!(
        t.wr(
            attr::LOCAL_PROGRAMMING_FEATURES,
            u(dl::local_programming::CLEAR.into())
        ),
        Status::SUCCESS
    );
    t.effects();
    t.activity(Activity::CredentialCleared {
        source: source::KEYPAD,
        kind: credential::PIN,
        index: 1,
    })
    .unwrap();
    // The user left without a credential is cleared too.
    assert_eq!(field(&t.get_user(1), 3), Value::Null);
    let evs = t.events(event::LOCK_USER_CHANGE);
    let n = evs.len();
    assert_eq!(
        evs[n - 2].1,
        local_change(
            data_type::PIN,
            data_operation::CLEAR,
            source::KEYPAD,
            Some(1),
            Some(1)
        )
    );
    assert_eq!(
        evs[n - 1].1,
        local_change(
            data_type::USER_INDEX,
            data_operation::CLEAR,
            source::KEYPAD,
            Some(1),
            Some(1)
        )
    );
    t.activity(Activity::UserCleared {
        source: source::KEYPAD,
        index: 0xFFFE,
    })
    .unwrap();
    assert_eq!(
        t.last(event::LOCK_USER_CHANGE),
        local_change(
            data_type::USER_INDEX,
            data_operation::CLEAR,
            source::KEYPAD,
            Some(0xFFFE),
            Some(0xFFFE)
        )
    );
    assert_eq!(field(&t.get_user(2), 3), Value::Null);
    // The thing did these itself: nothing is handed back to it.
    assert!(t.effects().is_empty());
    // An Aliro step-up adds an endpoint key to the issuer key's user,
    // local programming or not.
    assert_eq!(
        t.wr(attr::LOCAL_PROGRAMMING_FEATURES, u(0)),
        Status::SUCCESS
    );
    t.add_user(3, None);
    t.set_cred(
        data_operation::ADD,
        credential::ALIRO_CREDENTIAL_ISSUER_KEY,
        1,
        &key(1),
        Some(3),
        None,
        None,
    );
    t.activity(Activity::CredentialProgrammed {
        source: source::ALIRO,
        kind: credential::ALIRO_EVICTABLE_ENDPOINT_KEY,
        index: 1,
        user: Some(3),
        data: key(2),
    })
    .unwrap();
    assert_eq!(
        t.last(event::LOCK_USER_CHANGE),
        local_change(
            data_type::ALIRO_EVICTABLE_ENDPOINT_KEY,
            data_operation::ADD,
            source::ALIRO,
            Some(3),
            Some(1)
        )
    );
    // But Aliro adds no PIN.
    assert!(
        t.activity(Activity::CredentialProgrammed {
            source: source::ALIRO,
            kind: credential::PIN,
            index: 3,
            user: Some(3),
            data: b"7777".to_vec(),
        })
        .is_err()
    );
}

// ----- the device type ---------------------------------------------------

// A Door Lock endpoint needs the root's Access Control cluster to offer
// the Extension attribute (ACLExtensionCond); without it the endpoint is
// refused.
// req: DEV-2.1.6-T003
#[test]
fn a_door_lock_needs_acl_extensions() {
    let lock_endpoint = |w: &mut World| {
        let (_, clusters) = w
            .node
            .device(device(Config::new(dl::lock_type::DEAD_BOLT)))
            .unwrap();
        let mut e = Endpoint {
            device_types: vec![(DOOR_LOCK, 4)],
            ..Default::default()
        };
        e.clusters.extend(clusters);
        e
    };
    let mut w = World::new(CommissioningFlow::Standard);
    let e = lock_endpoint(&mut w);
    let now = w.now;
    match w.node.expose(KEY, e, now) {
        Err(ExposeError::DeviceType(v)) => assert_eq!(
            v,
            vec![Violation::Element {
                device_type: DOOR_LOCK,
                cluster: 0x001F,
                name: "Extension",
            }]
        ),
        r => panic!("{r:?}"),
    }
    let mut w = world();
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let e = lock_endpoint(&mut w);
    let now = w.now;
    w.node.expose(KEY, e, now).unwrap();
    // The root's Access Control cluster has the Extension feature.
    let fm = w.read_at(a, c, 0, 0x001F, 0xFFFC).unwrap();
    // Extension (bit 0) beside Auxiliary (bit 2).
    assert_eq!(fm, Value::Unsigned(0b101));
    assert_eq!(
        w.read_at(a, c, 0, 0x001F, 0x0001).unwrap(),
        Value::Array(vec![])
    );
}

// ----- a bridged lock's thing failing -------------------------------------

// On a lock that follows its thing, a command the thing fails changes
// nothing: a credential set or cleared is not, no LockUserChange tells of
// it, and a lock operation is a LockOperationError whose user is not used
// up; a later change at the lock is not taken for the failed command. A
// command the thing takes changes the database once it completes.
// req: APP-5.2.10.10.5-182, APP-5.2.11.1.1-024, APP-5.2.11.1.1-025, APP-5.2.11.1.1-039, APP-5.2.11.1.1-040, APP-5.2.11.1.1-041, APP-5.2.6.4.6-048
#[test]
fn a_command_the_thing_fails_changes_nothing() {
    let mut t = setup_with(device(keypad()).following_reports());
    t.report(attr::LOCK_STATE, u(lock_state::LOCKED.into()));
    t.add_user(1, Some(user_type::DISPOSABLE));
    let (a, c, n) = (t.a, t.c, t.n);
    let run = |t: &mut T, command: u32, fields: Value, response: Option<u32>| {
        let changes = t.events(event::LOCK_USER_CHANGE).len();
        let i =
            t.w.start_invoke_timed_at(a, c, n, dl::ID, command, fields, response);
        let cmds = t.w.node.take_commands();
        assert_eq!(cmds.len(), 1);
        assert_eq!(t.events(event::LOCK_USER_CHANGE).len(), changes);
        let now = t.w.now;
        assert!(
            t.w.node
                .complete_command(cmds[0].1.ticket, Err(Status::FAILURE), now)
                .unwrap()
        );
        let failed = t.w.events_of(a, i).into_iter().any(|e| {
            matches!(e, weft_im::engine::client::ClientEvent::InvokeResponse(_, ref r) if support::status(r).status == Status::FAILURE)
        });
        assert!(failed);
        assert_eq!(t.events(event::LOCK_USER_CHANGE).len(), changes);
    };
    let set = st(vec![
        (0, u(data_operation::ADD.into())),
        (1, cred(credential::PIN, 1)),
        (2, Value::Bytes(b"1234".to_vec())),
        (3, u(1)),
        (4, Value::Null),
        (5, Value::Null),
    ]);
    run(
        &mut t,
        cmd::SET_CREDENTIAL,
        set.clone(),
        Some(cmd::SET_CREDENTIAL_RESPONSE),
    );
    let r = ok(t.call(
        cmd::GET_CREDENTIAL_STATUS,
        st(vec![(0, cred(credential::PIN, 1))]),
    ));
    assert_eq!(field(&r, 0), Value::Bool(false));
    // Taken this time.
    let i = t.w.start_invoke_timed_at(
        a,
        c,
        n,
        dl::ID,
        cmd::SET_CREDENTIAL,
        set,
        Some(cmd::SET_CREDENTIAL_RESPONSE),
    );
    let cmds = t.w.node.take_commands();
    // Nothing yet: the thing has not taken it.
    let r = ok(t.call(
        cmd::GET_CREDENTIAL_STATUS,
        st(vec![(0, cred(credential::PIN, 1))]),
    ));
    assert_eq!(field(&r, 0), Value::Bool(false));
    let now = t.w.now;
    t.w.node
        .complete_command(cmds[0].1.ticket, Ok(()), now)
        .unwrap();
    assert!(!t.w.events_of(a, i).is_empty());
    let ch = t.last(event::LOCK_USER_CHANGE);
    assert_eq!(field(&ch, 0), u(data_type::PIN.into()));
    assert_eq!(field(&ch, 1), u(data_operation::ADD.into()));
    assert_eq!(field(&ch, 6), u(1));
    // A clear the thing fails: the credential stays.
    run(
        &mut t,
        cmd::CLEAR_CREDENTIAL,
        st(vec![(0, cred(credential::PIN, 1))]),
        None,
    );
    let r = ok(t.call(
        cmd::GET_CREDENTIAL_STATUS,
        st(vec![(0, cred(credential::PIN, 1))]),
    ));
    assert_eq!(field(&r, 0), Value::Bool(true));
    assert_eq!(
        field(&t.get_user(1), 3),
        u(user_status::OCCUPIED_ENABLED.into())
    );
    // An unlock the thing fails: an error, the disposable user unused.
    run(&mut t, cmd::UNLOCK_DOOR, pin(b"1234"), None);
    let admin = t.admin;
    let e = t.last(event::LOCK_OPERATION_ERROR);
    assert_eq!(field(&e, 0), u(operation::UNLOCK.into()));
    assert_eq!(field(&e, 1), u(source::REMOTE.into()));
    assert_eq!(field(&e, 3), u(1));
    assert_eq!(field(&e, 4), u(1));
    assert_eq!(field(&e, 5), u(admin));
    assert_eq!(
        field(&t.get_user(1), 3),
        u(user_status::OCCUPIED_ENABLED.into())
    );
    // Unlocked by hand afterwards: not the failed command's doing.
    t.report(attr::LOCK_STATE, u(lock_state::UNLOCKED.into()));
    assert_eq!(
        t.last(event::LOCK_OPERATION),
        lock_event(
            operation::UNLOCK,
            source::UNSPECIFIED,
            None,
            None,
            Value::Null
        )
    );
}

// DefaultConfigurationRegister tells the defaults the lock came with:
// the interface bits as configured, and the LocalProgramming,
// SoundVolume, AutoRelockTime and LEDSettings bits from the defaults of
// those attributes, not from their values now.
// req: APP-5.2.9.26-001, APP-5.2.9.26.1-001, APP-5.2.9.26.2-001, APP-5.2.9.26.3-001, APP-5.2.9.26.4-001, APP-5.2.9.26.5-001, APP-5.2.9.26.6-001, APP-5.2.9.26.6-003, APP-5.2.6.4.1-001, APP-5.2.6.4.2-001, APP-5.2.6.4.3-001, APP-5.2.6.4.4-001, APP-5.2.6.4.5-001, APP-5.2.6.4.6-001
#[test]
fn the_configuration_register_tells_the_defaults() {
    let mut c = Config::full(dl::lock_type::DEAD_BOLT);
    c.default_configuration_register = Some(0b0000_0010);
    c.enable_local_programming = Some(false);
    c.sound_volume = Some(2);
    c.auto_relock_time = Some(30);
    c.led_settings = Some(1);
    let mut t = setup(c);
    assert_eq!(t.rd(attr::DEFAULT_CONFIGURATION_REGISTER), u(0b1110_0010));
    // Written values do not change the defaults.
    assert_eq!(t.wr(attr::SOUND_VOLUME, u(0)), Status::SUCCESS);
    assert_eq!(
        t.wr(attr::ENABLE_LOCAL_PROGRAMMING, Value::Bool(true)),
        Status::SUCCESS
    );
    assert_eq!(t.rd(attr::DEFAULT_CONFIGURATION_REGISTER), u(0b1110_0010));
    let mut c = Config::full(dl::lock_type::DEAD_BOLT);
    c.default_configuration_register = Some(0xFFFF);
    let mut t = setup(c);
    assert_eq!(t.rd(attr::DEFAULT_CONFIGURATION_REGISTER), u(0b0000_0111));
}

// A ProgrammingPIN set up for an administrator's fabric: that fabric may
// modify it as the programming user, keeping it its creator and becoming
// its last modifier, with a LockUserChange; another fabric may not.
// req: APP-5.2.10.10.5-127, APP-5.2.10.10.5-128, APP-5.2.10.10.5-129
#[test]
fn the_programming_pin_is_modified_by_its_fabric() {
    let modify = data_operation::MODIFY;
    let set = |t: &mut T, code: &[u8]| {
        t.set_cred(
            modify,
            credential::PROGRAMMING_PIN,
            0,
            code,
            None,
            None,
            Some(user_type::PROGRAMMING),
        )
    };
    let status = |t: &mut T| {
        ok(t.call(
            cmd::GET_CREDENTIAL_STATUS,
            st(vec![(0, cred(credential::PROGRAMMING_PIN, 0))]),
        ))
    };
    // Set up for a fabric not this one.
    let mut c = keypad();
    c.programming_pin_creator = Some(2);
    let mut t = setup(c);
    assert_eq!(field(&set(&mut t, b"8888"), 0), u(INVALID));
    assert_eq!(field(&status(&mut t), 2), u(2));
    assert!(t.events(event::LOCK_USER_CHANGE).is_empty());
    // Set up for this one.
    let mut c = keypad();
    c.programming_pin_creator = Some(1);
    let mut t = setup(c);
    let who = Some((1, t.admin));
    assert_eq!(field(&set(&mut t, b"8888"), 0), u(0));
    assert_eq!(field(&status(&mut t), 2), u(1));
    assert_eq!(field(&status(&mut t), 3), u(1));
    assert_eq!(
        t.last(event::LOCK_USER_CHANGE),
        user_change(data_type::PROGRAMMING_CODE, modify, None, who, None)
    );
    // The new code is the one the keypad takes as the programming user's.
    assert!(t.effects().contains(&DoorLockEffect::CredentialSet {
        kind: credential::PROGRAMMING_PIN,
        index: 0,
        user: None,
        data: b"8888".to_vec(),
    }));
    // A creator without a ProgrammingPIN, or out of range, does not build.
    let mut c = keypad();
    c.programming_pin = None;
    c.programming_pin_creator = Some(1);
    assert!(world().node.device(device(c)).is_err());
    let mut c = keypad();
    c.programming_pin_creator = Some(0);
    assert!(world().node.device(device(c)).is_err());
}

// An Aliro step-up: the new endpoint key joins the issuer key's user as
// an evictable key, with a LockUserChange of source Aliro; when the
// user's slots are full one of its evictable keys makes room, and with
// none to evict no key is added. A lock operation the step-up made
// names the new key, or the issuer key when none was added.
// req: APP-5.2.6.4.6-013, APP-5.2.6.4.6-014, APP-5.2.6.4.6-015, APP-5.2.6.4.6-016, APP-5.2.6.4.6-017, APP-5.2.6.4.6-018
#[test]
fn an_aliro_step_up_adds_an_endpoint_key() {
    let mut c = keypad();
    c.aliro = Some(dl::Aliro {
        group_sub_identifier: [1; 16],
        expedited_versions: vec![],
        issuer_keys: 1,
        endpoint_keys: 2,
        ble_uwb: None,
    });
    let mut t = setup(c);
    let issuer = credential::ALIRO_CREDENTIAL_ISSUER_KEY;
    let evictable = credential::ALIRO_EVICTABLE_ENDPOINT_KEY;
    let keys = data_type::ALIRO_EVICTABLE_ENDPOINT_KEY;
    let aliro = source::ALIRO;
    t.add_user(1, None);
    let r = t.set_cred(data_operation::ADD, issuer, 1, &key(1), Some(1), None, None);
    assert_eq!(field(&r, 0), u(0));
    t.effects();
    let changes = |t: &T| t.events(event::LOCK_USER_CHANGE).len();
    let before = changes(&t);
    // The device returned no "matter1" element: no key, and the
    // operation names the issuer key.
    t.activity(Activity::AliroStepUp {
        issuer: 1,
        key: None,
        operation: Some(operation::UNLOCK),
    })
    .unwrap();
    assert_eq!(changes(&t), before);
    assert_eq!(
        t.last(event::LOCK_OPERATION),
        lock_event(
            operation::UNLOCK,
            aliro,
            Some(1),
            None,
            creds(&[(issuer, 1)])
        )
    );
    // With a key: added for user 1, and the operation names it.
    t.activity(Activity::AliroStepUp {
        issuer: 1,
        key: Some(key(2)),
        operation: Some(operation::LOCK),
    })
    .unwrap();
    assert_eq!(
        t.events(event::LOCK_USER_CHANGE)[before].1,
        local_change(keys, data_operation::ADD, aliro, Some(1), Some(1))
    );
    assert_eq!(
        t.last(event::LOCK_OPERATION),
        lock_event(
            operation::LOCK,
            aliro,
            Some(1),
            None,
            creds(&[(evictable, 1)])
        )
    );
    assert_eq!(t.lock_state(), u(lock_state::LOCKED.into()));
    assert!(t.effects().contains(&DoorLockEffect::CredentialSet {
        kind: evictable,
        index: 1,
        user: Some(1),
        data: key(2),
    }));
    assert_eq!(
        field(&t.get_user(1), 6),
        creds(&[(issuer, 1), (evictable, 1)])
    );
    // The user's two slots are full: the old evictable key makes room.
    t.activity(Activity::AliroStepUp {
        issuer: 1,
        key: Some(key(3)),
        operation: None,
    })
    .unwrap();
    let ev = t.events(event::LOCK_USER_CHANGE);
    assert_eq!(
        ev[ev.len() - 2].1,
        local_change(keys, data_operation::CLEAR, aliro, Some(1), Some(1))
    );
    assert_eq!(
        ev[ev.len() - 1].1,
        local_change(keys, data_operation::ADD, aliro, Some(1), Some(1))
    );
    let r = ok(t.call(
        cmd::GET_CREDENTIAL_STATUS,
        st(vec![(0, cred(evictable, 1))]),
    ));
    assert_eq!(field(&r, 5), Value::Bytes(key(3)));
    assert!(t.effects().contains(&DoorLockEffect::CredentialCleared {
        kind: evictable,
        index: 1,
    }));
    // A non-evictable key in its place: full, and nothing to evict.
    assert_eq!(
        t.status(cmd::CLEAR_CREDENTIAL, st(vec![(0, cred(evictable, 1))])),
        Status::SUCCESS
    );
    let r = t.set_cred(
        data_operation::ADD,
        credential::ALIRO_NON_EVICTABLE_ENDPOINT_KEY,
        1,
        &key(4),
        Some(1),
        None,
        None,
    );
    assert_eq!(field(&r, 0), u(0));
    let before = changes(&t);
    t.activity(Activity::AliroStepUp {
        issuer: 1,
        key: Some(key(5)),
        operation: Some(operation::UNLOCK),
    })
    .unwrap();
    assert_eq!(changes(&t), before);
    assert_eq!(
        t.last(event::LOCK_OPERATION),
        lock_event(
            operation::UNLOCK,
            aliro,
            Some(1),
            None,
            creds(&[(issuer, 1)])
        )
    );
    // An issuer key the lock does not have.
    assert!(
        t.activity(Activity::AliroStepUp {
            issuer: 2,
            key: None,
            operation: None,
        })
        .is_err()
    );
}
