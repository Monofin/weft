//! The node as an Intermittently Connected Device (Core 9.15) with the ICD
//! Management cluster (Core 9.16), end to end: configuration rules,
//! attributes, registration, the Idle and Active Modes, Check-In messages
//! (Core 4.22) and their back-off, operating mode switching with its
//! session parameters and DNS-SD keys, persistence of the ICD Counter and
//! the registrations.

mod support;

use std::time::{Duration, Instant};

use support::wire::*;
use support::*;
use weft_im::clusters::access_control as acl;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::clusters::administrator_commissioning as ac;
use weft_node::clusters::icd_management::{self as icdm, attr, cmd};
use weft_node::clusters::operational_credentials as oc;
use weft_node::icd::check_in::{self, ClientCounter};
use weft_node::icd::{
    IcdConfig, IcdConfigError, Mode, OperatingMode, UserActiveModeTrigger, trigger,
};
use weft_node::runtime::{Config as NodeConfig, MemoryStore, Node, StartError};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;
const ACCEPTED: u32 = 0xFFF9;

const KEY: [u8; 16] = [0x11; 16];
const KEY2: [u8; 16] = [0x22; 16];

fn list(items: impl IntoIterator<Item = Value>) -> Value {
    Value::Array(items.into_iter().map(Element::anonymous).collect())
}

/// A LIT ICD idle ten minutes at most, with a 30 second threshold.
fn lit() -> IcdConfig {
    let mut c = IcdConfig::long_idle_time();
    c.idle_mode_duration = 600;
    c.maximum_check_in_backoff = 600;
    c.slow_polling = Duration::from_secs(600);
    c.clients_per_fabric = 1;
    c
}

/// A SIT ICD idle five minutes at most.
fn sit() -> IcdConfig {
    IcdConfig::short_idle_time()
}

fn world(cfg: IcdConfig) -> World {
    let mut nc = NodeConfig::new("eth0");
    nc.icd = Some(cfg);
    World::configured(
        CommissioningFlow::Standard,
        nc,
        MemoryStore::default(),
        Instant::now(),
    )
}

fn read(w: &mut World, a: usize, s: SessionHandle, at: u32) -> Value {
    w.read(a, s, icdm::ID, at).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn register(
    w: &mut World,
    a: usize,
    s: SessionHandle,
    node: u64,
    subject: u64,
    key: [u8; 16],
    verification: Option<[u8; 16]>,
    client_type: u64,
) -> Result<u32, Status> {
    let mut f = vec![
        (0, u(node)),
        (1, u(subject)),
        (2, b(&key)),
        (4, u(client_type)),
    ];
    if let Some(v) = verification {
        f.push((3, b(&v)));
    }
    let r = w
        .invoke(
            a,
            s,
            icdm::ID,
            cmd::REGISTER_CLIENT,
            fields(&f),
            Some(cmd::REGISTER_CLIENT_RESPONSE),
        )
        .unwrap();
    match response(&r) {
        Ok((c, v)) => {
            assert_eq!(c, cmd::REGISTER_CLIENT_RESPONSE);
            match field(&v, 0) {
                Some(Value::Unsigned(n)) => Ok(*n as u32),
                _ => panic!("ICDCounter"),
            }
        }
        Err(st) => Err(st.status),
    }
}

fn unregister(
    w: &mut World,
    a: usize,
    s: SessionHandle,
    node: u64,
    verification: Option<&[u8]>,
) -> Status {
    let mut f = vec![(0, u(node))];
    if let Some(v) = verification {
        f.push((1, b(v)));
    }
    let r = w
        .invoke(a, s, icdm::ID, cmd::UNREGISTER_CLIENT, fields(&f), None)
        .unwrap();
    status(&r).status
}

fn stay_active(w: &mut World, a: usize, s: SessionHandle, ms: u64) -> u64 {
    let r = w
        .invoke(
            a,
            s,
            icdm::ID,
            cmd::STAY_ACTIVE_REQUEST,
            fields(&[(0, u(ms))]),
            Some(cmd::STAY_ACTIVE_RESPONSE),
        )
        .unwrap();
    let (c, v) = response(&r).unwrap();
    assert_eq!(c, cmd::STAY_ACTIVE_RESPONSE);
    match field(&v, 0) {
        Some(Value::Unsigned(n)) => *n,
        _ => panic!("PromisedActiveDuration"),
    }
}

/// A second client on the fabric with Manage privilege only, and its
/// CASE session.
fn manager(w: &mut World, a: usize, c: SessionHandle) -> (usize, SessionHandle) {
    let m = w.admin();
    let node = w.admins[m].node_id;
    let entries = list([
        fields(&[
            (1, u(5)),
            (2, u(2)),
            (3, list([u(ADMIN)])),
            (4, Value::Null),
        ]),
        fields(&[(1, u(4)), (2, u(2)), (3, list([u(node)])), (4, Value::Null)]),
    ]);
    let st = w
        .write(
            a,
            c,
            AttributePath::new(0, acl::ID, acl::attr::ACL),
            entries,
        )
        .unwrap();
    assert!(st.iter().all(|s| *s == Status::SUCCESS));
    let mut d = drbg();
    w.admins[m].join_fabric(&mut d);
    let mc = w.case(m, NODE).expect("CASE");
    (m, mc)
}

/// The Check-In messages among the datagrams the node sent since the
/// last call: their destination is not recorded by the sniffer, so the
/// whole datagram comes back.
fn check_ins(w: &mut World) -> Vec<Vec<u8>> {
    std::mem::take(&mut w.sniff)
        .into_iter()
        .filter(|d| d.len() > 14 && d[1..4] == [0, 0, 0] && d[9] == 0x50 && d[12..14] == [0, 0])
        .collect()
}

/// Runs the clock until the node leaves Active Mode.
fn until_idle(w: &mut World) {
    for _ in 0..600 {
        if w.node.icd_status().unwrap().mode == Mode::Idle {
            return;
        }
        w.advance(Duration::from_secs(1));
    }
    panic!("never idle");
}

/// Runs the clock through the next wake of a node whose Idle Mode lasts
/// 600 s: whether it sent a Check-In message.
fn next_wake(w: &mut World) -> bool {
    until_idle(w);
    check_ins(w);
    w.advance(Duration::from_secs(600));
    !check_ins(w).is_empty()
}

fn unsigned(v: &Value) -> u64 {
    match v {
        Value::Unsigned(n) => *n,
        _ => panic!("not unsigned: {v:?}"),
    }
}

// ----- configuration --------------------------------------------------------

// The configuration rules of 9.15 and 9.16 are enforced before the node
// starts: durations, back-off, client slots, feature dependencies, the
// LIT limits, the hint and its instruction, polling intervals and the
// smallest promise a StayActiveRequest gets.
// req: CORE-9.15.1.5-001, CORE-9.15.1.6-001, CORE-9.16.6.1-002, CORE-9.16.6.10-002, CORE-9.15.1.6-011, CORE-9.15.1.6-012, CORE-9.15.1.6-017, CORE-9.16.6.7-002, CORE-9.16.6.7-010, CORE-9.16.6.8-001, CORE-9.16.6.8-002, CORE-9.16.6.8-005, CORE-9.16.6.7-003, CORE-9.16.6.7-004, CORE-9.16.6.7-005, CORE-9.16.6.7-006, CORE-9.16.6.7-007, CORE-9.16.6.7-008, CORE-9.16.6.7-009, CORE-9.16.7.5-004, CORE-9.15.1.2-002, CORE-9.15.1.2-004, CORE-9.15.1.6-009, CORE-9.15.1.6-010
#[test]
fn configuration_rules() {
    use IcdConfigError as E;
    assert_eq!(lit().validate(), Ok(()));
    assert_eq!(sit().validate(), Ok(()));
    let bad = |f: &dyn Fn(&mut IcdConfig), base: IcdConfig| {
        let mut c = base;
        f(&mut c);
        c.validate()
    };
    assert_eq!(
        bad(&|c| c.idle_mode_duration = 0, lit()),
        Err(E::IdleModeDuration)
    );
    assert_eq!(
        bad(&|c| c.idle_mode_duration = 64801, lit()),
        Err(E::IdleModeDuration)
    );
    // IdleModeDuration (s) not below ActiveModeDuration (ms).
    assert_eq!(
        bad(
            &|c| {
                c.idle_mode_duration = 4;
                c.maximum_check_in_backoff = 4;
                c.slow_polling = Duration::from_secs(4);
            },
            lit()
        ),
        Err(E::IdleModeDuration)
    );
    assert_eq!(
        bad(&|c| c.maximum_check_in_backoff = 599, lit()),
        Err(E::MaximumCheckInBackoff)
    );
    assert_eq!(
        bad(&|c| c.maximum_check_in_backoff = 64801, lit()),
        Err(E::MaximumCheckInBackoff)
    );
    assert_eq!(
        bad(&|c| c.clients_per_fabric = 0, lit()),
        Err(E::ClientsPerFabric)
    );
    // LITS needs CIP and UAT; DSLS needs LITS.
    assert_eq!(bad(&|c| c.check_in = false, lit()), Err(E::Features));
    assert_eq!(
        bad(&|c| c.user_active_mode_trigger = None, lit()),
        Err(E::Features)
    );
    assert_eq!(bad(&|c| c.dynamic_sit_lit = true, sit()), Err(E::Features));
    // A LIT ICD: a threshold of 5 s at least, fast polling below the
    // ActiveModeDuration.
    assert_eq!(
        bad(&|c| c.active_mode_threshold = 4999, lit()),
        Err(E::LongIdleTime)
    );
    assert_eq!(
        bad(&|c| c.fast_polling = Duration::from_millis(5000), lit()),
        Err(E::LongIdleTime)
    );
    // A LIT ICD operating as SIT polls every 15 s at most.
    assert_eq!(
        bad(&|c| c.sit_slow_polling = Duration::from_secs(16), lit()),
        Err(E::Polling)
    );
    assert_eq!(
        bad(&|c| c.fast_polling = Duration::ZERO, sit()),
        Err(E::Polling)
    );
    // A SIT ICD polls within the 15 s SIT maximum; a LIT ICD, configured
    // as one, polls more slowly than that.
    assert_eq!(
        bad(&|c| c.slow_polling = Duration::from_secs(15), sit()),
        Ok(())
    );
    assert_eq!(
        bad(&|c| c.slow_polling = Duration::from_secs(16), sit()),
        Err(E::Polling)
    );
    assert_eq!(
        bad(&|c| c.slow_polling = Duration::from_secs(15), lit()),
        Err(E::Polling)
    );
    assert_eq!(
        bad(&|c| c.max_stay_active = Duration::from_secs(29), sit()),
        Err(E::StayActive)
    );
    // The hint and the instruction.
    let hint = |hint: u32, instruction: Option<&str>| UserActiveModeTrigger {
        hint,
        instruction: instruction.map(str::to_string),
    };
    for (h, ok) in [
        (
            hint(trigger::POWER_CYCLE | trigger::SETUP_BUTTON, None),
            true,
        ),
        (hint(trigger::RESET_BUTTON_SECONDS, Some("6")), true),
        (hint(trigger::RESET_BUTTON_SECONDS, Some("06")), false),
        (hint(trigger::RESET_BUTTON_SECONDS, Some("six")), false),
        (hint(trigger::RESET_BUTTON_SECONDS, None), false),
        (hint(trigger::ACTUATE_SENSOR_SECONDS, Some("10")), true),
        (hint(trigger::ACTUATE_SENSOR_TIMES, Some("3")), true),
        (hint(trigger::RESET_BUTTON_TIMES, Some("3")), true),
        (hint(trigger::SETUP_BUTTON_SECONDS, Some("5")), true),
        (hint(trigger::SETUP_BUTTON_TIMES, Some("2")), true),
        (hint(trigger::APP_DEFINED_BUTTON, Some("2")), true),
        (hint(trigger::APP_DEFINED_BUTTON, None), false),
        (
            hint(trigger::CUSTOM_INSTRUCTION, Some("Press the dial twice")),
            true,
        ),
        (
            hint(trigger::CUSTOM_INSTRUCTION, Some(&"x".repeat(129))),
            false,
        ),
        // The blink bits may leave the colour out, or give six hex digits.
        (hint(trigger::SETUP_BUTTON_LIGHTS_BLINK, None), true),
        (
            hint(trigger::ACTUATE_SENSOR_LIGHTS_BLINK, Some("00FF7a")),
            true,
        ),
        (
            hint(trigger::RESET_BUTTON_LIGHTS_BLINK, Some("00FF7")),
            false,
        ),
        (
            hint(trigger::RESET_BUTTON_LIGHTS_BLINK, Some("00GG00")),
            false,
        ),
        // Two bits that depend on the instruction.
        (
            hint(
                trigger::RESET_BUTTON_SECONDS | trigger::SETUP_BUTTON_TIMES,
                Some("3"),
            ),
            false,
        ),
        (hint(1 << 17, None), false),
    ] {
        assert_eq!(h.valid(), ok, "{h:?}");
        let r = bad(&|c| c.user_active_mode_trigger = Some(h.clone()), lit());
        assert_eq!(r.is_ok(), ok, "{h:?}");
    }
    // The node refuses to start with a broken configuration.
    let mut nc = NodeConfig::new("eth0");
    let mut c = lit();
    c.active_mode_threshold = 1000;
    nc.icd = Some(c);
    let r = Node::new(
        factory(CommissioningFlow::Standard),
        nc,
        MemoryStore::default(),
        None,
        Instant::now(),
    );
    assert!(matches!(r, Err(StartError::Icd(E::LongIdleTime))));
}

// ----- attributes -------------------------------------------------------------

// A LIT ICD with every feature: the revision, the FeatureMap, the
// attributes and their values, and its operating mode, SIT while no
// client is registered.
// req: CORE-9.16.1-001, CORE-9.16.4-001, CORE-9.16.4.1-001, CORE-9.16.6.1-001, CORE-9.16.6.2-001, CORE-9.16.6.3-001, CORE-9.16.6.5-001, CORE-9.16.6.6-001, CORE-9.16.6.7-001, CORE-9.16.6.8-001, CORE-9.16.6.8-002, CORE-9.16.6.9-001, CORE-9.16.6.9-003, CORE-9.16.6.10-001, CORE-9.15.1.6-002, CORE-9.15.1.6-013, CORE-9.16.7.4-001, CORE-9.16.6.4-001
#[test]
fn attributes_of_a_lit_icd() {
    let mut cfg = lit();
    cfg.dynamic_sit_lit = true;
    cfg.user_active_mode_trigger = Some(UserActiveModeTrigger {
        hint: trigger::SETUP_BUTTON_SECONDS | trigger::POWER_CYCLE,
        instruction: Some("5".into()),
    });
    let mut w = world(cfg);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    assert_eq!(unsigned(&read(&mut w, a, c, CLUSTER_REVISION)), 3);
    assert_eq!(unsigned(&read(&mut w, a, c, FEATURE_MAP)), 0b1111);
    assert_eq!(unsigned(&read(&mut w, a, c, attr::IDLE_MODE_DURATION)), 600);
    assert_eq!(
        unsigned(&read(&mut w, a, c, attr::ACTIVE_MODE_DURATION)),
        5000
    );
    assert_eq!(
        unsigned(&read(&mut w, a, c, attr::ACTIVE_MODE_THRESHOLD)),
        30_000
    );
    assert_eq!(read(&mut w, a, c, attr::REGISTERED_CLIENTS), list([]));
    let counter = unsigned(&read(&mut w, a, c, attr::ICD_COUNTER));
    assert_eq!(counter, u64::from(w.node.icd_status().unwrap().counter));
    assert_eq!(
        unsigned(&read(&mut w, a, c, attr::CLIENTS_SUPPORTED_PER_FABRIC)),
        1
    );
    assert_eq!(
        unsigned(&read(&mut w, a, c, attr::USER_ACTIVE_MODE_TRIGGER_HINT)),
        u64::from(trigger::SETUP_BUTTON_SECONDS | trigger::POWER_CYCLE)
    );
    assert_eq!(
        read(&mut w, a, c, attr::USER_ACTIVE_MODE_TRIGGER_INSTRUCTION),
        Value::Utf8("5".into())
    );
    // SIT until a client registers.
    assert_eq!(unsigned(&read(&mut w, a, c, attr::OPERATING_MODE)), 0);
    assert_eq!(
        unsigned(&read(&mut w, a, c, attr::MAXIMUM_CHECK_IN_BACKOFF)),
        600
    );
    let Value::Array(attrs) = read(&mut w, a, c, ATTRIBUTE_LIST) else {
        panic!("AttributeList")
    };
    let attrs: Vec<u64> = attrs.iter().map(|e| unsigned(&e.value)).collect();
    for at in 0..=9u64 {
        assert!(attrs.contains(&at), "attribute {at}");
    }
    let Value::Array(cmds) = read(&mut w, a, c, ACCEPTED) else {
        panic!("AcceptedCommandList")
    };
    let cmds: Vec<u64> = cmds.iter().map(|e| unsigned(&e.value)).collect();
    assert_eq!(cmds, vec![0, 2, 3]);
}

// A SIT ICD with the UAT feature but no instruction-dependent bit has no
// UserActiveModeTriggerInstruction and no OperatingMode attribute.
// req: CORE-9.16.6.7-001, CORE-9.16.4-001, CORE-9.15.1.4-001
#[test]
fn attributes_of_a_sit_icd() {
    let mut cfg = sit();
    cfg.user_active_mode_trigger = Some(UserActiveModeTrigger {
        hint: trigger::RESET_BUTTON,
        instruction: None,
    });
    let mut w = world(cfg);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    assert_eq!(unsigned(&read(&mut w, a, c, FEATURE_MAP)), 0b0011);
    assert_eq!(
        unsigned(&read(&mut w, a, c, attr::USER_ACTIVE_MODE_TRIGGER_HINT)),
        u64::from(trigger::RESET_BUTTON)
    );
    assert_eq!(
        w.read(a, c, icdm::ID, attr::USER_ACTIVE_MODE_TRIGGER_INSTRUCTION),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    assert_eq!(
        w.read(a, c, icdm::ID, attr::OPERATING_MODE),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
    // A user active mode trigger wakes it.
    until_idle(&mut w);
    let now = w.now;
    w.node.icd_user_active_mode_trigger(now).unwrap();
    assert_eq!(w.node.icd_status().unwrap().mode, Mode::Active);
}

// ----- registration -------------------------------------------------------------

// RegisterClient: a new entry while the fabric has room, its response
// carrying ICDCounter; RESOURCE_EXHAUSTED past ClientsSupportedPerFabric;
// an existing entry replaced by an administrator whatever verification
// key it gives, and by a Manage client only with the stored key.
// RegisteredClients lists the entries without their keys, readable by an
// administrator only.
// req: CORE-9.16.7.1-001, CORE-9.16.7.1-002, CORE-9.16.7.1-003, CORE-9.16.7.1-005, CORE-9.16.7.1-006, CORE-9.16.7.1-007, CORE-9.16.7.1-009, CORE-9.16.7.1-011, CORE-9.16.7.1-012, CORE-9.16.7.1-013, CORE-9.16.7.1-014, CORE-9.16.7.1-015, CORE-9.16.7.1-016, CORE-9.16.7.1-017, CORE-9.16.7.1-018, CORE-9.16.7.1-019, CORE-9.16.7.1-020, CORE-9.16.7.1-021, CORE-9.16.7.1-022, CORE-9.16.7.1-023, CORE-9.16.7.1-026, CORE-9.16.7.1-027, CORE-9.16.7.1-029, CORE-9.16.7.1-030, CORE-9.16.7.1-031, CORE-9.16.7.1-032, CORE-9.16.7.2-001, CORE-9.16.7.2-002, CORE-9.16.7.2-003, CORE-9.16.7.2-004, CORE-9.16.6.4-001, CORE-9.16.6.4-002, CORE-9.16.5.3-001, CORE-9.16.5.3-002, CORE-9.16.5.3-006, CORE-9.15.1.3-003, CORE-9.15.2.2-005, CORE-9.15.1.3-004
#[test]
fn register_client() {
    let mut w = world(lit());
    let a = w.admin();
    let (fabric, c) = w.commission(a, NODE);
    let counter = unsigned(&read(&mut w, a, c, attr::ICD_COUNTER)) as u32;
    // The CheckInNodeID and the MonitoredSubject may differ.
    assert_eq!(
        register(&mut w, a, c, ADMIN, 0x0000_0000_0000_7777, KEY, None, 0),
        Ok(counter)
    );
    let entry = |node: u64, subject: u64, ty: u64| {
        list([Value::Structure(vec![
            Element::new(weft_tlv::Tag::Context(1), u(node)),
            Element::new(weft_tlv::Tag::Context(2), u(subject)),
            Element::new(weft_tlv::Tag::Context(4), u(ty)),
            Element::new(weft_tlv::Tag::Context(254), u(fabric.into())),
        ])])
    };
    assert_eq!(
        read(&mut w, a, c, attr::REGISTERED_CLIENTS),
        entry(ADMIN, 0x7777, 0)
    );
    // One slot per fabric here.
    assert_eq!(
        register(&mut w, a, c, ADMIN + 9, ADMIN + 9, KEY2, None, 0),
        Err(Status::RESOURCE_EXHAUSTED)
    );
    // The administrator replaces the entry; a verification key it gives is
    // ignored.
    assert_eq!(
        register(&mut w, a, c, ADMIN, ADMIN, KEY2, Some([0x99; 16]), 1),
        Ok(counter)
    );
    assert_eq!(
        read(&mut w, a, c, attr::REGISTERED_CLIENTS),
        entry(ADMIN, ADMIN, 1)
    );
    // A Manage client must give the stored key.
    let (m, mc) = manager(&mut w, a, c);
    assert_eq!(
        register(&mut w, m, mc, ADMIN, ADMIN, KEY, None, 0),
        Err(Status::FAILURE)
    );
    assert_eq!(
        register(&mut w, m, mc, ADMIN, ADMIN, KEY, Some(KEY), 0),
        Err(Status::FAILURE)
    );
    // A verification key of another length is no valid key.
    let r = w
        .invoke(
            m,
            mc,
            icdm::ID,
            cmd::REGISTER_CLIENT,
            fields(&[
                (0, u(ADMIN)),
                (1, u(ADMIN)),
                (2, b(&KEY)),
                (3, b(&KEY2[..8])),
                (4, u(0)),
            ]),
            Some(cmd::REGISTER_CLIENT_RESPONSE),
        )
        .unwrap();
    assert_eq!(status(&r).status, Status::FAILURE);
    assert_eq!(
        register(&mut w, m, mc, ADMIN, ADMIN + 1, KEY, Some(KEY2), 0),
        Ok(counter)
    );
    // The Manage client may not read the list.
    assert_eq!(
        w.read(m, mc, icdm::ID, attr::REGISTERED_CLIENTS),
        Err(Status::UNSUPPORTED_ACCESS)
    );
    assert_eq!(
        w.read(m, mc, icdm::ID, attr::ICD_COUNTER),
        Err(Status::UNSUPPORTED_ACCESS)
    );
    assert_eq!(
        read(&mut w, a, c, attr::REGISTERED_CLIENTS),
        entry(ADMIN, ADMIN + 1, 0)
    );
    // A key of the wrong length is a constraint error.
    let r = w
        .invoke(
            a,
            c,
            icdm::ID,
            cmd::REGISTER_CLIENT,
            fields(&[(0, u(5)), (1, u(5)), (2, b(&KEY[..15])), (4, u(0))]),
            Some(cmd::REGISTER_CLIENT_RESPONSE),
        )
        .unwrap();
    assert_eq!(status(&r).status, Status::CONSTRAINT_ERROR);
    // An unknown client type too.
    let r = w
        .invoke(
            a,
            c,
            icdm::ID,
            cmd::REGISTER_CLIENT,
            fields(&[(0, u(ADMIN)), (1, u(5)), (2, b(&KEY)), (4, u(2))]),
            Some(cmd::REGISTER_CLIENT_RESPONSE),
        )
        .unwrap();
    assert_eq!(status(&r).status, Status::CONSTRAINT_ERROR);
}

// UnregisterClient: NOT_FOUND with no entry for the fabric or none for
// the node; a Manage client needs the stored key, an administrator does
// not; the entry goes.
// req: CORE-9.16.7.3-002, CORE-9.16.7.3-003, CORE-9.16.7.3-004, CORE-9.16.7.3-005, CORE-9.16.7.3-006, CORE-9.16.7.3-008, CORE-9.16.7.3-009, CORE-9.16.7.3-010, CORE-9.16.7.3-011, CORE-9.16.7.3-012, CORE-9.16.7.3-015, CORE-9.16.7.3-016, CORE-9.16.7.3-017, CORE-9.16.7.3-018, CORE-9.16.7.3-019, CORE-9.16.7.3-020, CORE-9.16.7.3-021, CORE-9.16.7.3-022, CORE-9.16.7.3-023, CORE-9.16.7.3-024, CORE-9.16.7.3-025, CORE-9.16.7.3-026, CORE-9.16.7.3-027, CORE-9.16.7.3-028, CORE-9.16.7.3-031, CORE-9.16.7.3-032
#[test]
fn unregister_client() {
    let mut cfg = lit();
    cfg.clients_per_fabric = 3;
    let mut w = world(cfg);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    assert_eq!(unregister(&mut w, a, c, ADMIN, None), Status::NOT_FOUND);
    register(&mut w, a, c, ADMIN, ADMIN, KEY, None, 0).unwrap();
    register(&mut w, a, c, 0x55, 0x55, KEY2, None, 0).unwrap();
    assert_eq!(unregister(&mut w, a, c, 0x66, None), Status::NOT_FOUND);
    let (m, mc) = manager(&mut w, a, c);
    assert_eq!(unregister(&mut w, m, mc, 0x55, None), Status::FAILURE);
    assert_eq!(
        unregister(&mut w, m, mc, 0x55, Some(&KEY2[..4])),
        Status::FAILURE
    );
    assert_eq!(unregister(&mut w, m, mc, 0x55, Some(&KEY)), Status::FAILURE);
    assert_eq!(
        unregister(&mut w, m, mc, 0x55, Some(&KEY2)),
        Status::SUCCESS
    );
    // The administrator's verification key, wrong as it is, is ignored.
    assert_eq!(
        unregister(&mut w, a, c, ADMIN, Some(&KEY2)),
        Status::SUCCESS
    );
    assert_eq!(read(&mut w, a, c, attr::REGISTERED_CLIENTS), list([]));
    assert!(
        w.node
            .core()
            .icd
            .as_ref()
            .unwrap()
            .registrations()
            .is_empty()
    );
}

// ----- modes ------------------------------------------------------------------------

// The node starts in Active Mode at the Fast Polling interval, goes idle
// once its time is up and nothing holds it, polls slowly there, and wakes
// after IdleModeDuration or on network activity, which also keeps it
// active for the ActiveModeThreshold.
// req: CORE-9.15.1.1-001, CORE-9.15.1.1-002, CORE-9.15.1.1-003, CORE-9.16.6.1-001, CORE-9.16.6.2-001, CORE-9.16.6.3-001
#[test]
fn idle_and_active_modes() {
    let mut w = world(sit());
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let s = w.node.icd_status().unwrap();
    assert_eq!(s.mode, Mode::Active);
    assert_eq!(s.polling, Duration::from_millis(200));
    // The commissioning interactions just ended: the threshold of 5 s
    // runs from them.
    w.advance(Duration::from_secs(4));
    assert_eq!(w.node.icd_status().unwrap().mode, Mode::Active);
    w.advance(Duration::from_secs(2));
    let s = w.node.icd_status().unwrap();
    assert_eq!(s.mode, Mode::Idle);
    assert_eq!(s.polling, Duration::from_secs(5));
    // Idle at most IdleModeDuration (300 s), counted from 5 s.
    w.advance(Duration::from_secs(298));
    assert_eq!(w.node.icd_status().unwrap().mode, Mode::Idle);
    w.advance(Duration::from_secs(1));
    assert_eq!(w.node.icd_status().unwrap().mode, Mode::Active);
    // ActiveModeDuration (1 s) later it is idle again.
    w.advance(Duration::from_millis(1000));
    assert_eq!(w.node.icd_status().unwrap().mode, Mode::Idle);
    // A read wakes it, and keeps it awake for the threshold.
    w.advance(Duration::from_secs(10));
    read(&mut w, a, c, attr::IDLE_MODE_DURATION);
    assert_eq!(w.node.icd_status().unwrap().mode, Mode::Active);
    w.advance(Duration::from_millis(4900));
    assert_eq!(w.node.icd_status().unwrap().mode, Mode::Active);
    w.advance(Duration::from_millis(200));
    assert_eq!(w.node.icd_status().unwrap().mode, Mode::Idle);
}

// StayActiveRequest: the promise is the greater of the time asked for,
// capped by the power budget, and the time the node meant to stay
// active; the node keeps it.
// req: CORE-9.16.7.4-001, CORE-9.16.7.4-002, CORE-9.16.7.5-001, CORE-9.16.7.5-002, CORE-9.16.7.5-003, CORE-9.16.7.5-004, CORE-9.15.2.5-009, CORE-9.16.7.4-003, CORE-9.15.2.5-008
#[test]
fn stay_active_request() {
    let mut cfg = lit();
    cfg.max_stay_active = Duration::from_secs(30);
    let mut w = world(cfg);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    until_idle(&mut w);
    // Asked 20 s: the request's own arrival keeps the node active for
    // the 30 s threshold, and the greater of the two is promised.
    let p = stay_active(&mut w, a, c, 20_000);
    assert!((29_000..=30_000).contains(&p), "{p}");
    // Asked 35 s with a 30 s budget: 30 s at least.
    let p = stay_active(&mut w, a, c, 35_000);
    assert_eq!(p, 30_000);
    // A larger budget grants what is asked.
    let mut cfg = lit();
    cfg.max_stay_active = Duration::from_secs(120);
    let mut w = world(cfg);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    until_idle(&mut w);
    assert_eq!(stay_active(&mut w, a, c, 100_000), 100_000);
    w.advance(Duration::from_secs(99));
    assert_eq!(w.node.icd_status().unwrap().mode, Mode::Active);
    w.advance(Duration::from_secs(2));
    assert_eq!(w.node.icd_status().unwrap().mode, Mode::Idle);
    // Asked little while the node is to stay longer anyway: the longer.
    let p = stay_active(&mut w, a, c, 1000);
    assert!((29_000..=30_000).contains(&p), "{p}");
}

// An open commissioning window or an armed fail-safe holds the ICD in
// Active Mode; OpenCommissioningWindow wakes it.
// req: CORE-11.19.8.1-022, CORE-11.19.8.1-023, CORE-11.19.8.2-009, CORE-11.19.8.2-010
#[test]
fn commissioning_window_holds_active_mode() {
    let mut w = world(sit());
    // Uncommissioned, the window is open from power-up.
    w.advance(Duration::from_secs(60));
    assert_eq!(w.node.icd_status().unwrap().mode, Mode::Active);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    until_idle(&mut w);
    let r = w
        .invoke_timed(
            a,
            c,
            ac::ID,
            ac::cmd::OPEN_COMMISSIONING_WINDOW,
            ocw_fields(180, 34_567_890, 1234),
        )
        .unwrap();
    assert_eq!(status(&r), StatusIB::SUCCESS);
    assert_eq!(w.node.icd_status().unwrap().mode, Mode::Active);
    w.advance(Duration::from_secs(179));
    assert_eq!(w.node.icd_status().unwrap().mode, Mode::Active);
    w.advance(Duration::from_secs(2));
    until_idle(&mut w);
    // The basic window too, where the node offers it.
    let r = w
        .invoke_timed(
            a,
            c,
            ac::ID,
            ac::cmd::OPEN_BASIC_COMMISSIONING_WINDOW,
            fields(&[(0, u(180))]),
        )
        .unwrap();
    if status(&r) == StatusIB::SUCCESS {
        w.advance(Duration::from_secs(170));
        assert_eq!(w.node.icd_status().unwrap().mode, Mode::Active);
        w.advance(Duration::from_secs(20));
        until_idle(&mut w);
    }
    // A fail-safe armed over CASE holds it too.
    let r = w
        .invoke(
            a,
            c,
            weft_node::clusters::general_commissioning::ID,
            weft_node::clusters::general_commissioning::cmd::ARM_FAIL_SAFE,
            fields(&[(0, u(100)), (1, u(1))]),
            Some(weft_node::clusters::general_commissioning::cmd::ARM_FAIL_SAFE_RESPONSE),
        )
        .unwrap();
    assert!(response(&r).is_ok());
    w.advance(Duration::from_secs(90));
    assert_eq!(w.node.icd_status().unwrap().mode, Mode::Active);
    w.advance(Duration::from_secs(20));
    until_idle(&mut w);
}

// ----- Check-In ---------------------------------------------------------------------

// On each wake the node sends a Check-In message to a registered permanent
// client with no subscription: unsecured with Session ID 0 and no node
// IDs, the global unencrypted counter, I set and R, SX and V clear, the
// Secure Channel protocol and the ICD Check-In opcode. The payload is the
// nonce, then the counter and ActiveModeThreshold encrypted, then the
// MIC; the client decrypts and validates it against the counter the
// registration returned, and each message carries a counter of its own.
// req: CORE-9.15.1.3-001, CORE-9.15.1.3-002, CORE-9.15.1.3-005, CORE-9.15.1.3-006, CORE-9.15.1.3-007, CORE-9.15.1.3-012, CORE-9.15.1.3-013, CORE-9.15.1.3-014, CORE-9.15.1.3-015, CORE-9.15.1.3-016, CORE-9.15.1.3-017, CORE-9.15.1.3-018, CORE-9.15.1.3-019, CORE-9.15.1.3-020, CORE-9.15.1.3-021, CORE-9.15.1.3-022, CORE-9.15.1.3-023, CORE-9.15.1.3-024, CORE-9.15.1.3-025, CORE-9.15.1.3-026, CORE-9.15.1.3-027, CORE-4.22.1.1-001, CORE-4.22.2.1-001, CORE-4.22.2.2-001, CORE-4.22.2.2-002, CORE-4.22.2.2-003, CORE-4.22.2.3-001, CORE-4.22.3.1-001, CORE-4.22.3.1-002, CORE-4.22.3.1-003, CORE-4.22.3.2-001, CORE-4.22.3.2-002, CORE-4.22.3.2-003, CORE-4.22.4.1-001, CORE-4.22.4.1-003, CORE-4.22.4.1-005, CORE-4.22.4.1-006, CORE-4.22.4.1-007, CORE-4.22.4.1-009, CORE-4.22.4.1-010, CORE-4.6.3-001, CORE-4.6.3-003, CORE-4.6.3-004, CORE-9.16.6.5-001, CORE-9.16.5.3-001, CORE-9.16.7.1-004
#[test]
fn check_in_on_each_wake() {
    let mut w = world(lit());
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let start = register(&mut w, a, c, ADMIN, ADMIN, KEY, None, 0).unwrap();
    let mut client = [(KEY, ClientCounter::new(start))];
    until_idle(&mut w);
    check_ins(&mut w);
    let mut seen = Vec::new();
    let mut last_counter = None;
    for round in 0..3 {
        // Each Check-In keeps the node active for the threshold; the
        // next wake is IdleModeDuration after it goes idle.
        until_idle(&mut w);
        w.advance(Duration::from_secs(600));
        let got = check_ins(&mut w);
        assert_eq!(got.len(), 1, "round {round}");
        let d = &got[0];
        // Message flags: version 0, S clear, DSIZ 0; Session ID 0;
        // Security Flags: Session Type 0, no P, C or MX.
        assert_eq!(d[0], 0);
        assert_eq!(&d[1..3], &[0, 0]);
        assert_eq!(d[3], 0);
        let counter = u32::from_le_bytes(d[4..8].try_into().unwrap());
        if let Some(l) = last_counter {
            assert_eq!(
                counter,
                u32::wrapping_add(l, 1),
                "global unencrypted counter"
            );
        }
        last_counter = Some(counter);
        // Exchange flags: I only. Opcode 0x50, Secure Channel.
        assert_eq!(d[8], 0x01);
        assert_eq!(d[9], 0x50);
        assert_eq!(&d[12..14], &[0, 0]);
        let payload = &d[14..];
        assert_eq!(payload.len(), 13 + 4 + 2 + 16);
        let nonce = &payload[..13];
        let acc = check_in::receive(&mut client, payload).expect("accepted");
        assert_eq!(acc.index, 0);
        assert!(!acc.refresh);
        assert_eq!(acc.opened.application_data, 30_000u16.to_le_bytes());
        assert_eq!(nonce, &check_in::nonce(&KEY, acc.opened.counter)[..]);
        assert_eq!(
            nonce,
            &weft_crypto::hmac(&KEY, &acc.opened.counter.to_le_bytes())[..13]
        );
        assert_eq!(acc.opened.counter, start.wrapping_add(round + 1));
        seen.push(acc.opened.counter);
        // The same message again is refused by the client.
        assert!(check_in::receive(&mut client, payload).is_none());
        // ICDCounter follows.
        assert_eq!(w.node.icd_status().unwrap().counter, acc.opened.counter);
    }
    seen.dedup();
    assert_eq!(seen.len(), 3);
    assert_eq!(
        unsigned(&read(&mut w, a, c, attr::ICD_COUNTER)),
        u64::from(start) + 3
    );
}

// No Check-In message goes to a client with an active subscription by
// its MonitoredSubject (a CASE Authenticated Tag subject here matches
// as Access Control matches it), nor to an ephemeral client. An
// ICD picks MaxInterval up to the greater of IdleModeDuration and an hour.
// req: CORE-9.15.1.3-007, CORE-9.15.1.3-008, CORE-9.16.5.3-002, CORE-9.16.5.3-003, CORE-9.16.5.3-004, CORE-9.16.5.3-005, CORE-9.16.5.3-006, CORE-9.16.7.1-010, CORE-2.11.2.2-002
#[test]
fn no_check_in_to_subscribed_or_ephemeral_clients() {
    let mut cfg = lit();
    cfg.clients_per_fabric = 3;
    cfg.idle_mode_duration = 7200;
    cfg.maximum_check_in_backoff = 7200;
    let mut w = world(cfg);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    // The admin by its Node ID, an ephemeral client and a second
    // administrator whose subject no subscriber matches.
    register(&mut w, a, c, ADMIN, ADMIN, KEY, None, 0).unwrap();
    register(&mut w, a, c, 0x77, 0x77, KEY2, None, 1).unwrap();
    let (m, _) = manager(&mut w, a, c);
    let other = w.admins[m].node_id;
    register(&mut w, a, c, other, other, [0x33; 16], None, 0).unwrap();
    w.subscribe_attributes(
        a,
        c,
        vec![AttributePath::new(0, icdm::ID, attr::OPERATING_MODE)],
        60,
    )
    .unwrap();
    w.take_attribute_reports(a);
    until_idle(&mut w);
    check_ins(&mut w);
    // The ICD's MaxInterval is its IdleModeDuration, within the limit of
    // the greater of that and an hour: no report for the asked 60 s.
    w.advance(Duration::from_secs(3600));
    assert!(w.take_attribute_reports(a).is_empty());
    w.advance(Duration::from_secs(3600));
    let sent = w.sniff.len();
    let got = check_ins(&mut w);
    // The report at MaxInterval went out to keep the subscription alive.
    assert!(sent > got.len());
    // Only the client nobody subscribes for gets one.
    assert_eq!(got.len(), 1);
    let mut keys = [
        (KEY, ClientCounter::new(0)),
        (KEY2, ClientCounter::new(0)),
        ([0x33; 16], ClientCounter::new(0)),
    ];
    let acc = check_in::receive(&mut keys, &got[0][14..]).unwrap();
    assert_eq!(acc.index, 2);
}

// A client that misses Check-In messages is backed off for, but never
// longer than MaximumCheckInBackoff; a message from the client, or a user
// active mode trigger, starts its count again. Going offline does not
// unregister anybody.
// req: CORE-9.15.1.3-009, CORE-9.15.1.3-010, CORE-9.15.1.3-011, CORE-9.16.6.10-001
#[test]
fn check_in_backoff() {
    let mut cfg = lit();
    cfg.misses_before_backoff = 2;
    cfg.maximum_check_in_backoff = 2400;
    let mut w = world(cfg);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    register(&mut w, a, c, ADMIN, ADMIN, KEY, None, 0).unwrap();
    until_idle(&mut w);
    check_ins(&mut w);
    // A wake every 600 s of Idle Mode; after two misses at most one
    // message in 2400 s.
    let mut sent = Vec::new();
    let mut times = Vec::new();
    for i in 1..=12u32 {
        if next_wake(&mut w) {
            sent.push(i);
            times.push(w.now);
        }
    }
    assert_eq!(sent, vec![1, 2, 5, 8, 11]);
    for p in times.windows(2) {
        assert!(p[1] - p[0] <= Duration::from_secs(2400));
    }
    assert_eq!(w.node.core().icd.as_ref().unwrap().registrations().len(), 1);
    // The user's trigger clears the count: the next wakes send again.
    let now = w.now;
    w.node.icd_user_active_mode_trigger(now).unwrap();
    check_ins(&mut w);
    let sent: Vec<bool> = (0..3).map(|_| next_wake(&mut w)).collect();
    assert_eq!(sent, [true, true, false]);
    // The client speaking clears it too.
    read(&mut w, a, c, attr::IDLE_MODE_DURATION);
    check_ins(&mut w);
    assert!(next_wake(&mut w));
}

// The client side of the Check-In Protocol: decryption with each
// candidate key until one works, the nonce checked against the counter,
// counter validation modulo 2^32 (across the rollover too), the offset
// stored, and the key refresh once half the counter space is used. An
// empty application data is a zero-length array.
// req: CORE-4.22.1.2-001, CORE-4.22.1.2-002, CORE-4.22.2.2-004, CORE-4.22.3.3-001, CORE-4.22.3.3-002, CORE-4.22.3.3-003, CORE-4.22.3.3-004, CORE-4.22.3.4-002, CORE-4.22.3.4-003, CORE-4.22.4.2-001, CORE-4.22.4.2-002, CORE-4.22.4.2-003, CORE-4.22.4.2-004, CORE-4.22.4.2-005, CORE-4.22.4.2-006, CORE-4.22.4.2-007, CORE-4.22.4.2-008, CORE-4.22.4.2-009, CORE-4.22.4.2-010, CORE-4.22.4.2-011, CORE-4.22.4.2-012, CORE-4.22.4.2-013, CORE-4.22.4.2-014, CORE-4.22.4.2-015, CORE-4.22.4.2-016, CORE-4.22.4.2-018, CORE-4.22.4.2-019, CORE-4.22.4.2-020
#[test]
fn check_in_client_side() {
    let m = check_in::seal(&KEY, 7, &[]).unwrap();
    assert_eq!(m.len(), 13 + 4 + 16);
    let o = check_in::open(&KEY, &m).unwrap();
    assert_eq!(o.counter, 7);
    assert!(o.application_data.is_empty());
    assert!(check_in::open(&KEY2, &m).is_none());
    // Two servers, each with its own key: the second key is the server.
    let mut keys = [
        (KEY2, ClientCounter::new(100)),
        (KEY, ClientCounter::new(u32::MAX - 1)),
    ];
    // Across the rollover: start 2^32 - 2, counter 1 is offset 3.
    let m = check_in::seal(&KEY, 1, b"ab").unwrap();
    let acc = check_in::receive(&mut keys, &m).unwrap();
    assert_eq!(acc.index, 1);
    assert_eq!(acc.opened.application_data, b"ab");
    assert_eq!(keys[1].1.offset, 3);
    // Not past the last offset: discarded.
    let m0 = check_in::seal(&KEY, 0, b"ab").unwrap();
    assert!(check_in::receive(&mut keys, &m0).is_none());
    assert!(check_in::receive(&mut keys, &m).is_none());
    // A nonce that does not belong to the counter: discarded, though the
    // AEAD itself verifies.
    let mut forged = check_in::seal(&KEY, 9, &[]).unwrap();
    let wrong = check_in::nonce(&KEY, 10);
    let ct = weft_crypto::aead_encrypt(
        &weft_crypto::SymmetricKey(KEY),
        &9u32.to_le_bytes(),
        &[],
        &wrong,
    );
    forged.clear();
    forged.extend_from_slice(&wrong);
    forged.extend_from_slice(&ct);
    assert!(check_in::receive(&mut keys, &forged).is_none());
    // No key works: discarded.
    let m = check_in::seal(&[0x44; 16], 5, &[]).unwrap();
    assert!(check_in::receive(&mut keys, &m).is_none());
    // Half the counter space used: refresh.
    let mut keys = [(KEY, ClientCounter::new(10))];
    let m = check_in::seal(&KEY, 10 + (1 << 31) - 1, &[]).unwrap();
    assert!(!check_in::receive(&mut keys, &m).unwrap().refresh);
    let m = check_in::seal(&KEY, 10 + (1 << 31), &[]).unwrap();
    assert!(check_in::receive(&mut keys, &m).unwrap().refresh);
}

// ----- operating modes and advertising ------------------------------------------------

fn txt(w: &World) -> weft_dnssd::matter::OperationalTxt {
    let s = w
        .node
        .advertised()
        .into_iter()
        .find(|s| s.service == "_matter._tcp")
        .expect("operational service");
    weft_dnssd::matter::OperationalTxt::parse(&s.txt)
}

// A LIT ICD operates as SIT until a client registers: ICD=0 with SII, SAI
// and SAT, and the SIT slow polling interval as SESSION_IDLE_INTERVAL.
// Once registered it operates as LIT: ICD=1 without SII, OperatingMode
// LIT reported to subscribers. With DynamicSitLitSupport the application
// may keep it SIT; without registrations it is SIT again. Polling changes
// at run time reach the session parameters and the keys.
// req: CORE-9.15.1.6-003, CORE-9.15.1.6-005, CORE-9.15.1.6-007, CORE-9.15.1.6-008, CORE-9.15.1.6-013, CORE-9.15.1.6-018, CORE-9.15.1.6-019, CORE-9.15.1.6-020, CORE-9.15.1.6-021, CORE-9.15.1.6-022, CORE-9.15.1.6-024, CORE-9.15.1.5-002, CORE-9.15.1.5-003, CORE-9.15.1.2-002, CORE-9.15.1.2-004, CORE-9.15.1.2-005, CORE-9.15.2.5-001, CORE-9.15.2.5-002, CORE-9.16.6.9-001, CORE-9.16.6.9-002, CORE-9.16.6.9-003, CORE-9.16.4.1-001
#[test]
fn operating_modes_and_their_keys() {
    let mut cfg = lit();
    cfg.dynamic_sit_lit = true;
    let mut w = world(cfg);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let t = txt(&w);
    assert_eq!(t.common.long_idle_time, Some(false));
    assert_eq!(t.common.idle_interval_ms, Some(10_000));
    assert_eq!(t.common.active_interval_ms, Some(1000));
    assert_eq!(t.common.active_threshold_ms, Some(30_000));
    let p = w.node.sessions().local_parameters();
    assert_eq!(p.mrp.idle_interval, Duration::from_secs(10));
    assert_eq!(p.mrp.active_interval, Duration::from_secs(1));
    assert_eq!(p.mrp.active_threshold, Duration::from_secs(30));
    w.subscribe_attributes(
        a,
        c,
        vec![AttributePath::new(0, icdm::ID, attr::OPERATING_MODE)],
        60,
    )
    .unwrap();
    w.take_attribute_reports(a);
    register(&mut w, a, c, ADMIN, ADMIN, KEY, None, 0).unwrap();
    assert_eq!(unsigned(&read(&mut w, a, c, attr::OPERATING_MODE)), 1);
    assert_eq!(
        w.node.icd_status().unwrap().operating_mode,
        OperatingMode::Lit
    );
    let t = txt(&w);
    assert_eq!(t.common.long_idle_time, Some(true));
    assert_eq!(t.common.idle_interval_ms, None);
    assert_eq!(t.common.active_interval_ms, Some(1000));
    assert_eq!(t.common.active_threshold_ms, Some(30_000));
    assert_eq!(
        w.node.sessions().local_parameters().mrp.idle_interval,
        Duration::from_secs(600)
    );
    w.advance(Duration::from_secs(1));
    let reports = w.take_attribute_reports(a);
    assert!(
        reports
            .iter()
            .flatten()
            .any(|(p, v)| p.attribute == Some(attr::OPERATING_MODE) && *v == u(1)),
        "{reports:?}"
    );
    // The application keeps it SIT, then lets it be LIT again.
    let now = w.now;
    assert!(w.node.set_icd_operating_mode(false, now).unwrap());
    assert_eq!(unsigned(&read(&mut w, a, c, attr::OPERATING_MODE)), 0);
    assert_eq!(txt(&w).common.long_idle_time, Some(false));
    assert_eq!(txt(&w).common.idle_interval_ms, Some(10_000));
    let now = w.now;
    assert!(w.node.set_icd_operating_mode(true, now).unwrap());
    assert_eq!(txt(&w).common.long_idle_time, Some(true));
    // New polling intervals: new SAI.
    let now = w.now;
    assert!(
        w.node
            .set_icd_polling(
                Duration::from_millis(500),
                Duration::from_secs(600),
                Duration::from_secs(8),
                now
            )
            .unwrap()
    );
    assert_eq!(txt(&w).common.active_interval_ms, Some(500));
    let now = w.now;
    assert!(
        !w.node
            .set_icd_polling(
                Duration::from_millis(500),
                Duration::from_secs(600),
                Duration::from_secs(16),
                now
            )
            .unwrap()
    );
    // Unregistered: SIT, with the SIT polling interval.
    assert_eq!(unregister(&mut w, a, c, ADMIN, None), Status::SUCCESS);
    assert_eq!(unsigned(&read(&mut w, a, c, attr::OPERATING_MODE)), 0);
    let t = txt(&w);
    assert_eq!(t.common.long_idle_time, Some(false));
    assert_eq!(t.common.idle_interval_ms, Some(8000));
    // A user active mode trigger leaves it SIT.
    let now = w.now;
    w.node.icd_user_active_mode_trigger(now).unwrap();
    assert_eq!(
        w.node.icd_status().unwrap().operating_mode,
        OperatingMode::Sit
    );
}

// Without DynamicSitLitSupport the application cannot hold a registered
// LIT ICD in SIT operation; a SIT ICD never publishes the ICD key.
// req: CORE-9.15.1.6-022, CORE-9.15.1.5-002, CORE-9.15.1.5-003
#[test]
fn no_dynamic_switching_without_the_feature() {
    let mut w = world(lit());
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    register(&mut w, a, c, ADMIN, ADMIN, KEY, None, 0).unwrap();
    let now = w.now;
    assert!(!w.node.set_icd_operating_mode(false, now).unwrap());
    assert_eq!(
        w.node.icd_status().unwrap().operating_mode,
        OperatingMode::Lit
    );
    let mut w = world(sit());
    let a = w.admin();
    w.commission(a, NODE);
    let t = txt(&w);
    assert_eq!(t.common.long_idle_time, None);
    assert_eq!(t.common.idle_interval_ms, Some(5000));
    assert_eq!(t.common.active_interval_ms, Some(200));
}

// ----- persistence and fabric removal ------------------------------------------------

// The registrations and the counter survive a restart; the counter
// resumes above any value used before. RemoveFabric takes the fabric's
// registrations; a factory reset gives a new random counter.
// req: CORE-4.6.3-002, CORE-4.6.3-005, CORE-4.22.1.1-002, CORE-4.22.1.1-003, CORE-9.15.2.3-002, CORE-9.16.7.1-027, CORE-9.16.7.1-029, CORE-9.16.7.3-028
#[test]
fn persistence_and_fabric_removal() {
    let mut w = world(lit());
    let a = w.admin();
    let (fabric, c) = w.commission(a, NODE);
    let start = register(&mut w, a, c, ADMIN, ADMIN, KEY, None, 0).unwrap();
    until_idle(&mut w);
    w.advance(Duration::from_secs(600));
    let used = w.node.icd_status().unwrap().counter;
    assert_eq!(used, start.wrapping_add(1));
    let mut w = w.restart();
    let after = w.node.icd_status().unwrap().counter;
    assert!(
        after.wrapping_sub(used) >= 1 && after.wrapping_sub(used) <= 1000,
        "{used} {after}"
    );
    let regs = w.node.core().icd.as_ref().unwrap().registrations().to_vec();
    assert_eq!(regs.len(), 1);
    assert_eq!(regs[0].check_in_node, ADMIN);
    // The key survived: once the client is back in touch (the test world
    // answers no DNS-SD queries), the next Check-In message decrypts.
    let a = w.admin();
    assert_eq!(w.admins[a].node_id, ADMIN);
    let mut d = drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).expect("CASE");
    let mut client = [(KEY, ClientCounter::new(start))];
    w.sniff.clear();
    for _ in 0..3 {
        until_idle(&mut w);
        w.advance(Duration::from_secs(600));
    }
    let got = check_ins(&mut w);
    assert!(!got.is_empty());
    let acc = check_in::receive(&mut client, &got[0][14..]).unwrap();
    assert!(acc.opened.counter.wrapping_sub(used) > 1);
    // RemoveFabric takes the registrations.
    let r = w
        .invoke(
            a,
            c,
            oc::ID,
            oc::cmd::REMOVE_FABRIC,
            fields(&[(0, u(fabric.into()))]),
            Some(oc::cmd::NOC_RESPONSE),
        )
        .unwrap();
    assert!(response(&r).is_ok());
    assert!(
        w.node
            .core()
            .icd
            .as_ref()
            .unwrap()
            .registrations()
            .is_empty()
    );
    assert_eq!(
        w.node.icd_status().unwrap().operating_mode,
        OperatingMode::Sit
    );
    // A factory reset: a new random counter in 1 to 2^28.
    let before = w.node.icd_status().unwrap().counter;
    let now = w.now;
    w.node.factory_reset(now).unwrap();
    let fresh = w.node.icd_status().unwrap().counter;
    assert_ne!(fresh, before);
    assert!((1..=(1 << 28)).contains(&fresh));
}

// An ICD lengthens its retransmission timeouts by its fast polling
// interval: a response the client never acknowledges is first sent again
// no sooner than that interval plus the usual backoff.
// req: CORE-4.12.2.1-005
#[test]
fn retransmissions_allow_for_fast_polling() {
    let mut cfg = sit();
    cfg.fast_polling = Duration::from_millis(2000);
    let mut w = world(cfg);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    w.cut_from_node = true;
    w.sniff.clear();
    // Sent and answered at this instant, so the gap is measured from the
    // response's first transmission.
    let _ = w.start_invoke_at(
        a,
        c,
        0,
        icdm::ID,
        cmd::STAY_ACTIVE_REQUEST,
        fields(&[(0, u(1000))]),
        Some(cmd::STAY_ACTIVE_RESPONSE),
    );
    assert_eq!(w.sniff.len(), 1);
    let first = w.now;
    let mut second = None;
    // The retransmission is the same datagram again; the client's own
    // retransmitted request draws a standalone acknowledgement, which is
    // not it.
    for _ in 0..2000 {
        w.advance(Duration::from_millis(5));
        if w.sniff[1..].contains(&w.sniff[0]) {
            second = Some(w.now);
            break;
        }
    }
    let gap = second.expect("a retransmission") - first;
    // The client's active interval with its margin is at least 330 ms.
    assert!(gap >= Duration::from_millis(2330), "{gap:?}");
    assert!(gap <= Duration::from_millis(2000 + 413 + 5), "{gap:?}");
}

// An ICD never listens for the All non-ICD Nodes group, joined or not:
// no multicast address and no membership for it, while another group
// works as usual.
// req: CORE-2.5.4.1-001
#[test]
fn not_in_the_all_non_icd_nodes_group() {
    use std::sync::Arc;
    use weft_im::engine::model::{Cluster, Endpoint};
    use weft_im::model::cluster::{ClusterInstance, InstanceConfig};
    use weft_message::group::per_group_multicast;
    use weft_node::clusters::groupcast as gc;
    let mut w = world(sit());
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.insert(
        weft_node::app::identify::ID,
        Cluster {
            instance: ClusterInstance::new(
                &weft_node::app::identify::DEF,
                &InstanceConfig::default(),
                0,
            )
            .unwrap(),
            server: None,
        },
    );
    e.clusters.insert(
        weft_node::clusters::groups::ID,
        w.node.groups_cluster(false, Arc::new(|| false)),
    );
    let now = w.now;
    let ep = w.node.expose(b"lamp", e, now).unwrap();
    let join = |w: &mut World, group: u64, set: u64, key: [u8; 16]| {
        let r = w
            .invoke(
                a,
                c,
                gc::ID,
                gc::cmd::JOIN_GROUP,
                fields(&[
                    (0, u(group)),
                    (1, list([u(ep.into())])),
                    (2, u(set)),
                    (3, b(&key)),
                    (6, u(1)),
                ]),
                None,
            )
            .unwrap();
        status(&r).status
    };
    assert_eq!(join(&mut w, 0xFFFE, 0x0A, KEY), Status::SUCCESS);
    assert_eq!(join(&mut w, 0x0102, 0x0B, KEY2), Status::SUCCESS);
    assert_eq!(weft_node::runtime::ALL_NON_ICD_NODES, 0xFFFE);
    let addrs = w.node.multicast_addresses();
    assert!(addrs.contains(&per_group_multicast(FABRIC_ID, 0x0102)));
    assert!(!addrs.contains(&per_group_multicast(FABRIC_ID, 0xFFFE)));
    assert!(w.node.engine.model.groups.keys().all(|(_, g)| *g != 0xFFFE));
    assert!(w.node.engine.model.groups.keys().any(|(_, g)| *g == 0x0102));
}

// Back-off never stretches the gap past MaximumCheckInBackoff, even when
// the active time after a skipped wake would push the natural next wake
// beyond it: the Idle Mode is cut short to the deadline.
// req: CORE-9.15.1.3-009, CORE-9.16.6.10-001
#[test]
fn backoff_deadline_cuts_idle_mode_short() {
    use weft_node::icd::{ClientType, Icd};
    let mut cfg = lit();
    cfg.misses_before_backoff = 1;
    cfg.maximum_check_in_backoff = 1207;
    let t0 = Instant::now();
    let mut icd = Icd::new(cfg, 100, t0);
    icd.register(1, ADMIN, ADMIN, KEY, None, ClientType::Permanent, true)
        .unwrap();
    // Run the modes with nothing holding the node, sending what is due on
    // each wake: the times of the Check-In messages.
    let mut sent = Vec::new();
    let mut now = t0;
    while now < t0 + Duration::from_secs(4000) {
        icd.handle_timeout(now, false);
        if icd.take_woke() && !icd.due_check_ins(now, |_| false).is_empty() {
            sent.push(now);
        }
        let next = icd.poll_timeout(false).unwrap();
        now = if next > now {
            next
        } else {
            now + Duration::from_millis(1)
        };
    }
    assert!(sent.len() >= 3, "{sent:?}");
    for p in sent.windows(2) {
        assert!(p[1] - p[0] <= Duration::from_secs(1207), "{sent:?}");
    }
}

// Power-up enters Active Mode with every subscription gone: the restored
// registrations are owed a Check-In message at once, as on a wake.
// req: CORE-9.15.1.3-007
#[test]
fn check_in_due_after_power_up() {
    use weft_node::icd::{ClientType, Icd};
    let t0 = Instant::now();
    let mut before = Icd::new(lit(), 100, t0);
    before.take_woke();
    before
        .register(1, ADMIN, ADMIN, KEY, None, ClientType::Permanent, true)
        .unwrap();
    let stored = before.to_value();
    let mut after = Icd::new(lit(), 5, t0);
    after.restore(&stored).unwrap();
    assert!(after.take_woke());
    let due = after.due_check_ins(t0, |_| false);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].node, ADMIN);
    // Counter values of the stored reservation and above only.
    assert!(due[0].counter > 100);
}

// ActiveModeThreshold is fixed while the node runs; a new value from a
// firmware or configuration change is in the SAT key and the session
// parameters as soon as the node starts with it.
// req: CORE-9.15.1.6-023, CORE-9.15.1.2-005
#[test]
fn new_threshold_reaches_sat() {
    let mut w = world(sit());
    let a = w.admin();
    w.commission(a, NODE);
    assert_eq!(txt(&w).common.active_threshold_ms, Some(5000));
    let mut cfg = sit();
    cfg.active_mode_threshold = 7000;
    w.config.icd = Some(cfg);
    let mut w = w.restart();
    assert_eq!(txt(&w).common.active_threshold_ms, Some(7000));
    assert_eq!(
        w.node.sessions().local_parameters().mrp.active_threshold,
        Duration::from_secs(7)
    );
}
