//! The ICD client (Core 9.15.2, 9.16) against a Weft node that is a Long
//! Idle Time ICD.

#[path = "../../weft-node/tests/support/mod.rs"]
mod support;

use std::time::{Duration, Instant};

use support::wire::*;
use support::*;
use weft_controller::icd::{
    self as icdc, BridgedKeepActive, EPHEMERAL, IcdClient, IcdError, LONG_IDLE_TIME_SUPPORT,
    PERMANENT, Pacer, Upgrade, UpgradeWatch, attr, icd_subscription,
};
use weft_controller::im::{command, entries, field, field_u64, fields};
use weft_dnssd::matter::OperationalTxt;
use weft_im::engine::client::{ClientEvent, Command};
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::icd::{IcdConfig, Mode};
use weft_node::runtime::Config as NodeConfig;
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

const BASIC: u32 = 0x0028;

fn lit() -> IcdConfig {
    let mut c = IcdConfig::long_idle_time();
    c.idle_mode_duration = 600;
    c.maximum_check_in_backoff = 600;
    c.slow_polling = Duration::from_secs(600);
    c
}

fn world(cfg: IcdConfig) -> (World, usize, SessionHandle) {
    let mut nc = NodeConfig::new("eth0");
    nc.icd = Some(cfg);
    let mut w = World::configured(
        CommissioningFlow::Standard,
        nc,
        Default::default(),
        Instant::now(),
    );
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    (w, a, c)
}

fn response_of(ev: &[ClientEvent]) -> Option<Value> {
    ev.iter().find_map(|e| match e {
        ClientEvent::InvokeResponse(_, InvokeResponse::Command(d)) => d.fields.clone(),
        _ => None,
    })
}

fn status_of(ev: &[ClientEvent]) -> Option<Status> {
    ev.iter().find_map(|e| match e {
        ClientEvent::InvokeResponse(_, InvokeResponse::Status(s)) => Some(s.status.status),
        _ => None,
    })
}

fn invoke(w: &mut World, a: usize, c: SessionHandle, cmd: Command) -> Vec<ClientEvent> {
    w.invoke_commands(a, c, vec![cmd], None)
}

fn until_idle(w: &mut World) {
    for _ in 0..600 {
        if w.node.icd_status().unwrap().mode == Mode::Idle {
            return;
        }
        w.advance(Duration::from_secs(1));
    }
    panic!("never idle");
}

/// Check-In datagrams among what the node sent.
fn check_ins(w: &mut World) -> Vec<Vec<u8>> {
    std::mem::take(&mut w.sniff)
        .into_iter()
        .filter(|d| d.len() > 14 && d[1..4] == [0, 0, 0])
        .collect()
}

fn registered_nodes(w: &mut World, a: usize, c: SessionHandle) -> Vec<(u64, u64)> {
    let v = w
        .read_at(a, c, 0, icdc::ID, attr::REGISTERED_CLIENTS)
        .unwrap();
    entries(&v)
        .iter()
        .map(|e| {
            (
                field_u64(&e.value, 1).unwrap(),
                field_u64(&e.value, 4).unwrap_or(0),
            )
        })
        .collect()
}

// The client registers with a key of its own, keeps the wake
// instructions, holds what it has for the LIT ICD until a Check-In
// message (opened with that key) says the device is up, then sends it in
// order, subscribes since it has no subscription, and treats the device
// as active; when done with the device it unregisters.
// req: CORE-9.15.2.1-001, CORE-9.15.2.2-001, CORE-9.15.2.2-002, CORE-9.15.2.2-004, CORE-9.15.2.3-001, CORE-9.15.2.4-001, CORE-9.15.2.5-004, CORE-9.15.2.5-005, CORE-9.15.2.5-006, CORE-9.15.2.5-007, CORE-9.15.2.5-010, CORE-9.15.2.5-011, CORE-9.15.1.6-004, CORE-9.16.7.3-007
#[test]
fn register_hold_check_in_and_unregister() {
    let (mut w, a, c) = world(lit());
    let mut client = IcdClient::new(ADMIN, false, true, None);
    let mut d = drbg();
    let reg = client.register(&mut d, NODE, true).unwrap();
    let ev = invoke(&mut w, a, c, reg);
    client
        .registered(NODE, &response_of(&ev).expect("RegisterClientResponse"))
        .unwrap();
    assert_eq!(
        client.register(&mut d, NODE, true).err(),
        Some(IcdError::AlreadyRegistered),
        "one slot per fabric"
    );
    assert_eq!(
        registered_nodes(&mut w, a, c),
        vec![(ADMIN, u64::from(PERMANENT))]
    );
    // Another ICD gets another key.
    client.register(&mut d, 0x9999, true).unwrap();
    assert_ne!(client.key(NODE), client.key(0x9999));

    let hint = w
        .read_at(a, c, 0, icdc::ID, attr::USER_ACTIVE_MODE_TRIGGER_HINT)
        .unwrap();
    client.instructions(NODE, &hint, None);
    let i = client.instructions_of(NODE).unwrap();
    assert_eq!(i.describe(), vec!["Press the setup button".to_string()]);
    assert!(client.needs_subscription(NODE));

    let read_label = command(0, BASIC, 0x00FF, fields(vec![]), None);
    assert!(
        client.send_or_hold(NODE, read_label.clone()).is_none(),
        "held for the LIT ICD"
    );
    assert!(client.send_or_hold(NODE, read_label.clone()).is_none());

    until_idle(&mut w);
    check_ins(&mut w);
    w.advance(Duration::from_secs(601));
    let got: Vec<_> = check_ins(&mut w)
        .iter()
        .filter_map(|dg| client.check_in(dg))
        .collect();
    assert_eq!(got.len(), 1, "one Check-In message");
    let ci = &got[0];
    assert_eq!(ci.node, NODE);
    assert_eq!(ci.send, vec![read_label.clone(), read_label]);
    assert!(ci.active);
    let req = ci.subscribe.clone().expect("subscribe again");
    assert!(w.subscribe_request(a, c, &req).is_some());
    client.subscription(NODE, true);
    assert!(!client.needs_subscription(NODE));

    let un = client.unregister(NODE).unwrap();
    assert!(
        field(un.data.fields.as_ref().unwrap(), 1).is_none(),
        "no key from an admin"
    );
    assert_eq!(status_of(&invoke(&mut w, a, c, un)), Some(Status::SUCCESS));
    assert!(registered_nodes(&mut w, a, c).is_empty());
}

// An ephemeral client registers a stationary controller in its place, or
// itself as ephemeral when there is none, and leaves its interactions for
// the device to pick up when it is reachable.
// req: CORE-9.15.2.2-003, CORE-9.15.2.2-008, CORE-9.15.2.2-009, CORE-9.15.2.2-010, CORE-9.15.2.5-003
#[test]
fn ephemeral_clients_register_someone_stationary() {
    let (mut w, a, c) = world(lit());
    let mut d = drbg();
    let mut phone = IcdClient::new(ADMIN, true, true, Some(0x5151));
    let who = phone.who();
    assert_eq!((who.check_in_node, who.client_type), (0x5151, PERMANENT));
    let r = phone.register(&mut d, NODE, true).unwrap();
    assert!(response_of(&invoke(&mut w, a, c, r)).is_some());
    assert_eq!(
        registered_nodes(&mut w, a, c),
        vec![(0x5151, u64::from(PERMANENT))]
    );
    assert!(
        !phone.needs_subscription(NODE),
        "the stationary one subscribes"
    );
    assert!(
        phone
            .send_or_hold(NODE, command(0, BASIC, 1, fields(vec![]), None))
            .is_none()
    );

    let mut alone = IcdClient::new(ADMIN, true, true, None);
    assert_eq!(alone.who().client_type, EPHEMERAL);
    let r = alone.register(&mut d, NODE, true).unwrap();
    assert!(response_of(&invoke(&mut w, a, c, r)).is_some());
    assert!(registered_nodes(&mut w, a, c).contains(&(ADMIN, u64::from(EPHEMERAL))));
}

// A key refresh by a client without Administer carries the old key as
// proof; an Administrator's does not, and the node takes it.
// req: CORE-9.16.7.1-008
#[test]
fn refresh_proves_the_old_key_only_without_administer() {
    let (mut w, a, c) = world(lit());
    let mut d = drbg();
    let mut admin = IcdClient::new(ADMIN, false, true, None);
    let r = admin.register(&mut d, NODE, true).unwrap();
    admin
        .registered(NODE, &response_of(&invoke(&mut w, a, c, r)).unwrap())
        .unwrap();
    let old = admin.key(NODE).unwrap();
    let again = admin.refresh(&mut d, NODE).unwrap();
    assert!(field(again.data.fields.as_ref().unwrap(), 3).is_none());
    let resp = response_of(&invoke(&mut w, a, c, again)).unwrap();
    admin.registered(NODE, &resp).unwrap();
    assert_ne!(admin.key(NODE).unwrap(), old);

    let mut user = IcdClient::new(0x4242, false, false, None);
    user.register(&mut d, NODE, true).unwrap();
    let old = user.key(NODE).unwrap();
    let again = user.refresh(&mut d, NODE).unwrap();
    assert_eq!(
        field(again.data.fields.as_ref().unwrap(), 3),
        Some(&Value::Bytes(old.to_vec()))
    );
}

// The same message goes to an ICD no more often than its polling interval
// in the mode it is in; a SIT ICD needs no notice before a message.
// req: CORE-9.15.1.2-001, CORE-9.15.1.2-003, CORE-9.15.1.6-006
#[test]
fn polling_rates_and_sit_devices() {
    let now = Instant::now();
    let mut p = Pacer::new(Duration::from_secs(600), Duration::from_secs(1));
    assert!(p.may_send(1, 7, false, now));
    assert!(!p.may_send(1, 7, false, now + Duration::from_secs(300)));
    assert!(p.may_send(1, 8, false, now), "another message");
    assert!(p.may_send(1, 7, false, now + Duration::from_secs(600)));
    let t = now + Duration::from_secs(600);
    assert!(!p.may_send(1, 7, true, t + Duration::from_millis(500)));
    assert!(p.may_send(1, 7, true, t + Duration::from_secs(1)));

    let (mut w, a, c) = world(IcdConfig::short_idle_time());
    let mut d = drbg();
    let mut client = IcdClient::new(ADMIN, false, true, None);
    client.register(&mut d, NODE, false).unwrap();
    let cmd = command(0, BASIC, 0x00FF, fields(vec![]), None);
    let now = client.send_or_hold(NODE, cmd).expect("sent at once");
    assert!(!invoke(&mut w, a, c, now).is_empty());
}

// A device that became LIT-capable is noticed by its ConfigurationVersion
// going up, then by ICD Management with LongIdleTimeSupport and the ICD
// key in its DNS-SD record; the client then registers. Its subscription
// covers all of ICD Management.
// req: CORE-9.15.2.6-001, CORE-9.15.2.6-002, CORE-9.15.2.6-003, CORE-9.15.2.6-004, CORE-9.15.2.6-005, CORE-9.15.2.2-006, CORE-9.15.2.2-007
#[test]
fn an_upgrade_to_lit_is_noticed() {
    let (mut w, a, c) = world(lit());
    let mut watch = UpgradeWatch::default();
    let Value::Unsigned(v) = w.read_at(a, c, 0, BASIC, 0x0018).unwrap() else {
        panic!()
    };
    // As seen before the upgrade.
    assert_eq!(
        watch.configuration_version(v.saturating_sub(1)),
        Upgrade::None
    );
    assert_eq!(watch.capabilities(false, None, false), Upgrade::None);
    assert_eq!(watch.configuration_version(v), Upgrade::Query);
    let servers = w.read_at(a, c, 0, 0x001D, 1).unwrap();
    let has = weft_controller::policy::is_icd(&servers);
    let Value::Unsigned(fm) = w.read_at(a, c, 0, icdc::ID, 0xFFFC).unwrap() else {
        panic!()
    };
    assert!(fm as u32 & LONG_IDLE_TIME_SUPPORT != 0);
    let txt = w
        .node
        .advertised()
        .into_iter()
        .find(|s| s.service == "_matter._tcp")
        .map(|s| OperationalTxt::parse(&s.txt))
        .unwrap();
    let txt_icd = txt.common.long_idle_time.is_some();
    assert_eq!(
        watch.capabilities(has, Some(fm as u32), txt_icd),
        Upgrade::Register
    );
    assert_eq!(watch.configuration_version(v), Upgrade::None);

    let req = icd_subscription();
    assert!(
        req.attribute_requests
            .iter()
            .any(|p| p.cluster == Some(icdc::ID) && p.attribute.is_none())
    );
    assert!(w.subscribe_request(a, c, &req).is_some());
}

// A bridge holding a KeepActive for a bridged ICD asks it to stay active
// for the requested time when it next checks in.
// req: CORE-9.13.6.1-002
#[test]
fn keep_active_is_passed_on_at_check_in() {
    let (mut w, a, c) = world(lit());
    let mut k = BridgedKeepActive::new();
    let now = w.now;
    k.keep_active(NODE, 20_000, Duration::from_secs(3600), now);
    assert!(k.checked_in(0x1, now).is_none());
    let req = k.checked_in(NODE, now).expect("StayActiveRequest");
    let ev = invoke(&mut w, a, c, req);
    let r = response_of(&ev).expect("StayActiveResponse");
    assert!(field_u64(&r, 0).unwrap() >= 20_000);
    k.keep_active(NODE, 1000, Duration::from_secs(1), now);
    assert!(
        k.checked_in(NODE, now + Duration::from_secs(2)).is_none(),
        "expired"
    );
}
