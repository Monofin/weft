//! Network Recovery (Core 5.9), node side, provisional: the announcement
//! timeline, the recovery channel, the recovery session and its end.
#![cfg(feature = "provisional")]

mod support;

use std::time::{Duration, Instant};

use support::wire::*;
use support::{NODE, b, field, fields, response, u};
use weft_im::engine::client::{ClientEvent, Interaction};
use weft_im::engine::model::Endpoint;
use weft_message::SessionHandle;
use weft_node::app::Device;
use weft_node::app::Effect;
use weft_node::app::network_commissioning::{self as nc, Action, Config, Network, networking};
use weft_node::clusters::general_commissioning::{self as gc, NetworkRecoveryReason};
use weft_node::clusters::network_commissioning::{attr as nca, cmd};
use weft_node::recovery::{
    self, Phase, RECONNECT_GRACE, RECOVERY_ANNOUNCEMENT, RecoveryAction, RecoveryConfig,
};
use weft_node::runtime::{Config as NodeConfig, MemoryStore, StartError};
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

const INTERVAL: Duration = Duration::from_secs(600);

fn config() -> NodeConfig {
    let mut c = NodeConfig::new("eth0");
    c.network_recovery = Some(RecoveryConfig {
        ble: true,
        wifi_paf: true,
        reconnect_interval: INTERVAL,
    });
    c
}

struct T {
    w: World,
    a: usize,
    /// The operational CASE session.
    c: SessionHandle,
    /// The Wi-Fi interface's endpoint.
    n: u16,
}

fn setup() -> T {
    let mut w = World::configured(
        CommissioningFlow::Standard,
        config(),
        MemoryStore::default(),
        Instant::now(),
    );
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let d = Device::new().with_network_commissioning(Config {
        networks: vec![Network::wifi(b"home", b"old-passphrase")],
        ..Config::wifi(&[0, 2], 1)
    });
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(0x0019, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"wifi", e, now).unwrap();
    w.node.take_effects();
    T { w, a, c, n }
}

impl T {
    fn actions(&mut self) -> Vec<RecoveryAction> {
        self.w.node.take_recovery_actions()
    }

    fn reason(&mut self, s: SessionHandle) -> Value {
        self.w
            .read_at(self.a, s, 0, gc::ID, gc::attr::NETWORK_RECOVERY_REASON)
            .unwrap()
    }

    fn identifier(&mut self) -> [u8; 8] {
        match self
            .w
            .read_at(self.a, self.c, 0, gc::ID, gc::attr::RECOVERY_IDENTIFIER)
        {
            Ok(Value::Bytes(v)) => v.try_into().unwrap(),
            other => panic!("{other:?}"),
        }
    }

    /// The network goes and the grace period runs out: the node announces.
    fn enter_recovery(&mut self) -> recovery::Announcement {
        let now = self.w.now;
        assert!(
            self.w
                .node
                .network_lost(NetworkRecoveryReason::Auth, now)
                .unwrap()
        );
        self.w.advance(RECONNECT_GRACE);
        self.actions()
            .into_iter()
            .find_map(|a| match a {
                RecoveryAction::Announce(x) => Some(x),
                _ => None,
            })
            .expect("announcing")
    }

    fn arm(&mut self, s: SessionHandle, seconds: u64) -> u64 {
        let r = self
            .w
            .invoke(
                self.a,
                s,
                gc::ID,
                gc::cmd::ARM_FAIL_SAFE,
                fields(&[(0, u(seconds)), (1, u(1))]),
                Some(gc::cmd::ARM_FAIL_SAFE_RESPONSE),
            )
            .unwrap();
        let (_, f) = response(&r).unwrap();
        match field(&f, 0) {
            Some(Value::Unsigned(e)) => *e,
            _ => panic!("ErrorCode"),
        }
    }

    fn nc_call(&mut self, s: SessionHandle, command: u32, f: Value, resp: u32) -> Value {
        let r = self
            .w
            .invoke_at(self.a, s, self.n, nc::ID, command, f, Some(resp))
            .unwrap();
        response(&r).unwrap().1
    }

    fn start_connect(&mut self, s: SessionHandle, id: &[u8]) -> Interaction {
        self.w.start_invoke_at(
            self.a,
            s,
            self.n,
            nc::ID,
            cmd::CONNECT_NETWORK,
            fields(&[(0, b(id)), (1, u(9))]),
            Some(cmd::CONNECT_NETWORK_RESPONSE),
        )
    }

    fn answer(&mut self, i: Interaction) -> Option<Value> {
        self.w
            .events_of(self.a, i)
            .into_iter()
            .find_map(|e| match e {
                ClientEvent::InvokeResponse(_, r) => Some(response(&r).unwrap().1),
                _ => None,
            })
    }

    fn networks(&mut self) -> Vec<(Vec<u8>, bool)> {
        let Value::Array(l) = self
            .w
            .read_at(self.a, self.c, self.n, nc::ID, nca::NETWORKS)
            .unwrap()
        else {
            panic!("Networks")
        };
        l.into_iter()
            .map(|e| {
                let (Some(Value::Bytes(id)), Some(Value::Bool(c))) =
                    (field(&e.value, 0), field(&e.value, 1))
                else {
                    panic!()
                };
                (id.clone(), *c)
            })
            .collect()
    }
}

// The recovery advertisements carry the RecoveryIdentifier: the BLE
// service data with the Network Recovery OpCode, version 0, the
// identifier and no Additional Data, inside Flags (limited discoverable,
// no BR/EDR) and Matter's 16-bit UUID; and the same fields as the
// service_specific_info of the Wi-Fi USD publish.
// req: CORE-5.9.1-003, CORE-5.9.3-006, CORE-5.9.3-007, CORE-5.4.2.3.3-031, CORE-5.4.2.3.3-032
#[test]
fn recovery_advertisement_payloads() {
    let id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    assert_eq!(
        recovery::ble_advertising_data(id),
        [
            0x02, 0x01, 0x05, 0x0E, 0x16, 0xF6, 0xFF, 0x01, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
            0x66, 0x77, 0x88, 0x00
        ]
    );
    assert_eq!(
        recovery::ble_service_data(id),
        [
            0x01, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x00
        ]
    );
    assert_eq!(
        recovery::paf_service_info(id),
        [
            0x01, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x00
        ]
    );
    // A node's own announcement carries its RecoveryIdentifier.
    let mut t = setup();
    let own = t.identifier();
    let x = t.enter_recovery();
    let ble = x.ble.expect("BLE");
    assert_eq!(ble.service_data, recovery::ble_service_data(own));
    assert_eq!(ble.advertising_data, recovery::ble_advertising_data(own));
    let paf = x.paf.expect("PAF");
    assert_eq!(paf.service_name, "_matterc._udp");
    assert_eq!(paf.service_specific_info, recovery::paf_service_info(own));
}

// A node that loses its network keeps trying it for 120 s before it
// announces, and keeps trying while it announces; NetworkRecoveryReason
// is set as the announcement starts. The announcement runs 48 hours at
// the Extended Announcement rate (BLE interval at least 1200 ms, nominal
// 1285 ms; USD N and M at least 10/15, period 1000 TU), then stops, and
// attempts go on at the manufacturer's interval. The user's
// CommissioningModeInitialStepsHint steps start it all again. The
// network coming back ends it, the reason going back to null.
// req: CORE-5.9.3-003, CORE-5.9.3-004, CORE-5.9.3-005, CORE-5.9.3-008, CORE-5.9.3-009, CORE-5.9.3-010, CORE-5.4.2.3.2-001, CORE-5.4.2.3.2-002, CORE-5.4.2.3.3-001, CORE-5.4.2.2-002, CORE-11.10.6.12-001, CORE-11.10.6.12-002
#[test]
fn announcement_timeline() {
    let mut t = setup();
    let c = t.c;
    let now = t.w.now;
    assert_eq!(t.w.node.recovery_phase(), Some(Phase::Online));
    t.w.node
        .network_lost(NetworkRecoveryReason::Visibility, now)
        .unwrap();
    assert_eq!(t.actions(), [RecoveryAction::KeepReconnecting]);
    assert_eq!(t.reason(c), Value::Null);
    t.w.advance(RECONNECT_GRACE - Duration::from_secs(1));
    assert!(t.actions().is_empty(), "not before 120 s");
    assert!(matches!(
        t.w.node.recovery_phase(),
        Some(Phase::Reconnecting { .. })
    ));
    t.w.advance(Duration::from_secs(1));
    let start = t.w.now;
    let a = t.actions();
    let [RecoveryAction::Announce(x)] = &a[..] else {
        panic!("{a:?}")
    };
    // No new KeepReconnecting: the attempts never stopped.
    assert_eq!(x.until, start + RECOVERY_ANNOUNCEMENT);
    assert_eq!(x.reason, NetworkRecoveryReason::Visibility);
    let ble = x.ble.as_ref().unwrap();
    assert!(ble.min_interval >= Duration::from_millis(1200));
    assert_eq!(ble.nominal_interval, Duration::from_millis(1285));
    let paf = x.paf.as_ref().unwrap();
    assert!(paf.n.0 >= 10 && paf.n.1 >= 15 && paf.m.0 >= 10 && paf.m.1 >= 15);
    assert_eq!(paf.announcement_period_tu, 1000);
    assert_eq!(paf.time_to_live, RECOVERY_ANNOUNCEMENT);
    assert_eq!(t.reason(c), u(2));
    // The 48 hours.
    t.w.advance(RECOVERY_ANNOUNCEMENT - Duration::from_secs(1));
    assert!(t.actions().is_empty());
    t.w.advance(Duration::from_secs(1));
    assert_eq!(t.actions(), [RecoveryAction::StopAnnouncing]);
    assert!(matches!(
        t.w.node.recovery_phase(),
        Some(Phase::Waiting { .. })
    ));
    // Attempts at the manufacturer's interval.
    t.w.advance(INTERVAL);
    assert_eq!(t.actions(), [RecoveryAction::ReconnectOnce]);
    t.w.advance(INTERVAL);
    assert_eq!(t.actions(), [RecoveryAction::ReconnectOnce]);
    // No channel is taken while not announcing.
    let now = t.w.now;
    assert!(t.w.node.recovery_channel_opened(now).is_none());
    // The user's steps: announcing again for the full time.
    let now = t.w.now;
    assert!(t.w.node.open_window_by_user(now).unwrap());
    assert!(
        t.w.node.core().window().is_none(),
        "no commissioning window"
    );
    let a = t.actions();
    assert!(
        matches!(&a[..], [RecoveryAction::KeepReconnecting, RecoveryAction::Announce(x)]
            if x.until == now + RECOVERY_ANNOUNCEMENT),
        "{a:?}"
    );
    // The network comes back.
    let now = t.w.now;
    t.w.node.network_restored(now).unwrap();
    assert_eq!(t.actions(), [RecoveryAction::StopAnnouncing]);
    assert_eq!(t.w.node.recovery_phase(), Some(Phase::Online));
    assert_eq!(t.reason(c), Value::Null);
}

// The whole flow over a recovery channel. CASE over the channel makes it
// the recovery session: the autonomous attempts are suspended and the
// node arms its fail-safe for 60 s by itself. Every message on the
// channel after CASE is encrypted with the session's keys. Anything a
// CASE session may do is allowed on it (a Basic Information read). If
// the Administrator does nothing the fail-safe expires: the attempts
// resume, the session goes and the announcement goes on as it was. Then
// a second session: ArmFailSafe, AddOrUpdateWiFiNetwork with the new
// credentials, ConnectNetwork (the radio gets them and connects), the
// network back; CommissioningComplete is refused over the channel and
// taken over the operational network, which ends the flow, commits the
// new network, closes the channel and clears NetworkRecoveryReason.
// req: CORE-5.9.1-002, CORE-5.9.1-004, CORE-5.9.3-013, CORE-5.9.3-014, CORE-5.9.3-015, CORE-5.9.3-016, CORE-5.9.3-017, CORE-5.9.3-018, CORE-5.9.3-021, CORE-5.9.3-022, CORE-5.9.3-023, CORE-5.9.3-024, CORE-5.9.3-025, CORE-5.9.3-027, CORE-5.9.3-028, CORE-5.9.3-029
#[test]
fn recovery_over_a_channel() {
    let mut t = setup();
    let a = t.a;
    let x = t.enter_recovery();
    assert_eq!(x.reason, NetworkRecoveryReason::Auth);

    // First attempt: the Administrator does not arm the fail-safe.
    let r = t.w.case_channel(a, NODE).expect("CASE over the channel");
    assert_eq!(t.actions(), [RecoveryAction::SuspendReconnecting]);
    assert!(matches!(
        t.w.node.recovery_phase(),
        Some(Phase::Recovering { .. })
    ));
    assert!(t.w.node.core().fail_safe_armed());
    assert_eq!(t.w.node.core().fail_safe_fabric(), Some(1));
    t.w.channel_sniff.clear();
    let name = t.w.read_at(a, r, 0, 0x0028, 0x0001).unwrap();
    assert_eq!(name, Value::Utf8("Weft".into()));
    assert!(!t.w.channel_sniff.is_empty());
    for m in &t.w.channel_sniff {
        // Session ID of the message header: not the unsecured session.
        assert_ne!(u16::from_le_bytes([m[1], m[2]]), 0, "secured");
    }
    t.w.advance(Duration::from_secs(60));
    assert!(!t.w.node.core().fail_safe_armed());
    assert_eq!(t.actions(), [RecoveryAction::KeepReconnecting]);
    assert!(matches!(
        t.w.node.recovery_phase(),
        Some(Phase::Announcing { until }) if until == x.until
    ));
    assert!(
        t.w.read_at(a, r, 0, 0x0028, 0x0001).is_err(),
        "session gone"
    );

    // Second attempt.
    let r = t.w.case_channel(a, NODE).expect("CASE again");
    assert_eq!(t.actions(), [RecoveryAction::SuspendReconnecting]);
    assert_eq!(t.arm(r, 120), 0);
    let f = t.nc_call(
        r,
        cmd::ADD_OR_UPDATE_WIFI_NETWORK,
        fields(&[(0, b(b"home")), (1, b(b"new-passphrase"))]),
        cmd::NETWORK_CONFIG_RESPONSE,
    );
    assert_eq!(field(&f, 0), Some(&u(networking::SUCCESS.into())));
    t.w.node.take_effects();
    let i = t.start_connect(r, b"home");
    let c = t.w.node.take_commands().remove(0).1;
    let effects: Vec<Effect> = t.w.node.take_effects().into_iter().map(|e| e.1).collect();
    assert!(
        effects.contains(&Effect::NetworkCommissioning(Action::Connect(
            Network::wifi(b"home", b"new-passphrase")
        )))
    );
    let now = t.w.now;
    t.w.node.complete_command(c.ticket, Ok(()), now).unwrap();
    let f = t.answer(i).expect("ConnectNetworkResponse");
    assert_eq!(field(&f, 0), Some(&u(0)));
    t.w.node.network_restored(now).unwrap();
    assert_eq!(t.actions(), [RecoveryAction::StopAnnouncing]);
    // Not over the channel.
    assert_eq!(t.w.complete(a, r), 2, "InvalidAuthentication");
    assert!(t.w.node.core().fail_safe_armed());
    // Over the operational network.
    let op = t.w.case(a, NODE).expect("operational CASE");
    assert_eq!(t.w.complete(a, op), 0);
    assert_eq!(t.actions(), [RecoveryAction::Recovered]);
    assert_eq!(t.w.node.recovery_phase(), Some(Phase::Online));
    assert!(t.w.channels.is_empty(), "channel closed");
    assert_eq!(t.reason(op), Value::Null);
    t.c = op;
    assert_eq!(t.networks(), [(b"home".to_vec(), true)]);
}

// CASE over a channel is the recovery session only while the node is in
// recovery and has none: a second one is closed. A channel is refused
// when the node is not announcing (on its network, in the grace period,
// or held by a recovery session).
// req: CORE-5.9.1-004
#[test]
fn channels_are_for_recovery_only() {
    let mut t = setup();
    let a = t.a;
    let now = t.w.now;
    assert!(t.w.node.recovery_channel_opened(now).is_none());
    t.w.node
        .network_lost(NetworkRecoveryReason::Unspecified, now)
        .unwrap();
    let now = t.w.now;
    assert!(t.w.node.recovery_channel_opened(now).is_none(), "grace");
    t.enter_recovery();
    // Two channels while announcing; CASE on the first makes it the
    // recovery session, CASE on the second is closed at once.
    let second = t.w.connect_channel(a).expect("second channel");
    let _r = t.w.case_channel(a, NODE).expect("first");
    t.w.admins[a].events.clear();
    let now = t.w.now;
    t.w.admins[a]
        .sm
        .start_case_over(second, 1, NODE, now)
        .unwrap();
    t.w.pump();
    let closed = t.w.admins[a].events.iter().any(|e| {
        matches!(
            e,
            weft_session::SessionEvent::SessionClosed { by_peer: true, .. }
        )
    });
    assert!(closed, "{:?}", t.w.admins[a].events);
    // A further channel is refused while the recovery session holds the
    // node.
    assert!(t.w.connect_channel(a).is_none());
}

// A failed recovery does not extend the announcement, and the
// announcement ending does not drop a recovery session in progress.
// req: CORE-5.4.2.3.2-003
#[test]
fn announcement_ends_on_time() {
    let mut t = setup();
    let a = t.a;
    let x = t.enter_recovery();
    t.w.advance(RECOVERY_ANNOUNCEMENT - Duration::from_secs(30));
    let r = t.w.case_channel(a, NODE).expect("CASE");
    t.actions();
    assert_eq!(t.arm(r, 120), 0);
    t.w.advance(Duration::from_secs(30));
    assert_eq!(t.w.now, x.until);
    assert_eq!(t.actions(), [RecoveryAction::StopAnnouncing]);
    // The session is still there.
    assert!(t.w.read_at(a, r, 0, 0x0028, 0x0001).is_ok());
    // It fails: attempts resume at the manufacturer's interval, with no
    // new announcement.
    t.w.advance(Duration::from_secs(90));
    let acts = t.actions();
    assert_eq!(acts, [RecoveryAction::KeepReconnecting]);
    assert!(matches!(
        t.w.node.recovery_phase(),
        Some(Phase::Waiting { .. })
    ));
}

// Network Recovery comes with its flow: a node asked for it with no
// commissioning channel to recover over does not start; an
// uncommissioned node has nothing to recover.
// req: CORE-5.9.1-002
#[test]
fn recovery_needs_a_channel() {
    let mut c = config();
    c.network_recovery = Some(RecoveryConfig {
        ble: false,
        wifi_paf: false,
        reconnect_interval: INTERVAL,
    });
    let r = weft_node::runtime::Node::new(
        factory(CommissioningFlow::Standard),
        c,
        MemoryStore::default(),
        Some(host()),
        Instant::now(),
    );
    assert!(matches!(r, Err(StartError::NoRecoveryChannel)));
    let mut w = World::configured(
        CommissioningFlow::Standard,
        config(),
        MemoryStore::default(),
        Instant::now(),
    );
    let now = w.now;
    assert!(
        !w.node
            .network_lost(NetworkRecoveryReason::Auth, now)
            .unwrap()
    );
}

// A recovery channel carries CASE only: with a commissioning window still
// open from before the network went, PASE over the channel does not give
// a session, and the window is left as it was.
// req: CORE-5.9.3-014, CORE-5.9.1-004
#[test]
fn no_pase_over_a_recovery_channel() {
    let mut t = setup();
    let a = t.a;
    let c = t.c;
    let r = t.w.invoke_timed(
        a,
        c,
        0x003C,
        0x00,
        support::wire::ocw_fields(900, support::PASSCODE, 3840),
    );
    assert!(r.is_some());
    assert!(t.w.node.core().window().is_some(), "window open");
    t.enter_recovery();
    let ch = t.w.connect_channel(a).expect("channel");
    t.w.admins[a].events.clear();
    let now = t.w.now;
    t.w.admins[a]
        .sm
        .start_pase_over(ch, support::PASSCODE, None, now)
        .unwrap();
    t.w.pump();
    let established = t.w.admins[a]
        .events
        .iter()
        .any(|e| matches!(e, weft_session::SessionEvent::PaseEstablished { .. }));
    // Either never established, or closed by the node at once.
    let closed = t.w.admins[a].events.iter().any(|e| {
        matches!(
            e,
            weft_session::SessionEvent::SessionClosed { by_peer: true, .. }
        )
    });
    assert!(!established || closed, "{:?}", t.w.admins[a].events);
    assert!(!t.w.node.core().fail_safe_armed(), "no PASE fail-safe");
    assert!(t.w.node.core().window().is_some(), "window still open");
    // CASE is still taken on a channel.
    assert!(t.w.case_channel(a, NODE).is_some());
}

// CommissioningComplete can only be taken over the operational network,
// so once it commits the recovery is over, even if the application has
// not yet said the network is back.
// req: CORE-5.9.3-027, CORE-5.9.3-029
#[test]
fn commit_ends_the_flow() {
    let mut t = setup();
    let a = t.a;
    t.enter_recovery();
    let r = t.w.case_channel(a, NODE).expect("CASE over the channel");
    t.actions();
    assert_eq!(t.arm(r, 120), 0);
    // The operational session reaches the node before the application
    // reports the network.
    let op = t.w.case(a, NODE).expect("operational CASE");
    assert_eq!(t.w.complete(a, op), 0);
    let acts = t.actions();
    assert!(acts.contains(&RecoveryAction::Recovered), "{acts:?}");
    assert_eq!(t.w.node.recovery_phase(), Some(Phase::Online));
    assert_eq!(t.reason(op), Value::Null);
    assert!(t.w.channels.is_empty(), "channel closed");
}
