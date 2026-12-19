//! What a Commissioner or Administrator sets up on a node, and how it
//! reads the node's general clusters (Core 11.1, 11.9, 11.10, 11.11,
//! 11.17, 11.20), against a Weft node.

#[path = "../../weft-node/tests/support/mod.rs"]
mod support;

use std::net::SocketAddr;
use std::time::Instant;

use support::wire::*;
use support::*;
use weft_controller::acl::{self, encode, parse};
use weft_controller::im::{entries, field, field_str, field_u64};
use weft_controller::setup::{
    self as su, ClientTime, NodeLimits, Step, ZoneRules, adding_is_ambiguous, arm_fail_safe, basic,
    commissioning_time, default_ota_provider, dst_required, fail_safe_expiry, general, iana_name,
    network_id_text, on_dst_table_empty, ota, ota_entries, reachability_attempts, retrieve_logs,
    set_location, set_tc_acknowledgements, step, terms_satisfied, time, user_message,
};
use weft_im::engine::client::{ClientEvent, Command};
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::clusters::time_synchronization::{
    Config as TsConfig, TimeZoneConfig, TimeZoneDatabase,
};
use weft_node::runtime::Config as NodeConfig;
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

const NETWORK_COMMISSIONING: u32 = 0x0031;
/// 2026-12-18 00:00:00 UTC in epoch-us.
const UTC: u64 = (1_797_552_000 - 946_684_800) * 1_000_000;
const HOUR_US: u64 = 3_600_000_000;

fn configured(nc: NodeConfig) -> (World, usize, SessionHandle) {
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

fn commissioned() -> (World, usize, SessionHandle) {
    configured(NodeConfig::new("eth0"))
}

fn run(w: &mut World, a: usize, c: SessionHandle, cmd: Command) -> Vec<ClientEvent> {
    w.invoke_commands(a, c, vec![cmd], None)
}

fn status_of(ev: &[ClientEvent]) -> Option<Status> {
    ev.iter().find_map(|e| match e {
        ClientEvent::InvokeResponse(_, InvokeResponse::Status(s)) => Some(s.status.status),
        _ => None,
    })
}

fn response_of(ev: &[ClientEvent]) -> Option<Value> {
    ev.iter().find_map(|e| match e {
        ClientEvent::InvokeResponse(_, InvokeResponse::Command(d)) => d.fields.clone(),
        _ => None,
    })
}

fn write_ok(w: &mut World, a: usize, c: SessionHandle, d: AttributeData) -> bool {
    w.write_items(a, c, vec![d], None).iter().any(|e| {
        matches!(e, ClientEvent::WriteStatuses(_, s) if s.iter().all(|x| x.status.status == Status::SUCCESS))
    })
}

// The Commissioner writes the country, arms the fail-safe for the node's
// own estimate with a margin, reads outcomes by ErrorCode and shows no
// DebugText, counts a step with no answer as failed, and keeps the
// node's limits only while its software version stays the same.
// req: CORE-11.1.5.6-002, CORE-11.1.5.20-002, CORE-11.1.5.20-003, CORE-11.1.5.23-002, CORE-11.10.5.4-002, CORE-11.10.7-001, CORE-11.10.7.1-001
#[test]
fn basic_and_general_commissioning() {
    let (mut w, a, c) = commissioned();
    assert!(set_location("gb").is_none());
    assert!(write_ok(&mut w, a, c, set_location("GB").unwrap()));
    assert_eq!(
        w.read_at(a, c, 0, basic::ID, basic::LOCATION).unwrap(),
        Value::Utf8("GB".into())
    );

    let mut limits = NodeLimits::new();
    let Value::Unsigned(sw) = w
        .read_at(a, c, 0, basic::ID, basic::SOFTWARE_VERSION)
        .unwrap()
    else {
        panic!()
    };
    assert!(limits.software_version(sw));
    let minima = w
        .read_at(a, c, 0, basic::ID, basic::CAPABILITY_MINIMA)
        .unwrap();
    let paths = w
        .read_at(a, c, 0, basic::ID, basic::MAX_PATHS_PER_INVOKE)
        .ok();
    limits.read(&minima, paths.as_ref());
    assert_eq!(limits.case_sessions_per_fabric(), field_u64(&minima, 0));
    assert_eq!(limits.subscriptions_per_fabric(), field_u64(&minima, 1));
    assert!(limits.max_paths_per_invoke().unwrap() >= 1);
    assert!(!limits.software_version(sw), "same version, same limits");
    assert!(limits.software_version(sw + 1), "a new version: read again");
    assert_eq!(limits.case_sessions_per_fabric(), None);

    let info = w
        .read_at(
            a,
            c,
            0,
            general::ID,
            general::attr::BASIC_COMMISSIONING_INFO,
        )
        .unwrap();
    let nominal = field_u64(&info, 0).unwrap();
    let expiry = fail_safe_expiry(&info);
    assert!(u64::from(expiry) > nominal);
    assert_eq!(step(&run(&mut w, a, c, arm_fail_safe(expiry, 1))), Step::Ok);
    assert_eq!(step(&run(&mut w, a, c, arm_fail_safe(0, 1))), Step::Ok);
    // CommissioningComplete with no fail-safe armed.
    let done = weft_controller::im::command(
        0,
        general::ID,
        general::cmd::COMMISSIONING_COMPLETE,
        weft_controller::im::fields(vec![]),
        Some(general::cmd::COMMISSIONING_COMPLETE_RESPONSE),
    );
    let s = step(&run(&mut w, a, c, done.clone()));
    let Step::Error { code, debug } = &s else {
        panic!("{s:?}")
    };
    assert_ne!(*code, 0);
    let shown = user_message(&s).unwrap();
    if let Some(d) = debug.as_deref().filter(|d| !d.is_empty()) {
        assert!(!shown.contains(d));
    }
    // No answer at all.
    w.cut_to_node = true;
    let s = step(&run(&mut w, a, c, done));
    assert_eq!(s, Step::Failed);
    assert!(user_message(&s).is_some());
}

// Where the node has Terms and Conditions, the consent flow sets the
// accepted version and acknowledgements before the user goes back to the
// Commissioner, and checks the node now holds them.
// req: CORE-11.10.6.6-003, CORE-11.10.6.9-003
#[test]
fn terms_are_settled_before_returning() {
    let mut nc = NodeConfig::new("eth0");
    nc.terms = Some((2, 0b11));
    let mut w = World::configured(
        CommissioningFlow::Standard,
        nc,
        Default::default(),
        Instant::now(),
    );
    let a = w.admin();
    let p = w.pase(a, PASSCODE).unwrap();
    w.add_noc(a, p, NODE);
    let rd = |w: &mut World, at| w.read_at(a, p, 0, general::ID, at).unwrap();
    let Value::Unsigned(min) = rd(&mut w, general::attr::TC_MIN_REQUIRED_VERSION) else {
        panic!()
    };
    assert_eq!(
        rd(&mut w, general::attr::TC_ACKNOWLEDGEMENTS_REQUIRED),
        Value::Bool(true)
    );
    let ev = run(&mut w, a, p, set_tc_acknowledgements(min as u16, 0b11));
    assert_eq!(
        field_u64(&response_of(&ev).unwrap_or_else(|| panic!("{ev:?}")), 0),
        Some(0)
    );
    let Value::Unsigned(acc) = rd(&mut w, general::attr::TC_ACCEPTED_VERSION) else {
        panic!()
    };
    let still = rd(&mut w, general::attr::TC_ACKNOWLEDGEMENTS_REQUIRED) == Value::Bool(true);
    assert!(
        terms_satisfied(acc, min, still),
        "ready to hand the user back"
    );
    assert!(!terms_satisfied(min - 1, min, false));
    assert!(!terms_satisfied(acc, min, true));
    let mut d = drbg();
    w.admins[a].join_fabric(&mut d);
    let s = w.case(a, NODE).unwrap();
    assert_eq!(w.complete(a, s), 0);
}

// The Commissioner gives the node its own UTC time with its granularity
// and source, a trusted time source, the default NTP server, and the time
// zone by its IANA name with the standard offset only, daylight saving
// going to the DST list; when the node runs out of DST entries the client
// writes the next ones.
// req: CORE-11.17.9.1-008, CORE-11.17.9.1-009, CORE-11.17.9.1-010, CORE-11.17.8.5-002, CORE-11.17.11-001, CORE-11.17.16.2-001, CORE-11.17.6.6-002, CORE-11.17.10.3-003, CORE-11.17.8.6-002, CORE-11.17.16.3-003
#[test]
fn time_is_set_up_at_commissioning() {
    let mut nc = NodeConfig::new("eth0");
    nc.root.time_sync = Some(TsConfig {
        time_zone: Some(TimeZoneConfig {
            list_max: 2,
            dst_list_max: 2,
            database: TimeZoneDatabase::None,
        }),
        ntp_client: Some(weft_node::clusters::time_synchronization::NtpClientConfig {
            supports_dns_resolve: false,
        }),
        ntp_server: false,
        time_sync_client: true,
        drift_ppm: 0,
    });
    let (mut w, a, c) = configured(nc);
    assert!(iana_name("Europe/London") && iana_name("America/Argentina/Buenos_Aires"));
    assert!(!iana_name("GMT") && !iana_name("Europe/") && !iana_name("Europe/Lon don"));
    let zone = ZoneRules {
        name: "Europe/London".into(),
        standard_offset: 0,
        dst: vec![
            (
                3600,
                UTC + 100 * 24 * HOUR_US,
                Some(UTC + 300 * 24 * HOUR_US),
            ),
            (
                3600,
                UTC + 465 * 24 * HOUR_US,
                Some(UTC + 665 * 24 * HOUR_US),
            ),
            (
                3600,
                UTC + 830 * 24 * HOUR_US,
                Some(UTC + 1030 * 24 * HOUR_US),
            ),
        ],
    };
    let t = ClientTime {
        utc_us: UTC,
        granularity: 4,
        source: Some(9),
    };
    let cmds = commissioning_time(&t, Some((ADMIN, 0)), Some("fd00::123"), &zone);
    let f = cmds[0].data.fields.as_ref().unwrap();
    assert_eq!(
        (field_u64(f, 0), field_u64(f, 1), field_u64(f, 2)),
        (Some(UTC), Some(4), Some(9))
    );
    let mut dst = false;
    for cmd in cmds {
        let ev = run(&mut w, a, c, cmd);
        if let Some(r) = response_of(&ev) {
            dst = dst_required(&r);
        } else {
            assert_eq!(status_of(&ev), Some(Status::SUCCESS), "{ev:?}");
        }
    }
    assert!(dst, "a node without a database asks for DST offsets");
    let ev = run(&mut w, a, c, su::set_dst_offset(&zone, UTC, 2));
    assert_eq!(status_of(&ev), Some(Status::SUCCESS), "{ev:?}");
    let tz = w.read_at(a, c, 0, time::ID, time::attr::TIME_ZONE).unwrap();
    let first = &entries(&tz)[0].value;
    assert_eq!(
        field(first, 0),
        Some(&Value::Signed(0)),
        "standard offset only"
    );
    assert_eq!(field_str(first, 2), Some("Europe/London"));
    let Value::Unsigned(ntp_set) = w
        .read_at(a, c, 0, time::ID, time::attr::TRUSTED_TIME_SOURCE)
        .map(|v| field_u64(&v, 1).map_or(Value::Null, Value::Unsigned))
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(ntp_set, ADMIN);

    // Later, past the two entries the node holds: the next ones.
    let later = UTC + 700 * 24 * HOUR_US;
    let next = on_dst_table_empty(&zone, later, 2);
    let l = field(next.data.fields.as_ref().unwrap(), 0).unwrap();
    assert_eq!(entries(l).len(), 1);
    assert_eq!(status_of(&run(&mut w, a, c, next)), Some(Status::SUCCESS));
}

// A known OTA provider goes into DefaultOTAProviders at commissioning,
// and the entries that let the provider announce itself and the requestor
// query are written to the ACL.
// req: CORE-11.20.3.1-003, CORE-11.20.3.2-010, CORE-11.20.3.2-011
#[test]
fn ota_provider_and_its_access() {
    let mut nc = NodeConfig::new("eth0");
    nc.root.ota_requestor = Some(Default::default());
    let (mut w, a, c) = configured(nc);
    assert!(write_ok(&mut w, a, c, default_ota_provider(0x0707, 0)));
    let v = w
        .read_at(a, c, 0, ota::REQUESTOR, ota::DEFAULT_OTA_PROVIDERS)
        .unwrap();
    assert_eq!(field_u64(&entries(&v)[0].value, 1), Some(0x0707));

    let (on_requestor, on_provider) = ota_entries(NODE, 0, 0x0707, 0);
    assert_eq!(on_requestor.subjects, vec![0x0707]);
    assert_eq!(on_provider.subjects, vec![NODE]);
    assert_eq!(on_requestor.privilege, acl::privilege::OPERATE);
    // The node is the requestor: its ACL takes the announcing entry.
    let mut list = parse(&w.read_at(a, c, 0, acl::ids::ID, acl::ids::ACL).unwrap());
    list.push(on_requestor.clone());
    assert!(write_ok(
        &mut w,
        a,
        c,
        AttributeData {
            data_version: None,
            path: AttributePath::new(0, acl::ids::ID, acl::ids::ACL),
            data: encode(&list),
        }
    ));
    let back = parse(&w.read_at(a, c, 0, acl::ids::ID, acl::ids::ACL).unwrap());
    assert!(back.contains(&on_requestor));
}

// Logs come in the response when the client cannot take BDX; network IDs
// are decoded only by the Commissioner that knows their encoding; a
// second network on an interface is flagged as ambiguous; and every
// address of a node is tried, the wanted technology first.
// req: CORE-11.11.4.3-001, CORE-11.9.5.5-001, CORE-11.9.8.3-008, CORE-11.9.8-001, CORE-11.9.8-002
#[test]
fn logs_and_networks() {
    let mut nc = NodeConfig::new("eth0");
    nc.root.diagnostics.logs = true;
    let (mut w, a, c) = configured(nc);
    let r = retrieve_logs(0, None);
    assert_eq!(field_u64(r.data.fields.as_ref().unwrap(), 1), Some(0));
    let ev = run(&mut w, a, c, r);
    let resp = response_of(&ev).unwrap_or_else(|| panic!("{ev:?}"));
    assert!(field(&resp, 1).is_some(), "LogContent in the response");
    let b = retrieve_logs(0, Some("weft-log"));
    let f = b.data.fields.as_ref().unwrap();
    assert_eq!(
        (field_u64(f, 1), field_str(f, 2)),
        (Some(1), Some("weft-log"))
    );

    assert_eq!(network_id_text(b"HomeNet", true), "HomeNet");
    assert_eq!(network_id_text(b"HomeNet", false), "486F6D654E6574");
    let networks = w.read_at(a, c, 0, NETWORK_COMMISSIONING, 0x0001);
    if let Ok(n) = networks {
        assert_eq!(adding_is_ambiguous(&n), !entries(&n).is_empty());
    }
    let one = weft_controller::im::fields(vec![(0, Value::Bytes(b"x".to_vec()))]);
    let list = Value::Array(vec![weft_tlv::Element::anonymous(one)]);
    assert!(adding_is_ambiguous(&list));
    assert!(!adding_is_ambiguous(&Value::Array(vec![])));

    let addrs: Vec<SocketAddr> = vec![
        "[fd00::1]:5540".parse().unwrap(),
        "[fe80::1%1]:5540".parse().unwrap(),
        "[fd11:22::1]:5540".parse().unwrap(),
    ];
    let thread = |a: &SocketAddr| a.to_string().starts_with("[fd11:");
    let order = reachability_attempts(&addrs, thread);
    assert_eq!(order.len(), 3, "every address");
    assert_eq!(order[0], addrs[2]);
}
