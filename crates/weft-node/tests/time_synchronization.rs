//! Time Synchronization (Core 11.17) on the root endpoint, end to end:
//! its commands, events, persistence, the platform's time sources, and
//! the wall clock it gives application clusters.

mod support;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use support::NODE;
use support::wire::*;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::clusters::general_diagnostics as gd;
use weft_node::clusters::operational_credentials as oc;
use weft_node::clusters::time_synchronization::{
    self as ts, Config, DstOffset, Granularity, NtpClientConfig, SyncFailure, SyncRequest,
    TimePlatform, TimeSource, TimeZone, TimeZoneConfig, TimeZoneDatabase, attr, cmd, event,
};
use weft_node::runtime::{Config as NodeConfig, MemoryStore};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;

/// 2026-12-18 00:00:00 UTC in epoch-us.
const UTC: u64 = (1_797_552_000 - 946_684_800) * 1_000_000;
const HOUR_US: u64 = 3_600_000_000;

#[derive(Clone, Default)]
struct Platform {
    requests: Arc<Mutex<Vec<SyncRequest>>>,
    set: Arc<Mutex<Vec<(u64, Granularity)>>>,
    db: Option<Vec<DstOffset>>,
}

impl TimePlatform for Platform {
    fn synchronize(&mut self, request: &SyncRequest) -> bool {
        self.requests.lock().unwrap().push(request.clone());
        true
    }

    fn time_set(&mut self, utc_us: u64, granularity: Granularity) {
        self.set.lock().unwrap().push((utc_us, granularity));
    }

    fn dst_offsets(&mut self, zone: &TimeZone, from_us: u64) -> Option<Vec<DstOffset>> {
        // The database's entries not yet over at `from_us`.
        let db = self.db.as_ref()?;
        (zone.name.as_deref() == Some("Europe/London")).then(|| {
            db.iter()
                .filter(|d| d.valid_until.is_none_or(|u| u > from_us))
                .copied()
                .collect()
        })
    }
}

fn full() -> Config {
    Config {
        time_zone: Some(TimeZoneConfig {
            list_max: 2,
            dst_list_max: 2,
            database: TimeZoneDatabase::None,
        }),
        ntp_client: Some(NtpClientConfig {
            supports_dns_resolve: false,
        }),
        ntp_server: true,
        time_sync_client: true,
        drift_ppm: 0,
    }
}

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    p: Platform,
    /// The last event number looked at.
    seen: u64,
}

fn world(c: Option<Config>, store: MemoryStore) -> World {
    let mut cfg = NodeConfig::new("eth0");
    cfg.root.time_sync = c;
    World::configured(CommissioningFlow::Standard, cfg, store, Instant::now())
}

fn setup_with(c: Config, p: Platform) -> T {
    let mut w = world(Some(c), MemoryStore::default());
    let now = w.now;
    w.node.set_time_platform(Box::new(p.clone()), now).unwrap();
    let a = w.admin();
    let (_, s) = w.commission(a, NODE);
    let mut t = T {
        w,
        a,
        c: s,
        p,
        seen: 0,
    };
    t.events();
    t
}

fn setup(c: Config) -> T {
    setup_with(c, Platform::default())
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

fn i(n: i64) -> Value {
    Value::Signed(n)
}

fn st(f: &[(u8, Value)]) -> Value {
    support::fields(f)
}

fn list(v: Vec<Value>) -> Value {
    Value::Array(v.into_iter().map(Element::anonymous).collect())
}

fn zone(offset: i64, valid_at: u64, name: Option<&str>) -> Value {
    let mut f = vec![(0, i(offset)), (1, u(valid_at))];
    if let Some(n) = name {
        f.push((2, Value::Utf8(n.into())));
    }
    st(&f)
}

fn dst(offset: i64, start: u64, until: Option<u64>) -> Value {
    st(&[
        (0, i(offset)),
        (1, u(start)),
        (2, until.map_or(Value::Null, u)),
    ])
}

fn get(v: &Value, tag: u8) -> Option<&Value> {
    support::field(v, tag)
}

fn int(v: &Value) -> i64 {
    match v {
        Value::Signed(n) => *n,
        Value::Unsigned(n) => *n as i64,
        _ => panic!("not an integer: {v:?}"),
    }
}

impl T {
    fn rd(&mut self, at: u32) -> Value {
        let (a, c) = (self.a, self.c);
        self.w.read(a, c, ts::ID, at).expect("readable")
    }

    fn utc(&mut self) -> Option<u64> {
        match self.rd(attr::UTC_TIME) {
            Value::Unsigned(n) => Some(n),
            _ => None,
        }
    }

    fn invoke(&mut self, command: u32, f: Value) -> StatusIB {
        let (a, c) = (self.a, self.c);
        let r = self.w.invoke(a, c, ts::ID, command, f, None).unwrap();
        support::status(&r)
    }

    fn set_utc(&mut self, utc: u64, g: Granularity, source: Option<TimeSource>) -> StatusIB {
        let mut f = vec![(0, u(utc)), (1, u(g as u64))];
        if let Some(s) = source {
            f.push((2, u(s as u64)));
        }
        self.invoke(cmd::SET_UTC_TIME, st(&f))
    }

    fn set_tz(&mut self, zones: Vec<Value>) -> Result<bool, StatusIB> {
        let (a, c) = (self.a, self.c);
        let r = self
            .w
            .invoke(
                a,
                c,
                ts::ID,
                cmd::SET_TIME_ZONE,
                st(&[(0, list(zones))]),
                Some(cmd::SET_TIME_ZONE_RESPONSE),
            )
            .unwrap();
        support::response(&r).map(|(id, v)| {
            assert_eq!(id, cmd::SET_TIME_ZONE_RESPONSE);
            get(&v, 0) == Some(&Value::Bool(true))
        })
    }

    fn set_dst(&mut self, d: Vec<Value>) -> StatusIB {
        self.invoke(cmd::SET_DST_OFFSET, st(&[(0, list(d))]))
    }

    fn set_ntp(&mut self, v: Value) -> StatusIB {
        self.invoke(cmd::SET_DEFAULT_NTP, st(&[(0, v)]))
    }

    /// The cluster's events recorded since the last call: (event, data).
    fn events(&mut self) -> Vec<(u32, Value)> {
        self.w.advance(Duration::ZERO);
        let seen = self.seen;
        let mut out = Vec::new();
        for r in self.w.node.engine.events.records() {
            self.seen = self.seen.max(r.number);
            if r.number > seen && r.cluster == ts::ID {
                assert_eq!(r.endpoint, 0);
                out.push((r.event, r.data.clone()));
            }
        }
        out
    }

    fn ids(&mut self) -> Vec<u32> {
        self.events().into_iter().map(|(e, _)| e).collect()
    }
}

fn empty() -> Value {
    Value::Structure(vec![])
}

fn dst_status(active: bool) -> (u32, Value) {
    (
        event::DST_STATUS,
        Value::Structure(vec![Element::new(Tag::Context(0), Value::Bool(active))]),
    )
}

// Every feature, attribute, command and event the node offers, on the
// root endpoint, with the out-of-box values: no time, UTC as the zone,
// no DST table.
// req: CORE-11.17-001, CORE-11.17.1-001, CORE-11.17.5-001, CORE-11.17.5.1-001, CORE-11.17.8.1-002, CORE-11.17.8.2-002, CORE-11.17.8.3-003, CORE-11.17.8.4-001, CORE-11.17.8.6-008, CORE-11.17.8.8-003, CORE-11.17.8.9-001, CORE-11.17.8.10-002, CORE-11.17.8.11-001, CORE-11.17.8.12-001, CORE-11.17.8.13-001
#[test]
fn attributes_of_a_node_with_every_feature() {
    let mut t = setup(full());
    assert_eq!(t.rd(FEATURE_MAP), u(0xF));
    assert_eq!(t.rd(CLUSTER_REVISION), u(2));
    let Value::Array(l) = t.rd(ATTRIBUTE_LIST) else {
        panic!()
    };
    let ids: Vec<u64> = l
        .iter()
        .map(|e| match e.value {
            Value::Unsigned(n) => n,
            _ => 0,
        })
        .collect();
    for a in 0..=0x0C {
        assert!(ids.contains(&a), "attribute {a}");
    }
    assert_eq!(t.rd(attr::UTC_TIME), Value::Null);
    assert_eq!(t.rd(attr::GRANULARITY), u(0));
    assert_eq!(t.rd(attr::TIME_SOURCE), u(0));
    assert_eq!(t.rd(attr::TRUSTED_TIME_SOURCE), Value::Null);
    assert_eq!(t.rd(attr::DEFAULT_NTP), Value::Null);
    assert_eq!(t.rd(attr::TIME_ZONE), list(vec![zone(0, 0, None)]));
    assert_eq!(t.rd(attr::DST_OFFSET), list(vec![]));
    assert_eq!(t.rd(attr::LOCAL_TIME), Value::Null);
    assert_eq!(t.rd(attr::TIME_ZONE_DATABASE), u(2));
    assert_eq!(t.rd(attr::NTP_SERVER_AVAILABLE), Value::Bool(false));
    assert_eq!(t.rd(attr::TIME_ZONE_LIST_MAX_SIZE), u(2));
    assert_eq!(t.rd(attr::DST_OFFSET_LIST_MAX_SIZE), u(2));
    assert_eq!(t.rd(attr::SUPPORTS_DNS_RESOLVE), Value::Bool(false));
    // Only on the root endpoint.
    let (a, c) = (t.a, t.c);
    assert!(t.w.read_at(a, c, 1, ts::ID, attr::UTC_TIME).is_err());
}

// A node with no optional feature has only the mandatory elements.
// req: CORE-11.17.5-001, CORE-11.17.8.1-002, CORE-11.17.11-002
#[test]
fn minimal_node() {
    let mut t = setup(Config::default());
    assert_eq!(t.rd(FEATURE_MAP), u(0));
    let (a, c) = (t.a, t.c);
    assert!(t.w.read(a, c, ts::ID, attr::TIME_ZONE).is_err());
    assert!(t.w.read(a, c, ts::ID, attr::TRUSTED_TIME_SOURCE).is_err());
    assert_eq!(t.rd(attr::UTC_TIME), Value::Null);
    let r =
        t.w.invoke(
            a,
            c,
            ts::ID,
            cmd::SET_DST_OFFSET,
            st(&[(0, list(vec![]))]),
            None,
        )
        .unwrap();
    assert_eq!(support::status(&r).status, Status::UNSUPPORTED_COMMAND);
}

// SetUTCTime: taken when the node has no time, with one level less
// granularity and Admin as the source, and Last Known Good UTC Time
// moves up; refused with TimeNotAccepted when worse than the node's own.
// The time then runs, and TimeSnapshot gives it in POSIX time.
// req: CORE-11.17.8.1-001, CORE-11.17.8.2-001, CORE-11.17.8.2-002, CORE-11.17.8.3-001, CORE-11.17.8.3-003, CORE-11.17.9.1-001, CORE-11.17.9.1-002, CORE-11.17.9.1-003, CORE-11.17.9.1-004, CORE-11.17.9.1-005, CORE-11.17.9.1-006, CORE-11.17.9.1-007, CORE-11.12.7.3-003
#[test]
fn set_utc_time() {
    let mut t = setup(full());
    let (a, c) = (t.a, t.c);
    let r =
        t.w.invoke(
            a,
            c,
            gd::ID,
            gd::cmd::TIME_SNAPSHOT,
            empty(),
            Some(gd::cmd::TIME_SNAPSHOT_RESPONSE),
        )
        .unwrap();
    assert_eq!(
        get(&support::response(&r).unwrap().1, 1),
        Some(&Value::Null)
    );
    // No time: even a sender without a time source is taken.
    assert_eq!(t.set_utc(UTC, Granularity::NoTime, None), StatusIB::SUCCESS);
    assert_eq!(t.rd(attr::GRANULARITY), u(Granularity::Minutes as u64));
    assert_eq!(t.rd(attr::TIME_SOURCE), u(TimeSource::Admin as u64));
    assert_eq!(
        t.set_utc(UTC + 5, Granularity::Milliseconds, Some(TimeSource::Gnss)),
        StatusIB::SUCCESS
    );
    assert_eq!(t.utc(), Some(UTC + 5));
    assert_eq!(t.rd(attr::GRANULARITY), u(Granularity::Seconds as u64));
    assert_eq!(t.rd(attr::TIME_SOURCE), u(TimeSource::Admin as u64));
    assert_eq!(
        t.p.set.lock().unwrap().last(),
        Some(&(UTC + 5, Granularity::Seconds))
    );
    assert_eq!(
        u64::from(t.w.node.core().last_known_good),
        (UTC + 5) / 1_000_000
    );
    // A coarser time is refused, and the clock is left alone.
    assert_eq!(
        t.set_utc(UTC + 9_000_000, Granularity::Seconds, None),
        StatusIB::cluster(ts::TIME_NOT_ACCEPTED)
    );
    assert_eq!(t.utc(), Some(UTC + 5));
    t.w.advance(Duration::from_secs(10));
    assert_eq!(t.utc(), Some(UTC + 5 + 10_000_000));
    let r =
        t.w.invoke(
            a,
            c,
            gd::ID,
            gd::cmd::TIME_SNAPSHOT,
            empty(),
            Some(gd::cmd::TIME_SNAPSHOT_RESPONSE),
        )
        .unwrap();
    let posix = (UTC + 5 + 10_000_000) / 1000 + 946_684_800_000;
    assert_eq!(get(&support::response(&r).unwrap().1, 1), Some(&u(posix)));
}

// Granularity follows the clock's drift since the last synchronization.
// req: CORE-11.17.14-001, CORE-11.17.8.2-001
#[test]
fn granularity_follows_drift() {
    let mut c = full();
    c.drift_ppm = 1000;
    let mut t = setup(c);
    assert_eq!(
        t.set_utc(UTC, Granularity::Microseconds, None),
        StatusIB::SUCCESS
    );
    assert_eq!(t.rd(attr::GRANULARITY), u(Granularity::Milliseconds as u64));
    // 1000 ppm: 50 ms after 50 s, 5 s after 5000 s.
    t.w.advance(Duration::from_secs(51));
    assert_eq!(t.rd(attr::GRANULARITY), u(Granularity::Seconds as u64));
    t.w.advance(Duration::from_secs(5000));
    assert_eq!(t.rd(attr::GRANULARITY), u(Granularity::Minutes as u64));
    assert!(t.utc().is_some());
}

// SetTrustedTimeSource sets the source with the accessing fabric; null
// clears it with a MissingTrustedTimeSource event, as does removing the
// fabric that set it.
// req: CORE-11.17.8.4-001, CORE-11.17.9.2-001, CORE-11.17.9.2-002, CORE-11.17.10.5-001, CORE-11.18.6.12-016, CORE-11.18.6.12-021
#[test]
fn trusted_time_source() {
    let mut t = setup(full());
    let tts = |n: u64, e: u64| st(&[(0, u(n)), (1, u(e))]);
    assert_eq!(
        t.invoke(cmd::SET_TRUSTED_TIME_SOURCE, st(&[(0, tts(0x1234, 0))])),
        StatusIB::SUCCESS
    );
    assert_eq!(
        t.rd(attr::TRUSTED_TIME_SOURCE),
        st(&[(0, u(1)), (1, u(0x1234)), (2, u(0))])
    );
    assert_eq!(
        t.invoke(cmd::SET_TRUSTED_TIME_SOURCE, st(&[(0, Value::Null)])),
        StatusIB::SUCCESS
    );
    assert_eq!(t.rd(attr::TRUSTED_TIME_SOURCE), Value::Null);
    assert_eq!(
        t.events(),
        vec![(event::MISSING_TRUSTED_TIME_SOURCE, empty())]
    );
    // A second fabric sets it, then leaves.
    let (a, c0) = (t.a, t.c);
    let r =
        t.w.invoke_timed(
            a,
            c0,
            weft_node::clusters::administrator_commissioning::ID,
            weft_node::clusters::administrator_commissioning::cmd::OPEN_COMMISSIONING_WINDOW,
            ocw_fields(300, 34567890, 1234),
        )
        .unwrap();
    assert_eq!(support::status(&r), StatusIB::SUCCESS);
    let b = t.w.admin();
    let p = t.w.pase(b, 34567890).unwrap();
    let root = OtherRoot::new(&mut t.w.drbg);
    assert_eq!(t.w.add_noc_other(b, p, &root, NODE + 1), 2);
    let r =
        t.w.invoke(
            b,
            p,
            ts::ID,
            cmd::SET_TRUSTED_TIME_SOURCE,
            st(&[(0, tts(0x99, 1))]),
            None,
        )
        .unwrap();
    assert_eq!(support::status(&r), StatusIB::SUCCESS);
    assert_eq!(
        t.rd(attr::TRUSTED_TIME_SOURCE),
        st(&[(0, u(2)), (1, u(0x99)), (2, u(1))])
    );
    let r =
        t.w.invoke(
            a,
            c0,
            oc::ID,
            oc::cmd::REMOVE_FABRIC,
            st(&[(0, u(2))]),
            Some(oc::cmd::NOC_RESPONSE),
        )
        .unwrap();
    assert!(support::response(&r).is_ok());
    assert_eq!(t.rd(attr::TRUSTED_TIME_SOURCE), Value::Null);
    assert_eq!(
        t.events(),
        vec![(event::MISSING_TRUSTED_TIME_SOURCE, empty())]
    );
}

// Removing the last fabric clears TrustedTimeSource and DefaultNTP.
// req: CORE-11.18.6.12-011
#[test]
fn last_fabric_clears_sources() {
    let mut t = setup(full());
    let tts = st(&[(0, u(5)), (1, u(0))]);
    assert_eq!(
        t.invoke(cmd::SET_TRUSTED_TIME_SOURCE, st(&[(0, tts)])),
        StatusIB::SUCCESS
    );
    assert_eq!(t.set_ntp(Value::Utf8("fd00::1".into())), StatusIB::SUCCESS);
    let (a, c) = (t.a, t.c);
    let _ = t.w.invoke(
        a,
        c,
        oc::ID,
        oc::cmd::REMOVE_FABRIC,
        st(&[(0, u(1))]),
        Some(oc::cmd::NOC_RESPONSE),
    );
    t.w.advance(Duration::ZERO);
    let core = t.w.node.core();
    let s = core.time_sync.as_ref().unwrap();
    assert_eq!(s.trusted(), None);
    assert_eq!(s.default_ntp(), None);
}

// SetDefaultNTP takes an IPv6 address in RFC 5952 form, or with DNS a
// domain name; never a port, an IPv4 address or a name without DNS.
// req: CORE-11.17.8.5-001, CORE-11.17.8.5-004, CORE-11.17.8.5-005, CORE-11.17.8.13-001, CORE-11.17.8.13-002, CORE-11.17.9.6-001, CORE-11.17.9.6-002, CORE-11.17.9.6-003, CORE-11.17.9.6-004
#[test]
fn default_ntp() {
    let mut t = setup(full());
    let bad = Status::INVALID_COMMAND;
    for s in [
        "ntp.example.org",
        "[fd00::1]:123",
        "FD00::1",
        "fd00:0::1",
        "192.0.2.1",
        "",
    ] {
        assert_eq!(t.set_ntp(Value::Utf8(s.into())).status, bad, "{s}");
    }
    assert_eq!(t.set_ntp(Value::Utf8("fd00::1".into())), StatusIB::SUCCESS);
    assert_eq!(t.rd(attr::DEFAULT_NTP), Value::Utf8("fd00::1".into()));
    assert_eq!(t.set_ntp(Value::Null), StatusIB::SUCCESS);
    assert_eq!(t.rd(attr::DEFAULT_NTP), Value::Null);

    let mut c = full();
    c.ntp_client = Some(NtpClientConfig {
        supports_dns_resolve: true,
    });
    let mut t = setup(c);
    assert_eq!(t.rd(attr::SUPPORTS_DNS_RESOLVE), Value::Bool(true));
    assert_eq!(
        t.set_ntp(Value::Utf8("ntp.example.org".into())),
        StatusIB::SUCCESS
    );
    assert_eq!(
        t.set_ntp(Value::Utf8("ntp.example.org:123".into())).status,
        bad
    );
    assert_eq!(
        t.rd(attr::DEFAULT_NTP),
        Value::Utf8("ntp.example.org".into())
    );
}

// SetTimeZone: too many entries is RESOURCE_EXHAUSTED, a list breaking
// the ValidAt rules CONSTRAINT_ERROR, both leaving the zone alone; a good
// list is taken, with TimeZoneStatus, an emptied DST table and
// DSTTableEmpty, and DSTOffsetRequired as the node has no database.
// LocalTime stays null while the DST table is empty.
// req: CORE-11.17.6.6-001, CORE-11.17.8.6-001, CORE-11.17.8.6-003, CORE-11.17.8.6-004, CORE-11.17.8.6-005, CORE-11.17.8.6-006, CORE-11.17.8.8-004, CORE-11.17.9.3-001, CORE-11.17.9.3-002, CORE-11.17.9.3-003, CORE-11.17.9.3-004, CORE-11.17.9.3-005, CORE-11.17.9.3-006, CORE-11.17.9.4-001, CORE-11.17.9.4-002, CORE-11.17.10.1-002, CORE-11.17.10.3-001
#[test]
fn set_time_zone() {
    let mut t = setup(full());
    assert_eq!(
        t.set_utc(UTC, Granularity::Seconds, None),
        StatusIB::SUCCESS
    );
    t.events();
    let three = vec![
        zone(3600, 0, None),
        zone(7200, UTC + HOUR_US, None),
        zone(0, UTC + 2 * HOUR_US, None),
    ];
    assert_eq!(
        t.set_tz(three).unwrap_err().status,
        Status::RESOURCE_EXHAUSTED
    );
    for bad in [
        vec![],
        vec![zone(3600, 5, None)],
        vec![zone(3600, 0, None), zone(0, 0, None)],
    ] {
        assert_eq!(t.set_tz(bad).unwrap_err().status, Status::CONSTRAINT_ERROR);
    }
    assert_eq!(t.rd(attr::TIME_ZONE), list(vec![zone(0, 0, None)]));
    assert!(t.events().is_empty());
    // The name is not used to work out anything without a database.
    let required = t.set_tz(vec![zone(3600, 0, Some("Europe/Paris"))]).unwrap();
    assert!(required);
    assert_eq!(
        t.rd(attr::TIME_ZONE),
        list(vec![zone(3600, 0, Some("Europe/Paris"))])
    );
    assert_eq!(t.rd(attr::DST_OFFSET), list(vec![]));
    assert_eq!(t.rd(attr::LOCAL_TIME), Value::Null);
    let ev = t.events();
    assert_eq!(ev.len(), 2);
    assert_eq!(ev[0].0, event::TIME_ZONE_STATUS);
    assert_eq!(get(&ev[0].1, 0).map(int), Some(3600));
    assert_eq!(get(&ev[0].1, 1), Some(&Value::Utf8("Europe/Paris".into())));
    assert_eq!(ev[1], (event::DST_TABLE_EMPTY, empty()));
}

// SetDSTOffset: too many entries is RESOURCE_EXHAUSTED; unsorted,
// overlapping, empty-period or misplaced lasting entries are
// CONSTRAINT_ERROR; a good table is taken, DSTStatus marks the start and
// end of DST, LocalTime adds the zone and DST offsets, and a spent entry
// leaves the table, DSTTableEmpty following when nothing is left. A
// lasting zero offset marks a zone without DST.
// req: CORE-11.17.6.7-001, CORE-11.17.6.7-002, CORE-11.17.6.7-003, CORE-11.17.8.7-001, CORE-11.17.8.7-002, CORE-11.17.8.7-003, CORE-11.17.8.7-004, CORE-11.17.8.7-005, CORE-11.17.8.7-006, CORE-11.17.8.8-001, CORE-11.17.8.8-002, CORE-11.17.9.5-001, CORE-11.17.9.5-002, CORE-11.17.9.5-003, CORE-11.17.9.5-004, CORE-11.17.9.5-005, CORE-11.17.10.1-001, CORE-11.17.10.1-002, CORE-11.17.10.2-001, CORE-11.17.10.3-002
#[test]
fn set_dst_offset() {
    let mut t = setup(full());
    assert_eq!(
        t.set_utc(UTC, Granularity::Seconds, None),
        StatusIB::SUCCESS
    );
    t.set_tz(vec![zone(3600, 0, None)]).unwrap();
    t.events();
    let h = HOUR_US;
    assert_eq!(
        t.set_dst(vec![
            dst(3600, UTC, Some(UTC + h)),
            dst(0, UTC + h, Some(UTC + 2 * h)),
            dst(3600, UTC + 2 * h, None),
        ])
        .status,
        Status::RESOURCE_EXHAUSTED
    );
    for bad in [
        vec![dst(3600, UTC + h, Some(UTC + h))],
        vec![dst(3600, UTC, Some(UTC + 2 * h)), dst(0, UTC + h, None)],
        vec![dst(3600, UTC, None), dst(0, UTC + h, Some(UTC + 2 * h))],
        vec![dst(0, UTC + 2 * h, None), dst(3600, UTC, Some(UTC + h))],
    ] {
        assert_eq!(t.set_dst(bad).status, Status::CONSTRAINT_ERROR);
    }
    assert_eq!(t.rd(attr::DST_OFFSET), list(vec![]));
    // DST from a minute ago to an hour from now, then nothing.
    let start = UTC - 60_000_000;
    assert_eq!(
        t.set_dst(vec![dst(3600, start, Some(UTC + h))]),
        StatusIB::SUCCESS
    );
    assert_eq!(t.events(), vec![dst_status(true)]);
    let utc = t.utc().unwrap();
    assert_eq!(t.rd(attr::LOCAL_TIME), u(utc + 7200 * 1_000_000));
    t.w.advance(Duration::from_secs(3601));
    assert_eq!(
        t.events(),
        vec![dst_status(false), (event::DST_TABLE_EMPTY, empty())]
    );
    assert_eq!(t.rd(attr::DST_OFFSET), list(vec![]));
    // A zone without DST: one lasting zero entry, which applies.
    assert_eq!(t.set_dst(vec![dst(0, 0, None)]), StatusIB::SUCCESS);
    let utc = t.utc().unwrap();
    assert_eq!(t.rd(attr::LOCAL_TIME), u(utc + 3600 * 1_000_000));
    // DST status alone never gives TimeZoneStatus.
    assert!(!t.ids().contains(&event::TIME_ZONE_STATUS));
    // Emptied by command: DSTTableEmpty.
    assert_eq!(t.set_dst(vec![]), StatusIB::SUCCESS);
    assert!(t.ids().contains(&event::DST_TABLE_EMPTY));
}

// A new zone while DST applies stops it: DSTStatus false.
// req: CORE-11.17.9.3-007, CORE-11.17.10.2-001
#[test]
fn new_zone_stops_dst() {
    let mut t = setup(full());
    assert_eq!(
        t.set_utc(UTC, Granularity::Seconds, None),
        StatusIB::SUCCESS
    );
    t.set_tz(vec![zone(3600, 0, None)]).unwrap();
    assert_eq!(t.set_dst(vec![dst(3600, 0, None)]), StatusIB::SUCCESS);
    t.events();
    t.set_tz(vec![zone(-18000, 0, Some("America/New_York"))])
        .unwrap();
    let ev = t.events();
    assert!(ev.contains(&dst_status(false)));
    assert!(ev.iter().any(|(e, _)| *e == event::DST_TABLE_EMPTY));
}

// A scheduled second zone takes over at its time: the first goes, the
// new one gets ValidAt 0 and TimeZoneStatus tells of it.
// req: CORE-11.17.8.6-007, CORE-11.17.10.3-001
#[test]
fn scheduled_zone_change() {
    let mut t = setup(full());
    assert_eq!(
        t.set_utc(UTC, Granularity::Seconds, None),
        StatusIB::SUCCESS
    );
    t.set_tz(vec![
        zone(3600, 0, Some("A/B")),
        zone(7200, UTC + 60_000_000, Some("A/B")),
    ])
    .unwrap();
    t.events();
    t.w.advance(Duration::from_secs(61));
    assert_eq!(
        t.rd(attr::TIME_ZONE),
        list(vec![zone(7200, 0, Some("A/B"))])
    );
    let ev = t.events();
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].0, event::TIME_ZONE_STATUS);
    assert_eq!(get(&ev[0].1, 0).map(int), Some(7200));
}

// With a time zone database the node fills its own DST table:
// DSTOffsetRequired false.
// req: CORE-11.17.9.4-002, CORE-11.17.9.3-005, CORE-11.17.8.9-001, CORE-11.17.16.2-002
#[test]
fn time_zone_database() {
    let mut c = full();
    c.time_zone.as_mut().unwrap().database = TimeZoneDatabase::Partial;
    let p = Platform {
        db: Some(vec![DstOffset {
            offset: 3600,
            valid_starting: UTC + HOUR_US,
            valid_until: Some(UTC + 2 * HOUR_US),
        }]),
        ..Default::default()
    };
    let mut t = setup_with(c, p);
    assert_eq!(t.rd(attr::TIME_ZONE_DATABASE), u(1));
    assert_eq!(
        t.set_utc(UTC, Granularity::Seconds, None),
        StatusIB::SUCCESS
    );
    assert!(!t.set_tz(vec![zone(0, 0, Some("Europe/London"))]).unwrap());
    assert_eq!(
        t.rd(attr::DST_OFFSET),
        list(vec![dst(3600, UTC + HOUR_US, Some(UTC + 2 * HOUR_US))])
    );
    // A zone the database does not know.
    assert!(t.set_tz(vec![zone(0, 0, Some("Nowhere/Else"))]).unwrap());
    assert_eq!(t.rd(attr::DST_OFFSET), list(vec![]));
}

// The node asks the platform for the time at start, with the trusted
// source and fallback NTP server, and again daily while it has none. A
// synchronization sets the time, granularity and source, and an empty
// DST table is then reported at most hourly; failures give TimeFailure
// and MissingTrustedTimeSource at most hourly.
// req: CORE-11.17.12-003, CORE-11.17.12-004, CORE-11.17.14-003, CORE-11.17.14-004, CORE-11.17.8.3-001, CORE-11.17.8.5-001, CORE-11.17.10.1-003, CORE-11.17.10.1-004, CORE-11.17.10.4-001, CORE-11.17.10.4-002, CORE-11.17.10.5-002, CORE-11.17.10.5-003, CORE-11.17.8.1-001
#[test]
fn platform_synchronization() {
    let mut t = setup(full());
    assert_eq!(t.p.requests.lock().unwrap().len(), 1);
    let tts = st(&[(0, u(0x77)), (1, u(0))]);
    assert_eq!(
        t.invoke(cmd::SET_TRUSTED_TIME_SOURCE, st(&[(0, tts)])),
        StatusIB::SUCCESS
    );
    assert_eq!(t.set_ntp(Value::Utf8("fd00::7b".into())), StatusIB::SUCCESS);
    t.events();
    // Failures, rate-limited to one an hour.
    let now = t.w.now;
    let f = SyncFailure {
        trusted_source_unreachable: true,
    };
    t.w.node.time_sync_failed(f, now).unwrap();
    assert_eq!(
        t.ids(),
        vec![event::TIME_FAILURE, event::MISSING_TRUSTED_TIME_SOURCE]
    );
    t.w.node.time_sync_failed(f, now).unwrap();
    assert!(t.events().is_empty());
    // A day on, the node asks again, with what it was given.
    t.w.advance(Duration::from_secs(86_400));
    {
        let r = t.p.requests.lock().unwrap();
        assert_eq!(r.len(), 2);
        let q = &r[1];
        assert_eq!(
            q.trusted.map(|x| (x.fabric, x.node, x.endpoint)),
            Some((1, 0x77, 0))
        );
        assert_eq!(q.default_ntp.as_deref(), Some("fd00::7b"));
        assert_eq!(q.granularity, Granularity::NoTime);
    }
    let now = t.w.now;
    t.w.node
        .time_sync_failed(SyncFailure::default(), now)
        .unwrap();
    // The attempt itself, with no DST table, asked for one.
    assert_eq!(t.ids(), vec![event::DST_TABLE_EMPTY, event::TIME_FAILURE]);
    // The platform gets the time.
    let utc = UNIX_EPOCH + Duration::from_secs(1_797_552_000);
    t.w.node
        .time_synchronized(
            utc,
            Granularity::Milliseconds,
            TimeSource::NonMatterNtpNts,
            now,
        )
        .unwrap();
    assert_eq!(t.utc(), Some(UTC));
    assert_eq!(t.rd(attr::GRANULARITY), u(Granularity::Milliseconds as u64));
    assert_eq!(
        t.rd(attr::TIME_SOURCE),
        u(TimeSource::NonMatterNtpNts as u64)
    );
    // The update comes within the hour of the attempt's DSTTableEmpty.
    assert!(t.events().is_empty());
    // An hour on, an update with the table still empty asks again.
    t.w.advance(Duration::from_secs(3600));
    let now = t.w.now;
    t.w.node
        .time_synchronized(utc, Granularity::Milliseconds, TimeSource::MatterNtp, now)
        .unwrap();
    assert_eq!(t.ids(), vec![event::DST_TABLE_EMPTY]);
    // Again within the hour: no second DSTTableEmpty.
    t.w.node
        .time_synchronized(utc, Granularity::Milliseconds, TimeSource::MatterNtp, now)
        .unwrap();
    assert!(t.events().is_empty());
    // Synchronized and holding: no more requests.
    t.w.advance(Duration::from_secs(2 * 86_400));
    assert_eq!(t.p.requests.lock().unwrap().len(), 2);
}

// The platform's wall clock stands for a synchronization of seconds from
// an unnamed source; losing it makes UTCTime null again.
// req: CORE-11.17.8.1-001, CORE-11.17.8.1-002, CORE-11.17.8.2-002, CORE-11.17.8.3-003, CORE-11.17.12-003
#[test]
fn platform_wall_clock() {
    let mut t = setup(Config::default());
    let now = t.w.now;
    let utc = UNIX_EPOCH + Duration::from_secs(1_797_552_000);
    t.w.node.set_wall_clock(Some((utc, 0)), now).unwrap();
    assert_eq!(t.utc(), Some(UTC));
    assert_eq!(t.rd(attr::GRANULARITY), u(Granularity::Seconds as u64));
    assert_eq!(t.rd(attr::TIME_SOURCE), u(TimeSource::Unknown as u64));
    let asked = t.p.requests.lock().unwrap().len();
    t.w.node.set_wall_clock(None, now).unwrap();
    assert_eq!(t.utc(), None);
    assert_eq!(t.rd(attr::GRANULARITY), u(0));
    assert_eq!(t.rd(attr::TIME_SOURCE), u(0));
    // Having lost the time, the node asks for it again at once.
    assert_eq!(t.p.requests.lock().unwrap().len(), asked + 1);
}

// NTPServerAvailable follows the platform's NTP server.
// req: CORE-11.17.8.10-001, CORE-11.17.8.10-002, CORE-11.17.15-003
#[test]
fn ntp_server_available() {
    let mut t = setup(full());
    let now = t.w.now;
    t.w.node.set_ntp_server_available(true, now).unwrap();
    assert_eq!(t.rd(attr::NTP_SERVER_AVAILABLE), Value::Bool(true));
    t.w.node.set_ntp_server_available(false, now).unwrap();
    assert_eq!(t.rd(attr::NTP_SERVER_AVAILABLE), Value::Bool(false));
}

// The settings outlive a restart; the time itself does not.
// req: CORE-11.17.8.4-001, CORE-11.17.8.5-001, CORE-11.17.8.6-001, CORE-11.17.8.7-001, CORE-11.17.8.1-002
#[test]
fn settings_persist() {
    let mut t = setup(full());
    assert_eq!(
        t.set_utc(UTC, Granularity::Seconds, None),
        StatusIB::SUCCESS
    );
    let tts = st(&[(0, u(0x42)), (1, u(3))]);
    assert_eq!(
        t.invoke(cmd::SET_TRUSTED_TIME_SOURCE, st(&[(0, tts)])),
        StatusIB::SUCCESS
    );
    assert_eq!(t.set_ntp(Value::Utf8("fd00::1".into())), StatusIB::SUCCESS);
    t.set_tz(vec![zone(-3600, 0, Some("Atlantic/Azores"))])
        .unwrap();
    assert_eq!(
        t.set_dst(vec![dst(3600, UTC + HOUR_US, None)]),
        StatusIB::SUCCESS
    );
    let store = t.w.store.clone();
    drop(t);
    let w = world(Some(full()), store);
    let c = w.node.core();
    let s = c.time_sync.as_ref().unwrap();
    assert_eq!(
        s.trusted().map(|x| (x.fabric, x.node, x.endpoint)),
        Some((1, 0x42, 3))
    );
    assert_eq!(s.default_ntp(), Some("fd00::1"));
    assert_eq!(s.time_zone()[0].offset, -3600);
    assert_eq!(s.time_zone()[0].name.as_deref(), Some("Atlantic/Azores"));
    assert_eq!(s.dst_offsets().len(), 1);
    assert_eq!(s.utc_us(0), None);
}

// The node's time reaches application clusters: a valve with the TimeSync
// feature gives its AutoCloseTime in the UTC an administrator set. Such
// a valve is refused on a node without the cluster.
// req: APP-4.6.4.1-002, APP-4.6.7.3-005
#[test]
fn application_clusters_use_the_node_time() {
    use weft_node::app::Device;
    use weft_node::app::valve::{self as vc, Config as ValveConfig};
    let valve = || {
        let mut c = ValveConfig::new();
        c.time_sync = true;
        Device::new()
            .with_identify(weft_node::app::identify::Config {
                identify_type: weft_node::app::identify::IdentifyType::Actuator,
                trigger_effect: false,
            })
            .with_valve(c)
    };
    let w = world(None, MemoryStore::default());
    assert!(w.node.device(valve()).is_err());
    let mut t = setup(full());
    let (_, clusters) = t.w.node.device(valve()).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0x0042, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = t.w.now;
    let n = t.w.node.expose(b"valve", e, now).unwrap();
    assert_eq!(
        t.set_utc(UTC, Granularity::Seconds, None),
        StatusIB::SUCCESS
    );
    let (a, c) = (t.a, t.c);
    let r =
        t.w.invoke_at(a, c, n, vc::ID, vc::cmd::OPEN, st(&[(0, u(60))]), None)
            .unwrap();
    assert_eq!(support::status(&r), StatusIB::SUCCESS);
    assert_eq!(
        t.w.read_at(a, c, n, vc::ID, vc::attr::AUTO_CLOSE_TIME)
            .unwrap(),
        u(UTC + 60_000_000)
    );
    // A corrected time moves it (App 4.6.7.3).
    assert_eq!(
        t.set_utc(UTC + 1_000_000_000, Granularity::Milliseconds, None),
        StatusIB::SUCCESS
    );
    assert_eq!(
        t.w.read_at(a, c, n, vc::ID, vc::attr::AUTO_CLOSE_TIME)
            .unwrap(),
        u(UTC + 1_060_000_000)
    );
}

// Without any time source installed, each attempt to get the time fails
// at once: TimeFailure, and with TSC MissingTrustedTimeSource, hourly at
// most; a day later the node tries, and fails, again.
// req: CORE-11.17.10.4-001, CORE-11.17.10.4-002, CORE-11.17.10.5-002, CORE-11.17.14-003
#[test]
fn no_time_source_is_a_failure() {
    let mut w = world(Some(full()), MemoryStore::default());
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let mut t = T {
        w,
        a,
        c,
        p: Platform::default(),
        seen: 0,
    };
    let ids = t.ids();
    for e in [event::TIME_FAILURE, event::MISSING_TRUSTED_TIME_SOURCE] {
        assert_eq!(ids.iter().filter(|x| **x == e).count(), 1, "{ids:?}");
    }
    t.w.advance(Duration::from_secs(3600));
    assert!(t.ids().is_empty());
    t.w.advance(Duration::from_secs(86_400));
    let ids = t.ids();
    assert!(ids.contains(&event::TIME_FAILURE), "{ids:?}");
    assert!(ids.contains(&event::MISSING_TRUSTED_TIME_SOURCE), "{ids:?}");
}

// A MissingTrustedTimeSource from clearing the source counts toward the
// hourly limit of the ones a failed update brings.
// req: CORE-11.17.9.2-001, CORE-11.17.10.5-001, CORE-11.17.10.5-002, CORE-11.17.10.5-003
#[test]
fn missing_trusted_source_is_hourly() {
    let mut t = setup(full());
    assert_eq!(
        t.invoke(cmd::SET_TRUSTED_TIME_SOURCE, st(&[(0, Value::Null)])),
        StatusIB::SUCCESS
    );
    assert_eq!(t.ids(), vec![event::MISSING_TRUSTED_TIME_SOURCE]);
    let now = t.w.now;
    t.w.node
        .time_sync_failed(SyncFailure::default(), now)
        .unwrap();
    assert_eq!(t.ids(), vec![event::TIME_FAILURE]);
    t.w.advance(Duration::from_secs(3600));
    let now = t.w.now;
    t.w.node
        .time_sync_failed(SyncFailure::default(), now)
        .unwrap();
    assert_eq!(
        t.ids(),
        vec![event::TIME_FAILURE, event::MISSING_TRUSTED_TIME_SOURCE]
    );
}

// With TimeSyncClient the root endpoint lists the Time Synchronization
// client cluster; without it, it does not.
// req: DEV-2.1.5-T016
#[test]
fn time_sync_client_cluster() {
    const DESCRIPTOR: u32 = 0x001D;
    const CLIENT_LIST: u32 = 0x0002;
    let mut t = setup(full());
    let (a, c) = (t.a, t.c);
    let l = t.w.read_at(a, c, 0, DESCRIPTOR, CLIENT_LIST).unwrap();
    assert_eq!(l, list(vec![u(u64::from(ts::ID))]));
    let mut t = setup(Config::default());
    let (a, c) = (t.a, t.c);
    let l = t.w.read_at(a, c, 0, DESCRIPTOR, CLIENT_LIST).unwrap();
    assert_eq!(l, list(vec![]));
}

// With a time zone database the node tops its own DST table up as
// entries end, so the table does not run dry while the database still
// has entries for the zone.
// req: CORE-11.17.8.7-005, CORE-11.17.8.9-001, CORE-11.17.10.2-001
#[test]
fn database_refills_dst_table() {
    let mut c = full();
    c.time_zone.as_mut().unwrap().database = TimeZoneDatabase::Full;
    let e = |s: u64, until: Option<u64>| DstOffset {
        offset: 3600,
        valid_starting: UTC + s * HOUR_US,
        valid_until: until.map(|x| UTC + x * HOUR_US),
    };
    let p = Platform {
        db: Some(vec![e(1, Some(2)), e(3, Some(4)), e(5, None)]),
        ..Default::default()
    };
    let mut t = setup_with(c, p);
    assert_eq!(
        t.set_utc(UTC, Granularity::Seconds, None),
        StatusIB::SUCCESS
    );
    assert!(!t.set_tz(vec![zone(0, 0, Some("Europe/London"))]).unwrap());
    let d =
        |s: u64, until: Option<u64>| dst(3600, UTC + s * HOUR_US, until.map(|x| UTC + x * HOUR_US));
    assert_eq!(
        t.rd(attr::DST_OFFSET),
        list(vec![d(1, Some(2)), d(3, Some(4))])
    );
    t.events();
    // DST starts, then ends; the spent entry gives way to the next ones.
    t.w.advance(Duration::from_secs(3600));
    assert_eq!(t.events(), vec![dst_status(true)]);
    t.w.advance(Duration::from_secs(3600));
    assert_eq!(t.events(), vec![dst_status(false)]);
    assert_eq!(
        t.rd(attr::DST_OFFSET),
        list(vec![d(3, Some(4)), d(5, None)])
    );
}
