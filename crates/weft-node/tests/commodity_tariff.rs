//! Commodity Tariff (App 9.12) on an application endpoint, end to end:
//! the published tariff, the day and day entry in force and next as the
//! clock moves on, the two commands, the rules a tariff is held to; and
//! the Electrical Energy Tariff device type (DEV 14.7).

mod support;

use std::time::{Duration, UNIX_EPOCH};

use support::wire::*;
use support::{NODE, field, u};
use weft_im::engine::model::Endpoint;
use weft_im::model::common::SemanticTag;
use weft_im::model::money::Currency;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::Device;
use weft_node::app::commodity_tariff::{
    self as ct, AuxiliaryLoadSetting, AuxiliaryLoadSwitch, BlockMode, CalendarPeriod, Config, Day,
    DayEntry, DayPattern, DayType, PeakPeriod, PeakPeriodSeverity, PowerThreshold,
    PowerThresholdSource, PriceType, Randomization, Tariff, TariffComponent, TariffInformation,
    TariffPeriod, TariffPrice, TariffUnit, attr, cmd, feature,
};
use weft_node::device_types::Violation;
use weft_node::runtime::ExposeError;
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;
const ACCEPTED: u32 = 0xFFF9;
const GENERATED: u32 = 0xFFF8;
const TARIFF_DT: u32 = 0x0513;

/// The Matter epoch in Unix seconds.
const MATTER_EPOCH: u64 = 946_684_800;
/// 2025-01-01 00:00:00 UTC in epoch-s: a Wednesday.
const Y2025: u32 = 789_004_800;
const DAY: u32 = 86_400;

/// Local midnight of day `n` of 2025 (0 for 1 January), in UTC epoch-s,
/// local time being `offset` seconds ahead.
fn midnight(n: u32, offset: i32) -> u32 {
    (i64::from(Y2025 + n * DAY) - i64::from(offset)) as u32
}

fn usd() -> Currency {
    Currency::new(840, 4).unwrap()
}

fn info() -> TariffInformation {
    TariffInformation {
        label: Some("Residential".into()),
        provider_name: Some("Grid Co".into()),
        currency: Some(usd()),
        block_mode: Some(BlockMode::NoBlock),
    }
}

fn period(label: &str, entries: &[u32], components: &[u32]) -> TariffPeriod {
    TariffPeriod {
        label: Some(label.into()),
        day_entry_ids: entries.to_vec(),
        tariff_component_ids: components.to_vec(),
    }
}

fn pattern(id: u32, days: u8, entries: &[u32]) -> DayPattern {
    DayPattern {
        id,
        days_of_week: days,
        day_entry_ids: entries.to_vec(),
    }
}

fn calendar(start: Option<u32>, patterns: &[u32]) -> CalendarPeriod {
    CalendarPeriod {
        start_date: start,
        day_pattern_ids: patterns.to_vec(),
    }
}

/// The flat rate of 9.12.8.1: $0.1485 all day, every day, from 2025.
fn flat() -> Tariff {
    Tariff {
        info: info(),
        unit: TariffUnit::KWh,
        start_date: Some(Y2025),
        day_entries: vec![DayEntry::new(0x19, 0)],
        day_patterns: vec![pattern(0x15, 0x7F, &[0x19])],
        calendar_periods: vec![calendar(Some(Y2025), &[0x15])],
        individual_days: vec![],
        tariff_components: vec![TariffComponent::priced(0x29, 1485)],
        tariff_periods: vec![period("All Day", &[0x19], &[0x29])],
        default_randomization_offset: None,
        default_randomization_type: None,
    }
}

/// The time of use rate of 9.12.8.4: weekdays $0.40, from 16:00 $0.50,
/// from 19:00 $0.60, from 21:00 $0.40; weekends $0.25, from 17:00 $0.35,
/// from 20:00 $0.25.
fn time_of_use() -> Tariff {
    Tariff {
        day_entries: vec![
            DayEntry::new(0x6, 0),
            DayEntry::new(0x7, 960),
            DayEntry::new(0x8, 1140),
            DayEntry::new(0x9, 1260),
            DayEntry::new(0xA, 0),
            DayEntry::new(0xB, 1020),
            DayEntry::new(0xC, 1200),
        ],
        day_patterns: vec![
            pattern(0x73, 0x3E, &[0x6, 0x7, 0x8, 0x9]),
            pattern(0x74, 0x41, &[0xA, 0xB, 0xC]),
        ],
        calendar_periods: vec![calendar(Some(Y2025), &[0x73, 0x74])],
        tariff_components: vec![
            TariffComponent::priced(0x491, 4000),
            TariffComponent::priced(0x492, 5000),
            TariffComponent::priced(0x493, 6000),
            TariffComponent::priced(0x494, 2500),
            TariffComponent::priced(0x495, 3500),
        ],
        tariff_periods: vec![
            period("Weekday Off-Peak", &[0x6, 0x9], &[0x491]),
            period("Weekday Mid-Peak", &[0x7], &[0x492]),
            period("Weekday Peak", &[0x8], &[0x493]),
            period("Weekend Off-Peak", &[0xA, 0xC], &[0x494]),
            period("Weekend Peak", &[0xB], &[0x495]),
        ],
        ..flat()
    }
}

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
    /// UTC epoch-s at `w.now` when the clock was set, and the offset.
    clock: Option<(u32, std::time::Instant, i32)>,
}

fn tags(active: bool) -> Vec<SemanticTag> {
    let mut t = vec![SemanticTag {
        mfg_code: None,
        namespace: 0x0D,
        tag: 0x00,
        label: None,
    }];
    if active {
        t.push(SemanticTag {
            mfg_code: None,
            namespace: 0x0B,
            tag: 0x00,
            label: None,
        });
    }
    t
}

fn tariff_endpoint(active: bool) -> Endpoint {
    let mut e = Endpoint {
        device_types: vec![(TARIFF_DT, 1)],
        tags: tags(active),
        ..Default::default()
    };
    if active {
        e.conditions.insert("ActiveTariff".into());
    }
    e
}

fn setup_at(config: Config, clock: Option<(u32, i32)>) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let mut t = T {
        w,
        a,
        c,
        n: 0,
        clock: None,
    };
    if let Some((s, off)) = clock {
        t.set_clock(s, off);
    }
    let (_, clusters) =
        t.w.node
            .device(Device::new().with_commodity_tariff(config))
            .unwrap();
    let mut e = tariff_endpoint(true);
    e.clusters.extend(clusters);
    let now = t.w.now;
    t.n = t.w.node.expose(b"meter", e, now).unwrap();
    t
}

fn config(features: u32, tariff: Option<Tariff>) -> Config {
    Config { features, tariff }
}

impl T {
    fn set_clock(&mut self, utc: u32, offset: i32) {
        let now = self.w.now;
        let sys = UNIX_EPOCH + Duration::from_secs(MATTER_EPOCH + u64::from(utc));
        self.w
            .node
            .set_wall_clock(Some((sys, offset)), now)
            .unwrap();
        self.clock = Some((utc, now, offset));
    }

    /// UTC now, in epoch-s.
    fn utc(&self) -> u32 {
        let (s, at, _) = self.clock.unwrap();
        s + (self.w.now - at).as_secs() as u32
    }

    /// Lets the clock run on to `utc`.
    fn run_to(&mut self, utc: u32) {
        let d = utc - self.utc();
        self.w.advance(Duration::from_secs(d.into()));
        assert_eq!(self.utc(), utc);
    }

    fn rd(&mut self, at: u32) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, ct::ID, at).expect("readable")
    }

    fn publish(&mut self, t: Option<Tariff>) -> Result<(), ExposeError> {
        let now = self.w.now;
        let r = self.w.node.publish_tariff(b"meter", t, now);
        self.w.pump();
        r
    }

    fn invoke(&mut self, command: u32, id: u32) -> Result<(u32, Value), StatusIB> {
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self
            .w
            .invoke_at(
                a,
                c,
                n,
                ct::ID,
                command,
                Value::Structure(vec![Element::new(Tag::Context(0), u(id.into()))]),
                // Each response has its request's ID.
                Some(command),
            )
            .expect("response");
        support::response(&r)
    }

    /// The DayEntryID of a DayEntryStruct attribute, or None for null.
    fn entry_id(&mut self, at: u32) -> Option<u64> {
        match self.rd(at) {
            Value::Null => None,
            v => Some(uint(field(&v, 0).unwrap())),
        }
    }

    fn epoch(&mut self, at: u32) -> Option<u32> {
        match self.rd(at) {
            Value::Null => None,
            v => Some(uint(&v) as u32),
        }
    }

    /// The TariffComponentIDs of a list of components; None for null.
    fn component_ids(&mut self, at: u32) -> Option<Vec<u64>> {
        match self.rd(at) {
            Value::Null => None,
            Value::Array(l) => Some(
                l.iter()
                    .map(|e| uint(field(&e.value, 0).unwrap()))
                    .collect(),
            ),
            v => panic!("{v:?}"),
        }
    }

    /// Date, DayType and DayEntryIDs of a DayStruct attribute.
    fn day(&mut self, at: u32) -> Option<(u32, u64, Vec<u64>)> {
        match self.rd(at) {
            Value::Null => None,
            v => Some((
                uint(field(&v, 0).unwrap()) as u32,
                uint(field(&v, 1).unwrap()),
                list(field(&v, 2).unwrap()),
            )),
        }
    }
}

fn uint(v: &Value) -> u64 {
    match v {
        Value::Unsigned(n) => *n,
        v => panic!("not unsigned: {v:?}"),
    }
}

fn list(v: &Value) -> Vec<u64> {
    match v {
        Value::Array(l) => l.iter().map(|e| uint(&e.value)).collect(),
        v => panic!("not a list: {v:?}"),
    }
}

fn st(f: Vec<(u8, Value)>) -> Value {
    Value::Structure(
        f.into_iter()
            .map(|(t, v)| Element::new(Tag::Context(t), v))
            .collect(),
    )
}

fn arr(v: Vec<Value>) -> Value {
    Value::Array(v.into_iter().map(Element::anonymous).collect())
}

fn ids(v: &[u64]) -> Value {
    arr(v.iter().map(|i| u(*i)).collect())
}

fn utf(s: &str) -> Value {
    Value::Utf8(s.into())
}

fn priced(id: u64, price: i64) -> Value {
    st(vec![
        (0, u(id)),
        (1, st(vec![(0, u(0)), (1, Value::Signed(price))])),
        (6, Value::Null),
    ])
}

const DERIVED_NULL: [u32; 7] = [
    attr::CURRENT_DAY,
    attr::NEXT_DAY,
    attr::CURRENT_DAY_ENTRY,
    attr::CURRENT_DAY_ENTRY_DATE,
    attr::NEXT_DAY_ENTRY,
    attr::NEXT_DAY_ENTRY_DATE,
    attr::NEXT_TARIFF_COMPONENTS,
];

// The cluster's definition: revision 1, the six features, the nineteen
// attributes (the two defaults with RNDM only) and the two commands with
// their responses. Without a tariff every attribute says so: null, or
// empty for the component and period lists.
// req: APP-9.12.1-001, APP-9.12.4-001, APP-9.12.4-002, APP-9.12.6.1-002, APP-9.12.6.2-002, APP-9.12.6.3-003, APP-9.12.6.4-002, APP-9.12.6.6-006, APP-9.12.6.7-004, APP-9.12.6.8-002, APP-9.12.6.9-002, APP-9.12.6.10-002, APP-9.12.6.11-002, APP-9.12.6.12-002, APP-9.12.6.13-002, APP-9.12.6.14-002, APP-9.12.6.15-002, APP-9.12.6.16-002, APP-9.12.6.17-002
#[test]
fn definition_and_no_tariff() {
    assert!(ct::DEF.check().is_empty(), "{:?}", ct::DEF.check());
    let mut t = setup_at(config(feature::PRICE, None), Some((Y2025, 0)));
    assert_eq!(t.rd(CLUSTER_REVISION), u(1));
    assert_eq!(t.rd(FEATURE_MAP), u(feature::PRICE.into()));
    let attrs = list(&t.rd(ATTRIBUTE_LIST));
    for a in 0..=0x10 {
        assert!(attrs.contains(&a), "{a:#x}");
    }
    assert!(!attrs.contains(&0x11) && !attrs.contains(&0x12));
    assert_eq!(list(&t.rd(ACCEPTED)), vec![0, 1]);
    assert_eq!(list(&t.rd(GENERATED)), vec![0, 1]);
    for a in [
        attr::TARIFF_INFO,
        attr::TARIFF_UNIT,
        attr::START_DATE,
        attr::DAY_ENTRIES,
        attr::DAY_PATTERNS,
        attr::CALENDAR_PERIODS,
        attr::INDIVIDUAL_DAYS,
    ]
    .into_iter()
    .chain(DERIVED_NULL)
    {
        assert_eq!(t.rd(a), Value::Null, "{a:#x}");
    }
    for a in [
        attr::TARIFF_COMPONENTS,
        attr::TARIFF_PERIODS,
        attr::CURRENT_TARIFF_COMPONENTS,
    ] {
        assert_eq!(t.rd(a), arr(vec![]), "{a:#x}");
    }
    // Nothing to find.
    assert_eq!(
        t.invoke(cmd::GET_DAY_ENTRY, 0x19).unwrap_err().status,
        Status::NOT_FOUND
    );
    assert_eq!(
        t.invoke(cmd::GET_TARIFF_COMPONENT, 0x29)
            .unwrap_err()
            .status,
        Status::NOT_FOUND
    );
    // With RNDM the two defaults are there; at least one of PRICE, FCRED
    // and AUXLD is needed.
    let mut r = setup_at(config(feature::FCRED | feature::RNDM, None), None);
    let attrs = list(&r.rd(ATTRIBUTE_LIST));
    assert!(attrs.contains(&0x11) && attrs.contains(&0x12));
    assert_eq!(r.rd(attr::DEFAULT_RANDOMIZATION_OFFSET), Value::Null);
    let w = World::new(CommissioningFlow::Standard);
    let d = Device::new().with_commodity_tariff(config(feature::PEAKP, None));
    assert!(w.node.device(d).is_err());
    let d = Device::new().with_commodity_tariff(config(feature::AUXLD | 0x40, None));
    assert!(w.node.device(d).is_err());
}

// The flat rate of 9.12.8.1 published, read back attribute by attribute;
// the day and its one entry in force, the component it brings, and what
// comes at the next local midnight. The node moves them on itself when
// midnight comes, and subscribers hear of it.
// req: APP-9.12.6.1-001, APP-9.12.6.2-001, APP-9.12.6.3-001, APP-9.12.6.4-001, APP-9.12.6.5-001, APP-9.12.6.5-002, APP-9.12.6.6-001, APP-9.12.6.7-001, APP-9.12.6.8-001, APP-9.12.6.9-001, APP-9.12.6.10-001, APP-9.12.6.11-001, APP-9.12.6.12-001, APP-9.12.6.13-001, APP-9.12.6.14-001, APP-9.12.6.15-001, APP-9.12.6.16-001, APP-9.12.6.17-001, APP-9.12.5.6.3-049, APP-9.12.5.6.3-050, APP-9.12.5.6.3-051, APP-9.12.5.6.3-052, APP-9.12.5.6.3-053, APP-9.12.5.6.3-054, APP-9.12.5.6.3-059, APP-9.12.5.6.3-066, APP-9.12.5.6.3-067, APP-9.12.5.6.3-072, APP-9.12.5.6.3-013, APP-9.12.5.6.3-029, APP-9.12.5.6.3-031, APP-9.12.5.6.3-038, APP-9.12.5.6.3-041, APP-9.12.5.6.3-043, APP-9.12.5.6.3-004, APP-9.12.5.6.3-002, APP-9.12.5.6.3-069, APP-9.12.5.6.3-017, APP-9.12.5.6.1-001, APP-9.1.5.1-001
#[test]
fn flat_rate() {
    // 10 March 2025, noon UTC.
    let day = midnight(68, 0);
    let mut t = setup_at(config(feature::PRICE, None), Some((day + 12 * 3600, 0)));
    t.publish(Some(flat())).unwrap();
    assert_eq!(
        t.rd(attr::TARIFF_INFO),
        st(vec![
            (0, utf("Residential")),
            (1, utf("Grid Co")),
            (2, st(vec![(0, u(840)), (1, u(4))])),
            (3, u(0)),
        ])
    );
    assert_eq!(t.rd(attr::TARIFF_UNIT), u(0));
    assert_eq!(t.rd(attr::START_DATE), u(Y2025.into()));
    assert_eq!(
        t.rd(attr::DAY_ENTRIES),
        arr(vec![st(vec![(0, u(0x19)), (1, u(0))])])
    );
    assert_eq!(
        t.rd(attr::DAY_PATTERNS),
        arr(vec![st(vec![
            (0, u(0x15)),
            (1, u(0x7F)),
            (2, ids(&[0x19]))
        ])])
    );
    assert_eq!(
        t.rd(attr::CALENDAR_PERIODS),
        arr(vec![st(vec![(0, u(Y2025.into())), (1, ids(&[0x15]))])])
    );
    assert_eq!(t.rd(attr::INDIVIDUAL_DAYS), arr(vec![]));
    assert_eq!(t.rd(attr::TARIFF_COMPONENTS), arr(vec![priced(0x29, 1485)]));
    assert_eq!(
        t.rd(attr::TARIFF_PERIODS),
        arr(vec![st(vec![
            (0, utf("All Day")),
            (1, ids(&[0x19])),
            (2, ids(&[0x29])),
        ])])
    );
    assert_eq!(t.day(attr::CURRENT_DAY), Some((day, 0, vec![0x19])));
    assert_eq!(t.day(attr::NEXT_DAY), Some((day + DAY, 0, vec![0x19])));
    assert_eq!(
        t.rd(attr::CURRENT_DAY_ENTRY),
        st(vec![(0, u(0x19)), (1, u(0))])
    );
    assert_eq!(t.epoch(attr::CURRENT_DAY_ENTRY_DATE), Some(day));
    assert_eq!(t.entry_id(attr::NEXT_DAY_ENTRY), Some(0x19));
    assert_eq!(t.epoch(attr::NEXT_DAY_ENTRY_DATE), Some(day + DAY));
    assert_eq!(
        t.rd(attr::CURRENT_TARIFF_COMPONENTS),
        arr(vec![priced(0x29, 1485)])
    );
    assert_eq!(
        t.rd(attr::NEXT_TARIFF_COMPONENTS),
        arr(vec![priced(0x29, 1485)])
    );
    // A subscriber hears the day roll over at midnight.
    t.run_to(day + DAY - 10);
    assert_eq!(t.epoch(attr::CURRENT_DAY_ENTRY_DATE), Some(day));
    let (a, c, n) = (t.a, t.c, t.n);
    t.w.subscribe_attributes(
        a,
        c,
        vec![AttributePath::new(n, ct::ID, attr::CURRENT_DAY_ENTRY_DATE)],
        3600,
    )
    .unwrap();
    t.w.take_attribute_reports(a);
    t.run_to(day + DAY);
    assert_eq!(t.epoch(attr::CURRENT_DAY_ENTRY_DATE), Some(day + DAY));
    assert_eq!(t.day(attr::CURRENT_DAY), Some((day + DAY, 0, vec![0x19])));
    assert_eq!(t.epoch(attr::NEXT_DAY_ENTRY_DATE), Some(day + 2 * DAY));
    t.w.advance(Duration::from_secs(5));
    let reports: Vec<Value> =
        t.w.take_attribute_reports(a)
            .into_iter()
            .flatten()
            .filter(|(p, _)| p.attribute == Some(attr::CURRENT_DAY_ENTRY_DATE))
            .map(|(_, v)| v)
            .collect();
    assert_eq!(reports, vec![u((day + DAY).into())]);
}

// Time of use by day of the week (9.12.8.4), in a time zone an hour
// ahead of UTC: the weekday pattern's entries take over at their local
// start times, each bringing its period's component; at local midnight
// into Saturday the weekend pattern applies.
// req: APP-9.12.5.6.3-008, APP-9.12.5.6.3-016, APP-9.12.5.6.3-070, APP-9.12.6.13-001, APP-9.12.6.12-001, APP-9.12.6.16-001, APP-9.12.6.17-001, APP-9.12.6.10-001, APP-9.12.6.11-001, APP-9.12.5.6.3-013
#[test]
fn time_of_use_by_weekday() {
    const CET: i32 = 3600;
    // Friday 3 January 2025, 15:00 local.
    let fri = midnight(2, CET);
    let mut t = setup_at(config(feature::PRICE, None), Some((fri + 15 * 3600, CET)));
    t.publish(Some(time_of_use())).unwrap();
    assert_eq!(t.day(attr::CURRENT_DAY), Some((fri, 0, vec![6, 7, 8, 9])));
    assert_eq!(
        t.day(attr::NEXT_DAY),
        Some((fri + DAY, 0, vec![0xA, 0xB, 0xC]))
    );
    assert_eq!(t.entry_id(attr::CURRENT_DAY_ENTRY), Some(6));
    assert_eq!(t.epoch(attr::CURRENT_DAY_ENTRY_DATE), Some(fri));
    assert_eq!(t.entry_id(attr::NEXT_DAY_ENTRY), Some(7));
    assert_eq!(t.epoch(attr::NEXT_DAY_ENTRY_DATE), Some(fri + 960 * 60));
    assert_eq!(
        t.component_ids(attr::CURRENT_TARIFF_COMPONENTS),
        Some(vec![0x491])
    );
    assert_eq!(
        t.component_ids(attr::NEXT_TARIFF_COMPONENTS),
        Some(vec![0x492])
    );
    // 16:00, 19:00 and 21:00 local.
    for (entry, start, next, comp) in [
        (7, 960, 1140, 0x492),
        (8, 1140, 1260, 0x493),
        (9, 1260, 1440, 0x491),
    ] {
        t.run_to(fri + start * 60);
        assert_eq!(t.entry_id(attr::CURRENT_DAY_ENTRY), Some(entry));
        assert_eq!(
            t.epoch(attr::CURRENT_DAY_ENTRY_DATE),
            Some(fri + start * 60)
        );
        assert_eq!(
            t.component_ids(attr::CURRENT_TARIFF_COMPONENTS),
            Some(vec![comp])
        );
        assert_eq!(t.epoch(attr::NEXT_DAY_ENTRY_DATE), Some(fri + next * 60));
    }
    // The weekend pattern from Saturday's local midnight.
    assert_eq!(t.entry_id(attr::NEXT_DAY_ENTRY), Some(0xA));
    t.run_to(fri + DAY);
    assert_eq!(t.entry_id(attr::CURRENT_DAY_ENTRY), Some(0xA));
    assert_eq!(
        t.day(attr::CURRENT_DAY),
        Some((fri + DAY, 0, vec![0xA, 0xB, 0xC]))
    );
    assert_eq!(
        t.component_ids(attr::CURRENT_TARIFF_COMPONENTS),
        Some(vec![0x494])
    );
    assert_eq!(t.entry_id(attr::NEXT_DAY_ENTRY), Some(0xB));
    assert_eq!(
        t.epoch(attr::NEXT_DAY_ENTRY_DATE),
        Some(fri + DAY + 1020 * 60)
    );
}

// Seasons (9.12.8.3, 9.12.8.5): each calendar period is in force from
// its StartDate until the next one's, with its own day patterns.
// req: APP-9.12.6.6-005, APP-9.12.6.6-002, APP-9.12.5.6.3-002, APP-9.12.5.6.3-004
#[test]
fn seasons() {
    let mut s = flat();
    s.day_entries = vec![
        DayEntry::new(0x324, 0),
        DayEntry::new(0x325, 0),
        DayEntry::new(0x326, 0),
    ];
    s.day_patterns = vec![
        pattern(0x832, 0x7F, &[0x324]),
        pattern(0x833, 0x7F, &[0x325]),
        pattern(0x834, 0x7F, &[0x326]),
    ];
    s.calendar_periods = vec![
        calendar(Some(Y2025), &[0x832]),
        calendar(Some(Y2025 + 120 * DAY), &[0x833]),
        calendar(Some(Y2025 + 151 * DAY), &[0x834]),
        calendar(Some(Y2025 + 273 * DAY), &[0x833]),
    ];
    s.tariff_components = vec![
        TariffComponent::priced(0x59A, 1295),
        TariffComponent::priced(0x59B, 1331),
        TariffComponent::priced(0x59C, 2126),
    ];
    s.tariff_periods = vec![
        period("Winter", &[0x324], &[0x59A]),
        period("Spring/Fall", &[0x325], &[0x59B]),
        period("Summer", &[0x326], &[0x59C]),
    ];
    // 30 April, 23:00 UTC.
    let mut t = setup_at(
        config(feature::PRICE, None),
        Some((Y2025 + 120 * DAY - 3600, 0)),
    );
    t.publish(Some(s)).unwrap();
    assert_eq!(t.entry_id(attr::CURRENT_DAY_ENTRY), Some(0x324));
    assert_eq!(t.entry_id(attr::NEXT_DAY_ENTRY), Some(0x325));
    assert_eq!(t.day(attr::NEXT_DAY).unwrap().2, vec![0x325]);
    t.run_to(Y2025 + 120 * DAY);
    assert_eq!(t.entry_id(attr::CURRENT_DAY_ENTRY), Some(0x325));
    assert_eq!(
        t.component_ids(attr::CURRENT_TARIFF_COMPONENTS),
        Some(vec![0x59B])
    );
    // The last period lasts on.
    t.publish(None).unwrap();
}

// Individual days laid over the calendar (9.12.8.6, 9.12.8.7, 9.12.8.9):
// a holiday replaces the day; an event day's entries hold only for their
// durations (the day pattern's entry resumes when one ends) and the
// pattern fills the gaps between them.
// req: APP-9.12.6.7-001, APP-9.12.5.6.3-015, APP-9.12.5.6.3-029, APP-9.12.5.6.3-030, APP-9.12.5.6.3-031, APP-9.12.6.8-001, APP-9.12.6.9-001, APP-9.1.5.2-001
#[test]
fn individual_days() {
    let mut s = flat();
    s.day_entries = vec![
        DayEntry::new(0x132, 0),
        DayEntry {
            duration: Some(180),
            ..DayEntry::new(0x133, 960)
        },
        DayEntry::new(0x95, 0),
    ];
    s.day_patterns = vec![pattern(0x13B3, 0x7F, &[0x132])];
    s.calendar_periods = vec![calendar(Some(Y2025), &[0x13B3])];
    s.individual_days = vec![
        Day {
            date: Y2025 + 44 * DAY,
            day_type: DayType::Event,
            day_entry_ids: vec![0x133],
        },
        Day {
            date: Y2025 + 109 * DAY + 600,
            day_type: DayType::Holiday,
            day_entry_ids: vec![0x95],
        },
    ];
    s.tariff_components = vec![
        TariffComponent::priced(0x9D4, 2300),
        TariffComponent {
            price: Some(Some(TariffPrice {
                price_type: PriceType::Critical,
                price: Some(4000),
                price_level: None,
            })),
            ..TariffComponent::priced(0x9D5, 0)
        },
        TariffComponent::priced(0x5A3, 1000),
    ];
    s.tariff_periods = vec![
        period("All Day", &[0x132], &[0x9D4]),
        period("CPP Events", &[0x133], &[0x9D5]),
        period("Easter", &[0x95], &[0x5A3]),
    ];
    let feb14 = Y2025 + 44 * DAY;
    let mut t = setup_at(config(feature::PRICE, None), Some((feb14 + 3600, 0)));
    t.publish(Some(s)).unwrap();
    assert_eq!(t.day(attr::CURRENT_DAY), Some((feb14, 3, vec![0x133])));
    assert_eq!(t.entry_id(attr::CURRENT_DAY_ENTRY), Some(0x132));
    assert_eq!(t.entry_id(attr::NEXT_DAY_ENTRY), Some(0x133));
    assert_eq!(t.epoch(attr::NEXT_DAY_ENTRY_DATE), Some(feb14 + 960 * 60));
    t.run_to(feb14 + 960 * 60);
    assert_eq!(
        t.rd(attr::CURRENT_DAY_ENTRY),
        st(vec![(0, u(0x133)), (1, u(960)), (2, u(180))])
    );
    let c = t.rd(attr::CURRENT_TARIFF_COMPONENTS);
    assert_eq!(
        c,
        arr(vec![st(vec![
            (0, u(0x9D5)),
            (1, st(vec![(0, u(1)), (1, Value::Signed(4000))])),
            (6, Value::Null),
        ])])
    );
    // The event ends at 19:00; the day's pattern entry is back.
    assert_eq!(t.entry_id(attr::NEXT_DAY_ENTRY), Some(0x132));
    assert_eq!(t.epoch(attr::NEXT_DAY_ENTRY_DATE), Some(feb14 + 1140 * 60));
    t.run_to(feb14 + 1140 * 60);
    assert_eq!(t.entry_id(attr::CURRENT_DAY_ENTRY), Some(0x132));
    assert_eq!(
        t.epoch(attr::CURRENT_DAY_ENTRY_DATE),
        Some(feb14 + 1140 * 60)
    );
    assert_eq!(
        t.component_ids(attr::CURRENT_TARIFF_COMPONENTS),
        Some(vec![0x9D4])
    );
    // Easter: a holiday whose Date is any moment of the day.
    let easter = Y2025 + 109 * DAY;
    t.run_to(easter - 60);
    assert_eq!(t.day(attr::NEXT_DAY), Some((easter + 600, 1, vec![0x95])));
    t.run_to(easter);
    assert_eq!(t.entry_id(attr::CURRENT_DAY_ENTRY), Some(0x95));
    assert_eq!(
        t.component_ids(attr::CURRENT_TARIFF_COMPONENTS),
        Some(vec![0x5A3])
    );
    assert_eq!(t.day(attr::NEXT_DAY), Some((easter + DAY, 0, vec![0x132])));
}

// Rotating days: day patterns with no days of the week take turns, one
// a day, counted from the calendar period's start.
// req: APP-9.12.5.6.3-005, APP-9.12.5.6.3-042
#[test]
fn rotating_days() {
    let mut s = flat();
    s.day_entries = vec![
        DayEntry::new(1, 0),
        DayEntry::new(2, 0),
        DayEntry::new(3, 0),
    ];
    s.day_patterns = vec![
        pattern(10, 0, &[1]),
        pattern(11, 0, &[2]),
        pattern(12, 0, &[3]),
    ];
    s.calendar_periods = vec![calendar(Some(Y2025 + 10 * DAY), &[10, 11, 12])];
    s.tariff_periods = vec![period("All", &[1, 2, 3], &[0x29])];
    let mut t = setup_at(config(feature::PRICE, None), Some((Y2025 + 10 * DAY, 0)));
    t.publish(Some(s)).unwrap();
    for d in 10..17 {
        t.run_to(Y2025 + d * DAY + 7);
        let want = u64::from((d - 10) % 3 + 1);
        assert_eq!(t.entry_id(attr::CURRENT_DAY_ENTRY), Some(want), "day {d}");
    }
}

// A tariff that starts later is not yet active: what applies now and
// next stays null until its StartDate, and the node takes it up then by
// itself. Before the first calendar period starts nothing applies. A
// null StartDate goes with a first period starting at once.
// req: APP-9.12.6.3-001, APP-9.12.6.3-002, APP-9.12.6.6-003, APP-9.12.6.8-002, APP-9.12.6.10-002, APP-9.12.6.12-002, APP-9.12.6.16-002, APP-9.12.5.6.3-003
#[test]
fn start_date() {
    let feb = Y2025 + 31 * DAY;
    let mut s = flat();
    s.start_date = Some(feb);
    s.calendar_periods = vec![calendar(Some(feb), &[0x15])];
    let mut t = setup_at(config(feature::PRICE, None), Some((feb - 1800, 0)));
    t.publish(Some(s)).unwrap();
    assert_eq!(t.rd(attr::START_DATE), u(feb.into()));
    for a in DERIVED_NULL {
        assert_eq!(t.rd(a), Value::Null, "{a:#x}");
    }
    assert_eq!(t.rd(attr::CURRENT_TARIFF_COMPONENTS), arr(vec![]));
    t.run_to(feb);
    assert_eq!(t.entry_id(attr::CURRENT_DAY_ENTRY), Some(0x19));
    assert_eq!(t.epoch(attr::CURRENT_DAY_ENTRY_DATE), Some(feb));
    // StartDate 0: at once.
    let mut s = flat();
    s.start_date = Some(0);
    s.calendar_periods = vec![calendar(Some(Y2025), &[0x15])];
    t.publish(Some(s)).unwrap();
    assert_eq!(t.rd(attr::START_DATE), u(0));
    assert_eq!(t.entry_id(attr::CURRENT_DAY_ENTRY), Some(0x19));
    // Null with a first period of null: at once too.
    let mut s = flat();
    s.start_date = None;
    s.calendar_periods = vec![calendar(None, &[0x15])];
    t.publish(Some(s)).unwrap();
    assert_eq!(t.rd(attr::START_DATE), Value::Null);
    assert_eq!(
        t.rd(attr::CALENDAR_PERIODS),
        arr(vec![st(vec![(0, Value::Null), (1, ids(&[0x15]))])])
    );
    assert_eq!(t.entry_id(attr::CURRENT_DAY_ENTRY), Some(0x19));
    // A first period that starts later: nothing applies until then.
    let mut s = flat();
    s.calendar_periods = vec![calendar(Some(t.utc() + 7200), &[0x15])];
    t.publish(Some(s)).unwrap();
    assert_eq!(t.rd(attr::CURRENT_DAY_ENTRY), Value::Null);
    assert_eq!(t.rd(attr::CURRENT_TARIFF_COMPONENTS), arr(vec![]));
    let at = t.utc() + 7200;
    t.run_to(at);
    assert_eq!(t.entry_id(attr::CURRENT_DAY_ENTRY), Some(0x19));
    assert_eq!(t.epoch(attr::CURRENT_DAY_ENTRY_DATE), Some(at));
}

// Without the platform's time nothing can be said of now: the derived
// attributes are null until the clock is set, and again when it is lost.
// req: APP-9.12.6.10-002, APP-9.12.6.11-002, APP-9.12.6.13-002
#[test]
fn clock() {
    let mut t = setup_at(config(feature::PRICE, Some(flat())), None);
    for a in DERIVED_NULL {
        assert_eq!(t.rd(a), Value::Null, "{a:#x}");
    }
    assert_eq!(t.rd(attr::TARIFF_UNIT), u(0));
    let day = midnight(5, 0);
    t.set_clock(day + 100, 0);
    t.w.pump();
    assert_eq!(t.entry_id(attr::CURRENT_DAY_ENTRY), Some(0x19));
    assert_eq!(t.epoch(attr::NEXT_DAY_ENTRY_DATE), Some(day + DAY));
    let now = t.w.now;
    t.w.node.set_wall_clock(None, now).unwrap();
    for a in DERIVED_NULL {
        assert_eq!(t.rd(a), Value::Null, "{a:#x}");
    }
}

fn rndm_tariff(kind: Randomization, offset: i16) -> Tariff {
    let mut s = time_of_use();
    s.day_entries[1] = DayEntry {
        randomization_offset: Some(offset),
        randomization_type: Some(kind),
        ..DayEntry::new(0x7, 960)
    };
    s
}

// Randomization: a Fixed offset moves the entry's start by itself, None
// not at all; a random one by a draw within its bounds, the same draw
// that the prediction of NextDayEntryDate showed. An entry without its
// own type and offset takes the defaults.
// req: APP-9.12.5.6.3-018, APP-9.12.5.6.3-019, APP-9.12.5.6.3-022, APP-9.12.5.6.3-023, APP-9.12.5.6.3-024, APP-9.12.5.6.3-025, APP-9.12.5.6.3-026, APP-9.12.5.6.3-027, APP-9.12.5.6.3-028, APP-9.12.6.18-001, APP-9.12.6.19-001
#[test]
fn randomization() {
    let fri = midnight(2, 0);
    let f = feature::PRICE | feature::RNDM;
    let mut t = setup_at(config(f, None), Some((fri + 15 * 3600, 0)));
    t.publish(Some(rndm_tariff(Randomization::Fixed, -300)))
        .unwrap();
    let Value::Array(l) = t.rd(attr::DAY_ENTRIES) else {
        panic!()
    };
    assert_eq!(
        l[1].value,
        st(vec![
            (0, u(7)),
            (1, u(960)),
            (3, Value::Signed(-300)),
            (4, u(1))
        ])
    );
    assert_eq!(
        t.epoch(attr::NEXT_DAY_ENTRY_DATE),
        Some(fri + 960 * 60 - 300)
    );
    t.run_to(fri + 960 * 60 - 301);
    assert_eq!(t.entry_id(attr::CURRENT_DAY_ENTRY), Some(6));
    t.run_to(fri + 960 * 60 - 300);
    assert_eq!(t.entry_id(attr::CURRENT_DAY_ENTRY), Some(7));
    assert_eq!(
        t.epoch(attr::CURRENT_DAY_ENTRY_DATE),
        Some(fri + 960 * 60 - 300)
    );
    // Monday to Wednesday, one kind each, published at 01:00.
    let mon = fri + 3 * DAY;
    for (i, (kind, offset, lo, hi)) in [
        (Randomization::None, 600i16, 0i64, 0i64),
        (Randomization::Random, 600, -600, 600),
        (Randomization::RandomPositive, 600, 0, 600),
        (Randomization::RandomNegative, -600, -600, -1),
    ]
    .into_iter()
    .enumerate()
    {
        let day = mon + i as u32 * DAY;
        t.run_to(day + 3600);
        t.publish(Some(rndm_tariff(kind, offset))).unwrap();
        let at = i64::from(t.epoch(attr::NEXT_DAY_ENTRY_DATE).unwrap());
        let base = i64::from(day + 960 * 60);
        assert!(
            (base + lo..=base + hi).contains(&at),
            "{kind:?}: {}",
            at - base
        );
        t.run_to(at as u32 - 1);
        assert_eq!(t.entry_id(attr::CURRENT_DAY_ENTRY), Some(6), "{kind:?}");
        t.run_to(at as u32);
        assert_eq!(t.entry_id(attr::CURRENT_DAY_ENTRY), Some(7), "{kind:?}");
        assert_eq!(t.epoch(attr::CURRENT_DAY_ENTRY_DATE), Some(at as u32));
    }
    // The defaults, on Friday: an entry without its own takes them.
    let fri2 = fri + 7 * DAY;
    t.run_to(fri2 + 3600);
    let mut s = time_of_use();
    s.default_randomization_offset = Some(120);
    s.default_randomization_type = Some(Randomization::Fixed);
    t.publish(Some(s)).unwrap();
    assert_eq!(t.rd(attr::DEFAULT_RANDOMIZATION_OFFSET), Value::Signed(120));
    assert_eq!(t.rd(attr::DEFAULT_RANDOMIZATION_TYPE), u(1));
    assert_eq!(
        t.epoch(attr::NEXT_DAY_ENTRY_DATE),
        Some(fri2 + 960 * 60 + 120)
    );
}

// GetDayEntry and GetTariffComponent answer for what the tariff holds,
// and for what an earlier tariff held that a newer one dropped; for an
// identifier never published, NOT_FOUND.
// req: APP-9.12.7.1.1-001, APP-9.12.7.1.2-001, APP-9.12.7.1.2-002, APP-9.12.7.1.2-003, APP-9.12.7.1.2-004, APP-9.12.7.1.2-005, APP-9.12.7.1.2-006, APP-9.12.7.1.2-007, APP-9.12.7.1.2-008
#[test]
fn commands() {
    let mut t = setup_at(config(feature::PRICE, Some(flat())), Some((Y2025, 0)));
    assert_eq!(
        t.invoke(cmd::GET_DAY_ENTRY, 0x19),
        Ok((
            cmd::GET_DAY_ENTRY_RESPONSE,
            st(vec![(0, st(vec![(0, u(0x19)), (1, u(0))]))])
        ))
    );
    assert_eq!(
        t.invoke(cmd::GET_TARIFF_COMPONENT, 0x29),
        Ok((
            cmd::GET_TARIFF_COMPONENT_RESPONSE,
            st(vec![
                (0, utf("All Day")),
                (1, ids(&[0x19])),
                (2, priced(0x29, 1485)),
            ])
        ))
    );
    for (c, id) in [
        (cmd::GET_DAY_ENTRY, 0x29),
        (cmd::GET_TARIFF_COMPONENT, 0x19),
    ] {
        assert_eq!(t.invoke(c, id).unwrap_err().status, Status::NOT_FOUND);
    }
    // A newer tariff without them: still answered.
    let mut s = flat();
    s.day_entries = vec![DayEntry::new(0x20, 0)];
    s.day_patterns = vec![pattern(0x16, 0x7F, &[0x20])];
    s.calendar_periods = vec![calendar(Some(Y2025), &[0x16])];
    s.tariff_components = vec![TariffComponent::priced(0x30, 1600)];
    s.tariff_periods = vec![period("Day", &[0x20], &[0x30])];
    t.publish(Some(s)).unwrap();
    assert_eq!(t.entry_id(attr::CURRENT_DAY_ENTRY), Some(0x20));
    assert_eq!(
        t.invoke(cmd::GET_DAY_ENTRY, 0x19).unwrap().1,
        st(vec![(0, st(vec![(0, u(0x19)), (1, u(0))]))])
    );
    assert_eq!(
        t.invoke(cmd::GET_TARIFF_COMPONENT, 0x29).unwrap().1,
        st(vec![
            (0, utf("All Day")),
            (1, ids(&[0x19])),
            (2, priced(0x29, 1485)),
        ])
    );
    // No tariff at all: what it held is still answered.
    t.publish(None).unwrap();
    assert_eq!(t.rd(attr::TARIFF_INFO), Value::Null);
    assert_eq!(t.rd(attr::CURRENT_TARIFF_COMPONENTS), arr(vec![]));
    assert_eq!(t.invoke(cmd::GET_DAY_ENTRY, 0x20).unwrap().0, 1);
    assert_eq!(
        t.invoke(cmd::GET_TARIFF_COMPONENT, 0x30).unwrap().1,
        st(vec![
            (0, utf("Day")),
            (1, ids(&[0x20])),
            (2, priced(0x30, 1600))
        ])
    );
    assert_eq!(
        t.invoke(cmd::GET_DAY_ENTRY, 0x21).unwrap_err().status,
        Status::NOT_FOUND
    );
}

/// Every feature: components with each kind of field.
const ALL: u32 = 0x3F;

fn components() -> Vec<TariffComponent> {
    vec![
        TariffComponent {
            label: Some(Some("Peak".into())),
            predicted: Some(false),
            price: Some(Some(TariffPrice {
                price_type: PriceType::IncentiveSignal,
                price: None,
                price_level: Some(-3),
            })),
            ..TariffComponent::priced(1, 0)
        },
        TariffComponent {
            price: None,
            friendly_credit: Some(true),
            ..TariffComponent::priced(2, 0)
        },
        TariffComponent {
            price: None,
            auxiliary_load: Some(vec![
                AuxiliaryLoadSwitch {
                    number: 8,
                    required_state: AuxiliaryLoadSetting::On,
                },
                AuxiliaryLoadSwitch {
                    number: 1,
                    required_state: AuxiliaryLoadSetting::None,
                },
            ]),
            ..TariffComponent::priced(3, 0)
        },
        TariffComponent {
            price: None,
            peak_period: Some(PeakPeriod {
                severity: PeakPeriodSeverity::High,
                peak_period: 2,
            }),
            ..TariffComponent::priced(4, 0)
        },
        TariffComponent {
            price: None,
            power_threshold: Some(PowerThreshold {
                power_threshold: None,
                apparent_power_threshold: Some(9_000_000),
                source: Some(PowerThresholdSource::Regulator),
            }),
            threshold: Some(100),
            label: Some(None),
            ..TariffComponent::priced(5, 0)
        },
        TariffComponent {
            price: Some(None),
            predicted: Some(true),
            ..TariffComponent::priced(6, 0)
        },
        TariffComponent {
            price: Some(None),
            predicted: Some(false),
            ..TariffComponent::priced(7, 0)
        },
        TariffComponent {
            price: Some(Some(TariffPrice {
                price_type: PriceType::Virtual,
                price: Some(-500),
                price_level: Some(1),
            })),
            power_threshold: Some(PowerThreshold {
                power_threshold: Some(7_000_000),
                apparent_power_threshold: None,
                source: None,
            }),
            ..TariffComponent::priced(8, 0)
        },
        TariffComponent {
            price: Some(Some(TariffPrice {
                price_type: PriceType::Incentive,
                price: Some(20),
                price_level: None,
            })),
            ..TariffComponent::priced(9, 0)
        },
    ]
}

// Each kind of tariff component field, with every feature: prices or
// price levels of each type, friendly credit, auxiliary switches, peak
// periods, power thresholds, usage thresholds under a block mode, labels
// and predictions; and the tariff's other information.
// req: APP-9.12.5.2-001, APP-9.12.5.2-002, APP-9.12.5.6.2-001, APP-9.12.5.6.3-001, APP-9.12.5.6.3-047, APP-9.12.5.6.3-048, APP-9.12.5.6.3-053, APP-9.12.5.6.3-055, APP-9.12.5.6.3-056, APP-9.12.5.6.3-060, APP-9.12.5.6.3-061, APP-9.12.5.6.3-062, APP-9.12.5.6.3-063, APP-9.12.5.6.3-064, APP-9.12.5.6.3-065, APP-9.12.5.6.3-066, APP-9.12.5.6.3-068, APP-9.1.5.3-001, APP-9.1.5.4-001, APP-9.1.5.5-001, APP-9.1.6.1-001, APP-9.1.6.2-001, APP-9.1.6.3-001, APP-9.1.6.3-002
#[test]
fn components_of_every_kind() {
    let mut s = flat();
    s.info = TariffInformation {
        label: None,
        provider_name: Some("Grid Co".into()),
        currency: None,
        block_mode: Some(BlockMode::Individual),
    };
    s.unit = TariffUnit::KVAh;
    s.tariff_components = components();
    s.tariff_periods = vec![TariffPeriod {
        label: None,
        day_entry_ids: vec![0x19],
        tariff_component_ids: vec![1, 2, 3, 4, 5, 6, 7, 8, 9],
    }];
    let mut t = setup_at(config(ALL, Some(s)), Some((Y2025 + 3600, 0)));
    assert_eq!(t.rd(FEATURE_MAP), u(ALL.into()));
    assert_eq!(
        t.rd(attr::TARIFF_INFO),
        st(vec![
            (0, Value::Null),
            (1, utf("Grid Co")),
            (2, Value::Null),
            (3, u(2)),
        ])
    );
    assert_eq!(t.rd(attr::TARIFF_UNIT), u(1));
    let want = arr(vec![
        st(vec![
            (0, u(1)),
            (1, st(vec![(0, u(4)), (2, Value::Signed(-3))])),
            (6, Value::Null),
            (7, utf("Peak")),
            (8, Value::Bool(false)),
        ]),
        st(vec![(0, u(2)), (2, Value::Bool(true)), (6, Value::Null)]),
        st(vec![
            (0, u(3)),
            (
                3,
                st(vec![(
                    0,
                    arr(vec![
                        st(vec![(0, u(8)), (1, u(1))]),
                        st(vec![(0, u(1)), (1, u(2))]),
                    ]),
                )]),
            ),
            (6, Value::Null),
        ]),
        st(vec![
            (0, u(4)),
            (4, st(vec![(0, u(3)), (1, u(2))])),
            (6, Value::Null),
        ]),
        st(vec![
            (0, u(5)),
            (5, st(vec![(1, Value::Signed(9_000_000)), (2, u(1))])),
            (6, Value::Signed(100)),
            (7, Value::Null),
        ]),
        st(vec![
            (0, u(6)),
            (1, Value::Null),
            (6, Value::Null),
            (8, Value::Bool(true)),
        ]),
        st(vec![
            (0, u(7)),
            (1, Value::Null),
            (6, Value::Null),
            (8, Value::Bool(false)),
        ]),
        st(vec![
            (0, u(8)),
            (
                1,
                st(vec![
                    (0, u(2)),
                    (1, Value::Signed(-500)),
                    (2, Value::Signed(1)),
                ]),
            ),
            (5, st(vec![(0, Value::Signed(7_000_000)), (2, Value::Null)])),
            (6, Value::Null),
        ]),
        st(vec![
            (0, u(9)),
            (1, st(vec![(0, u(3)), (1, Value::Signed(20))])),
            (6, Value::Null),
        ]),
    ]);
    assert_eq!(t.rd(attr::TARIFF_COMPONENTS), want);
    assert_eq!(t.rd(attr::CURRENT_TARIFF_COMPONENTS), want);
    assert_eq!(
        t.rd(attr::TARIFF_PERIODS),
        arr(vec![st(vec![
            (0, Value::Null),
            (1, ids(&[0x19])),
            (2, ids(&[1, 2, 3, 4, 5, 6, 7, 8, 9])),
        ])])
    );
}

/// Publishes `bad`, which is to be refused, and checks the tariff before
/// it stays.
fn refused(t: &mut T, bad: Tariff, why: &str) {
    let before = t.rd(attr::DAY_ENTRIES);
    assert!(
        matches!(t.publish(Some(bad)), Err(ExposeError::InvalidValue)),
        "{why}"
    );
    assert_eq!(t.rd(attr::DAY_ENTRIES), before, "{why}");
}

// The rules of a tariff's structures the node holds a published tariff
// to, each broken in turn: the tariff is refused and the one before
// stays.
// req: APP-9.12.5.6.1-002, APP-9.12.5.6.3-006, APP-9.12.5.6.3-007, APP-9.12.5.6.3-008, APP-9.12.5.6.3-020, APP-9.12.5.6.3-021, APP-9.12.5.6.3-032, APP-9.12.5.6.3-033, APP-9.12.5.6.3-034, APP-9.12.5.6.3-035, APP-9.12.5.6.3-036, APP-9.12.5.6.3-037, APP-9.12.5.6.3-044, APP-9.12.5.6.3-045, APP-9.12.5.6.3-046, APP-9.12.5.6.3-071, APP-9.12.6.6-002, APP-9.12.6.6-003, APP-9.12.6.6-004, APP-9.12.6.7-002, APP-9.12.6.7-003
#[test]
fn rules() {
    // Each case on a node of its own, so that only the rule broken
    // counts, not an identifier used before.
    let fresh = || {
        setup_at(
            config(feature::PRICE | feature::RNDM, None),
            Some((Y2025, 0)),
        )
    };
    fresh().publish(Some(time_of_use())).unwrap();
    let mut cases: Vec<(&str, Tariff)> = Vec::new();
    let mut add = |why, f: &dyn Fn(&mut Tariff)| {
        let mut s = time_of_use();
        f(&mut s);
        cases.push((why, s));
    };
    add("start time past 1499", &|s| {
        s.day_entries[1].start_time = 1500
    });
    add("duration past the day", &|s| {
        s.day_entries.push(DayEntry {
            duration: Some(481),
            ..DayEntry::new(0x50, 1020)
        });
        s.tariff_periods[0].day_entry_ids.push(0x50);
        s.individual_days = vec![Day {
            date: Y2025 + DAY,
            day_type: DayType::Event,
            day_entry_ids: vec![0x50],
        }];
    });
    add("two entries alike", &|s| s.day_entries[1].id = 0x6);
    add("pattern not from midnight", &|s| {
        s.day_patterns[0].day_entry_ids = vec![0x7, 0x8]
    });
    add("pattern entry with a duration", &|s| {
        s.day_entries[1].duration = Some(10)
    });
    add("pattern out of order", &|s| {
        s.day_patterns[0].day_entry_ids = vec![0x6, 0x8, 0x7]
    });
    add("pattern start times alike", &|s| {
        s.day_patterns[0].day_entry_ids = vec![0x6, 0xA]
    });
    add("unknown entry", &|s| {
        s.day_patterns[0].day_entry_ids.push(0x99)
    });
    add("weekday and rotating mixed", &|s| {
        s.day_patterns[1].days_of_week = 0
    });
    add("a day in two patterns", &|s| {
        s.day_patterns[1].days_of_week = 0x43
    });
    add("a day in none", &|s| s.day_patterns[1].days_of_week = 0x40);
    add("periods out of order", &|s| {
        s.calendar_periods = vec![
            calendar(Some(Y2025 + DAY), &[0x73, 0x74]),
            calendar(Some(Y2025 + DAY), &[0x73, 0x74]),
        ]
    });
    add("a later period with no start", &|s| {
        s.calendar_periods.push(calendar(None, &[0x73, 0x74]))
    });
    add("first period null but StartDate not", &|s| {
        s.calendar_periods[0].start_date = None
    });
    add("StartDate null but first period not", &|s| {
        s.start_date = None
    });
    add("no calendar periods", &|s| s.calendar_periods.clear());
    add("five calendar periods", &|s| {
        s.calendar_periods = (0..5)
            .map(|i| calendar(Some(Y2025 + i * DAY), &[0x73, 0x74]))
            .collect()
    });
    add("period before the tariff starts", &|s| {
        s.start_date = Some(Y2025 + DAY)
    });
    let holiday = |date: u32, entries: &[u32]| Day {
        date,
        day_type: DayType::Holiday,
        day_entry_ids: entries.to_vec(),
    };
    add("days out of order", &|s| {
        s.individual_days = vec![
            holiday(Y2025 + 2 * DAY, &[0xA]),
            holiday(Y2025 + DAY, &[0xA]),
        ]
    });
    add("a day twice", &|s| {
        s.individual_days = vec![holiday(Y2025 + DAY, &[0xA]), holiday(Y2025 + DAY, &[0xA])]
    });
    add("holiday not from midnight", &|s| {
        s.day_entries.push(DayEntry::new(0x50, 60));
        s.tariff_periods[0].day_entry_ids.push(0x50);
        s.individual_days = vec![holiday(Y2025 + DAY, &[0x50])]
    });
    add("holiday entry with a duration", &|s| {
        s.day_entries.push(DayEntry {
            duration: Some(60),
            ..DayEntry::new(0x50, 0)
        });
        s.tariff_periods[0].day_entry_ids.push(0x50);
        s.individual_days = vec![holiday(Y2025 + DAY, &[0x50])]
    });
    add("event entries overlapping", &|s| {
        s.day_entries.push(DayEntry {
            duration: Some(201),
            ..DayEntry::new(0x50, 1000)
        });
        s.day_entries.push(DayEntry::new(0x51, 1200));
        s.tariff_periods[0].day_entry_ids.extend([0x50, 0x51]);
        s.individual_days = vec![Day {
            date: Y2025 + DAY,
            day_type: DayType::Event,
            day_entry_ids: vec![0x50, 0x51],
        }]
    });
    add("randomized start before the one before", &|s| {
        s.day_entries.push(DayEntry::new(0x50, 0));
        s.day_entries.push(DayEntry::new(0x51, 1020));
        s.day_entries.push(DayEntry {
            randomization_type: Some(Randomization::Fixed),
            randomization_offset: Some(-10_800),
            ..DayEntry::new(0x52, 1200)
        });
        s.tariff_periods[0].day_entry_ids.extend([0x50, 0x51, 0x52]);
        s.individual_days = vec![holiday(Y2025 + DAY, &[0x50, 0x51, 0x52])]
    });
    add("RandomNegative above zero", &|s| {
        s.day_entries[1].randomization_type = Some(Randomization::RandomNegative);
        s.day_entries[1].randomization_offset = Some(60);
    });
    add("Random below zero", &|s| {
        s.day_entries[1].randomization_type = Some(Randomization::Random);
        s.day_entries[1].randomization_offset = Some(-60);
    });
    add("a day entry in two periods", &|s| {
        s.tariff_periods[1].day_entry_ids.push(0x6)
    });
    add("unknown component", &|s| {
        s.tariff_periods[1].tariff_component_ids.push(0x999)
    });
    add("no components", &|s| s.tariff_components.clear());
    add("NoBlock with a threshold", &|s| {
        s.tariff_components[0].threshold = Some(100)
    });
    add("component with nothing", &|s| {
        s.tariff_components[0].price = None
    });
    add("component field without its feature", &|s| {
        s.tariff_components[0].friendly_credit = Some(true)
    });
    add("price with neither price nor level", &|s| {
        s.tariff_components[0].price = Some(Some(TariffPrice {
            price_type: PriceType::Standard,
            price: None,
            price_level: None,
        }))
    });
    add("label too long", &|s| s.info.label = Some("x".repeat(129)));
    // The edge cases that keep the rules pass.
    add("an event entry up to the next", &|s| {
        s.day_entries.push(DayEntry {
            duration: Some(200),
            ..DayEntry::new(0x50, 1000)
        });
        s.day_entries.push(DayEntry::new(0x51, 1200));
        s.tariff_periods[0].day_entry_ids.extend([0x50, 0x51]);
        s.individual_days = vec![Day {
            date: Y2025 + DAY,
            day_type: DayType::Event,
            day_entry_ids: vec![0x50, 0x51],
        }]
    });
    let (refuse, pass) = cases.split_at(cases.len() - 1);
    for (why, s) in refuse {
        refused(&mut fresh(), s.clone(), why);
    }
    fresh().publish(Some(pass[0].1.clone())).unwrap();
    // Without RNDM, no randomization at all.
    let mut p = setup_at(config(feature::PRICE, Some(flat())), Some((Y2025, 0)));
    let mut s = flat();
    s.day_entries[0].randomization_offset = Some(0);
    refused(&mut p, s, "randomization without RNDM");
    let mut s = flat();
    s.default_randomization_type = Some(Randomization::None);
    refused(&mut p, s, "default randomization without RNDM");
    // Without PRICE no currency.
    let mut q = setup_at(config(feature::FCRED, None), Some((Y2025, 0)));
    let mut s = flat();
    s.tariff_components[0] = TariffComponent {
        price: None,
        friendly_credit: Some(false),
        ..TariffComponent::priced(0x29, 0)
    };
    s.info.currency = None;
    q.publish(Some(s.clone())).unwrap();
    s.info.currency = Some(usd());
    refused(&mut q, s, "currency without PRICE");
    // A tariff given at start that breaks a rule leaves the device
    // unbuilt.
    let w = World::new(CommissioningFlow::Standard);
    let mut s = flat();
    s.calendar_periods.clear();
    let d = Device::new().with_commodity_tariff(config(feature::PRICE, Some(s)));
    assert!(w.node.device(d).is_err());
}

// An identifier once used stands for the same day entry, day pattern or
// tariff component in every later tariff: one that reuses it for
// something else is refused. A prediction may change its price.
// req: APP-9.12.5.6.3-009, APP-9.12.5.6.3-010, APP-9.12.5.6.3-011, APP-9.12.5.6.3-012, APP-9.12.5.6.3-039, APP-9.12.5.6.3-040, APP-9.12.5.6.3-057, APP-9.12.5.6.3-058
#[test]
fn identifiers_are_never_reused() {
    let mut t = setup_at(config(feature::PRICE, Some(flat())), Some((Y2025, 0)));
    // The same entry at another time.
    let mut s = flat();
    s.day_entries[0].start_time = 0;
    s.day_entries.push(DayEntry::new(0x1A, 60));
    s.day_patterns[0].day_entry_ids.push(0x1A);
    s.day_patterns[0].id = 0x16;
    s.calendar_periods[0].day_pattern_ids = vec![0x16];
    s.tariff_periods[0].day_entry_ids.push(0x1A);
    // Pattern 0x16 is new, but component 0x29's day entries changed.
    refused(&mut t, s.clone(), "component over other entries");
    s.tariff_components[0].id = 0x2A;
    s.tariff_periods[0].tariff_component_ids = vec![0x2A];
    t.publish(Some(s.clone())).unwrap();
    // Entry 0x1A moved.
    let mut m = s.clone();
    m.day_entries[1].start_time = 61;
    refused(&mut t, m, "entry at another start");
    // Pattern 0x15 with other entries.
    let mut m = s.clone();
    m.day_patterns[0].id = 0x15;
    m.calendar_periods[0].day_pattern_ids = vec![0x15];
    refused(&mut t, m, "pattern with other entries");
    // Entry 0x19 on a day of its own: another combination.
    let mut m = s.clone();
    m.individual_days = vec![Day {
        date: Y2025 + DAY,
        day_type: DayType::Holiday,
        day_entry_ids: vec![0x19],
    }];
    refused(&mut t, m, "entry on an individual day");
    // Component 0x2A at another price.
    let mut m = s.clone();
    m.tariff_components[0] = TariffComponent::priced(0x2A, 1);
    refused(&mut t, m, "component at another price");
    // A predicted component can change.
    let mut m = s.clone();
    m.tariff_components.push(TariffComponent {
        predicted: Some(true),
        ..TariffComponent::priced(0x40, 10)
    });
    m.tariff_periods[0].tariff_component_ids.push(0x40);
    t.publish(Some(m.clone())).unwrap();
    m.tariff_components[1] = TariffComponent {
        predicted: Some(true),
        ..TariffComponent::priced(0x40, 11)
    };
    t.publish(Some(m)).unwrap();
}

fn tariff_device() -> Device {
    Device::new().with_commodity_tariff(config(feature::PRICE, Some(flat())))
}

fn expose(w: &mut World, e: Endpoint) -> Result<u16, ExposeError> {
    let now = w.now;
    let r = w.node.expose(b"tariff", e, now);
    if r.is_ok() {
        w.node.withdraw(b"tariff", now).unwrap();
    }
    r
}

// The Electrical Energy Tariff device type: a Commodity Tariff (or a
// Commodity Price) server, the Descriptor's TagList, the ElectricalEnergy
// tag, and the Current tag on the active tariff.
// req: DEV-14.7.4-001, DEV-14.7.4-T001, DEV-14.7.4-T003, DEV-14.7.5-T001
#[test]
fn device_type() {
    let mut w = World::new(CommissioningFlow::Standard);
    for active in [false, true] {
        let (_, clusters) = w.node.device(tariff_device()).unwrap();
        let mut e = tariff_endpoint(active);
        e.clusters.extend(clusters);
        assert!(expose(&mut w, e).is_ok(), "active {active}");
    }
    // Without a tariff or price cluster.
    let e = tariff_endpoint(false);
    let r = expose(&mut w, e);
    let Err(ExposeError::DeviceType(v)) = r else {
        panic!("{r:?}")
    };
    assert_eq!(
        v,
        vec![Violation::ClusterChoice {
            device_type: TARIFF_DT,
            set: 'a',
        }]
    );
    // Without any tag, the Descriptor has no TagList feature.
    let (_, clusters) = w.node.device(tariff_device()).unwrap();
    let mut e = tariff_endpoint(false);
    e.clusters.extend(clusters);
    e.tags.clear();
    let r = expose(&mut w, e);
    let Err(ExposeError::DeviceType(v)) = r else {
        panic!("{r:?}")
    };
    assert!(
        v.contains(&Violation::Element {
            device_type: TARIFF_DT,
            cluster: 0x001D,
            name: "TagList",
        }),
        "{v:?}"
    );
    // Without the tags.
    for (active, keep, missing) in [(false, 0, 0x0D), (true, 1, 0x0B)] {
        let (_, clusters) = w.node.device(tariff_device()).unwrap();
        let mut e = tariff_endpoint(active);
        e.clusters.extend(clusters);
        e.tags.retain(|t| (t.namespace == 0x0D) == (keep == 1));
        let r = expose(&mut w, e);
        let Err(ExposeError::DeviceType(v)) = r else {
            panic!("{r:?}")
        };
        assert!(
            v.contains(&Violation::Tag {
                device_type: TARIFF_DT,
                namespace: missing,
                tag: 0,
            }),
            "{v:?}"
        );
    }
}

// A newer tariff that keeps an entry's randomization keeps the start
// already drawn for it today, so the prediction in NextDayEntryDate holds
// and an entry already in force does not fall back to the one before. A
// rotation of day patterns that starts at once carries on through a
// newer tariff with the same calendar.
// req: APP-9.12.5.6.3-026, APP-9.12.6.13-001, APP-9.12.6.10-001, APP-9.12.5.6.3-042
#[test]
fn republishing_keeps_draws_and_rotation() {
    let fri = midnight(2, 0);
    let f = feature::PRICE | feature::RNDM;
    let mut t = setup_at(config(f, None), Some((fri + 15 * 3600, 0)));
    let s = rndm_tariff(Randomization::Random, 1800);
    t.publish(Some(s.clone())).unwrap();
    let at = t.epoch(attr::NEXT_DAY_ENTRY_DATE).unwrap();
    for _ in 0..8 {
        t.publish(Some(s.clone())).unwrap();
        assert_eq!(t.epoch(attr::NEXT_DAY_ENTRY_DATE), Some(at));
    }
    t.run_to(at);
    assert_eq!(t.entry_id(attr::CURRENT_DAY_ENTRY), Some(7));
    for _ in 0..8 {
        t.publish(Some(s.clone())).unwrap();
        assert_eq!(t.entry_id(attr::CURRENT_DAY_ENTRY), Some(7));
        assert_eq!(t.epoch(attr::CURRENT_DAY_ENTRY_DATE), Some(at));
    }

    // Rotating days from a calendar period that starts at once.
    let mut r = flat();
    r.start_date = None;
    r.day_entries = vec![
        DayEntry::new(1, 0),
        DayEntry::new(2, 0),
        DayEntry::new(3, 0),
    ];
    r.day_patterns = vec![
        pattern(10, 0, &[1]),
        pattern(11, 0, &[2]),
        pattern(12, 0, &[3]),
    ];
    r.calendar_periods = vec![calendar(None, &[10, 11, 12])];
    r.tariff_periods = vec![period("All", &[1, 2, 3], &[0x29])];
    let mut t = setup_at(config(feature::PRICE, None), Some((Y2025 + 7, 0)));
    t.publish(Some(r.clone())).unwrap();
    assert_eq!(t.entry_id(attr::CURRENT_DAY_ENTRY), Some(1));
    for d in 1..5u32 {
        t.run_to(Y2025 + d * DAY + 7);
        let want = u64::from(d % 3 + 1);
        assert_eq!(t.entry_id(attr::CURRENT_DAY_ENTRY), Some(want), "day {d}");
        // The same calendar again, with a new price: no restart.
        let mut again = r.clone();
        again.tariff_components = vec![TariffComponent::priced(0x100 + d, 1485)];
        again.tariff_periods = vec![period("All", &[1, 2, 3], &[0x100 + d])];
        t.publish(Some(again)).unwrap();
        assert_eq!(t.entry_id(attr::CURRENT_DAY_ENTRY), Some(want), "day {d}");
    }
}

// The power threshold is not part of what a TariffComponentID stands for:
// a newer tariff may give the same component another one.
// req: APP-9.12.5.6.3-057, APP-9.12.5.6.3-058
#[test]
fn component_identity_leaves_out_the_power_threshold() {
    let f = feature::PRICE | feature::PWRTHLD;
    let with = |mw: i64| {
        let mut s = flat();
        s.tariff_components = vec![TariffComponent {
            power_threshold: Some(PowerThreshold {
                power_threshold: Some(mw),
                apparent_power_threshold: None,
                source: Some(PowerThresholdSource::Contract),
            }),
            ..TariffComponent::priced(0x29, 1485)
        }];
        s
    };
    let mut t = setup_at(config(f, Some(with(6_000_000))), Some((Y2025, 0)));
    t.publish(Some(with(9_000_000))).unwrap();
    let c = t.rd(attr::CURRENT_TARIFF_COMPONENTS);
    let Value::Array(l) = c else { panic!() };
    assert_eq!(
        field(&l[0].value, 5).cloned(),
        Some(st(vec![(0, Value::Signed(9_000_000)), (2, u(0))]))
    );
    // Its price still counts.
    let mut s = with(9_000_000);
    s.tariff_components[0].price = Some(Some(TariffPrice {
        price_type: PriceType::Standard,
        price: Some(1),
        price_level: None,
    }));
    refused(&mut t, s, "component at another price");
}
