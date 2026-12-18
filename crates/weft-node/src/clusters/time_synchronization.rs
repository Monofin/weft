//! Time Synchronization (Core 11.17) on the root endpoint.
//!
//! The node keeps the time here: UTC as last set by an administrator
//! (SetUTCTime) or by the platform's own synchronization, and how far it
//! trusts it (Granularity, degrading with the clock drift the vendor
//! states). With the TimeZone feature it keeps the time zone and daylight
//! saving time tables and works out the local time from them; the wall
//! clock application clusters see ([`crate::app::WallClock`]) follows.
//!
//! The ways to get time from elsewhere (NTP, a trusted node's cluster,
//! GNSS, a cloud) belong to the platform, behind [`TimePlatform`]: the
//! node asks it to synchronize, and the platform answers with
//! [`crate::runtime::Node::time_synchronized`] or
//! [`crate::runtime::Node::time_sync_failed`].

use weft_im::engine::model::{ClusterServer, Invoked, Request};
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, EventDef, FeatureDef, Privilege,
    Response, quality,
};
use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_im::{Status, StatusIB};
use weft_tlv::{Element, Tag, Value};

use super::{Shared, enum8, ev, f, lock};
use crate::fields;

/// Time Synchronization cluster ID.
pub const ID: u32 = 0x0038;

/// Attribute IDs (11.17.8).
pub mod attr {
    #![allow(missing_docs)]
    pub const UTC_TIME: u32 = 0x0000;
    pub const GRANULARITY: u32 = 0x0001;
    pub const TIME_SOURCE: u32 = 0x0002;
    pub const TRUSTED_TIME_SOURCE: u32 = 0x0003;
    pub const DEFAULT_NTP: u32 = 0x0004;
    pub const TIME_ZONE: u32 = 0x0005;
    pub const DST_OFFSET: u32 = 0x0006;
    pub const LOCAL_TIME: u32 = 0x0007;
    pub const TIME_ZONE_DATABASE: u32 = 0x0008;
    pub const NTP_SERVER_AVAILABLE: u32 = 0x0009;
    pub const TIME_ZONE_LIST_MAX_SIZE: u32 = 0x000A;
    pub const DST_OFFSET_LIST_MAX_SIZE: u32 = 0x000B;
    pub const SUPPORTS_DNS_RESOLVE: u32 = 0x000C;
}

/// Command IDs (11.17.9).
pub mod cmd {
    #![allow(missing_docs)]
    pub const SET_UTC_TIME: u32 = 0x00;
    pub const SET_TRUSTED_TIME_SOURCE: u32 = 0x01;
    pub const SET_TIME_ZONE: u32 = 0x02;
    pub const SET_TIME_ZONE_RESPONSE: u32 = 0x03;
    pub const SET_DST_OFFSET: u32 = 0x04;
    pub const SET_DEFAULT_NTP: u32 = 0x05;
}

/// Event IDs (11.17.10).
pub mod event {
    #![allow(missing_docs)]
    pub const DST_TABLE_EMPTY: u32 = 0x00;
    pub const DST_STATUS: u32 = 0x01;
    pub const TIME_ZONE_STATUS: u32 = 0x02;
    pub const TIME_FAILURE: u32 = 0x03;
    pub const MISSING_TRUSTED_TIME_SOURCE: u32 = 0x04;
}

/// Feature bits (11.17.5).
pub mod feature {
    /// TimeZone.
    pub const TZ: u32 = 1 << 0;
    /// NTPClient.
    pub const NTPC: u32 = 1 << 1;
    /// NTPServer.
    pub const NTPS: u32 = 1 << 2;
    /// TimeSyncClient.
    pub const TSC: u32 = 1 << 3;
}

/// The cluster-specific status TimeNotAccepted (11.17.7.1).
pub const TIME_NOT_ACCEPTED: u8 = 0x02;

/// GranularityEnum (11.17.6.1): how close to UTC the node vouches its
/// time is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Granularity {
    /// Not synchronized.
    #[default]
    NoTime = 0,
    /// Synchronized once, drifted beyond five seconds since.
    Minutes = 1,
    /// Within five seconds.
    Seconds = 2,
    /// Within 50 ms.
    Milliseconds = 3,
    /// Within 10 µs.
    Microseconds = 4,
}

impl Granularity {
    fn from_u64(v: u64) -> Option<Self> {
        Some(match v {
            0 => Self::NoTime,
            1 => Self::Minutes,
            2 => Self::Seconds,
            3 => Self::Milliseconds,
            4 => Self::Microseconds,
            _ => return None,
        })
    }

    /// The level below; Minutes stays Minutes.
    fn lower(self) -> Self {
        match self {
            Self::Microseconds => Self::Milliseconds,
            Self::Milliseconds => Self::Seconds,
            _ => Self::Minutes,
        }
    }

    /// The largest error the level allows, in microseconds.
    fn bound_us(self) -> Option<u64> {
        match self {
            Self::Microseconds => Some(10),
            Self::Milliseconds => Some(50_000),
            Self::Seconds => Some(5_000_000),
            _ => None,
        }
    }
}

/// TimeSourceEnum (11.17.6.2): where the node's time came from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
#[allow(missing_docs)]
pub enum TimeSource {
    #[default]
    None = 0,
    Unknown = 1,
    Admin = 2,
    NodeTimeCluster = 3,
    NonMatterSntp = 4,
    NonMatterNtp = 5,
    MatterSntp = 6,
    MatterNtp = 7,
    MixedNtp = 8,
    NonMatterSntpNts = 9,
    NonMatterNtpNts = 10,
    MatterSntpNts = 11,
    MatterNtpNts = 12,
    MixedNtpNts = 13,
    CloudSource = 14,
    Ptp = 15,
    Gnss = 16,
}

/// TimeZoneDatabaseEnum (11.17.6.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum TimeZoneDatabase {
    /// Every time zone.
    Full = 0,
    /// Some time zones.
    Partial = 1,
    /// None.
    #[default]
    None = 2,
}

/// TimeZoneStruct (11.17.6.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimeZone {
    /// Offset from UTC in seconds.
    pub offset: i32,
    /// When it applies from, in epoch-us; 0 for the first entry.
    pub valid_at: u64,
    /// The IANA name, if given.
    pub name: Option<String>,
}

/// DSTOffsetStruct (11.17.6.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DstOffset {
    /// The offset in seconds.
    pub offset: i32,
    /// From, epoch-us.
    pub valid_starting: u64,
    /// Until, epoch-us; `None` for a lasting change.
    pub valid_until: Option<u64>,
}

/// TrustedTimeSourceStruct (11.17.6.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrustedTimeSource {
    /// The fabric of the administrator that set it.
    pub fabric: u8,
    /// The trusted node.
    pub node: u64,
    /// Its endpoint with a Time Synchronization server.
    pub endpoint: u16,
}

/// The TimeZone feature's settings.
#[derive(Clone, Debug)]
pub struct TimeZoneConfig {
    /// TimeZoneListMaxSize: 1 or 2.
    pub list_max: u8,
    /// DSTOffsetListMaxSize: at least 1.
    pub dst_list_max: u8,
    /// TimeZoneDatabase. With one, the platform supplies DST tables
    /// ([`TimePlatform::dst_offsets`]).
    pub database: TimeZoneDatabase,
}

/// The NTPClient feature's settings.
#[derive(Clone, Copy, Debug, Default)]
pub struct NtpClientConfig {
    /// SupportsDNSResolve: DefaultNTP may then be a domain name.
    pub supports_dns_resolve: bool,
}

/// What the node's Time Synchronization cluster offers. The cluster is
/// on the root endpoint when [`crate::clusters::RootConfig::time_sync`]
/// is set.
#[derive(Clone, Debug, Default)]
pub struct Config {
    /// The TimeZone feature.
    pub time_zone: Option<TimeZoneConfig>,
    /// The NTPClient feature.
    pub ntp_client: Option<NtpClientConfig>,
    /// The NTPServer feature: the platform can run an NTP server, and
    /// tells the node whether it does
    /// ([`crate::runtime::Node::set_ntp_server_available`]).
    pub ntp_server: bool,
    /// The TimeSyncClient feature: the platform can read the time of
    /// another node's cluster, the TrustedTimeSource first.
    pub time_sync_client: bool,
    /// The clock's worst drift in parts per million, from which the node
    /// lowers Granularity as time passes since the last synchronization.
    /// 0 for a clock the platform keeps disciplined itself.
    pub drift_ppm: u32,
}

impl Config {
    /// The FeatureMap.
    pub fn feature_map(&self) -> u32 {
        let mut m = 0;
        if self.time_zone.is_some() {
            m |= feature::TZ;
        }
        if self.ntp_client.is_some() {
            m |= feature::NTPC;
        }
        if self.ntp_server {
            m |= feature::NTPS;
        }
        if self.time_sync_client {
            m |= feature::TSC;
        }
        m
    }

    /// Whether the settings are within what the cluster allows.
    pub fn valid(&self) -> bool {
        self.time_zone
            .as_ref()
            .is_none_or(|z| (1..=2).contains(&z.list_max) && z.dst_list_max >= 1)
    }
}

/// What the node asks of the platform when it wants the time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncRequest {
    /// The trusted node to query first (11.17.13 step 6a), with the
    /// TimeSyncClient feature.
    pub trusted: Option<TrustedTimeSource>,
    /// The fallback NTP server (step 7), with the NTPClient feature, to
    /// be reached on port 123.
    pub default_ntp: Option<String>,
    /// The node's Granularity now.
    pub granularity: Granularity,
}

/// The platform's means of getting and keeping time. Each method has a
/// default that does nothing.
pub trait TimePlatform: Send {
    /// The node wants the time: try the sources in the order of
    /// 11.17.13, then report with
    /// [`crate::runtime::Node::time_synchronized`] or
    /// [`crate::runtime::Node::time_sync_failed`]. Returns whether an
    /// attempt is under way; `false` (the default, for a platform with no
    /// sources) counts as a failure at once (11.17.10.4).
    fn synchronize(&mut self, _request: &SyncRequest) -> bool {
        false
    }

    /// An administrator set the time (SetUTCTime), in epoch-us: the
    /// platform may set its own clock from it.
    fn time_set(&mut self, _utc_us: u64, _granularity: Granularity) {}

    /// With a time zone database: the DST table for `zone` from
    /// `from_us` on, or `None` when the database has nothing for that
    /// name and offset.
    fn dst_offsets(&mut self, _zone: &TimeZone, _from_us: u64) -> Option<Vec<DstOffset>> {
        None
    }
}

/// A platform with no time sources of its own.
pub struct NoTimePlatform;

impl TimePlatform for NoTimePlatform {}

/// How a synchronization attempt failed, as the platform reports it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyncFailure {
    /// The TrustedTimeSource could not be reached.
    pub trusted_source_unreachable: bool,
}

// ----- definition -----------------------------------------------------------

const fn st(kind: Kind, constraint: Constraint) -> DataType {
    DataType {
        kind,
        nullable: false,
        constraint,
    }
}

static GRANULARITY_VALUES: [EnumValue; 5] = [
    ev(0, "NoTimeGranularity", "M"),
    ev(1, "MinutesGranularity", "M"),
    ev(2, "SecondsGranularity", "M"),
    ev(3, "MillisecondsGranularity", "M"),
    ev(4, "MicrosecondsGranularity", "M"),
];
static GRANULARITY: DataType = enum8(&GRANULARITY_VALUES);
static SOURCE_VALUES: [EnumValue; 17] = [
    ev(0, "None", "M"),
    ev(1, "Unknown", "M"),
    ev(2, "Admin", "M"),
    ev(3, "NodeTimeCluster", "M"),
    ev(4, "NonMatterSNTP", "M"),
    ev(5, "NonMatterNTP", "M"),
    ev(6, "MatterSNTP", "M"),
    ev(7, "MatterNTP", "M"),
    ev(8, "MixedNTP", "M"),
    ev(9, "NonMatterSNTPNTS", "M"),
    ev(10, "NonMatterNTPNTS", "M"),
    ev(11, "MatterSNTPNTS", "M"),
    ev(12, "MatterNTPNTS", "M"),
    ev(13, "MixedNTPNTS", "M"),
    ev(14, "CloudSource", "M"),
    ev(15, "PTP", "M"),
    ev(16, "GNSS", "M"),
];
static SOURCE: DataType = enum8(&SOURCE_VALUES);
static DATABASE_VALUES: [EnumValue; 3] = [
    ev(0, "Full", "M"),
    ev(1, "Partial", "M"),
    ev(2, "None", "M"),
];
static DATABASE: DataType = enum8(&DATABASE_VALUES);

static EPOCH_US: DataType = t::EPOCH_US;
static EPOCH_US_NULL: DataType = t::EPOCH_US.nullable();
static NODE_ID: DataType = t::NODE_ID;
static ENDPOINT: DataType = t::ENDPOINT_NO;
static FABRIC_IDX: DataType = t::FABRIC_IDX;
static BOOL: DataType = t::BOOL;
static U8_TZ_MAX: DataType = st(Kind::UInt(1), Constraint::Range(1, 2));
static U8_DST_MAX: DataType = st(Kind::UInt(1), Constraint::Min(1));
static TZ_OFFSET: DataType = st(Kind::Int(4), Constraint::Range(-43200, 50400));
static INT32: DataType = t::INT32;
static NAME: DataType = st(Kind::String(None), Constraint::Max(64));
static NTP: DataType = st(Kind::String(None), Constraint::Max(128)).nullable();

static TTS_FIELDS: [Field; 3] = [
    f(0, "FabricIndex", &FABRIC_IDX, "M"),
    f(1, "NodeID", &NODE_ID, "M"),
    f(2, "Endpoint", &ENDPOINT, "M"),
];
/// TrustedTimeSourceStruct (11.17.6.4).
pub static TRUSTED_TIME_SOURCE: StructDef = StructDef {
    name: "TrustedTimeSourceStruct",
    fields: &TTS_FIELDS,
    fabric_scoped: false,
};
static TTS: DataType = st(Kind::Struct(&TRUSTED_TIME_SOURCE), Constraint::All).nullable();

static FTTS_FIELDS: [Field; 2] = [
    f(0, "NodeID", &NODE_ID, "M"),
    f(1, "Endpoint", &ENDPOINT, "M"),
];
/// FabricScopedTrustedTimeSourceStruct (11.17.6.5).
pub static FABRIC_SCOPED_TRUSTED_TIME_SOURCE: StructDef = StructDef {
    name: "FabricScopedTrustedTimeSourceStruct",
    fields: &FTTS_FIELDS,
    fabric_scoped: false,
};
static FTTS: DataType = st(
    Kind::Struct(&FABRIC_SCOPED_TRUSTED_TIME_SOURCE),
    Constraint::All,
)
.nullable();

static TZ_FIELDS: [Field; 3] = [
    f(0, "Offset", &TZ_OFFSET, "M"),
    f(1, "ValidAt", &EPOCH_US, "M"),
    f(2, "Name", &NAME, "O"),
];
/// TimeZoneStruct (11.17.6.6).
pub static TIME_ZONE_STRUCT: StructDef = StructDef {
    name: "TimeZoneStruct",
    fields: &TZ_FIELDS,
    fabric_scoped: false,
};
static TZ: DataType = st(Kind::Struct(&TIME_ZONE_STRUCT), Constraint::All);
static TZ_LIST: DataType = st(Kind::List(&TZ), Constraint::Range(1, 2));
// The command's list is checked by the server, so that a list longer
// than TimeZoneListMaxSize is answered RESOURCE_EXHAUSTED (11.17.9.3).
static TZ_LIST_ANY: DataType = st(Kind::List(&TZ), Constraint::All);

static DST_FIELDS: [Field; 3] = [
    f(0, "Offset", &INT32, "M"),
    f(1, "ValidStarting", &EPOCH_US, "M"),
    f(2, "ValidUntil", &EPOCH_US_NULL, "M"),
];
/// DSTOffsetStruct (11.17.6.7).
pub static DST_OFFSET_STRUCT: StructDef = StructDef {
    name: "DSTOffsetStruct",
    fields: &DST_FIELDS,
    fabric_scoped: false,
};
static DST: DataType = st(Kind::Struct(&DST_OFFSET_STRUCT), Constraint::All);
static DST_LIST: DataType = st(Kind::List(&DST), Constraint::All);

static FEATURES: [FeatureDef; 4] = [
    FeatureDef {
        bit: 0,
        code: "TZ",
        name: "TimeZone",
        conformance: "O",
    },
    FeatureDef {
        bit: 1,
        code: "NTPC",
        name: "NTPClient",
        conformance: "O",
    },
    FeatureDef {
        bit: 2,
        code: "NTPS",
        name: "NTPServer",
        conformance: "O",
    },
    FeatureDef {
        bit: 3,
        code: "TSC",
        name: "TimeSyncClient",
        conformance: "O",
    },
];

const C: u16 = quality::CHANGES_OMITTED;
const N: u16 = quality::NON_VOLATILE;
const F: u16 = quality::FIXED;

static ATTRIBUTES: [AttributeDef; 13] = [
    AttributeDef::ro(attr::UTC_TIME, "UTCTime", &EPOCH_US_NULL, "M").q(C),
    AttributeDef::ro(attr::GRANULARITY, "Granularity", &GRANULARITY, "M"),
    AttributeDef::ro(attr::TIME_SOURCE, "TimeSource", &SOURCE, "O"),
    AttributeDef::ro(attr::TRUSTED_TIME_SOURCE, "TrustedTimeSource", &TTS, "TSC").q(N),
    AttributeDef::ro(attr::DEFAULT_NTP, "DefaultNTP", &NTP, "NTPC").q(N),
    AttributeDef::ro(attr::TIME_ZONE, "TimeZone", &TZ_LIST, "TZ").q(N),
    AttributeDef::ro(attr::DST_OFFSET, "DSTOffset", &DST_LIST, "TZ").q(N),
    AttributeDef::ro(attr::LOCAL_TIME, "LocalTime", &EPOCH_US_NULL, "TZ").q(C),
    AttributeDef::ro(
        attr::TIME_ZONE_DATABASE,
        "TimeZoneDatabase",
        &DATABASE,
        "TZ",
    )
    .q(F),
    AttributeDef::ro(
        attr::NTP_SERVER_AVAILABLE,
        "NTPServerAvailable",
        &BOOL,
        "NTPS",
    ),
    AttributeDef::ro(
        attr::TIME_ZONE_LIST_MAX_SIZE,
        "TimeZoneListMaxSize",
        &U8_TZ_MAX,
        "TZ",
    )
    .q(F),
    AttributeDef::ro(
        attr::DST_OFFSET_LIST_MAX_SIZE,
        "DSTOffsetListMaxSize",
        &U8_DST_MAX,
        "TZ",
    )
    .q(F),
    AttributeDef::ro(
        attr::SUPPORTS_DNS_RESOLVE,
        "SupportsDNSResolve",
        &BOOL,
        "NTPC",
    )
    .q(F),
];

static SET_UTC_FIELDS: [Field; 3] = [
    f(0, "UTCTime", &EPOCH_US, "M"),
    f(1, "Granularity", &GRANULARITY, "M"),
    f(2, "TimeSource", &SOURCE, "O"),
];
static SET_TTS_FIELDS: [Field; 1] = [f(0, "TrustedTimeSource", &FTTS, "M")];
static SET_TZ_FIELDS: [Field; 1] = [f(0, "TimeZone", &TZ_LIST_ANY, "M")];
static SET_TZ_RESPONSE_FIELDS: [Field; 1] = [f(0, "DSTOffsetRequired", &BOOL, "M")];
static SET_DST_FIELDS: [Field; 1] = [f(0, "DSTOffset", &DST_LIST, "M")];
static SET_NTP_FIELDS: [Field; 1] = [f(0, "DefaultNTP", &NTP, "M")];

static COMMANDS: [CommandDef; 6] = [
    CommandDef::request(
        cmd::SET_UTC_TIME,
        "SetUTCTime",
        Response::Status,
        &SET_UTC_FIELDS,
        "M",
    )
    .privilege(Privilege::Administer),
    CommandDef::request(
        cmd::SET_TRUSTED_TIME_SOURCE,
        "SetTrustedTimeSource",
        Response::Status,
        &SET_TTS_FIELDS,
        "TSC",
    )
    .privilege(Privilege::Administer)
    .fabric(),
    CommandDef::request(
        cmd::SET_TIME_ZONE,
        "SetTimeZone",
        Response::Command(cmd::SET_TIME_ZONE_RESPONSE),
        &SET_TZ_FIELDS,
        "TZ",
    )
    .privilege(Privilege::Manage),
    CommandDef::response(
        cmd::SET_TIME_ZONE_RESPONSE,
        "SetTimeZoneResponse",
        &SET_TZ_RESPONSE_FIELDS,
        "TZ",
    ),
    CommandDef::request(
        cmd::SET_DST_OFFSET,
        "SetDSTOffset",
        Response::Status,
        &SET_DST_FIELDS,
        "TZ",
    )
    .privilege(Privilege::Manage),
    CommandDef::request(
        cmd::SET_DEFAULT_NTP,
        "SetDefaultNTP",
        Response::Status,
        &SET_NTP_FIELDS,
        "NTPC",
    )
    .privilege(Privilege::Administer),
];

static DST_STATUS_FIELDS: [Field; 1] = [f(0, "DSTOffsetActive", &BOOL, "M")];
static TZ_STATUS_FIELDS: [Field; 2] = [f(0, "Offset", &TZ_OFFSET, "M"), f(1, "Name", &NAME, "O")];

const fn info_event(
    id: u32,
    name: &'static str,
    fields: &'static [Field],
    c: &'static str,
) -> EventDef {
    EventDef {
        id,
        name,
        priority: Priority::Info,
        read: Privilege::View,
        fabric_sensitive: false,
        fields,
        conformance: c,
    }
}

static EVENTS: [EventDef; 5] = [
    info_event(event::DST_TABLE_EMPTY, "DSTTableEmpty", &[], "TZ"),
    info_event(event::DST_STATUS, "DSTStatus", &DST_STATUS_FIELDS, "TZ"),
    info_event(
        event::TIME_ZONE_STATUS,
        "TimeZoneStatus",
        &TZ_STATUS_FIELDS,
        "TZ",
    ),
    info_event(event::TIME_FAILURE, "TimeFailure", &[], "M"),
    info_event(
        event::MISSING_TRUSTED_TIME_SOURCE,
        "MissingTrustedTimeSource",
        &[],
        "TSC",
    ),
];

/// The Time Synchronization cluster definition (11.17), revision 2.
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "TimeSynchronization",
    revision: 2,
    classification: Classification::Utility,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

/// The optional attributes the node offers: TimeSource, always.
pub const OPTIONAL_ATTRIBUTES: [u32; 1] = [attr::TIME_SOURCE];

/// The events of an instance with feature map `fm`.
pub fn events(fm: u32) -> Vec<u32> {
    let mut e = vec![event::TIME_FAILURE];
    if fm & feature::TZ != 0 {
        e.extend([
            event::DST_TABLE_EMPTY,
            event::DST_STATUS,
            event::TIME_ZONE_STATUS,
        ]);
    }
    if fm & feature::TSC != 0 {
        e.push(event::MISSING_TRUSTED_TIME_SOURCE);
    }
    e
}

// ----- state ----------------------------------------------------------------

/// The Matter epoch in Unix seconds.
const EPOCH_UNIX_S: u64 = 946_684_800;
/// Rate limit of the events tied to time updates (11.17.10).
const HOUR_MS: u64 = 3_600_000;
/// How often a node without time tries again (11.17.14).
const DAY_MS: u64 = 86_400_000;

/// The cluster's state, kept in the node core.
pub struct TimeSync {
    /// What the node offers.
    pub config: Config,
    platform: Box<dyn TimePlatform>,
    /// UTC in epoch-us at System Time `at` ms, when synchronized.
    base: Option<(u64, u64)>,
    /// Granularity right after the last synchronization, and when it was.
    synced: (Granularity, u64),
    source: TimeSource,
    /// Granularity as last reported.
    granularity: Granularity,
    trusted: Option<TrustedTimeSource>,
    default_ntp: Option<String>,
    time_zone: Vec<TimeZone>,
    dst: Vec<DstOffset>,
    ntp_server: bool,
    /// The local offset the platform gave, for a node without TZ.
    platform_offset: i32,
    /// Whether a DST offset is being applied, as last evaluated.
    dst_active: bool,
    last_dst_empty: Option<u64>,
    last_failure: Option<u64>,
    last_missing: Option<u64>,
    /// When the node last asked the platform for the time.
    last_request: Option<u64>,
    /// System Time of the last evaluation.
    last_now: u64,
    /// The wall clock moved, by a set time or a new offset.
    clock_changed: bool,
    changed: Vec<u32>,
    events: Vec<(u32, Value)>,
    dirty: bool,
}

impl TimeSync {
    /// The state of a node with the cluster configured `config`.
    pub fn new(config: Config) -> Self {
        let mut s = Self {
            config,
            platform: Box::new(NoTimePlatform),
            base: None,
            synced: (Granularity::NoTime, 0),
            source: TimeSource::None,
            granularity: Granularity::NoTime,
            trusted: None,
            default_ntp: None,
            time_zone: Vec::new(),
            dst: Vec::new(),
            ntp_server: false,
            platform_offset: 0,
            dst_active: false,
            last_dst_empty: None,
            last_failure: None,
            last_missing: None,
            last_request: None,
            last_now: 0,
            clock_changed: false,
            changed: Vec::new(),
            events: Vec::new(),
            dirty: false,
        };
        s.reset();
        s
    }

    /// Back to the out-of-box settings.
    fn reset(&mut self) {
        self.trusted = None;
        self.default_ntp = None;
        // With no zone set the node uses UTC (11.17.8.6).
        self.time_zone = vec![TimeZone {
            offset: 0,
            valid_at: 0,
            name: None,
        }];
        self.dst.clear();
        self.dst_active = false;
        self.clock_changed = true;
    }

    /// TrustedTimeSource.
    pub fn trusted(&self) -> Option<TrustedTimeSource> {
        self.trusted
    }

    /// DefaultNTP.
    pub fn default_ntp(&self) -> Option<&str> {
        self.default_ntp.as_deref()
    }

    /// The TimeZone list.
    pub fn time_zone(&self) -> &[TimeZone] {
        &self.time_zone
    }

    /// The DSTOffset list.
    pub fn dst_offsets(&self) -> &[DstOffset] {
        &self.dst
    }

    /// Installs the platform's time sources.
    pub fn set_platform(&mut self, platform: Box<dyn TimePlatform>) {
        self.platform = platform;
        // The new platform is asked for the time at the next turn, and
        // its first failure is reported even if the node had none to
        // ask before.
        self.last_request = None;
        self.last_failure = None;
        self.last_missing = None;
    }

    fn tz(&self) -> bool {
        self.config.time_zone.is_some()
    }

    /// UTC in epoch-us at System Time `now` ms, when synchronized.
    pub fn utc_us(&self, now: u64) -> Option<u64> {
        self.base.map(|(utc, at)| {
            if now >= at {
                utc + (now - at) * 1000
            } else {
                utc.saturating_sub((at - now) * 1000)
            }
        })
    }

    /// UTC in epoch-s as of the last evaluation.
    pub fn last_utc_s(&self) -> Option<u32> {
        let u = self.utc_us(self.last_now)?;
        u32::try_from(u / 1_000_000).ok()
    }

    /// UTC in POSIX milliseconds at System Time `now`.
    pub fn posix_ms(&self, now: u64) -> Option<u64> {
        self.utc_us(now).map(|u| u / 1000 + EPOCH_UNIX_S * 1000)
    }

    /// The Granularity the node vouches for at `now`.
    pub fn granularity_at(&self, now: u64) -> Granularity {
        if self.base.is_none() {
            return Granularity::NoTime;
        }
        let (mut g, at) = self.synced;
        let err_us = (now.saturating_sub(at) * u64::from(self.config.drift_ppm)).div_ceil(1000);
        while g.bound_us().is_some_and(|b| err_us > b) {
            g = g.lower();
        }
        g
    }

    /// When Granularity next drops, in System Time ms.
    fn degrade_due(&self, now: u64) -> Option<u64> {
        if self.base.is_none() || self.config.drift_ppm == 0 {
            return None;
        }
        let b = self.granularity_at(now).bound_us()?;
        let ppm = u64::from(self.config.drift_ppm);
        Some(self.synced.1 + (b * 1000).div_ceil(ppm) + 1)
    }

    /// The time zone entry in force at `utc`.
    fn zone_at(&self, utc: u64) -> Option<&TimeZone> {
        self.time_zone.iter().rev().find(|z| z.valid_at <= utc)
    }

    /// The DST entry in force at `utc`.
    fn dst_at(&self, utc: u64) -> Option<&DstOffset> {
        self.dst
            .iter()
            .find(|d| d.valid_starting <= utc && d.valid_until.is_none_or(|u| utc < u))
    }

    /// Local time less UTC, in seconds, at `now`.
    pub fn offset_s(&self, now: u64) -> i32 {
        if !self.tz() {
            return self.platform_offset;
        }
        let Some(utc) = self.utc_us(now) else {
            return 0;
        };
        let z = self.zone_at(utc).map_or(0, |z| z.offset);
        let d = self.dst_at(utc).map_or(0, |d| d.offset);
        z.saturating_add(d)
    }

    /// LocalTime (11.17.8.8).
    fn local_time(&self, now: u64) -> Option<u64> {
        let utc = self.utc_us(now)?;
        if self.dst.is_empty() {
            return None;
        }
        let l = i128::from(utc) + i128::from(self.offset_s(now)) * 1_000_000;
        u64::try_from(l.max(0)).ok()
    }

    /// The wall clock for application clusters, when synchronized:
    /// UTC in epoch-ms at `now`, and the local offset.
    pub fn wall_clock(&self, now: u64) -> Option<(u64, i32)> {
        Some((self.utc_us(now)? / 1000, self.offset_s(now)))
    }

    /// Takes whether the wall clock moved since the last call.
    pub fn take_clock_changed(&mut self) -> bool {
        std::mem::take(&mut self.clock_changed)
    }

    /// Takes the attributes that changed.
    pub fn take_changes(&mut self) -> Vec<u32> {
        std::mem::take(&mut self.changed)
    }

    /// Takes the events to record: (event, data).
    pub fn take_events(&mut self) -> Vec<(u32, Value)> {
        std::mem::take(&mut self.events)
    }

    /// Takes whether the persistent settings changed.
    pub fn take_dirty(&mut self) -> bool {
        std::mem::take(&mut self.dirty)
    }

    fn change(&mut self, a: u32) {
        if !self.changed.contains(&a) {
            self.changed.push(a);
        }
    }

    fn emit(&mut self, e: u32, data: Value) {
        self.events.push((e, data));
    }

    fn dst_table_empty(&mut self, now: u64) {
        self.last_dst_empty = Some(now);
        self.emit(event::DST_TABLE_EMPTY, Value::Structure(vec![]));
    }

    fn zone_status(&mut self, now: u64) {
        let z = match self.utc_us(now) {
            Some(u) => self.zone_at(u),
            None => self.time_zone.first(),
        };
        let Some(z) = z.cloned() else {
            return;
        };
        let mut m = vec![ctx(0, Value::Signed(z.offset.into()))];
        if let Some(n) = z.name {
            m.push(ctx(1, Value::Utf8(n)));
        }
        self.emit(event::TIME_ZONE_STATUS, Value::Structure(m));
    }

    fn missing_trusted(&mut self, now: u64) {
        // Every MissingTrustedTimeSource counts toward the hourly limit
        // of the ones tied to time updates (11.17.10.5).
        self.last_missing = Some(now);
        self.emit(event::MISSING_TRUSTED_TIME_SOURCE, Value::Structure(vec![]));
    }

    fn dst_status(&mut self, active: bool) {
        self.emit(
            event::DST_STATUS,
            Value::Structure(vec![ctx(0, Value::Bool(active))]),
        );
    }

    /// The time was updated: by an administrator or the platform.
    fn set_time(&mut self, now: u64, utc_us: u64, g: Granularity, source: TimeSource) {
        self.base = Some((utc_us, now));
        self.synced = (g, now);
        self.source = source;
        self.granularity = g;
        self.clock_changed = true;
        for a in [
            attr::UTC_TIME,
            attr::GRANULARITY,
            attr::TIME_SOURCE,
            attr::LOCAL_TIME,
        ] {
            self.change(a);
        }
        self.dst_empty_on_update(now);
        self.evaluate(now);
    }

    /// An empty DST table at a time update asks for data, at most hourly
    /// (CORE-11.17.10.1-003).
    fn dst_empty_on_update(&mut self, now: u64) {
        if self.tz()
            && self.dst.is_empty()
            && self.last_dst_empty.is_none_or(|t| now >= t + HOUR_MS)
        {
            self.dst_table_empty(now);
        }
    }

    /// The time from the platform's synchronization: UTC in epoch-us.
    /// Returns the epoch-s for Last Known Good UTC Time.
    pub fn synchronized(
        &mut self,
        now: u64,
        utc_us: u64,
        g: Granularity,
        source: TimeSource,
    ) -> u64 {
        // A synchronized node always vouches for some granularity and
        // names a source (CORE-11.17.8.2-002, CORE-11.17.8.3-003).
        let g = g.max(Granularity::Minutes);
        let source = if source == TimeSource::None {
            TimeSource::Unknown
        } else {
            source
        };
        self.set_time(now, utc_us, g, source);
        utc_us / 1_000_000
    }

    /// The platform's wall clock: a time with the offset the platform
    /// uses, or none.
    pub fn platform_clock(&mut self, now: u64, utc_us_offset: Option<(u64, i32)>) {
        match utc_us_offset {
            Some((utc, offset)) => {
                self.platform_offset = offset;
                self.synchronized(now, utc, Granularity::Seconds, TimeSource::Unknown);
            }
            None => self.lost(now),
        }
    }

    /// Timekeeping was lost.
    pub fn lost(&mut self, now: u64) {
        if self.base.take().is_some() {
            // Timekeeping lost: try to get the time again at once
            // (11.17.12).
            self.last_request = None;
            self.source = TimeSource::None;
            self.granularity = Granularity::NoTime;
            self.synced = (Granularity::NoTime, now);
            self.clock_changed = true;
            for a in [
                attr::UTC_TIME,
                attr::GRANULARITY,
                attr::TIME_SOURCE,
                attr::LOCAL_TIME,
            ] {
                self.change(a);
            }
        }
    }

    /// A synchronization attempt failed.
    pub fn failed(&mut self, now: u64, failure: SyncFailure) {
        if self.last_failure.is_none_or(|t| now >= t + HOUR_MS) {
            self.last_failure = Some(now);
            self.emit(event::TIME_FAILURE, Value::Structure(vec![]));
        }
        if self.config.time_sync_client
            && (self.trusted.is_none() || failure.trusted_source_unreachable)
            && self.last_missing.is_none_or(|t| now >= t + HOUR_MS)
        {
            self.missing_trusted(now);
        }
    }

    /// Whether the platform runs an NTP server now.
    pub fn set_ntp_server(&mut self, running: bool) {
        if self.config.ntp_server && self.ntp_server != running {
            self.ntp_server = running;
            self.change(attr::NTP_SERVER_AVAILABLE);
        }
    }

    /// A fabric was removed: a TrustedTimeSource of it goes.
    pub fn fabric_removed(&mut self, fabric: u8, last: bool) {
        if self.trusted.is_some_and(|t| t.fabric == fabric) {
            self.trusted = None;
            self.change(attr::TRUSTED_TIME_SOURCE);
            self.missing_trusted(self.last_now);
            self.dirty = true;
        }
        if last && self.default_ntp.take().is_some() {
            self.change(attr::DEFAULT_NTP);
            self.dirty = true;
        }
    }

    /// The node was reset to factory defaults.
    pub fn factory_reset(&mut self) {
        self.reset();
        for a in [
            attr::TRUSTED_TIME_SOURCE,
            attr::DEFAULT_NTP,
            attr::TIME_ZONE,
            attr::DST_OFFSET,
            attr::LOCAL_TIME,
        ] {
            self.change(a);
        }
        self.dirty = true;
    }

    /// Brings the tables, Granularity and DST state up to `now`.
    pub fn evaluate(&mut self, now: u64) {
        self.last_now = self.last_now.max(now);
        let g = self.granularity_at(now);
        if g != self.granularity {
            self.granularity = g;
            self.change(attr::GRANULARITY);
        }
        let Some(utc) = self.utc_us(now) else {
            return;
        };
        if !self.tz() {
            return;
        }
        // A later time zone entry now in force replaces the first, which
        // gets ValidAt 0 (11.17.8.6).
        if self.time_zone.len() > 1 && self.time_zone[1].valid_at <= utc {
            let before = self.time_zone[0].clone();
            self.time_zone.remove(0);
            self.time_zone[0].valid_at = 0;
            self.change(attr::TIME_ZONE);
            self.change(attr::LOCAL_TIME);
            self.dirty = true;
            self.clock_changed = true;
            let z = &self.time_zone[0];
            if z.offset != before.offset || z.name != before.name {
                self.zone_status(now);
                // The new zone's own DST, when the database knows it.
                self.refill_from_database(utc);
            }
        }
        // Entries past their end leave the table (11.17.8.7).
        let len = self.dst.len();
        self.dst.retain(|d| d.valid_until.is_none_or(|u| u > utc));
        let mut removed = self.dst.len() != len;
        if removed {
            self.change(attr::DST_OFFSET);
            self.dirty = true;
            // A node with a time zone database tops its own table up as
            // entries run out (11.17.8.7).
            if self.refill_from_database(utc) {
                removed = false;
            }
        }
        let active = self.dst_at(utc).is_some();
        if active != self.dst_active {
            self.dst_active = active;
            self.dst_status(active);
            self.change(attr::LOCAL_TIME);
            self.clock_changed = true;
            // Stopped with nothing to come: ask for more (10.1).
            if !active && self.dst.iter().all(|d| d.valid_starting <= utc) {
                self.dst_table_empty(now);
            }
        } else if removed && self.dst.is_empty() {
            self.change(attr::LOCAL_TIME);
        }
    }

    /// Replaces the DST table with the database's for the zone in force,
    /// when the node has one and it knows the zone. Whether it did.
    fn refill_from_database(&mut self, utc: u64) -> bool {
        let Some(cfg) = self.config.time_zone.clone() else {
            return false;
        };
        if cfg.database == TimeZoneDatabase::None {
            return false;
        }
        let Some(zone) = self.zone_at(utc).filter(|z| z.name.is_some()).cloned() else {
            return false;
        };
        let Some(mut d) = self.platform.dst_offsets(&zone, utc) else {
            return false;
        };
        d.truncate(usize::from(cfg.dst_list_max));
        if d.is_empty() || !dsts_valid(&d) {
            return false;
        }
        if d != self.dst {
            self.dst = d;
            self.change(attr::DST_OFFSET);
            self.change(attr::LOCAL_TIME);
            self.dirty = true;
            self.clock_changed = true;
        }
        true
    }

    /// When something is next due, in System Time ms.
    pub fn next_due(&self, now: u64) -> Option<u64> {
        let mut due = vec![self.degrade_due(now), self.request_due()];
        // Only table entries still ahead of the current UTC are due; one
        // already reached is never due again.
        if let (true, Some(utc)) = (self.tz(), self.utc_us(now)) {
            let to_sys =
                |u: u64| -> Option<u64> { (u > utc).then(|| now + (u - utc).div_ceil(1000)) };
            if let Some(z) = self.time_zone.get(1) {
                due.push(to_sys(z.valid_at));
            }
            for d in &self.dst {
                due.push(to_sys(d.valid_starting));
                if let Some(u) = d.valid_until {
                    due.push(to_sys(u));
                }
            }
        }
        due.into_iter().flatten().filter(|d| *d > 0).min()
    }

    fn request_due(&self) -> Option<u64> {
        match self.last_request {
            None => Some(1),
            Some(t) if self.granularity < self.synced.0 || self.base.is_none() => Some(t + DAY_MS),
            Some(_) => None,
        }
    }

    /// Runs what is due at `now`: transitions, and asking the platform
    /// for the time after start and then daily while the node has no
    /// time or has drifted (11.17.12, 11.17.14).
    pub fn tick(&mut self, now: u64) {
        self.evaluate(now);
        if self.request_due().is_some_and(|d| d <= now.max(1)) {
            self.last_request = Some(now);
            let request = SyncRequest {
                trusted: self
                    .config
                    .time_sync_client
                    .then_some(self.trusted)
                    .flatten(),
                default_ntp: self
                    .config
                    .ntp_client
                    .is_some()
                    .then(|| self.default_ntp.clone())
                    .flatten(),
                granularity: self.granularity,
            };
            // An attempt to update the time with no DST table asks for
            // one, at most hourly (11.17.10.1).
            self.dst_empty_on_update(now);
            if !self.platform.synchronize(&request) {
                self.failed(now, SyncFailure::default());
            }
        }
    }

    // ----- persistence --------------------------------------------------

    /// The settings kept across restarts.
    pub fn to_value(&self) -> Value {
        let mut m = Vec::new();
        if let Some(t) = &self.trusted {
            m.push(ctx(0, tts_value(t)));
        }
        if let Some(n) = &self.default_ntp {
            m.push(ctx(1, Value::Utf8(n.clone())));
        }
        m.push(ctx(
            2,
            Value::Array(
                self.time_zone
                    .iter()
                    .map(|z| Element::anonymous(zone_value(z)))
                    .collect(),
            ),
        ));
        m.push(ctx(
            3,
            Value::Array(
                self.dst
                    .iter()
                    .map(|d| Element::anonymous(dst_value(d)))
                    .collect(),
            ),
        ));
        Value::Structure(m)
    }

    /// Restores the settings; what the firmware no longer offers is left
    /// at its default.
    pub fn restore(&mut self, v: &Value) {
        if self.config.time_sync_client {
            self.trusted = fields::get(v, 0).and_then(parse_tts_saved);
        }
        if let Some(c) = &self.config.ntp_client
            && let Some(n) = fields::string(v, 1)
            && valid_ntp(n, c.supports_dns_resolve)
        {
            self.default_ntp = Some(n.to_string());
        }
        if let Some(z) = &self.config.time_zone {
            let max = usize::from(z.list_max);
            let dmax = usize::from(z.dst_list_max);
            if let Some(Ok(list)) = fields::get(v, 2).map(parse_zones)
                && list.len() <= max
                && zones_valid(&list)
            {
                self.time_zone = list;
            }
            if let Some(Ok(list)) = fields::get(v, 3).map(parse_dsts)
                && list.len() <= dmax
                && dsts_valid(&list)
            {
                self.dst = list;
            }
        }
    }
}

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

fn int(v: &Value) -> Option<i64> {
    match v {
        Value::Signed(n) => Some(*n),
        Value::Unsigned(n) => i64::try_from(*n).ok(),
        _ => None,
    }
}

fn tts_value(t: &TrustedTimeSource) -> Value {
    Value::Structure(vec![
        ctx(0, Value::Unsigned(t.fabric.into())),
        ctx(1, Value::Unsigned(t.node)),
        ctx(2, Value::Unsigned(t.endpoint.into())),
    ])
}

fn parse_tts_saved(v: &Value) -> Option<TrustedTimeSource> {
    Some(TrustedTimeSource {
        fabric: u8::try_from(fields::uint(v, 0)?).ok()?,
        node: fields::uint(v, 1)?,
        endpoint: u16::try_from(fields::uint(v, 2)?).ok()?,
    })
}

fn zone_value(z: &TimeZone) -> Value {
    let mut m = vec![
        ctx(0, Value::Signed(z.offset.into())),
        ctx(1, Value::Unsigned(z.valid_at)),
    ];
    if let Some(n) = &z.name {
        m.push(ctx(2, Value::Utf8(n.clone())));
    }
    Value::Structure(m)
}

fn dst_value(d: &DstOffset) -> Value {
    Value::Structure(vec![
        ctx(0, Value::Signed(d.offset.into())),
        ctx(1, Value::Unsigned(d.valid_starting)),
        ctx(2, d.valid_until.map_or(Value::Null, Value::Unsigned)),
    ])
}

fn items(v: &Value) -> Result<&[Element], Status> {
    match v {
        Value::Array(a) => Ok(a),
        _ => Err(Status::INVALID_COMMAND),
    }
}

fn parse_zones(v: &Value) -> Result<Vec<TimeZone>, Status> {
    items(v)?
        .iter()
        .map(|e| {
            let offset = fields::get(&e.value, 0)
                .and_then(int)
                .and_then(|o| i32::try_from(o).ok())
                .ok_or(Status::INVALID_COMMAND)?;
            if !(-43200..=50400).contains(&offset) {
                return Err(Status::CONSTRAINT_ERROR);
            }
            let valid_at = fields::uint(&e.value, 1).ok_or(Status::INVALID_COMMAND)?;
            let name = fields::string(&e.value, 2).map(str::to_string);
            if name.as_ref().is_some_and(|n| n.len() > 64) {
                return Err(Status::CONSTRAINT_ERROR);
            }
            Ok(TimeZone {
                offset,
                valid_at,
                name,
            })
        })
        .collect()
}

fn parse_dsts(v: &Value) -> Result<Vec<DstOffset>, Status> {
    items(v)?
        .iter()
        .map(|e| {
            let offset = fields::get(&e.value, 0)
                .and_then(int)
                .and_then(|o| i32::try_from(o).ok())
                .ok_or(Status::INVALID_COMMAND)?;
            let valid_starting = fields::uint(&e.value, 1).ok_or(Status::INVALID_COMMAND)?;
            let valid_until = match fields::get(&e.value, 2) {
                Some(Value::Null) => None,
                Some(Value::Unsigned(u)) => Some(*u),
                _ => return Err(Status::INVALID_COMMAND),
            };
            Ok(DstOffset {
                offset,
                valid_starting,
                valid_until,
            })
        })
        .collect()
}

/// The list rules of the TimeZone attribute (11.17.8.6).
fn zones_valid(z: &[TimeZone]) -> bool {
    !z.is_empty() && z[0].valid_at == 0 && z.iter().skip(1).all(|x| x.valid_at != 0)
}

/// The list rules of the DSTOffset attribute (11.17.6.7, 11.17.8.7).
fn dsts_valid(d: &[DstOffset]) -> bool {
    let each = d
        .iter()
        .all(|x| x.valid_until.is_none_or(|u| u > x.valid_starting));
    let order = d.windows(2).all(|w| match w[0].valid_until {
        // A lasting entry can only be the last.
        None => false,
        Some(u) => w[1].valid_starting >= u && w[1].valid_starting >= w[0].valid_starting,
    });
    each && order
}

/// Whether `s` is a domain name: dot-separated labels of letters, digits
/// and hyphens, none starting or ending with a hyphen.
fn domain_name(s: &str) -> bool {
    let s = s.strip_suffix('.').unwrap_or(s);
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    let labels_ok = s.split('.').all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    });
    // A dotted quad is an IPv4 address, not a name.
    labels_ok && s.parse::<std::net::Ipv4Addr>().is_err()
}

/// Whether `s` may be a DefaultNTP: an IPv6 address in the canonical text
/// form of RFC 5952 with no port, or with DNS a domain name (11.17.8.5).
fn valid_ntp(s: &str, dns: bool) -> bool {
    if let Ok(a) = s.parse::<std::net::Ipv6Addr>() {
        return a.to_string() == s;
    }
    dns && domain_name(s)
}

// ----- server ---------------------------------------------------------------

/// The Time Synchronization server over the node core.
pub struct TimeSynchronization {
    core: Shared,
}

impl TimeSynchronization {
    /// A server over the node core.
    pub fn new(core: Shared) -> Self {
        Self { core }
    }
}

fn sys_ms(req: &Request<'_>) -> u64 {
    crate::app::ms(req.now)
}

fn flush(c: &mut crate::core::NodeCore, req: &mut Request<'_>) {
    c.time_sync_flush();
    if let Some(ts) = &mut c.time_sync {
        for (e, data) in ts.take_events() {
            let mut ne = req.new_event(ID, e, Priority::Info, None, data);
            ne.endpoint = super::ROOT;
            req.event(ne);
        }
    }
    super::flush(c, req);
}

impl ClusterServer for TimeSynchronization {
    fn read(&self, req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        let c = lock(&self.core);
        let ts = c.time_sync.as_ref().ok_or(Status::UNSUPPORTED_CLUSTER)?;
        let now = sys_ms(req);
        let null_or = |v: Option<u64>| v.map_or(Value::Null, Value::Unsigned);
        let z = ts.config.time_zone.as_ref();
        Ok(match attribute {
            attr::UTC_TIME => null_or(ts.utc_us(now)),
            attr::GRANULARITY => Value::Unsigned(ts.granularity_at(now) as u64),
            attr::TIME_SOURCE => Value::Unsigned(if ts.base.is_some() {
                ts.source as u64
            } else {
                0
            }),
            attr::TRUSTED_TIME_SOURCE => ts.trusted.as_ref().map_or(Value::Null, tts_value),
            attr::DEFAULT_NTP => ts.default_ntp.clone().map_or(Value::Null, Value::Utf8),
            attr::TIME_ZONE => Value::Array(
                ts.time_zone
                    .iter()
                    .map(|z| Element::anonymous(zone_value(z)))
                    .collect(),
            ),
            attr::DST_OFFSET => Value::Array(
                ts.dst
                    .iter()
                    .map(|d| Element::anonymous(dst_value(d)))
                    .collect(),
            ),
            attr::LOCAL_TIME => null_or(ts.local_time(now)),
            attr::TIME_ZONE_DATABASE => {
                Value::Unsigned(z.map_or(TimeZoneDatabase::None, |z| z.database) as u64)
            }
            attr::NTP_SERVER_AVAILABLE => Value::Bool(ts.ntp_server),
            attr::TIME_ZONE_LIST_MAX_SIZE => Value::Unsigned(z.map_or(1, |z| z.list_max).into()),
            attr::DST_OFFSET_LIST_MAX_SIZE => {
                Value::Unsigned(z.map_or(1, |z| z.dst_list_max).into())
            }
            attr::SUPPORTS_DNS_RESOLVE => {
                Value::Bool(ts.config.ntp_client.is_some_and(|n| n.supports_dns_resolve))
            }
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    fn invoke(&mut self, req: &mut Request<'_>, command: u32, fv: &Value) -> Invoked {
        let status = |s: Status| Invoked::Status(StatusIB::new(s));
        let now = sys_ms(req);
        let fabric = req.isd.fabric_index;
        let c = &mut *lock(&self.core);
        let Some(ts) = c.time_sync.as_mut() else {
            return status(Status::UNSUPPORTED_CLUSTER);
        };
        ts.evaluate(now);
        let r = match command {
            cmd::SET_UTC_TIME => {
                let utc = fields::uint(fv, 0).unwrap_or(0);
                let g = fields::uint(fv, 1)
                    .and_then(Granularity::from_u64)
                    .unwrap_or_default();
                let current = ts.granularity_at(now);
                // The node takes the time when it has none, or when the
                // sender's time is at least as good as its own; it claims
                // one level less than the sender to allow for the
                // transfer (11.17.9.1).
                let ours = g.lower();
                if current == Granularity::NoTime || (g != Granularity::NoTime && ours >= current) {
                    ts.set_time(now, utc, ours, TimeSource::Admin);
                    ts.platform.time_set(utc, ours);
                    // Last Known Good UTC Time follows (3.5.6.1).
                    if let Ok(s) = u32::try_from(utc / 1_000_000)
                        && s > c.last_known_good
                    {
                        c.last_known_good = s;
                        ts.dirty = true;
                    }
                    status(Status::SUCCESS)
                } else {
                    Invoked::Status(StatusIB::cluster(TIME_NOT_ACCEPTED))
                }
            }
            cmd::SET_TRUSTED_TIME_SOURCE => {
                match fields::get(fv, 0) {
                    Some(Value::Null) | None => {
                        ts.trusted = None;
                        ts.missing_trusted(now);
                    }
                    Some(v) => {
                        let (Some(node), Some(ep)) = (
                            fields::uint(v, 0),
                            fields::uint(v, 1).and_then(|e| u16::try_from(e).ok()),
                        ) else {
                            return status(Status::INVALID_COMMAND);
                        };
                        ts.trusted = Some(TrustedTimeSource {
                            fabric,
                            node,
                            endpoint: ep,
                        });
                    }
                }
                ts.change(attr::TRUSTED_TIME_SOURCE);
                ts.dirty = true;
                status(Status::SUCCESS)
            }
            cmd::SET_TIME_ZONE => set_time_zone(ts, now, fv),
            cmd::SET_DST_OFFSET => set_dst_offset(ts, now, fv),
            cmd::SET_DEFAULT_NTP => {
                let dns = ts.config.ntp_client.is_some_and(|n| n.supports_dns_resolve);
                match fields::get(fv, 0) {
                    Some(Value::Null) => ts.default_ntp = None,
                    Some(Value::Utf8(s)) if valid_ntp(s, dns) => ts.default_ntp = Some(s.clone()),
                    _ => return status(Status::INVALID_COMMAND),
                }
                ts.change(attr::DEFAULT_NTP);
                ts.dirty = true;
                status(Status::SUCCESS)
            }
            _ => status(Status::UNSUPPORTED_COMMAND),
        };
        flush(c, req);
        r
    }
}

fn set_time_zone(ts: &mut TimeSync, now: u64, fv: &Value) -> Invoked {
    let status = |s: Status| Invoked::Status(StatusIB::new(s));
    let Some(cfg) = ts.config.time_zone.clone() else {
        return status(Status::UNSUPPORTED_COMMAND);
    };
    let list = match fields::get(fv, 0).map(parse_zones) {
        Some(Ok(l)) => l,
        Some(Err(s)) => return status(s),
        None => return status(Status::INVALID_COMMAND),
    };
    if list.len() > usize::from(cfg.list_max) {
        return status(Status::RESOURCE_EXHAUSTED);
    }
    if !zones_valid(&list) {
        return status(Status::CONSTRAINT_ERROR);
    }
    ts.time_zone = list;
    ts.change(attr::TIME_ZONE);
    ts.change(attr::LOCAL_TIME);
    ts.dirty = true;
    ts.clock_changed = true;
    // Only the database may say what DST the new zone keeps; without it
    // the table empties (11.17.9.3).
    let utc = ts.utc_us(now).unwrap_or(0);
    let zone = ts
        .zone_at(utc)
        .cloned()
        .unwrap_or_else(|| ts.time_zone[0].clone());
    let from_db = if cfg.database != TimeZoneDatabase::None && zone.name.is_some() {
        ts.platform
            .dst_offsets(&zone, utc)
            .map(|mut d| {
                d.truncate(usize::from(cfg.dst_list_max));
                d
            })
            .filter(|d| dsts_valid(d))
    } else {
        None
    };
    let required = from_db.is_none();
    ts.dst = from_db.unwrap_or_default();
    ts.change(attr::DST_OFFSET);
    ts.zone_status(now);
    let was = ts.dst_active;
    let active = ts.utc_us(now).is_some_and(|u| ts.dst_at(u).is_some());
    if was || active != was {
        ts.dst_active = active;
        ts.dst_status(active);
    }
    if ts.dst.is_empty() {
        ts.dst_table_empty(now);
    }
    Invoked::Response(
        cmd::SET_TIME_ZONE_RESPONSE,
        Value::Structure(vec![ctx(0, Value::Bool(required))]),
    )
}

fn set_dst_offset(ts: &mut TimeSync, now: u64, fv: &Value) -> Invoked {
    let status = |s: Status| Invoked::Status(StatusIB::new(s));
    let Some(cfg) = ts.config.time_zone.clone() else {
        return status(Status::UNSUPPORTED_COMMAND);
    };
    let list = match fields::get(fv, 0).map(parse_dsts) {
        Some(Ok(l)) => l,
        Some(Err(s)) => return status(s),
        None => return status(Status::INVALID_COMMAND),
    };
    if list.len() > usize::from(cfg.dst_list_max) {
        return status(Status::RESOURCE_EXHAUSTED);
    }
    if !dsts_valid(&list) {
        return status(Status::CONSTRAINT_ERROR);
    }
    ts.dst = list;
    ts.change(attr::DST_OFFSET);
    ts.change(attr::LOCAL_TIME);
    ts.dirty = true;
    ts.clock_changed = true;
    let active = ts.utc_us(now).is_some_and(|u| ts.dst_at(u).is_some());
    if active != ts.dst_active {
        ts.dst_active = active;
        ts.dst_status(active);
    }
    if ts.dst.is_empty() {
        ts.dst_table_empty(now);
    }
    status(Status::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    // req: CORE-11.17.8.5-004, CORE-11.17.8.5-005, CORE-11.17.8.13-002
    #[test]
    fn ntp_addresses() {
        assert!(valid_ntp("2001:db8::1", false));
        assert!(!valid_ntp("2001:DB8::1", false));
        assert!(!valid_ntp("[2001:db8::1]:123", true));
        assert!(!valid_ntp("pool.ntp.org", false));
        assert!(valid_ntp("pool.ntp.org", true));
        assert!(!valid_ntp("pool.ntp.org:123", true));
        assert!(!valid_ntp("192.0.2.1", true));
        assert!(!valid_ntp("", true));
        assert!(!valid_ntp("-bad.example", true));
    }

    // req: CORE-11.17.6.7-003, CORE-11.17.8.7-002, CORE-11.17.8.7-003, CORE-11.17.8.7-004
    #[test]
    fn dst_rules() {
        let d = |s, u| DstOffset {
            offset: 3600,
            valid_starting: s,
            valid_until: u,
        };
        assert!(dsts_valid(&[]));
        assert!(dsts_valid(&[d(10, Some(20)), d(20, None)]));
        assert!(!dsts_valid(&[d(10, Some(10))]));
        assert!(!dsts_valid(&[d(10, Some(20)), d(15, Some(30))]));
        assert!(!dsts_valid(&[d(10, None), d(20, Some(30))]));
        assert!(!dsts_valid(&[d(30, Some(40)), d(10, Some(20))]));
    }

    // req: CORE-11.17.14-001
    #[test]
    fn granularity_degrades_with_drift() {
        let mut ts = TimeSync::new(Config {
            drift_ppm: 100,
            ..Default::default()
        });
        ts.synchronized(
            0,
            1_000_000,
            Granularity::Milliseconds,
            TimeSource::MatterNtp,
        );
        assert_eq!(ts.granularity_at(0), Granularity::Milliseconds);
        // 100 ppm: 50 ms after 500 s.
        assert_eq!(ts.granularity_at(500_000), Granularity::Milliseconds);
        assert_eq!(ts.granularity_at(500_001), Granularity::Seconds);
        assert_eq!(ts.degrade_due(0), Some(500_001));
        assert_eq!(ts.granularity_at(50_000_001), Granularity::Minutes);
    }
}
