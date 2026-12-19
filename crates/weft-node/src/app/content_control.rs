//! The Content Control cluster (App 6.13), provisional in Matter 1.6.1 and
//! so built only with the `provisional` feature: the parental controls of
//! a media device (a TV, a set-top box).
//!
//! The node keeps the settings, checks every command (the PIN, the
//! ratings offered, the channels and applications blocked, the time
//! windows) and tells the application what changed as an
//! [`Effect::ContentControl`](super::Effect::ContentControl); the media
//! device enforces them on what it plays. The PIN is the node's own data:
//! on a device that follows its thing's reports, UpdatePIN and ResetPIN
//! change it once the thing completes them; the other settings change when
//! the thing reports them back.
//!
//! RemainingScreenTime is counted down by the media device, which reports
//! it; the node raises RemainingScreenTimeExpired when it reaches 0. With a
//! wall clock the node raises EnteringBlockContentTimeWindow when a window
//! of BlockContentTimeWindow begins while Content Control is on, tells the
//! thing to block what is playing, and refuses requests to play content
//! (of Media Playback, Content Launcher and Channel) while in a window or
//! with no screen time left, as well as tuning to a blocked channel or
//! launching a blocked application.
#![cfg(feature = "provisional")]

use std::collections::BTreeMap;

use weft_im::engine::model::Invoked;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, EventDef, FeatureDef, InstanceConfig,
    Privilege, Response, quality,
};
use weft_im::model::types::{Bit, Constraint, DataType, Field, Kind, StructDef, t};
use weft_im::{Status, StatusIB};
use weft_tlv::{Element, Value};

use super::{Call, Effect, Out, Part, WallClock, ctx, status};
use crate::clusters::basic_information::event_def;
use crate::clusters::{f, string};

/// Cluster ID.
pub const ID: u32 = 0x050F;
/// ClusterRevision (App 6.13.1).
pub const REVISION: u16 = 1;

/// Feature bits (App 6.13.4).
pub mod feature {
    /// ScreenTime (ST).
    pub const SCREEN_TIME: u32 = 1 << 0;
    /// PINManagement (PM).
    pub const PIN_MANAGEMENT: u32 = 1 << 1;
    /// BlockUnrated (BU).
    pub const BLOCK_UNRATED: u32 = 1 << 2;
    /// OnDemandContentRating (OCR).
    pub const ON_DEMAND_CONTENT_RATING: u32 = 1 << 3;
    /// ScheduledContentRating (SCR).
    pub const SCHEDULED_CONTENT_RATING: u32 = 1 << 4;
    /// BlockChannels (BC).
    pub const BLOCK_CHANNELS: u32 = 1 << 5;
    /// BlockApplications (BA).
    pub const BLOCK_APPLICATIONS: u32 = 1 << 6;
    /// BlockContentTimeWindow (BTW).
    pub const BLOCK_CONTENT_TIME_WINDOW: u32 = 1 << 7;
    /// Every feature.
    pub const ALL: u32 = 0xFF;
}

/// Attribute IDs (App 6.13.7).
pub mod attr {
    #![allow(missing_docs)]
    pub const ENABLED: u32 = 0x0000;
    pub const ON_DEMAND_RATINGS: u32 = 0x0001;
    pub const ON_DEMAND_RATING_THRESHOLD: u32 = 0x0002;
    pub const SCHEDULED_CONTENT_RATINGS: u32 = 0x0003;
    pub const SCHEDULED_CONTENT_RATING_THRESHOLD: u32 = 0x0004;
    pub const SCREEN_DAILY_TIME: u32 = 0x0005;
    pub const REMAINING_SCREEN_TIME: u32 = 0x0006;
    pub const BLOCK_UNRATED: u32 = 0x0007;
    pub const BLOCK_CHANNEL_LIST: u32 = 0x0008;
    pub const BLOCK_APPLICATION_LIST: u32 = 0x0009;
    pub const BLOCK_CONTENT_TIME_WINDOW: u32 = 0x000A;
}

/// Command IDs (App 6.13.8).
pub mod cmd {
    #![allow(missing_docs)]
    pub const UPDATE_PIN: u32 = 0x00;
    pub const RESET_PIN: u32 = 0x01;
    pub const RESET_PIN_RESPONSE: u32 = 0x02;
    pub const ENABLE: u32 = 0x03;
    pub const DISABLE: u32 = 0x04;
    pub const ADD_BONUS_TIME: u32 = 0x05;
    pub const SET_SCREEN_DAILY_TIME: u32 = 0x06;
    pub const BLOCK_UNRATED_CONTENT: u32 = 0x07;
    pub const UNBLOCK_UNRATED_CONTENT: u32 = 0x08;
    pub const SET_ON_DEMAND_RATING_THRESHOLD: u32 = 0x09;
    pub const SET_SCHEDULED_CONTENT_RATING_THRESHOLD: u32 = 0x0A;
    pub const ADD_BLOCK_CHANNELS: u32 = 0x0B;
    pub const REMOVE_BLOCK_CHANNELS: u32 = 0x0C;
    pub const ADD_BLOCK_APPLICATIONS: u32 = 0x0D;
    pub const REMOVE_BLOCK_APPLICATIONS: u32 = 0x0E;
    pub const SET_BLOCK_CONTENT_TIME_WINDOW: u32 = 0x0F;
    pub const REMOVE_BLOCK_CONTENT_TIME_WINDOW: u32 = 0x10;
}

/// Event IDs (App 6.13.9).
pub mod event {
    #![allow(missing_docs)]
    pub const REMAINING_SCREEN_TIME_EXPIRED: u32 = 0x00;
    pub const ENTERING_BLOCK_CONTENT_TIME_WINDOW: u32 = 0x01;
}

/// StatusCodeEnum (App 6.13.6.1): the cluster's own status codes.
pub mod status_code {
    #![allow(missing_docs)]
    pub const INVALID_PIN_CODE: u8 = 0x02;
    pub const INVALID_RATING: u8 = 0x03;
    pub const INVALID_CHANNEL: u8 = 0x04;
    pub const CHANNEL_ALREADY_EXIST: u8 = 0x05;
    pub const CHANNEL_NOT_EXIST: u8 = 0x06;
    pub const UNIDENTIFIABLE_APPLICATION: u8 = 0x07;
    pub const APPLICATION_ALREADY_EXIST: u8 = 0x08;
    pub const APPLICATION_NOT_EXIST: u8 = 0x09;
    pub const TIME_WINDOW_ALREADY_EXIST: u8 = 0x0A;
    pub const TIME_WINDOW_NOT_EXIST: u8 = 0x0B;
}

/// The longest PIN, in characters (App 6.13.8.1).
pub const PIN_MAX: usize = 6;
/// The longest RatingName (App 6.13.5.2).
pub const RATING_NAME_MAX: usize = 8;
/// The longest RatingNameDesc (App 6.13.5.2).
pub const RATING_DESC_MAX: usize = 64;
/// A day, in seconds: the most ScreenDailyTime and RemainingScreenTime
/// may be (App 6.13.7.6, 6.13.7.7).
pub const DAY_S: u32 = 86_400;
/// BonusTime when a client leaves it out (App 6.13.8.6).
pub const BONUS_TIME_FALLBACK_S: u32 = 300;

static FEATURES: [FeatureDef; 8] = [
    feat(0, "ST", "ScreenTime"),
    feat(1, "PM", "PINManagement"),
    feat(2, "BU", "BlockUnrated"),
    feat(3, "OCR", "OnDemandContentRating"),
    feat(4, "SCR", "ScheduledContentRating"),
    feat(5, "BC", "BlockChannels"),
    feat(6, "BA", "BlockApplications"),
    feat(7, "BTW", "BlockContentTimeWindow"),
];

const fn feat(bit: u8, code: &'static str, name: &'static str) -> FeatureDef {
    FeatureDef {
        bit,
        code,
        name,
        conformance: "O",
    }
}

const fn day(bit: u8, name: &'static str) -> Bit {
    Bit {
        bit,
        width: 1,
        name,
        conformance: "M",
    }
}

static DAY_BITS: [Bit; 7] = [
    day(0, "Sunday"),
    day(1, "Monday"),
    day(2, "Tuesday"),
    day(3, "Wednesday"),
    day(4, "Thursday"),
    day(5, "Friday"),
    day(6, "Saturday"),
];
static DAY_OF_WEEK: DataType = DataType {
    kind: Kind::Bitmap {
        bytes: 1,
        bits: &DAY_BITS,
    },
    nullable: false,
    constraint: Constraint::Desc,
};

static RATING_NAME: DataType = string(RATING_NAME_MAX as i128);
static RATING_DESC: DataType = string(RATING_DESC_MAX as i128);
static RATING_FIELDS: [Field; 2] = [
    f(0, "RatingName", &RATING_NAME, "M"),
    f(1, "RatingNameDesc", &RATING_DESC, "O"),
];
static RATING_STRUCT: StructDef = StructDef {
    name: "RatingNameStruct",
    fields: &RATING_FIELDS,
    fabric_scoped: false,
};
static RATING: DataType = DataType {
    kind: Kind::Struct(&RATING_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static RATINGS: DataType = DataType {
    kind: Kind::List(&RATING),
    nullable: false,
    constraint: Constraint::All,
};

static INDEX_X: DataType = t::UINT16.nullable();
static CHANNEL_FIELDS: [Field; 4] = [
    f(0, "BlockChannelIndex", &INDEX_X, "M"),
    f(1, "MajorNumber", &t::UINT16, "M"),
    f(2, "MinorNumber", &t::UINT16, "M"),
    f(3, "Identifier", &t::STRING, "O"),
];
static CHANNEL_STRUCT: StructDef = StructDef {
    name: "BlockChannelStruct",
    fields: &CHANNEL_FIELDS,
    fabric_scoped: false,
};
static CHANNEL: DataType = DataType {
    kind: Kind::Struct(&CHANNEL_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static CHANNELS: DataType = DataType {
    kind: Kind::List(&CHANNEL),
    nullable: false,
    constraint: Constraint::All,
};

static APP_FIELDS: [Field; 2] = [
    f(0, "CatalogVendorID", &t::UINT16, "M"),
    f(1, "ApplicationID", &t::STRING, "M"),
];
static APP_STRUCT: StructDef = StructDef {
    name: "AppInfoStruct",
    fields: &APP_FIELDS,
    fabric_scoped: false,
};
static APP: DataType = DataType {
    kind: Kind::Struct(&APP_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static APPS: DataType = DataType {
    kind: Kind::List(&APP),
    nullable: false,
    constraint: Constraint::All,
};

static HOUR: DataType = t::UINT8.constrained(Constraint::Range(0, 23));
static MINUTE: DataType = t::UINT8.constrained(Constraint::Range(0, 59));
static PERIOD_FIELDS: [Field; 4] = [
    f(0, "StartHour", &HOUR, "M"),
    f(1, "StartMinute", &MINUTE, "M"),
    f(2, "EndHour", &HOUR, "M"),
    f(3, "EndMinute", &MINUTE, "M"),
];
static PERIOD_STRUCT: StructDef = StructDef {
    name: "TimePeriodStruct",
    fields: &PERIOD_FIELDS,
    fabric_scoped: false,
};
static PERIOD: DataType = DataType {
    kind: Kind::Struct(&PERIOD_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static PERIODS: DataType = DataType {
    kind: Kind::List(&PERIOD),
    nullable: false,
    constraint: Constraint::Desc,
};
static WINDOW_FIELDS: [Field; 3] = [
    f(0, "TimeWindowIndex", &INDEX_X, "M"),
    f(1, "DayOfWeek", &DAY_OF_WEEK, "M"),
    f(2, "TimePeriod", &PERIODS, "M"),
];
static WINDOW_STRUCT: StructDef = StructDef {
    name: "TimeWindowStruct",
    fields: &WINDOW_FIELDS,
    fabric_scoped: false,
};
static WINDOW: DataType = DataType {
    kind: Kind::Struct(&WINDOW_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static WINDOWS: DataType = DataType {
    kind: Kind::List(&WINDOW),
    nullable: false,
    constraint: Constraint::Max(7),
};

static DAY_SECONDS: DataType = t::ELAPSED_S.constrained(Constraint::Max(DAY_S as i128));

static ATTRIBUTES: [AttributeDef; 11] = [
    AttributeDef::ro(attr::ENABLED, "Enabled", &t::BOOL, "M").q(quality::NON_VOLATILE),
    AttributeDef::ro(attr::ON_DEMAND_RATINGS, "OnDemandRatings", &RATINGS, "OCR"),
    AttributeDef::ro(
        attr::ON_DEMAND_RATING_THRESHOLD,
        "OnDemandRatingThreshold",
        &RATING_NAME,
        "OCR",
    )
    .q(quality::NON_VOLATILE),
    AttributeDef::ro(
        attr::SCHEDULED_CONTENT_RATINGS,
        "ScheduledContentRatings",
        &RATINGS,
        "SCR",
    ),
    AttributeDef::ro(
        attr::SCHEDULED_CONTENT_RATING_THRESHOLD,
        "ScheduledContentRatingThreshold",
        &RATING_NAME,
        "SCR",
    )
    .q(quality::NON_VOLATILE),
    AttributeDef::ro(
        attr::SCREEN_DAILY_TIME,
        "ScreenDailyTime",
        &DAY_SECONDS,
        "ST",
    )
    .q(quality::NON_VOLATILE),
    AttributeDef::ro(
        attr::REMAINING_SCREEN_TIME,
        "RemainingScreenTime",
        &DAY_SECONDS,
        "ST",
    ),
    AttributeDef::ro(attr::BLOCK_UNRATED, "BlockUnrated", &t::BOOL, "BU").q(quality::NON_VOLATILE),
    AttributeDef::ro(
        attr::BLOCK_CHANNEL_LIST,
        "BlockChannelList",
        &CHANNELS,
        "BC",
    )
    .q(quality::NON_VOLATILE),
    AttributeDef::ro(
        attr::BLOCK_APPLICATION_LIST,
        "BlockApplicationList",
        &APPS,
        "BA",
    )
    .q(quality::NON_VOLATILE),
    AttributeDef::ro(
        attr::BLOCK_CONTENT_TIME_WINDOW,
        "BlockContentTimeWindow",
        &WINDOWS,
        "BTW",
    )
    .q(quality::NON_VOLATILE),
];

static PIN: DataType = string(PIN_MAX as i128);
static UPDATE_PIN_FIELDS: [Field; 2] = [f(0, "OldPIN", &PIN, "M"), f(1, "NewPIN", &PIN, "M")];
static RESET_PIN_RESPONSE_FIELDS: [Field; 1] = [f(0, "PINCode", &PIN, "M")];
static BONUS_FIELDS: [Field; 2] = [
    f(0, "PINCode", &PIN, "O"),
    f(
        1,
        "BonusTime",
        &t::ELAPSED_S.constrained(Constraint::Desc),
        "M",
    ),
];
static SCREEN_TIME_FIELDS: [Field; 1] = [f(0, "ScreenTime", &DAY_SECONDS, "M")];
static RATING_FIELD: [Field; 1] = [f(0, "Rating", &RATING_NAME, "M")];
static CHANNELS_FIELD: [Field; 1] = [f(0, "Channels", &CHANNELS, "M")];
static INDEXES: DataType = DataType {
    kind: Kind::List(&t::UINT16),
    nullable: false,
    constraint: Constraint::All,
};
static CHANNEL_INDEXES_FIELD: [Field; 1] = [f(0, "ChannelIndexes", &INDEXES, "M")];
static APPS_FIELD: [Field; 1] = [f(0, "Applications", &APPS, "M")];
static WINDOW_FIELD: [Field; 1] = [f(0, "TimeWindow", &WINDOW, "M")];
static WINDOW_INDEXES_FIELD: [Field; 1] = [f(0, "TimeWindowIndexes", &INDEXES, "M")];

const fn manage(
    id: u32,
    name: &'static str,
    fields: &'static [Field],
    conformance: &'static str,
) -> CommandDef {
    CommandDef::request(id, name, Response::Status, fields, conformance)
        .privilege(Privilege::Manage)
}

static COMMANDS: [CommandDef; 17] = [
    manage(cmd::UPDATE_PIN, "UpdatePIN", &UPDATE_PIN_FIELDS, "PM").timed(),
    CommandDef::request(
        cmd::RESET_PIN,
        "ResetPIN",
        Response::Command(cmd::RESET_PIN_RESPONSE),
        &[],
        "PM",
    )
    .privilege(Privilege::Administer)
    .timed(),
    CommandDef::response(
        cmd::RESET_PIN_RESPONSE,
        "ResetPINResponse",
        &RESET_PIN_RESPONSE_FIELDS,
        "PM",
    ),
    manage(cmd::ENABLE, "Enable", &[], "M").timed(),
    manage(cmd::DISABLE, "Disable", &[], "M").timed(),
    CommandDef::request(
        cmd::ADD_BONUS_TIME,
        "AddBonusTime",
        Response::Status,
        &BONUS_FIELDS,
        "ST",
    ),
    manage(
        cmd::SET_SCREEN_DAILY_TIME,
        "SetScreenDailyTime",
        &SCREEN_TIME_FIELDS,
        "ST",
    ),
    manage(cmd::BLOCK_UNRATED_CONTENT, "BlockUnratedContent", &[], "BU"),
    manage(
        cmd::UNBLOCK_UNRATED_CONTENT,
        "UnblockUnratedContent",
        &[],
        "BU",
    ),
    manage(
        cmd::SET_ON_DEMAND_RATING_THRESHOLD,
        "SetOnDemandRatingThreshold",
        &RATING_FIELD,
        "OCR",
    ),
    manage(
        cmd::SET_SCHEDULED_CONTENT_RATING_THRESHOLD,
        "SetScheduledContentRatingThreshold",
        &RATING_FIELD,
        "SCR",
    ),
    manage(
        cmd::ADD_BLOCK_CHANNELS,
        "AddBlockChannels",
        &CHANNELS_FIELD,
        "BC",
    ),
    manage(
        cmd::REMOVE_BLOCK_CHANNELS,
        "RemoveBlockChannels",
        &CHANNEL_INDEXES_FIELD,
        "BC",
    ),
    manage(
        cmd::ADD_BLOCK_APPLICATIONS,
        "AddBlockApplications",
        &APPS_FIELD,
        "BA",
    ),
    manage(
        cmd::REMOVE_BLOCK_APPLICATIONS,
        "RemoveBlockApplications",
        &APPS_FIELD,
        "BA",
    ),
    manage(
        cmd::SET_BLOCK_CONTENT_TIME_WINDOW,
        "SetBlockContentTimeWindow",
        &WINDOW_FIELD,
        "BTW",
    ),
    manage(
        cmd::REMOVE_BLOCK_CONTENT_TIME_WINDOW,
        "RemoveBlockContentTimeWindow",
        &WINDOW_INDEXES_FIELD,
        "BTW",
    ),
];

static EVENTS: [EventDef; 2] = [
    event_def(
        event::REMAINING_SCREEN_TIME_EXPIRED,
        "RemainingScreenTimeExpired",
        Priority::Info,
        &[],
        "ST",
    ),
    event_def(
        event::ENTERING_BLOCK_CONTENT_TIME_WINDOW,
        "EnteringBlockContentTimeWindow",
        Priority::Info,
        &[],
        "BTW",
    ),
];

/// The cluster definition (App 6.13).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Content Control",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

// ----- data types --------------------------------------------------------

fn text(v: &Value, tag: u8, max: usize) -> Option<String> {
    crate::fields::string(v, tag)
        .filter(|s| s.len() <= max)
        .map(str::to_owned)
}

fn u16_of(v: &Value, tag: u8) -> Option<u16> {
    crate::fields::uint(v, tag).and_then(|n| u16::try_from(n).ok())
}

fn u8_of(v: &Value, tag: u8) -> Option<u8> {
    crate::fields::uint(v, tag).and_then(|n| u8::try_from(n).ok())
}

fn entries(v: &Value) -> Option<&[Element]> {
    match v {
        Value::Array(e) | Value::List(e) => Some(e),
        _ => None,
    }
}

fn list<T>(v: &Value, each: impl Fn(&Value) -> Option<T>) -> Option<Vec<T>> {
    entries(v)?.iter().map(|e| each(&e.value)).collect()
}

fn array<'a, T: 'a>(items: impl IntoIterator<Item = &'a T>, enc: impl Fn(&T) -> Value) -> Value {
    Value::Array(
        items
            .into_iter()
            .map(|x| Element::anonymous(enc(x)))
            .collect(),
    )
}

/// A rating level of a rating system (RatingNameStruct, App 6.13.5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RatingName {
    /// RatingName: the level's name, at most 8 bytes ("PG-13", say).
    pub name: String,
    /// RatingNameDesc: a description to show, at most 64 bytes.
    pub description: Option<String>,
}

impl RatingName {
    /// A rating by name, without a description.
    pub fn new(name: &str) -> Self {
        Self {
            name: name.into(),
            description: None,
        }
    }

    /// With a description.
    pub fn described(name: &str, description: &str) -> Self {
        Self {
            name: name.into(),
            description: Some(description.into()),
        }
    }

    /// As TLV.
    pub fn encode(&self) -> Value {
        let mut s = vec![ctx(0, Value::Utf8(self.name.clone()))];
        if let Some(d) = &self.description {
            s.push(ctx(1, Value::Utf8(d.clone())));
        }
        Value::Structure(s)
    }

    /// From TLV, within the lengths allowed.
    pub fn decode(v: &Value) -> Option<Self> {
        Some(Self {
            name: text(v, 0, RATING_NAME_MAX)?,
            description: match crate::fields::get(v, 1) {
                None => None,
                Some(_) => Some(text(v, 1, RATING_DESC_MAX)?),
            },
        })
    }
}

/// A blocked channel (BlockChannelStruct, App 6.13.5.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockChannel {
    /// BlockChannelIndex: assigned by the node; null in a request.
    pub index: Option<u16>,
    /// MajorNumber: 0 for a channel without numbers (over the top).
    pub major: u16,
    /// MinorNumber: 0 for a channel without numbers.
    pub minor: u16,
    /// Identifier: the channel's unique identifier, for one without
    /// numbers in particular.
    pub identifier: Option<String>,
}

impl BlockChannel {
    /// A channel by its numbers, as a request names it (index null).
    pub fn numbered(major: u16, minor: u16) -> Self {
        Self {
            index: None,
            major,
            minor,
            identifier: None,
        }
    }

    /// A channel without numbers, by its identifier (index null).
    pub fn identified(identifier: &str) -> Self {
        Self {
            index: None,
            major: 0,
            minor: 0,
            identifier: Some(identifier.into()),
        }
    }

    /// As TLV.
    pub fn encode(&self) -> Value {
        let mut s = vec![
            ctx(0, super::opt_u(self.index)),
            ctx(1, Value::Unsigned(self.major.into())),
            ctx(2, Value::Unsigned(self.minor.into())),
        ];
        if let Some(i) = &self.identifier {
            s.push(ctx(3, Value::Utf8(i.clone())));
        }
        Value::Structure(s)
    }

    /// From TLV.
    pub fn decode(v: &Value) -> Option<Self> {
        Some(Self {
            index: match crate::fields::get(v, 0)? {
                Value::Null => None,
                Value::Unsigned(n) => Some(u16::try_from(*n).ok()?),
                _ => return None,
            },
            major: u16_of(v, 1)?,
            minor: u16_of(v, 2)?,
            identifier: match crate::fields::get(v, 3) {
                None => None,
                Some(Value::Utf8(s)) => Some(s.clone()),
                Some(_) => return None,
            },
        })
    }

    /// Whether the two name the same channel, whatever their indexes: the
    /// same numbers, and the same Identifier when both give one (a
    /// channel named by its numbers once and with its Identifier as well
    /// another time is still the one channel).
    pub fn same_channel(&self, other: &Self) -> bool {
        (self.major, self.minor) == (other.major, other.minor)
            && match (&self.identifier, &other.identifier) {
                (Some(a), Some(b)) => a == b,
                _ => true,
            }
    }

    /// Whether the channel is named at all: by its numbers or by its
    /// identifier.
    fn identifiable(&self) -> bool {
        self.major != 0
            || self.minor != 0
            || self.identifier.as_ref().is_some_and(|i| !i.is_empty())
    }
}

/// An application (AppInfoStruct, App 6.13.5.4).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AppInfo {
    /// CatalogVendorID: the vendor ID of the catalog; 0 for the DIAL
    /// registry.
    pub catalog_vendor_id: u16,
    /// ApplicationID, unique within the catalog.
    pub application_id: String,
}

impl AppInfo {
    /// An application of a catalog.
    pub fn new(catalog_vendor_id: u16, application_id: &str) -> Self {
        Self {
            catalog_vendor_id,
            application_id: application_id.into(),
        }
    }

    /// As TLV.
    pub fn encode(&self) -> Value {
        Value::Structure(vec![
            ctx(0, Value::Unsigned(self.catalog_vendor_id.into())),
            ctx(1, Value::Utf8(self.application_id.clone())),
        ])
    }

    /// From TLV.
    pub fn decode(v: &Value) -> Option<Self> {
        Some(Self {
            catalog_vendor_id: u16_of(v, 0)?,
            application_id: crate::fields::string(v, 1)?.to_owned(),
        })
    }
}

/// A period of a day (TimePeriodStruct, App 6.13.5.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimePeriod {
    /// StartHour, 0 to 23.
    pub start_hour: u8,
    /// StartMinute, 0 to 59.
    pub start_minute: u8,
    /// EndHour, 0 to 23, not before StartHour.
    pub end_hour: u8,
    /// EndMinute, 0 to 59; after StartMinute in the same hour.
    pub end_minute: u8,
}

impl TimePeriod {
    /// From `start` to `end`, each as (hour, minute).
    pub fn new(start: (u8, u8), end: (u8, u8)) -> Self {
        Self {
            start_hour: start.0,
            start_minute: start.1,
            end_hour: end.0,
            end_minute: end.1,
        }
    }

    /// The first minute of the day it covers.
    pub fn start(&self) -> u16 {
        u16::from(self.start_hour) * 60 + u16::from(self.start_minute)
    }

    /// Whether the period is a valid one: hours and minutes in range, and
    /// ending after it starts (App 6.13.5.6.3, 6.13.5.6.4).
    pub fn valid(&self) -> bool {
        self.start_hour <= 23
            && self.end_hour <= 23
            && self.start_minute <= 59
            && self.end_minute <= 59
            && (self.end_hour > self.start_hour
                || (self.end_hour == self.start_hour && self.end_minute > self.start_minute))
    }

    /// Whether it covers the minute `m` of the day: from its start up to
    /// its end, and to the end of the day when it ends at 23:59.
    pub fn covers(&self, m: u16) -> bool {
        let end = u16::from(self.end_hour) * 60 + u16::from(self.end_minute);
        m >= self.start() && (m < end || end == 23 * 60 + 59)
    }

    /// As TLV.
    pub fn encode(&self) -> Value {
        Value::Structure(vec![
            ctx(0, Value::Unsigned(self.start_hour.into())),
            ctx(1, Value::Unsigned(self.start_minute.into())),
            ctx(2, Value::Unsigned(self.end_hour.into())),
            ctx(3, Value::Unsigned(self.end_minute.into())),
        ])
    }

    /// From TLV.
    pub fn decode(v: &Value) -> Option<Self> {
        Some(Self {
            start_hour: u8_of(v, 0)?,
            start_minute: u8_of(v, 1)?,
            end_hour: u8_of(v, 2)?,
            end_minute: u8_of(v, 3)?,
        })
    }
}

/// Days of the week (DayOfWeekBitmap, App 6.13.5.1).
pub mod days {
    #![allow(missing_docs)]
    pub const SUNDAY: u8 = 1 << 0;
    pub const MONDAY: u8 = 1 << 1;
    pub const TUESDAY: u8 = 1 << 2;
    pub const WEDNESDAY: u8 = 1 << 3;
    pub const THURSDAY: u8 = 1 << 4;
    pub const FRIDAY: u8 = 1 << 5;
    pub const SATURDAY: u8 = 1 << 6;
    /// Every day.
    pub const ALL: u8 = 0x7F;
}

/// A time window in which content is blocked (TimeWindowStruct, App
/// 6.13.5.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimeWindow {
    /// TimeWindowIndex: assigned by the node; null in a request for a new
    /// window.
    pub index: Option<u16>,
    /// DayOfWeek: the days it applies on ([`days`]).
    pub days: u8,
    /// TimePeriod: the periods of those days.
    pub periods: Vec<TimePeriod>,
}

impl TimeWindow {
    /// A new window (index null).
    pub fn new(days: u8, periods: Vec<TimePeriod>) -> Self {
        Self {
            index: None,
            days,
            periods,
        }
    }

    /// Whether the window is well formed: some day, only the seven days,
    /// some period, and every period valid.
    pub fn valid(&self) -> bool {
        self.days != 0
            && self.days & !days::ALL == 0
            && !self.periods.is_empty()
            && self.periods.iter().all(TimePeriod::valid)
    }

    /// Whether it covers minute `m` of weekday `d` (Sunday 0).
    pub fn covers(&self, d: u8, m: u16) -> bool {
        self.days & (1 << d) != 0 && self.periods.iter().any(|p| p.covers(m))
    }

    /// As TLV.
    pub fn encode(&self) -> Value {
        Value::Structure(vec![
            ctx(0, super::opt_u(self.index)),
            ctx(1, Value::Unsigned(self.days.into())),
            ctx(2, array(&self.periods, TimePeriod::encode)),
        ])
    }

    /// From TLV.
    pub fn decode(v: &Value) -> Option<Self> {
        Some(Self {
            index: match crate::fields::get(v, 0)? {
                Value::Null => None,
                Value::Unsigned(n) => Some(u16::try_from(*n).ok()?),
                _ => return None,
            },
            days: u8_of(v, 1)?,
            periods: list(crate::fields::get(v, 2)?, TimePeriod::decode)?,
        })
    }
}

/// What ResetPIN sets the PIN to (App 6.13.8.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PinReset {
    /// Back to the device's default PIN, which the user may also learn
    /// out of band.
    Default(String),
    /// A new random PIN of six digits.
    Random,
}

/// What the media device is to do, after a Content Control command or
/// as its time windows begin.
#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    /// Content Control was turned on (true) or off (Enable, Disable).
    Enabled(bool),
    /// The PIN is now this one (UpdatePIN, ResetPIN): for the device's
    /// own menus.
    Pin(String),
    /// Add this many seconds to the remaining screen time of today
    /// (AddBonusTime).
    AddBonusTime(u32),
    /// The screen time allowed each day, in seconds (SetScreenDailyTime).
    ScreenDailyTime(u32),
    /// Block unrated content (true) or allow it (BlockUnratedContent,
    /// UnblockUnratedContent).
    BlockUnrated(bool),
    /// The threshold for on-demand content: the device blocks content
    /// rated at it or above, and makes the user aware of what the setting
    /// does not cover (SetOnDemandRatingThreshold).
    OnDemandRatingThreshold(String),
    /// The threshold for scheduled content, likewise
    /// (SetScheduledContentRatingThreshold).
    ScheduledContentRatingThreshold(String),
    /// The channels blocked now, with their indexes (AddBlockChannels,
    /// RemoveBlockChannels).
    BlockChannels(Vec<BlockChannel>),
    /// The applications blocked now (AddBlockApplications,
    /// RemoveBlockApplications).
    BlockApplications(Vec<AppInfo>),
    /// The time windows of blocked content now, with their indexes
    /// (SetBlockContentTimeWindow, RemoveBlockContentTimeWindow).
    BlockContentTimeWindow(Vec<TimeWindow>),
    /// The remaining screen time of today ran out: end what is playing.
    ScreenTimeExpired,
    /// A time window began while Content Control is on: block what is
    /// playing.
    EnteringBlockContentTimeWindow {
        /// The window's TimeWindowIndex.
        index: u16,
    },
}

/// A Content Control cluster's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// FeatureMap ([`feature`]).
    pub features: u32,
    /// Enabled at first start.
    pub enabled: bool,
    /// The PIN at first start: with PM, the device's default PIN (needed);
    /// without PM, a PIN given to the device out of band, which lets a
    /// client with Operate privilege add bonus time (App 6.13.8.6).
    pub pin: Option<String>,
    /// What ResetPIN does, with PM.
    pub pin_reset: PinReset,
    /// OnDemandRatings, with OCR: the rating system of the region the
    /// device was set up in, youngest viewers first.
    pub on_demand_ratings: Vec<RatingName>,
    /// OnDemandRatingThreshold at first start, one of the ratings.
    pub on_demand_threshold: String,
    /// ScheduledContentRatings, with SCR, youngest viewers first.
    pub scheduled_ratings: Vec<RatingName>,
    /// ScheduledContentRatingThreshold at first start.
    pub scheduled_threshold: String,
    /// ScreenDailyTime at first start, in seconds, with ST.
    pub screen_daily_time: u32,
    /// RemainingScreenTime at first start, with ST.
    pub remaining_screen_time: u32,
    /// BlockUnrated at first start, with BU.
    pub block_unrated: bool,
    /// BlockChannelList at first start, with BC (indexes set).
    pub block_channels: Vec<BlockChannel>,
    /// BlockApplicationList at first start, with BA.
    pub block_applications: Vec<AppInfo>,
    /// BlockContentTimeWindow at first start, with BTW (indexes set).
    pub time_windows: Vec<TimeWindow>,
    /// The applications installed, when the device knows them: one not
    /// among them cannot be blocked (UnidentifiableApplication). `None`
    /// takes any.
    pub installed_applications: Option<Vec<AppInfo>>,
}

impl Config {
    /// With these features and nothing set: off, no PIN, an empty rating
    /// system, two hours of screen time a day.
    pub fn new(features: u32) -> Self {
        Self {
            features,
            enabled: false,
            pin: None,
            pin_reset: PinReset::Random,
            on_demand_ratings: Vec::new(),
            on_demand_threshold: String::new(),
            scheduled_ratings: Vec::new(),
            scheduled_threshold: String::new(),
            screen_daily_time: 7200,
            remaining_screen_time: 7200,
            block_unrated: false,
            block_channels: Vec::new(),
            block_applications: Vec::new(),
            time_windows: Vec::new(),
            installed_applications: None,
        }
    }

    /// Every feature, the default PIN `pin`, and the MPAA ratings for
    /// on-demand and the US TV ratings for scheduled content.
    pub fn all(pin: &str) -> Self {
        let mpaa = ["G", "PG", "PG-13", "R", "NC-17"];
        let tv = ["TV-Y", "TV-Y7", "TV-G", "TV-PG", "TV-14", "TV-MA"];
        Self {
            pin: Some(pin.into()),
            pin_reset: PinReset::Default(pin.into()),
            on_demand_ratings: mpaa.iter().map(|r| RatingName::new(r)).collect(),
            on_demand_threshold: "R".into(),
            scheduled_ratings: tv.iter().map(|r| RatingName::new(r)).collect(),
            scheduled_threshold: "TV-14".into(),
            ..Self::new(feature::ALL)
        }
    }
}

/// Whether a PIN is one a user can type: one to six digits.
pub fn pin_ok(pin: &str) -> bool {
    (1..=PIN_MAX).contains(&pin.len()) && pin.bytes().all(|b| b.is_ascii_digit())
}

/// Whether content rated `rating` (`None` when unrated) is to be blocked
/// under a threshold of a rating system listed youngest viewers first, as
/// a media device decides with Content Control on: a rating at the
/// threshold or above is blocked; unrated content, or content rated in
/// another system, is blocked when BlockUnrated is set.
pub fn rating_blocked(
    ratings: &[RatingName],
    threshold: &str,
    rating: Option<&str>,
    block_unrated: bool,
) -> bool {
    let Some(rating) = rating else {
        return block_unrated;
    };
    let at = |r: &str| ratings.iter().position(|x| x.name == r);
    match (at(rating), at(threshold)) {
        (Some(r), Some(t)) => r >= t,
        // No threshold set: nothing is blocked by rating.
        (_, None) => false,
        (None, Some(_)) => block_unrated,
    }
}

/// Whether a rating list is one the cluster allows: every name within 8
/// bytes and unique, every description within 64.
fn ratings_ok(r: &[RatingName]) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    r.iter().all(|x| {
        x.name.len() <= RATING_NAME_MAX
            && x.description
                .as_ref()
                .is_none_or(|d| d.len() <= RATING_DESC_MAX)
            && seen.insert(x.name.as_str())
    })
}

/// A threshold the rating list allows: one of the ratings, or empty when
/// there are none.
fn threshold_ok(r: &[RatingName], t: &str) -> bool {
    if r.is_empty() {
        t.is_empty()
    } else {
        r.iter().any(|x| x.name == t)
    }
}

/// Whether the windows can stand together: at most seven, each valid,
/// indexes set and unique, and no day in two of them.
fn windows_ok(w: &[TimeWindow]) -> bool {
    let mut days = 0u8;
    let mut seen = std::collections::BTreeSet::new();
    w.len() <= 7
        && w.iter().all(|x| {
            let ok = x.valid() && x.days & days == 0 && x.index.is_some_and(|i| seen.insert(i));
            days |= x.days;
            ok
        })
}

fn channels_ok(c: &[BlockChannel]) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    c.iter().all(|x| x.index.is_some_and(|i| seen.insert(i)))
}

fn fail(code: u8) -> Invoked {
    Invoked::Status(StatusIB::cluster(code))
}

/// The next free index after `from`, not among `used`.
fn next_index(from: u16, used: &[u16]) -> u16 {
    let mut i = from;
    while used.contains(&i) {
        i = i.wrapping_add(1);
    }
    i
}

#[derive(Clone)]
pub(crate) struct ContentControl {
    config: Config,
    enabled: bool,
    pin: Option<String>,
    on_demand_ratings: Vec<RatingName>,
    on_demand_threshold: String,
    scheduled_ratings: Vec<RatingName>,
    scheduled_threshold: String,
    screen_daily_time: u32,
    remaining: u32,
    block_unrated: bool,
    channels: Vec<BlockChannel>,
    applications: Vec<AppInfo>,
    windows: Vec<TimeWindow>,
    /// The index the next blocked channel or time window is given.
    next_channel: u16,
    next_window: u16,
    /// The PIN a ResetPIN handed to the thing chose, for the run on
    /// completion to set the same.
    pending_pin: Option<String>,
    /// The channels of the endpoint's Channel cluster (its ChannelList),
    /// when it has one listing them.
    channel_list: Option<Vec<(u16, u16, Option<String>)>>,
    has_channel_cluster: bool,
    clock: Option<WallClock>,
    /// The System Time up to which window starts were looked at;
    /// unknown until the node first takes the device's changes.
    checked: Option<u64>,
}

impl ContentControl {
    fn has(&self, f: u32) -> bool {
        self.config.features & f != 0
    }

    fn set<T: PartialEq>(field: &mut T, v: T, at: u32, out: &mut Out) {
        if *field != v {
            *field = v;
            out.changed.push((ID, at));
            out.persist = true;
        }
    }

    fn act(&self, a: Action, out: &mut Out) {
        out.effects.push(Effect::ContentControl(a));
    }

    fn fresh_pin(&self) -> String {
        match &self.config.pin_reset {
            PinReset::Default(p) => p.clone(),
            PinReset::Random => {
                let mut d = weft_crypto::Drbg::new(b"weft content control pin");
                let mut b = [0u8; 4];
                d.generate(&mut b, &[]);
                format!("{:06}", u32::from_le_bytes(b) % 1_000_000)
            }
        }
    }

    fn set_remaining(&mut self, v: u32, out: &mut Out) {
        let was = self.remaining;
        Self::set(&mut self.remaining, v, attr::REMAINING_SCREEN_TIME, out);
        if was > 0 && v == 0 {
            out.effects
                .push(Effect::ContentControl(Action::ScreenTimeExpired));
            out.events.push((
                ID,
                event::REMAINING_SCREEN_TIME_EXPIRED,
                Priority::Info,
                Value::Structure(Vec::new()),
            ));
        }
    }

    fn set_channels(&mut self, c: Vec<BlockChannel>, out: &mut Out) {
        if let Some(m) = c.iter().filter_map(|x| x.index).max() {
            self.next_channel = self.next_channel.max(m.wrapping_add(1));
        }
        Self::set(&mut self.channels, c, attr::BLOCK_CHANNEL_LIST, out);
    }

    fn set_windows(&mut self, w: Vec<TimeWindow>, out: &mut Out) {
        if let Some(m) = w.iter().filter_map(|x| x.index).max() {
            self.next_window = self.next_window.max(m.wrapping_add(1));
        }
        Self::set(&mut self.windows, w, attr::BLOCK_CONTENT_TIME_WINDOW, out);
    }

    /// Whether a channel is one the device has: on its Channel cluster's
    /// list when it has one, and named by numbers or identifier.
    fn channel_valid(&self, c: &BlockChannel) -> bool {
        if !c.identifiable() {
            return false;
        }
        match &self.channel_list {
            None => true,
            Some(l) => l.iter().any(|(major, minor, id)| {
                (*major, *minor) == (c.major, c.minor)
                    && (c.identifier.is_none() || c.identifier == *id)
            }),
        }
    }

    /// The seconds left of the local day, with a wall clock.
    fn left_today(&self, now: u64) -> Option<u32> {
        let c = self.clock?;
        let (_, minute) = c.local(now);
        let into = u64::from(minute) * 60_000 + c.ms_into_minute(now);
        Some(((86_400_000 - into) / 1000) as u32)
    }

    /// The System Time of the first window start after `after`, with a
    /// wall clock: the index of its window and when.
    fn next_start(&self, after: u64) -> Option<(u16, u64)> {
        let c = self.clock?;
        if self.windows.is_empty() {
            return None;
        }
        let (d, m) = c.local(after);
        // The start of the current minute, in System Time.
        let minute0 = after - c.ms_into_minute(after);
        let mut best: Option<(u16, u64)> = None;
        for ahead in 0..=7u64 {
            let wd = ((u64::from(d) + ahead) % 7) as u8;
            for w in &self.windows {
                if w.days & (1 << wd) == 0 {
                    continue;
                }
                for p in &w.periods {
                    let delta = ahead as i64 * 1440 + i64::from(p.start()) - i64::from(m);
                    let at = minute0 as i64 + delta * 60_000;
                    if at > after as i64 && best.is_none_or(|(_, b)| (at as u64) < b) {
                        best = Some((w.index.unwrap_or(0), at as u64));
                    }
                }
            }
        }
        best
    }

    /// Whether content is blocked now: Content Control is on and a time
    /// window covers now, or no screen time is left.
    pub(crate) fn blocking(&self, now: u64) -> bool {
        if !self.enabled {
            return false;
        }
        let windowed = self.has(feature::BLOCK_CONTENT_TIME_WINDOW)
            && self.clock.is_some_and(|c| {
                let (d, m) = c.local(now);
                self.windows.iter().any(|w| w.covers(d, m))
            });
        windowed || (self.has(feature::SCREEN_TIME) && self.remaining == 0)
    }

    fn check_pin(&self, given: Option<&str>) -> bool {
        matches!((given, &self.pin), (Some(g), Some(p)) if g == p)
    }

    fn rating(&mut self, fields: &Value, scheduled: bool, out: &mut Out) -> Invoked {
        let Some(r) = text(fields, 0, RATING_NAME_MAX) else {
            return status(Status::INVALID_COMMAND);
        };
        let list = if scheduled {
            &self.scheduled_ratings
        } else {
            &self.on_demand_ratings
        };
        if !list.iter().any(|x| x.name == r) {
            return fail(status_code::INVALID_RATING);
        }
        if scheduled {
            Self::set(
                &mut self.scheduled_threshold,
                r.clone(),
                attr::SCHEDULED_CONTENT_RATING_THRESHOLD,
                out,
            );
            self.act(Action::ScheduledContentRatingThreshold(r), out);
        } else {
            Self::set(
                &mut self.on_demand_threshold,
                r.clone(),
                attr::ON_DEMAND_RATING_THRESHOLD,
                out,
            );
            self.act(Action::OnDemandRatingThreshold(r), out);
        }
        status(Status::SUCCESS)
    }

    fn add_channels(&mut self, fields: &Value, out: &mut Out) -> Invoked {
        let Some(asked) = crate::fields::get(fields, 0).and_then(|v| list(v, BlockChannel::decode))
        else {
            return status(Status::INVALID_COMMAND);
        };
        if asked.iter().any(|c| c.index.is_some()) {
            return status(Status::CONSTRAINT_ERROR);
        }
        if !asked.iter().all(|c| self.channel_valid(c)) {
            return fail(status_code::INVALID_CHANNEL);
        }
        let mut list = self.channels.clone();
        let mut added = false;
        for mut c in asked {
            if list.iter().any(|x| x.same_channel(&c)) {
                continue;
            }
            let used: Vec<u16> = list.iter().filter_map(|x| x.index).collect();
            let i = next_index(self.next_channel, &used);
            self.next_channel = i.wrapping_add(1);
            c.index = Some(i);
            list.push(c);
            added = true;
        }
        if !added {
            return fail(status_code::CHANNEL_ALREADY_EXIST);
        }
        self.set_channels(list.clone(), out);
        self.act(Action::BlockChannels(list), out);
        status(Status::SUCCESS)
    }

    fn remove_channels(&mut self, fields: &Value, out: &mut Out) -> Invoked {
        let Some(gone) = crate::fields::get(fields, 0)
            .and_then(|v| list(v, |e| super::uint(e).and_then(|n| u16::try_from(n).ok())))
        else {
            return status(Status::INVALID_COMMAND);
        };
        if !gone
            .iter()
            .all(|i| self.channels.iter().any(|c| c.index == Some(*i)))
        {
            return fail(status_code::CHANNEL_NOT_EXIST);
        }
        let mut list = self.channels.clone();
        list.retain(|c| !c.index.is_some_and(|i| gone.contains(&i)));
        self.set_channels(list.clone(), out);
        self.act(Action::BlockChannels(list), out);
        status(Status::SUCCESS)
    }

    fn add_applications(&mut self, fields: &Value, out: &mut Out) -> Invoked {
        let Some(asked) = crate::fields::get(fields, 0).and_then(|v| list(v, AppInfo::decode))
        else {
            return status(Status::INVALID_COMMAND);
        };
        if let Some(installed) = &self.config.installed_applications
            && !asked.iter().all(|a| installed.contains(a))
        {
            return fail(status_code::UNIDENTIFIABLE_APPLICATION);
        }
        let mut list = self.applications.clone();
        let before = list.len();
        for a in asked {
            if !list.contains(&a) {
                list.push(a);
            }
        }
        if list.len() == before {
            return fail(status_code::APPLICATION_ALREADY_EXIST);
        }
        Self::set(
            &mut self.applications,
            list.clone(),
            attr::BLOCK_APPLICATION_LIST,
            out,
        );
        self.act(Action::BlockApplications(list), out);
        status(Status::SUCCESS)
    }

    fn remove_applications(&mut self, fields: &Value, out: &mut Out) -> Invoked {
        let Some(gone) = crate::fields::get(fields, 0).and_then(|v| list(v, AppInfo::decode))
        else {
            return status(Status::INVALID_COMMAND);
        };
        if !gone.iter().all(|a| self.applications.contains(a)) {
            return fail(status_code::APPLICATION_NOT_EXIST);
        }
        let mut list = self.applications.clone();
        list.retain(|a| !gone.contains(a));
        Self::set(
            &mut self.applications,
            list.clone(),
            attr::BLOCK_APPLICATION_LIST,
            out,
        );
        self.act(Action::BlockApplications(list), out);
        status(Status::SUCCESS)
    }

    fn set_window(&mut self, fields: &Value, now: u64, out: &mut Out) -> Invoked {
        let Some(mut w) = crate::fields::get(fields, 0).and_then(TimeWindow::decode) else {
            return status(Status::INVALID_COMMAND);
        };
        if !w.valid() {
            return status(Status::CONSTRAINT_ERROR);
        }
        let mut list = self.windows.clone();
        match w.index {
            None => {
                if list
                    .iter()
                    .any(|x| x.days == w.days && x.periods == w.periods)
                {
                    return fail(status_code::TIME_WINDOW_ALREADY_EXIST);
                }
                let used: Vec<u16> = list.iter().filter_map(|x| x.index).collect();
                let i = next_index(self.next_window, &used);
                self.next_window = i.wrapping_add(1);
                w.index = Some(i);
                list.push(w);
            }
            Some(i) => match list.iter_mut().find(|x| x.index == Some(i)) {
                Some(x) => *x = w,
                None => return fail(status_code::TIME_WINDOW_NOT_EXIST),
            },
        }
        // One entry for a day at most: a window sharing a day with
        // another is refused.
        if !windows_ok(&list) {
            return status(Status::CONSTRAINT_ERROR);
        }
        self.set_windows(list.clone(), out);
        self.checked = Some(self.checked.map_or(now, |c| c.max(now)));
        self.act(Action::BlockContentTimeWindow(list), out);
        status(Status::SUCCESS)
    }

    fn remove_windows(&mut self, fields: &Value, out: &mut Out) -> Invoked {
        let Some(gone) = crate::fields::get(fields, 0)
            .and_then(|v| list(v, |e| super::uint(e).and_then(|n| u16::try_from(n).ok())))
        else {
            return status(Status::INVALID_COMMAND);
        };
        if !gone
            .iter()
            .all(|i| self.windows.iter().any(|w| w.index == Some(*i)))
        {
            return fail(status_code::TIME_WINDOW_NOT_EXIST);
        }
        let mut list = self.windows.clone();
        list.retain(|w| !w.index.is_some_and(|i| gone.contains(&i)));
        self.set_windows(list.clone(), out);
        self.act(Action::BlockContentTimeWindow(list), out);
        status(Status::SUCCESS)
    }

    fn bonus(&mut self, fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        let pin = match crate::fields::get(fields, 0) {
            None => None,
            Some(Value::Utf8(s)) => Some(s.as_str()),
            Some(_) => return status(Status::INVALID_COMMAND),
        };
        let bonus = match crate::fields::get(fields, 1) {
            None => BONUS_TIME_FALLBACK_S,
            Some(v) => match super::uint(v).and_then(|n| u32::try_from(n).ok()) {
                Some(n) => n,
                None => return status(Status::INVALID_COMMAND),
            },
        };
        // Manage or more may add time without the PIN; Operate needs it,
        // and without PM only a PIN given out of band can match.
        if !call.granted.contains(Privilege::Manage) && !self.check_pin(pin) {
            return fail(status_code::INVALID_PIN_CODE);
        }
        if self.left_today(call.now).is_some_and(|l| bonus > l) {
            return status(Status::CONSTRAINT_ERROR);
        }
        let Some(total) = self.remaining.checked_add(bonus).filter(|t| *t <= DAY_S) else {
            return status(Status::CONSTRAINT_ERROR);
        };
        self.set_remaining(total, out);
        self.act(Action::AddBonusTime(bonus), out);
        status(Status::SUCCESS)
    }

    fn read_value(&self, attribute: u32) -> Option<Value> {
        Some(match attribute {
            attr::ENABLED => Value::Bool(self.enabled),
            attr::ON_DEMAND_RATINGS => array(&self.on_demand_ratings, RatingName::encode),
            attr::ON_DEMAND_RATING_THRESHOLD => Value::Utf8(self.on_demand_threshold.clone()),
            attr::SCHEDULED_CONTENT_RATINGS => array(&self.scheduled_ratings, RatingName::encode),
            attr::SCHEDULED_CONTENT_RATING_THRESHOLD => {
                Value::Utf8(self.scheduled_threshold.clone())
            }
            attr::SCREEN_DAILY_TIME => Value::Unsigned(self.screen_daily_time.into()),
            attr::REMAINING_SCREEN_TIME => Value::Unsigned(self.remaining.into()),
            attr::BLOCK_UNRATED => Value::Bool(self.block_unrated),
            attr::BLOCK_CHANNEL_LIST => array(&self.channels, BlockChannel::encode),
            attr::BLOCK_APPLICATION_LIST => array(&self.applications, AppInfo::encode),
            attr::BLOCK_CONTENT_TIME_WINDOW => array(&self.windows, TimeWindow::encode),
            _ => return None,
        })
    }

    fn feature_of(attribute: u32) -> u32 {
        match attribute {
            attr::ON_DEMAND_RATINGS | attr::ON_DEMAND_RATING_THRESHOLD => {
                feature::ON_DEMAND_CONTENT_RATING
            }
            attr::SCHEDULED_CONTENT_RATINGS | attr::SCHEDULED_CONTENT_RATING_THRESHOLD => {
                feature::SCHEDULED_CONTENT_RATING
            }
            attr::SCREEN_DAILY_TIME | attr::REMAINING_SCREEN_TIME => feature::SCREEN_TIME,
            attr::BLOCK_UNRATED => feature::BLOCK_UNRATED,
            attr::BLOCK_CHANNEL_LIST => feature::BLOCK_CHANNELS,
            attr::BLOCK_APPLICATION_LIST => feature::BLOCK_APPLICATIONS,
            attr::BLOCK_CONTENT_TIME_WINDOW => feature::BLOCK_CONTENT_TIME_WINDOW,
            _ => 0,
        }
    }

    /// Takes a value of `attribute` as the thing reports it, or as saved.
    fn take(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        let bad = Status::CONSTRAINT_ERROR;
        let secs = |v: &Value| {
            super::uint(v)
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| *n <= DAY_S)
                .ok_or(bad)
        };
        let boolean = |v: &Value| match v {
            Value::Bool(b) => Ok(*b),
            _ => Err(bad),
        };
        let name = |v: &Value| match v {
            Value::Utf8(s) if s.len() <= RATING_NAME_MAX => Ok(s.clone()),
            _ => Err(bad),
        };
        match attribute {
            attr::ENABLED => Self::set(&mut self.enabled, boolean(value)?, attribute, out),
            attr::ON_DEMAND_RATINGS | attr::SCHEDULED_CONTENT_RATINGS => {
                let r = list(value, RatingName::decode)
                    .filter(|r| ratings_ok(r))
                    .ok_or(bad)?;
                let on_demand = attribute == attr::ON_DEMAND_RATINGS;
                let (field, threshold, at) = if on_demand {
                    (
                        &mut self.on_demand_ratings,
                        &mut self.on_demand_threshold,
                        attr::ON_DEMAND_RATING_THRESHOLD,
                    )
                } else {
                    (
                        &mut self.scheduled_ratings,
                        &mut self.scheduled_threshold,
                        attr::SCHEDULED_CONTENT_RATING_THRESHOLD,
                    )
                };
                // The threshold must stay one of the ratings (App 6.13.7.3,
                // 6.13.7.5): when the new system lacks it, it falls to the
                // strictest rating, for the youngest viewers, until the
                // media device reports or a client sets another.
                let lost = !threshold_ok(&r, threshold);
                let strictest = r.first().map(|x| x.name.clone()).unwrap_or_default();
                Self::set(field, r, attribute, out);
                if lost {
                    Self::set(threshold, strictest.clone(), at, out);
                    self.act(
                        if on_demand {
                            Action::OnDemandRatingThreshold(strictest)
                        } else {
                            Action::ScheduledContentRatingThreshold(strictest)
                        },
                        out,
                    );
                }
            }
            attr::ON_DEMAND_RATING_THRESHOLD => {
                let t = name(value)?;
                if !threshold_ok(&self.on_demand_ratings, &t) {
                    return Err(bad);
                }
                Self::set(&mut self.on_demand_threshold, t, attribute, out);
            }
            attr::SCHEDULED_CONTENT_RATING_THRESHOLD => {
                let t = name(value)?;
                if !threshold_ok(&self.scheduled_ratings, &t) {
                    return Err(bad);
                }
                Self::set(&mut self.scheduled_threshold, t, attribute, out);
            }
            attr::SCREEN_DAILY_TIME => {
                Self::set(&mut self.screen_daily_time, secs(value)?, attribute, out)
            }
            attr::REMAINING_SCREEN_TIME => self.set_remaining(secs(value)?, out),
            attr::BLOCK_UNRATED => {
                Self::set(&mut self.block_unrated, boolean(value)?, attribute, out)
            }
            attr::BLOCK_CHANNEL_LIST => {
                let c = list(value, BlockChannel::decode)
                    .filter(|c| channels_ok(c))
                    .ok_or(bad)?;
                self.set_channels(c, out);
            }
            attr::BLOCK_APPLICATION_LIST => {
                let a = list(value, AppInfo::decode).ok_or(bad)?;
                Self::set(&mut self.applications, a, attribute, out);
            }
            attr::BLOCK_CONTENT_TIME_WINDOW => {
                let w = list(value, TimeWindow::decode)
                    .filter(|w| windows_ok(w))
                    .ok_or(bad)?;
                self.set_windows(w, out);
                self.checked = self.checked.map(|c| c.max(now));
            }
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
        Ok(())
    }

    /// The answer to a command of another cluster on the endpoint that
    /// Content Control forbids now, if it does: playing content or
    /// launching an application while a time window covers now or no
    /// screen time is left, tuning to a
    /// blocked channel, launching a blocked application.
    fn refusal(&self, cluster: u32, command: u32, fields: &Value, now: u64) -> Option<Invoked> {
        use super::{
            application_launcher as al, channel as ch, content_launcher as cl, media_playback as mp,
        };
        if !self.enabled {
            return None;
        }
        let blocked = self.blocking(now);
        match (cluster, command) {
            (mp::ID, mp::cmd::PLAY | mp::cmd::START_OVER | mp::cmd::PREVIOUS | mp::cmd::NEXT)
                if blocked =>
            {
                Some(Invoked::Response(
                    mp::cmd::PLAYBACK_RESPONSE,
                    Value::Structure(vec![ctx(
                        0,
                        Value::Unsigned(mp::playback_status::NOT_ALLOWED.into()),
                    )]),
                ))
            }
            // A window blocks applications as well as content (BTW, App
            // 6.13.4), so launching one is refused too.
            (cl::ID, cl::cmd::LAUNCH_CONTENT | cl::cmd::LAUNCH_URL)
            | (al::ID, al::cmd::LAUNCH_APP)
            | (
                ch::ID,
                ch::cmd::CHANGE_CHANNEL | ch::cmd::CHANGE_CHANNEL_BY_NUMBER | ch::cmd::SKIP_CHANNEL,
            ) if blocked => Some(status(Status::FAILURE)),
            (ch::ID, ch::cmd::CHANGE_CHANNEL_BY_NUMBER) if self.has(feature::BLOCK_CHANNELS) => {
                let n = (u16_of(fields, 0)?, u16_of(fields, 1)?);
                (n != (0, 0) && self.channels.iter().any(|c| (c.major, c.minor) == n))
                    .then(|| status(Status::FAILURE))
            }
            (al::ID, al::cmd::LAUNCH_APP) if self.has(feature::BLOCK_APPLICATIONS) => {
                let app = AppInfo::decode(crate::fields::get(fields, 0)?)?;
                self.applications
                    .contains(&app)
                    .then(|| status(Status::FAILURE))
            }
            _ => None,
        }
    }
}

impl Part for ContentControl {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        InstanceConfig {
            feature_map: self.config.features & feature::ALL,
            ..Default::default()
        }
    }

    /// Known features only; with PM a valid PIN; ratings unique and the
    /// thresholds among them; times within a day; the lists well formed.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let ok = c.features & !feature::ALL == 0
            && c.pin.as_deref().is_none_or(pin_ok)
            && (!self.has(feature::PIN_MANAGEMENT) || c.pin.is_some())
            && match &c.pin_reset {
                PinReset::Default(p) => pin_ok(p),
                PinReset::Random => true,
            }
            && ratings_ok(&c.on_demand_ratings)
            && ratings_ok(&c.scheduled_ratings)
            && threshold_ok(&c.on_demand_ratings, &c.on_demand_threshold)
            && threshold_ok(&c.scheduled_ratings, &c.scheduled_threshold)
            && c.screen_daily_time <= DAY_S
            && c.remaining_screen_time <= DAY_S
            && channels_ok(&c.block_channels)
            && windows_ok(&c.time_windows);
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        let need = Self::feature_of(attribute);
        if need != 0 && !self.has(need) {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        self.read_value(attribute)
            .ok_or(Status::UNSUPPORTED_ATTRIBUTE)
    }

    fn invoke(&mut self, command: u32, fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        let needs = match command {
            cmd::UPDATE_PIN | cmd::RESET_PIN => feature::PIN_MANAGEMENT,
            cmd::ADD_BONUS_TIME | cmd::SET_SCREEN_DAILY_TIME => feature::SCREEN_TIME,
            cmd::BLOCK_UNRATED_CONTENT | cmd::UNBLOCK_UNRATED_CONTENT => feature::BLOCK_UNRATED,
            cmd::SET_ON_DEMAND_RATING_THRESHOLD => feature::ON_DEMAND_CONTENT_RATING,
            cmd::SET_SCHEDULED_CONTENT_RATING_THRESHOLD => feature::SCHEDULED_CONTENT_RATING,
            cmd::ADD_BLOCK_CHANNELS | cmd::REMOVE_BLOCK_CHANNELS => feature::BLOCK_CHANNELS,
            cmd::ADD_BLOCK_APPLICATIONS | cmd::REMOVE_BLOCK_APPLICATIONS => {
                feature::BLOCK_APPLICATIONS
            }
            cmd::SET_BLOCK_CONTENT_TIME_WINDOW | cmd::REMOVE_BLOCK_CONTENT_TIME_WINDOW => {
                feature::BLOCK_CONTENT_TIME_WINDOW
            }
            cmd::ENABLE | cmd::DISABLE => 0,
            _ => return status(Status::UNSUPPORTED_COMMAND),
        };
        if needs != 0 && !self.has(needs) {
            return status(Status::UNSUPPORTED_COMMAND);
        }
        match command {
            cmd::UPDATE_PIN => {
                let (Some(old), Some(new)) = (text(fields, 0, PIN_MAX), text(fields, 1, PIN_MAX))
                else {
                    return status(Status::INVALID_COMMAND);
                };
                if !self.check_pin(Some(&old)) {
                    return fail(status_code::INVALID_PIN_CODE);
                }
                if !pin_ok(&new) {
                    return status(Status::CONSTRAINT_ERROR);
                }
                self.pin = Some(new.clone());
                out.persist = true;
                self.act(Action::Pin(new), out);
                status(Status::SUCCESS)
            }
            cmd::RESET_PIN => {
                let pin = call
                    .completing
                    .then(|| self.pending_pin.take())
                    .flatten()
                    .unwrap_or_else(|| self.fresh_pin());
                if !call.completing {
                    self.pending_pin = Some(pin.clone());
                }
                self.pin = Some(pin.clone());
                out.persist = true;
                self.act(Action::Pin(pin.clone()), out);
                Invoked::Response(
                    cmd::RESET_PIN_RESPONSE,
                    Value::Structure(vec![ctx(0, Value::Utf8(pin))]),
                )
            }
            cmd::ENABLE | cmd::DISABLE => {
                let on = command == cmd::ENABLE;
                Self::set(&mut self.enabled, on, attr::ENABLED, out);
                self.act(Action::Enabled(on), out);
                status(Status::SUCCESS)
            }
            cmd::ADD_BONUS_TIME => self.bonus(fields, call, out),
            cmd::SET_SCREEN_DAILY_TIME => {
                let Some(s) = crate::fields::uint(fields, 0).and_then(|n| u32::try_from(n).ok())
                else {
                    return status(Status::INVALID_COMMAND);
                };
                if s > DAY_S {
                    return status(Status::CONSTRAINT_ERROR);
                }
                Self::set(&mut self.screen_daily_time, s, attr::SCREEN_DAILY_TIME, out);
                self.act(Action::ScreenDailyTime(s), out);
                status(Status::SUCCESS)
            }
            cmd::BLOCK_UNRATED_CONTENT | cmd::UNBLOCK_UNRATED_CONTENT => {
                let on = command == cmd::BLOCK_UNRATED_CONTENT;
                Self::set(&mut self.block_unrated, on, attr::BLOCK_UNRATED, out);
                self.act(Action::BlockUnrated(on), out);
                status(Status::SUCCESS)
            }
            cmd::SET_ON_DEMAND_RATING_THRESHOLD => self.rating(fields, false, out),
            cmd::SET_SCHEDULED_CONTENT_RATING_THRESHOLD => self.rating(fields, true, out),
            cmd::ADD_BLOCK_CHANNELS => self.add_channels(fields, out),
            cmd::REMOVE_BLOCK_CHANNELS => self.remove_channels(fields, out),
            cmd::ADD_BLOCK_APPLICATIONS => self.add_applications(fields, out),
            cmd::REMOVE_BLOCK_APPLICATIONS => self.remove_applications(fields, out),
            cmd::SET_BLOCK_CONTENT_TIME_WINDOW => self.set_window(fields, call.now, out),
            _ => self.remove_windows(fields, out),
        }
    }

    /// Any attribute, as the media device has it.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        let need = Self::feature_of(attribute);
        if need != 0 && !self.has(need) {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        self.take(attribute, value, now, out)
    }

    /// The PIN is the node's own: changed once the thing has it.
    fn keeps(&self, command: u32) -> bool {
        matches!(command, cmd::UPDATE_PIN | cmd::RESET_PIN)
    }

    /// The indexes given and the PIN chosen while the thing acts, so the
    /// next request and the run on completion use the same.
    fn keep_pending(&mut self, ran: &dyn Part) {
        if let Some(r) = ran.as_any().downcast_ref::<Self>() {
            self.next_channel = self.next_channel.max(r.next_channel);
            self.next_window = self.next_window.max(r.next_window);
            self.pending_pin = r.pending_pin.clone();
        }
    }

    fn refuses(&self, cluster: u32, command: u32, fields: &Value, now: u64) -> Option<Invoked> {
        self.refusal(cluster, command, fields, now)
    }

    fn built(&mut self, endpoint_clusters: &[u32], _supported_fabrics: u8) {
        self.has_channel_cluster = endpoint_clusters.contains(&super::channel::ID);
    }

    fn watches_all(&self) -> Vec<(u32, u32)> {
        if self.has_channel_cluster && self.has(feature::BLOCK_CHANNELS) {
            vec![(super::channel::ID, super::channel::attr::CHANNEL_LIST)]
        } else {
            Vec::new()
        }
    }

    fn watched_at(&mut self, _cluster: u32, _attribute: u32, value: &Value, _out: &mut Out) {
        self.channel_list = list(value, |c| {
            Some((
                u16_of(c, 0)?,
                u16_of(c, 1)?,
                crate::fields::string(c, 5).map(str::to_owned),
            ))
        });
    }

    fn set_clock(&mut self, clock: Option<WallClock>, now: Option<u64>, _out: &mut Out) {
        self.clock = clock;
        if let Some(now) = now {
            self.checked = Some(now);
        }
    }

    fn next_due(&self) -> Option<u64> {
        if !self.has(feature::BLOCK_CONTENT_TIME_WINDOW) {
            return None;
        }
        self.next_start(self.checked?).map(|(_, at)| at)
    }

    /// A window begins: with Content Control on, the event, and the
    /// thing blocks what is playing.
    fn tick(&mut self, now: u64, out: &mut Out) {
        if !self.has(feature::BLOCK_CONTENT_TIME_WINDOW) {
            return;
        }
        let Some(mut checked) = self.checked else {
            self.checked = Some(now);
            return;
        };
        while let Some((index, at)) = self.next_start(checked) {
            if at > now {
                break;
            }
            checked = at;
            if self.enabled {
                out.events.push((
                    ID,
                    event::ENTERING_BLOCK_CONTENT_TIME_WINDOW,
                    Priority::Info,
                    Value::Structure(Vec::new()),
                ));
                self.act(Action::EnteringBlockContentTimeWindow { index }, out);
            }
        }
        self.checked = Some(checked.max(now));
    }

    /// Window starts count from the first time the node looks.
    fn poll(&mut self, now: u64, _out: &mut Out) {
        if self.checked.is_none() {
            self.checked = Some(now);
        }
    }

    fn save(&self) -> Option<Value> {
        let mut s: Vec<Element> = [
            attr::ENABLED,
            attr::ON_DEMAND_RATINGS,
            attr::ON_DEMAND_RATING_THRESHOLD,
            attr::SCHEDULED_CONTENT_RATINGS,
            attr::SCHEDULED_CONTENT_RATING_THRESHOLD,
            attr::SCREEN_DAILY_TIME,
            attr::REMAINING_SCREEN_TIME,
            attr::BLOCK_UNRATED,
            attr::BLOCK_CHANNEL_LIST,
            attr::BLOCK_APPLICATION_LIST,
            attr::BLOCK_CONTENT_TIME_WINDOW,
        ]
        .into_iter()
        .filter_map(|a| Some(ctx(a as u8, self.read_value(a)?)))
        .collect();
        s.push(ctx(0x20, self.pin.clone().map_or(Value::Null, Value::Utf8)));
        s.push(ctx(0x21, Value::Unsigned(self.next_channel.into())));
        s.push(ctx(0x22, Value::Unsigned(self.next_window.into())));
        Some(Value::Structure(s))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let mut ignore = Out::default();
        let mut attrs: BTreeMap<u32, Value> = BTreeMap::new();
        for a in 0..=attr::BLOCK_CONTENT_TIME_WINDOW {
            if let Some(v) = crate::fields::get(saved, a as u8) {
                attrs.insert(a, v.clone());
            }
        }
        // Ratings before their thresholds.
        for (a, v) in attrs {
            let _ = self.take(a, &v, 0, &mut ignore);
        }
        match crate::fields::get(saved, 0x20) {
            Some(Value::Utf8(p)) if pin_ok(p) => self.pin = Some(p.clone()),
            Some(Value::Null) => self.pin = None,
            _ => {}
        }
        if let Some(n) = crate::fields::uint(saved, 0x21).and_then(|n| u16::try_from(n).ok()) {
            self.next_channel = self.next_channel.max(n);
        }
        if let Some(n) = crate::fields::uint(saved, 0x22).and_then(|n| u16::try_from(n).ok()) {
            self.next_window = self.next_window.max(n);
        }
        Ok(())
    }
}

impl super::Device {
    /// With a Content Control cluster (App 6.13, provisional).
    pub fn with_content_control(self, config: Config) -> Self {
        let next = |m: Option<u16>| m.map_or(0, |m| m.wrapping_add(1));
        self.with_part(ContentControl {
            enabled: config.enabled,
            pin: config.pin.clone(),
            on_demand_ratings: config.on_demand_ratings.clone(),
            on_demand_threshold: config.on_demand_threshold.clone(),
            scheduled_ratings: config.scheduled_ratings.clone(),
            scheduled_threshold: config.scheduled_threshold.clone(),
            screen_daily_time: config.screen_daily_time,
            remaining: config.remaining_screen_time,
            block_unrated: config.block_unrated,
            channels: config.block_channels.clone(),
            applications: config.block_applications.clone(),
            windows: config.time_windows.clone(),
            next_channel: next(config.block_channels.iter().filter_map(|c| c.index).max()),
            next_window: next(config.time_windows.iter().filter_map(|w| w.index).max()),
            pending_pin: None,
            channel_list: None,
            has_channel_cluster: false,
            clock: None,
            checked: None,
            config,
        })
    }
}
