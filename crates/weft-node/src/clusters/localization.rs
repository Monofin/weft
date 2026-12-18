//! The localization clusters on the root endpoint: Localization
//! Configuration (11.3), Time Format Localization (11.4) and Unit
//! Localization (11.5). Each is present when the vendor configured it;
//! the values clients write are kept across restarts.

use weft_im::engine::model::{ClusterServer, Request, WriteOp};
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, FeatureDef, Privilege, quality,
};
use weft_im::model::types::{Constraint, DataType, EnumValue, Kind};
use weft_im::{Status, StatusIB};
use weft_tlv::{Element, Value};

use super::{Shared, enum8, ev, lock};

/// Localization Configuration cluster ID.
pub const LOCALIZATION_CONFIGURATION: u32 = 0x002B;
/// Time Format Localization cluster ID.
pub const TIME_FORMAT_LOCALIZATION: u32 = 0x002C;
/// Unit Localization cluster ID.
pub const UNIT_LOCALIZATION: u32 = 0x002D;

/// Attribute IDs.
pub mod attr {
    #![allow(missing_docs)]
    // 11.3.4.
    pub const ACTIVE_LOCALE: u32 = 0x0000;
    pub const SUPPORTED_LOCALES: u32 = 0x0001;
    // 11.4.6.
    pub const HOUR_FORMAT: u32 = 0x0000;
    pub const ACTIVE_CALENDAR_TYPE: u32 = 0x0001;
    pub const SUPPORTED_CALENDAR_TYPES: u32 = 0x0002;
    // 11.5.6.
    pub const TEMPERATURE_UNIT: u32 = 0x0000;
    pub const SUPPORTED_TEMPERATURE_UNITS: u32 = 0x0001;
}

/// Feature bits.
pub mod feature {
    /// CalendarFormat (11.4.4).
    pub const CALFMT: u32 = 1 << 0;
    /// TemperatureUnit (11.5.4).
    pub const TEMP: u32 = 1 << 0;
}

const fn st(kind: Kind, constraint: Constraint) -> DataType {
    DataType {
        kind,
        nullable: false,
        constraint,
    }
}

const N: u16 = quality::NON_VOLATILE;
const F: u16 = quality::FIXED;
const V: Option<Privilege> = Some(Privilege::View);
const M: Option<Privilege> = Some(Privilege::Manage);

static LOCALE: DataType = st(Kind::String(None), Constraint::Max(35));
static LOCALES: DataType = st(Kind::List(&LOCALE), Constraint::Max(32));

static LCFG_ATTRIBUTES: [AttributeDef; 2] = [
    AttributeDef::rw(attr::ACTIVE_LOCALE, "ActiveLocale", &LOCALE, "M")
        .access(V, M)
        .q(N),
    AttributeDef::ro(attr::SUPPORTED_LOCALES, "SupportedLocales", &LOCALES, "M").q(F),
];

/// The Localization Configuration cluster definition (11.3).
pub static LCFG_DEF: ClusterDef = ClusterDef {
    id: LOCALIZATION_CONFIGURATION,
    name: "LocalizationConfiguration",
    revision: 1,
    classification: Classification::Utility,
    quality: 0,
    features: &[],
    attributes: &LCFG_ATTRIBUTES,
    commands: &[],
    events: &[],
};

static HOUR_VALUES: [EnumValue; 3] = [
    ev(0, "12hr", "M"),
    ev(1, "24hr", "M"),
    ev(255, "UseActiveLocale", "M"),
];
static HOUR: DataType = enum8(&HOUR_VALUES);
static CALENDAR_VALUES: [EnumValue; 13] = [
    ev(0, "Buddhist", "O.a+"),
    ev(1, "Chinese", "O.a+"),
    ev(2, "Coptic", "O.a+"),
    ev(3, "Ethiopian", "O.a+"),
    ev(4, "Gregorian", "O.a+"),
    ev(5, "Hebrew", "O.a+"),
    ev(6, "Indian", "O.a+"),
    ev(7, "Islamic", "O.a+"),
    ev(8, "Japanese", "O.a+"),
    ev(9, "Korean", "O.a+"),
    ev(10, "Persian", "O.a+"),
    ev(11, "Taiwanese", "O.a+"),
    ev(255, "UseActiveLocale", "O.a+"),
];
static CALENDAR: DataType = enum8(&CALENDAR_VALUES);
static CALENDARS: DataType = st(Kind::List(&CALENDAR), Constraint::Desc);

static LTIME_FEATURES: [FeatureDef; 1] = [FeatureDef {
    bit: 0,
    code: "CALFMT",
    name: "CalendarFormat",
    conformance: "O",
}];

static LTIME_ATTRIBUTES: [AttributeDef; 3] = [
    AttributeDef::rw(attr::HOUR_FORMAT, "HourFormat", &HOUR, "M")
        .access(V, M)
        .q(N),
    AttributeDef::rw(
        attr::ACTIVE_CALENDAR_TYPE,
        "ActiveCalendarType",
        &CALENDAR,
        "CALFMT",
    )
    .access(V, M)
    .q(N),
    AttributeDef::ro(
        attr::SUPPORTED_CALENDAR_TYPES,
        "SupportedCalendarTypes",
        &CALENDARS,
        "CALFMT",
    )
    .q(F),
];

/// The Time Format Localization cluster definition (11.4).
pub static LTIME_DEF: ClusterDef = ClusterDef {
    id: TIME_FORMAT_LOCALIZATION,
    name: "TimeFormatLocalization",
    revision: 1,
    classification: Classification::Utility,
    quality: 0,
    features: &LTIME_FEATURES,
    attributes: &LTIME_ATTRIBUTES,
    commands: &[],
    events: &[],
};

static UNIT_VALUES: [EnumValue; 3] = [
    ev(0, "Fahrenheit", "O.a2+"),
    ev(1, "Celsius", "O.a2+"),
    ev(2, "Kelvin", "O.a2+"),
];
static UNIT: DataType = enum8(&UNIT_VALUES);
static UNITS: DataType = st(Kind::List(&UNIT), Constraint::Range(2, 3));

static LUNIT_FEATURES: [FeatureDef; 1] = [FeatureDef {
    bit: 0,
    code: "TEMP",
    name: "TemperatureUnit",
    conformance: "O",
}];

static LUNIT_ATTRIBUTES: [AttributeDef; 2] = [
    AttributeDef::rw(attr::TEMPERATURE_UNIT, "TemperatureUnit", &UNIT, "TEMP")
        .access(V, M)
        .q(N),
    AttributeDef::ro(
        attr::SUPPORTED_TEMPERATURE_UNITS,
        "SupportedTemperatureUnits",
        &UNITS,
        "TEMP",
    )
    .q(F),
];

/// The Unit Localization cluster definition (11.5).
pub static LUNIT_DEF: ClusterDef = ClusterDef {
    id: UNIT_LOCALIZATION,
    name: "UnitLocalization",
    revision: 2,
    classification: Classification::Utility,
    quality: 0,
    features: &LUNIT_FEATURES,
    attributes: &LUNIT_ATTRIBUTES,
    commands: &[],
    events: &[],
};

fn list(items: impl IntoIterator<Item = Value>) -> Value {
    Value::Array(items.into_iter().map(Element::anonymous).collect())
}

fn bytes(v: &[u8]) -> Value {
    list(v.iter().map(|x| Value::Unsigned((*x).into())))
}

/// Which of the three clusters a server is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Which {
    /// Localization Configuration.
    Locale,
    /// Time Format Localization.
    TimeFormat,
    /// Unit Localization.
    Unit,
}

/// A localization server over the node core.
pub struct Localization {
    core: Shared,
    which: Which,
}

impl Localization {
    /// The server of one of the clusters.
    pub fn new(core: Shared, which: Which) -> Self {
        Self { core, which }
    }
}

impl ClusterServer for Localization {
    fn read(&self, _req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        let c = lock(&self.core);
        let cfg = &c.localization_config;
        let v = &c.localization;
        Ok(match (self.which, attribute) {
            (Which::Locale, attr::ACTIVE_LOCALE) => Value::Utf8(v.active_locale.clone()),
            (Which::Locale, attr::SUPPORTED_LOCALES) => list(
                cfg.locales
                    .iter()
                    .flat_map(|(l, _)| l.iter().map(|s| Value::Utf8(s.clone()))),
            ),
            (Which::TimeFormat, attr::HOUR_FORMAT) => Value::Unsigned(v.hour_format.into()),
            (Which::TimeFormat, attr::ACTIVE_CALENDAR_TYPE) => Value::Unsigned(v.calendar.into()),
            (Which::TimeFormat, attr::SUPPORTED_CALENDAR_TYPES) => bytes(
                cfg.time_format
                    .as_ref()
                    .and_then(|t| t.calendars.as_ref())
                    .map_or(&[][..], |(c, _)| c),
            ),
            (Which::Unit, attr::TEMPERATURE_UNIT) => Value::Unsigned(v.temperature_unit.into()),
            (Which::Unit, attr::SUPPORTED_TEMPERATURE_UNITS) => bytes(
                cfg.units
                    .as_ref()
                    .and_then(|u| u.as_ref())
                    .map_or(&[][..], |(u, _)| u),
            ),
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    fn write(
        &mut self,
        _req: &mut Request<'_>,
        attribute: u32,
        op: WriteOp,
    ) -> Result<(), StatusIB> {
        let WriteOp::Replace(value) = op else {
            return Err(StatusIB::new(Status::INVALID_DATA_TYPE));
        };
        let cons = || StatusIB::new(Status::CONSTRAINT_ERROR);
        let c = &mut *lock(&self.core);
        let cfg = &c.localization_config;
        match (self.which, attribute, value) {
            // CORE-11.3.4.1-004.
            (Which::Locale, attr::ACTIVE_LOCALE, Value::Utf8(s)) => {
                if !cfg.locales.as_ref().is_some_and(|(l, _)| l.contains(&s)) {
                    return Err(cons());
                }
                c.localization.active_locale = s;
            }
            (Which::TimeFormat, attr::HOUR_FORMAT, Value::Unsigned(n)) => {
                // The type check let only 0, 1 and 255 through.
                c.localization.hour_format = n as u8;
            }
            // A calendar the node does not list in SupportedCalendarTypes
            // is not supported (7.18.3.8): CONSTRAINT_ERROR.
            (Which::TimeFormat, attr::ACTIVE_CALENDAR_TYPE, Value::Unsigned(n)) => {
                let ok = cfg
                    .time_format
                    .as_ref()
                    .and_then(|t| t.calendars.as_ref())
                    .is_some_and(|(cal, _)| cal.iter().any(|x| u64::from(*x) == n));
                if !ok {
                    return Err(cons());
                }
                c.localization.calendar = n as u8;
            }
            // CORE-11.5.6.1-003.
            (Which::Unit, attr::TEMPERATURE_UNIT, Value::Unsigned(n)) => {
                let ok = cfg
                    .units
                    .as_ref()
                    .and_then(|u| u.as_ref())
                    .is_some_and(|(u, _)| u.iter().any(|x| u64::from(*x) == n));
                if !ok {
                    return Err(cons());
                }
                c.localization.temperature_unit = n as u8;
            }
            (_, a, _) if self.readable(a) => {
                return Err(StatusIB::new(Status::INVALID_DATA_TYPE));
            }
            _ => return Err(StatusIB::new(Status::UNSUPPORTED_WRITE)),
        }
        c.push_action(crate::core::Action::Persist);
        Ok(())
    }
}

impl Localization {
    fn readable(&self, a: u32) -> bool {
        match self.which {
            Which::Locale => a == attr::ACTIVE_LOCALE,
            Which::TimeFormat => a == attr::HOUR_FORMAT || a == attr::ACTIVE_CALENDAR_TYPE,
            Which::Unit => a == attr::TEMPERATURE_UNIT,
        }
    }
}
