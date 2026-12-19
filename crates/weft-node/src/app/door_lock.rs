//! The Door Lock cluster (App 5.2): a lock's state, its remote Lock,
//! Unlock and Unbolt commands with their PIN checks, operating modes and
//! automatic relocking, the user and credential database, week day, year
//! day and holiday schedules, the door position sensor, and the Aliro
//! reader configuration.
//!
//! The node keeps the database and decides who may operate the lock: a
//! remote command, or credentials the application reports as presented
//! at the lock ([`Activity::Presented`]). An operation it grants goes to
//! the application as an [`Effect::DoorLock`](super::Effect::DoorLock)
//! with [`DoorLockEffect::Operate`], carrying the user and credentials
//! that passed. LockState then follows: at once on the node's own lock,
//! or by the thing's report of LockState on a device that follows its
//! thing's reports, whose commands wait for the application to complete
//! them. The LockOperation event goes out when LockState reaches the
//! state the operation was for, with the operation's source, user,
//! fabric and node.
//!
//! What happens at the lock itself (a key turned, a code the lock checked
//! itself, an alarm) the application reports as an [`Activity`]; the
//! door's position, ActuatorEnabled and LockState it reports as
//! attributes.
//!
//! The RFIDCredential, FingerCredentials and FaceCredentials features
//! are provisional in this revision: they are offered only with the
//! `provisional` cargo feature ([`Config::rfid`], [`Config::fingers`],
//! [`Config::faces`]). Biometric credentials are enrolled at the lock and
//! reported as [`Activity::CredentialProgrammed`]; the cluster defines no
//! way for a client to create one.

use std::collections::{BTreeMap, BTreeSet};

use weft_im::engine::model::Invoked;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, EventDef, FeatureDef, InstanceConfig,
    Privilege, Response, quality,
};
use weft_im::model::types::{Constraint, DataType, Field, Kind, StructDef, t};
use weft_im::{Status, StatusIB};
use weft_tlv::{Element, Value};

use super::{Call, Effect, Out, Part, WallClock, ctx, status};
use crate::clusters::basic_information::event_def;
use crate::clusters::f;

/// Cluster ID.
pub const ID: u32 = 0x0101;
/// ClusterRevision (App 5.2.1).
pub const REVISION: u16 = 10;

/// Feature bits (App 5.2.4).
pub mod feature {
    /// PINCredential.
    pub const PIN: u32 = 1 << 0;
    /// RFIDCredential: provisional, with the `provisional` feature only.
    pub const RID: u32 = 1 << 1;
    /// FingerCredentials: provisional, with the `provisional` feature
    /// only.
    pub const FGP: u32 = 1 << 2;
    /// WeekDayAccessSchedules.
    pub const WDSCH: u32 = 1 << 4;
    /// DoorPositionSensor.
    pub const DPS: u32 = 1 << 5;
    /// FaceCredentials (provisional; not offered).
    pub const FACE: u32 = 1 << 6;
    /// CredentialOverTheAirAccess.
    pub const COTA: u32 = 1 << 7;
    /// User.
    pub const USR: u32 = 1 << 8;
    /// YearDayAccessSchedules.
    pub const YDSCH: u32 = 1 << 10;
    /// HolidaySchedules.
    pub const HDSCH: u32 = 1 << 11;
    /// Unbolting.
    pub const UBOLT: u32 = 1 << 12;
    /// AliroProvisioning.
    pub const ALIRO: u32 = 1 << 13;
    /// AliroBLEUWB.
    pub const ALBU: u32 = 1 << 14;
}

/// Attribute IDs (App 5.2.9).
pub mod attr {
    #![allow(missing_docs)]
    pub const LOCK_STATE: u32 = 0x0000;
    pub const LOCK_TYPE: u32 = 0x0001;
    pub const ACTUATOR_ENABLED: u32 = 0x0002;
    pub const DOOR_STATE: u32 = 0x0003;
    pub const DOOR_OPEN_EVENTS: u32 = 0x0004;
    pub const DOOR_CLOSED_EVENTS: u32 = 0x0005;
    pub const OPEN_PERIOD: u32 = 0x0006;
    pub const NUMBER_OF_TOTAL_USERS_SUPPORTED: u32 = 0x0011;
    pub const NUMBER_OF_PIN_USERS_SUPPORTED: u32 = 0x0012;
    pub const NUMBER_OF_RFID_USERS_SUPPORTED: u32 = 0x0013;
    pub const NUMBER_OF_WEEK_DAY_SCHEDULES_SUPPORTED_PER_USER: u32 = 0x0014;
    pub const NUMBER_OF_YEAR_DAY_SCHEDULES_SUPPORTED_PER_USER: u32 = 0x0015;
    pub const NUMBER_OF_HOLIDAY_SCHEDULES_SUPPORTED: u32 = 0x0016;
    pub const MAX_PIN_CODE_LENGTH: u32 = 0x0017;
    pub const MIN_PIN_CODE_LENGTH: u32 = 0x0018;
    pub const MAX_RFID_CODE_LENGTH: u32 = 0x0019;
    pub const MIN_RFID_CODE_LENGTH: u32 = 0x001A;
    pub const CREDENTIAL_RULES_SUPPORT: u32 = 0x001B;
    pub const NUMBER_OF_CREDENTIALS_SUPPORTED_PER_USER: u32 = 0x001C;
    pub const LANGUAGE: u32 = 0x0021;
    pub const LED_SETTINGS: u32 = 0x0022;
    pub const AUTO_RELOCK_TIME: u32 = 0x0023;
    pub const SOUND_VOLUME: u32 = 0x0024;
    pub const OPERATING_MODE: u32 = 0x0025;
    pub const SUPPORTED_OPERATING_MODES: u32 = 0x0026;
    pub const DEFAULT_CONFIGURATION_REGISTER: u32 = 0x0027;
    pub const ENABLE_LOCAL_PROGRAMMING: u32 = 0x0028;
    pub const ENABLE_ONE_TOUCH_LOCKING: u32 = 0x0029;
    pub const ENABLE_INSIDE_STATUS_LED: u32 = 0x002A;
    pub const ENABLE_PRIVACY_MODE_BUTTON: u32 = 0x002B;
    pub const LOCAL_PROGRAMMING_FEATURES: u32 = 0x002C;
    pub const WRONG_CODE_ENTRY_LIMIT: u32 = 0x0030;
    pub const USER_CODE_TEMPORARY_DISABLE_TIME: u32 = 0x0031;
    pub const SEND_PIN_OVER_THE_AIR: u32 = 0x0032;
    pub const REQUIRE_PIN_FOR_REMOTE_OPERATION: u32 = 0x0033;
    pub const EXPIRING_USER_TIMEOUT: u32 = 0x0035;
    pub const ALIRO_READER_VERIFICATION_KEY: u32 = 0x0080;
    pub const ALIRO_READER_GROUP_IDENTIFIER: u32 = 0x0081;
    pub const ALIRO_READER_GROUP_SUB_IDENTIFIER: u32 = 0x0082;
    pub const ALIRO_EXPEDITED_TRANSACTION_SUPPORTED_PROTOCOL_VERSIONS: u32 = 0x0083;
    pub const ALIRO_GROUP_RESOLVING_KEY: u32 = 0x0084;
    pub const ALIRO_SUPPORTED_BLEUWB_PROTOCOL_VERSIONS: u32 = 0x0085;
    pub const ALIRO_BLE_ADVERTISING_VERSION: u32 = 0x0086;
    pub const NUMBER_OF_ALIRO_CREDENTIAL_ISSUER_KEYS_SUPPORTED: u32 = 0x0087;
    pub const NUMBER_OF_ALIRO_ENDPOINT_KEYS_SUPPORTED: u32 = 0x0088;
}

/// Command IDs (App 5.2.10).
pub mod cmd {
    #![allow(missing_docs)]
    pub const LOCK_DOOR: u32 = 0x00;
    pub const UNLOCK_DOOR: u32 = 0x01;
    pub const UNLOCK_WITH_TIMEOUT: u32 = 0x03;
    pub const SET_WEEK_DAY_SCHEDULE: u32 = 0x0B;
    pub const GET_WEEK_DAY_SCHEDULE: u32 = 0x0C;
    pub const GET_WEEK_DAY_SCHEDULE_RESPONSE: u32 = 0x0C;
    pub const CLEAR_WEEK_DAY_SCHEDULE: u32 = 0x0D;
    pub const SET_YEAR_DAY_SCHEDULE: u32 = 0x0E;
    pub const GET_YEAR_DAY_SCHEDULE: u32 = 0x0F;
    pub const GET_YEAR_DAY_SCHEDULE_RESPONSE: u32 = 0x0F;
    pub const CLEAR_YEAR_DAY_SCHEDULE: u32 = 0x10;
    pub const SET_HOLIDAY_SCHEDULE: u32 = 0x11;
    pub const GET_HOLIDAY_SCHEDULE: u32 = 0x12;
    pub const GET_HOLIDAY_SCHEDULE_RESPONSE: u32 = 0x12;
    pub const CLEAR_HOLIDAY_SCHEDULE: u32 = 0x13;
    pub const SET_USER: u32 = 0x1A;
    pub const GET_USER: u32 = 0x1B;
    pub const GET_USER_RESPONSE: u32 = 0x1C;
    pub const CLEAR_USER: u32 = 0x1D;
    pub const SET_CREDENTIAL: u32 = 0x22;
    pub const SET_CREDENTIAL_RESPONSE: u32 = 0x23;
    pub const GET_CREDENTIAL_STATUS: u32 = 0x24;
    pub const GET_CREDENTIAL_STATUS_RESPONSE: u32 = 0x25;
    pub const CLEAR_CREDENTIAL: u32 = 0x26;
    pub const UNBOLT_DOOR: u32 = 0x27;
    pub const SET_ALIRO_READER_CONFIG: u32 = 0x28;
    pub const CLEAR_ALIRO_READER_CONFIG: u32 = 0x29;
}

/// Event IDs (App 5.2.11).
pub mod event {
    #![allow(missing_docs)]
    pub const DOOR_LOCK_ALARM: u32 = 0x00;
    pub const DOOR_STATE_CHANGE: u32 = 0x01;
    pub const LOCK_OPERATION: u32 = 0x02;
    pub const LOCK_OPERATION_ERROR: u32 = 0x03;
    pub const LOCK_USER_CHANGE: u32 = 0x04;
}

/// LockStateEnum (App 5.2.6.19).
pub mod lock_state {
    #![allow(missing_docs)]
    pub const NOT_FULLY_LOCKED: u8 = 0;
    pub const LOCKED: u8 = 1;
    pub const UNLOCKED: u8 = 2;
    pub const UNLATCHED: u8 = 3;
}

/// LockTypeEnum (App 5.2.6.20), 0 DeadBolt to 11 Eurocylinder.
pub mod lock_type {
    #![allow(missing_docs)]
    pub const DEAD_BOLT: u8 = 0;
    pub const MAGNETIC: u8 = 1;
    pub const OTHER: u8 = 2;
    pub const MORTISE: u8 = 3;
    pub const RIM: u8 = 4;
    pub const LATCH_BOLT: u8 = 5;
    pub const CYLINDRICAL_LOCK: u8 = 6;
    pub const TUBULAR_LOCK: u8 = 7;
    pub const INTERCONNECTED_LOCK: u8 = 8;
    pub const DEAD_LATCH: u8 = 9;
    pub const DOOR_FURNITURE: u8 = 10;
    pub const EUROCYLINDER: u8 = 11;
}

/// DoorStateEnum (App 5.2.6.11).
pub mod door_state {
    #![allow(missing_docs)]
    pub const OPEN: u8 = 0;
    pub const CLOSED: u8 = 1;
    pub const JAMMED: u8 = 2;
    pub const FORCED_OPEN: u8 = 3;
    pub const UNSPECIFIED_ERROR: u8 = 4;
    pub const AJAR: u8 = 5;
}

/// OperatingModeEnum (App 5.2.6.15); the bit of the same position in
/// OperatingModesBitmap (App 5.2.6.3) marks the mode unsupported.
pub mod operating_mode {
    #![allow(missing_docs)]
    pub const NORMAL: u8 = 0;
    pub const VACATION: u8 = 1;
    pub const PRIVACY: u8 = 2;
    pub const NO_REMOTE_LOCK_UNLOCK: u8 = 3;
    pub const PASSAGE: u8 = 4;
}

/// OperationSourceEnum (App 5.2.6.16).
pub mod source {
    #![allow(missing_docs)]
    pub const UNSPECIFIED: u8 = 0;
    pub const MANUAL: u8 = 1;
    pub const PROPRIETARY_REMOTE: u8 = 2;
    pub const KEYPAD: u8 = 3;
    pub const AUTO: u8 = 4;
    pub const BUTTON: u8 = 5;
    pub const SCHEDULE: u8 = 6;
    pub const REMOTE: u8 = 7;
    pub const RFID: u8 = 8;
    pub const BIOMETRIC: u8 = 9;
    pub const ALIRO: u8 = 10;
}

/// LockOperationTypeEnum (App 5.2.6.13).
pub mod operation {
    #![allow(missing_docs)]
    pub const LOCK: u8 = 0;
    pub const UNLOCK: u8 = 1;
    pub const NON_ACCESS_USER_EVENT: u8 = 2;
    pub const FORCED_USER_EVENT: u8 = 3;
    pub const UNLATCH: u8 = 4;
}

/// OperationErrorEnum (App 5.2.6.14).
pub mod error {
    #![allow(missing_docs)]
    pub const UNSPECIFIED: u8 = 0;
    pub const INVALID_CREDENTIAL: u8 = 1;
    pub const DISABLED_USER_DENIED: u8 = 2;
    pub const RESTRICTED: u8 = 3;
    pub const INSUFFICIENT_BATTERY: u8 = 4;
}

/// AlarmCodeEnum (App 5.2.6.7).
pub mod alarm {
    #![allow(missing_docs)]
    pub const LOCK_JAMMED: u8 = 0;
    pub const LOCK_FACTORY_RESET: u8 = 1;
    pub const LOCK_RADIO_POWER_CYCLED: u8 = 3;
    pub const WRONG_CODE_ENTRY_LIMIT: u8 = 4;
    pub const FRONT_ESCUTCHEON_REMOVED: u8 = 5;
    pub const DOOR_FORCED_OPEN: u8 = 6;
    pub const DOOR_AJAR: u8 = 7;
    pub const FORCED_USER: u8 = 8;
}

/// CredentialTypeEnum (App 5.2.6.9).
pub mod credential {
    #![allow(missing_docs)]
    pub const PROGRAMMING_PIN: u8 = 0;
    pub const PIN: u8 = 1;
    pub const RFID: u8 = 2;
    pub const FINGERPRINT: u8 = 3;
    pub const FINGER_VEIN: u8 = 4;
    pub const FACE: u8 = 5;
    pub const ALIRO_CREDENTIAL_ISSUER_KEY: u8 = 6;
    pub const ALIRO_EVICTABLE_ENDPOINT_KEY: u8 = 7;
    pub const ALIRO_NON_EVICTABLE_ENDPOINT_KEY: u8 = 8;
}

/// LockDataTypeEnum (App 5.2.6.12).
pub mod data_type {
    #![allow(missing_docs)]
    pub const UNSPECIFIED: u8 = 0;
    pub const PROGRAMMING_CODE: u8 = 1;
    pub const USER_INDEX: u8 = 2;
    pub const WEEK_DAY_SCHEDULE: u8 = 3;
    pub const YEAR_DAY_SCHEDULE: u8 = 4;
    pub const HOLIDAY_SCHEDULE: u8 = 5;
    pub const PIN: u8 = 6;
    pub const RFID: u8 = 7;
    pub const FINGERPRINT: u8 = 8;
    pub const FINGER_VEIN: u8 = 9;
    pub const FACE: u8 = 10;
    pub const ALIRO_CREDENTIAL_ISSUER_KEY: u8 = 11;
    pub const ALIRO_EVICTABLE_ENDPOINT_KEY: u8 = 12;
    pub const ALIRO_NON_EVICTABLE_ENDPOINT_KEY: u8 = 13;
}

/// DataOperationTypeEnum (App 5.2.6.10).
pub mod data_operation {
    #![allow(missing_docs)]
    pub const ADD: u8 = 0;
    pub const CLEAR: u8 = 1;
    pub const MODIFY: u8 = 2;
}

/// UserStatusEnum (App 5.2.6.17).
pub mod user_status {
    #![allow(missing_docs)]
    pub const AVAILABLE: u8 = 0;
    pub const OCCUPIED_ENABLED: u8 = 1;
    pub const OCCUPIED_DISABLED: u8 = 3;
}

/// UserTypeEnum (App 5.2.6.18).
pub mod user_type {
    #![allow(missing_docs)]
    pub const UNRESTRICTED: u8 = 0;
    pub const YEAR_DAY_SCHEDULE: u8 = 1;
    pub const WEEK_DAY_SCHEDULE: u8 = 2;
    pub const PROGRAMMING: u8 = 3;
    pub const NON_ACCESS: u8 = 4;
    pub const FORCED: u8 = 5;
    pub const DISPOSABLE: u8 = 6;
    pub const EXPIRING: u8 = 7;
    pub const SCHEDULE_RESTRICTED: u8 = 8;
    pub const REMOTE_ONLY: u8 = 9;
}

/// CredentialRuleEnum (App 5.2.6.8); CredentialRulesBitmap (App 5.2.6.2)
/// has the bit of the same position.
pub mod rule {
    #![allow(missing_docs)]
    pub const SINGLE: u8 = 0;
    pub const DUAL: u8 = 1;
    pub const TRI: u8 = 2;
}

/// The cluster's status codes (App 5.2.7).
pub mod cluster_status {
    #![allow(missing_docs)]
    pub const DUPLICATE: u8 = 0x02;
    pub const OCCUPIED: u8 = 0x03;
}

/// LocalProgrammingFeaturesBitmap (App 5.2.6.5).
pub mod local_programming {
    #![allow(missing_docs)]
    pub const ADD: u8 = 1 << 0;
    pub const MODIFY: u8 = 1 << 1;
    pub const CLEAR: u8 = 1 << 2;
    pub const ADJUST_SETTINGS: u8 = 1 << 3;
}

/// The highest SetUser, SetCredential index meaning every entry.
const ALL_U16: u16 = 0xFFFE;
const ALL_U8: u8 = 0xFE;

// ----- definitions ------------------------------------------------------

const fn feat(bit: u8, code: &'static str, name: &'static str, c: &'static str) -> FeatureDef {
    FeatureDef {
        bit,
        code,
        name,
        conformance: c,
    }
}

static FEATURES: [FeatureDef; 13] = [
    feat(0, "PIN", "PINCredential", "O"),
    feat(
        1,
        "RID",
        "RFIDCredential",
        crate::device_types::provisional("P, O", "O"),
    ),
    feat(
        2,
        "FGP",
        "FingerCredentials",
        crate::device_types::provisional("P, O", "O"),
    ),
    feat(4, "WDSCH", "WeekDayAccessSchedules", "O"),
    feat(5, "DPS", "DoorPositionSensor", "O"),
    feat(
        6,
        "FACE",
        "FaceCredentials",
        crate::device_types::provisional("P, O", "O"),
    ),
    feat(7, "COTA", "CredentialOverTheAirAccess", "O"),
    feat(8, "USR", "User", "PIN | RID | FGP | FACE | ALIRO"),
    feat(10, "YDSCH", "YearDayAccessSchedules", "O"),
    feat(11, "HDSCH", "HolidaySchedules", "O"),
    feat(12, "UBOLT", "Unbolting", "O"),
    feat(13, "ALIRO", "AliroProvisioning", "O"),
    feat(14, "ALBU", "AliroBLEUWB", "[ALIRO]"),
];

// Enumerations, bitmaps and the indexes whose range depends on another
// attribute are checked by the cluster itself: the cluster answers a
// violation with INVALID_COMMAND (App 5.2.10).
static DESC8: DataType = t::UINT8.constrained(Constraint::Desc);
static DESC16: DataType = t::UINT16.constrained(Constraint::Desc);
static DESC8_N: DataType = t::UINT8.nullable().constrained(Constraint::Desc);
static DESC16_N: DataType = t::UINT16.nullable().constrained(Constraint::Desc);
static DESC32_N: DataType = t::UINT32.nullable().constrained(Constraint::Desc);
static STRING_N: DataType = t::STRING.nullable().constrained(Constraint::Desc);
static OCTSTR_DESC: DataType = t::OCTSTR.constrained(Constraint::Desc);
static OCTSTR_DESC_N: DataType = t::OCTSTR.nullable().constrained(Constraint::Desc);
static EPOCH_N: DataType = t::EPOCH_S.nullable();
static FABRIC_N: DataType = t::UINT8.nullable();
static NODE_N: DataType = t::NODE_ID.nullable();
static MAX_FD: DataType = t::UINT8.constrained(Constraint::Max(0xFD));
static LOCK_STATE_N: DataType = t::UINT8.nullable().constrained(Constraint::Desc);
static DOOR_STATE_N: DataType = t::UINT8.nullable().constrained(Constraint::Desc);
static LANGUAGE: DataType = t::STRING.constrained(Constraint::Max(3));
static LIMIT: DataType = t::UINT8.constrained(Constraint::Range(1, 255));
static EXPIRING: DataType = t::UINT16.constrained(Constraint::Range(1, 2880));
static KEY_65_N: DataType = t::OCTSTR.nullable().constrained(Constraint::Exact(65));
static KEY_16_N: DataType = t::OCTSTR.nullable().constrained(Constraint::Exact(16));
static KEY_16: DataType = t::OCTSTR.constrained(Constraint::Exact(16));
static KEY_32: DataType = t::OCTSTR.constrained(Constraint::Exact(32));
static KEY_65: DataType = t::OCTSTR.constrained(Constraint::Exact(65));
static VERSION: DataType = t::OCTSTR.constrained(Constraint::Exact(2));
static VERSIONS: DataType = DataType {
    kind: Kind::List(&VERSION),
    nullable: false,
    constraint: Constraint::Max(16),
};

static CREDENTIAL_FIELDS: [Field; 2] = [
    f(0, "CredentialType", &DESC8, "M"),
    f(1, "CredentialIndex", &t::UINT16, "M"),
];
static CREDENTIAL_STRUCT: StructDef = StructDef {
    name: "CredentialStruct",
    fields: &CREDENTIAL_FIELDS,
    fabric_scoped: false,
};
static CREDENTIAL: DataType = DataType {
    kind: Kind::Struct(&CREDENTIAL_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static CREDENTIAL_N: DataType = CREDENTIAL.nullable();
static CREDENTIALS_N: DataType = DataType {
    kind: Kind::List(&CREDENTIAL),
    nullable: true,
    constraint: Constraint::Desc,
};

const N: u16 = quality::NON_VOLATILE;
const FIXED: u16 = quality::FIXED;
const V: Option<Privilege> = Some(Privilege::View);
const M: Option<Privilege> = Some(Privilege::Manage);
const A: Option<Privilege> = Some(Privilege::Administer);

const fn ro(id: u32, name: &'static str, ty: &'static DataType, c: &'static str) -> AttributeDef {
    AttributeDef::ro(id, name, ty, c)
}

/// R[W] with the given write privilege.
const fn rw_opt(
    id: u32,
    name: &'static str,
    ty: &'static DataType,
    write: Option<Privilege>,
    c: &'static str,
) -> AttributeDef {
    let mut a = AttributeDef::ro(id, name, ty, c).access(V, write);
    a.write_optional = true;
    a
}

static ATTRIBUTES: [AttributeDef; 45] = [
    ro(attr::LOCK_STATE, "LockState", &LOCK_STATE_N, "M"),
    ro(attr::LOCK_TYPE, "LockType", &DESC8, "M"),
    ro(attr::ACTUATOR_ENABLED, "ActuatorEnabled", &t::BOOL, "M"),
    ro(attr::DOOR_STATE, "DoorState", &DOOR_STATE_N, "DPS"),
    AttributeDef::ro(
        attr::DOOR_OPEN_EVENTS,
        "DoorOpenEvents",
        &t::UINT32,
        "[DPS]",
    )
    .access(V, M)
    .q(N),
    AttributeDef::ro(
        attr::DOOR_CLOSED_EVENTS,
        "DoorClosedEvents",
        &t::UINT32,
        "[DPS]",
    )
    .access(V, M)
    .q(N),
    AttributeDef::ro(attr::OPEN_PERIOD, "OpenPeriod", &t::UINT16, "[DPS]")
        .access(V, M)
        .q(N),
    ro(
        attr::NUMBER_OF_TOTAL_USERS_SUPPORTED,
        "NumberOfTotalUsersSupported",
        &t::UINT16,
        "USR",
    )
    .q(FIXED),
    ro(
        attr::NUMBER_OF_PIN_USERS_SUPPORTED,
        "NumberOfPINUsersSupported",
        &t::UINT16,
        "PIN",
    )
    .q(FIXED),
    ro(
        attr::NUMBER_OF_RFID_USERS_SUPPORTED,
        "NumberOfRFIDUsersSupported",
        &t::UINT16,
        "RID",
    )
    .q(FIXED),
    ro(
        attr::NUMBER_OF_WEEK_DAY_SCHEDULES_SUPPORTED_PER_USER,
        "NumberOfWeekDaySchedulesSupportedPerUser",
        &MAX_FD,
        "WDSCH",
    )
    .q(FIXED),
    ro(
        attr::NUMBER_OF_YEAR_DAY_SCHEDULES_SUPPORTED_PER_USER,
        "NumberOfYearDaySchedulesSupportedPerUser",
        &MAX_FD,
        "YDSCH",
    )
    .q(FIXED),
    ro(
        attr::NUMBER_OF_HOLIDAY_SCHEDULES_SUPPORTED,
        "NumberOfHolidaySchedulesSupported",
        &MAX_FD,
        "HDSCH",
    )
    .q(FIXED),
    ro(
        attr::MAX_PIN_CODE_LENGTH,
        "MaxPINCodeLength",
        &t::UINT8,
        "PIN",
    )
    .q(FIXED),
    ro(
        attr::MIN_PIN_CODE_LENGTH,
        "MinPINCodeLength",
        &t::UINT8,
        "PIN",
    )
    .q(FIXED),
    ro(
        attr::MAX_RFID_CODE_LENGTH,
        "MaxRFIDCodeLength",
        &t::UINT8,
        "RID",
    )
    .q(FIXED),
    ro(
        attr::MIN_RFID_CODE_LENGTH,
        "MinRFIDCodeLength",
        &t::UINT8,
        "RID",
    )
    .q(FIXED),
    ro(
        attr::CREDENTIAL_RULES_SUPPORT,
        "CredentialRulesSupport",
        &DESC8,
        "USR",
    )
    .q(FIXED),
    ro(
        attr::NUMBER_OF_CREDENTIALS_SUPPORTED_PER_USER,
        "NumberOfCredentialsSupportedPerUser",
        &t::UINT8,
        "USR",
    )
    .q(FIXED),
    rw_opt(attr::LANGUAGE, "Language", &LANGUAGE, M, "O").q(N),
    rw_opt(attr::LED_SETTINGS, "LEDSettings", &DESC8, M, "O").q(N),
    rw_opt(attr::AUTO_RELOCK_TIME, "AutoRelockTime", &t::UINT32, M, "O").q(N),
    rw_opt(attr::SOUND_VOLUME, "SoundVolume", &DESC8, M, "O").q(N),
    rw_opt(attr::OPERATING_MODE, "OperatingMode", &DESC8, M, "M").q(N),
    ro(
        attr::SUPPORTED_OPERATING_MODES,
        "SupportedOperatingModes",
        &t::UINT16,
        "M",
    )
    .q(FIXED),
    ro(
        attr::DEFAULT_CONFIGURATION_REGISTER,
        "DefaultConfigurationRegister",
        &t::UINT16,
        "O",
    ),
    rw_opt(
        attr::ENABLE_LOCAL_PROGRAMMING,
        "EnableLocalProgramming",
        &t::BOOL,
        A,
        "O",
    )
    .q(N),
    AttributeDef::ro(
        attr::ENABLE_ONE_TOUCH_LOCKING,
        "EnableOneTouchLocking",
        &t::BOOL,
        "O",
    )
    .access(V, M)
    .q(N),
    AttributeDef::ro(
        attr::ENABLE_INSIDE_STATUS_LED,
        "EnableInsideStatusLED",
        &t::BOOL,
        "O",
    )
    .access(V, M)
    .q(N),
    AttributeDef::ro(
        attr::ENABLE_PRIVACY_MODE_BUTTON,
        "EnablePrivacyModeButton",
        &t::BOOL,
        "O",
    )
    .access(V, M)
    .q(N),
    rw_opt(
        attr::LOCAL_PROGRAMMING_FEATURES,
        "LocalProgrammingFeatures",
        &DESC8,
        A,
        "O",
    )
    .q(N),
    rw_opt(
        attr::WRONG_CODE_ENTRY_LIMIT,
        "WrongCodeEntryLimit",
        &LIMIT,
        A,
        "PIN | RID",
    )
    .q(N),
    rw_opt(
        attr::USER_CODE_TEMPORARY_DISABLE_TIME,
        "UserCodeTemporaryDisableTime",
        &LIMIT,
        A,
        "PIN | RID",
    )
    .q(N),
    rw_opt(
        attr::SEND_PIN_OVER_THE_AIR,
        "SendPINOverTheAir",
        &t::BOOL,
        A,
        "[!USR & PIN]",
    )
    .q(N),
    rw_opt(
        attr::REQUIRE_PIN_FOR_REMOTE_OPERATION,
        "RequirePINforRemoteOperation",
        &t::BOOL,
        A,
        "COTA & PIN",
    )
    .q(N),
    rw_opt(
        attr::EXPIRING_USER_TIMEOUT,
        "ExpiringUserTimeout",
        &EXPIRING,
        A,
        "[USR]",
    )
    .q(N),
    ro(
        attr::ALIRO_READER_VERIFICATION_KEY,
        "AliroReaderVerificationKey",
        &KEY_65_N,
        "ALIRO",
    )
    .access(A, None)
    .q(N),
    ro(
        attr::ALIRO_READER_GROUP_IDENTIFIER,
        "AliroReaderGroupIdentifier",
        &KEY_16_N,
        "ALIRO",
    )
    .access(A, None)
    .q(N),
    ro(
        attr::ALIRO_READER_GROUP_SUB_IDENTIFIER,
        "AliroReaderGroupSubIdentifier",
        &KEY_16,
        "ALIRO",
    )
    .access(A, None)
    .q(FIXED),
    ro(
        attr::ALIRO_EXPEDITED_TRANSACTION_SUPPORTED_PROTOCOL_VERSIONS,
        "AliroExpeditedTransactionSupportedProtocolVersions",
        &VERSIONS,
        "ALIRO",
    )
    .access(A, None)
    .q(FIXED),
    ro(
        attr::ALIRO_GROUP_RESOLVING_KEY,
        "AliroGroupResolvingKey",
        &KEY_16_N,
        "ALBU",
    )
    .access(A, None)
    .q(N),
    ro(
        attr::ALIRO_SUPPORTED_BLEUWB_PROTOCOL_VERSIONS,
        "AliroSupportedBLEUWBProtocolVersions",
        &VERSIONS,
        "ALBU",
    )
    .access(A, None)
    .q(FIXED),
    ro(
        attr::ALIRO_BLE_ADVERTISING_VERSION,
        "AliroBLEAdvertisingVersion",
        &t::UINT8,
        "ALBU",
    )
    .access(A, None)
    .q(FIXED),
    ro(
        attr::NUMBER_OF_ALIRO_CREDENTIAL_ISSUER_KEYS_SUPPORTED,
        "NumberOfAliroCredentialIssuerKeysSupported",
        &t::UINT16,
        "ALIRO",
    )
    .q(FIXED),
    ro(
        attr::NUMBER_OF_ALIRO_ENDPOINT_KEYS_SUPPORTED,
        "NumberOfAliroEndpointKeysSupported",
        &t::UINT16,
        "ALIRO",
    )
    .q(FIXED),
];

static PIN_FIELDS: [Field; 1] = [f(0, "PINCode", &t::OCTSTR, "[COTA & PIN]")];
static UNLOCK_TIMEOUT_FIELDS: [Field; 2] = [
    f(0, "Timeout", &t::UINT16, "M"),
    f(1, "PINCode", &t::OCTSTR, "[COTA & PIN]"),
];
static SET_WEEK_FIELDS: [Field; 7] = [
    f(0, "WeekDayIndex", &DESC8, "M"),
    f(1, "UserIndex", &DESC16, "M"),
    f(2, "DaysMask", &DESC8, "M"),
    f(3, "StartHour", &DESC8, "M"),
    f(4, "StartMinute", &DESC8, "M"),
    f(5, "EndHour", &DESC8, "M"),
    f(6, "EndMinute", &DESC8, "M"),
];
static WEEK_INDEX_FIELDS: [Field; 2] = [
    f(0, "WeekDayIndex", &DESC8, "M"),
    f(1, "UserIndex", &DESC16, "M"),
];
static WEEK_RESPONSE_FIELDS: [Field; 8] = [
    f(0, "WeekDayIndex", &DESC8, "M"),
    f(1, "UserIndex", &DESC16, "M"),
    f(2, "Status", &DESC8, "M"),
    f(3, "DaysMask", &DESC8, "O"),
    f(4, "StartHour", &DESC8, "O"),
    f(5, "StartMinute", &DESC8, "O"),
    f(6, "EndHour", &DESC8, "O"),
    f(7, "EndMinute", &DESC8, "O"),
];
static SET_YEAR_FIELDS: [Field; 4] = [
    f(0, "YearDayIndex", &DESC8, "M"),
    f(1, "UserIndex", &DESC16, "M"),
    f(2, "LocalStartTime", &t::EPOCH_S, "M"),
    f(3, "LocalEndTime", &t::EPOCH_S, "M"),
];
static YEAR_INDEX_FIELDS: [Field; 2] = [
    f(0, "YearDayIndex", &DESC8, "M"),
    f(1, "UserIndex", &DESC16, "M"),
];
static YEAR_RESPONSE_FIELDS: [Field; 5] = [
    f(0, "YearDayIndex", &DESC8, "M"),
    f(1, "UserIndex", &DESC16, "M"),
    f(2, "Status", &DESC8, "M"),
    f(3, "LocalStartTime", &t::EPOCH_S, "O"),
    f(4, "LocalEndTime", &t::EPOCH_S, "O"),
];
static SET_HOLIDAY_FIELDS: [Field; 4] = [
    f(0, "HolidayIndex", &DESC8, "M"),
    f(1, "LocalStartTime", &t::EPOCH_S, "M"),
    f(2, "LocalEndTime", &t::EPOCH_S, "M"),
    f(3, "OperatingMode", &DESC8, "M"),
];
static HOLIDAY_INDEX_FIELDS: [Field; 1] = [f(0, "HolidayIndex", &DESC8, "M")];
static HOLIDAY_RESPONSE_FIELDS: [Field; 5] = [
    f(0, "HolidayIndex", &DESC8, "M"),
    f(1, "Status", &DESC8, "M"),
    f(2, "LocalStartTime", &EPOCH_N, "O"),
    f(3, "LocalEndTime", &EPOCH_N, "O"),
    f(4, "OperatingMode", &DESC8_N, "O"),
];
static SET_USER_FIELDS: [Field; 7] = [
    f(0, "OperationType", &DESC8, "M"),
    f(1, "UserIndex", &DESC16, "M"),
    f(2, "UserName", &STRING_N, "M"),
    f(3, "UserUniqueID", &DESC32_N, "M"),
    f(4, "UserStatus", &DESC8_N, "M"),
    f(5, "UserType", &DESC8_N, "M"),
    f(6, "CredentialRule", &DESC8_N, "M"),
];
static USER_INDEX_FIELDS: [Field; 1] = [f(0, "UserIndex", &DESC16, "M")];
static USER_RESPONSE_FIELDS: [Field; 10] = [
    f(0, "UserIndex", &DESC16, "M"),
    f(1, "UserName", &STRING_N, "M"),
    f(2, "UserUniqueID", &DESC32_N, "M"),
    f(3, "UserStatus", &DESC8_N, "M"),
    f(4, "UserType", &DESC8_N, "M"),
    f(5, "CredentialRule", &DESC8_N, "M"),
    f(6, "Credentials", &CREDENTIALS_N, "M"),
    f(7, "CreatorFabricIndex", &FABRIC_N, "M"),
    f(8, "LastModifiedFabricIndex", &FABRIC_N, "M"),
    f(9, "NextUserIndex", &DESC16_N, "M"),
];
static SET_CREDENTIAL_FIELDS: [Field; 6] = [
    f(0, "OperationType", &DESC8, "M"),
    f(1, "Credential", &CREDENTIAL, "M"),
    f(2, "CredentialData", &OCTSTR_DESC, "M"),
    f(3, "UserIndex", &DESC16_N, "M"),
    f(4, "UserStatus", &DESC8_N, "M"),
    f(5, "UserType", &DESC8_N, "M"),
];
static SET_CREDENTIAL_RESPONSE_FIELDS: [Field; 3] = [
    f(0, "Status", &DESC8, "M"),
    f(1, "UserIndex", &DESC16_N, "M"),
    f(2, "NextCredentialIndex", &DESC16_N, "O"),
];
static CREDENTIAL_ONLY_FIELDS: [Field; 1] = [f(0, "Credential", &CREDENTIAL, "M")];
static CREDENTIAL_STATUS_FIELDS: [Field; 6] = [
    f(0, "CredentialExists", &t::BOOL, "M"),
    f(1, "UserIndex", &DESC16_N, "M"),
    f(2, "CreatorFabricIndex", &FABRIC_N, "M"),
    f(3, "LastModifiedFabricIndex", &FABRIC_N, "M"),
    f(4, "NextCredentialIndex", &DESC16_N, "O"),
    f(5, "CredentialData", &OCTSTR_DESC_N, "[ALIRO]"),
];
static CLEAR_CREDENTIAL_FIELDS: [Field; 1] = [f(0, "Credential", &CREDENTIAL_N, "M")];
static ALIRO_FIELDS: [Field; 4] = [
    f(0, "SigningKey", &KEY_32, "M"),
    f(1, "VerificationKey", &KEY_65, "M"),
    f(2, "GroupIdentifier", &KEY_16, "M"),
    f(3, "GroupResolvingKey", &KEY_16, "ALBU"),
];

const fn req(
    id: u32,
    name: &'static str,
    response: Response,
    fields: &'static [Field],
    c: &'static str,
) -> CommandDef {
    CommandDef::request(id, name, response, fields, c)
}

const fn admin(def: CommandDef) -> CommandDef {
    def.privilege(Privilege::Administer)
}

// Toggle (0x02) is disallowed (X) and so not defined.
static COMMANDS: [CommandDef; 27] = [
    req(
        cmd::LOCK_DOOR,
        "LockDoor",
        Response::Status,
        &PIN_FIELDS,
        "M",
    )
    .timed(),
    req(
        cmd::UNLOCK_DOOR,
        "UnlockDoor",
        Response::Status,
        &PIN_FIELDS,
        "M",
    )
    .timed(),
    req(
        cmd::UNLOCK_WITH_TIMEOUT,
        "UnlockWithTimeout",
        Response::Status,
        &UNLOCK_TIMEOUT_FIELDS,
        "O",
    )
    .timed(),
    admin(req(
        cmd::SET_WEEK_DAY_SCHEDULE,
        "SetWeekDaySchedule",
        Response::Status,
        &SET_WEEK_FIELDS,
        "WDSCH",
    )),
    admin(req(
        cmd::GET_WEEK_DAY_SCHEDULE,
        "GetWeekDaySchedule",
        Response::Command(cmd::GET_WEEK_DAY_SCHEDULE_RESPONSE),
        &WEEK_INDEX_FIELDS,
        "WDSCH",
    )),
    CommandDef::response(
        cmd::GET_WEEK_DAY_SCHEDULE_RESPONSE,
        "GetWeekDayScheduleResponse",
        &WEEK_RESPONSE_FIELDS,
        "WDSCH",
    ),
    admin(req(
        cmd::CLEAR_WEEK_DAY_SCHEDULE,
        "ClearWeekDaySchedule",
        Response::Status,
        &WEEK_INDEX_FIELDS,
        "WDSCH",
    )),
    admin(req(
        cmd::SET_YEAR_DAY_SCHEDULE,
        "SetYearDaySchedule",
        Response::Status,
        &SET_YEAR_FIELDS,
        "YDSCH",
    )),
    admin(req(
        cmd::GET_YEAR_DAY_SCHEDULE,
        "GetYearDaySchedule",
        Response::Command(cmd::GET_YEAR_DAY_SCHEDULE_RESPONSE),
        &YEAR_INDEX_FIELDS,
        "YDSCH",
    )),
    CommandDef::response(
        cmd::GET_YEAR_DAY_SCHEDULE_RESPONSE,
        "GetYearDayScheduleResponse",
        &YEAR_RESPONSE_FIELDS,
        "YDSCH",
    ),
    admin(req(
        cmd::CLEAR_YEAR_DAY_SCHEDULE,
        "ClearYearDaySchedule",
        Response::Status,
        &YEAR_INDEX_FIELDS,
        "YDSCH",
    )),
    admin(req(
        cmd::SET_HOLIDAY_SCHEDULE,
        "SetHolidaySchedule",
        Response::Status,
        &SET_HOLIDAY_FIELDS,
        "HDSCH",
    )),
    admin(req(
        cmd::GET_HOLIDAY_SCHEDULE,
        "GetHolidaySchedule",
        Response::Command(cmd::GET_HOLIDAY_SCHEDULE_RESPONSE),
        &HOLIDAY_INDEX_FIELDS,
        "HDSCH",
    )),
    CommandDef::response(
        cmd::GET_HOLIDAY_SCHEDULE_RESPONSE,
        "GetHolidayScheduleResponse",
        &HOLIDAY_RESPONSE_FIELDS,
        "HDSCH",
    ),
    admin(req(
        cmd::CLEAR_HOLIDAY_SCHEDULE,
        "ClearHolidaySchedule",
        Response::Status,
        &HOLIDAY_INDEX_FIELDS,
        "HDSCH",
    )),
    admin(req(
        cmd::SET_USER,
        "SetUser",
        Response::Status,
        &SET_USER_FIELDS,
        "USR",
    ))
    .timed(),
    admin(req(
        cmd::GET_USER,
        "GetUser",
        Response::Command(cmd::GET_USER_RESPONSE),
        &USER_INDEX_FIELDS,
        "USR",
    )),
    CommandDef::response(
        cmd::GET_USER_RESPONSE,
        "GetUserResponse",
        &USER_RESPONSE_FIELDS,
        "USR",
    ),
    admin(req(
        cmd::CLEAR_USER,
        "ClearUser",
        Response::Status,
        &USER_INDEX_FIELDS,
        "USR",
    ))
    .timed(),
    admin(req(
        cmd::SET_CREDENTIAL,
        "SetCredential",
        Response::Command(cmd::SET_CREDENTIAL_RESPONSE),
        &SET_CREDENTIAL_FIELDS,
        "USR",
    ))
    .timed(),
    CommandDef::response(
        cmd::SET_CREDENTIAL_RESPONSE,
        "SetCredentialResponse",
        &SET_CREDENTIAL_RESPONSE_FIELDS,
        "USR",
    ),
    admin(req(
        cmd::GET_CREDENTIAL_STATUS,
        "GetCredentialStatus",
        Response::Command(cmd::GET_CREDENTIAL_STATUS_RESPONSE),
        &CREDENTIAL_ONLY_FIELDS,
        "USR",
    )),
    CommandDef::response(
        cmd::GET_CREDENTIAL_STATUS_RESPONSE,
        "GetCredentialStatusResponse",
        &CREDENTIAL_STATUS_FIELDS,
        "USR",
    ),
    admin(req(
        cmd::CLEAR_CREDENTIAL,
        "ClearCredential",
        Response::Status,
        &CLEAR_CREDENTIAL_FIELDS,
        "USR",
    ))
    .timed(),
    req(
        cmd::UNBOLT_DOOR,
        "UnboltDoor",
        Response::Status,
        &PIN_FIELDS,
        "UBOLT",
    )
    .timed(),
    admin(req(
        cmd::SET_ALIRO_READER_CONFIG,
        "SetAliroReaderConfig",
        Response::Status,
        &ALIRO_FIELDS,
        "ALIRO",
    ))
    .timed(),
    admin(req(
        cmd::CLEAR_ALIRO_READER_CONFIG,
        "ClearAliroReaderConfig",
        Response::Status,
        &[],
        "ALIRO",
    ))
    .timed(),
];

static ALARM_FIELDS: [Field; 1] = [f(0, "AlarmCode", &DESC8, "M")];
static DOOR_STATE_FIELDS: [Field; 1] = [f(0, "DoorState", &DESC8, "M")];
static OPERATION_FIELDS: [Field; 6] = [
    f(0, "LockOperationType", &DESC8, "M"),
    f(1, "OperationSource", &DESC8, "M"),
    f(2, "UserIndex", &DESC16_N, "M"),
    f(3, "FabricIndex", &FABRIC_N, "M"),
    f(4, "SourceNode", &NODE_N, "M"),
    f(5, "Credentials", &CREDENTIALS_N, "[USR]"),
];
static OPERATION_ERROR_FIELDS: [Field; 7] = [
    f(0, "LockOperationType", &DESC8, "M"),
    f(1, "OperationSource", &DESC8, "M"),
    f(2, "OperationError", &DESC8, "M"),
    f(3, "UserIndex", &DESC16_N, "M"),
    f(4, "FabricIndex", &FABRIC_N, "M"),
    f(5, "SourceNode", &NODE_N, "M"),
    f(6, "Credentials", &CREDENTIALS_N, "[USR]"),
];
static USER_CHANGE_FIELDS: [Field; 7] = [
    f(0, "LockDataType", &DESC8, "M"),
    f(1, "DataOperationType", &DESC8, "M"),
    f(2, "OperationSource", &DESC8, "M"),
    f(3, "UserIndex", &DESC16_N, "M"),
    f(4, "FabricIndex", &FABRIC_N, "M"),
    f(5, "SourceNode", &NODE_N, "M"),
    f(6, "DataIndex", &DESC16_N, "M"),
];

static EVENTS: [EventDef; 5] = [
    event_def(
        event::DOOR_LOCK_ALARM,
        "DoorLockAlarm",
        Priority::Critical,
        &ALARM_FIELDS,
        "M",
    ),
    event_def(
        event::DOOR_STATE_CHANGE,
        "DoorStateChange",
        Priority::Critical,
        &DOOR_STATE_FIELDS,
        "DPS",
    ),
    event_def(
        event::LOCK_OPERATION,
        "LockOperation",
        Priority::Critical,
        &OPERATION_FIELDS,
        "M",
    ),
    event_def(
        event::LOCK_OPERATION_ERROR,
        "LockOperationError",
        Priority::Critical,
        &OPERATION_ERROR_FIELDS,
        "M",
    ),
    event_def(
        event::LOCK_USER_CHANGE,
        "LockUserChange",
        Priority::Info,
        &USER_CHANGE_FIELDS,
        "USR",
    ),
];

/// The cluster definition (App 5.2).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Door Lock",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

// ----- configuration ----------------------------------------------------

/// The PINCredential feature's settings (App 5.2.4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pin {
    /// NumberOfPINUsersSupported: PIN credential slots 1 to this.
    pub users: u16,
    /// MinPINCodeLength.
    pub min_length: u8,
    /// MaxPINCodeLength.
    pub max_length: u8,
    /// CredentialOverTheAirAccess: a PIN in the remote lock commands is
    /// checked.
    pub over_the_air: bool,
    /// RequirePINforRemoteOperation at first start (with
    /// `over_the_air`).
    pub require_for_remote: bool,
    /// WrongCodeEntryLimit at first start, 1 to 255.
    pub wrong_code_entry_limit: u8,
    /// UserCodeTemporaryDisableTime at first start, 1 to 255 s.
    pub temporary_disable_time: u8,
    /// SendPINOverTheAir at first start, if served (without the User
    /// feature only).
    pub send_over_the_air: Option<bool>,
}

impl Pin {
    /// `users` PINs of 4 to 8 digits, without over-the-air access; five
    /// wrong codes lock the keypad for a minute.
    pub fn new(users: u16) -> Self {
        Self {
            users,
            min_length: 4,
            max_length: 8,
            over_the_air: false,
            require_for_remote: false,
            wrong_code_entry_limit: 5,
            temporary_disable_time: 60,
            send_over_the_air: None,
        }
    }
}

/// The RFIDCredential feature's settings (App 5.2.4.2), provisional.
#[cfg(feature = "provisional")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rfid {
    /// NumberOfRFIDUsersSupported: RFID credential slots 1 to this.
    pub users: u16,
    /// MinRFIDCodeLength, in bytes.
    pub min_length: u8,
    /// MaxRFIDCodeLength, in bytes.
    pub max_length: u8,
}

/// The User feature's settings (App 5.2.4.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Users {
    /// NumberOfTotalUsersSupported: users 1 to this.
    pub total: u16,
    /// NumberOfCredentialsSupportedPerUser.
    pub credentials_per_user: u8,
    /// CredentialRulesSupport: a bit per CredentialRuleEnum value
    /// ([`rule`]); Single is always among them.
    pub rules: u8,
    /// ExpiringUserTimeout at first start, in minutes (1 to 2880), if
    /// served.
    pub expiring_user_timeout: Option<u16>,
}

impl Users {
    /// `total` users of up to `credentials_per_user` credentials each,
    /// with every credential rule and ExpiringUserTimeout.
    pub fn new(total: u16, credentials_per_user: u8) -> Self {
        Self {
            total,
            credentials_per_user,
            rules: 0b111,
            expiring_user_timeout: Some(60),
        }
    }
}

/// The DoorPositionSensor feature's settings (App 5.2.4.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Door {
    /// DoorState until the application reports one.
    pub state: Option<u8>,
    /// DoorOpenEvents, DoorClosedEvents and OpenPeriod served.
    pub counters: bool,
}

/// The AliroProvisioning feature's settings (App 5.2.4.12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Aliro {
    /// AliroReaderGroupSubIdentifier.
    pub group_sub_identifier: [u8; 16],
    /// AliroExpeditedTransactionSupportedProtocolVersions, at most 16.
    pub expedited_versions: Vec<[u8; 2]>,
    /// NumberOfAliroCredentialIssuerKeysSupported.
    pub issuer_keys: u16,
    /// NumberOfAliroEndpointKeysSupported.
    pub endpoint_keys: u16,
    /// AliroBLEUWB, if supported.
    pub ble_uwb: Option<AliroBleUwb>,
}

/// The AliroBLEUWB feature's settings (App 5.2.4.13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AliroBleUwb {
    /// AliroSupportedBLEUWBProtocolVersions, at most 16.
    pub versions: Vec<[u8; 2]>,
    /// AliroBLEAdvertisingVersion.
    pub advertising_version: u8,
}

/// A Door Lock cluster's configuration. Each `Option` is an optional
/// attribute or feature, served when `Some` with its value at first
/// start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// LockType ([`lock_type`]).
    pub lock_type: u8,
    /// LockState until the application reports one; `None` for null.
    pub lock_state: Option<u8>,
    /// ActuatorEnabled until the application reports otherwise.
    pub actuator_enabled: bool,
    /// SupportedOperatingModes: a set bit is a mode NOT supported; bits
    /// the cluster does not define are set whatever is given. Normal and
    /// NoRemoteLockUnlock are always supported.
    pub supported_operating_modes: u16,
    /// OperatingMode at first start.
    pub operating_mode: u8,
    /// PINCredential.
    pub pin: Option<Pin>,
    /// RFIDCredential (provisional).
    #[cfg(feature = "provisional")]
    pub rfid: Option<Rfid>,
    /// FingerCredentials (provisional): the slots of each of the
    /// Fingerprint and FingerVein credential types, 1 to this. The lock
    /// enrols them itself.
    #[cfg(feature = "provisional")]
    pub fingers: Option<u16>,
    /// FaceCredentials (provisional): the slots of the Face credential
    /// type, 1 to this, enrolled by the lock.
    #[cfg(feature = "provisional")]
    pub faces: Option<u16>,
    /// User (needs PIN, RFID or Aliro).
    pub users: Option<Users>,
    /// The ProgrammingPIN credential type, its one slot set locally.
    pub programming_pin: Option<Vec<u8>>,
    /// The fabric index of the administrator the ProgrammingPIN was set
    /// up for (by the maker's own setup on that fabric, say), which may
    /// then modify it with SetCredential; `None` when it was set at the
    /// lock, which leaves it to the lock alone.
    pub programming_pin_creator: Option<u8>,
    /// WeekDayAccessSchedules: schedules per user (needs User).
    pub week_day_schedules: Option<u8>,
    /// YearDayAccessSchedules: schedules per user (needs User).
    pub year_day_schedules: Option<u8>,
    /// HolidaySchedules: the number of holiday schedules.
    pub holiday_schedules: Option<u8>,
    /// DoorPositionSensor.
    pub door: Option<Door>,
    /// Unbolting: UnboltDoor, and an UnlockDoor that pulls the latch.
    pub unbolting: bool,
    /// UnlockWithTimeout supported.
    pub unlock_with_timeout: bool,
    /// AliroProvisioning (with the User feature).
    pub aliro: Option<Aliro>,
    /// Language, at most 3 bytes.
    pub language: Option<String>,
    /// LEDSettings (LEDSettingEnum, 0 to 2).
    pub led_settings: Option<u8>,
    /// AutoRelockTime in seconds, 0 for none.
    pub auto_relock_time: Option<u32>,
    /// SoundVolume (SoundVolumeEnum, 0 to 3).
    pub sound_volume: Option<u8>,
    /// DefaultConfigurationRegister, served when `Some`: the
    /// KeypadInterface and RemoteInterface bits as given; the
    /// LocalProgramming, SoundVolume, AutoRelockTime and LEDSettings bits
    /// follow the defaults this configuration gives those attributes
    /// (App 5.2.9.26), whatever is given for them here.
    pub default_configuration_register: Option<u16>,
    /// EnableLocalProgramming.
    pub enable_local_programming: Option<bool>,
    /// EnableOneTouchLocking.
    pub enable_one_touch_locking: Option<bool>,
    /// EnableInsideStatusLED.
    pub enable_inside_status_led: Option<bool>,
    /// EnablePrivacyModeButton.
    pub enable_privacy_mode_button: Option<bool>,
    /// LocalProgrammingFeatures ([`local_programming`]).
    pub local_programming_features: Option<u8>,
    /// The LocalProgrammingFeatures bits the lock cannot clear: a write
    /// clearing one is refused.
    pub local_programming_fixed: u8,
    /// The R[W] attributes left read-only; all others are writable.
    pub read_only: BTreeSet<u32>,
}

impl Config {
    /// A lock of `lock_type` in every operating mode, its state unknown,
    /// with no optional feature or attribute.
    pub fn new(lock_type: u8) -> Self {
        Self {
            lock_type,
            lock_state: None,
            actuator_enabled: true,
            supported_operating_modes: 0xFFE0,
            operating_mode: operating_mode::NORMAL,
            pin: None,
            users: None,
            programming_pin: None,
            #[cfg(feature = "provisional")]
            rfid: None,
            #[cfg(feature = "provisional")]
            fingers: None,
            #[cfg(feature = "provisional")]
            faces: None,
            programming_pin_creator: None,
            week_day_schedules: None,
            year_day_schedules: None,
            holiday_schedules: None,
            door: None,
            unbolting: false,
            unlock_with_timeout: false,
            aliro: None,
            language: None,
            led_settings: None,
            auto_relock_time: None,
            sound_volume: None,
            default_configuration_register: None,
            enable_local_programming: None,
            enable_one_touch_locking: None,
            enable_inside_status_led: None,
            enable_privacy_mode_button: None,
            local_programming_features: None,
            local_programming_fixed: 0,
            read_only: BTreeSet::new(),
        }
    }

    /// Every feature and attribute the cluster defines, as a lock with a
    /// keypad, a user database, schedules, a door sensor, unbolting and
    /// Aliro would have them.
    pub fn full(lock_type: u8) -> Self {
        let mut pin = Pin::new(10);
        pin.over_the_air = true;
        Self {
            pin: Some(pin),
            users: Some(Users::new(10, 5)),
            programming_pin: Some(b"999999".to_vec()),
            week_day_schedules: Some(4),
            year_day_schedules: Some(4),
            holiday_schedules: Some(4),
            door: Some(Door {
                state: Some(door_state::CLOSED),
                counters: true,
            }),
            unbolting: true,
            unlock_with_timeout: true,
            aliro: Some(Aliro {
                group_sub_identifier: [0x5A; 16],
                expedited_versions: vec![[1, 0]],
                issuer_keys: 2,
                endpoint_keys: 4,
                ble_uwb: Some(AliroBleUwb {
                    versions: vec![[1, 0]],
                    advertising_version: 1,
                }),
            }),
            language: Some("en".into()),
            led_settings: Some(0),
            auto_relock_time: Some(0),
            sound_volume: Some(0),
            default_configuration_register: Some(0),
            enable_local_programming: Some(true),
            enable_one_touch_locking: Some(false),
            enable_inside_status_led: Some(false),
            enable_privacy_mode_button: Some(false),
            local_programming_features: Some(0),
            ..Self::new(lock_type)
        }
    }

    fn features(&self) -> u32 {
        let mut m = 0;
        if self.pin.is_some() {
            m |= feature::PIN;
        }
        if self.pin.as_ref().is_some_and(|p| p.over_the_air) {
            m |= feature::COTA;
        }
        if self.rfid_on() {
            m |= feature::RID;
        }
        if self.biometric_slots(credential::FINGERPRINT).is_some() {
            m |= feature::FGP;
        }
        if self.biometric_slots(credential::FACE).is_some() {
            m |= feature::FACE;
        }
        if self.users.is_some() {
            m |= feature::USR;
        }
        if self.week_day_schedules.is_some() {
            m |= feature::WDSCH;
        }
        if self.year_day_schedules.is_some() {
            m |= feature::YDSCH;
        }
        if self.holiday_schedules.is_some() {
            m |= feature::HDSCH;
        }
        if self.door.is_some() {
            m |= feature::DPS;
        }
        if self.unbolting {
            m |= feature::UBOLT;
        }
        if let Some(a) = &self.aliro {
            m |= feature::ALIRO;
            if a.ble_uwb.is_some() {
                m |= feature::ALBU;
            }
        }
        m
    }

    /// Whether RFID credentials are offered.
    fn rfid_on(&self) -> bool {
        #[cfg(feature = "provisional")]
        let on = self.rfid.is_some();
        #[cfg(not(feature = "provisional"))]
        let on = false;
        on
    }

    /// The slots of a biometric credential type, when its feature is on.
    fn biometric_slots(&self, _kind: u8) -> Option<u16> {
        #[cfg(feature = "provisional")]
        let n = match _kind {
            credential::FINGERPRINT | credential::FINGER_VEIN => self.fingers,
            credential::FACE => self.faces,
            _ => None,
        };
        #[cfg(not(feature = "provisional"))]
        let n = None;
        n
    }

    /// NumberOfRFIDUsersSupported, MinRFIDCodeLength and
    /// MaxRFIDCodeLength.
    fn rfid_limits(&self) -> (u16, u8, u8) {
        #[cfg(feature = "provisional")]
        let l = self
            .rfid
            .as_ref()
            .map_or((0, 0, 0), |r| (r.users, r.min_length, r.max_length));
        #[cfg(not(feature = "provisional"))]
        let l = (0, 0, 0);
        l
    }

    /// DefaultConfigurationRegister: the interface bits as configured,
    /// the others from the configured defaults (App 5.2.6.4, 5.2.9.26).
    fn configuration_register(&self) -> u16 {
        let interfaces = self.default_configuration_register.unwrap_or(0) & 0b110;
        let bit = |on: bool, b: u16| if on { 1 << b } else { 0 };
        interfaces
            | bit(self.enable_local_programming.unwrap_or(true), 0)
            | bit(self.sound_volume.unwrap_or(0) != 0, 5)
            | bit(self.auto_relock_time.unwrap_or(0) != 0, 6)
            | bit(self.led_settings.unwrap_or(0) != 0, 7)
    }

    /// The modes OperatingMode may take.
    fn mode_supported(&self, mode: u8) -> bool {
        mode <= operating_mode::PASSAGE && self.supported_modes() & (1 << mode) == 0
    }

    fn supported_modes(&self) -> u16 {
        // Normal and NoRemoteLockUnlock are mandatory; undefined bits set.
        (self.supported_operating_modes | 0xFFE0) & !0b1001
    }
}

// ----- the application's side -------------------------------------------

/// A lock operation the node asks of the thing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    /// Lock.
    Lock,
    /// Unlock; with Unbolting, also pull the latch briefly.
    Unlock,
    /// Unbolt: retract the bolt, leaving the latch (Unbolting).
    Unbolt,
}

/// The Aliro reader configuration set by SetAliroReaderConfig
/// (App 5.2.10.26).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AliroReader {
    /// The reader's signing key, kept by the node only.
    pub signing_key: Vec<u8>,
    /// AliroReaderVerificationKey.
    pub verification_key: Vec<u8>,
    /// AliroReaderGroupIdentifier.
    pub group_identifier: Vec<u8>,
    /// AliroGroupResolvingKey, with AliroBLEUWB.
    pub group_resolving_key: Option<Vec<u8>>,
}

/// What the thing is to do, from the Door Lock cluster.
#[derive(Clone, Debug, PartialEq)]
pub enum DoorLockEffect {
    /// Operate the lock: the node granted it.
    Operate {
        /// The operation.
        operation: Operation,
        /// OperationSourceEnum ([`source`]): Remote for a command, Auto
        /// for relocking, else the source the application reported.
        source: u8,
        /// The user whose credentials passed, if any.
        user: Option<u16>,
        /// The credentials that passed, as (CredentialTypeEnum, index).
        credentials: Vec<(u8, u16)>,
        /// The PIN code a remote command carried, if any.
        pin: Option<Vec<u8>>,
    },
    /// A credential was added or changed; for a thing that keeps its own
    /// copy.
    CredentialSet {
        /// CredentialTypeEnum.
        kind: u8,
        /// Its index.
        index: u16,
        /// Its user; none for the ProgrammingPIN.
        user: Option<u16>,
        /// The credential data.
        data: Vec<u8>,
    },
    /// A credential was cleared.
    CredentialCleared {
        /// CredentialTypeEnum.
        kind: u8,
        /// Its index.
        index: u16,
    },
    /// The Aliro reader configuration was set, or cleared (`None`).
    AliroReader(Option<AliroReader>),
}

/// What happened at the lock itself, as the application reports it
/// ([`crate::runtime::Node::door_lock_activity`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Activity {
    /// The lock operated on its own account (a key or thumbturn, a
    /// button, a code it checked itself): LockState follows for Lock,
    /// Unlock and Unlatch, and a LockOperation event tells it.
    Operated {
        /// LockOperationTypeEnum ([`operation`]).
        operation: u8,
        /// OperationSourceEnum ([`source`]).
        source: u8,
        /// The user, if the lock knows one.
        user: Option<u16>,
        /// The credentials used, as (CredentialTypeEnum, index).
        credentials: Vec<(u8, u16)>,
    },
    /// The lock failed to operate: a LockOperationError event.
    Failed {
        /// LockOperationTypeEnum.
        operation: u8,
        /// OperationSourceEnum.
        source: u8,
        /// OperationErrorEnum ([`error`]).
        error: u8,
        /// The user, if known.
        user: Option<u16>,
        /// The credentials used.
        credentials: Vec<(u8, u16)>,
    },
    /// Credentials presented at the lock for the node to check (a code
    /// typed at the keypad, say), to lock (`operation` Lock) or unlock:
    /// the node decides as for a remote command, and a granted operation
    /// comes back as [`DoorLockEffect::Operate`].
    Presented {
        /// LockOperationTypeEnum: Lock or Unlock.
        operation: u8,
        /// OperationSourceEnum: Keypad, say.
        source: u8,
        /// The credentials, as (CredentialTypeEnum, data).
        credentials: Vec<(u8, Vec<u8>)>,
    },
    /// An alarm: a DoorLockAlarm event (AlarmCodeEnum, [`alarm`]).
    Alarm(u8),
    /// A user record added or changed at the lock itself (programmed at
    /// its keypad, say), as it now stands. The node's database follows
    /// and a LockUserChange event tells it. Local programming must be
    /// enabled for adding or modifying (EnableLocalProgramming, or the
    /// bit of LocalProgrammingFeatures).
    UserProgrammed {
        /// OperationSourceEnum: Keypad or Unspecified.
        source: u8,
        /// UserIndex, 1 to NumberOfTotalUsersSupported.
        index: u16,
        /// UserName, at most 10 bytes.
        name: String,
        /// UserUniqueID, if any.
        unique_id: Option<u32>,
        /// UserStatusEnum: OccupiedEnabled or OccupiedDisabled.
        status: u8,
        /// UserTypeEnum ([`user_type`]): any the lock offers, the year
        /// day, week day and programming types included.
        kind: u8,
        /// CredentialRuleEnum ([`rule`]).
        rule: u8,
    },
    /// A user cleared at the lock, with its credentials and schedules;
    /// index 0xFFFE for every user.
    UserCleared {
        /// OperationSourceEnum: Keypad or Unspecified.
        source: u8,
        /// UserIndex, or 0xFFFE.
        index: u16,
    },
    /// A credential added or changed at the lock: programmed at the
    /// keypad, or an Aliro endpoint key added by a step-up (source
    /// Aliro, which needs no local programming).
    CredentialProgrammed {
        /// OperationSourceEnum: Keypad, Unspecified or Aliro.
        source: u8,
        /// CredentialTypeEnum ([`credential`]).
        kind: u8,
        /// Its index (0 for the ProgrammingPIN).
        index: u16,
        /// Its user; none for the ProgrammingPIN.
        user: Option<u16>,
        /// The credential data.
        data: Vec<u8>,
    },
    /// An Aliro step-up transaction ([Aliro]) the lock's Aliro stack ran
    /// with the AliroCredentialIssuerKey at `issuer`, which validated the
    /// Access Credential. `key` is the endpoint public key of the
    /// "matter1" data element, when the device returned it: the node adds
    /// it as an AliroEvictableEndpointKey of the issuer key's user,
    /// evicting one of that user's evictable keys when no slot is free,
    /// and tells the application where it went
    /// ([`DoorLockEffect::CredentialSet`]). `operation`, when the
    /// transaction also operated the lock, is told as a LockOperation
    /// naming the new key, or the issuer key when no key was added.
    AliroStepUp {
        /// The AliroCredentialIssuerKey credential's index.
        issuer: u16,
        /// The new endpoint key (65 bytes), if the device gave one.
        key: Option<Vec<u8>>,
        /// LockOperationTypeEnum of what the lock did, if anything.
        operation: Option<u8>,
    },
    /// A credential cleared at the lock (an evicted Aliro endpoint key,
    /// say); index 0xFFFE for every one of the type. Users left without
    /// a credential are cleared as by ClearCredential.
    CredentialCleared {
        /// OperationSourceEnum: Keypad, Unspecified or Aliro.
        source: u8,
        /// CredentialTypeEnum, not the ProgrammingPIN.
        kind: u8,
        /// Its index, or 0xFFFE.
        index: u16,
    },
}

// ----- state ------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct User {
    name: String,
    unique_id: u32,
    status: u8,
    kind: u8,
    rule: u8,
    creator: Option<u8>,
    modifier: Option<u8>,
    /// When an ExpiringUser's credentials expire, in System Time ms,
    /// counted from the first use.
    expires: Option<u64>,
    /// Restored time left until expiry, to be placed on the clock at the
    /// next look.
    expires_left: Option<u64>,
    /// The same expiry in UTC seconds since the Matter epoch, when the
    /// time was known at first use: it holds across a restart however
    /// long the node was off.
    expires_utc: Option<u64>,
}

impl User {
    fn new(fabric: Option<u8>) -> Self {
        Self {
            name: String::new(),
            unique_id: 0xFFFF_FFFF,
            status: user_status::OCCUPIED_ENABLED,
            kind: user_type::UNRESTRICTED,
            rule: rule::SINGLE,
            creator: fabric,
            modifier: fabric,
            expires: None,
            expires_left: None,
            expires_utc: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Cred {
    data: Vec<u8>,
    user: Option<u16>,
    creator: Option<u8>,
    modifier: Option<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WeekDay {
    days: u8,
    start: (u8, u8),
    end: (u8, u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Holiday {
    start: u32,
    end: u32,
    mode: u8,
}

/// Who asked for an operation or a change.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Who {
    fabric: Option<u8>,
    node: Option<u64>,
}

/// An operation granted and handed to the thing, whose LockOperation
/// event waits for LockState to show it done.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Pending {
    op: Operation,
    source: u8,
    user: Option<u16>,
    creds: Vec<(u8, u16)>,
    who: Who,
    forced: bool,
    /// UnlockWithTimeout's relock time, in seconds.
    relock: Option<u32>,
}

impl Pending {
    fn reached_by(&self, state: u8, unbolting: bool) -> bool {
        match self.op {
            Operation::Lock => state == lock_state::LOCKED,
            Operation::Unbolt => state == lock_state::UNLOCKED,
            Operation::Unlock => {
                state == lock_state::UNLOCKED || unbolting && state == lock_state::UNLATCHED
            }
        }
    }
}

/// The node's decision on credentials presented.
enum Verdict {
    Grant {
        user: Option<u16>,
        creds: Vec<(u8, u16)>,
        forced: bool,
    },
    NonAccess {
        user: Option<u16>,
        creds: Vec<(u8, u16)>,
    },
    Deny {
        error: u8,
        user: Option<u16>,
        creds: Vec<(u8, u16)>,
    },
}

#[derive(Clone)]
pub(crate) struct DoorLock {
    config: Config,
    features: u32,
    follows: bool,
    lock_state: Option<u8>,
    actuator: bool,
    door: Option<u8>,
    open_events: u32,
    closed_events: u32,
    open_period: u16,
    /// While the door is open: when it opened (or OpenPeriod was last
    /// written) and OpenPeriod then.
    opened: Option<(u64, u16)>,
    language: String,
    led: u8,
    relock_time: u32,
    volume: u8,
    mode: u8,
    local_programming: bool,
    one_touch: bool,
    inside_led: bool,
    privacy_button: bool,
    lp_features: u8,
    wrong_limit: u8,
    disable_time: u8,
    send_pin: bool,
    require_pin: bool,
    expiring_timeout: u16,
    users: BTreeMap<u16, User>,
    creds: BTreeMap<(u8, u16), Cred>,
    week: BTreeMap<(u16, u8), WeekDay>,
    year: BTreeMap<(u16, u8), (u32, u32)>,
    holidays: BTreeMap<u8, Holiday>,
    /// The holiday in force and the operating mode it replaced.
    holiday_active: Option<(u8, u8)>,
    aliro: Option<AliroReader>,
    /// Wrong codes since the last valid credential.
    wrong: u8,
    lockout_until: Option<u64>,
    relock_at: Option<u64>,
    pending: Option<Pending>,
    clock: Option<WallClock>,
    now: u64,
}

fn credential_list(creds: &[(u8, u16)]) -> Value {
    if creds.is_empty() {
        return Value::Null;
    }
    Value::Array(
        creds
            .iter()
            .map(|(k, i)| {
                Element::anonymous(Value::Structure(vec![
                    ctx(0, Value::Unsigned((*k).into())),
                    ctx(1, Value::Unsigned((*i).into())),
                ]))
            })
            .collect(),
    )
}

fn opt<T: Into<u64>>(v: Option<T>) -> Value {
    super::opt_u(v)
}

/// A nullable unsigned field: `Err` when absent or of another type.
fn nullable_field(v: &Value, tag: u8) -> Result<Option<u64>, ()> {
    crate::fields::get(v, tag)
        .and_then(super::nullable)
        .ok_or(())
}

fn data_type_of(kind: u8) -> u8 {
    match kind {
        credential::PROGRAMMING_PIN => data_type::PROGRAMMING_CODE,
        credential::PIN => data_type::PIN,
        credential::RFID => data_type::RFID,
        credential::FINGERPRINT => data_type::FINGERPRINT,
        credential::FINGER_VEIN => data_type::FINGER_VEIN,
        credential::FACE => data_type::FACE,
        credential::ALIRO_CREDENTIAL_ISSUER_KEY => data_type::ALIRO_CREDENTIAL_ISSUER_KEY,
        credential::ALIRO_EVICTABLE_ENDPOINT_KEY => data_type::ALIRO_EVICTABLE_ENDPOINT_KEY,
        _ => data_type::ALIRO_NON_EVICTABLE_ENDPOINT_KEY,
    }
}

/// The biometric credential types, which the lock enrols itself.
fn is_biometric(kind: u8) -> bool {
    matches!(
        kind,
        credential::FINGERPRINT | credential::FINGER_VEIN | credential::FACE
    )
}

fn is_endpoint_key(kind: u8) -> bool {
    matches!(
        kind,
        credential::ALIRO_EVICTABLE_ENDPOINT_KEY | credential::ALIRO_NON_EVICTABLE_ENDPOINT_KEY
    )
}

fn is_aliro(kind: u8) -> bool {
    kind == credential::ALIRO_CREDENTIAL_ISSUER_KEY || is_endpoint_key(kind)
}

fn invalid() -> Invoked {
    status(Status::INVALID_COMMAND)
}

fn success() -> Invoked {
    status(Status::SUCCESS)
}

impl DoorLock {
    pub(crate) fn new(config: Config) -> Self {
        let pin = config.pin.clone();
        let users = config.users.clone();
        let mut creds = BTreeMap::new();
        if let Some(p) = &config.programming_pin {
            creds.insert(
                (credential::PROGRAMMING_PIN, 0),
                Cred {
                    data: p.clone(),
                    user: None,
                    creator: config.programming_pin_creator,
                    modifier: config.programming_pin_creator,
                },
            );
        }
        Self {
            features: config.features(),
            follows: false,
            lock_state: config.lock_state,
            actuator: config.actuator_enabled,
            door: config.door.and_then(|d| d.state),
            open_events: 0,
            closed_events: 0,
            open_period: 0,
            opened: None,
            language: config.language.clone().unwrap_or_default(),
            led: config.led_settings.unwrap_or(0),
            relock_time: config.auto_relock_time.unwrap_or(0),
            volume: config.sound_volume.unwrap_or(0),
            mode: config.operating_mode,
            local_programming: config.enable_local_programming.unwrap_or(true),
            one_touch: config.enable_one_touch_locking.unwrap_or(false),
            inside_led: config.enable_inside_status_led.unwrap_or(false),
            privacy_button: config.enable_privacy_mode_button.unwrap_or(false),
            lp_features: config.local_programming_features.unwrap_or(0),
            wrong_limit: pin.as_ref().map_or(5, |p| p.wrong_code_entry_limit),
            disable_time: pin.as_ref().map_or(60, |p| p.temporary_disable_time),
            send_pin: pin.as_ref().and_then(|p| p.send_over_the_air) == Some(true),
            require_pin: pin.as_ref().is_some_and(|p| p.require_for_remote),
            expiring_timeout: users
                .as_ref()
                .and_then(|u| u.expiring_user_timeout)
                .unwrap_or(1),
            users: BTreeMap::new(),
            creds,
            week: BTreeMap::new(),
            year: BTreeMap::new(),
            holidays: BTreeMap::new(),
            holiday_active: None,
            aliro: None,
            wrong: 0,
            lockout_until: None,
            relock_at: None,
            pending: None,
            clock: None,
            now: 0,
            config,
        }
    }

    fn has(&self, f: u32) -> bool {
        self.features & f != 0
    }

    fn total_users(&self) -> u16 {
        self.config.users.as_ref().map_or(0, |u| u.total)
    }

    fn user_index_ok(&self, u: u64) -> bool {
        u >= 1 && u <= u64::from(self.total_users())
    }

    // ----- credentials ---------------------------------------------------

    fn kind_supported(&self, kind: u8) -> bool {
        match kind {
            credential::PROGRAMMING_PIN => self.config.programming_pin.is_some(),
            credential::PIN => self.config.pin.is_some(),
            credential::RFID => self.config.rfid_on(),
            k if is_biometric(k) => self.config.biometric_slots(k).is_some(),
            k if is_aliro(k) => self.config.aliro.is_some(),
            _ => false,
        }
    }

    /// The slots of a credential type: 1 to this (0 alone for the
    /// ProgrammingPIN).
    fn kind_max(&self, kind: u8) -> u16 {
        match kind {
            credential::PIN => self.config.pin.as_ref().map_or(0, |p| p.users),
            credential::RFID => self.config.rfid_limits().0,
            k if is_biometric(k) => self.config.biometric_slots(k).unwrap_or(0),
            credential::ALIRO_CREDENTIAL_ISSUER_KEY => {
                self.config.aliro.as_ref().map_or(0, |a| a.issuer_keys)
            }
            k if is_endpoint_key(k) => self.config.aliro.as_ref().map_or(0, |a| a.endpoint_keys),
            _ => 0,
        }
    }

    fn index_ok(&self, kind: u8, index: u64) -> bool {
        if kind == credential::PROGRAMMING_PIN {
            return index == 0;
        }
        index >= 1 && index <= u64::from(self.kind_max(kind))
    }

    fn data_ok(&self, kind: u8, data: &[u8]) -> bool {
        match kind {
            // PIN codes are ASCII (App 5.2.8).
            credential::PIN | credential::PROGRAMMING_PIN => {
                let (min, max) = self
                    .config
                    .pin
                    .as_ref()
                    .map_or((1, 255), |p| (p.min_length, p.max_length));
                (usize::from(min)..=usize::from(max)).contains(&data.len()) && data.is_ascii()
            }
            // RFID codes are ASCII too (App 5.2.8): a card's UID as its
            // hex digits, say.
            credential::RFID => {
                let (_, min, max) = self.config.rfid_limits();
                (usize::from(min)..=usize::from(max)).contains(&data.len()) && data.is_ascii()
            }
            // The lock's own reference to a biometric template: the
            // cluster gives no format, so any data but none.
            k if is_biometric(k) => !data.is_empty(),
            // An uncompressed elliptic curve point (SEC 1, 2.3.3).
            _ => data.len() == 65 && data[0] == 0x04,
        }
    }

    /// The supported credential types, ProgrammingPIN aside.
    fn kinds(&self) -> Vec<u8> {
        (credential::PIN..=credential::ALIRO_NON_EVICTABLE_ENDPOINT_KEY)
            .filter(|k| self.kind_supported(*k))
            .collect()
    }

    fn user_creds(&self, user: u16) -> Vec<(u8, u16)> {
        self.creds
            .iter()
            .filter(|(_, c)| c.user == Some(user))
            .map(|(k, _)| *k)
            .collect()
    }

    /// The next slot of `kind` after `index` that is occupied (or free).
    fn next_index(&self, kind: u8, index: u16, occupied: bool) -> Option<u16> {
        if kind == credential::PROGRAMMING_PIN {
            return None;
        }
        (index.saturating_add(1)..=self.kind_max(kind))
            .find(|i| self.creds.contains_key(&(kind, *i)) == occupied)
    }

    // ----- events ----------------------------------------------------------

    fn op_event(
        &self,
        op: u8,
        src: u8,
        user: Option<u16>,
        who: Who,
        creds: &[(u8, u16)],
        out: &mut Out,
    ) {
        let mut v = vec![
            ctx(0, Value::Unsigned(op.into())),
            ctx(1, Value::Unsigned(src.into())),
            ctx(2, opt(user)),
            ctx(3, opt(who.fabric)),
            ctx(4, opt(who.node)),
        ];
        if self.has(feature::USR) {
            v.push(ctx(5, credential_list(creds)));
        }
        let p = if matches!(op, operation::UNLOCK | operation::FORCED_USER_EVENT) {
            Priority::Critical
        } else {
            Priority::Info
        };
        out.events
            .push((ID, event::LOCK_OPERATION, p, Value::Structure(v)));
    }

    #[allow(clippy::too_many_arguments)]
    fn error_event(
        &self,
        op: u8,
        src: u8,
        error: u8,
        user: Option<u16>,
        who: Who,
        creds: &[(u8, u16)],
        out: &mut Out,
    ) {
        // InvalidCredential belongs to the User feature.
        let error = if error == error::INVALID_CREDENTIAL && !self.has(feature::USR) {
            error::UNSPECIFIED
        } else {
            error
        };
        let mut v = vec![
            ctx(0, Value::Unsigned(op.into())),
            ctx(1, Value::Unsigned(src.into())),
            ctx(2, Value::Unsigned(error.into())),
            ctx(3, opt(user)),
            ctx(4, opt(who.fabric)),
            ctx(5, opt(who.node)),
        ];
        if self.has(feature::USR) {
            v.push(ctx(6, credential_list(creds)));
        }
        let p = if error == error::DISABLED_USER_DENIED || op == operation::LOCK {
            Priority::Critical
        } else {
            Priority::Info
        };
        out.events
            .push((ID, event::LOCK_OPERATION_ERROR, p, Value::Structure(v)));
    }

    #[allow(clippy::too_many_arguments)]
    fn user_change(
        &self,
        data: u8,
        op: u8,
        src: u8,
        user: Option<u16>,
        who: Who,
        index: Option<u16>,
        out: &mut Out,
    ) {
        if !self.has(feature::USR) {
            return;
        }
        out.events.push((
            ID,
            event::LOCK_USER_CHANGE,
            Priority::Info,
            Value::Structure(vec![
                ctx(0, Value::Unsigned(data.into())),
                ctx(1, Value::Unsigned(op.into())),
                ctx(2, Value::Unsigned(src.into())),
                ctx(3, opt(user)),
                ctx(4, opt(who.fabric)),
                ctx(5, opt(who.node)),
                ctx(6, opt(index)),
            ]),
        ));
    }

    fn alarm_supported(&self, code: u8) -> bool {
        match code {
            alarm::LOCK_JAMMED
            | alarm::LOCK_FACTORY_RESET
            | alarm::LOCK_RADIO_POWER_CYCLED
            | alarm::FRONT_ESCUTCHEON_REMOVED => true,
            alarm::WRONG_CODE_ENTRY_LIMIT | alarm::FORCED_USER => self.has(feature::USR),
            alarm::DOOR_FORCED_OPEN | alarm::DOOR_AJAR => self.has(feature::DPS),
            _ => false,
        }
    }

    fn alarm(&self, code: u8, out: &mut Out) {
        if self.alarm_supported(code) {
            out.events.push((
                ID,
                event::DOOR_LOCK_ALARM,
                Priority::Critical,
                Value::Structure(vec![ctx(0, Value::Unsigned(code.into()))]),
            ));
        }
    }

    // ----- access ----------------------------------------------------------

    fn locked_out(&self, now: u64) -> bool {
        self.lockout_until.is_some_and(|t| now < t)
    }

    /// A wrong code: past WrongCodeEntryLimit the keypad and the remote
    /// codes are refused for UserCodeTemporaryDisableTime.
    fn wrong_code(&mut self, now: u64, out: &mut Out) {
        self.wrong = self.wrong.saturating_add(1);
        if self.wrong >= self.wrong_limit.max(1) {
            self.wrong = 0;
            self.lockout_until = Some(now + u64::from(self.disable_time) * 1000);
            self.alarm(alarm::WRONG_CODE_ENTRY_LIMIT, out);
        }
    }

    fn schedule_allows(&self, user: u16, kind: u8, now: u64) -> bool {
        let Some(clock) = self.clock else {
            return false;
        };
        let local = clock.local_s(now);
        let days = local / 86_400;
        // 2000-01-01, the epoch, was a Saturday; Sunday is bit 0.
        let weekday = ((6 + days) % 7) as u8;
        let second = (local % 86_400) as u32;
        let weeks: Vec<&WeekDay> = self
            .week
            .range((user, 0)..=(user, u8::MAX))
            .map(|(_, w)| w)
            .collect();
        let years: Vec<(u32, u32)> = self
            .year
            .range((user, 0)..=(user, u8::MAX))
            .map(|(_, y)| *y)
            .collect();
        let in_week = weeks.iter().any(|w| {
            let start = u32::from(w.start.0) * 3600 + u32::from(w.start.1) * 60;
            let end = u32::from(w.end.0) * 3600 + u32::from(w.end.1) * 60;
            // 23:59 runs to the end of the day.
            let end = if w.end == (23, 59) { 86_400 } else { end };
            w.days & (1 << weekday) != 0 && second >= start && second < end
        });
        let in_year = years
            .iter()
            .any(|(s, e)| local >= u64::from(*s) && local <= u64::from(*e));
        match kind {
            user_type::WEEK_DAY_SCHEDULE => !weeks.is_empty() && in_week,
            user_type::YEAR_DAY_SCHEDULE => !years.is_empty() && in_year,
            _ => match (weeks.is_empty(), years.is_empty()) {
                (true, true) => false,
                (false, true) => in_week,
                (true, false) => in_year,
                (false, false) => in_week && in_year,
            },
        }
    }

    /// Checks credentials presented, remotely or at the lock.
    fn verify(
        &mut self,
        presented: &[(u8, Vec<u8>)],
        remote: bool,
        now: u64,
        out: &mut Out,
    ) -> Verdict {
        let mut found: Vec<(u8, u16, Option<u16>)> = Vec::new();
        for (kind, data) in presented {
            let hit = self.creds.iter().find(|((k, _), c)| {
                // A PIN may be the ProgrammingPIN; an issuer key never
                // operates the lock.
                (*k == *kind || *kind == credential::PIN && *k == credential::PROGRAMMING_PIN)
                    && *k != credential::ALIRO_CREDENTIAL_ISSUER_KEY
                    && c.data == *data
            });
            match hit {
                Some(((k, i), c)) => found.push((*k, *i, c.user)),
                None => {
                    self.wrong_code(now, out);
                    return Verdict::Deny {
                        error: error::INVALID_CREDENTIAL,
                        user: None,
                        creds: Vec::new(),
                    };
                }
            }
        }
        if found.is_empty() {
            return Verdict::Deny {
                error: error::INVALID_CREDENTIAL,
                user: None,
                creds: Vec::new(),
            };
        }
        self.wrong = 0;
        let creds: Vec<(u8, u16)> = found.iter().map(|(k, i, _)| (*k, *i)).collect();
        let owners: BTreeSet<Option<u16>> = found.iter().map(|(_, _, u)| *u).collect();
        if owners.len() > 1 {
            return Verdict::Deny {
                error: error::INVALID_CREDENTIAL,
                user: None,
                creds,
            };
        }
        let Some(Some(u)) = owners.first().copied() else {
            // The ProgrammingPIN: the programming user, unrestricted.
            return Verdict::Grant {
                user: None,
                creds,
                forced: false,
            };
        };
        let Some(rec) = self.users.get(&u) else {
            return Verdict::Deny {
                error: error::INVALID_CREDENTIAL,
                user: None,
                creds,
            };
        };
        let deny = |error| Verdict::Deny {
            error,
            user: Some(u),
            creds: creds.clone(),
        };
        if rec.status != user_status::OCCUPIED_ENABLED {
            return deny(error::DISABLED_USER_DENIED);
        }
        if found.len() < usize::from(rec.rule) + 1 {
            return deny(error::INVALID_CREDENTIAL);
        }
        match rec.kind {
            user_type::NON_ACCESS => Verdict::NonAccess {
                user: Some(u),
                creds,
            },
            user_type::REMOTE_ONLY if !remote => deny(error::INVALID_CREDENTIAL),
            user_type::WEEK_DAY_SCHEDULE
            | user_type::YEAR_DAY_SCHEDULE
            | user_type::SCHEDULE_RESTRICTED
                if !self.schedule_allows(u, rec.kind, now) =>
            {
                deny(error::RESTRICTED)
            }
            k => Verdict::Grant {
                user: Some(u),
                creds,
                forced: k == user_type::FORCED,
            },
        }
    }

    /// What a user's access does to the user: a disposable user is used
    /// up, an expiring user's time starts.
    fn used(&mut self, user: Option<u16>, now: u64, out: &mut Out) {
        let Some(u) = user else { return };
        let minutes = u64::from(self.expiring_timeout);
        let Some(rec) = self.users.get_mut(&u) else {
            return;
        };
        match rec.kind {
            user_type::DISPOSABLE => {
                rec.status = user_status::OCCUPIED_DISABLED;
                out.persist = true;
                self.user_change(
                    data_type::USER_INDEX,
                    data_operation::MODIFY,
                    source::UNSPECIFIED,
                    Some(u),
                    Who::default(),
                    Some(u),
                    out,
                );
            }
            user_type::EXPIRING if rec.expires.is_none() && rec.expires_left.is_none() => {
                rec.expires = Some(now + minutes * 60_000);
                rec.expires_utc = self.clock.map(|c| c.utc_s(now) + minutes * 60);
                out.persist = true;
            }
            _ => {}
        }
    }

    // ----- operating -------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    fn operate(
        &mut self,
        op: Operation,
        src: u8,
        user: Option<u16>,
        creds: Vec<(u8, u16)>,
        who: Who,
        pin: Option<Vec<u8>>,
        forced: bool,
        relock: Option<u32>,
        now: u64,
        out: &mut Out,
    ) {
        out.effects.push(Effect::DoorLock(DoorLockEffect::Operate {
            operation: op,
            source: src,
            user,
            credentials: creds.clone(),
            pin,
        }));
        // A following lock tells of the forced user once the thing has
        // acted, with the operation.
        if forced && !self.follows {
            self.alarm(alarm::FORCED_USER, out);
        }
        if op == Operation::Lock {
            self.relock_at = None;
        }
        self.pending = Some(Pending {
            op,
            source: src,
            user,
            creds,
            who,
            forced,
            relock,
        });
        if self.follows {
            return;
        }
        let state = match op {
            Operation::Lock => lock_state::LOCKED,
            Operation::Unlock if self.has(feature::UBOLT) => lock_state::UNLATCHED,
            Operation::Unlock | Operation::Unbolt => lock_state::UNLOCKED,
        };
        self.new_state(Some(state), now, out);
    }

    fn start_relock(&mut self, explicit: Option<u32>, now: u64) {
        let secs = explicit.unwrap_or(self.relock_time);
        self.relock_at = (secs > 0).then(|| now + u64::from(secs) * 1000);
    }

    /// LockState is now `s`, by the node's own lock or the thing's
    /// report: the pending operation's event, or one of an unknown
    /// source.
    fn new_state(&mut self, s: Option<u8>, now: u64, out: &mut Out) {
        let changed = s != self.lock_state;
        if changed {
            self.lock_state = s;
            out.changed.push((ID, attr::LOCK_STATE));
        }
        let unbolting = self.has(feature::UBOLT);
        match (s, self.pending.take()) {
            (Some(st), Some(p)) if p.reached_by(st, unbolting) => {
                if st == lock_state::UNLATCHED {
                    // The latch is pulled; Unlock follows when it is let
                    // go.
                    self.op_event(operation::UNLATCH, p.source, p.user, p.who, &p.creds, out);
                    self.pending = Some(p);
                    return;
                }
                if p.forced && self.follows {
                    self.alarm(alarm::FORCED_USER, out);
                }
                let op = match (p.forced, p.op) {
                    (true, _) => operation::FORCED_USER_EVENT,
                    (false, Operation::Lock) => operation::LOCK,
                    (false, _) => operation::UNLOCK,
                };
                self.op_event(op, p.source, p.user, p.who, &p.creds, out);
                if st == lock_state::UNLOCKED {
                    self.start_relock(p.relock, now);
                }
            }
            (None | Some(lock_state::NOT_FULLY_LOCKED), Some(p)) => {
                // Still on the way.
                self.pending = Some(p);
            }
            (_, _) if changed => {
                let op = match s {
                    Some(lock_state::LOCKED) => Some(operation::LOCK),
                    Some(lock_state::UNLOCKED) => Some(operation::UNLOCK),
                    Some(lock_state::UNLATCHED) => Some(operation::UNLATCH),
                    _ => None,
                };
                if let Some(op) = op {
                    self.op_event(op, source::UNSPECIFIED, None, Who::default(), &[], out);
                }
                if s == Some(lock_state::UNLOCKED) {
                    self.start_relock(None, now);
                }
            }
            _ => {}
        }
        if s == Some(lock_state::LOCKED) {
            self.relock_at = None;
        }
    }

    /// LockDoor, UnlockDoor, UnlockWithTimeout and UnboltDoor (App
    /// 5.2.10.1 to 5.2.10.3, 5.2.10.25).
    fn remote(
        &mut self,
        op: Operation,
        pin: Option<Vec<u8>>,
        relock: Option<u32>,
        call: &Call,
        out: &mut Out,
    ) -> Invoked {
        let now = call.now;
        let who = Who {
            fabric: call.fabric,
            node: call.writer,
        };
        let opcode = if op == Operation::Lock {
            operation::LOCK
        } else {
            operation::UNLOCK
        };
        // Modes without the remote interface, a disabled actuator and a
        // keypad lockout refuse the command, doing nothing.
        if matches!(
            self.mode,
            operating_mode::PRIVACY | operating_mode::NO_REMOTE_LOCK_UNLOCK
        ) || !self.actuator
            || self.locked_out(now)
        {
            return status(Status::FAILURE);
        }
        let cota = self.has(feature::COTA);
        let pin = pin.filter(|_| cota);
        let (mut user, mut creds, mut forced) = (None, Vec::new(), false);
        // A code given is always checked (App 5.2.10.1.1); in Passage
        // mode none is asked for.
        if let Some(code) = &pin {
            match self.verify(&[(credential::PIN, code.clone())], true, now, out) {
                Verdict::Deny { error, user, creds } => {
                    self.error_event(opcode, source::REMOTE, error, user, who, &creds, out);
                    return status(Status::FAILURE);
                }
                Verdict::NonAccess { user, creds } => {
                    self.op_event(
                        operation::NON_ACCESS_USER_EVENT,
                        source::REMOTE,
                        user,
                        who,
                        &creds,
                        out,
                    );
                    return status(Status::FAILURE);
                }
                Verdict::Grant {
                    user: u,
                    creds: c,
                    forced: f,
                } => {
                    (user, creds, forced) = (u, c, f);
                    self.used(user, now, out);
                }
            }
        } else if cota && self.require_pin && self.mode != operating_mode::PASSAGE {
            self.error_event(
                opcode,
                source::REMOTE,
                error::INVALID_CREDENTIAL,
                None,
                who,
                &[],
                out,
            );
            return status(Status::FAILURE);
        }
        self.operate(
            op,
            source::REMOTE,
            user,
            creds,
            who,
            pin,
            forced,
            relock,
            now,
            out,
        );
        success()
    }

    /// What happened at the lock itself (see [`Activity`]).
    fn activity(&mut self, a: &Activity, now: u64, out: &mut Out) -> Result<(), Status> {
        self.now = now;
        let source_ok = |s: u8| match s {
            source::SCHEDULE => self.has(feature::HDSCH),
            source::RFID => self.has(feature::RID),
            source::BIOMETRIC => self.has(feature::USR),
            source::ALIRO => self.has(feature::ALIRO),
            s => s <= source::REMOTE,
        };
        let op_ok = |o: u8| o <= operation::UNLATCH;
        // A credential the database knows names its user, when the
        // application gave none (App 5.2.11.3.3).
        let owner = |user: &Option<u16>, creds: &[(u8, u16)]| {
            user.or_else(|| {
                creds
                    .iter()
                    .find_map(|k| self.creds.get(k).and_then(|c| c.user))
            })
        };
        match a {
            Activity::Operated {
                operation: op,
                source: src,
                user,
                credentials,
            } => {
                if !op_ok(*op) || !source_ok(*src) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                let user = &owner(user, credentials);
                let state = match *op {
                    operation::LOCK => Some(lock_state::LOCKED),
                    operation::UNLOCK | operation::FORCED_USER_EVENT => Some(lock_state::UNLOCKED),
                    operation::UNLATCH => Some(lock_state::UNLATCHED),
                    _ => None,
                };
                // The lock acted on its own: whatever was pending is
                // superseded.
                self.pending = None;
                if let Some(st) = state
                    && self.lock_state != Some(st)
                {
                    self.lock_state = Some(st);
                    out.changed.push((ID, attr::LOCK_STATE));
                }
                self.op_event(*op, *src, *user, Who::default(), credentials, out);
                match state {
                    Some(lock_state::UNLOCKED) => self.start_relock(None, now),
                    Some(lock_state::LOCKED) => self.relock_at = None,
                    _ => {}
                }
                // Unlocking by hand ends Privacy mode (App 5.2.6.15.3).
                if *src == source::MANUAL
                    && matches!(state, Some(lock_state::UNLOCKED | lock_state::UNLATCHED))
                    && self.mode == operating_mode::PRIVACY
                {
                    self.set_mode(operating_mode::NORMAL, out);
                }
                Ok(())
            }
            Activity::Failed {
                operation: op,
                source: src,
                error: e,
                user,
                credentials,
            } => {
                if !op_ok(*op) || !source_ok(*src) || *e > error::INSUFFICIENT_BATTERY {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                let user = &owner(user, credentials);
                // A failure of the operation in flight carries that
                // operation's user, credentials and requester.
                let matches_pending = |p: &Pending| match (*op, p.op) {
                    (operation::LOCK, Operation::Lock) => true,
                    (operation::UNLOCK, Operation::Unlock | Operation::Unbolt) => true,
                    (operation::UNLATCH, Operation::Unlock) => {
                        self.lock_state == Some(lock_state::UNLATCHED)
                    }
                    _ => false,
                };
                let Some(p) = self.pending.take_if(|p| matches_pending(p)) else {
                    self.error_event(*op, *src, *e, *user, Who::default(), credentials, out);
                    return Ok(());
                };
                let (u, cr) = if user.is_none() && credentials.is_empty() {
                    (p.user, p.creds.clone())
                } else {
                    (*user, credentials.clone())
                };
                self.error_event(*op, p.source, *e, u, p.who, &cr, out);
                if *op == operation::UNLATCH {
                    // The bolt is back past unlocked: the unlock itself
                    // went through.
                    self.lock_state = Some(lock_state::UNLOCKED);
                    out.changed.push((ID, attr::LOCK_STATE));
                    let done = if p.forced {
                        operation::FORCED_USER_EVENT
                    } else {
                        operation::UNLOCK
                    };
                    self.op_event(done, p.source, u, p.who, &cr, out);
                    self.start_relock(p.relock, now);
                }
                Ok(())
            }
            Activity::Presented {
                operation: op,
                source: src,
                credentials,
            } => {
                if !matches!(*op, operation::LOCK | operation::UNLOCK) || !source_ok(*src) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.presented(*op, *src, credentials, now, out);
                Ok(())
            }
            Activity::Alarm(code) => {
                if !self.alarm_supported(*code) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.alarm(*code, out);
                Ok(())
            }
            Activity::UserProgrammed {
                source: src,
                index,
                name,
                unique_id,
                status,
                kind,
                rule,
            } => self.user_programmed(*src, *index, name, *unique_id, (*status, *kind, *rule), out),
            Activity::UserCleared { source: src, index } => {
                self.local_ok(*src, local_programming::CLEAR)?;
                if *index != ALL_U16 && !self.user_index_ok((*index).into()) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                // The thing cleared its own copy: the effects are dropped.
                let mut scratch = Out::default();
                if *index == ALL_U16 {
                    let all: Vec<u16> = self.users.keys().copied().collect();
                    for u in all {
                        self.clear_one_user(u, &mut scratch);
                    }
                } else {
                    self.clear_one_user(*index, &mut scratch);
                }
                out.persist = true;
                self.user_change(
                    data_type::USER_INDEX,
                    data_operation::CLEAR,
                    *src,
                    Some(*index),
                    Who::default(),
                    Some(*index),
                    out,
                );
                Ok(())
            }
            Activity::CredentialProgrammed {
                source: src,
                kind,
                index,
                user,
                data,
            } => self.credential_programmed(*src, *kind, *index, *user, data, out),
            Activity::AliroStepUp {
                issuer,
                key,
                operation: op,
            } => {
                if op.is_some_and(|o| !op_ok(o)) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                let used = self.step_up(*issuer, key.as_deref(), out)?;
                if let Some(op) = op {
                    let user = self.creds.get(&used).and_then(|c| c.user);
                    self.activity(
                        &Activity::Operated {
                            operation: *op,
                            source: source::ALIRO,
                            user,
                            credentials: vec![used],
                        },
                        now,
                        out,
                    )?;
                }
                Ok(())
            }
            Activity::CredentialCleared {
                source: src,
                kind,
                index,
            } => {
                let (kind, index) = (*kind, *index);
                if kind == credential::PROGRAMMING_PIN
                    || !self.kind_supported(kind)
                    || index != ALL_U16 && !self.index_ok(kind, index.into())
                {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.local_ok(*src, local_programming::CLEAR)?;
                let owner = if index == ALL_U16 {
                    None
                } else {
                    match self.creds.get(&(kind, index)) {
                        Some(c) => c.user,
                        None => return Ok(()),
                    }
                };
                let mut ev = Out::default();
                self.clear_creds(
                    |k, i| k == kind && (index == ALL_U16 || i == index),
                    *src,
                    Who::default(),
                    &mut ev,
                );
                // The thing did this itself: it needs no word of it.
                ev.effects.clear();
                self.user_change(
                    data_type_of(kind),
                    data_operation::CLEAR,
                    *src,
                    owner,
                    Who::default(),
                    Some(index),
                    out,
                );
                out.events.append(&mut ev.events);
                out.persist = true;
                Ok(())
            }
        }
    }

    /// Whether a change made at the lock by `src` may be made: local
    /// programming of the kind `bit` must be enabled (App 5.2.9.27,
    /// 5.2.9.31); an Aliro step-up is not local programming.
    fn local_ok(&self, src: u8, bit: u8) -> Result<(), Status> {
        let src_ok = match src {
            source::UNSPECIFIED | source::KEYPAD => true,
            source::ALIRO => self.has(feature::ALIRO),
            _ => false,
        };
        if !self.has(feature::USR) || !src_ok {
            return Err(Status::CONSTRAINT_ERROR);
        }
        if src == source::ALIRO || self.local_programming || self.lp_features & bit != 0 {
            Ok(())
        } else {
            Err(Status::INVALID_IN_STATE)
        }
    }

    /// A user record programmed at the lock (see
    /// [`Activity::UserProgrammed`]).
    fn user_programmed(
        &mut self,
        src: u8,
        index: u16,
        name: &str,
        unique_id: Option<u32>,
        (status, kind, rl): (u8, u8, u8),
        out: &mut Out,
    ) -> Result<(), Status> {
        if src == source::ALIRO {
            return Err(Status::CONSTRAINT_ERROR);
        }
        let exists = self.users.contains_key(&index);
        let bit = if exists {
            local_programming::MODIFY
        } else {
            local_programming::ADD
        };
        self.local_ok(src, bit)?;
        let kind_ok = match kind {
            user_type::UNRESTRICTED
            | user_type::PROGRAMMING
            | user_type::NON_ACCESS
            | user_type::FORCED
            | user_type::DISPOSABLE
            | user_type::EXPIRING => true,
            user_type::YEAR_DAY_SCHEDULE => self.has(feature::YDSCH),
            user_type::WEEK_DAY_SCHEDULE => self.has(feature::WDSCH),
            user_type::SCHEDULE_RESTRICTED => self.has(feature::WDSCH) || self.has(feature::YDSCH),
            user_type::REMOTE_ONLY => self.has(feature::COTA) && self.has(feature::PIN),
            _ => false,
        };
        let rules = self.config.users.as_ref().map_or(1, |u| u.rules | 1);
        if !self.user_index_ok(index.into())
            || name.len() > 10
            || unique_id == Some(u32::MAX)
            || !matches!(
                status,
                user_status::OCCUPIED_ENABLED | user_status::OCCUPIED_DISABLED
            )
            || !kind_ok
            || rl > rule::TRI
            || rules & (1 << rl) == 0
        {
            return Err(Status::CONSTRAINT_ERROR);
        }
        let rec = self.users.entry(index).or_insert_with(|| User::new(None));
        if rec.kind != kind {
            rec.expires = None;
            rec.expires_left = None;
            rec.expires_utc = None;
        }
        rec.name = name.to_owned();
        rec.unique_id = unique_id.unwrap_or(u32::MAX);
        rec.status = status;
        rec.kind = kind;
        rec.rule = rl;
        // Changed outside the Interaction Model: no modifying fabric.
        rec.modifier = None;
        out.persist = true;
        let op = if exists {
            data_operation::MODIFY
        } else {
            data_operation::ADD
        };
        self.user_change(
            data_type::USER_INDEX,
            op,
            src,
            Some(index),
            Who::default(),
            Some(index),
            out,
        );
        Ok(())
    }

    /// A credential programmed at the lock (see
    /// [`Activity::CredentialProgrammed`]).
    fn credential_programmed(
        &mut self,
        src: u8,
        kind: u8,
        index: u16,
        user: Option<u16>,
        data: &[u8],
        out: &mut Out,
    ) -> Result<(), Status> {
        let programming = kind == credential::PROGRAMMING_PIN;
        if !self.kind_supported(kind)
            || !self.index_ok(kind, index.into())
            || !self.data_ok(kind, data)
            || programming != user.is_none()
            || user.is_some_and(|u| !self.users.contains_key(&u))
            || src == source::ALIRO && !is_endpoint_key(kind)
        {
            return Err(Status::CONSTRAINT_ERROR);
        }
        let existing = self.creds.get(&(kind, index));
        if existing.is_some_and(|c| c.user != user) {
            return Err(Status::CONSTRAINT_ERROR);
        }
        let exists = existing.is_some();
        let bit = if exists {
            local_programming::MODIFY
        } else {
            local_programming::ADD
        };
        self.local_ok(src, bit)?;
        if self
            .creds
            .iter()
            .any(|((k, i), c)| *k == kind && *i != index && c.data == data)
        {
            return Err(Status::CONSTRAINT_ERROR);
        }
        if !exists && let Some(u) = user {
            let per_user = self
                .config
                .users
                .as_ref()
                .map_or(0, |u| usize::from(u.credentials_per_user));
            let keys = self
                .creds
                .keys()
                .filter(|(k, _)| is_endpoint_key(*k))
                .count();
            if self.user_creds(u).len() >= per_user
                || is_endpoint_key(kind) && keys >= usize::from(self.kind_max(kind))
            {
                return Err(Status::RESOURCE_EXHAUSTED);
            }
        }
        match self.creds.get_mut(&(kind, index)) {
            Some(c) => {
                c.data = data.to_vec();
                c.modifier = None;
            }
            None => {
                self.creds.insert(
                    (kind, index),
                    Cred {
                        data: data.to_vec(),
                        user,
                        creator: None,
                        modifier: None,
                    },
                );
            }
        }
        out.persist = true;
        let op = if exists {
            data_operation::MODIFY
        } else {
            data_operation::ADD
        };
        self.user_change(
            data_type_of(kind),
            op,
            src,
            user,
            Who::default(),
            (!programming).then_some(index),
            out,
        );
        Ok(())
    }

    /// An Aliro step-up (App 5.2.6.9.1): the endpoint key, if any, joins
    /// the issuer key's user as an evictable key, one of the user's
    /// evictable keys making room when the user's or the lock's limit is
    /// reached; with no such key to evict, or no key given, none is
    /// added. Returns the credential the step-up stands for: the new key,
    /// or the issuer key.
    fn step_up(
        &mut self,
        issuer: u16,
        key: Option<&[u8]>,
        out: &mut Out,
    ) -> Result<(u8, u16), Status> {
        let issuer = (credential::ALIRO_CREDENTIAL_ISSUER_KEY, issuer);
        let Some(user) = self.creds.get(&issuer).and_then(|c| c.user) else {
            return Err(Status::CONSTRAINT_ERROR);
        };
        let kind = credential::ALIRO_EVICTABLE_ENDPOINT_KEY;
        let Some(key) = key else {
            return Ok(issuer);
        };
        if !self.data_ok(kind, key) {
            return Err(Status::CONSTRAINT_ERROR);
        }
        // The key is already there: nothing to add.
        if let Some((k, c)) = self
            .creds
            .iter()
            .find(|((k, _), c)| is_endpoint_key(*k) && c.data == key)
        {
            return if c.user == Some(user) {
                Ok(*k)
            } else {
                Err(Status::CONSTRAINT_ERROR)
            };
        }
        let per_user = self
            .config
            .users
            .as_ref()
            .map_or(0, |u| usize::from(u.credentials_per_user));
        let keys = self
            .creds
            .keys()
            .filter(|(k, _)| is_endpoint_key(*k))
            .count();
        let full =
            self.user_creds(user).len() >= per_user || keys >= usize::from(self.kind_max(kind));
        if full {
            let Some(evict) = self
                .creds
                .iter()
                .find(|((k, _), c)| *k == kind && c.user == Some(user))
                .map(|(k, _)| k.1)
            else {
                return Ok(issuer);
            };
            // As ClearCredential would, but at the lock: no fabric, source
            // Aliro; the user keeps the new key, so is not cleared.
            self.creds.remove(&(kind, evict));
            out.effects
                .push(Effect::DoorLock(DoorLockEffect::CredentialCleared {
                    kind,
                    index: evict,
                }));
            self.user_change(
                data_type_of(kind),
                data_operation::CLEAR,
                source::ALIRO,
                Some(user),
                Who::default(),
                Some(evict),
                out,
            );
        }
        let max = self.kind_max(kind);
        let Some(index) = (1..=max).find(|i| !self.creds.contains_key(&(kind, *i))) else {
            return Ok(issuer);
        };
        self.creds.insert(
            (kind, index),
            Cred {
                data: key.to_vec(),
                user: Some(user),
                creator: None,
                modifier: None,
            },
        );
        out.persist = true;
        out.effects
            .push(Effect::DoorLock(DoorLockEffect::CredentialSet {
                kind,
                index,
                user: Some(user),
                data: key.to_vec(),
            }));
        self.user_change(
            data_type_of(kind),
            data_operation::ADD,
            source::ALIRO,
            Some(user),
            Who::default(),
            Some(index),
            out,
        );
        Ok((kind, index))
    }

    /// Credentials presented at the lock (App 5.2.6.15 for the modes).
    fn presented(&mut self, op: u8, src: u8, creds: &[(u8, Vec<u8>)], now: u64, out: &mut Out) {
        let operation = if op == operation::LOCK {
            Operation::Lock
        } else {
            Operation::Unlock
        };
        // During a lockout attempts are ignored.
        if self.locked_out(now) {
            return;
        }
        let who = Who::default();
        if self.mode == operating_mode::PASSAGE {
            self.operate(
                operation,
                src,
                None,
                Vec::new(),
                who,
                None,
                false,
                None,
                now,
                out,
            );
            return;
        }
        if self.mode == operating_mode::PRIVACY {
            self.error_event(op, src, error::UNSPECIFIED, None, who, &[], out);
            return;
        }
        match self.verify(creds, false, now, out) {
            Verdict::Deny { error, user, creds } => {
                self.error_event(op, src, error, user, who, &creds, out);
            }
            Verdict::NonAccess { user, creds } => {
                self.op_event(
                    operation::NON_ACCESS_USER_EVENT,
                    src,
                    user,
                    who,
                    &creds,
                    out,
                );
            }
            Verdict::Grant {
                user,
                creds,
                forced,
            } => {
                // In Vacation mode the keypad serves the programming user
                // only, and RFID no one (App 5.2.6.15).
                let programming = user.is_none()
                    || user
                        .and_then(|u| self.users.get(&u))
                        .is_some_and(|r| r.kind == user_type::PROGRAMMING);
                if self.mode == operating_mode::VACATION && (src == source::RFID || !programming) {
                    self.error_event(op, src, error::UNSPECIFIED, user, who, &creds, out);
                    return;
                }
                self.used(user, now, out);
                self.operate(
                    operation, src, user, creds, who, None, forced, None, now, out,
                );
            }
        }
    }

    fn set_mode(&mut self, mode: u8, out: &mut Out) {
        if mode != self.mode {
            self.mode = mode;
            out.changed.push((ID, attr::OPERATING_MODE));
            out.persist = true;
            out.effects.push(Effect::Written {
                cluster: ID,
                attribute: attr::OPERATING_MODE,
                value: Value::Unsigned(mode.into()),
            });
        }
    }

    // ----- holidays --------------------------------------------------------

    fn holiday_now(&self, now: u64) -> Option<(u8, u8)> {
        let local = self.clock?.local_s(now);
        self.holidays
            .iter()
            .find(|(_, h)| local >= u64::from(h.start) && local < u64::from(h.end))
            .map(|(i, h)| (*i, h.mode))
    }

    /// A holiday schedule in force sets OperatingMode; when it ends, the
    /// mode before it returns.
    fn apply_holidays(&mut self, now: u64, out: &mut Out) {
        let active = self.holiday_now(now);
        match (self.holiday_active, active) {
            (None, Some((i, m))) => {
                self.holiday_active = Some((i, self.mode));
                self.set_mode(m, out);
                out.persist = true;
            }
            (Some((was, prev)), Some((i, m))) if was != i => {
                self.holiday_active = Some((i, prev));
                self.set_mode(m, out);
                out.persist = true;
            }
            (Some((_, prev)), None) => {
                self.holiday_active = None;
                self.set_mode(prev, out);
                out.persist = true;
            }
            _ => {}
        }
    }

    fn next_holiday_edge(&self) -> Option<u64> {
        let clock = self.clock?;
        let now = self.now;
        let local = clock.local_s(now);
        let edge = self
            .holidays
            .values()
            .flat_map(|h| [u64::from(h.start), u64::from(h.end)])
            .filter(|e| *e > local)
            .min()?;
        Some(now + (edge - local) * 1000 - clock.ms_into_second(now))
    }
}

// ----- users, credentials and schedules ----------------------------------

impl DoorLock {
    /// SetUser (App 5.2.10.16).
    fn set_user(&mut self, v: &Value, call: &Call, out: &mut Out) -> Invoked {
        let who = Who {
            fabric: call.fabric,
            node: call.writer,
        };
        let op = crate::fields::uint(v, 0);
        let idx = crate::fields::uint(v, 1).unwrap_or(0);
        let (Ok(name), Ok(uid), Ok(st), Ok(kind), Ok(rl)) = (
            match crate::fields::get(v, 2) {
                Some(Value::Null) => Ok(None),
                Some(Value::Utf8(s)) => Ok(Some(s.clone())),
                _ => Err(()),
            },
            nullable_field(v, 3),
            nullable_field(v, 4),
            nullable_field(v, 5),
            nullable_field(v, 6),
        ) else {
            return invalid();
        };
        // SetUser's UserType constraint leaves out the year day, week day
        // and programming user types: those only arise at the lock.
        let allowed_type = |k: u64| match k as u8 {
            user_type::UNRESTRICTED
            | user_type::NON_ACCESS
            | user_type::FORCED
            | user_type::DISPOSABLE
            | user_type::EXPIRING => true,
            user_type::SCHEDULE_RESTRICTED => {
                self.has(feature::WDSCH) || self.has(feature::YDSCH)
            }
            user_type::REMOTE_ONLY => self.has(feature::COTA) && self.has(feature::PIN),
            _ => false,
        } && k <= 0xFF;
        let rules = self.config.users.as_ref().map_or(1, |u| u.rules | 1);
        let ok = self.user_index_ok(idx)
            && matches!(
                op.map(|o| o as u8),
                Some(data_operation::ADD | data_operation::MODIFY)
            )
            && name.as_ref().is_none_or(|n| n.len() <= 10)
            && uid.is_none_or(|u| u <= 0xFFFF_FFFF)
            && st.is_none_or(|s| {
                s == u64::from(user_status::OCCUPIED_ENABLED)
                    || s == u64::from(user_status::OCCUPIED_DISABLED)
            })
            && kind.is_none_or(allowed_type)
            && rl.is_none_or(|r| r <= 2 && rules & (1 << r) != 0);
        if !ok {
            return invalid();
        }
        let idx = idx as u16;
        let add = op == Some(u64::from(data_operation::ADD));
        let exists = self.users.contains_key(&idx);
        if add {
            if exists {
                return Invoked::Status(StatusIB::cluster(cluster_status::OCCUPIED));
            }
            let mut u = User::new(call.fabric);
            if let Some(n) = name {
                u.name = n;
            }
            if let Some(x) = uid {
                u.unique_id = x as u32;
            }
            if let Some(x) = st {
                u.status = x as u8;
            }
            if let Some(x) = kind {
                u.kind = x as u8;
            }
            if let Some(x) = rl {
                u.rule = x as u8;
            }
            self.users.insert(idx, u);
        } else {
            let Some(u) = self.users.get_mut(&idx) else {
                return invalid();
            };
            // Only the creating fabric may rename or renumber a user.
            if (name.is_some() || uid.is_some()) && u.creator != call.fabric {
                return invalid();
            }
            if let Some(n) = name {
                u.name = n;
            }
            if let Some(x) = uid {
                u.unique_id = x as u32;
            }
            if let Some(x) = st {
                u.status = x as u8;
            }
            if let Some(x) = kind {
                if x as u8 != u.kind {
                    u.expires = None;
                    u.expires_left = None;
                    u.expires_utc = None;
                }
                u.kind = x as u8;
            }
            if let Some(x) = rl {
                u.rule = x as u8;
            }
            u.modifier = call.fabric;
        }
        out.persist = true;
        let dop = if add {
            data_operation::ADD
        } else {
            data_operation::MODIFY
        };
        self.user_change(
            data_type::USER_INDEX,
            dop,
            source::REMOTE,
            Some(idx),
            who,
            Some(idx),
            out,
        );
        success()
    }

    /// GetUser (App 5.2.10.17, 5.2.10.18).
    fn get_user(&self, v: &Value) -> Invoked {
        let idx = crate::fields::uint(v, 0).unwrap_or(0);
        if !self.user_index_ok(idx) {
            return invalid();
        }
        let idx = idx as u16;
        let next = self
            .users
            .range(idx.saturating_add(1)..)
            .next()
            .map(|(i, _)| *i);
        let mut f = vec![ctx(0, Value::Unsigned(idx.into()))];
        match self.users.get(&idx) {
            None => {
                f.extend((1..=8).map(|t| ctx(t, Value::Null)));
            }
            Some(u) => {
                let creds = self.user_creds(idx);
                f.extend([
                    ctx(1, Value::Utf8(u.name.clone())),
                    // The default 0xFFFFFFFF is outside a nullable
                    // uint32's range: it goes as null.
                    ctx(2, opt(Some(u.unique_id).filter(|x| *x != u32::MAX))),
                    ctx(3, Value::Unsigned(u.status.into())),
                    ctx(4, Value::Unsigned(u.kind.into())),
                    ctx(5, Value::Unsigned(u.rule.into())),
                    ctx(
                        6,
                        match credential_list(&creds) {
                            Value::Null => Value::Array(Vec::new()),
                            l => l,
                        },
                    ),
                    ctx(7, opt(u.creator)),
                    ctx(8, opt(u.modifier)),
                ]);
            }
        }
        f.push(ctx(9, opt(next)));
        Invoked::Response(cmd::GET_USER_RESPONSE, Value::Structure(f))
    }

    /// Clears a user: its credentials and schedules go with it.
    fn clear_one_user(&mut self, idx: u16, out: &mut Out) {
        self.users.remove(&idx);
        let gone: Vec<(u8, u16)> = self.user_creds(idx);
        for k in gone {
            self.creds.remove(&k);
            out.effects
                .push(Effect::DoorLock(DoorLockEffect::CredentialCleared {
                    kind: k.0,
                    index: k.1,
                }));
        }
        self.week.retain(|(u, _), _| *u != idx);
        self.year.retain(|(u, _), _| *u != idx);
        out.persist = true;
    }

    /// ClearUser (App 5.2.10.19).
    fn clear_user(&mut self, v: &Value, call: &Call, out: &mut Out) -> Invoked {
        let idx = crate::fields::uint(v, 0).unwrap_or(0);
        if idx != u64::from(ALL_U16) && !self.user_index_ok(idx) {
            return invalid();
        }
        let idx = idx as u16;
        if idx == ALL_U16 {
            let all: Vec<u16> = self.users.keys().copied().collect();
            for u in all {
                self.clear_one_user(u, out);
            }
        } else {
            self.clear_one_user(idx, out);
        }
        out.persist = true;
        self.user_change(
            data_type::USER_INDEX,
            data_operation::CLEAR,
            source::REMOTE,
            Some(idx),
            Who {
                fabric: call.fabric,
                node: call.writer,
            },
            Some(idx),
            out,
        );
        success()
    }

    fn set_credential_response(code: u8, user: Option<u16>, next: Option<u16>) -> Invoked {
        Invoked::Response(
            cmd::SET_CREDENTIAL_RESPONSE,
            Value::Structure(vec![
                ctx(0, Value::Unsigned(code.into())),
                ctx(1, opt(user)),
                ctx(2, opt(next)),
            ]),
        )
    }

    /// SetCredential (App 5.2.10.20, 5.2.10.21).
    fn set_credential(&mut self, v: &Value, call: &Call, out: &mut Out) -> Invoked {
        let who = Who {
            fabric: call.fabric,
            node: call.writer,
        };
        let op = crate::fields::uint(v, 0).unwrap_or(0xFF);
        let c = crate::fields::get(v, 1);
        let kind = c.and_then(|c| crate::fields::uint(c, 0)).unwrap_or(0xFF);
        let index = c.and_then(|c| crate::fields::uint(c, 1)).unwrap_or(0);
        let data = crate::fields::bytes(v, 2).map(<[u8]>::to_vec);
        let (Ok(user), Ok(st), Ok(ut), Some(data)) = (
            nullable_field(v, 3),
            nullable_field(v, 4),
            nullable_field(v, 5),
            data,
        ) else {
            return invalid();
        };
        let code_invalid = Status::INVALID_COMMAND.0;
        let fail = |code: u8| Self::set_credential_response(code, None, None);
        // A biometric credential is enrolled at the lock: the cluster
        // defines no data a client could send for one (App 5.2.4.3,
        // 5.2.4.6).
        if kind > 0xFF
            || !self.kind_supported(kind as u8)
            || !self.index_ok(kind as u8, index)
            || is_biometric(kind as u8)
        {
            return fail(code_invalid);
        }
        let kind = kind as u8;
        let index = index as u16;
        let next = self.next_index(kind, index, false);
        let fail = |code: u8| Self::set_credential_response(code, None, next);
        let status_ok = st.is_none_or(|s| {
            s == u64::from(user_status::OCCUPIED_ENABLED)
                || s == u64::from(user_status::OCCUPIED_DISABLED)
        });
        let type_ok = ut.is_none_or(|t| {
            matches!(
                t as u8,
                user_type::UNRESTRICTED
                    | user_type::PROGRAMMING
                    | user_type::NON_ACCESS
                    | user_type::FORCED
                    | user_type::DISPOSABLE
                    | user_type::EXPIRING
            ) && t <= 0xFF
                || t == u64::from(user_type::REMOTE_ONLY)
                    && self.has(feature::COTA)
                    && self.has(feature::PIN)
        });
        if !status_ok || !type_ok || user.is_some_and(|u| !self.user_index_ok(u)) {
            return fail(code_invalid);
        }
        if !self.data_ok(kind, &data) {
            return fail(code_invalid);
        }
        // The same data under another slot of the type is a duplicate.
        if self
            .creds
            .iter()
            .any(|((k, i), c)| *k == kind && *i != index && c.data == data)
        {
            return fail(cluster_status::DUPLICATE);
        }
        let user = user.map(|u| u as u16);
        let modify = op == u64::from(data_operation::MODIFY);
        if op != u64::from(data_operation::ADD) && !modify {
            return fail(code_invalid);
        }
        let mut created = None;
        if kind == credential::PROGRAMMING_PIN {
            // Only its modification is defined: by the fabric that made
            // it, as the programming user.
            let ok = modify
                && user.is_none()
                && st.is_none()
                && ut == Some(u64::from(user_type::PROGRAMMING));
            let Some(cred) = self.creds.get_mut(&(kind, 0)).filter(|_| ok) else {
                return fail(code_invalid);
            };
            if cred.creator.is_none() || cred.creator != call.fabric {
                return fail(code_invalid);
            }
            cred.data = data.clone();
            cred.modifier = call.fabric;
        } else if modify {
            let Some(u) = user else {
                return fail(code_invalid);
            };
            if st.is_some() || ut.is_some() {
                return fail(code_invalid);
            }
            let Some(rec) = self.users.get(&u) else {
                return fail(code_invalid);
            };
            if rec.creator != call.fabric {
                return fail(code_invalid);
            }
            let Some(cred) = self.creds.get(&(kind, index)) else {
                return fail(code_invalid);
            };
            if cred.user != Some(u) {
                return fail(cluster_status::OCCUPIED);
            }
            if cred.creator != call.fabric {
                return fail(code_invalid);
            }
            if let Some(c) = self.creds.get_mut(&(kind, index)) {
                c.data = data.clone();
                c.modifier = call.fabric;
            }
            if let Some(r) = self.users.get_mut(&u) {
                r.modifier = call.fabric;
            }
        } else {
            if self.creds.contains_key(&(kind, index)) {
                return fail(cluster_status::OCCUPIED);
            }
            if is_endpoint_key(kind) {
                let keys = self
                    .creds
                    .keys()
                    .filter(|(k, _)| is_endpoint_key(*k))
                    .count();
                if keys >= usize::from(self.kind_max(kind)) {
                    return fail(Status::RESOURCE_EXHAUSTED.0);
                }
            }
            let per_user = self
                .config
                .users
                .as_ref()
                .map_or(0, |u| usize::from(u.credentials_per_user));
            match user {
                None => {
                    if ut == Some(u64::from(user_type::PROGRAMMING)) {
                        return fail(code_invalid);
                    }
                    let Some(free) = (1..=self.total_users()).find(|i| !self.users.contains_key(i))
                    else {
                        return fail(Status::RESOURCE_EXHAUSTED.0);
                    };
                    if per_user == 0 {
                        return fail(Status::RESOURCE_EXHAUSTED.0);
                    }
                    let mut u = User::new(call.fabric);
                    if let Some(s) = st {
                        u.status = s as u8;
                    }
                    if let Some(t) = ut {
                        u.kind = t as u8;
                    }
                    self.users.insert(free, u);
                    created = Some(free);
                }
                Some(u) => {
                    if st.is_some() || ut.is_some() {
                        return fail(code_invalid);
                    }
                    let Some(rec) = self.users.get(&u) else {
                        return fail(code_invalid);
                    };
                    if rec.creator != call.fabric {
                        return fail(code_invalid);
                    }
                    if self.user_creds(u).len() >= per_user {
                        return fail(Status::RESOURCE_EXHAUSTED.0);
                    }
                    if let Some(r) = self.users.get_mut(&u) {
                        r.modifier = call.fabric;
                    }
                }
            }
            self.creds.insert(
                (kind, index),
                Cred {
                    data: data.clone(),
                    user: created.or(user),
                    creator: call.fabric,
                    modifier: call.fabric,
                },
            );
        }
        out.persist = true;
        let owner = if kind == credential::PROGRAMMING_PIN {
            None
        } else {
            created.or(user)
        };
        out.effects
            .push(Effect::DoorLock(DoorLockEffect::CredentialSet {
                kind,
                index,
                user: owner,
                data,
            }));
        let dop = if modify {
            data_operation::MODIFY
        } else {
            data_operation::ADD
        };
        let data_index = (kind != credential::PROGRAMMING_PIN).then_some(index);
        self.user_change(
            data_type_of(kind),
            dop,
            source::REMOTE,
            owner,
            who,
            data_index,
            out,
        );
        let next = self.next_index(kind, index, false);
        Self::set_credential_response(Status::SUCCESS.0, created, next)
    }

    /// GetCredentialStatus (App 5.2.10.22, 5.2.10.23).
    fn get_credential_status(&self, v: &Value) -> Invoked {
        let c = crate::fields::get(v, 0);
        let kind = c.and_then(|c| crate::fields::uint(c, 0)).unwrap_or(0xFF);
        let index = c.and_then(|c| crate::fields::uint(c, 1)).unwrap_or(0);
        if kind > 0xFF || !self.kind_supported(kind as u8) || !self.index_ok(kind as u8, index) {
            return invalid();
        }
        let (kind, index) = (kind as u8, index as u16);
        let cred = self.creds.get(&(kind, index));
        let mut f = vec![
            ctx(0, Value::Bool(cred.is_some())),
            ctx(1, opt(cred.and_then(|c| c.user))),
            ctx(2, opt(cred.and_then(|c| c.creator))),
            ctx(3, opt(cred.and_then(|c| c.modifier))),
            ctx(4, opt(self.next_index(kind, index, true))),
        ];
        if is_aliro(kind) {
            f.push(ctx(
                5,
                cred.map_or(Value::Null, |c| Value::Bytes(c.data.clone())),
            ));
        }
        Invoked::Response(cmd::GET_CREDENTIAL_STATUS_RESPONSE, Value::Structure(f))
    }

    /// Clears the credentials `which` picks, then the users left without
    /// one; the users so cleared each get an event.
    fn clear_creds(&mut self, which: impl Fn(u8, u16) -> bool, src: u8, who: Who, out: &mut Out) {
        let gone: Vec<((u8, u16), Cred)> = self
            .creds
            .iter()
            .filter(|((k, i), _)| *k != credential::PROGRAMMING_PIN && which(*k, *i))
            .map(|(k, c)| (*k, c.clone()))
            .collect();
        let mut owners = BTreeSet::new();
        for (k, c) in &gone {
            self.creds.remove(k);
            out.effects
                .push(Effect::DoorLock(DoorLockEffect::CredentialCleared {
                    kind: k.0,
                    index: k.1,
                }));
            if let Some(u) = c.user {
                owners.insert(u);
            }
        }
        for u in owners {
            if self.user_creds(u).is_empty() && self.users.contains_key(&u) {
                self.clear_one_user(u, out);
                self.user_change(
                    data_type::USER_INDEX,
                    data_operation::CLEAR,
                    src,
                    Some(u),
                    who,
                    Some(u),
                    out,
                );
            }
        }
        out.persist = true;
    }

    /// ClearCredential (App 5.2.10.24).
    fn clear_credential(&mut self, v: &Value, call: &Call, out: &mut Out) -> Invoked {
        let who = Who {
            fabric: call.fabric,
            node: call.writer,
        };
        let c = crate::fields::get(v, 0);
        if matches!(c, Some(Value::Null)) {
            let kinds = self.kinds();
            // One event per type cleared, before the users' events.
            let mut ev = Out::default();
            self.clear_creds(|_, _| true, source::REMOTE, who, &mut ev);
            for k in kinds {
                self.user_change(
                    data_type_of(k),
                    data_operation::CLEAR,
                    source::REMOTE,
                    None,
                    who,
                    Some(ALL_U16),
                    out,
                );
            }
            out.effects.append(&mut ev.effects);
            out.events.append(&mut ev.events);
            out.persist = true;
            return success();
        }
        let kind = c.and_then(|c| crate::fields::uint(c, 0)).unwrap_or(0xFF);
        let index = c.and_then(|c| crate::fields::uint(c, 1)).unwrap_or(0);
        if kind > 0xFF
            || kind == u64::from(credential::PROGRAMMING_PIN)
            || !self.kind_supported(kind as u8)
            || index != u64::from(ALL_U16) && !self.index_ok(kind as u8, index)
        {
            return invalid();
        }
        let (kind, index) = (kind as u8, index as u16);
        if index == ALL_U16 {
            let mut ev = Out::default();
            self.clear_creds(|k, _| k == kind, source::REMOTE, who, &mut ev);
            self.user_change(
                data_type_of(kind),
                data_operation::CLEAR,
                source::REMOTE,
                None,
                who,
                Some(ALL_U16),
                out,
            );
            out.effects.append(&mut ev.effects);
            out.events.append(&mut ev.events);
            out.persist = true;
            return success();
        }
        let Some(owner) = self.creds.get(&(kind, index)).map(|c| c.user) else {
            return success();
        };
        let mut ev = Out::default();
        self.clear_creds(|k, i| k == kind && i == index, source::REMOTE, who, &mut ev);
        self.user_change(
            data_type_of(kind),
            data_operation::CLEAR,
            source::REMOTE,
            owner,
            who,
            Some(index),
            out,
        );
        out.effects.append(&mut ev.effects);
        out.events.append(&mut ev.events);
        out.persist = true;
        success()
    }

    // ----- schedules -------------------------------------------------------

    fn week_max(&self) -> u8 {
        self.config.week_day_schedules.unwrap_or(0)
    }

    fn year_max(&self) -> u8 {
        self.config.year_day_schedules.unwrap_or(0)
    }

    fn holiday_max(&self) -> u8 {
        self.config.holiday_schedules.unwrap_or(0)
    }

    fn schedule_event(
        &self,
        data: u8,
        op: u8,
        user: Option<u16>,
        index: u16,
        call: &Call,
        out: &mut Out,
    ) {
        self.user_change(
            data,
            op,
            source::REMOTE,
            user,
            Who {
                fabric: call.fabric,
                node: call.writer,
            },
            Some(index),
            out,
        );
    }

    /// SetWeekDaySchedule (App 5.2.10.4).
    fn set_week(&mut self, v: &Value, call: &Call, out: &mut Out) -> Invoked {
        let g = |t| crate::fields::uint(v, t).unwrap_or(u64::MAX);
        let (i, u, days, sh, sm, eh, em) = (g(0), g(1), g(2), g(3), g(4), g(5), g(6));
        let ok = i >= 1
            && i <= u64::from(self.week_max())
            && self.user_index_ok(u)
            && days <= 0x7F
            && sh <= 23
            && sm <= 59
            && eh <= 23
            && em <= 59
            && (eh > sh || eh == sh && em > sm);
        if !ok {
            return invalid();
        }
        let (i, u) = (i as u8, u as u16);
        if !self.users.contains_key(&u) {
            return status(Status::FAILURE);
        }
        let op = if self.week.contains_key(&(u, i)) {
            data_operation::MODIFY
        } else {
            data_operation::ADD
        };
        self.week.insert(
            (u, i),
            WeekDay {
                days: days as u8,
                start: (sh as u8, sm as u8),
                end: (eh as u8, em as u8),
            },
        );
        out.persist = true;
        self.schedule_event(
            data_type::WEEK_DAY_SCHEDULE,
            op,
            Some(u),
            i.into(),
            call,
            out,
        );
        success()
    }

    /// GetWeekDaySchedule (App 5.2.10.5, 5.2.10.6).
    fn get_week(&self, v: &Value) -> Invoked {
        let i = crate::fields::uint(v, 0).unwrap_or(0);
        let u = crate::fields::uint(v, 1).unwrap_or(0);
        let mut f = vec![ctx(0, Value::Unsigned(i)), ctx(1, Value::Unsigned(u))];
        let code = if i < 1 || i > u64::from(self.week_max()) || !self.user_index_ok(u) {
            Status::INVALID_COMMAND
        } else if !self.users.contains_key(&(u as u16)) {
            Status::NOT_FOUND
        } else if let Some(w) = self.week.get(&(u as u16, i as u8)) {
            f.extend([
                ctx(3, Value::Unsigned(w.days.into())),
                ctx(4, Value::Unsigned(w.start.0.into())),
                ctx(5, Value::Unsigned(w.start.1.into())),
                ctx(6, Value::Unsigned(w.end.0.into())),
                ctx(7, Value::Unsigned(w.end.1.into())),
            ]);
            Status::SUCCESS
        } else {
            Status::NOT_FOUND
        };
        f.insert(2, ctx(2, Value::Unsigned(code.0.into())));
        Invoked::Response(cmd::GET_WEEK_DAY_SCHEDULE_RESPONSE, Value::Structure(f))
    }

    /// ClearWeekDaySchedule (App 5.2.10.7) and ClearYearDaySchedule (App
    /// 5.2.10.11).
    fn clear_schedule(&mut self, year: bool, v: &Value, call: &Call, out: &mut Out) -> Invoked {
        let i = crate::fields::uint(v, 0).unwrap_or(0);
        let u = crate::fields::uint(v, 1).unwrap_or(0);
        let max = if year {
            self.year_max()
        } else {
            self.week_max()
        };
        if !(i == u64::from(ALL_U8) || i >= 1 && i <= u64::from(max)) || !self.user_index_ok(u) {
            return invalid();
        }
        let (i, u) = (i as u8, u as u16);
        let data = if year {
            data_type::YEAR_DAY_SCHEDULE
        } else {
            data_type::WEEK_DAY_SCHEDULE
        };
        let hit = |(su, si): &(u16, u8)| *su == u && (i == ALL_U8 || *si == i);
        let removed = if year {
            let n = self.year.len();
            self.year.retain(|k, _| !hit(k));
            n != self.year.len()
        } else {
            let n = self.week.len();
            self.week.retain(|k, _| !hit(k));
            n != self.week.len()
        };
        if removed || i == ALL_U8 && self.users.contains_key(&u) {
            out.persist = true;
            let index = if i == ALL_U8 { ALL_U16 } else { i.into() };
            self.schedule_event(data, data_operation::CLEAR, Some(u), index, call, out);
        }
        success()
    }

    /// SetYearDaySchedule (App 5.2.10.8).
    fn set_year(&mut self, v: &Value, call: &Call, out: &mut Out) -> Invoked {
        let g = |t| crate::fields::uint(v, t).unwrap_or(u64::MAX);
        let (i, u, s, e) = (g(0), g(1), g(2), g(3));
        if i < 1
            || i > u64::from(self.year_max())
            || !self.user_index_ok(u)
            || s > u64::from(u32::MAX)
            || e > u64::from(u32::MAX)
            || e <= s
        {
            return invalid();
        }
        let (i, u) = (i as u8, u as u16);
        if !self.users.contains_key(&u) {
            return status(Status::FAILURE);
        }
        let op = if self.year.contains_key(&(u, i)) {
            data_operation::MODIFY
        } else {
            data_operation::ADD
        };
        self.year.insert((u, i), (s as u32, e as u32));
        out.persist = true;
        self.schedule_event(
            data_type::YEAR_DAY_SCHEDULE,
            op,
            Some(u),
            i.into(),
            call,
            out,
        );
        success()
    }

    /// GetYearDaySchedule (App 5.2.10.9, 5.2.10.10).
    fn get_year(&self, v: &Value) -> Invoked {
        let i = crate::fields::uint(v, 0).unwrap_or(0);
        let u = crate::fields::uint(v, 1).unwrap_or(0);
        let mut f = vec![ctx(0, Value::Unsigned(i)), ctx(1, Value::Unsigned(u))];
        let code = if i < 1 || i > u64::from(self.year_max()) || !self.user_index_ok(u) {
            Status::INVALID_COMMAND
        } else if !self.users.contains_key(&(u as u16)) {
            Status::NOT_FOUND
        } else if let Some((s, e)) = self.year.get(&(u as u16, i as u8)) {
            f.extend([
                ctx(3, Value::Unsigned((*s).into())),
                ctx(4, Value::Unsigned((*e).into())),
            ]);
            Status::SUCCESS
        } else {
            Status::NOT_FOUND
        };
        f.insert(2, ctx(2, Value::Unsigned(code.0.into())));
        Invoked::Response(cmd::GET_YEAR_DAY_SCHEDULE_RESPONSE, Value::Structure(f))
    }

    /// SetHolidaySchedule (App 5.2.10.12).
    fn set_holiday(&mut self, v: &Value, call: &Call, out: &mut Out) -> Invoked {
        let g = |t| crate::fields::uint(v, t).unwrap_or(u64::MAX);
        let (i, s, e, m) = (g(0), g(1), g(2), g(3));
        if i < 1
            || i > u64::from(self.holiday_max())
            || s > u64::from(u32::MAX)
            || e > u64::from(u32::MAX)
            || e <= s
            || m > 0xFF
            || !self.config.mode_supported(m as u8)
        {
            return invalid();
        }
        let i = i as u8;
        let op = if self.holidays.contains_key(&i) {
            data_operation::MODIFY
        } else {
            data_operation::ADD
        };
        self.holidays.insert(
            i,
            Holiday {
                start: s as u32,
                end: e as u32,
                mode: m as u8,
            },
        );
        out.persist = true;
        self.schedule_event(data_type::HOLIDAY_SCHEDULE, op, None, i.into(), call, out);
        self.holiday_changed(call.now, out);
        success()
    }

    /// A holiday schedule changed: the one in force may be another now.
    fn holiday_changed(&mut self, now: u64, out: &mut Out) {
        if let Some((i, prev)) = self.holiday_active
            && self.holiday_now(now).map(|h| h.0) != Some(i)
        {
            self.holiday_active = None;
            self.set_mode(prev, out);
        }
        self.apply_holidays(now, out);
    }

    /// GetHolidaySchedule (App 5.2.10.13, 5.2.10.14).
    fn get_holiday(&self, v: &Value) -> Invoked {
        let i = crate::fields::uint(v, 0).unwrap_or(0);
        let mut f = vec![ctx(0, Value::Unsigned(i))];
        let code = if self.holiday_max() == 0 {
            Status::FAILURE
        } else if i < 1 || i > u64::from(self.holiday_max()) {
            Status::INVALID_COMMAND
        } else if let Some(h) = self.holidays.get(&(i as u8)) {
            f.extend([
                ctx(2, Value::Unsigned(h.start.into())),
                ctx(3, Value::Unsigned(h.end.into())),
                ctx(4, Value::Unsigned(h.mode.into())),
            ]);
            Status::SUCCESS
        } else {
            Status::NOT_FOUND
        };
        f.insert(1, ctx(1, Value::Unsigned(code.0.into())));
        Invoked::Response(cmd::GET_HOLIDAY_SCHEDULE_RESPONSE, Value::Structure(f))
    }

    /// ClearHolidaySchedule (App 5.2.10.15).
    fn clear_holiday(&mut self, v: &Value, call: &Call, out: &mut Out) -> Invoked {
        let i = crate::fields::uint(v, 0).unwrap_or(0);
        if !(i == u64::from(ALL_U8) || i >= 1 && i <= u64::from(self.holiday_max())) {
            return invalid();
        }
        let i = i as u8;
        let removed = if i == ALL_U8 {
            let had = !self.holidays.is_empty();
            self.holidays.clear();
            had
        } else {
            self.holidays.remove(&i).is_some()
        };
        if removed || i == ALL_U8 {
            out.persist = true;
            let index = if i == ALL_U8 { ALL_U16 } else { i.into() };
            self.schedule_event(
                data_type::HOLIDAY_SCHEDULE,
                data_operation::CLEAR,
                None,
                index,
                call,
                out,
            );
        }
        self.holiday_changed(call.now, out);
        success()
    }

    // ----- Aliro -----------------------------------------------------------

    /// SetAliroReaderConfig (App 5.2.10.26).
    fn set_aliro(&mut self, v: &Value, out: &mut Out) -> Invoked {
        if self.aliro.is_some() {
            return status(Status::INVALID_IN_STATE);
        }
        let b = |t| crate::fields::bytes(v, t).map(<[u8]>::to_vec);
        let (Some(signing), Some(verification), Some(group)) = (b(0), b(1), b(2)) else {
            return invalid();
        };
        let resolving = if self.has(feature::ALBU) {
            let Some(r) = b(3) else {
                return invalid();
            };
            Some(r)
        } else {
            None
        };
        if signing.len() != 32
            || verification.len() != 65
            || verification[0] != 0x04
            || group.len() != 16
            || resolving.as_ref().is_some_and(|r| r.len() != 16)
        {
            return invalid();
        }
        let r = AliroReader {
            signing_key: signing,
            verification_key: verification,
            group_identifier: group,
            group_resolving_key: resolving,
        };
        self.aliro = Some(r.clone());
        out.changed.push((ID, attr::ALIRO_READER_VERIFICATION_KEY));
        out.changed.push((ID, attr::ALIRO_READER_GROUP_IDENTIFIER));
        if self.has(feature::ALBU) {
            out.changed.push((ID, attr::ALIRO_GROUP_RESOLVING_KEY));
        }
        out.persist = true;
        out.effects
            .push(Effect::DoorLock(DoorLockEffect::AliroReader(Some(r))));
        success()
    }

    /// ClearAliroReaderConfig (App 5.2.10.27).
    fn clear_aliro(&mut self, out: &mut Out) -> Invoked {
        if self.aliro.take().is_some() {
            out.changed.push((ID, attr::ALIRO_READER_VERIFICATION_KEY));
            out.changed.push((ID, attr::ALIRO_READER_GROUP_IDENTIFIER));
            if self.has(feature::ALBU) {
                out.changed.push((ID, attr::ALIRO_GROUP_RESOLVING_KEY));
            }
            out.persist = true;
        }
        out.effects
            .push(Effect::DoorLock(DoorLockEffect::AliroReader(None)));
        success()
    }
}

// ----- settings ------------------------------------------------------------

impl DoorLock {
    /// Whether an optional attribute is served.
    fn serves(&self, a: u32) -> bool {
        let c = &self.config;
        let dps = c.door.is_some();
        let counters = c.door.is_some_and(|d| d.counters);
        match a {
            attr::LOCK_STATE
            | attr::LOCK_TYPE
            | attr::ACTUATOR_ENABLED
            | attr::OPERATING_MODE
            | attr::SUPPORTED_OPERATING_MODES => true,
            attr::DOOR_STATE => dps,
            attr::DOOR_OPEN_EVENTS | attr::DOOR_CLOSED_EVENTS | attr::OPEN_PERIOD => counters,
            attr::NUMBER_OF_TOTAL_USERS_SUPPORTED
            | attr::CREDENTIAL_RULES_SUPPORT
            | attr::NUMBER_OF_CREDENTIALS_SUPPORTED_PER_USER => self.has(feature::USR),
            attr::NUMBER_OF_PIN_USERS_SUPPORTED
            | attr::MAX_PIN_CODE_LENGTH
            | attr::MIN_PIN_CODE_LENGTH => self.has(feature::PIN),
            attr::WRONG_CODE_ENTRY_LIMIT | attr::USER_CODE_TEMPORARY_DISABLE_TIME => {
                self.has(feature::PIN) || self.has(feature::RID)
            }
            attr::NUMBER_OF_RFID_USERS_SUPPORTED
            | attr::MAX_RFID_CODE_LENGTH
            | attr::MIN_RFID_CODE_LENGTH => self.has(feature::RID),
            attr::NUMBER_OF_WEEK_DAY_SCHEDULES_SUPPORTED_PER_USER => self.has(feature::WDSCH),
            attr::NUMBER_OF_YEAR_DAY_SCHEDULES_SUPPORTED_PER_USER => self.has(feature::YDSCH),
            attr::NUMBER_OF_HOLIDAY_SCHEDULES_SUPPORTED => self.has(feature::HDSCH),
            attr::LANGUAGE => c.language.is_some(),
            attr::LED_SETTINGS => c.led_settings.is_some(),
            attr::AUTO_RELOCK_TIME => c.auto_relock_time.is_some(),
            attr::SOUND_VOLUME => c.sound_volume.is_some(),
            attr::DEFAULT_CONFIGURATION_REGISTER => c.default_configuration_register.is_some(),
            attr::ENABLE_LOCAL_PROGRAMMING => c.enable_local_programming.is_some(),
            attr::ENABLE_ONE_TOUCH_LOCKING => c.enable_one_touch_locking.is_some(),
            attr::ENABLE_INSIDE_STATUS_LED => c.enable_inside_status_led.is_some(),
            attr::ENABLE_PRIVACY_MODE_BUTTON => c.enable_privacy_mode_button.is_some(),
            attr::LOCAL_PROGRAMMING_FEATURES => c.local_programming_features.is_some(),
            attr::SEND_PIN_OVER_THE_AIR => {
                !self.has(feature::USR)
                    && c.pin
                        .as_ref()
                        .is_some_and(|p| p.send_over_the_air.is_some())
            }
            attr::REQUIRE_PIN_FOR_REMOTE_OPERATION => {
                self.has(feature::COTA) && self.has(feature::PIN)
            }
            attr::EXPIRING_USER_TIMEOUT => c
                .users
                .as_ref()
                .is_some_and(|u| u.expiring_user_timeout.is_some()),
            attr::ALIRO_READER_VERIFICATION_KEY
            | attr::ALIRO_READER_GROUP_IDENTIFIER
            | attr::ALIRO_READER_GROUP_SUB_IDENTIFIER
            | attr::ALIRO_EXPEDITED_TRANSACTION_SUPPORTED_PROTOCOL_VERSIONS
            | attr::NUMBER_OF_ALIRO_CREDENTIAL_ISSUER_KEYS_SUPPORTED
            | attr::NUMBER_OF_ALIRO_ENDPOINT_KEYS_SUPPORTED => self.has(feature::ALIRO),
            attr::ALIRO_GROUP_RESOLVING_KEY
            | attr::ALIRO_SUPPORTED_BLEUWB_PROTOCOL_VERSIONS
            | attr::ALIRO_BLE_ADVERTISING_VERSION => self.has(feature::ALBU),
            _ => false,
        }
    }

    /// The attributes a client may write, as served.
    fn writable(&self) -> Vec<u32> {
        [
            attr::LANGUAGE,
            attr::LED_SETTINGS,
            attr::AUTO_RELOCK_TIME,
            attr::SOUND_VOLUME,
            attr::OPERATING_MODE,
            attr::ENABLE_LOCAL_PROGRAMMING,
            attr::LOCAL_PROGRAMMING_FEATURES,
            attr::WRONG_CODE_ENTRY_LIMIT,
            attr::USER_CODE_TEMPORARY_DISABLE_TIME,
            attr::SEND_PIN_OVER_THE_AIR,
            attr::REQUIRE_PIN_FOR_REMOTE_OPERATION,
            attr::EXPIRING_USER_TIMEOUT,
        ]
        .into_iter()
        .filter(|a| self.serves(*a) && !self.config.read_only.contains(a))
        .collect()
    }

    /// Sets a setting, from a client's write or the thing's report.
    fn set(&mut self, a: u32, v: &Value, out: &mut Out) -> Result<(), Status> {
        if !self.serves(a) {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        let n = || super::uint(v).ok_or(Status::INVALID_DATA_TYPE);
        let b = || match v {
            Value::Bool(b) => Ok(*b),
            _ => Err(Status::INVALID_DATA_TYPE),
        };
        let range = |lo: u64, hi: u64| {
            let x = n()?;
            if x < lo || x > hi {
                Err(Status::CONSTRAINT_ERROR)
            } else {
                Ok(x)
            }
        };
        match a {
            attr::LANGUAGE => {
                let Value::Utf8(s) = v else {
                    return Err(Status::INVALID_DATA_TYPE);
                };
                if s.len() > 3 {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.language = s.clone();
            }
            attr::LED_SETTINGS => self.led = range(0, 2)? as u8,
            attr::AUTO_RELOCK_TIME => self.relock_time = range(0, u64::from(u32::MAX))? as u32,
            attr::SOUND_VOLUME => self.volume = range(0, 3)? as u8,
            attr::OPERATING_MODE => {
                let m = range(0, 0xFF)? as u8;
                if !self.config.mode_supported(m) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                // Privacy needs the door locked (App 5.2.6.15.3).
                if m == operating_mode::PRIVACY && self.lock_state != Some(lock_state::LOCKED) {
                    return Err(Status::INVALID_IN_STATE);
                }
                self.mode = m;
            }
            attr::ENABLE_LOCAL_PROGRAMMING => self.local_programming = b()?,
            attr::ENABLE_ONE_TOUCH_LOCKING => self.one_touch = b()?,
            attr::ENABLE_INSIDE_STATUS_LED => self.inside_led = b()?,
            attr::ENABLE_PRIVACY_MODE_BUTTON => self.privacy_button = b()?,
            attr::LOCAL_PROGRAMMING_FEATURES => {
                let x = range(0, 0x0F)? as u8;
                // A feature the lock cannot disable stays set.
                if x & self.config.local_programming_fixed != self.config.local_programming_fixed {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.lp_features = x;
            }
            attr::WRONG_CODE_ENTRY_LIMIT => self.wrong_limit = range(1, 255)? as u8,
            attr::USER_CODE_TEMPORARY_DISABLE_TIME => self.disable_time = range(1, 255)? as u8,
            attr::SEND_PIN_OVER_THE_AIR => self.send_pin = b()?,
            attr::REQUIRE_PIN_FOR_REMOTE_OPERATION => self.require_pin = b()?,
            attr::EXPIRING_USER_TIMEOUT => self.expiring_timeout = range(1, 2880)? as u16,
            attr::DOOR_OPEN_EVENTS => self.open_events = range(0, u64::from(u32::MAX))? as u32,
            attr::DOOR_CLOSED_EVENTS => self.closed_events = range(0, u64::from(u32::MAX))? as u32,
            attr::OPEN_PERIOD => {
                self.open_period = range(0, 0xFFFF)? as u16;
                if let Some(o) = &mut self.opened {
                    *o = (self.now, self.open_period);
                }
            }
            _ => return Err(Status::UNSUPPORTED_WRITE),
        }
        out.changed.push((ID, a));
        out.persist = true;
        Ok(())
    }

    /// The door's state from the sensor (App 5.2.9.4 to 5.2.9.7).
    fn door_state(&mut self, v: &Value, now: u64, out: &mut Out) -> Result<(), Status> {
        let s = super::nullable(v).ok_or(Status::INVALID_DATA_TYPE)?;
        if s.is_some_and(|s| s > u64::from(door_state::AJAR)) {
            return Err(Status::CONSTRAINT_ERROR);
        }
        let s = s.map(|s| s as u8);
        if s == self.door {
            return Ok(());
        }
        self.door = s;
        out.changed.push((ID, attr::DOOR_STATE));
        let Some(st) = s else { return Ok(()) };
        let p = if st == door_state::CLOSED {
            Priority::Info
        } else {
            Priority::Critical
        };
        out.events.push((
            ID,
            event::DOOR_STATE_CHANGE,
            p,
            Value::Structure(vec![ctx(0, Value::Unsigned(st.into()))]),
        ));
        if self.config.door.is_some_and(|d| d.counters) {
            match st {
                door_state::OPEN => {
                    self.open_events = self.open_events.wrapping_add(1);
                    out.changed.push((ID, attr::DOOR_OPEN_EVENTS));
                    if self.opened.is_none() {
                        self.opened = Some((now, 0));
                        if self.open_period != 0 {
                            self.open_period = 0;
                            out.changed.push((ID, attr::OPEN_PERIOD));
                        }
                    }
                }
                door_state::CLOSED => {
                    self.closed_events = self.closed_events.wrapping_add(1);
                    out.changed.push((ID, attr::DOOR_CLOSED_EVENTS));
                    self.opened = None;
                }
                _ => {}
            }
            out.persist = true;
        }
        Ok(())
    }

    fn versions(v: &[[u8; 2]]) -> Value {
        Value::Array(
            v.iter()
                .map(|x| Element::anonymous(Value::Bytes(x.to_vec())))
                .collect(),
        )
    }
}

impl Part for DoorLock {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut i = InstanceConfig {
            feature_map: self.features,
            ..Default::default()
        };
        for a in DEF.attributes.iter().map(|a| a.id) {
            if self.serves(a) {
                i.attributes.insert(a);
            }
        }
        i.writable.extend(self.writable());
        if self.config.unlock_with_timeout {
            i.commands.insert(cmd::UNLOCK_WITH_TIMEOUT);
        }
        i
    }

    /// The User feature needs a credential feature; schedules for users
    /// need users; over-the-air PINs need PINs (App 5.2.4.7); counts and
    /// lengths keep to their attributes' constraints.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let usr = c.users.is_some();
        let ok = c.lock_type <= lock_type::EUROCYLINDER
            && c.lock_state.is_none_or(|s| s <= lock_state::UNLATCHED)
            && c.mode_supported(c.operating_mode)
            && (!usr
                || c.pin.is_some()
                || c.rfid_on()
                || c.biometric_slots(credential::FINGERPRINT).is_some()
                || c.biometric_slots(credential::FACE).is_some()
                || c.aliro.is_some())
            && (c.week_day_schedules.is_none() || usr)
            && (c.year_day_schedules.is_none() || usr)
            && (c.aliro.is_none() || usr)
            && [
                c.week_day_schedules,
                c.year_day_schedules,
                c.holiday_schedules,
            ]
            .into_iter()
            .flatten()
            .all(|n| n <= 0xFD)
            && c.pin.as_ref().is_none_or(|p| {
                p.min_length >= 1
                    && p.min_length <= p.max_length
                    && p.wrong_code_entry_limit >= 1
                    && p.temporary_disable_time >= 1
            })
            && [credential::FINGERPRINT, credential::FACE]
                .into_iter()
                .all(|k| c.biometric_slots(k) != Some(0))
            && {
                let (_, min, max) = c.rfid_limits();
                !c.rfid_on() || (min >= 1 && min <= max)
            }
            && c.programming_pin
                .as_ref()
                .is_none_or(|p| self.data_ok(0, p))
            && c.programming_pin_creator
                .is_none_or(|f| c.programming_pin.is_some() && (1..=254).contains(&f))
            && c.users.as_ref().is_none_or(|u| {
                u.expiring_user_timeout
                    .is_none_or(|t| (1..=2880).contains(&t))
            })
            && c.aliro.as_ref().is_none_or(|a| {
                a.expedited_versions.len() <= 16
                    && a.ble_uwb.as_ref().is_none_or(|b| b.versions.len() <= 16)
            })
            && c.door
                .is_none_or(|d| d.state.is_none_or(|s| s <= door_state::AJAR))
            && c.language.as_ref().is_none_or(|l| l.len() <= 3)
            && c.led_settings.is_none_or(|l| l <= 2)
            && c.sound_volume.is_none_or(|s| s <= 3)
            && c.local_programming_features.is_none_or(|l| l <= 0x0F);
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        if !self.serves(attribute) {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        let c = &self.config;
        let u = |n: u64| Ok(Value::Unsigned(n));
        let pin = c.pin.as_ref();
        let users = c.users.as_ref();
        let aliro = c.aliro.as_ref();
        let reader = self.aliro.as_ref();
        match attribute {
            attr::LOCK_STATE => Ok(opt(self.lock_state)),
            attr::LOCK_TYPE => u(c.lock_type.into()),
            attr::ACTUATOR_ENABLED => Ok(Value::Bool(self.actuator)),
            attr::DOOR_STATE => Ok(opt(self.door)),
            attr::DOOR_OPEN_EVENTS => u(self.open_events.into()),
            attr::DOOR_CLOSED_EVENTS => u(self.closed_events.into()),
            attr::OPEN_PERIOD => u(self.open_period.into()),
            attr::NUMBER_OF_TOTAL_USERS_SUPPORTED => u(self.total_users().into()),
            attr::NUMBER_OF_PIN_USERS_SUPPORTED => u(pin.map_or(0, |p| p.users).into()),
            attr::NUMBER_OF_WEEK_DAY_SCHEDULES_SUPPORTED_PER_USER => u(self.week_max().into()),
            attr::NUMBER_OF_YEAR_DAY_SCHEDULES_SUPPORTED_PER_USER => u(self.year_max().into()),
            attr::NUMBER_OF_HOLIDAY_SCHEDULES_SUPPORTED => u(self.holiday_max().into()),
            attr::MAX_PIN_CODE_LENGTH => u(pin.map_or(0, |p| p.max_length).into()),
            attr::MIN_PIN_CODE_LENGTH => u(pin.map_or(0, |p| p.min_length).into()),
            attr::NUMBER_OF_RFID_USERS_SUPPORTED => u(c.rfid_limits().0.into()),
            attr::MAX_RFID_CODE_LENGTH => u(c.rfid_limits().2.into()),
            attr::MIN_RFID_CODE_LENGTH => u(c.rfid_limits().1.into()),
            attr::CREDENTIAL_RULES_SUPPORT => u(users.map_or(1, |u| u.rules | 1).into()),
            attr::NUMBER_OF_CREDENTIALS_SUPPORTED_PER_USER => {
                u(users.map_or(0, |u| u.credentials_per_user).into())
            }
            attr::LANGUAGE => Ok(Value::Utf8(self.language.clone())),
            attr::LED_SETTINGS => u(self.led.into()),
            attr::AUTO_RELOCK_TIME => u(self.relock_time.into()),
            attr::SOUND_VOLUME => u(self.volume.into()),
            attr::OPERATING_MODE => u(self.mode.into()),
            attr::SUPPORTED_OPERATING_MODES => u(c.supported_modes().into()),
            attr::DEFAULT_CONFIGURATION_REGISTER => u(c.configuration_register().into()),
            attr::ENABLE_LOCAL_PROGRAMMING => Ok(Value::Bool(self.local_programming)),
            attr::ENABLE_ONE_TOUCH_LOCKING => Ok(Value::Bool(self.one_touch)),
            attr::ENABLE_INSIDE_STATUS_LED => Ok(Value::Bool(self.inside_led)),
            attr::ENABLE_PRIVACY_MODE_BUTTON => Ok(Value::Bool(self.privacy_button)),
            attr::LOCAL_PROGRAMMING_FEATURES => u(self.lp_features.into()),
            attr::WRONG_CODE_ENTRY_LIMIT => u(self.wrong_limit.into()),
            attr::USER_CODE_TEMPORARY_DISABLE_TIME => u(self.disable_time.into()),
            attr::SEND_PIN_OVER_THE_AIR => Ok(Value::Bool(self.send_pin)),
            attr::REQUIRE_PIN_FOR_REMOTE_OPERATION => Ok(Value::Bool(self.require_pin)),
            attr::EXPIRING_USER_TIMEOUT => u(self.expiring_timeout.into()),
            attr::ALIRO_READER_VERIFICATION_KEY => {
                Ok(reader.map_or(Value::Null, |r| Value::Bytes(r.verification_key.clone())))
            }
            attr::ALIRO_READER_GROUP_IDENTIFIER => {
                Ok(reader.map_or(Value::Null, |r| Value::Bytes(r.group_identifier.clone())))
            }
            attr::ALIRO_READER_GROUP_SUB_IDENTIFIER => Ok(Value::Bytes(
                aliro.map_or(Vec::new(), |a| a.group_sub_identifier.to_vec()),
            )),
            attr::ALIRO_EXPEDITED_TRANSACTION_SUPPORTED_PROTOCOL_VERSIONS => Ok(Self::versions(
                aliro.map_or(&[][..], |a| &a.expedited_versions),
            )),
            attr::ALIRO_GROUP_RESOLVING_KEY => Ok(reader
                .and_then(|r| r.group_resolving_key.clone())
                .map_or(Value::Null, Value::Bytes)),
            attr::ALIRO_SUPPORTED_BLEUWB_PROTOCOL_VERSIONS => Ok(Self::versions(
                aliro
                    .and_then(|a| a.ble_uwb.as_ref())
                    .map_or(&[][..], |b| &b.versions),
            )),
            attr::ALIRO_BLE_ADVERTISING_VERSION => u(aliro
                .and_then(|a| a.ble_uwb.as_ref())
                .map_or(0, |b| b.advertising_version)
                .into()),
            attr::NUMBER_OF_ALIRO_CREDENTIAL_ISSUER_KEYS_SUPPORTED => {
                u(aliro.map_or(0, |a| a.issuer_keys).into())
            }
            attr::NUMBER_OF_ALIRO_ENDPOINT_KEYS_SUPPORTED => {
                u(aliro.map_or(0, |a| a.endpoint_keys).into())
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn write(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        self.now = now;
        // The RW ones, writable whenever served.
        let counters = [
            attr::DOOR_OPEN_EVENTS,
            attr::DOOR_CLOSED_EVENTS,
            attr::OPEN_PERIOD,
            attr::ENABLE_ONE_TOUCH_LOCKING,
            attr::ENABLE_INSIDE_STATUS_LED,
            attr::ENABLE_PRIVACY_MODE_BUTTON,
        ];
        if !self.writable().contains(&attribute)
            && !(counters.contains(&attribute) && self.serves(attribute))
        {
            return Err(if self.serves(attribute) {
                Status::UNSUPPORTED_WRITE
            } else {
                Status::UNSUPPORTED_ATTRIBUTE
            });
        }
        self.set(attribute, value, out)
    }

    fn invoke(&mut self, command: u32, fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        self.now = call.now;
        let pin = |t| crate::fields::bytes(fields, t).map(<[u8]>::to_vec);
        let usr = self.has(feature::USR);
        match command {
            cmd::LOCK_DOOR => self.remote(Operation::Lock, pin(0), None, call, out),
            cmd::UNLOCK_DOOR => self.remote(Operation::Unlock, pin(0), None, call, out),
            cmd::UNLOCK_WITH_TIMEOUT if self.config.unlock_with_timeout => {
                let Some(t) = crate::fields::uint(fields, 0) else {
                    return invalid();
                };
                self.remote(Operation::Unlock, pin(1), Some(t as u32), call, out)
            }
            cmd::UNBOLT_DOOR if self.has(feature::UBOLT) => {
                self.remote(Operation::Unbolt, pin(0), None, call, out)
            }
            cmd::SET_WEEK_DAY_SCHEDULE if self.has(feature::WDSCH) => {
                self.set_week(fields, call, out)
            }
            cmd::GET_WEEK_DAY_SCHEDULE if self.has(feature::WDSCH) => self.get_week(fields),
            cmd::CLEAR_WEEK_DAY_SCHEDULE if self.has(feature::WDSCH) => {
                self.clear_schedule(false, fields, call, out)
            }
            cmd::SET_YEAR_DAY_SCHEDULE if self.has(feature::YDSCH) => {
                self.set_year(fields, call, out)
            }
            cmd::GET_YEAR_DAY_SCHEDULE if self.has(feature::YDSCH) => self.get_year(fields),
            cmd::CLEAR_YEAR_DAY_SCHEDULE if self.has(feature::YDSCH) => {
                self.clear_schedule(true, fields, call, out)
            }
            cmd::SET_HOLIDAY_SCHEDULE if self.has(feature::HDSCH) => {
                self.set_holiday(fields, call, out)
            }
            cmd::GET_HOLIDAY_SCHEDULE if self.has(feature::HDSCH) => self.get_holiday(fields),
            cmd::CLEAR_HOLIDAY_SCHEDULE if self.has(feature::HDSCH) => {
                self.clear_holiday(fields, call, out)
            }
            cmd::SET_USER if usr => self.set_user(fields, call, out),
            cmd::GET_USER if usr => self.get_user(fields),
            cmd::CLEAR_USER if usr => self.clear_user(fields, call, out),
            cmd::SET_CREDENTIAL if usr => self.set_credential(fields, call, out),
            cmd::GET_CREDENTIAL_STATUS if usr => self.get_credential_status(fields),
            cmd::CLEAR_CREDENTIAL if usr => self.clear_credential(fields, call, out),
            cmd::SET_ALIRO_READER_CONFIG if self.has(feature::ALIRO) => self.set_aliro(fields, out),
            cmd::CLEAR_ALIRO_READER_CONFIG if self.has(feature::ALIRO) => self.clear_aliro(out),
            _ => status(Status::UNSUPPORTED_COMMAND),
        }
    }

    /// LockState, DoorState and ActuatorEnabled as the thing reports
    /// them, and its settings changed at the lock.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        self.now = now;
        match attribute {
            attr::LOCK_STATE => {
                let s = super::nullable(value).ok_or(Status::INVALID_DATA_TYPE)?;
                let max = if self.has(feature::UBOLT) {
                    lock_state::UNLATCHED
                } else {
                    lock_state::UNLOCKED
                };
                if s.is_some_and(|s| s > u64::from(max)) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.new_state(s.map(|s| s as u8), now, out);
                Ok(())
            }
            attr::ACTUATOR_ENABLED => {
                let Value::Bool(b) = *value else {
                    return Err(Status::INVALID_DATA_TYPE);
                };
                if b != self.actuator {
                    self.actuator = b;
                    out.changed.push((ID, attribute));
                }
                Ok(())
            }
            attr::DOOR_STATE if self.has(feature::DPS) => self.door_state(value, now, out),
            attr::OPERATING_MODE => {
                let m = super::uint(value).ok_or(Status::INVALID_DATA_TYPE)?;
                if m > 0xFF || !self.config.mode_supported(m as u8) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                if m as u8 != self.mode {
                    self.mode = m as u8;
                    out.changed.push((ID, attribute));
                    out.persist = true;
                }
                Ok(())
            }
            a => {
                let settings = [
                    attr::LANGUAGE,
                    attr::LED_SETTINGS,
                    attr::AUTO_RELOCK_TIME,
                    attr::SOUND_VOLUME,
                    attr::ENABLE_LOCAL_PROGRAMMING,
                    attr::ENABLE_ONE_TOUCH_LOCKING,
                    attr::ENABLE_INSIDE_STATUS_LED,
                    attr::ENABLE_PRIVACY_MODE_BUTTON,
                    attr::LOCAL_PROGRAMMING_FEATURES,
                    attr::WRONG_CODE_ENTRY_LIMIT,
                    attr::USER_CODE_TEMPORARY_DISABLE_TIME,
                    attr::SEND_PIN_OVER_THE_AIR,
                    attr::REQUIRE_PIN_FOR_REMOTE_OPERATION,
                    attr::EXPIRING_USER_TIMEOUT,
                ];
                if settings.contains(&a) {
                    self.set(a, value, out)
                } else {
                    Err(Status::UNSUPPORTED_ATTRIBUTE)
                }
            }
        }
    }

    fn next_due(&self) -> Option<u64> {
        let pending_expiry = self
            .users
            .values()
            .any(|u| u.expires_left.is_some())
            .then_some(0);
        let open = self
            .opened
            .filter(|_| self.config.door.is_some_and(|d| d.counters))
            .map(|(at, _)| at + ((self.now.saturating_sub(at)) / 60_000 + 1) * 60_000);
        [
            self.relock_at,
            pending_expiry,
            self.users.values().filter_map(|u| u.expires).min(),
            open,
            self.next_holiday_edge(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    fn tick(&mut self, now: u64, out: &mut Out) {
        self.now = now;
        // Expiry times restored from before a restart run from now.
        for u in self.users.values_mut() {
            if let Some(left) = u.expires_left.take() {
                u.expires = Some(now + left);
            }
        }
        if self.relock_at.is_some_and(|t| t <= now) {
            self.relock_at = None;
            if self.lock_state != Some(lock_state::LOCKED) && self.mode != operating_mode::PASSAGE {
                self.operate(
                    Operation::Lock,
                    source::AUTO,
                    None,
                    Vec::new(),
                    Who::default(),
                    None,
                    false,
                    None,
                    now,
                    out,
                );
            }
        }
        let expired: Vec<u16> = self
            .users
            .iter()
            .filter(|(_, u)| u.expires.is_some_and(|t| t <= now))
            .map(|(i, _)| *i)
            .collect();
        for i in expired {
            if let Some(u) = self.users.get_mut(&i) {
                u.expires = None;
                u.expires_utc = None;
                u.status = user_status::OCCUPIED_DISABLED;
            }
            out.persist = true;
            self.user_change(
                data_type::USER_INDEX,
                data_operation::MODIFY,
                source::UNSPECIFIED,
                Some(i),
                Who::default(),
                Some(i),
                out,
            );
        }
        if let Some((at, base)) = self.opened {
            let minutes = u64::from(base) + now.saturating_sub(at) / 60_000;
            let minutes = minutes.min(0xFFFF) as u16;
            if minutes != self.open_period {
                self.open_period = minutes;
                out.changed.push((ID, attr::OPEN_PERIOD));
                out.persist = true;
            }
        }
        self.apply_holidays(now, out);
    }

    /// The users, credentials, schedules and Aliro reader settings are
    /// the node's to keep: a command changes them once the thing has
    /// taken it. A lock operation is the thing's, shown by its reports.
    fn keeps(&self, command: u32) -> bool {
        !matches!(
            command,
            cmd::LOCK_DOOR | cmd::UNLOCK_DOOR | cmd::UNLOCK_WITH_TIMEOUT | cmd::UNBOLT_DOOR
        )
    }

    /// The operation handed to the thing waits for LockState; a valid
    /// credential presented ends the count of wrong codes.
    fn keep_pending(&mut self, ran: &dyn Part) {
        if let Some(r) = ran.as_any().downcast_ref::<Self>() {
            self.pending = r.pending.clone();
            self.wrong = r.wrong;
            self.lockout_until = r.lockout_until;
        }
    }

    /// A following lock's thing failed a lock operation: a
    /// LockOperationError tells of it.
    fn command_failed(&mut self, command: u32, now: u64, out: &mut Out) {
        self.now = now;
        if matches!(
            command,
            cmd::LOCK_DOOR | cmd::UNLOCK_DOOR | cmd::UNLOCK_WITH_TIMEOUT | cmd::UNBOLT_DOOR
        ) && let Some(p) = self.pending.take()
        {
            let op = if p.op == Operation::Lock {
                operation::LOCK
            } else {
                operation::UNLOCK
            };
            self.error_event(
                op,
                p.source,
                error::UNSPECIFIED,
                p.user,
                p.who,
                &p.creds,
                out,
            );
        }
    }

    fn follow_reports(&mut self) {
        self.follows = true;
    }

    fn set_clock(&mut self, clock: Option<WallClock>, now: Option<u64>, out: &mut Out) {
        let now = now.unwrap_or(self.now);
        self.clock = clock;
        self.now = now;
        // Expiry known in UTC is placed on the clock afresh.
        if let Some(c) = clock {
            let utc = c.utc_s(now);
            for u in self.users.values_mut() {
                if let Some(at) = u.expires_utc {
                    u.expires_left = None;
                    u.expires = Some(now + at.saturating_sub(utc) * 1000);
                }
            }
        }
        self.apply_holidays(now, out);
    }

    fn remove_fabric(&mut self, fabric: u8, out: &mut Out) {
        let gone = |f: &mut Option<u8>| {
            if *f == Some(fabric) {
                *f = Some(0);
            }
        };
        for u in self.users.values_mut() {
            gone(&mut u.creator);
            gone(&mut u.modifier);
        }
        for c in self.creds.values_mut() {
            gone(&mut c.creator);
            gone(&mut c.modifier);
        }
        out.persist = true;
    }

    fn door_lock(&mut self, a: &Activity, now: u64, out: &mut Out) -> Result<(), Status> {
        self.activity(a, now, out)
    }

    fn save(&self) -> Option<Value> {
        Some(self.snapshot(self.now))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        self.restore_from(saved)
    }
}

impl DoorLock {
    /// The persistent state, with times left counted from `now`.
    fn snapshot(&self, now: u64) -> Value {
        let s = |v: &str| Value::Utf8(v.into());
        let n = |v: u64| Value::Unsigned(v);
        let settings = Value::Structure(vec![
            ctx(0, s(&self.language)),
            ctx(1, n(self.led.into())),
            ctx(2, n(self.relock_time.into())),
            ctx(3, n(self.volume.into())),
            ctx(4, n(self.mode.into())),
            ctx(5, Value::Bool(self.local_programming)),
            ctx(6, Value::Bool(self.one_touch)),
            ctx(7, Value::Bool(self.inside_led)),
            ctx(8, Value::Bool(self.privacy_button)),
            ctx(9, n(self.lp_features.into())),
            ctx(10, n(self.wrong_limit.into())),
            ctx(11, n(self.disable_time.into())),
            ctx(12, Value::Bool(self.send_pin)),
            ctx(13, Value::Bool(self.require_pin)),
            ctx(14, n(self.expiring_timeout.into())),
            ctx(15, n(self.open_events.into())),
            ctx(16, n(self.closed_events.into())),
            ctx(17, n(self.open_period.into())),
        ]);
        let list = |items: Vec<Vec<Element>>| {
            Value::Array(
                items
                    .into_iter()
                    .map(|f| Element::anonymous(Value::Structure(f)))
                    .collect(),
            )
        };
        let users = list(
            self.users
                .iter()
                .map(|(i, u)| {
                    let left = u.expires_left.or(u.expires.map(|t| t.saturating_sub(now)));
                    vec![
                        ctx(0, n((*i).into())),
                        ctx(1, s(&u.name)),
                        ctx(2, n(u.unique_id.into())),
                        ctx(3, n(u.status.into())),
                        ctx(4, n(u.kind.into())),
                        ctx(5, n(u.rule.into())),
                        ctx(6, opt(u.creator)),
                        ctx(7, opt(u.modifier)),
                        ctx(8, opt(left)),
                        ctx(9, opt(u.expires_utc)),
                    ]
                })
                .collect(),
        );
        let creds = list(
            self.creds
                .iter()
                .map(|((k, i), c)| {
                    vec![
                        ctx(0, n((*k).into())),
                        ctx(1, n((*i).into())),
                        ctx(2, Value::Bytes(c.data.clone())),
                        ctx(3, opt(c.user)),
                        ctx(4, opt(c.creator)),
                        ctx(5, opt(c.modifier)),
                    ]
                })
                .collect(),
        );
        let week = list(
            self.week
                .iter()
                .map(|((u, i), w)| {
                    vec![
                        ctx(0, n((*u).into())),
                        ctx(1, n((*i).into())),
                        ctx(2, n(w.days.into())),
                        ctx(3, n(w.start.0.into())),
                        ctx(4, n(w.start.1.into())),
                        ctx(5, n(w.end.0.into())),
                        ctx(6, n(w.end.1.into())),
                    ]
                })
                .collect(),
        );
        let year = list(
            self.year
                .iter()
                .map(|((u, i), (st, e))| {
                    vec![
                        ctx(0, n((*u).into())),
                        ctx(1, n((*i).into())),
                        ctx(2, n((*st).into())),
                        ctx(3, n((*e).into())),
                    ]
                })
                .collect(),
        );
        let holidays = list(
            self.holidays
                .iter()
                .map(|(i, h)| {
                    vec![
                        ctx(0, n((*i).into())),
                        ctx(1, n(h.start.into())),
                        ctx(2, n(h.end.into())),
                        ctx(3, n(h.mode.into())),
                    ]
                })
                .collect(),
        );
        let aliro = self.aliro.as_ref().map_or(Value::Null, |r| {
            Value::Structure(vec![
                ctx(0, Value::Bytes(r.signing_key.clone())),
                ctx(1, Value::Bytes(r.verification_key.clone())),
                ctx(2, Value::Bytes(r.group_identifier.clone())),
                ctx(
                    3,
                    r.group_resolving_key
                        .clone()
                        .map_or(Value::Null, Value::Bytes),
                ),
            ])
        });
        let holiday = self.holiday_active.map_or(Value::Null, |(i, m)| {
            Value::Structure(vec![ctx(0, n(i.into())), ctx(1, n(m.into()))])
        });
        Value::Structure(vec![
            ctx(0, settings),
            ctx(1, users),
            ctx(2, creds),
            ctx(3, week),
            ctx(4, year),
            ctx(5, holidays),
            ctx(6, aliro),
            ctx(7, holiday),
        ])
    }

    fn restore_from(&mut self, saved: &Value) -> Result<(), Status> {
        let get = crate::fields::get;
        let un = |v: &Value, t: u8| crate::fields::uint(v, t);
        let nul = |v: &Value, t: u8| get(v, t).and_then(super::nullable).flatten();
        let items = |t: u8| match get(saved, t) {
            Some(Value::Array(a)) => a.iter().map(|e| e.value.clone()).collect(),
            _ => Vec::new(),
        };
        if let Some(st) = get(saved, 0) {
            // Each setting goes through the same checks as a write.
            let mut ignore = Out::default();
            let mut put = |a: u32, t: u8| {
                if let Some(v) = get(st, t)
                    && self.serves(a)
                {
                    let _ = self.set(a, v, &mut ignore);
                }
            };
            put(attr::LANGUAGE, 0);
            put(attr::LED_SETTINGS, 1);
            put(attr::AUTO_RELOCK_TIME, 2);
            put(attr::SOUND_VOLUME, 3);
            put(attr::ENABLE_LOCAL_PROGRAMMING, 5);
            put(attr::ENABLE_ONE_TOUCH_LOCKING, 6);
            put(attr::ENABLE_INSIDE_STATUS_LED, 7);
            put(attr::ENABLE_PRIVACY_MODE_BUTTON, 8);
            put(attr::LOCAL_PROGRAMMING_FEATURES, 9);
            put(attr::WRONG_CODE_ENTRY_LIMIT, 10);
            put(attr::USER_CODE_TEMPORARY_DISABLE_TIME, 11);
            put(attr::SEND_PIN_OVER_THE_AIR, 12);
            put(attr::REQUIRE_PIN_FOR_REMOTE_OPERATION, 13);
            put(attr::EXPIRING_USER_TIMEOUT, 14);
            put(attr::DOOR_OPEN_EVENTS, 15);
            put(attr::DOOR_CLOSED_EVENTS, 16);
            put(attr::OPEN_PERIOD, 17);
            if let Some(m) =
                un(st, 4).filter(|m| *m <= 0xFF && self.config.mode_supported(*m as u8))
            {
                self.mode = m as u8;
            }
        }
        let total = self.total_users();
        self.users.clear();
        for u in items(1) {
            let Some(i) = un(&u, 0).filter(|i| *i >= 1 && *i <= u64::from(total)) else {
                continue;
            };
            let rec = User {
                name: crate::fields::string(&u, 1).unwrap_or_default().into(),
                unique_id: un(&u, 2).unwrap_or(0xFFFF_FFFF) as u32,
                status: un(&u, 3).unwrap_or(1) as u8,
                kind: un(&u, 4).unwrap_or(0) as u8,
                rule: un(&u, 5).unwrap_or(0) as u8,
                creator: nul(&u, 6).map(|f| f as u8),
                modifier: nul(&u, 7).map(|f| f as u8),
                expires: None,
                expires_left: nul(&u, 8),
                expires_utc: nul(&u, 9),
            };
            self.users.insert(i as u16, rec);
        }
        let programming = self.creds.get(&(credential::PROGRAMMING_PIN, 0)).cloned();
        self.creds.clear();
        for c in items(2) {
            let (Some(k), Some(i), Some(data)) =
                (un(&c, 0), un(&c, 1), crate::fields::bytes(&c, 2))
            else {
                continue;
            };
            if k > 0xFF || !self.kind_supported(k as u8) || !self.index_ok(k as u8, i) {
                continue;
            }
            self.creds.insert(
                (k as u8, i as u16),
                Cred {
                    data: data.to_vec(),
                    user: nul(&c, 3).map(|u| u as u16),
                    creator: nul(&c, 4).map(|f| f as u8),
                    modifier: nul(&c, 5).map(|f| f as u8),
                },
            );
        }
        if let Some(p) = programming {
            self.creds
                .entry((credential::PROGRAMMING_PIN, 0))
                .or_insert(p);
        }
        self.week.clear();
        for w in items(3) {
            let g = |t| un(&w, t).unwrap_or(0) as u8;
            self.week.insert(
                (un(&w, 0).unwrap_or(0) as u16, g(1)),
                WeekDay {
                    days: g(2),
                    start: (g(3), g(4)),
                    end: (g(5), g(6)),
                },
            );
        }
        self.year.clear();
        for y in items(4) {
            let g = |t| un(&y, t).unwrap_or(0);
            self.year
                .insert((g(0) as u16, g(1) as u8), (g(2) as u32, g(3) as u32));
        }
        self.holidays.clear();
        for h in items(5) {
            let g = |t| un(&h, t).unwrap_or(0);
            self.holidays.insert(
                g(0) as u8,
                Holiday {
                    start: g(1) as u32,
                    end: g(2) as u32,
                    mode: g(3) as u8,
                },
            );
        }
        self.aliro = match get(saved, 6) {
            Some(r @ Value::Structure(_)) => Some(AliroReader {
                signing_key: crate::fields::bytes(r, 0).unwrap_or_default().to_vec(),
                verification_key: crate::fields::bytes(r, 1).unwrap_or_default().to_vec(),
                group_identifier: crate::fields::bytes(r, 2).unwrap_or_default().to_vec(),
                group_resolving_key: crate::fields::bytes(r, 3).map(<[u8]>::to_vec),
            }),
            _ => None,
        };
        self.holiday_active = match get(saved, 7) {
            Some(h @ Value::Structure(_)) => {
                Some((un(h, 0).unwrap_or(0) as u8, un(h, 1).unwrap_or(0) as u8))
            }
            _ => None,
        };
        Ok(())
    }
}

impl super::Device {
    /// With a Door Lock cluster (App 5.2).
    pub fn with_door_lock(self, config: Config) -> Self {
        self.with_part(DoorLock::new(config))
    }
}
