//! The Smoke CO Alarm cluster (App 2.11): a smoke alarm, a CO alarm or
//! both, with the alerts of the alarm itself (battery, hardware fault, end
//! of service), muting, interconnected alarms and a self-test.
//!
//! The thing reports what it senses and the state of its alerts (SmokeState,
//! COState, BatteryAlert, DeviceMuted, TestInProgress, ...) through
//! [`crate::runtime::Node::report_attribute`]. The node derives
//! ExpressedState from them by the manufacturer's priority order
//! ([`Config::priority`]), generates the events on each change, and runs
//! SelfTestRequest, handing the test to the application as an
//! [`Effect::SmokeCoAlarm`](super::Effect::SmokeCoAlarm). With an
//! ExpiryDate and a synchronized wall clock the node raises
//! EndOfServiceAlert itself once the date has passed.

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, EventDef, FeatureDef, InstanceConfig,
    Privilege, Response, quality,
};
use weft_im::model::types::{EnumValue, Field, t};
use weft_tlv::Value;

use super::{Call, Effect, Out, Part, WallClock, ctx, status};
use crate::clusters::basic_information::event_def;
use crate::clusters::{enum8, ev, f};

/// Cluster ID.
pub const ID: u32 = 0x005C;
/// ClusterRevision (App 2.11.1).
pub const REVISION: u16 = 2;

/// Feature bits (App 2.11.4).
pub mod feature {
    /// SmokeAlarm.
    pub const SMOKE: u32 = 1 << 0;
    /// COAlarm.
    pub const CO: u32 = 1 << 1;
}

/// Attribute IDs (App 2.11.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const EXPRESSED_STATE: u32 = 0x0000;
    pub const SMOKE_STATE: u32 = 0x0001;
    pub const CO_STATE: u32 = 0x0002;
    pub const BATTERY_ALERT: u32 = 0x0003;
    pub const DEVICE_MUTED: u32 = 0x0004;
    pub const TEST_IN_PROGRESS: u32 = 0x0005;
    pub const HARDWARE_FAULT_ALERT: u32 = 0x0006;
    pub const END_OF_SERVICE_ALERT: u32 = 0x0007;
    pub const INTERCONNECT_SMOKE_ALARM: u32 = 0x0008;
    pub const INTERCONNECT_CO_ALARM: u32 = 0x0009;
    pub const CONTAMINATION_STATE: u32 = 0x000A;
    pub const SMOKE_SENSITIVITY_LEVEL: u32 = 0x000B;
    pub const EXPIRY_DATE: u32 = 0x000C;
    pub const UNMOUNTED: u32 = 0x000D;
}

/// Command IDs (App 2.11.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const SELF_TEST_REQUEST: u32 = 0x00;
}

/// Event IDs (App 2.11.8).
pub mod event {
    #![allow(missing_docs)]
    pub const SMOKE_ALARM: u32 = 0x00;
    pub const CO_ALARM: u32 = 0x01;
    pub const LOW_BATTERY: u32 = 0x02;
    pub const HARDWARE_FAULT: u32 = 0x03;
    pub const END_OF_SERVICE: u32 = 0x04;
    pub const SELF_TEST_COMPLETE: u32 = 0x05;
    pub const ALARM_MUTED: u32 = 0x06;
    pub const MUTE_ENDED: u32 = 0x07;
    pub const INTERCONNECT_SMOKE_ALARM: u32 = 0x08;
    pub const INTERCONNECT_CO_ALARM: u32 = 0x09;
    pub const ALL_CLEAR: u32 = 0x0A;
}

/// AlarmStateEnum (App 2.11.5.1).
pub mod alarm {
    #![allow(missing_docs)]
    pub const NORMAL: u8 = 0;
    pub const WARNING: u8 = 1;
    pub const CRITICAL: u8 = 2;
}

/// SensitivityEnum (App 2.11.5.2).
pub mod sensitivity {
    #![allow(missing_docs)]
    pub const HIGH: u8 = 0;
    pub const STANDARD: u8 = 1;
    pub const LOW: u8 = 2;
}

/// ExpressedStateEnum (App 2.11.5.3).
pub mod expressed {
    #![allow(missing_docs)]
    pub const NORMAL: u8 = 0;
    pub const SMOKE_ALARM: u8 = 1;
    pub const CO_ALARM: u8 = 2;
    pub const BATTERY_ALERT: u8 = 3;
    pub const TESTING: u8 = 4;
    pub const HARDWARE_FAULT: u8 = 5;
    pub const END_OF_SERVICE: u8 = 6;
    pub const INTERCONNECT_SMOKE: u8 = 7;
    pub const INTERCONNECT_CO: u8 = 8;
    pub const INOPERATIVE: u8 = 9;
}

/// MuteStateEnum (App 2.11.5.4).
pub mod mute {
    #![allow(missing_docs)]
    pub const NOT_MUTED: u8 = 0;
    pub const MUTED: u8 = 1;
}

/// EndOfServiceEnum (App 2.11.5.5).
pub mod end_of_service {
    #![allow(missing_docs)]
    pub const NORMAL: u8 = 0;
    pub const EXPIRED: u8 = 1;
}

/// ContaminationStateEnum (App 2.11.5.6).
pub mod contamination {
    #![allow(missing_docs)]
    pub const NORMAL: u8 = 0;
    pub const LOW: u8 = 1;
    pub const WARNING: u8 = 2;
    pub const CRITICAL: u8 = 3;
}

/// The conditions that leave the sensor unable to detect smoke or CO, and
/// so make the ExpressedState Inoperative (App 2.11.5.3.10), as bits of
/// [`Config::inoperative`].
pub mod inoperative {
    /// BatteryAlert Critical.
    pub const BATTERY: u8 = 1 << 0;
    /// HardwareFaultAlert True.
    pub const HARDWARE_FAULT: u8 = 1 << 1;
    /// Unmounted True.
    pub const UNMOUNTED: u8 = 1 << 2;
}

static FEATURES: [FeatureDef; 2] = [
    FeatureDef {
        bit: 0,
        code: "SMOKE",
        name: "SmokeAlarm",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 1,
        code: "CO",
        name: "COAlarm",
        conformance: "O.a+",
    },
];

static ALARM_VALUES: [EnumValue; 3] = [
    ev(0, "Normal", "M"),
    ev(1, "Warning", "O"),
    ev(2, "Critical", "M"),
];
static ALARM_STATE: weft_im::model::types::DataType = enum8(&ALARM_VALUES);
static SENSITIVITY_VALUES: [EnumValue; 3] = [
    ev(0, "High", "O"),
    ev(1, "Standard", "M"),
    ev(2, "Low", "O"),
];
static SENSITIVITY: weft_im::model::types::DataType = enum8(&SENSITIVITY_VALUES);
static EXPRESSED_VALUES: [EnumValue; 10] = [
    ev(0, "Normal", "M"),
    ev(1, "SmokeAlarm", "SMOKE"),
    ev(2, "COAlarm", "CO"),
    ev(3, "BatteryAlert", "M"),
    ev(4, "Testing", "M"),
    ev(5, "HardwareFault", "M"),
    ev(6, "EndOfService", "M"),
    ev(7, "InterconnectSmoke", "O"),
    ev(8, "InterconnectCO", "O"),
    ev(9, "Inoperative", "[Rev >= v2]"),
];
static EXPRESSED: weft_im::model::types::DataType = enum8(&EXPRESSED_VALUES);
static MUTE_VALUES: [EnumValue; 2] = [ev(0, "NotMuted", "M"), ev(1, "Muted", "M")];
static MUTE: weft_im::model::types::DataType = enum8(&MUTE_VALUES);
static EOS_VALUES: [EnumValue; 2] = [ev(0, "Normal", "M"), ev(1, "Expired", "M")];
static EOS: weft_im::model::types::DataType = enum8(&EOS_VALUES);
static CONTAMINATION_VALUES: [EnumValue; 4] = [
    ev(0, "Normal", "M"),
    ev(1, "Low", "O"),
    ev(2, "Warning", "O"),
    ev(3, "Critical", "M"),
];
static CONTAMINATION: weft_im::model::types::DataType = enum8(&CONTAMINATION_VALUES);

const N: u16 = quality::NON_VOLATILE;

static ATTRIBUTES: [AttributeDef; 14] = [
    AttributeDef::ro(attr::EXPRESSED_STATE, "ExpressedState", &EXPRESSED, "M").q(N),
    AttributeDef::ro(attr::SMOKE_STATE, "SmokeState", &ALARM_STATE, "SMOKE").q(N),
    AttributeDef::ro(attr::CO_STATE, "COState", &ALARM_STATE, "CO").q(N),
    AttributeDef::ro(attr::BATTERY_ALERT, "BatteryAlert", &ALARM_STATE, "M").q(N),
    AttributeDef::ro(attr::DEVICE_MUTED, "DeviceMuted", &MUTE, "O").q(N),
    AttributeDef::ro(attr::TEST_IN_PROGRESS, "TestInProgress", &t::BOOL, "M"),
    AttributeDef::ro(
        attr::HARDWARE_FAULT_ALERT,
        "HardwareFaultAlert",
        &t::BOOL,
        "M",
    )
    .q(N),
    AttributeDef::ro(attr::END_OF_SERVICE_ALERT, "EndOfServiceAlert", &EOS, "M").q(N),
    AttributeDef::ro(
        attr::INTERCONNECT_SMOKE_ALARM,
        "InterconnectSmokeAlarm",
        &ALARM_STATE,
        "O",
    ),
    AttributeDef::ro(
        attr::INTERCONNECT_CO_ALARM,
        "InterconnectCOAlarm",
        &ALARM_STATE,
        "O",
    ),
    AttributeDef::ro(
        attr::CONTAMINATION_STATE,
        "ContaminationState",
        &CONTAMINATION,
        "[SMOKE]",
    ),
    AttributeDef::rw(
        attr::SMOKE_SENSITIVITY_LEVEL,
        "SmokeSensitivityLevel",
        &SENSITIVITY,
        "[SMOKE]",
    )
    .access(Some(Privilege::View), Some(Privilege::Manage)),
    AttributeDef::ro(attr::EXPIRY_DATE, "ExpiryDate", &t::EPOCH_S, "O").q(quality::FIXED),
    AttributeDef::ro(attr::UNMOUNTED, "Unmounted", &t::BOOL, "[Rev >= v2]"),
];

static COMMANDS: [CommandDef; 1] = [CommandDef::request(
    cmd::SELF_TEST_REQUEST,
    "SelfTestRequest",
    Response::Status,
    &[],
    "O",
)];

static SEVERITY: [Field; 1] = [f(0, "AlarmSeverityLevel", &ALARM_STATE, "M")];

static EVENTS: [EventDef; 11] = [
    event_def(
        event::SMOKE_ALARM,
        "SmokeAlarm",
        Priority::Critical,
        &SEVERITY,
        "SMOKE",
    ),
    event_def(
        event::CO_ALARM,
        "COAlarm",
        Priority::Critical,
        &SEVERITY,
        "CO",
    ),
    event_def(
        event::LOW_BATTERY,
        "LowBattery",
        Priority::Info,
        &SEVERITY,
        "M",
    ),
    event_def(
        event::HARDWARE_FAULT,
        "HardwareFault",
        Priority::Info,
        &[],
        "M",
    ),
    event_def(
        event::END_OF_SERVICE,
        "EndOfService",
        Priority::Info,
        &[],
        "M",
    ),
    event_def(
        event::SELF_TEST_COMPLETE,
        "SelfTestComplete",
        Priority::Info,
        &[],
        "M",
    ),
    event_def(event::ALARM_MUTED, "AlarmMuted", Priority::Info, &[], "O"),
    event_def(event::MUTE_ENDED, "MuteEnded", Priority::Info, &[], "O"),
    event_def(
        event::INTERCONNECT_SMOKE_ALARM,
        "InterconnectSmokeAlarm",
        Priority::Critical,
        &SEVERITY,
        "[SMOKE]",
    ),
    event_def(
        event::INTERCONNECT_CO_ALARM,
        "InterconnectCOAlarm",
        Priority::Critical,
        &SEVERITY,
        "[CO]",
    ),
    event_def(event::ALL_CLEAR, "AllClear", Priority::Info, &[], "M"),
];

/// The cluster definition (App 2.11).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Smoke CO Alarm",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

/// What the application is to do to the alarm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Run the self-test (App 2.11.7.1), and report TestInProgress False
    /// when it is over. On a device that follows its thing's reports, the
    /// thing reports TestInProgress True when the test starts, or False
    /// when it could not start.
    SelfTest,
}

/// The settings of SmokeSensitivityLevel (App 2.11.6.12): Standard, and
/// those of High and Low the thing has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sensitivity {
    /// High is a setting.
    pub high: bool,
    /// Low is a setting.
    pub low: bool,
    /// The level at first start.
    pub initial: u8,
}

impl Sensitivity {
    /// High, Standard and Low; Standard at first.
    pub fn all() -> Self {
        Self {
            high: true,
            low: true,
            initial: sensitivity::STANDARD,
        }
    }

    fn supports(&self, v: u8) -> bool {
        match v {
            sensitivity::HIGH => self.high,
            sensitivity::STANDARD => true,
            sensitivity::LOW => self.low,
            _ => false,
        }
    }
}

/// A Smoke CO Alarm cluster's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// SMOKE: a smoke sensor.
    pub smoke: bool,
    /// CO: a CO sensor.
    pub co: bool,
    /// DeviceMuted, with the AlarmMuted and MuteEnded events.
    pub device_muted: bool,
    /// InterconnectSmokeAlarm (with SMOKE, its event too).
    pub interconnect_smoke: bool,
    /// InterconnectCOAlarm (with CO, its event too).
    pub interconnect_co: bool,
    /// ContaminationState (SMOKE only).
    pub contamination: bool,
    /// SmokeSensitivityLevel (SMOKE only) and its settings.
    pub sensitivity: Option<Sensitivity>,
    /// ExpiryDate, in epoch-s.
    pub expiry_date: Option<u32>,
    /// Unmounted.
    pub unmounted: bool,
    /// SelfTestRequest.
    pub self_test: bool,
    /// The conditions that leave the sensor inoperative ([`inoperative`]
    /// bits); UNMOUNTED needs the Unmounted attribute. With none, the
    /// ExpressedState is never Inoperative.
    pub inoperative: u8,
    /// The ExpressedState values the alarm expresses, highest priority
    /// first: each value the instance supports, other than Normal, once.
    /// Testing comes before the alerts (BatteryAlert, HardwareFault,
    /// EndOfService, Inoperative), so that an accepted self-test is
    /// expressed, and Inoperative before BatteryAlert, HardwareFault and
    /// EndOfService. Empty for [`Config::default_priority`].
    pub priority: Vec<u8>,
}

impl Config {
    /// The mandatory elements only, with the features given.
    pub fn new(smoke: bool, co: bool) -> Self {
        Self {
            smoke,
            co,
            device_muted: false,
            interconnect_smoke: false,
            interconnect_co: false,
            contamination: false,
            sensitivity: None,
            expiry_date: None,
            unmounted: false,
            self_test: false,
            inoperative: 0,
            priority: Vec::new(),
        }
    }

    /// Both features and every optional element, inoperative on each of
    /// its causes, with no expiry date.
    pub fn all() -> Self {
        Self {
            device_muted: true,
            interconnect_smoke: true,
            interconnect_co: true,
            contamination: true,
            sensitivity: Some(Sensitivity::all()),
            unmounted: true,
            self_test: true,
            inoperative: inoperative::BATTERY
                | inoperative::HARDWARE_FAULT
                | inoperative::UNMOUNTED,
            ..Self::new(true, true)
        }
    }

    /// The ExpressedState values this configuration supports, other than
    /// Normal, in the default priority: the alarms of the thing's own
    /// sensors, then the interconnected ones, the self-test, and the
    /// alerts of the alarm itself.
    pub fn default_priority(&self) -> Vec<u8> {
        use expressed::*;
        [
            SMOKE_ALARM,
            CO_ALARM,
            INTERCONNECT_SMOKE,
            INTERCONNECT_CO,
            TESTING,
            INOPERATIVE,
            HARDWARE_FAULT,
            BATTERY_ALERT,
            END_OF_SERVICE,
        ]
        .into_iter()
        .filter(|v| self.expresses(*v))
        .collect()
    }

    /// Whether ExpressedState can take `v` on this instance.
    pub fn expresses(&self, v: u8) -> bool {
        use expressed::*;
        match v {
            NORMAL | BATTERY_ALERT | TESTING | HARDWARE_FAULT | END_OF_SERVICE => true,
            SMOKE_ALARM => self.smoke,
            CO_ALARM => self.co,
            INTERCONNECT_SMOKE => self.interconnect_smoke,
            INTERCONNECT_CO => self.interconnect_co,
            INOPERATIVE => self.inoperative != 0,
            _ => false,
        }
    }

    fn order(&self) -> Vec<u8> {
        if self.priority.is_empty() {
            self.default_priority()
        } else {
            self.priority.clone()
        }
    }
}

/// What a client sees, as the node last showed it.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Shown {
    expressed: u8,
    smoke: u8,
    co: u8,
    battery: u8,
    muted: bool,
    test: bool,
    hardware_fault: bool,
    expired: bool,
    interconnect_smoke: u8,
    interconnect_co: u8,
    contamination: u8,
    sensitivity: u8,
    unmounted: bool,
}

#[derive(Clone)]
pub(crate) struct SmokeCoAlarm {
    config: Config,
    smoke: u8,
    co: u8,
    battery: u8,
    muted: bool,
    test: bool,
    /// HardwareFaultAlert as the thing reports it, before contamination.
    hardware_fault: bool,
    /// EndOfServiceAlert as the thing reports it, before the ExpiryDate.
    expired: bool,
    /// The ExpiryDate has passed by the wall clock.
    past_expiry: bool,
    interconnect_smoke: u8,
    interconnect_co: u8,
    contamination: u8,
    sensitivity: u8,
    unmounted: bool,
    expressed: u8,
    clock: Option<WallClock>,
    follows: bool,
    /// A self-test handed to a following thing that has not yet reported
    /// whether it runs.
    test_requested: bool,
}

impl SmokeCoAlarm {
    pub(crate) fn new(config: Config) -> Self {
        let sensitivity = config
            .sensitivity
            .map_or(sensitivity::STANDARD, |s| s.initial);
        Self {
            config,
            smoke: alarm::NORMAL,
            co: alarm::NORMAL,
            battery: alarm::NORMAL,
            muted: false,
            test: false,
            hardware_fault: false,
            expired: false,
            past_expiry: false,
            interconnect_smoke: alarm::NORMAL,
            interconnect_co: alarm::NORMAL,
            contamination: contamination::NORMAL,
            sensitivity,
            unmounted: false,
            expressed: expressed::NORMAL,
            clock: None,
            follows: false,
            test_requested: false,
        }
    }

    /// HardwareFaultAlert: the thing's fault, or a critically contaminated
    /// smoke sensor (App 2.11.5.6.4).
    fn hardware_fault(&self) -> bool {
        self.hardware_fault || self.contamination == contamination::CRITICAL
    }

    /// EndOfServiceAlert is Expired.
    fn expired(&self) -> bool {
        self.expired || self.past_expiry
    }

    fn inoperative(&self) -> bool {
        let i = self.config.inoperative;
        (i & inoperative::BATTERY != 0 && self.battery == alarm::CRITICAL)
            || (i & inoperative::HARDWARE_FAULT != 0 && self.hardware_fault())
            || (i & inoperative::UNMOUNTED != 0 && self.unmounted)
    }

    fn active(&self, v: u8) -> bool {
        use expressed::*;
        match v {
            SMOKE_ALARM => self.smoke != alarm::NORMAL,
            CO_ALARM => self.co != alarm::NORMAL,
            BATTERY_ALERT => self.battery != alarm::NORMAL,
            TESTING => self.test,
            HARDWARE_FAULT => self.hardware_fault(),
            END_OF_SERVICE => self.expired(),
            INTERCONNECT_SMOKE => self.interconnect_smoke != alarm::NORMAL,
            INTERCONNECT_CO => self.interconnect_co != alarm::NORMAL,
            INOPERATIVE => self.inoperative(),
            _ => false,
        }
    }

    /// The condition of highest priority, or Normal (App 2.11.6.1).
    fn derive_expressed(&self) -> u8 {
        self.config
            .order()
            .into_iter()
            .find(|v| self.active(*v))
            .unwrap_or(expressed::NORMAL)
    }

    /// The AlarmStateEnum of the condition expressed, where it has one.
    fn expressed_severity(&self) -> Option<u8> {
        use expressed::*;
        match self.expressed {
            SMOKE_ALARM => Some(self.smoke),
            CO_ALARM => Some(self.co),
            BATTERY_ALERT => Some(self.battery),
            INTERCONNECT_SMOKE => Some(self.interconnect_smoke),
            INTERCONNECT_CO => Some(self.interconnect_co),
            _ => None,
        }
    }

    fn shown(&self) -> Shown {
        Shown {
            expressed: self.expressed,
            smoke: self.smoke,
            co: self.co,
            battery: self.battery,
            muted: self.muted,
            test: self.test,
            hardware_fault: self.hardware_fault(),
            expired: self.expired(),
            interconnect_smoke: self.interconnect_smoke,
            interconnect_co: self.interconnect_co,
            contamination: self.contamination,
            sensitivity: self.sensitivity,
            unmounted: self.unmounted,
        }
    }

    /// After a change: ExpressedState follows, a critical alarm ends a mute
    /// (App 2.11.5.1.3), and every attribute that changed is reported with
    /// the events of the change.
    fn settle(&mut self, before: Shown, out: &mut Out) {
        self.expressed = self.derive_expressed();
        if self.muted && self.expressed_severity() == Some(alarm::CRITICAL) {
            self.muted = false;
        }
        let now = self.shown();
        if now == before {
            return;
        }
        let c = &self.config;
        let mut changed = |a: u32, durable: bool| {
            out.changed.push((ID, a));
            if durable {
                out.persist = true;
            }
        };
        if now.smoke != before.smoke {
            changed(attr::SMOKE_STATE, true);
        }
        if now.co != before.co {
            changed(attr::CO_STATE, true);
        }
        if now.battery != before.battery {
            changed(attr::BATTERY_ALERT, true);
        }
        if now.muted != before.muted {
            changed(attr::DEVICE_MUTED, true);
        }
        if now.test != before.test {
            changed(attr::TEST_IN_PROGRESS, false);
        }
        if now.hardware_fault != before.hardware_fault {
            changed(attr::HARDWARE_FAULT_ALERT, true);
        }
        if now.expired != before.expired {
            changed(attr::END_OF_SERVICE_ALERT, true);
        }
        if now.interconnect_smoke != before.interconnect_smoke {
            changed(attr::INTERCONNECT_SMOKE_ALARM, false);
        }
        if now.interconnect_co != before.interconnect_co {
            changed(attr::INTERCONNECT_CO_ALARM, false);
        }
        if now.contamination != before.contamination {
            changed(attr::CONTAMINATION_STATE, false);
        }
        if now.sensitivity != before.sensitivity {
            changed(attr::SMOKE_SENSITIVITY_LEVEL, true);
        }
        if now.unmounted != before.unmounted {
            changed(attr::UNMOUNTED, false);
        }
        if now.expressed != before.expressed {
            changed(attr::EXPRESSED_STATE, true);
        }
        let mut emit = |e: u32, p: Priority, severity: Option<u8>| {
            let data = severity
                .map(|s| vec![ctx(0, Value::Unsigned(s.into()))])
                .unwrap_or_default();
            out.events.push((ID, e, p, Value::Structure(data)));
        };
        // An alarm event when an AlarmStateEnum attribute moves to Warning
        // or Critical, from whatever it was.
        let raised = |old: u8, new: u8| new != old && new != alarm::NORMAL;
        if c.smoke && raised(before.smoke, now.smoke) {
            emit(event::SMOKE_ALARM, Priority::Critical, Some(now.smoke));
        }
        if c.co && raised(before.co, now.co) {
            emit(event::CO_ALARM, Priority::Critical, Some(now.co));
        }
        if c.smoke
            && c.interconnect_smoke
            && raised(before.interconnect_smoke, now.interconnect_smoke)
        {
            emit(
                event::INTERCONNECT_SMOKE_ALARM,
                Priority::Critical,
                Some(now.interconnect_smoke),
            );
        }
        if c.co && c.interconnect_co && raised(before.interconnect_co, now.interconnect_co) {
            emit(
                event::INTERCONNECT_CO_ALARM,
                Priority::Critical,
                Some(now.interconnect_co),
            );
        }
        if raised(before.battery, now.battery) {
            emit(event::LOW_BATTERY, Priority::Info, Some(now.battery));
        }
        if now.hardware_fault && !before.hardware_fault {
            emit(event::HARDWARE_FAULT, Priority::Info, None);
        }
        if now.expired && !before.expired {
            emit(event::END_OF_SERVICE, Priority::Info, None);
        }
        if before.test && !now.test {
            emit(event::SELF_TEST_COMPLETE, Priority::Info, None);
        }
        if c.device_muted && now.muted != before.muted {
            let e = if now.muted {
                event::ALARM_MUTED
            } else {
                event::MUTE_ENDED
            };
            emit(e, Priority::Info, None);
        }
        if now.expressed == expressed::NORMAL && before.expressed != expressed::NORMAL {
            emit(event::ALL_CLEAR, Priority::Info, None);
        }
    }

    /// Whether the ExpiryDate has passed at `now` by the wall clock; `None`
    /// without either.
    fn past(&self, now: u64) -> Option<bool> {
        let expiry = u64::from(self.config.expiry_date?);
        Some(self.clock?.utc_s(now) >= expiry)
    }

    fn check_expiry(&mut self, now: u64, out: &mut Out) {
        if let Some(past) = self.past(now)
            && past != self.past_expiry
        {
            let before = self.shown();
            self.past_expiry = past;
            self.settle(before, out);
        }
    }
}

/// An AlarmStateEnum value.
fn alarm_state(v: &Value) -> Result<u8, Status> {
    match super::uint(v) {
        Some(n) if n <= u64::from(alarm::CRITICAL) => Ok(n as u8),
        Some(_) => Err(Status::CONSTRAINT_ERROR),
        None => Err(Status::INVALID_DATA_TYPE),
    }
}

fn boolean(v: &Value) -> Result<bool, Status> {
    match v {
        Value::Bool(b) => Ok(*b),
        _ => Err(Status::INVALID_DATA_TYPE),
    }
}

fn enumerated(v: &Value, max: u8) -> Result<u8, Status> {
    match super::uint(v) {
        Some(n) if n <= u64::from(max) => Ok(n as u8),
        Some(_) => Err(Status::CONSTRAINT_ERROR),
        None => Err(Status::INVALID_DATA_TYPE),
    }
}

impl Part for SmokeCoAlarm {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let c = &self.config;
        let mut i = InstanceConfig::default();
        if c.smoke {
            i.feature_map |= feature::SMOKE;
        }
        if c.co {
            i.feature_map |= feature::CO;
        }
        let optional = [
            (c.device_muted, attr::DEVICE_MUTED),
            (c.interconnect_smoke, attr::INTERCONNECT_SMOKE_ALARM),
            (c.interconnect_co, attr::INTERCONNECT_CO_ALARM),
            (c.contamination, attr::CONTAMINATION_STATE),
            (c.sensitivity.is_some(), attr::SMOKE_SENSITIVITY_LEVEL),
            (c.expiry_date.is_some(), attr::EXPIRY_DATE),
            (c.unmounted, attr::UNMOUNTED),
        ];
        i.attributes = optional
            .into_iter()
            .filter(|(on, _)| *on)
            .map(|(_, a)| a)
            .collect();
        let events = [
            (c.device_muted, event::ALARM_MUTED),
            (c.device_muted, event::MUTE_ENDED),
            (
                c.smoke && c.interconnect_smoke,
                event::INTERCONNECT_SMOKE_ALARM,
            ),
            (c.co && c.interconnect_co, event::INTERCONNECT_CO_ALARM),
        ];
        i.events = events
            .into_iter()
            .filter(|(on, _)| *on)
            .map(|(_, e)| e)
            .collect();
        if c.self_test {
            i.commands.insert(cmd::SELF_TEST_REQUEST);
        }
        i
    }

    /// One feature at least; the smoke sensor's attributes with SMOKE; the
    /// first sensitivity a setting; the causes of inoperability known; the
    /// priority order complete and in an order that keeps the rules of
    /// App 2.11.5.3.10 and 2.11.7.1.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let order = c.order();
        let mut seen = std::collections::BTreeSet::new();
        let pos = |v: u8| order.iter().position(|x| *x == v);
        let before = |a: u8, b: &[u8]| {
            b.iter()
                .all(|x| matches!((pos(a), pos(*x)), (Some(p), Some(q)) if p < q))
        };
        use expressed::*;
        let alerts = [BATTERY_ALERT, HARDWARE_FAULT, END_OF_SERVICE];
        let ok = (c.smoke || c.co)
            && (c.smoke || (!c.contamination && c.sensitivity.is_none()))
            && c.sensitivity.is_none_or(|s| s.supports(s.initial))
            && c.inoperative
                & !(inoperative::BATTERY | inoperative::HARDWARE_FAULT | inoperative::UNMOUNTED)
                == 0
            && (c.unmounted || c.inoperative & inoperative::UNMOUNTED == 0)
            && order
                .iter()
                .all(|v| *v != NORMAL && c.expresses(*v) && seen.insert(*v))
            && (0..=INOPERATIVE).all(|v| v == NORMAL || !c.expresses(v) || seen.contains(&v))
            && before(TESTING, &alerts)
            && (c.inoperative == 0
                || (before(TESTING, &[INOPERATIVE]) && before(INOPERATIVE, &alerts)));
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        let c = &self.config;
        let e = |v: u8| Ok(Value::Unsigned(v.into()));
        match attribute {
            attr::EXPRESSED_STATE => e(self.expressed),
            attr::SMOKE_STATE if c.smoke => e(self.smoke),
            attr::CO_STATE if c.co => e(self.co),
            attr::BATTERY_ALERT => e(self.battery),
            attr::DEVICE_MUTED if c.device_muted => e(if self.muted {
                mute::MUTED
            } else {
                mute::NOT_MUTED
            }),
            attr::TEST_IN_PROGRESS => Ok(Value::Bool(self.test)),
            attr::HARDWARE_FAULT_ALERT => Ok(Value::Bool(self.hardware_fault())),
            attr::END_OF_SERVICE_ALERT => e(if self.expired() {
                end_of_service::EXPIRED
            } else {
                end_of_service::NORMAL
            }),
            attr::INTERCONNECT_SMOKE_ALARM if c.interconnect_smoke => e(self.interconnect_smoke),
            attr::INTERCONNECT_CO_ALARM if c.interconnect_co => e(self.interconnect_co),
            attr::CONTAMINATION_STATE if c.contamination => e(self.contamination),
            attr::SMOKE_SENSITIVITY_LEVEL if c.sensitivity.is_some() => e(self.sensitivity),
            attr::EXPIRY_DATE => c
                .expiry_date
                .map(|d| Value::Unsigned(d.into()))
                .ok_or(Status::UNSUPPORTED_ATTRIBUTE),
            attr::UNMOUNTED if c.unmounted => Ok(Value::Bool(self.unmounted)),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    /// SmokeSensitivityLevel: one of the thing's settings.
    fn write(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match (attribute, self.config.sensitivity) {
            (attr::SMOKE_SENSITIVITY_LEVEL, Some(s)) => {
                let v = enumerated(value, sensitivity::LOW)?;
                if !s.supports(v) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                let before = self.shown();
                self.sensitivity = v;
                self.settle(before, out);
                Ok(())
            }
            (attr::SMOKE_SENSITIVITY_LEVEL, None) => Err(Status::UNSUPPORTED_ATTRIBUTE),
            _ => Err(Status::UNSUPPORTED_WRITE),
        }
    }

    /// SelfTestRequest (App 2.11.7.1): BUSY while an alarm or a test is
    /// expressed; else the test starts.
    fn invoke(&mut self, command: u32, _fields: &Value, _call: &Call, out: &mut Out) -> Invoked {
        if command != cmd::SELF_TEST_REQUEST || !self.config.self_test {
            return status(Status::UNSUPPORTED_COMMAND);
        }
        use expressed::*;
        if matches!(
            self.expressed,
            SMOKE_ALARM | CO_ALARM | TESTING | INTERCONNECT_SMOKE | INTERCONNECT_CO
        ) || self.test
            || self.test_requested
        {
            return status(Status::BUSY);
        }
        if self.follows {
            self.test_requested = true;
        } else {
            let before = self.shown();
            self.test = true;
            self.settle(before, out);
        }
        out.effects.push(Effect::SmokeCoAlarm(Action::SelfTest));
        status(Status::SUCCESS)
    }

    /// A test handed to the thing is noted, unseen, so that no second
    /// one starts before the thing reports it running.
    fn keep_pending(&mut self, ran: &dyn Part) {
        if let Some(r) = ran.as_any().downcast_ref::<Self>() {
            self.test_requested = r.test_requested;
        }
    }

    /// The thing would not run the test: another may be asked.
    fn command_failed(&mut self, _command: u32, _now: u64, _out: &mut Out) {
        self.test_requested = false;
    }

    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        let c = self.config.clone();
        let before = self.shown();
        match attribute {
            attr::SMOKE_STATE if c.smoke => self.smoke = alarm_state(value)?,
            attr::CO_STATE if c.co => self.co = alarm_state(value)?,
            attr::BATTERY_ALERT => self.battery = alarm_state(value)?,
            attr::DEVICE_MUTED if c.device_muted => {
                let muted = enumerated(value, mute::MUTED)? == mute::MUTED;
                // A critical alarm is not muted (App 2.11.5.1.3).
                if muted && !self.muted && self.expressed_severity() == Some(alarm::CRITICAL) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.muted = muted;
            }
            attr::TEST_IN_PROGRESS => {
                self.test = boolean(value)?;
                self.test_requested = false;
            }
            attr::HARDWARE_FAULT_ALERT => self.hardware_fault = boolean(value)?,
            attr::END_OF_SERVICE_ALERT => {
                self.expired =
                    enumerated(value, end_of_service::EXPIRED)? == end_of_service::EXPIRED
            }
            attr::INTERCONNECT_SMOKE_ALARM if c.interconnect_smoke => {
                self.interconnect_smoke = alarm_state(value)?
            }
            attr::INTERCONNECT_CO_ALARM if c.interconnect_co => {
                self.interconnect_co = alarm_state(value)?
            }
            attr::CONTAMINATION_STATE if c.contamination => {
                self.contamination = enumerated(value, contamination::CRITICAL)?
            }
            attr::SMOKE_SENSITIVITY_LEVEL if c.sensitivity.is_some() => {
                return self.write(attribute, value, now, out);
            }
            attr::UNMOUNTED if c.unmounted => self.unmounted = boolean(value)?,
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
        self.settle(before, out);
        Ok(())
    }

    fn next_due(&self) -> Option<u64> {
        let expiry = u64::from(self.config.expiry_date?) * 1000;
        let clock = self.clock?;
        if self.past_expiry {
            return None;
        }
        Some(if expiry >= clock.utc_ms {
            clock.at + (expiry - clock.utc_ms)
        } else {
            clock.at.saturating_sub(clock.utc_ms - expiry)
        })
    }

    fn tick(&mut self, now: u64, out: &mut Out) {
        self.check_expiry(now, out);
    }

    fn set_clock(&mut self, clock: Option<WallClock>, now: Option<u64>, out: &mut Out) {
        self.clock = clock;
        if clock.is_none() {
            // Without the time, the date can no longer be told; the alert
            // the date raised stands.
            return;
        }
        if let Some(now) = now {
            self.check_expiry(now, out);
        }
    }

    fn follow_reports(&mut self) {
        self.follows = true;
    }

    fn save(&self) -> Option<Value> {
        let b = |v: bool| Value::Bool(v);
        let u = |v: u8| Value::Unsigned(v.into());
        Some(Value::Structure(vec![
            ctx(0, u(self.smoke)),
            ctx(1, u(self.co)),
            ctx(2, u(self.battery)),
            ctx(3, b(self.muted)),
            ctx(4, b(self.hardware_fault)),
            ctx(5, b(self.expired)),
            ctx(6, u(self.sensitivity)),
            ctx(7, b(self.past_expiry)),
        ]))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let get = |i| crate::fields::get(saved, i);
        let c = &self.config;
        let alarm = |i| get(i).and_then(|v| alarm_state(v).ok());
        let flag = |i| get(i).and_then(|v| boolean(v).ok());
        if let Some(v) = alarm(0).filter(|_| c.smoke) {
            self.smoke = v;
        }
        if let Some(v) = alarm(1).filter(|_| c.co) {
            self.co = v;
        }
        if let Some(v) = alarm(2) {
            self.battery = v;
        }
        if let Some(v) = flag(3).filter(|_| c.device_muted) {
            self.muted = v;
        }
        if let Some(v) = flag(4) {
            self.hardware_fault = v;
        }
        if let Some(v) = flag(5) {
            self.expired = v;
        }
        if let Some(s) = c.sensitivity
            && let Some(v) = get(6)
                .and_then(super::uint)
                .and_then(|n| u8::try_from(n).ok())
                .filter(|v| s.supports(*v))
        {
            self.sensitivity = v;
        }
        if let Some(v) = flag(7).filter(|_| c.expiry_date.is_some()) {
            self.past_expiry = v;
        }
        self.expressed = self.derive_expressed();
        if self.muted && self.expressed_severity() == Some(alarm::CRITICAL) {
            self.muted = false;
        }
        Ok(())
    }
}

impl super::Device {
    /// With a Smoke CO Alarm cluster (App 2.11).
    pub fn with_smoke_co_alarm(self, config: Config) -> Self {
        self.with_part(SmokeCoAlarm::new(config))
    }
}
