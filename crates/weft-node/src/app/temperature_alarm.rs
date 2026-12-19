//! The Temperature Alarm cluster (App 2.17), provisional: an alarm
//! cluster derived from Alarm Base (App 1.15) whose alarms are a
//! temperature going over or under thresholds, critical, major and minor.
//!
//! The Alarm Base part (Mask, Latch, State, Supported, Reset,
//! ModifyEnabledAlarms, Notify) is [`super::alarm`]'s. The alarms' conditions
//! come from two sources, joined: the endpoint's Temperature Measurement
//! cluster, when [`Config::measured`] is set, compared with the thresholds
//! by the node; and the conditions the thing reports itself through State,
//! as for any alarm cluster.
//!
//! SetTemperatureAlarmThresholds changes the thresholds a client may
//! adjust and goes to the application as an
//! [`Effect::TemperatureAlarm`](super::Effect::TemperatureAlarm); the alarms
//! are then evaluated again. On a device that follows its thing's reports
//! nothing changes until the thing reports each threshold it applied.
//!
//! Built only with the `provisional` cargo feature.

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, EventDef, FeatureDef, InstanceConfig,
    Response, quality,
};
use weft_im::model::types::{Bit, Constraint, DataType, Field, Kind, t};
use weft_tlv::Value;

use super::alarm::{self, Alarm, Flavour};
use super::quiet::{int, nullable_int};
use super::{Call, Effect, Out, Part, ctx, status};
use crate::clusters::basic_information::event_def;
use crate::clusters::f;

/// Cluster ID.
pub const ID: u32 = 0x0064;
/// ClusterRevision (App 2.17.1).
pub const REVISION: u16 = 1;

/// The Temperature Measurement cluster whose MeasuredValue the alarms can
/// follow (App 2.3).
const MEASUREMENT: u32 = 0x0402;
const MEASURED_VALUE: u32 = 0x0000;

/// Feature bits (App 2.17.4), beside Alarm Base's RESET.
pub mod feature {
    /// OverTemperature.
    pub const OVER: u32 = 1 << 20;
    /// UnderTemperature.
    pub const UNDER: u32 = 1 << 21;
    /// MajorThreshold.
    pub const MAJOR: u32 = 1 << 22;
    /// MinorThreshold.
    pub const MINOR: u32 = 1 << 23;
    /// OverCriticalAdjustable.
    pub const OCRIADJ: u32 = 1 << 24;
    /// OverMajorAdjustable.
    pub const OMAJADJ: u32 = 1 << 25;
    /// OverMinorAdjustable.
    pub const OMINADJ: u32 = 1 << 26;
    /// UnderMinorAdjustable.
    pub const UMINADJ: u32 = 1 << 27;
    /// UnderMajorAdjustable.
    pub const UMAJADJ: u32 = 1 << 28;
    /// UnderCriticalAdjustable.
    pub const UCRIADJ: u32 = 1 << 29;
    /// All the adjustable features.
    pub const ADJUSTABLE: u32 = OCRIADJ | OMAJADJ | OMINADJ | UMINADJ | UMAJADJ | UCRIADJ;
}

/// AlarmBitmap (App 2.17.5.1).
pub mod alarm_bit {
    #![allow(missing_docs)]
    pub const CRITICAL_OVER: u32 = 1 << 0;
    pub const MAJOR_OVER: u32 = 1 << 1;
    pub const MINOR_OVER: u32 = 1 << 2;
    pub const MINOR_UNDER: u32 = 1 << 3;
    pub const MAJOR_UNDER: u32 = 1 << 4;
    pub const CRITICAL_UNDER: u32 = 1 << 5;
}

/// Attribute IDs (App 2.17.6), beside Alarm Base's ([`alarm::attr`]).
pub mod attr {
    #![allow(missing_docs)]
    pub const CRITICAL_OVER_TEMPERATURE_THRESHOLD: u32 = 0x0080;
    pub const MAJOR_OVER_TEMPERATURE_THRESHOLD: u32 = 0x0081;
    pub const MINOR_OVER_TEMPERATURE_THRESHOLD: u32 = 0x0082;
    pub const MINOR_UNDER_TEMPERATURE_THRESHOLD: u32 = 0x0083;
    pub const MAJOR_UNDER_TEMPERATURE_THRESHOLD: u32 = 0x0084;
    pub const CRITICAL_UNDER_TEMPERATURE_THRESHOLD: u32 = 0x0085;
}

/// Command IDs (App 2.17.7), beside Alarm Base's ([`alarm::cmd`]).
pub mod cmd {
    #![allow(missing_docs)]
    pub const SET_TEMPERATURE_ALARM_THRESHOLDS: u32 = 0x80;
}

/// The six thresholds in the order of their attribute IDs, the alarm
/// bits, the field tags of SetTemperatureAlarmThresholds and their
/// adjusting features: index `i` is attribute `0x80 + i`, alarm bit `i`,
/// field `i`.
const ADJUST: [u32; 6] = [
    feature::OCRIADJ,
    feature::OMAJADJ,
    feature::OMINADJ,
    feature::UMINADJ,
    feature::UMAJADJ,
    feature::UCRIADJ,
];

static FEATURES: [FeatureDef; 11] = [
    FeatureDef {
        bit: 0,
        code: "RESET",
        name: "Reset",
        conformance: "O",
    },
    FeatureDef {
        bit: 20,
        code: "OVER",
        name: "OverTemperature",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 21,
        code: "UNDER",
        name: "UnderTemperature",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 22,
        code: "MAJOR",
        name: "MajorThreshold",
        conformance: "O",
    },
    FeatureDef {
        bit: 23,
        code: "MINOR",
        name: "MinorThreshold",
        conformance: "[MAJOR]",
    },
    FeatureDef {
        bit: 24,
        code: "OCRIADJ",
        name: "OverCriticalAdjustable",
        conformance: "[OVER]",
    },
    FeatureDef {
        bit: 25,
        code: "OMAJADJ",
        name: "OverMajorAdjustable",
        conformance: "[OVER & MAJOR]",
    },
    FeatureDef {
        bit: 26,
        code: "OMINADJ",
        name: "OverMinorAdjustable",
        conformance: "[OVER & MINOR]",
    },
    FeatureDef {
        bit: 27,
        code: "UMINADJ",
        name: "UnderMinorAdjustable",
        conformance: "[UNDER & MINOR]",
    },
    FeatureDef {
        bit: 28,
        code: "UMAJADJ",
        name: "UnderMajorAdjustable",
        conformance: "[UNDER & MAJOR]",
    },
    FeatureDef {
        bit: 29,
        code: "UCRIADJ",
        name: "UnderCriticalAdjustable",
        conformance: "[UNDER]",
    },
];

const fn bit(bit: u8, name: &'static str) -> Bit {
    Bit {
        bit,
        width: 1,
        name,
        conformance: "M",
    }
}

static BITS: [Bit; 6] = [
    bit(0, "CriticalOverTemperatureAlarm"),
    bit(1, "MajorOverTemperatureAlarm"),
    bit(2, "MinorOverTemperatureAlarm"),
    bit(3, "MinorUnderTemperatureAlarm"),
    bit(4, "MajorUnderTemperatureAlarm"),
    bit(5, "CriticalUnderTemperatureAlarm"),
];
static BITMAP: DataType = DataType {
    kind: Kind::Bitmap {
        bytes: 4,
        bits: &BITS,
    },
    nullable: false,
    constraint: Constraint::All,
};
// The ordering of the thresholds is checked by the cluster itself.
static THRESHOLD: DataType = t::TEMPERATURE.constrained(Constraint::Desc);
static MAP32: DataType = t::UINT32.constrained(Constraint::Desc);

const F: u16 = quality::FIXED;

static ATTRIBUTES: [AttributeDef; 10] = [
    AttributeDef::ro(alarm::attr::MASK, "Mask", &BITMAP, "M"),
    AttributeDef::ro(alarm::attr::LATCH, "Latch", &BITMAP, "RESET").q(F),
    AttributeDef::ro(alarm::attr::STATE, "State", &BITMAP, "M"),
    AttributeDef::ro(alarm::attr::SUPPORTED, "Supported", &BITMAP, "M").q(F),
    AttributeDef::ro(
        attr::CRITICAL_OVER_TEMPERATURE_THRESHOLD,
        "CriticalOverTemperatureThreshold",
        &THRESHOLD,
        "OVER",
    ),
    AttributeDef::ro(
        attr::MAJOR_OVER_TEMPERATURE_THRESHOLD,
        "MajorOverTemperatureThreshold",
        &THRESHOLD,
        "OVER & MAJOR",
    ),
    AttributeDef::ro(
        attr::MINOR_OVER_TEMPERATURE_THRESHOLD,
        "MinorOverTemperatureThreshold",
        &THRESHOLD,
        "OVER & MINOR",
    ),
    AttributeDef::ro(
        attr::MINOR_UNDER_TEMPERATURE_THRESHOLD,
        "MinorUnderTemperatureThreshold",
        &THRESHOLD,
        "UNDER & MINOR",
    ),
    AttributeDef::ro(
        attr::MAJOR_UNDER_TEMPERATURE_THRESHOLD,
        "MajorUnderTemperatureThreshold",
        &THRESHOLD,
        "UNDER & MAJOR",
    ),
    AttributeDef::ro(
        attr::CRITICAL_UNDER_TEMPERATURE_THRESHOLD,
        "CriticalUnderTemperatureThreshold",
        &THRESHOLD,
        "UNDER",
    ),
];

static RESET_FIELDS: [Field; 1] = [f(0, "Alarms", &MAP32, "M")];
static MODIFY_FIELDS: [Field; 1] = [f(0, "Mask", &MAP32, "M")];
static SET_FIELDS: [Field; 6] = [
    f(
        0,
        "CriticalOverTemperatureThreshold",
        &THRESHOLD,
        "[OCRIADJ].b+",
    ),
    f(
        1,
        "MajorOverTemperatureThreshold",
        &THRESHOLD,
        "[OMAJADJ].b+",
    ),
    f(
        2,
        "MinorOverTemperatureThreshold",
        &THRESHOLD,
        "[OMINADJ].b+",
    ),
    f(
        3,
        "MinorUnderTemperatureThreshold",
        &THRESHOLD,
        "[UMINADJ].b+",
    ),
    f(
        4,
        "MajorUnderTemperatureThreshold",
        &THRESHOLD,
        "[UMAJADJ].b+",
    ),
    f(
        5,
        "CriticalUnderTemperatureThreshold",
        &THRESHOLD,
        "[UCRIADJ].b+",
    ),
];
static COMMANDS: [CommandDef; 3] = [
    CommandDef::request(
        alarm::cmd::RESET,
        "Reset",
        Response::Status,
        &RESET_FIELDS,
        "RESET",
    ),
    CommandDef::request(
        alarm::cmd::MODIFY_ENABLED_ALARMS,
        "ModifyEnabledAlarms",
        Response::Status,
        &MODIFY_FIELDS,
        "O",
    ),
    CommandDef::request(
        cmd::SET_TEMPERATURE_ALARM_THRESHOLDS,
        "SetTemperatureAlarmThresholds",
        Response::Status,
        &SET_FIELDS,
        "OCRIADJ | OMAJADJ | OMINADJ | UMINADJ | UMAJADJ | UCRIADJ",
    ),
];

static NOTIFY_FIELDS: [Field; 4] = [
    f(0, "Active", &BITMAP, "M"),
    f(1, "Inactive", &BITMAP, "M"),
    f(2, "State", &BITMAP, "M"),
    f(3, "Mask", &BITMAP, "M"),
];
static EVENTS: [EventDef; 1] = [event_def(
    alarm::event::NOTIFY,
    "Notify",
    Priority::Info,
    &NOTIFY_FIELDS,
    "M",
)];

/// The cluster definition (App 2.17).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Temperature Alarm",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

/// Temperature Alarm as a cluster derived from Alarm Base.
pub static FLAVOUR: Flavour = Flavour {
    def: &DEF,
    alarms: 0x3F,
    mandatory: 0,
    reset: true,
    modify: true,
};

/// The thresholds, in 0.01 °C, each present when its features are.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Thresholds {
    /// CriticalOverTemperatureThreshold (OVER).
    pub critical_over: Option<i16>,
    /// MajorOverTemperatureThreshold (OVER and MAJOR).
    pub major_over: Option<i16>,
    /// MinorOverTemperatureThreshold (OVER and MINOR).
    pub minor_over: Option<i16>,
    /// MinorUnderTemperatureThreshold (UNDER and MINOR).
    pub minor_under: Option<i16>,
    /// MajorUnderTemperatureThreshold (UNDER and MAJOR).
    pub major_under: Option<i16>,
    /// CriticalUnderTemperatureThreshold (UNDER).
    pub critical_under: Option<i16>,
}

impl Thresholds {
    fn get(&self, i: usize) -> Option<i16> {
        [
            self.critical_over,
            self.major_over,
            self.minor_over,
            self.minor_under,
            self.major_under,
            self.critical_under,
        ][i]
    }

    fn slot(&mut self, i: usize) -> &mut Option<i16> {
        match i {
            0 => &mut self.critical_over,
            1 => &mut self.major_over,
            2 => &mut self.minor_over,
            3 => &mut self.minor_under,
            4 => &mut self.major_under,
            _ => &mut self.critical_under,
        }
    }

    /// The alarms that have a threshold.
    fn alarms(&self) -> u32 {
        (0..6)
            .filter(|i| self.get(*i).is_some())
            .fold(0, |m, i| m | 1 << i)
    }

    /// The features the present thresholds stand for; `None` when they do
    /// not make up a set the features allow.
    fn features(&self) -> Option<u32> {
        let over = self.critical_over.is_some();
        let under = self.critical_under.is_some();
        let major = self.major_over.is_some() || self.major_under.is_some();
        let minor = self.minor_over.is_some() || self.minor_under.is_some();
        let fits = (over || under)
            && self.major_over.is_some() == (over && major)
            && self.major_under.is_some() == (under && major)
            && self.minor_over.is_some() == (over && minor)
            && self.minor_under.is_some() == (under && minor)
            && (!minor || major);
        let m = [
            (over, feature::OVER),
            (under, feature::UNDER),
            (major, feature::MAJOR),
            (minor, feature::MINOR),
        ]
        .into_iter()
        .filter(|(on, _)| *on)
        .fold(0, |m, (_, b)| m | b);
        fits.then_some(m)
    }

    /// The thresholds present rise strictly from critical under to
    /// critical over (App 2.17.6, 2.17.7.1).
    fn ordered(&self) -> bool {
        let v: Vec<i16> = (0..6).rev().filter_map(|i| self.get(i)).collect();
        v.windows(2).all(|w| w[0] < w[1])
    }

    /// The conditions a temperature meets.
    fn conditions(&self, t: i16) -> u32 {
        (0..6)
            .filter(|i| {
                self.get(*i)
                    .is_some_and(|th| if *i < 3 { t > th } else { t < th })
            })
            .fold(0, |m, i| m | 1 << i)
    }
}

/// A Temperature Alarm cluster's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The Alarm Base settings: Supported must be the alarms that have a
    /// threshold.
    pub alarm: alarm::Config,
    /// The thresholds at first start; which are present sets OVER, UNDER,
    /// MAJOR and MINOR.
    pub thresholds: Thresholds,
    /// The adjusting features (among [`feature::ADJUSTABLE`]): the
    /// thresholds SetTemperatureAlarmThresholds may change.
    pub adjustable: u32,
    /// Whether the endpoint's Temperature Measurement cluster drives the
    /// alarms, its MeasuredValue compared with the thresholds.
    pub measured: bool,
}

impl Config {
    /// Alarms for `thresholds`, all enabled and adjustable, with
    /// ModifyEnabledAlarms, compared with the endpoint's measured
    /// temperature.
    pub fn new(thresholds: Thresholds) -> Self {
        let alarms = thresholds.alarms();
        let adjustable = (0..6)
            .filter(|i| thresholds.get(*i).is_some())
            .fold(0, |m, i| m | ADJUST[i]);
        Self {
            alarm: alarm::Config {
                supported: alarms,
                mask: alarms,
                reset: false,
                latch: 0,
                modify_enabled: true,
                adjustable: alarms,
            },
            thresholds,
            adjustable,
            measured: true,
        }
    }
}

/// The thresholds a SetTemperatureAlarmThresholds set, all of them as
/// they are to stand, for the application.
pub type Target = Thresholds;

#[derive(Clone)]
pub(crate) struct TemperatureAlarm {
    base: Alarm,
    config: Config,
    thresholds: Thresholds,
    /// The temperature measured, when the endpoint's measurement drives
    /// the alarms.
    temperature: Option<i16>,
    /// The conditions the thing reported through State.
    reported: u32,
}

impl TemperatureAlarm {
    fn new(config: Config) -> Self {
        Self {
            base: Alarm::new(&FLAVOUR, config.alarm.clone()),
            thresholds: config.thresholds,
            temperature: None,
            reported: 0,
            config,
        }
    }

    /// Passes the joined conditions to Alarm Base.
    fn evaluate(&mut self, now: u64, out: &mut Out) {
        let computed = self
            .temperature
            .map_or(0, |t| self.thresholds.conditions(t));
        let c = (self.reported | computed) & self.config.alarm.supported;
        let _ = self
            .base
            .report(alarm::attr::STATE, &Value::Unsigned(c.into()), now, out);
    }

    fn threshold_index(attribute: u32) -> Option<usize> {
        (attr::CRITICAL_OVER_TEMPERATURE_THRESHOLD..=attr::CRITICAL_UNDER_TEMPERATURE_THRESHOLD)
            .contains(&attribute)
            .then(|| (attribute - attr::CRITICAL_OVER_TEMPERATURE_THRESHOLD) as usize)
    }

    fn temperature(v: &Value) -> Option<i16> {
        int(v)
            .and_then(|n| i16::try_from(n).ok())
            .filter(|n| *n >= -27315)
    }

    /// SetTemperatureAlarmThresholds (App 2.17.7.1).
    fn set_thresholds(&mut self, fields: &Value, now: u64, out: &mut Out) -> Invoked {
        let mut new = self.thresholds;
        let mut any = false;
        for (i, adjust) in ADJUST.iter().enumerate() {
            let Some(v) = crate::fields::get(fields, i as u8) else {
                continue;
            };
            // A field for a threshold the server does not let a client
            // adjust is one the command may not carry.
            if self.config.adjustable & adjust == 0 {
                return status(Status::INVALID_COMMAND);
            }
            let Some(t) = Self::temperature(v) else {
                return status(Status::CONSTRAINT_ERROR);
            };
            *new.slot(i) = Some(t);
            any = true;
        }
        if !any {
            return status(Status::INVALID_COMMAND);
        }
        if !new.ordered() {
            return status(Status::CONSTRAINT_ERROR);
        }
        for i in 0..6 {
            if new.get(i) != self.thresholds.get(i) {
                out.changed
                    .push((ID, attr::CRITICAL_OVER_TEMPERATURE_THRESHOLD + i as u32));
                out.persist = true;
            }
        }
        self.thresholds = new;
        out.effects.push(Effect::TemperatureAlarm(new));
        // All changed: the alarms by the new thresholds.
        self.evaluate(now, out);
        status(Status::SUCCESS)
    }
}

impl Part for TemperatureAlarm {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut i = self.base.instance_config();
        i.feature_map |= self.thresholds.features().unwrap_or(0) | self.config.adjustable;
        i
    }

    /// The thresholds make up a set the features allow, in order; the
    /// adjusting features only for present thresholds; Supported the
    /// alarms with thresholds.
    fn check(&self) -> Result<(), ()> {
        self.base.check()?;
        let th = &self.thresholds;
        let ok = th.features().is_some()
            && th.ordered()
            && th.critical_over.is_none_or(|t| t >= -27315)
            && th.critical_under.is_none_or(|t| t >= -27315)
            && self.config.adjustable & !feature::ADJUSTABLE == 0
            && ADJUST
                .iter()
                .enumerate()
                .all(|(i, a)| self.config.adjustable & a == 0 || th.get(i).is_some())
            && self.config.alarm.supported == th.alarms()
            && self.config.alarm.adjustable & !th.alarms() == 0;
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, now: u64) -> Result<Value, Status> {
        match Self::threshold_index(attribute) {
            Some(i) => self
                .thresholds
                .get(i)
                .map(|t| Value::Signed(t.into()))
                .ok_or(Status::UNSUPPORTED_ATTRIBUTE),
            None => self.base.read(attribute, now),
        }
    }

    fn invoke(&mut self, command: u32, fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        if command == cmd::SET_TEMPERATURE_ALARM_THRESHOLDS {
            if self.config.adjustable == 0 {
                return status(Status::UNSUPPORTED_COMMAND);
            }
            return self.set_thresholds(fields, call.now, out);
        }
        self.base.invoke(command, fields, call, out)
    }

    /// State: the conditions the thing detects itself, joined to those of
    /// the measured temperature. Mask as for any alarm cluster. A
    /// threshold the thing applied, keeping the order of the others.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        if let Some(i) = Self::threshold_index(attribute) {
            if self.thresholds.get(i).is_none() {
                return Err(Status::UNSUPPORTED_ATTRIBUTE);
            }
            let t = Self::temperature(value).ok_or(Status::CONSTRAINT_ERROR)?;
            let mut new = self.thresholds;
            *new.slot(i) = Some(t);
            if !new.ordered() {
                return Err(Status::CONSTRAINT_ERROR);
            }
            if new != self.thresholds {
                self.thresholds = new;
                out.changed.push((ID, attribute));
                out.persist = true;
                self.evaluate(now, out);
            }
            return Ok(());
        }
        if attribute == alarm::attr::STATE {
            let bits = super::uint(value)
                .and_then(|n| u32::try_from(n).ok())
                .ok_or(Status::INVALID_DATA_TYPE)?;
            if bits & !self.config.alarm.supported != 0 {
                return Err(Status::CONSTRAINT_ERROR);
            }
            if bits != self.reported {
                self.reported = bits;
                out.persist = true;
            }
            self.evaluate(now, out);
            return Ok(());
        }
        self.base.report(attribute, value, now, out)
    }

    fn watches(&self) -> Option<(u32, u32)> {
        self.config
            .measured
            .then_some((MEASUREMENT, MEASURED_VALUE))
    }

    /// The measured temperature, null while unknown.
    fn watched(&mut self, value: &Value, out: &mut Out) {
        let t = nullable_int(value)
            .flatten()
            .and_then(|n| i16::try_from(n).ok());
        if t != self.temperature {
            self.temperature = t;
            // Evaluated without a clock: the alarm cluster needs none.
            self.evaluate(0, out);
        }
    }

    fn save(&self) -> Option<Value> {
        let mut v = vec![ctx(0, self.base.save().unwrap_or(Value::Null))];
        v.extend((0..6).filter_map(|i| {
            self.thresholds
                .get(i)
                .map(|t| ctx(1 + i as u8, Value::Signed(t.into())))
        }));
        v.push(ctx(7, Value::Unsigned(self.reported.into())));
        Some(Value::Structure(v))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let mut th = self.thresholds;
        for i in 0..6 {
            if th.get(i).is_some()
                && let Some(t) = crate::fields::get(saved, 1 + i as u8).and_then(Self::temperature)
            {
                *th.slot(i) = Some(t);
            }
        }
        if th.ordered() {
            self.thresholds = th;
        }
        self.reported = crate::fields::uint(saved, 7)
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or(0)
            & self.config.alarm.supported;
        if let Some(b) = crate::fields::get(saved, 0) {
            self.base.restore(b)?;
        }
        Ok(())
    }

    fn keeps(&self, command: u32) -> bool {
        self.base.keeps(command)
    }
}

impl super::Device {
    /// With a Temperature Alarm cluster (App 2.17, provisional). With
    /// [`Config::measured`], the endpoint's Temperature Measurement
    /// cluster must be on the device.
    pub fn with_temperature_alarm(self, config: Config) -> Self {
        self.with_part(TemperatureAlarm::new(config))
    }
}
