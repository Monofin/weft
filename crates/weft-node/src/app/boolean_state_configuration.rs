//! The Boolean State Configuration cluster (App 1.8): the alarms a boolean
//! sensor raises when it is triggered (a light, a sound), their
//! suppression, the sensor's sensitivity and its faults.
//!
//! The cluster is tied to the sensor on its endpoint ([`Trigger`]): the
//! Boolean State cluster of a contact, leak, freeze or rain sensor, or the
//! Occupancy Sensing cluster of an occupancy sensor (DEV 7.1.4.3, 7.3.4.2,
//! 7.11.4.3, 7.12.4.3, 7.13.4.3). While the sensor is triggered every
//! enabled alarm mode is active; when it stops, every mode goes inactive
//! and unsuppressed. Each change of the enabled, active and suppressed
//! modes goes to the application as an
//! [`Effect::Alarms`](super::Effect::Alarms), so that the thing sounds or
//! shows what is active and not suppressed. A new sensitivity level comes
//! as an [`Effect::Written`](super::Effect::Written).
//!
//! The application reports CurrentSensitivityLevel when it is changed at
//! the thing, and SensorFault. On a device that follows its thing's
//! reports, SuppressAlarm and EnableDisableAlarm go to the thing, which
//! reports AlarmsActive, AlarmsSuppressed and AlarmsEnabled itself.

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, EventDef, FeatureDef, InstanceConfig,
    Response, quality,
};
use weft_im::model::types::{Bit, Constraint, DataType, Field, Kind, t};
use weft_tlv::Value;

use super::{Call, Effect, Out, Part, ctx, status};
use crate::clusters::basic_information::event_def;
use crate::clusters::f;

/// Cluster ID.
pub const ID: u32 = 0x0080;
/// ClusterRevision (App 1.8.1).
pub const REVISION: u16 = 2;

/// Feature bits (App 1.8.4).
pub mod feature {
    /// Visual alarms.
    pub const VIS: u32 = 1 << 0;
    /// Audible alarms.
    pub const AUD: u32 = 1 << 1;
    /// AlarmSuppress.
    pub const SPRS: u32 = 1 << 2;
    /// SensitivityLevel.
    pub const SENSLVL: u32 = 1 << 3;
    /// FaultEvents.
    pub const FAULTEV: u32 = 1 << 4;
}

/// AlarmModeBitmap bits (App 1.8.5.1).
pub mod mode {
    /// Visual.
    pub const VISUAL: u8 = 1 << 0;
    /// Audible.
    pub const AUDIBLE: u8 = 1 << 1;
    /// Every mode the cluster knows.
    pub const ALL: u8 = VISUAL | AUDIBLE;
}

/// SensorFaultBitmap bits (App 1.8.5.2).
pub mod fault {
    /// GeneralFault.
    pub const GENERAL: u16 = 1 << 0;
}

/// Attribute IDs (App 1.8.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const CURRENT_SENSITIVITY_LEVEL: u32 = 0x0000;
    pub const SUPPORTED_SENSITIVITY_LEVELS: u32 = 0x0001;
    pub const DEFAULT_SENSITIVITY_LEVEL: u32 = 0x0002;
    pub const ALARMS_ACTIVE: u32 = 0x0003;
    pub const ALARMS_SUPPRESSED: u32 = 0x0004;
    pub const ALARMS_ENABLED: u32 = 0x0005;
    pub const ALARMS_SUPPORTED: u32 = 0x0006;
    pub const SENSOR_FAULT: u32 = 0x0007;
}

/// Command IDs (App 1.8.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const SUPPRESS_ALARM: u32 = 0x00;
    pub const ENABLE_DISABLE_ALARM: u32 = 0x01;
}

/// Event IDs (App 1.8.8).
pub mod event {
    #![allow(missing_docs)]
    pub const ALARMS_STATE_CHANGED: u32 = 0x00;
    pub const SENSOR_FAULT: u32 = 0x01;
}

static FEATURES: [FeatureDef; 5] = [
    FeatureDef {
        bit: 0,
        code: "VIS",
        name: "Visual",
        conformance: "O",
    },
    FeatureDef {
        bit: 1,
        code: "AUD",
        name: "Audible",
        conformance: "O",
    },
    FeatureDef {
        bit: 2,
        code: "SPRS",
        name: "AlarmSuppress",
        conformance: "[VIS | AUD]",
    },
    FeatureDef {
        bit: 3,
        code: "SENSLVL",
        name: "SensitivityLevel",
        conformance: "O",
    },
    FeatureDef {
        bit: 4,
        code: "FAULTEV",
        name: "FaultEvents",
        conformance: "[Rev >= v2]",
    },
];

static MODE_BITS: [Bit; 2] = [
    Bit {
        bit: 0,
        width: 1,
        name: "Visual",
        conformance: "VIS",
    },
    Bit {
        bit: 1,
        width: 1,
        name: "Audible",
        conformance: "AUD",
    },
];
static MODES: DataType = DataType {
    kind: Kind::Bitmap {
        bytes: 1,
        bits: &MODE_BITS,
    },
    nullable: false,
    constraint: Constraint::All,
};
static FAULT_BITS: [Bit; 1] = [Bit {
    bit: 0,
    width: 1,
    name: "GeneralFault",
    conformance: "M",
}];
static FAULTS: DataType = DataType {
    kind: Kind::Bitmap {
        bytes: 2,
        bits: &FAULT_BITS,
    },
    nullable: false,
    constraint: Constraint::All,
};
static LEVEL: DataType = t::UINT8.constrained(Constraint::Desc);
static LEVELS: DataType = t::UINT8.constrained(Constraint::Range(2, 10));

const N: u16 = quality::NON_VOLATILE;
const F: u16 = quality::FIXED;

static ATTRIBUTES: [AttributeDef; 8] = [
    AttributeDef::rw(
        attr::CURRENT_SENSITIVITY_LEVEL,
        "CurrentSensitivityLevel",
        &LEVEL,
        "SENSLVL",
    )
    .q(N),
    AttributeDef::ro(
        attr::SUPPORTED_SENSITIVITY_LEVELS,
        "SupportedSensitivityLevels",
        &LEVELS,
        "SENSLVL",
    )
    .q(F),
    AttributeDef::ro(
        attr::DEFAULT_SENSITIVITY_LEVEL,
        "DefaultSensitivityLevel",
        &LEVEL,
        "[SENSLVL]",
    )
    .q(F),
    AttributeDef::ro(attr::ALARMS_ACTIVE, "AlarmsActive", &MODES, "VIS | AUD"),
    AttributeDef::ro(attr::ALARMS_SUPPRESSED, "AlarmsSuppressed", &MODES, "SPRS"),
    AttributeDef::ro(attr::ALARMS_ENABLED, "AlarmsEnabled", &MODES, "[VIS | AUD]").q(N),
    AttributeDef::ro(
        attr::ALARMS_SUPPORTED,
        "AlarmsSupported",
        &MODES,
        "VIS | AUD",
    )
    .q(F),
    AttributeDef::ro(attr::SENSOR_FAULT, "SensorFault", &FAULTS, "O"),
];

static SUPPRESS_FIELDS: [Field; 1] = [f(0, "AlarmsToSuppress", &MODES, "M")];
static ENABLE_FIELDS: [Field; 1] = [f(0, "AlarmsToEnableDisable", &MODES, "M")];
static COMMANDS: [CommandDef; 2] = [
    CommandDef::request(
        cmd::SUPPRESS_ALARM,
        "SuppressAlarm",
        Response::Status,
        &SUPPRESS_FIELDS,
        "SPRS",
    ),
    CommandDef::request(
        cmd::ENABLE_DISABLE_ALARM,
        "EnableDisableAlarm",
        Response::Status,
        &ENABLE_FIELDS,
        "VIS | AUD",
    ),
];

static STATE_FIELDS: [Field; 2] = [
    f(0, "AlarmsActive", &MODES, "M"),
    f(1, "AlarmsSuppressed", &MODES, "SPRS"),
];
static FAULT_FIELDS: [Field; 1] = [f(0, "SensorFault", &FAULTS, "M")];
static EVENTS: [EventDef; 2] = [
    event_def(
        event::ALARMS_STATE_CHANGED,
        "AlarmsStateChanged",
        Priority::Info,
        &STATE_FIELDS,
        "VIS | AUD",
    ),
    event_def(
        event::SENSOR_FAULT,
        "SensorFault",
        Priority::Info,
        &FAULT_FIELDS,
        "FAULTEV, O",
    ),
];

/// The cluster definition (App 1.8).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Boolean State Configuration",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

/// What triggers the sensor, and with it the alarms: a cluster on the
/// same endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trigger {
    /// The Boolean State cluster, while StateValue is this value (true
    /// for a leak, freeze or rain detected; false for a contact opened).
    StateValue(bool),
    /// The Occupancy Sensing cluster, while it senses occupancy.
    Occupied,
    /// No cluster: the alarms are never active, unless the device
    /// follows its thing's reports and the thing says they are.
    Nothing,
}

/// SensitivityLevel (App 1.8.4, 1.8.6.1 to 1.8.6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sensitivity {
    /// SupportedSensitivityLevels: 2 to 10, 0 being the least sensitive.
    pub levels: u8,
    /// The manufacturer's default level, below `levels`; the current
    /// level at first start.
    pub default: u8,
    /// Whether DefaultSensitivityLevel is served.
    pub serve_default: bool,
}

/// A Boolean State Configuration cluster's configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// What triggers the alarms.
    pub trigger: Trigger,
    /// AlarmsSupported: the alarm modes ([`mode`]) the thing has; VIS and
    /// AUD follow. None for a cluster without alarms.
    pub alarms: u8,
    /// AlarmSuppress (needs an alarm mode).
    pub suppress: bool,
    /// AlarmsEnabled served, with its value at first start; None for not
    /// served, every supported mode being enabled at first start.
    pub enabled: Option<u8>,
    /// SensitivityLevel, if the thing has levels.
    pub sensitivity: Option<Sensitivity>,
    /// Whether SensorFault is served.
    pub sensor_fault: bool,
    /// FaultEvents: a SensorFault event on each change of SensorFault
    /// (needs `sensor_fault`).
    pub fault_events: bool,
    /// The SensorFault event without FaultEvents, where the event is
    /// optional (App 1.8.8); needs `sensor_fault`. With `fault_events`
    /// the event is there anyway.
    pub fault_event: bool,
}

impl Default for Config {
    /// Triggered while StateValue is true, with nothing else.
    fn default() -> Self {
        Self {
            trigger: Trigger::StateValue(true),
            alarms: 0,
            suppress: false,
            enabled: None,
            sensitivity: None,
            sensor_fault: false,
            fault_events: false,
            fault_event: false,
        }
    }
}

impl Config {
    /// Alarms in `modes`, enabled and suppressible, with AlarmsEnabled
    /// served; triggered by `trigger`.
    pub fn alarms(trigger: Trigger, modes: u8) -> Self {
        Self {
            trigger,
            alarms: modes,
            suppress: true,
            enabled: Some(modes),
            ..Self::default()
        }
    }

    /// Sensitivity levels only, with DefaultSensitivityLevel served.
    pub fn sensitivity(trigger: Trigger, levels: u8, default: u8) -> Self {
        Self {
            trigger,
            sensitivity: Some(Sensitivity {
                levels,
                default,
                serve_default: true,
            }),
            ..Self::default()
        }
    }
}

/// The alarm modes as they stand, for the thing to show or sound those
/// active and not suppressed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Alarms {
    /// AlarmsEnabled.
    pub enabled: u8,
    /// AlarmsActive.
    pub active: u8,
    /// AlarmsSuppressed.
    pub suppressed: u8,
}

#[derive(Clone)]
pub(crate) struct BooleanStateConfiguration {
    config: Config,
    alarms: Alarms,
    level: u8,
    fault: u16,
    /// Whether the sensor is triggered, once known.
    triggered: Option<bool>,
    /// Whether the thing has been handed the modes as they stand, at start
    /// and after a restore.
    told: bool,
    follows: bool,
}

impl BooleanStateConfiguration {
    pub(crate) fn new(config: Config) -> Self {
        Self {
            alarms: Alarms {
                enabled: config.enabled.unwrap_or(config.alarms) & config.alarms,
                ..Alarms::default()
            },
            level: config.sensitivity.map_or(0, |s| s.default),
            fault: 0,
            triggered: None,
            told: false,
            follows: false,
            config,
        }
    }

    fn triggered(&self) -> bool {
        self.triggered == Some(true)
    }

    /// What the modes become with `enabled`: an enabled mode is active
    /// while the sensor is triggered; a mode not active is not suppressed.
    fn settle(&self, enabled: u8, suppressed: u8) -> Alarms {
        let active = if self.triggered() { enabled } else { 0 };
        Alarms {
            enabled,
            active,
            suppressed: suppressed & active,
        }
    }

    /// Takes `next` as the modes' state: the attributes, an
    /// AlarmsStateChanged event when the active or suppressed modes
    /// changed, and, if `tell`, the effect for the thing (not when the
    /// thing itself reported the change).
    fn apply(&mut self, next: Alarms, tell: bool, out: &mut Out) {
        let was = self.alarms;
        if next == was {
            return;
        }
        self.alarms = next;
        if next.enabled != was.enabled {
            out.persist = true;
            if self.config.enabled.is_some() {
                out.changed.push((ID, attr::ALARMS_ENABLED));
            }
        }
        if next.active != was.active {
            out.changed.push((ID, attr::ALARMS_ACTIVE));
        }
        if next.suppressed != was.suppressed && self.config.suppress {
            out.changed.push((ID, attr::ALARMS_SUPPRESSED));
        }
        // App 1.8.8.1: one event for the changes made together.
        if (next.active, next.suppressed) != (was.active, was.suppressed) {
            let mut fields = vec![ctx(0, Value::Unsigned(next.active.into()))];
            if self.config.suppress {
                fields.push(ctx(1, Value::Unsigned(next.suppressed.into())));
            }
            out.events.push((
                ID,
                event::ALARMS_STATE_CHANGED,
                Priority::Info,
                Value::Structure(fields),
            ));
        }
        if tell {
            self.told = true;
            out.effects.push(Effect::Alarms(next));
        }
    }

    /// Whether the SensorFault event is generated.
    fn fault_event(&self) -> bool {
        self.config.fault_events || self.config.fault_event
    }

    /// A command's outcome: taken at once, or for a device that follows
    /// its thing's reports handed to the thing, which reports back.
    fn command(&mut self, next: Alarms, out: &mut Out) {
        if next == self.alarms {
            return;
        }
        if self.follows {
            out.effects.push(Effect::Alarms(next));
        } else {
            self.apply(next, true, out);
        }
    }

    fn modes(&self, v: &Value) -> Result<u8, Status> {
        super::uint(v)
            .and_then(|n| u8::try_from(n).ok())
            .filter(|m| m & !self.config.alarms == 0)
            .ok_or(Status::CONSTRAINT_ERROR)
    }

    fn has_alarms(&self) -> bool {
        self.config.alarms != 0
    }
}

impl Part for BooleanStateConfiguration {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let c = &self.config;
        let mut i = InstanceConfig::default();
        if c.alarms & mode::VISUAL != 0 {
            i.feature_map |= feature::VIS;
        }
        if c.alarms & mode::AUDIBLE != 0 {
            i.feature_map |= feature::AUD;
        }
        if c.suppress {
            i.feature_map |= feature::SPRS;
        }
        if c.fault_events {
            i.feature_map |= feature::FAULTEV;
        }
        if let Some(s) = c.sensitivity {
            i.feature_map |= feature::SENSLVL;
            if s.serve_default {
                i.attributes.insert(attr::DEFAULT_SENSITIVITY_LEVEL);
            }
        }
        if c.enabled.is_some() {
            i.attributes.insert(attr::ALARMS_ENABLED);
        }
        if c.sensor_fault {
            i.attributes.insert(attr::SENSOR_FAULT);
        }
        if c.fault_event {
            i.events.insert(event::SENSOR_FAULT);
        }
        i
    }

    /// Known modes only; suppression and AlarmsEnabled only with alarms,
    /// the enabled among the supported; 2 to 10 levels, the default among
    /// them; the SensorFault event only with the attribute.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let ok = c.alarms & !mode::ALL == 0
            && (!c.suppress || c.alarms != 0)
            && c.enabled
                .is_none_or(|e| c.alarms != 0 && e & !c.alarms == 0)
            && c.sensitivity
                .is_none_or(|s| (2..=10).contains(&s.levels) && s.default < s.levels)
            && (!(c.fault_events || c.fault_event) || c.sensor_fault);
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        let c = &self.config;
        let u = |n: u8| Ok(Value::Unsigned(n.into()));
        match (attribute, c.sensitivity) {
            (attr::CURRENT_SENSITIVITY_LEVEL, Some(_)) => u(self.level),
            (attr::SUPPORTED_SENSITIVITY_LEVELS, Some(s)) => u(s.levels),
            (attr::DEFAULT_SENSITIVITY_LEVEL, Some(s)) if s.serve_default => u(s.default),
            (attr::ALARMS_ACTIVE, _) if self.has_alarms() => u(self.alarms.active),
            (attr::ALARMS_SUPPRESSED, _) if c.suppress => u(self.alarms.suppressed),
            (attr::ALARMS_ENABLED, _) if c.enabled.is_some() => u(self.alarms.enabled),
            (attr::ALARMS_SUPPORTED, _) if self.has_alarms() => u(c.alarms),
            (attr::SENSOR_FAULT, _) if c.sensor_fault => Ok(Value::Unsigned(self.fault.into())),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    /// CurrentSensitivityLevel: a supported level, else CONSTRAINT_ERROR
    /// (App 1.8.6.1).
    fn write(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match (attribute, self.config.sensitivity) {
            (attr::CURRENT_SENSITIVITY_LEVEL, Some(s)) => {
                let l = super::uint(value)
                    .and_then(|n| u8::try_from(n).ok())
                    .filter(|l| *l < s.levels)
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                if l != self.level {
                    self.level = l;
                    out.changed.push((ID, attribute));
                    out.persist = true;
                }
                Ok(())
            }
            (attr::CURRENT_SENSITIVITY_LEVEL, None) => Err(Status::UNSUPPORTED_ATTRIBUTE),
            _ => Err(Status::UNSUPPORTED_WRITE),
        }
    }

    fn invoke(&mut self, command: u32, fields: &Value, _call: &Call, out: &mut Out) -> Invoked {
        let c = self.config;
        let present = match command {
            cmd::SUPPRESS_ALARM => c.suppress,
            cmd::ENABLE_DISABLE_ALARM => self.has_alarms(),
            _ => false,
        };
        if !present {
            return status(Status::UNSUPPORTED_COMMAND);
        }
        let Some(v) = crate::fields::get(fields, 0) else {
            return status(Status::INVALID_COMMAND);
        };
        // Modes the thing lacks (App 1.8.7.1.2, 1.8.7.2.2).
        let modes = match self.modes(v) {
            Ok(m) => m,
            Err(s) => return status(s),
        };
        let a = self.alarms;
        let next = if command == cmd::SUPPRESS_ALARM {
            // App 1.8.7.1.2: every mode asked for must be active; those
            // already suppressed stay so.
            if modes & !a.active != 0 {
                return status(Status::INVALID_IN_STATE);
            }
            Alarms {
                suppressed: a.suppressed | modes,
                ..a
            }
        } else {
            // App 1.8.7.2.2: the enabled modes become those given; a mode
            // enabled while triggered goes active, a mode disabled goes
            // inactive and unsuppressed.
            let kept = a.active & modes;
            let added = if self.triggered() {
                modes & !a.enabled
            } else {
                0
            };
            Alarms {
                enabled: modes,
                active: kept | added,
                suppressed: a.suppressed & kept,
            }
        };
        self.command(next, out);
        status(Status::SUCCESS)
    }

    /// CurrentSensitivityLevel set at the thing and SensorFault; on a
    /// device that follows its thing's reports, the alarm modes too.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        let c = self.config;
        match attribute {
            attr::CURRENT_SENSITIVITY_LEVEL => self.write(attribute, value, now, out),
            attr::SENSOR_FAULT if c.sensor_fault => {
                let f = super::uint(value)
                    .and_then(|n| u16::try_from(n).ok())
                    .filter(|f| f & !fault::GENERAL == 0)
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                if f != self.fault {
                    self.fault = f;
                    out.changed.push((ID, attribute));
                    // App 1.8.8.2: a fault registered or cleared.
                    if self.fault_event() {
                        out.events.push((
                            ID,
                            event::SENSOR_FAULT,
                            Priority::Info,
                            Value::Structure(vec![ctx(0, Value::Unsigned(f.into()))]),
                        ));
                    }
                }
                Ok(())
            }
            attr::ALARMS_ACTIVE | attr::ALARMS_SUPPRESSED | attr::ALARMS_ENABLED
                if self.follows && self.has_alarms() =>
            {
                let m = self.modes(value)?;
                let mut next = self.alarms;
                match attribute {
                    attr::ALARMS_ACTIVE => {
                        next.active = m;
                        next.suppressed &= m;
                    }
                    attr::ALARMS_SUPPRESSED if c.suppress => {
                        if m & !next.active != 0 {
                            return Err(Status::CONSTRAINT_ERROR);
                        }
                        next.suppressed = m;
                    }
                    attr::ALARMS_ENABLED => next.enabled = m,
                    _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
                }
                self.apply(next, false, out);
                Ok(())
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn follow_reports(&mut self) {
        self.follows = true;
    }

    fn watches(&self) -> Option<(u32, u32)> {
        match self.config.trigger {
            Trigger::StateValue(_) => Some((
                super::boolean_state::ID,
                super::boolean_state::attr::STATE_VALUE,
            )),
            Trigger::Occupied => Some((super::occupancy::ID, super::occupancy::attr::OCCUPANCY)),
            Trigger::Nothing => None,
        }
    }

    /// The sensor's state: alarms go active as it triggers, and inactive
    /// and unsuppressed as it stops (App 1.8.6.4, 1.8.6.5). The first
    /// state seen sets the modes quietly, as at start, but the thing is
    /// still told what to show or sound. On a device that follows its
    /// thing's reports the thing drives the modes, but they still go
    /// inactive and unsuppressed when the sensor stops.
    fn watched(&mut self, value: &Value, out: &mut Out) {
        let now = match (self.config.trigger, value) {
            (Trigger::StateValue(on), Value::Bool(b)) => *b == on,
            (Trigger::Occupied, Value::Unsigned(n)) => n & 1 == 1,
            _ => return,
        };
        let first = self.triggered.is_none();
        if self.triggered != Some(now) {
            self.triggered = Some(now);
            if self.follows {
                if !now {
                    let next = Alarms {
                        active: 0,
                        suppressed: 0,
                        ..self.alarms
                    };
                    self.apply(next, false, out);
                }
            } else {
                let next = self.settle(self.alarms.enabled, self.alarms.suppressed);
                if first {
                    self.alarms = next;
                } else {
                    self.apply(next, true, out);
                }
            }
        }
        if !self.told && !self.follows && self.has_alarms() {
            self.told = true;
            out.effects.push(Effect::Alarms(self.alarms));
        }
    }

    fn save(&self) -> Option<Value> {
        Some(Value::Structure(vec![
            ctx(0, Value::Unsigned(self.alarms.enabled.into())),
            ctx(1, Value::Unsigned(self.level.into())),
        ]))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let get = |i| crate::fields::uint(saved, i).and_then(|n| u8::try_from(n).ok());
        if let Some(e) = get(0).filter(|e| e & !self.config.alarms == 0) {
            self.told = false;
            self.alarms = if self.follows {
                Alarms {
                    enabled: e,
                    ..self.alarms
                }
            } else {
                self.settle(e, self.alarms.suppressed)
            };
        }
        if let Some(s) = self.config.sensitivity
            && let Some(l) = get(1).filter(|l| *l < s.levels)
        {
            self.level = l;
        }
        Ok(())
    }
}

impl super::Device {
    /// With a Boolean State Configuration cluster (App 1.8), tied to the
    /// cluster its [`Trigger`] names, which the device must have.
    pub fn with_boolean_state_configuration(self, config: Config) -> Self {
        self.with_part(BooleanStateConfiguration::new(config))
    }
}
