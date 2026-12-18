//! The Alarm Base cluster (App 1.15) and the alarm clusters derived from
//! it: Dishwasher Alarm (App 8.4) and Refrigerator Alarm (App 8.8).
//!
//! The thing reports the conditions it detects as a bitmap through the
//! State attribute ([`crate::runtime::Node::report_attribute`]), and the
//! node keeps the alarms: an alarm is active while its condition is
//! present and it is enabled in Mask; a latched alarm (Latch, with the
//! RESET feature) stays active after its condition goes until a Reset
//! command clears it. Every change of State raises the Notify event. The
//! thing reports Mask when an alarm is enabled or suppressed at the
//! appliance itself.
//!
//! Reset and ModifyEnabledAlarms change the node's state at once and go
//! to the application as an [`Effect::Alarm`](super::Effect::Alarm); on a
//! device that follows its thing's reports they wait for the thing, and
//! what they changed is undone if the thing fails them.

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

/// ClusterRevision of Alarm Base (App 1.15.1).
pub const BASE_REVISION: u16 = 2;

/// Feature bits (App 1.15.4).
pub mod feature {
    /// Reset (RESET).
    pub const RESET: u32 = 1 << 0;
}

/// Attribute IDs (App 1.15.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const MASK: u32 = 0x0000;
    pub const LATCH: u32 = 0x0001;
    pub const STATE: u32 = 0x0002;
    pub const SUPPORTED: u32 = 0x0003;
}

/// Command IDs (App 1.15.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const RESET: u32 = 0x00;
    pub const MODIFY_ENABLED_ALARMS: u32 = 0x01;
}

/// Event IDs (App 1.15.8).
pub mod event {
    #![allow(missing_docs)]
    pub const NOTIFY: u32 = 0x00;
}

/// The Dishwasher Alarm cluster (App 8.4).
pub mod dishwasher {
    /// Cluster ID.
    pub const ID: u32 = 0x005D;
    /// ClusterRevision (App 8.4.1).
    pub const REVISION: u16 = 1;
    /// AlarmBitmap (App 8.4.4.1). All but DoorError are provisional, and
    /// left out.
    pub mod alarm {
        #![allow(missing_docs)]
        pub const INFLOW_ERROR: u32 = 1 << 0;
        pub const DRAIN_ERROR: u32 = 1 << 1;
        pub const DOOR_ERROR: u32 = 1 << 2;
        pub const TEMP_TOO_LOW: u32 = 1 << 3;
        pub const TEMP_TOO_HIGH: u32 = 1 << 4;
        pub const WATER_LEVEL_ERROR: u32 = 1 << 5;
    }
}

/// The Refrigerator Alarm cluster (App 8.8).
pub mod refrigerator {
    /// Cluster ID.
    pub const ID: u32 = 0x0057;
    /// ClusterRevision (App 8.8.1).
    pub const REVISION: u16 = 1;
    /// AlarmBitmap (App 8.8.5.1).
    pub mod alarm {
        #![allow(missing_docs)]
        pub const DOOR_OPEN: u32 = 1 << 0;
    }
}

const F: u16 = quality::FIXED;

// Command fields are plain map32 here, so that bits the cluster does not
// know reach the cluster's own checks (App 1.15.7.2.1).
static MAP32: DataType = t::UINT32.constrained(Constraint::Desc);

static RESET_FIELDS: [Field; 1] = [f(0, "Alarms", &MAP32, "M")];
static MODIFY_FIELDS: [Field; 1] = [f(0, "Mask", &MAP32, "M")];
static NOTIFY_FIELDS: [Field; 4] = [
    f(0, "Active", &MAP32, "M"),
    f(1, "Inactive", &MAP32, "M"),
    f(2, "State", &MAP32, "M"),
    f(3, "Mask", &MAP32, "M"),
];
static EVENTS: [EventDef; 1] = [event_def(
    event::NOTIFY,
    "Notify",
    Priority::Info,
    &NOTIFY_FIELDS,
    "M",
)];

static DISHWASHER_BITS: [Bit; 1] = [Bit {
    bit: 2,
    width: 1,
    name: "DoorError",
    conformance: "O.a+",
}];
static DISHWASHER_BITMAP: DataType = DataType {
    kind: Kind::Bitmap {
        bytes: 4,
        bits: &DISHWASHER_BITS,
    },
    nullable: false,
    constraint: Constraint::All,
};
static DISHWASHER_ATTRIBUTES: [AttributeDef; 4] = [
    AttributeDef::ro(attr::MASK, "Mask", &DISHWASHER_BITMAP, "M"),
    AttributeDef::ro(attr::LATCH, "Latch", &DISHWASHER_BITMAP, "RESET").q(F),
    AttributeDef::ro(attr::STATE, "State", &DISHWASHER_BITMAP, "M"),
    AttributeDef::ro(attr::SUPPORTED, "Supported", &DISHWASHER_BITMAP, "M").q(F),
];
static RESET_FEATURE: [FeatureDef; 1] = [FeatureDef {
    bit: 0,
    code: "RESET",
    name: "Reset",
    conformance: "O",
}];
static DISHWASHER_COMMANDS: [CommandDef; 2] = [
    CommandDef::request(
        cmd::RESET,
        "Reset",
        Response::Status,
        &RESET_FIELDS,
        "RESET",
    ),
    CommandDef::request(
        cmd::MODIFY_ENABLED_ALARMS,
        "ModifyEnabledAlarms",
        Response::Status,
        &MODIFY_FIELDS,
        "O",
    ),
];

/// The Dishwasher Alarm cluster definition (App 8.4).
pub static DISHWASHER_DEF: ClusterDef = ClusterDef {
    id: dishwasher::ID,
    name: "Dishwasher Alarm",
    revision: dishwasher::REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &RESET_FEATURE,
    attributes: &DISHWASHER_ATTRIBUTES,
    commands: &DISHWASHER_COMMANDS,
    events: &EVENTS,
};

static REFRIGERATOR_BITS: [Bit; 1] = [Bit {
    bit: 0,
    width: 1,
    name: "DoorOpen",
    conformance: "M",
}];
static REFRIGERATOR_BITMAP: DataType = DataType {
    kind: Kind::Bitmap {
        bytes: 4,
        bits: &REFRIGERATOR_BITS,
    },
    nullable: false,
    constraint: Constraint::All,
};
static REFRIGERATOR_ATTRIBUTES: [AttributeDef; 4] = [
    AttributeDef::ro(attr::MASK, "Mask", &REFRIGERATOR_BITMAP, "M"),
    AttributeDef::ro(attr::LATCH, "Latch", &REFRIGERATOR_BITMAP, "RESET").q(F),
    AttributeDef::ro(attr::STATE, "State", &REFRIGERATOR_BITMAP, "M"),
    AttributeDef::ro(attr::SUPPORTED, "Supported", &REFRIGERATOR_BITMAP, "M").q(F),
];

/// The Refrigerator Alarm cluster definition (App 8.8): RESET and
/// ModifyEnabledAlarms are disallowed.
pub static REFRIGERATOR_DEF: ClusterDef = ClusterDef {
    id: refrigerator::ID,
    name: "Refrigerator Alarm",
    revision: refrigerator::REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &[],
    attributes: &REFRIGERATOR_ATTRIBUTES,
    commands: &[],
    events: &EVENTS,
};

/// What a cluster derived from Alarm Base defines.
pub struct Flavour {
    /// Its definition.
    pub def: &'static ClusterDef,
    /// The alarms it defines that are implemented.
    pub alarms: u32,
    /// The alarms it makes mandatory.
    pub mandatory: u32,
    /// Whether RESET (and so Latch and Reset) is allowed.
    pub reset: bool,
    /// Whether ModifyEnabledAlarms is allowed.
    pub modify: bool,
}

/// Dishwasher Alarm.
pub static DISHWASHER: Flavour = Flavour {
    def: &DISHWASHER_DEF,
    alarms: dishwasher::alarm::DOOR_ERROR,
    mandatory: 0,
    reset: true,
    modify: true,
};

/// Refrigerator Alarm.
pub static REFRIGERATOR: Flavour = Flavour {
    def: &REFRIGERATOR_DEF,
    alarms: refrigerator::alarm::DOOR_OPEN,
    mandatory: refrigerator::alarm::DOOR_OPEN,
    reset: false,
    modify: false,
};

/// An alarm cluster's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// Supported: the alarms the appliance has, one at least.
    pub supported: u32,
    /// Mask at first start: the alarms enabled, among those supported.
    pub mask: u32,
    /// The RESET feature: Latch and the Reset command.
    pub reset: bool,
    /// Latch, with RESET: the alarms that stay active until reset.
    pub latch: u32,
    /// The ModifyEnabledAlarms command.
    pub modify_enabled: bool,
    /// The alarms whose enablement a client can change; changing any
    /// other fails (App 1.15.7.2.1).
    pub adjustable: u32,
}

impl Config {
    /// Dishwasher Alarm: DoorError, enabled, with Reset (not latched) and
    /// ModifyEnabledAlarms.
    pub fn dishwasher() -> Self {
        let door = dishwasher::alarm::DOOR_ERROR;
        Self {
            supported: door,
            mask: door,
            reset: true,
            latch: 0,
            modify_enabled: true,
            adjustable: door,
        }
    }

    /// Refrigerator Alarm: DoorOpen, enabled.
    pub fn refrigerator() -> Self {
        let door = refrigerator::alarm::DOOR_OPEN;
        Self {
            supported: door,
            mask: door,
            reset: false,
            latch: 0,
            modify_enabled: false,
            adjustable: 0,
        }
    }
}

/// What the application is to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Reset these alarms (Reset).
    Reset(u32),
    /// Enable these alarms and suppress the others (ModifyEnabledAlarms).
    Enable(u32),
}

pub(crate) struct Alarm {
    flavour: &'static Flavour,
    config: Config,
    mask: u32,
    /// The conditions the thing reports present.
    conditions: u32,
    /// Latched alarms whose condition has gone, active until reset.
    held: u32,
    /// State as last told.
    state: u32,
}

impl Alarm {
    pub(crate) fn new(flavour: &'static Flavour, config: Config) -> Self {
        Self {
            flavour,
            mask: config.mask,
            conditions: 0,
            held: 0,
            state: 0,
            config,
        }
    }

    fn id(&self) -> u32 {
        self.flavour.def.id
    }

    fn latch(&self) -> u32 {
        if self.config.reset {
            self.config.latch
        } else {
            0
        }
    }

    /// State from the conditions, the held alarms and Mask; a change is
    /// marked and raises Notify (App 1.15.8.1).
    fn update(&mut self, out: &mut Out) {
        // A suppressed alarm neither shows nor latches.
        self.held &= self.mask;
        let state = (self.conditions | self.held) & self.mask & self.config.supported;
        if state == self.state {
            return;
        }
        let active = state & !self.state;
        let inactive = self.state & !state;
        self.state = state;
        out.changed.push((self.id(), attr::STATE));
        out.persist = true;
        out.events.push((
            self.id(),
            event::NOTIFY,
            Priority::Info,
            Value::Structure(vec![
                ctx(0, Value::Unsigned(active.into())),
                ctx(1, Value::Unsigned(inactive.into())),
                ctx(2, Value::Unsigned(state.into())),
                ctx(3, Value::Unsigned(self.mask.into())),
            ]),
        ));
    }

    /// The thing's conditions: one that goes while its alarm is latched
    /// and active leaves the alarm held.
    fn set_conditions(&mut self, c: u32, out: &mut Out) {
        let gone = self.conditions & !c;
        self.held |= gone & self.latch() & self.state;
        if c != self.conditions {
            self.conditions = c;
            out.persist = true;
        }
        self.update(out);
    }

    fn set_mask(&mut self, m: u32, out: &mut Out) {
        if m != self.mask {
            self.mask = m;
            out.changed.push((self.id(), attr::MASK));
            out.persist = true;
        }
        self.update(out);
    }

    fn bitmap(v: &Value) -> Option<u32> {
        super::uint(v).and_then(|n| u32::try_from(n).ok())
    }
}

impl Part for Alarm {
    fn def(&self) -> &'static ClusterDef {
        self.flavour.def
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut i = InstanceConfig::default();
        if self.config.reset {
            i.feature_map |= feature::RESET;
            i.attributes.insert(attr::LATCH);
            i.commands.insert(cmd::RESET);
        }
        if self.config.modify_enabled {
            i.commands.insert(cmd::MODIFY_ENABLED_ALARMS);
        }
        i
    }

    /// The alarms among those the cluster defines, its mandatory ones
    /// among them; Mask, Latch and the adjustable ones among the
    /// supported; RESET and ModifyEnabledAlarms only where allowed.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let fl = self.flavour;
        let within = |b: u32| b & !c.supported == 0;
        let ok = c.supported != 0
            && c.supported & !fl.alarms == 0
            && c.supported & fl.mandatory == fl.mandatory
            && within(c.mask)
            && within(c.latch)
            && within(c.adjustable)
            && (c.reset || c.latch == 0)
            && (fl.reset || !c.reset)
            && (fl.modify || !c.modify_enabled);
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        let v = |n: u32| Ok(Value::Unsigned(n.into()));
        match attribute {
            attr::MASK => v(self.mask),
            attr::LATCH if self.config.reset => v(self.config.latch),
            attr::STATE => v(self.state),
            attr::SUPPORTED => v(self.config.supported),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    /// Reset (App 1.15.7.1) and ModifyEnabledAlarms (App 1.15.7.2).
    fn invoke(&mut self, command: u32, fields: &Value, _call: &Call, out: &mut Out) -> Invoked {
        let Some(bits) = crate::fields::get(fields, 0).and_then(Self::bitmap) else {
            return status(Status::INVALID_COMMAND);
        };
        match command {
            cmd::RESET if self.config.reset => {
                // A held alarm resets; one whose condition is still there
                // cannot, as it needs action at the appliance.
                if self.held & bits != 0 {
                    self.held &= !bits;
                    out.persist = true;
                }
                self.update(out);
                out.effects.push(Effect::Alarm {
                    cluster: self.id(),
                    action: Action::Reset(bits),
                });
                if self.state & bits != 0 {
                    status(Status::FAILURE)
                } else {
                    status(Status::SUCCESS)
                }
            }
            cmd::MODIFY_ENABLED_ALARMS if self.config.modify_enabled => {
                if bits & !self.flavour.alarms != 0 || bits & !self.config.supported != 0 {
                    return status(Status::INVALID_COMMAND);
                }
                if (bits ^ self.mask) & !self.config.adjustable != 0 {
                    return status(Status::FAILURE);
                }
                self.set_mask(bits, out);
                out.effects.push(Effect::Alarm {
                    cluster: self.id(),
                    action: Action::Enable(bits),
                });
                status(Status::SUCCESS)
            }
            _ => status(Status::UNSUPPORTED_COMMAND),
        }
    }

    /// State: the conditions the thing detects. Mask: alarms enabled or
    /// suppressed at the appliance (App 8.8.6.1).
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        let bits = Self::bitmap(value).ok_or(Status::INVALID_DATA_TYPE)?;
        if bits & !self.config.supported != 0 {
            return Err(Status::CONSTRAINT_ERROR);
        }
        match attribute {
            attr::STATE => self.set_conditions(bits, out),
            attr::MASK => self.set_mask(bits, out),
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
        Ok(())
    }

    fn save(&self) -> Option<Value> {
        Some(Value::Structure(vec![
            ctx(0, Value::Unsigned(self.mask.into())),
            ctx(1, Value::Unsigned(self.conditions.into())),
            ctx(2, Value::Unsigned(self.held.into())),
            ctx(3, Value::Unsigned(self.state.into())),
        ]))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let get = |i| {
            crate::fields::get(saved, i)
                .and_then(Self::bitmap)
                .map(|b| b & self.config.supported)
        };
        if let Some(m) = get(0) {
            self.mask = m;
        }
        self.conditions = get(1).unwrap_or(0);
        self.held = get(2).unwrap_or(0) & self.latch();
        self.state = get(3).unwrap_or(0);
        // Settled again without telling: the state was told before.
        let mut ignore = Out::default();
        self.update(&mut ignore);
        Ok(())
    }

    fn undo_point(&self, _now: u64) -> Option<Value> {
        self.save()
    }

    /// The thing failed Reset or ModifyEnabledAlarms: Mask and the held
    /// alarms go back to what they were.
    fn command_failed(
        &mut self,
        _command: u32,
        before: &Value,
        _after: &Value,
        _now: u64,
        out: &mut Out,
    ) {
        let get = |i| crate::fields::get(before, i).and_then(Self::bitmap);
        if let Some(m) = get(0) {
            self.set_mask(m & self.config.supported, out);
        }
        if let Some(h) = get(2) {
            self.held = h & self.latch();
        }
        self.update(out);
    }
}

impl super::Device {
    /// With a Dishwasher Alarm cluster (App 8.4).
    pub fn with_dishwasher_alarm(self, config: Config) -> Self {
        self.with_part(Alarm::new(&DISHWASHER, config))
    }

    /// With a Refrigerator Alarm cluster (App 8.8).
    pub fn with_refrigerator_alarm(self, config: Config) -> Self {
        self.with_part(Alarm::new(&REFRIGERATOR, config))
    }
}
