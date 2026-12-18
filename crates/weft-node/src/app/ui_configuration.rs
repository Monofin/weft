//! The Thermostat User Interface Configuration cluster (App 4.5): how a
//! thermostat with a keypad and screen shows itself. The node keeps the
//! settings and tells the application of each change ([`super::Effect::Written`]).

use std::collections::BTreeSet;

use weft_im::Status;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, InstanceConfig, Privilege, quality,
};
use weft_im::model::types::{DataType, EnumValue};
use weft_tlv::Value;

use super::{Out, Part, ctx};
use crate::clusters::{enum8, ev};

/// Cluster ID.
pub const ID: u32 = 0x0204;
/// ClusterRevision (App 4.5.1).
pub const REVISION: u16 = 2;

/// Attribute IDs (App 4.5.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const TEMPERATURE_DISPLAY_MODE: u32 = 0x0000;
    pub const KEYPAD_LOCKOUT: u32 = 0x0001;
    pub const SCHEDULE_PROGRAMMING_VISIBILITY: u32 = 0x0002;
}

static DISPLAY_VALUES: [EnumValue; 2] = [ev(0, "Celsius", "M"), ev(1, "Fahrenheit", "M")];
static DISPLAY: DataType = enum8(&DISPLAY_VALUES);
static LOCKOUT_VALUES: [EnumValue; 6] = [
    ev(0, "NoLockout", "M"),
    ev(1, "Lockout1", "M"),
    ev(2, "Lockout2", "M"),
    ev(3, "Lockout3", "M"),
    ev(4, "Lockout4", "M"),
    ev(5, "Lockout5", "M"),
];
static LOCKOUT: DataType = enum8(&LOCKOUT_VALUES);
static VISIBILITY_VALUES: [EnumValue; 2] = [
    ev(0, "ScheduleProgrammingPermitted", "M"),
    ev(1, "ScheduleProgrammingDenied", "M"),
];
static VISIBILITY: DataType = enum8(&VISIBILITY_VALUES);

const fn rw_vm(
    id: u32,
    name: &'static str,
    ty: &'static DataType,
    c: &'static str,
) -> AttributeDef {
    AttributeDef::rw(id, name, ty, c).access(Some(Privilege::View), Some(Privilege::Manage))
}

const fn attributes(lockout: &'static str) -> [AttributeDef; 3] {
    [
        AttributeDef::rw(
            attr::TEMPERATURE_DISPLAY_MODE,
            "TemperatureDisplayMode",
            &DISPLAY,
            "M",
        )
        .q(quality::NON_VOLATILE),
        rw_vm(attr::KEYPAD_LOCKOUT, "KeypadLockout", &LOCKOUT, lockout).q(quality::NON_VOLATILE),
        rw_vm(
            attr::SCHEDULE_PROGRAMMING_VISIBILITY,
            "ScheduleProgrammingVisibility",
            &VISIBILITY,
            "O",
        )
        .q(quality::NON_VOLATILE),
    ]
}

static ATTRIBUTES: [AttributeDef; 3] = attributes("M");
/// KeypadLockout made optional, as the Temperature Sensor and Room Air
/// Conditioner device types allow (DEV 7.4.5, 13.3.9).
static ATTRIBUTES_OPTIONAL_LOCKOUT: [AttributeDef; 3] = attributes("O");

/// The cluster definition (App 4.5).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Thermostat User Interface Configuration",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &[],
    attributes: &ATTRIBUTES,
    commands: &[],
    events: &[],
};

/// The cluster without KeypadLockout, which only a device type that makes
/// the attribute optional allows (Temperature Sensor, DEV 7.4.5; Room Air
/// Conditioner, DEV 13.3.9); the device type check refuses it on any
/// other endpoint.
pub static DEF_OPTIONAL_LOCKOUT: ClusterDef = ClusterDef {
    attributes: &ATTRIBUTES_OPTIONAL_LOCKOUT,
    ..DEF
};

/// The configuration: the starting values, and whether the thermostat
/// has KeypadLockout and ScheduleProgrammingVisibility.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// TemperatureDisplayMode.
    pub display_mode: u8,
    /// KeypadLockout.
    pub keypad_lockout: u8,
    /// Without KeypadLockout, which only a Temperature Sensor or a Room Air
    /// Conditioner may leave out (DEV 7.4.5, 13.3.9).
    pub without_keypad_lockout: bool,
    /// ScheduleProgrammingVisibility, when present.
    pub schedule_visibility: Option<u8>,
}

/// The cluster on an endpoint.
#[derive(Clone)]
pub(crate) struct UiConfiguration {
    values: [u8; 3],
    lockout: bool,
    visibility: bool,
}

impl UiConfiguration {
    pub(crate) fn new(c: Config) -> Self {
        Self {
            values: [
                c.display_mode,
                c.keypad_lockout,
                c.schedule_visibility.unwrap_or(0),
            ],
            lockout: !c.without_keypad_lockout,
            visibility: c.schedule_visibility.is_some(),
        }
    }

    fn has(&self, a: u32) -> bool {
        match a {
            attr::TEMPERATURE_DISPLAY_MODE => true,
            attr::KEYPAD_LOCKOUT => self.lockout,
            attr::SCHEDULE_PROGRAMMING_VISIBILITY => self.visibility,
            _ => false,
        }
    }
}

const MAX: [u8; 3] = [1, 5, 1];

impl Part for UiConfiguration {
    fn def(&self) -> &'static ClusterDef {
        if self.lockout {
            &DEF
        } else {
            &DEF_OPTIONAL_LOCKOUT
        }
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut attributes = BTreeSet::new();
        if self.visibility {
            attributes.insert(attr::SCHEDULE_PROGRAMMING_VISIBILITY);
        }
        InstanceConfig {
            attributes,
            ..Default::default()
        }
    }

    fn check(&self) -> Result<(), ()> {
        let ok = self.values.iter().zip(MAX).all(|(v, m)| *v <= m);
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        if !self.has(attribute) {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        Ok(Value::Unsigned(self.values[attribute as usize].into()))
    }

    fn write(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        if !self.has(attribute) {
            return Err(Status::UNSUPPORTED_WRITE);
        }
        let v = super::uint(value)
            .and_then(|n| u8::try_from(n).ok())
            .filter(|&n| n <= MAX[attribute as usize])
            .ok_or(Status::CONSTRAINT_ERROR)?;
        if self.values[attribute as usize] != v {
            self.values[attribute as usize] = v;
            out.changed.push((ID, attribute));
        }
        Ok(())
    }

    /// A setting changed at the thermostat itself.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        let r = self.write(attribute, value, 0, out);
        if r.is_ok() {
            out.persist = true;
        }
        r
    }

    fn save(&self) -> Option<Value> {
        Some(Value::Structure(
            self.values
                .iter()
                .enumerate()
                .map(|(i, v)| ctx(i as u8, Value::Unsigned((*v).into())))
                .collect(),
        ))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        for (i, m) in MAX.iter().enumerate() {
            if let Some(v) = crate::fields::uint(saved, i as u8)
                .and_then(|n| u8::try_from(n).ok())
                .filter(|v| v <= m)
            {
                self.values[i] = v;
            }
        }
        Ok(())
    }
}

impl super::Device {
    /// With a Thermostat User Interface Configuration cluster (App 4.5).
    pub fn with_ui_configuration(self, config: Config) -> Self {
        self.with_part(UiConfiguration::new(config))
    }
}
