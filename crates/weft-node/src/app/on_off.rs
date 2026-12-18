//! The On/Off cluster (App 1.5).

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, InstanceConfig, Privilege,
    Response, quality,
};
use weft_im::model::types::{Bit, Constraint, DataType, EnumValue, Field, Kind, t};
use weft_tlv::Value;

use super::{Call, Device, Effect, Out, ctx, status};
use crate::clusters::{ev, f};
use crate::fields;

/// Cluster ID.
pub const ID: u32 = 0x0006;
/// ClusterRevision (App 1.5.1).
pub const REVISION: u16 = 6;

/// Feature bits (App 1.5.4).
pub mod feature {
    /// Lighting.
    pub const LT: u32 = 1 << 0;
    /// DeadFrontBehavior.
    pub const DF: u32 = 1 << 1;
    /// OffOnly.
    pub const OFFONLY: u32 = 1 << 2;
}

/// Attribute IDs (App 1.5.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const ON_OFF: u32 = 0x0000;
    pub const GLOBAL_SCENE_CONTROL: u32 = 0x4000;
    pub const ON_TIME: u32 = 0x4001;
    pub const OFF_WAIT_TIME: u32 = 0x4002;
    pub const START_UP_ON_OFF: u32 = 0x4003;
}

/// Command IDs (App 1.5.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const OFF: u32 = 0x00;
    pub const ON: u32 = 0x01;
    pub const TOGGLE: u32 = 0x02;
    pub const OFF_WITH_EFFECT: u32 = 0x40;
    pub const ON_WITH_RECALL_GLOBAL_SCENE: u32 = 0x41;
    pub const ON_WITH_TIMED_OFF: u32 = 0x42;
}

/// EffectIdentifierEnum (App 1.5.5.3).
pub mod effect {
    #![allow(missing_docs)]
    pub const DELAYED_ALL_OFF: u8 = 0x00;
    pub const DYING_LIGHT: u8 = 0x01;
}

static FEATURES: [FeatureDef; 3] = [
    FeatureDef {
        bit: 0,
        code: "LT",
        name: "Lighting",
        conformance: "[!OFFONLY]",
    },
    FeatureDef {
        bit: 1,
        code: "DF",
        name: "DeadFrontBehavior",
        conformance: "[!OFFONLY]",
    },
    FeatureDef {
        bit: 2,
        code: "OFFONLY",
        name: "OffOnly",
        conformance: "[!(LT | DF)]",
    },
];

static START_UP_VALUES: [EnumValue; 3] =
    [ev(0, "Off", "M"), ev(1, "On", "M"), ev(2, "Toggle", "M")];
static START_UP: DataType = DataType {
    kind: Kind::Enum {
        bytes: 1,
        values: &START_UP_VALUES,
    },
    nullable: true,
    constraint: Constraint::Desc,
};
static EFFECT_VALUES: [EnumValue; 2] = [ev(0, "DelayedAllOff", "M"), ev(1, "DyingLight", "M")];
static EFFECT: DataType = DataType {
    kind: Kind::Enum {
        bytes: 1,
        values: &EFFECT_VALUES,
    },
    nullable: false,
    constraint: Constraint::Desc,
};
// The variant's enumeration depends on the effect (App 1.5.7.4.2): the
// union of both, checked against the effect on receipt.
static VARIANT_VALUES: [EnumValue; 3] = [
    ev(0, "DelayedOffFastFade/DyingLightFadeOff", "M"),
    ev(1, "NoFade", "M"),
    ev(2, "DelayedOffSlowFade", "M"),
];
static VARIANT: DataType = DataType {
    kind: Kind::Enum {
        bytes: 1,
        values: &VARIANT_VALUES,
    },
    nullable: false,
    constraint: Constraint::Desc,
};
static CONTROL_BITS: [Bit; 1] = [Bit {
    bit: 0,
    width: 1,
    name: "AcceptOnlyWhenOn",
    conformance: "M",
}];
static CONTROL: DataType = DataType {
    kind: Kind::Bitmap {
        bytes: 1,
        bits: &CONTROL_BITS,
    },
    nullable: false,
    constraint: Constraint::Range(0, 1),
};
static TIME: DataType = DataType {
    kind: Kind::UInt(2),
    nullable: false,
    constraint: Constraint::Max(0xFFFE),
};

const N: u16 = quality::NON_VOLATILE;

static ATTRIBUTES: [AttributeDef; 5] = [
    AttributeDef::ro(attr::ON_OFF, "OnOff", &t::BOOL, "M").q(N | quality::SCENE),
    AttributeDef::ro(
        attr::GLOBAL_SCENE_CONTROL,
        "GlobalSceneControl",
        &t::BOOL,
        "LT",
    ),
    AttributeDef::rw(attr::ON_TIME, "OnTime", &t::UINT16, "LT"),
    AttributeDef::rw(attr::OFF_WAIT_TIME, "OffWaitTime", &t::UINT16, "LT"),
    AttributeDef::rw(attr::START_UP_ON_OFF, "StartUpOnOff", &START_UP, "LT")
        .q(N)
        .access(Some(Privilege::View), Some(Privilege::Manage)),
];

static EFFECT_FIELDS: [Field; 2] = [
    f(0, "EffectIdentifier", &EFFECT, "M"),
    f(1, "EffectVariant", &VARIANT, "M"),
];
static TIMED_FIELDS: [Field; 3] = [
    f(0, "OnOffControl", &CONTROL, "M"),
    f(1, "OnTime", &TIME, "M"),
    f(2, "OffWaitTime", &TIME, "M"),
];

static COMMANDS: [CommandDef; 6] = [
    CommandDef::request(cmd::OFF, "Off", Response::Status, &[], "M"),
    CommandDef::request(cmd::ON, "On", Response::Status, &[], "!OFFONLY"),
    CommandDef::request(cmd::TOGGLE, "Toggle", Response::Status, &[], "!OFFONLY"),
    CommandDef::request(
        cmd::OFF_WITH_EFFECT,
        "OffWithEffect",
        Response::Status,
        &EFFECT_FIELDS,
        "LT",
    ),
    CommandDef::request(
        cmd::ON_WITH_RECALL_GLOBAL_SCENE,
        "OnWithRecallGlobalScene",
        Response::Status,
        &[],
        "LT",
    ),
    CommandDef::request(
        cmd::ON_WITH_TIMED_OFF,
        "OnWithTimedOff",
        Response::Status,
        &TIMED_FIELDS,
        "LT",
    ),
];

/// The cluster definition (App 1.5).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "On/Off",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// An On/Off cluster's configuration.
#[derive(Clone, Copy, Debug, Default)]
pub struct Config {
    /// FeatureMap (see [`feature`]).
    pub features: u32,
    /// OnOff before anything is known or saved.
    pub on: bool,
}

/// An On/Off cluster's state.
#[derive(Clone)]
pub struct OnOff {
    pub(crate) features: u32,
    /// OnOff.
    pub(crate) on: bool,
    pub(crate) global_scene_control: bool,
    pub(crate) on_time: u16,
    pub(crate) off_wait_time: u16,
    start_up: Option<u8>,
    /// The OnWithTimedOff countdown runs (App 1.5.7.6.4).
    timed: bool,
    next_tick: Option<u64>,
}

impl OnOff {
    pub(crate) fn new(config: Config) -> Self {
        Self {
            features: config.features,
            on: config.on,
            // Nothing has been turned off yet, so the first OffWithEffect
            // stores the global scene.
            global_scene_control: true,
            on_time: 0,
            off_wait_time: 0,
            start_up: None,
            timed: false,
            next_tick: None,
        }
    }

    pub(crate) fn lighting(&self) -> bool {
        self.features & feature::LT != 0
    }

    pub(crate) fn instance_config(&self) -> InstanceConfig {
        InstanceConfig {
            feature_map: self.features,
            ..Default::default()
        }
    }

    pub(crate) fn read(&self, attribute: u32) -> Result<Value, Status> {
        Ok(match attribute {
            attr::ON_OFF => Value::Bool(self.on),
            attr::GLOBAL_SCENE_CONTROL => Value::Bool(self.global_scene_control),
            attr::ON_TIME => Value::Unsigned(self.on_time.into()),
            attr::OFF_WAIT_TIME => Value::Unsigned(self.off_wait_time.into()),
            attr::START_UP_ON_OFF => super::opt_u(self.start_up),
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    pub(crate) fn write(&mut self, attribute: u32, v: &Value, out: &mut Out) -> Result<(), Status> {
        match attribute {
            // Writing either only matters to a countdown that runs
            // (App 1.5.6.4, 1.5.6.5).
            attr::ON_TIME => self.on_time = u16v(v)?,
            attr::OFF_WAIT_TIME => self.off_wait_time = u16v(v)?,
            attr::START_UP_ON_OFF => {
                self.start_up = super::nullable(v)
                    .ok_or(Status::CONSTRAINT_ERROR)?
                    .map(|n| n as u8);
            }
            _ => return Err(Status::UNSUPPORTED_WRITE),
        }
        out.changed.push((ID, attribute));
        Ok(())
    }

    /// Sets OnOff, marking the change.
    pub(crate) fn set_on(&mut self, on: bool, out: &mut Out) -> bool {
        if self.on == on {
            return false;
        }
        self.on = on;
        out.changed.push((ID, attr::ON_OFF));
        out.persist = true;
        true
    }

    pub(crate) fn set_on_time(&mut self, v: u16, out: &mut Out) {
        if self.lighting() && self.on_time != v {
            self.on_time = v;
            out.changed.push((ID, attr::ON_TIME));
        }
    }

    pub(crate) fn set_off_wait_time(&mut self, v: u16, out: &mut Out) {
        if self.lighting() && self.off_wait_time != v {
            self.off_wait_time = v;
            out.changed.push((ID, attr::OFF_WAIT_TIME));
        }
    }

    pub(crate) fn set_global_scene_control(&mut self, v: bool, out: &mut Out) {
        if self.lighting() && self.global_scene_control != v {
            self.global_scene_control = v;
            out.changed.push((ID, attr::GLOBAL_SCENE_CONTROL));
        }
    }

    /// The countdown ticks every 1/10 second while it has something to
    /// count down (App 1.5.7.6.4).
    fn reschedule(&mut self, now: u64) {
        if self.timed && self.on_time == 0 && self.off_wait_time == 0 {
            self.timed = false;
        }
        let counting = self.timed
            && ((self.on && self.on_time > 0 && self.on_time != 0xFFFF)
                || (!self.on && self.off_wait_time > 0 && self.off_wait_time != 0xFFFF));
        match (counting, self.next_tick) {
            (true, None) => self.next_tick = Some(now + 100),
            (false, _) => self.next_tick = None,
            _ => {}
        }
    }

    pub(crate) fn next_due(&self) -> Option<u64> {
        self.next_tick
    }

    pub(crate) fn save(&self) -> Value {
        Value::Structure(vec![
            ctx(0, Value::Bool(self.on)),
            ctx(1, super::opt_u(self.start_up)),
        ])
    }

    pub(crate) fn restore(&mut self, v: &Value) -> Result<(), Status> {
        if let Some(on) = fields::boolean(v, 0) {
            self.on = on;
        }
        self.start_up = match super::member(v, 1) {
            Some(Value::Unsigned(n)) if *n <= 2 => Some(*n as u8),
            _ => None,
        };
        Ok(())
    }

    /// StartUpOnOff (App 1.5.6.6).
    /// Whether StartUpOnOff is On.
    pub(crate) fn starts_on(&self) -> bool {
        self.start_up == Some(1)
    }

    pub(crate) fn power_up(&mut self, out: &mut Out) {
        let on = match self.start_up {
            Some(0) => false,
            Some(1) => true,
            Some(2) => !self.on,
            _ => self.on,
        };
        self.set_on(on, out);
    }

    pub(crate) fn report(
        &mut self,
        attribute: u32,
        v: &Value,
        out: &mut Out,
    ) -> Result<(), Status> {
        match (attribute, v) {
            (attr::ON_OFF, Value::Bool(b)) => {
                self.set_on(*b, out);
                Ok(())
            }
            (attr::ON_OFF, _) => Err(Status::CONSTRAINT_ERROR),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    /// A setting a device that follows its thing's reports learnt from
    /// the thing (or from the application's own emulation of it).
    pub(crate) fn report_setting(
        &mut self,
        attribute: u32,
        v: &Value,
        out: &mut Out,
    ) -> Result<(), Status> {
        // Only the attributes the cluster has: these four are Lighting's.
        self.read(attribute)?;
        if !self.lighting() {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        match attribute {
            attr::GLOBAL_SCENE_CONTROL => {
                let Value::Bool(b) = *v else {
                    return Err(Status::CONSTRAINT_ERROR);
                };
                self.set_global_scene_control(b, out);
            }
            attr::START_UP_ON_OFF => {
                // StartUpOnOffEnum: 0 to 2, or null.
                if super::nullable(v)
                    .ok_or(Status::CONSTRAINT_ERROR)?
                    .is_some_and(|n| n > 2)
                {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.write(attribute, v, out)?;
            }
            attr::ON_TIME | attr::OFF_WAIT_TIME => self.write(attribute, v, out)?,
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
        out.persist = true;
        Ok(())
    }
}

fn u16v(v: &Value) -> Result<u16, Status> {
    super::uint(v)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or(Status::CONSTRAINT_ERROR)
}

impl Device {
    /// Turns on as an On/Off command does: the On command's effect on the
    /// countdown and the level (App 1.5.7.2, 1.6.4.1.1).
    pub(crate) fn switch_on(&mut self, now: u64) {
        let Some(o) = &mut self.on_off else { return };
        if o.on_time == 0 {
            o.set_off_wait_time(0, &mut self.out);
        }
        self.turn_on(now);
    }

    /// Turns on for a command that sets OnOff to TRUE: GlobalSceneControl
    /// follows (App 1.5.6.3) and the level fades up.
    pub(crate) fn turn_on(&mut self, now: u64) {
        let Some(o) = &mut self.on_off else { return };
        o.set_global_scene_control(true, &mut self.out);
        let was = o.on;
        o.set_on(true, &mut self.out);
        o.reschedule(now);
        if was {
            return;
        }
        let ms = self.level_fade_on(now);
        self.out.effects.push(Effect::OnOff {
            on: true,
            transition_ms: ms,
        });
        self.scene_state_changed();
    }

    /// Turns off as an On/Off command does (App 1.5.7.1, 1.6.4.1.1).
    pub(crate) fn switch_off(&mut self, now: u64) {
        let Some(o) = &mut self.on_off else { return };
        o.set_on_time(0, &mut self.out);
        let was = o.on;
        o.set_on(false, &mut self.out);
        o.reschedule(now);
        if !was {
            return;
        }
        let ms = self.level_fade_off(now);
        self.out.effects.push(Effect::OnOff {
            on: false,
            transition_ms: ms,
        });
        self.scene_state_changed();
    }

    /// A Level Control command turned the endpoint on or off (App
    /// 1.5.4.1, 1.6.4.1.4).
    pub(crate) fn on_off_by_level(&mut self, on: bool, now: u64) {
        let Some(o) = &mut self.on_off else { return };
        if o.on == on {
            return;
        }
        if on {
            if o.on_time == 0 {
                o.set_off_wait_time(0, &mut self.out);
            }
            o.set_global_scene_control(true, &mut self.out);
        } else {
            o.set_on_time(0, &mut self.out);
        }
        o.set_on(on, &mut self.out);
        o.reschedule(now);
        self.out.effects.push(Effect::OnOff {
            on,
            transition_ms: 0,
        });
        self.scene_state_changed();
    }

    /// A recalled scene turns the endpoint on or off (App 1.4.9.12.4); as
    /// for a command, GlobalSceneControl and the countdown follow.
    pub(crate) fn on_off_by_scene(&mut self, on: bool, now: u64) {
        self.on_off_by_level(on, now);
    }

    /// The countdown of OnWithTimedOff (App 1.5.7.6.4).
    pub(crate) fn on_off_tick(&mut self, now: u64) {
        loop {
            let Some(o) = &mut self.on_off else { return };
            let Some(t) = o.next_tick.filter(|t| *t <= now) else {
                return;
            };
            if o.on && o.on_time > 0 && o.on_time != 0xFFFF {
                let v = o.on_time - 1;
                o.set_on_time(v, &mut self.out);
                if v == 0 {
                    o.set_off_wait_time(0, &mut self.out);
                    o.next_tick = None;
                    // The light goes off as for an Off command.
                    self.switch_off(t);
                    continue;
                }
            } else if !o.on && o.off_wait_time > 0 && o.off_wait_time != 0xFFFF {
                let v = o.off_wait_time - 1;
                o.set_off_wait_time(v, &mut self.out);
            }
            o.next_tick = None;
            o.reschedule(t);
        }
    }

    pub(crate) fn on_off_invoke(&mut self, command: u32, fv: &Value, call: &Call) -> Invoked {
        let now = call.now;
        let Some(o) = &mut self.on_off else {
            return status(Status::UNSUPPORTED_COMMAND);
        };
        match command {
            cmd::OFF => self.switch_off(now),
            cmd::ON => self.switch_on(now),
            cmd::TOGGLE => {
                if o.on {
                    self.switch_off(now);
                } else {
                    self.switch_on(now);
                }
            }
            cmd::OFF_WITH_EFFECT => {
                let effect = fields::uint(fv, 0).unwrap_or(0) as u8;
                let raw = fields::uint(fv, 1).unwrap_or(0) as u8;
                // A variant the effect does not have runs as the default
                // (App 1.5.7.4.2).
                let variant = match (effect, raw) {
                    (effect::DELAYED_ALL_OFF, v @ 0..=2) => v,
                    _ => 0,
                };
                if o.global_scene_control {
                    if let Some(fabric) = call.fabric {
                        self.store_global_scene(fabric, now);
                    }
                    if let Some(o) = &mut self.on_off {
                        o.set_global_scene_control(false, &mut self.out);
                        o.set_on_time(0, &mut self.out);
                    }
                }
                let Some(o) = &mut self.on_off else {
                    return status(Status::SUCCESS);
                };
                let was = o.on;
                o.set_on(false, &mut self.out);
                o.reschedule(now);
                if was {
                    self.out
                        .effects
                        .push(Effect::OffWithEffect { effect, variant });
                    self.scene_state_changed();
                }
            }
            cmd::ON_WITH_RECALL_GLOBAL_SCENE => {
                if o.global_scene_control {
                    return status(Status::SUCCESS);
                }
                let recalled = call
                    .fabric
                    .is_some_and(|fabric| self.recall_global_scene(fabric, now));
                if !recalled {
                    // No global scene to recall: the command still turns
                    // the endpoint on.
                    self.switch_on(now);
                }
                if let Some(o) = &mut self.on_off {
                    o.set_global_scene_control(true, &mut self.out);
                    if o.on_time == 0 {
                        o.set_off_wait_time(0, &mut self.out);
                    }
                    o.reschedule(now);
                }
            }
            cmd::ON_WITH_TIMED_OFF => {
                let control = fields::uint(fv, 0).unwrap_or(0);
                let on_time = fields::uint(fv, 1).unwrap_or(0) as u16;
                let off_wait = fields::uint(fv, 2).unwrap_or(0) as u16;
                if control & 1 == 1 && !o.on {
                    return status(Status::SUCCESS);
                }
                if o.off_wait_time > 0 && !o.on {
                    let v = o.off_wait_time.min(off_wait);
                    o.set_off_wait_time(v, &mut self.out);
                } else {
                    let v = o.on_time.max(on_time);
                    o.set_on_time(v, &mut self.out);
                    o.set_off_wait_time(off_wait, &mut self.out);
                    if o.on {
                        o.set_global_scene_control(true, &mut self.out);
                    } else {
                        self.turn_on(now);
                    }
                }
                let Some(o) = &mut self.on_off else {
                    return status(Status::SUCCESS);
                };
                o.timed = o.on_time != 0xFFFF && o.off_wait_time != 0xFFFF;
                o.next_tick = None;
                o.reschedule(now);
            }
            _ => return status(Status::UNSUPPORTED_COMMAND),
        }
        status(Status::SUCCESS)
    }
}
