//! The Closure Dimension cluster (App 5.5): one degree of freedom of a
//! closure, a panel that translates, rotates or modulates a flow, in
//! percent100ths, with its latch and speed.
//!
//! SetTarget and Step set TargetState and hand the target to the
//! application as an [`Effect::ClosureDimension`](super::Effect::ClosureDimension);
//! the panel's actual state is what the application reports
//! ([`crate::runtime::Node::report_attribute`] with CurrentState), as are
//! a LimitRange that changes and a UnitRange once set up. A device that
//! follows its thing's reports leaves TargetState to the thing's reports
//! too.
//!
//! Given the [`Link`] of the closure's Closure Control cluster (App
//! 5.5.4), the panel refuses to move in the states of that cluster that
//! forbid it, its motion shows in that cluster's MainState, and it stops
//! where it is when that cluster is told to stop.

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, InstanceConfig, Response,
    quality,
};
use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_tlv::Value;

use super::closure_control::{LATCH_CONTROL, Link, SPEED, latch_control, main_state, speed};
use super::{Call, Effect, Out, Part, ctx, status};
use crate::clusters::{enum8, ev, f};

/// Cluster ID.
pub const ID: u32 = 0x0105;
/// ClusterRevision (App 5.5.1).
pub const REVISION: u16 = 1;

/// Feature bits (App 5.5.5).
pub mod feature {
    /// Positioning (PS).
    pub const PS: u32 = 1 << 0;
    /// MotionLatching (LT).
    pub const LT: u32 = 1 << 1;
    /// Unit (UT).
    pub const UT: u32 = 1 << 2;
    /// Limitation (LM).
    pub const LM: u32 = 1 << 3;
    /// Speed (SP).
    pub const SP: u32 = 1 << 4;
    /// Translation (TR).
    pub const TR: u32 = 1 << 5;
    /// Rotation (RO).
    pub const RO: u32 = 1 << 6;
    /// Modulation (MD).
    pub const MD: u32 = 1 << 7;
}

/// Attribute IDs (App 5.5.7).
pub mod attr {
    #![allow(missing_docs)]
    pub const CURRENT_STATE: u32 = 0x0000;
    pub const TARGET_STATE: u32 = 0x0001;
    pub const RESOLUTION: u32 = 0x0002;
    pub const STEP_VALUE: u32 = 0x0003;
    pub const UNIT: u32 = 0x0004;
    pub const UNIT_RANGE: u32 = 0x0005;
    pub const LIMIT_RANGE: u32 = 0x0006;
    pub const TRANSLATION_DIRECTION: u32 = 0x0007;
    pub const ROTATION_AXIS: u32 = 0x0008;
    pub const OVERFLOW: u32 = 0x0009;
    pub const MODULATION_TYPE: u32 = 0x000A;
    pub const LATCH_CONTROL_MODES: u32 = 0x000B;
}

/// Command IDs (App 5.5.8).
pub mod cmd {
    #![allow(missing_docs)]
    pub const SET_TARGET: u32 = 0x00;
    pub const STEP: u32 = 0x01;
}

/// TranslationDirectionEnum (App 5.5.6.1).
pub mod translation {
    #![allow(missing_docs)]
    pub const DOWNWARD: u8 = 0;
    pub const UPWARD: u8 = 1;
    pub const VERTICAL_MASK: u8 = 2;
    pub const VERTICAL_SYMMETRY: u8 = 3;
    pub const LEFTWARD: u8 = 4;
    pub const RIGHTWARD: u8 = 5;
    pub const HORIZONTAL_MASK: u8 = 6;
    pub const HORIZONTAL_SYMMETRY: u8 = 7;
    pub const FORWARD: u8 = 8;
    pub const BACKWARD: u8 = 9;
    pub const DEPTH_MASK: u8 = 10;
    pub const DEPTH_SYMMETRY: u8 = 11;
}

/// RotationAxisEnum (App 5.5.6.2).
pub mod rotation {
    #![allow(missing_docs)]
    pub const LEFT: u8 = 0;
    pub const CENTERED_VERTICAL: u8 = 1;
    pub const LEFT_AND_RIGHT: u8 = 2;
    pub const RIGHT: u8 = 3;
    pub const TOP: u8 = 4;
    pub const CENTERED_HORIZONTAL: u8 = 5;
    pub const TOP_AND_BOTTOM: u8 = 6;
    pub const BOTTOM: u8 = 7;
    pub const LEFT_BARRIER: u8 = 8;
    pub const LEFT_AND_RIGHT_BARRIERS: u8 = 9;
    pub const RIGHT_BARRIER: u8 = 10;
}

/// OverflowEnum (App 5.5.6.3).
pub mod overflow {
    #![allow(missing_docs)]
    pub const NO_OVERFLOW: u8 = 0;
    pub const INSIDE: u8 = 1;
    pub const OUTSIDE: u8 = 2;
    pub const TOP_INSIDE: u8 = 3;
    pub const TOP_OUTSIDE: u8 = 4;
    pub const BOTTOM_INSIDE: u8 = 5;
    pub const BOTTOM_OUTSIDE: u8 = 6;
    pub const LEFT_INSIDE: u8 = 7;
    pub const LEFT_OUTSIDE: u8 = 8;
    pub const RIGHT_INSIDE: u8 = 9;
    pub const RIGHT_OUTSIDE: u8 = 10;
}

/// ModulationTypeEnum (App 5.5.6.4).
pub mod modulation {
    #![allow(missing_docs)]
    pub const SLATS_ORIENTATION: u8 = 0;
    pub const SLATS_OPENWORK: u8 = 1;
    pub const STRIPES_ALIGNMENT: u8 = 2;
    pub const OPACITY: u8 = 3;
    pub const VENTILATION: u8 = 4;
}

/// ClosureUnitEnum (App 5.5.6.5).
pub mod unit {
    #![allow(missing_docs)]
    pub const MILLIMETER: u8 = 0;
    pub const DEGREE: u8 = 1;
}

/// StepDirectionEnum (App 5.5.6.6).
pub mod step_direction {
    #![allow(missing_docs)]
    pub const DECREASE: u8 = 0;
    pub const INCREASE: u8 = 1;
}

/// 100.00%.
pub const FULL: u16 = 10_000;

/// The shortest time between two reports of a CurrentState whose
/// position only moved, in ms (App 5.5.7.1).
const POSITION_SPACING: u64 = 5000;

static FEATURES: [FeatureDef; 8] = [
    FeatureDef {
        bit: 0,
        code: "PS",
        name: "Positioning",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 1,
        code: "LT",
        name: "MotionLatching",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 2,
        code: "UT",
        name: "Unit",
        conformance: "[PS]",
    },
    FeatureDef {
        bit: 3,
        code: "LM",
        name: "Limitation",
        conformance: "[PS]",
    },
    FeatureDef {
        bit: 4,
        code: "SP",
        name: "Speed",
        conformance: "[PS]",
    },
    FeatureDef {
        bit: 5,
        code: "TR",
        name: "Translation",
        conformance: "[PS].b",
    },
    FeatureDef {
        bit: 6,
        code: "RO",
        name: "Rotation",
        conformance: "[PS].b",
    },
    FeatureDef {
        bit: 7,
        code: "MD",
        name: "Modulation",
        conformance: "[PS].b",
    },
];

static TRANSLATION_VALUES: [EnumValue; 12] = [
    ev(0, "Downward", "M"),
    ev(1, "Upward", "M"),
    ev(2, "VerticalMask", "M"),
    ev(3, "VerticalSymmetry", "M"),
    ev(4, "Leftward", "M"),
    ev(5, "Rightward", "M"),
    ev(6, "HorizontalMask", "M"),
    ev(7, "HorizontalSymmetry", "M"),
    ev(8, "Forward", "M"),
    ev(9, "Backward", "M"),
    ev(10, "DepthMask", "M"),
    ev(11, "DepthSymmetry", "M"),
];
static ROTATION_VALUES: [EnumValue; 11] = [
    ev(0, "Left", "M"),
    ev(1, "CenteredVertical", "M"),
    ev(2, "LeftAndRight", "M"),
    ev(3, "Right", "M"),
    ev(4, "Top", "M"),
    ev(5, "CenteredHorizontal", "M"),
    ev(6, "TopAndBottom", "M"),
    ev(7, "Bottom", "M"),
    ev(8, "LeftBarrier", "M"),
    ev(9, "LeftAndRightBarriers", "M"),
    ev(10, "RightBarrier", "M"),
];
static OVERFLOW_VALUES: [EnumValue; 11] = [
    ev(0, "NoOverflow", "M"),
    ev(1, "Inside", "M"),
    ev(2, "Outside", "M"),
    ev(3, "TopInside", "M"),
    ev(4, "TopOutside", "M"),
    ev(5, "BottomInside", "M"),
    ev(6, "BottomOutside", "M"),
    ev(7, "LeftInside", "M"),
    ev(8, "LeftOutside", "M"),
    ev(9, "RightInside", "M"),
    ev(10, "RightOutside", "M"),
];
static MODULATION_VALUES: [EnumValue; 5] = [
    ev(0, "SlatsOrientation", "M"),
    ev(1, "SlatsOpenwork", "M"),
    ev(2, "StripesAlignment", "M"),
    ev(3, "Opacity", "M"),
    ev(4, "Ventilation", "M"),
];
static UNIT_VALUES: [EnumValue; 2] = [ev(0, "Millimeter", "M"), ev(1, "Degree", "M")];
static STEP_DIRECTION_VALUES: [EnumValue; 2] = [ev(0, "Decrease", "M"), ev(1, "Increase", "M")];

static TRANSLATION: DataType = enum8(&TRANSLATION_VALUES);
static ROTATION: DataType = enum8(&ROTATION_VALUES);
static OVERFLOW: DataType = enum8(&OVERFLOW_VALUES);
static MODULATION: DataType = enum8(&MODULATION_VALUES);
static UNIT: DataType = enum8(&UNIT_VALUES);
static STEP_DIRECTION: DataType = enum8(&STEP_DIRECTION_VALUES);
static POSITION_N: DataType = t::PERCENT100THS.nullable().constrained(Constraint::Desc);
static BOOL_N: DataType = t::BOOL.nullable();
static RESOLUTION: DataType = t::PERCENT100THS.constrained(Constraint::Range(1, FULL as i128));
static STEPS: DataType = t::UINT16.constrained(Constraint::Min(1));

static STATE_FIELDS: [Field; 3] = [
    f(0, "Position", &POSITION_N, "PS"),
    f(1, "Latch", &BOOL_N, "LT"),
    f(2, "Speed", &SPEED, "SP"),
];
static STATE_STRUCT: StructDef = StructDef {
    name: "DimensionStateStruct",
    fields: &STATE_FIELDS,
    fabric_scoped: false,
};
static STATE: DataType = DataType {
    kind: Kind::Struct(&STATE_STRUCT),
    nullable: true,
    constraint: Constraint::Desc,
};
static UNIT_RANGE_FIELDS: [Field; 2] = [f(0, "Min", &t::INT16, "M"), f(1, "Max", &t::INT16, "M")];
static UNIT_RANGE_STRUCT: StructDef = StructDef {
    name: "UnitRangeStruct",
    fields: &UNIT_RANGE_FIELDS,
    fabric_scoped: false,
};
static UNIT_RANGE: DataType = DataType {
    kind: Kind::Struct(&UNIT_RANGE_STRUCT),
    nullable: true,
    constraint: Constraint::Desc,
};
static LIMIT_FIELDS: [Field; 2] = [
    f(0, "Min", &t::PERCENT100THS, "M"),
    f(1, "Max", &t::PERCENT100THS, "M"),
];
static LIMIT_STRUCT: StructDef = StructDef {
    name: "RangePercent100thsStruct",
    fields: &LIMIT_FIELDS,
    fabric_scoped: false,
};
static LIMIT: DataType = DataType {
    kind: Kind::Struct(&LIMIT_STRUCT),
    nullable: false,
    constraint: Constraint::Desc,
};

const F: u16 = quality::FIXED;

static ATTRIBUTES: [AttributeDef; 12] = [
    AttributeDef::ro(attr::CURRENT_STATE, "CurrentState", &STATE, "M")
        .q(quality::QUIETER_REPORTING),
    AttributeDef::ro(attr::TARGET_STATE, "TargetState", &STATE, "M"),
    AttributeDef::ro(attr::RESOLUTION, "Resolution", &RESOLUTION, "PS").q(F),
    AttributeDef::ro(attr::STEP_VALUE, "StepValue", &RESOLUTION, "PS").q(F),
    AttributeDef::ro(attr::UNIT, "Unit", &UNIT, "UT").q(F),
    AttributeDef::ro(attr::UNIT_RANGE, "UnitRange", &UNIT_RANGE, "UT"),
    AttributeDef::ro(attr::LIMIT_RANGE, "LimitRange", &LIMIT, "LM"),
    AttributeDef::ro(
        attr::TRANSLATION_DIRECTION,
        "TranslationDirection",
        &TRANSLATION,
        "TR",
    )
    .q(F),
    AttributeDef::ro(attr::ROTATION_AXIS, "RotationAxis", &ROTATION, "RO").q(F),
    AttributeDef::ro(attr::OVERFLOW, "Overflow", &OVERFLOW, "RO").q(F),
    AttributeDef::ro(attr::MODULATION_TYPE, "ModulationType", &MODULATION, "MD").q(F),
    AttributeDef::ro(
        attr::LATCH_CONTROL_MODES,
        "LatchControlModes",
        &LATCH_CONTROL,
        "LT",
    )
    .q(F),
];

// SetTarget's fields, and Step's Speed, take any value of their base
// type: one outside the field's constraint is ignored without its
// feature and refused by the cluster with it (App 5.5.8.1).
static SET_TARGET_FIELDS: [Field; 3] = [
    f(0, "Position", &t::UINT16, "O.a+"),
    f(1, "Latch", &t::BOOL, "O.a+"),
    f(2, "Speed", &t::UINT8, "O.a+"),
];
static STEP_FIELDS: [Field; 3] = [
    f(0, "Direction", &STEP_DIRECTION, "M"),
    f(1, "NumberOfSteps", &STEPS, "M"),
    f(2, "Speed", &t::UINT8, "[SP]"),
];
static COMMANDS: [CommandDef; 2] = [
    CommandDef::request(
        cmd::SET_TARGET,
        "SetTarget",
        Response::Status,
        &SET_TARGET_FIELDS,
        "M",
    )
    .timed(),
    CommandDef::request(cmd::STEP, "Step", Response::Status, &STEP_FIELDS, "PS").timed(),
];

/// The cluster definition (App 5.5).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Closure Dimension",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// Where the panel is to go: each field the panel is to act on (`None`
/// where it keeps what it has), after the fallbacks, the rounding to the
/// Resolution and the limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    /// Position in percent100ths.
    pub position: Option<u16>,
    /// Latched (true) or unlatched.
    pub latch: Option<bool>,
    /// ThreeLevelAutoEnum.
    pub speed: Option<u8>,
}

/// DimensionStateStruct (App 5.5.6.9); each field applies with its
/// feature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DimensionState {
    /// Position in percent100ths; `None` for unknown or not set.
    pub position: Option<u16>,
    /// Latched; `None` for unknown or not set.
    pub latch: Option<bool>,
    /// ThreeLevelAutoEnum.
    pub speed: u8,
}

/// A Closure Dimension cluster's configuration.
#[derive(Clone, Debug)]
pub struct Config {
    /// Feature bits ([`feature`]): PS or LT or both; UT, LM and SP need
    /// PS; with PS exactly one of TR, RO and MD.
    pub features: u32,
    /// Resolution in percent100ths, at least 1, with PS.
    pub resolution: u16,
    /// StepValue, a multiple of the Resolution, with PS.
    pub step_value: u16,
    /// Unit ([`unit`]), with UT.
    pub unit: u8,
    /// UnitRange until the application reports one, with UT: (Min, Max),
    /// or `None` (null) when not set up yet.
    pub unit_range: Option<(i16, i16)>,
    /// LimitRange until the application reports one, with LM: (Min,
    /// Max), multiples of the Resolution.
    pub limit_range: (u16, u16),
    /// TranslationDirection ([`translation`]), with TR.
    pub translation_direction: u8,
    /// RotationAxis ([`rotation`]), with RO.
    pub rotation_axis: u8,
    /// Overflow ([`overflow`]), with RO.
    pub overflow: u8,
    /// ModulationType ([`modulation`]), with MD.
    pub modulation_type: u8,
    /// LatchControlModes, with LT.
    pub latch_control_modes: u8,
    /// CurrentState until the application reports one; `None` (null) for
    /// unknown.
    pub current: Option<DimensionState>,
    /// The speed set when none was yet, with SP.
    pub default_speed: u8,
    /// The closure's Closure Control cluster, if the device type
    /// associates them (the Closure Panel of a Closure).
    pub link: Option<Link>,
}

impl Config {
    /// A panel with these features, a resolution and step of 1%, the
    /// whole range, its state unknown.
    pub fn new(features: u32) -> Self {
        Self {
            features,
            resolution: 100,
            step_value: 100,
            unit: unit::MILLIMETER,
            unit_range: None,
            limit_range: (0, FULL),
            translation_direction: translation::DOWNWARD,
            rotation_axis: rotation::LEFT,
            overflow: overflow::NO_OVERFLOW,
            modulation_type: modulation::SLATS_ORIENTATION,
            latch_control_modes: 0,
            current: None,
            default_speed: speed::AUTO,
            link: None,
        }
    }
}

fn unit_range_ok(unit: u8, r: Option<(i16, i16)>) -> bool {
    r.is_none_or(|(lo, hi)| {
        lo <= hi
            && match unit {
                // App 5.5.7.6.1: 0 to 32767.
                self::unit::MILLIMETER => lo >= 0,
                // App 5.5.7.6.2: a span of at most 360 degrees.
                _ => i32::from(hi) - i32::from(lo) <= 360,
            }
    })
}

#[derive(Clone)]
pub(crate) struct ClosureDimension {
    config: Config,
    current: Option<DimensionState>,
    target: Option<DimensionState>,
    unit_range: Option<(i16, i16)>,
    limit: (u16, u16),
    /// The panel's name in its link.
    me: usize,
    /// The link's Stop count last seen.
    stops: u64,
    /// When CurrentState was last marked for report, and when a held
    /// change of its position is due.
    marked: Option<u64>,
    held: Option<u64>,
    follows: bool,
}

impl ClosureDimension {
    pub(crate) fn new(config: Config) -> Self {
        let (me, stops) = config.link.as_ref().map_or((0, 0), |l| {
            let mut l = l.lock();
            l.panels += 1;
            (l.panels, l.stops)
        });
        let mut d = Self {
            current: config.current,
            target: None,
            unit_range: config.unit_range,
            limit: config.limit_range,
            me,
            stops,
            marked: None,
            held: None,
            follows: false,
            config,
        };
        if let Some(c) = &mut d.current {
            c.position = c.position.map(|p| round(p, d.config.resolution));
        }
        d
    }

    fn has(&self, f: u32) -> bool {
        self.config.features & f != 0
    }

    fn resolution(&self) -> u16 {
        self.config.resolution.max(1)
    }

    /// The range positions are held to: LimitRange with LM.
    fn bounds(&self) -> (u16, u16) {
        if self.has(feature::LM) {
            self.limit
        } else {
            (0, FULL)
        }
    }

    /// The MainState of the associated Closure Control cluster.
    fn main_state(&self) -> Option<u8> {
        self.config.link.as_ref().map(|l| l.lock().main_state)
    }

    /// Whether the associated Closure Control cluster's state forbids
    /// motion (App 5.5.8.1.4, 5.5.8.2.4).
    fn held_back(&self) -> bool {
        self.main_state().is_some_and(|s| {
            matches!(
                s,
                main_state::DISENGAGED
                    | main_state::PROTECTED
                    | main_state::CALIBRATING
                    | main_state::SETUP_REQUIRED
                    | main_state::ERROR
            )
        })
    }

    fn moving(&self) -> bool {
        let (Some(t), c) = (self.target, self.current) else {
            return false;
        };
        let pos = self.has(feature::PS)
            && t.position
                .is_some_and(|p| c.and_then(|c| c.position) != Some(p));
        let latch =
            self.has(feature::LT) && t.latch.is_some_and(|l| c.and_then(|c| c.latch) != Some(l));
        pos || latch
    }

    /// Tells the link whether the panel is on its way.
    fn update_link(&self) {
        if let Some(l) = &self.config.link {
            let moving = self.moving();
            let mut l = l.lock();
            if moving {
                l.moving.insert(self.me);
            } else {
                l.moving.remove(&self.me);
            }
        }
    }

    fn set_target(&mut self, t: Option<DimensionState>, out: &mut Out) {
        if t != self.target {
            self.target = t;
            out.changed.push((ID, attr::TARGET_STATE));
        }
        self.update_link();
    }

    /// Sets CurrentState, marked for report as the Q quality allows
    /// (App 5.5.7.1).
    fn set_current(&mut self, s: Option<DimensionState>, now: u64, out: &mut Out) {
        let old = self.current;
        if s == old {
            self.update_link();
            return;
        }
        self.current = s;
        let pos = |x: Option<DimensionState>| x.and_then(|x| x.position);
        let reached = |x: Option<DimensionState>| {
            pos(x).is_some() && pos(x) == self.target.and_then(|t| t.position)
        };
        let at_once = old.is_none() != s.is_none()
            || pos(old).is_none() != pos(s).is_none()
            || old.map(|o| (o.latch, o.speed)) != s.map(|n| (n.latch, n.speed))
            || (reached(s) && !reached(old));
        if at_once || self.marked.is_none_or(|m| now >= m + POSITION_SPACING) {
            self.mark(now, out);
        } else if let Some(m) = self.marked {
            self.held = Some(m + POSITION_SPACING);
        }
        self.update_link();
    }

    fn mark(&mut self, now: u64, out: &mut Out) {
        self.marked = Some(now);
        self.held = None;
        out.changed.push((ID, attr::CURRENT_STATE));
    }

    fn encode(&self, s: Option<DimensionState>) -> Value {
        let Some(s) = s else { return Value::Null };
        let mut m = Vec::new();
        if self.has(feature::PS) {
            m.push(ctx(0, super::opt_u(s.position)));
        }
        if self.has(feature::LT) {
            m.push(ctx(1, s.latch.map_or(Value::Null, Value::Bool)));
        }
        if self.has(feature::SP) {
            m.push(ctx(2, Value::Unsigned(s.speed.into())));
        }
        Value::Structure(m)
    }

    fn parse_state(&self, v: &Value) -> Result<Option<DimensionState>, Status> {
        if matches!(v, Value::Null) {
            return Ok(None);
        }
        let m = super::quiet::members(v).ok_or(Status::INVALID_DATA_TYPE)?;
        let mut s = DimensionState {
            position: None,
            latch: None,
            speed: self.config.default_speed,
        };
        if self.has(feature::PS)
            && let Some(p) = m.get(&0)
        {
            s.position = super::nullable(p)
                .ok_or(Status::CONSTRAINT_ERROR)?
                .map(|p| {
                    u16::try_from(p)
                        .ok()
                        .filter(|p| *p <= FULL)
                        .map(|p| round(p, self.resolution()))
                        .ok_or(Status::CONSTRAINT_ERROR)
                })
                .transpose()?;
        }
        if self.has(feature::LT)
            && let Some(l) = m.get(&1)
        {
            s.latch = match l {
                Value::Null => None,
                Value::Bool(b) => Some(*b),
                _ => return Err(Status::CONSTRAINT_ERROR),
            };
        }
        if self.has(feature::SP)
            && let Some(sp) = m.get(&2)
        {
            s.speed = speed_of(sp).ok_or(Status::CONSTRAINT_ERROR)?;
        }
        Ok(Some(s))
    }

    /// A latch change the panel cannot make remotely.
    fn latch_refused(&self, latch: Option<bool>) -> bool {
        let Some(l) = latch else { return false };
        if self.current.and_then(|c| c.latch) == Some(l) {
            return false;
        }
        let need = if l {
            latch_control::REMOTE_LATCHING
        } else {
            latch_control::REMOTE_UNLATCHING
        };
        self.config.latch_control_modes & need == 0
    }

    /// Starts toward `target`, unless the device follows its thing's
    /// reports, which then show the target.
    fn go(&mut self, target: DimensionState, effect: Target, out: &mut Out) -> Invoked {
        out.effects.push(Effect::ClosureDimension(effect));
        if !self.follows {
            self.set_target(Some(target), out);
        }
        status(Status::SUCCESS)
    }

    fn set_target_command(&mut self, fields: &Value, out: &mut Out) -> Invoked {
        let get = |id| crate::fields::get(fields, id);
        let position = match get(0).filter(|_| self.has(feature::PS)) {
            Some(v) => match super::uint(v)
                .and_then(|n| u16::try_from(n).ok())
                .filter(|p| *p <= FULL)
            {
                Some(p) => Some(p),
                None => return status(Status::CONSTRAINT_ERROR),
            },
            None => None,
        };
        let latch = match get(1).filter(|_| self.has(feature::LT)) {
            Some(Value::Bool(b)) => Some(*b),
            Some(_) => return status(Status::CONSTRAINT_ERROR),
            None => None,
        };
        let speed = match get(2).filter(|_| self.has(feature::SP)) {
            Some(v) => match speed_of(v) {
                Some(s) => Some(s),
                None => return status(Status::CONSTRAINT_ERROR),
            },
            None => None,
        };
        if self.held_back() {
            return status(Status::INVALID_IN_STATE);
        }
        // To a valid position: a multiple of the Resolution, within the
        // limits.
        let (lo, hi) = self.bounds();
        let position = position.map(|p| round(p, self.resolution()).clamp(lo, hi));
        let target = self.target;
        let to_position = position.or(target.and_then(|t| t.position));
        let to_latch = latch.or(target.and_then(|t| t.latch));
        if self.latch_refused(latch) {
            return status(Status::INVALID_IN_STATE);
        }
        let current = self.current;
        let cur_pos = current.and_then(|c| c.position);
        let moves = to_position.is_some_and(|p| cur_pos != Some(p));
        if self.has(feature::PS)
            && self.has(feature::LT)
            && moves
            && current.and_then(|c| c.latch) == Some(true)
            && latch != Some(false)
        {
            return status(Status::INVALID_IN_STATE);
        }
        let all_match = position.is_none_or(|p| cur_pos == Some(p))
            && latch.is_none_or(|l| current.and_then(|c| c.latch) == Some(l))
            && speed.is_none_or(|s| current.is_some_and(|c| c.speed == s));
        if all_match {
            return status(Status::SUCCESS);
        }
        let speed_to = self.has(feature::SP).then(|| speed.unwrap_or(speed::AUTO));
        let new = DimensionState {
            position: to_position,
            latch: to_latch,
            speed: speed_to.unwrap_or(target.map_or(self.config.default_speed, |t| t.speed)),
        };
        self.go(
            new,
            Target {
                position: to_position,
                latch: to_latch,
                speed: speed_to,
            },
            out,
        )
    }

    fn step(&mut self, fields: &Value, out: &mut Out) -> Invoked {
        let Some(dir) = crate::fields::uint(fields, 0) else {
            return status(Status::INVALID_COMMAND);
        };
        let Some(n) = crate::fields::uint(fields, 1) else {
            return status(Status::INVALID_COMMAND);
        };
        let speed = match crate::fields::get(fields, 2).filter(|_| self.has(feature::SP)) {
            Some(v) => match speed_of(v) {
                Some(s) => Some(s),
                None => return status(Status::CONSTRAINT_ERROR),
            },
            None => None,
        };
        let current = self.current;
        if self.has(feature::LT) && current.and_then(|c| c.latch) == Some(true) {
            return status(Status::INVALID_IN_STATE);
        }
        if self.held_back() {
            return status(Status::INVALID_IN_STATE);
        }
        // Steps count from where the panel is; unknown, there is nothing
        // to count from.
        let Some(at) = current.and_then(|c| c.position) else {
            return status(Status::INVALID_IN_STATE);
        };
        let (lo, hi) = self.bounds();
        let by = n.saturating_mul(u64::from(self.config.step_value));
        let to = if dir == u64::from(step_direction::DECREASE) {
            u64::from(at).saturating_sub(by).max(u64::from(lo))
        } else {
            u64::from(at).saturating_add(by).min(u64::from(hi))
        };
        let to = u16::try_from(to).unwrap_or(hi);
        let target = self.target;
        let new = DimensionState {
            position: Some(to),
            latch: target.and_then(|t| t.latch),
            speed: speed.unwrap_or(target.map_or(self.config.default_speed, |t| t.speed)),
        };
        self.go(
            new,
            Target {
                position: Some(to),
                latch: None,
                speed,
            },
            out,
        )
    }
}

/// `p` to the nearest multiple of `r` within 100.00%.
fn round(p: u16, r: u16) -> u16 {
    let r = u32::from(r.max(1));
    let p = u32::from(p);
    let mut n = (p + r / 2) / r * r;
    if n > u32::from(FULL) {
        n -= r;
    }
    n as u16
}

fn speed_of(v: &Value) -> Option<u8> {
    super::uint(v)
        .and_then(|n| u8::try_from(n).ok())
        .filter(|s| *s <= speed::HIGH)
}

fn range_value(min: Value, max: Value) -> Value {
    Value::Structure(vec![ctx(0, min), ctx(1, max)])
}

impl Part for ClosureDimension {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        InstanceConfig {
            feature_map: self.config.features,
            ..Default::default()
        }
    }

    /// The features' conformance (App 5.5.5) and the attributes'
    /// constraints (App 5.5.7).
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let has = |f| c.features & f != 0;
        let ps = has(feature::PS);
        let kinds = [feature::TR, feature::RO, feature::MD]
            .iter()
            .filter(|f| has(**f))
            .count();
        let r = c.resolution;
        let multiple = |v: u16| r != 0 && v.is_multiple_of(r);
        let ok = c.features >> 8 == 0
            && (ps || has(feature::LT))
            && (ps || !has(feature::UT | feature::LM | feature::SP))
            && (if ps { kinds == 1 } else { kinds == 0 })
            && (!ps || ((1..=FULL).contains(&r) && c.step_value >= r && multiple(c.step_value)))
            && (!has(feature::UT)
                || (c.unit <= unit::DEGREE && unit_range_ok(c.unit, c.unit_range)))
            && (!has(feature::LM)
                || (c.limit_range.0 <= c.limit_range.1
                    && c.limit_range.1 <= FULL
                    && multiple(c.limit_range.0)
                    && multiple(c.limit_range.1)))
            && c.translation_direction <= translation::DEPTH_SYMMETRY
            && c.rotation_axis <= rotation::RIGHT_BARRIER
            && c.overflow <= overflow::RIGHT_OUTSIDE
            // About a centred axis the panel goes both in and out, which
            // only the sided values say (App 5.5.7.10).
            && (!has(feature::RO)
                || !matches!(
                    c.rotation_axis,
                    rotation::CENTERED_VERTICAL | rotation::CENTERED_HORIZONTAL
                )
                || c.overflow >= overflow::TOP_INSIDE)
            && c.modulation_type <= modulation::VENTILATION
            && c.latch_control_modes & !3 == 0
            && (has(feature::LT) || c.latch_control_modes == 0)
            && c.default_speed <= speed::HIGH
            && c.current.is_none_or(|s| s.position.is_none_or(|p| p <= FULL) && s.speed <= 3);
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        let c = &self.config;
        let u = |v: u16| Ok(Value::Unsigned(v.into()));
        match attribute {
            attr::CURRENT_STATE => Ok(self.encode(self.current)),
            attr::TARGET_STATE => Ok(self.encode(self.target)),
            attr::RESOLUTION if self.has(feature::PS) => u(c.resolution),
            attr::STEP_VALUE if self.has(feature::PS) => u(c.step_value),
            attr::UNIT if self.has(feature::UT) => u(c.unit.into()),
            attr::UNIT_RANGE if self.has(feature::UT) => {
                Ok(self.unit_range.map_or(Value::Null, |(lo, hi)| {
                    range_value(Value::Signed(lo.into()), Value::Signed(hi.into()))
                }))
            }
            attr::LIMIT_RANGE if self.has(feature::LM) => Ok(range_value(
                Value::Unsigned(self.limit.0.into()),
                Value::Unsigned(self.limit.1.into()),
            )),
            attr::TRANSLATION_DIRECTION if self.has(feature::TR) => {
                u(c.translation_direction.into())
            }
            attr::ROTATION_AXIS if self.has(feature::RO) => u(c.rotation_axis.into()),
            attr::OVERFLOW if self.has(feature::RO) => u(c.overflow.into()),
            attr::MODULATION_TYPE if self.has(feature::MD) => u(c.modulation_type.into()),
            attr::LATCH_CONTROL_MODES if self.has(feature::LT) => u(c.latch_control_modes.into()),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn invoke(&mut self, command: u32, fields: &Value, _call: &Call, out: &mut Out) -> Invoked {
        match command {
            cmd::SET_TARGET => self.set_target_command(fields, out),
            cmd::STEP if self.has(feature::PS) => self.step(fields, out),
            _ => status(Status::UNSUPPORTED_COMMAND),
        }
    }

    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::CURRENT_STATE => {
                let s = self.parse_state(value)?;
                self.set_current(s, now, out);
                Ok(())
            }
            attr::TARGET_STATE => {
                let s = self.parse_state(value)?;
                self.set_target(s, out);
                Ok(())
            }
            attr::UNIT_RANGE if self.has(feature::UT) => {
                let r = match value {
                    Value::Null => None,
                    v => {
                        let m = super::quiet::members(v).ok_or(Status::INVALID_DATA_TYPE)?;
                        let get = |i| {
                            m.get(&i)
                                .and_then(|v| super::quiet::int(v))
                                .and_then(|n| i16::try_from(n).ok())
                                .ok_or(Status::CONSTRAINT_ERROR)
                        };
                        Some((get(0)?, get(1)?))
                    }
                };
                if !unit_range_ok(self.config.unit, r) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                if r != self.unit_range {
                    self.unit_range = r;
                    out.changed.push((ID, attr::UNIT_RANGE));
                }
                Ok(())
            }
            attr::LIMIT_RANGE if self.has(feature::LM) => {
                let m = super::quiet::members(value).ok_or(Status::INVALID_DATA_TYPE)?;
                let get = |i| {
                    m.get(&i)
                        .and_then(|v| super::uint(v))
                        .and_then(|n| u16::try_from(n).ok())
                        .filter(|n| *n <= FULL && n.is_multiple_of(self.resolution()))
                        .ok_or(Status::CONSTRAINT_ERROR)
                };
                let r = (get(0)?, get(1)?);
                if r.0 > r.1 {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                if r != self.limit {
                    self.limit = r;
                    out.changed.push((ID, attr::LIMIT_RANGE));
                }
                Ok(())
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn next_due(&self) -> Option<u64> {
        self.held
    }

    /// A held change of the position is reported once its time is up.
    fn tick(&mut self, now: u64, out: &mut Out) {
        if self.held.is_some_and(|h| now >= h) {
            self.mark(now, out);
        }
    }

    /// The associated Closure Control cluster was told to stop: the
    /// panel's target is where it is.
    fn poll(&mut self, _now: u64, out: &mut Out) {
        let Some(l) = &self.config.link else { return };
        let stops = l.lock().stops;
        if stops == self.stops {
            return;
        }
        self.stops = stops;
        if self.follows {
            return;
        }
        if let Some(mut t) = self.target {
            let c = self.current;
            if t.position.is_some() {
                t.position = c.and_then(|c| c.position);
            }
            if t.latch.is_some() {
                t.latch = c.and_then(|c| c.latch);
            }
            self.set_target(Some(t), out);
        }
    }

    fn follow_reports(&mut self) {
        self.follows = true;
    }
}

impl super::Device {
    /// With a Closure Dimension cluster (App 5.5).
    pub fn with_closure_dimension(self, config: Config) -> Self {
        self.with_part(ClosureDimension::new(config))
    }
}
