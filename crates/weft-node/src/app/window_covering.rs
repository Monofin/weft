//! The Window Covering cluster (App 5.3): shades, drapery, blinds.
//!
//! The node keeps the cluster's state and hands each movement command to
//! the application as an [`super::Effect::WindowCovering`]; the thing's
//! actual position is what the application reports
//! ([`crate::runtime::Node::report_attribute`] with
//! CurrentPositionLiftPercent100ths or CurrentPositionTiltPercent100ths).
//! A command sets the TargetPosition attributes at once (App 5.3.4.3);
//! for a position-aware axis OperationalStatus follows from target and
//! current position, for the others from what the application reports.

use std::collections::BTreeSet;

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, InstanceConfig, Response,
    quality,
};
use weft_im::model::types::{Bit, Constraint, DataType, EnumValue, Field, Kind, t};
use weft_tlv::Value;

use super::{Call, Effect, Out, Part, ctx, status};
use crate::clusters::{enum8, ev, f};

/// Cluster ID.
pub const ID: u32 = 0x0102;
/// ClusterRevision (App 5.3.1).
pub const REVISION: u16 = 8;

/// Feature bits (App 5.3.4).
pub mod feature {
    /// Lift.
    pub const LF: u32 = 1 << 0;
    /// Tilt.
    pub const TL: u32 = 1 << 1;
    /// PositionAwareLift.
    pub const PA_LF: u32 = 1 << 2;
    /// PositionAwareTilt.
    pub const PA_TL: u32 = 1 << 4;
}

/// Attribute IDs (App 5.3.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const TYPE: u32 = 0x0000;
    pub const NUMBER_OF_ACTUATIONS_LIFT: u32 = 0x0005;
    pub const NUMBER_OF_ACTUATIONS_TILT: u32 = 0x0006;
    pub const CONFIG_STATUS: u32 = 0x0007;
    pub const CURRENT_POSITION_LIFT_PERCENTAGE: u32 = 0x0008;
    pub const CURRENT_POSITION_TILT_PERCENTAGE: u32 = 0x0009;
    pub const OPERATIONAL_STATUS: u32 = 0x000A;
    pub const TARGET_POSITION_LIFT_PERCENT100THS: u32 = 0x000B;
    pub const TARGET_POSITION_TILT_PERCENT100THS: u32 = 0x000C;
    pub const END_PRODUCT_TYPE: u32 = 0x000D;
    pub const CURRENT_POSITION_LIFT_PERCENT100THS: u32 = 0x000E;
    pub const CURRENT_POSITION_TILT_PERCENT100THS: u32 = 0x000F;
    pub const MODE: u32 = 0x0017;
    pub const SAFETY_STATUS: u32 = 0x001A;
}

/// Command IDs (App 5.3.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const UP_OR_OPEN: u32 = 0x00;
    pub const DOWN_OR_CLOSE: u32 = 0x01;
    pub const STOP_MOTION: u32 = 0x02;
    pub const GO_TO_LIFT_PERCENTAGE: u32 = 0x05;
    pub const GO_TO_TILT_PERCENTAGE: u32 = 0x08;
}

/// ConfigStatusBitmap bits (App 5.3.5.1).
pub mod config_status {
    #![allow(missing_docs)]
    pub const OPERATIONAL: u8 = 1 << 0;
    pub const LIFT_MOVEMENT_REVERSED: u8 = 1 << 2;
    pub const LIFT_POSITION_AWARE: u8 = 1 << 3;
    pub const TILT_POSITION_AWARE: u8 = 1 << 4;
    pub const LIFT_ENCODER_CONTROLLED: u8 = 1 << 5;
    pub const TILT_ENCODER_CONTROLLED: u8 = 1 << 6;
}

/// ModeBitmap bits (App 5.3.5.2).
pub mod mode {
    #![allow(missing_docs)]
    pub const MOTOR_DIRECTION_REVERSED: u8 = 1 << 0;
    pub const CALIBRATION_MODE: u8 = 1 << 1;
    pub const MAINTENANCE_MODE: u8 = 1 << 2;
    pub const LED_FEEDBACK: u8 = 1 << 3;
}

/// The two-bit movement states of OperationalStatusBitmap (App 5.3.5.3).
pub mod movement {
    #![allow(missing_docs)]
    pub const STOPPED: u8 = 0b00;
    pub const OPENING: u8 = 0b01;
    pub const CLOSING: u8 = 0b10;
}

/// TypeEnum values (App 5.3.5.5).
pub mod covering_type {
    #![allow(missing_docs)]
    pub const ROLLER_SHADE: u8 = 0;
    pub const ROLLER_SHADE_2_MOTOR: u8 = 1;
    pub const ROLLER_SHADE_EXTERIOR: u8 = 2;
    pub const ROLLER_SHADE_EXTERIOR_2_MOTOR: u8 = 3;
    pub const DRAPERY: u8 = 4;
    pub const AWNING: u8 = 5;
    pub const SHUTTER: u8 = 6;
    pub const TILT_BLIND_TILT_ONLY: u8 = 7;
    pub const TILT_BLIND_LIFT_AND_TILT: u8 = 8;
    pub const PROJECTOR_SCREEN: u8 = 9;
    pub const UNKNOWN: u8 = 255;
}

/// EndProductTypeEnum values (App 5.3.5.6).
pub mod end_product_type {
    #![allow(missing_docs)]
    pub const ROLLER_SHADE: u8 = 0;
    pub const ROMAN_SHADE: u8 = 1;
    pub const BALLOON_SHADE: u8 = 2;
    pub const WOVEN_WOOD: u8 = 3;
    pub const PLEATED_SHADE: u8 = 4;
    pub const CELLULAR_SHADE: u8 = 5;
    pub const LAYERED_SHADE: u8 = 6;
    pub const LAYERED_SHADE_2D: u8 = 7;
    pub const SHEER_SHADE: u8 = 8;
    pub const TILT_ONLY_INTERIOR_BLIND: u8 = 9;
    pub const INTERIOR_BLIND: u8 = 10;
    pub const VERTICAL_BLIND_STRIP_CURTAIN: u8 = 11;
    pub const INTERIOR_VENETIAN_BLIND: u8 = 12;
    pub const EXTERIOR_VENETIAN_BLIND: u8 = 13;
    pub const LATERAL_LEFT_CURTAIN: u8 = 14;
    pub const LATERAL_RIGHT_CURTAIN: u8 = 15;
    pub const CENTRAL_CURTAIN: u8 = 16;
    pub const ROLLER_SHUTTER: u8 = 17;
    pub const EXTERIOR_VERTICAL_SCREEN: u8 = 18;
    pub const AWNING_TERRACE_PATIO: u8 = 19;
    pub const AWNING_VERTICAL_SCREEN: u8 = 20;
    pub const TILT_ONLY_PERGOLA: u8 = 21;
    pub const SWINGING_SHUTTER: u8 = 22;
    pub const SLIDING_SHUTTER: u8 = 23;
    pub const UNKNOWN: u8 = 255;
}

static FEATURES: [FeatureDef; 4] = [
    FeatureDef {
        bit: 0,
        code: "LF",
        name: "Lift",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 1,
        code: "TL",
        name: "Tilt",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 2,
        code: "PA_LF",
        name: "PositionAwareLift",
        conformance: "[LF]",
    },
    FeatureDef {
        bit: 4,
        code: "PA_TL",
        name: "PositionAwareTilt",
        conformance: "[TL]",
    },
];

const fn bit(bit: u8, width: u8, name: &'static str, conformance: &'static str) -> Bit {
    Bit {
        bit,
        width,
        name,
        conformance,
    }
}

const fn bitmap(bytes: u8, bits: &'static [Bit], constraint: Constraint) -> DataType {
    DataType {
        kind: Kind::Bitmap { bytes, bits },
        nullable: false,
        constraint,
    }
}

static TYPE_VALUES: [EnumValue; 11] = [
    ev(0, "RollerShade", "M"),
    ev(1, "RollerShade2Motor", "M"),
    ev(2, "RollerShadeExterior", "M"),
    ev(3, "RollerShadeExterior2Motor", "M"),
    ev(4, "Drapery", "M"),
    ev(5, "Awning", "M"),
    ev(6, "Shutter", "M"),
    ev(7, "TiltBlindTiltOnly", "M"),
    ev(8, "TiltBlindLiftAndTilt", "M"),
    ev(9, "ProjectorScreen", "M"),
    ev(255, "Unknown", "M"),
];
static TYPE: DataType = enum8(&TYPE_VALUES).constrained(Constraint::Desc);
static END_PRODUCT_VALUES: [EnumValue; 25] = [
    ev(0, "RollerShade", "M"),
    ev(1, "RomanShade", "M"),
    ev(2, "BalloonShade", "M"),
    ev(3, "WovenWood", "M"),
    ev(4, "PleatedShade", "M"),
    ev(5, "CellularShade", "M"),
    ev(6, "LayeredShade", "M"),
    ev(7, "LayeredShade2D", "M"),
    ev(8, "SheerShade", "M"),
    ev(9, "TiltOnlyInteriorBlind", "M"),
    ev(10, "InteriorBlind", "M"),
    ev(11, "VerticalBlindStripCurtain", "M"),
    ev(12, "InteriorVenetianBlind", "M"),
    ev(13, "ExteriorVenetianBlind", "M"),
    ev(14, "LateralLeftCurtain", "M"),
    ev(15, "LateralRightCurtain", "M"),
    ev(16, "CentralCurtain", "M"),
    ev(17, "RollerShutter", "M"),
    ev(18, "ExteriorVerticalScreen", "M"),
    ev(19, "AwningTerracePatio", "M"),
    ev(20, "AwningVerticalScreen", "M"),
    ev(21, "TiltOnlyPergola", "M"),
    ev(22, "SwingingShutter", "M"),
    ev(23, "SlidingShutter", "M"),
    ev(255, "Unknown", "M"),
];
static END_PRODUCT: DataType = enum8(&END_PRODUCT_VALUES).constrained(Constraint::Desc);
static CONFIG_BITS: [Bit; 7] = [
    bit(0, 1, "Operational", "M"),
    bit(1, 1, "OnlineReserved", "D"),
    bit(2, 1, "LiftMovementReversed", "LF"),
    bit(3, 1, "LiftPositionAware", "PA_LF"),
    bit(4, 1, "TiltPositionAware", "PA_TL"),
    bit(5, 1, "LiftEncoderControlled", "PA_LF"),
    bit(6, 1, "TiltEncoderControlled", "PA_TL"),
];
static CONFIG: DataType = bitmap(1, &CONFIG_BITS, Constraint::Desc);
static OPERATIONAL_BITS: [Bit; 3] = [
    bit(0, 2, "Global", "M"),
    bit(2, 2, "Lift", "LF"),
    bit(4, 2, "Tilt", "TL"),
];
static OPERATIONAL: DataType = bitmap(1, &OPERATIONAL_BITS, Constraint::Max(63));
static MODE_BITS: [Bit; 4] = [
    bit(0, 1, "MotorDirectionReversed", "M"),
    bit(1, 1, "CalibrationMode", "M"),
    bit(2, 1, "MaintenanceMode", "M"),
    bit(3, 1, "LedFeedback", "M"),
];
static MODE: DataType = bitmap(1, &MODE_BITS, Constraint::Max(15));
static SAFETY_BITS: [Bit; 12] = [
    bit(0, 1, "RemoteLockout", "M"),
    bit(1, 1, "TamperDetection", "M"),
    bit(2, 1, "FailedCommunication", "M"),
    bit(3, 1, "PositionFailure", "M"),
    bit(4, 1, "ThermalProtection", "M"),
    bit(5, 1, "ObstacleDetected", "M"),
    bit(6, 1, "Power", "M"),
    bit(7, 1, "StopInput", "M"),
    bit(8, 1, "MotorJammed", "M"),
    bit(9, 1, "HardwareFailure", "M"),
    bit(10, 1, "ManualOperation", "M"),
    bit(11, 1, "Protection", "M"),
];
static SAFETY: DataType = bitmap(2, &SAFETY_BITS, Constraint::Desc);
static PERCENT_N: DataType = t::PERCENT.nullable();
static PERCENT100THS_N: DataType = t::PERCENT100THS.nullable();

const N: u16 = quality::NON_VOLATILE;

static ATTRIBUTES: [AttributeDef; 14] = [
    AttributeDef::ro(attr::TYPE, "Type", &TYPE, "M").q(quality::FIXED),
    AttributeDef::ro(
        attr::NUMBER_OF_ACTUATIONS_LIFT,
        "NumberOfActuationsLift",
        &t::UINT16,
        "[LF]",
    )
    .q(N),
    AttributeDef::ro(
        attr::NUMBER_OF_ACTUATIONS_TILT,
        "NumberOfActuationsTilt",
        &t::UINT16,
        "[TL]",
    )
    .q(N),
    AttributeDef::ro(attr::CONFIG_STATUS, "ConfigStatus", &CONFIG, "M").q(N),
    AttributeDef::ro(
        attr::CURRENT_POSITION_LIFT_PERCENTAGE,
        "CurrentPositionLiftPercentage",
        &PERCENT_N,
        "[LF & PA_LF]",
    )
    .q(N),
    AttributeDef::ro(
        attr::CURRENT_POSITION_TILT_PERCENTAGE,
        "CurrentPositionTiltPercentage",
        &PERCENT_N,
        "[TL & PA_TL]",
    )
    .q(N),
    AttributeDef::ro(
        attr::OPERATIONAL_STATUS,
        "OperationalStatus",
        &OPERATIONAL,
        "M",
    ),
    AttributeDef::ro(
        attr::TARGET_POSITION_LIFT_PERCENT100THS,
        "TargetPositionLiftPercent100ths",
        &PERCENT100THS_N,
        "LF & PA_LF",
    ),
    AttributeDef::ro(
        attr::TARGET_POSITION_TILT_PERCENT100THS,
        "TargetPositionTiltPercent100ths",
        &PERCENT100THS_N,
        "TL & PA_TL",
    ),
    AttributeDef::ro(attr::END_PRODUCT_TYPE, "EndProductType", &END_PRODUCT, "M").q(quality::FIXED),
    AttributeDef::ro(
        attr::CURRENT_POSITION_LIFT_PERCENT100THS,
        "CurrentPositionLiftPercent100ths",
        &PERCENT100THS_N,
        "LF & PA_LF",
    )
    .q(N),
    AttributeDef::ro(
        attr::CURRENT_POSITION_TILT_PERCENT100THS,
        "CurrentPositionTiltPercent100ths",
        &PERCENT100THS_N,
        "TL & PA_TL",
    )
    .q(N),
    AttributeDef::rw(attr::MODE, "Mode", &MODE, "M")
        .access(
            Some(weft_im::model::cluster::Privilege::View),
            Some(weft_im::model::cluster::Privilege::Manage),
        )
        .q(N),
    AttributeDef::ro(attr::SAFETY_STATUS, "SafetyStatus", &SAFETY, "O"),
];

static LIFT_FIELDS: [Field; 1] = [f(0, "LiftPercent100thsValue", &t::PERCENT100THS, "M")];
static TILT_FIELDS: [Field; 1] = [f(0, "TiltPercent100thsValue", &t::PERCENT100THS, "M")];

static COMMANDS: [CommandDef; 5] = [
    CommandDef::request(cmd::UP_OR_OPEN, "UpOrOpen", Response::Status, &[], "M"),
    CommandDef::request(
        cmd::DOWN_OR_CLOSE,
        "DownOrClose",
        Response::Status,
        &[],
        "M",
    ),
    CommandDef::request(cmd::STOP_MOTION, "StopMotion", Response::Status, &[], "M"),
    CommandDef::request(
        cmd::GO_TO_LIFT_PERCENTAGE,
        "GoToLiftPercentage",
        Response::Status,
        &LIFT_FIELDS,
        "(LF & PA_LF), [LF]",
    ),
    CommandDef::request(
        cmd::GO_TO_TILT_PERCENTAGE,
        "GoToTiltPercentage",
        Response::Status,
        &TILT_FIELDS,
        "(TL & PA_TL), [TL]",
    ),
];

/// The cluster definition (App 5.3).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Window Covering",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// What a command asks the thing to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Motion {
    /// Fully open, lift and tilt (UpOrOpen, or a GoTo 0% without
    /// position awareness).
    Open,
    /// Fully closed, lift and tilt (DownOrClose, or a GoTo above 0%
    /// without position awareness).
    Close,
    /// Stop moving (StopMotion).
    Stop,
    /// Lift to this closure, in 0.01% (0: fully open).
    Lift(u16),
    /// Tilt to this closure, in 0.01% (0: fully open).
    Tilt(u16),
}

/// A Window Covering cluster's configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// The feature bits ([`feature`]): LF, TL or both, with PA_LF or
    /// PA_TL for an axis whose position is known.
    pub features: u32,
    /// Type ([`covering_type`]), one the features allow (App 5.3.6.2).
    pub covering_type: u8,
    /// EndProductType ([`end_product_type`]), one the features allow
    /// (App 5.3.6.13).
    pub end_product_type: u8,
    /// The Mode bits the covering supports ([`mode`]); a write setting
    /// any other is refused.
    pub modes: u8,
    /// With CurrentPositionLiftPercentage and
    /// CurrentPositionTiltPercentage (for the position-aware axes).
    pub percentages: bool,
    /// With NumberOfActuationsLift and NumberOfActuationsTilt (for the
    /// axes present).
    pub actuations: bool,
    /// With SafetyStatus.
    pub safety_status: bool,
    /// LiftEncoderControlled and TiltEncoderControlled.
    pub encoder: bool,
}

impl Config {
    /// A position-aware covering that lifts or slides, of Type and
    /// EndProductType Unknown.
    pub fn lift() -> Self {
        Self {
            features: feature::LF | feature::PA_LF,
            covering_type: covering_type::UNKNOWN,
            end_product_type: end_product_type::UNKNOWN,
            modes: 0,
            percentages: true,
            actuations: false,
            safety_status: false,
            encoder: false,
        }
    }

    /// A position-aware roller shade: lift only, Type and EndProductType
    /// RollerShade.
    pub fn roller_shade() -> Self {
        Self {
            covering_type: covering_type::ROLLER_SHADE,
            end_product_type: end_product_type::ROLLER_SHADE,
            ..Self::lift()
        }
    }

    /// A position-aware drapery: lift only, sliding to `end_product`
    /// (a curtain kind of [`end_product_type`]).
    pub fn drapery(end_product: u8) -> Self {
        Self {
            covering_type: covering_type::DRAPERY,
            end_product_type: end_product,
            ..Self::lift()
        }
    }
}

/// The values Type takes with these features (App 5.3.6.2); `None` for
/// no constraint.
fn types_allowed(lf: bool, tl: bool) -> Option<&'static [u8]> {
    use covering_type::*;
    match (lf, tl) {
        (true, false) => Some(&[
            ROLLER_SHADE,
            ROLLER_SHADE_2_MOTOR,
            ROLLER_SHADE_EXTERIOR,
            ROLLER_SHADE_EXTERIOR_2_MOTOR,
            DRAPERY,
            AWNING,
            SHUTTER,
            PROJECTOR_SCREEN,
            UNKNOWN,
        ]),
        (false, true) => Some(&[SHUTTER, TILT_BLIND_TILT_ONLY, UNKNOWN]),
        (true, true) => Some(&[TILT_BLIND_LIFT_AND_TILT, UNKNOWN]),
        (false, false) => None,
    }
}

/// The values EndProductType takes with these features (App 5.3.6.13).
fn end_products_allowed(lf: bool, tl: bool) -> Option<&'static [u8]> {
    use end_product_type::*;
    match (lf, tl) {
        (true, false) => Some(&[
            ROLLER_SHADE,
            ROMAN_SHADE,
            BALLOON_SHADE,
            WOVEN_WOOD,
            PLEATED_SHADE,
            CELLULAR_SHADE,
            LAYERED_SHADE,
            LAYERED_SHADE_2D,
            LATERAL_LEFT_CURTAIN,
            LATERAL_RIGHT_CURTAIN,
            CENTRAL_CURTAIN,
            ROLLER_SHUTTER,
            EXTERIOR_VERTICAL_SCREEN,
            AWNING_TERRACE_PATIO,
            AWNING_VERTICAL_SCREEN,
            TILT_ONLY_PERGOLA,
            SWINGING_SHUTTER,
            SLIDING_SHUTTER,
            UNKNOWN,
        ]),
        (false, true) => Some(&[
            TILT_ONLY_INTERIOR_BLIND,
            TILT_ONLY_PERGOLA,
            SWINGING_SHUTTER,
            SLIDING_SHUTTER,
            UNKNOWN,
        ]),
        (true, true) => Some(&[
            SHEER_SHADE,
            INTERIOR_BLIND,
            VERTICAL_BLIND_STRIP_CURTAIN,
            INTERIOR_VENETIAN_BLIND,
            EXTERIOR_VENETIAN_BLIND,
            UNKNOWN,
        ]),
        (false, false) => None,
    }
}

/// One axis: lift or tilt.
#[derive(Clone, Copy, Default)]
struct Axis {
    current: Option<u16>,
    target: Option<u16>,
    /// The movement the application reports, for an axis that is not
    /// position aware.
    reported: u8,
    actuations: u16,
}

impl Axis {
    /// The axis's two movement bits: from target and current position
    /// when position aware, else as reported.
    fn movement(&self, aware: bool) -> u8 {
        if !aware {
            return self.reported;
        }
        match (self.target, self.current) {
            (Some(t), Some(c)) if t < c => movement::OPENING,
            (Some(t), Some(c)) if t > c => movement::CLOSING,
            _ => movement::STOPPED,
        }
    }
}

#[derive(Clone)]
pub(crate) struct WindowCovering {
    config: Config,
    lift: Axis,
    tilt: Axis,
    mode: u8,
    /// ConfigStatus as the application reports it; the position-aware
    /// bits and LiftMovementReversed follow the features and Mode.
    config_status: u8,
    safety: u16,
    /// Whether the device follows its thing's reports: the targets too
    /// are the thing's to report.
    follows: bool,
}

const REPORTABLE_CONFIG: u8 = config_status::OPERATIONAL
    | config_status::LIFT_ENCODER_CONTROLLED
    | config_status::TILT_ENCODER_CONTROLLED;

impl WindowCovering {
    pub(crate) fn new(config: Config) -> Self {
        let mut config_status = config_status::OPERATIONAL;
        if config.encoder {
            config_status |=
                config_status::LIFT_ENCODER_CONTROLLED | config_status::TILT_ENCODER_CONTROLLED;
        }
        Self {
            config,
            lift: Axis::default(),
            tilt: Axis::default(),
            mode: 0,
            config_status,
            safety: 0,
            follows: false,
        }
    }

    fn has(&self, f: u32) -> bool {
        self.config.features & f != 0
    }

    fn lift_aware(&self) -> bool {
        self.has(feature::LF) && self.has(feature::PA_LF)
    }

    fn tilt_aware(&self) -> bool {
        self.has(feature::TL) && self.has(feature::PA_TL)
    }

    fn config_status(&self) -> u8 {
        use config_status::*;
        let mut v = self.config_status & REPORTABLE_CONFIG;
        if self.mode & mode::MAINTENANCE_MODE != 0 {
            v &= !OPERATIONAL;
        }
        if self.has(feature::LF) && self.mode & mode::MOTOR_DIRECTION_REVERSED != 0 {
            v |= LIFT_MOVEMENT_REVERSED;
        }
        if self.lift_aware() {
            v |= LIFT_POSITION_AWARE;
        } else {
            v &= !LIFT_ENCODER_CONTROLLED;
        }
        if self.tilt_aware() {
            v |= TILT_POSITION_AWARE;
        } else {
            v &= !TILT_ENCODER_CONTROLLED;
        }
        v
    }

    fn operational_status(&self) -> u8 {
        let lift = if self.has(feature::LF) {
            self.lift.movement(self.lift_aware())
        } else {
            0
        };
        let tilt = if self.has(feature::TL) {
            self.tilt.movement(self.tilt_aware())
        } else {
            0
        };
        // Global reflects the overall motion (App 5.3.5.3.1).
        let global = if lift != 0 { lift } else { tilt };
        global | lift << 2 | tilt << 4
    }

    fn present(&self, attribute: u32) -> bool {
        let c = &self.config;
        match attribute {
            attr::NUMBER_OF_ACTUATIONS_LIFT => c.actuations && self.has(feature::LF),
            attr::NUMBER_OF_ACTUATIONS_TILT => c.actuations && self.has(feature::TL),
            attr::CURRENT_POSITION_LIFT_PERCENTAGE => c.percentages && self.lift_aware(),
            attr::CURRENT_POSITION_TILT_PERCENTAGE => c.percentages && self.tilt_aware(),
            attr::TARGET_POSITION_LIFT_PERCENT100THS
            | attr::CURRENT_POSITION_LIFT_PERCENT100THS => self.lift_aware(),
            attr::TARGET_POSITION_TILT_PERCENT100THS
            | attr::CURRENT_POSITION_TILT_PERCENT100THS => self.tilt_aware(),
            attr::SAFETY_STATUS => c.safety_status,
            attr::TYPE
            | attr::CONFIG_STATUS
            | attr::OPERATIONAL_STATUS
            | attr::END_PRODUCT_TYPE
            | attr::MODE => true,
            _ => false,
        }
    }

    /// Runs `change` and records what it changed among the derived and
    /// stored attributes.
    fn tracked(&mut self, out: &mut Out, change: impl FnOnce(&mut Self)) {
        let attrs = [
            attr::CONFIG_STATUS,
            attr::OPERATIONAL_STATUS,
            attr::TARGET_POSITION_LIFT_PERCENT100THS,
            attr::TARGET_POSITION_TILT_PERCENT100THS,
            attr::CURRENT_POSITION_LIFT_PERCENT100THS,
            attr::CURRENT_POSITION_TILT_PERCENT100THS,
            attr::CURRENT_POSITION_LIFT_PERCENTAGE,
            attr::CURRENT_POSITION_TILT_PERCENTAGE,
            attr::NUMBER_OF_ACTUATIONS_LIFT,
            attr::NUMBER_OF_ACTUATIONS_TILT,
            attr::MODE,
            attr::SAFETY_STATUS,
        ];
        let read = |s: &Self| {
            attrs
                .iter()
                .map(|a| s.present(*a).then(|| s.value(*a)))
                .collect::<Vec<_>>()
        };
        let before = read(self);
        change(self);
        let after = read(self);
        for (a, (b, n)) in attrs.iter().zip(before.iter().zip(&after)) {
            if b != n {
                out.changed.push((ID, *a));
            }
        }
    }

    fn value(&self, attribute: u32) -> Value {
        let opt = |v: Option<u16>, div: u16| match v {
            Some(n) => Value::Unsigned(u64::from(n / div)),
            None => Value::Null,
        };
        match attribute {
            attr::TYPE => Value::Unsigned(self.config.covering_type.into()),
            attr::NUMBER_OF_ACTUATIONS_LIFT => Value::Unsigned(self.lift.actuations.into()),
            attr::NUMBER_OF_ACTUATIONS_TILT => Value::Unsigned(self.tilt.actuations.into()),
            attr::CONFIG_STATUS => Value::Unsigned(self.config_status().into()),
            attr::CURRENT_POSITION_LIFT_PERCENTAGE => opt(self.lift.current, 100),
            attr::CURRENT_POSITION_TILT_PERCENTAGE => opt(self.tilt.current, 100),
            attr::OPERATIONAL_STATUS => Value::Unsigned(self.operational_status().into()),
            attr::TARGET_POSITION_LIFT_PERCENT100THS => opt(self.lift.target, 1),
            attr::TARGET_POSITION_TILT_PERCENT100THS => opt(self.tilt.target, 1),
            attr::END_PRODUCT_TYPE => Value::Unsigned(self.config.end_product_type.into()),
            attr::CURRENT_POSITION_LIFT_PERCENT100THS => opt(self.lift.current, 1),
            attr::CURRENT_POSITION_TILT_PERCENT100THS => opt(self.tilt.current, 1),
            attr::MODE => Value::Unsigned(self.mode.into()),
            attr::SAFETY_STATUS => Value::Unsigned(self.safety.into()),
            _ => Value::Null,
        }
    }

    /// Fully open (0) or closed (10000): the targets of the
    /// position-aware axes, and the motion for the thing.
    fn open_or_close(&mut self, closed: bool, out: &mut Out) {
        let to = if closed { 10_000 } else { 0 };
        self.tracked(out, |s| {
            if s.lift_aware() {
                s.lift.target = Some(to);
            }
            if s.tilt_aware() {
                s.tilt.target = Some(to);
            }
        });
        out.effects.push(Effect::WindowCovering(if closed {
            Motion::Close
        } else {
            Motion::Open
        }));
    }
}

impl Part for WindowCovering {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let attributes: BTreeSet<u32> = [
            attr::NUMBER_OF_ACTUATIONS_LIFT,
            attr::NUMBER_OF_ACTUATIONS_TILT,
            attr::CURRENT_POSITION_LIFT_PERCENTAGE,
            attr::CURRENT_POSITION_TILT_PERCENTAGE,
            attr::SAFETY_STATUS,
        ]
        .into_iter()
        .filter(|a| self.present(*a))
        .collect();
        let mut commands = BTreeSet::new();
        if self.has(feature::LF) {
            commands.insert(cmd::GO_TO_LIFT_PERCENTAGE);
        }
        if self.has(feature::TL) {
            commands.insert(cmd::GO_TO_TILT_PERCENTAGE);
        }
        InstanceConfig {
            feature_map: self.config.features,
            attributes,
            commands,
            ..Default::default()
        }
    }

    fn check(&self) -> Result<(), ()> {
        let (lf, tl) = (self.has(feature::LF), self.has(feature::TL));
        let c = &self.config;
        let known = feature::LF | feature::TL | feature::PA_LF | feature::PA_TL;
        let ok = (lf || tl)
            && c.features & !known == 0
            && (lf || !self.has(feature::PA_LF))
            && (tl || !self.has(feature::PA_TL))
            && c.modes & !0x0F == 0
            && types_allowed(lf, tl).is_none_or(|v| v.contains(&c.covering_type))
            && end_products_allowed(lf, tl).is_none_or(|v| v.contains(&c.end_product_type));
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        if !self.present(attribute) {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        Ok(self.value(attribute))
    }

    fn write(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        if attribute != attr::MODE {
            return Err(Status::UNSUPPORTED_WRITE);
        }
        let v = super::uint(value)
            .and_then(|n| u8::try_from(n).ok())
            .ok_or(Status::CONSTRAINT_ERROR)?;
        // An unsupported or out-of-range bit (App 5.3.6.14).
        if v & !self.config.modes != 0 {
            return Err(Status::CONSTRAINT_ERROR);
        }
        // Calibration mode is left by calibrating (App 5.3.6.14.2).
        if self.mode & mode::CALIBRATION_MODE != 0 && v & mode::CALIBRATION_MODE == 0 {
            return Err(Status::FAILURE);
        }
        self.tracked(out, |s| s.mode = v);
        Ok(())
    }

    fn invoke(&mut self, command: u32, fields: &Value, _call: &Call, out: &mut Out) -> Invoked {
        // Maintenance mode: no movement (App 5.3.6.14.3).
        if self.mode & mode::MAINTENANCE_MODE != 0 {
            return status(Status::BUSY);
        }
        match command {
            cmd::UP_OR_OPEN => self.open_or_close(false, out),
            cmd::DOWN_OR_CLOSE => self.open_or_close(true, out),
            cmd::STOP_MOTION => {
                self.tracked(out, |s| {
                    if s.lift_aware() {
                        s.lift.target = s.lift.current;
                    }
                    if s.tilt_aware() {
                        s.tilt.target = s.tilt.current;
                    }
                });
                out.effects.push(Effect::WindowCovering(Motion::Stop));
            }
            cmd::GO_TO_LIFT_PERCENTAGE | cmd::GO_TO_TILT_PERCENTAGE => {
                let lift = command == cmd::GO_TO_LIFT_PERCENTAGE;
                let (has, aware) = if lift {
                    (self.has(feature::LF), self.lift_aware())
                } else {
                    (self.has(feature::TL), self.tilt_aware())
                };
                if !has {
                    return status(Status::UNSUPPORTED_COMMAND);
                }
                let Some(v) = crate::fields::uint(fields, 0)
                    .and_then(|n| u16::try_from(n).ok())
                    .filter(|n| *n <= 10_000)
                else {
                    return status(Status::CONSTRAINT_ERROR);
                };
                if !aware {
                    // Zero opens, anything else closes (App 5.3.7.4,
                    // 5.3.7.5).
                    self.open_or_close(v != 0, out);
                } else {
                    self.tracked(out, |s| {
                        let axis = if lift { &mut s.lift } else { &mut s.tilt };
                        axis.target = Some(v);
                    });
                    out.effects.push(Effect::WindowCovering(if lift {
                        Motion::Lift(v)
                    } else {
                        Motion::Tilt(v)
                    }));
                }
            }
            _ => return status(Status::UNSUPPORTED_COMMAND),
        }
        status(Status::SUCCESS)
    }

    /// What the thing reports: its positions (in 0.01% or whole percent),
    /// its movement for an axis that is not position aware (the Lift and
    /// Tilt bits of OperationalStatus), ConfigStatus's Operational and
    /// encoder bits, Mode (a calibration finished, say), SafetyStatus and
    /// the actuation counts.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        let allowed =
            match attribute {
                // Either form of a position, whether or not the cluster has
                // the percentage attribute.
                attr::CURRENT_POSITION_LIFT_PERCENT100THS
                | attr::CURRENT_POSITION_LIFT_PERCENTAGE => self.lift_aware(),
                attr::CURRENT_POSITION_TILT_PERCENT100THS
                | attr::CURRENT_POSITION_TILT_PERCENTAGE => self.tilt_aware(),
                // A following device's targets are those the thing took.
                attr::TARGET_POSITION_LIFT_PERCENT100THS => self.follows && self.lift_aware(),
                attr::TARGET_POSITION_TILT_PERCENT100THS => self.follows && self.tilt_aware(),
                attr::OPERATIONAL_STATUS | attr::CONFIG_STATUS | attr::MODE => true,
                attr::SAFETY_STATUS
                | attr::NUMBER_OF_ACTUATIONS_LIFT
                | attr::NUMBER_OF_ACTUATIONS_TILT => self.present(attribute),
                _ => false,
            };
        if !allowed {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        let n = super::nullable(value).ok_or(Status::INVALID_DATA_TYPE)?;
        let position = |scale: u64| -> Result<Option<u16>, Status> {
            match n {
                None => Ok(None),
                Some(v) => v
                    .checked_mul(scale)
                    .filter(|v| *v <= 10_000)
                    .map(|v| Some(v as u16))
                    .ok_or(Status::CONSTRAINT_ERROR),
            }
        };
        let plain = |max: u64| n.filter(|v| *v <= max).ok_or(Status::CONSTRAINT_ERROR);
        match attribute {
            attr::CURRENT_POSITION_LIFT_PERCENT100THS | attr::CURRENT_POSITION_LIFT_PERCENTAGE => {
                let scale = if attribute == attr::CURRENT_POSITION_LIFT_PERCENTAGE {
                    100
                } else {
                    1
                };
                let p = position(scale)?;
                self.tracked(out, |s| s.lift.current = p);
            }
            attr::CURRENT_POSITION_TILT_PERCENT100THS | attr::CURRENT_POSITION_TILT_PERCENTAGE => {
                let scale = if attribute == attr::CURRENT_POSITION_TILT_PERCENTAGE {
                    100
                } else {
                    1
                };
                let p = position(scale)?;
                self.tracked(out, |s| s.tilt.current = p);
            }
            attr::TARGET_POSITION_LIFT_PERCENT100THS => {
                let p = position(1)?;
                self.tracked(out, |s| s.lift.target = p);
                return Ok(());
            }
            attr::TARGET_POSITION_TILT_PERCENT100THS => {
                let p = position(1)?;
                self.tracked(out, |s| s.tilt.target = p);
                return Ok(());
            }
            attr::OPERATIONAL_STATUS => {
                let v = plain(63)? as u8;
                let (lift, tilt) = (v >> 2 & 3, v >> 4 & 3);
                if lift == 3 || tilt == 3 {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.tracked(out, |s| {
                    s.lift.reported = lift;
                    s.tilt.reported = tilt;
                });
                return Ok(());
            }
            attr::CONFIG_STATUS => {
                let v = plain(0x7F)? as u8;
                self.tracked(out, |s| s.config_status = v & REPORTABLE_CONFIG);
            }
            attr::MODE => {
                let v = plain(0x0F)? as u8;
                if v & !self.config.modes != 0 {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.tracked(out, |s| s.mode = v);
            }
            attr::SAFETY_STATUS => {
                let v = plain(0x0FFF)? as u16;
                self.tracked(out, |s| s.safety = v);
                return Ok(());
            }
            attr::NUMBER_OF_ACTUATIONS_LIFT => {
                let v = plain(u16::MAX.into())? as u16;
                self.tracked(out, |s| s.lift.actuations = v);
            }
            attr::NUMBER_OF_ACTUATIONS_TILT => {
                let v = plain(u16::MAX.into())? as u16;
                self.tracked(out, |s| s.tilt.actuations = v);
            }
            _ => return Err(Status::UNSUPPORTED_WRITE),
        }
        out.persist = true;
        Ok(())
    }

    fn follow_reports(&mut self) {
        self.follows = true;
    }

    fn save(&self) -> Option<Value> {
        let opt = |v: Option<u16>| v.map_or(Value::Null, |n| Value::Unsigned(n.into()));
        Some(Value::Structure(vec![
            ctx(0, opt(self.lift.current)),
            ctx(1, opt(self.tilt.current)),
            ctx(2, Value::Unsigned(self.mode.into())),
            ctx(3, Value::Unsigned(self.config_status.into())),
            ctx(4, Value::Unsigned(self.lift.actuations.into())),
            ctx(5, Value::Unsigned(self.tilt.actuations.into())),
        ]))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let pos = |i: u8| match crate::fields::get(saved, i) {
            Some(Value::Unsigned(n)) if *n <= 10_000 => Some(Some(*n as u16)),
            Some(Value::Null) => Some(None),
            _ => None,
        };
        if let Some(p) = pos(0) {
            self.lift.current = p;
        }
        if let Some(p) = pos(1) {
            self.tilt.current = p;
        }
        if let Some(m) =
            crate::fields::uint(saved, 2).filter(|m| *m & !u64::from(self.config.modes) == 0)
        {
            self.mode = m as u8;
        }
        if let Some(c) = crate::fields::uint(saved, 3) {
            self.config_status = c as u8 & REPORTABLE_CONFIG;
        }
        if let Some(n) = crate::fields::uint(saved, 4).and_then(|n| u16::try_from(n).ok()) {
            self.lift.actuations = n;
        }
        if let Some(n) = crate::fields::uint(saved, 5).and_then(|n| u16::try_from(n).ok()) {
            self.tilt.actuations = n;
        }
        // A target is the request of a running movement; after a restart
        // there is none (null, App 5.3.6 note 2).
        Ok(())
    }
}

impl super::Device {
    /// With a Window Covering cluster (App 5.3).
    pub fn with_window_covering(self, config: Config) -> Self {
        self.with_part(WindowCovering::new(config))
    }
}
