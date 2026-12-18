//! The Color Control cluster (App 3.2).
//!
//! The color is kept on five axes, each with its own motion: the hue (in
//! EnhancedCurrentHue units, so that CurrentHue and EnhancedCurrentHue
//! are one value at two precisions, App 3.2.7.12), the saturation, x, y
//! and the color temperature. Hue and saturation move independently (App
//! 3.2.5.2). A command in another color mode starts from the current
//! color converted into its own (App 3.2.8.2): through CIE 1931 xy, with
//! hue and saturation taken as HSV over the sRGB primaries (App 3.2), a
//! temperature placed on the Planckian locus and xy taken back to a
//! temperature by McCamy's approximation.

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, InstanceConfig, Privilege,
    Response, quality,
};
use weft_im::model::conformance::Value as CValue;
use weft_im::model::types::{Bit, Constraint, DataType, EnumValue, Field, Kind, t};
use weft_tlv::Value;

use super::{Call, Device, Effect, Out, ctx, status};
use crate::clusters::{enum8, ev, f};
use crate::fields;

/// Cluster ID.
pub const ID: u32 = 0x0300;
/// ClusterRevision (App 3.2.1).
pub const REVISION: u16 = 9;

/// Feature bits (App 3.2.4).
pub mod feature {
    /// HueSaturation.
    pub const HS: u32 = 1 << 0;
    /// EnhancedHue.
    pub const EHUE: u32 = 1 << 1;
    /// ColorLoop.
    pub const CL: u32 = 1 << 2;
    /// XY.
    pub const XY: u32 = 1 << 3;
    /// ColorTemperature.
    pub const CT: u32 = 1 << 4;
}

/// Attribute IDs (App 3.2.7).
pub mod attr {
    #![allow(missing_docs)]
    pub const CURRENT_HUE: u32 = 0x0000;
    pub const CURRENT_SATURATION: u32 = 0x0001;
    pub const REMAINING_TIME: u32 = 0x0002;
    pub const CURRENT_X: u32 = 0x0003;
    pub const CURRENT_Y: u32 = 0x0004;
    pub const DRIFT_COMPENSATION: u32 = 0x0005;
    pub const COMPENSATION_TEXT: u32 = 0x0006;
    pub const COLOR_TEMPERATURE_MIREDS: u32 = 0x0007;
    pub const COLOR_MODE: u32 = 0x0008;
    pub const OPTIONS: u32 = 0x000F;
    pub const NUMBER_OF_PRIMARIES: u32 = 0x0010;
    /// Primary n's X (n from 1 to 6); Y and Intensity follow it.
    pub const fn primary_x(n: u8) -> u32 {
        match n {
            1 => 0x0011,
            2 => 0x0015,
            3 => 0x0019,
            4 => 0x0020,
            5 => 0x0024,
            _ => 0x0028,
        }
    }
    pub const WHITE_POINT_X: u32 = 0x0030;
    pub const WHITE_POINT_Y: u32 = 0x0031;
    pub const COLOR_POINT_RX: u32 = 0x0032;
    pub const COLOR_POINT_RY: u32 = 0x0033;
    pub const COLOR_POINT_R_INTENSITY: u32 = 0x0034;
    pub const COLOR_POINT_GX: u32 = 0x0036;
    pub const COLOR_POINT_GY: u32 = 0x0037;
    pub const COLOR_POINT_G_INTENSITY: u32 = 0x0038;
    pub const COLOR_POINT_BX: u32 = 0x003A;
    pub const COLOR_POINT_BY: u32 = 0x003B;
    pub const COLOR_POINT_B_INTENSITY: u32 = 0x003C;
    pub const ENHANCED_CURRENT_HUE: u32 = 0x4000;
    pub const ENHANCED_COLOR_MODE: u32 = 0x4001;
    pub const COLOR_LOOP_ACTIVE: u32 = 0x4002;
    pub const COLOR_LOOP_DIRECTION: u32 = 0x4003;
    pub const COLOR_LOOP_TIME: u32 = 0x4004;
    pub const COLOR_LOOP_START_ENHANCED_HUE: u32 = 0x4005;
    pub const COLOR_LOOP_STORED_ENHANCED_HUE: u32 = 0x4006;
    pub const COLOR_CAPABILITIES: u32 = 0x400A;
    pub const COLOR_TEMP_PHYSICAL_MIN_MIREDS: u32 = 0x400B;
    pub const COLOR_TEMP_PHYSICAL_MAX_MIREDS: u32 = 0x400C;
    pub const COUPLE_COLOR_TEMP_TO_LEVEL_MIN_MIREDS: u32 = 0x400D;
    pub const START_UP_COLOR_TEMPERATURE_MIREDS: u32 = 0x4010;
}

/// Command IDs (App 3.2.8).
pub mod cmd {
    #![allow(missing_docs)]
    pub const MOVE_TO_HUE: u32 = 0x00;
    pub const MOVE_HUE: u32 = 0x01;
    pub const STEP_HUE: u32 = 0x02;
    pub const MOVE_TO_SATURATION: u32 = 0x03;
    pub const MOVE_SATURATION: u32 = 0x04;
    pub const STEP_SATURATION: u32 = 0x05;
    pub const MOVE_TO_HUE_AND_SATURATION: u32 = 0x06;
    pub const MOVE_TO_COLOR: u32 = 0x07;
    pub const MOVE_COLOR: u32 = 0x08;
    pub const STEP_COLOR: u32 = 0x09;
    pub const MOVE_TO_COLOR_TEMPERATURE: u32 = 0x0A;
    pub const ENHANCED_MOVE_TO_HUE: u32 = 0x40;
    pub const ENHANCED_MOVE_HUE: u32 = 0x41;
    pub const ENHANCED_STEP_HUE: u32 = 0x42;
    pub const ENHANCED_MOVE_TO_HUE_AND_SATURATION: u32 = 0x43;
    pub const COLOR_LOOP_SET: u32 = 0x44;
    pub const STOP_MOVE_STEP: u32 = 0x47;
    pub const MOVE_COLOR_TEMPERATURE: u32 = 0x4B;
    pub const STEP_COLOR_TEMPERATURE: u32 = 0x4C;
}

/// EnhancedColorModeEnum (App 3.2.6.6); ColorModeEnum is its first three.
pub mod mode {
    /// CurrentHueAndCurrentSaturation.
    pub const HS: u8 = 0;
    /// CurrentXAndCurrentY.
    pub const XY: u8 = 1;
    /// ColorTemperatureMireds.
    pub const CT: u8 = 2;
    /// EnhancedCurrentHueAndCurrentSaturation.
    pub const EHS: u8 = 3;
}

/// OptionsBitmap (App 3.2.6.2).
pub mod options {
    /// ExecuteIfOff.
    pub const EXECUTE_IF_OFF: u8 = 1 << 0;
}

/// UpdateFlagsBitmap (App 3.2.6.3).
pub mod update {
    #![allow(missing_docs)]
    pub const ACTION: u8 = 1 << 0;
    pub const DIRECTION: u8 = 1 << 1;
    pub const TIME: u8 = 1 << 2;
    pub const START_HUE: u8 = 1 << 3;
}

static FEATURES: [FeatureDef; 5] = [
    FeatureDef {
        bit: 0,
        code: "HS",
        name: "HueSaturation",
        conformance: "EHUE, O",
    },
    FeatureDef {
        bit: 1,
        code: "EHUE",
        name: "EnhancedHue",
        conformance: "CL, O",
    },
    FeatureDef {
        bit: 2,
        code: "CL",
        name: "ColorLoop",
        conformance: "O",
    },
    FeatureDef {
        bit: 3,
        code: "XY",
        name: "XY",
        conformance: "O",
    },
    FeatureDef {
        bit: 4,
        code: "CT",
        name: "ColorTemperature",
        conformance: "O",
    },
];

const fn ty(kind: Kind, nullable: bool, constraint: Constraint) -> DataType {
    DataType {
        kind,
        nullable,
        constraint,
    }
}

static CAPABILITY_BITS: [Bit; 5] = [
    Bit {
        bit: 0,
        width: 1,
        name: "HueSaturation",
        conformance: "HS",
    },
    Bit {
        bit: 1,
        width: 1,
        name: "EnhancedHue",
        conformance: "EHUE",
    },
    Bit {
        bit: 2,
        width: 1,
        name: "ColorLoop",
        conformance: "CL",
    },
    Bit {
        bit: 3,
        width: 1,
        name: "XY",
        conformance: "XY",
    },
    Bit {
        bit: 4,
        width: 1,
        name: "ColorTemperature",
        conformance: "CT",
    },
];
static CAPABILITIES: DataType = ty(
    Kind::Bitmap {
        bytes: 2,
        bits: &CAPABILITY_BITS,
    },
    false,
    Constraint::Max(0x1F),
);
static OPTION_BITS: [Bit; 1] = [Bit {
    bit: 0,
    width: 1,
    name: "ExecuteIfOff",
    conformance: "M",
}];
static OPTIONS: DataType = ty(
    Kind::Bitmap {
        bytes: 1,
        bits: &OPTION_BITS,
    },
    false,
    Constraint::Desc,
);
static UPDATE_BITS: [Bit; 4] = [
    Bit {
        bit: 0,
        width: 1,
        name: "UpdateAction",
        conformance: "M",
    },
    Bit {
        bit: 1,
        width: 1,
        name: "UpdateDirection",
        conformance: "M",
    },
    Bit {
        bit: 2,
        width: 1,
        name: "UpdateTime",
        conformance: "M",
    },
    Bit {
        bit: 3,
        width: 1,
        name: "UpdateStartHue",
        conformance: "M",
    },
];
static UPDATE_FLAGS: DataType = ty(
    Kind::Bitmap {
        bytes: 1,
        bits: &UPDATE_BITS,
    },
    false,
    Constraint::All,
);

static DRIFT_VALUES: [EnumValue; 5] = [
    ev(0, "None", "M"),
    ev(1, "OtherOrUnknown", "M"),
    ev(2, "TemperatureMonitoring", "M"),
    ev(3, "OpticalLuminanceMonitoringAndFeedback", "M"),
    ev(4, "OpticalColorMonitoringAndFeedback", "M"),
];
static DRIFT: DataType = enum8(&DRIFT_VALUES);
static MODE_VALUES: [EnumValue; 3] = [
    ev(0, "CurrentHueAndCurrentSaturation", "M"),
    ev(1, "CurrentXAndCurrentY", "M"),
    ev(2, "ColorTemperatureMireds", "M"),
];
static MODE: DataType = enum8(&MODE_VALUES);
static ENHANCED_MODE_VALUES: [EnumValue; 4] = [
    ev(0, "CurrentHueAndCurrentSaturation", "M"),
    ev(1, "CurrentXAndCurrentY", "M"),
    ev(2, "ColorTemperatureMireds", "M"),
    ev(3, "EnhancedCurrentHueAndCurrentSaturation", "M"),
];
static ENHANCED_MODE: DataType = enum8(&ENHANCED_MODE_VALUES);
static DIRECTION_VALUES: [EnumValue; 4] = [
    ev(0, "Shortest", "M"),
    ev(1, "Longest", "M"),
    ev(2, "Up", "M"),
    ev(3, "Down", "M"),
];
static DIRECTION: DataType = enum8(&DIRECTION_VALUES);
static MOVE_MODE_VALUES: [EnumValue; 3] =
    [ev(0, "Stop", "M"), ev(1, "Up", "M"), ev(3, "Down", "M")];
static MOVE_MODE: DataType = enum8(&MOVE_MODE_VALUES);
static STEP_MODE_VALUES: [EnumValue; 2] = [ev(1, "Up", "M"), ev(3, "Down", "M")];
static STEP_MODE: DataType = enum8(&STEP_MODE_VALUES);
static LOOP_ACTION_VALUES: [EnumValue; 3] = [
    ev(0, "Deactivate", "M"),
    ev(1, "ActivateFromColorLoopStartEnhancedHue", "M"),
    ev(2, "ActivateFromEnhancedCurrentHue", "M"),
];
static LOOP_ACTION: DataType = enum8(&LOOP_ACTION_VALUES);
static LOOP_DIRECTION_VALUES: [EnumValue; 2] = [ev(0, "Decrement", "M"), ev(1, "Increment", "M")];
static LOOP_DIRECTION: DataType = enum8(&LOOP_DIRECTION_VALUES);

static U8_254: DataType = ty(Kind::UInt(1), false, Constraint::Max(254));
static U16_65534: DataType = ty(Kind::UInt(2), false, Constraint::Max(65534));
static U16_65279: DataType = ty(Kind::UInt(2), false, Constraint::Max(65279));
static PRIMARIES: DataType = ty(Kind::UInt(1), true, Constraint::Max(6));
static INTENSITY: DataType = ty(Kind::UInt(1), true, Constraint::All);
static TEXT: DataType = ty(Kind::String(None), false, Constraint::Max(254));
static LOOP_ACTIVE: DataType = ty(Kind::UInt(1), false, Constraint::Max(1));
static PHYSICAL_MIN: DataType = ty(Kind::UInt(2), false, Constraint::Range(1, 65279));
static COUPLE_MIN: DataType = ty(Kind::UInt(2), false, Constraint::Desc);
static START_UP: DataType = ty(Kind::UInt(2), true, Constraint::Range(1, 65279));

const N: u16 = quality::NON_VOLATILE;
const Q: u16 = quality::QUIETER_REPORTING;
const S: u16 = quality::SCENE;
const FX: u16 = quality::FIXED;

macro_rules! primary {
    ($n:literal, $x:literal, $y:literal, $i:literal, $c:literal) => {
        [
            AttributeDef::ro($x, concat!("Primary", $n, "X"), &U16_65279, $c).q(FX),
            AttributeDef::ro($y, concat!("Primary", $n, "Y"), &U16_65279, $c).q(FX),
            AttributeDef::ro($i, concat!("Primary", $n, "Intensity"), &INTENSITY, $c).q(FX),
        ]
    };
}

const P1: [AttributeDef; 3] = primary!(1, 0x0011, 0x0012, 0x0013, "NumberOfPrimaries > 0, O");
const P2: [AttributeDef; 3] = primary!(2, 0x0015, 0x0016, 0x0017, "NumberOfPrimaries > 1, O");
const P3: [AttributeDef; 3] = primary!(3, 0x0019, 0x001A, 0x001B, "NumberOfPrimaries > 2, O");
const P4: [AttributeDef; 3] = primary!(4, 0x0020, 0x0021, 0x0022, "NumberOfPrimaries > 3, O");
const P5: [AttributeDef; 3] = primary!(5, 0x0024, 0x0025, 0x0026, "NumberOfPrimaries > 4, O");
const P6: [AttributeDef; 3] = primary!(6, 0x0028, 0x0029, 0x002A, "NumberOfPrimaries > 5, O");

static ATTRIBUTES: [AttributeDef; 52] = [
    AttributeDef::ro(attr::CURRENT_HUE, "CurrentHue", &U8_254, "HS").q(N | Q),
    AttributeDef::ro(attr::CURRENT_SATURATION, "CurrentSaturation", &U8_254, "HS").q(S | N | Q),
    AttributeDef::ro(attr::REMAINING_TIME, "RemainingTime", &U16_65534, "O").q(Q),
    AttributeDef::ro(attr::CURRENT_X, "CurrentX", &U16_65279, "XY").q(S | N | Q),
    AttributeDef::ro(attr::CURRENT_Y, "CurrentY", &U16_65279, "XY").q(S | N | Q),
    AttributeDef::ro(attr::DRIFT_COMPENSATION, "DriftCompensation", &DRIFT, "O"),
    AttributeDef::ro(attr::COMPENSATION_TEXT, "CompensationText", &TEXT, "O"),
    AttributeDef::ro(
        attr::COLOR_TEMPERATURE_MIREDS,
        "ColorTemperatureMireds",
        &U16_65279,
        "CT",
    )
    .q(S | N | Q),
    AttributeDef::ro(attr::COLOR_MODE, "ColorMode", &MODE, "M").q(N),
    AttributeDef::rw(attr::OPTIONS, "Options", &OPTIONS, "M"),
    AttributeDef::ro(
        attr::NUMBER_OF_PRIMARIES,
        "NumberOfPrimaries",
        &PRIMARIES,
        "M",
    )
    .q(FX),
    P1[0],
    P1[1],
    P1[2],
    P2[0],
    P2[1],
    P2[2],
    P3[0],
    P3[1],
    P3[2],
    P4[0],
    P4[1],
    P4[2],
    P5[0],
    P5[1],
    P5[2],
    P6[0],
    P6[1],
    P6[2],
    AttributeDef::ro(attr::WHITE_POINT_X, "WhitePointX", &U16_65279, "O"),
    AttributeDef::ro(attr::WHITE_POINT_Y, "WhitePointY", &U16_65279, "O"),
    AttributeDef::ro(attr::COLOR_POINT_RX, "ColorPointRX", &U16_65279, "O"),
    AttributeDef::ro(attr::COLOR_POINT_RY, "ColorPointRY", &U16_65279, "O"),
    AttributeDef::ro(
        attr::COLOR_POINT_R_INTENSITY,
        "ColorPointRIntensity",
        &INTENSITY,
        "O",
    ),
    AttributeDef::ro(attr::COLOR_POINT_GX, "ColorPointGX", &U16_65279, "O"),
    AttributeDef::ro(attr::COLOR_POINT_GY, "ColorPointGY", &U16_65279, "O"),
    AttributeDef::ro(
        attr::COLOR_POINT_G_INTENSITY,
        "ColorPointGIntensity",
        &INTENSITY,
        "O",
    ),
    AttributeDef::ro(attr::COLOR_POINT_BX, "ColorPointBX", &U16_65279, "O"),
    AttributeDef::ro(attr::COLOR_POINT_BY, "ColorPointBY", &U16_65279, "O"),
    AttributeDef::ro(
        attr::COLOR_POINT_B_INTENSITY,
        "ColorPointBIntensity",
        &INTENSITY,
        "O",
    ),
    AttributeDef::ro(
        attr::ENHANCED_CURRENT_HUE,
        "EnhancedCurrentHue",
        &t::UINT16,
        "EHUE",
    )
    .q(N | Q | S),
    AttributeDef::ro(
        attr::ENHANCED_COLOR_MODE,
        "EnhancedColorMode",
        &ENHANCED_MODE,
        "M",
    )
    .q(N | S),
    AttributeDef::ro(
        attr::COLOR_LOOP_ACTIVE,
        "ColorLoopActive",
        &LOOP_ACTIVE,
        "CL",
    )
    .q(N | S),
    AttributeDef::ro(
        attr::COLOR_LOOP_DIRECTION,
        "ColorLoopDirection",
        &LOOP_DIRECTION,
        "CL",
    )
    .q(N | S),
    AttributeDef::ro(attr::COLOR_LOOP_TIME, "ColorLoopTime", &t::UINT16, "CL").q(N | S),
    AttributeDef::ro(
        attr::COLOR_LOOP_START_ENHANCED_HUE,
        "ColorLoopStartEnhancedHue",
        &t::UINT16,
        "CL",
    ),
    AttributeDef::ro(
        attr::COLOR_LOOP_STORED_ENHANCED_HUE,
        "ColorLoopStoredEnhancedHue",
        &t::UINT16,
        "CL",
    ),
    AttributeDef::ro(
        attr::COLOR_CAPABILITIES,
        "ColorCapabilities",
        &CAPABILITIES,
        "M",
    ),
    AttributeDef::ro(
        attr::COLOR_TEMP_PHYSICAL_MIN_MIREDS,
        "ColorTempPhysicalMinMireds",
        &PHYSICAL_MIN,
        "CT",
    ),
    AttributeDef::ro(
        attr::COLOR_TEMP_PHYSICAL_MAX_MIREDS,
        "ColorTempPhysicalMaxMireds",
        &U16_65279,
        "CT",
    ),
    AttributeDef::ro(
        attr::COUPLE_COLOR_TEMP_TO_LEVEL_MIN_MIREDS,
        "CoupleColorTempToLevelMinMireds",
        &COUPLE_MIN,
        "CT",
    ),
    AttributeDef::rw(
        attr::START_UP_COLOR_TEMPERATURE_MIREDS,
        "StartUpColorTemperatureMireds",
        &START_UP,
        "CT",
    )
    .q(N)
    .access(Some(Privilege::View), Some(Privilege::Manage)),
];

static TO_HUE: [Field; 5] = [
    f(0, "Hue", &U8_254, "M"),
    f(1, "Direction", &DIRECTION, "M"),
    f(2, "TransitionTime", &U16_65534, "M"),
    f(3, "OptionsMask", &OPTIONS, "M"),
    f(4, "OptionsOverride", &OPTIONS, "M"),
];
static MOVE_U8: [Field; 4] = [
    f(0, "MoveMode", &MOVE_MODE, "M"),
    f(1, "Rate", &t::UINT8, "M"),
    f(2, "OptionsMask", &OPTIONS, "M"),
    f(3, "OptionsOverride", &OPTIONS, "M"),
];
static STEP_U8: [Field; 5] = [
    f(0, "StepMode", &STEP_MODE, "M"),
    f(1, "StepSize", &t::UINT8, "M"),
    f(2, "TransitionTime", &t::UINT8, "M"),
    f(3, "OptionsMask", &OPTIONS, "M"),
    f(4, "OptionsOverride", &OPTIONS, "M"),
];
static TO_SATURATION: [Field; 4] = [
    f(0, "Saturation", &U8_254, "M"),
    f(1, "TransitionTime", &U16_65534, "M"),
    f(2, "OptionsMask", &OPTIONS, "M"),
    f(3, "OptionsOverride", &OPTIONS, "M"),
];
static TO_HUE_SATURATION: [Field; 5] = [
    f(0, "Hue", &U8_254, "M"),
    f(1, "Saturation", &U8_254, "M"),
    f(2, "TransitionTime", &U16_65534, "M"),
    f(3, "OptionsMask", &OPTIONS, "M"),
    f(4, "OptionsOverride", &OPTIONS, "M"),
];
static TO_COLOR: [Field; 5] = [
    f(0, "ColorX", &U16_65279, "M"),
    f(1, "ColorY", &U16_65279, "M"),
    f(2, "TransitionTime", &U16_65534, "M"),
    f(3, "OptionsMask", &OPTIONS, "M"),
    f(4, "OptionsOverride", &OPTIONS, "M"),
];
static MOVE_COLOR: [Field; 4] = [
    f(0, "RateX", &t::INT16, "M"),
    f(1, "RateY", &t::INT16, "M"),
    f(2, "OptionsMask", &OPTIONS, "M"),
    f(3, "OptionsOverride", &OPTIONS, "M"),
];
static STEP_COLOR: [Field; 5] = [
    f(0, "StepX", &t::INT16, "M"),
    f(1, "StepY", &t::INT16, "M"),
    f(2, "TransitionTime", &U16_65534, "M"),
    f(3, "OptionsMask", &OPTIONS, "M"),
    f(4, "OptionsOverride", &OPTIONS, "M"),
];
static TO_TEMPERATURE: [Field; 4] = [
    f(0, "ColorTemperatureMireds", &U16_65279, "M"),
    f(1, "TransitionTime", &U16_65534, "M"),
    f(2, "OptionsMask", &OPTIONS, "M"),
    f(3, "OptionsOverride", &OPTIONS, "M"),
];
static ENHANCED_TO_HUE: [Field; 5] = [
    f(0, "EnhancedHue", &t::UINT16, "M"),
    f(1, "Direction", &DIRECTION, "M"),
    f(2, "TransitionTime", &U16_65534, "M"),
    f(3, "OptionsMask", &OPTIONS, "M"),
    f(4, "OptionsOverride", &OPTIONS, "M"),
];
static MOVE_U16: [Field; 4] = [
    f(0, "MoveMode", &MOVE_MODE, "M"),
    f(1, "Rate", &t::UINT16, "M"),
    f(2, "OptionsMask", &OPTIONS, "M"),
    f(3, "OptionsOverride", &OPTIONS, "M"),
];
static ENHANCED_STEP: [Field; 5] = [
    f(0, "StepMode", &STEP_MODE, "M"),
    f(1, "StepSize", &t::UINT16, "M"),
    f(2, "TransitionTime", &U16_65534, "M"),
    f(3, "OptionsMask", &OPTIONS, "M"),
    f(4, "OptionsOverride", &OPTIONS, "M"),
];
static ENHANCED_TO_HUE_SATURATION: [Field; 5] = [
    f(0, "EnhancedHue", &t::UINT16, "M"),
    f(1, "Saturation", &U8_254, "M"),
    f(2, "TransitionTime", &U16_65534, "M"),
    f(3, "OptionsMask", &OPTIONS, "M"),
    f(4, "OptionsOverride", &OPTIONS, "M"),
];
static LOOP_SET: [Field; 7] = [
    f(0, "UpdateFlags", &UPDATE_FLAGS, "M"),
    f(1, "Action", &LOOP_ACTION, "M"),
    f(2, "Direction", &LOOP_DIRECTION, "M"),
    f(3, "Time", &t::UINT16, "M"),
    f(4, "StartHue", &t::UINT16, "M"),
    f(5, "OptionsMask", &OPTIONS, "M"),
    f(6, "OptionsOverride", &OPTIONS, "M"),
];
static STOP: [Field; 2] = [
    f(0, "OptionsMask", &OPTIONS, "M"),
    f(1, "OptionsOverride", &OPTIONS, "M"),
];
static MOVE_TEMPERATURE: [Field; 6] = [
    f(0, "MoveMode", &MOVE_MODE, "M"),
    f(1, "Rate", &t::UINT16, "M"),
    f(2, "ColorTemperatureMinimumMireds", &U16_65279, "M"),
    f(3, "ColorTemperatureMaximumMireds", &U16_65279, "M"),
    f(4, "OptionsMask", &OPTIONS, "M"),
    f(5, "OptionsOverride", &OPTIONS, "M"),
];
static STEP_TEMPERATURE: [Field; 7] = [
    f(0, "StepMode", &STEP_MODE, "M"),
    f(1, "StepSize", &t::UINT16, "M"),
    f(2, "TransitionTime", &U16_65534, "M"),
    f(3, "ColorTemperatureMinimumMireds", &U16_65279, "M"),
    f(4, "ColorTemperatureMaximumMireds", &U16_65279, "M"),
    f(5, "OptionsMask", &OPTIONS, "M"),
    f(6, "OptionsOverride", &OPTIONS, "M"),
];

const fn command(
    id: u32,
    name: &'static str,
    fields: &'static [Field],
    c: &'static str,
) -> CommandDef {
    CommandDef::request(id, name, Response::Status, fields, c)
}

static COMMANDS: [CommandDef; 19] = [
    command(cmd::MOVE_TO_HUE, "MoveToHue", &TO_HUE, "HS"),
    command(cmd::MOVE_HUE, "MoveHue", &MOVE_U8, "HS"),
    command(cmd::STEP_HUE, "StepHue", &STEP_U8, "HS"),
    command(
        cmd::MOVE_TO_SATURATION,
        "MoveToSaturation",
        &TO_SATURATION,
        "HS",
    ),
    command(cmd::MOVE_SATURATION, "MoveSaturation", &MOVE_U8, "HS"),
    command(cmd::STEP_SATURATION, "StepSaturation", &STEP_U8, "HS"),
    command(
        cmd::MOVE_TO_HUE_AND_SATURATION,
        "MoveToHueAndSaturation",
        &TO_HUE_SATURATION,
        "HS",
    ),
    command(cmd::MOVE_TO_COLOR, "MoveToColor", &TO_COLOR, "XY"),
    command(cmd::MOVE_COLOR, "MoveColor", &MOVE_COLOR, "XY"),
    command(cmd::STEP_COLOR, "StepColor", &STEP_COLOR, "XY"),
    command(
        cmd::MOVE_TO_COLOR_TEMPERATURE,
        "MoveToColorTemperature",
        &TO_TEMPERATURE,
        "CT",
    ),
    command(
        cmd::ENHANCED_MOVE_TO_HUE,
        "EnhancedMoveToHue",
        &ENHANCED_TO_HUE,
        "EHUE",
    ),
    command(cmd::ENHANCED_MOVE_HUE, "EnhancedMoveHue", &MOVE_U16, "EHUE"),
    command(
        cmd::ENHANCED_STEP_HUE,
        "EnhancedStepHue",
        &ENHANCED_STEP,
        "EHUE",
    ),
    command(
        cmd::ENHANCED_MOVE_TO_HUE_AND_SATURATION,
        "EnhancedMoveToHueAndSaturation",
        &ENHANCED_TO_HUE_SATURATION,
        "EHUE",
    ),
    command(cmd::COLOR_LOOP_SET, "ColorLoopSet", &LOOP_SET, "CL"),
    command(cmd::STOP_MOVE_STEP, "StopMoveStep", &STOP, "HS | XY | CT"),
    command(
        cmd::MOVE_COLOR_TEMPERATURE,
        "MoveColorTemperature",
        &MOVE_TEMPERATURE,
        "CT",
    ),
    command(
        cmd::STEP_COLOR_TEMPERATURE,
        "StepColorTemperature",
        &STEP_TEMPERATURE,
        "CT",
    ),
];

/// The cluster definition (App 3.2).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Color Control",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// A chromaticity, in CurrentX and CurrentY units (x = X / 65536, App
/// 3.2.7.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Point {
    /// x.
    pub x: u16,
    /// y.
    pub y: u16,
}

/// A color primary or color point with its intensity; `None` is null
/// (App 3.2.7.27, 3.2.7.33).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Primary {
    /// Its chromaticity.
    pub point: Point,
    /// Its intensity, null when not available.
    pub intensity: Option<u8>,
}

/// The color temperatures the thing supports (App 3.2.7.20 to 3.2.7.22),
/// in mireds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Temperatures {
    /// ColorTempPhysicalMinMireds.
    pub physical_min: u16,
    /// ColorTempPhysicalMaxMireds.
    pub physical_max: u16,
    /// CoupleColorTempToLevelMinMireds.
    pub couple_min: u16,
}

/// A Color Control cluster's configuration.
#[derive(Clone, Debug)]
pub struct Config {
    /// FeatureMap (see [`feature`]).
    pub features: u32,
    /// The temperatures, with the ColorTemperature feature.
    pub temperatures: Option<Temperatures>,
    /// NumberOfPrimaries and the primaries (App 3.2.7.24): `None` when the
    /// number is unknown.
    pub primaries: Option<Vec<Primary>>,
    /// WhitePointX and WhitePointY.
    pub white_point: Option<Point>,
    /// The red, green and blue color points, all or none (App 3.2.7.34).
    pub color_points: Option<[Primary; 3]>,
    /// DriftCompensation and CompensationText.
    pub drift: Option<(u8, String)>,
    /// The color before anything is known or saved: its EnhancedColorMode
    /// and the values of each mode.
    pub mode: u8,
    /// EnhancedCurrentHue.
    pub hue: u16,
    /// CurrentSaturation.
    pub saturation: u8,
    /// CurrentX and CurrentY.
    pub xy: Point,
    /// ColorTemperatureMireds.
    pub mireds: u16,
}

impl Config {
    /// An extended color light's (Device Library 4.4): hue and saturation,
    /// enhanced hue, the color loop, xy and color temperature from 153 to
    /// 500 mireds (6536 K to 2000 K), starting warm white.
    pub fn extended_color() -> Self {
        Self {
            features: feature::HS | feature::EHUE | feature::CL | feature::XY | feature::CT,
            temperatures: Some(Temperatures {
                physical_min: 153,
                physical_max: 500,
                couple_min: 153,
            }),
            primaries: Some(Vec::new()),
            white_point: None,
            color_points: None,
            drift: None,
            mode: mode::CT,
            hue: 0,
            saturation: 0,
            xy: Point {
                x: 0x7A3E,
                y: 0x6A87,
            },
            mireds: 370,
        }
    }

    /// A color temperature light's (Device Library 4.3): color temperature
    /// only.
    pub fn color_temperature(physical_min: u16, physical_max: u16) -> Self {
        Self {
            features: feature::CT,
            temperatures: Some(Temperatures {
                physical_min,
                physical_max,
                couple_min: physical_min,
            }),
            mireds: physical_max.min(370).max(physical_min),
            ..Self::extended_color()
        }
    }
}

/// What the thing is to do to its color.
#[derive(Clone, Debug, PartialEq)]
pub enum ColorEffect {
    /// Move to a hue, a saturation or both over `transition_ms`; the other
    /// stays as it is.
    HueSaturation {
        /// EnhancedCurrentHue to reach.
        hue: Option<u16>,
        /// CurrentSaturation to reach.
        saturation: Option<u8>,
        /// The time to take, in milliseconds.
        transition_ms: u32,
    },
    /// Keep moving the hue round the circle, `per_second` EnhancedHue
    /// units each second, down when negative.
    HueMove {
        /// The rate.
        per_second: i32,
    },
    /// Move to a chromaticity.
    Xy {
        /// The target.
        point: Point,
        /// The time to take, in milliseconds.
        transition_ms: u32,
    },
    /// Move to a color temperature, in mireds.
    Temperature {
        /// The target.
        mireds: u16,
        /// The time to take, in milliseconds.
        transition_ms: u32,
    },
    /// Start or stop the color loop (App 3.2.8.19).
    Loop {
        /// Whether it runs.
        active: bool,
        /// Up the hue circle, or down.
        increment: bool,
        /// Seconds for the full circle.
        time_s: u16,
        /// The EnhancedCurrentHue it starts from, or comes back to.
        hue: u16,
    },
}

/// The hue circle, in EnhancedCurrentHue units: the color loop cycles
/// through 0 to 65534 (App 3.2.7.16).
const CIRCLE: f64 = 65535.0;
const XY_MAX: f64 = 65279.0;
/// RemainingTime of a move without an end.
const UNENDING: u16 = 65534;

#[derive(Clone, Copy, Debug)]
enum Motion {
    /// From `from` by `delta` (round the circle for the hue) to `to`.
    To {
        from: f64,
        delta: f64,
        to: f64,
        start: u64,
        end: u64,
    },
    /// Round the hue circle without end.
    Wrap { from: f64, per_ms: f64, start: u64 },
}

/// One value of the color and its motion.
#[derive(Clone, Debug)]
struct Axis {
    value: f64,
    motion: Option<Motion>,
    wraps: bool,
    attrs: &'static [u32],
    last_mark: Option<u64>,
    held_mark: Option<u64>,
}

static HUE_ATTRS: [u32; 2] = [attr::CURRENT_HUE, attr::ENHANCED_CURRENT_HUE];
static SAT_ATTRS: [u32; 1] = [attr::CURRENT_SATURATION];
static X_ATTRS: [u32; 1] = [attr::CURRENT_X];
static Y_ATTRS: [u32; 1] = [attr::CURRENT_Y];
static CT_ATTRS: [u32; 1] = [attr::COLOR_TEMPERATURE_MIREDS];

impl Axis {
    fn new(value: f64, wraps: bool, attrs: &'static [u32]) -> Self {
        Self {
            value,
            motion: None,
            wraps,
            attrs,
            last_mark: None,
            held_mark: None,
        }
    }

    fn at(&self, now: u64) -> f64 {
        match self.motion {
            None => self.value,
            Some(Motion::To {
                from,
                delta,
                to,
                start,
                end,
            }) => {
                if now >= end || end <= start {
                    return to;
                }
                let v = from + delta * (now.saturating_sub(start)) as f64 / (end - start) as f64;
                if self.wraps { v.rem_euclid(CIRCLE) } else { v }
            }
            Some(Motion::Wrap {
                from,
                per_ms,
                start,
            }) => (from + per_ms * now.saturating_sub(start) as f64).rem_euclid(CIRCLE),
        }
    }

    /// The value the motion ends at; the current one for an unending one.
    fn target(&self, now: u64) -> f64 {
        match self.motion {
            Some(Motion::To { to, .. }) => to,
            _ => self.at(now),
        }
    }

    fn end(&self) -> Option<u64> {
        match self.motion {
            Some(Motion::To { end, .. }) => Some(end),
            _ => None,
        }
    }

    fn moving(&self, now: u64) -> bool {
        match self.motion {
            Some(Motion::To { end, .. }) => end > now,
            Some(Motion::Wrap { .. }) => true,
            None => false,
        }
    }

    fn mark(&mut self, now: u64, force: bool, out: &mut Out) {
        if force || self.last_mark.is_none_or(|l| now >= l + 1000) {
            for a in self.attrs {
                out.changed.push((ID, *a));
            }
            self.last_mark = Some(now);
            self.held_mark = None;
        } else if self.held_mark.is_none() {
            self.held_mark = self.last_mark.map(|l| l + 1000);
        }
    }

    /// Sets the value at once.
    fn set(&mut self, v: f64, now: u64, out: &mut Out) {
        let was = self.at(now);
        let moving = self.motion.is_some();
        self.motion = None;
        self.value = v;
        if moving || (was - v).abs() >= 0.5 {
            self.mark(now, true, out);
        }
    }

    /// Moves to `to` by `delta` over `ms`, from where it is.
    fn go(&mut self, to: f64, delta: f64, ms: u64, now: u64, out: &mut Out) {
        let from = self.at(now);
        if ms == 0 || delta == 0.0 {
            self.set(to, now, out);
            return;
        }
        self.motion = Some(Motion::To {
            from,
            delta,
            to,
            start: now,
            end: now + ms,
        });
        self.value = to;
        self.mark(now, false, out);
    }

    /// Moves straight to `to` over `ms`.
    fn go_to(&mut self, to: f64, ms: u64, now: u64, out: &mut Out) {
        let from = self.at(now);
        self.go(to, to - from, ms, now, out);
    }

    /// Moves towards `to` at `per_s` units a second, stopping there.
    fn go_at(&mut self, to: f64, per_s: f64, now: u64, out: &mut Out) {
        let from = self.at(now);
        let ms = ((to - from).abs() * 1000.0 / per_s).round() as u64;
        self.go(to, to - from, ms, now, out);
    }

    fn wrap(&mut self, per_s: f64, now: u64, out: &mut Out) {
        let from = self.at(now);
        self.motion = Some(Motion::Wrap {
            from,
            per_ms: per_s / 1000.0,
            start: now,
        });
        self.mark(now, false, out);
    }

    /// Stops where it is; true when it was moving.
    fn stop(&mut self, now: u64, out: &mut Out) -> bool {
        if !self.moving(now) {
            self.settle(now, out);
            return false;
        }
        self.value = self.at(now);
        self.motion = None;
        self.mark(now, true, out);
        true
    }

    /// Ends a motion that is over.
    fn settle(&mut self, now: u64, out: &mut Out) {
        if let Some(Motion::To { to, end, .. }) = self.motion
            && end <= now
        {
            self.value = to;
            self.motion = None;
            self.mark(now, true, out);
        }
    }

    fn next_due(&self) -> Option<u64> {
        let moving = self.motion.map(|m| {
            let start = match m {
                Motion::To { start, .. } | Motion::Wrap { start, .. } => start,
            };
            let next = self
                .last_mark
                .map_or(start + 1000, |l| l + 1000)
                .max(start + 1);
            match m {
                Motion::To { end, .. } => end.min(next),
                Motion::Wrap { .. } => next,
            }
        });
        [moving, self.held_mark].into_iter().flatten().min()
    }

    fn tick(&mut self, now: u64, out: &mut Out) {
        self.settle(now, out);
        if self.motion.is_some() {
            if self.last_mark.is_none_or(|m| now >= m + 1000) {
                self.mark(now, false, out);
            }
        } else if self.held_mark.is_some_and(|h| h <= now) {
            self.mark(now, true, out);
        }
    }
}

/// A Color Control cluster's state.
#[derive(Clone)]
pub struct Color {
    config: Config,
    hue: Axis,
    saturation: Axis,
    x: Axis,
    y: Axis,
    mireds: Axis,
    /// EnhancedColorMode; ColorMode follows it (App 3.2.7.13).
    mode: u8,
    options: u8,
    loop_active: bool,
    loop_increment: bool,
    loop_time: u16,
    loop_start: u16,
    loop_stored: u16,
    start_up: Option<u16>,
    /// When the transitions of the last command end: `Some(None)` for one
    /// without end (App 3.2.7.4).
    command_end: Option<Option<u64>>,
    remaining_reported: bool,
    /// When the thing's own transition ends, as it reported RemainingTime.
    reported_end: Option<u64>,
}

/// ColorMode for an EnhancedColorMode (App 3.2.7.13).
fn color_mode(enhanced: u8) -> u8 {
    if enhanced == mode::EHS {
        mode::HS
    } else {
        enhanced
    }
}

/// Rounds into a range.
fn clamp_round(v: f64, max: f64) -> f64 {
    v.round().clamp(0.0, max)
}

impl Color {
    pub(crate) fn new(config: Config) -> Self {
        let c = &config;
        Self {
            hue: Axis::new(c.hue.into(), true, &HUE_ATTRS),
            saturation: Axis::new(c.saturation.into(), false, &SAT_ATTRS),
            x: Axis::new(c.xy.x.into(), false, &X_ATTRS),
            y: Axis::new(c.xy.y.into(), false, &Y_ATTRS),
            mireds: Axis::new(c.mireds.into(), false, &CT_ATTRS),
            mode: c.mode,
            options: 0,
            loop_active: false,
            loop_increment: false,
            loop_time: 0,
            loop_start: 0,
            loop_stored: 0,
            start_up: None,
            command_end: None,
            remaining_reported: false,
            reported_end: None,
            config,
        }
    }

    fn has(&self, f: u32) -> bool {
        self.config.features & f != 0
    }

    fn physical(&self) -> (f64, f64) {
        self.config.temperatures.map_or((1.0, 65279.0), |t| {
            (t.physical_min.into(), t.physical_max.into())
        })
    }

    /// Whether a mode's feature is supported.
    fn supports(&self, m: u8) -> bool {
        match m {
            mode::HS => self.has(feature::HS),
            mode::EHS => self.has(feature::EHUE),
            mode::XY => self.has(feature::XY),
            mode::CT => self.has(feature::CT),
            _ => false,
        }
    }

    /// The settings the cluster allows (App 3.2.4, 3.2.7.20 to 3.2.7.24,
    /// 3.2.7.34).
    pub(crate) fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let ct = c.features & feature::CT != 0;
        let temps_ok = match c.temperatures {
            Some(t) => {
                ct && (1..=65279).contains(&t.physical_min)
                    && t.physical_min <= t.physical_max
                    && t.physical_max <= 65279
                    && (t.physical_min..=t.physical_max).contains(&t.couple_min)
                    && (t.physical_min..=t.physical_max).contains(&c.mireds)
            }
            None => !ct,
        };
        let xy_ok = |p: &Point| f64::from(p.x) <= XY_MAX && f64::from(p.y) <= XY_MAX;
        let ok = temps_ok
            && c.features & !0x1F == 0
            && self.supports(c.mode)
            && c.saturation <= 254
            && xy_ok(&c.xy)
            && c.primaries
                .as_ref()
                .is_none_or(|p| p.len() <= 6 && p.iter().all(|q| xy_ok(&q.point)))
            && c.white_point.as_ref().is_none_or(xy_ok)
            && c.color_points
                .as_ref()
                .is_none_or(|p| p.iter().all(|q| xy_ok(&q.point)))
            && c.drift
                .as_ref()
                .is_none_or(|(d, t)| *d <= 4 && t.len() <= 254);
        if ok { Ok(()) } else { Err(()) }
    }

    pub(crate) fn instance_config(&self) -> InstanceConfig {
        let c = &self.config;
        let mut i = InstanceConfig {
            feature_map: c.features,
            ..Default::default()
        };
        i.attributes.insert(attr::REMAINING_TIME);
        let n = c.primaries.as_ref().map(Vec::len);
        i.fixed_values.insert(
            "NumberOfPrimaries".into(),
            n.map_or(CValue::Null, |n| CValue::Number(n as i128)),
        );
        for k in 1..=n.unwrap_or(0) as u8 {
            let x = attr::primary_x(k);
            i.attributes.extend([x, x + 1, x + 2]);
        }
        if c.white_point.is_some() {
            i.attributes
                .extend([attr::WHITE_POINT_X, attr::WHITE_POINT_Y]);
        }
        if c.color_points.is_some() {
            i.attributes.extend([
                attr::COLOR_POINT_RX,
                attr::COLOR_POINT_RY,
                attr::COLOR_POINT_R_INTENSITY,
                attr::COLOR_POINT_GX,
                attr::COLOR_POINT_GY,
                attr::COLOR_POINT_G_INTENSITY,
                attr::COLOR_POINT_BX,
                attr::COLOR_POINT_BY,
                attr::COLOR_POINT_B_INTENSITY,
            ]);
        }
        if c.drift.is_some() {
            i.attributes
                .extend([attr::DRIFT_COMPENSATION, attr::COMPENSATION_TEXT]);
        }
        i
    }

    fn hue8(ehue: f64) -> u64 {
        (ehue * 254.0 / CIRCLE).round().clamp(0.0, 254.0) as u64
    }

    fn remaining_at(&self, now: u64) -> u16 {
        let own = match self.command_end {
            Some(Some(end)) if end > now => (end - now).div_ceil(100).min(65534) as u16,
            Some(None) => UNENDING,
            _ => 0,
        };
        let thing = match self.reported_end {
            Some(end) if end > now => (end - now).div_ceil(100).min(65534) as u16,
            _ => 0,
        };
        own.max(thing)
    }

    /// Sets one of the color loop's attributes as the thing reported it,
    /// marking it when it changed.
    fn set_loop_field(&mut self, out: &mut Out, attribute: u32, set: impl FnOnce(&mut Self)) {
        let before = self.read(attribute, 0);
        set(self);
        if self.read(attribute, 0) != before {
            out.changed.push((ID, attribute));
        }
    }

    /// A setting a device that follows its thing's reports learnt from
    /// the thing: RemainingTime of its own transition, the color mode,
    /// Options, CoupleColorTempToLevelMinMireds,
    /// StartUpColorTemperatureMireds, the color loop's attributes.
    pub(crate) fn report_setting(
        &mut self,
        attribute: u32,
        v: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        // Only the attributes the cluster has.
        self.read(attribute, now)?;
        if matches!(
            attribute,
            attr::COUPLE_COLOR_TEMP_TO_LEVEL_MIN_MIREDS | attr::START_UP_COLOR_TEMPERATURE_MIREDS
        ) && !self.has(feature::CT)
        {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        let n = super::nullable(v).ok_or(Status::CONSTRAINT_ERROR)?;
        let some = n.ok_or(Status::CONSTRAINT_ERROR);
        match attribute {
            attr::REMAINING_TIME => {
                let t = some?;
                if t > 65534 {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                let old = self.remaining_at(now);
                self.reported_end = (t > 0).then_some(now + t * 100);
                if self.remaining_at(now) != old {
                    out.changed.push((ID, attr::REMAINING_TIME));
                }
                return Ok(());
            }
            attr::COLOR_MODE | attr::ENHANCED_COLOR_MODE => {
                let m = some?;
                let supported = match m {
                    0 => self.has(feature::HS),
                    1 => self.has(feature::XY),
                    2 => self.has(feature::CT),
                    3 => attribute == attr::ENHANCED_COLOR_MODE && self.has(feature::EHUE),
                    _ => false,
                };
                if !supported {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                // ColorMode HS of an enhanced hue stays enhanced.
                let m = if attribute == attr::COLOR_MODE && m == 0 && self.mode == mode::EHS {
                    mode::EHS
                } else {
                    m as u8
                };
                self.set_mode(m, out);
            }
            // OptionsBitmap: bit 0.
            attr::OPTIONS => {
                if some? > 1 {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.write(attribute, v, out)?;
            }
            attr::COUPLE_COLOR_TEMP_TO_LEVEL_MIN_MIREDS => {
                let m = some?;
                let t = self
                    .config
                    .temperatures
                    .as_mut()
                    .ok_or(Status::UNSUPPORTED_ATTRIBUTE)?;
                if m < u64::from(t.physical_min) || m > u64::from(t.physical_max) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                if t.couple_min != m as u16 {
                    t.couple_min = m as u16;
                    out.changed.push((ID, attribute));
                }
            }
            attr::START_UP_COLOR_TEMPERATURE_MIREDS => self.write(attribute, v, out)?,
            // The color loop of a following light is the thing's to run
            // and tell of (App 3.2.7.21 to 3.2.7.25).
            attr::COLOR_LOOP_ACTIVE => {
                let a = some?;
                if a > 1 {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.set_loop_field(out, attribute, |c| c.loop_active = a == 1);
            }
            attr::COLOR_LOOP_DIRECTION => {
                let d = some?;
                if d > 1 {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.set_loop_field(out, attribute, |c| c.loop_increment = d == 1);
            }
            attr::COLOR_LOOP_TIME
            | attr::COLOR_LOOP_START_ENHANCED_HUE
            | attr::COLOR_LOOP_STORED_ENHANCED_HUE => {
                let n = u16::try_from(some?).map_err(|_| Status::CONSTRAINT_ERROR)?;
                self.set_loop_field(out, attribute, |c| match attribute {
                    attr::COLOR_LOOP_TIME => c.loop_time = n,
                    attr::COLOR_LOOP_START_ENHANCED_HUE => c.loop_start = n,
                    _ => c.loop_stored = n,
                });
            }
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
        out.persist = true;
        Ok(())
    }

    pub(crate) fn read(&self, attribute: u32, now: u64) -> Result<Value, Status> {
        let u = |n: u64| Value::Unsigned(n);
        let c = &self.config;
        let point = |p: Option<Point>, y: bool| {
            p.map(|p| u(if y { p.y } else { p.x }.into()))
                .ok_or(Status::UNSUPPORTED_ATTRIBUTE)
        };
        let cp = |k: usize, part: u32| -> Result<Value, Status> {
            let p = c.color_points.ok_or(Status::UNSUPPORTED_ATTRIBUTE)?[k];
            Ok(match part {
                0 => u(p.point.x.into()),
                1 => u(p.point.y.into()),
                _ => super::opt_u(p.intensity),
            })
        };
        Ok(match attribute {
            attr::CURRENT_HUE => u(Self::hue8(self.hue.at(now))),
            attr::ENHANCED_CURRENT_HUE => u(clamp_round(self.hue.at(now), 65535.0) as u64),
            attr::CURRENT_SATURATION => u(clamp_round(self.saturation.at(now), 254.0) as u64),
            attr::REMAINING_TIME => u(self.remaining_at(now).into()),
            attr::CURRENT_X => u(clamp_round(self.x.at(now), XY_MAX) as u64),
            attr::CURRENT_Y => u(clamp_round(self.y.at(now), XY_MAX) as u64),
            attr::COLOR_TEMPERATURE_MIREDS => u(clamp_round(self.mireds.at(now), 65279.0) as u64),
            attr::COLOR_MODE => u(color_mode(self.mode).into()),
            attr::ENHANCED_COLOR_MODE => u(self.mode.into()),
            attr::OPTIONS => u(self.options.into()),
            attr::NUMBER_OF_PRIMARIES => super::opt_u(c.primaries.as_ref().map(|p| p.len() as u8)),
            0x0011..=0x002A => {
                let ps = c.primaries.as_deref().unwrap_or(&[]);
                (1..=6u8)
                    .find_map(|k| {
                        let x = attr::primary_x(k);
                        let p = ps.get(usize::from(k) - 1)?;
                        Some(match attribute.checked_sub(x)? {
                            0 => u(p.point.x.into()),
                            1 => u(p.point.y.into()),
                            2 => super::opt_u(p.intensity),
                            _ => return None,
                        })
                    })
                    .ok_or(Status::UNSUPPORTED_ATTRIBUTE)?
            }
            attr::WHITE_POINT_X => point(c.white_point, false)?,
            attr::WHITE_POINT_Y => point(c.white_point, true)?,
            attr::COLOR_POINT_RX..=attr::COLOR_POINT_B_INTENSITY => {
                let off = attribute - attr::COLOR_POINT_RX;
                if off % 4 == 3 {
                    return Err(Status::UNSUPPORTED_ATTRIBUTE);
                }
                cp((off / 4) as usize, off % 4)?
            }
            attr::DRIFT_COMPENSATION => u(c
                .drift
                .as_ref()
                .ok_or(Status::UNSUPPORTED_ATTRIBUTE)?
                .0
                .into()),
            attr::COMPENSATION_TEXT => Value::Utf8(
                c.drift
                    .as_ref()
                    .ok_or(Status::UNSUPPORTED_ATTRIBUTE)?
                    .1
                    .clone(),
            ),
            attr::COLOR_LOOP_ACTIVE => u(self.loop_active.into()),
            attr::COLOR_LOOP_DIRECTION => u(self.loop_increment.into()),
            attr::COLOR_LOOP_TIME => u(self.loop_time.into()),
            attr::COLOR_LOOP_START_ENHANCED_HUE => u(self.loop_start.into()),
            attr::COLOR_LOOP_STORED_ENHANCED_HUE => u(self.loop_stored.into()),
            attr::COLOR_CAPABILITIES => u((c.features & 0x1F).into()),
            attr::COLOR_TEMP_PHYSICAL_MIN_MIREDS
            | attr::COLOR_TEMP_PHYSICAL_MAX_MIREDS
            | attr::COUPLE_COLOR_TEMP_TO_LEVEL_MIN_MIREDS => {
                let t = c.temperatures.ok_or(Status::UNSUPPORTED_ATTRIBUTE)?;
                u(match attribute {
                    attr::COLOR_TEMP_PHYSICAL_MIN_MIREDS => t.physical_min,
                    attr::COLOR_TEMP_PHYSICAL_MAX_MIREDS => t.physical_max,
                    _ => t.couple_min,
                }
                .into())
            }
            attr::START_UP_COLOR_TEMPERATURE_MIREDS => super::opt_u(self.start_up),
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    pub(crate) fn write(&mut self, attribute: u32, v: &Value, out: &mut Out) -> Result<(), Status> {
        let n = super::nullable(v).ok_or(Status::CONSTRAINT_ERROR)?;
        match attribute {
            attr::OPTIONS => self.options = n.ok_or(Status::CONSTRAINT_ERROR)? as u8 & 1,
            attr::START_UP_COLOR_TEMPERATURE_MIREDS => {
                if n.is_some_and(|m| !(1..=65279).contains(&m)) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.start_up = n.map(|m| m as u16);
            }
            _ => return Err(Status::UNSUPPORTED_WRITE),
        }
        out.changed.push((ID, attribute));
        Ok(())
    }

    // ----- color conversions -------------------------------------------

    /// The current color as CIE xy (0 to 1), from the attributes of the
    /// current mode.
    fn xy_now(&self, now: u64) -> (f64, f64) {
        match self.mode {
            mode::XY => (self.x.at(now) / 65536.0, self.y.at(now) / 65536.0),
            mode::CT => mireds_to_xy(self.mireds.at(now)),
            _ => hs_to_xy(self.hue.at(now) / CIRCLE, self.saturation.at(now) / 254.0),
        }
    }

    /// Enters a color mode, starting from the current color converted to
    /// it (App 3.2.8.2); marks ColorMode and EnhancedColorMode when they
    /// change (App 3.2.7.13).
    fn enter(&mut self, m: u8, now: u64, out: &mut Out) {
        let family = |m: u8| if m == mode::EHS { mode::HS } else { m };
        if family(m) != family(self.mode) {
            let (x, y) = self.xy_now(now);
            match family(m) {
                mode::XY => {
                    self.x.set(clamp_round(x * 65536.0, XY_MAX), now, out);
                    self.y.set(clamp_round(y * 65536.0, XY_MAX), now, out);
                }
                mode::CT => {
                    let (lo, hi) = self.physical();
                    self.mireds
                        .set(xy_to_mireds(x, y).round().clamp(lo, hi), now, out);
                }
                _ => {
                    let (h, s) = xy_to_hs(x, y);
                    // Not round the circle: the hue is set at once.
                    self.hue.set((h * CIRCLE).round() % CIRCLE, now, out);
                    self.saturation.set((s * 254.0).round(), now, out);
                }
            }
        }
        self.set_mode(m, out);
    }

    /// Sets the mode without converting the color.
    fn set_mode(&mut self, m: u8, out: &mut Out) {
        if m != self.mode {
            if color_mode(m) != color_mode(self.mode) {
                out.changed.push((ID, attr::COLOR_MODE));
            }
            out.changed.push((ID, attr::ENHANCED_COLOR_MODE));
            self.mode = m;
            out.persist = true;
        }
    }

    // ----- RemainingTime -----------------------------------------------

    /// The transitions of a command run until `end` (`None`: without end).
    fn command(&mut self, end: Option<u64>, now: u64, out: &mut Out) {
        let old = self.remaining_at(now);
        self.command_end = Some(end);
        let r = self.remaining_at(now);
        // Reportable going from 0 to more than a second, or by more than a
        // second for a command (App 3.2.7.4).
        if r > 10 && (old == 0 || old.abs_diff(r) > 10) {
            out.changed.push((ID, attr::REMAINING_TIME));
            self.remaining_reported = true;
        } else if r == 0 {
            self.command_done(out);
        }
    }

    fn command_done(&mut self, out: &mut Out) {
        self.command_end = None;
        if self.remaining_reported {
            self.remaining_reported = false;
            out.changed.push((ID, attr::REMAINING_TIME));
        }
    }

    fn axes_mut(&mut self) -> [&mut Axis; 5] {
        [
            &mut self.hue,
            &mut self.saturation,
            &mut self.x,
            &mut self.y,
            &mut self.mireds,
        ]
    }

    pub(crate) fn next_due(&self) -> Option<u64> {
        let end = match self.command_end {
            Some(Some(e)) => Some(e),
            _ => None,
        };
        [&self.hue, &self.saturation, &self.x, &self.y, &self.mireds]
            .into_iter()
            .filter_map(Axis::next_due)
            .chain(end)
            .min()
    }

    pub(crate) fn tick(&mut self, now: u64, out: &mut Out) {
        let mut settled = false;
        for a in self.axes_mut() {
            let was = a.motion.is_some();
            a.tick(now, out);
            settled |= was && a.motion.is_none();
        }
        if settled {
            out.persist = true;
        }
        if matches!(self.command_end, Some(Some(e)) if e <= now) {
            self.command_done(out);
        }
    }

    pub(crate) fn save(&self) -> Value {
        let at = |a: &Axis| a.target(0).round() as u64;
        // A running loop or hue move is saved where it is, so as an
        // unending motion: the hue at rest is the stored one.
        let hue = match self.hue.motion {
            Some(Motion::Wrap { from, .. }) => from.round() as u64,
            _ => at(&self.hue),
        };
        Value::Structure(vec![
            ctx(0, Value::Unsigned(hue)),
            ctx(1, Value::Unsigned(at(&self.saturation))),
            ctx(2, Value::Unsigned(at(&self.x))),
            ctx(3, Value::Unsigned(at(&self.y))),
            ctx(4, Value::Unsigned(at(&self.mireds))),
            ctx(5, Value::Unsigned(self.mode.into())),
            ctx(6, Value::Unsigned(self.options.into())),
            ctx(7, Value::Bool(self.loop_active)),
            ctx(8, Value::Bool(self.loop_increment)),
            ctx(9, Value::Unsigned(self.loop_time.into())),
            ctx(10, Value::Unsigned(self.loop_start.into())),
            ctx(11, Value::Unsigned(self.loop_stored.into())),
            ctx(12, super::opt_u(self.start_up)),
        ])
    }

    pub(crate) fn restore(&mut self, v: &Value) -> Result<(), Status> {
        let get = |tag: u8| super::member(v, tag).and_then(super::uint);
        let flag = |tag: u8| match super::member(v, tag) {
            Some(Value::Bool(b)) => Some(*b),
            _ => None,
        };
        let (lo, hi) = self.physical();
        if let Some(h) = get(0) {
            self.hue.value = (h as f64).min(65535.0);
        }
        if let Some(s) = get(1) {
            self.saturation.value = (s as f64).min(254.0);
        }
        if let Some(x) = get(2) {
            self.x.value = (x as f64).min(XY_MAX);
        }
        if let Some(y) = get(3) {
            self.y.value = (y as f64).min(XY_MAX);
        }
        if let Some(m) = get(4) {
            self.mireds.value = (m as f64).clamp(lo, hi);
        }
        if let Some(m) = get(5).filter(|m| self.supports(*m as u8)) {
            self.mode = m as u8;
        }
        if let Some(o) = get(6) {
            self.options = o as u8 & 1;
        }
        if self.has(feature::CL) {
            self.loop_active = flag(7).unwrap_or(false);
            self.loop_increment = flag(8).unwrap_or(false);
            self.loop_time = get(9).unwrap_or(0) as u16;
            self.loop_start = get(10).unwrap_or(0) as u16;
            self.loop_stored = get(11).unwrap_or(0) as u16;
        }
        if let Some(n) = super::member(v, 12).and_then(super::nullable) {
            self.start_up = n.map(|m| m as u16).filter(|m| (1..=65279).contains(m));
        }
        Ok(())
    }

    /// The loop's rate, in EnhancedHue units a second.
    fn loop_rate(&self) -> f64 {
        if self.loop_time == 0 {
            return 0.0;
        }
        let r = CIRCLE / f64::from(self.loop_time);
        if self.loop_increment { r } else { -r }
    }

    fn loop_effect(&self, now: u64) -> Effect {
        Effect::Color(ColorEffect::Loop {
            active: self.loop_active,
            increment: self.loop_increment,
            time_s: self.loop_time,
            hue: clamp_round(self.hue.at(now), 65535.0) as u16,
        })
    }

    /// Runs the loop from where the hue is.
    fn run_loop(&mut self, now: u64, out: &mut Out) {
        let rate = self.loop_rate();
        let mut hue = std::mem::replace(&mut self.hue, Axis::new(0.0, true, &HUE_ATTRS));
        hue.wrap(rate, now, out);
        self.hue = hue;
    }

    /// StartUpColorTemperatureMireds (App 3.2.7.23); a running loop goes
    /// on.
    pub(crate) fn power_up(&mut self, now: u64, out: &mut Out) -> Vec<Effect> {
        let mut effects = Vec::new();
        if let Some(m) = self.start_up.filter(|_| self.has(feature::CT)) {
            let (lo, hi) = self.physical();
            self.enter(mode::CT, now, out);
            self.mireds.set(f64::from(m).clamp(lo, hi), now, out);
            out.persist = true;
        }
        effects.push(self.state_effect(now));
        if self.loop_active {
            self.run_loop(now, out);
            effects.push(self.loop_effect(now));
        }
        effects
    }

    /// The color the attributes show, for the thing.
    fn state_effect(&self, now: u64) -> Effect {
        let round16 = |a: &Axis, max: f64| clamp_round(a.target(now), max) as u16;
        Effect::Color(match self.mode {
            mode::XY => ColorEffect::Xy {
                point: Point {
                    x: round16(&self.x, XY_MAX),
                    y: round16(&self.y, XY_MAX),
                },
                transition_ms: 0,
            },
            mode::CT => ColorEffect::Temperature {
                mireds: round16(&self.mireds, 65279.0),
                transition_ms: 0,
            },
            _ => ColorEffect::HueSaturation {
                hue: Some(round16(&self.hue, 65535.0)),
                saturation: Some(round16(&self.saturation, 254.0) as u8),
                transition_ms: 0,
            },
        })
    }

    /// A value the thing reports: a change made at the thing. While a
    /// command moves the color, its readings along the way are not taken.
    pub(crate) fn report(
        &mut self,
        attribute: u32,
        v: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        let n = super::uint(v).ok_or(Status::CONSTRAINT_ERROR)? as f64;
        let (lo, hi) = self.physical();
        let (m, max) = match attribute {
            attr::CURRENT_HUE if self.has(feature::HS) => (mode::HS, 254.0),
            attr::ENHANCED_CURRENT_HUE if self.has(feature::EHUE) => (mode::EHS, 65535.0),
            attr::CURRENT_SATURATION if self.has(feature::HS) => (mode::HS, 254.0),
            attr::CURRENT_X | attr::CURRENT_Y if self.has(feature::XY) => (mode::XY, XY_MAX),
            attr::COLOR_TEMPERATURE_MIREDS if self.has(feature::CT) => (mode::CT, hi),
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        };
        if n > max || (m == mode::CT && n < lo) {
            return Err(Status::CONSTRAINT_ERROR);
        }
        // A loop the node runs itself moves the hue; one a following
        // light runs and reports does not, and its hue comes from it.
        if self.command_end.is_some() || self.loop_active && self.hue.next_due().is_some() {
            return Ok(());
        }
        let keep = if self.mode == mode::EHS && m == mode::HS {
            mode::EHS
        } else {
            m
        };
        self.enter(keep, now, out);
        match attribute {
            attr::CURRENT_HUE => self.hue.set((n * CIRCLE / 254.0).round(), now, out),
            attr::ENHANCED_CURRENT_HUE => self.hue.set(n, now, out),
            attr::CURRENT_SATURATION => self.saturation.set(n, now, out),
            attr::CURRENT_X => self.x.set(n, now, out),
            attr::CURRENT_Y => self.y.set(n, now, out),
            _ => self.mireds.set(n, now, out),
        }
        out.persist = true;
        Ok(())
    }
}

// ----- color science -------------------------------------------------------

/// Linear sRGB to CIE XYZ (IEC 61966-2-1, D65).
fn rgb_to_xyz(r: f64, g: f64, b: f64) -> (f64, f64, f64) {
    (
        0.4124 * r + 0.3576 * g + 0.1805 * b,
        0.2126 * r + 0.7152 * g + 0.0722 * b,
        0.0193 * r + 0.1192 * g + 0.9505 * b,
    )
}

fn xyz_to_rgb(x: f64, y: f64, z: f64) -> (f64, f64, f64) {
    (
        3.2406 * x - 1.5372 * y - 0.4986 * z,
        -0.9689 * x + 1.8758 * y + 0.0415 * z,
        0.0557 * x - 0.2040 * y + 1.0570 * z,
    )
}

/// HSV at full value (hue and saturation 0 to 1) to CIE xy.
pub(crate) fn hs_to_xy(h: f64, s: f64) -> (f64, f64) {
    let h6 = (h.rem_euclid(1.0)) * 6.0;
    let c = s;
    let x = c * (1.0 - ((h6 % 2.0) - 1.0).abs());
    let (r, g, b) = match h6 as u32 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    let m = 1.0 - c;
    let (cx, cy, cz) = rgb_to_xyz(r + m, g + m, b + m);
    let sum = cx + cy + cz;
    (cx / sum, cy / sum)
}

/// CIE xy to HSV hue and saturation (0 to 1); colors outside the sRGB
/// gamut come to its edge.
pub(crate) fn xy_to_hs(x: f64, y: f64) -> (f64, f64) {
    if y <= 0.0 {
        return (0.0, 0.0);
    }
    let (cx, cz) = (x / y, (1.0 - x - y) / y);
    let (r, g, b) = xyz_to_rgb(cx, 1.0, cz);
    let (r, g, b) = (r.max(0.0), g.max(0.0), b.max(0.0));
    let max = r.max(g).max(b);
    if max <= 0.0 {
        return (0.0, 0.0);
    }
    let (r, g, b) = (r / max, g / max, b / max);
    let min = r.min(g).min(b);
    let d = 1.0 - min;
    if d <= 1e-9 {
        return (0.0, 0.0);
    }
    let h = if r >= g && r >= b {
        ((g - b) / d).rem_euclid(6.0)
    } else if g >= b {
        (b - r) / d + 2.0
    } else {
        (r - g) / d + 4.0
    };
    (h / 6.0, d)
}

/// A color temperature in mireds to CIE xy on the Planckian locus (Kim
/// et al. cubic spline, 1667 K to 25000 K).
pub(crate) fn mireds_to_xy(mireds: f64) -> (f64, f64) {
    let t = (1e6 / mireds.max(1.0)).clamp(1667.0, 25000.0);
    let (t2, t3) = (t * t, t * t * t);
    let x = if t <= 4000.0 {
        -0.266_123_9e9 / t3 - 0.234_358_9e6 / t2 + 0.877_695_6e3 / t + 0.179_910
    } else {
        -3.025_846_9e9 / t3 + 2.107_037_9e6 / t2 + 0.222_634_7e3 / t + 0.240_390
    };
    let (x2, x3) = (x * x, x * x * x);
    let y = if t <= 2222.0 {
        -1.106_381_4 * x3 - 1.348_110_20 * x2 + 2.185_558_32 * x - 0.202_196_83
    } else if t <= 4000.0 {
        -0.954_947_6 * x3 - 1.374_185_93 * x2 + 2.091_370_15 * x - 0.167_488_67
    } else {
        3.081_758_0 * x3 - 5.873_386_70 * x2 + 3.751_129_97 * x - 0.370_014_83
    };
    (x, y)
}

/// CIE xy to a color temperature in mireds (McCamy).
pub(crate) fn xy_to_mireds(x: f64, y: f64) -> f64 {
    let n = (x - 0.3320) / (0.1858 - y);
    let cct = 449.0 * n.powi(3) + 3525.0 * n.powi(2) + 6823.3 * n + 5520.33;
    1e6 / cct.clamp(1000.0, 1e6)
}

// ----- commands ------------------------------------------------------------

/// The tag of a command's OptionsMask field (App 3.2.8.4 to 3.2.8.22).
fn mask_tag(command: u32) -> u8 {
    match command {
        cmd::STOP_MOVE_STEP => 0,
        cmd::MOVE_HUE
        | cmd::MOVE_SATURATION
        | cmd::MOVE_TO_SATURATION
        | cmd::MOVE_COLOR
        | cmd::MOVE_TO_COLOR_TEMPERATURE
        | cmd::ENHANCED_MOVE_HUE => 2,
        cmd::MOVE_COLOR_TEMPERATURE => 4,
        cmd::COLOR_LOOP_SET | cmd::STEP_COLOR_TEMPERATURE => 5,
        _ => 3,
    }
}

/// MoveModeEnum and StepModeEnum (App 3.2.6.8, 3.2.6.9).
const STOP_MODE: u64 = 0;
const UP: u64 = 1;

/// Whether a command is refused before anything else: a zero rate or
/// step (App 3.2.8.5.4, 3.2.8.6.5, 3.2.8.8.4, 3.2.8.9.5, 3.2.8.13.4,
/// 3.2.8.16.4, 3.2.8.17.5, 3.2.8.21.6, 3.2.8.22.7).
fn zero_refused(command: u32, fv: &Value) -> bool {
    let u = |tag| fields::uint(fv, tag);
    let i = |tag| match fields::get(fv, tag) {
        Some(Value::Signed(n)) => Some(*n),
        Some(Value::Unsigned(n)) => Some(*n as i64),
        _ => None,
    };
    match command {
        cmd::MOVE_HUE
        | cmd::MOVE_SATURATION
        | cmd::ENHANCED_MOVE_HUE
        | cmd::MOVE_COLOR_TEMPERATURE => u(0) != Some(STOP_MODE) && u(1) == Some(0),
        cmd::STEP_HUE
        | cmd::STEP_SATURATION
        | cmd::ENHANCED_STEP_HUE
        | cmd::STEP_COLOR_TEMPERATURE => u(1) == Some(0),
        cmd::STEP_COLOR => i(0) == Some(0) && i(1) == Some(0),
        _ => false,
    }
}

/// Whether a command changes the hue, and so is ignored while the color
/// loop runs (App 3.2.8.1).
fn changes_hue(command: u32) -> bool {
    !matches!(
        command,
        cmd::MOVE_TO_SATURATION
            | cmd::MOVE_SATURATION
            | cmd::STEP_SATURATION
            | cmd::COLOR_LOOP_SET
            | cmd::STOP_MOVE_STEP
    )
}

/// The signed way round the circle from `from` to `to` for a
/// DirectionEnum (App 3.2.8.4.5): equal distances go up.
fn hue_delta(from: f64, to: f64, direction: u64) -> f64 {
    let up = (to - from).rem_euclid(CIRCLE);
    if up == 0.0 {
        return 0.0;
    }
    let down = CIRCLE - up;
    match direction {
        0 if up <= down => up,
        1 if up >= down => up,
        2 => up,
        _ => -down,
    }
}

impl Color {
    /// Enters hue and saturation mode for a command: `enhanced` for the
    /// Enhanced commands. ColorMode is 0 either way, so a plain command
    /// leaves EnhancedColorMode as it is when it already is 3 (App
    /// 3.2.7.13).
    fn enter_hs(&mut self, enhanced: bool, now: u64, out: &mut Out) {
        let m = if enhanced || self.mode == mode::EHS {
            mode::EHS
        } else {
            mode::HS
        };
        self.enter(m, now, out);
    }

    fn hs_effect(&self, hue: bool, sat: bool, ms: u64, now: u64) -> Effect {
        Effect::Color(ColorEffect::HueSaturation {
            hue: hue.then(|| clamp_round(self.hue.target(now), 65535.0) as u16),
            saturation: sat.then(|| clamp_round(self.saturation.target(now), 254.0) as u8),
            transition_ms: ms.min(u64::from(u32::MAX)) as u32,
        })
    }

    /// Stops the hue and saturation; the hue not while the loop runs.
    fn stop_hs(&mut self, now: u64, out: &mut Out) -> bool {
        let mut moved = self.saturation.stop(now, out);
        if !self.loop_active {
            moved |= self.hue.stop(now, out);
        }
        moved
    }

    /// Stops every motion but the color loop (App 3.2.8.20), and tells the
    /// thing where they stopped.
    fn stop_all(&mut self, now: u64, out: &mut Out) {
        let mut moved = self.stop_hs(now, out);
        for a in [&mut self.x, &mut self.y, &mut self.mireds] {
            moved |= a.stop(now, out);
        }
        self.command_done(out);
        if moved {
            out.effects.push(self.state_effect(now));
            out.persist = true;
        }
    }

    /// The bounds of a temperature move or step (App 3.2.8.21.3,
    /// 3.2.8.21.4): a field of 0 is the physical limit.
    fn bounds(&self, min_field: u64, max_field: u64) -> (f64, f64) {
        let (lo, hi) = self.physical();
        let lo = if min_field == 0 {
            lo
        } else {
            (min_field as f64).clamp(lo, hi)
        };
        let hi = if max_field == 0 {
            hi
        } else {
            (max_field as f64).clamp(lo, hi)
        };
        (lo, hi.max(lo))
    }

    /// Runs a command that went past the Options processing.
    fn invoke(&mut self, command: u32, fv: &Value, now: u64, out: &mut Out) {
        let u = |tag| fields::uint(fv, tag).unwrap_or(0);
        let tenths = |tag| u(tag) * 100;
        let i = |tag| match fields::get(fv, tag) {
            Some(Value::Signed(n)) => *n as f64,
            Some(Value::Unsigned(n)) => *n as f64,
            _ => 0.0,
        };
        let hue_unit = CIRCLE / 254.0;
        if self.loop_active && changes_hue(command) {
            return;
        }
        let mut end = Some(now);
        match command {
            cmd::MOVE_TO_HUE | cmd::ENHANCED_MOVE_TO_HUE => {
                let enhanced = command == cmd::ENHANCED_MOVE_TO_HUE;
                self.enter_hs(enhanced, now, out);
                let to = if enhanced {
                    u(0) as f64
                } else {
                    u(0) as f64 * hue_unit
                };
                let from = self.hue.at(now);
                let ms = tenths(2);
                self.hue.go(to, hue_delta(from, to, u(1)), ms, now, out);
                end = Some(now + ms);
                out.effects.push(self.hs_effect(true, false, ms, now));
            }
            cmd::MOVE_HUE | cmd::ENHANCED_MOVE_HUE => {
                if u(0) == STOP_MODE {
                    if self.stop_hs(now, out) {
                        out.effects.push(self.state_effect(now));
                    }
                } else {
                    let enhanced = command == cmd::ENHANCED_MOVE_HUE;
                    self.enter_hs(enhanced, now, out);
                    let mut rate = u(1) as f64;
                    if !enhanced {
                        rate *= hue_unit;
                    }
                    if u(0) != UP {
                        rate = -rate;
                    }
                    self.hue.wrap(rate, now, out);
                    end = None;
                    out.effects.push(Effect::Color(ColorEffect::HueMove {
                        per_second: rate.round() as i32,
                    }));
                }
            }
            cmd::STEP_HUE | cmd::ENHANCED_STEP_HUE => {
                let enhanced = command == cmd::ENHANCED_STEP_HUE;
                self.enter_hs(enhanced, now, out);
                let mut step = u(1) as f64;
                if !enhanced {
                    step *= hue_unit;
                }
                if u(0) != UP {
                    step = -step;
                }
                let to = (self.hue.at(now) + step).rem_euclid(CIRCLE).round();
                let ms = tenths(2);
                self.hue.go(to, step, ms, now, out);
                end = Some(now + ms);
                out.effects.push(self.hs_effect(true, false, ms, now));
            }
            cmd::MOVE_TO_SATURATION => {
                self.enter_hs(false, now, out);
                let ms = tenths(1);
                self.saturation.go_to(u(0) as f64, ms, now, out);
                end = Some(now + ms);
                out.effects.push(self.hs_effect(false, true, ms, now));
            }
            cmd::MOVE_SATURATION => {
                if u(0) == STOP_MODE {
                    if self.stop_hs(now, out) {
                        out.effects.push(self.state_effect(now));
                    }
                } else {
                    self.enter_hs(false, now, out);
                    let to = if u(0) == UP { 254.0 } else { 0.0 };
                    self.saturation.go_at(to, u(1) as f64, now, out);
                    end = self.saturation.end().or(Some(now));
                    let ms = end.map_or(0, |e| e - now);
                    out.effects.push(self.hs_effect(false, true, ms, now));
                }
            }
            cmd::STEP_SATURATION => {
                self.enter_hs(false, now, out);
                let from = self.saturation.at(now);
                let size = u(1) as f64;
                let to = if u(0) == UP {
                    (from + size).min(254.0)
                } else {
                    (from - size).max(0.0)
                };
                // Cut short at a limit, the step takes proportionally
                // less time.
                let ms = (tenths(2) as f64 * (to - from).abs() / size).round() as u64;
                self.saturation.go_to(to, ms, now, out);
                end = Some(now + ms);
                out.effects.push(self.hs_effect(false, true, ms, now));
            }
            cmd::MOVE_TO_HUE_AND_SATURATION | cmd::ENHANCED_MOVE_TO_HUE_AND_SATURATION => {
                let enhanced = command == cmd::ENHANCED_MOVE_TO_HUE_AND_SATURATION;
                self.enter_hs(enhanced, now, out);
                let to = if enhanced {
                    u(0) as f64
                } else {
                    u(0) as f64 * hue_unit
                };
                let ms = tenths(2);
                let from = self.hue.at(now);
                self.hue.go(to, hue_delta(from, to, 0), ms, now, out);
                self.saturation.go_to(u(1) as f64, ms, now, out);
                end = Some(now + ms);
                out.effects.push(self.hs_effect(true, true, ms, now));
            }
            cmd::MOVE_TO_COLOR | cmd::STEP_COLOR => {
                self.enter(mode::XY, now, out);
                let (x, y) = if command == cmd::MOVE_TO_COLOR {
                    (u(0) as f64, u(1) as f64)
                } else {
                    (
                        (self.x.at(now) + i(0)).round().clamp(0.0, XY_MAX),
                        (self.y.at(now) + i(1)).round().clamp(0.0, XY_MAX),
                    )
                };
                let ms = tenths(2);
                self.x.go_to(x, ms, now, out);
                self.y.go_to(y, ms, now, out);
                end = Some(now + ms);
                out.effects.push(self.xy_effect(ms, now));
            }
            cmd::MOVE_COLOR => {
                let (rx, ry) = (i(0), i(1));
                if rx == 0.0 && ry == 0.0 {
                    // No movement; only a stop (App 3.2.8.12.4).
                    self.stop_all(now, out);
                    return;
                }
                self.enter(mode::XY, now, out);
                let (x, y) = (self.x.at(now), self.y.at(now));
                // The move goes on until the next step is beyond what x or y
                // can be.
                let limit = |v: f64, r: f64| {
                    if r > 0.0 {
                        (XY_MAX - v) / r
                    } else if r < 0.0 {
                        v / -r
                    } else {
                        f64::INFINITY
                    }
                };
                let secs = limit(x, rx).min(limit(y, ry)).max(0.0);
                let ms = (secs * 1000.0).round() as u64;
                self.x
                    .go_to((x + rx * secs).round().clamp(0.0, XY_MAX), ms, now, out);
                self.y
                    .go_to((y + ry * secs).round().clamp(0.0, XY_MAX), ms, now, out);
                end = Some(now + ms);
                out.effects.push(self.xy_effect(ms, now));
            }
            cmd::MOVE_TO_COLOR_TEMPERATURE => {
                self.enter(mode::CT, now, out);
                let (lo, hi) = self.physical();
                // Clipped at the physical limits (App 3.2.8.14.2).
                let to = (u(0) as f64).clamp(lo, hi);
                let ms = tenths(1);
                self.mireds.go_to(to, ms, now, out);
                end = Some(now + ms);
                out.effects.push(self.ct_effect(ms, now));
            }
            cmd::MOVE_COLOR_TEMPERATURE => {
                if u(0) == STOP_MODE {
                    if self.mireds.stop(now, out) {
                        out.effects.push(self.ct_effect(0, now));
                    }
                } else {
                    self.enter(mode::CT, now, out);
                    let (lo, hi) = self.bounds(u(2), u(3));
                    let from = self.mireds.at(now);
                    // Never away from the direction asked for.
                    let to = if u(0) == UP {
                        hi.max(from)
                    } else {
                        lo.min(from)
                    };
                    self.mireds.go_at(to, u(1) as f64, now, out);
                    end = self.mireds.end().or(Some(now));
                    let ms = end.map_or(0, |e| e - now);
                    out.effects.push(self.ct_effect(ms, now));
                }
            }
            cmd::STEP_COLOR_TEMPERATURE => {
                self.enter(mode::CT, now, out);
                let (lo, hi) = self.bounds(u(3), u(4));
                let from = self.mireds.at(now);
                let size = u(1) as f64;
                let to = if u(0) == UP {
                    (from + size).min(hi).max(from)
                } else {
                    (from - size).max(lo).min(from)
                };
                let ms = (tenths(2) as f64 * (to - from).abs() / size).round() as u64;
                self.mireds.go_to(to, ms, now, out);
                end = Some(now + ms);
                out.effects.push(self.ct_effect(ms, now));
            }
            cmd::COLOR_LOOP_SET => {
                self.loop_set(fv, now, out);
                return;
            }
            _ => {
                self.stop_all(now, out);
                return;
            }
        }
        out.persist = true;
        self.command(end, now, out);
    }

    fn xy_effect(&self, ms: u64, now: u64) -> Effect {
        Effect::Color(ColorEffect::Xy {
            point: Point {
                x: clamp_round(self.x.target(now), XY_MAX) as u16,
                y: clamp_round(self.y.target(now), XY_MAX) as u16,
            },
            transition_ms: ms.min(u64::from(u32::MAX)) as u32,
        })
    }

    fn ct_effect(&self, ms: u64, now: u64) -> Effect {
        Effect::Color(ColorEffect::Temperature {
            mireds: clamp_round(self.mireds.target(now), 65279.0) as u16,
            transition_ms: ms.min(u64::from(u32::MAX)) as u32,
        })
    }

    /// ColorLoopSet (App 3.2.8.19.7).
    fn loop_set(&mut self, fv: &Value, now: u64, out: &mut Out) {
        let u = |tag| fields::uint(fv, tag).unwrap_or(0);
        let flags = u(0) as u8;
        let mut retimed = false;
        if flags & update::DIRECTION != 0 {
            self.loop_increment = u(2) == 1;
            out.changed.push((ID, attr::COLOR_LOOP_DIRECTION));
            retimed = true;
        }
        if flags & update::TIME != 0 {
            self.loop_time = u(3) as u16;
            out.changed.push((ID, attr::COLOR_LOOP_TIME));
            retimed = true;
        }
        if flags & update::START_HUE != 0 {
            self.loop_start = u(4) as u16;
            out.changed.push((ID, attr::COLOR_LOOP_START_ENHANCED_HUE));
        }
        let mut started = false;
        if flags & update::ACTION != 0 {
            match u(1) {
                0 if self.loop_active => {
                    self.loop_active = false;
                    out.changed.push((ID, attr::COLOR_LOOP_ACTIVE));
                    self.hue.set(self.loop_stored.into(), now, out);
                    out.effects.push(self.loop_effect(now));
                }
                0 => {}
                action => {
                    self.loop_stored = clamp_round(self.hue.at(now), 65535.0) as u16;
                    out.changed.push((ID, attr::COLOR_LOOP_STORED_ENHANCED_HUE));
                    // The loop moves EnhancedCurrentHue from its value or
                    // the start hue, so the hue sets the color.
                    self.set_mode(mode::EHS, out);
                    if action == 1 {
                        self.hue.set(self.loop_start.into(), now, out);
                    }
                    if !self.loop_active {
                        self.loop_active = true;
                        out.changed.push((ID, attr::COLOR_LOOP_ACTIVE));
                    }
                    started = true;
                }
            }
        }
        // A running loop takes a new direction or time at once (App
        // 3.2.8.19.7).
        if self.loop_active && (started || retimed) {
            self.run_loop(now, out);
            out.effects.push(self.loop_effect(now));
        }
        out.persist = true;
    }
}

impl Device {
    /// With a Color Control cluster (App 3.2).
    pub fn with_color(mut self, config: Config) -> Self {
        self.color = Some(Color::new(config));
        self
    }

    pub(crate) fn color_invoke(&mut self, command: u32, fv: &Value, call: &Call) -> Invoked {
        let Some(c) = &mut self.color else {
            return status(Status::UNSUPPORTED_COMMAND);
        };
        if zero_refused(command, fv) {
            return status(Status::INVALID_COMMAND);
        }
        // The temporary Options bitmap and ExecuteIfOff (App 3.2.7.11,
        // 3.2.8.3).
        let temp = super::level::temporary(c.options, fv, mask_tag(command));
        let off = self.on_off.as_ref().is_some_and(|o| !o.on);
        if off && temp & options::EXECUTE_IF_OFF == 0 {
            return status(Status::SUCCESS);
        }
        c.invoke(command, fv, call.now, &mut self.out);
        self.scene_state_changed();
        status(Status::SUCCESS)
    }

    /// The thing was supplied with power (App 3.2.7.23).
    pub(crate) fn color_power_up(&mut self, now: u64) {
        if let Some(c) = &mut self.color {
            let effects = c.power_up(now, &mut self.out);
            self.out.effects.extend(effects);
        }
    }

    /// Couples the color temperature to the level (App 3.2.5.1): when
    /// the CoupleColorTempToLevel bit of `options` (the Level Control
    /// cluster's, or a command's temporary bitmap) is set and the color is
    /// a temperature, the temperature follows the level, from
    /// CoupleColorTempToLevelMinMireds at the highest level to the warmest
    /// the thing can go at the lowest.
    pub(crate) fn color_follow_level(&mut self, options: u8, now: u64) {
        if options & super::level::options::COUPLE_COLOR_TEMP_TO_LEVEL == 0 {
            return;
        }
        let (Some(c), Some(l)) = (&mut self.color, &self.level) else {
            return;
        };
        let Some(t) = c.config.temperatures else {
            return;
        };
        if c.mode != mode::CT || c.loop_active {
            return;
        }
        let Some((to, ms)) = l.heading(now) else {
            return;
        };
        let (min, max) = (f64::from(l.min()), f64::from(l.max()));
        let (warm, cool) = (f64::from(t.physical_max), f64::from(t.couple_min));
        let span = (max - min).max(1.0);
        let mireds = (warm - (f64::from(to) - min) * (warm - cool) / span)
            .round()
            .clamp(cool, warm);
        c.mireds.go_to(mireds, ms, now, &mut self.out);
        self.out.effects.push(c.ct_effect(ms, now));
        self.out.persist = true;
    }
}

// ----- scenes --------------------------------------------------------------

/// The attributes of the cluster's extension field set, in order (App
/// 3.2.7.1), with their AttributeValuePairStruct fields.
const SCENE_ATTRS: [(u32, u8); 9] = [
    (attr::CURRENT_X, 3),
    (attr::CURRENT_Y, 3),
    (attr::ENHANCED_CURRENT_HUE, 3),
    (attr::CURRENT_SATURATION, 1),
    (attr::COLOR_LOOP_ACTIVE, 1),
    (attr::COLOR_LOOP_DIRECTION, 1),
    (attr::COLOR_LOOP_TIME, 3),
    (attr::COLOR_TEMPERATURE_MIREDS, 3),
    (attr::ENHANCED_COLOR_MODE, 1),
];
/// The value a scene holds for an attribute not implemented: null, so
/// all ones (App 3.2.7.1).
const NULL16: i128 = 0xFFFF;
const NULL8: i128 = 0xFF;

/// Whether a field set has every attribute of the list (App 3.2.7.1).
pub(crate) fn scene_complete(pairs: &[super::scenes::Pair]) -> bool {
    SCENE_ATTRS
        .iter()
        .all(|(a, _)| pairs.iter().any(|p| p.attr == *a))
}

impl Color {
    pub(crate) fn scene_capture(&self, now: u64) -> super::scenes::FieldSet {
        let at = |a: &Axis| a.at(now).round() as i128;
        let (x, y) = if !self.has(feature::XY) {
            (0, 0)
        } else if self.mode == mode::CT {
            // A temperature is kept as xy too (App 3.2.7.1).
            let (x, y) = mireds_to_xy(self.mireds.at(now));
            (
                clamp_round(x * 65536.0, XY_MAX) as i128,
                clamp_round(y * 65536.0, XY_MAX) as i128,
            )
        } else {
            (at(&self.x), at(&self.y))
        };
        let cl = self.has(feature::CL);
        let values = [
            x,
            y,
            if self.has(feature::EHUE) {
                at(&self.hue).min(65535)
            } else {
                NULL16
            },
            if self.has(feature::HS) {
                at(&self.saturation)
            } else {
                NULL8
            },
            if cl { self.loop_active.into() } else { 0 },
            if cl { self.loop_increment.into() } else { 0 },
            if cl { self.loop_time.into() } else { 0 },
            if self.has(feature::CT) {
                at(&self.mireds)
            } else {
                NULL16
            },
            self.mode.into(),
        ];
        super::scenes::FieldSet {
            cluster: ID,
            pairs: SCENE_ATTRS
                .iter()
                .zip(values)
                .map(|((attr, tag), value)| super::scenes::Pair {
                    attr: *attr,
                    tag: *tag,
                    value,
                })
                .collect(),
        }
    }

    /// Recalls a field set over `ms` (App 1.4.9.12.4): by its
    /// EnhancedColorMode, through xy when that mode is not supported.
    /// Attributes of features not supported are ignored (App 3.2.7.1).
    pub(crate) fn scene_apply(
        &mut self,
        pairs: &[super::scenes::Pair],
        ms: u64,
        now: u64,
        out: &mut Out,
    ) {
        let get = |a: u32| pairs.iter().find(|p| p.attr == a).map(|p| p.value);
        let cl = self.has(feature::CL);
        let loop_on = cl && get(attr::COLOR_LOOP_ACTIVE) == Some(1);
        if cl {
            if self.loop_active && !loop_on {
                self.loop_active = false;
                out.changed.push((ID, attr::COLOR_LOOP_ACTIVE));
                self.hue.set(self.loop_stored.into(), now, out);
                out.effects.push(self.loop_effect(now));
            }
            if let Some(d) = get(attr::COLOR_LOOP_DIRECTION) {
                self.loop_increment = d == 1;
                out.changed.push((ID, attr::COLOR_LOOP_DIRECTION));
            }
            if let Some(t) = get(attr::COLOR_LOOP_TIME) {
                self.loop_time = t.clamp(0, 0xFFFF) as u16;
                out.changed.push((ID, attr::COLOR_LOOP_TIME));
            }
        }
        let wanted = get(attr::ENHANCED_COLOR_MODE).unwrap_or(-1);
        let m = if (0..=3).contains(&wanted) && self.supports(wanted as u8) {
            wanted as u8
        } else if wanted == i128::from(mode::EHS) && self.has(feature::HS) {
            mode::HS
        } else if self.has(feature::XY) {
            mode::XY
        } else {
            self.mode
        };
        let mut end = now + ms;
        match m {
            mode::XY => {
                self.enter(mode::XY, now, out);
                let v = |a| get(a).map(|v| (v as f64).clamp(0.0, XY_MAX));
                if let (Some(x), Some(y)) = (v(attr::CURRENT_X), v(attr::CURRENT_Y)) {
                    self.x.go_to(x, ms, now, out);
                    self.y.go_to(y, ms, now, out);
                    out.effects.push(self.xy_effect(ms, now));
                }
            }
            mode::CT => {
                self.enter(mode::CT, now, out);
                let (lo, hi) = self.physical();
                if let Some(t) = get(attr::COLOR_TEMPERATURE_MIREDS).filter(|t| *t != NULL16) {
                    self.mireds.go_to((t as f64).clamp(lo, hi), ms, now, out);
                    out.effects.push(self.ct_effect(ms, now));
                }
            }
            _ if !self.loop_active || loop_on => {
                self.enter(m, now, out);
                let hue = get(attr::ENHANCED_CURRENT_HUE)
                    .filter(|h| self.has(feature::EHUE) && (0..=0xFFFF).contains(h));
                let sat = get(attr::CURRENT_SATURATION).filter(|s| (0..=254).contains(s));
                if let Some(h) = hue.filter(|_| !self.loop_active) {
                    let (from, to) = (self.hue.at(now), h as f64);
                    self.hue.go(to, hue_delta(from, to, 0), ms, now, out);
                }
                if let Some(s) = sat {
                    self.saturation.go_to(s as f64, ms, now, out);
                }
                out.effects
                    .push(self.hs_effect(hue.is_some(), sat.is_some(), ms, now));
            }
            _ => end = now,
        }
        if loop_on && !self.loop_active {
            self.loop_stored = clamp_round(self.hue.at(now), 65535.0) as u16;
            out.changed.push((ID, attr::COLOR_LOOP_STORED_ENHANCED_HUE));
            self.loop_active = true;
            out.changed.push((ID, attr::COLOR_LOOP_ACTIVE));
            self.set_mode(mode::EHS, out);
            self.run_loop(now, out);
            out.effects.push(self.loop_effect(now));
        }
        out.persist = true;
        self.command(Some(end), now, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: (f64, f64), b: (f64, f64), by: f64) -> bool {
        (a.0 - b.0).abs() <= by && (a.1 - b.1).abs() <= by
    }

    // Hue and saturation as HSV over the sRGB primaries, and back.
    // req: APP-3.2-001, APP-3.2.7.3-002
    #[test]
    fn hue_and_saturation_through_xy() {
        // The primaries and white.
        assert!(close(hs_to_xy(0.0, 1.0), (0.64, 0.33), 0.002));
        assert!(close(hs_to_xy(1.0 / 3.0, 1.0), (0.30, 0.60), 0.002));
        assert!(close(hs_to_xy(2.0 / 3.0, 1.0), (0.15, 0.06), 0.002));
        assert!(close(hs_to_xy(0.4, 0.0), (0.3127, 0.3290), 0.002));
        for h in [0.0, 0.1, 0.25, 0.5, 0.7, 0.95] {
            for s in [0.3, 0.6, 1.0] {
                let (x, y) = hs_to_xy(h, s);
                let (h2, s2) = xy_to_hs(x, y);
                assert!(close((h, s), (h2, s2), 0.002), "{h} {s}: {h2} {s2}");
            }
        }
    }

    // Temperatures on the Planckian locus, and back by McCamy.
    // req: APP-3.2.7.9-003
    #[test]
    fn temperatures_through_xy() {
        // 6500 K is near D65; 2700 K a warm white.
        assert!(close(mireds_to_xy(1e6 / 6500.0), (0.3135, 0.3237), 0.003));
        assert!(close(mireds_to_xy(1e6 / 2700.0), (0.4600, 0.4106), 0.003));
        for m in [153.0, 250.0, 370.0, 500.0] {
            let (x, y) = mireds_to_xy(m);
            let back = xy_to_mireds(x, y);
            // McCamy is within 1.5% down to 2000 K.
            assert!((back - m).abs() / m < 0.015, "{m}: {back}");
        }
    }

    // The way round the hue circle for each direction.
    // req: APP-3.2.8.4.5-003
    #[test]
    fn hue_ways() {
        assert_eq!(hue_delta(0.0, 100.0, 0), 100.0);
        assert_eq!(hue_delta(0.0, 65000.0, 0), -535.0);
        assert_eq!(hue_delta(0.0, 65000.0, 1), 65000.0);
        assert_eq!(hue_delta(100.0, 0.0, 2), 65435.0);
        assert_eq!(hue_delta(0.0, 100.0, 3), -65435.0);
        // Equal ways: up, for both Shortest and Longest.
        let half = CIRCLE / 2.0;
        assert_eq!(hue_delta(0.0, half, 0), half);
        assert_eq!(hue_delta(0.0, half, 1), half);
        assert_eq!(hue_delta(5.0, 5.0, 3), 0.0);
    }
}
