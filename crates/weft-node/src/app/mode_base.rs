//! The Mode Base cluster (App 1.10) and the clusters derived from it: a
//! characteristic of the thing set to one of a list of modes, each mode
//! told apart by its mode tags.
//!
//! Each derived cluster is a [`Kind`]: its definition, the mode tags its
//! namespace adds to the common ones, the status codes it adds, whether
//! it allows the OnOff feature with StartUpMode and OnMode (none of the
//! standard ones do in 1.6.1) and ChangeToMode (all but Microwave Oven
//! Mode), and the rules it lays on SupportedModes. The standard kinds are
//! [`DISHWASHER`], [`LAUNDRY_WASHER`], [`REFRIGERATOR`], [`OVEN`],
//! [`MICROWAVE_OVEN`], [`ENERGY_EVSE`], [`WATER_HEATER`] and
//! [`DEVICE_ENERGY_MANAGEMENT`]; a manufacturer may derive its own
//! ([`Kind::manufacturer`]), which keeps the base cluster's optional
//! elements.
//!
//! ChangeToMode to another supported mode hands the mode to the
//! application as an [`Effect::Mode`](super::Effect::Mode) and answers
//! Success; on a device that follows its thing's reports the command goes
//! to the thing as a [`super::DeviceCommand`], CurrentMode waits for the
//! thing's report, and the application may answer with the thing's own
//! refusal ([`crate::runtime::Node::complete_command_response`] with
//! [`Kind::response`]). A mode that is not supported, or the mode the
//! thing is already in, is answered at once. CurrentMode the thing changed
//! itself comes from [`crate::runtime::Node::report_attribute`]. A thing
//! that cannot be reached is best answered with GenericFailure and a
//! reason through [`Kind::response`] too: completing the command with an
//! error status answers with that status, not a ChangeToModeResponse.

use std::collections::BTreeSet;

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, InstanceConfig, Response,
    quality,
};
use weft_im::model::types::{Constraint, DataType, Field, Kind as TypeKind, StructDef, t};
use weft_tlv::{Element, Value};

use super::{Call, Effect, Out, Part, ctx, status};
use crate::clusters::{f, string};

/// ClusterRevision of the base cluster (App 1.10.1), which a
/// manufacturer's derived cluster takes.
pub const REVISION: u16 = 2;

/// Feature bits (App 1.10.4).
pub mod feature {
    /// OnOff (DEPONOFF): CurrentMode follows the On/Off cluster through
    /// OnMode.
    pub const DEPONOFF: u32 = 1 << 0;
}

/// Attribute IDs (App 1.10.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const SUPPORTED_MODES: u32 = 0x0000;
    pub const CURRENT_MODE: u32 = 0x0001;
    pub const START_UP_MODE: u32 = 0x0002;
    pub const ON_MODE: u32 = 0x0003;
}

/// Command IDs (App 1.10.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const CHANGE_TO_MODE: u32 = 0x00;
    pub const CHANGE_TO_MODE_RESPONSE: u32 = 0x01;
}

/// The common StatusCode values of ChangeToModeResponse (App
/// 1.10.7.2.1.2).
pub mod change_status {
    #![allow(missing_docs)]
    pub const SUCCESS: u8 = 0x00;
    pub const UNSUPPORTED_MODE: u8 = 0x01;
    pub const GENERIC_FAILURE: u8 = 0x02;
    pub const INVALID_IN_MODE: u8 = 0x03;
    /// The first and last of the manufacturer's own codes (App
    /// 1.10.7.2.1.1).
    pub const MFG_FIRST: u8 = 0x80;
    pub const MFG_LAST: u8 = 0xBF;
}

/// The common ModeTag values (App 1.10.8), and the ranges of mode tag
/// values.
pub mod tag {
    #![allow(missing_docs)]
    pub const AUTO: u16 = 0x0000;
    pub const QUICK: u16 = 0x0001;
    pub const QUIET: u16 = 0x0002;
    pub const LOW_NOISE: u16 = 0x0003;
    pub const LOW_ENERGY: u16 = 0x0004;
    pub const VACATION: u16 = 0x0005;
    pub const MIN: u16 = 0x0006;
    pub const MAX: u16 = 0x0007;
    pub const NIGHT: u16 = 0x0008;
    pub const DAY: u16 = 0x0009;
    /// The manufacturer's own tag values, which go with a MfgCode.
    pub const MFG_FIRST: u16 = 0x8000;
    pub const MFG_LAST: u16 = 0xBFFF;
}

const COMMON_TAGS: std::ops::RangeInclusive<u16> = tag::AUTO..=tag::DAY;

// ----- definitions ---------------------------------------------------------

static FEATURES: [FeatureDef; 1] = [FeatureDef {
    bit: 0,
    code: "DEPONOFF",
    name: "OnOff",
    conformance: "O",
}];
/// The derived clusters of 1.6.1 all disallow the OnOff feature.
static FEATURES_X: [FeatureDef; 1] = [FeatureDef {
    bit: 0,
    code: "DEPONOFF",
    name: "OnOff",
    conformance: "X",
}];

static MFG_CODE: DataType = t::VENDOR_ID.constrained(Constraint::Desc);
static TAG_VALUE: DataType = t::UINT16;
static TAG_FIELDS: [Field; 2] = [
    f(0, "MfgCode", &MFG_CODE, "O"),
    f(1, "Value", &TAG_VALUE, "M"),
];
static TAG_STRUCT: StructDef = StructDef {
    name: "ModeTagStruct",
    fields: &TAG_FIELDS,
    fabric_scoped: false,
};
static TAG: DataType = DataType {
    kind: TypeKind::Struct(&TAG_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static TAGS: DataType = DataType {
    kind: TypeKind::List(&TAG),
    nullable: false,
    constraint: Constraint::Max(8),
};
/// Derived clusters ask for 1 to 8 tags.
static TAGS_1: DataType = DataType {
    kind: TypeKind::List(&TAG),
    nullable: false,
    constraint: Constraint::Range(1, 8),
};
static LABEL: DataType = string(64);

macro_rules! options {
    ($fields:ident, $st:ident, $opt:ident, $list:ident, $tags:ident) => {
        static $fields: [Field; 3] = [
            f(0, "Label", &LABEL, "M"),
            f(1, "Mode", &t::UINT8, "M"),
            f(2, "ModeTags", &$tags, "M"),
        ];
        static $st: StructDef = StructDef {
            name: "ModeOptionStruct",
            fields: &$fields,
            fabric_scoped: false,
        };
        static $opt: DataType = DataType {
            kind: TypeKind::Struct(&$st),
            nullable: false,
            constraint: Constraint::All,
        };
        static $list: DataType = DataType {
            kind: TypeKind::List(&$opt),
            nullable: false,
            constraint: Constraint::Range(2, 255),
        };
    };
}
options!(OPTION_FIELDS, OPTION_STRUCT, OPTION, OPTIONS, TAGS);
options!(
    OPTION_FIELDS_1,
    OPTION_STRUCT_1,
    OPTION_1,
    OPTIONS_1,
    TAGS_1
);

static MODE: DataType = t::UINT8.constrained(Constraint::Desc);
static MODE_N: DataType = t::UINT8.nullable().constrained(Constraint::Desc);

const N: u16 = quality::NON_VOLATILE;
const F: u16 = quality::FIXED;

static ATTRIBUTES: [AttributeDef; 4] = [
    AttributeDef::ro(attr::SUPPORTED_MODES, "SupportedModes", &OPTIONS, "M").q(F),
    AttributeDef::ro(attr::CURRENT_MODE, "CurrentMode", &MODE, "M").q(N),
    AttributeDef::rw(attr::START_UP_MODE, "StartUpMode", &MODE_N, "O").q(N),
    AttributeDef::rw(attr::ON_MODE, "OnMode", &MODE_N, "DEPONOFF").q(N),
];
/// A derived cluster's: 1 to 8 tags a mode, StartUpMode and OnMode
/// disallowed.
static ATTRIBUTES_X: [AttributeDef; 4] = [
    AttributeDef::ro(attr::SUPPORTED_MODES, "SupportedModes", &OPTIONS_1, "M").q(F),
    AttributeDef::ro(attr::CURRENT_MODE, "CurrentMode", &MODE, "M").q(N),
    AttributeDef::rw(attr::START_UP_MODE, "StartUpMode", &MODE_N, "X").q(N),
    AttributeDef::rw(attr::ON_MODE, "OnMode", &MODE_N, "X").q(N),
];

static CHANGE_FIELDS: [Field; 1] = [f(0, "NewMode", &MODE, "M")];
static STATUS: DataType = t::UINT8.constrained(Constraint::Desc);
static STATUS_TEXT: DataType = string(64);
static RESPONSE_FIELDS: [Field; 2] = [
    f(0, "Status", &STATUS, "M"),
    f(1, "StatusText", &STATUS_TEXT, "[Status == Success], M"),
];
static COMMANDS: [CommandDef; 2] = [
    CommandDef::request(
        cmd::CHANGE_TO_MODE,
        "ChangeToMode",
        Response::Command(cmd::CHANGE_TO_MODE_RESPONSE),
        &CHANGE_FIELDS,
        "M",
    ),
    CommandDef::response(
        cmd::CHANGE_TO_MODE_RESPONSE,
        "ChangeToModeResponse",
        &RESPONSE_FIELDS,
        "M",
    ),
];
/// Microwave Oven Mode disallows both commands.
static COMMANDS_X: [CommandDef; 2] = [
    CommandDef::request(
        cmd::CHANGE_TO_MODE,
        "ChangeToMode",
        Response::Command(cmd::CHANGE_TO_MODE_RESPONSE),
        &CHANGE_FIELDS,
        "X",
    ),
    CommandDef::response(
        cmd::CHANGE_TO_MODE_RESPONSE,
        "ChangeToModeResponse",
        &RESPONSE_FIELDS,
        "X",
    ),
];

/// The definition of a manufacturer's cluster derived from Mode Base,
/// with the base cluster's elements and revision. `id` is a
/// manufacturer-specific cluster ID (a Vendor ID prefix and a suffix
/// from 0xFC00 to 0xFFFE).
pub const fn manufacturer_def(id: u32, name: &'static str) -> ClusterDef {
    ClusterDef {
        id,
        name,
        revision: REVISION,
        classification: Classification::Application,
        quality: 0,
        features: &FEATURES,
        attributes: &ATTRIBUTES,
        commands: &COMMANDS,
        events: &[],
    }
}

const fn derived_def(id: u32, name: &'static str, revision: u16, change: bool) -> ClusterDef {
    ClusterDef {
        id,
        name,
        revision,
        classification: Classification::Application,
        quality: 0,
        features: &FEATURES_X,
        attributes: &ATTRIBUTES_X,
        commands: if change { &COMMANDS } else { &COMMANDS_X },
        events: &[],
    }
}

// ----- the derived clusters ------------------------------------------------

/// Whether some mode has standard tag `v`.
fn some_has(modes: &[ModeOption], v: u16) -> bool {
    modes.iter().any(|m| m.has(v))
}

/// Dishwasher Mode (App 8.3).
pub mod dishwasher {
    use super::*;
    /// Cluster ID.
    pub const ID: u32 = 0x0059;
    /// The tags of its namespace (App 8.3.7.1).
    pub mod tag {
        #![allow(missing_docs)]
        pub const NORMAL: u16 = 0x4000;
        pub const HEAVY: u16 = 0x4001;
        pub const LIGHT: u16 = 0x4002;
    }
    /// The cluster definition (App 8.3, revision 3).
    pub static DEF: ClusterDef = derived_def(ID, "Dishwasher Mode", 3, true);
    /// Some mode is Normal (App 8.3.6.1).
    pub(super) fn rule(m: &[ModeOption]) -> bool {
        some_has(m, tag::NORMAL)
    }
}

/// Laundry Washer Mode (App 8.5), for washers and dryers.
pub mod laundry_washer {
    use super::*;
    /// Cluster ID.
    pub const ID: u32 = 0x0051;
    /// The tags of its namespace (App 8.5.7.1).
    pub mod tag {
        #![allow(missing_docs)]
        pub const NORMAL: u16 = 0x4000;
        pub const DELICATE: u16 = 0x4001;
        pub const HEAVY: u16 = 0x4002;
        pub const WHITES: u16 = 0x4003;
    }
    /// The cluster definition (App 8.5, revision 3).
    pub static DEF: ClusterDef = derived_def(ID, "Laundry Washer Mode", 3, true);
    /// Some mode is Normal (App 8.5.6.1).
    pub(super) fn rule(m: &[ModeOption]) -> bool {
        some_has(m, tag::NORMAL)
    }
}

/// Refrigerator And Temperature Controlled Cabinet Mode (App 8.7).
pub mod refrigerator {
    use super::*;
    /// Cluster ID.
    pub const ID: u32 = 0x0052;
    /// The tags of its namespace (App 8.7.7.1).
    pub mod tag {
        #![allow(missing_docs)]
        pub const RAPID_COOL: u16 = 0x4000;
        pub const RAPID_FREEZE: u16 = 0x4001;
    }
    /// The cluster definition (App 8.7, revision 3).
    pub static DEF: ClusterDef = derived_def(
        ID,
        "Refrigerator And Temperature Controlled Cabinet Mode",
        3,
        true,
    );
    /// Some mode is Auto (App 8.7.6.1).
    pub(super) fn rule(m: &[ModeOption]) -> bool {
        some_has(m, super::tag::AUTO)
    }
}

/// Oven Mode (App 8.11).
pub mod oven {
    use super::*;
    /// Cluster ID.
    pub const ID: u32 = 0x0049;
    /// The tags of its namespace (App 8.11.7.1).
    pub mod tag {
        #![allow(missing_docs)]
        pub const BAKE: u16 = 0x4000;
        pub const CONVECTION: u16 = 0x4001;
        pub const GRILL: u16 = 0x4002;
        pub const ROAST: u16 = 0x4003;
        pub const CLEAN: u16 = 0x4004;
        pub const CONVECTION_BAKE: u16 = 0x4005;
        pub const CONVECTION_ROAST: u16 = 0x4006;
        pub const WARMING: u16 = 0x4007;
        pub const PROOFING: u16 = 0x4008;
        pub const STEAM: u16 = 0x4009;
        pub const AIR_FRY: u16 = 0x400A;
        pub const AIR_SOUS_VIDE: u16 = 0x400B;
        pub const FROZEN_FOOD: u16 = 0x400C;
    }
    /// The cluster definition (App 8.11, revision 2).
    pub static DEF: ClusterDef = derived_def(ID, "Oven Mode", 2, true);
    /// Some mode is Bake (App 8.11.6.1).
    pub(super) fn rule(m: &[ModeOption]) -> bool {
        some_has(m, tag::BAKE)
    }
}

/// Microwave Oven Mode (App 8.12): no ChangeToMode; the thing alone sets
/// the mode.
pub mod microwave_oven {
    use super::*;
    /// Cluster ID.
    pub const ID: u32 = 0x005E;
    /// The tags of its namespace (App 8.12.7.1).
    pub mod tag {
        #![allow(missing_docs)]
        pub const NORMAL: u16 = 0x4000;
        pub const DEFROST: u16 = 0x4001;
    }
    /// The cluster definition (App 8.12, revision 2).
    pub static DEF: ClusterDef = derived_def(ID, "Microwave Oven Mode", 2, false);
    /// Exactly one mode is Normal, and none is both Normal and Defrost
    /// (App 8.12.5.1).
    pub(super) fn rule(m: &[ModeOption]) -> bool {
        m.iter().filter(|o| o.has(tag::NORMAL)).count() == 1
            && !m.iter().any(|o| o.has(tag::NORMAL) && o.has(tag::DEFROST))
    }
}

/// Energy EVSE Mode (App 9.4).
pub mod energy_evse {
    use super::*;
    /// Cluster ID.
    pub const ID: u32 = 0x009D;
    /// The tags of its namespace (App 9.4.7.1).
    pub mod tag {
        #![allow(missing_docs)]
        pub const MANUAL: u16 = 0x4000;
        pub const TIME_OF_USE: u16 = 0x4001;
        pub const SOLAR_CHARGING: u16 = 0x4002;
        pub const V2X: u16 = 0x4003;
    }
    /// The cluster definition (App 9.4, revision 2).
    pub static DEF: ClusterDef = derived_def(ID, "Energy EVSE Mode", 2, true);
    /// Some mode is Manual, and no Manual mode is also TimeOfUse or
    /// SolarCharging (App 9.4.6.1).
    pub(super) fn rule(m: &[ModeOption]) -> bool {
        some_has(m, tag::MANUAL)
            && !m.iter().any(|o| {
                o.has(tag::MANUAL) && (o.has(tag::TIME_OF_USE) || o.has(tag::SOLAR_CHARGING))
            })
    }
}

/// Water Heater Mode (App 9.6).
pub mod water_heater {
    use super::*;
    /// Cluster ID.
    pub const ID: u32 = 0x009E;
    /// The tags of its namespace (App 9.6.7.1).
    pub mod tag {
        #![allow(missing_docs)]
        pub const OFF: u16 = 0x4000;
        pub const MANUAL: u16 = 0x4001;
        pub const TIMED: u16 = 0x4002;
    }
    /// The cluster definition (App 9.6, revision 1).
    pub static DEF: ClusterDef = derived_def(ID, "Water Heater Mode", 1, true);
    /// Some mode is Manual and some Off, and a mode has at most one of
    /// Off, Manual and Timed (App 9.6.6.1).
    pub(super) fn rule(m: &[ModeOption]) -> bool {
        some_has(m, tag::MANUAL)
            && some_has(m, tag::OFF)
            && m.iter().all(|o| {
                [tag::OFF, tag::MANUAL, tag::TIMED]
                    .into_iter()
                    .filter(|v| o.has(*v))
                    .count()
                    <= 1
            })
    }
}

/// Device Energy Management Mode (App 9.8).
pub mod device_energy_management {
    use super::*;
    /// Cluster ID.
    pub const ID: u32 = 0x009F;
    /// The tags of its namespace (App 9.8.7.1).
    pub mod tag {
        #![allow(missing_docs)]
        pub const NO_OPTIMIZATION: u16 = 0x4000;
        pub const DEVICE_OPTIMIZATION: u16 = 0x4001;
        pub const LOCAL_OPTIMIZATION: u16 = 0x4002;
        pub const GRID_OPTIMIZATION: u16 = 0x4003;
    }
    /// The cluster definition (App 9.8, revision 2).
    pub static DEF: ClusterDef = derived_def(ID, "Device Energy Management Mode", 2, true);
    /// Some mode is NoOptimization, some LocalOptimization and some
    /// GridOptimization; no mode that allows optimization is also
    /// NoOptimization (App 9.8.6.1).
    pub(super) fn rule(m: &[ModeOption]) -> bool {
        some_has(m, tag::NO_OPTIMIZATION)
            && some_has(m, tag::LOCAL_OPTIMIZATION)
            && some_has(m, tag::GRID_OPTIMIZATION)
            && !m.iter().any(|o| {
                o.has(tag::NO_OPTIMIZATION)
                    && [
                        tag::DEVICE_OPTIMIZATION,
                        tag::LOCAL_OPTIMIZATION,
                        tag::GRID_OPTIMIZATION,
                    ]
                    .into_iter()
                    .any(|v| o.has(v))
            })
    }
}

/// A cluster derived from Mode Base.
pub struct Kind {
    def: &'static ClusterDef,
    /// The standard tag values its namespace adds (0x4000 to 0x7FFF).
    tags: &'static [u16],
    /// The status codes it adds (0x40 to 0x7F).
    statuses: &'static [u8],
    /// Whether DEPONOFF, StartUpMode and OnMode are allowed.
    on_off: bool,
    /// Whether ChangeToMode is.
    change: bool,
    /// Its own rules for SupportedModes.
    rule: fn(&[ModeOption]) -> bool,
    /// A manufacturer's own derivation.
    manufacturer: bool,
}

fn no_rule(_: &[ModeOption]) -> bool {
    true
}

const fn standard(
    def: &'static ClusterDef,
    tags: &'static [u16],
    change: bool,
    rule: fn(&[ModeOption]) -> bool,
) -> Kind {
    Kind {
        def,
        tags,
        statuses: &[],
        on_off: false,
        change,
        rule,
        manufacturer: false,
    }
}

/// Dishwasher Mode (App 8.3).
pub static DISHWASHER: Kind = standard(
    &dishwasher::DEF,
    &[0x4000, 0x4001, 0x4002],
    true,
    dishwasher::rule,
);
/// Laundry Washer Mode (App 8.5).
pub static LAUNDRY_WASHER: Kind = standard(
    &laundry_washer::DEF,
    &[0x4000, 0x4001, 0x4002, 0x4003],
    true,
    laundry_washer::rule,
);
/// Refrigerator And Temperature Controlled Cabinet Mode (App 8.7).
pub static REFRIGERATOR: Kind = standard(
    &refrigerator::DEF,
    &[0x4000, 0x4001],
    true,
    refrigerator::rule,
);
/// Oven Mode (App 8.11).
pub static OVEN: Kind = standard(
    &oven::DEF,
    &[
        0x4000, 0x4001, 0x4002, 0x4003, 0x4004, 0x4005, 0x4006, 0x4007, 0x4008, 0x4009, 0x400A,
        0x400B, 0x400C,
    ],
    true,
    oven::rule,
);
/// Microwave Oven Mode (App 8.12).
pub static MICROWAVE_OVEN: Kind = standard(
    &microwave_oven::DEF,
    &[0x4000, 0x4001],
    false,
    microwave_oven::rule,
);
/// Energy EVSE Mode (App 9.4).
pub static ENERGY_EVSE: Kind = standard(
    &energy_evse::DEF,
    &[0x4000, 0x4001, 0x4002, 0x4003],
    true,
    energy_evse::rule,
);
/// Water Heater Mode (App 9.6).
pub static WATER_HEATER: Kind = standard(
    &water_heater::DEF,
    &[0x4000, 0x4001, 0x4002],
    true,
    water_heater::rule,
);
/// Device Energy Management Mode (App 9.8).
pub static DEVICE_ENERGY_MANAGEMENT: Kind = standard(
    &device_energy_management::DEF,
    &[0x4000, 0x4001, 0x4002, 0x4003],
    true,
    device_energy_management::rule,
);

impl Kind {
    /// A manufacturer's own cluster derived from Mode Base, defined with
    /// [`manufacturer_def`]: the standard tags its namespace adds
    /// (0x4000 to 0x7FFF) and the status codes it adds (0x40 to 0x7F).
    /// It may have the OnOff feature, StartUpMode and OnMode.
    pub const fn manufacturer(
        def: &'static ClusterDef,
        tags: &'static [u16],
        statuses: &'static [u8],
    ) -> Self {
        Self {
            def,
            tags,
            statuses,
            on_off: true,
            change: true,
            rule: no_rule,
            manufacturer: true,
        }
    }

    /// Cluster ID.
    pub fn id(&self) -> u32 {
        self.def.id
    }

    /// The fields of a ChangeToModeResponse with StatusCode `status`, for
    /// an application that answers a ChangeToMode the thing could not
    /// take ([`crate::runtime::Node::complete_command_response`]); `None`
    /// for a code the cluster does not define, or a text the code does
    /// not allow. Success may carry a text; GenericFailure,
    /// InvalidInMode, the cluster's own codes and the manufacturer's
    /// (0x80 to 0xBF) need one, of at most 64 bytes. UnsupportedMode is
    /// the node's to answer.
    pub fn response(&self, status: u8, text: &str) -> Option<Value> {
        use change_status as s;
        if text.len() > 64 {
            return None;
        }
        let refusal = match status {
            s::SUCCESS => false,
            s::GENERIC_FAILURE | s::INVALID_IN_MODE | s::MFG_FIRST..=s::MFG_LAST => true,
            0x40..=0x7F if self.statuses.contains(&status) => true,
            _ => return None,
        };
        if refusal && text.is_empty() {
            return None;
        }
        Some(response_fields(status, text))
    }

    /// Whether a tag is a standard one of this cluster's.
    fn standard_tag(&self, v: u16) -> bool {
        COMMON_TAGS.contains(&v) || self.tags.contains(&v)
    }
}

/// Status and StatusText. The text goes with every answer, an empty one
/// where there is nothing to say, since only a refusal needs one and an
/// empty text is always allowed.
fn response_fields(status: u8, text: &str) -> Value {
    Value::Structure(vec![
        ctx(0, Value::Unsigned(status.into())),
        ctx(1, Value::Utf8(text.into())),
    ])
}

fn respond(status: u8) -> Invoked {
    Invoked::Response(cmd::CHANGE_TO_MODE_RESPONSE, response_fields(status, ""))
}

// ----- configuration ------------------------------------------------------

/// A mode tag (App 1.10.5.1): a standard one, or the manufacturer's own
/// with its Vendor ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModeTag {
    /// MfgCode: the manufacturer's Vendor ID, for its own tag.
    pub mfg_code: Option<u16>,
    /// Value.
    pub value: u16,
}

impl ModeTag {
    /// A standard tag: a common one ([`tag`]) or one of the derived
    /// cluster's namespace.
    pub const fn standard(value: u16) -> Self {
        Self {
            mfg_code: None,
            value,
        }
    }

    /// A manufacturer's tag, 0x8000 to 0xBFFF in the namespace of its
    /// Vendor ID.
    pub const fn manufacturer(vendor: u16, value: u16) -> Self {
        Self {
            mfg_code: Some(vendor),
            value,
        }
    }

    fn to_value(self) -> Value {
        let mut v = Vec::new();
        if let Some(m) = self.mfg_code {
            v.push(ctx(0, Value::Unsigned(m.into())));
        }
        v.push(ctx(1, Value::Unsigned(self.value.into())));
        Value::Structure(v)
    }
}

/// A mode the thing supports (App 1.10.5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModeOption {
    /// Label, at most 64 bytes, unique in the list.
    pub label: String,
    /// Mode, unique in the list.
    pub mode: u8,
    /// ModeTags: 1 to 8 distinct tags, at least one standard; no two
    /// modes have the same set.
    pub tags: Vec<ModeTag>,
}

impl ModeOption {
    /// A mode with standard tags.
    pub fn new(label: &str, mode: u8, tags: &[u16]) -> Self {
        Self {
            label: label.into(),
            mode,
            tags: tags.iter().map(|v| ModeTag::standard(*v)).collect(),
        }
    }

    /// Whether the mode has standard tag `v`.
    fn has(&self, v: u16) -> bool {
        self.tags.contains(&ModeTag::standard(v))
    }
}

/// A Mode Base cluster's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// SupportedModes: 2 to 255.
    pub modes: Vec<ModeOption>,
    /// CurrentMode at first start.
    pub current: u8,
    /// StartUpMode, if served (only where the cluster allows it): its
    /// value at first start.
    pub start_up: Option<Option<u8>>,
    /// OnMode with the OnOff feature (only where the cluster allows it;
    /// needs an On/Off cluster on the endpoint): its value at first
    /// start.
    pub on_mode: Option<Option<u8>>,
}

impl Config {
    /// These modes, the first current, without StartUpMode or OnOff.
    pub fn new(modes: Vec<ModeOption>) -> Self {
        Self {
            current: modes.first().map_or(0, |m| m.mode),
            modes,
            start_up: None,
            on_mode: None,
        }
    }

    fn supported(&self, m: u8) -> bool {
        self.modes.iter().any(|o| o.mode == m)
    }
}

// ----- the cluster ---------------------------------------------------------

#[derive(Clone)]
pub(crate) struct ModeBase {
    kind: &'static Kind,
    config: Config,
    current: u8,
    start_up: Option<u8>,
    on_mode: Option<u8>,
    follows: bool,
}

impl ModeBase {
    fn id(&self) -> u32 {
        self.kind.def.id
    }

    fn set(&mut self, m: u8, out: &mut Out) {
        if m != self.current {
            self.current = m;
            out.changed.push((self.id(), attr::CURRENT_MODE));
            out.persist = true;
        }
    }

    /// Puts the thing in mode `m`: CurrentMode follows at once, unless
    /// the thing is to report it.
    fn change(&mut self, m: u8, out: &mut Out) {
        if !self.follows {
            self.set(m, out);
        }
        out.effects.push(Effect::Mode {
            cluster: self.id(),
            mode: m,
        });
    }

    fn nullable_mode(&self, v: &Value) -> Result<Option<u8>, Status> {
        super::nullable(v)
            .ok_or(Status::CONSTRAINT_ERROR)?
            .map(|n| {
                u8::try_from(n)
                    .ok()
                    .filter(|m| self.config.supported(*m))
                    .ok_or(Status::CONSTRAINT_ERROR)
            })
            .transpose()
    }

    /// Whether the tags of one mode are as App 1.10.5.1 and 1.10.5.2 ask.
    fn tags_ok(&self, o: &ModeOption) -> bool {
        let distinct: BTreeSet<_> = o.tags.iter().collect();
        (1..=8).contains(&o.tags.len())
            && distinct.len() == o.tags.len()
            && o.tags.iter().any(|t| t.mfg_code.is_none())
            && o.tags.iter().all(|t| match t.mfg_code {
                Some(v) => vendor(v) && (tag::MFG_FIRST..=tag::MFG_LAST).contains(&t.value),
                None => self.kind.standard_tag(t.value),
            })
    }
}

/// Whether `id` is a manufacturer-specific cluster ID: a vendor's prefix
/// (0x0001 to 0xFFF4) and a suffix from 0xFC00 to 0xFFFE (Core 7.21.2).
fn manufacturer_id(id: u32) -> bool {
    use weft_im::model::mei;
    mei::is_custom(id) && mei::valid(mei::IdKind::Cluster, id)
}

/// Whether `v` names a vendor (Core Table 1): 0x0000 is the standard
/// itself, and nothing above the test vendors is allocated.
fn vendor(v: u16) -> bool {
    (0x0001..=0xFFF4).contains(&v)
}

impl Part for ModeBase {
    fn def(&self) -> &'static ClusterDef {
        self.kind.def
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut i = InstanceConfig::default();
        if self.config.on_mode.is_some() {
            i.feature_map |= feature::DEPONOFF;
        }
        if self.config.start_up.is_some() {
            i.attributes.insert(attr::START_UP_MODE);
        }
        i
    }

    fn needs_on_off(&self) -> bool {
        self.config.on_mode.is_some()
    }

    /// SupportedModes as App 1.10.6.1 and the derived cluster ask, the
    /// modes in use among them.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let k = self.kind;
        // A manufacturer's derivation adds tags only in the derived range
        // and status codes only in theirs (App 1.10.8, 1.10.7.2.1.1).
        let def_ok = !k.manufacturer
            || (manufacturer_id(k.def.id)
                && std::ptr::eq(k.def.attributes, ATTRIBUTES.as_slice())
                && k.tags.iter().all(|v| (0x4000..=0x7FFF).contains(v))
                && k.statuses.iter().all(|v| (0x40..=0x7F).contains(v)));
        let mut modes = BTreeSet::new();
        let mut labels = BTreeSet::new();
        let mut sets = BTreeSet::new();
        let ok = def_ok
            && (2..=255).contains(&c.modes.len())
            && c.modes.iter().all(|o| {
                let set: BTreeSet<ModeTag> = o.tags.iter().copied().collect();
                modes.insert(o.mode)
                    && labels.insert(o.label.as_str())
                    && o.label.len() <= 64
                    && self.tags_ok(o)
                    && sets.insert(set)
            })
            && (k.rule)(&c.modes)
            && (k.on_off || (c.start_up.is_none() && c.on_mode.is_none()))
            && c.supported(c.current)
            && [c.start_up, c.on_mode]
                .into_iter()
                .flatten()
                .flatten()
                .all(|m| c.supported(m));
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        let c = &self.config;
        match attribute {
            attr::SUPPORTED_MODES => Ok(Value::Array(
                c.modes
                    .iter()
                    .map(|o| {
                        Element::anonymous(Value::Structure(vec![
                            ctx(0, Value::Utf8(o.label.clone())),
                            ctx(1, Value::Unsigned(o.mode.into())),
                            ctx(
                                2,
                                Value::Array(
                                    o.tags
                                        .iter()
                                        .map(|t| Element::anonymous(t.to_value()))
                                        .collect(),
                                ),
                            ),
                        ]))
                    })
                    .collect(),
            )),
            attr::CURRENT_MODE => Ok(Value::Unsigned(self.current.into())),
            attr::START_UP_MODE if c.start_up.is_some() => Ok(super::opt_u(self.start_up)),
            attr::ON_MODE if c.on_mode.is_some() => Ok(super::opt_u(self.on_mode)),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    /// StartUpMode and OnMode: null or a supported mode (App 1.10.6.3,
    /// 1.10.6.4).
    fn write(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::START_UP_MODE if self.config.start_up.is_some() => {
                self.start_up = self.nullable_mode(value)?;
            }
            attr::ON_MODE if self.config.on_mode.is_some() => {
                self.on_mode = self.nullable_mode(value)?;
            }
            attr::START_UP_MODE | attr::ON_MODE => return Err(Status::UNSUPPORTED_ATTRIBUTE),
            _ => return Err(Status::UNSUPPORTED_WRITE),
        }
        out.changed.push((self.id(), attribute));
        out.persist = true;
        Ok(())
    }

    /// ChangeToMode, always answered by a ChangeToModeResponse (App
    /// 1.10.7.1).
    fn invoke(&mut self, command: u32, fields: &Value, _call: &Call, out: &mut Out) -> Invoked {
        if command != cmd::CHANGE_TO_MODE || !self.kind.change {
            return status(Status::UNSUPPORTED_COMMAND);
        }
        let Some(n) = crate::fields::uint(fields, 0) else {
            return status(Status::INVALID_COMMAND);
        };
        let Some(m) = u8::try_from(n).ok().filter(|m| self.config.supported(*m)) else {
            // Not one of SupportedModes: an empty text goes with it.
            return respond(change_status::UNSUPPORTED_MODE);
        };
        if m != self.current {
            self.change(m, out);
        }
        respond(change_status::SUCCESS)
    }

    /// The mode the thing is in, or (following its reports) a setting it
    /// keeps itself.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::CURRENT_MODE => {
                let m = super::uint(value)
                    .and_then(|n| u8::try_from(n).ok())
                    .filter(|m| self.config.supported(*m))
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                self.set(m, out);
                Ok(())
            }
            attr::START_UP_MODE | attr::ON_MODE if self.follows => {
                self.write(attribute, value, now, out)
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn follow_reports(&mut self) {
        self.follows = true;
    }

    /// Powered up: OnMode when the On/Off cluster starts on and OnMode is
    /// not null, else StartUpMode when not null (App 1.10.6.3,
    /// 1.10.6.4.1).
    fn power_up(&mut self, starts_on: bool, out: &mut Out) {
        let m = self
            .on_mode
            .filter(|_| starts_on && self.config.on_mode.is_some())
            .or(self.start_up.filter(|_| self.config.start_up.is_some()));
        if let Some(m) = m {
            self.change(m, out);
        }
    }

    /// The On/Off cluster went from off to on: CurrentMode to OnMode, if
    /// not null (App 1.10.6.4).
    fn turned_on(&mut self, out: &mut Out) {
        if let Some(m) = self.on_mode.filter(|_| self.config.on_mode.is_some())
            && m != self.current
        {
            self.change(m, out);
        }
    }

    fn save(&self) -> Option<Value> {
        Some(Value::Structure(vec![
            ctx(0, Value::Unsigned(self.current.into())),
            ctx(1, super::opt_u(self.start_up)),
            ctx(2, super::opt_u(self.on_mode)),
        ]))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let get = |i| crate::fields::get(saved, i).and_then(super::nullable);
        let ok = |m: Option<u64>| {
            m.and_then(|m| u8::try_from(m).ok())
                .filter(|m| self.config.supported(*m))
        };
        if let Some(m) = ok(get(0).flatten()) {
            self.current = m;
        }
        if let Some(m) = get(1) {
            self.start_up = ok(m);
        }
        if let Some(m) = get(2) {
            self.on_mode = ok(m);
        }
        Ok(())
    }
}

impl super::Device {
    /// With a cluster derived from Mode Base (App 1.10): one of the
    /// standard [`Kind`]s or a manufacturer's. OnMode needs an On/Off
    /// cluster on the device.
    pub fn with_mode(self, kind: &'static Kind, config: Config) -> Self {
        self.with_part(ModeBase {
            kind,
            current: config.current,
            start_up: config.start_up.flatten(),
            on_mode: config.on_mode.flatten(),
            follows: false,
            config,
        })
    }
}
