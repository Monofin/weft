//! The Closure Control cluster (App 5.4): the overall state and control
//! of a closure (a gate, a garage door, a window, a blind) in discrete
//! positions, with its latch, speed, calibration, protection and manual
//! operation.
//!
//! The node runs the command logic and the MainState machine; what the
//! closure is to do goes to the application as an
//! [`Effect::ClosureControl`](super::Effect::ClosureControl). What the
//! closure does is the application's to report
//! ([`crate::runtime::Node::report_attribute`]): OverallCurrentState as it
//! moves, MainState when it waits, is protected, disengaged or done
//! calibrating, CurrentErrorList when something goes wrong, and an
//! estimate of CountdownTime. A device that follows its thing's reports
//! leaves MainState, OverallTargetState and OverallCurrentState to those
//! reports alone.
//!
//! The Closure Dimension instances of the closure's panels (App 5.5) are
//! associated with this cluster through a [`Link`] (App 5.4.4): they
//! refuse to move in the states that forbid it, and their motion shows in
//! MainState.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, MutexGuard};

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, EventDef, FeatureDef, InstanceConfig,
    Privilege, Response, quality,
};
use weft_im::model::types::{Bit, Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_tlv::{Element, Value};

use super::{Call, Effect, Out, Part, ctx, status};
use crate::clusters::basic_information::event_def;
use crate::clusters::{enum8, ev, f};

/// Cluster ID.
pub const ID: u32 = 0x0104;
/// ClusterRevision (App 5.4.1).
pub const REVISION: u16 = 1;

/// Feature bits (App 5.4.5).
pub mod feature {
    /// Positioning (PS).
    pub const PS: u32 = 1 << 0;
    /// MotionLatching (LT).
    pub const LT: u32 = 1 << 1;
    /// Instantaneous (IS).
    pub const IS: u32 = 1 << 2;
    /// Speed (SP).
    pub const SP: u32 = 1 << 3;
    /// Ventilation (VT).
    pub const VT: u32 = 1 << 4;
    /// Pedestrian (PD).
    pub const PD: u32 = 1 << 5;
    /// Calibration (CL).
    pub const CL: u32 = 1 << 6;
    /// Protection (PT).
    pub const PT: u32 = 1 << 7;
    /// ManuallyOperable (MO).
    pub const MO: u32 = 1 << 8;
}

/// Attribute IDs (App 5.4.7).
pub mod attr {
    #![allow(missing_docs)]
    pub const COUNTDOWN_TIME: u32 = 0x0000;
    pub const MAIN_STATE: u32 = 0x0001;
    pub const CURRENT_ERROR_LIST: u32 = 0x0002;
    pub const OVERALL_CURRENT_STATE: u32 = 0x0003;
    pub const OVERALL_TARGET_STATE: u32 = 0x0004;
    pub const LATCH_CONTROL_MODES: u32 = 0x0005;
}

/// Command IDs (App 5.4.8).
pub mod cmd {
    #![allow(missing_docs)]
    pub const STOP: u32 = 0x00;
    pub const MOVE_TO: u32 = 0x01;
    pub const CALIBRATE: u32 = 0x02;
}

/// Event IDs (App 5.4.9).
pub mod event {
    #![allow(missing_docs)]
    pub const OPERATIONAL_ERROR: u32 = 0x00;
    pub const MOVEMENT_COMPLETED: u32 = 0x01;
    pub const ENGAGE_STATE_CHANGED: u32 = 0x02;
    pub const SECURE_STATE_CHANGED: u32 = 0x03;
}

/// CurrentPositionEnum (App 5.4.6.1).
pub mod current_position {
    #![allow(missing_docs)]
    pub const FULLY_CLOSED: u8 = 0;
    pub const FULLY_OPENED: u8 = 1;
    pub const PARTIALLY_OPENED: u8 = 2;
    pub const OPENED_FOR_PEDESTRIAN: u8 = 3;
    pub const OPENED_FOR_VENTILATION: u8 = 4;
    pub const OPENED_AT_SIGNATURE: u8 = 5;
}

/// TargetPositionEnum (App 5.4.6.2).
pub mod target_position {
    #![allow(missing_docs)]
    pub const MOVE_TO_FULLY_CLOSED: u8 = 0;
    pub const MOVE_TO_FULLY_OPEN: u8 = 1;
    pub const MOVE_TO_PEDESTRIAN_POSITION: u8 = 2;
    pub const MOVE_TO_VENTILATION_POSITION: u8 = 3;
    pub const MOVE_TO_SIGNATURE_POSITION: u8 = 4;
}

/// MainStateEnum (App 5.4.6.3).
pub mod main_state {
    #![allow(missing_docs)]
    pub const STOPPED: u8 = 0;
    pub const MOVING: u8 = 1;
    pub const WAITING_FOR_MOTION: u8 = 2;
    pub const ERROR: u8 = 3;
    pub const CALIBRATING: u8 = 4;
    pub const PROTECTED: u8 = 5;
    pub const DISENGAGED: u8 = 6;
    pub const SETUP_REQUIRED: u8 = 7;
}

/// ClosureErrorEnum's general values (App 5.4.6.4); 0x80 to 0xBF are the
/// manufacturer's.
pub mod error {
    #![allow(missing_docs)]
    pub const PHYSICALLY_BLOCKED: u8 = 0;
    pub const BLOCKED_BY_SENSOR: u8 = 1;
    pub const TEMPERATURE_LIMITED: u8 = 2;
    pub const MAINTENANCE_REQUIRED: u8 = 3;
    pub const INTERNAL_INTERFERENCE: u8 = 4;
}

/// ThreeLevelAutoEnum (Core 7.19.2.50).
pub mod speed {
    #![allow(missing_docs)]
    pub const AUTO: u8 = 0;
    pub const LOW: u8 = 1;
    pub const MEDIUM: u8 = 2;
    pub const HIGH: u8 = 3;
}

/// LatchControlModesBitmap (App 5.4.6.7, 5.5.6.10).
pub mod latch_control {
    #![allow(missing_docs)]
    pub const REMOTE_LATCHING: u8 = 1 << 0;
    pub const REMOTE_UNLATCHING: u8 = 1 << 1;
}

/// The longest CountdownTime, in seconds (App 5.4.7).
pub const MAX_COUNTDOWN: u32 = 259_200;

static FEATURES: [FeatureDef; 9] = [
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
        code: "IS",
        name: "Instantaneous",
        conformance: "O",
    },
    FeatureDef {
        bit: 3,
        code: "SP",
        name: "Speed",
        conformance: "[PS & !IS]",
    },
    FeatureDef {
        bit: 4,
        code: "VT",
        name: "Ventilation",
        conformance: "[PS]",
    },
    FeatureDef {
        bit: 5,
        code: "PD",
        name: "Pedestrian",
        conformance: "[PS]",
    },
    FeatureDef {
        bit: 6,
        code: "CL",
        name: "Calibration",
        conformance: "[PS]",
    },
    FeatureDef {
        bit: 7,
        code: "PT",
        name: "Protection",
        conformance: "O",
    },
    FeatureDef {
        bit: 8,
        code: "MO",
        name: "ManuallyOperable",
        conformance: "O",
    },
];

static CURRENT_POSITION_VALUES: [EnumValue; 6] = [
    ev(0, "FullyClosed", "M"),
    ev(1, "FullyOpened", "M"),
    ev(2, "PartiallyOpened", "M"),
    ev(3, "OpenedForPedestrian", "PD"),
    ev(4, "OpenedForVentilation", "VT"),
    ev(5, "OpenedAtSignature", "M"),
];
static TARGET_POSITION_VALUES: [EnumValue; 5] = [
    ev(0, "MoveToFullyClosed", "M"),
    ev(1, "MoveToFullyOpen", "M"),
    ev(2, "MoveToPedestrianPosition", "PD"),
    ev(3, "MoveToVentilationPosition", "VT"),
    ev(4, "MoveToSignaturePosition", "M"),
];
static MAIN_STATE_VALUES: [EnumValue; 8] = [
    ev(0, "Stopped", "M"),
    ev(1, "Moving", "M"),
    ev(2, "WaitingForMotion", "M"),
    ev(3, "Error", "M"),
    ev(4, "Calibrating", "CL"),
    ev(5, "Protected", "PT"),
    ev(6, "Disengaged", "MO"),
    ev(7, "SetupRequired", "M"),
];
static ERROR_VALUES: [EnumValue; 69] = {
    let mut v = [ev(0, "", ""); 69];
    let names = [
        "PhysicallyBlocked",
        "BlockedBySensor",
        "TemperatureLimited",
        "MaintenanceRequired",
        "InternalInterference",
    ];
    let mut i = 0;
    while i < 5 {
        v[i] = ev(i as u16, names[i], "M");
        i += 1;
    }
    // The manufacturer's range.
    let mut m = 0;
    while m < 64 {
        v[5 + m] = ev(0x80 + m as u16, "ManufacturerError", "M");
        m += 1;
    }
    v
};
pub(crate) static THREE_LEVEL_AUTO_VALUES: [EnumValue; 4] = [
    ev(0, "Auto", "M"),
    ev(1, "Low", "M"),
    ev(2, "Medium", "M"),
    ev(3, "High", "M"),
];

static CURRENT_POSITION: DataType = enum8(&CURRENT_POSITION_VALUES).nullable();
static TARGET_POSITION: DataType = enum8(&TARGET_POSITION_VALUES).nullable();
static MAIN_STATE: DataType = enum8(&MAIN_STATE_VALUES);
static ERROR: DataType = enum8(&ERROR_VALUES);
pub(crate) static SPEED: DataType = enum8(&THREE_LEVEL_AUTO_VALUES);
static BOOL_N: DataType = t::BOOL.nullable();
static ERRORS: DataType = DataType {
    kind: Kind::List(&ERROR),
    nullable: false,
    constraint: Constraint::Max(10),
};
static ERRORS_EVENT: DataType = DataType {
    kind: Kind::List(&ERROR),
    nullable: false,
    constraint: Constraint::Range(1, 10),
};
static COUNTDOWN: DataType = t::ELAPSED_S
    .nullable()
    .constrained(Constraint::Max(MAX_COUNTDOWN as i128));

static CURRENT_FIELDS: [Field; 4] = [
    f(0, "Position", &CURRENT_POSITION, "PS"),
    f(1, "Latch", &BOOL_N, "LT"),
    f(2, "Speed", &SPEED, "SP"),
    f(3, "SecureState", &BOOL_N, "M"),
];
static CURRENT_STRUCT: StructDef = StructDef {
    name: "OverallCurrentStateStruct",
    fields: &CURRENT_FIELDS,
    fabric_scoped: false,
};
static CURRENT: DataType = DataType {
    kind: Kind::Struct(&CURRENT_STRUCT),
    nullable: true,
    constraint: Constraint::All,
};
static TARGET_FIELDS: [Field; 3] = [
    f(0, "Position", &TARGET_POSITION, "PS"),
    f(1, "Latch", &BOOL_N, "LT"),
    f(2, "Speed", &SPEED, "SP"),
];
static TARGET_STRUCT: StructDef = StructDef {
    name: "OverallTargetStateStruct",
    fields: &TARGET_FIELDS,
    fabric_scoped: false,
};
static TARGET: DataType = DataType {
    kind: Kind::Struct(&TARGET_STRUCT),
    nullable: true,
    constraint: Constraint::All,
};
pub(crate) static LATCH_CONTROL_BITS: [Bit; 2] = [
    Bit {
        bit: 0,
        width: 1,
        name: "RemoteLatching",
        conformance: "LT",
    },
    Bit {
        bit: 1,
        width: 1,
        name: "RemoteUnlatching",
        conformance: "LT",
    },
];
pub(crate) static LATCH_CONTROL: DataType = DataType {
    kind: Kind::Bitmap {
        bytes: 1,
        bits: &LATCH_CONTROL_BITS,
    },
    nullable: false,
    constraint: Constraint::All,
};

static ATTRIBUTES: [AttributeDef; 6] = [
    AttributeDef::ro(
        attr::COUNTDOWN_TIME,
        "CountdownTime",
        &COUNTDOWN,
        "[PS & !IS]",
    )
    .q(quality::QUIETER_REPORTING),
    AttributeDef::ro(attr::MAIN_STATE, "MainState", &MAIN_STATE, "M"),
    AttributeDef::ro(attr::CURRENT_ERROR_LIST, "CurrentErrorList", &ERRORS, "M"),
    AttributeDef::ro(
        attr::OVERALL_CURRENT_STATE,
        "OverallCurrentState",
        &CURRENT,
        "M",
    ),
    AttributeDef::ro(
        attr::OVERALL_TARGET_STATE,
        "OverallTargetState",
        &TARGET,
        "M",
    ),
    AttributeDef::ro(
        attr::LATCH_CONTROL_MODES,
        "LatchControlModes",
        &LATCH_CONTROL,
        "LT",
    )
    .q(quality::FIXED),
];

// The MoveTo fields take any value of their base type: one outside the
// field's own constraint is ignored when its feature is not supported,
// and refused by the cluster only when it is (App 5.4.8.2).
static MOVE_TO_FIELDS: [Field; 3] = [
    f(0, "Position", &t::UINT8, "O.a+"),
    f(1, "Latch", &t::BOOL, "O.a+"),
    f(2, "Speed", &t::UINT8, "O.a+"),
];
static COMMANDS: [CommandDef; 3] = [
    CommandDef::request(cmd::STOP, "Stop", Response::Status, &[], "!IS"),
    CommandDef::request(
        cmd::MOVE_TO,
        "MoveTo",
        Response::Status,
        &MOVE_TO_FIELDS,
        "M",
    )
    .timed(),
    CommandDef::request(cmd::CALIBRATE, "Calibrate", Response::Status, &[], "CL")
        .privilege(Privilege::Manage)
        .timed(),
];

static ERROR_FIELDS: [Field; 1] = [f(0, "ErrorState", &ERRORS_EVENT, "M")];
static ENGAGE_FIELDS: [Field; 1] = [f(0, "EngageValue", &t::BOOL, "M")];
static SECURE_FIELDS: [Field; 1] = [f(0, "SecureValue", &t::BOOL, "M")];
static EVENTS: [EventDef; 4] = [
    event_def(
        event::OPERATIONAL_ERROR,
        "OperationalError",
        Priority::Critical,
        &ERROR_FIELDS,
        "M",
    ),
    event_def(
        event::MOVEMENT_COMPLETED,
        "MovementCompleted",
        Priority::Info,
        &[],
        "!IS",
    ),
    event_def(
        event::ENGAGE_STATE_CHANGED,
        "EngageStateChanged",
        Priority::Info,
        &ENGAGE_FIELDS,
        "MO",
    ),
    event_def(
        event::SECURE_STATE_CHANGED,
        "SecureStateChanged",
        Priority::Info,
        &SECURE_FIELDS,
        "M",
    ),
];

/// The cluster definition (App 5.4).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Closure Control",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

/// What the closure is to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Stop moving or calibrating, as fast as it can (App 5.4.8.1).
    Stop,
    /// Move (App 5.4.8.2): each field the closure is to act on, after
    /// the fallbacks; `None` where it keeps what it has.
    MoveTo {
        /// TargetPositionEnum.
        position: Option<u8>,
        /// Latched (true) or unlatched.
        latch: Option<bool>,
        /// ThreeLevelAutoEnum.
        speed: Option<u8>,
    },
    /// Calibrate (App 5.4.8.3).
    Calibrate,
}

/// OverallCurrentState's fields (App 5.4.6.5); each applies with its
/// feature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CurrentState {
    /// CurrentPositionEnum; `None` for unknown.
    pub position: Option<u8>,
    /// Fully latched; `None` for unknown.
    pub latch: Option<bool>,
    /// ThreeLevelAutoEnum.
    pub speed: u8,
    /// Securing the space; `None` for unknown. Never true unless the
    /// position is FullyClosed (PS) and the latch latched (LT).
    pub secure: Option<bool>,
}

/// OverallTargetState's fields (App 5.4.6.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TargetState {
    /// TargetPositionEnum; `None` for none.
    pub position: Option<u8>,
    /// The latch wanted; `None` for none.
    pub latch: Option<bool>,
    /// ThreeLevelAutoEnum.
    pub speed: u8,
}

/// The association of a Closure Control cluster with the Closure
/// Dimension clusters of the same closure (App 5.4.4, 5.5.4): give the
/// same link to the one and to each of the others.
#[derive(Clone, Debug, Default)]
pub struct Link(Arc<Mutex<Linked>>);

#[derive(Debug, Default)]
pub(crate) struct Linked {
    /// The Closure Control cluster's MainState.
    pub main_state: u8,
    /// The number of Closure Dimension clusters so far, to name them.
    pub panels: usize,
    /// The Closure Dimension clusters whose position or latch has yet
    /// to reach its target.
    pub moving: BTreeSet<usize>,
    /// Counts Stop commands run on the Closure Control cluster.
    pub stops: u64,
}

impl Link {
    /// A new association.
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, Linked> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// A Closure Control cluster's configuration.
#[derive(Clone, Debug)]
pub struct Config {
    /// Feature bits ([`feature`]): PS or LT or both; SP needs PS and not
    /// IS; VT, PD and CL need PS.
    pub features: u32,
    /// LatchControlModes, with LT.
    pub latch_control_modes: u8,
    /// MainState until the application reports one.
    pub main_state: u8,
    /// OverallCurrentState until the application reports one; `None`
    /// (null) for unknown.
    pub current: Option<CurrentState>,
    /// The speed the closure moves at when none was asked for, with SP.
    pub default_speed: u8,
    /// Whether the closure has a Signature position of its own; without
    /// one, the Signature position is the fully opened one (App
    /// 5.4.6.1.1).
    pub signature: bool,
    /// The association with the closure's Closure Dimension clusters.
    pub link: Link,
}

impl Config {
    /// A closure with these features, stopped, its state unknown.
    pub fn new(features: u32) -> Self {
        Self {
            features,
            latch_control_modes: 0,
            main_state: main_state::STOPPED,
            current: None,
            default_speed: speed::AUTO,
            signature: false,
            link: Link::new(),
        }
    }
}

/// The CurrentPositionEnum a TargetPositionEnum reaches, for a closure
/// with a Signature position of its own or not.
fn reached_by(target: u8, signature: bool) -> u8 {
    match target {
        target_position::MOVE_TO_SIGNATURE_POSITION if !signature => current_position::FULLY_OPENED,
        target_position::MOVE_TO_FULLY_CLOSED => current_position::FULLY_CLOSED,
        target_position::MOVE_TO_FULLY_OPEN => current_position::FULLY_OPENED,
        target_position::MOVE_TO_PEDESTRIAN_POSITION => current_position::OPENED_FOR_PEDESTRIAN,
        target_position::MOVE_TO_VENTILATION_POSITION => current_position::OPENED_FOR_VENTILATION,
        _ => current_position::OPENED_AT_SIGNATURE,
    }
}

fn in_motion(s: u8) -> bool {
    matches!(s, main_state::MOVING | main_state::WAITING_FOR_MOTION)
}

#[derive(Clone)]
pub(crate) struct ClosureControl {
    config: Config,
    main: u8,
    errors: Vec<u8>,
    current: Option<CurrentState>,
    target: Option<TargetState>,
    /// CountdownTime as last set and the System Time it was set at.
    countdown: Option<(u32, u64)>,
    /// Whether the countdown's reaching zero has been marked.
    zero_marked: bool,
    /// Whether MainState went to Moving for the closure's own MoveTo,
    /// not only for a panel's motion.
    own_motion: bool,
    /// Whether the application reported a motion the node did not start
    /// (a local control, say): only the application ends it.
    app_motion: bool,
    follows: bool,
}

impl ClosureControl {
    pub(crate) fn new(config: Config) -> Self {
        let mut c = Self {
            main: config.main_state,
            errors: Vec::new(),
            current: config.current,
            target: None,
            countdown: None,
            zero_marked: true,
            own_motion: false,
            app_motion: false,
            follows: false,
            config,
        };
        if let Some(mut s) = c.current {
            // Fields of features the closure lacks are not its state.
            if !c.has(feature::PS) {
                s.position = None;
            }
            if !c.has(feature::LT) {
                s.latch = None;
            }
            c.current = Some(c.with_secure(s, Some(s.secure)));
        }
        c.config.link.lock().main_state = c.main;
        c
    }

    fn has(&self, f: u32) -> bool {
        self.config.features & f != 0
    }

    fn reached(&self, target: u8) -> u8 {
        reached_by(target, self.config.signature)
    }

    fn countdown_served(&self) -> bool {
        self.has(feature::PS) && !self.has(feature::IS)
    }

    /// Whether a MainStateEnum value is one the features allow.
    fn main_state_ok(&self, s: u8) -> bool {
        match s {
            0..=3 | main_state::SETUP_REQUIRED => true,
            main_state::CALIBRATING => self.has(feature::CL),
            main_state::PROTECTED => self.has(feature::PT),
            main_state::DISENGAGED => self.has(feature::MO),
            _ => false,
        }
    }

    fn current_position_ok(&self, p: u8) -> bool {
        match p {
            current_position::OPENED_FOR_PEDESTRIAN => self.has(feature::PD),
            current_position::OPENED_FOR_VENTILATION => self.has(feature::VT),
            0..=5 => true,
            _ => false,
        }
    }

    fn target_position_ok(&self, p: u8) -> bool {
        match p {
            target_position::MOVE_TO_PEDESTRIAN_POSITION => self.has(feature::PD),
            target_position::MOVE_TO_VENTILATION_POSITION => self.has(feature::VT),
            0..=4 => true,
            _ => false,
        }
    }

    /// SecureState from the position and latch, as far as they are known
    /// (App 5.4.6.5.4); a reported value stands unless the conditions
    /// show it false.
    fn with_secure(&self, mut s: CurrentState, reported: Option<Option<bool>>) -> CurrentState {
        let mut known = true;
        let mut met = true;
        if self.has(feature::PS) {
            match s.position {
                Some(p) => met &= p == current_position::FULLY_CLOSED,
                None => known = false,
            }
        }
        if self.has(feature::LT) {
            match s.latch {
                Some(l) => met &= l,
                None => known = false,
            }
        }
        let derived = known.then_some(met);
        s.secure = match reported {
            Some(Some(true)) if derived == Some(false) => Some(false),
            Some(r) => r,
            None => derived,
        };
        s
    }

    fn remaining(&self, now: u64) -> Option<u32> {
        self.countdown.map(|(v, at)| {
            let gone = now.saturating_sub(at) / 1000;
            v.saturating_sub(u32::try_from(gone).unwrap_or(u32::MAX))
        })
    }

    /// Sets CountdownTime, marked for report unless it only went on with
    /// the time (App 5.4.7.1).
    fn set_countdown(&mut self, v: Option<u32>, now: u64, out: &mut Out) {
        if !self.countdown_served() {
            return;
        }
        let was = self.remaining(now);
        self.countdown = v.map(|v| (v, now));
        self.zero_marked = v.is_none_or(|v| v == 0);
        if was != v {
            out.changed.push((ID, attr::COUNTDOWN_TIME));
        }
    }

    /// Moves MainState, with the events that go with it.
    fn set_main(&mut self, s: u8, now: u64, out: &mut Out) {
        let old = self.main;
        if s == old {
            return;
        }
        self.main = s;
        self.config.link.lock().main_state = s;
        out.changed.push((ID, attr::MAIN_STATE));
        // The operation tracked changed (App 5.4.7.1).
        if self.countdown_served() {
            out.changed.push((ID, attr::COUNTDOWN_TIME));
        }
        if in_motion(old) && !in_motion(s) {
            self.own_motion = false;
            self.app_motion = false;
            if self.countdown_served() && !self.follows {
                self.countdown = Some((0, now));
                self.zero_marked = true;
            }
            // Out of motion, the speed shown is the default one (App
            // 5.4.6.5.3).
            if self.has(feature::SP)
                && !self.follows
                && let Some(c) = &mut self.current
                && c.speed != self.config.default_speed
            {
                c.speed = self.config.default_speed;
                out.changed.push((ID, attr::OVERALL_CURRENT_STATE));
            }
            if !self.has(feature::IS) {
                out.events.push((
                    ID,
                    event::MOVEMENT_COMPLETED,
                    Priority::Info,
                    Value::Structure(Vec::new()),
                ));
            }
        }
        if self.has(feature::MO) && (old == main_state::DISENGAGED) != (s == main_state::DISENGAGED)
        {
            out.events.push((
                ID,
                event::ENGAGE_STATE_CHANGED,
                Priority::Info,
                Value::Structure(vec![ctx(0, Value::Bool(s != main_state::DISENGAGED))]),
            ));
        }
    }

    fn set_current(&mut self, s: Option<CurrentState>, out: &mut Out) {
        if s == self.current {
            return;
        }
        let was = self.current.and_then(|c| c.secure);
        self.current = s;
        out.changed.push((ID, attr::OVERALL_CURRENT_STATE));
        let now = s.and_then(|c| c.secure);
        if let Some(v) = now
            && was != now
        {
            out.events.push((
                ID,
                event::SECURE_STATE_CHANGED,
                Priority::Info,
                Value::Structure(vec![ctx(0, Value::Bool(v))]),
            ));
        }
    }

    fn set_target(&mut self, s: Option<TargetState>, out: &mut Out) {
        if s != self.target {
            self.target = s;
            out.changed.push((ID, attr::OVERALL_TARGET_STATE));
        }
    }

    /// Whether the closure is where its target puts it.
    fn target_reached(&self) -> bool {
        let Some(t) = self.target else { return true };
        let c = self.current;
        let pos = !self.has(feature::PS)
            || t.position
                .is_none_or(|p| c.and_then(|c| c.position) == Some(self.reached(p)));
        let latch =
            !self.has(feature::LT) || t.latch.is_none_or(|l| c.and_then(|c| c.latch) == Some(l));
        pos && latch
    }

    /// Ends a motion the node runs once the closure and its panels are
    /// where they were sent.
    fn settle(&mut self, now: u64, out: &mut Out) {
        if self.follows || self.app_motion || self.main != main_state::MOVING {
            return;
        }
        let panels = !self.config.link.lock().moving.is_empty();
        if !panels && (!self.own_motion || self.target_reached()) {
            self.set_main(main_state::STOPPED, now, out);
        }
    }

    fn encode_current(&self) -> Value {
        let Some(s) = self.current else {
            return Value::Null;
        };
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
        m.push(ctx(3, s.secure.map_or(Value::Null, Value::Bool)));
        Value::Structure(m)
    }

    fn encode_target(&self) -> Value {
        let Some(s) = self.target else {
            return Value::Null;
        };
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

    fn speed_of(v: &Value) -> Option<u8> {
        super::uint(v)
            .and_then(|n| u8::try_from(n).ok())
            .filter(|s| *s <= speed::HIGH)
    }

    /// A reported OverallCurrentState: null, or its fields; one left out
    /// is unknown (the speed the default).
    fn parse_current(&self, v: &Value) -> Result<Option<CurrentState>, Status> {
        if matches!(v, Value::Null) {
            return Ok(None);
        }
        let m = super::quiet::members(v).ok_or(Status::INVALID_DATA_TYPE)?;
        let mut s = CurrentState {
            position: None,
            latch: None,
            speed: self.config.default_speed,
            secure: None,
        };
        if self.has(feature::PS)
            && let Some(p) = m.get(&0)
        {
            s.position = super::nullable(p)
                .ok_or(Status::CONSTRAINT_ERROR)?
                .map(|p| {
                    u8::try_from(p)
                        .ok()
                        .filter(|p| self.current_position_ok(*p))
                        .ok_or(Status::CONSTRAINT_ERROR)
                })
                .transpose()?;
        }
        if self.has(feature::LT)
            && let Some(l) = m.get(&1)
        {
            s.latch = nullable_bool(l)?;
        }
        if self.has(feature::SP)
            && let Some(sp) = m.get(&2)
        {
            s.speed = Self::speed_of(sp).ok_or(Status::CONSTRAINT_ERROR)?;
        }
        let reported = m.get(&3).map(|v| nullable_bool(v)).transpose()?;
        Ok(Some(self.with_secure(s, reported)))
    }

    fn parse_target(&self, v: &Value) -> Result<Option<TargetState>, Status> {
        if matches!(v, Value::Null) {
            return Ok(None);
        }
        let m = super::quiet::members(v).ok_or(Status::INVALID_DATA_TYPE)?;
        let mut s = TargetState {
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
                    u8::try_from(p)
                        .ok()
                        .filter(|p| self.target_position_ok(*p))
                        .ok_or(Status::CONSTRAINT_ERROR)
                })
                .transpose()?;
        }
        if self.has(feature::LT)
            && let Some(l) = m.get(&1)
        {
            s.latch = nullable_bool(l)?;
        }
        if self.has(feature::SP)
            && let Some(sp) = m.get(&2)
        {
            s.speed = Self::speed_of(sp).ok_or(Status::CONSTRAINT_ERROR)?;
        }
        Ok(Some(s))
    }

    fn stop(&mut self, now: u64, out: &mut Out) -> Invoked {
        out.effects.push(Effect::ClosureControl(Action::Stop));
        if !self.follows
            && matches!(
                self.main,
                main_state::MOVING | main_state::WAITING_FOR_MOTION | main_state::CALIBRATING
            )
        {
            self.halt(now, out);
        }
        status(Status::SUCCESS)
    }

    /// Ends whatever motion there is where the closure and its panels
    /// are: MainState Stopped, and each panel's target where it stands.
    fn halt(&mut self, now: u64, out: &mut Out) {
        {
            let mut l = self.config.link.lock();
            l.moving.clear();
            l.stops += 1;
        }
        self.set_main(main_state::STOPPED, now, out);
    }

    fn move_to(&mut self, fields: &Value, now: u64, out: &mut Out) -> Invoked {
        // A field whose feature is not supported counts as absent; one
        // whose feature is must be within its constraints.
        let get = |id| crate::fields::get(fields, id);
        let position = match get(0).filter(|_| self.has(feature::PS)) {
            Some(v) => match super::uint(v).and_then(|n| u8::try_from(n).ok()) {
                Some(p) if self.target_position_ok(p) => Some(p),
                _ => return status(Status::CONSTRAINT_ERROR),
            },
            None => None,
        };
        let latch = match get(1).filter(|_| self.has(feature::LT)) {
            Some(Value::Bool(b)) => Some(*b),
            Some(_) => return status(Status::CONSTRAINT_ERROR),
            None => None,
        };
        let speed = match get(2).filter(|_| self.has(feature::SP)) {
            Some(v) => match Self::speed_of(v) {
                Some(s) => Some(s),
                None => return status(Status::CONSTRAINT_ERROR),
            },
            None => None,
        };
        if !matches!(
            self.main,
            main_state::MOVING | main_state::WAITING_FOR_MOTION | main_state::STOPPED
        ) {
            return status(Status::INVALID_IN_STATE);
        }
        // Fallbacks: the target's position and latch, when known.
        let target = self.target;
        let to_position = position.or(target.and_then(|t| t.position));
        let to_latch = latch.or(target.and_then(|t| t.latch));
        let current = self.current;
        let cur_latch = current.and_then(|c| c.latch);
        // A latch change the closure cannot make remotely.
        if let Some(l) = latch
            && cur_latch != Some(l)
        {
            let need = if l {
                latch_control::REMOTE_LATCHING
            } else {
                latch_control::REMOTE_UNLATCHING
            };
            if self.config.latch_control_modes & need == 0 {
                return status(Status::INVALID_IN_STATE);
            }
        }
        // Latched, a position change needs an unlatch with it.
        let cur_position = current.and_then(|c| c.position);
        let moves = to_position.is_some_and(|p| cur_position != Some(self.reached(p)));
        if moves && cur_latch == Some(true) && latch != Some(false) {
            return status(Status::INVALID_IN_STATE);
        }
        let speed_to = if self.has(feature::SP) {
            Some(speed.unwrap_or(speed::AUTO))
        } else {
            None
        };
        let action = Effect::ClosureControl(Action::MoveTo {
            position: to_position,
            latch: to_latch,
            speed: speed_to,
        });
        if self.follows {
            out.effects.push(action);
            return status(Status::SUCCESS);
        }
        // With nothing asked for (no field, or only fields of features
        // the closure lacks) there is nothing to set the target to.
        if to_position.is_some() || to_latch.is_some() || speed_to.is_some() {
            let new_target = TargetState {
                position: to_position,
                latch: to_latch,
                speed: speed_to.unwrap_or(target.map_or(self.config.default_speed, |t| t.speed)),
            };
            self.set_target(Some(new_target), out);
        }
        // Whether the closure already is as asked: the position and latch
        // it is to have (given or fallen back on) and a speed given.
        let all_match = to_position.is_none_or(|p| cur_position == Some(self.reached(p)))
            && to_latch.is_none_or(|l| cur_latch == Some(l))
            && speed.is_none_or(|s| current.is_some_and(|c| c.speed == s));
        if all_match {
            if in_motion(self.main) {
                // Whatever motion there was, the panels' too, ends where
                // it is.
                out.effects.push(Effect::ClosureControl(Action::Stop));
                self.halt(now, out);
            }
            self.set_main(main_state::STOPPED, now, out);
            return status(Status::SUCCESS);
        }
        out.effects.push(action);
        if self.has(feature::SP)
            && let Some(s) = speed_to
        {
            let mut c = current.unwrap_or(CurrentState {
                position: None,
                latch: None,
                speed: self.config.default_speed,
                secure: None,
            });
            c.speed = s;
            let c = self.with_secure(c, Some(c.secure));
            self.set_current(Some(c), out);
        }
        if self.has(feature::IS) {
            // The closure is there at once (App 5.4.5.3).
            let mut c = self.current.unwrap_or(CurrentState {
                position: None,
                latch: None,
                speed: self.config.default_speed,
                secure: None,
            });
            if let Some(p) = to_position {
                c.position = Some(self.reached(p));
            }
            if let Some(l) = to_latch {
                c.latch = Some(l);
            }
            let c = self.with_secure(c, None);
            self.set_current(Some(c), out);
            self.set_main(main_state::STOPPED, now, out);
            return status(Status::SUCCESS);
        }
        if !in_motion(self.main) {
            self.set_main(main_state::MOVING, now, out);
        }
        self.own_motion = true;
        self.app_motion = false;
        // How long it takes is the closure's to tell.
        self.set_countdown(None, now, out);
        status(Status::SUCCESS)
    }

    fn calibrate(&mut self, now: u64, out: &mut Out) -> Invoked {
        match self.main {
            main_state::CALIBRATING => status(Status::SUCCESS),
            main_state::STOPPED | main_state::SETUP_REQUIRED => {
                out.effects.push(Effect::ClosureControl(Action::Calibrate));
                if !self.follows {
                    self.set_main(main_state::CALIBRATING, now, out);
                }
                status(Status::SUCCESS)
            }
            _ => status(Status::INVALID_IN_STATE),
        }
    }

    fn report_errors(&mut self, v: &Value, now: u64, out: &mut Out) -> Result<(), Status> {
        let Value::Array(list) = v else {
            return Err(Status::INVALID_DATA_TYPE);
        };
        if list.len() > 10 {
            return Err(Status::CONSTRAINT_ERROR);
        }
        let mut errors = Vec::new();
        for e in list {
            let n = super::uint(&e.value)
                .and_then(|n| u8::try_from(n).ok())
                .filter(|n| *n <= error::INTERNAL_INTERFERENCE || (0x80..=0xBF).contains(n))
                .ok_or(Status::CONSTRAINT_ERROR)?;
            if errors.contains(&n) {
                return Err(Status::CONSTRAINT_ERROR);
            }
            errors.push(n);
        }
        if errors == self.errors {
            return Ok(());
        }
        let new = errors.iter().any(|e| !self.errors.contains(e));
        self.errors = errors;
        out.changed.push((ID, attr::CURRENT_ERROR_LIST));
        if new {
            out.events.push((
                ID,
                event::OPERATIONAL_ERROR,
                Priority::Critical,
                Value::Structure(vec![ctx(0, error_list(&self.errors))]),
            ));
            self.set_main(main_state::ERROR, now, out);
        } else if self.errors.is_empty() && self.main == main_state::ERROR {
            self.set_main(main_state::STOPPED, now, out);
        }
        Ok(())
    }
}

fn nullable_bool(v: &Value) -> Result<Option<bool>, Status> {
    match v {
        Value::Null => Ok(None),
        Value::Bool(b) => Ok(Some(*b)),
        _ => Err(Status::CONSTRAINT_ERROR),
    }
}

fn error_list(errors: &[u8]) -> Value {
    Value::Array(
        errors
            .iter()
            .map(|e| Element::anonymous(Value::Unsigned((*e).into())))
            .collect(),
    )
}

impl Part for ClosureControl {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut i = InstanceConfig {
            feature_map: self.config.features,
            ..Default::default()
        };
        if self.countdown_served() {
            i.attributes.insert(attr::COUNTDOWN_TIME);
        }
        i
    }

    /// The features' conformance (App 5.4.5), and settings within their
    /// types.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let has = |f| c.features & f != 0;
        let ps = has(feature::PS);
        let ok = c.features >> 9 == 0
            && (ps || has(feature::LT))
            && (!has(feature::SP) || (ps && !has(feature::IS)))
            && (ps || !has(feature::VT | feature::PD | feature::CL))
            && c.latch_control_modes & !3 == 0
            && (has(feature::LT) || c.latch_control_modes == 0)
            && self.main_state_ok(c.main_state)
            && c.default_speed <= speed::HIGH
            && c.current.is_none_or(|s| {
                s.position.is_none_or(|p| self.current_position_ok(p)) && s.speed <= speed::HIGH
            });
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, now: u64) -> Result<Value, Status> {
        match attribute {
            attr::COUNTDOWN_TIME if self.countdown_served() => {
                Ok(super::opt_u(self.remaining(now)))
            }
            attr::MAIN_STATE => Ok(Value::Unsigned(self.main.into())),
            attr::CURRENT_ERROR_LIST => Ok(error_list(&self.errors)),
            attr::OVERALL_CURRENT_STATE => Ok(self.encode_current()),
            attr::OVERALL_TARGET_STATE => Ok(self.encode_target()),
            attr::LATCH_CONTROL_MODES if self.has(feature::LT) => {
                Ok(Value::Unsigned(self.config.latch_control_modes.into()))
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn invoke(&mut self, command: u32, fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        match command {
            cmd::STOP if !self.has(feature::IS) => self.stop(call.now, out),
            cmd::MOVE_TO => self.move_to(fields, call.now, out),
            cmd::CALIBRATE if self.has(feature::CL) => self.calibrate(call.now, out),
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
            attr::MAIN_STATE => {
                let s = super::uint(value)
                    .and_then(|n| u8::try_from(n).ok())
                    .filter(|s| self.main_state_ok(*s))
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                // A motion the node did not start is the application's to
                // end.
                let started = in_motion(s) && !in_motion(self.main);
                self.set_main(s, now, out);
                if started {
                    self.app_motion = true;
                    self.own_motion = false;
                }
                Ok(())
            }
            attr::CURRENT_ERROR_LIST => self.report_errors(value, now, out),
            attr::OVERALL_CURRENT_STATE => {
                let s = self.parse_current(value)?;
                let s = match (s, self.has(feature::IS), self.target) {
                    // An instantaneous closure shows its target (App
                    // 5.4.5.3) once it has one.
                    (Some(mut s), true, Some(t)) if !self.follows => {
                        if let Some(p) = t.position {
                            s.position = Some(self.reached(p));
                        }
                        if let Some(l) = t.latch {
                            s.latch = Some(l);
                        }
                        Some(self.with_secure(s, None))
                    }
                    (s, ..) => s,
                };
                self.set_current(s, out);
                self.settle(now, out);
                Ok(())
            }
            attr::OVERALL_TARGET_STATE => {
                let s = self.parse_target(value)?;
                self.set_target(s, out);
                self.settle(now, out);
                Ok(())
            }
            attr::COUNTDOWN_TIME if self.countdown_served() => {
                let v = super::nullable(value)
                    .ok_or(Status::INVALID_DATA_TYPE)?
                    .map(|n| {
                        u32::try_from(n)
                            .ok()
                            .filter(|n| *n <= MAX_COUNTDOWN)
                            .ok_or(Status::CONSTRAINT_ERROR)
                    })
                    .transpose()?;
                self.set_countdown(v, now, out);
                Ok(())
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn next_due(&self) -> Option<u64> {
        match self.countdown {
            Some((v, at)) if !self.zero_marked && v > 0 => Some(at + u64::from(v) * 1000),
            _ => None,
        }
    }

    /// The countdown ran out: its reaching zero is reported.
    fn tick(&mut self, now: u64, out: &mut Out) {
        if let Some(due) = self.next_due()
            && now >= due
        {
            self.zero_marked = true;
            out.changed.push((ID, attr::COUNTDOWN_TIME));
        }
    }

    /// The panels' motion shows in MainState (App 5.4.4).
    fn poll(&mut self, now: u64, out: &mut Out) {
        if self.follows {
            return;
        }
        let panels = !self.config.link.lock().moving.is_empty();
        if panels && self.main == main_state::STOPPED {
            self.set_main(main_state::MOVING, now, out);
            self.set_countdown(None, now, out);
        } else {
            self.settle(now, out);
        }
    }

    fn follow_reports(&mut self) {
        self.follows = true;
    }
}

impl super::Device {
    /// With a Closure Control cluster (App 5.4).
    pub fn with_closure_control(self, config: Config) -> Self {
        self.with_part(ClosureControl::new(config))
    }
}
