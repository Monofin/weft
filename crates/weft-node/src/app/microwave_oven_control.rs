//! The Microwave Oven Control cluster (App 8.13): the cook time and power
//! of a microwave oven, set together by SetCookingParameters and extended
//! by AddMoreTime.
//!
//! The cluster works with the Operational State cluster (or one derived
//! from it) and the Microwave Oven Mode cluster of its endpoint (App 8.13,
//! DEV 13.11.8): SetCookingParameters sets the mode through the mode
//! cluster's ChangeToMode, sets CountdownTime to the new cook time, and
//! with StartAfterSetting starts the operation through the Start command;
//! AddMoreTime adds to CountdownTime too. Whether the oven takes either
//! command depends on its OperationalState ([`Config::settable_in`],
//! [`Config::add_time_in`]).
//!
//! The settings go to the application as an
//! [`Effect::MicrowaveOven`](super::Effect::MicrowaveOven), beside the
//! effects of the mode and operational state clusters. On a device that
//! follows its thing's reports, CookTime, PowerSetting and CountdownTime
//! wait for the thing's reports. The power is a number (PowerAsNumber), or,
//! with the `provisional` cargo feature, a choice among wattages
//! (PowerInWatts, [`Config::watts`]).

use std::collections::BTreeMap;

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, InstanceConfig, Response,
    quality,
};
use weft_im::model::types::{Constraint, DataType, Field, t};
use weft_tlv::Value;

use super::operational_state::{self as os, state};
use super::{Call, Effect, Out, Part, ctx, status};
use crate::clusters::f;

/// Cluster ID.
pub const ID: u32 = 0x005F;
/// ClusterRevision (App 8.13.1).
pub const REVISION: u16 = 1;

/// The Microwave Oven Mode cluster (App 8.12).
pub const MODE_CLUSTER: u32 = 0x005E;
/// Its SupportedModes, CurrentMode and ChangeToMode (Mode Base, App 1.10).
const SUPPORTED_MODES: u32 = 0x0000;
const CURRENT_MODE: u32 = 0x0001;
const CHANGE_TO_MODE: u32 = 0x00;
/// ChangeToModeResponse Status values (App 1.10.7.2.1): Success and
/// InvalidInMode.
const CHANGE_SUCCESS: u64 = 0x00;
const CHANGE_INVALID_IN_MODE: u64 = 0x03;
/// The Normal mode tag of Microwave Oven Mode (App 8.12.7.1).
pub const NORMAL_TAG: u16 = 0x4000;

/// Feature bits (App 8.13.4).
pub mod feature {
    /// PowerAsNumber (PWRNUM).
    pub const PWRNUM: u32 = 1 << 0;
    /// PowerInWatts (WATTS): provisional, with the `provisional` feature
    /// only.
    pub const WATTS: u32 = 1 << 1;
    /// PowerNumberLimits (PWRLMTS).
    pub const PWRLMTS: u32 = 1 << 2;
}

/// Attribute IDs (App 8.13.5).
pub mod attr {
    #![allow(missing_docs)]
    pub const COOK_TIME: u32 = 0x0000;
    pub const MAX_COOK_TIME: u32 = 0x0001;
    pub const POWER_SETTING: u32 = 0x0002;
    pub const MIN_POWER: u32 = 0x0003;
    pub const MAX_POWER: u32 = 0x0004;
    pub const POWER_STEP: u32 = 0x0005;
    pub const SUPPORTED_WATTS: u32 = 0x0006;
    pub const SELECTED_WATT_INDEX: u32 = 0x0007;
    pub const WATT_RATING: u32 = 0x0008;
}

/// Command IDs (App 8.13.6).
pub mod cmd {
    #![allow(missing_docs)]
    pub const SET_COOKING_PARAMETERS: u32 = 0x00;
    pub const ADD_MORE_TIME: u32 = 0x01;
}

/// The cook time a SetCookingParameters without one sets, in seconds.
pub const DEFAULT_COOK_TIME: u32 = 30;
/// The largest MaxCookTime, a day in seconds.
pub const MAX_COOK_TIME: u32 = 86_400;

#[cfg(not(feature = "provisional"))]
static FEATURES: [FeatureDef; 2] = [PWRNUM_DEF, PWRLMTS_DEF];
#[cfg(feature = "provisional")]
static FEATURES: [FeatureDef; 3] = [
    PWRNUM_DEF,
    FeatureDef {
        bit: 1,
        code: "WATTS",
        name: "PowerInWatts",
        conformance: "O.a",
    },
    PWRLMTS_DEF,
];
const PWRNUM_DEF: FeatureDef = FeatureDef {
    bit: 0,
    code: "PWRNUM",
    name: "PowerAsNumber",
    conformance: "O.a",
};
const PWRLMTS_DEF: FeatureDef = FeatureDef {
    bit: 2,
    code: "PWRLMTS",
    name: "PowerNumberLimits",
    conformance: "[PWRNUM]",
};

const F: u16 = quality::FIXED;

static COOK_TIME: DataType = t::ELAPSED_S.constrained(Constraint::Desc);
static MAX_TIME: DataType = t::ELAPSED_S.constrained(Constraint::Range(1, MAX_COOK_TIME as i128));
static POWER: DataType = t::UINT8.constrained(Constraint::Desc);
static MIN_POWER: DataType = t::UINT8.constrained(Constraint::Range(1, 99));
static MAX_POWER: DataType = t::UINT8.constrained(Constraint::Desc);

#[cfg(feature = "provisional")]
static WATTS_LIST: DataType = DataType {
    kind: weft_im::model::types::Kind::List(&t::UINT16),
    nullable: false,
    constraint: Constraint::Range(1, MAX_WATTS as i128),
};

#[cfg(not(feature = "provisional"))]
static ATTRIBUTES: [AttributeDef; 7] = [
    COOK_TIME_DEF,
    MAX_COOK_TIME_DEF,
    POWER_SETTING_DEF,
    MIN_POWER_DEF,
    MAX_POWER_DEF,
    POWER_STEP_DEF,
    WATT_RATING_DEF,
];
#[cfg(feature = "provisional")]
static ATTRIBUTES: [AttributeDef; 9] = [
    COOK_TIME_DEF,
    MAX_COOK_TIME_DEF,
    POWER_SETTING_DEF,
    MIN_POWER_DEF,
    MAX_POWER_DEF,
    POWER_STEP_DEF,
    AttributeDef::ro(
        attr::SUPPORTED_WATTS,
        "SupportedWatts",
        &WATTS_LIST,
        "WATTS",
    )
    .q(F),
    AttributeDef::ro(
        attr::SELECTED_WATT_INDEX,
        "SelectedWattIndex",
        &POWER,
        "WATTS",
    ),
    WATT_RATING_DEF,
];
const COOK_TIME_DEF: AttributeDef = AttributeDef::ro(attr::COOK_TIME, "CookTime", &COOK_TIME, "M");
const MAX_COOK_TIME_DEF: AttributeDef =
    AttributeDef::ro(attr::MAX_COOK_TIME, "MaxCookTime", &MAX_TIME, "M").q(F);
const POWER_SETTING_DEF: AttributeDef =
    AttributeDef::ro(attr::POWER_SETTING, "PowerSetting", &POWER, "PWRNUM");
const MIN_POWER_DEF: AttributeDef =
    AttributeDef::ro(attr::MIN_POWER, "MinPower", &MIN_POWER, "PWRLMTS").q(F);
const MAX_POWER_DEF: AttributeDef =
    AttributeDef::ro(attr::MAX_POWER, "MaxPower", &MAX_POWER, "PWRLMTS").q(F);
const POWER_STEP_DEF: AttributeDef =
    AttributeDef::ro(attr::POWER_STEP, "PowerStep", &POWER, "PWRLMTS").q(F);
const WATT_RATING_DEF: AttributeDef =
    AttributeDef::ro(attr::WATT_RATING, "WattRating", &t::UINT16, "O").q(F);

#[cfg(not(feature = "provisional"))]
static SET_FIELDS: [Field; 4] = [
    f(0, "CookMode", &POWER, "O.b+"),
    f(1, "CookTime", &COOK_TIME, "O.b+"),
    f(2, "PowerSetting", &POWER, "[PWRNUM].b+"),
    f(4, "StartAfterSetting", &t::BOOL, "O"),
];
#[cfg(feature = "provisional")]
static SET_FIELDS: [Field; 5] = [
    f(0, "CookMode", &POWER, "O.b+"),
    f(1, "CookTime", &COOK_TIME, "O.b+"),
    f(2, "PowerSetting", &POWER, "[PWRNUM].b+"),
    f(3, "WattSettingIndex", &POWER, "[WATTS].b+"),
    f(4, "StartAfterSetting", &t::BOOL, "O"),
];
static ADD_FIELDS: [Field; 1] = [f(0, "TimeToAdd", &COOK_TIME, "M")];
static COMMANDS: [CommandDef; 2] = [
    CommandDef::request(
        cmd::SET_COOKING_PARAMETERS,
        "SetCookingParameters",
        Response::Status,
        &SET_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::ADD_MORE_TIME,
        "AddMoreTime",
        Response::Status,
        &ADD_FIELDS,
        "O",
    ),
];

/// The cluster definition (App 8.13).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Microwave Oven Control",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// How PowerSetting is bounded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Power {
    /// 10 to 100 in tens, 100 by default (App 8.13.5.3).
    Percent,
    /// PowerNumberLimits: from `min` to `max` in steps of `step`.
    Limits {
        /// MinPower, 1 to 99.
        min: u8,
        /// MaxPower, above `min`, at most 100.
        max: u8,
        /// PowerStep: 1 to `max`, with `max - min` a multiple of it.
        step: u8,
    },
}

impl Power {
    fn allows(&self, p: u64) -> bool {
        let (min, max, step) = self.bounds();
        (u64::from(min)..=u64::from(max)).contains(&p)
            && (p - u64::from(min)).is_multiple_of(u64::from(step))
    }

    fn bounds(&self) -> (u8, u8, u8) {
        match *self {
            Power::Percent => (10, 100, 10),
            Power::Limits { min, max, step } => (min, max, step),
        }
    }

    /// The power a SetCookingParameters without one sets: the most.
    fn default_setting(&self) -> u8 {
        self.bounds().1
    }
}

/// The most wattages a PowerInWatts oven offers.
#[cfg(feature = "provisional")]
pub const MAX_WATTS: usize = 10;

/// PowerInWatts: the wattages the oven offers, and which its modes use
/// (provisional).
#[cfg(feature = "provisional")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Watts {
    /// SupportedWatts, in W: 1 to [`MAX_WATTS`] of them.
    pub supported: Vec<u16>,
    /// SelectedWattIndex at first start.
    pub selected: u8,
    /// For a CookMode, the indexes into `supported` the mode cooks with;
    /// a mode not listed cooks with all of them. A SetCookingParameters
    /// without WattSettingIndex picks the highest wattage of its mode.
    pub by_mode: Vec<(u8, Vec<u8>)>,
}

#[cfg(feature = "provisional")]
impl Watts {
    /// The index of the highest wattage for `mode`, or of all.
    fn highest(&self, mode: Option<u8>) -> u8 {
        let allowed = mode.and_then(|m| self.by_mode.iter().find(|(x, _)| *x == m));
        let candidates: Vec<u8> = match allowed {
            Some((_, ix)) => ix.clone(),
            None => (0..self.supported.len() as u8).collect(),
        };
        candidates
            .into_iter()
            .filter(|i| usize::from(*i) < self.supported.len())
            .max_by_key(|i| (self.supported[usize::from(*i)], std::cmp::Reverse(*i)))
            .unwrap_or(0)
    }

    fn valid(&self) -> bool {
        let n = self.supported.len();
        (1..=MAX_WATTS).contains(&n)
            && usize::from(self.selected) < n
            && self
                .by_mode
                .iter()
                .all(|(_, ix)| !ix.is_empty() && ix.iter().all(|i| usize::from(*i) < n))
    }
}

/// A Microwave Oven Control cluster's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// MaxCookTime, 1 to 86400 seconds.
    pub max_cook_time: u32,
    /// CookTime at first start, 1 to `max_cook_time`.
    pub cook_time: u32,
    /// How PowerSetting is bounded.
    pub power: Power,
    /// PowerSetting at first start.
    pub power_setting: u8,
    /// WattRating, if served.
    pub watt_rating: Option<u16>,
    /// The AddMoreTime command.
    pub add_more_time: bool,
    /// The Operational State cluster (or the one derived from it) on the
    /// endpoint.
    pub operational_state: u32,
    /// The OperationalState values in which SetCookingParameters is
    /// taken; INVALID_IN_STATE in any other.
    pub settable_in: Vec<u8>,
    /// The OperationalState values in which AddMoreTime is taken.
    pub add_time_in: Vec<u8>,
    /// Whether CookTime and PowerSetting go back to their defaults when
    /// the oven stops (DEV 13.11.8.3).
    pub defaults_when_stopped: bool,
    /// PowerInWatts in place of PowerAsNumber: the power is chosen among
    /// wattages, and `power` and `power_setting` are not used.
    #[cfg(feature = "provisional")]
    pub watts: Option<Watts>,
}

impl Config {
    /// Up to `max_cook_time` seconds at 10 to 100 percent, with
    /// AddMoreTime; settable while stopped, more time while running,
    /// paused or stopped.
    pub fn new(max_cook_time: u32) -> Self {
        Self {
            max_cook_time,
            cook_time: DEFAULT_COOK_TIME.min(max_cook_time),
            power: Power::Percent,
            power_setting: 100,
            watt_rating: None,
            add_more_time: true,
            operational_state: os::ID,
            settable_in: vec![state::STOPPED],
            add_time_in: vec![state::STOPPED, state::RUNNING, state::PAUSED],
            defaults_when_stopped: true,
            #[cfg(feature = "provisional")]
            watts: None,
        }
    }
}

/// What the application is to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Cook for `cook_time` seconds at `power` (SetCookingParameters);
    /// the mode and a start come as the effects of their clusters.
    Set {
        /// CookTime, in seconds.
        cook_time: u32,
        /// PowerSetting.
        power: u8,
    },
    /// Cook for `cook_time` seconds at the wattage at `watt_index` of
    /// SupportedWatts, `watts` W (SetCookingParameters, PowerInWatts).
    #[cfg(feature = "provisional")]
    SetWatts {
        /// CookTime, in seconds.
        cook_time: u32,
        /// SelectedWattIndex.
        watt_index: u8,
        /// The wattage at that index.
        watts: u16,
    },
    /// Cook `seconds` longer (AddMoreTime).
    AddTime {
        /// TimeToAdd.
        seconds: u32,
    },
}

#[derive(Clone)]
pub(crate) struct MicrowaveOvenControl {
    config: Config,
    cook_time: u32,
    power: u8,
    /// SelectedWattIndex, with PowerInWatts.
    #[cfg(feature = "provisional")]
    watt_index: u8,
    /// OperationalState as last seen.
    state: Option<u8>,
    follows: bool,
}

/// The modes of a Mode Base cluster's SupportedModes, each with whether
/// it has the Normal tag.
fn modes(v: &Value) -> Vec<(u8, bool)> {
    let Value::Array(a) = v else {
        return Vec::new();
    };
    a.iter()
        .filter_map(|e| {
            let mode = crate::fields::uint(&e.value, 1).and_then(|n| u8::try_from(n).ok())?;
            let normal = match crate::fields::get(&e.value, 2) {
                Some(Value::Array(tags)) => tags
                    .iter()
                    .any(|t| crate::fields::uint(&t.value, 1) == Some(u64::from(NORMAL_TAG))),
                _ => false,
            };
            Some((mode, normal))
        })
        .collect()
}

/// How a ChangeToMode (Mode Base, App 1.10.7.1) went: Ok when the mode
/// cluster took it; else the status SetCookingParameters answers with:
/// INVALID_IN_STATE when the mode cannot change in the oven's state,
/// FAILURE for any other refusal.
fn mode_changed(r: &Invoked) -> Result<(), Status> {
    match r {
        Invoked::Response(_, f) => match crate::fields::uint(f, 0) {
            Some(CHANGE_SUCCESS) => Ok(()),
            Some(CHANGE_INVALID_IN_MODE) => Err(Status::INVALID_IN_STATE),
            _ => Err(Status::FAILURE),
        },
        Invoked::Status(s) if s.status == Status::SUCCESS => Ok(()),
        Invoked::Status(_) => Err(Status::FAILURE),
        // Answered later by the thing: taken for now.
        Invoked::Deferred => Ok(()),
    }
}

/// Puts the mode cluster `p` in mode `m`. A cluster that takes
/// ChangeToMode is asked with it; Microwave Oven Mode has no such command
/// (App 8.12.6), so its CurrentMode is set from here (App 8.13.6.2.1),
/// at once unless the thing is to report it, and the application is told
/// as the mode cluster would tell it.
fn put_mode(
    p: &mut Box<dyn Part>,
    m: u8,
    follows: bool,
    call: &Call,
    out: &mut Out,
) -> Result<(), Status> {
    let f = Value::Structure(vec![ctx(0, Value::Unsigned(m.into()))]);
    match p.invoke(CHANGE_TO_MODE, &f, call, out) {
        Invoked::Status(s) if s.status == Status::UNSUPPORTED_COMMAND => {
            let before = p.read(CURRENT_MODE, call.now).ok();
            if !follows {
                p.report(CURRENT_MODE, &Value::Unsigned(m.into()), call.now, out)
                    .map_err(|_| Status::FAILURE)?;
            }
            if before != Some(Value::Unsigned(m.into())) {
                out.effects.push(Effect::Mode {
                    cluster: p.def().id,
                    mode: m,
                });
            }
            Ok(())
        }
        r => mode_changed(&r),
    }
}

impl MicrowaveOvenControl {
    pub(crate) fn new(config: Config) -> Self {
        Self {
            cook_time: config.cook_time,
            power: config.power_setting,
            #[cfg(feature = "provisional")]
            watt_index: config.watts.as_ref().map_or(0, |w| w.selected),
            state: None,
            follows: false,
            config,
        }
    }

    fn set_cook_time(&mut self, t: u32, out: &mut Out) {
        if t != self.cook_time {
            self.cook_time = t;
            out.changed.push((ID, attr::COOK_TIME));
            out.persist = true;
        }
    }

    fn set_power(&mut self, p: u8, out: &mut Out) {
        if p != self.power {
            self.power = p;
            out.changed.push((ID, attr::POWER_SETTING));
            out.persist = true;
        }
    }

    #[cfg(feature = "provisional")]
    fn set_watt_index(&mut self, i: u8, out: &mut Out) {
        if i != self.watt_index {
            self.watt_index = i;
            out.changed.push((ID, attr::SELECTED_WATT_INDEX));
            out.persist = true;
        }
    }

    /// Whether the power is a number (PowerAsNumber), not a wattage.
    fn by_number(&self) -> bool {
        #[cfg(feature = "provisional")]
        let by_number = self.config.watts.is_none();
        #[cfg(not(feature = "provisional"))]
        let by_number = true;
        by_number
    }

    fn default_cook_time(&self) -> u32 {
        DEFAULT_COOK_TIME.min(self.config.max_cook_time)
    }

    fn operational_state(&self, peers: &BTreeMap<u32, Box<dyn Part>>, now: u64) -> Option<u8> {
        peers
            .get(&self.config.operational_state)
            .and_then(|p| p.read(os::attr::OPERATIONAL_STATE, now).ok())
            .and_then(|v| super::uint(&v))
            .and_then(|n| u8::try_from(n).ok())
    }

    /// SetCookingParameters (App 8.13.6.2).
    fn set_parameters(
        &mut self,
        fields: &Value,
        call: &Call,
        peers: &mut BTreeMap<u32, Box<dyn Part>>,
        out: &mut Out,
    ) -> Invoked {
        let now = call.now;
        let mode = crate::fields::get(fields, 0);
        let time = crate::fields::get(fields, 1);
        let power = crate::fields::get(fields, 2).filter(|_| self.by_number());
        #[cfg(feature = "provisional")]
        let watt = crate::fields::get(fields, 3).filter(|_| !self.by_number());
        #[cfg(not(feature = "provisional"))]
        let watt: Option<&Value> = None;
        let start = crate::fields::get(fields, 4);
        // One of the settings at least (O.b+).
        if mode.is_none() && time.is_none() && power.is_none() && watt.is_none() {
            return status(Status::INVALID_COMMAND);
        }
        let s = self.operational_state(peers, now);
        if !s.is_some_and(|s| self.config.settable_in.contains(&s)) {
            return status(Status::INVALID_IN_STATE);
        }
        let supported = peers
            .get(&MODE_CLUSTER)
            .and_then(|p| p.read(SUPPORTED_MODES, now).ok())
            .map(|v| modes(&v))
            .unwrap_or_default();
        let mode = match mode {
            Some(v) => match super::uint(v)
                .and_then(|n| u8::try_from(n).ok())
                .filter(|m| supported.iter().any(|(s, _)| s == m))
            {
                Some(m) => Some(m),
                None => return status(Status::CONSTRAINT_ERROR),
            },
            None => supported
                .iter()
                .find(|(_, normal)| *normal)
                .map(|(m, _)| *m),
        };
        let cook_time = match time {
            Some(v) => match super::uint(v)
                .and_then(|n| u32::try_from(n).ok())
                .filter(|t| (1..=self.config.max_cook_time).contains(t))
            {
                Some(t) => t,
                None => return status(Status::CONSTRAINT_ERROR),
            },
            None => self.default_cook_time(),
        };
        let power = match power {
            Some(v) => match super::uint(v).filter(|p| self.config.power.allows(*p)) {
                Some(p) => p as u8,
                None => return status(Status::CONSTRAINT_ERROR),
            },
            None => self.config.power.default_setting(),
        };
        // The wattage by its index into SupportedWatts; without one, the
        // highest the chosen mode cooks with.
        #[cfg(feature = "provisional")]
        let watt = match (&self.config.watts, watt) {
            (None, _) => None,
            (Some(w), Some(v)) => match super::uint(v)
                .filter(|i| *i < w.supported.len() as u64)
                .map(|i| i as u8)
            {
                Some(i) => Some((i, w.supported[usize::from(i)])),
                None => return status(Status::CONSTRAINT_ERROR),
            },
            (Some(w), None) => {
                let i = w.highest(mode);
                Some((i, w.supported[usize::from(i)]))
            }
        };
        let start = match start {
            None => None,
            Some(Value::Bool(b)) => Some(*b),
            Some(_) => return status(Status::INVALID_COMMAND),
        };
        let op = self.config.operational_state;
        if start.is_some()
            && !peers
                .get(&op)
                .is_some_and(|p| p.instance_config().commands.contains(&os::cmd::START))
        {
            return status(Status::INVALID_COMMAND);
        }
        // All checked: the settings take effect. What they change is noted
        // first, so that a start the oven refuses can leave everything as
        // it was (App 8.13.6.2.6).
        let marks = (
            out.effects.len(),
            out.commands.len(),
            out.changed.len(),
            out.events.len(),
            out.persist,
        );
        let before = (self.cook_time, self.power);
        #[cfg(feature = "provisional")]
        let watt_before = self.watt_index;
        let old_mode = peers
            .get(&MODE_CLUSTER)
            .and_then(|p| p.read(CURRENT_MODE, now).ok());
        let old_countdown = peers
            .get(&op)
            .and_then(|p| p.read(os::attr::COUNTDOWN_TIME, now).ok());
        // The mode first: if the mode cluster refuses it, nothing else has
        // changed yet and the command fails as a whole.
        if let (Some(m), Some(p)) = (mode, peers.get_mut(&MODE_CLUSTER))
            && let Err(s) = put_mode(p, m, self.follows, call, out)
        {
            return status(s);
        }
        if !self.follows {
            self.set_cook_time(cook_time, out);
            if self.by_number() {
                self.set_power(power, out);
            }
            #[cfg(feature = "provisional")]
            if let Some((i, _)) = watt {
                self.set_watt_index(i, out);
            }
            if let Some(p) = peers.get_mut(&op) {
                let _ = p.report(
                    os::attr::COUNTDOWN_TIME,
                    &Value::Unsigned(cook_time.into()),
                    now,
                    out,
                );
            }
        }
        let action = Action::Set { cook_time, power };
        #[cfg(feature = "provisional")]
        let action = match watt {
            Some((watt_index, watts)) => Action::SetWatts {
                cook_time,
                watt_index,
                watts,
            },
            None => action,
        };
        out.effects.push(Effect::MicrowaveOven(action));
        if start == Some(true)
            && let Some(p) = peers.get_mut(&op)
        {
            let r = p.invoke(os::cmd::START, &Value::Structure(vec![]), call, out);
            let error = match &r {
                Invoked::Response(_, f) => {
                    crate::fields::get(f, 0).and_then(|e| crate::fields::uint(e, 0))
                }
                Invoked::Deferred => Some(u64::from(os::error::NO_ERROR)),
                Invoked::Status(_) => None,
            };
            if error != Some(u64::from(os::error::NO_ERROR)) {
                // Not started: the settings go back, and what they told
                // is taken back.
                (self.cook_time, self.power) = before;
                #[cfg(feature = "provisional")]
                {
                    self.watt_index = watt_before;
                }
                let mut scratch = Out::default();
                if let Some(c) = old_countdown {
                    let _ = p.report(os::attr::COUNTDOWN_TIME, &c, now, &mut scratch);
                }
                if let (Some(_), Some(m), Some(p)) = (
                    mode,
                    old_mode.as_ref().and_then(super::uint),
                    peers.get_mut(&MODE_CLUSTER),
                ) && let Ok(m) = u8::try_from(m)
                {
                    let _ = put_mode(p, m, self.follows, call, &mut scratch);
                }
                out.effects.truncate(marks.0);
                out.commands.truncate(marks.1);
                out.changed.truncate(marks.2);
                out.events.truncate(marks.3);
                out.persist = marks.4;
                return status(
                    if error == Some(u64::from(os::error::COMMAND_INVALID_IN_STATE)) {
                        Status::INVALID_IN_STATE
                    } else {
                        Status::FAILURE
                    },
                );
            }
        }
        status(Status::SUCCESS)
    }

    /// AddMoreTime (App 8.13.6.3).
    fn add_time(
        &mut self,
        fields: &Value,
        call: &Call,
        peers: &mut BTreeMap<u32, Box<dyn Part>>,
        out: &mut Out,
    ) -> Invoked {
        let now = call.now;
        let Some(add) = crate::fields::get(fields, 0) else {
            return status(Status::INVALID_COMMAND);
        };
        let Some(add) = super::uint(add)
            .and_then(|n| u32::try_from(n).ok())
            .filter(|t| (1..=self.config.max_cook_time).contains(t))
        else {
            return status(Status::CONSTRAINT_ERROR);
        };
        let total = self.cook_time.saturating_add(add);
        if total > self.config.max_cook_time {
            return status(Status::CONSTRAINT_ERROR);
        }
        let s = self.operational_state(peers, now);
        if !s.is_some_and(|s| self.config.add_time_in.contains(&s)) {
            return status(Status::INVALID_IN_STATE);
        }
        if !self.follows {
            self.set_cook_time(total, out);
            let op = self.config.operational_state;
            if let Some(p) = peers.get_mut(&op)
                && let Ok(v) = p.read(os::attr::COUNTDOWN_TIME, now)
                && let Some(c) = super::uint(&v)
            {
                let c = (c + u64::from(add)).min(u64::from(os::MAX_COUNTDOWN));
                let _ = p.report(os::attr::COUNTDOWN_TIME, &Value::Unsigned(c), now, out);
            }
        }
        out.effects
            .push(Effect::MicrowaveOven(Action::AddTime { seconds: add }));
        status(Status::SUCCESS)
    }
}

impl Part for MicrowaveOvenControl {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut i = InstanceConfig {
            feature_map: if self.by_number() {
                feature::PWRNUM
            } else {
                feature::WATTS
            },
            ..InstanceConfig::default()
        };
        if let Power::Limits { .. } = self.config.power {
            i.feature_map |= feature::PWRLMTS;
        }
        if self.config.watt_rating.is_some() {
            i.attributes.insert(attr::WATT_RATING);
        }
        if self.config.add_more_time {
            i.commands.insert(cmd::ADD_MORE_TIME);
        }
        i
    }

    /// The limits as App 8.13.5 sets them, the settings within them.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let power_ok = match c.power {
            Power::Percent => true,
            Power::Limits { min, max, step } => {
                (1..=99).contains(&min)
                    && max > min
                    && max <= 100
                    && step >= 1
                    && step <= max
                    && (max - min).is_multiple_of(step)
            }
        };
        let ok = (1..=MAX_COOK_TIME).contains(&c.max_cook_time)
            && (1..=c.max_cook_time).contains(&c.cook_time)
            && power_ok
            && c.power.allows(c.power_setting.into());
        // With wattages, the number limits are not offered.
        #[cfg(feature = "provisional")]
        let ok = ok
            && c.watts
                .as_ref()
                .is_none_or(|w| w.valid() && c.power == Power::Percent);
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        let limits = match self.config.power {
            Power::Limits { min, max, step } => Some((min, max, step)),
            Power::Percent => None,
        };
        let u = |n: u64| Ok(Value::Unsigned(n));
        #[cfg(feature = "provisional")]
        if let Some(w) = &self.config.watts {
            match attribute {
                attr::SUPPORTED_WATTS => {
                    return Ok(Value::Array(
                        w.supported
                            .iter()
                            .map(|x| weft_tlv::Element::anonymous(Value::Unsigned((*x).into())))
                            .collect(),
                    ));
                }
                attr::SELECTED_WATT_INDEX => return u(self.watt_index.into()),
                attr::POWER_SETTING => return Err(Status::UNSUPPORTED_ATTRIBUTE),
                _ => {}
            }
        }
        match attribute {
            attr::COOK_TIME => u(self.cook_time.into()),
            attr::MAX_COOK_TIME => u(self.config.max_cook_time.into()),
            attr::POWER_SETTING => u(self.power.into()),
            attr::MIN_POWER if limits.is_some() => u(limits.map_or(0, |l| l.0).into()),
            attr::MAX_POWER if limits.is_some() => u(limits.map_or(0, |l| l.1).into()),
            attr::POWER_STEP if limits.is_some() => u(limits.map_or(0, |l| l.2).into()),
            attr::WATT_RATING => self
                .config
                .watt_rating
                .map(|w| Value::Unsigned(w.into()))
                .ok_or(Status::UNSUPPORTED_ATTRIBUTE),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn invoke(&mut self, _command: u32, _fields: &Value, _call: &Call, _out: &mut Out) -> Invoked {
        // The commands need the endpoint's other clusters.
        status(Status::FAILURE)
    }

    fn invoke_among(
        &mut self,
        command: u32,
        fields: &Value,
        call: &Call,
        peers: &mut BTreeMap<u32, Box<dyn Part>>,
        out: &mut Out,
    ) -> Invoked {
        match command {
            cmd::SET_COOKING_PARAMETERS => self.set_parameters(fields, call, peers, out),
            cmd::ADD_MORE_TIME if self.config.add_more_time => {
                self.add_time(fields, call, peers, out)
            }
            _ => status(Status::UNSUPPORTED_COMMAND),
        }
    }

    /// CookTime or PowerSetting as set at the oven.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::COOK_TIME => {
                let t = super::uint(value)
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|t| (1..=self.config.max_cook_time).contains(t))
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                self.set_cook_time(t, out);
                Ok(())
            }
            #[cfg(feature = "provisional")]
            attr::SELECTED_WATT_INDEX => {
                let n = self.config.watts.as_ref().map_or(0, |w| w.supported.len());
                let i = super::uint(value)
                    .filter(|i| *i < n as u64)
                    .ok_or(if n == 0 {
                        Status::UNSUPPORTED_ATTRIBUTE
                    } else {
                        Status::CONSTRAINT_ERROR
                    })?;
                self.set_watt_index(i as u8, out);
                Ok(())
            }
            attr::POWER_SETTING if self.by_number() => {
                let p = super::uint(value)
                    .filter(|p| self.config.power.allows(*p))
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                self.set_power(p as u8, out);
                Ok(())
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn follow_reports(&mut self) {
        self.follows = true;
    }

    fn watches(&self) -> Option<(u32, u32)> {
        Some((self.config.operational_state, os::attr::OPERATIONAL_STATE))
    }

    /// The oven stopped: the settings go back to their defaults, if so
    /// configured.
    fn watched(&mut self, value: &Value, out: &mut Out) {
        let s = super::uint(value).and_then(|n| u8::try_from(n).ok());
        let stopped = s == Some(state::STOPPED) && self.state.is_some_and(|p| p != state::STOPPED);
        self.state = s;
        if stopped && self.config.defaults_when_stopped && !self.follows {
            let t = self.default_cook_time();
            self.set_cook_time(t, out);
            let p = self.config.power.default_setting();
            self.set_power(p, out);
            #[cfg(feature = "provisional")]
            if let Some(i) = self.config.watts.as_ref().map(|w| w.highest(None)) {
                self.set_watt_index(i, out);
            }
        }
    }

    fn save(&self) -> Option<Value> {
        #[allow(unused_mut)]
        let mut v = vec![
            ctx(0, Value::Unsigned(self.cook_time.into())),
            ctx(1, Value::Unsigned(self.power.into())),
        ];
        #[cfg(feature = "provisional")]
        if self.config.watts.is_some() {
            v.push(ctx(2, Value::Unsigned(self.watt_index.into())));
        }
        Some(Value::Structure(v))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        if let Some(t) = crate::fields::uint(saved, 0)
            .and_then(|n| u32::try_from(n).ok())
            .filter(|t| (1..=self.config.max_cook_time).contains(t))
        {
            self.cook_time = t;
        }
        if let Some(p) = crate::fields::uint(saved, 1).filter(|p| self.config.power.allows(*p)) {
            self.power = p as u8;
        }
        #[cfg(feature = "provisional")]
        if let (Some(w), Some(i)) = (&self.config.watts, crate::fields::uint(saved, 2))
            && i < w.supported.len() as u64
        {
            self.watt_index = i as u8;
        }
        Ok(())
    }
}

impl super::Device {
    /// With a Microwave Oven Control cluster (App 8.13). Its Operational
    /// State cluster ([`Config::operational_state`]) must be on the
    /// device, and the Microwave Oven Mode cluster belongs there too.
    pub fn with_microwave_oven_control(self, config: Config) -> Self {
        self.with_part(MicrowaveOvenControl::new(config))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use weft_tlv::Element;

    /// A stand-in for Microwave Oven Mode (App 8.12): modes 1 (no tags), 2
    /// (Normal) and 3 (Defrost), answering ChangeToMode with `answer`.
    #[derive(Clone)]
    struct Modes {
        current: u8,
        answer: u64,
    }

    impl Part for Modes {
        fn def(&self) -> &'static ClusterDef {
            &DEF
        }

        fn instance_config(&self) -> InstanceConfig {
            InstanceConfig::default()
        }

        fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
            let option = |m: u64, tag: Option<u64>| {
                let tags = tag
                    .map(|t| {
                        vec![Element::anonymous(Value::Structure(vec![ctx(
                            1,
                            Value::Unsigned(t),
                        )]))]
                    })
                    .unwrap_or_default();
                Element::anonymous(Value::Structure(vec![
                    ctx(0, Value::Utf8(format!("mode {m}"))),
                    ctx(1, Value::Unsigned(m)),
                    ctx(2, Value::Array(tags)),
                ]))
            };
            match attribute {
                SUPPORTED_MODES => Ok(Value::Array(vec![
                    option(1, None),
                    option(2, Some(u64::from(NORMAL_TAG))),
                    option(3, Some(0x4001)),
                ])),
                CURRENT_MODE => Ok(Value::Unsigned(self.current.into())),
                _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
            }
        }

        fn invoke(
            &mut self,
            command: u32,
            fields: &Value,
            _call: &Call,
            _out: &mut Out,
        ) -> Invoked {
            assert_eq!(command, CHANGE_TO_MODE);
            if self.answer == CHANGE_SUCCESS {
                self.current = crate::fields::uint(fields, 0).unwrap() as u8;
            }
            Invoked::Response(
                0x01,
                Value::Structure(vec![ctx(0, Value::Unsigned(self.answer))]),
            )
        }

        fn report(&mut self, _: u32, _: &Value, _: u64, _: &mut Out) -> Result<(), Status> {
            Err(Status::UNSUPPORTED_ATTRIBUTE)
        }
    }

    fn call() -> Call {
        Call {
            now: 0,
            fabric: Some(1),
            group: false,
            writer: None,
            granted: Default::default(),
            fail_safe: None,
            completing: false,
        }
    }

    fn endpoint(answer: u64) -> (MicrowaveOvenControl, BTreeMap<u32, Box<dyn Part>>) {
        let mut peers: BTreeMap<u32, Box<dyn Part>> = BTreeMap::new();
        peers.insert(
            os::ID,
            Box::new(os::OperationalState::new(&os::BASE, os::Config::new())),
        );
        peers.insert(MODE_CLUSTER, Box::new(Modes { current: 1, answer }));
        (MicrowaveOvenControl::new(Config::new(3600)), peers)
    }

    fn set(
        m: &mut MicrowaveOvenControl,
        peers: &mut BTreeMap<u32, Box<dyn Part>>,
        fields: Vec<Element>,
    ) -> Status {
        let mut out = Out::default();
        match m.invoke_among(
            cmd::SET_COOKING_PARAMETERS,
            &Value::Structure(fields),
            &call(),
            peers,
            &mut out,
        ) {
            Invoked::Status(s) => s.status,
            other => panic!("{other:?}"),
        }
    }

    fn current(peers: &BTreeMap<u32, Box<dyn Part>>) -> Value {
        peers[&MODE_CLUSTER].read(CURRENT_MODE, 0).unwrap()
    }

    // CookMode sets the mode; without it the mode with the Normal tag is
    // chosen.
    // req: APP-8.13.6.2.1-001, APP-8.13.6.2.1-002, APP-8.13.6.2.1-003, APP-8.13.6.2.6-004, APP-8.13.6.2.6-005
    #[test]
    fn cook_mode() {
        let (mut m, mut peers) = endpoint(CHANGE_SUCCESS);
        let field = |t, n| ctx(t, Value::Unsigned(n));
        assert_eq!(set(&mut m, &mut peers, vec![field(0, 3)]), Status::SUCCESS);
        assert_eq!(current(&peers), Value::Unsigned(3));
        assert_eq!(m.cook_time, DEFAULT_COOK_TIME);
        assert_eq!(set(&mut m, &mut peers, vec![field(1, 90)]), Status::SUCCESS);
        assert_eq!(current(&peers), Value::Unsigned(2));
        assert_eq!(m.cook_time, 90);
        // Not among SupportedModes.
        assert_eq!(
            set(&mut m, &mut peers, vec![field(0, 9)]),
            Status::CONSTRAINT_ERROR
        );
        assert_eq!(current(&peers), Value::Unsigned(2));
    }

    // Without WattSettingIndex the highest wattage the chosen mode cooks
    // with is selected; a given index past the list changes nothing.
    // req: APP-8.13.6.2.4-002, APP-8.13.6.2.4-003
    #[cfg(feature = "provisional")]
    #[test]
    fn watts_for_the_mode() {
        let (_, mut peers) = endpoint(CHANGE_SUCCESS);
        let mut c = Config::new(3600);
        c.watts = Some(Watts {
            supported: vec![600, 900, 300, 100],
            selected: 0,
            by_mode: vec![(3, vec![2, 3])],
        });
        let mut m = MicrowaveOvenControl::new(c);
        let field = |t, n| ctx(t, Value::Unsigned(n));
        // Mode 3 cooks at 300 or 100 W: 300 W.
        assert_eq!(set(&mut m, &mut peers, vec![field(0, 3)]), Status::SUCCESS);
        assert_eq!(m.watt_index, 2);
        // The Normal mode (2) may use any: 900 W.
        assert_eq!(set(&mut m, &mut peers, vec![field(1, 60)]), Status::SUCCESS);
        assert_eq!(m.watt_index, 1);
        assert_eq!(
            set(&mut m, &mut peers, vec![field(0, 3), field(3, 4)]),
            Status::CONSTRAINT_ERROR
        );
        assert_eq!(m.watt_index, 1);
        assert_eq!(current(&peers), Value::Unsigned(2));
    }

    // A mode the mode cluster refuses fails the whole command, the cook
    // time and power left as they were.
    // req: APP-8.13.6.2.6-001, APP-8.13.6.2.6-004
    #[test]
    fn a_refused_mode_changes_nothing() {
        for (answer, expected) in [
            (CHANGE_INVALID_IN_MODE, Status::INVALID_IN_STATE),
            (0x02, Status::FAILURE),
        ] {
            let (mut m, mut peers) = endpoint(answer);
            let fields = vec![
                ctx(0, Value::Unsigned(3)),
                ctx(1, Value::Unsigned(120)),
                ctx(2, Value::Unsigned(50)),
            ];
            assert_eq!(set(&mut m, &mut peers, fields), expected);
            assert_eq!(current(&peers), Value::Unsigned(1));
            assert_eq!((m.cook_time, m.power), (DEFAULT_COOK_TIME, 100));
        }
    }
}
