//! The Ambient Context Sensing cluster (App 2.16), provisional: human
//! activity, objects and sounds a sensor identifies, objects it counts and
//! the activity it predicts.
//!
//! The thing tells the node each time it detects an ambient context, as
//! the AmbientContextDetectStarted event with its AmbientContextDetected
//! field ([`crate::runtime::Node::report_event`], [`detection`]); the node
//! keeps the detections in AmbientContextType, newest first, each for
//! HoldTime after it was first seen, extended once per HoldTime period
//! when seen again, never past HoldTimeMax in all. It generates the
//! Started and Ended events and the three detection flags. The number of
//! the counted object the thing reports as ObjectCount; reaching the
//! ObjectCountConfig threshold is a detection of that object, held while
//! the count stays at or above it. PredictedActivity the thing reports as
//! the attribute.
//!
//! HoldTime and ObjectCountConfig are written by clients and go to the
//! application as [`Effect::Written`](super::Effect::Written); on a device
//! that follows its thing's reports they change once the thing reports
//! them.
//!
//! Built only with the `provisional` cargo feature.

use weft_im::Status;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, EventDef, FeatureDef, InstanceConfig, Privilege,
    quality,
};
use weft_im::model::common::{SEMANTIC_TAG, SemanticTag};
use weft_im::model::types::{Constraint, DataType, Field, Kind, StructDef, t};
use weft_tlv::{Element, Value};

use super::quiet::members;
use super::{Out, Part, WallClock, ctx};
use crate::clusters::basic_information::event_def;
use crate::clusters::f;

/// Cluster ID.
pub const ID: u32 = 0x0431;
/// ClusterRevision (App 2.16.1).
pub const REVISION: u16 = 1;

/// The standard namespaces of the detected contexts (Standard Namespaces,
/// 1): Identified Object, Identified Sound, Identified Human Activity.
pub mod namespace {
    #![allow(missing_docs)]
    pub const IDENTIFIED_OBJECT: u8 = 0x49;
    pub const IDENTIFIED_SOUND: u8 = 0x4A;
    pub const IDENTIFIED_HUMAN_ACTIVITY: u8 = 0x4B;
}

/// Feature bits (App 2.16.5).
pub mod feature {
    /// HumanActivity.
    pub const HA: u32 = 1 << 0;
    /// ObjectCounting.
    pub const OC: u32 = 1 << 1;
    /// ObjectIdentification.
    pub const OI: u32 = 1 << 2;
    /// SoundIdentification.
    pub const AUD: u32 = 1 << 3;
    /// PredictedActivity.
    pub const PRED: u32 = 1 << 4;
}

/// Attribute IDs (App 2.16.7).
pub mod attr {
    #![allow(missing_docs)]
    pub const HUMAN_ACTIVITY_DETECTED: u32 = 0x0000;
    pub const OBJECT_IDENTIFIED: u32 = 0x0001;
    pub const AUDIO_CONTEXT_DETECTED: u32 = 0x0002;
    pub const AMBIENT_CONTEXT_TYPE: u32 = 0x0003;
    pub const AMBIENT_CONTEXT_TYPE_SUPPORTED: u32 = 0x0004;
    pub const OBJECT_COUNT_THRESHOLD_REACHED: u32 = 0x0005;
    pub const OBJECT_COUNT_CONFIG: u32 = 0x0006;
    pub const OBJECT_COUNT: u32 = 0x0007;
    pub const SIMULTANEOUS_DETECTION_LIMIT: u32 = 0x0008;
    pub const HOLD_TIME: u32 = 0x0009;
    pub const HOLD_TIME_LIMITS: u32 = 0x000A;
    pub const PREDICTED_ACTIVITY: u32 = 0x000B;
}

/// Event IDs (App 2.16.8).
pub mod event {
    #![allow(missing_docs)]
    pub const AMBIENT_CONTEXT_DETECT_STARTED: u32 = 0x00;
    pub const AMBIENT_CONTEXT_DETECT_ENDED: u32 = 0x01;
}

static FEATURES: [FeatureDef; 5] = [
    FeatureDef {
        bit: 0,
        code: "HA",
        name: "HumanActivity",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 1,
        code: "OC",
        name: "ObjectCounting",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 2,
        code: "OI",
        name: "ObjectIdentification",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 3,
        code: "AUD",
        name: "SoundIdentification",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 4,
        code: "PRED",
        name: "PredictedActivity",
        conformance: "O",
    },
];

static TAG: DataType = DataType {
    kind: Kind::Struct(&SEMANTIC_TAG),
    nullable: false,
    constraint: Constraint::All,
};
static SENSED: DataType = DataType {
    kind: Kind::List(&TAG),
    nullable: false,
    constraint: Constraint::Range(1, 2),
};
static CONTEXT_FIELDS: [Field; 1] = [f(0, "AmbientContextSensed", &SENSED, "M")];
static CONTEXT_STRUCT: StructDef = StructDef {
    name: "AmbientContextTypeStruct",
    fields: &CONTEXT_FIELDS,
    fabric_scoped: false,
};
static CONTEXT: DataType = DataType {
    kind: Kind::Struct(&CONTEXT_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
// Empty while nothing is detected; at most SimultaneousDetectionLimit.
static CONTEXT_LIST: DataType = DataType {
    kind: Kind::List(&CONTEXT),
    nullable: false,
    constraint: Constraint::Desc,
};
static SUPPORTED_LIST: DataType = DataType {
    kind: Kind::List(&TAG),
    nullable: false,
    constraint: Constraint::Max(50),
};
static THRESHOLD: DataType = t::UINT16.constrained(Constraint::Min(1));
static COUNT_FIELDS: [Field; 2] = [
    f(0, "CountingObject", &TAG, "M"),
    f(1, "ObjectCountThreshold", &THRESHOLD, "M"),
];
static COUNT_STRUCT: StructDef = StructDef {
    name: "ObjectCountConfigStruct",
    fields: &COUNT_FIELDS,
    fabric_scoped: false,
};
static COUNT_CONFIG: DataType = DataType {
    kind: Kind::Struct(&COUNT_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static LIMIT: DataType = t::UINT8.constrained(Constraint::Range(1, 10));
static HOLD: DataType = t::UINT16.constrained(Constraint::Desc);
static LIMITS_FIELDS: [Field; 3] = [
    f(0, "HoldTimeMin", &THRESHOLD, "M"),
    f(1, "HoldTimeMax", &HOLD, "M"),
    f(2, "HoldTimeDefault", &HOLD, "M"),
];
static LIMITS_STRUCT: StructDef = StructDef {
    name: "HoldTimeLimitsStruct",
    fields: &LIMITS_FIELDS,
    fabric_scoped: false,
};
static LIMITS: DataType = DataType {
    kind: Kind::Struct(&LIMITS_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static PREDICTED_TAGS: DataType = DataType {
    kind: Kind::List(&TAG),
    nullable: false,
    constraint: Constraint::Max(100),
};
static CROWD_COUNT: DataType = t::UINT8.constrained(Constraint::Range(1, 254));
static EPOCH_DESC: DataType = t::EPOCH_S.constrained(Constraint::Desc);
static PREDICTED_FIELDS: [Field; 6] = [
    f(0, "StartTimestamp", &EPOCH_DESC, "M"),
    f(1, "EndTimestamp", &EPOCH_DESC, "M"),
    f(2, "AmbientContextType", &PREDICTED_TAGS, "HA | OI | AUD"),
    f(3, "CrowdDetected", &t::BOOL, "OC"),
    f(4, "CrowdCount", &CROWD_COUNT, "[OC]"),
    f(5, "Confidence", &t::PERCENT, "M"),
];
static PREDICTED_STRUCT: StructDef = StructDef {
    name: "PredictedActivityStruct",
    fields: &PREDICTED_FIELDS,
    fabric_scoped: false,
};
static PREDICTED: DataType = DataType {
    kind: Kind::Struct(&PREDICTED_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static PREDICTED_LIST: DataType = DataType {
    kind: Kind::List(&PREDICTED),
    nullable: false,
    constraint: Constraint::Max(20),
};

const F: u16 = quality::FIXED;
const N: u16 = quality::NON_VOLATILE;

static ATTRIBUTES: [AttributeDef; 12] = [
    AttributeDef::ro(
        attr::HUMAN_ACTIVITY_DETECTED,
        "HumanActivityDetected",
        &t::BOOL,
        "HA",
    ),
    AttributeDef::ro(attr::OBJECT_IDENTIFIED, "ObjectIdentified", &t::BOOL, "OI"),
    AttributeDef::ro(
        attr::AUDIO_CONTEXT_DETECTED,
        "AudioContextDetected",
        &t::BOOL,
        "AUD",
    ),
    AttributeDef::ro(
        attr::AMBIENT_CONTEXT_TYPE,
        "AmbientContextType",
        &CONTEXT_LIST,
        "HA | OI | AUD",
    ),
    AttributeDef::ro(
        attr::AMBIENT_CONTEXT_TYPE_SUPPORTED,
        "AmbientContextTypeSupported",
        &SUPPORTED_LIST,
        "HA | OI | AUD",
    ),
    AttributeDef::ro(
        attr::OBJECT_COUNT_THRESHOLD_REACHED,
        "ObjectCountThresholdReached",
        &t::BOOL,
        "OC & OI",
    ),
    AttributeDef::rw(
        attr::OBJECT_COUNT_CONFIG,
        "ObjectCountConfig",
        &COUNT_CONFIG,
        "OC & OI",
    )
    .q(N)
    .access(Some(Privilege::View), Some(Privilege::Manage)),
    AttributeDef::ro(attr::OBJECT_COUNT, "ObjectCount", &THRESHOLD, "[OC & OI]"),
    AttributeDef::ro(
        attr::SIMULTANEOUS_DETECTION_LIMIT,
        "SimultaneousDetectionLimit",
        &LIMIT,
        "M",
    )
    .q(F),
    AttributeDef::rw(attr::HOLD_TIME, "HoldTime", &HOLD, "M")
        .q(N)
        .access(Some(Privilege::View), Some(Privilege::Manage)),
    AttributeDef::ro(attr::HOLD_TIME_LIMITS, "HoldTimeLimits", &LIMITS, "M").q(F),
    AttributeDef::ro(
        attr::PREDICTED_ACTIVITY,
        "PredictedActivity",
        &PREDICTED_LIST,
        "PRED",
    ),
];

static START_FIELDS: [Field; 3] = [
    f(0, "AmbientContextDetected", &CONTEXT, "HA | OI | OC | AUD"),
    f(1, "ObjectCountThresholdReached", &t::BOOL, "OC & OI"),
    f(2, "ObjectCount", &THRESHOLD, "[OC & OI]"),
];
static END_FIELDS: [Field; 2] = [
    f(0, "EventStartTimePos", &t::POSIX_MS, "O.a"),
    f(1, "EventStartTimeSys", &t::SYSTIME_MS, "O.a"),
];
static EVENTS: [EventDef; 2] = [
    event_def(
        event::AMBIENT_CONTEXT_DETECT_STARTED,
        "AmbientContextDetectStarted",
        Priority::Info,
        &START_FIELDS,
        "HA | OI | AUD | (OC & OI)",
    ),
    event_def(
        event::AMBIENT_CONTEXT_DETECT_ENDED,
        "AmbientContextDetectEnded",
        Priority::Info,
        &END_FIELDS,
        "HA | OI | AUD | (OC & OI)",
    ),
];

/// The cluster definition (App 2.16).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Ambient Context Sensing",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &[],
    events: &EVENTS,
};

/// A standard semantic tag (no manufacturer code, no label).
pub fn tag(namespace: u8, tag: u8) -> SemanticTag {
    SemanticTag {
        mfg_code: None,
        namespace,
        tag,
        label: None,
    }
}

fn same(a: &SemanticTag, b: &SemanticTag) -> bool {
    (a.mfg_code, a.namespace, a.tag) == (b.mfg_code, b.namespace, b.tag)
}

fn parse_tag(v: &Value) -> Option<SemanticTag> {
    let m = members(v)?;
    let mfg_code = match m.get(&0)? {
        Value::Null => None,
        v => Some(u16::try_from(super::uint(v)?).ok()?),
    };
    let label = match m.get(&3) {
        None => None,
        Some(Value::Null) => Some(None),
        Some(Value::Utf8(s)) => Some(Some(s.clone())),
        Some(_) => return None,
    };
    Some(SemanticTag {
        mfg_code,
        namespace: u8::try_from(super::uint(m.get(&1)?)?).ok()?,
        tag: u8::try_from(super::uint(m.get(&2)?)?).ok()?,
        label,
    })
}

fn tags(v: &Value) -> Option<Vec<SemanticTag>> {
    let Value::Array(a) = v else {
        return None;
    };
    a.iter().map(|e| parse_tag(&e.value)).collect()
}

fn tag_list(t: &[SemanticTag]) -> Value {
    Value::Array(t.iter().map(|x| Element::anonymous(x.to_value())).collect())
}

/// An AmbientContextTypeStruct of `sensed`.
pub fn context(sensed: &[SemanticTag]) -> Value {
    Value::Structure(vec![ctx(0, tag_list(sensed))])
}

/// The fields of the AmbientContextDetectStarted event the thing reports
/// for a detection of `sensed`: one context, or two making up one
/// combined context.
pub fn detection(sensed: &[SemanticTag]) -> Value {
    Value::Structure(vec![ctx(0, context(sensed))])
}

/// HoldTimeLimitsStruct (App 2.16.6.1), in seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HoldTimeLimits {
    /// HoldTimeMin, 1 at least.
    pub min: u16,
    /// HoldTimeMax, at least HoldTimeMin and 10; also the longest a
    /// detection stays in AmbientContextType without a break.
    pub max: u16,
    /// HoldTimeDefault, within the two.
    pub default: u16,
}

/// ObjectCountConfigStruct (App 2.16.6.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectCountConfig {
    /// CountingObject: an Identified Object tag among the supported.
    pub counting_object: SemanticTag,
    /// ObjectCountThreshold, 1 at least.
    pub threshold: u16,
}

impl ObjectCountConfig {
    fn value(&self) -> Value {
        Value::Structure(vec![
            ctx(0, self.counting_object.to_value()),
            ctx(1, Value::Unsigned(self.threshold.into())),
        ])
    }

    fn parse(v: &Value) -> Option<Self> {
        let m = members(v)?;
        Some(Self {
            counting_object: parse_tag(m.get(&0)?)?,
            threshold: u16::try_from(super::uint(m.get(&1)?)?).ok()?,
        })
    }
}

/// An Ambient Context Sensing cluster's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// FeatureMap (see [`feature`]).
    pub features: u32,
    /// AmbientContextTypeSupported: standard tags of the namespaces the
    /// features stand for, at most 50.
    pub supported: Vec<SemanticTag>,
    /// SimultaneousDetectionLimit, 1 to 10.
    pub simultaneous_limit: u8,
    /// HoldTimeLimits.
    pub hold_time_limits: HoldTimeLimits,
    /// HoldTime at first start.
    pub hold_time: u16,
    /// ObjectCountConfig at first start, with OC and OI.
    pub object_count_config: Option<ObjectCountConfig>,
    /// Whether ObjectCount is served (with OC and OI).
    pub object_count: bool,
}

impl Config {
    /// A sensor of the contexts in `supported`, with the features their
    /// namespaces stand for; one detection at a time held 30 s (1 s to
    /// 5 min).
    pub fn new(supported: Vec<SemanticTag>) -> Self {
        let has = |ns| supported.iter().any(|t| t.namespace == ns);
        let features = [
            (namespace::IDENTIFIED_HUMAN_ACTIVITY, feature::HA),
            (namespace::IDENTIFIED_OBJECT, feature::OI),
            (namespace::IDENTIFIED_SOUND, feature::AUD),
        ]
        .into_iter()
        .filter(|(ns, _)| has(*ns))
        .fold(0, |m, (_, b)| m | b);
        Self {
            features,
            supported,
            simultaneous_limit: 1,
            hold_time_limits: HoldTimeLimits {
                min: 1,
                max: 300,
                default: 30,
            },
            hold_time: 30,
            object_count_config: None,
            object_count: false,
        }
    }

    fn has(&self, f: u32) -> bool {
        self.features & f == f
    }

    fn counting(&self) -> bool {
        self.has(feature::OC | feature::OI)
    }

    /// Whether a namespace is one the features cover.
    fn covers(&self, namespace: u8) -> bool {
        match namespace {
            namespace::IDENTIFIED_HUMAN_ACTIVITY => self.has(feature::HA),
            namespace::IDENTIFIED_OBJECT => self.has(feature::OI),
            namespace::IDENTIFIED_SOUND => self.has(feature::AUD),
            _ => false,
        }
    }

    fn supports(&self, t: &SemanticTag) -> bool {
        self.supported.iter().any(|s| same(s, t))
    }

    fn count_config_ok(&self, c: &ObjectCountConfig) -> bool {
        c.threshold >= 1
            && (c.counting_object.mfg_code.is_some()
                || (c.counting_object.namespace == namespace::IDENTIFIED_OBJECT
                    && self.supports(&c.counting_object)))
    }
}

/// A detection in AmbientContextType.
#[derive(Clone, Debug)]
struct Detection {
    sensed: Vec<SemanticTag>,
    /// When first seen, in System Time, and in POSIX time when known.
    started: u64,
    started_posix: Option<u64>,
    /// When it leaves the list; never for the counted object while the
    /// count is at the threshold.
    until: Option<u64>,
    /// The HoldTime period of its last extension.
    extended_in: Option<u64>,
    /// The counted object's detection.
    counting: bool,
}

#[derive(Clone)]
pub(crate) struct AmbientContextSensing {
    config: Config,
    hold_time: u16,
    count_config: Option<ObjectCountConfig>,
    /// Newest first.
    detections: Vec<Detection>,
    /// The flags as last told.
    flags: [bool; 3],
    count: Option<u16>,
    reached: bool,
    predicted: Value,
    clock: Option<WallClock>,
}

impl AmbientContextSensing {
    fn new(config: Config) -> Self {
        Self {
            hold_time: config.hold_time,
            count_config: config.object_count_config.clone(),
            detections: Vec::new(),
            flags: [false; 3],
            count: None,
            reached: false,
            predicted: Value::Array(Vec::new()),
            clock: None,
            config,
        }
    }

    fn served(&self, attribute: u32) -> bool {
        let c = &self.config;
        let ctx = c.has(feature::HA) || c.has(feature::OI) || c.has(feature::AUD);
        match attribute {
            attr::HUMAN_ACTIVITY_DETECTED => c.has(feature::HA),
            attr::OBJECT_IDENTIFIED => c.has(feature::OI),
            attr::AUDIO_CONTEXT_DETECTED => c.has(feature::AUD),
            attr::AMBIENT_CONTEXT_TYPE | attr::AMBIENT_CONTEXT_TYPE_SUPPORTED => ctx,
            attr::OBJECT_COUNT_THRESHOLD_REACHED | attr::OBJECT_COUNT_CONFIG => c.counting(),
            attr::OBJECT_COUNT => c.counting() && c.object_count,
            attr::SIMULTANEOUS_DETECTION_LIMIT | attr::HOLD_TIME | attr::HOLD_TIME_LIMITS => true,
            attr::PREDICTED_ACTIVITY => c.has(feature::PRED),
            _ => false,
        }
    }

    fn contexts(&self) -> Value {
        Value::Array(
            self.detections
                .iter()
                .map(|d| Element::anonymous(context(&d.sensed)))
                .collect(),
        )
    }

    /// The three flags: a current detection with a tag of the namespace.
    fn update_flags(&mut self, out: &mut Out) {
        let any = |ns| {
            self.detections
                .iter()
                .any(|d| d.sensed.iter().any(|t| t.namespace == ns))
        };
        let now = [
            any(namespace::IDENTIFIED_HUMAN_ACTIVITY),
            any(namespace::IDENTIFIED_OBJECT),
            any(namespace::IDENTIFIED_SOUND),
        ];
        let ids = [
            (feature::HA, attr::HUMAN_ACTIVITY_DETECTED),
            (feature::OI, attr::OBJECT_IDENTIFIED),
            (feature::AUD, attr::AUDIO_CONTEXT_DETECTED),
        ];
        for (i, (f, a)) in ids.into_iter().enumerate() {
            if now[i] != self.flags[i] {
                self.flags[i] = now[i];
                if self.config.has(f) {
                    out.changed.push((ID, a));
                }
            }
        }
    }

    fn ended(&self, d: &Detection, out: &mut Out) {
        let field = match d.started_posix {
            Some(p) => ctx(0, Value::Unsigned(p)),
            None => ctx(1, Value::Unsigned(d.started)),
        };
        out.events.push((
            ID,
            event::AMBIENT_CONTEXT_DETECT_ENDED,
            Priority::Info,
            Value::Structure(vec![field]),
        ));
    }

    /// Adds a detection at the front, the oldest going past the limit.
    fn add(&mut self, d: Detection, out: &mut Out) {
        let mut fields = vec![ctx(0, context(&d.sensed))];
        // With counting, ObjectCountThresholdReached is in every Started
        // event: true for the counted object's own detection, else as the
        // attribute stands.
        if self.config.counting() {
            fields.push(ctx(1, Value::Bool(d.counting || self.reached)));
        }
        if d.counting
            && let Some(n) = self.count
        {
            fields.push(ctx(2, Value::Unsigned(n.into())));
        }
        out.events.push((
            ID,
            event::AMBIENT_CONTEXT_DETECT_STARTED,
            Priority::Info,
            Value::Structure(fields),
        ));
        self.detections.insert(0, d);
        while self.detections.len() > usize::from(self.config.simultaneous_limit) {
            if let Some(old) = self.detections.pop() {
                self.ended(&old, out);
            }
        }
        out.changed.push((ID, attr::AMBIENT_CONTEXT_TYPE));
        self.update_flags(out);
    }

    fn remove_where(&mut self, gone: impl Fn(&Detection) -> bool, out: &mut Out) {
        let (gone, kept): (Vec<_>, Vec<_>) = self.detections.drain(..).partition(|d| gone(d));
        self.detections = kept;
        if gone.is_empty() {
            return;
        }
        for d in &gone {
            self.ended(d, out);
        }
        out.changed.push((ID, attr::AMBIENT_CONTEXT_TYPE));
        self.update_flags(out);
    }

    /// The thing detected `sensed` at `now`: a new detection, or the same
    /// one seen again within its hold, which extends it by HoldTime once
    /// per HoldTime period, up to HoldTimeMax since it was first seen.
    fn detect(&mut self, sensed: Vec<SemanticTag>, now: u64, out: &mut Out) {
        let hold = u64::from(self.hold_time) * 1000;
        let max = u64::from(self.config.hold_time_limits.max) * 1000;
        let key = |v: &[SemanticTag]| {
            let mut k: Vec<_> = v.iter().map(|t| (t.mfg_code, t.namespace, t.tag)).collect();
            k.sort();
            k
        };
        let k = key(&sensed);
        if let Some(d) = self
            .detections
            .iter_mut()
            .find(|d| !d.counting && key(&d.sensed) == k)
        {
            let period = (now - d.started.min(now)) / hold.max(1);
            if d.extended_in != Some(period)
                && let Some(until) = d.until
            {
                d.until = Some((until + hold).min(d.started + max));
                d.extended_in = Some(period);
            }
            return;
        }
        let d = Detection {
            sensed,
            started: now,
            started_posix: self.clock.map(|c| c.posix_ms_at(now)),
            until: Some(now + hold.min(max)),
            extended_in: None,
            counting: false,
        };
        self.add(d, out);
    }

    /// ObjectCountThresholdReached from the count and the threshold; the
    /// counted object's detection follows it.
    fn evaluate_count(&mut self, now: u64, out: &mut Out) {
        let Some(c) = &self.count_config else {
            return;
        };
        let reached = self.count.is_some_and(|n| n >= c.threshold);
        if reached == self.reached {
            return;
        }
        self.reached = reached;
        out.changed.push((ID, attr::OBJECT_COUNT_THRESHOLD_REACHED));
        if self.config.object_count {
            out.changed.push((ID, attr::OBJECT_COUNT));
        }
        if reached {
            let d = Detection {
                sensed: vec![c.counting_object.clone()],
                started: now,
                started_posix: self.clock.map(|k| k.posix_ms_at(now)),
                until: None,
                extended_in: None,
                counting: true,
            };
            self.add(d, out);
        } else {
            self.remove_where(|d| d.counting, out);
        }
    }

    /// A PredictedActivity list as App 2.16.6.4 and 2.16.7.12 allow.
    fn predicted_ok(&self, v: &Value) -> bool {
        let Value::Array(a) = v else {
            return false;
        };
        let c = &self.config;
        let ctx = c.has(feature::HA) || c.has(feature::OI) || c.has(feature::AUD);
        let mut last_end: Option<u64> = None;
        a.len() <= 20
            && a.iter().all(|e| {
                let Some(m) = members(&e.value) else {
                    return false;
                };
                let (Some(s), Some(end)) = (
                    m.get(&0).and_then(|v| super::uint(v)),
                    m.get(&1).and_then(|v| super::uint(v)),
                ) else {
                    return false;
                };
                let types_ok = match m.get(&2) {
                    Some(v) => {
                        ctx && tags(v)
                            .is_some_and(|t| t.len() <= 100 && t.iter().all(|t| c.supports(t)))
                    }
                    None => !ctx,
                };
                let crowd_ok = match m.get(&3) {
                    Some(Value::Bool(_)) => c.has(feature::OC),
                    Some(_) => false,
                    None => !c.has(feature::OC),
                };
                let count_ok = match m.get(&4) {
                    Some(v) => {
                        c.has(feature::OC) && super::uint(v).is_some_and(|n| (1..=254).contains(&n))
                    }
                    None => true,
                };
                let confidence_ok = m
                    .get(&5)
                    .and_then(|v| super::uint(v))
                    .is_some_and(|n| n <= 100);
                let order_ok =
                    s < end && end <= u64::from(u32::MAX) && last_end.is_none_or(|l| s > l);
                last_end = Some(end);
                m.keys().all(|k| *k <= 5)
                    && types_ok
                    && crowd_ok
                    && count_ok
                    && confidence_ok
                    && order_ok
            })
    }

    fn set_hold_time(&mut self, v: &Value, out: &mut Out) -> Result<(), Status> {
        let l = self.config.hold_time_limits;
        let t = super::uint(v)
            .and_then(|n| u16::try_from(n).ok())
            .filter(|t| (l.min..=l.max).contains(t))
            .ok_or(Status::CONSTRAINT_ERROR)?;
        if t != self.hold_time {
            self.hold_time = t;
            out.changed.push((ID, attr::HOLD_TIME));
            out.persist = true;
        }
        Ok(())
    }

    fn set_count_config(&mut self, v: &Value, now: u64, out: &mut Out) -> Result<(), Status> {
        let c = ObjectCountConfig::parse(v).ok_or(Status::CONSTRAINT_ERROR)?;
        if !self.config.count_config_ok(&c) {
            return Err(Status::CONSTRAINT_ERROR);
        }
        if self.count_config.as_ref() != Some(&c) {
            // Another object or threshold: what was counted is over.
            let object_changed = self
                .count_config
                .as_ref()
                .is_none_or(|o| !same(&o.counting_object, &c.counting_object));
            if object_changed && self.reached {
                self.reached = false;
                self.count = None;
                out.changed.push((ID, attr::OBJECT_COUNT_THRESHOLD_REACHED));
                self.remove_where(|d| d.counting, out);
            }
            self.count_config = Some(c);
            out.changed.push((ID, attr::OBJECT_COUNT_CONFIG));
            out.persist = true;
            self.evaluate_count(now, out);
        }
        Ok(())
    }
}

impl Part for AmbientContextSensing {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut i = InstanceConfig {
            feature_map: self.config.features,
            ..InstanceConfig::default()
        };
        if self.served(attr::OBJECT_COUNT) {
            i.attributes.insert(attr::OBJECT_COUNT);
        }
        i
    }

    /// The supported contexts are standard tags of the namespaces of the
    /// features (App 2.16.7.5); the limits as App 2.16.6.1 sets them; the
    /// counting configuration with counting.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let l = c.hold_time_limits;
        let ok = c.features & (feature::HA | feature::OC | feature::OI | feature::AUD) != 0
            && c.features & !0x1F == 0
            && c.supported.len() <= 50
            && c.supported
                .iter()
                .all(|t| t.mfg_code.is_none() && c.covers(t.namespace))
            && (1..=10).contains(&c.simultaneous_limit)
            && l.min >= 1
            && l.max >= l.min.max(10)
            && (l.min..=l.max).contains(&l.default)
            && (l.min..=l.max).contains(&c.hold_time)
            && (!c.object_count || c.counting())
            && match &c.object_count_config {
                Some(o) => c.counting() && c.count_config_ok(o),
                None => !c.counting(),
            };
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        if !self.served(attribute) {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        let l = self.config.hold_time_limits;
        Ok(match attribute {
            attr::HUMAN_ACTIVITY_DETECTED => Value::Bool(self.flags[0]),
            attr::OBJECT_IDENTIFIED => Value::Bool(self.flags[1]),
            attr::AUDIO_CONTEXT_DETECTED => Value::Bool(self.flags[2]),
            attr::AMBIENT_CONTEXT_TYPE => self.contexts(),
            attr::AMBIENT_CONTEXT_TYPE_SUPPORTED => tag_list(&self.config.supported),
            attr::OBJECT_COUNT_THRESHOLD_REACHED => Value::Bool(self.reached),
            attr::OBJECT_COUNT_CONFIG => self
                .count_config
                .as_ref()
                .map_or(Value::Null, ObjectCountConfig::value),
            // Shown only while the threshold is reached; its fallback
            // otherwise.
            attr::OBJECT_COUNT => match (self.reached, self.count) {
                (true, Some(n)) => Value::Unsigned(n.into()),
                _ => Value::Unsigned(0),
            },
            attr::SIMULTANEOUS_DETECTION_LIMIT => {
                Value::Unsigned(self.config.simultaneous_limit.into())
            }
            attr::HOLD_TIME => Value::Unsigned(self.hold_time.into()),
            attr::HOLD_TIME_LIMITS => Value::Structure(vec![
                ctx(0, Value::Unsigned(l.min.into())),
                ctx(1, Value::Unsigned(l.max.into())),
                ctx(2, Value::Unsigned(l.default.into())),
            ]),
            _ => self.predicted.clone(),
        })
    }

    /// HoldTime and ObjectCountConfig; the device passes them on to the
    /// thing as well.
    fn write(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::HOLD_TIME => self.set_hold_time(value, out)?,
            attr::OBJECT_COUNT_CONFIG if self.config.counting() => {
                self.set_count_config(value, now, out)?
            }
            _ => return Err(Status::UNSUPPORTED_WRITE),
        }
        Ok(())
    }

    /// A detection the thing made.
    fn occurred(
        &mut self,
        event: u32,
        fields: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        if event != event::AMBIENT_CONTEXT_DETECT_STARTED
            || !self.served(attr::AMBIENT_CONTEXT_TYPE)
        {
            return Err(Status::UNSUPPORTED_EVENT);
        }
        let sensed = crate::fields::get(fields, 0)
            .and_then(|c| crate::fields::get(c, 0))
            .and_then(tags)
            .ok_or(Status::INVALID_DATA_TYPE)?;
        if !(1..=2).contains(&sensed.len()) || !sensed.iter().all(|t| self.config.supports(t)) {
            return Err(Status::CONSTRAINT_ERROR);
        }
        self.detect(sensed, now, out);
        Ok(())
    }

    /// ObjectCount, the count of the counted object; PredictedActivity;
    /// HoldTime and ObjectCountConfig as the thing applied them.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::OBJECT_COUNT if self.config.counting() => {
                let n = match value {
                    Value::Null => None,
                    v => Some(
                        super::uint(v)
                            .and_then(|n| u16::try_from(n).ok())
                            .ok_or(Status::CONSTRAINT_ERROR)?,
                    ),
                };
                if n != self.count {
                    self.count = n;
                    if self.reached && self.config.object_count {
                        out.changed.push((ID, attr::OBJECT_COUNT));
                    }
                }
                self.evaluate_count(now, out);
                Ok(())
            }
            attr::PREDICTED_ACTIVITY if self.config.has(feature::PRED) => {
                if !self.predicted_ok(value) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                if *value != self.predicted {
                    self.predicted = value.clone();
                    out.changed.push((ID, attribute));
                }
                Ok(())
            }
            attr::HOLD_TIME => self.set_hold_time(value, out),
            attr::OBJECT_COUNT_CONFIG if self.config.counting() => {
                self.set_count_config(value, now, out)
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn next_due(&self) -> Option<u64> {
        self.detections.iter().filter_map(|d| d.until).min()
    }

    fn tick(&mut self, now: u64, out: &mut Out) {
        self.remove_where(|d| d.until.is_some_and(|u| u <= now), out);
    }

    fn set_clock(&mut self, clock: Option<WallClock>, _now: Option<u64>, _out: &mut Out) {
        self.clock = clock;
    }

    fn save(&self) -> Option<Value> {
        let mut v = vec![ctx(0, Value::Unsigned(self.hold_time.into()))];
        if let Some(c) = &self.count_config {
            v.push(ctx(1, c.value()));
        }
        Some(Value::Structure(v))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let l = self.config.hold_time_limits;
        if let Some(t) = crate::fields::uint(saved, 0)
            .and_then(|n| u16::try_from(n).ok())
            .filter(|t| (l.min..=l.max).contains(t))
        {
            self.hold_time = t;
        }
        if let Some(c) = crate::fields::get(saved, 1).and_then(ObjectCountConfig::parse)
            && self.config.counting()
            && self.config.count_config_ok(&c)
        {
            self.count_config = Some(c);
        }
        Ok(())
    }
}

impl super::Device {
    /// With an Ambient Context Sensing cluster (App 2.16, provisional).
    pub fn with_ambient_context_sensing(self, config: Config) -> Self {
        self.with_part(AmbientContextSensing::new(config))
    }
}
