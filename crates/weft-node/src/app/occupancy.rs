//! The Occupancy Sensing cluster (App 2.7).
//!
//! The application reports Occupancy. A thing that applies its own hold
//! time reports the processed state; one that only reports detections
//! (`hold_by_node`) reports occupied at each detection and unoccupied when
//! the detection ends, and the node keeps the state occupied for HoldTime
//! after that (App 2.7.6.3).

use weft_im::Status;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, EventDef, FeatureDef, InstanceConfig, Privilege,
    quality,
};
use weft_im::model::conformance::Value as CValue;
use weft_im::model::types::{
    Bit, Constraint, DataType, EnumValue, Field, Kind, StructDef, max_of, t,
};
use weft_tlv::Value;

use super::{Out, Part, ctx};
use crate::clusters::basic_information::event_def;
use crate::clusters::{ev, f};

/// Cluster ID.
pub const ID: u32 = 0x0406;
/// ClusterRevision (App 2.7.1).
pub const REVISION: u16 = 7;

/// Feature bits (App 2.7.4).
pub mod feature {
    #![allow(missing_docs)]
    pub const OTHER: u32 = 1 << 0;
    pub const PIR: u32 = 1 << 1;
    pub const US: u32 = 1 << 2;
    pub const PHY: u32 = 1 << 3;
    pub const AIR: u32 = 1 << 4;
    pub const RAD: u32 = 1 << 5;
    pub const RFS: u32 = 1 << 6;
    pub const VIS: u32 = 1 << 7;
    pub const OCCEVENT: u32 = 1 << 9;
    /// The sensing modalities.
    pub const MODALITIES: u32 = 0xFF;
}

/// Attribute IDs (App 2.7.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const OCCUPANCY: u32 = 0x0000;
    pub const OCCUPANCY_SENSOR_TYPE: u32 = 0x0001;
    pub const OCCUPANCY_SENSOR_TYPE_BITMAP: u32 = 0x0002;
    pub const HOLD_TIME: u32 = 0x0003;
    pub const HOLD_TIME_LIMITS: u32 = 0x0004;
    pub const PIR_OCCUPIED_TO_UNOCCUPIED_DELAY: u32 = 0x0010;
    pub const PIR_UNOCCUPIED_TO_OCCUPIED_DELAY: u32 = 0x0011;
    pub const PIR_UNOCCUPIED_TO_OCCUPIED_THRESHOLD: u32 = 0x0012;
    pub const ULTRASONIC_OCCUPIED_TO_UNOCCUPIED_DELAY: u32 = 0x0020;
    pub const ULTRASONIC_UNOCCUPIED_TO_OCCUPIED_DELAY: u32 = 0x0021;
    pub const ULTRASONIC_UNOCCUPIED_TO_OCCUPIED_THRESHOLD: u32 = 0x0022;
    pub const PHYSICAL_CONTACT_OCCUPIED_TO_UNOCCUPIED_DELAY: u32 = 0x0030;
    pub const PHYSICAL_CONTACT_UNOCCUPIED_TO_OCCUPIED_DELAY: u32 = 0x0031;
    pub const PHYSICAL_CONTACT_UNOCCUPIED_TO_OCCUPIED_THRESHOLD: u32 = 0x0032;
}

/// Event IDs (App 2.7.7).
pub mod event {
    #![allow(missing_docs)]
    pub const OCCUPANCY_CHANGED: u32 = 0x00;
}

const fn feat(
    bit: u8,
    code: &'static str,
    name: &'static str,
    conformance: &'static str,
) -> FeatureDef {
    FeatureDef {
        bit,
        code,
        name,
        conformance,
    }
}
static FEATURES: [FeatureDef; 9] = [
    feat(0, "OTHER", "Other", "O.a+"),
    feat(1, "PIR", "PassiveInfrared", "O.a+"),
    feat(2, "US", "Ultrasonic", "O.a+"),
    feat(3, "PHY", "PhysicalContact", "O.a+"),
    feat(4, "AIR", "ActiveInfrared", "O.a+"),
    feat(5, "RAD", "Radar", "O.a+"),
    feat(6, "RFS", "RFSensing", "O.a+"),
    feat(7, "VIS", "Vision", "O.a+"),
    feat(9, "OCCEVENT", "OccupancyEvent", "[Rev >= v7]"),
];

const fn ty(kind: Kind, constraint: Constraint) -> DataType {
    DataType {
        kind,
        nullable: false,
        constraint,
    }
}
static OCCUPANCY_BITS: [Bit; 1] = [Bit {
    bit: 0,
    width: 1,
    name: "Occupied",
    conformance: "M",
}];
static OCCUPANCY: DataType = ty(
    Kind::Bitmap {
        bytes: 1,
        bits: &OCCUPANCY_BITS,
    },
    Constraint::Range(0, 1),
);
static SENSOR_BITS: [Bit; 3] = [
    Bit {
        bit: 0,
        width: 1,
        name: "PIR",
        conformance: "M",
    },
    Bit {
        bit: 1,
        width: 1,
        name: "Ultrasonic",
        conformance: "M",
    },
    Bit {
        bit: 2,
        width: 1,
        name: "PhysicalContact",
        conformance: "M",
    },
];
static SENSOR_BITMAP: DataType = ty(
    Kind::Bitmap {
        bytes: 1,
        bits: &SENSOR_BITS,
    },
    Constraint::Range(0, 7),
);
static SENSOR_TYPE_VALUES: [EnumValue; 4] = [
    ev(0, "PIR", "M"),
    ev(1, "Ultrasonic", "M"),
    ev(2, "PIRAndUltrasonic", "M"),
    ev(3, "PhysicalContact", "M"),
];
static SENSOR_TYPE: DataType = ty(
    Kind::Enum {
        bytes: 1,
        values: &SENSOR_TYPE_VALUES,
    },
    Constraint::Desc,
);
static HOLD_TIME: DataType = ty(Kind::UInt(2), Constraint::Desc);
static HOLD_MIN: DataType = ty(Kind::UInt(2), Constraint::Min(1));
static THRESHOLD: DataType = ty(Kind::UInt(1), Constraint::Range(1, 254));
static LIMITS_FIELDS: [Field; 3] = [
    f(0, "HoldTimeMin", &HOLD_MIN, "M"),
    f(1, "HoldTimeMax", &HOLD_TIME, "M"),
    f(2, "HoldTimeDefault", &HOLD_TIME, "M"),
];
static LIMITS_STRUCT: StructDef = StructDef {
    name: "HoldTimeLimitsStruct",
    fields: &LIMITS_FIELDS,
    fabric_scoped: false,
};
static LIMITS: DataType = ty(Kind::Struct(&LIMITS_STRUCT), Constraint::All);

const F: u16 = quality::FIXED;
const N: u16 = quality::NON_VOLATILE;
const fn timing(
    id: u32,
    name: &'static str,
    ty: &'static DataType,
    conformance: &'static str,
) -> AttributeDef {
    AttributeDef::rw(id, name, ty, conformance)
        .q(N)
        .access(Some(Privilege::View), Some(Privilege::Manage))
}
static ATTRIBUTES: [AttributeDef; 14] = [
    AttributeDef::ro(attr::OCCUPANCY, "Occupancy", &OCCUPANCY, "M"),
    AttributeDef::ro(
        attr::OCCUPANCY_SENSOR_TYPE,
        "OccupancySensorType",
        &SENSOR_TYPE,
        "M, D",
    )
    .q(F),
    AttributeDef::ro(
        attr::OCCUPANCY_SENSOR_TYPE_BITMAP,
        "OccupancySensorTypeBitmap",
        &SENSOR_BITMAP,
        "M, D",
    )
    .q(F),
    timing(attr::HOLD_TIME, "HoldTime", &HOLD_TIME, "O"),
    AttributeDef::ro(
        attr::HOLD_TIME_LIMITS,
        "HoldTimeLimits",
        &LIMITS,
        "HoldTime",
    )
    .q(F),
    timing(
        attr::PIR_OCCUPIED_TO_UNOCCUPIED_DELAY,
        "PIROccupiedToUnoccupiedDelay",
        &t::UINT16,
        "[HoldTime & (PIR | (!PIR & !US & !PHY))], D",
    ),
    timing(
        attr::PIR_UNOCCUPIED_TO_OCCUPIED_DELAY,
        "PIRUnoccupiedToOccupiedDelay",
        &t::UINT16,
        "(HoldTime & (PIR | (!PIR & !US & !PHY))) & PIRUnoccupiedToOccupiedThreshold, [HoldTime & (PIR | (!PIR & !US & !PHY))], D",
    ),
    timing(
        attr::PIR_UNOCCUPIED_TO_OCCUPIED_THRESHOLD,
        "PIRUnoccupiedToOccupiedThreshold",
        &THRESHOLD,
        "(HoldTime & (PIR | (!PIR & !US & !PHY))) & PIRUnoccupiedToOccupiedDelay, [HoldTime & (PIR | (!PIR & !US & !PHY))], D",
    ),
    timing(
        attr::ULTRASONIC_OCCUPIED_TO_UNOCCUPIED_DELAY,
        "UltrasonicOccupiedToUnoccupiedDelay",
        &t::UINT16,
        "[HoldTime & US], D",
    ),
    timing(
        attr::ULTRASONIC_UNOCCUPIED_TO_OCCUPIED_DELAY,
        "UltrasonicUnoccupiedToOccupiedDelay",
        &t::UINT16,
        "HoldTime & US & UltrasonicUnoccupiedToOccupiedThreshold, [HoldTime & US], D",
    ),
    timing(
        attr::ULTRASONIC_UNOCCUPIED_TO_OCCUPIED_THRESHOLD,
        "UltrasonicUnoccupiedToOccupiedThreshold",
        &THRESHOLD,
        "HoldTime & US & UltrasonicUnoccupiedToOccupiedDelay, [HoldTime & US], D",
    ),
    timing(
        attr::PHYSICAL_CONTACT_OCCUPIED_TO_UNOCCUPIED_DELAY,
        "PhysicalContactOccupiedToUnoccupiedDelay",
        &t::UINT16,
        "[HoldTime & PHY], D",
    ),
    timing(
        attr::PHYSICAL_CONTACT_UNOCCUPIED_TO_OCCUPIED_DELAY,
        "PhysicalContactUnoccupiedToOccupiedDelay",
        &t::UINT16,
        "HoldTime & PHY & PhysicalContactUnoccupiedToOccupiedThreshold, [HoldTime & PHY], D",
    ),
    timing(
        attr::PHYSICAL_CONTACT_UNOCCUPIED_TO_OCCUPIED_THRESHOLD,
        "PhysicalContactUnoccupiedToOccupiedThreshold",
        &THRESHOLD,
        "HoldTime & PHY & PhysicalContactUnoccupiedToOccupiedDelay, [HoldTime & PHY], D",
    ),
];
static CHANGED_FIELDS: [Field; 1] = [f(0, "Occupancy", &OCCUPANCY, "M")];
static EVENTS: [EventDef; 1] = [event_def(
    event::OCCUPANCY_CHANGED,
    "OccupancyChanged",
    Priority::Info,
    &CHANGED_FIELDS,
    "OCCEVENT, O",
)];

/// The cluster definition (App 2.7).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Occupancy Sensing",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &[],
    events: &EVENTS,
};

/// HoldTimeLimits (App 2.7.5.4), in seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HoldLimits {
    /// HoldTimeMin, at least 1.
    pub min: u16,
    /// HoldTimeMax, at least the larger of HoldTimeMin and 10.
    pub max: u16,
    /// HoldTimeDefault, between the two.
    pub default: u16,
}

/// An Occupancy Sensing cluster's configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// The modality bits and OCCEVENT ([`feature`]).
    pub features: u32,
    /// HoldTime and its limits, when supported.
    pub hold: Option<HoldLimits>,
    /// With HoldTime: the legacy timing attributes of the modalities that
    /// allow them (App 2.7.6.5), for clients of revision 4 and older.
    pub legacy: bool,
    /// The node applies HoldTime to detections the thing reports.
    pub hold_by_node: bool,
}

impl Config {
    /// A sensor of the given modalities, without HoldTime.
    pub fn new(features: u32) -> Self {
        Self {
            features,
            hold: None,
            legacy: false,
            hold_by_node: false,
        }
    }
}

/// One modality's legacy UnoccupiedToOccupied settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Legacy {
    delay: u16,
    threshold: u8,
}

impl Default for Legacy {
    fn default() -> Self {
        Self {
            delay: 0,
            threshold: 1,
        }
    }
}

#[derive(Clone)]
pub(crate) struct Occupancy {
    config: Config,
    occupied: bool,
    hold_time: u16,
    /// PIR, Ultrasonic, PhysicalContact.
    legacy: [Legacy; 3],
    /// When the held occupancy ends.
    clear_at: Option<u64>,
    /// With `hold_by_node`: a detection is going on.
    detecting: bool,
    /// When the latest detection ended.
    last_end: u64,
    /// The UnoccupiedToOccupied period running: its end and the
    /// detections counted in it.
    window: Option<(u64, u8)>,
}

/// The legacy attribute sets (0x10, 0x20, 0x30) the modalities allow
/// (App 2.7.6.5).
fn legacy_sets(features: u32) -> [bool; 3] {
    let pir = features & feature::PIR != 0;
    let us = features & feature::US != 0;
    let phy = features & feature::PHY != 0;
    [pir || (!pir && !us && !phy), us, phy]
}

impl Occupancy {
    pub(crate) fn new(config: Config) -> Self {
        Self {
            config,
            occupied: false,
            hold_time: config.hold.map_or(0, |h| h.default),
            legacy: [Legacy::default(); 3],
            clear_at: None,
            detecting: false,
            last_end: 0,
            window: None,
        }
    }

    fn has(&self, f: u32) -> bool {
        self.config.features & f != 0
    }

    /// OccupancySensorTypeBitmap and OccupancySensorType from the feature
    /// flags (App 2.7.6.2).
    fn sensor_type(&self) -> (u8, u8) {
        let pir = self.has(feature::PIR);
        let us = self.has(feature::US);
        let phy = self.has(feature::PHY);
        let bitmap = if !pir && !us && !phy {
            1
        } else {
            u8::from(pir) | u8::from(us) << 1 | u8::from(phy) << 2
        };
        let ty = match (pir, us, phy) {
            (false, false, false) | (true, false, _) => 0,
            (false, true, _) => 1,
            (true, true, _) => 2,
            (false, false, true) => 3,
        };
        (bitmap, ty)
    }

    /// Which legacy set, and which attribute of it, an attribute ID is.
    fn legacy_of(&self, attribute: u32) -> Option<(usize, u32)> {
        let set = match attribute >> 4 {
            1 => 0,
            2 => 1,
            3 => 2,
            _ => return None,
        };
        let which = attribute & 0xF;
        (self.config.hold.is_some()
            && self.config.legacy
            && legacy_sets(self.config.features)[set]
            && which <= 2)
            .then_some((set, which))
    }

    fn set(&mut self, occupied: bool, out: &mut Out) {
        if occupied == self.occupied {
            return;
        }
        self.occupied = occupied;
        out.changed.push((ID, attr::OCCUPANCY));
        if self.has(feature::OCCEVENT) {
            out.events.push((
                ID,
                event::OCCUPANCY_CHANGED,
                Priority::Info,
                Value::Structure(vec![ctx(0, Value::Unsigned(occupied.into()))]),
            ));
        }
    }

    /// The UnoccupiedToOccupied delay (ms) and threshold the node applies:
    /// those of the first modality with legacy attributes, PIR first, or
    /// none (App 2.7.6.5 leaves combining them to the manufacturer).
    fn to_occupied(&self) -> (u64, u8) {
        if self.config.legacy {
            let sets = legacy_sets(self.config.features);
            if let Some(i) = (0..3).find(|i| sets[*i]) {
                let l = self.legacy[i];
                return (u64::from(l.delay) * 1000, l.threshold);
            }
        }
        (0, 1)
    }

    /// Occupied as the node decides it from detections, with HoldTime.
    fn detection(&mut self, on: bool, now: u64, out: &mut Out) {
        self.detecting = on;
        if !on {
            self.last_end = now;
            if self.occupied {
                // Occupied until HoldTime after the last detection
                // (App 2.7.6.3).
                self.clear_at = Some(now + u64::from(self.hold_time) * 1000);
            }
            return;
        }
        self.clear_at = None;
        if self.occupied {
            return;
        }
        // Unoccupied: occupied once the threshold of detections is met in
        // the delay after the first (App 2.7.6.7, 2.7.6.8).
        let (delay, threshold) = self.to_occupied();
        match &mut self.window {
            Some((_, n)) => *n = n.saturating_add(1),
            None if threshold <= 1 && delay == 0 => self.set(true, out),
            None => self.window = Some((now + delay, 1)),
        }
    }

    fn set_hold(&mut self, v: &Value, out: &mut Out) -> Result<(), Status> {
        let h = self.config.hold.ok_or(Status::UNSUPPORTED_ATTRIBUTE)?;
        let n = super::uint(v)
            .and_then(|n| u16::try_from(n).ok())
            .filter(|n| (h.min..=h.max).contains(n))
            .ok_or(Status::CONSTRAINT_ERROR)?;
        if n != self.hold_time {
            self.hold_time = n;
            // The legacy *OccupiedToUnoccupiedDelay follow (App 2.7.6.5).
            out.changed.push((ID, attr::HOLD_TIME));
            for (i, on) in legacy_sets(self.config.features).into_iter().enumerate() {
                if on && self.config.legacy {
                    out.changed.push((ID, 0x10 * (i as u32 + 1)));
                }
            }
        }
        Ok(())
    }
}

impl Part for Occupancy {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut c = InstanceConfig {
            feature_map: self.config.features,
            ..Default::default()
        };
        if self.config.hold.is_some() {
            c.attributes.insert(attr::HOLD_TIME);
            c.writable.insert(attr::HOLD_TIME);
            if self.config.legacy {
                for (i, on) in legacy_sets(self.config.features).into_iter().enumerate() {
                    if on {
                        let base = 0x10 * (i as u32 + 1);
                        c.attributes.extend([base, base + 1, base + 2]);
                    }
                }
            }
        }
        c
    }

    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let ok = c.features & feature::MODALITIES != 0
            && c.hold.is_none_or(|h| {
                h.min >= 1
                    // HoldTimeMax: min maxOf(HoldTimeMin, 10).
                    && max_of(&[CValue::Number(h.min.into()), CValue::Number(10)])
                        .is_some_and(|m| i128::from(h.max) >= m)
                    && (h.min..=h.max).contains(&h.default)
            })
            && (!c.legacy || c.hold.is_some());
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        let u = |n: u64| Ok(Value::Unsigned(n));
        match attribute {
            attr::OCCUPANCY => u(self.occupied.into()),
            attr::OCCUPANCY_SENSOR_TYPE => u(self.sensor_type().1.into()),
            attr::OCCUPANCY_SENSOR_TYPE_BITMAP => u(self.sensor_type().0.into()),
            attr::HOLD_TIME if self.config.hold.is_some() => u(self.hold_time.into()),
            attr::HOLD_TIME_LIMITS => match self.config.hold {
                Some(h) => Ok(Value::Structure(vec![
                    ctx(0, Value::Unsigned(h.min.into())),
                    ctx(1, Value::Unsigned(h.max.into())),
                    ctx(2, Value::Unsigned(h.default.into())),
                ])),
                None => Err(Status::UNSUPPORTED_ATTRIBUTE),
            },
            a => match self.legacy_of(a) {
                Some((_, 0)) => u(self.hold_time.into()),
                Some((set, 1)) => u(self.legacy[set].delay.into()),
                Some((set, _)) => u(self.legacy[set].threshold.into()),
                None => Err(Status::UNSUPPORTED_ATTRIBUTE),
            },
        }
    }

    fn write(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        if attribute == attr::HOLD_TIME {
            return self.set_hold(value, out);
        }
        match self.legacy_of(attribute) {
            // Kept equal to HoldTime, both ways (App 2.7.6.5).
            Some((_, 0)) => self.set_hold(value, out),
            Some((set, 1)) => {
                let n = super::uint(value)
                    .and_then(|n| u16::try_from(n).ok())
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                self.legacy[set].delay = n;
                out.changed.push((ID, attribute));
                Ok(())
            }
            Some((set, _)) => {
                let n = super::uint(value)
                    .and_then(|n| u8::try_from(n).ok())
                    .filter(|n| (1..=254).contains(n))
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                self.legacy[set].threshold = n;
                out.changed.push((ID, attribute));
                Ok(())
            }
            None => Err(Status::UNSUPPORTED_WRITE),
        }
    }

    /// Occupancy as the thing reports it: the processed state, or with
    /// `hold_by_node` a detection starting (1) or ending (0). Or a
    /// setting the sensor applied (HoldTime and the legacy delays and
    /// thresholds), as a client may have written it or the sensor kept
    /// its own (CORE 9.12.4.2); held to the same limits as a write.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        if attribute != attr::OCCUPANCY {
            return match self.write(attribute, value, now, out) {
                Err(Status::UNSUPPORTED_WRITE) => Err(Status::UNSUPPORTED_ATTRIBUTE),
                r => r,
            };
        }
        let occupied = match value {
            Value::Bool(b) => *b,
            Value::Unsigned(0) => false,
            Value::Unsigned(1) => true,
            _ => return Err(Status::CONSTRAINT_ERROR),
        };
        if self.config.hold_by_node && self.config.hold.is_some() {
            self.tick(now, out);
            self.detection(occupied, now, out);
            return Ok(());
        }
        self.set(occupied, out);
        Ok(())
    }

    fn next_due(&self) -> Option<u64> {
        [self.clear_at, self.window.map(|w| w.0)]
            .into_iter()
            .flatten()
            .min()
    }

    fn tick(&mut self, now: u64, out: &mut Out) {
        if let Some((end, n)) = self.window
            && end <= now
        {
            self.window = None;
            if n >= self.to_occupied().1 {
                self.set(true, out);
                if !self.detecting {
                    let hold = self.last_end + u64::from(self.hold_time) * 1000;
                    self.clear_at = Some(hold.max(end));
                }
            }
        }
        if let Some(t) = self.clear_at
            && t <= now
        {
            self.clear_at = None;
            self.set(false, out);
        }
    }

    fn save(&self) -> Option<Value> {
        self.config.hold?;
        let mut v = vec![ctx(0, Value::Unsigned(self.hold_time.into()))];
        for (i, l) in self.legacy.iter().enumerate() {
            v.push(ctx(1 + 2 * i as u8, Value::Unsigned(l.delay.into())));
            v.push(ctx(2 + 2 * i as u8, Value::Unsigned(l.threshold.into())));
        }
        Some(Value::Structure(v))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let Some(h) = self.config.hold else {
            return Ok(());
        };
        let u = |tag| crate::fields::uint(saved, tag);
        if let Some(n) = u(0).and_then(|n| u16::try_from(n).ok())
            && (h.min..=h.max).contains(&n)
        {
            self.hold_time = n;
        }
        for i in 0..3u8 {
            if let Some(d) = u(1 + 2 * i).and_then(|n| u16::try_from(n).ok()) {
                self.legacy[usize::from(i)].delay = d;
            }
            if let Some(t) = u(2 + 2 * i)
                .and_then(|n| u8::try_from(n).ok())
                .filter(|n| (1..=254).contains(n))
            {
                self.legacy[usize::from(i)].threshold = t;
            }
        }
        Ok(())
    }
}
