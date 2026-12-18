//! The Camera AV Settings User Level Management cluster (App 11.3):
//! mechanical pan, tilt and zoom with saved presets, and a digital
//! viewport for each video stream.
//!
//! A mechanical move is checked, MovementState goes to Moving and the
//! move goes to the application as an
//! [`Effect::CameraAvSettings`](super::Effect::CameraAvSettings). The
//! application reports MovementState Idle once the camera is there (and,
//! if it knows it, the MPTZPosition it reached); without a position the
//! node takes the target the camera was sent to. A device that follows
//! its thing's reports leaves MovementState and MPTZPosition to those
//! reports alone.
//!
//! The presets, and the per stream viewports of DPTZStreams, are the
//! node's. DPTZStreams follows the Camera AV Stream Management cluster on
//! the same endpoint: an entry for each video stream allocated (but the
//! camera's Internal ones), set to the global Viewport when the stream is
//! allocated and each time the Viewport changes.

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, InstanceConfig, Response,
    quality,
};
use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_tlv::{Element, Value};

use super::camera_av_stream::{self as avsm, Resolution, SensorParams, VideoStream, Viewport};
use super::{Call, Effect, Out, Part, ctx, status};
use crate::clusters::{enum8, ev, f, string};

/// Cluster ID.
pub const ID: u32 = 0x0552;
/// ClusterRevision (App 11.3.1).
pub const REVISION: u16 = 1;

/// Feature bits (App 11.3.4).
pub mod feature {
    /// DigitalPTZ.
    pub const DPTZ: u32 = 1 << 0;
    /// MechanicalPan.
    pub const MPAN: u32 = 1 << 1;
    /// MechanicalTilt.
    pub const MTILT: u32 = 1 << 2;
    /// MechanicalZoom.
    pub const MZOOM: u32 = 1 << 3;
    /// MechanicalPresets.
    pub const MPRESETS: u32 = 1 << 4;
}

/// Attribute IDs (App 11.3.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const MPTZ_POSITION: u32 = 0x0000;
    pub const MAX_PRESETS: u32 = 0x0001;
    pub const MPTZ_PRESETS: u32 = 0x0002;
    pub const DPTZ_STREAMS: u32 = 0x0003;
    pub const ZOOM_MAX: u32 = 0x0004;
    pub const TILT_MIN: u32 = 0x0005;
    pub const TILT_MAX: u32 = 0x0006;
    pub const PAN_MIN: u32 = 0x0007;
    pub const PAN_MAX: u32 = 0x0008;
    pub const MOVEMENT_STATE: u32 = 0x0009;
}

/// Command IDs (App 11.3.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const MPTZ_SET_POSITION: u32 = 0x00;
    pub const MPTZ_RELATIVE_MOVE: u32 = 0x01;
    pub const MPTZ_MOVE_TO_PRESET: u32 = 0x02;
    pub const MPTZ_SAVE_PRESET: u32 = 0x03;
    pub const MPTZ_REMOVE_PRESET: u32 = 0x04;
    pub const DPTZ_SET_VIEWPORT: u32 = 0x05;
    pub const DPTZ_RELATIVE_MOVE: u32 = 0x06;
}

/// PhysicalMovementEnum (App 11.3.5.1).
pub mod movement {
    #![allow(missing_docs)]
    pub const IDLE: u8 = 0;
    pub const MOVING: u8 = 1;
}

static FEATURES: [FeatureDef; 5] = [
    FeatureDef {
        bit: 0,
        code: "DPTZ",
        name: "DigitalPTZ",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 1,
        code: "MPAN",
        name: "MechanicalPan",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 2,
        code: "MTILT",
        name: "MechanicalTilt",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 3,
        code: "MZOOM",
        name: "MechanicalZoom",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 4,
        code: "MPRESETS",
        name: "MechanicalPresets",
        conformance: "[MPAN | MTILT | MZOOM]",
    },
];

static MOVEMENT_VALUES: [EnumValue; 2] = [ev(0, "Idle", "M"), ev(1, "Moving", "M")];
static MOVEMENT: DataType = enum8(&MOVEMENT_VALUES);

const fn structure(s: &'static StructDef) -> DataType {
    DataType {
        kind: Kind::Struct(s),
        nullable: false,
        constraint: Constraint::All,
    }
}

static I16_DESC: DataType = t::INT16.constrained(Constraint::Desc);
static U8_DESC: DataType = t::UINT8.constrained(Constraint::Desc);
static I8_DESC: DataType = t::INT8.constrained(Constraint::Desc);
static MPTZ_FIELDS: [Field; 3] = [
    f(0, "Pan", &I16_DESC, "MPAN"),
    f(1, "Tilt", &I16_DESC, "MTILT"),
    f(2, "Zoom", &U8_DESC, "MZOOM"),
];
static MPTZ_STRUCT: StructDef = StructDef {
    name: "MPTZStruct",
    fields: &MPTZ_FIELDS,
    fabric_scoped: false,
};
static MPTZ: DataType = structure(&MPTZ_STRUCT);

static NAME: DataType = string(32);
static PRESET_FIELDS: [Field; 3] = [
    f(0, "PresetID", &U8_DESC, "M"),
    f(1, "Name", &NAME, "M"),
    f(2, "Settings", &MPTZ, "M"),
];
static PRESET_STRUCT: StructDef = StructDef {
    name: "MPTZPresetStruct",
    fields: &PRESET_FIELDS,
    fabric_scoped: false,
};
static PRESET: DataType = structure(&PRESET_STRUCT);
static PRESETS: DataType = DataType {
    kind: Kind::List(&PRESET),
    nullable: false,
    constraint: Constraint::Desc,
};

static DPTZ_FIELDS: [Field; 2] = [
    f(0, "VideoStreamID", &t::UINT16, "M"),
    f(1, "Viewport", &avsm::VIEWPORT, "M"),
];
static DPTZ_STRUCT: StructDef = StructDef {
    name: "DPTZStruct",
    fields: &DPTZ_FIELDS,
    fabric_scoped: false,
};
static DPTZ: DataType = structure(&DPTZ_STRUCT);
static DPTZS: DataType = DataType {
    kind: Kind::List(&DPTZ),
    nullable: false,
    constraint: Constraint::All,
};

static ZOOM_MAX: DataType = t::UINT8.constrained(Constraint::Range(2, 100));
static TILT_MIN: DataType = t::INT16.constrained(Constraint::Range(-180, 0));
static TILT_MAX: DataType = t::INT16.constrained(Constraint::Range(1, 180));

const N: u16 = quality::NON_VOLATILE;
const MECH: &str = "MPAN | MTILT | MZOOM";

static ATTRIBUTES: [AttributeDef; 10] = [
    AttributeDef::ro(attr::MPTZ_POSITION, "MPTZPosition", &MPTZ, MECH).q(N),
    AttributeDef::ro(attr::MAX_PRESETS, "MaxPresets", &t::UINT8, "MPRESETS").q(quality::FIXED),
    AttributeDef::ro(attr::MPTZ_PRESETS, "MPTZPresets", &PRESETS, "MPRESETS").q(N),
    AttributeDef::ro(attr::DPTZ_STREAMS, "DPTZStreams", &DPTZS, "DPTZ").q(N),
    AttributeDef::ro(attr::ZOOM_MAX, "ZoomMax", &ZOOM_MAX, "MZOOM"),
    AttributeDef::ro(attr::TILT_MIN, "TiltMin", &TILT_MIN, "MTILT"),
    AttributeDef::ro(attr::TILT_MAX, "TiltMax", &TILT_MAX, "MTILT"),
    AttributeDef::ro(attr::PAN_MIN, "PanMin", &TILT_MIN, "MPAN"),
    AttributeDef::ro(attr::PAN_MAX, "PanMax", &TILT_MAX, "MPAN"),
    AttributeDef::ro(attr::MOVEMENT_STATE, "MovementState", &MOVEMENT, MECH),
];

static SET_POSITION_FIELDS: [Field; 3] = [
    f(0, "Pan", &I16_DESC, "[MPAN].b+"),
    f(1, "Tilt", &I16_DESC, "[MTILT].b+"),
    f(2, "Zoom", &U8_DESC, "[MZOOM].b+"),
];
static RELATIVE_FIELDS: [Field; 3] = [
    f(0, "PanDelta", &I16_DESC, "[MPAN].c+"),
    f(1, "TiltDelta", &I16_DESC, "[MTILT].c+"),
    f(2, "ZoomDelta", &I8_DESC, "[MZOOM].c+"),
];
static PRESET_ID_FIELDS: [Field; 1] = [f(0, "PresetID", &U8_DESC, "M")];
static SAVE_FIELDS: [Field; 2] = [f(0, "PresetID", &U8_DESC, "O"), f(1, "Name", &NAME, "M")];
static SET_VIEWPORT_FIELDS: [Field; 2] = [
    f(0, "VideoStreamID", &t::UINT16, "M"),
    f(1, "Viewport", &avsm::VIEWPORT, "M"),
];
static ZOOM_PERCENT: DataType = t::INT8.constrained(Constraint::Range(-100, 100));
static DPTZ_RELATIVE_FIELDS: [Field; 4] = [
    f(0, "VideoStreamID", &t::UINT16, "M"),
    f(1, "DeltaX", &t::INT16, "O.d+"),
    f(2, "DeltaY", &t::INT16, "O.d+"),
    f(3, "ZoomDelta", &ZOOM_PERCENT, "O.d+"),
];

static COMMANDS: [CommandDef; 7] = [
    CommandDef::request(
        cmd::MPTZ_SET_POSITION,
        "MPTZSetPosition",
        Response::Status,
        &SET_POSITION_FIELDS,
        MECH,
    ),
    CommandDef::request(
        cmd::MPTZ_RELATIVE_MOVE,
        "MPTZRelativeMove",
        Response::Status,
        &RELATIVE_FIELDS,
        MECH,
    ),
    CommandDef::request(
        cmd::MPTZ_MOVE_TO_PRESET,
        "MPTZMoveToPreset",
        Response::Status,
        &PRESET_ID_FIELDS,
        "MPRESETS",
    ),
    CommandDef::request(
        cmd::MPTZ_SAVE_PRESET,
        "MPTZSavePreset",
        Response::Status,
        &SAVE_FIELDS,
        "MPRESETS",
    ),
    CommandDef::request(
        cmd::MPTZ_REMOVE_PRESET,
        "MPTZRemovePreset",
        Response::Status,
        &PRESET_ID_FIELDS,
        "MPRESETS",
    ),
    CommandDef::request(
        cmd::DPTZ_SET_VIEWPORT,
        "DPTZSetViewport",
        Response::Status,
        &SET_VIEWPORT_FIELDS,
        "DPTZ",
    ),
    CommandDef::request(
        cmd::DPTZ_RELATIVE_MOVE,
        "DPTZRelativeMove",
        Response::Status,
        &DPTZ_RELATIVE_FIELDS,
        "[DPTZ]",
    ),
];

/// The cluster definition (App 11.3).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Camera AV Settings User Level Management",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// MPTZStruct (App 11.3.5.3): a mechanical position, each axis the camera
/// has.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mptz {
    /// Pan, degrees: negative to the left of home, positive to the right.
    pub pan: Option<i16>,
    /// Tilt, degrees: negative downward, positive upward.
    pub tilt: Option<i16>,
    /// Zoom: 1 the widest view, ZoomMax the narrowest.
    pub zoom: Option<u8>,
}

impl Mptz {
    /// The struct as TLV.
    pub fn to_value(&self) -> Value {
        let mut v = Vec::new();
        if let Some(p) = self.pan {
            v.push(ctx(0, Value::Signed(p.into())));
        }
        if let Some(p) = self.tilt {
            v.push(ctx(1, Value::Signed(p.into())));
        }
        if let Some(z) = self.zoom {
            v.push(ctx(2, Value::Unsigned(z.into())));
        }
        Value::Structure(v)
    }

    fn from_value(v: &Value) -> Option<Self> {
        let i = |t| match crate::fields::get(v, t) {
            None => Some(None),
            Some(Value::Signed(n)) => i16::try_from(*n).ok().map(Some),
            Some(Value::Unsigned(n)) => i16::try_from(*n).ok().map(Some),
            Some(_) => None,
        };
        let zoom = match crate::fields::get(v, 2) {
            None => None,
            Some(z) => Some(super::uint(z).and_then(|n| u8::try_from(n).ok())?),
        };
        Some(Self {
            pan: i(0)?,
            tilt: i(1)?,
            zoom,
        })
    }

    /// This position with the axes `o` gives taken from it.
    fn with(self, o: Self) -> Self {
        Self {
            pan: o.pan.or(self.pan),
            tilt: o.tilt.or(self.tilt),
            zoom: o.zoom.or(self.zoom),
        }
    }
}

/// MPTZPresetStruct (App 11.3.5.4): a saved position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Preset {
    /// PresetID, 1 to MaxPresets.
    pub id: u8,
    /// Name, at most 32 bytes.
    pub name: String,
    /// Settings.
    pub settings: Mptz,
}

/// What the camera has of this cluster.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// Digital pan, tilt and zoom per video stream (DPTZ): needs a Camera
    /// AV Stream Management cluster with video on the endpoint.
    pub digital_ptz: bool,
    /// DPTZRelativeMove, with DPTZ.
    pub dptz_relative_move: bool,
    /// Mechanical pan (MPAN): PanMin (-180 to 0) and PanMax (1 to 180).
    pub pan: Option<(i16, i16)>,
    /// Mechanical tilt (MTILT): TiltMin (-180 to 0) and TiltMax (1 to 180).
    pub tilt: Option<(i16, i16)>,
    /// Mechanical zoom (MZOOM): ZoomMax, 2 to 100.
    pub zoom_max: Option<u8>,
    /// Saved positions (MPRESETS): MaxPresets.
    pub max_presets: Option<u8>,
}

impl Config {
    /// Every feature: digital PTZ with relative moves, a pan of ±170°,
    /// a tilt from -90° to 90°, a zoom of 10 and 8 presets.
    pub fn full() -> Self {
        Self {
            digital_ptz: true,
            dptz_relative_move: true,
            pan: Some((-170, 170)),
            tilt: Some((-90, 90)),
            zoom_max: Some(10),
            max_presets: Some(8),
        }
    }

    fn mechanical(&self) -> bool {
        self.pan.is_some() || self.tilt.is_some() || self.zoom_max.is_some()
    }

    fn feature_map(&self) -> u32 {
        let mut m = 0;
        for (on, b) in [
            (self.digital_ptz, feature::DPTZ),
            (self.pan.is_some(), feature::MPAN),
            (self.tilt.is_some(), feature::MTILT),
            (self.zoom_max.is_some(), feature::MZOOM),
            (self.max_presets.is_some(), feature::MPRESETS),
        ] {
            if on {
                m |= b;
            }
        }
        m
    }

    /// Whether `p` is a position the camera can take.
    fn reachable(&self, p: &Mptz) -> bool {
        let within = |v: Option<i16>, r: Option<(i16, i16)>| match (v, r) {
            (Some(v), Some((lo, hi))) => (lo..=hi).contains(&v),
            _ => true,
        };
        within(p.pan, self.pan)
            && within(p.tilt, self.tilt)
            && match (p.zoom, self.zoom_max) {
                (Some(z), Some(m)) => (1..=m).contains(&z),
                _ => true,
            }
    }
}

/// What the application's camera is to do (App 11.3.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Move to this mechanical position; an axis not given stays.
    Move(Mptz),
    /// Show this part of the sensor on a video stream (DPTZ).
    Viewport {
        /// VideoStreamID.
        stream: u16,
        /// The viewport.
        viewport: Viewport,
    },
}

#[derive(Clone)]
pub(crate) struct CameraAvSettings {
    config: Config,
    follows: bool,
    position: Mptz,
    moving: bool,
    /// The position the camera was sent to and has not reported reaching.
    target: Option<Mptz>,
    presets: Vec<Preset>,
    next_preset: u8,
    dptz: Vec<(u16, Viewport)>,
    // What the endpoint's Camera AV Stream Management cluster shows.
    sensor: Option<SensorParams>,
    min_viewport: Option<Resolution>,
    viewport: Option<Viewport>,
    streams: Vec<VideoStream>,
}

impl CameraAvSettings {
    fn new(config: Config) -> Self {
        Self {
            position: Mptz {
                pan: config.pan.map(|_| 0),
                tilt: config.tilt.map(|_| 0),
                zoom: config.zoom_max.map(|_| 1),
            },
            config,
            follows: false,
            moving: false,
            target: None,
            presets: Vec::new(),
            next_preset: 1,
            dptz: Vec::new(),
            sensor: None,
            min_viewport: None,
            viewport: None,
            streams: Vec::new(),
        }
    }

    fn changed(a: u32, out: &mut Out) {
        out.changed.push((ID, a));
        out.persist = true;
    }

    /// Only the axes the camera has.
    fn own_axes(&self, p: Mptz) -> Mptz {
        Mptz {
            pan: p.pan.filter(|_| self.config.pan.is_some()),
            tilt: p.tilt.filter(|_| self.config.tilt.is_some()),
            zoom: p.zoom.filter(|_| self.config.zoom_max.is_some()),
        }
    }

    /// Starts a mechanical move to `to` (App 11.3.7.1.4).
    fn start_move(&mut self, to: Mptz, out: &mut Out) -> Invoked {
        if self.moving {
            return status(Status::BUSY);
        }
        if !self.follows {
            self.moving = true;
            Self::changed(attr::MOVEMENT_STATE, out);
        }
        self.target = Some(to);
        out.effects.push(Effect::CameraAvSettings(Action::Move(to)));
        status(Status::SUCCESS)
    }

    fn set_position(&mut self, f: &Value, out: &mut Out) -> Invoked {
        let int = |t| match crate::fields::get(f, t) {
            None => Ok(None),
            Some(Value::Signed(n)) => i16::try_from(*n).map(Some).map_err(|_| ()),
            Some(Value::Unsigned(n)) => i16::try_from(*n).map(Some).map_err(|_| ()),
            Some(_) => Err(()),
        };
        let (Ok(pan), Ok(tilt)) = (int(0), int(1)) else {
            return status(Status::INVALID_COMMAND);
        };
        let zoom = crate::fields::uint(f, 2);
        let to = self.own_axes(Mptz {
            pan,
            tilt,
            zoom: zoom.map(|z| u8::try_from(z).unwrap_or(0)),
        });
        if to == Mptz::default() {
            return status(Status::INVALID_COMMAND);
        }
        if !self.config.reachable(&to) {
            return status(Status::CONSTRAINT_ERROR);
        }
        self.start_move(to, out)
    }

    fn relative_move(&mut self, f: &Value) -> Result<Mptz, Status> {
        let int = |t| match crate::fields::get(f, t) {
            None => Ok(None),
            Some(Value::Signed(n)) => Ok(Some(*n)),
            Some(Value::Unsigned(n)) => i64::try_from(*n).map(Some).map_err(|_| ()),
            Some(_) => Err(()),
        };
        let (Ok(dp), Ok(dt), Ok(dz)) = (int(0), int(1), int(2)) else {
            return Err(Status::INVALID_COMMAND);
        };
        let c = &self.config;
        let (dp, dt, dz) = (
            dp.filter(|_| c.pan.is_some()),
            dt.filter(|_| c.tilt.is_some()),
            dz.filter(|_| c.zoom_max.is_some()),
        );
        if dp.is_none() && dt.is_none() && dz.is_none() {
            return Err(Status::INVALID_COMMAND);
        }
        // Each delta within the span of its axis.
        let span = |r: Option<(i16, i16)>| r.map_or(0, |(lo, hi)| i64::from(hi) - i64::from(lo));
        let zspan = c.zoom_max.map_or(0, |m| i64::from(m) - 1);
        if dp.is_some_and(|d| d.abs() > span(c.pan))
            || dt.is_some_and(|d| d.abs() > span(c.tilt))
            || dz.is_some_and(|d| d.abs() > zspan)
        {
            return Err(Status::CONSTRAINT_ERROR);
        }
        let clip = |now: Option<i16>, d: Option<i64>, r: Option<(i16, i16)>| -> Option<i16> {
            let (lo, hi) = r?;
            let v = i64::from(now.unwrap_or(0)) + d.unwrap_or(0);
            i16::try_from(v.clamp(i64::from(lo), i64::from(hi))).ok()
        };
        let p = self.position;
        Ok(Mptz {
            pan: clip(p.pan, dp, c.pan),
            tilt: clip(p.tilt, dt, c.tilt),
            zoom: c.zoom_max.map(|m| {
                let v = i64::from(p.zoom.unwrap_or(1)) + dz.unwrap_or(0);
                u8::try_from(v.clamp(1, i64::from(m))).unwrap_or(1)
            }),
        })
    }

    fn preset_id(&self, f: &Value) -> Result<Option<u8>, Status> {
        let max = self.config.max_presets.ok_or(Status::UNSUPPORTED_COMMAND)?;
        match crate::fields::get(f, 0) {
            None => Ok(None),
            Some(v) => super::uint(v)
                .and_then(|n| u8::try_from(n).ok())
                .filter(|n| (1..=max).contains(n))
                .map(Some)
                .ok_or(Status::CONSTRAINT_ERROR),
        }
    }

    fn save_preset(&mut self, f: &Value, out: &mut Out) -> Invoked {
        let id = match self.preset_id(f) {
            Ok(id) => id,
            Err(s) => return status(s),
        };
        let Some(name) = crate::fields::string(f, 1) else {
            return status(Status::INVALID_COMMAND);
        };
        let max = self.config.max_presets.unwrap_or(0);
        let full = self.presets.len() >= usize::from(max);
        let settings = self.position;
        match id.and_then(|id| self.presets.iter_mut().find(|p| p.id == id)) {
            Some(p) => {
                p.name = name.into();
                p.settings = settings;
            }
            None => {
                if full {
                    return status(Status::RESOURCE_EXHAUSTED);
                }
                let id = id.unwrap_or_else(|| self.new_preset_id(max));
                self.presets.push(Preset {
                    id,
                    name: name.into(),
                    settings,
                });
            }
        }
        Self::changed(attr::MPTZ_PRESETS, out);
        status(Status::SUCCESS)
    }

    /// A preset ID not in use: counting up from the last given, back to
    /// 1 past MaxPresets (App 11.3.7.4.2). There is one, the list being
    /// shorter than MaxPresets.
    fn new_preset_id(&mut self, max: u8) -> u8 {
        for _ in 0..=max {
            let id = self.next_preset.clamp(1, max);
            self.next_preset = if id >= max { 1 } else { id + 1 };
            if self.presets.iter().all(|p| p.id != id) {
                return id;
            }
        }
        1
    }

    /// The stream's size, for its aspect ratio.
    fn stream_size(&self, id: u16) -> Option<Resolution> {
        self.streams
            .iter()
            .find(|s| s.id == id)
            .map(|s| s.max_resolution)
    }

    /// Whether `w` by `h` has the aspect of `r`, to within a pixel.
    fn same_aspect(w: u16, h: u16, r: Resolution) -> bool {
        let a = i64::from(w) * i64::from(r.height);
        let b = i64::from(h) * i64::from(r.width);
        (a - b).abs() < i64::from(r.width.max(r.height))
    }

    fn set_viewport(&mut self, f: &Value, out: &mut Out) -> Invoked {
        let (Some(id), Some(vp)) = (
            crate::fields::uint(f, 0).and_then(|n| u16::try_from(n).ok()),
            crate::fields::get(f, 1).and_then(Viewport::from_value),
        ) else {
            return status(Status::INVALID_COMMAND);
        };
        let Some(i) = self.dptz.iter().position(|d| d.0 == id) else {
            return status(Status::NOT_FOUND);
        };
        let ok = match (self.sensor, self.stream_size(id)) {
            (Some(s), Some(r)) => {
                vp.fits(s.size(), self.min_viewport.unwrap_or(Resolution::new(1, 1)))
                    && Self::same_aspect(vp.width(), vp.height(), r)
            }
            _ => false,
        };
        if !ok {
            return status(Status::DYNAMIC_CONSTRAINT_ERROR);
        }
        self.apply_viewport(i, vp, out);
        status(Status::SUCCESS)
    }

    fn apply_viewport(&mut self, i: usize, vp: Viewport, out: &mut Out) {
        let stream = self.dptz[i].0;
        if self.dptz[i].1 != vp {
            self.dptz[i].1 = vp;
            Self::changed(attr::DPTZ_STREAMS, out);
        }
        out.effects.push(Effect::CameraAvSettings(Action::Viewport {
            stream,
            viewport: vp,
        }));
    }

    /// DPTZRelativeMove (App 11.3.7.7.5): move and scale the stream's
    /// viewport, then bring it back to the stream's aspect, the least
    /// size and the sensor.
    fn dptz_relative(&mut self, f: &Value, out: &mut Out) -> Invoked {
        let Some(id) = crate::fields::uint(f, 0).and_then(|n| u16::try_from(n).ok()) else {
            return status(Status::INVALID_COMMAND);
        };
        let int = |t| match crate::fields::get(f, t) {
            Some(Value::Signed(n)) => *n,
            Some(Value::Unsigned(n)) => i64::try_from(*n).unwrap_or(0),
            _ => 0,
        };
        // One of the three deltas at least (O.d+).
        if (1..=3).all(|t| crate::fields::get(f, t).is_none()) {
            return status(Status::INVALID_COMMAND);
        }
        let (dx, dy, dz) = (int(1), int(2), int(3));
        let Some(i) = self.dptz.iter().position(|d| d.0 == id) else {
            return status(Status::NOT_FOUND);
        };
        let (Some(sensor), Some(res)) = (self.sensor, self.stream_size(id)) else {
            return status(Status::DYNAMIC_CONSTRAINT_ERROR);
        };
        let min = self.min_viewport.unwrap_or(Resolution::new(1, 1));
        let v = self.dptz[i].1;
        let (mut x1, mut y1) = (i64::from(v.x1) + dx, i64::from(v.y1) + dy);
        let (mut w, mut h) = (i64::from(v.width()), i64::from(v.height()));
        if dz != 0 {
            // Positive zooms in: a smaller rectangle about the same centre.
            let (cx, cy) = (x1 * 2 + w, y1 * 2 + h);
            w = w * (100 - dz) / 100;
            h = h * (100 - dz) / 100;
            x1 = (cx - w) / 2;
            y1 = (cy - h) / 2;
        }
        let (sw, sh) = (i64::from(res.width), i64::from(res.height));
        if w * sh > h * sw {
            w = h * sw / sh;
        } else if w * sh < h * sw {
            h = w * sh / sw;
        }
        w = w.max(i64::from(min.width));
        h = h.max(i64::from(min.height));
        let (pw, ph) = (i64::from(sensor.width), i64::from(sensor.height));
        w = w.min(pw);
        h = h.min(ph);
        x1 = x1.clamp(0, pw - w);
        y1 = y1.clamp(0, ph - h);
        let n = |x: i64| u16::try_from(x).unwrap_or(0);
        let vp = Viewport::new(n(x1), n(y1), n(x1 + w), n(y1 + h));
        self.apply_viewport(i, vp, out);
        status(Status::SUCCESS)
    }

    /// DPTZStreams after the allocated streams or the global viewport
    /// changed.
    fn sync_streams(&mut self, out: &mut Out) {
        if !self.config.digital_ptz {
            return;
        }
        let Some(global) = self
            .viewport
            .or_else(|| self.sensor.map(|s| Viewport::new(0, 0, s.width, s.height)))
        else {
            return;
        };
        let wanted: Vec<u16> = self
            .streams
            .iter()
            .filter(|s| s.usage != avsm::usage::INTERNAL)
            .map(|s| s.id)
            .collect();
        let before = self.dptz.len();
        self.dptz.retain(|d| wanted.contains(&d.0));
        let mut changed = self.dptz.len() != before;
        for id in wanted {
            if self.dptz.iter().all(|d| d.0 != id) {
                self.dptz.push((id, global));
                changed = true;
            }
        }
        if changed {
            Self::changed(attr::DPTZ_STREAMS, out);
        }
    }
}

impl Part for CameraAvSettings {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut i = InstanceConfig {
            feature_map: self.config.feature_map(),
            ..Default::default()
        };
        if self.config.digital_ptz && self.config.dptz_relative_move {
            i.commands.insert(cmd::DPTZ_RELATIVE_MOVE);
        }
        i
    }

    /// One feature or more; presets with a mechanical axis; the ranges of
    /// App 11.3.6.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let range = |r: Option<(i16, i16)>| {
            r.is_none_or(|(lo, hi)| (-180..=0).contains(&lo) && (1..=180).contains(&hi))
        };
        let ok = (c.digital_ptz || c.mechanical())
            && (c.max_presets.is_none() || c.mechanical())
            && (!c.dptz_relative_move || c.digital_ptz)
            && range(c.pan)
            && range(c.tilt)
            && c.zoom_max.is_none_or(|z| (2..=100).contains(&z));
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        let c = &self.config;
        let mech = c.mechanical();
        let none = Err(Status::UNSUPPORTED_ATTRIBUTE);
        let i = |v: i16| Ok(Value::Signed(v.into()));
        match attribute {
            attr::MPTZ_POSITION if mech => Ok(self.position.to_value()),
            attr::MAX_PRESETS => c
                .max_presets
                .map_or(none, |m| Ok(Value::Unsigned(m.into()))),
            attr::MPTZ_PRESETS if c.max_presets.is_some() => Ok(Value::Array(
                self.presets
                    .iter()
                    .map(|p| {
                        Element::anonymous(Value::Structure(vec![
                            ctx(0, Value::Unsigned(p.id.into())),
                            ctx(1, Value::Utf8(p.name.clone())),
                            ctx(2, p.settings.to_value()),
                        ]))
                    })
                    .collect(),
            )),
            attr::DPTZ_STREAMS if c.digital_ptz => Ok(Value::Array(
                self.dptz
                    .iter()
                    .map(|(id, vp)| {
                        Element::anonymous(Value::Structure(vec![
                            ctx(0, Value::Unsigned((*id).into())),
                            ctx(1, vp.to_value()),
                        ]))
                    })
                    .collect(),
            )),
            attr::ZOOM_MAX => c.zoom_max.map_or(none, |z| Ok(Value::Unsigned(z.into()))),
            attr::TILT_MIN => c.tilt.map_or(none, |r| i(r.0)),
            attr::TILT_MAX => c.tilt.map_or(none, |r| i(r.1)),
            attr::PAN_MIN => c.pan.map_or(none, |r| i(r.0)),
            attr::PAN_MAX => c.pan.map_or(none, |r| i(r.1)),
            attr::MOVEMENT_STATE if mech => Ok(Value::Unsigned(if self.moving {
                movement::MOVING.into()
            } else {
                movement::IDLE.into()
            })),
            _ => none,
        }
    }

    fn invoke(&mut self, command: u32, fields: &Value, _call: &Call, out: &mut Out) -> Invoked {
        match command {
            cmd::MPTZ_SET_POSITION => self.set_position(fields, out),
            cmd::MPTZ_RELATIVE_MOVE => match self.relative_move(fields) {
                Ok(to) => self.start_move(to, out),
                Err(s) => status(s),
            },
            cmd::MPTZ_MOVE_TO_PRESET => {
                let id = match self.preset_id(fields) {
                    Ok(Some(id)) => id,
                    Ok(None) => return status(Status::INVALID_COMMAND),
                    Err(s) => return status(s),
                };
                let Some(p) = self.presets.iter().find(|p| p.id == id) else {
                    return status(Status::NOT_FOUND);
                };
                let to = self.own_axes(p.settings);
                self.start_move(to, out)
            }
            cmd::MPTZ_SAVE_PRESET => self.save_preset(fields, out),
            cmd::MPTZ_REMOVE_PRESET => {
                let id = match self.preset_id(fields) {
                    Ok(Some(id)) => id,
                    Ok(None) => return status(Status::INVALID_COMMAND),
                    Err(s) => return status(s),
                };
                if self.presets.iter().all(|p| p.id != id) {
                    return status(Status::NOT_FOUND);
                }
                self.presets.retain(|p| p.id != id);
                Self::changed(attr::MPTZ_PRESETS, out);
                status(Status::SUCCESS)
            }
            cmd::DPTZ_SET_VIEWPORT if self.config.digital_ptz => self.set_viewport(fields, out),
            cmd::DPTZ_RELATIVE_MOVE if self.config.dptz_relative_move => {
                self.dptz_relative(fields, out)
            }
            _ => status(Status::UNSUPPORTED_COMMAND),
        }
    }

    /// The presets and the streams' viewports are the node's to keep.
    fn keeps(&self, command: u32) -> bool {
        matches!(
            command,
            cmd::MPTZ_SAVE_PRESET
                | cmd::MPTZ_REMOVE_PRESET
                | cmd::DPTZ_SET_VIEWPORT
                | cmd::DPTZ_RELATIVE_MOVE
        )
    }

    /// The target of a move handed to the camera, to take as the
    /// position once it reports the move done.
    fn keep_pending(&mut self, ran: &dyn Part) {
        if let Some(r) = ran.as_any().downcast_ref::<Self>() {
            self.target = r.target;
        }
    }

    fn command_failed(&mut self, _command: u32, _now: u64, _out: &mut Out) {
        self.target = None;
    }

    /// MPTZPosition and MovementState, from the camera.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        if !self.config.mechanical() {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        match attribute {
            attr::MPTZ_POSITION => {
                let p = Mptz::from_value(value).ok_or(Status::CONSTRAINT_ERROR)?;
                let p = self.position.with(self.own_axes(p));
                if !self.config.reachable(&p) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                if p != self.position {
                    self.position = p;
                    Self::changed(attribute, out);
                }
                Ok(())
            }
            attr::MOVEMENT_STATE => {
                let m = match super::uint(value) {
                    Some(0) => false,
                    Some(1) => true,
                    _ => return Err(Status::CONSTRAINT_ERROR),
                };
                if m != self.moving {
                    self.moving = m;
                    out.changed.push((ID, attribute));
                }
                // Arrived: the position is the target, on the axes the
                // move named.
                if !m && let Some(t) = self.target.take() {
                    let p = self.position.with(t);
                    if p != self.position {
                        self.position = p;
                        Self::changed(attr::MPTZ_POSITION, out);
                    }
                }
                Ok(())
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn follow_reports(&mut self) {
        self.follows = true;
    }

    fn watches_all(&self) -> Vec<(u32, u32)> {
        if !self.config.digital_ptz {
            return Vec::new();
        }
        [
            avsm::attr::VIEWPORT,
            avsm::attr::VIDEO_SENSOR_PARAMS,
            avsm::attr::MIN_VIEWPORT_RESOLUTION,
            avsm::attr::ALLOCATED_VIDEO_STREAMS,
        ]
        .into_iter()
        .map(|a| (avsm::ID, a))
        .collect()
    }

    fn watched_at(&mut self, _cluster: u32, attribute: u32, value: &Value, out: &mut Out) {
        match attribute {
            avsm::attr::VIEWPORT => {
                let Some(v) = Viewport::from_value(value) else {
                    return;
                };
                // A new global viewport applies to every stream.
                if self.viewport.is_some_and(|old| old != v) {
                    let mut changed = false;
                    for d in &mut self.dptz {
                        changed |= d.1 != v;
                        d.1 = v;
                    }
                    if changed {
                        Self::changed(attr::DPTZ_STREAMS, out);
                    }
                }
                self.viewport = Some(v);
            }
            avsm::attr::VIDEO_SENSOR_PARAMS => {
                self.sensor = SensorParams::from_value(value);
            }
            avsm::attr::MIN_VIEWPORT_RESOLUTION => {
                self.min_viewport = Resolution::from_value(value);
            }
            avsm::attr::ALLOCATED_VIDEO_STREAMS => {
                if let Value::Array(l) = value {
                    self.streams = l
                        .iter()
                        .filter_map(|e| VideoStream::from_value(&e.value))
                        .collect();
                    self.sync_streams(out);
                }
            }
            _ => {}
        }
    }

    fn save(&self) -> Option<Value> {
        Some(Value::Structure(vec![
            ctx(0, self.position.to_value()),
            ctx(
                1,
                Value::Array(
                    self.presets
                        .iter()
                        .map(|p| {
                            Element::anonymous(Value::Structure(vec![
                                ctx(0, Value::Unsigned(p.id.into())),
                                ctx(1, Value::Utf8(p.name.clone())),
                                ctx(2, p.settings.to_value()),
                            ]))
                        })
                        .collect(),
                ),
            ),
            ctx(
                2,
                Value::Array(
                    self.dptz
                        .iter()
                        .map(|(id, vp)| {
                            Element::anonymous(Value::Structure(vec![
                                ctx(0, Value::Unsigned((*id).into())),
                                ctx(1, vp.to_value()),
                            ]))
                        })
                        .collect(),
                ),
            ),
            ctx(3, Value::Unsigned(self.next_preset.into())),
        ]))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        if let Some(p) = crate::fields::get(saved, 0).and_then(Mptz::from_value) {
            let p = self.position.with(self.own_axes(p));
            if self.config.reachable(&p) {
                self.position = p;
            }
        }
        let list = |t| match crate::fields::get(saved, t) {
            Some(Value::Array(l)) => l.as_slice(),
            _ => &[],
        };
        let max = self.config.max_presets.unwrap_or(0);
        self.presets = list(1)
            .iter()
            .filter_map(|e| {
                let v = &e.value;
                Some(Preset {
                    id: crate::fields::uint(v, 0).and_then(|n| u8::try_from(n).ok())?,
                    name: crate::fields::string(v, 1)?.into(),
                    settings: crate::fields::get(v, 2).and_then(Mptz::from_value)?,
                })
            })
            .filter(|p| (1..=max).contains(&p.id))
            .take(usize::from(max))
            .collect();
        if self.config.digital_ptz {
            self.dptz = list(2)
                .iter()
                .filter_map(|e| {
                    Some((
                        crate::fields::uint(&e.value, 0).and_then(|n| u16::try_from(n).ok())?,
                        crate::fields::get(&e.value, 1).and_then(Viewport::from_value)?,
                    ))
                })
                .collect();
        }
        if let Some(n) = crate::fields::uint(saved, 3).and_then(|n| u8::try_from(n).ok()) {
            self.next_preset = n.max(1);
        }
        Ok(())
    }
}

impl super::Device {
    /// With a Camera AV Settings User Level Management cluster (App
    /// 11.3). DigitalPTZ needs a Camera AV Stream Management cluster
    /// beside it.
    pub fn with_camera_av_settings(self, config: Config) -> Self {
        self.with_part(CameraAvSettings::new(config))
    }
}
