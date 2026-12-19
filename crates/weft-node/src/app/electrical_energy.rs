//! The Electrical Energy Measurement cluster (App 2.12): the energy the
//! thing has imported or exported, over its lifetime or over periods.
//!
//! The application reports each reading as an EnergyMeasurementStruct
//! ([`Energy::value`]) as it reads the thing, or null when it cannot. The
//! node marks a reading ready for report at most once a second, and
//! generates CumulativeEnergyMeasured or PeriodicEnergyMeasured with it.

use std::collections::BTreeMap;

use weft_im::Status;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, EventDef, FeatureDef, InstanceConfig, quality,
};
use weft_im::model::types::{Constraint, DataType, Field, Kind, StructDef, t};
use weft_tlv::Value;

use super::accuracy::{Accuracy, LIMIT, measurement_type};
use super::quiet::{Quiet, int, members};
use super::{Out, Part, ctx};
use crate::clusters::basic_information::event_def;
use crate::clusters::f;

/// Cluster ID.
pub const ID: u32 = 0x0091;
/// ClusterRevision (App 2.12.1).
pub const REVISION: u16 = 2;

/// Feature bits (App 2.12.4).
pub mod feature {
    /// ImportedEnergy.
    pub const IMPE: u32 = 1 << 0;
    /// ExportedEnergy.
    pub const EXPE: u32 = 1 << 1;
    /// CumulativeEnergy.
    pub const CUME: u32 = 1 << 2;
    /// PeriodicEnergy.
    pub const PERE: u32 = 1 << 3;
    /// ApparentEnergy: provisional, with the `provisional` feature only.
    pub const APPE: u32 = 1 << 4;
    /// ReactiveEnergy: provisional, with the `provisional` feature only.
    pub const REAE: u32 = 1 << 5;
}

/// Attribute IDs (App 2.12.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const ACCURACY: u32 = 0x0000;
    pub const CUMULATIVE_ENERGY_IMPORTED: u32 = 0x0001;
    pub const CUMULATIVE_ENERGY_EXPORTED: u32 = 0x0002;
    pub const PERIODIC_ENERGY_IMPORTED: u32 = 0x0003;
    pub const PERIODIC_ENERGY_EXPORTED: u32 = 0x0004;
    pub const CUMULATIVE_ENERGY_RESET: u32 = 0x0005;
}

/// Event IDs (App 2.12.7).
pub mod event {
    #![allow(missing_docs)]
    pub const CUMULATIVE_ENERGY_MEASURED: u32 = 0x00;
    pub const PERIODIC_ENERGY_MEASURED: u32 = 0x01;
}

static FEATURES: [FeatureDef; 6] = [
    FeatureDef {
        bit: 0,
        code: "IMPE",
        name: "ImportedEnergy",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 1,
        code: "EXPE",
        name: "ExportedEnergy",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 2,
        code: "CUME",
        name: "CumulativeEnergy",
        conformance: "O.b+",
    },
    FeatureDef {
        bit: 3,
        code: "PERE",
        name: "PeriodicEnergy",
        conformance: "O.b+",
    },
    FeatureDef {
        bit: 4,
        code: "APPE",
        name: "ApparentEnergy",
        conformance: crate::device_types::provisional("P, O", "O"),
    },
    FeatureDef {
        bit: 5,
        code: "REAE",
        name: "ReactiveEnergy",
        conformance: crate::device_types::provisional("P, O", "O"),
    },
];

static ENERGY_VALUE: DataType = t::INT64.constrained(Constraint::Range(0, 1 << 62));
static END_TIMESTAMP: DataType = t::EPOCH_S.constrained(Constraint::Desc);
static END_SYSTIME: DataType = t::SYSTIME_MS.constrained(Constraint::Desc);
static ENERGY_FIELDS: [Field; 7] = [
    f(0, "Energy", &ENERGY_VALUE, "M"),
    f(1, "StartTimestamp", &t::EPOCH_S, "desc"),
    f(2, "EndTimestamp", &END_TIMESTAMP, "desc"),
    f(3, "StartSystime", &t::SYSTIME_MS, "desc"),
    f(4, "EndSystime", &END_SYSTIME, "desc"),
    f(
        5,
        "ApparentEnergy",
        &ENERGY_VALUE,
        crate::device_types::provisional("P, APPE", "APPE"),
    ),
    f(
        6,
        "ReactiveEnergy",
        &ENERGY_VALUE,
        crate::device_types::provisional("P, REAE", "REAE"),
    ),
];
static ENERGY_STRUCT: StructDef = StructDef {
    name: "EnergyMeasurementStruct",
    fields: &ENERGY_FIELDS,
    fabric_scoped: false,
};
static ENERGY: DataType = DataType {
    kind: Kind::Struct(&ENERGY_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static ENERGY_N: DataType = ENERGY.nullable();
static EPOCH_N: DataType = t::EPOCH_S.nullable();
static SYSTIME_N: DataType = t::SYSTIME_MS.nullable();
static RESET_FIELDS: [Field; 4] = [
    f(0, "ImportedResetTimestamp", &EPOCH_N, "[IMPE]"),
    f(1, "ExportedResetTimestamp", &EPOCH_N, "[EXPE]"),
    f(2, "ImportedResetSystime", &SYSTIME_N, "[IMPE]"),
    f(3, "ExportedResetSystime", &SYSTIME_N, "[EXPE]"),
];
static RESET_STRUCT: StructDef = StructDef {
    name: "CumulativeEnergyResetStruct",
    fields: &RESET_FIELDS,
    fabric_scoped: false,
};
static RESET_N: DataType = DataType {
    kind: Kind::Struct(&RESET_STRUCT),
    nullable: true,
    constraint: Constraint::All,
};

const Q: u16 = quality::QUIETER_REPORTING;

static ATTRIBUTES: [AttributeDef; 6] = [
    AttributeDef::ro(attr::ACCURACY, "Accuracy", &super::accuracy::ACCURACY, "M").q(quality::FIXED),
    AttributeDef::ro(
        attr::CUMULATIVE_ENERGY_IMPORTED,
        "CumulativeEnergyImported",
        &ENERGY_N,
        "IMPE & CUME",
    )
    .q(Q),
    AttributeDef::ro(
        attr::CUMULATIVE_ENERGY_EXPORTED,
        "CumulativeEnergyExported",
        &ENERGY_N,
        "EXPE & CUME",
    )
    .q(Q),
    AttributeDef::ro(
        attr::PERIODIC_ENERGY_IMPORTED,
        "PeriodicEnergyImported",
        &ENERGY_N,
        "IMPE & PERE",
    )
    .q(Q),
    AttributeDef::ro(
        attr::PERIODIC_ENERGY_EXPORTED,
        "PeriodicEnergyExported",
        &ENERGY_N,
        "EXPE & PERE",
    )
    .q(Q),
    AttributeDef::ro(
        attr::CUMULATIVE_ENERGY_RESET,
        "CumulativeEnergyReset",
        &RESET_N,
        "[CUME]",
    ),
];

static CUMULATIVE_FIELDS: [Field; 2] = [
    f(0, "EnergyImported", &ENERGY, "CUME & IMPE"),
    f(1, "EnergyExported", &ENERGY, "CUME & EXPE"),
];
static PERIODIC_FIELDS: [Field; 2] = [
    f(0, "EnergyImported", &ENERGY, "PERE & IMPE"),
    f(1, "EnergyExported", &ENERGY, "PERE & EXPE"),
];
static EVENTS: [EventDef; 2] = [
    event_def(
        event::CUMULATIVE_ENERGY_MEASURED,
        "CumulativeEnergyMeasured",
        Priority::Info,
        &CUMULATIVE_FIELDS,
        "CUME",
    ),
    event_def(
        event::PERIODIC_ENERGY_MEASURED,
        "PeriodicEnergyMeasured",
        Priority::Info,
        &PERIODIC_FIELDS,
        "PERE",
    ),
];

/// The cluster definition (App 2.12).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Electrical Energy Measurement",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &[],
    events: &EVENTS,
};

/// An Electrical Energy Measurement cluster's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// ImportedEnergy: the energy the thing takes in.
    pub imported: bool,
    /// ExportedEnergy: the energy the thing gives out.
    pub exported: bool,
    /// CumulativeEnergy: over the thing's lifetime.
    pub cumulative: bool,
    /// PeriodicEnergy: over periods the thing chooses.
    pub periodic: bool,
    /// CumulativeEnergyReset, with CumulativeEnergy only.
    pub reset: bool,
    /// Accuracy; its MeasurementType is ElectricalEnergy.
    pub accuracy: Accuracy,
}

impl Config {
    /// Cumulative imported energy, from 0 to `max` mWh within
    /// `percent_max` (0.01%), measured: a smart plug's meter.
    pub fn imported(max: i64, percent_max: u16) -> Self {
        Self {
            imported: true,
            exported: false,
            cumulative: true,
            periodic: false,
            reset: false,
            accuracy: Accuracy {
                measurement_type: measurement_type::ELECTRICAL_ENERGY,
                measured: true,
                min: 0,
                max,
                ranges: vec![super::accuracy::AccuracyRange::percent(0, max, percent_max)],
            },
        }
    }

    fn features(&self) -> u32 {
        [
            (self.imported, feature::IMPE),
            (self.exported, feature::EXPE),
            (self.cumulative, feature::CUME),
            (self.periodic, feature::PERE),
        ]
        .into_iter()
        .filter(|(on, _)| *on)
        .fold(0, |m, (_, b)| m | b)
    }
}

/// An EnergyMeasurementStruct (App 2.12.5.2), for the application to
/// report: the energy, in mWh, and when it was measured, in UTC (epoch-s)
/// once the thing or the application knows it, else in ms since boot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Energy {
    /// Energy, 0 to 2^62 mWh.
    pub energy: i64,
    /// StartTimestamp: periodic only.
    pub start_timestamp: Option<u32>,
    /// EndTimestamp.
    pub end_timestamp: Option<u32>,
    /// StartSystime: periodic only.
    pub start_systime: Option<u64>,
    /// EndSystime.
    pub end_systime: Option<u64>,
    /// ApparentEnergy, in mVAh: with that feature only.
    #[cfg(feature = "provisional")]
    pub apparent_energy: Option<i64>,
    /// ReactiveEnergy, in mVARh: with that feature only.
    #[cfg(feature = "provisional")]
    pub reactive_energy: Option<i64>,
}

impl Energy {
    /// The struct's value.
    pub fn value(&self) -> Value {
        let mut v = vec![ctx(0, Value::Signed(self.energy))];
        let u = |n: u8, x: Option<u64>| x.map(|x| ctx(n, Value::Unsigned(x)));
        v.extend(
            [
                u(1, self.start_timestamp.map(u64::from)),
                u(2, self.end_timestamp.map(u64::from)),
                u(3, self.start_systime),
                u(4, self.end_systime),
            ]
            .into_iter()
            .flatten(),
        );
        #[cfg(feature = "provisional")]
        v.extend(
            [(5, self.apparent_energy), (6, self.reactive_energy)]
                .into_iter()
                .filter_map(|(n, x)| x.map(|x| ctx(n, Value::Signed(x)))),
        );
        Value::Structure(v)
    }

    fn parse(v: &Value) -> Option<Self> {
        let m = members(v)?;
        let last = if cfg!(feature = "provisional") { 6 } else { 4 };
        if m.keys().any(|k| *k > last) {
            return None;
        }
        let u = |n: u8| -> Option<Option<u64>> {
            m.get(&n).map_or(Some(None), |v| super::uint(v).map(Some))
        };
        let ts = |n: u8| -> Option<Option<u32>> {
            u(n)?.map_or(Some(None), |x| u32::try_from(x).ok().map(Some))
        };
        Some(Self {
            energy: int(m.get(&0)?)?,
            start_timestamp: ts(1)?,
            end_timestamp: ts(2)?,
            start_systime: u(3)?,
            end_systime: u(4)?,
            #[cfg(feature = "provisional")]
            apparent_energy: m.get(&5).map_or(Some(None), |v| int(v).map(Some))?,
            #[cfg(feature = "provisional")]
            reactive_energy: m.get(&6).map_or(Some(None), |v| int(v).map(Some))?,
        })
    }

    /// The constraints and the rules for which fields to indicate (App
    /// 2.12.5.2): cumulative energy has no start; the end is in UTC, or
    /// in systime when UTC is unknown; a periodic start likewise, and not
    /// in UTC if the end is not; the end after the start.
    fn valid(&self, cumulative: bool, _kinds: Kinds) -> bool {
        // Each further energy is there exactly when its feature is, and
        // in the same range as the active energy.
        #[cfg(feature = "provisional")]
        {
            let fits = |on: bool, x: Option<i64>| match x {
                Some(x) => on && (0..=LIMIT).contains(&x),
                None => !on,
            };
            if !fits(_kinds.apparent, self.apparent_energy)
                || !fits(_kinds.reactive, self.reactive_energy)
            {
                return false;
            }
        }
        let after = |s: Option<u64>, e: Option<u64>| match (s, e) {
            (Some(s), Some(e)) => e > s,
            _ => true,
        };
        (0..=LIMIT).contains(&self.energy)
            && (self.end_timestamp.is_some() || self.end_systime.is_some())
            && if cumulative {
                self.start_timestamp.is_none() && self.start_systime.is_none()
            } else {
                (self.start_timestamp.is_some() || self.start_systime.is_some())
                    && (self.end_timestamp.is_some() || self.start_timestamp.is_none())
            }
            && after(
                self.start_timestamp.map(u64::from),
                self.end_timestamp.map(u64::from),
            )
            && after(self.start_systime, self.end_systime)
    }
}

/// The provisional further kinds of energy measured (App 2.12.4): with
/// the `provisional` feature only; without it neither can be on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Kinds {
    /// ApparentEnergy.
    pub apparent: bool,
    /// ReactiveEnergy.
    pub reactive: bool,
}

impl Kinds {
    fn features(self) -> u32 {
        let mut m = 0;
        if self.apparent {
            m |= feature::APPE;
        }
        if self.reactive {
            m |= feature::REAE;
        }
        m
    }
}

#[derive(Clone)]
pub(crate) struct ElectricalEnergy {
    config: Config,
    kinds: Kinds,
    values: BTreeMap<u32, Value>,
    reset: Value,
    quiet: Quiet,
}

impl ElectricalEnergy {
    fn supports(&self, attribute: u32) -> bool {
        let c = &self.config;
        match attribute {
            attr::ACCURACY => true,
            attr::CUMULATIVE_ENERGY_IMPORTED => c.imported && c.cumulative,
            attr::CUMULATIVE_ENERGY_EXPORTED => c.exported && c.cumulative,
            attr::PERIODIC_ENERGY_IMPORTED => c.imported && c.periodic,
            attr::PERIODIC_ENERGY_EXPORTED => c.exported && c.periodic,
            attr::CUMULATIVE_ENERGY_RESET => c.cumulative && c.reset,
            _ => false,
        }
    }

    /// Marks `attribute` ready for report, with its event: the snapshot
    /// of the cumulative energy, or the end of a period, holding both
    /// directions' current values (App 2.12.7).
    fn mark(&self, attribute: u32, out: &mut Out) {
        out.changed.push((ID, attribute));
        let (event, imported, exported) = match attribute {
            attr::CUMULATIVE_ENERGY_IMPORTED | attr::CUMULATIVE_ENERGY_EXPORTED => (
                event::CUMULATIVE_ENERGY_MEASURED,
                attr::CUMULATIVE_ENERGY_IMPORTED,
                attr::CUMULATIVE_ENERGY_EXPORTED,
            ),
            _ => (
                event::PERIODIC_ENERGY_MEASURED,
                attr::PERIODIC_ENERGY_IMPORTED,
                attr::PERIODIC_ENERGY_EXPORTED,
            ),
        };
        let fields: Vec<_> = [(0, imported), (1, exported)]
            .into_iter()
            .filter_map(|(tag, a)| self.values.get(&a).map(|v| ctx(tag, v.clone())))
            .collect();
        // A field is the attribute's value; one that is null has none.
        if !fields.is_empty() {
            out.events
                .push((ID, event, Priority::Info, Value::Structure(fields)));
        }
    }
}

impl Part for ElectricalEnergy {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut c = InstanceConfig {
            feature_map: self.config.features() | self.kinds.features(),
            ..Default::default()
        };
        if self.supports(attr::CUMULATIVE_ENERGY_RESET) {
            c.attributes.insert(attr::CUMULATIVE_ENERGY_RESET);
        }
        c
    }

    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let ok = (c.imported || c.exported)
            && (c.cumulative || c.periodic)
            && (!c.reset || c.cumulative)
            && (cfg!(feature = "provisional") || self.kinds == Kinds::default())
            && c.accuracy.measurement_type == measurement_type::ELECTRICAL_ENERGY
            && c.accuracy.valid();
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        if !self.supports(attribute) {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        Ok(match attribute {
            attr::ACCURACY => self.config.accuracy.value(),
            attr::CUMULATIVE_ENERGY_RESET => self.reset.clone(),
            a => self.values.get(&a).cloned().unwrap_or(Value::Null),
        })
    }

    /// A reading, or null when the thing cannot tell (App 2.12.6.2 to
    /// 2.12.6.5); or when cumulative energy was last zero (2.12.6.6).
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        if !self.supports(attribute) || attribute == attr::ACCURACY {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        if attribute == attr::CUMULATIVE_ENERGY_RESET {
            if !self.valid_reset(value) {
                return Err(Status::CONSTRAINT_ERROR);
            }
            if *value != self.reset {
                self.reset = value.clone();
                out.changed.push((ID, attribute));
            }
            return Ok(());
        }
        let cumulative = matches!(
            attribute,
            attr::CUMULATIVE_ENERGY_IMPORTED | attr::CUMULATIVE_ENERGY_EXPORTED
        );
        let new = match value {
            Value::Null => None,
            v => {
                let e = Energy::parse(v).ok_or(Status::INVALID_DATA_TYPE)?;
                if !e.valid(cumulative, self.kinds) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                Some(e.value())
            }
        };
        if new.as_ref() == self.values.get(&attribute) {
            return Ok(());
        }
        match new {
            Some(v) => self.values.insert(attribute, v),
            None => self.values.remove(&attribute),
        };
        if self.quiet.change(attribute, now) {
            self.mark(attribute, out);
        }
        Ok(())
    }

    fn next_due(&self) -> Option<u64> {
        self.quiet.next_due()
    }

    fn tick(&mut self, now: u64, out: &mut Out) {
        for a in self.quiet.due(now) {
            self.mark(a, out);
        }
    }
}

impl ElectricalEnergy {
    /// A CumulativeEnergyResetStruct, or null (App 2.12.5.3): each field
    /// with its direction's feature, null or a time.
    fn valid_reset(&self, v: &Value) -> bool {
        if *v == Value::Null {
            return true;
        }
        let Some(m) = members(v) else {
            return false;
        };
        m.iter().all(|(tag, v)| {
            let direction = match tag {
                0 | 2 => self.config.imported,
                1 | 3 => self.config.exported,
                _ => false,
            };
            let fits = match super::nullable(v) {
                Some(Some(n)) => *tag >= 2 || u32::try_from(n).is_ok(),
                Some(None) => true,
                None => false,
            };
            direction && fits
        })
    }
}

impl super::Device {
    /// With an Electrical Energy Measurement cluster (App 2.12).
    pub fn with_electrical_energy(self, config: Config) -> Self {
        self.with_electrical_energy_kinds(config, Kinds::default())
    }

    /// With an Electrical Energy Measurement cluster that also measures
    /// the further kinds of energy in `kinds`: provisional, and refused
    /// when built without the `provisional` feature.
    pub fn with_electrical_energy_kinds(self, config: Config, kinds: Kinds) -> Self {
        self.with_part(ElectricalEnergy {
            config,
            kinds,
            values: BTreeMap::new(),
            reset: Value::Null,
            quiet: Quiet::default(),
        })
    }
}
