//! The events of the Thermostat cluster's Events feature (TEVT, App
//! 4.3.13), provisional.
//!
//! The node watches the attributes the events tell of as they stand each
//! time it takes the endpoint's changes, and generates an event for each
//! that changed since it last looked, with the value it had then as the
//! previous one. On a device that follows its thing's reports a command
//! changes none of them, so the events follow the thing's reports.
//!
//! LocalTemperatureChange is generated for a change to or from null, or
//! of [`LOCAL_TEMPERATURE_STEP`] at least from the value last told, and no
//! more often than once a minute; a change held back by that is told when
//! the minute is over, if it still stands.
//!
//! Built only with the `provisional` cargo feature.

use std::collections::BTreeMap;

use weft_im::ib::Priority;
use weft_tlv::Value;

use super::thermostat::{ID, attr, feature, mode};
use super::{Out, ctx};

/// The smallest change of LocalTemperature, in 0.01 °C, that the node
/// takes as significant for LocalTemperatureChange (App 4.3.13.2): half a
/// degree.
pub const LOCAL_TEMPERATURE_STEP: i64 = 50;

/// The shortest time between two LocalTemperatureChange events, in ms
/// (App 4.3.13.2).
const LOCAL_TEMPERATURE_SPACING: u64 = 60_000;

/// Event IDs (App 4.3.13).
pub mod event {
    #![allow(missing_docs)]
    pub const SYSTEM_MODE_CHANGE: u32 = 0x00;
    pub const LOCAL_TEMPERATURE_CHANGE: u32 = 0x01;
    pub const OCCUPANCY_CHANGE: u32 = 0x02;
    pub const SETPOINT_CHANGE: u32 = 0x03;
    pub const RUNNING_STATE_CHANGE: u32 = 0x04;
    pub const RUNNING_MODE_CHANGE: u32 = 0x05;
    pub const ACTIVE_SCHEDULE_CHANGE: u32 = 0x06;
    pub const ACTIVE_PRESET_CHANGE: u32 = 0x07;
}

/// The attributes whose changes are told with their previous value.
const WATCHED: [u32; 6] = [
    attr::SYSTEM_MODE,
    attr::OCCUPANCY,
    attr::THERMOSTAT_RUNNING_STATE,
    attr::THERMOSTAT_RUNNING_MODE,
    attr::ACTIVE_SCHEDULE_HANDLE,
    attr::ACTIVE_PRESET_HANDLE,
];

/// The setpoints, each with the SystemMode and occupancy it is for.
const SETPOINTS: [(u32, u8, bool); 4] = [
    (attr::OCCUPIED_HEATING_SETPOINT, mode::HEAT, true),
    (attr::UNOCCUPIED_HEATING_SETPOINT, mode::HEAT, false),
    (attr::OCCUPIED_COOLING_SETPOINT, mode::COOL, true),
    (attr::UNOCCUPIED_COOLING_SETPOINT, mode::COOL, false),
];

/// What the events were last generated from.
#[derive(Clone, Default)]
pub(crate) struct Events {
    seen: Option<BTreeMap<u32, Value>>,
    /// LocalTemperature as last told, null as None.
    told: Option<i64>,
    last_told_at: Option<u64>,
    due: Option<u64>,
}

fn temperature(v: &Value) -> Option<i64> {
    match v {
        Value::Signed(n) => Some(*n),
        Value::Unsigned(n) => i64::try_from(*n).ok(),
        _ => None,
    }
}

impl Events {
    /// When a held-back LocalTemperatureChange is due.
    pub(crate) fn next_due(&self) -> Option<u64> {
        self.due
    }

    /// Looks at the attributes (`read`) of a thermostat with `features`
    /// at `now`, generating an event for each change since last time.
    pub(crate) fn observe(
        &mut self,
        features: u32,
        read: impl Fn(u32) -> Option<Value>,
        now: u64,
        out: &mut Out,
    ) {
        if features & feature::TEVT == 0 {
            return;
        }
        let mut ids = WATCHED.to_vec();
        ids.extend(SETPOINTS.iter().map(|(a, _, _)| *a));
        let current: BTreeMap<u32, Value> = ids
            .iter()
            .filter_map(|a| read(*a).map(|v| (*a, v)))
            .collect();
        let local = read(attr::LOCAL_TEMPERATURE);
        let Some(seen) = &self.seen else {
            // The first look: what stands now is what was told.
            self.seen = Some(current);
            self.told = local.as_ref().and_then(temperature);
            return;
        };
        // A change, with the previous value when there was one to read.
        let changed = |a: u32| match (seen.get(&a), current.get(&a)) {
            (p, Some(c)) if p != Some(c) => Some((p.cloned(), c.clone())),
            _ => None,
        };
        let pair = |p: Option<Value>, c: Value| {
            let mut f: Vec<_> = p.map(|p| ctx(0, p)).into_iter().collect();
            f.push(ctx(1, c));
            Value::Structure(f)
        };
        let mut events: Vec<(u32, Value)> = Vec::new();
        if let Some((p, c)) = changed(attr::SYSTEM_MODE) {
            events.push((event::SYSTEM_MODE_CHANGE, pair(p, c)));
        }
        if features & feature::OCC != 0
            && let Some((p, c)) = changed(attr::OCCUPANCY)
        {
            events.push((event::OCCUPANCY_CHANGE, pair(p, c)));
        }
        for (a, m, occupied) in SETPOINTS {
            if let Some((p, c)) = changed(a) {
                let mut f = vec![ctx(0, Value::Unsigned(m.into()))];
                if features & feature::OCC != 0 {
                    f.push(ctx(1, Value::Unsigned(occupied.into())));
                }
                f.extend(p.map(|p| ctx(2, p)));
                f.push(ctx(3, c));
                events.push((event::SETPOINT_CHANGE, Value::Structure(f)));
            }
        }
        if let Some((p, c)) = changed(attr::THERMOSTAT_RUNNING_STATE) {
            events.push((event::RUNNING_STATE_CHANGE, pair(p, c)));
        }
        if features & feature::AUTO != 0
            && let Some((p, c)) = changed(attr::THERMOSTAT_RUNNING_MODE)
        {
            events.push((event::RUNNING_MODE_CHANGE, pair(p, c)));
        }
        if features & feature::MSCH != 0
            && let Some((p, c)) = changed(attr::ACTIVE_SCHEDULE_HANDLE)
        {
            events.push((event::ACTIVE_SCHEDULE_CHANGE, pair(p, c)));
        }
        if features & feature::PRES != 0
            && let Some((p, c)) = changed(attr::ACTIVE_PRESET_HANDLE)
        {
            events.push((event::ACTIVE_PRESET_CHANGE, pair(p, c)));
        }
        self.seen = Some(current);
        if features & feature::LTNE == 0
            && let Some(l) = local
        {
            self.local_temperature(temperature(&l), now, &mut events);
        }
        for (e, v) in events {
            out.events.push((ID, e, Priority::Info, v));
        }
    }

    fn local_temperature(&mut self, t: Option<i64>, now: u64, events: &mut Vec<(u32, Value)>) {
        let significant = match (self.told, t) {
            (None, None) => false,
            (Some(a), Some(b)) => a.abs_diff(b) >= LOCAL_TEMPERATURE_STEP.unsigned_abs(),
            _ => true,
        };
        if !significant {
            self.due = None;
            return;
        }
        match self.last_told_at {
            Some(l) if now < l + LOCAL_TEMPERATURE_SPACING => {
                self.due = Some(l + LOCAL_TEMPERATURE_SPACING);
            }
            _ => {
                self.told = t;
                self.last_told_at = Some(now);
                self.due = None;
                let v = t.map_or(Value::Null, Value::Signed);
                events.push((
                    event::LOCAL_TEMPERATURE_CHANGE,
                    Value::Structure(vec![ctx(0, v)]),
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// An attribute that could not be read at the last look has no
    /// previous value: the event has none.
    // req: APP-4.3.13.1.1-002, APP-4.3.13.1.2-007, APP-4.3.13.1.2-017, APP-4.3.13.1.2-021, APP-4.3.13.1.2-025, APP-4.3.13.1.2-029, APP-4.3.13.1.2-033
    #[test]
    fn no_previous_value() {
        let features = feature::HEAT
            | feature::COOL
            | feature::OCC
            | feature::AUTO
            | feature::MSCH
            | feature::PRES
            | feature::TEVT
            | feature::LTNE;
        let values: RefCell<BTreeMap<u32, Value>> = RefCell::new(BTreeMap::new());
        let mut e = Events::default();
        let mut out = Out::default();
        let read = |a: u32| values.borrow().get(&a).cloned();
        e.observe(features, read, 0, &mut out);
        assert!(out.events.is_empty());
        let now: [(u32, Value); 7] = [
            (attr::SYSTEM_MODE, Value::Unsigned(4)),
            (attr::OCCUPANCY, Value::Unsigned(1)),
            (attr::OCCUPIED_HEATING_SETPOINT, Value::Signed(2000)),
            (attr::THERMOSTAT_RUNNING_MODE, Value::Unsigned(4)),
            (attr::THERMOSTAT_RUNNING_STATE, Value::Unsigned(1)),
            (attr::ACTIVE_PRESET_HANDLE, Value::Bytes(vec![1])),
            (attr::ACTIVE_SCHEDULE_HANDLE, Value::Bytes(vec![2])),
        ];
        values.borrow_mut().extend(now.clone());
        let read = |a: u32| values.borrow().get(&a).cloned();
        e.observe(features, read, 1, &mut out);
        let got: Vec<(u32, Value)> = out
            .events
            .iter()
            .map(|(_, e, _, v)| (*e, v.clone()))
            .collect();
        let current = |v: &Value| Value::Structure(vec![ctx(1, v.clone())]);
        assert_eq!(
            got,
            vec![
                (event::SYSTEM_MODE_CHANGE, current(&now[0].1)),
                (event::OCCUPANCY_CHANGE, current(&now[1].1)),
                (
                    event::SETPOINT_CHANGE,
                    Value::Structure(vec![
                        ctx(0, Value::Unsigned(mode::HEAT.into())),
                        ctx(1, Value::Unsigned(1)),
                        ctx(3, Value::Signed(2000)),
                    ])
                ),
                (event::RUNNING_STATE_CHANGE, current(&now[4].1)),
                (event::RUNNING_MODE_CHANGE, current(&now[3].1)),
                (event::ACTIVE_SCHEDULE_CHANGE, current(&now[6].1)),
                (event::ACTIVE_PRESET_CHANGE, current(&now[5].1)),
            ]
        );
    }
}
