//! Device Energy Management (App 9.2) beside the rest of an energy
//! device: the power measurement it depends on, and the adjustable
//! forecast an EVSE gives it.

mod support;

use std::time::{Duration, UNIX_EPOCH};

use support::NODE;
use support::wire::*;
use weft_im::engine::model::{Cluster, DataModel, Endpoint};
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, ClusterInstance, InstanceConfig,
};
use weft_im::model::types::t;
use weft_im::*;
use weft_node::app::Device;
use weft_node::app::device_energy::{
    self as dem, Config as DemConfig, Forecast, Reporting, Slot, esa_type, update_reason,
};
use weft_node::app::energy_evse::{self as evse, Config as EvseConfig};
use weft_node::device_types::{self as dt, Violation};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

static U8: weft_im::model::types::DataType = t::UINT8;

fn plain(id: u32) -> Cluster {
    static ATTRS: [AttributeDef; 1] = [AttributeDef::ro(0, "A", &U8, "O")];
    let def: &'static ClusterDef = Box::leak(Box::new(ClusterDef {
        id,
        name: "Test",
        revision: 1,
        classification: Classification::Utility,
        quality: 0,
        features: &[],
        attributes: &ATTRS,
        commands: &[],
        events: &[],
    }));
    Cluster {
        instance: ClusterInstance::new(def, &InstanceConfig::default(), 0).unwrap(),
        server: None,
    }
}

fn part(types: &[u32], clusters: &[u32], parent: u16) -> Endpoint {
    let mut e = Endpoint {
        device_types: types.iter().map(|t| (*t, 1)).collect(),
        parent,
        ..Default::default()
    };
    for &c in clusters {
        e.clusters.insert(c, plain(c));
    }
    e
}

const DEM_TYPE: u32 = 0x050D;
const SENSOR: u32 = 0x0510;
const AGGREGATOR: u32 = 0x000E;
const BRIDGED: u32 = 0x0013;
const MISSING: Violation = Violation::ClusterDependency {
    cluster: 0x0098,
    needs: 0x0090,
};

// A device whose Device Energy Management cluster has no Electrical
// Power Measurement anywhere in the device is refused; the measurement
// on the same endpoint, a sibling part or a parent will do; another
// device's (a sibling bridged device) will not.
// req: APP-9.2.5-001
#[test]
fn energy_management_needs_power_measurement() {
    let model = |eps: Vec<(u16, Endpoint)>| {
        let mut m = DataModel::default();
        m.endpoints.extend(eps);
        m
    };
    // A manufacturer's appliance with a DEM part.
    let appliance = || part(&[0xFFF1_0001], &[], 0);
    let dem = |parent| part(&[DEM_TYPE], &[0x0098], parent);
    let sensor = |parent| part(&[SENSOR], &[0x0090, 0x0091], parent);
    assert_eq!(
        dt::check_composition(&model(vec![(1, appliance()), (2, dem(1))])),
        vec![MISSING]
    );
    assert!(
        dt::check_composition(&model(vec![(1, appliance()), (2, dem(1)), (3, sensor(1))]))
            .is_empty()
    );
    // On the DEM's own endpoint.
    let mut both = dem(1);
    both.clusters.insert(0x0090, plain(0x0090));
    assert!(dt::check_composition(&model(vec![(1, appliance()), (2, both)])).is_empty());
    // A DEM standing alone with nothing measured.
    assert_eq!(
        dt::check_composition(&model(vec![(1, dem(0))])),
        vec![MISSING]
    );
    // Bridged devices: each is its own device below the Aggregator.
    let agg = part(&[AGGREGATOR], &[], 0);
    let bridged = |extra: &[u32]| {
        let mut c = vec![0x0039];
        c.extend_from_slice(extra);
        part(&[BRIDGED, DEM_TYPE], &c, 1)
    };
    assert_eq!(
        dt::check_composition(&model(vec![
            (1, agg),
            (2, bridged(&[0x0098])),
            (3, bridged(&[0x0090])),
        ])),
        vec![MISSING]
    );
}

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

/// 1 000 000 s past the Matter epoch.
const UTC0: u32 = 1_000_000;
const MATTER_EPOCH: u64 = 946_684_800;

fn slot(adjustment: bool) -> Slot {
    Slot {
        min_duration: 300,
        max_duration: 1200,
        default_duration: 600,
        elapsed: 0,
        remaining: 600,
        pausable: None,
        min_pause: None,
        max_pause: None,
        manufacturer_state: None,
        nominal_power: Some(7_000_000),
        min_power: Some(1_400_000),
        max_power: Some(7_400_000),
        nominal_energy: Some(1_166_666),
        costs: None,
        min_power_adjustment: adjustment.then_some(1_400_000),
        max_power_adjustment: adjustment.then_some(7_400_000),
        min_duration_adjustment: adjustment.then_some(300),
        max_duration_adjustment: adjustment.then_some(1200),
    }
}

fn forecast(adjustment: bool) -> Forecast {
    Forecast {
        id: 0,
        active_slot: None,
        start: UTC0 + 3600,
        end: UTC0 + 4800,
        earliest_start: None,
        latest_end: None,
        is_pausable: false,
        slots: vec![slot(adjustment), slot(adjustment)],
        reason: update_reason::INTERNAL_OPTIMIZATION,
    }
}

// An EVSE whose Device Energy Management cluster adjusts forecasts: after
// new charging targets, the forecast the EVSE reports is taken only with
// its adjustment limits in every slot.
// req: APP-9.3.9.1.1-041
#[test]
fn an_adjustable_evse_forecast_shows_its_limits() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let now = w.now;
    let utc = UNIX_EPOCH + Duration::from_secs(MATTER_EPOCH + u64::from(UTC0));
    w.node.set_wall_clock(Some((utc, 0)), now).unwrap();
    let d = Device::new()
        .with_energy_evse(EvseConfig::new(32_000))
        .with_device_energy(DemConfig {
            reporting: Some(Reporting::Power),
            forecast_adjustment: true,
            ..DemConfig::new(esa_type::EVSE, 0, 7_400_000)
        });
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"evse", e, now).unwrap();
    let targets = Value::Array(vec![Element::anonymous(Value::Structure(vec![
        ctx(0, Value::Unsigned(0b0111_1111)),
        ctx(
            1,
            Value::Array(vec![Element::anonymous(Value::Structure(vec![
                ctx(0, Value::Unsigned(420)),
                ctx(2, Value::Signed(20_000_000)),
            ]))]),
        ),
    ]))]);
    let r = w
        .invoke_timed_at(
            a,
            c,
            n,
            evse::ID,
            evse::cmd::SET_TARGETS,
            Value::Structure(vec![ctx(0, targets)]),
            None,
        )
        .unwrap();
    assert_eq!(support::status(&r), StatusIB::SUCCESS);
    let now = w.now;
    let without = forecast(false).value();
    assert!(
        w.node
            .report_attribute(b"evse", dem::ID, dem::attr::FORECAST, without, now)
            .is_err()
    );
    let with = forecast(true).value();
    w.node
        .report_attribute(b"evse", dem::ID, dem::attr::FORECAST, with, now)
        .unwrap();
    let v = w.read_at(a, c, n, dem::ID, dem::attr::FORECAST).unwrap();
    let Some(Value::Array(slots)) = support::field(&v, 7) else {
        panic!("{v:?}");
    };
    assert_eq!(slots.len(), 2);
    for s in slots {
        for k in 14..=17 {
            assert!(support::field(&s.value, k).is_some(), "{k}: {s:?}");
        }
    }
}
