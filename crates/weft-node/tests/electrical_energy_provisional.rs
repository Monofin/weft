//! The provisional elements of Electrical Energy Measurement (App 2.12):
//! the ApparentEnergy and ReactiveEnergy features and their fields; and
//! the Electrical Meter's Commodity Metering (DEV 14.8.4).

#![cfg(feature = "provisional")]

mod support;

use support::NODE;
use support::wire::*;
use weft_im::engine::model::Endpoint;
use weft_im::model::common::SemanticTag;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::Device;
use weft_node::app::accuracy::measurement_type as mt;
use weft_node::app::commodity_price as cp;
use weft_node::app::electrical_energy::{self as eem, Energy, Kinds};
use weft_node::app::electrical_grid_conditions as egc;
use weft_node::app::electrical_power as epm;
use weft_node::app::energy_types::tariff_unit;
use weft_node::device_types::Violation;
use weft_node::runtime::ExposeError;
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

const FEATURE_MAP: u32 = 0xFFFC;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn setup(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"thing", e, now).unwrap();
    T { w, a, c, n }
}

fn config() -> eem::Config {
    let mut c = eem::Config::imported(1 << 40, 100);
    c.periodic = true;
    c
}

impl T {
    fn rd(&mut self, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, eem::ID, at)
    }

    fn report(&mut self, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"thing", eem::ID, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    fn events(&self) -> Vec<Value> {
        self.w
            .node
            .engine
            .events
            .records()
            .filter(|r| r.endpoint == self.n && r.cluster == eem::ID)
            .map(|r| r.data.clone())
            .collect()
    }
}

// With ApparentEnergy and ReactiveEnergy each reading carries the
// apparent and the reactive energy, cumulative or over the period as the
// reading is, and so do the events; a reading without them is refused.
// req: APP-2.12.5.1.1.8-031, APP-2.12.5.1.1.8-032, APP-2.12.5.1.1.8-033, APP-2.12.5.1.1.8-034, APP-2.12.5.1.1.8-035, APP-2.12.5.1.1.8-036
#[test]
fn apparent_and_reactive_energy() {
    let kinds = Kinds {
        apparent: true,
        reactive: true,
    };
    let mut t = setup(Device::new().with_electrical_energy_kinds(config(), kinds));
    let fm = eem::feature::IMPE
        | eem::feature::CUME
        | eem::feature::PERE
        | eem::feature::APPE
        | eem::feature::REAE;
    assert_eq!(t.rd(FEATURE_MAP), Ok(Value::Unsigned(fm.into())));
    let lifetime = Energy {
        energy: 12_000,
        end_systime: Some(90_000),
        apparent_energy: Some(13_000),
        reactive_energy: Some(4_000),
        ..Default::default()
    };
    assert!(t.report(eem::attr::CUMULATIVE_ENERGY_IMPORTED, lifetime.value()));
    let v = t.rd(eem::attr::CUMULATIVE_ENERGY_IMPORTED).unwrap();
    assert_eq!(support::field(&v, 5), Some(&Value::Signed(13_000)));
    assert_eq!(support::field(&v, 6), Some(&Value::Signed(4_000)));
    let period = Energy {
        energy: 20,
        start_systime: Some(1000),
        end_systime: Some(61_000),
        apparent_energy: Some(25),
        reactive_energy: Some(7),
        ..Default::default()
    };
    assert!(t.report(eem::attr::PERIODIC_ENERGY_IMPORTED, period.value()));
    assert_eq!(
        t.rd(eem::attr::PERIODIC_ENERGY_IMPORTED),
        Ok(period.value())
    );
    let ev = t.events();
    let last = ev.last().unwrap();
    assert_eq!(support::field(last, 0), Some(&period.value()));
    // Each field is required with its feature, and in range.
    for bad in [
        Energy {
            apparent_energy: None,
            ..period
        },
        Energy {
            reactive_energy: None,
            ..period
        },
        Energy {
            apparent_energy: Some(-1),
            ..period
        },
        Energy {
            reactive_energy: Some((1 << 62) + 1),
            ..period
        },
    ] {
        assert!(!t.report(eem::attr::PERIODIC_ENERGY_IMPORTED, bad.value()));
    }
}

// Without the features the fields are refused.
// req: APP-2.12.5.1.1.8-031, APP-2.12.5.1.1.8-034
#[test]
fn not_without_the_features() {
    let mut t = setup(Device::new().with_electrical_energy(config()));
    let fm = eem::feature::IMPE | eem::feature::CUME | eem::feature::PERE;
    assert_eq!(t.rd(FEATURE_MAP), Ok(Value::Unsigned(fm.into())));
    let lifetime = Energy {
        energy: 12_000,
        end_systime: Some(90_000),
        apparent_energy: Some(13_000),
        ..Default::default()
    };
    assert!(!t.report(eem::attr::CUMULATIVE_ENERGY_IMPORTED, lifetime.value()));
    let mut t = setup(Device::new().with_electrical_energy_kinds(
        config(),
        Kinds {
            apparent: true,
            reactive: false,
        },
    ));
    let both = Energy {
        reactive_energy: Some(1),
        ..lifetime
    };
    assert!(!t.report(eem::attr::CUMULATIVE_ENERGY_IMPORTED, both.value()));
    assert!(t.report(eem::attr::CUMULATIVE_ENERGY_IMPORTED, lifetime.value()));
}

fn tag(namespace: u8, tag: u8) -> SemanticTag {
    SemanticTag {
        mfg_code: None,
        namespace,
        tag,
        label: None,
    }
}

// An Electrical Meter has Commodity Metering.
// req: DEV-14.8.4-T001
#[test]
fn an_electrical_meter_has_commodity_metering() {
    let meter = |metering: bool| {
        let mut w = World::new(CommissioningFlow::Standard);
        let a = w.admin();
        let _ = w.commission(a, NODE);
        let mut d = Device::new()
            .with_commodity_price(cp::Config::all(tariff_unit::KWH))
            .with_electrical_grid_conditions(egc::Config::all())
            .with_electrical_power(epm::Config::ac(
                &[(mt::ACTIVE_POWER, -4_000_000, 4_000_000)],
                100,
            ))
            .with_electrical_energy(eem::Config::imported(1 << 40, 100));
        if metering {
            d = d.with_commodity_metering();
        }
        let (_, clusters) = w.node.device(d).unwrap();
        let mut e = Endpoint {
            device_types: vec![(0x0514, 1), (0x0513, 1)],
            tags: vec![tag(0x0B, 0), tag(0x0D, 0)],
            ..Default::default()
        };
        e.conditions.insert("ActiveTariff".into());
        e.clusters.extend(clusters);
        let now = w.now;
        w.node.expose(b"meter", e, now).map(|_| ())
    };
    assert!(meter(true).is_ok());
    match meter(false) {
        Err(ExposeError::DeviceType(v)) => assert_eq!(
            v,
            vec![Violation::Cluster {
                device_type: 0x0514,
                cluster: 0x0B07,
                server: true,
            }]
        ),
        other => panic!("{other:?}"),
    }
}
