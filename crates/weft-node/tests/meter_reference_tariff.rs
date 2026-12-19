//! A Meter Reference Point's Electrical Energy Tariff (DEV 14.6.6.1):
//! its Commodity Tariff cluster has TariffUnit, kWh or kVAh.

mod support;

use std::time::Instant;

use support::NODE;
use support::wire::*;
use weft_im::engine::model::Endpoint;
use weft_im::model::common::SemanticTag;
use weft_im::model::money::Currency;
use weft_node::app::Device;
use weft_node::app::commodity_tariff::{
    self as ct, BlockMode, CalendarPeriod, Config, DayEntry, DayPattern, Tariff, TariffComponent,
    TariffInformation, TariffPeriod, TariffUnit, attr,
};
use weft_node::app::identify;
use weft_node::clusters::time_synchronization::Config as TimeSyncConfig;
use weft_node::runtime::{Config as NodeConfig, MemoryStore};
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

const REFERENCE_POINT: u32 = 0x0512;
const TARIFF_DT: u32 = 0x0513;
const Y2025: u32 = 789_004_800;

fn tariff(unit: TariffUnit) -> Tariff {
    Tariff {
        info: TariffInformation {
            label: Some("Residential".into()),
            provider_name: Some("Grid Co".into()),
            currency: Some(Currency::new(840, 4).unwrap()),
            block_mode: Some(BlockMode::NoBlock),
        },
        unit,
        start_date: Some(Y2025),
        day_entries: vec![DayEntry::new(0x19, 0)],
        day_patterns: vec![DayPattern {
            id: 0x15,
            days_of_week: 0x7F,
            day_entry_ids: vec![0x19],
        }],
        calendar_periods: vec![CalendarPeriod {
            start_date: Some(Y2025),
            day_pattern_ids: vec![0x15],
        }],
        individual_days: vec![],
        tariff_components: vec![TariffComponent::priced(0x29, 1485)],
        tariff_periods: vec![TariffPeriod {
            label: Some("All Day".into()),
            day_entry_ids: vec![0x19],
            tariff_component_ids: vec![0x29],
        }],
        default_randomization_offset: None,
        default_randomization_type: None,
    }
}

fn tag(namespace: u8, tag: u8) -> SemanticTag {
    SemanticTag {
        mfg_code: None,
        namespace,
        tag,
        label: None,
    }
}

// The reference point's tariff below it serves TariffUnit, as kWh (0) or
// kVAh (1) whichever tariff is published, and the composition is whole.
// req: DEV-14.6.6.1-T001
#[test]
fn the_reference_points_tariff_is_in_kwh_or_kvah() {
    // A reference point needs Time Synchronization on the root node.
    let mut cfg = NodeConfig::new("eth0");
    cfg.root.time_sync = Some(TimeSyncConfig {
        time_zone: None,
        ntp_client: None,
        ntp_server: false,
        time_sync_client: false,
        drift_ppm: 0,
    });
    let mut w = World::configured(
        CommissioningFlow::Standard,
        cfg,
        MemoryStore::default(),
        Instant::now(),
    );
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let now = w.now;
    let (_, clusters) = w
        .node
        .device(Device::new().with_identify(identify::Config {
            identify_type: identify::IdentifyType::None,
            trigger_effect: false,
        }))
        .unwrap();
    let mut mrp = Endpoint {
        device_types: vec![(REFERENCE_POINT, 1)],
        ..Default::default()
    };
    mrp.clusters.extend(clusters);
    let top = w.node.expose(b"point", mrp, now).unwrap();
    let (_, clusters) = w
        .node
        .device(Device::new().with_commodity_tariff(Config {
            features: ct::feature::PRICE,
            tariff: Some(tariff(TariffUnit::KVAh)),
        }))
        .unwrap();
    let mut e = Endpoint {
        device_types: vec![(TARIFF_DT, 1)],
        tags: vec![tag(0x0D, 0x00), tag(0x0B, 0x00)],
        parent: top,
        ..Default::default()
    };
    e.conditions.insert("ActiveTariff".into());
    e.clusters.extend(clusters);
    let n = w.node.expose(b"tariff", e, now).unwrap();
    assert_eq!(w.node.check_parts(b"point").unwrap(), vec![]);
    let unit = |w: &mut World| w.read_at(a, c, n, ct::ID, attr::TARIFF_UNIT).unwrap();
    assert_eq!(unit(&mut w), Value::Unsigned(1));
    w.node
        .publish_tariff(b"tariff", Some(tariff(TariffUnit::KWh)), now)
        .unwrap();
    w.pump();
    assert_eq!(unit(&mut w), Value::Unsigned(0));
}
