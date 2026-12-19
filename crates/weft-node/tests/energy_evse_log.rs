//! Energy EVSE (App 9.3): its events as a diagnostic log, stamped with
//! UTC when the node knows it.

mod support;

use std::time::{Duration, UNIX_EPOCH};

use support::NODE;
use support::wire::*;
use weft_im::model::event::Timestamp;
use weft_node::app::Device;
use weft_node::app::energy_evse::{self as evse, Config, attr, event, state};
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

/// 2026-12-18 00:00:00 UTC, in Unix seconds.
const UNIX_UTC: u64 = 1_797_552_000;

fn plugged_in(clock: bool) -> Vec<(u32, Timestamp)> {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    w.commission(a, NODE);
    if clock {
        let now = w.now;
        let utc = UNIX_EPOCH + Duration::from_secs(UNIX_UTC);
        w.node.set_wall_clock(Some((utc, 0)), now).unwrap();
    }
    let (_, clusters) = w
        .node
        .device(Device::new().with_energy_evse(Config::new(32_000)))
        .unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(b"evse", e, now).unwrap();
    w.advance(Duration::from_secs(90));
    let now = w.now;
    let plugged = Value::Unsigned(state::PLUGGED_IN_NO_DEMAND.into());
    w.node
        .report_attribute(b"evse", evse::ID, attr::STATE, plugged, now)
        .unwrap();
    w.pump();
    w.node
        .engine
        .events
        .records()
        .filter(|r| r.cluster == evse::ID)
        .map(|r| (r.event, r.timestamp))
        .collect()
}

// With the time known, the EVSE's events carry POSIX time, so that a log
// can be laid beside the user's account; without it, System Time.
// req: APP-9.3.5.1-001
#[test]
fn evse_events_carry_utc_when_known() {
    let stamped = plugged_in(true);
    assert_eq!(stamped.len(), 1);
    assert_eq!(stamped[0].0, event::EV_CONNECTED);
    let Timestamp::Posix(ms) = stamped[0].1 else {
        panic!("{stamped:?}");
    };
    assert!(
        (UNIX_UTC * 1000 + 90_000..UNIX_UTC * 1000 + 100_000).contains(&ms),
        "{ms}"
    );
    let plain = plugged_in(false);
    assert!(
        matches!(plain[..], [(_, Timestamp::System(_))]),
        "{plain:?}"
    );
}
