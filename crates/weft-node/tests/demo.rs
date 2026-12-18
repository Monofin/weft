//! The demonstration bridge of `weft-node run --demo bridge`.

mod support;

use support::wire::*;
use support::*;
use weft_im::*;
use weft_node::clusters::actions as act;
use weft_node::clusters::basic_information::attr::CONFIGURATION_VERSION;
use weft_node::demo::DemoBridge;
use weft_node::io::Application;
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

fn cv(w: &mut World, a: usize, c: weft_message::SessionHandle) -> u64 {
    match w.read_at(a, c, 0, 0x0028, CONFIGURATION_VERSION) {
        Ok(Value::Unsigned(v)) => v,
        r => panic!("{r:?}"),
    }
}

fn parts(w: &mut World, a: usize, c: weft_message::SessionHandle, e: u16) -> Vec<u64> {
    let Ok(Value::Array(items)) = w.read_at(a, c, e, 0x001D, 0x0003) else {
        panic!()
    };
    items
        .into_iter()
        .map(|i| match i.value {
            Value::Unsigned(n) => n,
            v => panic!("{v:?}"),
        })
        .collect()
}

// The demo's signal adds a lamp, then removes it: each a Node
// Configuration Change. After a restart the same endpoints come back
// without one. The living room grouping follows the lamps.
// req: CORE-9.2.11-001, CORE-9.12.2.1-001, CORE-9.12.7-002, CORE-9.12.7-003
#[test]
fn the_demo_bridge_makes_configuration_changes_on_request() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let now = w.now;
    let mut d = DemoBridge::start(&mut w.node, now).unwrap();
    let agg = d.aggregator();
    assert_eq!(parts(&mut w, a, c, agg).len(), 6);
    let v0 = cv(&mut w, a, c);
    let now = w.now;
    d.signal(&mut w.node, now).unwrap();
    assert_eq!(parts(&mut w, a, c, agg).len(), 7);
    let v1 = cv(&mut w, a, c);
    assert!(v1 > v0);
    // The living room lists the new lamp.
    let Ok(Value::Array(lists)) = w.read_at(a, c, agg, act::ID, act::attr::ENDPOINT_LISTS) else {
        panic!()
    };
    let Value::Structure(m) = &lists[0].value else {
        panic!()
    };
    let Value::Array(eps) = &m[3].value else {
        panic!()
    };
    assert_eq!(eps.len(), 3);
    d.signal(&mut w.node, now).unwrap();
    assert_eq!(parts(&mut w, a, c, agg).len(), 6);
    assert!(cv(&mut w, a, c) > v1);
    // An action runs and the application hears of it.
    let r = w.invoke_at(
        a,
        c,
        agg,
        act::ID,
        act::Command::InstantAction as u32,
        Value::Structure(vec![weft_tlv::Element::new(
            weft_tlv::Tag::Context(0),
            Value::Unsigned(weft_node::demo::EVENING.into()),
        )]),
        None,
    );
    assert!(matches!(r, Some(InvokeResponse::Status(s)) if s.status.status == Status::SUCCESS));
    let now = w.now;
    d.poll(&mut w.node, now).unwrap();
    assert!(w.node.take_action_requests().is_empty());
    let v2 = cv(&mut w, a, c);
    let mut w = w.restart();
    let now = w.now;
    let d = DemoBridge::start(&mut w.node, now).unwrap();
    assert_eq!(d.aggregator(), agg);
    assert_eq!(w.node.engine.model.configuration_version as u64, v2);
}

// The demo thermostat offers presets, schedules and suggestions, with
// its built-in presets in place; the door sensor has a battery.
#[test]
fn the_demo_thermostat_offers_presets_schedules_and_suggestions() {
    use weft_node::app::thermostat as th;
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let now = w.now;
    let _d = DemoBridge::start(&mut w.node, now).unwrap();
    let Ok(Value::Unsigned(f)) = w.read_at(a, c, 4, th::ID, 0xFFFC) else {
        panic!()
    };
    let want = th::feature::PRES | th::feature::MSCH | th::feature::TSUGGEST;
    assert_eq!(f as u32 & want, want);
    let Ok(Value::Array(presets)) = w.read_at(a, c, 4, th::ID, th::attr::PRESETS) else {
        panic!()
    };
    assert_eq!(presets.len(), 5);
    // The door sensor reports its battery.
    assert_eq!(w.read_at(a, c, 7, 0x002F, 0x0000), Ok(Value::Unsigned(1)));
    assert_eq!(w.read_at(a, c, 7, 0x002F, 0x000C), Ok(Value::Unsigned(180)));
}

// The demo's control pipe commands, as the test harness writes them.
#[test]
fn the_demo_reads_the_harness_commands() {
    use weft_node::demo::DemoCommand as C;
    assert_eq!(
        C::parse(r#"{"Name": "SetOccupancy", "EndpointId": 6, "Occupancy": 1}"#),
        Some(C::SetOccupancy(6, 1))
    );
    assert_eq!(
        C::parse(r#"{"Name":"SetBooleanState","EndpointId":7,"NewState":false}"#),
        Some(C::SetBooleanState(7, false))
    );
    assert_eq!(
        C::parse(r#"{"Name": "SimulateConfigurationVersionChange"}"#),
        Some(C::ConfigurationChange)
    );
    assert_eq!(C::parse(r#"{"Name": "Other"}"#), None);
    assert_eq!(C::parse("not json"), None);

    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let now = w.now;
    let mut d = DemoBridge::start(&mut w.node, now).unwrap();
    d.command(
        &mut w.node,
        r#"{"Name": "SetOccupancy", "EndpointId": 6, "Occupancy": 1}"#,
        now,
    )
    .unwrap();
    d.command(
        &mut w.node,
        r#"{"Name": "SetBooleanState", "EndpointId": 7, "NewState": true}"#,
        now,
    )
    .unwrap();
    w.pump();
    assert_eq!(w.read_at(a, c, 6, 0x0406, 0x0000), Ok(Value::Unsigned(1)));
    assert_eq!(w.read_at(a, c, 7, 0x0045, 0x0000), Ok(Value::Bool(true)));
    let bcv = |w: &mut World| match w.read_at(a, c, 2, 0x0039, 0x0018) {
        Ok(Value::Unsigned(v)) => v,
        r => panic!("{r:?}"),
    };
    let v0 = bcv(&mut w);
    d.command(
        &mut w.node,
        r#"{"Name": "SimulateConfigurationVersionChange"}"#,
        now,
    )
    .unwrap();
    w.pump();
    assert!(bcv(&mut w) > v0);
}
