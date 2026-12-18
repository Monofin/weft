//! Low Power (App 1.11) on an application endpoint, end to end.

mod support;

use support::NODE;
use support::wire::*;
use weft_im::*;
use weft_node::app::low_power::{self as lp, cmd};
use weft_node::app::{Device, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

const CLUSTER_REVISION: u32 = 0xFFFD;
const ACCEPTED: u32 = 0xFFF9;

fn setup(d: Device) -> (World, usize, weft_message::SessionHandle, u16) {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    // A Basic Video Player has On/Off, Media Playback and Keypad Input
    // besides (DEV 10.2.4).
    let d = d
        .with_on_off(weft_node::app::on_off::Config {
            features: 0,
            on: true,
        })
        .with_media_playback(weft_node::app::media_playback::Config::new(0))
        .with_keypad_input(Default::default());
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0x0028, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"tv", e, now).unwrap();
    w.node.take_effects();
    (w, a, c, n)
}

// The cluster is at revision 1 and accepts Sleep, which puts the thing
// into its low power mode.
// req: APP-1.11.1-001, APP-1.11.4.1-001
#[test]
fn sleep_puts_the_thing_to_sleep() {
    let (mut w, a, c, n) = setup(Device::new().with_low_power());
    assert_eq!(
        w.read_at(a, c, n, lp::ID, CLUSTER_REVISION).unwrap(),
        Value::Unsigned(1)
    );
    assert_eq!(
        w.read_at(a, c, n, lp::ID, ACCEPTED).unwrap(),
        Value::Array(vec![weft_tlv::Element::anonymous(Value::Unsigned(0))])
    );
    let r = w
        .invoke_at(a, c, n, lp::ID, cmd::SLEEP, Value::Structure(vec![]), None)
        .unwrap();
    assert_eq!(support::status(&r), StatusIB::SUCCESS);
    assert_eq!(w.node.take_effects(), vec![(n, Effect::Sleep)]);
}

// On a bridged device that follows its thing, Sleep waits for the thing
// to go to sleep, and fails when the thing cannot.
// req: APP-1.11.4.1-001
#[test]
fn sleep_waits_for_a_followed_thing() {
    let (mut w, a, c, n) = setup(Device::new().with_low_power().following_reports());
    let i = w.start_invoke_at(a, c, n, lp::ID, cmd::SLEEP, Value::Structure(vec![]), None);
    let cmds = w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    assert_eq!(cmds[0].1.effects, vec![Effect::Sleep]);
    let now = w.now;
    w.node
        .complete_command(cmds[0].1.ticket, Err(Status::FAILURE), now)
        .unwrap();
    w.pump();
    let r = w
        .events_of(a, i)
        .into_iter()
        .find_map(|e| match e {
            weft_im::engine::client::ClientEvent::InvokeResponse(_, r) => Some(r),
            _ => None,
        })
        .unwrap();
    assert_eq!(support::status(&r).status, Status::FAILURE);
}
