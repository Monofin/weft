//! Key refresh after a Check-In message (Core 4.22.4.2 step 7) against a
//! Weft node that is a Long Idle Time ICD.

#[path = "../../weft-node/tests/support/mod.rs"]
mod support;

use std::time::{Duration, Instant};

use support::wire::*;
use support::*;
use weft_controller::icd::IcdClient;
use weft_im::engine::client::{ClientEvent, Command};
use weft_im::*;
use weft_message::SessionHandle;
use weft_message::header::{MessageHeader, PayloadHeader};
use weft_node::icd::check_in::seal;
use weft_node::icd::{IcdConfig, Mode};
use weft_node::runtime::Config as NodeConfig;
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

fn world() -> (World, usize, SessionHandle) {
    let mut c = IcdConfig::long_idle_time();
    c.idle_mode_duration = 600;
    c.maximum_check_in_backoff = 600;
    c.slow_polling = Duration::from_secs(600);
    let mut nc = NodeConfig::new("eth0");
    nc.icd = Some(c);
    let mut w = World::configured(
        CommissioningFlow::Standard,
        nc,
        Default::default(),
        Instant::now(),
    );
    let a = w.admin();
    let (_, s) = w.commission(a, NODE);
    (w, a, s)
}

fn response(w: &mut World, a: usize, s: SessionHandle, c: Command) -> Value {
    let ev = w.invoke_commands(a, s, vec![c], None);
    ev.iter()
        .find_map(|e| match e {
            ClientEvent::InvokeResponse(_, InvokeResponse::Command(d)) => d.fields.clone(),
            _ => None,
        })
        .unwrap_or_else(|| panic!("{ev:?}"))
}

/// A Check-In datagram the node sent.
fn real_check_in(w: &mut World) -> Vec<u8> {
    for _ in 0..600 {
        if w.node.icd_status().unwrap().mode == Mode::Idle {
            break;
        }
        w.advance(Duration::from_secs(1));
    }
    w.sniff.clear();
    w.advance(Duration::from_secs(601));
    std::mem::take(&mut w.sniff)
        .into_iter()
        .find(|d| d.len() > 14 && d[1..4] == [0, 0, 0])
        .expect("a Check-In message")
}

/// The same headers as `real`, with a payload for `counter` under `key`.
fn check_in_at(real: &[u8], key: &[u8; 16], counter: u32) -> Vec<u8> {
    let (_, n) = MessageHeader::decode(real).unwrap();
    let (_, m) = PayloadHeader::decode(&real[n..]).unwrap();
    let mut d = real[..n + m].to_vec();
    d.extend(seal(key, counter, &[]).unwrap());
    d
}

// Once half the counter space of a key is used, a Check-In message asks
// for a refresh; while that refresh is under way no other is asked for
// (and the old key still opens messages), a failed refresh lets the next
// message ask again, and a completed one moves to the new key.
// req: CORE-4.22.4.2-017
#[test]
fn one_refresh_at_a_time() {
    let (mut w, a, s) = world();
    let mut d = drbg();
    let mut client = IcdClient::new(ADMIN, false, true, None);
    let reg = client.register(&mut d, NODE, true).unwrap();
    let resp = response(&mut w, a, s, reg);
    client.registered(NODE, &resp).unwrap();
    let Some(Value::Unsigned(start)) = weft_controller::im::field(&resp, 0) else {
        panic!()
    };
    let start = *start as u32;
    let old = client.key(NODE).unwrap();

    let real = real_check_in(&mut w);
    let early = client.check_in(&real).expect("opened");
    assert!(!early.refresh_key, "little of the counter space used");

    let half = start.wrapping_add(1 << 31);
    let ci = client.check_in(&check_in_at(&real, &old, half)).unwrap();
    assert!(ci.refresh_key);

    let again = client.refresh(&mut d, NODE).unwrap();
    assert!(client.refreshing(NODE));
    let ci = client
        .check_in(&check_in_at(&real, &old, half.wrapping_add(1)))
        .expect("the old key still works");
    assert!(!ci.refresh_key, "a refresh of this key is under way");

    // It fails (the answer is lost): the next message asks again.
    drop(again);
    client.refresh_failed(NODE);
    assert!(!client.refreshing(NODE));
    let ci = client
        .check_in(&check_in_at(&real, &old, half.wrapping_add(2)))
        .unwrap();
    assert!(ci.refresh_key);

    // This time it goes through.
    let again = client.refresh(&mut d, NODE).unwrap();
    let resp = response(&mut w, a, s, again);
    client.registered(NODE, &resp).unwrap();
    assert!(!client.refreshing(NODE));
    let new = client.key(NODE).unwrap();
    assert_ne!(new, old);
    assert!(
        client
            .check_in(&check_in_at(&real, &old, half.wrapping_add(3)))
            .is_none(),
        "the old key is gone"
    );
    let Some(Value::Unsigned(restart)) = weft_controller::im::field(&resp, 0) else {
        panic!()
    };
    let ci = client
        .check_in(&check_in_at(&real, &new, (*restart as u32).wrapping_add(1)))
        .unwrap();
    assert!(!ci.refresh_key);
}
