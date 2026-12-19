//! Thread Border Router Management (App 10.3): a dataset the node kept
//! but cannot read back is an internal error for the Get commands.

mod support;

use support::wire::*;
use support::{NODE, b, field, fields, response};
use weft_im::engine::model::Endpoint;
use weft_im::*;
use weft_node::app::Device;
use weft_node::app::thread_border_router as tbr;
use weft_node::app::thread_dataset::{encode, tlv};
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

fn dataset(ts: u64) -> Vec<u8> {
    encode(&[
        (tlv::ACTIVE_TIMESTAMP, &ts.to_be_bytes()),
        (tlv::CHANNEL, &[0, 0, 15]),
        (tlv::CHANNEL_MASK, &[0, 4, 0x07, 0xFF, 0xF8, 0x00]),
        (
            tlv::EXTENDED_PAN_ID,
            &[0xDE, 0xAD, 0, 0xBE, 0xEF, 0, 0xCA, 0xFE],
        ),
        (tlv::NETWORK_KEY, &[0x11; 16]),
        (tlv::MESH_LOCAL_PREFIX, &[0xFD, 0, 0, 0, 0, 0, 0, 0]),
        (tlv::NETWORK_NAME, b"Home"),
        (tlv::PAN_ID, &[0x12, 0x34]),
        (tlv::PSKC, &[0x22; 16]),
        (tlv::SECURITY_POLICY, &[0x02, 0xA0, 0xF7, 0xF8]),
    ])
}

fn pending(ts: u64) -> Vec<u8> {
    let mut d = dataset(ts + 1);
    d.extend(encode(&[
        (tlv::PENDING_TIMESTAMP, &ts.to_be_bytes()),
        (tlv::DELAY_TIMER, &30_000u32.to_be_bytes()),
    ]));
    d
}

fn router() -> Device {
    Device::new().with_thread_border_router_management(tbr::Config {
        pan_change: true,
        border_router_name: "ACME Router (74be)._meshcop._udp".into(),
        border_agent_id: [0xA5; 16],
        thread_version: 4,
        interface_enabled: true,
        active_dataset: None,
        pending_dataset: None,
    })
}

fn expose(w: &mut World) -> u16 {
    let (_, clusters) = w.node.device(router()).unwrap();
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(b"router", e, now).unwrap()
}

fn get(
    w: &mut World,
    a: usize,
    c: weft_message::SessionHandle,
    n: u16,
    cmd: u32,
) -> Result<Vec<u8>, StatusIB> {
    let r = w
        .invoke_at(
            a,
            c,
            n,
            tbr::ID,
            cmd,
            fields(&[]),
            Some(tbr::cmd::DATASET_RESPONSE),
        )
        .unwrap();
    let (_, f) = response(&r)?;
    match field(&f, 0) {
        Some(Value::Bytes(d)) => Ok(d.clone()),
        v => panic!("{v:?}"),
    }
}

/// Spoils the copy of `raw` in the stored record: its first sub-TLV
/// claims more bytes than the dataset holds.
fn spoil(w: &World, raw: &[u8]) {
    let mut g = w.store.0.lock().unwrap();
    let rec = g.as_mut().expect("a record");
    let at = rec
        .windows(raw.len())
        .position(|x| x == raw)
        .expect("the dataset is kept");
    rec[at + 1] = 0xFE;
}

// After a restart whose kept datasets no longer read, both Get commands
// fail with FAILURE; once the radio reports its datasets again they are
// served.
// req: APP-10.3.6.1-003, APP-10.3.6.2-003
#[test]
fn a_lost_dataset_is_an_internal_error() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    w.commission(a, NODE);
    expose(&mut w);
    let (active, pend) = (dataset(0x77), pending(0x80));
    let now = w.now;
    for (at, raw) in [
        (tbr::attr::ACTIVE_DATASET_TIMESTAMP, &active),
        (tbr::attr::PENDING_DATASET_TIMESTAMP, &pend),
    ] {
        w.node
            .report_attribute(b"router", tbr::ID, at, b(raw), now)
            .unwrap();
    }
    w.pump();
    spoil(&w, &active);
    spoil(&w, &pend);
    let mut w = w.restart();
    let n = expose(&mut w);
    let now = w.now;
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = support::drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).expect("case");
    for cmd in [
        tbr::cmd::GET_ACTIVE_DATASET_REQUEST,
        tbr::cmd::GET_PENDING_DATASET_REQUEST,
    ] {
        assert_eq!(
            get(&mut w, a, c, n, cmd).map_err(|s| s.status),
            Err(Status::FAILURE)
        );
    }
    let now = w.now;
    for (at, raw) in [
        (tbr::attr::ACTIVE_DATASET_TIMESTAMP, &active),
        (tbr::attr::PENDING_DATASET_TIMESTAMP, &pend),
    ] {
        w.node
            .report_attribute(b"router", tbr::ID, at, b(raw), now)
            .unwrap();
    }
    w.pump();
    assert_eq!(
        get(&mut w, a, c, n, tbr::cmd::GET_ACTIVE_DATASET_REQUEST),
        Ok(active)
    );
    assert_eq!(
        get(&mut w, a, c, n, tbr::cmd::GET_PENDING_DATASET_REQUEST),
        Ok(pend)
    );
}
