//! A ProvideOffer on a camera that follows its thing (App 11.4.3.1): the
//! session exists only once the camera has started it; a camera that
//! could not start it answers FAILURE and keeps nothing.

mod support;

use std::time::Instant;

use support::NODE;
use support::wire::*;
use weft_im::engine::client::{ClientEvent, Interaction};
use weft_im::*;
use weft_node::app::Device;
use weft_node::app::camera_av_stream as avsm;
use weft_node::app::webrtc::{self, ProviderConfig};
use weft_node::runtime::{Config as NodeConfig, MemoryStore};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const LIVE_VIEW: u64 = 3;
const PROVIDE_OFFER: u32 = 0x02;
const PROVIDE_OFFER_RESPONSE: u32 = 0x03;
const CURRENT_SESSIONS: u32 = 0x0000;

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

fn answers(w: &mut World, a: usize, i: Interaction) -> Vec<InvokeResponse> {
    w.events_of(a, i)
        .into_iter()
        .filter_map(|e| match e {
            ClientEvent::InvokeResponse(_, r) => Some(r),
            _ => None,
        })
        .collect()
}

/// Sends a command, lets the thing finish it with `outcome`, and gives
/// the answer.
#[allow(clippy::too_many_arguments)]
fn run(
    w: &mut World,
    a: usize,
    c: weft_message::SessionHandle,
    n: u16,
    cluster: u32,
    command: u32,
    fields: Vec<Element>,
    response: u32,
    outcome: Result<(), Status>,
) -> InvokeResponse {
    let i = w.start_invoke_at(
        a,
        c,
        n,
        cluster,
        command,
        Value::Structure(fields),
        Some(response),
    );
    let cmds = w.node.take_commands();
    if cmds.is_empty() {
        panic!("answered at once: {:?}", answers(w, a, i));
    }
    let now = w.now;
    assert!(
        w.node
            .complete_command(cmds[0].1.ticket, outcome, now)
            .unwrap()
    );
    let mut r = answers(w, a, i);
    assert_eq!(r.len(), 1);
    r.remove(0)
}

fn sessions(w: &mut World, a: usize, c: weft_message::SessionHandle, n: u16) -> usize {
    match w
        .read_at(a, c, n, webrtc::PROVIDER_ID, CURRENT_SESSIONS)
        .unwrap()
    {
        Value::Array(s) => s.len(),
        v => panic!("{v:?}"),
    }
}

// The camera that starts the session answers with ProvideOfferResponse
// and its session ID; when the camera cannot start one, the answer is a
// FAILURE status and no session is left behind.
// req: APP-11.4.3.1-001, APP-11.4.3.1-002
#[test]
fn provide_offer_answers_with_the_session_or_failure() {
    // ProvideOffer is a large message: TCP.
    let mut cfg = NodeConfig::new("eth0");
    cfg.tcp = Some(64_000);
    let mut w = World::configured(
        CommissioningFlow::Standard,
        cfg,
        MemoryStore::default(),
        Instant::now(),
    );
    let a = w.admin();
    w.commission(a, NODE);
    let c = w.case_tcp(a, NODE).expect("CASE over TCP");
    let d = Device::new()
        .with_camera_av_stream_management(avsm::Config::full())
        .with_webrtc_provider(ProviderConfig::new(2))
        .following_reports();
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"cam", e, now).unwrap();
    w.node.take_effects();
    // An audio stream for the session.
    let r = run(
        &mut w,
        a,
        c,
        n,
        avsm::ID,
        avsm::cmd::AUDIO_STREAM_ALLOCATE,
        vec![
            ctx(0, Value::Unsigned(LIVE_VIEW)),
            ctx(1, Value::Unsigned(0)),
            ctx(2, Value::Unsigned(1)),
            ctx(3, Value::Unsigned(48_000)),
            ctx(4, Value::Unsigned(64_000)),
            ctx(5, Value::Unsigned(16)),
        ],
        avsm::cmd::AUDIO_STREAM_ALLOCATE_RESPONSE,
        Ok(()),
    );
    let InvokeResponse::Command(d) = r else {
        panic!("{r:?}")
    };
    let stream = support::field(d.fields.as_ref().unwrap(), 0)
        .cloned()
        .expect("AudioStreamID");
    let offer = || {
        vec![
            ctx(0, Value::Null),
            ctx(1, Value::Utf8("v=0".into())),
            ctx(2, Value::Unsigned(LIVE_VIEW)),
            ctx(3, Value::Unsigned(1)),
            ctx(0x0B, Value::Array(vec![Element::anonymous(stream.clone())])),
        ]
    };
    // The camera could not start the session.
    let r = run(
        &mut w,
        a,
        c,
        n,
        webrtc::PROVIDER_ID,
        PROVIDE_OFFER,
        offer(),
        PROVIDE_OFFER_RESPONSE,
        Err(Status::FAILURE),
    );
    assert_eq!(support::status(&r).status, Status::FAILURE);
    assert_eq!(sessions(&mut w, a, c, n), 0);
    // It could.
    let r = run(
        &mut w,
        a,
        c,
        n,
        webrtc::PROVIDER_ID,
        PROVIDE_OFFER,
        offer(),
        PROVIDE_OFFER_RESPONSE,
        Ok(()),
    );
    let InvokeResponse::Command(d) = r else {
        panic!("{r:?}")
    };
    assert_eq!(d.path.command, Some(PROVIDE_OFFER_RESPONSE));
    assert!(support::field(d.fields.as_ref().unwrap(), 0).is_some());
    assert_eq!(sessions(&mut w, a, c, n), 1);
}
