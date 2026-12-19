//! The provisional Metadata features of the camera transports, WebRTC
//! Transport Provider (App 11.5.4.1) and Push AV Stream Transport (App
//! 11.7.6.2), over the wire: which metadata fields a request must carry
//! and which it may leave out.

#![cfg(feature = "provisional")]

mod support;

use std::sync::Arc;

use support::NODE;
use support::wire::*;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::Device;
use weft_node::app::push_av::{
    self as pav, CmafOptions, ContainerOptions, NamedStream, TlsEndpoint, TransportOptions,
    TriggerOptions, TriggerType,
};
use weft_node::app::webrtc::{self, ProviderConfig};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn setup() -> T {
    let mut cfg = weft_node::runtime::Config::new("eth0");
    // The camera commands are Large Messages: CASE over TCP.
    cfg.tcp = Some(weft_message::layer::DEFAULT_MAX_TCP_MESSAGE_SIZE);
    cfg.root.tls = Some(Default::default());
    cfg.root.time_sync = Some(weft_node::clusters::time_synchronization::Config {
        time_sync_client: true,
        ..Default::default()
    });
    let mut w = World::configured(
        CommissioningFlow::Standard,
        cfg,
        weft_node::runtime::MemoryStore::default(),
        std::time::Instant::now(),
    );
    let a = w.admin();
    let _ = w.commission(a, NODE);
    let c = w.case_tcp(a, NODE).expect("CASE over TCP");
    let mut provider = ProviderConfig::new(2);
    provider.metadata = true;
    let mut push = pav::Config::new(Arc::new(|_, _| TlsEndpoint::Valid));
    push.metadata = true;
    let d = Device::new()
        .with_camera_av_stream_management(weft_node::app::camera_av_stream::Config::full())
        .with_webrtc_provider(provider)
        .with_push_av_stream_transport(push);
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"cam", e, now).unwrap();
    w.node.take_effects();
    T { w, a, c, n }
}

fn ctx(tag: u8, v: Value) -> Element {
    Element::new(Tag::Context(tag), v)
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

impl T {
    fn invoke(&mut self, cl: u32, command: u32, fields: Vec<Element>) -> StatusIB {
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self
            .w
            .invoke_at(a, c, n, cl, command, Value::Structure(fields), None)
            .expect("response");
        support::status(&r)
    }
}

fn options() -> TransportOptions {
    TransportOptions {
        stream_usage: 1,
        tls_endpoint: 1,
        url: "https://ingest.example.org/cam/".into(),
        trigger: TriggerOptions {
            trigger_type: TriggerType::Command,
            motion_zones: None,
            motion_sensitivity: None,
            motion_time_control: None,
            max_pre_roll_len: Some(0),
        },
        ingest_method: pav::INGEST_CMAF,
        container: ContainerOptions {
            container_type: pav::CONTAINER_CMAF,
            cmaf: Some(CmafOptions::recommended(pav::CMAF_INTERFACE_1)),
        },
        expiry_time: None,
        video_streams: vec![NamedStream {
            name: "video".into(),
            id: 1,
        }],
        audio_streams: Vec::new(),
    }
}

// With the Push AV Metadata feature, a transport's MetadataEnabled and
// a manual trigger's UserDefined are optional: requests without them
// pass field validation and reach the cluster's own checks (here the
// unknown time).
// req: APP-11.7.7.10.6-001, APP-11.7.10.1.2-021
#[test]
fn push_metadata_fields_are_optional() {
    let mut t = setup();
    let fm = t.w.read_at(t.a, t.c, t.n, pav::ID, FEATURE_MAP).unwrap();
    assert_eq!(fm, u(pav::feature::METADATA.into()));
    let o = options();
    assert!(!o.container.cmaf.as_ref().unwrap().metadata_enabled);
    let st = t.invoke(
        pav::ID,
        pav::cmd::ALLOCATE_PUSH_TRANSPORT,
        vec![ctx(0, o.encode())],
    );
    assert_eq!(st, StatusIB::cluster(pav::code::INVALID_TIME));
    let st = t.invoke(
        pav::ID,
        pav::cmd::MANUALLY_TRIGGER_TRANSPORT,
        vec![ctx(0, u(3)), ctx(1, u(0))],
    );
    assert_eq!(st, StatusIB::cluster(pav::code::INVALID_TIME));
    // Present, the field is checked against its type.
    let st = t.invoke(
        pav::ID,
        pav::cmd::MANUALLY_TRIGGER_TRANSPORT,
        vec![
            ctx(0, u(3)),
            ctx(1, u(0)),
            ctx(3, Value::Bytes(vec![0; 257])),
        ],
    );
    assert_eq!(st.status, Status::CONSTRAINT_ERROR);
}

// With the WebRTC Provider Metadata feature, a new session must say
// whether metadata is on: SolicitOffer, and ProvideOffer for a new
// session, without MetadataEnabled are INVALID_COMMAND. A ProvideOffer
// for an existing session does not carry it.
// req: APP-11.5.6.1.7-001, APP-11.5.6.1.10-027
#[test]
fn webrtc_metadata_enabled_is_required_for_new_sessions() {
    let mut t = setup();
    let fm =
        t.w.read_at(t.a, t.c, t.n, webrtc::PROVIDER_ID, FEATURE_MAP)
            .unwrap();
    assert_eq!(fm, u(webrtc::provider_feature::METADATA.into()));
    let st = t.invoke(
        webrtc::PROVIDER_ID,
        webrtc::cmd::SOLICIT_OFFER,
        vec![ctx(0, u(3)), ctx(1, u(2))],
    );
    assert_eq!(st.status, Status::INVALID_COMMAND);
    let st = t.invoke(
        webrtc::PROVIDER_ID,
        webrtc::cmd::PROVIDE_OFFER,
        vec![
            ctx(0, Value::Null),
            ctx(1, Value::Utf8("v=0".into())),
            ctx(2, u(3)),
            ctx(3, u(2)),
        ],
    );
    assert_eq!(st.status, Status::INVALID_COMMAND);
    // A re-offer: the field is not wanted, the unknown session is.
    let st = t.invoke(
        webrtc::PROVIDER_ID,
        webrtc::cmd::PROVIDE_OFFER,
        vec![ctx(0, u(9)), ctx(1, Value::Utf8("v=0".into()))],
    );
    assert_eq!(st.status, Status::NOT_FOUND);
}
