//! The camera transports, WebRTC Transport Provider and Requestor (App
//! 11.5, 11.6) and Push AV Stream Transport (App 11.7), on an
//! application endpoint, end to end: what a client reads, the commands
//! a transport without large messages carries, and what the application
//! reports of the camera.

mod support;

use std::sync::Arc;

use support::NODE;
use support::wire::*;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::Device;
use weft_node::app::camera::Activity;
use weft_node::app::push_av::{self as pav, TlsEndpoint};
use weft_node::app::webrtc::{self, ProviderConfig, Session};
use weft_node::runtime::ExposeError;
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const FEATURE_MAP: u32 = 0xFFFC;
const CLUSTER_REVISION: u32 = 0xFFFD;

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
    fabric: u8,
}

fn device() -> Device {
    Device::new()
        .with_camera_av_stream_management(weft_node::app::camera_av_stream::Config::full())
        .with_webrtc_provider(ProviderConfig::new(2))
        .with_webrtc_requestor()
        .with_push_av_stream_transport(pav::Config::new(Arc::new(|_, _| TlsEndpoint::Valid)))
}

fn setup() -> T {
    // TLS Client Management on the root node, which Push AV Stream
    // Transport needs.
    let mut cfg = weft_node::runtime::Config::new("eth0");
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
    let (fabric, c) = w.commission(a, NODE);
    let (_, clusters) = w.node.device(device()).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"cam", e, now).unwrap();
    w.node.take_effects();
    T { w, a, c, n, fabric }
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

impl T {
    fn rd(&mut self, cl: u32, at: u32) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, cl, at).expect("readable")
    }

    fn invoke(&mut self, cl: u32, command: u32, fields: Vec<Element>) -> StatusIB {
        let (a, c, n) = (self.a, self.c, self.n);
        let r = self
            .w
            .invoke_at(a, c, n, cl, command, Value::Structure(fields), None)
            .expect("response");
        support::status(&r)
    }

    fn activity(&mut self, a: Activity) -> Result<(), ExposeError> {
        let now = self.w.now;
        self.w.node.camera_activity(b"cam", a, now)
    }
}

// The clusters as a client reads them: revision 2, no features, no
// sessions or transports yet, and CMAF with CMAFIngest supported.
// req: APP-11.5.1-001, APP-11.5.4-001, APP-11.5.5.1-001, APP-11.6.1-001, APP-11.6.4.1-001, APP-11.7.3-001, APP-11.7.6-001, APP-11.7.9.1-001, APP-11.7.9.1-002, APP-11.7.9.2-001
#[test]
fn what_a_client_reads() {
    let mut t = setup();
    for cl in [webrtc::PROVIDER_ID, webrtc::REQUESTOR_ID, pav::ID] {
        assert_eq!(t.rd(cl, CLUSTER_REVISION), u(2));
        assert_eq!(t.rd(cl, FEATURE_MAP), u(0));
    }
    assert_eq!(
        t.rd(webrtc::PROVIDER_ID, webrtc::attr::CURRENT_SESSIONS),
        Value::Array(vec![])
    );
    assert_eq!(
        t.rd(webrtc::REQUESTOR_ID, webrtc::attr::CURRENT_SESSIONS),
        Value::Array(vec![])
    );
    assert_eq!(
        t.rd(pav::ID, pav::attr::CURRENT_CONNECTIONS),
        Value::Array(vec![])
    );
    assert_eq!(
        t.rd(pav::ID, pav::attr::SUPPORTED_FORMATS),
        Value::Array(vec![Element::anonymous(Value::Structure(vec![
            Element::new(Tag::Context(0), u(0)),
            Element::new(Tag::Context(1), u(0)),
        ]))])
    );
}

// Without the time known, a transport cannot be set Active or triggered
// (InvalidTime); an unknown transport is NOT_FOUND to Deallocate.
// req: APP-11.7.10.1.2-009, APP-11.7.10.1.2-016, APP-11.7.10.1.2-022
#[test]
fn push_commands_over_the_wire() {
    let mut t = setup();
    let st = t.invoke(
        pav::ID,
        pav::cmd::SET_TRANSPORT_STATUS,
        vec![
            Element::new(Tag::Context(0), Value::Null),
            Element::new(Tag::Context(1), u(0)),
        ],
    );
    assert_eq!(st, StatusIB::cluster(pav::code::INVALID_TIME));
    // Inactive needs no time: nothing of the fabric's to set.
    let st = t.invoke(
        pav::ID,
        pav::cmd::SET_TRANSPORT_STATUS,
        vec![
            Element::new(Tag::Context(0), Value::Null),
            Element::new(Tag::Context(1), u(1)),
        ],
    );
    assert_eq!(st, StatusIB::SUCCESS);
    let st = t.invoke(
        pav::ID,
        pav::cmd::MANUALLY_TRIGGER_TRANSPORT,
        vec![
            Element::new(Tag::Context(0), u(3)),
            Element::new(Tag::Context(1), u(0)),
        ],
    );
    assert_eq!(st, StatusIB::cluster(pav::code::INVALID_TIME));
    let st = t.invoke(
        pav::ID,
        pav::cmd::DEALLOCATE_PUSH_TRANSPORT,
        vec![Element::new(Tag::Context(0), u(3))],
    );
    assert_eq!(st.status, Status::NOT_FOUND);
}

// A session the application opened as a Requestor's client shows in
// the Requestor's CurrentSessions, to its own fabric, until the
// application ends it; motion and standby reach their clusters.
// req: APP-11.6.4.1-001
#[test]
fn what_the_application_reports() {
    let mut t = setup();
    let session = Session {
        id: 12,
        fabric: t.fabric,
        peer_node: 0x55,
        peer_endpoint: 1,
        stream_usage: 3,
        metadata: false,
        video: vec![1],
        audio: vec![],
    };
    t.activity(Activity::RequestorSessionOpened {
        session: session.clone(),
        solicited: false,
    })
    .unwrap();
    assert!(matches!(
        t.activity(Activity::RequestorSessionOpened {
            session,
            solicited: false
        }),
        Err(ExposeError::InvalidValue)
    ));
    let s = t.rd(webrtc::REQUESTOR_ID, webrtc::attr::CURRENT_SESSIONS);
    let Value::Array(l) = &s else { panic!("{s:?}") };
    assert_eq!(l.len(), 1);
    let field = |tag: u8| {
        let Value::Structure(m) = &l[0].value else {
            panic!()
        };
        m.iter()
            .find(|e| e.tag == Tag::Context(tag))
            .map(|e| e.value.clone())
    };
    assert_eq!(field(0), Some(u(12)));
    assert_eq!(field(1), Some(u(0x55)));
    assert_eq!(field(0xFE), Some(u(t.fabric.into())));
    t.activity(Activity::RequestorSessionEnded {
        fabric: t.fabric,
        session: 12,
    })
    .unwrap();
    assert_eq!(
        t.rd(webrtc::REQUESTOR_ID, webrtc::attr::CURRENT_SESSIONS),
        Value::Array(vec![])
    );
    t.activity(Activity::Motion { zone: None }).unwrap();
    t.activity(Activity::Standby(true)).unwrap();
    assert!(matches!(
        t.activity(Activity::ProviderSessionEnded { session: 3 }),
        Err(ExposeError::InvalidValue)
    ));
    assert!(matches!(
        t.activity(Activity::ChimeFinished),
        Err(ExposeError::InvalidValue)
    ));
}
