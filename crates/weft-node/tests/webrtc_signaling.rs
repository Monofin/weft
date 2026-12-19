//! Commands the node sends to the peer of a WebRTC session (App 11.4.3.1),
//! end to end: the camera's Answer and End to its Requestor, a
//! controller's EndSession to a remote camera, over CASE sessions on TCP
//! the node sets up itself when it has none, and the generic facility
//! behind them, `Node::invoke_peer`.

mod support;

use std::sync::{Arc, Mutex};
use std::time::Instant;

use support::wire::*;
use support::{ADMIN, NODE};
use weft_im::acl::{AuthMode, Entry};
use weft_im::engine::client::{ClientEvent, Interaction};
use weft_im::engine::model::{Cluster, ClusterServer, Endpoint, Invoked, Request};
use weft_im::model::cluster::{ClusterInstance, InstanceConfig, Privilege};
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::Device;
use weft_node::app::camera::Activity;
use weft_node::app::camera_av_stream as avsm;
use weft_node::app::webrtc::{
    self, EndReason, IceCandidate, ProviderConfig, ProviderSignal, RequestorSignal, Session,
    requestor_cmd,
};
use weft_node::runtime::{
    Config as NodeConfig, ExposeError, MemoryStore, PeerCommand, PeerConnect, PeerOrigin,
    PeerOutcome,
};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const LIVE_VIEW: u64 = 3;
/// The admin's endpoint with its WebRTC clusters.
const PEER_EP: u16 = 1;

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

/// What the admin's WebRTC clusters were sent, and how they answer.
#[derive(Default)]
struct Seen {
    commands: Vec<(u32, u32, Value)>,
    refuse: Option<Status>,
}

struct Recorder(u32, Arc<Mutex<Seen>>);

impl ClusterServer for Recorder {
    fn read(&self, _: &Request<'_>, _: u32) -> Result<Value, Status> {
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    }

    fn invoke(&mut self, _: &mut Request<'_>, command: u32, f: &Value) -> Invoked {
        let mut s = self.1.lock().unwrap();
        s.commands.push((self.0, command, f.clone()));
        if let Some(st) = s.refuse {
            return Invoked::Status(StatusIB::new(st));
        }
        if self.0 == webrtc::PROVIDER_ID && command == webrtc::cmd::PROVIDE_OFFER {
            return Invoked::Response(
                webrtc::cmd::PROVIDE_OFFER_RESPONSE,
                Value::Structure(vec![ctx(0, u(7))]),
            );
        }
        Invoked::Status(StatusIB::new(Status::SUCCESS))
    }
}

struct T {
    w: World,
    a: usize,
    /// The admin's CASE session with the node over UDP.
    c: SessionHandle,
    fabric: u8,
    n: u16,
    seen: Arc<Mutex<Seen>>,
}

/// A node with a camera (one session at most) and a Requestor, and an
/// admin that plays both WebRTC clusters on its endpoint 1, open to the
/// node.
fn setup() -> T {
    let mut cfg = NodeConfig::new("eth0");
    cfg.tcp = Some(64_000);
    let mut w = World::configured(
        CommissioningFlow::Standard,
        cfg,
        MemoryStore::default(),
        Instant::now(),
    );
    let a = w.admin();
    let (fabric, c) = w.commission(a, NODE);
    let d = Device::new()
        .with_camera_av_stream_management(avsm::Config::full())
        .with_webrtc_provider(ProviderConfig::new(1))
        .with_webrtc_requestor();
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"cam", e, now).unwrap();
    w.node.take_effects();

    let seen = Arc::new(Mutex::new(Seen::default()));
    let ad = &mut w.admins[a];
    let mut ep = Endpoint::default();
    for (id, def) in [
        (webrtc::PROVIDER_ID, &webrtc::PROVIDER_DEF),
        (webrtc::REQUESTOR_ID, &webrtc::REQUESTOR_DEF),
    ] {
        ep.clusters.insert(
            id,
            Cluster {
                instance: ClusterInstance::new(def, &InstanceConfig::default(), 0).unwrap(),
                server: Some(Box::new(Recorder(id, seen.clone()))),
            },
        );
    }
    ad.im.model.endpoints.insert(PEER_EP, ep);
    ad.im.access_control.state.acl.push(Entry {
        fabric_index: 1,
        privilege: Privilege::Operate,
        auth_mode: AuthMode::Case,
        subjects: vec![NODE],
        targets: Vec::new(),
        auxiliary: None,
    });
    T {
        w,
        a,
        c,
        fabric,
        n,
        seen,
    }
}

impl T {
    /// Invokes a command of the camera endpoint over session `c`,
    /// completing any the node hands to the application, and gives the
    /// answer.
    fn call(&mut self, c: SessionHandle, cluster: u32, command: u32, f: Vec<Element>) -> Value {
        let (a, n) = (self.a, self.n);
        let i = self.w.start_invoke_at(
            a,
            c,
            n,
            cluster,
            command,
            Value::Structure(f),
            Some(command + 1),
        );
        let now = self.w.now;
        for (_, cmd) in self.w.node.take_commands() {
            self.w
                .node
                .complete_command(cmd.ticket, Ok(()), now)
                .unwrap();
        }
        self.w.pump();
        let r = answers(&mut self.w, a, i);
        match &r[..] {
            [InvokeResponse::Command(d)] => d.fields.clone().unwrap(),
            r => panic!("{r:?}"),
        }
    }

    /// An audio stream for live view.
    fn audio_stream(&mut self, c: SessionHandle) -> Value {
        let r = self.call(
            c,
            avsm::ID,
            avsm::cmd::AUDIO_STREAM_ALLOCATE,
            vec![
                ctx(0, u(LIVE_VIEW)),
                ctx(1, u(0)),
                ctx(2, u(1)),
                ctx(3, u(48_000)),
                ctx(4, u(64_000)),
                ctx(5, u(16)),
            ],
        );
        support::field(&r, 0).cloned().expect("AudioStreamID")
    }

    /// A session of the camera with the admin, opened by its ProvideOffer
    /// over the TCP session `t`: its ID.
    fn offer(&mut self, t: SessionHandle, stream: &Value) -> u16 {
        let r = self.call(
            t,
            webrtc::PROVIDER_ID,
            webrtc::cmd::PROVIDE_OFFER,
            vec![
                ctx(0, Value::Null),
                ctx(1, Value::Utf8("v=0 offer".into())),
                ctx(2, u(LIVE_VIEW)),
                ctx(3, u(PEER_EP.into())),
                ctx(0x0B, Value::Array(vec![Element::anonymous(stream.clone())])),
            ],
        );
        let id = support::field(&r, 0).cloned();
        match id {
            Some(Value::Unsigned(i)) => i as u16,
            v => panic!("{v:?}"),
        }
    }

    fn sessions(&mut self, cluster: u32) -> usize {
        let (a, c, n) = (self.a, self.c, self.n);
        match self
            .w
            .read_at(a, c, n, cluster, webrtc::attr::CURRENT_SESSIONS)
            .unwrap()
        {
            Value::Array(l) => l.len(),
            v => panic!("{v:?}"),
        }
    }

    fn seen(&self) -> Vec<(u32, u32, Value)> {
        std::mem::take(&mut self.seen.lock().unwrap().commands)
    }

    /// A Requestor session of the node with a remote camera, `peer`.
    fn requestor_session(&mut self, id: u16, peer: u64) {
        let now = self.w.now;
        self.w
            .node
            .camera_activity(
                b"cam",
                Activity::RequestorSessionOpened {
                    session: Session {
                        id,
                        fabric: self.fabric,
                        peer_node: peer,
                        peer_endpoint: PEER_EP,
                        stream_usage: LIVE_VIEW as u8,
                        metadata: false,
                        video: vec![],
                        audio: vec![1],
                    },
                    solicited: false,
                },
                now,
            )
            .unwrap();
    }

    /// The node's TCP connection to the admin, as the application opens
    /// it when the node asks.
    fn connect_to_admin(&mut self) {
        let now = self.w.now;
        let addr = self.w.admins[self.a].addr;
        let theirs = self
            .w
            .node
            .peer_tcp_connected(self.fabric, ADMIN, addr, now)
            .unwrap();
        let mine = self.w.admins[self.a]
            .sm
            .accept_connection(node_addr(), now)
            .unwrap();
        self.w.tcp.push((self.a, mine, theirs));
        self.w.pump();
    }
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

fn status(s: Status) -> PeerOutcome {
    PeerOutcome::Status(StatusIB::new(s))
}

// The camera follows its ProvideOfferResponse with its SDP Answer, sent
// as the Requestor's Answer command to the session's peer node and
// endpoint, over the TCP session the Large Message needs; the trickled
// candidates go the same way, and the peer's status is the outcome.
// req: APP-11.4.3.1-003
#[test]
fn the_camera_answers_its_peer() {
    let mut t = setup();
    let a = t.a;
    let tcp = t.w.case_tcp(a, NODE).expect("CASE over TCP");
    let stream = t.audio_stream(t.c);
    let s = t.offer(tcp, &stream);
    let now = t.w.now;
    let id =
        t.w.node
            .webrtc_provider_send(
                b"cam",
                s,
                ProviderSignal::Answer {
                    sdp: "v=0 answer".into(),
                },
                now,
            )
            .unwrap();
    t.w.pump();
    assert_eq!(
        t.seen(),
        vec![(
            webrtc::REQUESTOR_ID,
            requestor_cmd::ANSWER,
            Value::Structure(vec![
                ctx(0, u(s.into())),
                ctx(1, Value::Utf8("v=0 answer".into()))
            ])
        )]
    );
    let origin = PeerOrigin::Cluster {
        endpoint: t.n,
        cluster: webrtc::PROVIDER_ID,
    };
    assert_eq!(
        t.w.node.take_peer_outcomes(),
        vec![(id, origin, status(Status::SUCCESS))]
    );
    // Nothing had to be asked of the application: the session was there.
    assert!(t.w.node.take_peer_connects().is_empty());

    // Candidates; the peer refuses them.
    t.seen.lock().unwrap().refuse = Some(Status::NOT_FOUND);
    let c = IceCandidate {
        candidate: "candidate:1 1 UDP 1 10.0.0.1 9 typ host".into(),
        sdp_mid: None,
        sdp_m_line_index: Some(0),
    };
    let id =
        t.w.node
            .webrtc_provider_send(b"cam", s, ProviderSignal::Candidates(vec![c]), now)
            .unwrap();
    t.w.pump();
    let seen = t.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].1, requestor_cmd::ICE_CANDIDATES);
    let Some(Value::Array(l)) = support::field(&seen[0].2, 1).cloned() else {
        panic!("{seen:?}")
    };
    assert_eq!(
        l[0].value,
        Value::Structure(vec![
            ctx(
                0,
                Value::Utf8("candidate:1 1 UDP 1 10.0.0.1 9 typ host".into())
            ),
            ctx(1, Value::Null),
            ctx(2, u(0)),
        ])
    );
    assert_eq!(
        t.w.node.take_peer_outcomes(),
        vec![(id, origin, status(Status::NOT_FOUND))]
    );
    // A session the camera does not have.
    assert!(matches!(
        t.w.node.webrtc_provider_send(
            b"cam",
            s.wrapping_add(1),
            ProviderSignal::Answer { sdp: "x".into() },
            now
        ),
        Err(ExposeError::InvalidValue)
    ));
}

// When the camera ends a session it sends the Requestor's End to the
// peer: one it has no resources for (the node does so by itself), and
// one the application ends, which leaves CurrentSessions.
// req: APP-11.4.3.1-005
#[test]
fn the_camera_ends_sessions() {
    let mut t = setup();
    let a = t.a;
    let tcp = t.w.case_tcp(a, NODE).expect("CASE over TCP");
    let stream = t.audio_stream(t.c);
    let s = t.offer(tcp, &stream);
    t.seen();
    // A second session, beyond the one the camera can carry: answered,
    // then ended at once with OutOfResources.
    let r = t.call(
        tcp,
        webrtc::PROVIDER_ID,
        webrtc::cmd::SOLICIT_OFFER,
        vec![
            ctx(0, u(LIVE_VIEW)),
            ctx(1, u(PEER_EP.into())),
            ctx(9, Value::Array(vec![Element::anonymous(stream.clone())])),
        ],
    );
    let Some(Value::Unsigned(second)) = support::field(&r, 0).cloned() else {
        panic!("{r:?}")
    };
    t.w.pump();
    assert_eq!(
        t.seen(),
        vec![(
            webrtc::REQUESTOR_ID,
            requestor_cmd::END,
            Value::Structure(vec![
                ctx(0, u(second)),
                ctx(1, u(EndReason::OutOfResources as u64))
            ])
        )]
    );
    let out = t.w.node.take_peer_outcomes();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].2, status(Status::SUCCESS));
    assert_eq!(t.sessions(webrtc::PROVIDER_ID), 1);

    // The application ends the first.
    let now = t.w.now;
    t.w.node
        .webrtc_provider_send(b"cam", s, ProviderSignal::End(EndReason::UserHangup), now)
        .unwrap();
    t.w.pump();
    assert_eq!(
        t.seen(),
        vec![(
            webrtc::REQUESTOR_ID,
            requestor_cmd::END,
            Value::Structure(vec![
                ctx(0, u(s.into())),
                ctx(1, u(EndReason::UserHangup as u64))
            ])
        )]
    );
    assert_eq!(t.sessions(webrtc::PROVIDER_ID), 0);
}

// A controller ending its session with a camera sends EndSession to it.
// The node has no session on TCP with the camera, so it asks the
// application for a connection, sets up CASE over it, and only then
// sends; the session leaves the Requestor's CurrentSessions. Later
// commands, the application's too, use the session it now has.
// req: APP-11.4.3.1-004
#[test]
fn the_controller_ends_its_session() {
    let mut t = setup();
    t.requestor_session(9, ADMIN);
    let now = t.w.now;
    let id =
        t.w.node
            .webrtc_requestor_send(
                b"cam",
                t.fabric,
                9,
                RequestorSignal::End(EndReason::UserHangup),
                now,
            )
            .unwrap();
    t.w.pump();
    assert_eq!(t.sessions(webrtc::REQUESTOR_ID), 0);
    // Not over the UDP session the admin opened: a Large Message.
    assert!(t.seen().is_empty());
    assert_eq!(
        t.w.node.take_peer_connects(),
        vec![PeerConnect {
            fabric: t.fabric,
            node: ADMIN,
            tcp: true
        }]
    );
    t.connect_to_admin();
    assert_eq!(
        t.seen(),
        vec![(
            webrtc::PROVIDER_ID,
            webrtc::cmd::END_SESSION,
            Value::Structure(vec![ctx(0, u(9)), ctx(1, u(EndReason::UserHangup as u64))])
        )]
    );
    assert_eq!(
        t.w.node.take_peer_outcomes(),
        vec![(
            id,
            PeerOrigin::Cluster {
                endpoint: t.n,
                cluster: webrtc::REQUESTOR_ID
            },
            status(Status::SUCCESS)
        )]
    );
    // The answer to a camera's Offer goes over the session now there.
    t.requestor_session(10, ADMIN);
    t.w.node
        .webrtc_requestor_send(
            b"cam",
            t.fabric,
            10,
            RequestorSignal::Answer { sdp: "a".into() },
            now,
        )
        .unwrap();
    t.w.pump();
    assert!(t.w.node.take_peer_connects().is_empty());
    let seen = t.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].1, webrtc::cmd::PROVIDE_ANSWER);
    t.w.node.take_peer_outcomes();
    // The same facility, for the application: a command with a response
    // command has the response's fields as its outcome.
    let cmd = PeerCommand {
        fabric: t.fabric,
        node: ADMIN,
        endpoint: PEER_EP,
        cluster: webrtc::PROVIDER_ID,
        command: webrtc::cmd::PROVIDE_OFFER,
        fields: Value::Structure(vec![
            ctx(0, Value::Null),
            ctx(1, Value::Utf8("v=0".into())),
            ctx(2, u(LIVE_VIEW)),
            ctx(3, u(2)),
        ]),
        response: Some(webrtc::cmd::PROVIDE_OFFER_RESPONSE),
        large: true,
        timed: None,
    };
    let id = t.w.node.invoke_peer(cmd, now).unwrap();
    t.w.pump();
    assert!(t.w.node.take_peer_connects().is_empty());
    assert_eq!(t.seen().len(), 1);
    assert_eq!(
        t.w.node.take_peer_outcomes(),
        vec![(
            id,
            PeerOrigin::Application,
            PeerOutcome::Response(Value::Structure(vec![ctx(0, u(7))]))
        )]
    );
}

// A peer that cannot be reached: the command fails, and a session of
// another fabric is not the controller's to signal.
// req: APP-11.4.3.1-004
#[test]
fn an_unreachable_camera() {
    let mut t = setup();
    t.requestor_session(4, 0x55);
    let now = t.w.now;
    let id =
        t.w.node
            .webrtc_requestor_send(
                b"cam",
                t.fabric,
                4,
                RequestorSignal::End(EndReason::UserHangup),
                now,
            )
            .unwrap();
    let ask = t.w.node.take_peer_connects();
    assert_eq!(
        ask,
        vec![PeerConnect {
            fabric: t.fabric,
            node: 0x55,
            tcp: true
        }]
    );
    t.w.node.peer_unreachable(t.fabric, 0x55, now).unwrap();
    let out = t.w.node.take_peer_outcomes();
    assert_eq!(out.len(), 1);
    assert_eq!((out[0].0, &out[0].2), (id, &PeerOutcome::Failed));
    assert!(matches!(
        t.w.node.webrtc_requestor_send(
            b"cam",
            t.fabric + 1,
            4,
            RequestorSignal::End(EndReason::UserHangup),
            now
        ),
        Err(ExposeError::InvalidValue)
    ));
}

// A signal outside its command's constraints is not sent: no candidates,
// an empty SDPMid, more than ten ICE servers, an unknown transport policy.
// req: APP-11.6.5.1-001, APP-11.6.5.1.4-001, APP-11.6.5.1.4-005
#[test]
fn unsound_signals_are_refused() {
    let mut t = setup();
    let a = t.a;
    let tcp = t.w.case_tcp(a, NODE).expect("CASE over TCP");
    let stream = t.audio_stream(t.c);
    let s = t.offer(tcp, &stream);
    t.requestor_session(9, ADMIN);
    t.seen();
    let now = t.w.now;
    let empty_mid = IceCandidate {
        candidate: "candidate:1 1 UDP 1 10.0.0.1 9 typ host".into(),
        sdp_mid: Some(String::new()),
        sdp_m_line_index: None,
    };
    let server = webrtc::IceServer {
        urls: vec!["stun:stun.example.org".into()],
        username: None,
        credential: None,
        caid: None,
    };
    for bad in [
        ProviderSignal::Candidates(vec![]),
        ProviderSignal::Candidates(vec![empty_mid.clone()]),
        ProviderSignal::Offer {
            sdp: "v=0".into(),
            ice_servers: Some(vec![server.clone(); 11]),
            ice_transport_policy: None,
        },
        ProviderSignal::Offer {
            sdp: "v=0".into(),
            ice_servers: None,
            ice_transport_policy: Some("everything".into()),
        },
    ] {
        assert!(matches!(
            t.w.node.webrtc_provider_send(b"cam", s, bad, now),
            Err(ExposeError::InvalidValue)
        ));
    }
    for bad in [
        RequestorSignal::Candidates(vec![]),
        RequestorSignal::Candidates(vec![empty_mid]),
    ] {
        assert!(matches!(
            t.w.node
                .webrtc_requestor_send(b"cam", t.fabric, 9, bad, now),
            Err(ExposeError::InvalidValue)
        ));
    }
    t.w.pump();
    assert!(t.seen().is_empty());
    assert!(t.w.node.take_peer_outcomes().is_empty());
    // Within bounds it goes.
    t.w.node
        .webrtc_provider_send(
            b"cam",
            s,
            ProviderSignal::Offer {
                sdp: "v=0".into(),
                ice_servers: Some(vec![server; 10]),
                ice_transport_policy: Some("relay".into()),
            },
            now,
        )
        .unwrap();
    t.w.pump();
    assert_eq!(t.seen().len(), 1);
}
