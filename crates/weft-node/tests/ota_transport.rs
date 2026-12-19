//! OTA Software Update and BDX transport rules (Core 11.20.3, 11.22.4):
//! block sizes over TCP, BDX only with reliability, and the requestor
//! moving on to another provider after a failed query without breaking
//! the query timing rules.

mod support;

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use support::wire::*;
use support::*;
use weft_im::acl::{AuthMode, Entry};
use weft_im::engine::model::{Cluster, ClusterServer, Endpoint, Invoked, Request};
use weft_im::model::cluster::{ClusterInstance, InstanceConfig, Privilege};
use weft_im::*;
use weft_message::status::{StatusReport, opcode as sc};
use weft_message::{Event, ExchangeHandle, Outgoing, ProtocolId, Received, SessionHandle};
use weft_node::bdx::{
    self, Answer, Bytes, Collect, Control, Init, Message, Sink, Source, Transfer, TransferEvent,
};
use weft_node::clusters::ota_provider::{self as prov, MemoryImage, OfferedImage, QueryStatus};
use weft_node::clusters::ota_requestor::{self as req, Platform, attr};
use weft_node::ota_image::{self, ImageHeader};
use weft_node::runtime::{Config as NodeConfig, MemoryStore};
use weft_onboarding::CommissioningFlow;
use weft_session::SessionEvent;
use weft_tlv::{Element, Value};

const DESIGNATOR: &[u8] = b"ota-FFF1-8000-00000009.bin";

fn image(version: u32, n: usize) -> Vec<u8> {
    let header = ImageHeader {
        vendor_id: 0xFFF1,
        product_id: 0x8000,
        software_version: version,
        software_version_string: format!("0.{version}"),
        payload_size: 0,
        min_applicable_version: None,
        max_applicable_version: None,
        release_notes_url: None,
        image_digest_type: 1,
        image_digest: Vec::new(),
    };
    let payload: Vec<u8> = (0..n).map(|i| (i * 31 + 5) as u8).collect();
    ota_image::build(header, &payload).unwrap()
}

/// BDX and status report messages the admin received.
fn inbox(w: &mut World, a: usize) -> Vec<Received> {
    let mut out = Vec::new();
    w.admins[a].events.retain(|e| match e {
        SessionEvent::Layer(Event::Message(r))
            if r.protocol == ProtocolId::BDX || r.protocol == ProtocolId::SECURE_CHANNEL =>
        {
            out.push(r.clone());
            false
        }
        _ => true,
    });
    out
}

/// The admin's end of a transfer.
struct Far {
    x: ExchangeHandle,
    t: Transfer,
    queue: VecDeque<bdx::Outgoing>,
    seen: Vec<Received>,
}

impl Far {
    fn new(x: ExchangeHandle, t: Transfer, first: Vec<bdx::Outgoing>) -> Self {
        Self {
            x,
            t,
            queue: first.into(),
            seen: Vec::new(),
        }
    }

    fn flush(&mut self, w: &mut World, a: usize) {
        let now = w.now;
        while let Some(o) = self.queue.front() {
            let (p, op, payload) = match o {
                bdx::Outgoing::Bdx(m) => (ProtocolId::BDX, m.opcode(), m.encode()),
                bdx::Outgoing::Status(r) => {
                    (ProtocolId::SECURE_CHANNEL, sc::STATUS_REPORT, r.encode())
                }
            };
            let r = w.admins[a].sm.layer().send(
                self.x,
                Outgoing {
                    protocol: p,
                    opcode: op,
                    payload: &payload,
                    reliable: true,
                },
                now,
            );
            if r.is_err() {
                break;
            }
            self.queue.pop_front();
        }
    }

    /// Runs the transfer until nothing moves.
    fn run(&mut self, w: &mut World, a: usize) {
        let mut idle = 0;
        for _ in 0..10_000 {
            self.flush(w, a);
            w.pump();
            let msgs: Vec<_> = inbox(w, a);
            let mine: Vec<_> = msgs
                .iter()
                .filter(|r| r.exchange == self.x)
                .cloned()
                .collect();
            for r in msgs.into_iter().filter(|r| r.exchange != self.x) {
                w.admins[a]
                    .events
                    .push(SessionEvent::Layer(Event::Message(r)));
            }
            if mine.is_empty() && self.queue.is_empty() {
                idle += 1;
                if idle > 3 {
                    break;
                }
                w.advance(Duration::from_millis(300));
                continue;
            }
            idle = 0;
            for r in mine {
                if r.protocol == ProtocolId::BDX {
                    let out = self.t.on_message(r.opcode, &r.payload);
                    self.queue.extend(out);
                } else if r.opcode == sc::STATUS_REPORT {
                    self.t.on_status(StatusReport::decode(&r.payload).unwrap());
                }
                self.seen.push(r);
            }
        }
        let now = w.now;
        w.admins[a].sm.layer().close_exchange(self.x, now);
        w.pump();
    }
}

fn init(mbs: u16, control: Control) -> Init {
    Init {
        control,
        max_block_size: mbs,
        start_offset: None,
        length: None,
        wide: false,
        designator: DESIGNATOR.to_vec(),
        metadata: Vec::new(),
    }
}

/// The admin downloads the offered image on session `c`.
fn receive(w: &mut World, a: usize, c: SessionHandle, init: Init) -> (Far, Arc<Mutex<Vec<u8>>>) {
    let got = Arc::new(Mutex::new(Vec::new()));
    let (t, m) = Transfer::receive_init(init, Box::new(Collect(got.clone())));
    let x = w.admins[a].sm.layer().new_exchange(c).unwrap();
    let mut far = Far::new(x, t, vec![bdx::Outgoing::Bdx(m)]);
    far.run(w, a);
    (far, got)
}

/// A node offering an image as OTA Provider, a TCP Server, commissioned.
fn provider() -> (World, usize, SessionHandle, Vec<u8>) {
    let mut cfg = NodeConfig::new("eth0");
    cfg.root.ota_provider = Some(prov::Config::default());
    cfg.tcp = Some(64000);
    let mut w = World::configured(
        CommissioningFlow::Standard,
        cfg,
        MemoryStore::default(),
        std::time::Instant::now(),
    );
    let file = image(9, 20_000);
    let offered = OfferedImage::local(Arc::new(MemoryImage(Arc::new(file.clone())))).unwrap();
    w.node.ota_offer(offered);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    (w, a, c, file)
}

fn done(far: &mut Far) -> bool {
    far.t.take_events().contains(&TransferEvent::Completed)
}

fn block_sizes(far: &Far) -> Vec<usize> {
    far.seen
        .iter()
        .filter(|r| {
            r.protocol == ProtocolId::BDX
                && (r.opcode == bdx::opcode::BLOCK || r.opcode == bdx::opcode::BLOCK_EOF)
        })
        .map(|r| r.payload.len() - 4)
        .collect()
}

// Over TCP the provider takes blocks of 4096 and 8192 octets (and powers
// of two below a larger ask); over UDP it still stops at 1024. Over TCP a
// Sender drive transfer is allowed too.
// req: CORE-11.20.3.5-020
#[test]
fn provider_block_sizes_over_tcp() {
    let (mut w, a, c, file) = provider();
    let t = w.case_tcp(a, NODE).expect("CASE over TCP");
    let receiver = Control {
        version: 0,
        sender_drive: false,
        receiver_drive: true,
        asynchronous: false,
    };
    for (asked, used) in [
        (8192u16, 8192u16),
        (4096, 4096),
        (6000, 4096),
        (60000, 8192),
    ] {
        let (mut far, got) = receive(&mut w, a, t, init(asked, receiver));
        assert!(done(&mut far), "{asked}");
        assert_eq!(far.t.max_block_size(), used, "{asked}");
        let sizes = block_sizes(&far);
        assert!(sizes[..sizes.len() - 1].iter().all(|n| *n == used as usize));
        assert_eq!(*got.lock().unwrap(), file);
    }
    // Sender drive alone: accepted on TCP.
    let sender = Control {
        sender_drive: true,
        receiver_drive: false,
        ..receiver
    };
    let (mut far, got) = receive(&mut w, a, t, init(4096, sender));
    assert!(done(&mut far));
    assert_eq!(far.t.drive(), Some(bdx::Drive::Sender));
    assert_eq!(*got.lock().unwrap(), file);
    // The same asks over UDP: 1024 at most.
    let (mut far, _) = receive(&mut w, a, c, init(8192, receiver));
    assert!(done(&mut far));
    assert_eq!(far.t.max_block_size(), 1024);
}

// Every BDX message the node sends goes with MRP reliability on UDP: one
// that is lost is sent again, the same octets, until acknowledged.
// req: CORE-11.22.4-002
#[test]
fn bdx_messages_are_sent_reliably() {
    let (mut w, a, c, file) = provider();
    let got = Arc::new(Mutex::new(Vec::new()));
    let (t, m) = Transfer::receive_init(
        init(
            1024,
            Control {
                version: 0,
                sender_drive: false,
                receiver_drive: true,
                asynchronous: false,
            },
        ),
        Box::new(Collect(got.clone())),
    );
    let x = w.admins[a].sm.layer().new_exchange(c).unwrap();
    let mut far = Far::new(x, t, vec![bdx::Outgoing::Bdx(m)]);
    // The node's ReceiveAccept is lost.
    let before = w.sniff.len();
    w.cut_from_node = true;
    far.flush(&mut w, a);
    w.pump();
    let lost: Vec<Vec<u8>> = w.sniff[before..].to_vec();
    assert_eq!(lost.len(), 1, "the accept, once");
    w.cut_from_node = false;
    // It comes again by itself, byte for byte.
    w.advance(Duration::from_secs(3));
    assert!(w.sniff[before + 1..].contains(&lost[0]));
    // Then a Block is lost: it comes again too.
    let accept: Vec<_> = inbox(&mut w, a);
    assert!(
        accept
            .iter()
            .any(|r| r.protocol == ProtocolId::BDX && r.opcode == bdx::opcode::RECEIVE_ACCEPT)
    );
    for r in accept.into_iter().filter(|r| r.exchange == x) {
        let out = far.t.on_message(r.opcode, &r.payload);
        far.queue.extend(out);
    }
    let before = w.sniff.len();
    w.cut_from_node = true;
    far.flush(&mut w, a);
    w.pump();
    let lost: Vec<Vec<u8>> = w.sniff[before..].to_vec();
    assert_eq!(lost.len(), 1, "the first block, once");
    w.cut_from_node = false;
    w.advance(Duration::from_secs(3));
    assert!(w.sniff[before + 1..].contains(&lost[0]));
    // The transfer still completes.
    far.run(&mut w, a);
    assert!(done(&mut far));
    assert_eq!(*got.lock().unwrap(), file);
}

// ----- the node as OTA Requestor ------------------------------------------------

#[derive(Default)]
struct PlatformState {
    /// Where each provider node is; a node not here cannot be found.
    addresses: BTreeMap<u64, SocketAddr>,
    /// Each lookup, by node: the time it was made.
    lookups: Vec<(u64, std::time::Instant)>,
    clock: Option<std::time::Instant>,
    store: Vec<u8>,
    version: Option<u32>,
}

#[derive(Clone, Default)]
struct Platform0(Arc<Mutex<PlatformState>>);

struct Store(Arc<Mutex<PlatformState>>);

impl Sink for Store {
    fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.0.lock().unwrap().store.extend_from_slice(data);
        Ok(())
    }
}

impl Platform for Platform0 {
    fn resolve(&mut self, _: u8, node: u64) -> Option<SocketAddr> {
        let mut s = self.0.lock().unwrap();
        let at = s.clock.unwrap();
        s.lookups.push((node, at));
        s.addresses.get(&node).copied()
    }

    fn store(&mut self, version: u32) -> std::io::Result<(Box<dyn Sink>, u64)> {
        let mut s = self.0.lock().unwrap();
        if s.version != Some(version) {
            s.store.clear();
            s.version = Some(version);
        }
        let at = s.store.len() as u64;
        Ok((Box::new(Store(self.0.clone())), at))
    }

    fn stored(&mut self) -> std::io::Result<Box<dyn Source>> {
        Ok(Box::new(Bytes::new(self.0.lock().unwrap().store.clone())))
    }

    fn discard(&mut self) {
        let mut s = self.0.lock().unwrap();
        s.store.clear();
        s.version = None;
    }

    fn apply(&mut self, _: u32) -> bool {
        true
    }
}

/// The admin's provider: answers each QueryImage with the next scripted
/// answer (the last one repeats), and notes when it was asked.
struct Scripted {
    answers: Arc<Mutex<Vec<Value>>>,
    asked: Arc<Mutex<Vec<std::time::Instant>>>,
    clock: Arc<Mutex<std::time::Instant>>,
}

impl ClusterServer for Scripted {
    fn read(&self, _: &Request<'_>, _: u32) -> Result<Value, Status> {
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    }

    fn invoke(&mut self, _: &mut Request<'_>, command: u32, _: &Value) -> Invoked {
        if command != prov::cmd::QUERY_IMAGE {
            return Invoked::Status(StatusIB::new(Status::SUCCESS));
        }
        self.asked.lock().unwrap().push(*self.clock.lock().unwrap());
        let mut q = self.answers.lock().unwrap();
        let v = if q.len() > 1 {
            q.remove(0)
        } else {
            q[0].clone()
        };
        Invoked::Response(prov::cmd::QUERY_IMAGE_RESPONSE, v)
    }
}

struct Played {
    answers: Arc<Mutex<Vec<Value>>>,
    asked: Arc<Mutex<Vec<std::time::Instant>>>,
    clock: Arc<Mutex<std::time::Instant>>,
}

/// The admin becomes an OTA Provider on endpoint 0, open to the node.
fn play_provider(w: &mut World, a: usize, first: Value) -> Played {
    let p = Played {
        answers: Arc::new(Mutex::new(vec![first])),
        asked: Arc::new(Mutex::new(Vec::new())),
        clock: Arc::new(Mutex::new(w.now)),
    };
    let ad = &mut w.admins[a];
    let mut ep = Endpoint::default();
    ep.clusters.insert(
        prov::ID,
        Cluster {
            instance: ClusterInstance::new(&prov::DEF, &InstanceConfig::default(), 0).unwrap(),
            server: Some(Box::new(Scripted {
                answers: p.answers.clone(),
                asked: p.asked.clone(),
                clock: p.clock.clone(),
            })),
        },
    );
    ad.im.model.endpoints.insert(0, ep);
    ad.im.access_control.state.acl.push(Entry {
        fabric_index: 1,
        privilege: Privilege::Operate,
        auth_mode: AuthMode::Case,
        subjects: vec![NODE],
        targets: Vec::new(),
        auxiliary: None,
    });
    p
}

fn requestor(config: req::Config, tcp: bool) -> (World, usize, SessionHandle, Platform0) {
    let mut cfg = NodeConfig::new("eth0");
    cfg.root.ota_requestor = Some(config);
    if tcp {
        cfg.tcp = Some(64000);
    }
    let mut w = World::configured(
        CommissioningFlow::Standard,
        cfg,
        MemoryStore::default(),
        std::time::Instant::now(),
    );
    let platform = Platform0::default();
    platform.0.lock().unwrap().clock = Some(w.now);
    let now = w.now;
    w.node
        .set_ota_platform(Box::new(platform.clone()), now)
        .unwrap();
    let a = w.admin();
    platform
        .0
        .lock()
        .unwrap()
        .addresses
        .insert(ADMIN, w.admins[a].addr);
    let (_, c) = w.commission(a, NODE);
    (w, a, c, platform)
}

/// Moves time on in one-second steps, keeping the test clocks in step.
fn advance(w: &mut World, platform: &Platform0, played: &Played, secs: u64) {
    for _ in 0..secs {
        let next = w.now + Duration::from_secs(1);
        platform.0.lock().unwrap().clock = Some(next);
        *played.clock.lock().unwrap() = next;
        w.advance(Duration::from_secs(1));
    }
}

fn set_default(w: &mut World, a: usize, c: SessionHandle, node: u64) {
    let entry = fields(&[(1, u(node)), (2, u(0))]);
    let st = w
        .write(
            a,
            c,
            AttributePath::new(0, req::ID, attr::DEFAULT_OTA_PROVIDERS),
            Value::Array(vec![Element::anonymous(entry)]),
        )
        .unwrap();
    assert!(st.iter().all(|s| *s == Status::SUCCESS), "{st:?}");
}

fn not_available(delay: Option<u64>) -> Value {
    let mut f = vec![(0, u(QueryStatus::NotAvailable as u64))];
    if let Some(d) = delay {
        f.push((1, u(d)));
    }
    fields(&f)
}

const LOST: u64 = 0x0000_0000_0000_0BAD;

// A query that fails (the provider cannot be reached) moves the node on to
// another provider in the same round, but that provider is still asked no
// sooner than its own timing allows: two minutes after the last query,
// and not before a DelayedActionTime it gave.
// req: CORE-11.20.3.2-029
#[test]
fn after_a_failed_query_another_provider_in_its_own_time() {
    let config = req::Config {
        query_interval: Duration::from_secs(120),
        ..req::Config::default()
    };
    let (mut w, a, c, platform) = requestor(config, false);
    let played = play_provider(&mut w, a, not_available(Some(600)));
    // The admin's provider becomes known by announcement and is asked at
    // once (the first provider known); it answers NotAvailable and asks
    // for ten minutes.
    let r = w
        .invoke(
            a,
            c,
            req::ID,
            req::cmd::ANNOUNCE_OTA_PROVIDER,
            fields(&[(0, u(ADMIN)), (1, u(0xFFF1)), (2, u(0)), (4, u(0))]),
            None,
        )
        .unwrap();
    assert_eq!(status(&r), StatusIB::SUCCESS);
    advance(&mut w, &platform, &played, 1);
    let t0 = played.asked.lock().unwrap()[0];
    assert_eq!(played.asked.lock().unwrap().len(), 1);
    // A default provider that cannot be found comes first in each round.
    set_default(&mut w, a, c, LOST);
    played.answers.lock().unwrap()[0] = not_available(None);
    // Rounds go every two minutes: the lost provider fails each time, and
    // the admin's is held until its ten minutes are up.
    advance(&mut w, &platform, &played, 598);
    assert_eq!(played.asked.lock().unwrap().len(), 1);
    let lost: Vec<std::time::Instant> = platform
        .0
        .lock()
        .unwrap()
        .lookups
        .iter()
        .filter(|(n, _)| *n == LOST)
        .map(|(_, t)| *t)
        .collect();
    assert!(lost.len() >= 3, "{}", lost.len());
    // Never two queries of one provider within two minutes.
    assert!(
        lost.windows(2)
            .all(|p| p[1] - p[0] >= Duration::from_secs(120))
    );
    // Once allowed, the round that fails on the lost provider goes on to
    // the admin's at once.
    for _ in 0..130 {
        if played.asked.lock().unwrap().len() > 1 {
            break;
        }
        advance(&mut w, &platform, &played, 1);
    }
    let asked = played.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 2);
    assert!(asked[1] - t0 >= Duration::from_secs(600));
    let last_lost = platform
        .0
        .lock()
        .unwrap()
        .lookups
        .iter()
        .rev()
        .find(|(n, _)| *n == LOST)
        .map(|(_, t)| *t)
        .unwrap();
    assert_eq!(last_lost, asked[1], "the same round, no wait");
}

// A requestor whose session with the provider runs over TCP asks for
// blocks of 8192 octets, the most allowed there; over UDP it asks 1024.
// req: CORE-11.20.3.5-019
#[test]
fn requestor_asks_larger_blocks_over_tcp() {
    for tcp in [true, false] {
        let (mut w, a, c, platform) = requestor(req::Config::default(), tcp);
        let available = fields(&[
            (0, u(QueryStatus::UpdateAvailable as u64)),
            (2, Value::Utf8(format!("bdx://{ADMIN:016X}/fw-10"))),
            (3, u(10)),
            (4, Value::Utf8("0.10".into())),
            (5, Value::Bytes(vec![1; 8])),
        ]);
        let played = play_provider(&mut w, a, available);
        if tcp {
            // The provider (the admin) has a CASE session over TCP with the
            // node; the requestor uses it.
            w.case_tcp(a, NODE).expect("CASE over TCP");
        }
        set_default(&mut w, a, c, ADMIN);
        advance(&mut w, &platform, &played, 1);
        assert_eq!(played.asked.lock().unwrap().len(), 1);
        w.pump();
        let msgs = inbox(&mut w, a);
        let r = msgs
            .iter()
            .find(|r| r.protocol == ProtocolId::BDX && r.opcode == bdx::opcode::RECEIVE_INIT)
            .expect("a ReceiveInit");
        let Ok(Message::ReceiveInit(i)) = Message::decode(r.opcode, &r.payload) else {
            panic!()
        };
        assert_eq!(i.max_block_size, if tcp { 8192 } else { 1024 }, "{tcp}");
        // The image comes in those blocks.
        let file = image(10, 30_000);
        let (t, out) = Transfer::accept_receive(
            &i,
            Box::new(Bytes::new(file.clone())),
            Answer {
                max_block_size: 8192,
                remaining: None,
                metadata: Vec::new(),
            },
        )
        .unwrap();
        let mut far = Far::new(r.exchange, t, out);
        far.run(&mut w, a);
        assert_eq!(platform.0.lock().unwrap().store, file);
        let sent = far
            .t
            .take_events()
            .into_iter()
            .any(|e| e == TransferEvent::Completed);
        assert!(sent);
        assert_eq!(far.t.max_block_size(), i.max_block_size);
    }
}
