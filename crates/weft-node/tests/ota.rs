//! OTA Software Update (Core 11.20) on the wire: the node as OTA Provider
//! answering queries and serving images over BDX, and as OTA Requestor
//! querying, downloading, applying and reporting, against an
//! administrator that plays the provider.

mod support;

use std::collections::VecDeque;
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
use weft_node::SecureSubsystem;
use weft_node::bdx::{
    self, Answer, Bytes, Collect, Control, Failure, Init, Message, Sink, Source, Transfer,
    TransferEvent, code,
};
use weft_node::clusters::general_diagnostics as gd;
use weft_node::clusters::operational_credentials as oc;
use weft_node::clusters::ota_provider::{
    self as prov, ApplyAction, MemoryImage, OfferedImage, ProviderEvent, QueryStatus,
};
use weft_node::clusters::ota_requestor::{self as req, Platform, UpdateState, attr, event};
use weft_node::ota_image::{self, ImageHeader};
use weft_node::runtime::{Config as NodeConfig, MemoryStore, Node};
use weft_onboarding::CommissioningFlow;
use weft_session::SessionEvent;
use weft_tlv::{Element, Value};

const CLUSTER_REVISION: u32 = 0xFFFD;
const DESCRIPTOR: u32 = 0x001D;

fn payload(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 31 + 5) as u8).collect()
}

fn header(version: u32) -> ImageHeader {
    ImageHeader {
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
    }
}

fn image(version: u32, n: usize) -> Vec<u8> {
    ota_image::build(header(version), &payload(n)).unwrap()
}

fn bytes(v: &[u8]) -> Value {
    Value::Bytes(v.to_vec())
}

fn list(items: Vec<Value>) -> Value {
    Value::Array(items.into_iter().map(Element::anonymous).collect())
}

fn uint(v: &Value, tag: u8) -> Option<u64> {
    match field(v, tag) {
        Some(Value::Unsigned(n)) => Some(*n),
        _ => None,
    }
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

    fn events(&mut self) -> Vec<TransferEvent> {
        self.t.take_events()
    }
}

// ----- the node as OTA Provider ---------------------------------------------

fn provider() -> (World, usize, SessionHandle, Vec<u8>) {
    let mut cfg = NodeConfig::new("eth0");
    cfg.root.ota_provider = Some(prov::Config::default());
    let mut w = World::configured(
        CommissioningFlow::Standard,
        cfg,
        MemoryStore::default(),
        std::time::Instant::now(),
    );
    let file = image(9, 5000);
    let offered = OfferedImage::local(Arc::new(MemoryImage(Arc::new(file.clone())))).unwrap();
    w.node.ota_offer(offered);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    (w, a, c, file)
}

fn query_fields(version: u64, protocols: &[u64]) -> Value {
    fields(&[
        (0, u(0xFFF1)),
        (1, u(0x8000)),
        (2, u(version)),
        (3, list(protocols.iter().map(|p| u(*p)).collect())),
        (4, u(1)),
        (5, Value::Utf8("XX".into())),
        (6, Value::Bool(false)),
    ])
}

fn query(w: &mut World, a: usize, c: SessionHandle, f: Value) -> Value {
    let r = w
        .invoke(
            a,
            c,
            prov::ID,
            prov::cmd::QUERY_IMAGE,
            f,
            Some(prov::cmd::QUERY_IMAGE_RESPONSE),
        )
        .expect("answered");
    let (id, v) = response(&r).unwrap();
    assert_eq!(id, prov::cmd::QUERY_IMAGE_RESPONSE);
    v
}

// req: CORE-11.20.6.1-001, CORE-11.20.7.1-001, DEV-2.4.3-001, DEV-2.4.3-002, DEV-2.4.3-T001, DEV-2.3.3-001, DEV-2.3.3-T002, DEV-2.3.3-T001, DEV-2.4.3-T002
#[test]
fn device_types_on_the_root() {
    let (mut w, a, c, _) = provider();
    assert_eq!(w.read(a, c, prov::ID, CLUSTER_REVISION), Ok(u(1)));
    let types = w.read(a, c, DESCRIPTOR, 0).unwrap();
    let Value::Array(t) = &types else { panic!() };
    let ids: Vec<_> = t.iter().filter_map(|e| uint(&e.value, 0)).collect();
    assert!(ids.contains(&0x0014));
    assert!(!ids.contains(&0x0012));
    let clients = w.read(a, c, DESCRIPTOR, 2).unwrap();
    assert!(matches!(&clients, Value::Array(l) if l.iter().any(|e| e.value == u(0x002A))));
    // One provider instance on the node, the root's.
    assert_eq!(
        w.read_at(a, c, 1, prov::ID, CLUSTER_REVISION),
        Err(Status::UNSUPPORTED_ENDPOINT)
    );

    // The requestor: its device type, its server, the provider's client.
    let (mut w, a, c, _) = requestor(Platform0::default(), req::Config::default());
    assert_eq!(w.read(a, c, req::ID, CLUSTER_REVISION), Ok(u(1)));
    let types = w.read(a, c, DESCRIPTOR, 0).unwrap();
    let Value::Array(t) = &types else { panic!() };
    let ids: Vec<_> = t.iter().filter_map(|e| uint(&e.value, 0)).collect();
    assert!(ids.contains(&0x0012));
    let clients = w.read(a, c, DESCRIPTOR, 2).unwrap();
    assert!(matches!(&clients, Value::Array(l) if l.iter().any(|e| e.value == u(0x0029))));
}

// req: CORE-11.20.2-003, CORE-11.20.2-006, CORE-11.20.3.2-001, CORE-11.20.3.2-004, CORE-11.20.3.2-005, CORE-11.20.3.2-006, CORE-11.20.3.2-007, CORE-11.20.3.2-012, CORE-11.20.3.2-013, CORE-11.20.3.2-014, CORE-11.20.3.2-015, CORE-11.20.3.2-018, CORE-11.20.3.3-001, CORE-11.20.3.3-002, CORE-11.20.3.3-010, CORE-11.20.3.3-011, CORE-11.20.3.5-003, CORE-11.20.6.5-001, CORE-11.20.6.5-002, CORE-11.20.6.5-007, CORE-11.20.6.5-008, CORE-11.20.6.5-021, CORE-11.20.6.5-026, CORE-11.20.6.5-027, CORE-11.20.6.5-028, CORE-11.20.6.5-029, CORE-11.20.6.5-030, CORE-11.20.6.5-031, CORE-11.20.6.5-032, CORE-11.20.6.5-033, CORE-11.20.6.5-034, CORE-11.20.6.5-035, CORE-11.20.6.5-036, CORE-11.20.6.5-037, CORE-11.20.6.5-040, CORE-11.20.2-007, CORE-11.20.6.5-018, CORE-11.20.6.5-019
#[test]
fn query_image() {
    let (mut w, a, c, _) = provider();
    let v = query(&mut w, a, c, query_fields(7, &[0]));
    assert_eq!(uint(&v, 0), Some(QueryStatus::UpdateAvailable as u64));
    let uri = format!("bdx://{NODE:016X}/ota-FFF1-8000-00000009.bin");
    assert_eq!(field(&v, 2), Some(&Value::Utf8(uri.clone())));
    assert_eq!(uint(&v, 3), Some(9));
    assert_eq!(field(&v, 4), Some(&Value::Utf8("0.9".into())));
    let Some(Value::Bytes(token)) = field(&v, 5) else {
        panic!("no UpdateToken")
    };
    assert!((8..=32).contains(&token.len()));
    // The URI parses back to the provider and the exact designator.
    let (node, designator) = req::parse_bdx_uri(&uri).unwrap();
    assert_eq!(node, NODE);
    assert_eq!(designator, b"ota-FFF1-8000-00000009.bin");
    // The same query again gets the same answer.
    assert_eq!(query(&mut w, a, c, query_fields(7, &[0])), v);
    // MetadataForProvider plays no part in the choice.
    let mut f = query_fields(7, &[0]);
    if let Value::Structure(m) = &mut f {
        m.push(Element::new(
            weft_tlv::Tag::Context(7),
            bytes(&[0x15, 0x18]),
        ));
    }
    assert_eq!(uint(&query(&mut w, a, c, f), 0), Some(0));
    // Only numerically newer versions.
    for running in [9, 10] {
        let v = query(&mut w, a, c, query_fields(running, &[0]));
        assert_eq!(uint(&v, 0), Some(QueryStatus::NotAvailable as u64));
        assert_eq!(field(&v, 2), None);
    }
    // Another product: nothing.
    let mut other = query_fields(7, &[0]);
    if let Value::Structure(m) = &mut other {
        m[1] = Element::new(weft_tlv::Tag::Context(1), u(0x8001));
    }
    assert_eq!(
        uint(&query(&mut w, a, c, other), 0),
        Some(QueryStatus::NotAvailable as u64)
    );
    let events = w.node.take_ota_provider_events();
    assert!(
        matches!(&events[0], ProviderEvent::Queried(q, QueryStatus::UpdateAvailable)
        if q.node_id == ADMIN && q.vendor_id == 0xFFF1 && q.software_version == 7)
    );
}

// req: CORE-11.20.3.3-012, CORE-11.20.3.3-013, CORE-11.20.6.5-006, CORE-11.20.6.4-001, CORE-11.20.6.5-009, CORE-11.20.3.3-014
#[test]
fn download_protocol_selection() {
    let (mut w, a, c, file) = provider();
    // HTTPS only, and no HTTPS location for the image.
    let v = query(&mut w, a, c, query_fields(7, &[2]));
    assert_eq!(
        uint(&v, 0),
        Some(QueryStatus::DownloadProtocolNotSupported as u64)
    );
    let mut o = OfferedImage::local(Arc::new(MemoryImage(Arc::new(file)))).unwrap();
    o.https_uri = Some("https://example.com/fw/9.bin".into());
    o.vendor_uri = Some("vendor:fw-9".into());
    w.node.ota_offer(o);
    let v = query(&mut w, a, c, query_fields(7, &[2]));
    assert_eq!(uint(&v, 0), Some(0));
    assert_eq!(
        field(&v, 2),
        Some(&Value::Utf8("https://example.com/fw/9.bin".into()))
    );
    // BDX first when the requestor has it.
    let v = query(&mut w, a, c, query_fields(7, &[2, 0, 3]));
    assert!(matches!(field(&v, 2), Some(Value::Utf8(s)) if s.starts_with("bdx://")));
    // Vendor-specific last.
    let v = query(&mut w, a, c, query_fields(7, &[3]));
    assert_eq!(field(&v, 2), Some(&Value::Utf8("vendor:fw-9".into())));
}

/// A ReceiveInit from the admin to the node; the admin's end.
fn receive(w: &mut World, a: usize, c: SessionHandle, init: Init) -> (Far, Arc<Mutex<Vec<u8>>>) {
    let got = Arc::new(Mutex::new(Vec::new()));
    let (t, m) = Transfer::receive_init(init, Box::new(Collect(got.clone())));
    let x = w.admins[a].sm.layer().new_exchange(c).unwrap();
    let mut far = Far::new(x, t, vec![bdx::Outgoing::Bdx(m)]);
    far.run(w, a);
    (far, got)
}

fn init(designator: &[u8], mbs: u16, control: Control) -> Init {
    Init {
        control,
        max_block_size: mbs,
        start_offset: None,
        length: None,
        wide: false,
        designator: designator.to_vec(),
        metadata: Vec::new(),
    }
}

// req: CORE-11.20.3.5-012, CORE-11.20.3.5-014, CORE-11.20.3.5-015, CORE-11.20.3.5-016, CORE-11.20.3.5-018, CORE-11.20.3.5-021, CORE-11.20.3.3-005, CORE-11.20.3.3-006, CORE-11.20.6.5-038, CORE-11.20.6.5-039, CORE-11.20.3.3-003
#[test]
fn serves_images_over_bdx() {
    let (mut w, a, c, file) = provider();
    let d = b"ota-FFF1-8000-00000009.bin";
    let both = Control::proposal();
    for (asked, used) in [
        (1000u16, 512u16),
        (100, 100),
        (16, 16),
        (2000, 1024),
        (129, 128),
    ] {
        let (mut far, got) = receive(&mut w, a, c, init(d, asked, both));
        assert!(far.events().contains(&TransferEvent::Completed), "{asked}");
        // Receiver drive, though both were offered; the block size as the
        // rules for OTA set it.
        assert_eq!(far.t.drive(), Some(bdx::Drive::Receiver));
        assert_eq!(far.t.max_block_size(), used);
        // Every block but the last is a whole block.
        let blocks: Vec<_> = far
            .seen
            .iter()
            .filter(|r| r.protocol == ProtocolId::BDX && r.opcode == bdx::opcode::BLOCK)
            .map(|r| r.payload.len() - 4)
            .collect();
        assert!(blocks.iter().all(|n| *n == used as usize));
        // The file as offered, untouched.
        assert_eq!(*got.lock().unwrap(), file);
    }
    // From an offset: the rest of the file.
    let mut i = init(d, 1024, both);
    i.start_offset = Some(3000);
    let (mut far, got) = receive(&mut w, a, c, i);
    assert!(far.events().contains(&TransferEvent::Completed));
    assert_eq!(*got.lock().unwrap(), file[3000..]);
    // A designator not offered, or the exact octets altered.
    let (mut far, _) = receive(
        &mut w,
        a,
        c,
        init(b"ota-FFF1-8000-0000000%39.bin", 1024, both),
    );
    assert!(matches!(far.events().last(),
        Some(TransferEvent::Failed(Failure::Received(r))) if r.code == code::FILE_DESIGNATOR_UNKNOWN));
    // Sender drive alone is refused for OTA.
    let sender = Control {
        receiver_drive: false,
        ..both
    };
    let (mut far, _) = receive(&mut w, a, c, init(d, 1024, sender));
    assert!(matches!(far.events().last(),
        Some(TransferEvent::Failed(Failure::Received(r))) if r.code == code::TRANSFER_METHOD_NOT_SUPPORTED));
}

// req: CORE-11.20.3.6-005, CORE-11.20.3.6-006, CORE-11.20.3.6-017, CORE-11.20.6.5-048, CORE-11.20.6.5-051, CORE-11.20.6.5-052, CORE-11.20.6.5-053, CORE-11.20.6.5-054, CORE-11.20.6.5-056, CORE-11.20.6.5-060, CORE-11.20.3.6-012
#[test]
fn apply_and_notify() {
    let (mut w, a, c, _) = provider();
    let v = query(&mut w, a, c, query_fields(7, &[0]));
    let token = match field(&v, 5) {
        Some(Value::Bytes(t)) => t.clone(),
        _ => panic!(),
    };
    let apply = |w: &mut World, token: &[u8]| {
        let r = w
            .invoke(
                a,
                c,
                prov::ID,
                prov::cmd::APPLY_UPDATE_REQUEST,
                fields(&[(0, bytes(token)), (1, u(9))]),
                Some(prov::cmd::APPLY_UPDATE_RESPONSE),
            )
            .unwrap();
        let (id, v) = response(&r).unwrap();
        assert_eq!(id, prov::cmd::APPLY_UPDATE_RESPONSE);
        (uint(&v, 0).unwrap(), uint(&v, 1).unwrap())
    };
    assert_eq!(apply(&mut w, &token), (ApplyAction::Proceed as u64, 0));
    // A token it never gave is no reason to hold the update back.
    assert_eq!(apply(&mut w, &[9; 8]), (ApplyAction::Proceed as u64, 0));
    // Too short a token is not a valid command.
    let r = w
        .invoke(
            a,
            c,
            prov::ID,
            prov::cmd::APPLY_UPDATE_REQUEST,
            fields(&[(0, bytes(&[1; 7])), (1, u(9))]),
            Some(prov::cmd::APPLY_UPDATE_RESPONSE),
        )
        .unwrap();
    assert_eq!(response(&r).unwrap_err().status, Status::CONSTRAINT_ERROR);
    let r = w
        .invoke(
            a,
            c,
            prov::ID,
            prov::cmd::NOTIFY_UPDATE_APPLIED,
            fields(&[(0, bytes(&token)), (1, u(9))]),
            None,
        )
        .unwrap();
    assert_eq!(status(&r), StatusIB::SUCCESS);
    let events = w.node.take_ota_provider_events();
    assert!(events.contains(&ProviderEvent::UpdateApplied(1, ADMIN, token.clone(), 9)));
    assert!(events.iter().any(|e| matches!(e,
        ProviderEvent::ApplyRequested(r, ApplyAction::Proceed) if r.known_token && r.token == token)));
    assert!(events.iter().any(|e| matches!(e,
        ProviderEvent::ApplyRequested(r, _) if !r.known_token)));
}

/// A policy that holds requestors back.
struct Await;

impl prov::ProviderPolicy for Await {
    fn apply(&mut self, _: &prov::ApplyRequest) -> (ApplyAction, u32) {
        (ApplyAction::AwaitNextAction, 50_000)
    }
}

// req: CORE-11.20.3.6-012, CORE-11.20.6.5-055
#[test]
fn delays_end_within_a_day() {
    let (mut w, a, c, _) = provider();
    w.node.set_ota_provider_policy(Box::new(Await));
    let ask = |w: &mut World| {
        let r = w
            .invoke(
                a,
                c,
                prov::ID,
                prov::cmd::APPLY_UPDATE_REQUEST,
                fields(&[(0, bytes(&[4; 16])), (1, u(9))]),
                Some(prov::cmd::APPLY_UPDATE_RESPONSE),
            )
            .unwrap();
        let (_, v) = response(&r).unwrap();
        (uint(&v, 0).unwrap(), uint(&v, 1).unwrap())
    };
    assert_eq!(ask(&mut w), (1, 50_000));
    w.advance(Duration::from_secs(50_000));
    // What is left of the day, then Proceed.
    assert_eq!(ask(&mut w), (1, 36_400));
    w.advance(Duration::from_secs(36_400));
    assert_eq!(ask(&mut w), (0, 0));
}

// ----- the node as OTA Requestor ----------------------------------------------

#[derive(Default)]
struct PlatformState {
    store: Vec<u8>,
    version: Option<u32>,
    applied: Vec<u32>,
    discarded: u32,
    consent: Vec<u32>,
    resolve: Option<SocketAddr>,
    reject: bool,
    /// Bytes to drop the transfer after, once.
    cut_at: Option<usize>,
    fetches: Vec<(String, u32)>,
}

#[derive(Clone, Default)]
struct Platform0(Arc<Mutex<PlatformState>>);

struct Store(Arc<Mutex<PlatformState>>);

impl Sink for Store {
    fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        let mut s = self.0.lock().unwrap();
        if let Some(n) = s.cut_at
            && s.store.len() + data.len() > n
        {
            s.cut_at = None;
            return Err(std::io::ErrorKind::Other.into());
        }
        s.store.extend_from_slice(data);
        Ok(())
    }
}

impl Platform for Platform0 {
    fn resolve(&mut self, _: u8, _: u64) -> Option<SocketAddr> {
        self.0.lock().unwrap().resolve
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

    fn verify(&mut self, _: &ImageHeader) -> bool {
        !self.0.lock().unwrap().reject
    }

    fn discard(&mut self) {
        let mut s = self.0.lock().unwrap();
        s.store.clear();
        s.version = None;
        s.discarded += 1;
    }

    fn apply(&mut self, version: u32) -> bool {
        self.0.lock().unwrap().applied.push(version);
        true
    }

    fn fetch(&mut self, uri: &str, version: u32) -> bool {
        self.0
            .lock()
            .unwrap()
            .fetches
            .push((uri.to_owned(), version));
        true
    }

    fn ask_consent(&mut self, version: u32, _: &str) {
        self.0.lock().unwrap().consent.push(version);
    }
}

/// What the admin's provider answers, and what it was asked.
#[derive(Default)]
struct Script {
    query: Vec<Value>,
    apply: Vec<Value>,
    seen: Vec<(u32, Value)>,
    notify_fails: bool,
}

struct Scripted(Arc<Mutex<Script>>);

impl ClusterServer for Scripted {
    fn read(&self, _: &Request<'_>, _: u32) -> Result<Value, Status> {
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    }

    fn invoke(&mut self, _: &mut Request<'_>, command: u32, f: &Value) -> Invoked {
        let mut s = self.0.lock().unwrap();
        s.seen.push((command, f.clone()));
        let next = |q: &mut Vec<Value>| {
            if q.len() > 1 {
                q.remove(0)
            } else {
                q[0].clone()
            }
        };
        match command {
            prov::cmd::QUERY_IMAGE => match next(&mut s.query) {
                Value::Null => Invoked::Status(StatusIB::new(Status::FAILURE)),
                v => Invoked::Response(prov::cmd::QUERY_IMAGE_RESPONSE, v),
            },
            prov::cmd::APPLY_UPDATE_REQUEST => match next(&mut s.apply) {
                Value::Null => Invoked::Status(StatusIB::new(Status::FAILURE)),
                v => Invoked::Response(prov::cmd::APPLY_UPDATE_RESPONSE, v),
            },
            _ if s.notify_fails => Invoked::Status(StatusIB::new(Status::FAILURE)),
            _ => Invoked::Status(StatusIB::new(Status::SUCCESS)),
        }
    }
}

/// The admin becomes an OTA Provider on endpoint 0, open to the node.
fn play_provider(w: &mut World, a: usize) -> Arc<Mutex<Script>> {
    let script = Arc::new(Mutex::new(Script {
        query: vec![fields(&[(0, u(QueryStatus::NotAvailable as u64))])],
        apply: vec![fields(&[(0, u(0)), (1, u(0))])],
        seen: Vec::new(),
        notify_fails: false,
    }));
    let ad = &mut w.admins[a];
    let mut ep = Endpoint::default();
    ep.clusters.insert(
        prov::ID,
        Cluster {
            instance: ClusterInstance::new(&prov::DEF, &InstanceConfig::default(), 0).unwrap(),
            server: Some(Box::new(Scripted(script.clone()))),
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
    script
}

fn requestor(platform: Platform0, config: req::Config) -> (World, usize, SessionHandle, Platform0) {
    let mut cfg = NodeConfig::new("eth0");
    cfg.root.ota_requestor = Some(config);
    let mut w = World::configured(
        CommissioningFlow::Standard,
        cfg,
        MemoryStore::default(),
        std::time::Instant::now(),
    );
    let now = w.now;
    w.node
        .set_ota_platform(Box::new(platform.clone()), now)
        .unwrap();
    let a = w.admin();
    platform.0.lock().unwrap().resolve = Some(w.admins[a].addr);
    let (_, c) = w.commission(a, NODE);
    (w, a, c, platform)
}

fn set_default(w: &mut World, a: usize, c: SessionHandle) {
    let entry = fields(&[(1, u(ADMIN)), (2, u(0))]);
    let st = w
        .write(
            a,
            c,
            AttributePath::new(0, req::ID, attr::DEFAULT_OTA_PROVIDERS),
            list(vec![entry]),
        )
        .unwrap();
    assert!(st.iter().all(|s| *s == Status::SUCCESS), "{st:?}");
}

fn available(version: u64, token: &[u8], extra: &[(u8, Value)]) -> Value {
    let mut f = vec![
        (0, u(QueryStatus::UpdateAvailable as u64)),
        (2, Value::Utf8(format!("bdx://{ADMIN:016X}/fw-{version}"))),
        (3, u(version)),
        (4, Value::Utf8(format!("0.{version}"))),
        (5, bytes(token)),
    ];
    f.extend_from_slice(extra);
    fields(&f)
}

/// Serves the node's next ReceiveInit from the admin.
fn serve(w: &mut World, a: usize, file: &[u8]) -> Option<(Init, Far)> {
    w.pump();
    let msgs = inbox(w, a);
    let r = msgs
        .iter()
        .find(|r| r.protocol == ProtocolId::BDX && r.opcode == bdx::opcode::RECEIVE_INIT)?;
    let Ok(Message::ReceiveInit(init)) = Message::decode(r.opcode, &r.payload) else {
        panic!()
    };
    let off = init.start_offset.unwrap_or(0);
    let (t, out) = Transfer::accept_receive(
        &init,
        Box::new(Bytes::from_offset(file.to_vec(), off)),
        // No length in the accept: the requestor goes by the image's own
        // header.
        Answer {
            max_block_size: 1024,
            remaining: None,
            metadata: Vec::new(),
        },
    )
    .unwrap();
    let mut far = Far::new(r.exchange, t, out);
    far.run(w, a);
    Some((init, far))
}

/// The requestor's events since `from`: ID and data.
fn events(w: &World, from: usize) -> Vec<(u32, Value)> {
    w.node
        .engine
        .events
        .records()
        .skip(from)
        .filter(|r| r.cluster == req::ID)
        .map(|r| (r.event, r.data.clone()))
        .collect()
}

fn transitions(w: &World, from: usize) -> Vec<(u64, u64, u64, Value)> {
    events(w, from)
        .into_iter()
        .filter(|(e, _)| *e == event::STATE_TRANSITION)
        .map(|(_, d)| {
            (
                uint(&d, 0).unwrap(),
                uint(&d, 1).unwrap(),
                uint(&d, 2).unwrap(),
                field(&d, 3).cloned().unwrap(),
            )
        })
        .collect()
}

fn state(w: &mut World, a: usize, c: SessionHandle) -> u64 {
    match w.read(a, c, req::ID, attr::UPDATE_STATE).unwrap() {
        Value::Unsigned(n) => n,
        v => panic!("{v:?}"),
    }
}

// req: CORE-11.20.7.5-001, CORE-11.20.7.5-002, CORE-11.20.7.5-003, CORE-11.20.7.5-005, CORE-11.20.7.5-008, CORE-11.20.7.5-011, CORE-11.20.3.1-001, CORE-11.20.3.1-002, CORE-11.20.7.4-020, CORE-11.20.7.4-006
#[test]
fn requestor_attributes() {
    let (mut w, a, c, platform) = requestor(Platform0::default(), req::Config::default());
    assert_eq!(
        w.read(a, c, req::ID, attr::DEFAULT_OTA_PROVIDERS),
        Ok(Value::Array(Vec::new()))
    );
    assert_eq!(
        w.read(a, c, req::ID, attr::UPDATE_POSSIBLE),
        Ok(Value::Bool(true))
    );
    assert_eq!(state(&mut w, a, c), UpdateState::Idle as u64);
    assert_eq!(
        w.read(a, c, req::ID, attr::UPDATE_STATE_PROGRESS),
        Ok(Value::Null)
    );
    // Two entries for one fabric: refused.
    let e = |n: u64| fields(&[(1, u(n)), (2, u(0))]);
    let st = w
        .write(
            a,
            c,
            AttributePath::new(0, req::ID, attr::DEFAULT_OTA_PROVIDERS),
            list(vec![e(5), e(6)]),
        )
        .unwrap();
    assert!(st.contains(&Status::CONSTRAINT_ERROR), "{st:?}");
    // One is kept, with the fabric's index.
    let st = w
        .write(
            a,
            c,
            AttributePath::new(0, req::ID, attr::DEFAULT_OTA_PROVIDERS),
            list(vec![e(5)]),
        )
        .unwrap();
    assert!(st.iter().all(|s| *s == Status::SUCCESS));
    let v = w.read(a, c, req::ID, attr::DEFAULT_OTA_PROVIDERS).unwrap();
    let Value::Array(items) = v else { panic!() };
    assert_eq!(items.len(), 1);
    assert_eq!(uint(&items[0].value, 1), Some(5));
    assert_eq!(uint(&items[0].value, 2), Some(0));
    assert_eq!(uint(&items[0].value, 254), Some(1));
    // The list survives a restart.
    let mut w = restart_as(w, 7, &platform);
    let c = w.case(a, NODE).unwrap();
    let v = w.read(a, c, req::ID, attr::DEFAULT_OTA_PROVIDERS).unwrap();
    assert!(matches!(v, Value::Array(i) if i.len() == 1));
}

// req: CORE-11.20.7.6-002
#[test]
fn announce_needs_a_fabric() {
    let mut cfg = NodeConfig::new("eth0");
    cfg.root.ota_requestor = Some(req::Config::default());
    let mut w = World::configured(
        CommissioningFlow::Standard,
        cfg,
        MemoryStore::default(),
        std::time::Instant::now(),
    );
    let a = w.admin();
    let p = w.pase(a, PASSCODE).unwrap();
    let r = w
        .invoke(
            a,
            p,
            req::ID,
            req::cmd::ANNOUNCE_OTA_PROVIDER,
            fields(&[(0, u(ADMIN)), (1, u(0xFFF1)), (2, u(0)), (4, u(0))]),
            None,
        )
        .unwrap();
    assert_eq!(status(&r).status, Status::UNSUPPORTED_ACCESS);
}

// req: CORE-11.20.7.6-001, CORE-11.20.7.6-003, CORE-11.20.7.6-005, CORE-11.20.7.6-014, CORE-11.20.7.6-015, CORE-11.20.7.6-016, CORE-11.20.7.5-004, CORE-11.20.7.4-002, CORE-11.20.2-002, CORE-11.20.7.4-001
#[test]
fn announcements() {
    let (mut w, a, c, _) = requestor(Platform0::default(), req::Config::default());
    let script = play_provider(&mut w, a);
    let announce = |w: &mut World, reason: u64| {
        let r = w
            .invoke(
                a,
                c,
                req::ID,
                req::cmd::ANNOUNCE_OTA_PROVIDER,
                fields(&[(0, u(ADMIN)), (1, u(0xFFF1)), (2, u(reason)), (4, u(0))]),
                None,
            )
            .unwrap();
        assert_eq!(status(&r), StatusIB::SUCCESS);
    };
    // Urgent: a query after a random wait of 1 to 600 seconds.
    announce(&mut w, 2);
    assert!(script.lock().unwrap().seen.is_empty());
    w.advance(Duration::from_millis(999));
    assert!(script.lock().unwrap().seen.is_empty());
    w.advance(Duration::from_secs(600));
    assert_eq!(script.lock().unwrap().seen.len(), 1);
    // The announced provider is not a default one.
    assert_eq!(
        w.read(a, c, req::ID, attr::DEFAULT_OTA_PROVIDERS),
        Ok(Value::Array(Vec::new()))
    );
    // A simple announcement waits for the next scheduled query.
    announce(&mut w, 0);
    w.advance(Duration::from_secs(3600));
    assert_eq!(script.lock().unwrap().seen.len(), 1);
    w.advance(Duration::from_secs(86_400));
    assert_eq!(script.lock().unwrap().seen.len(), 2);
}

/// Restarts the node into software `version`, with the same store.
fn restart_as(w: World, version: u32, platform: &Platform0) -> World {
    let mut f = factory(CommissioningFlow::Standard);
    f.info.software_version = version;
    f.info.software_version_string = format!("0.{version}");
    let now = w.now + Duration::from_secs(60);
    let node = Node::new(f, w.config.clone(), w.store.clone(), Some(host()), now).unwrap();
    let mut w = World {
        node,
        store: w.store,
        admins: w.admins,
        now,
        drbg: w.drbg,
        cut_to_node: false,
        cut_from_node: false,
        sniff: Vec::new(),
        drop_opcode: None,
        config: w.config,
        tcp: Vec::new(),
        tcp_sniff: Vec::new(),
        channels: Vec::new(),
        channel_sniff: Vec::new(),
    };
    w.node
        .set_ota_platform(Box::new(platform.clone()), now)
        .unwrap();
    w.pump();
    w
}

// req: CORE-11.20.2-001, CORE-11.20.2-005, CORE-11.20.2-008, CORE-11.20.3.1-004, CORE-11.20.3.2-016, CORE-11.20.3.2-017, CORE-11.20.3.2-023, CORE-11.20.3.5-001, CORE-11.20.3.5-002, CORE-11.20.3.5-004, CORE-11.20.3.5-011, CORE-11.20.3.5-017, CORE-11.20.3.5-022, CORE-11.20.3.5-023, CORE-11.20.3.5-031, CORE-11.20.3.6-001, CORE-11.20.3.6-002, CORE-11.20.3.6-003, CORE-11.20.3.6-007, CORE-11.20.3.6-019, CORE-11.20.3.6-021, CORE-11.20.4.2-002, CORE-11.20.6.5-003, CORE-11.20.6.5-004, CORE-11.20.6.5-005, CORE-11.20.6.5-010, CORE-11.20.6.5-011, CORE-11.20.6.5-012, CORE-11.20.6.5-013, CORE-11.20.6.5-020, CORE-11.20.6.5-049, CORE-11.20.6.5-050, CORE-11.20.6.5-057, CORE-11.20.6.5-058, CORE-11.20.7.4-007, CORE-11.20.7.4-009, CORE-11.20.7.4-010, CORE-11.20.7.4-016, CORE-11.20.7.7-001, CORE-11.20.7.7-002, CORE-11.20.7.7-003, CORE-11.20.7.7-005, CORE-11.20.7.7-006, CORE-11.20.7.7-007, CORE-11.20.7.7-008, CORE-11.20.7.7-009, CORE-11.20.7.7-011, CORE-11.20.7.7-012, CORE-11.20.7.7-013, CORE-11.20.7.5-009, CORE-11.20.7.5-012, CORE-11.20.7.5-013, CORE-13.5-001, CORE-13.5-002, CORE-11.21.2.4-004, CORE-11.20.3.5-010
#[test]
fn update_end_to_end() {
    let (mut w, a, c, platform) = requestor(Platform0::default(), req::Config::default());
    let script = play_provider(&mut w, a);
    let token = [0xA5; 12];
    let file = image(10, 6000);
    script.lock().unwrap().query = vec![available(10, &token, &[])];
    let from = w.node.engine.events.records().count();
    set_default(&mut w, a, c);
    // The first query follows the new default provider at once.
    let seen = script.lock().unwrap().seen.clone();
    assert_eq!(seen.len(), 1);
    let (cmd, q) = &seen[0];
    assert_eq!(*cmd, prov::cmd::QUERY_IMAGE);
    assert_eq!(uint(q, 0), Some(0xFFF1));
    assert_eq!(uint(q, 1), Some(0x8000));
    assert_eq!(uint(q, 2), Some(7));
    assert_eq!(field(q, 3), Some(&list(vec![u(0)])));
    assert_eq!(uint(q, 4), Some(1));
    assert_eq!(field(q, 5), Some(&Value::Utf8("XX".into())));
    assert_eq!(field(q, 6), Some(&Value::Bool(false)));
    assert_eq!(state(&mut w, a, c), UpdateState::Downloading as u64);
    assert_eq!(w.read(a, c, req::ID, attr::UPDATE_STATE_PROGRESS), Ok(u(0)));
    // The node downloads from the provider, receiver drive, 1024-byte
    // blocks at most, the designator as the URI had it.
    let (init, mut far) = serve(&mut w, a, &file).expect("a ReceiveInit");
    assert_eq!(init.designator, b"fw-10");
    assert!(init.control.receiver_drive && !init.control.sender_drive);
    assert!(init.max_block_size <= 1024);
    assert!(far.events().contains(&TransferEvent::Completed));
    w.pump();
    assert_eq!(platform.0.lock().unwrap().store, file);
    // Verified, then ApplyUpdateRequest with the token; Proceed at once.
    let seen = script.lock().unwrap().seen.clone();
    let (cmd, f) = seen.last().unwrap();
    assert_eq!(*cmd, prov::cmd::APPLY_UPDATE_REQUEST);
    assert_eq!(field(f, 0), Some(&bytes(&token)));
    assert_eq!(uint(f, 1), Some(10));
    assert_eq!(platform.0.lock().unwrap().applied, vec![10]);
    assert_eq!(state(&mut w, a, c), UpdateState::Applying as u64);
    let t = transitions(&w, from);
    let s = |x: UpdateState| x as u64;
    let path: Vec<_> = t.iter().map(|t| (t.0, t.1)).collect();
    assert_eq!(
        path,
        vec![
            (s(UpdateState::Idle), s(UpdateState::Querying)),
            (s(UpdateState::Querying), s(UpdateState::Downloading)),
            (s(UpdateState::Downloading), s(UpdateState::Applying)),
        ]
    );
    assert!(t.iter().all(|t| t.2 == req::ChangeReason::Success as u64));
    assert_eq!(t[0].3, Value::Null);
    assert_eq!(t[1].3, u(10));
    assert_eq!(t[2].3, u(10));

    // The platform restarts into the new version.
    let mut w = restart_as(w, 10, &platform);
    let c = w.case(a, NODE).unwrap();
    // NotifyUpdateApplied with the same token and the running version.
    let seen = script.lock().unwrap().seen.clone();
    let notifies: Vec<_> = seen
        .iter()
        .filter(|(c, _)| *c == prov::cmd::NOTIFY_UPDATE_APPLIED)
        .collect();
    assert_eq!(notifies.len(), 1);
    let (_, f) = notifies[0];
    assert_eq!(field(f, 0), Some(&bytes(&token)));
    assert_eq!(uint(f, 1), Some(10));
    // VersionApplied, critical, and the boot reason.
    let ev = events(&w, 0);
    let (_, d) = ev
        .iter()
        .find(|(e, _)| *e == event::VERSION_APPLIED)
        .expect("VersionApplied");
    assert_eq!(uint(d, 0), Some(10));
    assert_eq!(uint(d, 1), Some(0x8000));
    assert!(w.node.engine.events.records().any(|r| r.cluster == req::ID
        && r.event == event::VERSION_APPLIED
        && r.priority == Priority::Critical));
    assert_eq!(w.read(a, c, gd::ID, gd::attr::BOOT_REASON), Ok(u(5)));
    assert_eq!(state(&mut w, a, c), UpdateState::Idle as u64);
    assert!(platform.0.lock().unwrap().discarded > 0);
    // The next start is an ordinary one.
    let notified = script.lock().unwrap().seen.len();
    let mut w = restart_as(w, 10, &platform);
    let c = w.case(a, NODE).unwrap();
    assert_ne!(w.read(a, c, gd::ID, gd::attr::BOOT_REASON), Ok(u(5)));
    assert!(
        !events(&w, 0)
            .iter()
            .any(|(e, _)| *e == event::VERSION_APPLIED)
    );
    assert_eq!(
        script.lock().unwrap().seen[notified..]
            .iter()
            .filter(|(c, _)| *c == prov::cmd::NOTIFY_UPDATE_APPLIED)
            .count(),
        0
    );
}

// req: CORE-11.20.3.2-019, CORE-11.20.3.2-025, CORE-11.20.3.2-026, CORE-11.20.3.2-002, CORE-11.20.3.2-030, CORE-11.20.6.5-022, CORE-11.20.6.5-023, CORE-11.20.6.5-024, CORE-11.20.7.4-008, CORE-11.20.7.4-019, CORE-11.20.3.5-007, CORE-11.20.3.2-027
#[test]
fn busy_and_delays() {
    let (mut w, a, c, _) = requestor(Platform0::default(), req::Config::default());
    let script = play_provider(&mut w, a);
    script.lock().unwrap().query = vec![
        fields(&[(0, u(QueryStatus::Busy as u64)), (1, u(300))]),
        available(10, &[1; 8], &[(1, u(200))]),
    ];
    let from = w.node.engine.events.records().count();
    set_default(&mut w, a, c);
    assert_eq!(state(&mut w, a, c), UpdateState::DelayedOnQuery as u64);
    // Not again before the provider's delay.
    w.advance(Duration::from_secs(299));
    assert_eq!(script.lock().unwrap().seen.len(), 1);
    w.advance(Duration::from_secs(2));
    assert_eq!(script.lock().unwrap().seen.len(), 2);
    // An update, after a delay before the download.
    assert_eq!(state(&mut w, a, c), UpdateState::DelayedOnQuery as u64);
    w.advance(Duration::from_secs(198));
    assert!(serve(&mut w, a, &image(10, 100)).is_none());
    w.advance(Duration::from_secs(2));
    assert_eq!(state(&mut w, a, c), UpdateState::Downloading as u64);
    let t = transitions(&w, from);
    assert!(t.iter().any(|t| t.1 == UpdateState::DelayedOnQuery as u64
        && t.2 == req::ChangeReason::DelayByProvider as u64));
}

// req: CORE-11.20.3.2-003, CORE-11.20.3.2-024, CORE-11.20.3.3-002, CORE-11.20.3.2-020
#[test]
fn only_newer_and_daily() {
    let (mut w, a, c, platform) = requestor(Platform0::default(), req::Config::default());
    let script = play_provider(&mut w, a);
    // The running version again: nothing to do.
    script.lock().unwrap().query = vec![available(7, &[1; 8], &[])];
    set_default(&mut w, a, c);
    assert_eq!(state(&mut w, a, c), UpdateState::Idle as u64);
    assert!(serve(&mut w, a, &image(7, 100)).is_none());
    assert!(platform.0.lock().unwrap().version.is_none());
    // The next query a day later, not sooner.
    w.advance(Duration::from_secs(86_399));
    assert_eq!(script.lock().unwrap().seen.len(), 1);
    w.advance(Duration::from_secs(2));
    assert_eq!(script.lock().unwrap().seen.len(), 2);
}

// req: CORE-11.20.7.7-014, CORE-11.20.7.7-015, CORE-11.20.7.7-016, CORE-11.20.7.7-017, CORE-11.20.7.7-018, CORE-11.20.7.7-020, CORE-11.20.3.5-030, CORE-11.20.4.2-005, CORE-11.20.7.4-017, CORE-13.5-002
#[test]
fn bad_image_is_refused() {
    let (mut w, a, c, platform) = requestor(Platform0::default(), req::Config::default());
    let script = play_provider(&mut w, a);
    script.lock().unwrap().query = vec![available(10, &[1; 8], &[])];
    let mut file = image(10, 3000);
    let n = file.len();
    file[n - 1] ^= 1;
    let from = w.node.engine.events.records().count();
    set_default(&mut w, a, c);
    serve(&mut w, a, &file).unwrap();
    w.pump();
    // Never applied; the image dropped; DownloadError; back to Idle.
    assert!(platform.0.lock().unwrap().applied.is_empty());
    assert!(platform.0.lock().unwrap().store.is_empty());
    let ev = events(&w, from);
    let (_, d) = ev
        .iter()
        .find(|(e, _)| *e == event::DOWNLOAD_ERROR)
        .expect("DownloadError");
    assert_eq!(uint(d, 0), Some(10));
    assert_eq!(field(d, 3), Some(&Value::Null));
    assert_eq!(state(&mut w, a, c), UpdateState::Idle as u64);
    let t = transitions(&w, from);
    assert_eq!(t.last().unwrap().2, req::ChangeReason::Failure as u64);
    // The platform's own check refuses a good image too.
    let (mut w, a, c, platform) = requestor(Platform0::default(), req::Config::default());
    platform.0.lock().unwrap().reject = true;
    let script = play_provider(&mut w, a);
    script.lock().unwrap().query = vec![available(10, &[1; 8], &[])];
    set_default(&mut w, a, c);
    serve(&mut w, a, &image(10, 3000)).unwrap();
    w.pump();
    assert!(platform.0.lock().unwrap().applied.is_empty());
}

// req: CORE-11.20.3.2-022, CORE-11.20.3.5-028, CORE-11.20.7.7-017, CORE-11.20.7.7-018, CORE-11.20.7.5-010, CORE-11.20.7.5-014
#[test]
fn resumes_a_broken_download() {
    let (mut w, a, c, platform) = requestor(Platform0::default(), req::Config::default());
    let script = play_provider(&mut w, a);
    script.lock().unwrap().query = vec![available(10, &[1; 8], &[])];
    let file = image(10, 8000);
    platform.0.lock().unwrap().cut_at = Some(4000);
    let from = w.node.engine.events.records().count();
    set_default(&mut w, a, c);
    // The first transfer breaks off part-way.
    let (_, _) = serve(&mut w, a, &file).unwrap();
    w.pump();
    let ev = events(&w, from);
    let (_, d) = ev
        .iter()
        .find(|(e, _)| *e == event::DOWNLOAD_ERROR)
        .expect("DownloadError");
    let got = uint(d, 1).unwrap();
    assert!(got > 0 && got <= 4000);
    let pct = uint(d, 2).unwrap();
    assert_eq!(pct, (got * 100 + file.len() as u64 / 2) / file.len() as u64);
    // Progress as far as the store goes, in steps of five.
    let shown = match w.read(a, c, req::ID, attr::UPDATE_STATE_PROGRESS) {
        Ok(Value::Unsigned(p)) => p,
        v => panic!("{v:?}"),
    };
    assert!(shown > 0 && shown % 5 == 0 && shown <= got * 100 / file.len() as u64);
    // The next goes on from where the store ends.
    let (init, _) = serve(&mut w, a, &file).unwrap();
    assert_eq!(init.start_offset, Some(got));
    w.pump();
    assert_eq!(platform.0.lock().unwrap().store, file);
    assert_eq!(platform.0.lock().unwrap().applied, vec![10]);
}

// req: CORE-11.20.3.5-028
#[test]
fn three_stalls_end_the_update() {
    let (mut w, a, c, platform) = requestor(Platform0::default(), req::Config::default());
    let script = play_provider(&mut w, a);
    script.lock().unwrap().query = vec![available(10, &[1; 8], &[])];
    set_default(&mut w, a, c);
    for _ in 0..3 {
        // The admin refuses each ReceiveInit.
        w.pump();
        let msgs = inbox(&mut w, a);
        let r = msgs
            .iter()
            .find(|r| r.protocol == ProtocolId::BDX && r.opcode == bdx::opcode::RECEIVE_INIT)
            .expect("a ReceiveInit");
        let now = w.now;
        let report = bdx::failure(code::TRANSFER_FAILED_UNKNOWN_ERROR).encode();
        w.admins[a]
            .sm
            .layer()
            .send(
                r.exchange,
                Outgoing {
                    protocol: ProtocolId::SECURE_CHANNEL,
                    opcode: sc::STATUS_REPORT,
                    payload: &report,
                    reliable: true,
                },
                now,
            )
            .unwrap();
        w.pump();
    }
    // No fourth attempt: back to Idle until the next query.
    w.pump();
    assert!(serve(&mut w, a, &image(10, 10)).is_none());
    assert_eq!(state(&mut w, a, c), UpdateState::Idle as u64);
    assert!(platform.0.lock().unwrap().discarded > 0);
}

// req: CORE-11.20.3.4-006, CORE-11.20.3.4-008, CORE-11.20.3.4-009, CORE-11.20.3.4-010, CORE-11.20.6.5-012, CORE-11.20.6.5-041, CORE-11.20.6.5-042, CORE-11.20.7.4-014
#[test]
fn consent_at_the_requestor() {
    let config = req::Config {
        can_consent: true,
        ..Default::default()
    };
    let (mut w, a, c, platform) = requestor(Platform0::default(), config);
    let script = play_provider(&mut w, a);
    script.lock().unwrap().query = vec![available(10, &[1; 8], &[(6, Value::Bool(true))])];
    set_default(&mut w, a, c);
    let q = script.lock().unwrap().seen[0].1.clone();
    assert_eq!(field(&q, 6), Some(&Value::Bool(true)));
    assert_eq!(
        state(&mut w, a, c),
        UpdateState::DelayedOnUserConsent as u64
    );
    assert_eq!(platform.0.lock().unwrap().consent, vec![10]);
    assert!(serve(&mut w, a, &image(10, 10)).is_none());
    let now = w.now;
    w.node.ota_user_consent(true, now).unwrap();
    assert_eq!(state(&mut w, a, c), UpdateState::Downloading as u64);

    // With LocalConfigDisabled the node says it cannot consent, and an
    // answer asking it to is taken as consent already given.
    let config = req::Config {
        can_consent: true,
        ..Default::default()
    };
    let (mut w, a, c, platform) = requestor(Platform0::default(), config);
    w.node.core().set_local_config_disabled(true);
    let script = play_provider(&mut w, a);
    script.lock().unwrap().query = vec![available(10, &[1; 8], &[(6, Value::Bool(true))])];
    set_default(&mut w, a, c);
    let q = script.lock().unwrap().seen[0].1.clone();
    assert_eq!(field(&q, 6), Some(&Value::Bool(false)));
    assert!(platform.0.lock().unwrap().consent.is_empty());
    assert_eq!(state(&mut w, a, c), UpdateState::Downloading as u64);
}

// req: CORE-11.20.3.6-008, CORE-11.20.3.6-010, CORE-11.20.7.4-011, CORE-11.20.3.6-014, CORE-11.20.3.6-015, CORE-11.20.3.6-009
#[test]
fn apply_actions() {
    let (mut w, a, c, platform) = requestor(Platform0::default(), req::Config::default());
    let script = play_provider(&mut w, a);
    let file = image(10, 2000);
    {
        let mut s = script.lock().unwrap();
        s.query = vec![available(10, &[1; 8], &[])];
        s.apply = vec![
            // A delay under two minutes counts as two minutes.
            fields(&[(0, u(ApplyAction::AwaitNextAction as u64)), (1, u(30))]),
            fields(&[(0, u(ApplyAction::Proceed as u64)), (1, u(100))]),
        ];
    }
    set_default(&mut w, a, c);
    serve(&mut w, a, &file).unwrap();
    w.pump();
    assert_eq!(state(&mut w, a, c), UpdateState::DelayedOnApply as u64);
    let asked = |s: &Arc<Mutex<Script>>| {
        s.lock()
            .unwrap()
            .seen
            .iter()
            .filter(|(c, _)| *c == prov::cmd::APPLY_UPDATE_REQUEST)
            .count()
    };
    w.advance(Duration::from_secs(119));
    assert_eq!(asked(&script), 1);
    w.advance(Duration::from_secs(2));
    assert_eq!(asked(&script), 2);
    // Proceed after its delay; no third request.
    w.advance(Duration::from_secs(97));
    assert!(platform.0.lock().unwrap().applied.is_empty());
    w.advance(Duration::from_secs(2));
    assert_eq!(platform.0.lock().unwrap().applied, vec![10]);
    assert_eq!(asked(&script), 2);

    // Discontinue: the image goes, its delay ignored.
    let (mut w, a, c, platform) = requestor(Platform0::default(), req::Config::default());
    let script = play_provider(&mut w, a);
    {
        let mut s = script.lock().unwrap();
        s.query = vec![available(10, &[1; 8], &[])];
        s.apply = vec![fields(&[
            (0, u(ApplyAction::Discontinue as u64)),
            (1, u(5000)),
        ])];
    }
    set_default(&mut w, a, c);
    serve(&mut w, a, &file).unwrap();
    w.pump();
    assert_eq!(state(&mut w, a, c), UpdateState::Idle as u64);
    assert!(platform.0.lock().unwrap().store.is_empty());
    assert!(platform.0.lock().unwrap().applied.is_empty());
}

// req: CORE-11.20.3.6-004, CORE-11.20.3.6-018, CORE-11.20.3.2-021, CORE-11.20.3.2-028
#[test]
fn lost_token_and_unanswered_apply() {
    let (mut w, a, c, platform) = requestor(Platform0::default(), req::Config::default());
    let script = play_provider(&mut w, a);
    // An answer with no UpdateToken, as if lost; and ApplyUpdateRequest
    // answered with an error each time.
    let mut f = available(10, &[1; 8], &[]);
    if let Value::Structure(m) = &mut f {
        m.retain(|e| e.tag != weft_tlv::Tag::Context(5));
    }
    {
        let mut s = script.lock().unwrap();
        // Busy after the first answer: the stored image goes straight to
        // the apply step.
        s.query = vec![f, fields(&[(0, u(QueryStatus::Busy as u64)), (1, u(10))])];
        s.apply = vec![Value::Null];
    }
    set_default(&mut w, a, c);
    let (_, mut far) = serve(&mut w, a, &image(10, 500)).unwrap();
    assert!(far.events().contains(&TransferEvent::Completed));
    w.pump();
    let seen = script.lock().unwrap().seen.clone();
    let (cmd, f) = seen.last().unwrap();
    assert_eq!(*cmd, prov::cmd::APPLY_UPDATE_REQUEST);
    // The Node ID in network byte order stands in for the token.
    assert_eq!(field(f, 0), Some(&bytes(&NODE.to_be_bytes())));
    assert!(platform.0.lock().unwrap().applied.is_empty());
    // Back to querying, no sooner than allowed; the stored image is not
    // downloaded again.
    w.advance(Duration::from_secs(121));
    let count = |s: &Arc<Mutex<Script>>, c: u32| {
        s.lock()
            .unwrap()
            .seen
            .iter()
            .filter(|(x, _)| *x == c)
            .count()
    };
    assert_eq!(count(&script, prov::cmd::QUERY_IMAGE), 2);
    assert_eq!(count(&script, prov::cmd::APPLY_UPDATE_REQUEST), 2);
    assert!(serve(&mut w, a, &image(10, 500)).is_none());
    // After the third unanswered request the verified image is applied.
    w.advance(Duration::from_secs(121));
    assert_eq!(count(&script, prov::cmd::APPLY_UPDATE_REQUEST), 3);
    assert_eq!(platform.0.lock().unwrap().applied, vec![10]);
}

// req: CORE-11.20.5.2-001
#[test]
fn factory_reset_ends_the_override() {
    let (mut w, a, c, _) = requestor(Platform0::default(), req::Config::default());
    let now = w.now;
    w.node.ota_set_override(true, now).unwrap();
    assert!(w.node.core().ota_requestor.as_ref().unwrap().overridden());
    // While it holds, a standard image is not taken.
    let script = play_provider(&mut w, a);
    script.lock().unwrap().query = vec![available(10, &[1; 8], &[])];
    set_default(&mut w, a, c);
    assert!(serve(&mut w, a, &image(10, 10)).is_none());
    w.node.core().factory_reset();
    assert!(!w.node.core().ota_requestor.as_ref().unwrap().overridden());
    assert!(
        w.node
            .core()
            .ota_requestor
            .as_ref()
            .unwrap()
            .default_providers()
            .is_empty()
    );
}

// req: CORE-11.20.7.5-006, CORE-11.20.7.5-005
#[test]
fn update_not_possible() {
    let (mut w, a, c, _) = requestor(Platform0::default(), req::Config::default());
    let script = play_provider(&mut w, a);
    let now = w.now;
    w.node.set_ota_update_possible(false, now).unwrap();
    assert_eq!(
        w.read(a, c, req::ID, attr::UPDATE_POSSIBLE),
        Ok(Value::Bool(false))
    );
    set_default(&mut w, a, c);
    assert!(script.lock().unwrap().seen.is_empty());
    let now = w.now;
    w.node.set_ota_update_possible(true, now).unwrap();
    w.pump();
    assert_eq!(script.lock().unwrap().seen.len(), 1);
}

// req: CORE-11.20.7.6-004, CORE-11.20.7.6-010, CORE-11.20.7.6-011, CORE-11.20.7.6-012, CORE-11.20.7.6-013, CORE-11.20.7.4-021
#[test]
fn provider_announces() {
    let (mut w, a, _, _) = provider();
    // The admin takes AnnounceOTAProvider as a requestor would.
    let got = Arc::new(Mutex::new(Vec::new()));
    struct Taker(
        Arc<Mutex<Vec<(std::time::Instant, Value)>>>,
        Arc<Mutex<std::time::Instant>>,
    );
    impl ClusterServer for Taker {
        fn read(&self, _: &Request<'_>, _: u32) -> Result<Value, Status> {
            Err(Status::UNSUPPORTED_ATTRIBUTE)
        }
        fn invoke(&mut self, _: &mut Request<'_>, _: u32, f: &Value) -> Invoked {
            let now = *self.1.lock().unwrap();
            self.0.lock().unwrap().push((now, f.clone()));
            Invoked::Status(StatusIB::new(Status::SUCCESS))
        }
    }
    let clock = Arc::new(Mutex::new(w.now));
    let ad = &mut w.admins[a];
    let mut ep = Endpoint::default();
    ep.clusters.insert(
        req::ID,
        Cluster {
            instance: ClusterInstance::new(
                &req::DEF,
                &InstanceConfig {
                    commands: [req::cmd::ANNOUNCE_OTA_PROVIDER].into_iter().collect(),
                    ..Default::default()
                },
                0,
            )
            .unwrap(),
            server: Some(Box::new(Taker(got.clone(), clock.clone()))),
        },
    );
    ad.im.model.endpoints.insert(0, ep);
    ad.im.access_control.state.acl.push(Entry {
        fabric_index: 1,
        privilege: Privilege::Administer,
        auth_mode: AuthMode::Case,
        subjects: vec![NODE],
        targets: Vec::new(),
        auxiliary: None,
    });
    let start = w.now;
    let now = w.now;
    let n = w
        .node
        .ota_announce(
            &[(1, ADMIN, 0), (1, ADMIN, 0)],
            req::AnnouncementReason::UpdateAvailable,
            None,
            now,
        )
        .unwrap();
    assert_eq!(n, 1);
    for _ in 0..62 {
        *clock.lock().unwrap() = w.now;
        w.advance(Duration::from_secs(1));
    }
    let g = got.lock().unwrap().clone();
    assert_eq!(g.len(), 1);
    let (at, f) = &g[0];
    // Within a minute of the start of the round.
    assert!(at.duration_since(start) <= Duration::from_secs(61));
    assert_eq!(uint(f, 0), Some(NODE));
    assert_eq!(uint(f, 1), Some(0xFFF1));
    assert_eq!(uint(f, 2), Some(1));
    assert_eq!(uint(f, 4), Some(0));
    // Once a day per target, unless urgent.
    let now = w.now;
    let again = w
        .node
        .ota_announce(
            &[(1, ADMIN, 0)],
            req::AnnouncementReason::UpdateAvailable,
            None,
            now,
        )
        .unwrap();
    assert_eq!(again, 0);
    let urgent = w
        .node
        .ota_announce(
            &[(1, ADMIN, 0)],
            req::AnnouncementReason::UrgentUpdateAvailable,
            None,
            now,
        )
        .unwrap();
    assert_eq!(urgent, 1);
}

/// A secure subsystem that measured the boot.
struct Measured;

impl SecureSubsystem for Measured {
    fn firmware_information(&mut self) -> Option<Vec<u8>> {
        Some(vec![0xF1; 40])
    }

    fn sign_attestation(&mut self, _: &[u8], _: &[u8; 16]) -> Option<[u8; 64]> {
        Some([0x5A; 64])
    }

    fn sign_nocsr(&mut self, _: &[u8], _: &[u8; 16]) -> Option<[u8; 64]> {
        Some([0xA5; 64])
    }
}

// req: CORE-11.18.4.7-002, CORE-6.3.2-005
#[test]
fn firmware_information() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let ask = |w: &mut World| {
        let r = w
            .invoke(
                a,
                c,
                oc::ID,
                oc::cmd::ATTESTATION_REQUEST,
                fields(&[(0, bytes(&[5; 32]))]),
                Some(oc::cmd::ATTESTATION_RESPONSE),
            )
            .unwrap();
        let (_, f) = response(&r).unwrap();
        let (Some(Value::Bytes(el)), Some(Value::Bytes(sig))) = (field(&f, 0), field(&f, 1)) else {
            panic!()
        };
        (Element::decode(el).unwrap().value, sig.clone())
    };
    // Without a subsystem: no firmware_information.
    let (el, _) = ask(&mut w);
    assert_eq!(field(&el, 4), None);
    w.node.set_secure_subsystem(Box::new(Measured));
    let (el, sig) = ask(&mut w);
    assert_eq!(field(&el, 4), Some(&bytes(&[0xF1; 40])));
    // The subsystem signs.
    assert_eq!(sig, vec![0x5A; 64]);
    // The NOCSR elements too.
    let r = w
        .invoke(
            a,
            c,
            weft_node::clusters::general_commissioning::ID,
            weft_node::clusters::general_commissioning::cmd::ARM_FAIL_SAFE,
            fields(&[(0, u(60)), (1, u(1))]),
            Some(weft_node::clusters::general_commissioning::cmd::ARM_FAIL_SAFE_RESPONSE),
        )
        .unwrap();
    assert_eq!(uint(&response(&r).unwrap().1, 0), Some(0));
    let r = w
        .invoke(
            a,
            c,
            oc::ID,
            oc::cmd::CSR_REQUEST,
            fields(&[(0, bytes(&[9; 32])), (1, Value::Bool(true))]),
            Some(oc::cmd::CSR_RESPONSE),
        )
        .unwrap();
    let (_, f) = response(&r).unwrap();
    assert_eq!(field(&f, 1), Some(&bytes(&[0xA5; 64])));
}

// ----- more of the provider -----------------------------------------------------

/// A policy set by the test.
struct Policy {
    consent: prov::Consent,
    prepare: Option<(Arc<dyn prov::ImageFile>, bool)>,
}

impl prov::ProviderPolicy for Policy {
    fn consent(&mut self, _: &prov::Query, _: &ImageHeader) -> prov::Consent {
        self.consent
    }

    fn prepare(&mut self, _: &OfferedImage) -> prov::Prepare {
        match &self.prepare {
            Some((file, ranges)) => prov::Prepare::Proxy {
                file: file.clone(),
                ranges: *ranges,
            },
            None => prov::Prepare::Unavailable,
        }
    }
}

// req: CORE-11.20.3.4-003, CORE-11.20.3.4-004, CORE-11.20.3.4-007, CORE-11.20.3.2-008, CORE-11.20.3.5-006, CORE-11.20.1-001, CORE-11.20.6.5-043, CORE-11.20.6.5-044, CORE-11.20.6.5-046
#[test]
fn provider_policies() {
    let (mut w, a, c, file) = provider();
    // Consent the application keeps: denied, or left to a requestor that
    // can ask its user.
    let policy = |consent| Policy {
        consent,
        prepare: None,
    };
    w.node
        .set_ota_provider_policy(Box::new(policy(prov::Consent::Denied)));
    let v = query(&mut w, a, c, query_fields(7, &[0]));
    assert_eq!(uint(&v, 0), Some(QueryStatus::NotAvailable as u64));
    w.node
        .set_ota_provider_policy(Box::new(policy(prov::Consent::Delegate)));
    let mut f = query_fields(7, &[0]);
    if let Value::Structure(m) = &mut f {
        m[6] = Element::new(weft_tlv::Tag::Context(6), Value::Bool(true));
    }
    let v = query(&mut w, a, c, f);
    assert_eq!(uint(&v, 0), Some(0));
    assert_eq!(field(&v, 6), Some(&Value::Bool(true)));
    // Not to one that cannot.
    let v = query(&mut w, a, c, query_fields(7, &[0]));
    assert_eq!(uint(&v, 0), Some(QueryStatus::NotAvailable as u64));
    // No MetadataForRequestor unless the image has some.
    w.node
        .set_ota_provider_policy(Box::new(policy(prov::Consent::Granted)));
    let v = query(&mut w, a, c, query_fields(7, &[0]));
    assert_eq!(field(&v, 7), None);
    let mut o = OfferedImage::local(Arc::new(MemoryImage(Arc::new(file.clone())))).unwrap();
    o.metadata_for_requestor = Some(vec![0x17, 0x18]);
    w.node.ota_offer(o);
    let v = query(&mut w, a, c, query_fields(7, &[0]));
    assert_eq!(field(&v, 7), Some(&bytes(&[0x17, 0x18])));

    // An image of another vendor, served through a proxy.
    let mut h = header(3);
    h.vendor_id = 0xFFF2;
    let other = ota_image::build(h.clone(), &payload(100)).unwrap();
    let mut remote = OfferedImage::local(Arc::new(MemoryImage(Arc::new(other.clone())))).unwrap();
    remote.file = None;
    remote.https_uri = Some("https://example.com/fff2/3.bin".into());
    w.node.ota_offer(remote);
    let q = |protocols: &[u64]| {
        let mut f = query_fields(2, protocols);
        if let Value::Structure(m) = &mut f {
            m[0] = Element::new(weft_tlv::Tag::Context(0), u(0xFFF2));
        }
        f
    };
    // A proxy without ranges cannot serve a BDX-only requestor.
    let proxied: Arc<dyn prov::ImageFile> = Arc::new(MemoryImage(Arc::new(other.clone())));
    w.node.set_ota_provider_policy(Box::new(Policy {
        consent: prov::Consent::Granted,
        prepare: Some((proxied.clone(), false)),
    }));
    let v = query(&mut w, a, c, q(&[0]));
    assert_eq!(
        uint(&v, 0),
        Some(QueryStatus::DownloadProtocolNotSupported as u64)
    );
    // With ranges it can, over BDX.
    w.node.set_ota_provider_policy(Box::new(Policy {
        consent: prov::Consent::Granted,
        prepare: Some((proxied, true)),
    }));
    let v = query(&mut w, a, c, q(&[0]));
    assert_eq!(uint(&v, 0), Some(0));
    let Some(Value::Utf8(uri)) = field(&v, 2) else {
        panic!()
    };
    let (_, d) = req::parse_bdx_uri(uri).unwrap();
    let (mut far, got) = receive(&mut w, a, c, init(&d, 1024, Control::proposal()));
    assert!(far.events().contains(&TransferEvent::Completed));
    assert_eq!(*got.lock().unwrap(), other);
}

// req: CORE-11.21.2.4-006, CORE-11.20.3.3-001
#[test]
fn selection_by_number_only() {
    let mut p = prov::Provider::new(prov::Config::default(), [3; 16]);
    let offer = |p: &mut prov::Provider, version: u32, text: &str| {
        let mut h = header(version);
        h.software_version_string = text.into();
        let f = ota_image::build(h, &payload(10)).unwrap();
        p.offer(OfferedImage::local(Arc::new(MemoryImage(Arc::new(f)))).unwrap());
    };
    offer(&mut p, 8, "zz-oldest-looking");
    offer(&mut p, 6, "99.99");
    let q = prov::Query {
        fabric_index: 1,
        node_id: 5,
        vendor_id: 0xFFF1,
        product_id: 0x8000,
        software_version: 7,
        protocols: vec![prov::DownloadProtocol::BdxSynchronous],
        hardware_version: Some(1),
        location: None,
        requestor_can_consent: false,
        metadata: None,
    };
    assert_eq!(p.select(&q).unwrap().header.software_version, 8);
    let mut q2 = q.clone();
    q2.software_version = 8;
    assert!(p.select(&q2).is_none());
}

// req: CORE-11.21.2.4-022
#[test]
fn offered_images_are_checked() {
    let mut file = image(9, 1000);
    let n = file.len();
    file[n - 3] ^= 4;
    assert!(OfferedImage::local(Arc::new(MemoryImage(Arc::new(file)))).is_err());
    let short = image(9, 1000)[..900].to_vec();
    assert!(OfferedImage::local(Arc::new(MemoryImage(Arc::new(short)))).is_err());
}

// ----- more of the requestor ------------------------------------------------------

// req: CORE-11.20.3.5-013, CORE-11.20.7.4-018
#[test]
fn idle_downloads_time_out() {
    let (mut w, a, c, _) = requestor(Platform0::default(), req::Config::default());
    let script = play_provider(&mut w, a);
    script.lock().unwrap().query = vec![available(10, &[1; 8], &[])];
    let from = w.node.engine.events.records().count();
    let start = w.now;
    set_default(&mut w, a, c);
    for round in 0..3 {
        // The admin accepts the ReceiveInit, then says nothing more.
        w.pump();
        let msgs = inbox(&mut w, a);
        let r = msgs
            .iter()
            .find(|r| r.protocol == ProtocolId::BDX && r.opcode == bdx::opcode::RECEIVE_INIT)
            .expect("a ReceiveInit");
        let Ok(Message::ReceiveInit(i)) = Message::decode(r.opcode, &r.payload) else {
            panic!()
        };
        let (t, out) = Transfer::accept_receive(
            &i,
            Box::new(Bytes::new(image(10, 100))),
            Answer {
                max_block_size: 1024,
                remaining: None,
                metadata: Vec::new(),
            },
        )
        .unwrap();
        // The ReceiveAccept alone, never a block.
        let mut far = Far::new(r.exchange, t, vec![out[0].clone()]);
        far.flush(&mut w, a);
        w.pump();
        // Five minutes of quiet before the node gives the transfer up;
        // each new transfer starts as the last one ends.
        let quiet = start + Duration::from_secs(300 * round as u64 + 299);
        w.advance(quiet - w.now);
        let errors = |w: &World| {
            events(w, from)
                .iter()
                .filter(|(e, _)| *e == event::DOWNLOAD_ERROR)
                .count()
        };
        assert_eq!(errors(&w), round, "round {round}");
        w.advance(Duration::from_secs(2));
        assert_eq!(errors(&w), round + 1, "round {round}");
    }
    // Three transfers without progress end the update, for a time-out.
    assert_eq!(state(&mut w, a, c), UpdateState::Idle as u64);
    let t = transitions(&w, from);
    assert_eq!(t.last().unwrap().2, req::ChangeReason::TimeOut as u64);
}

// req: CORE-11.20.3.5-005, CORE-11.20.3.5-009, CORE-11.20.7.7-019, CORE-11.20.6.5-006
#[test]
fn platform_downloads() {
    let config = req::Config {
        https: true,
        ..Default::default()
    };
    let (mut w, a, c, platform) = requestor(Platform0::default(), config);
    let script = play_provider(&mut w, a);
    let mut f = available(10, &[1; 8], &[]);
    if let Value::Structure(m) = &mut f {
        m[1] = Element::new(
            weft_tlv::Tag::Context(2),
            Value::Utf8("https://example.com/fw/10.bin".into()),
        );
    }
    script.lock().unwrap().query = vec![f];
    let from = w.node.engine.events.records().count();
    set_default(&mut w, a, c);
    // HTTPS is offered only when the platform has it.
    let q = script.lock().unwrap().seen[0].1.clone();
    assert_eq!(field(&q, 3), Some(&list(vec![u(0), u(2)])));
    assert_eq!(
        platform.0.lock().unwrap().fetches,
        vec![("https://example.com/fw/10.bin".to_owned(), 10)]
    );
    // A failed fetch, with the platform's code.
    let now = w.now;
    w.node.ota_download_done(Err((300, Some(-7))), now).unwrap();
    let ev = events(&w, from);
    let (_, d) = ev
        .iter()
        .find(|(e, _)| *e == event::DOWNLOAD_ERROR)
        .unwrap();
    assert_eq!(uint(d, 1), Some(300));
    assert_eq!(field(d, 3), Some(&Value::Signed(-7)));
    // It is tried again; this time the image arrives and is checked.
    assert_eq!(platform.0.lock().unwrap().fetches.len(), 2);
    let file = image(10, 1500);
    {
        let mut p = platform.0.lock().unwrap();
        p.store = file.clone();
        p.version = Some(10);
    }
    let now = w.now;
    w.node
        .ota_download_progress(750, Some(file.len() as u64), now)
        .unwrap();
    assert!(
        matches!(w.read(a, c, req::ID, attr::UPDATE_STATE_PROGRESS), Ok(Value::Unsigned(p)) if p > 0 && p % 5 == 0)
    );
    let now = w.now;
    w.node.ota_download_done(Ok(()), now).unwrap();
    w.pump();
    assert_eq!(platform.0.lock().unwrap().applied, vec![10]);
}

// req: CORE-11.20.7.4-012, CORE-11.20.7.4-013
#[test]
fn rolling_back() {
    let (mut w, a, c, platform) = requestor(Platform0::default(), req::Config::default());
    let script = play_provider(&mut w, a);
    script.lock().unwrap().query = vec![available(10, &[1; 8], &[])];
    set_default(&mut w, a, c);
    serve(&mut w, a, &image(10, 100)).unwrap();
    w.pump();
    assert_eq!(platform.0.lock().unwrap().applied, vec![10]);
    let from = w.node.engine.events.records().count();
    let now = w.now;
    w.node.ota_rolling_back(now).unwrap();
    assert_eq!(state(&mut w, a, c), UpdateState::RollingBack as u64);
    let now = w.now;
    w.node.ota_rolled_back(now).unwrap();
    assert_eq!(state(&mut w, a, c), UpdateState::Idle as u64);
    let t = transitions(&w, from);
    assert_eq!(t[0].1, UpdateState::RollingBack as u64);
    assert_eq!(t[0].3, u(10));
    assert_eq!(t[1].1, UpdateState::Idle as u64);
}

// req: CORE-11.20.7.7-010, CORE-11.20.7.4-004, CORE-11.20.7.7-004
#[test]
fn updated_by_other_means() {
    let (w, a, _, platform) = requestor(Platform0::default(), req::Config::default());
    let mut w2 = restart_as(w, 12, &platform);
    let c = w2.case(a, NODE).unwrap();
    let ev = events(&w2, 0);
    let (_, d) = ev
        .iter()
        .find(|(e, _)| *e == event::VERSION_APPLIED)
        .expect("VersionApplied");
    assert_eq!(uint(d, 0), Some(12));
    // No update of its own: the boot reason is not a software update.
    assert_ne!(w2.read(a, c, gd::ID, gd::attr::BOOT_REASON), Ok(u(5)));
}

// req: CORE-11.20.3.2-009, CORE-11.20.6.5-014, CORE-11.20.6.5-015, CORE-11.20.7.6-006, CORE-11.20.7.6-007
#[test]
fn unanswered_query_and_metadata() {
    let config = req::Config {
        metadata_for_provider: Some(vec![0x15, 0x18]),
        ..Default::default()
    };
    let (mut w, a, c, _) = requestor(Platform0::default(), config);
    let script = play_provider(&mut w, a);
    script.lock().unwrap().query = vec![Value::Null];
    let from = w.node.engine.events.records().count();
    set_default(&mut w, a, c);
    let q = script.lock().unwrap().seen[0].1.clone();
    assert_eq!(field(&q, 7), Some(&bytes(&[0x15, 0x18])));
    // An error for an answer counts as nothing available.
    assert_eq!(state(&mut w, a, c), UpdateState::Idle as u64);
    let t = transitions(&w, from);
    assert_eq!(t.last().unwrap().1, UpdateState::Idle as u64);
    // MetadataForNode of an announcement is kept with the provider.
    let r = w
        .invoke(
            a,
            c,
            req::ID,
            req::cmd::ANNOUNCE_OTA_PROVIDER,
            fields(&[
                (0, u(77)),
                (1, u(0xFFF1)),
                (2, u(0)),
                (3, bytes(&[0x15, 0x18])),
                (4, u(0)),
            ]),
            None,
        )
        .unwrap();
    assert_eq!(status(&r), StatusIB::SUCCESS);
    let announced = w.node.core().ota_requestor.as_ref().unwrap().announced();
    assert_eq!(announced[0].0.node_id, 77);
    assert_eq!(announced[0].2, Some(vec![0x15, 0x18]));
}

// req: CORE-11.20.3.6-020, CORE-11.20.7.7-010
#[test]
fn notify_is_never_retried() {
    let (mut w, a, c, platform) = requestor(Platform0::default(), req::Config::default());
    let script = play_provider(&mut w, a);
    set_default(&mut w, a, c);
    script.lock().unwrap().notify_fails = true;
    // Updated by other means: the default provider hears of it, once.
    let mut w = restart_as(w, 12, &platform);
    let notifies = |s: &Arc<Mutex<Script>>| {
        s.lock()
            .unwrap()
            .seen
            .iter()
            .filter(|(c, _)| *c == prov::cmd::NOTIFY_UPDATE_APPLIED)
            .map(|(_, f)| f.clone())
            .collect::<Vec<_>>()
    };
    let n = notifies(&script);
    assert_eq!(n.len(), 1);
    // With the Node ID for a token, as none was given.
    assert_eq!(field(&n[0], 0), Some(&bytes(&NODE.to_be_bytes())));
    assert_eq!(uint(&n[0], 1), Some(12));
    w.advance(Duration::from_secs(3 * 86_400));
    assert_eq!(notifies(&script).len(), 1);
}

// ----- found in review ------------------------------------------------------------

// req: CORE-11.20.3.2-025, CORE-11.20.3.2-026, CORE-11.20.6.5-023, CORE-11.20.6.5-024, CORE-11.20.3.5-007
#[test]
fn provider_delays_longer_than_a_day_are_kept() {
    let (mut w, a, c, _) = requestor(Platform0::default(), req::Config::default());
    let script = play_provider(&mut w, a);
    let two_days = 2 * 86_400;
    script.lock().unwrap().query = vec![
        fields(&[(0, u(QueryStatus::Busy as u64)), (1, u(two_days))]),
        available(10, &[1; 8], &[(1, u(two_days))]),
    ];
    set_default(&mut w, a, c);
    // Busy for two days: no query on the second day.
    w.advance(Duration::from_secs(two_days - 10));
    assert_eq!(script.lock().unwrap().seen.len(), 1);
    w.advance(Duration::from_secs(20));
    assert_eq!(script.lock().unwrap().seen.len(), 2);
    // An update, its download two days off.
    w.advance(Duration::from_secs(two_days - 20));
    assert_eq!(state(&mut w, a, c), UpdateState::DelayedOnQuery as u64);
    w.advance(Duration::from_secs(30));
    assert_eq!(state(&mut w, a, c), UpdateState::Downloading as u64);
}

// req: CORE-11.20.7.7-007, CORE-11.20.7.4-012
#[test]
fn rollback_after_a_restart_names_the_version() {
    let (mut w, a, c, platform) = requestor(Platform0::default(), req::Config::default());
    let script = play_provider(&mut w, a);
    script.lock().unwrap().query = vec![available(10, &[1; 8], &[])];
    set_default(&mut w, a, c);
    serve(&mut w, a, &image(10, 100)).unwrap();
    w.pump();
    assert_eq!(platform.0.lock().unwrap().applied, vec![10]);
    // The new version starts, then cannot stay and goes back to 7.
    let mut w = restart_as(w, 10, &platform);
    let c = w.case(a, NODE).unwrap();
    let from = w.node.engine.events.records().count();
    let now = w.now;
    w.node.ota_rolling_back(now).unwrap();
    assert_eq!(state(&mut w, a, c), UpdateState::RollingBack as u64);
    let t = transitions(&w, from);
    assert_eq!(t[0].1, UpdateState::RollingBack as u64);
    assert_eq!(t[0].3, u(10));
}

// req: CORE-11.20.7.4-001, CORE-11.20.7.6-014
#[test]
fn update_available_queries_that_provider_only() {
    let mut r = req::Requestor::new(req::Config::default());
    // A default provider, node 5 on fabric 1.
    let default = Value::Structure(vec![
        Element::new(weft_tlv::Tag::Context(1), u(5)),
        Element::new(weft_tlv::Tag::Context(2), u(0)),
        Element::new(weft_im::model::fabric::FABRIC_INDEX_TAG, u(1)),
    ]);
    r.restore(&Value::Structure(vec![Element::new(
        weft_tlv::Tag::Context(0),
        Value::Array(vec![Element::anonymous(default)]),
    )]));
    let id = req::Identity {
        vendor_id: 0xFFF1,
        product_id: 0x8000,
        software_version: 7,
        ..Default::default()
    };
    let now = std::time::Instant::now();
    let six = req::ProviderLocation {
        fabric_index: 1,
        node_id: 6,
        endpoint: 0,
    };
    r.announce(
        now,
        six,
        0xFFF1,
        req::AnnouncementReason::UpdateAvailable,
        None,
        Duration::ZERO,
    );
    r.tick(now, &id);
    let asked = |r: &mut req::Requestor| {
        r.take_requests()
            .into_iter()
            .filter_map(|q| match q {
                req::Request::Query { provider, .. } => Some(provider.node_id),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(asked(&mut r), vec![6]);
    let none = req::QueryAnswer {
        status: QueryStatus::NotAvailable,
        delay_s: None,
        uri: None,
        version: None,
        version_string: None,
        token: None,
        consent_needed: false,
        metadata: None,
    };
    r.query_answered(now, Some(none), &id);
    // Not the default provider as well, in that query.
    assert!(asked(&mut r).is_empty());
    assert_eq!(r.state(), UpdateState::Idle);
    // The next scheduled query goes to every provider again.
    let later = now + Duration::from_secs(86_401);
    r.tick(later, &id);
    assert_eq!(asked(&mut r), vec![5]);
}

/// Takes AnnounceOTAProvider at the admin, noting when each came.
struct Stamped(
    Arc<Mutex<Vec<std::time::Instant>>>,
    Arc<Mutex<std::time::Instant>>,
);

impl ClusterServer for Stamped {
    fn read(&self, _: &Request<'_>, _: u32) -> Result<Value, Status> {
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    }
    fn invoke(&mut self, _: &mut Request<'_>, _: u32, _: &Value) -> Invoked {
        let now = *self.1.lock().unwrap();
        self.0.lock().unwrap().push(now);
        Invoked::Status(StatusIB::new(Status::SUCCESS))
    }
}

// req: CORE-11.20.7.6-012
#[test]
fn announcements_a_second_apart_across_rounds() {
    let (mut w, a, _, _) = provider();
    let got = Arc::new(Mutex::new(Vec::new()));
    let clock = Arc::new(Mutex::new(w.now));
    let ad = &mut w.admins[a];
    let mut ep = Endpoint::default();
    ep.clusters.insert(
        req::ID,
        Cluster {
            instance: ClusterInstance::new(
                &req::DEF,
                &InstanceConfig {
                    commands: [req::cmd::ANNOUNCE_OTA_PROVIDER].into_iter().collect(),
                    ..Default::default()
                },
                0,
            )
            .unwrap(),
            server: Some(Box::new(Stamped(got.clone(), clock.clone()))),
        },
    );
    ad.im.model.endpoints.insert(0, ep);
    ad.im.access_control.state.acl.push(Entry {
        fabric_index: 1,
        privilege: Privilege::Administer,
        auth_mode: AuthMode::Case,
        subjects: vec![NODE],
        targets: Vec::new(),
        auxiliary: None,
    });
    let announce = |w: &mut World| {
        let now = w.now;
        w.node
            .ota_announce(
                &[(1, ADMIN, 0)],
                req::AnnouncementReason::UrgentUpdateAvailable,
                None,
                now,
            )
            .unwrap();
    };
    announce(&mut w);
    let mut seen = 0;
    // Each round waits up to a minute first.
    for _ in 0..3000 {
        *clock.lock().unwrap() = w.now;
        w.advance(Duration::from_millis(100));
        let n = got.lock().unwrap().len();
        if n > seen {
            seen = n;
            if n == 4 {
                break;
            }
            // A new round as soon as the last announcement went.
            announce(&mut w);
        }
    }
    let times = got.lock().unwrap().clone();
    assert_eq!(times.len(), 4);
    for p in times.windows(2) {
        assert!(p[1].duration_since(p[0]) >= Duration::from_secs(1), "{p:?}");
    }
}

// req: CORE-11.20.3.2-008, CORE-11.20.3.3-011
#[test]
fn proxy_without_ranges_serves_requestors_with_other_protocols() {
    let (mut w, a, c, _) = provider();
    let mut h = header(3);
    h.vendor_id = 0xFFF2;
    let other = ota_image::build(h, &payload(100)).unwrap();
    let mut remote = OfferedImage::local(Arc::new(MemoryImage(Arc::new(other.clone())))).unwrap();
    remote.file = None;
    w.node.ota_offer(remote);
    let proxied: Arc<dyn prov::ImageFile> = Arc::new(MemoryImage(Arc::new(other)));
    w.node.set_ota_provider_policy(Box::new(Policy {
        consent: prov::Consent::Granted,
        prepare: Some((proxied, false)),
    }));
    let q = |protocols: &[u64]| {
        let mut f = query_fields(2, protocols);
        if let Value::Structure(m) = &mut f {
            m[0] = Element::new(weft_tlv::Tag::Context(0), u(0xFFF2));
        }
        f
    };
    // BDX alone: refused.
    let v = query(&mut w, a, c, q(&[0]));
    assert_eq!(
        uint(&v, 0),
        Some(QueryStatus::DownloadProtocolNotSupported as u64)
    );
    // BDX and VendorSpecific: not BDX alone, so the proxy is used.
    let v = query(&mut w, a, c, q(&[0, 3]));
    assert_eq!(uint(&v, 0), Some(QueryStatus::UpdateAvailable as u64));
    assert!(matches!(field(&v, 2), Some(Value::Utf8(s)) if s.starts_with("bdx://")));
}

// req: CORE-11.20.3.5-013
#[test]
fn ota_downloads_outlast_a_short_bdx_timeout() {
    let (mut w, a, c, _) = requestor(Platform0::default(), req::Config::default());
    w.node
        .set_bdx_response_timeout(Some(Duration::from_secs(30)));
    let script = play_provider(&mut w, a);
    script.lock().unwrap().query = vec![available(10, &[1; 8], &[])];
    let from = w.node.engine.events.records().count();
    set_default(&mut w, a, c);
    w.pump();
    let msgs = inbox(&mut w, a);
    let r = msgs
        .iter()
        .find(|r| r.protocol == ProtocolId::BDX && r.opcode == bdx::opcode::RECEIVE_INIT)
        .expect("a ReceiveInit");
    let Ok(Message::ReceiveInit(i)) = Message::decode(r.opcode, &r.payload) else {
        panic!()
    };
    let (t, out) = Transfer::accept_receive(
        &i,
        Box::new(Bytes::new(image(10, 100))),
        Answer {
            max_block_size: 1024,
            remaining: None,
            metadata: Vec::new(),
        },
    )
    .unwrap();
    let mut far = Far::new(r.exchange, t, vec![out[0].clone()]);
    far.flush(&mut w, a);
    w.pump();
    let errors = |w: &World| {
        events(w, from)
            .iter()
            .filter(|(e, _)| *e == event::DOWNLOAD_ERROR)
            .count()
    };
    // Well past the application's 30 s, the download still waits.
    w.advance(Duration::from_secs(290));
    assert_eq!(errors(&w), 0);
    assert_eq!(state(&mut w, a, c), UpdateState::Downloading as u64);
    w.advance(Duration::from_secs(20));
    assert_eq!(errors(&w), 1);
}
