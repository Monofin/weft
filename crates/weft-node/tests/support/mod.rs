//! A node for the tests: the root node clusters and Access Control on
//! endpoint 0, served by an Interaction Model engine over a transport that
//! records what is sent; and operational credentials issued under the
//! example RCAC and ICAC of Core 6.5.15.

#![allow(dead_code)]

pub mod wire;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use weft_cert::MatterCert;
use weft_cert::cert::{Extension, key_identifier};
use weft_cert::der::{self, tag};
use weft_cert::dn::{self, AttrValue};
use weft_crypto::spake2p::VerifierValues;
use weft_crypto::{Drbg, KeyPair, PbkdfParams};
use weft_im::acl::{AuthMode, Limits, SubjectDescriptor};
use weft_im::clusters::access_control::{self, AccessControlCluster};
use weft_im::engine::model::{Cluster, DataModel, Endpoint};
use weft_im::engine::{Config, Engine, Peer, SendFailed, SessionContext, Transport};
use weft_im::model::cluster::{ClusterInstance, InstanceConfig};
use weft_im::model::event::EventLog;
use weft_im::*;
use weft_node::clusters::basic_information::CapabilityMinima;
use weft_node::clusters::{RootConfig, Shared, root_clusters};
use weft_node::core::{Action, Ctx};
use weft_node::{Attestation, Commissioning, DeviceInfo, NodeCore, Terms};
use weft_onboarding::{Capabilities, CommissioningFlow, Discriminator};
use weft_tlv::{Element, Tag, Value};

/// A time within the validity of the example certificates, epoch-s.
pub const AT: u32 = 662_688_000;
/// The example Fabric ID.
pub const FABRIC_ID: u64 = 0xFAB0_0000_0000_001D;
/// The setup passcode.
pub const PASSCODE: u32 = 20202021;
/// The administrator subject commissioners add.
pub const ADMIN: u64 = 0x0000_0000_0001_B669;
pub const NODE: u64 = 0x0000_0000_DEDE_DEDE;
pub const IPK: [u8; 16] = [7; 16];

pub fn vector(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/../weft-cert/tests/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

/// The private key in an EC PRIVATE KEY (RFC 5915) structure.
pub fn vector_key(name: &str) -> KeyPair {
    let k = vector(&format!("{name}.key.der"));
    let seq = der::single(&k, tag::SEQUENCE).unwrap();
    let mut r = der::Reader::new(seq.contents);
    r.expect(tag::INTEGER).unwrap();
    KeyPair::from_private_bytes(r.expect(tag::OCTET_STRING).unwrap().contents).unwrap()
}

pub fn drbg() -> Drbg {
    Drbg::new(b"weft-node tests")
}

/// A NOC for `public_key` and `node_id`, issued by the example ICAC.
pub fn issue_noc(public_key: &[u8; 65], node_id: u64, drbg: &mut Drbg) -> Vec<u8> {
    let mut c = MatterCert::decode(&vector("noc.tlv")).unwrap();
    c.subject.0.retain(|a| a.tag != dn::NOC_CAT);
    for a in c.subject.0.iter_mut() {
        if a.tag == dn::NODE_ID {
            a.value = AttrValue::Id(node_id);
        }
    }
    c.public_key = *public_key;
    for e in c.extensions.iter_mut() {
        if let Extension::SubjectKeyId(k) = e {
            *k = key_identifier(&c.public_key);
        }
    }
    c.sign(&vector_key("icac"), drbg);
    c.encode()
}

/// The same NOC with the subject's node ID set to anything, the DN rules
/// notwithstanding.
pub fn issue_noc_raw(public_key: &[u8; 65], node_id: u64, drbg: &mut Drbg) -> Vec<u8> {
    let noc = issue_noc(public_key, NODE, drbg);
    let mut e = Element::decode(&noc).unwrap();
    let Value::Structure(m) = &mut e.value else {
        panic!()
    };
    for f in m.iter_mut() {
        if f.tag == Tag::Context(6)
            && let Value::List(dn) = &mut f.value
        {
            for a in dn.iter_mut() {
                if a.tag == Tag::Context(dn::NODE_ID) {
                    a.value = Value::Unsigned(node_id);
                }
            }
        }
    }
    e.encode().unwrap()
}

pub fn rcac() -> Vec<u8> {
    vector("rcac.tlv")
}

pub fn icac() -> Vec<u8> {
    vector("icac.tlv")
}

pub fn pbkdf() -> PbkdfParams {
    PbkdfParams {
        iterations: 1000,
        salt: b"SPAKE2P Key Salt".to_vec(),
    }
}

pub fn info() -> DeviceInfo {
    DeviceInfo {
        vendor_name: "Weft".into(),
        vendor_id: 0xFFF1,
        product_name: "Bridge".into(),
        product_id: 0x8000,
        hardware_version: 1,
        hardware_version_string: "1".into(),
        software_version: 7,
        software_version_string: "0.7".into(),
        manufacturing_date: Some("20261218".into()),
        part_number: None,
        product_url: Some("https://example.com/bridge".into()),
        product_label: None,
        serial_number: Some("SN-0001".into()),
        product_appearance: None,
        local_config: true,
        build_time: 600_000_000,
    }
}

pub fn attestation() -> Attestation {
    Attestation {
        dac: vector("dac.der"),
        pai: vector("pai.der"),
        dac_key: vector_key("dac"),
        certification_declaration: vector("cd1.cms"),
    }
}

pub fn commissioning() -> Commissioning {
    Commissioning {
        flow: CommissioningFlow::Standard,
        capabilities: Capabilities::ON_NETWORK,
        discriminator: Discriminator::new(3840).unwrap(),
        verifier: VerifierValues::derive(PASSCODE, &pbkdf()).unwrap(),
        pbkdf: pbkdf(),
        fail_safe_expiry_length: 60,
        max_cumulative_failsafe: 900,
        announcement_duration: 900,
        location_capability: 2,
        basic_commissioning: true,
        supported_fabrics: 5,
    }
}

pub fn core_with(terms: Option<Terms>, now: Instant) -> NodeCore {
    let mut c = NodeCore::new(info(), attestation(), commissioning(), terms, now).unwrap();
    c.utc_now = Some(AT);
    c
}

pub fn session(id: u64) -> Option<SessionContext> {
    Some(SessionContext {
        id,
        attestation_challenge: [id as u8; 16],
    })
}

/// A PASE session before or after AddNOC.
pub fn pase(id: u64, fabric: u8) -> Ctx {
    Ctx {
        fabric,
        auth: Some(AuthMode::Pase),
        session: session(id),
    }
}

/// A CASE session.
pub fn case(id: u64, fabric: u8) -> Ctx {
    Ctx {
        fabric,
        auth: Some(AuthMode::Case),
        session: session(id),
    }
}

/// The CSR's public key from a CSRResponse's NOCSRElements.
pub fn csr_key(elements: &[u8]) -> [u8; 65] {
    let e = Element::decode(elements).unwrap();
    let Value::Structure(m) = e.value else {
        panic!()
    };
    let Value::Bytes(csr) = &m[0].value else {
        panic!()
    };
    weft_cert::csr::verify(csr).unwrap()
}

/// Runs the commissioning steps up to and including AddNOC over a PASE
/// session, returning the new fabric index.
pub fn commission_to_add_noc(c: &mut NodeCore, d: &mut Drbg, pase_id: u64) -> u8 {
    if c.window().is_none() {
        c.open_initial_window();
    }
    c.pase_established();
    let x = pase(pase_id, 0);
    let (elements, _) = c.csr_request(&x, &[1; 32], false).unwrap();
    let key = csr_key(&elements);
    c.add_trusted_root(&rcac()).unwrap();
    let noc = issue_noc(&key, NODE, d);
    let (s, i) = c
        .add_noc(&x, &noc, Some(&icac()), IPK, ADMIN, 0xFFF1)
        .unwrap();
    assert_eq!(s, weft_node::NocStatus::Ok);
    i.unwrap()
}

/// A fully commissioned node: the fail-safe is committed over CASE.
pub fn commissioned(c: &mut NodeCore, d: &mut Drbg) -> u8 {
    let f = commission_to_add_noc(c, d, 1);
    assert_eq!(
        c.commissioning_complete(&case(2, f)),
        weft_node::CommissioningError::Ok
    );
    c.take_actions();
    c.take_changes();
    c.take_leaving();
    f
}

pub fn has(actions: &[Action], a: &Action) -> bool {
    actions.contains(a)
}

// ----- the engine ---------------------------------------------------------

pub type Node = Engine<u32, u8>;

#[derive(Debug, Clone)]
pub struct Sent {
    pub exchange: u32,
    pub opcode: Opcode,
    pub payload: Vec<u8>,
}

#[derive(Default)]
pub struct Net {
    pub sent: Vec<Sent>,
    pub next: u32,
}

impl Transport<u32, u8> for Net {
    fn send(&mut self, exchange: u32, opcode: Opcode, payload: Vec<u8>) -> Result<(), SendFailed> {
        self.sent.push(Sent {
            exchange,
            opcode,
            payload,
        });
        Ok(())
    }
    fn open(&mut self, _session: u8) -> Option<u32> {
        self.next += 1;
        Some(self.next)
    }
    fn close(&mut self, _exchange: u32) {}
    fn max_payload(&self, _exchange: u32) -> usize {
        1200
    }
}

impl Net {
    pub fn only<M: ActionMessage>(&mut self) -> M {
        let s = self.sent.pop().expect("something sent");
        assert!(self.sent.is_empty(), "one message");
        assert_eq!(s.opcode, M::OPCODE);
        M::decode(&s.payload).expect("decodes")
    }
}

/// A node with the root clusters on endpoint 0.
pub struct Fx {
    pub core: Shared,
    pub n: Node,
    pub net: Net,
    pub now: Instant,
    pub drbg: Drbg,
}

impl Fx {
    pub fn new() -> Self {
        Self::with(None)
    }

    pub fn with(terms: Option<Terms>) -> Self {
        Self::from_core(core_with(terms, Instant::now()))
    }

    pub fn from_core(core: NodeCore) -> Self {
        let now = core.now();
        let core = Arc::new(Mutex::new(core));
        let mut m = DataModel::default();
        let mut ep0 = Endpoint {
            device_types: vec![(0x0016, 3)],
            ..Default::default()
        };
        let ac = ClusterInstance::new(&access_control::DEF, &InstanceConfig::default(), 1).unwrap();
        ep0.clusters.insert(
            access_control::ID,
            Cluster {
                instance: ac,
                server: None,
            },
        );
        let cfg = RootConfig {
            minima: CapabilityMinima {
                case_sessions_per_fabric: 3,
                subscriptions_per_fabric: 3,
                simultaneous_invocations: 1,
                simultaneous_writes: 1,
                read_paths: 9,
                subscribe_paths: 3,
            },
            max_paths_per_invoke: 1,
            interface: "eth0".into(),
            diagnostics: Default::default(),
            localization: Default::default(),
            power_source_configuration: false,
            time_sync: None,
            ota_requestor: None,
            ota_provider: None,
            tls: None,
            joint_fabric_datastore: None,
        };
        let mut v = 100;
        for (id, c) in root_clusters(&core, &cfg, || {
            v += 100;
            v
        })
        .unwrap()
        {
            ep0.clusters.insert(id, c);
        }
        m.endpoints.insert(0, ep0);
        m.configuration_version = 1;
        let (log, _) = EventLog::new(0, 1000, 64 * 1024);
        let acl = AccessControlCluster::new(Limits::default(), 0);
        Self {
            core,
            n: Engine::new(m, acl, log, Config::default(), now),
            net: Net::default(),
            now,
            drbg: drbg(),
        }
    }

    pub fn core(&self) -> std::sync::MutexGuard<'_, NodeCore> {
        self.core.lock().unwrap()
    }

    /// Carries out the actions the core queued, as the runtime does.
    pub fn run_actions(&mut self) -> Vec<Action> {
        let acts = self.core().take_actions();
        for a in &acts {
            match a {
                Action::AddAdminEntry(e) => self.n.access_control.state.acl.push(e.clone()),
                Action::FabricRemoved(f) => self.n.access_control.remove_fabric(*f),
                _ => {}
            }
        }
        acts
    }

    pub fn send<M: ActionMessage>(&mut self, x: u32, peer: &Peer<u8>, m: &M) {
        self.n.receive(
            &mut self.net,
            x,
            peer,
            M::OPCODE as u8,
            &m.encode(),
            self.now,
        );
    }

    pub fn advance(&mut self, d: Duration) {
        self.now += d;
        self.core().handle_timeout(self.now);
        let ch = self.core().take_changes();
        for (c, a) in ch {
            self.n.changed(0, c, a);
        }
    }

    pub fn invoke(
        &mut self,
        peer: &Peer<u8>,
        cluster: u32,
        cmd: u32,
        fields: Value,
    ) -> InvokeResponse {
        self.invoke_timed(peer, cluster, cmd, fields, false)
    }

    pub fn invoke_timed(
        &mut self,
        peer: &Peer<u8>,
        cluster: u32,
        cmd: u32,
        fields: Value,
        timed: bool,
    ) -> InvokeResponse {
        if timed {
            self.send(7, peer, &TimedRequest { timeout_ms: 1000 });
            let _: StatusResponse = self.net.only();
        }
        let req = InvokeRequest {
            timed_request: timed,
            invoke_requests: vec![CommandData {
                path: CommandPath::new(0, cluster, cmd),
                fields: Some(fields),
                command_ref: None,
            }],
            ..Default::default()
        };
        self.send(7, peer, &req);
        let r: InvokeResponseMessage = self.net.only();
        self.run_actions();
        r.invoke_responses[0].clone()
    }

    pub fn read(&mut self, peer: &Peer<u8>, cluster: u32, attr: u32) -> Result<Value, Status> {
        self.read_filtered(peer, cluster, attr, true)
    }

    pub fn read_filtered(
        &mut self,
        peer: &Peer<u8>,
        cluster: u32,
        attr: u32,
        filtered: bool,
    ) -> Result<Value, Status> {
        let req = ReadRequest {
            attribute_requests: vec![AttributePath::new(0, cluster, attr)],
            fabric_filtered: filtered,
            ..Default::default()
        };
        self.send(9, peer, &req);
        let r: ReportData = self.net.only();
        match &r.attribute_reports[0] {
            AttributeReport::Data(d) => Ok(d.data.clone()),
            AttributeReport::Status(s) => Err(s.status.status),
        }
    }

    pub fn write(&mut self, peer: &Peer<u8>, cluster: u32, attr: u32, v: Value) -> Status {
        let req = WriteRequest {
            write_requests: vec![AttributeData {
                data_version: None,
                path: AttributePath::new(0, cluster, attr),
                data: v,
            }],
            ..Default::default()
        };
        self.send(11, peer, &req);
        let r: WriteResponse = self.net.only();
        self.run_actions();
        r.write_responses[0].status.status
    }
}

pub fn pase_peer(session: u8, fabric: u8) -> Peer<u8> {
    Peer {
        session,
        isd: SubjectDescriptor::pase(fabric),
        local_node: None,
        peer_node: None,
        large_transport: false,
        group: None,
        context: Some(SessionContext {
            id: session.into(),
            attestation_challenge: [session; 16],
        }),
    }
}

pub fn case_peer(session: u8, node: u64, fabric: u8) -> Peer<u8> {
    Peer {
        session,
        isd: SubjectDescriptor::case(node, &[], fabric, None),
        local_node: Some(NODE),
        peer_node: Some(node),
        large_transport: false,
        group: None,
        context: Some(SessionContext {
            id: session.into(),
            attestation_challenge: [session; 16],
        }),
    }
}

pub fn fields(f: &[(u8, Value)]) -> Value {
    Value::Structure(
        f.iter()
            .map(|(t, v)| Element::new(Tag::Context(*t), v.clone()))
            .collect(),
    )
}

pub fn field(v: &Value, tag: u8) -> Option<&Value> {
    match v {
        Value::Structure(m) => m
            .iter()
            .find(|e| e.tag == Tag::Context(tag))
            .map(|e| &e.value),
        _ => None,
    }
}

/// The response command's ID and fields, or the status.
pub fn response(r: &InvokeResponse) -> Result<(u32, Value), StatusIB> {
    match r {
        InvokeResponse::Command(c) => Ok((
            c.path.command.unwrap(),
            c.fields.clone().unwrap_or(Value::Null),
        )),
        InvokeResponse::Status(s) => Err(s.status),
    }
}

pub fn status(r: &InvokeResponse) -> StatusIB {
    match r {
        InvokeResponse::Command(_) => StatusIB::SUCCESS,
        InvokeResponse::Status(s) => s.status,
    }
}

pub fn u(v: u64) -> Value {
    Value::Unsigned(v)
}

pub fn b(v: &[u8]) -> Value {
    Value::Bytes(v.to_vec())
}
