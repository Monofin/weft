//! A scripted commissionee for the pure flow: it answers each request
//! the way a device with the configured clusters would, and records what
//! it was sent. Used for what weft-node cannot show, such as Wi-Fi and
//! Thread interfaces.

use std::collections::BTreeMap;
use std::time::Instant;

use weft_controller::attestation::{Offline, TrustStore};
use weft_controller::commissioning::{
    Channel, Commissioning, Env, Input, Output, Params, Reply, Request,
};
use weft_controller::fields::{self, structure};
use weft_controller::ids::{
    general_commissioning as gc, network_commissioning as nc, operational_credentials as oc,
};
use weft_controller::issuer::Authority;
use weft_controller::revocation::NoRevocationData;
use weft_crypto::{Drbg, KeyPair};
use weft_im::{
    AttributeData, AttributePath, AttributeReport, CommandData, CommandPath, CommandStatus,
    InvokeResponse, Status, StatusIB,
};
use weft_tlv::{Element, Tag, Value};

use super::*;

pub const CHALLENGE: [u8; 16] = [0x3C; 16];

/// One request the flow sent.
#[derive(Clone, Debug, PartialEq)]
pub struct Sent {
    pub channel: Channel,
    pub endpoint: u16,
    pub cluster: u32,
    pub command: u32,
    pub fields: Value,
    pub wait: bool,
}

pub struct Fake {
    /// Attribute values by (endpoint, cluster, attribute).
    pub attrs: BTreeMap<(u16, u32, u32), Value>,
    /// NetworkingStatus for AddOrUpdate per endpoint, and for Connect.
    pub add_status: BTreeMap<u16, u64>,
    pub connect_status: BTreeMap<u16, u64>,
    /// Status for each command (cluster, command) to fail with.
    pub fail: BTreeMap<(u32, u32), Status>,
    /// Commands that get no response at all.
    pub silent: Vec<(u32, u32)>,
    pub sent: Vec<Sent>,
    pub reads: Vec<Vec<AttributePath>>,
    pub writes: Vec<Vec<AttributeData>>,
    pub outputs: Vec<Output>,
    op_key: KeyPair,
    drbg: Drbg,
}

fn data(ep: u16, c: u32, a: u32, v: Value) -> AttributeReport {
    AttributeReport::Data(AttributeData {
        data_version: Some(1),
        path: AttributePath::new(ep, c, a),
        data: v,
    })
}

fn tlv(v: Value) -> Vec<u8> {
    Element::new(Tag::Anonymous, v).encode().unwrap()
}

pub fn sign(key: &KeyPair, elements: &[u8], d: &mut Drbg) -> Vec<u8> {
    let mut tbs = elements.to_vec();
    tbs.extend_from_slice(&CHALLENGE);
    key.sign(d, &tbs).0.to_vec()
}

impl Fake {
    /// An Ethernet device like the example node: Basic Information,
    /// General Commissioning and Network Commissioning on endpoint 0.
    pub fn new() -> Self {
        let mut a = BTreeMap::new();
        let mut put = |c, at, v| {
            a.insert((0u16, c, at), v);
        };
        put(
            gc::ID,
            gc::BASIC_COMMISSIONING_INFO,
            structure(vec![(0, Value::Unsigned(60)), (1, Value::Unsigned(900))]),
        );
        put(
            gc::ID,
            gc::SUPPORTS_CONCURRENT_CONNECTION,
            Value::Bool(true),
        );
        put(gc::ID, gc::LOCATION_CAPABILITY, Value::Unsigned(2));
        put(gc::ID, 0xFFFC, Value::Unsigned(0));
        put(0x0028, 2, Value::Unsigned(0xFFF1));
        put(0x0028, 4, Value::Unsigned(0x8000));
        put(0x0028, 0x0A, Value::Unsigned(7));
        put(
            nc::ID,
            0xFFFC,
            Value::Unsigned(u64::from(nc::FEATURE_ETHERNET)),
        );
        put(0x001F, 0xFFFC, Value::Unsigned(0));
        let mut d = Drbg::new(b"fake device");
        Self {
            attrs: a,
            add_status: BTreeMap::new(),
            connect_status: BTreeMap::new(),
            fail: BTreeMap::new(),
            silent: Vec::new(),
            sent: Vec::new(),
            reads: Vec::new(),
            writes: Vec::new(),
            outputs: Vec::new(),
            op_key: KeyPair::generate(&mut d),
            drbg: d,
        }
    }

    pub fn set(&mut self, ep: u16, c: u32, a: u32, v: Value) {
        self.attrs.insert((ep, c, a), v);
    }

    /// A device with Network Commissioning instances of `features` on
    /// these endpoints.
    pub fn with_interfaces(mut self, list: &[(u16, u32)]) -> Self {
        self.attrs
            .retain(|(_, c, a), _| !(*c == nc::ID && *a == 0xFFFC));
        for (ep, f) in list {
            self.set(*ep, nc::ID, 0xFFFC, Value::Unsigned(u64::from(*f)));
        }
        self
    }

    fn read(&self, paths: &[AttributePath]) -> Vec<AttributeReport> {
        let mut out = Vec::new();
        for p in paths {
            for ((ep, c, a), v) in &self.attrs {
                if p.endpoint.is_none_or(|e| e == *ep)
                    && p.cluster == Some(*c)
                    && p.attribute == Some(*a)
                {
                    out.push(data(*ep, *c, *a, v.clone()));
                }
            }
        }
        out
    }

    fn command(&mut self, ep: u16, c: u32, cmd: u32, f: &Value) -> Option<InvokeResponse> {
        if self.silent.contains(&(c, cmd)) {
            return None;
        }
        if let Some(s) = self.fail.get(&(c, cmd)) {
            return Some(InvokeResponse::Status(CommandStatus {
                path: CommandPath::new(ep, c, cmd),
                status: StatusIB {
                    status: *s,
                    cluster_status: None,
                },
                command_ref: None,
            }));
        }
        let u = Value::Unsigned;
        let resp = |cmd: u32, v: Vec<(u8, Value)>| {
            Some(InvokeResponse::Command(CommandData {
                path: CommandPath::new(ep, c, cmd),
                fields: Some(structure(v)),
                command_ref: None,
            }))
        };
        let ok = || {
            Some(InvokeResponse::Status(CommandStatus {
                path: CommandPath::new(ep, c, cmd),
                status: StatusIB {
                    status: Status::SUCCESS,
                    cluster_status: None,
                },
                command_ref: None,
            }))
        };
        match (c, cmd) {
            (gc::ID, gc::ARM_FAIL_SAFE)
            | (gc::ID, gc::SET_REGULATORY_CONFIG)
            | (gc::ID, gc::COMMISSIONING_COMPLETE)
            | (gc::ID, gc::SET_TC_ACKNOWLEDGEMENTS) => {
                resp(cmd + 1, vec![(0, u(0)), (1, Value::Utf8(String::new()))])
            }
            (oc::ID, oc::CERTIFICATE_CHAIN_REQUEST) => {
                let which = fields::uint(f, 0).unwrap();
                let cert = if which == 1 {
                    vector("dac.der")
                } else {
                    vector("pai.der")
                };
                resp(
                    oc::CERTIFICATE_CHAIN_RESPONSE,
                    vec![(0, Value::Bytes(cert))],
                )
            }
            (oc::ID, oc::ATTESTATION_REQUEST) => {
                let nonce = fields::bytes(f, 0).unwrap().to_vec();
                let e = tlv(structure(vec![
                    (1, Value::Bytes(vector("cd1.cms"))),
                    (2, Value::Bytes(nonce)),
                    (3, u(u64::from(AT))),
                ]));
                let s = sign(&vector_key("dac"), &e, &mut self.drbg);
                resp(
                    oc::ATTESTATION_RESPONSE,
                    vec![(0, Value::Bytes(e)), (1, Value::Bytes(s))],
                )
            }
            (oc::ID, oc::CSR_REQUEST) => {
                let nonce = fields::bytes(f, 0).unwrap().to_vec();
                let csr = weft_cert::csr::generate(&self.op_key, &mut self.drbg);
                let e = tlv(structure(vec![
                    (1, Value::Bytes(csr)),
                    (2, Value::Bytes(nonce)),
                ]));
                let s = sign(&vector_key("dac"), &e, &mut self.drbg);
                resp(
                    oc::CSR_RESPONSE,
                    vec![(0, Value::Bytes(e)), (1, Value::Bytes(s))],
                )
            }
            (oc::ID, oc::ADD_TRUSTED_ROOT_CERTIFICATE) => ok(),
            (oc::ID, oc::ADD_NOC) | (oc::ID, oc::UPDATE_FABRIC_LABEL) => {
                resp(oc::NOC_RESPONSE, vec![(0, u(0)), (1, u(1))])
            }
            (nc::ID, nc::ADD_OR_UPDATE_WIFI_NETWORK)
            | (nc::ID, nc::ADD_OR_UPDATE_THREAD_NETWORK) => {
                let s = self.add_status.get(&ep).copied().unwrap_or(0);
                resp(nc::NETWORK_CONFIG_RESPONSE, vec![(0, u(s))])
            }
            (nc::ID, nc::REMOVE_NETWORK) => resp(nc::NETWORK_CONFIG_RESPONSE, vec![(0, u(0))]),
            (nc::ID, nc::CONNECT_NETWORK) => {
                let s = self.connect_status.get(&ep).copied().unwrap_or(0);
                resp(
                    nc::CONNECT_NETWORK_RESPONSE,
                    vec![(0, u(s)), (2, Value::Signed(0))],
                )
            }
            (0x0038, 0x02) => resp(0x03, vec![(0, Value::Bool(true))]),
            (0x001F, 0x00) => resp(0x01, vec![(0, u(77))]),
            _ => ok(),
        }
    }

    /// Answers one output; `None` when the flow is done or asks.
    pub fn answer(&mut self, o: &Output) -> Option<Input> {
        self.outputs.push(o.clone());
        match o {
            Output::Send(ch, Request::Read(paths) | Request::ReadAll(paths)) => {
                self.reads.push(paths.clone());
                let _ = ch;
                Some(Input::Reply(Reply::Read(self.read(paths))))
            }
            Output::Send(ch, Request::Write(d)) => {
                let _ = ch;
                self.writes.push(d.clone());
                Some(Input::Reply(Reply::Write(vec![Status::SUCCESS; d.len()])))
            }
            Output::Send(
                ch,
                Request::Invoke {
                    endpoint,
                    cluster,
                    command,
                    fields,
                    wait,
                    ..
                },
            ) => {
                self.sent.push(Sent {
                    channel: *ch,
                    endpoint: *endpoint,
                    cluster: *cluster,
                    command: *command,
                    fields: fields.clone(),
                    wait: *wait,
                });
                if !*wait {
                    return Some(Input::Reply(Reply::Invoke(None)));
                }
                match self.command(*endpoint, *cluster, *command, fields) {
                    Some(r) => Some(Input::Reply(Reply::Invoke(Some(r)))),
                    None => Some(Input::Reply(Reply::Failed(None))),
                }
            }
            Output::OpenCase { .. } => Some(Input::Reply(Reply::CaseOpen)),
            Output::ClosePase => Some(Input::Reply(Reply::PaseClosed)),
            Output::Ask(_) | Output::Done(_) => None,
        }
    }

    /// The commands sent, as (endpoint, cluster, command).
    pub fn commands(&self) -> Vec<(u16, u32, u32)> {
        self.sent
            .iter()
            .map(|s| (s.endpoint, s.cluster, s.command))
            .collect()
    }
}

/// The commissioner's side for the pure flow.
pub struct Side {
    pub authority: Authority,
    pub drbg: Drbg,
    pub trust: TrustStore,
    pub fabric_id: u64,
    pub now: Instant,
}

impl Side {
    pub fn new() -> Self {
        let mut drbg = Drbg::new(b"side");
        let mut authority = Authority::new(9, None, validity(), &mut drbg).unwrap();
        let fabric_id = authority.new_fabric(Some(0xFAB), &mut drbg).unwrap();
        Self {
            authority,
            drbg,
            trust: trust(),
            fabric_id,
            now: Instant::now(),
        }
    }

    pub fn params(&self) -> Params {
        Params::new(self.fabric_id, 0x1111, ADMIN_VENDOR)
    }

    pub fn step(&mut self, flow: &mut Commissioning, input: Input) -> Output {
        let mut env = Env {
            authority: &mut self.authority,
            drbg: &mut self.drbg,
            trust: &self.trust,
            revocation: &NoRevocationData,
            ledger: &Offline,
            challenge: CHALLENGE,
            now: self.now,
            utc: Some((unix_us(AT), self.now)),
        };
        flow.step(&mut env, input)
    }

    /// Runs the flow against `dev` until it asks or ends.
    pub fn run(&mut self, flow: &mut Commissioning, dev: &mut Fake, first: Input) -> Output {
        let mut input = first;
        loop {
            let o = self.step(flow, input);
            match dev.answer(&o) {
                Some(i) => input = i,
                None => return o,
            }
        }
    }
}
