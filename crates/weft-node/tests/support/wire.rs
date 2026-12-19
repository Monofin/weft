//! A node runtime and commissioners on an in-memory network: datagrams go
//! between them as the node and the session managers produce them, and
//! time moves only when a test moves it.

#![allow(dead_code)]

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use weft_cert::ChainTime;
use weft_crypto::{Drbg, KeyPair};
use weft_dnssd::ServiceSpec;
use weft_dnssd::matter::CommissionableTxt;
use weft_im::acl::{Limits, SubjectDescriptor};
use weft_im::clusters::access_control::AccessControlCluster;
use weft_im::engine::client::{ClientEvent, Command, Interaction};
use weft_im::engine::model::DataModel;
use weft_im::engine::{Config, Engine, Peer, SendFailed, SessionContext, Transport};
use weft_im::model::event::EventLog;
use weft_im::*;
use weft_message::layer::MAX_UDP_MESSAGE_SIZE;
use weft_message::{
    ConnectionHandle, Establishment, Event, ExchangeHandle, MessageLayer, MrpParameters, Outgoing,
    ProtocolId, SessionHandle, StreamOutput,
};
use weft_node::clusters::{general_commissioning as gc, operational_credentials as oc};
use weft_node::factory::FactoryData;
use weft_node::runtime::{Config as NodeConfig, MdnsHost, MemoryStore, Node};
use weft_onboarding::CommissioningFlow;
use weft_session::fabric::{EpochKey, OperationalCredentials};
use weft_session::{SessionEvent, SessionManager, SessionParameters};
use weft_tlv::Value;

use super::*;

pub const NODE_ADDR: &str = "[fe80::1%1]:5540";

pub fn node_addr() -> SocketAddr {
    NODE_ADDR.parse().unwrap()
}

pub fn factory(flow: CommissioningFlow) -> FactoryData {
    let mut c = commissioning();
    c.flow = flow;
    FactoryData {
        info: info(),
        attestation: attestation(),
        commissioning: c,
    }
}

pub fn host() -> MdnsHost {
    MdnsHost {
        host: weft_dnssd::matter::host_name(&[2, 0, 0, 0, 0, 1]).unwrap(),
        addresses: vec!["fe80::1".parse().unwrap()],
    }
}

/// The engine's view of a session manager's message layer.
struct Glue<'a> {
    sm: &'a mut SessionManager,
    now: Instant,
}

impl Transport<ExchangeHandle, SessionHandle> for Glue<'_> {
    fn send(
        &mut self,
        x: ExchangeHandle,
        opcode: Opcode,
        payload: Vec<u8>,
    ) -> Result<(), SendFailed> {
        self.sm
            .layer()
            .send(
                x,
                Outgoing {
                    protocol: ProtocolId::INTERACTION_MODEL,
                    opcode: opcode as u8,
                    payload: &payload,
                    reliable: true,
                },
                self.now,
            )
            .map_err(|_| SendFailed)
    }
    fn open(&mut self, s: SessionHandle) -> Option<ExchangeHandle> {
        self.sm.layer().new_exchange(s).ok()
    }
    fn close(&mut self, x: ExchangeHandle) {
        self.sm.layer().close_exchange(x, self.now);
    }
    fn max_payload(&self, x: ExchangeHandle) -> usize {
        // Over TCP, what the peer takes less the same headers.
        let l = self.sm.message_layer();
        l.exchange_session(x)
            .filter(|s| matches!(l.session_link(*s), Some(weft_message::Link::Tcp(_))))
            .and_then(|s| l.max_message_size(s))
            .map_or(MAX_UDP_MESSAGE_SIZE - 52, |m| m - 52)
    }
}

/// A commissioner or administrator: a session manager and an IM client.
pub struct Admin {
    pub sm: SessionManager,
    pub im: Engine<ExchangeHandle, SessionHandle>,
    pub addr: SocketAddr,
    /// Session events other than messages.
    pub events: Vec<SessionEvent>,
    /// Client events.
    pub client: Vec<ClientEvent>,
    pub node_id: u64,
    pub creds: Option<OperationalCredentials>,
}

impl Admin {
    fn new(n: u16, now: Instant) -> Self {
        let mut layer = MessageLayer::new(Drbg::new(format!("admin {n}").as_bytes()));
        layer.register_protocol(ProtocolId::INTERACTION_MODEL);
        layer.register_protocol(ProtocolId::BDX);
        let mut sm = SessionManager::new(layer, SessionParameters::local());
        sm.set_chain_time(ChainTime::Trusted(AT));
        let (log, _) = EventLog::new(0, 1, 1024);
        Self {
            sm,
            im: Engine::new(
                DataModel::default(),
                AccessControlCluster::new(Limits::default(), 0),
                log,
                Config::default(),
                now,
            ),
            addr: format!("[fe80::{}%1]:{}", n + 1, 5540 + n).parse().unwrap(),
            events: Vec::new(),
            client: Vec::new(),
            node_id: ADMIN + u64::from(n) - 1,
            creds: None,
        }
    }

    /// Operational credentials on the example fabric, for this admin's
    /// node ID.
    pub fn join_fabric(&mut self, drbg: &mut Drbg) {
        let key = KeyPair::generate(drbg);
        let noc = issue_noc(&key.public_key().to_uncompressed(), self.node_id, drbg);
        let c = OperationalCredentials::new(
            1,
            rcac(),
            Some(icac()),
            noc,
            key,
            &[EpochKey {
                start_time: 0,
                key: IPK,
            }],
        )
        .unwrap();
        self.sm.set_fabrics(vec![c.clone()]);
        self.creds = Some(c);
    }

    fn peer(&self, session: SessionHandle) -> Option<Peer<SessionHandle>> {
        let i = self.sm.session_info(session)?;
        Some(Peer {
            session,
            isd: match i.establishment {
                Establishment::Pase => SubjectDescriptor::pase(i.fabric_index),
                Establishment::Case => {
                    SubjectDescriptor::case(i.peer_node_id, &i.peer_cats, i.fabric_index, None)
                }
            },
            local_node: None,
            peer_node: (i.establishment == Establishment::Case).then_some(i.peer_node_id),
            // Large Message commands come only over TCP.
            large_transport: matches!(
                self.sm.message_layer().session_link(session),
                Some(weft_message::layer::Link::Tcp(_))
            ),
            group: None,
            context: Some(SessionContext {
                id: session.id(),
                attestation_challenge: self.sm.attestation_challenge(session)?,
            }),
        })
    }

    fn process(&mut self, now: Instant) {
        while let Some(e) = self.sm.poll_event() {
            match e {
                SessionEvent::Layer(Event::Message(r))
                    if r.protocol == ProtocolId::INTERACTION_MODEL =>
                {
                    let Some(p) = self.peer(r.session) else {
                        continue;
                    };
                    let mut t = Glue {
                        sm: &mut self.sm,
                        now,
                    };
                    self.im
                        .receive(&mut t, r.exchange, &p, r.opcode, &r.payload, now);
                }
                SessionEvent::Layer(Event::DeliveryFailed { exchange, .. }) => {
                    let mut t = Glue {
                        sm: &mut self.sm,
                        now,
                    };
                    self.im.exchange_failed(&mut t, exchange);
                }
                SessionEvent::SessionClosed { session, .. } => {
                    self.im.session_closed(session);
                    self.events.push(e);
                }
                e => self.events.push(e),
            }
        }
        self.client.extend(self.im.client.take_events());
    }

    /// The established PASE and CASE sessions.
    pub fn session_of(&self, e: Establishment) -> Option<SessionHandle> {
        self.sm
            .sessions()
            .find(|(_, i)| i.establishment == e)
            .map(|(h, _)| h)
    }
}

/// The node and its administrators.
pub struct World {
    pub node: Node<MemoryStore>,
    pub store: MemoryStore,
    pub admins: Vec<Admin>,
    pub now: Instant,
    pub drbg: Drbg,
    /// Drop every datagram to the node while set.
    pub cut_to_node: bool,
    /// Drop every datagram from the node while set.
    pub cut_from_node: bool,
    /// Every datagram the node sent, delivered or not.
    pub sniff: Vec<Vec<u8>>,
    /// Drop unencrypted messages to the node with this opcode.
    pub drop_opcode: Option<u8>,
    /// The node's configuration, kept across restarts.
    pub config: NodeConfig,
    /// TCP connections: the admin, its end, the node's end.
    pub tcp: Vec<(usize, ConnectionHandle, ConnectionHandle)>,
    /// Every framed TCP write the node made, delivered or not.
    pub tcp_sniff: Vec<Vec<u8>>,
    /// Recovery channels (provisional): the admin, its end, the node's end.
    pub channels: Vec<(usize, ConnectionHandle, ConnectionHandle)>,
    /// Every message the node sent on a recovery channel.
    pub channel_sniff: Vec<Vec<u8>>,
}

impl World {
    pub fn new(flow: CommissioningFlow) -> Self {
        Self::with_store(flow, MemoryStore::default(), Instant::now())
    }

    pub fn with_store(flow: CommissioningFlow, store: MemoryStore, now: Instant) -> Self {
        Self::configured(flow, NodeConfig::new("eth0"), store, now)
    }

    /// A node with configuration `config`.
    pub fn configured(
        flow: CommissioningFlow,
        config: NodeConfig,
        store: MemoryStore,
        now: Instant,
    ) -> Self {
        let node = Node::new(
            factory(flow),
            config.clone(),
            store.clone(),
            Some(host()),
            now,
        )
        .unwrap();
        Self {
            node,
            store,
            admins: Vec::new(),
            now,
            drbg: drbg(),
            cut_to_node: false,
            cut_from_node: false,
            sniff: Vec::new(),
            drop_opcode: None,
            config,
            tcp: Vec::new(),
            tcp_sniff: Vec::new(),
            channels: Vec::new(),
            channel_sniff: Vec::new(),
        }
    }

    /// A node that boots again from the same store, a minute later.
    pub fn restart(self) -> Self {
        let mut w = Self::configured(
            self.node.flow(),
            self.config,
            self.store,
            self.now + Duration::from_secs(60),
        );
        w.drbg = self.drbg;
        w
    }

    pub fn admin(&mut self) -> usize {
        let n = self.admins.len() as u16 + 1;
        self.admins.push(Admin::new(n, self.now));
        self.admins.len() - 1
    }

    /// Delivers datagrams until none are left.
    pub fn pump(&mut self) {
        let now = self.now;
        loop {
            let mut moved = false;
            while let Some(t) = self.node.poll_transmit() {
                moved = true;
                self.sniff.push(t.data.clone());
                if self.cut_from_node {
                    continue;
                }
                if let Some(a) = self.admins.iter_mut().find(|a| a.addr == t.to) {
                    a.sm.receive(&t.data, node_addr(), now);
                    // One datagram at a time: a message is handled while
                    // its session still exists.
                    a.process(now);
                }
            }
            for i in 0..self.admins.len() {
                self.admins[i].process(now);
                while let Some(t) = self.admins[i].sm.poll_transmit() {
                    moved = true;
                    if self.cut_to_node
                        || t.to != node_addr()
                        || self.drop_opcode.is_some()
                            && unsecured_opcode(&t.data) == self.drop_opcode
                    {
                        continue;
                    }
                    let from = self.admins[i].addr;
                    self.node.receive(&t.data, from, now).unwrap();
                }
                self.admins[i].process(now);
            }
            moved |= self.pump_tcp();
            #[cfg(feature = "provisional")]
            {
                moved |= self.pump_channels();
            }
            while self.node.poll_mdns_transmit().is_some() {}
            if !moved {
                break;
            }
        }
    }

    /// Carries TCP bytes and closes both ways; whether anything moved.
    fn pump_tcp(&mut self) -> bool {
        let now = self.now;
        let mut moved = false;
        while let Some(o) = self.node.poll_tcp() {
            moved = true;
            match o {
                StreamOutput::Send { connection, data } => {
                    self.tcp_sniff.push(data.clone());
                    if let Some(&(a, mine, _)) = self.tcp.iter().find(|t| t.2 == connection) {
                        self.admins[a].sm.receive_stream(mine, &data, now);
                        self.admins[a].process(now);
                    }
                }
                StreamOutput::Close { connection } => {
                    if let Some(i) = self.tcp.iter().position(|t| t.2 == connection) {
                        let (a, mine, _) = self.tcp.remove(i);
                        self.admins[a].sm.connection_closed(mine, now);
                        self.admins[a].process(now);
                    }
                }
            }
        }
        for i in 0..self.admins.len() {
            while let Some(o) = self.admins[i].sm.poll_stream() {
                moved = true;
                match o {
                    StreamOutput::Send { connection, data } => {
                        if let Some(&(_, _, theirs)) = self.tcp.iter().find(|t| t.1 == connection) {
                            self.node.receive_tcp(theirs, &data, now).unwrap();
                        }
                    }
                    StreamOutput::Close { connection } => {
                        if let Some(j) = self.tcp.iter().position(|t| t.1 == connection) {
                            let (_, _, theirs) = self.tcp.remove(j);
                            self.node.tcp_closed(theirs, now).unwrap();
                        }
                    }
                }
            }
            self.admins[i].process(now);
        }
        moved
    }

    /// Carries recovery channel messages and closes both ways (Network
    /// Recovery, provisional); whether anything moved.
    #[cfg(feature = "provisional")]
    fn pump_channels(&mut self) -> bool {
        let now = self.now;
        let mut moved = false;
        while let Some(o) = self.node.poll_recovery_channel() {
            moved = true;
            match o {
                StreamOutput::Send { connection, data } => {
                    self.channel_sniff.push(data.clone());
                    if let Some(&(a, mine, _)) = self.channels.iter().find(|t| t.2 == connection) {
                        self.admins[a].sm.receive_channel(mine, &data, now);
                        self.admins[a].process(now);
                    }
                }
                StreamOutput::Close { connection } => {
                    if let Some(i) = self.channels.iter().position(|t| t.2 == connection) {
                        let (a, mine, _) = self.channels.remove(i);
                        self.admins[a].sm.connection_closed(mine, now);
                        self.admins[a].process(now);
                    }
                }
            }
        }
        for i in 0..self.admins.len() {
            while let Some(o) = self.admins[i].sm.poll_channel() {
                moved = true;
                match o {
                    StreamOutput::Send { connection, data } => {
                        if let Some(&(_, _, theirs)) =
                            self.channels.iter().find(|t| t.1 == connection)
                        {
                            self.node
                                .receive_recovery_channel(theirs, &data, now)
                                .unwrap();
                        }
                    }
                    StreamOutput::Close { connection } => {
                        if let Some(j) = self.channels.iter().position(|t| t.1 == connection) {
                            let (_, _, theirs) = self.channels.remove(j);
                            self.node.recovery_channel_closed(theirs, now).unwrap();
                        }
                    }
                }
            }
            self.admins[i].process(now);
        }
        moved
    }

    /// A recovery channel from admin `a` to the node (provisional): the
    /// admin's end, or `None` if the node refused it.
    #[cfg(feature = "provisional")]
    pub fn connect_channel(&mut self, a: usize) -> Option<ConnectionHandle> {
        let now = self.now;
        let theirs = self.node.recovery_channel_opened(now)?;
        let mine = self.admins[a].sm.channel_opened(now);
        self.channels.push((a, mine, theirs));
        self.pump();
        Some(mine)
    }

    /// CASE from admin `a` to `node_id` over a new recovery channel
    /// (provisional).
    #[cfg(feature = "provisional")]
    pub fn case_channel(&mut self, a: usize, node_id: u64) -> Option<SessionHandle> {
        let c = self.connect_channel(a)?;
        self.admins[a].events.clear();
        let now = self.now;
        self.admins[a].sm.start_case_over(c, 1, node_id, now).ok()?;
        self.pump();
        self.admins[a].events.iter().find_map(|e| match e {
            SessionEvent::CaseEstablished { session, .. } => Some(*session),
            _ => None,
        })
    }

    /// A TCP connection from admin `a` to the node: the admin's end, or
    /// `None` if the node refused it.
    pub fn connect_tcp(&mut self, a: usize) -> Option<ConnectionHandle> {
        let now = self.now;
        let from = self.admins[a].addr;
        let theirs = self.node.tcp_accepted(from, now).unwrap()?;
        let mine = self.admins[a].sm.connected(node_addr(), now);
        self.tcp.push((a, mine, theirs));
        self.pump();
        Some(mine)
    }

    /// CASE from admin `a` to `node_id` over a new TCP connection.
    pub fn case_tcp(&mut self, a: usize, node_id: u64) -> Option<SessionHandle> {
        let c = self.connect_tcp(a)?;
        self.admins[a].events.clear();
        let now = self.now;
        self.admins[a].sm.start_case_over(c, 1, node_id, now).ok()?;
        self.pump();
        self.admins[a].events.iter().find_map(|e| match e {
            SessionEvent::CaseEstablished { session, .. } => Some(*session),
            _ => None,
        })
    }

    /// Moves time on by `d`, running every timer due on the way.
    pub fn advance(&mut self, d: Duration) {
        let end = self.now + d;
        loop {
            let mut next = self.node.poll_timeout();
            for a in &self.admins {
                for t in [a.sm.poll_timeout(), a.im.poll_timeout()]
                    .into_iter()
                    .flatten()
                {
                    next = Some(next.map_or(t, |n| n.min(t)));
                }
            }
            let step = match next {
                Some(t) if t <= end => t.max(self.now),
                _ => end,
            };
            self.now = step;
            self.node.handle_timeout(step).unwrap();
            for a in &mut self.admins {
                a.sm.handle_timeout(step);
                let mut t = Glue {
                    sm: &mut a.sm,
                    now: step,
                };
                a.im.handle_timeout(&mut t, step);
            }
            self.pump();
            if step >= end {
                break;
            }
        }
    }

    // ----- discovery ------------------------------------------------------

    /// The Commissionable Node service, if published.
    pub fn commissionable(&self) -> Option<(ServiceSpec, CommissionableTxt)> {
        self.node
            .advertised()
            .into_iter()
            .find(|s| s.service == "_matterc._udp")
            .map(|s| {
                let t = CommissionableTxt::parse(&s.txt);
                (s, t)
            })
    }

    /// The Operational services' instance names.
    pub fn operational(&self) -> Vec<String> {
        self.node
            .advertised()
            .into_iter()
            .filter(|s| s.service == "_matter._tcp")
            .map(|s| s.instance)
            .collect()
    }

    // ----- sessions ---------------------------------------------------------

    /// PASE from admin `a` with `passcode`: the new session, or `None` if
    /// it failed.
    pub fn pase(&mut self, a: usize, passcode: u32) -> Option<SessionHandle> {
        self.admins[a].events.clear();
        let now = self.now;
        self.admins[a]
            .sm
            .start_pase(node_addr(), passcode, None, now)
            .ok()?;
        self.pump();
        self.admins[a].events.iter().find_map(|e| match e {
            SessionEvent::PaseEstablished { session, .. } => Some(*session),
            _ => None,
        })
    }

    /// CASE from admin `a` to `node_id`.
    pub fn case(&mut self, a: usize, node_id: u64) -> Option<SessionHandle> {
        self.admins[a].events.clear();
        let now = self.now;
        self.admins[a]
            .sm
            .start_case(node_addr(), 1, node_id, MrpParameters::default(), now)
            .ok()?;
        self.pump();
        self.admins[a].events.iter().find_map(|e| match e {
            SessionEvent::CaseEstablished { session, .. } => Some(*session),
            _ => None,
        })
    }

    // ----- interactions -----------------------------------------------------

    fn finish(&mut self, a: usize, i: Interaction) -> Vec<ClientEvent> {
        self.pump();
        let mut out = Vec::new();
        self.admins[a].client.retain(|e| {
            let mine = match e {
                ClientEvent::Report { interaction, .. } => *interaction == Some(i),
                ClientEvent::ReadDone(x)
                | ClientEvent::WriteStatuses(x, _)
                | ClientEvent::WriteDone(x)
                | ClientEvent::InvokeResponse(x, _)
                | ClientEvent::InvokeDone(x)
                | ClientEvent::Failed(x, _)
                | ClientEvent::SubscriptionActive { interaction: x, .. } => *x == i,
                _ => false,
            };
            if mine {
                out.push(e.clone());
            }
            !mine
        });
        out
    }

    /// Sends an Invoke and returns at once: its interaction, for
    /// [`World::events_of`] later.
    #[allow(clippy::too_many_arguments)]
    pub fn start_invoke_at(
        &mut self,
        a: usize,
        s: SessionHandle,
        endpoint: u16,
        cluster: u32,
        cmd: u32,
        fields: Value,
        response: Option<u32>,
    ) -> Interaction {
        let now = self.now;
        let ad = &mut self.admins[a];
        let mut t = Glue {
            sm: &mut ad.sm,
            now,
        };
        let i = ad
            .im
            .client
            .invoke(
                &mut t,
                s,
                vec![Command {
                    data: CommandData {
                        path: CommandPath::new(endpoint, cluster, cmd),
                        fields: Some(fields),
                        command_ref: None,
                    },
                    response,
                }],
                None,
                false,
            )
            .expect("invoke sent");
        self.pump();
        i
    }

    /// Sends a timed Invoke on an endpoint and returns at once: its
    /// interaction, for [`World::events_of`] later.
    #[allow(clippy::too_many_arguments)]
    pub fn start_invoke_timed_at(
        &mut self,
        a: usize,
        s: SessionHandle,
        endpoint: u16,
        cluster: u32,
        cmd: u32,
        fields: Value,
        response: Option<u32>,
    ) -> Interaction {
        let now = self.now;
        let ad = &mut self.admins[a];
        let mut t = Glue {
            sm: &mut ad.sm,
            now,
        };
        let i = ad
            .im
            .client
            .invoke(
                &mut t,
                s,
                vec![Command {
                    data: CommandData {
                        path: CommandPath::new(endpoint, cluster, cmd),
                        fields: Some(fields),
                        command_ref: None,
                    },
                    response,
                }],
                Some(1000),
                false,
            )
            .expect("invoke sent");
        self.pump();
        i
    }

    /// A timed Invoke on another endpoint.
    #[allow(clippy::too_many_arguments)]
    pub fn invoke_timed_at(
        &mut self,
        a: usize,
        s: SessionHandle,
        endpoint: u16,
        cluster: u32,
        cmd: u32,
        fields: Value,
        response: Option<u32>,
    ) -> Option<InvokeResponse> {
        self.invoke_with(a, s, endpoint, cluster, cmd, fields, response, Some(1000))
    }

    /// Sends a timed Invoke and returns at once: its interaction.
    pub fn start_timed_invoke_at(
        &mut self,
        a: usize,
        s: SessionHandle,
        endpoint: u16,
        cluster: u32,
        cmd: u32,
        fields: Value,
    ) -> Interaction {
        self.start_invoke_timed_at(a, s, endpoint, cluster, cmd, fields, None)
    }

    /// What has happened to an interaction so far.
    pub fn events_of(&mut self, a: usize, i: Interaction) -> Vec<ClientEvent> {
        self.finish(a, i)
    }

    /// Invokes a command on endpoint 0; the response, or `None` when the
    /// interaction failed without one.
    pub fn invoke(
        &mut self,
        a: usize,
        s: SessionHandle,
        cluster: u32,
        cmd: u32,
        fields: Value,
        response: Option<u32>,
    ) -> Option<InvokeResponse> {
        self.invoke_with(a, s, 0, cluster, cmd, fields, response, None)
    }

    /// Invokes a command on another endpoint.
    #[allow(clippy::too_many_arguments)]
    pub fn invoke_at(
        &mut self,
        a: usize,
        s: SessionHandle,
        endpoint: u16,
        cluster: u32,
        cmd: u32,
        fields: Value,
        response: Option<u32>,
    ) -> Option<InvokeResponse> {
        self.invoke_with(a, s, endpoint, cluster, cmd, fields, response, None)
    }

    /// A timed Invoke.
    pub fn invoke_timed(
        &mut self,
        a: usize,
        s: SessionHandle,
        cluster: u32,
        cmd: u32,
        fields: Value,
    ) -> Option<InvokeResponse> {
        self.invoke_with(a, s, 0, cluster, cmd, fields, None, Some(1000))
    }

    #[allow(clippy::too_many_arguments)]
    fn invoke_with(
        &mut self,
        a: usize,
        s: SessionHandle,
        endpoint: u16,
        cluster: u32,
        cmd: u32,
        fields: Value,
        response: Option<u32>,
        timed: Option<u16>,
    ) -> Option<InvokeResponse> {
        let now = self.now;
        let ad = &mut self.admins[a];
        let mut t = Glue {
            sm: &mut ad.sm,
            now,
        };
        let i = ad
            .im
            .client
            .invoke(
                &mut t,
                s,
                vec![Command {
                    data: CommandData {
                        path: CommandPath::new(endpoint, cluster, cmd),
                        fields: Some(fields),
                        command_ref: None,
                    },
                    response,
                }],
                timed,
                false,
            )
            .ok()?;
        self.finish(a, i).into_iter().find_map(|e| match e {
            ClientEvent::InvokeResponse(_, r) => Some(r),
            _ => None,
        })
    }

    /// Reads one attribute of endpoint 0.
    pub fn read(
        &mut self,
        a: usize,
        s: SessionHandle,
        cluster: u32,
        attr: u32,
    ) -> Result<Value, Status> {
        self.read_at(a, s, 0, cluster, attr)
    }

    /// Reads one attribute.
    pub fn read_at(
        &mut self,
        a: usize,
        s: SessionHandle,
        endpoint: u16,
        cluster: u32,
        attr: u32,
    ) -> Result<Value, Status> {
        self.read_with(a, s, endpoint, cluster, attr, true)
    }

    /// Reads one attribute without fabric filtering.
    pub fn read_unfiltered_at(
        &mut self,
        a: usize,
        s: SessionHandle,
        endpoint: u16,
        cluster: u32,
        attr: u32,
    ) -> Result<Value, Status> {
        self.read_with(a, s, endpoint, cluster, attr, false)
    }

    fn read_with(
        &mut self,
        a: usize,
        s: SessionHandle,
        endpoint: u16,
        cluster: u32,
        attr: u32,
        fabric_filtered: bool,
    ) -> Result<Value, Status> {
        let now = self.now;
        let ad = &mut self.admins[a];
        let mut t = Glue {
            sm: &mut ad.sm,
            now,
        };
        let req = ReadRequest {
            attribute_requests: vec![AttributePath::new(endpoint, cluster, attr)],
            fabric_filtered,
            ..Default::default()
        };
        let i = ad
            .im
            .client
            .read(&mut t, s, &req)
            .map_err(|_| Status::FAILURE)?;
        for e in self.finish(a, i) {
            match e {
                ClientEvent::Report { attributes, .. } => {
                    return match attributes.into_iter().next() {
                        Some(AttributeReport::Data(d)) => Ok(d.data),
                        Some(AttributeReport::Status(s)) => Err(s.status.status),
                        None => Err(Status::FAILURE),
                    };
                }
                ClientEvent::Failed(_, st) => return Err(st.unwrap_or(Status::FAILURE)),
                _ => {}
            }
        }
        Err(Status::FAILURE)
    }

    /// Reads attribute paths (wildcards and flags allowed): every report,
    /// in order.
    pub fn read_paths(
        &mut self,
        a: usize,
        s: SessionHandle,
        paths: Vec<AttributePath>,
    ) -> Vec<AttributeReport> {
        let now = self.now;
        let ad = &mut self.admins[a];
        let mut t = Glue {
            sm: &mut ad.sm,
            now,
        };
        let req = ReadRequest {
            attribute_requests: paths,
            fabric_filtered: true,
            ..Default::default()
        };
        let i = ad.im.client.read(&mut t, s, &req).expect("read");
        self.finish(a, i)
            .into_iter()
            .flat_map(|e| match e {
                ClientEvent::Report { attributes, .. } => attributes,
                _ => Vec::new(),
            })
            .collect()
    }

    /// Subscribes to every event of endpoint 0's `cluster`; the
    /// subscription ID.
    pub fn subscribe_events(
        &mut self,
        a: usize,
        s: SessionHandle,
        cluster: u32,
        max: u16,
    ) -> Option<u32> {
        self.subscribe_events_at(a, s, 0, cluster, max)
    }

    /// Subscribes to the events of `cluster` on `endpoint`, none urgent.
    pub fn subscribe_events_at(
        &mut self,
        a: usize,
        s: SessionHandle,
        endpoint: u16,
        cluster: u32,
        max: u16,
    ) -> Option<u32> {
        let path = EventPath {
            node: None,
            endpoint: Some(endpoint),
            cluster: Some(cluster),
            event: None,
            is_urgent: None,
        };
        self.subscribe_event_paths(a, s, vec![path], max)
    }

    /// Subscribes to event paths; the subscription ID.
    pub fn subscribe_event_paths(
        &mut self,
        a: usize,
        s: SessionHandle,
        paths: Vec<EventPath>,
        max: u16,
    ) -> Option<u32> {
        let now = self.now;
        let ad = &mut self.admins[a];
        let mut t = Glue {
            sm: &mut ad.sm,
            now,
        };
        let req = SubscribeRequest {
            keep_subscriptions: true,
            min_interval_floor: 0,
            max_interval_ceiling: max,
            attribute_requests: vec![],
            event_requests: paths,
            event_filters: vec![],
            fabric_filtered: true,
            data_version_filters: vec![],
        };
        let i = ad.im.client.subscribe(&mut t, s, None, &req).ok()?;
        self.finish(a, i).into_iter().find_map(|e| match e {
            ClientEvent::SubscriptionActive { id, .. } => Some(id),
            _ => None,
        })
    }

    /// Writes one attribute (a whole list: REPLACE, chunked as needed);
    /// the statuses of every path written.
    pub fn write(
        &mut self,
        a: usize,
        s: SessionHandle,
        path: AttributePath,
        data: Value,
    ) -> Result<Vec<Status>, Status> {
        let now = self.now;
        let ad = &mut self.admins[a];
        let mut t = Glue {
            sm: &mut ad.sm,
            now,
        };
        let item = AttributeData {
            data_version: None,
            path,
            data,
        };
        let i = ad
            .im
            .client
            .write(&mut t, s, vec![item], None, false, 1000)
            .map_err(|_| Status::FAILURE)?;
        let mut out = Vec::new();
        for e in self.finish(a, i) {
            match e {
                ClientEvent::WriteStatuses(_, st) => {
                    out.extend(st.into_iter().map(|s| s.status.status))
                }
                ClientEvent::WriteDone(_) => return Ok(out),
                ClientEvent::Failed(_, st) => return Err(st.unwrap_or(Status::FAILURE)),
                _ => {}
            }
        }
        Err(Status::FAILURE)
    }

    /// Subscribes to attribute paths; the subscription ID.
    pub fn subscribe_attributes(
        &mut self,
        a: usize,
        s: SessionHandle,
        paths: Vec<AttributePath>,
        max: u16,
    ) -> Option<u32> {
        self.subscribe_attributes_keeping(a, s, paths, max, true)
    }

    /// [`World::subscribe_attributes`] with KeepSubscriptions as given.
    pub fn subscribe_attributes_keeping(
        &mut self,
        a: usize,
        s: SessionHandle,
        paths: Vec<AttributePath>,
        max: u16,
        keep: bool,
    ) -> Option<u32> {
        let now = self.now;
        let ad = &mut self.admins[a];
        let mut t = Glue {
            sm: &mut ad.sm,
            now,
        };
        let req = SubscribeRequest {
            keep_subscriptions: keep,
            min_interval_floor: 0,
            max_interval_ceiling: max,
            attribute_requests: paths,
            event_requests: vec![],
            event_filters: vec![],
            fabric_filtered: true,
            data_version_filters: vec![],
        };
        let i = ad.im.client.subscribe(&mut t, s, None, &req).ok()?;
        self.finish(a, i).into_iter().find_map(|e| match e {
            ClientEvent::SubscriptionActive { id, .. } => Some(id),
            _ => None,
        })
    }

    /// The attribute data of each subscription report admin `a` received
    /// since the last call, one list per report.
    pub fn take_attribute_reports(&mut self, a: usize) -> Vec<Vec<(AttributePath, Value)>> {
        let mut out = Vec::new();
        self.admins[a].client.retain(|e| match e {
            ClientEvent::Report {
                subscription: Some(_),
                attributes,
                ..
            } => {
                out.push(
                    attributes
                        .iter()
                        .filter_map(|r| match r {
                            AttributeReport::Data(d) => Some((d.path, d.data.clone())),
                            _ => None,
                        })
                        .collect(),
                );
                false
            }
            _ => true,
        });
        out
    }

    /// The events reports of subscriptions that admin `a` received since
    /// the last call.
    pub fn take_event_reports(&mut self, a: usize) -> Vec<EventReport> {
        let mut out = Vec::new();
        self.admins[a].client.retain(|e| match e {
            ClientEvent::Report {
                subscription: Some(_),
                events,
                ..
            } => {
                out.extend(events.iter().cloned());
                false
            }
            _ => true,
        });
        out
    }

    // ----- commissioning ------------------------------------------------------

    /// The initial phase from PASE through AddNOC, by admin `a` over its
    /// PASE session `p`, with the fail-safe armed for `expiry` seconds.
    /// Returns the new fabric index.
    pub fn add_noc(&mut self, a: usize, p: SessionHandle, node_id: u64) -> u8 {
        let r = self
            .invoke(
                a,
                p,
                gc::ID,
                gc::cmd::ARM_FAIL_SAFE,
                fields(&[(0, u(120)), (1, u(1))]),
                Some(gc::cmd::ARM_FAIL_SAFE_RESPONSE),
            )
            .unwrap();
        let (_, f) = response(&r).unwrap();
        assert_eq!(field(&f, 0), Some(&u(0)));
        let r = self
            .invoke(
                a,
                p,
                oc::ID,
                oc::cmd::CSR_REQUEST,
                fields(&[(0, b(&[9; 32]))]),
                Some(oc::cmd::CSR_RESPONSE),
            )
            .unwrap();
        let (_, f) = response(&r).unwrap();
        let Some(Value::Bytes(el)) = field(&f, 0) else {
            panic!("NOCSRElements")
        };
        let key = csr_key(el);
        let r = self
            .invoke(
                a,
                p,
                oc::ID,
                oc::cmd::ADD_TRUSTED_ROOT_CERTIFICATE,
                fields(&[(0, b(&rcac()))]),
                None,
            )
            .unwrap();
        assert_eq!(status(&r), StatusIB::SUCCESS);
        let noc = issue_noc(&key, node_id, &mut self.drbg);
        let admin = self.admins[a].node_id;
        let r = self
            .invoke(
                a,
                p,
                oc::ID,
                oc::cmd::ADD_NOC,
                fields(&[
                    (0, b(&noc)),
                    (1, b(&icac())),
                    (2, b(&IPK)),
                    (3, u(admin)),
                    (4, u(0xFFF1)),
                ]),
                Some(oc::cmd::NOC_RESPONSE),
            )
            .unwrap();
        let (_, f) = response(&r).unwrap();
        assert_eq!(field(&f, 0), Some(&u(0)), "AddNOC");
        let Some(Value::Unsigned(fi)) = field(&f, 1) else {
            panic!("FabricIndex")
        };
        *fi as u8
    }

    /// CommissioningComplete over `s`; its ErrorCode.
    pub fn complete(&mut self, a: usize, s: SessionHandle) -> u64 {
        let r = self
            .invoke(
                a,
                s,
                gc::ID,
                gc::cmd::COMMISSIONING_COMPLETE,
                fields(&[]),
                Some(gc::cmd::COMMISSIONING_COMPLETE_RESPONSE),
            )
            .unwrap();
        let (_, f) = response(&r).unwrap();
        match field(&f, 0) {
            Some(Value::Unsigned(e)) => *e,
            _ => panic!("ErrorCode"),
        }
    }

    /// Commissions the node by admin `a` as `node_id`, the whole flow:
    /// PASE, AddNOC, CASE and CommissioningComplete. Returns the fabric
    /// index and the CASE session.
    pub fn commission(&mut self, a: usize, node_id: u64) -> (u8, SessionHandle) {
        let p = self.pase(a, PASSCODE).expect("PASE");
        let f = self.add_noc(a, p, node_id);
        let mut d = std::mem::replace(&mut self.drbg, drbg());
        self.admins[a].join_fabric(&mut d);
        self.drbg = d;
        let c = self.case(a, node_id).expect("CASE");
        assert_eq!(self.complete(a, c), 0);
        (f, c)
    }
}

/// The opcode of an unencrypted message.
pub fn unsecured_opcode(d: &[u8]) -> Option<u8> {
    use weft_message::{MessageHeader, PayloadHeader};
    let (h, n) = MessageHeader::decode(d).ok()?;
    if h.session_id != 0 {
        return None;
    }
    Some(PayloadHeader::decode(&d[n..]).ok()?.0.opcode)
}

/// The unencrypted Secure Channel status reports among `datagrams`.
pub fn status_reports(datagrams: &[Vec<u8>]) -> Vec<weft_message::StatusReport> {
    use weft_message::{MessageHeader, PayloadHeader, SessionType, StatusReport};
    datagrams
        .iter()
        .filter_map(|d| {
            let (h, n) = MessageHeader::decode(d).ok()?;
            if h.session_id != 0 || h.session_type != SessionType::Unicast {
                return None;
            }
            let (ph, m) = PayloadHeader::decode(&d[n..]).ok()?;
            (ph.protocol == ProtocolId::SECURE_CHANNEL && ph.opcode == 0x40)
                .then(|| StatusReport::decode(&d[n + m..]).ok())
                .flatten()
        })
        .collect()
}

/// Another fabric's root: a fresh self-signed RCAC that signs NOCs
/// directly, so a second fabric does not conflict with the example one.
pub struct OtherRoot {
    pub rcac: Vec<u8>,
    key: KeyPair,
}

impl OtherRoot {
    pub fn new(drbg: &mut Drbg) -> Self {
        use weft_cert::MatterCert;
        use weft_cert::cert::{Extension, key_identifier};
        let key = KeyPair::generate(drbg);
        let mut c = MatterCert::decode(&rcac()).unwrap();
        c.public_key = key.public_key().to_uncompressed();
        let id = key_identifier(&c.public_key);
        for e in c.extensions.iter_mut() {
            match e {
                Extension::SubjectKeyId(k) | Extension::AuthorityKeyId(k) => *k = id,
                _ => {}
            }
        }
        c.sign(&key, drbg);
        Self {
            rcac: c.encode(),
            key,
        }
    }

    /// A NOC for `public_key` and `node_id`, signed by this root.
    pub fn issue(&self, public_key: &[u8; 65], node_id: u64, drbg: &mut Drbg) -> Vec<u8> {
        use weft_cert::MatterCert;
        use weft_cert::cert::{Extension, key_identifier};
        use weft_cert::dn::{self, AttrValue};
        let root = MatterCert::decode(&self.rcac).unwrap();
        let mut c = MatterCert::decode(&vector("noc.tlv")).unwrap();
        c.issuer = root.subject.clone();
        c.subject.0.retain(|a| a.tag != dn::NOC_CAT);
        for a in c.subject.0.iter_mut() {
            if a.tag == dn::NODE_ID {
                a.value = AttrValue::Id(node_id);
            }
        }
        c.public_key = *public_key;
        for e in c.extensions.iter_mut() {
            match e {
                Extension::SubjectKeyId(k) => *k = key_identifier(public_key),
                Extension::AuthorityKeyId(k) => *k = key_identifier(&root.public_key),
                _ => {}
            }
        }
        c.sign(&self.key, drbg);
        c.encode()
    }
}

impl World {
    /// AddNOC on another fabric, by admin `a` over PASE session `p`, with
    /// the fail-safe armed; returns the new fabric index.
    pub fn add_noc_other(
        &mut self,
        a: usize,
        p: SessionHandle,
        root: &OtherRoot,
        node_id: u64,
    ) -> u8 {
        let r = self
            .invoke(
                a,
                p,
                gc::ID,
                gc::cmd::ARM_FAIL_SAFE,
                fields(&[(0, u(120)), (1, u(1))]),
                Some(gc::cmd::ARM_FAIL_SAFE_RESPONSE),
            )
            .unwrap();
        assert_eq!(field(&response(&r).unwrap().1, 0), Some(&u(0)));
        let r = self
            .invoke(
                a,
                p,
                oc::ID,
                oc::cmd::CSR_REQUEST,
                fields(&[(0, b(&[8; 32]))]),
                Some(oc::cmd::CSR_RESPONSE),
            )
            .unwrap();
        let (_, f) = response(&r).unwrap();
        let Some(Value::Bytes(el)) = field(&f, 0) else {
            panic!("NOCSRElements")
        };
        let key = csr_key(el);
        let r = self
            .invoke(
                a,
                p,
                oc::ID,
                oc::cmd::ADD_TRUSTED_ROOT_CERTIFICATE,
                fields(&[(0, b(&root.rcac))]),
                None,
            )
            .unwrap();
        assert_eq!(status(&r), StatusIB::SUCCESS);
        let noc = root.issue(&key, node_id, &mut self.drbg);
        let admin = self.admins[a].node_id;
        let r = self
            .invoke(
                a,
                p,
                oc::ID,
                oc::cmd::ADD_NOC,
                fields(&[(0, b(&noc)), (2, b(&IPK)), (3, u(admin)), (4, u(0xFFF1))]),
                Some(oc::cmd::NOC_RESPONSE),
            )
            .unwrap();
        let (_, f) = response(&r).unwrap();
        assert_eq!(field(&f, 0), Some(&u(0)), "AddNOC");
        let Some(Value::Unsigned(fi)) = field(&f, 1) else {
            panic!("FabricIndex")
        };
        *fi as u8
    }
}

/// OpenCommissioningWindow fields for `passcode`.
pub fn ocw_fields(timeout: u64, passcode: u32, discriminator: u64) -> Value {
    let pbkdf = weft_crypto::PbkdfParams {
        iterations: 1000,
        salt: b"OCW salt for weft tests".to_vec(),
    };
    let v = weft_crypto::spake2p::VerifierValues::derive(passcode, &pbkdf).unwrap();
    fields(&[
        (0, u(timeout)),
        (1, b(&v.to_bytes()[..])),
        (2, u(discriminator)),
        (3, u(1000)),
        (4, b(&pbkdf.salt)),
    ])
}

impl World {
    /// Sends a Subscribe Request as given; the subscription ID once
    /// active. Reports stay in the admin's client events.
    pub fn subscribe_request(
        &mut self,
        a: usize,
        s: SessionHandle,
        req: &SubscribeRequest,
    ) -> Option<u32> {
        let now = self.now;
        let ad = &mut self.admins[a];
        let mut t = Glue {
            sm: &mut ad.sm,
            now,
        };
        let i = ad.im.client.subscribe(&mut t, s, None, req).ok()?;
        self.pump();
        self.admins[a].client.iter().find_map(|e| match e {
            ClientEvent::SubscriptionActive {
                interaction, id, ..
            } if *interaction == i => Some(*id),
            _ => None,
        })
    }

    /// Invokes commands as given, in one Invoke Request (timed if
    /// `timed`); every event of the interaction.
    pub fn invoke_commands(
        &mut self,
        a: usize,
        s: SessionHandle,
        commands: Vec<Command>,
        timed: Option<u16>,
    ) -> Vec<ClientEvent> {
        let now = self.now;
        let ad = &mut self.admins[a];
        let mut t = Glue {
            sm: &mut ad.sm,
            now,
        };
        match ad.im.client.invoke(&mut t, s, commands, timed, false) {
            Ok(i) => self.finish(a, i),
            Err(_) => Vec::new(),
        }
    }

    /// Writes attribute data as given (data versions included); every
    /// event of the interaction.
    pub fn write_items(
        &mut self,
        a: usize,
        s: SessionHandle,
        items: Vec<AttributeData>,
        timed: Option<u16>,
    ) -> Vec<ClientEvent> {
        let now = self.now;
        let ad = &mut self.admins[a];
        let mut t = Glue {
            sm: &mut ad.sm,
            now,
        };
        match ad.im.client.write(&mut t, s, items, timed, false, 1000) {
            Ok(i) => self.finish(a, i),
            Err(_) => Vec::new(),
        }
    }
}
