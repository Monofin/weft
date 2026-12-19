//! The commissioner: a session manager (PASE and CASE initiator), an
//! Interaction Model client and a DNS-SD querier, driving the
//! [`Commissioning`] flow and administrative requests. No I/O: datagrams,
//! mDNS datagrams and timers go in and out through plain calls, as with
//! the node.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use weft_cert::ChainTime;
use weft_crypto::Drbg;
use weft_dnssd::{Querier, QuerierEvent, QueryId};
use weft_im::acl::{Limits, SubjectDescriptor};
use weft_im::clusters::access_control::AccessControlCluster;
use weft_im::engine::client::{ClientEvent, Command, Interaction};
use weft_im::engine::model::DataModel;
use weft_im::engine::{
    Config as EngineConfig, Engine, Peer, SendFailed, SessionContext, Transport,
};
use weft_im::model::event::EventLog;
use weft_im::{
    AttributePath, AttributeReport, CommandData, CommandPath, EventPath, Opcode, ReadRequest,
    Status, SubscribeRequest,
};
use weft_message::layer::MAX_UDP_MESSAGE_SIZE;
use weft_message::{
    Establishment, Event as LayerEvent, ExchangeHandle, MessageLayer, Outgoing, ProtocolId,
    SessionHandle, Transmit,
};
use weft_session::fabric::OperationalCredentials;
use weft_session::{EstablishFailure, SessionEvent, SessionManager, SessionParameters};

use crate::attestation::{Ledger, Offline, TrustStore};
use crate::commissioning::{
    Answer, Channel, Commissioned, Commissioning, Env, Failed, Input, MIN_RESPONSE_WAIT, Output,
    Params, Question, Reply, Request,
};
use crate::discovery::{self, Commissionable, Filter, Operational};
use crate::issuer::{Authority, Cat, IssueError};
use crate::revocation::{NoRevocationData, RevocationSource};

/// Where the commissionee is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// At this address already (found by the application).
    Address(SocketAddr),
    /// To be found with DNS-SD on the IP network.
    Discover(Filter),
}

/// What the commissioner tells the application.
#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    /// A commissionable node matching the search was found; PASE starts
    /// with its first address.
    Found(Commissionable),
    /// PASE failed: wrong passcode, busy, unreachable.
    PaseFailed(EstablishFailure),
    /// The flow needs an answer: see [`Commissioner::answer`].
    Question(Question),
    /// The flow ended.
    Done(Box<Result<Commissioned, Failed>>),
    /// An operational node awaiting CommissioningComplete was seen.
    AwaitingCompletion(Operational),
    /// A CASE session to a node is up.
    Connected {
        /// The node.
        node_id: u64,
        /// The session.
        session: SessionHandle,
    },
    /// CASE to a node failed.
    ConnectFailed {
        /// The node.
        node_id: u64,
    },
    /// The outcome of a request made with [`Commissioner::request`].
    Reply(Interaction, Reply),
    /// A subscription report or other client event not tied to a request.
    Client(ClientEvent),
}

/// The commissioner's configuration.
pub struct Config {
    /// The fabric this commissioner administers; created under the
    /// authority's root if `None`.
    pub fabric_id: Option<u64>,
    /// This administrator's own Node ID on the fabric.
    pub node_id: Option<u64>,
    /// CATs in this administrator's own NOC.
    pub cats: Vec<Cat>,
    /// Session parameters to offer.
    pub session_parameters: SessionParameters,
    /// How long to wait for a response when no fail-safe is armed; never
    /// less than 30 s while one is.
    pub response_wait: Duration,
    /// The interface index for mDNS.
    pub mdns_scope: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            fabric_id: None,
            node_id: None,
            cats: Vec::new(),
            session_parameters: SessionParameters::local(),
            response_wait: MIN_RESPONSE_WAIT,
            mdns_scope: 1,
        }
    }
}

/// The engine's view of the session manager's message layer.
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
        let l = self.sm.message_layer();
        l.exchange_session(x)
            .filter(|s| matches!(l.session_link(*s), Some(weft_message::Link::Tcp(_))))
            .and_then(|s| l.max_message_size(s))
            .map_or(MAX_UDP_MESSAGE_SIZE - 52, |m| m - 52)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Stage {
    Discovering,
    Pase,
    Running,
    Asking,
    Locating,
}

struct Pending {
    interaction: Interaction,
    deadline: Instant,
    /// Whose request: the flow's, or the application's.
    app: bool,
    /// While the fail-safe is armed, a request whose delivery failed is
    /// sent again until the deadline: no response is given up on sooner.
    resend: Option<(SessionHandle, Request)>,
}

struct Job {
    flow: Commissioning,
    passcode: u32,
    stage: Stage,
    pase: Option<SessionHandle>,
    case: Option<SessionHandle>,
    query: Option<QueryId>,
    resolving: Vec<QueryId>,
}

/// A connection to an operational node being set up.
struct Connect {
    node_id: u64,
    query: Option<QueryId>,
    attempt: Option<ExchangeHandle>,
    /// For the commissioning flow rather than the application.
    for_flow: bool,
    /// When to give up looking, if ever.
    deadline: Option<Instant>,
}

/// The commissioner.
pub struct Commissioner {
    sm: SessionManager,
    im: Engine<ExchangeHandle, SessionHandle>,
    querier: Querier,
    authority: Authority,
    trust: TrustStore,
    revocation: Box<dyn RevocationSource>,
    ledger: Box<dyn Ledger>,
    drbg: Drbg,
    fabric_id: u64,
    fabric_index: u8,
    node_id: u64,
    job: Option<Job>,
    pending: Vec<Pending>,
    connects: Vec<Connect>,
    events: VecDeque<Event>,
    utc: Option<(u64, Instant)>,
    response_wait: Duration,
    browse_ic: Option<QueryId>,
    filter: Option<Filter>,
    collected: std::collections::BTreeMap<Interaction, Collected>,
}

/// Why a commissioner could not be made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupError {
    /// The administrator's own credentials could not be issued.
    Issue(IssueError),
}

impl Commissioner {
    /// A commissioner issuing under `authority`, trusting `trust`.
    pub fn new(
        mut authority: Authority,
        trust: TrustStore,
        config: Config,
        mut drbg: Drbg,
        now: Instant,
    ) -> Result<Self, SetupError> {
        let fabric_id = authority.fabric_for_commissioning(config.fabric_id, &mut drbg);
        let creds = authority
            .administrator(fabric_id, 1, config.node_id, &config.cats, &mut drbg)
            .map_err(SetupError::Issue)?;
        let node_id = creds.node_id();
        let mut layer_drbg = [0u8; 32];
        drbg.generate(&mut layer_drbg, b"message layer");
        let mut layer = MessageLayer::new(Drbg::new(&layer_drbg));
        layer.register_protocol(ProtocolId::INTERACTION_MODEL);
        let mut sm = SessionManager::new(layer, config.session_parameters);
        sm.set_fabrics(vec![creds]);
        let mut qd = [0u8; 32];
        drbg.generate(&mut qd, b"querier");
        let (log, _) = EventLog::new(0, 1, 1024);
        Ok(Self {
            sm,
            im: Engine::new(
                DataModel::default(),
                AccessControlCluster::new(Limits::default(), 0),
                log,
                EngineConfig::default(),
                now,
            ),
            querier: Querier::new(config.mdns_scope, Drbg::new(&qd)),
            authority,
            trust,
            revocation: Box::new(NoRevocationData),
            ledger: Box::new(Offline),
            drbg,
            fabric_id,
            fabric_index: 1,
            node_id,
            job: None,
            pending: Vec::new(),
            connects: Vec::new(),
            events: VecDeque::new(),
            utc: None,
            response_wait: config.response_wait,
            browse_ic: None,
            filter: None,
            collected: Default::default(),
        })
    }

    /// Uses `r` for revocation checks.
    pub fn set_revocation(&mut self, r: Box<dyn RevocationSource>) {
        self.revocation = r;
    }

    /// Uses `l` for ledger lookups.
    pub fn set_ledger(&mut self, l: Box<dyn Ledger>) {
        self.ledger = l;
    }

    /// The UTC time now, as microseconds since 1970-01-01 (Unix): for
    /// certificate validity and for setting the commissionee's clock.
    pub fn set_utc(&mut self, epoch_us: u64, now: Instant) {
        self.utc = Some((epoch_us, now));
        let s = epoch_us / 1_000_000;
        let matter = s.saturating_sub(weft_cert::time::MATTER_EPOCH_UNIX);
        self.sm.set_chain_time(ChainTime::Trusted(
            u32::try_from(matter).unwrap_or(u32::MAX),
        ));
    }

    /// The fabric administered.
    pub fn fabric_id(&self) -> u64 {
        self.fabric_id
    }

    /// This administrator's Node ID.
    pub fn node_id(&self) -> u64 {
        self.node_id
    }

    /// The certificate authority.
    pub fn authority(&mut self) -> &mut Authority {
        &mut self.authority
    }

    /// The trust store.
    pub fn trust(&mut self) -> &mut TrustStore {
        &mut self.trust
    }

    /// The session manager.
    pub fn sessions(&self) -> &SessionManager {
        &self.sm
    }

    /// The DRBG.
    pub fn drbg(&mut self) -> &mut Drbg {
        &mut self.drbg
    }

    /// This administrator's operational credentials.
    pub fn credentials(&self) -> &OperationalCredentials {
        &self.sm.fabrics()[0]
    }

    /// The attestation challenge of a session.
    pub fn attestation_challenge(&self, session: SessionHandle) -> Option<[u8; 16]> {
        self.sm.attestation_challenge(session)
    }

    // ----- I/O -------------------------------------------------------------

    /// A datagram from the network.
    pub fn receive(&mut self, data: &[u8], from: SocketAddr, now: Instant) {
        self.sm.receive(data, from, now);
        self.process(now);
    }

    /// The next datagram to send.
    pub fn poll_transmit(&mut self) -> Option<Transmit> {
        self.sm.poll_transmit()
    }

    /// An mDNS datagram.
    pub fn receive_mdns(&mut self, data: &[u8], from: SocketAddr, now: Instant) {
        self.querier.receive(data, from, now);
        self.process(now);
    }

    /// The next mDNS datagram to send.
    pub fn poll_mdns_transmit(&mut self) -> Option<weft_dnssd::Transmit> {
        self.querier.poll_transmit()
    }

    /// When [`Commissioner::handle_timeout`] is next due.
    pub fn poll_timeout(&self) -> Option<Instant> {
        [
            self.sm.poll_timeout(),
            self.im.poll_timeout(),
            self.querier.poll_timeout(),
            self.pending.iter().map(|p| p.deadline).min(),
            self.connects.iter().filter_map(|c| c.deadline).min(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Runs the timers due at `now`.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.sm.handle_timeout(now);
        let mut t = Glue {
            sm: &mut self.sm,
            now,
        };
        self.im.handle_timeout(&mut t, now);
        self.querier.handle_timeout(now);
        // Responses that did not come in time.
        let late: Vec<Pending> = {
            let (late, keep) = std::mem::take(&mut self.pending)
                .into_iter()
                .partition(|p| p.deadline <= now);
            self.pending = keep;
            late
        };
        for p in late {
            self.replied(p, Reply::Failed(None), now);
        }
        // Nodes not found in time.
        let (gone, keep): (Vec<Connect>, Vec<Connect>) = std::mem::take(&mut self.connects)
            .into_iter()
            .partition(|c| c.deadline.is_some_and(|d| d <= now));
        self.connects = keep;
        for c in gone {
            if let Some(q) = c.query {
                self.querier.stop(q);
            }
            if let Some(a) = c.attempt {
                self.sm.cancel_case(a, now);
            }
            if c.for_flow {
                if let Some(j) = self.job.as_mut() {
                    j.stage = Stage::Running;
                    self.run(Input::Reply(Reply::Failed(None)), now);
                }
            } else {
                self.events
                    .push_back(Event::ConnectFailed { node_id: c.node_id });
            }
        }
        self.process(now);
    }

    /// The next event.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    // ----- commissioning ----------------------------------------------------

    /// Starts commissioning the device at `target` with `passcode`.
    /// Returns `false` if a commissioning is already under way.
    pub fn commission(
        &mut self,
        target: Target,
        passcode: u32,
        params: Params,
        now: Instant,
    ) -> bool {
        if self.job.is_some() {
            return false;
        }
        let mut job = Job {
            flow: Commissioning::new(params),
            passcode,
            stage: Stage::Discovering,
            pase: None,
            case: None,
            query: None,
            resolving: Vec::new(),
        };
        match target {
            Target::Address(a) => {
                job.stage = Stage::Pase;
                self.job = Some(job);
                if self.sm.start_pase(a, passcode, None, now).is_err() {
                    self.job = None;
                    return false;
                }
            }
            Target::Discover(f) => {
                job.query = Some(self.querier.browse(f.browse_name(), now));
                self.job = Some(job);
                self.filter = Some(f);
            }
        }
        self.process(now);
        true
    }

    /// The commissioning parameters to start from: this fabric and this
    /// administrator.
    pub fn params(&self, admin_vendor_id: u16) -> Params {
        Params::new(self.fabric_id, self.node_id, admin_vendor_id)
    }

    /// Answers the flow's question.
    pub fn answer(&mut self, a: Answer, now: Instant) {
        if self.job.as_ref().is_some_and(|j| j.stage == Stage::Asking) {
            self.job.as_mut().expect("checked").stage = Stage::Running;
            self.run(Input::Answer(a), now);
        }
        self.process(now);
    }

    /// Replaces the operational network credentials of the commissioning
    /// under way, for a retry of the network step.
    pub fn set_network(&mut self, network: Option<crate::commissioning::NetworkCredentials>) {
        if let Some(j) = self.job.as_mut() {
            j.flow.set_network(network);
        }
    }

    /// Stops the commissioning under way, closing its sessions.
    pub fn cancel(&mut self, now: Instant) {
        if let Some(j) = self.job.take() {
            for s in [j.pase, j.case].into_iter().flatten() {
                self.sm.close_session(s, now);
            }
            if let Some(q) = j.query {
                self.querier.stop(q);
            }
        }
        self.pending.retain(|p| p.app);
    }

    /// Watches for operational nodes awaiting CommissioningComplete.
    pub fn watch_incomplete(&mut self, now: Instant) {
        if self.browse_ic.is_none() {
            self.browse_ic = Some(
                self.querier
                    .browse(discovery::incomplete_commissioning_name(), now),
            );
        }
    }

    // ----- administration -----------------------------------------------------

    /// Finds `node_id` on the fabric with operational discovery and opens
    /// CASE with it: [`Event::Connected`] or [`Event::ConnectFailed`].
    pub fn connect(&mut self, node_id: u64, now: Instant) {
        self.locate(node_id, false, now);
        self.process(now);
    }

    fn locate(&mut self, node_id: u64, for_flow: bool, now: Instant) {
        let cfid = u64::from_be_bytes(self.credentials().compressed_fabric_id());
        let q = self
            .querier
            .resolve(discovery::operational_name(cfid, node_id), now);
        self.connects.push(Connect {
            node_id,
            query: Some(q),
            attempt: None,
            for_flow,
            deadline: None,
        });
    }

    /// Sends a request on `session`; its outcome comes as
    /// [`Event::Reply`].
    pub fn request(
        &mut self,
        session: SessionHandle,
        r: Request,
        now: Instant,
    ) -> Option<Interaction> {
        // A scan or connection asked of the commissionee under way gets
        // the time its interface may take (Core 11.9.7.1, 11.9.7.8).
        let least = self
            .job
            .as_ref()
            .filter(|j| j.pase == Some(session) || j.case == Some(session))
            .and_then(|j| j.flow.response_wait(&r))
            .unwrap_or_default();
        let i = self.send(session, r, now)?;
        self.pending.push(Pending {
            interaction: i,
            deadline: now + self.response_wait.max(least),
            app: true,
            resend: None,
        });
        self.process(now);
        Some(i)
    }

    /// Subscribes to `paths` on `session`; reports come as
    /// [`Event::Client`].
    pub fn subscribe(
        &mut self,
        session: SessionHandle,
        paths: Vec<AttributePath>,
        min_interval: u16,
        max_interval: u16,
        now: Instant,
    ) -> Option<Interaction> {
        let mut t = Glue {
            sm: &mut self.sm,
            now,
        };
        let req = SubscribeRequest {
            keep_subscriptions: true,
            min_interval_floor: min_interval,
            max_interval_ceiling: max_interval,
            attribute_requests: paths,
            fabric_filtered: true,
            ..Default::default()
        };
        let i = self.im.client.subscribe(&mut t, session, None, &req).ok();
        self.process(now);
        i
    }

    /// Subscribes to events on `session` (LoggedOut from a Content App,
    /// say); reports come as [`Event::Client`].
    pub fn subscribe_events(
        &mut self,
        session: SessionHandle,
        paths: Vec<EventPath>,
        min_interval: u16,
        max_interval: u16,
        now: Instant,
    ) -> Option<Interaction> {
        let mut t = Glue {
            sm: &mut self.sm,
            now,
        };
        let req = SubscribeRequest {
            keep_subscriptions: true,
            min_interval_floor: min_interval,
            max_interval_ceiling: max_interval,
            event_requests: paths,
            fabric_filtered: true,
            ..Default::default()
        };
        let i = self.im.client.subscribe(&mut t, session, None, &req).ok();
        self.process(now);
        i
    }

    // ----- Network Recovery (provisional) -------------------------------------

    /// A commissioning channel (BTP over BLE or Wi-Fi PAF, the
    /// application's) to a Recovery Node is up: the handle names it in
    /// [`Commissioner::receive_recovery_channel`],
    /// [`Commissioner::recovery_channel_closed`],
    /// [`Commissioner::poll_recovery_channel`] and
    /// [`Commissioner::connect_over_channel`] (Core 5.9.3 step 8).
    #[cfg(feature = "provisional")]
    pub fn recovery_channel_opened(&mut self, now: Instant) -> weft_message::ConnectionHandle {
        self.sm.channel_opened(now)
    }

    /// One whole Matter message arrived on a recovery channel.
    #[cfg(feature = "provisional")]
    pub fn receive_recovery_channel(
        &mut self,
        channel: weft_message::ConnectionHandle,
        message: &[u8],
        now: Instant,
    ) {
        self.sm.receive_channel(channel, message, now);
        self.process(now);
    }

    /// The next thing for the recovery channel driver to do: send a whole
    /// message, or close the channel.
    #[cfg(feature = "provisional")]
    pub fn poll_recovery_channel(&mut self) -> Option<weft_message::StreamOutput> {
        self.sm.poll_channel()
    }

    /// A recovery channel ended.
    #[cfg(feature = "provisional")]
    pub fn recovery_channel_closed(
        &mut self,
        channel: weft_message::ConnectionHandle,
        now: Instant,
    ) {
        self.sm.connection_closed(channel, now);
        self.process(now);
    }

    /// Opens CASE with `node_id` over a recovery channel (Core 5.9.3 step
    /// 9): [`Event::Connected`] or [`Event::ConnectFailed`].
    #[cfg(feature = "provisional")]
    pub fn connect_over_channel(
        &mut self,
        channel: weft_message::ConnectionHandle,
        node_id: u64,
        now: Instant,
    ) {
        match self
            .sm
            .start_case_over(channel, self.fabric_index, node_id, now)
        {
            Ok(x) => self.connects.push(Connect {
                node_id,
                query: None,
                attempt: Some(x),
                for_flow: false,
                deadline: None,
            }),
            Err(_) => self.events.push_back(Event::ConnectFailed { node_id }),
        }
        self.process(now);
    }

    /// Closes a session.
    pub fn close(&mut self, session: SessionHandle, now: Instant) {
        self.sm.close_session(session, now);
        self.process(now);
    }

    // ----- inside -------------------------------------------------------------

    fn send(&mut self, session: SessionHandle, r: Request, now: Instant) -> Option<Interaction> {
        let r_kind = if matches!(r, Request::ReadAll(_)) {
            ReadKind::All
        } else {
            ReadKind::Filtered
        };
        let mut t = Glue {
            sm: &mut self.sm,
            now,
        };
        match r {
            Request::Read(paths) | Request::ReadAll(paths) => {
                let req = ReadRequest {
                    attribute_requests: paths,
                    fabric_filtered: matches!(r_kind, ReadKind::Filtered),
                    ..Default::default()
                };
                self.im.client.read(&mut t, session, &req).ok()
            }
            Request::Invoke {
                endpoint,
                cluster,
                command,
                fields,
                response,
                timed,
                ..
            } => self
                .im
                .client
                .invoke(
                    &mut t,
                    session,
                    vec![Command {
                        data: CommandData {
                            path: CommandPath::new(endpoint, cluster, command),
                            fields: Some(fields),
                            command_ref: None,
                        },
                        response,
                    }],
                    timed.then_some(TIMED_MS),
                    false,
                )
                .ok(),
            Request::Write(items) => {
                let budget = t.max_payload_hint();
                self.im
                    .client
                    .write(&mut t, session, items, None, false, budget)
                    .ok()
            }
        }
    }

    fn run(&mut self, mut input: Input, now: Instant) {
        loop {
            let Some(job) = self.job.as_mut() else {
                return;
            };
            let challenge = job
                .pase
                .and_then(|s| self.sm.attestation_challenge(s))
                .unwrap_or([0; 16]);
            let mut env = Env {
                authority: &mut self.authority,
                drbg: &mut self.drbg,
                trust: &self.trust,
                revocation: self.revocation.as_ref(),
                ledger: self.ledger.as_ref(),
                challenge,
                now,
                utc: self.utc,
            };
            let out = job.flow.step(&mut env, input);
            match out {
                Output::Send(ch, r) => {
                    let wait = !matches!(r, Request::Invoke { wait: false, .. });
                    let session = match ch {
                        Channel::Pase => job.pase,
                        Channel::Case => job.case,
                    };
                    let armed = job.flow.fail_safe_armed();
                    let least = job.flow.response_wait(&r).unwrap_or_default();
                    let i = session.and_then(|s| self.send(s, r.clone(), now));
                    match (i, wait) {
                        (None, _) => input = Input::Reply(Reply::Failed(None)),
                        (Some(_), false) => input = Input::Reply(Reply::Invoke(None)),
                        (Some(i), true) => {
                            let w = if armed {
                                self.response_wait.max(MIN_RESPONSE_WAIT).max(least)
                            } else {
                                self.response_wait
                            };
                            self.pending.push(Pending {
                                interaction: i,
                                deadline: now + w,
                                app: false,
                                resend: if armed { session.map(|s| (s, r)) } else { None },
                            });
                            return;
                        }
                    }
                }
                Output::OpenCase { node_id, .. } => {
                    job.stage = Stage::Locating;
                    // Without concurrent connection, the ConnectNetwork
                    // went unanswered: the search gets the interface's
                    // time and the discovery margin the fail-safe allows
                    // (CORE-11.9.7.8-009).
                    let wait = job.flow.case_wait();
                    self.locate(node_id, true, now);
                    if let (Some(w), Some(c)) = (wait, self.connects.last_mut()) {
                        c.deadline = Some(now + w);
                    }
                    return;
                }
                Output::ClosePase => {
                    if let Some(p) = job.pase.take() {
                        self.sm.close_session(p, now);
                    }
                    input = Input::Reply(Reply::PaseClosed);
                }
                Output::Ask(q) => {
                    job.stage = Stage::Asking;
                    self.events.push_back(Event::Question(q));
                    return;
                }
                Output::Done(r) => {
                    let j = self.job.take().expect("present");
                    // The PASE keys go when the channel ends.
                    if let Some(p) = j.pase {
                        self.sm.close_session(p, now);
                    }
                    self.events.push_back(Event::Done(r));
                    return;
                }
            }
        }
    }

    fn replied(&mut self, p: Pending, r: Reply, now: Instant) {
        if p.app {
            self.events.push_back(Event::Reply(p.interaction, r));
        } else {
            self.run(Input::Reply(r), now);
        }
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
            large_transport: false,
            group: None,
            context: Some(SessionContext {
                id: session.id(),
                attestation_challenge: self.sm.attestation_challenge(session)?,
            }),
        })
    }

    fn process(&mut self, now: Instant) {
        loop {
            let mut moved = false;
            while let Some(e) = self.sm.poll_event() {
                moved = true;
                self.session_event(e, now);
            }
            while let Some(e) = self.querier.poll_event() {
                moved = true;
                self.querier_event(e, now);
            }
            for e in self.im.client.take_events() {
                moved = true;
                self.client_event(e, now);
            }
            if !moved {
                break;
            }
        }
    }

    fn session_event(&mut self, e: SessionEvent, now: Instant) {
        match e {
            SessionEvent::Layer(LayerEvent::Message(r))
                if r.protocol == ProtocolId::INTERACTION_MODEL =>
            {
                if let Some(p) = self.peer(r.session) {
                    let mut t = Glue {
                        sm: &mut self.sm,
                        now,
                    };
                    self.im
                        .receive(&mut t, r.exchange, &p, r.opcode, &r.payload, now);
                }
            }
            SessionEvent::Layer(LayerEvent::DeliveryFailed { exchange, .. }) => {
                let mut t = Glue {
                    sm: &mut self.sm,
                    now,
                };
                self.im.exchange_failed(&mut t, exchange);
            }
            SessionEvent::PaseEstablished { session, .. } => {
                if let Some(j) = self.job.as_mut().filter(|j| j.stage == Stage::Pase) {
                    j.pase = Some(session);
                    j.stage = Stage::Running;
                    self.run(Input::Start, now);
                }
            }
            SessionEvent::PaseFailed(why) => {
                if self.job.as_ref().is_some_and(|j| j.stage == Stage::Pase) {
                    self.job = None;
                    self.events.push_back(Event::PaseFailed(why));
                }
            }
            SessionEvent::CaseEstablished { session, .. } => {
                let peer = self.sm.session_info(session).map(|i| i.peer_node_id);
                if let Some(i) = self
                    .connects
                    .iter()
                    .position(|c| Some(c.node_id) == peer && c.attempt.is_some())
                {
                    let c = self.connects.remove(i);
                    if let Some(q) = c.query {
                        self.querier.stop(q);
                    }
                    if c.for_flow {
                        if let Some(j) = self.job.as_mut() {
                            j.case = Some(session);
                            j.stage = Stage::Running;
                            self.run(Input::Reply(Reply::CaseOpen), now);
                        }
                    } else {
                        self.events.push_back(Event::Connected {
                            node_id: c.node_id,
                            session,
                        });
                    }
                }
            }
            SessionEvent::CaseFailed { attempt, .. } => {
                if let Some(i) = self
                    .connects
                    .iter()
                    .position(|c| c.attempt == Some(attempt))
                {
                    let c = self.connects.remove(i);
                    if let Some(q) = c.query {
                        self.querier.stop(q);
                    }
                    if c.for_flow {
                        if self.job.is_some() {
                            self.job.as_mut().expect("checked").stage = Stage::Running;
                            self.run(Input::Reply(Reply::Failed(None)), now);
                        }
                    } else {
                        self.events
                            .push_back(Event::ConnectFailed { node_id: c.node_id });
                    }
                }
            }
            SessionEvent::SessionClosed { session, .. } => {
                self.im.session_closed(session);
                if let Some(j) = self.job.as_mut() {
                    if j.pase == Some(session) {
                        j.pase = None;
                    }
                    if j.case == Some(session) {
                        j.case = None;
                    }
                }
            }
            _ => {}
        }
    }

    fn querier_event(&mut self, e: QuerierEvent, now: Instant) {
        match e {
            QuerierEvent::Added { query, instance } => {
                if Some(query) == self.job.as_ref().and_then(|j| j.query) {
                    let q = self.querier.resolve(instance, now);
                    self.job.as_mut().expect("checked").resolving.push(q);
                } else if Some(query) == self.browse_ic {
                    self.querier.resolve(instance, now);
                }
            }
            QuerierEvent::Resolved { query, service } => {
                if self
                    .job
                    .as_ref()
                    .is_some_and(|j| j.stage == Stage::Discovering && j.resolving.contains(&query))
                {
                    let c = Commissionable::from_resolved(&service);
                    let ok = self.filter.is_some_and(|f| f.matches(&c.txt));
                    if let (true, Some(a)) = (ok, c.addresses.first().copied()) {
                        let j = self.job.as_mut().expect("checked");
                        for q in j.resolving.drain(..).chain(j.query.take()) {
                            self.querier.stop(q);
                        }
                        j.stage = Stage::Pase;
                        let passcode = j.passcode;
                        self.events.push_back(Event::Found(c));
                        if self
                            .sm
                            .start_pase(SocketAddr::V6(a), passcode, None, now)
                            .is_err()
                        {
                            self.job = None;
                            self.events
                                .push_back(Event::PaseFailed(EstablishFailure::Unreachable));
                        }
                    }
                    return;
                }
                if let Some(i) = self.connects.iter().position(|c| c.query == Some(query)) {
                    if self.connects[i].attempt.is_some() {
                        return;
                    }
                    let Some(op) = Operational::from_resolved(&service) else {
                        return;
                    };
                    let Some(a) = op.addresses.first().copied() else {
                        return;
                    };
                    let node = self.connects[i].node_id;
                    match self.sm.start_case(
                        SocketAddr::V6(a),
                        self.fabric_index,
                        node,
                        op.txt.common.mrp(),
                        now,
                    ) {
                        Ok(x) => self.connects[i].attempt = Some(x),
                        Err(_) => {
                            let c = self.connects.remove(i);
                            if let Some(q) = c.query {
                                self.querier.stop(q);
                            }
                            if c.for_flow {
                                self.run(Input::Reply(Reply::Failed(None)), now);
                            } else {
                                self.events
                                    .push_back(Event::ConnectFailed { node_id: node });
                            }
                        }
                    }
                    return;
                }
                if let Some(op) = Operational::from_resolved(&service)
                    && op.awaiting_completion()
                {
                    self.querier.stop(query);
                    self.events.push_back(Event::AwaitingCompletion(op));
                }
            }
            _ => {}
        }
    }

    fn client_event(&mut self, e: ClientEvent, now: Instant) {
        let id = match &e {
            ClientEvent::Report {
                interaction: Some(i),
                ..
            } => Some(*i),
            ClientEvent::ReadDone(i)
            | ClientEvent::WriteStatuses(i, _)
            | ClientEvent::WriteDone(i)
            | ClientEvent::InvokeResponse(i, _)
            | ClientEvent::InvokeDone(i)
            | ClientEvent::Failed(i, _) => Some(*i),
            _ => None,
        };
        let Some(i) = id.filter(|i| self.pending.iter().any(|p| p.interaction == *i)) else {
            self.events.push_back(Event::Client(e));
            return;
        };
        let acc = self.collected.entry(i).or_default();
        let done = match e {
            ClientEvent::Report { attributes, .. } => {
                acc.reports.extend(attributes);
                None
            }
            ClientEvent::ReadDone(_) => Some(Reply::Read(std::mem::take(&mut acc.reports))),
            ClientEvent::WriteStatuses(_, st) => {
                acc.statuses.extend(st.into_iter().map(|s| s.status.status));
                None
            }
            ClientEvent::WriteDone(_) => Some(Reply::Write(std::mem::take(&mut acc.statuses))),
            ClientEvent::InvokeResponse(_, r) => {
                acc.response = Some(r);
                None
            }
            ClientEvent::InvokeDone(_) => Some(match acc.response.take() {
                Some(r) => Reply::Invoke(Some(r)),
                None => Reply::Failed(None),
            }),
            ClientEvent::Failed(_, s) => Some(Reply::Failed(s)),
            _ => None,
        };
        if let Some(r) = done {
            self.collected.remove(&i);
            let k = self
                .pending
                .iter()
                .position(|p| p.interaction == i)
                .expect("checked");
            let p = self.pending.remove(k);
            if r == Reply::Failed(None)
                && now < p.deadline
                && let Some((s, req)) = p.resend.clone()
            {
                // Sent again; if that is not possible, the wait still runs
                // to its end before the flow hears of a failure.
                let interaction = self.send(s, req, now).unwrap_or(p.interaction);
                self.pending.push(Pending { interaction, ..p });
                return;
            }
            self.replied(p, r, now);
        }
    }
}

enum ReadKind {
    Filtered,
    All,
}

/// The Timeout of the Timed Request before a timed invoke, in ms.
pub const TIMED_MS: u16 = 5000;

#[derive(Default)]
struct Collected {
    reports: Vec<AttributeReport>,
    statuses: Vec<Status>,
    response: Option<weft_im::InvokeResponse>,
}

trait PayloadHint {
    fn max_payload_hint(&self) -> usize;
}

impl PayloadHint for Glue<'_> {
    fn max_payload_hint(&self) -> usize {
        MAX_UDP_MESSAGE_SIZE - 52 - 100
    }
}
