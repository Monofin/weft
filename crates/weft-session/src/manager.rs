//! Session management above the message layer (4.11, 4.13): PASE and
//! CASE over exchanges, session resumption, Session ID allocation,
//! CloseSession, BUSY and the eviction of the least recently used session.
//!
//! Like the message layer, the manager does no I/O and reads no clock.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use weft_cert::ChainTime;
use weft_crypto::spake2p::VerifierValues;
use weft_crypto::{Drbg, PbkdfParams, SYMMETRIC_KEY_LENGTH_BYTES};
use weft_message::status::{GeneralCode, StatusReport, opcode, secure_channel_code};
use weft_message::{
    ConnectionHandle, Establishment, Event, ExchangeHandle, Link, MessageLayer, MrpParameters,
    Outgoing, ProtocolId, Received, Role, SecureSessionConfig, SendError, SessionHandle,
    StreamOutput, Transmit,
};

use zeroize::Zeroizing;

use crate::case::{CaseEstablished, CaseInitiator, CaseResponder, ResumptionState, sigma_finished};
use crate::fabric::OperationalCredentials;
use crate::params::SessionParameters;
use crate::pase::{Established, PaseInitiator, PaseResponder, invalid_parameter};

/// How long a Commissionee waits for PASE to finish once it has answered
/// a PBKDFParamRequest (5.5, CORE-5.5-009, CORE-5.5-010).
pub const PASE_ESTABLISHMENT_TIMEOUT: Duration = Duration::from_secs(60);

/// The default cap on established secure sessions before the least
/// recently used one is evicted (4.11.1.1). A node configures its own.
pub const DEFAULT_MAX_SECURE_SESSIONS: usize = 16;

/// The CASE sessions each fabric is sure of keeping when another session
/// can be evicted instead (4.14.2.8, CORE-4.14.2.8-001). A node's
/// [`SessionManager::set_max_secure_sessions`] should allow this many per
/// supported fabric, plus room for PASE.
pub const MIN_CASE_SESSIONS_PER_FABRIC: usize = 3;

/// The default number of CASE handshakes a responder carries at once; a
/// new Sigma1 beyond it displaces the oldest (the development notes).
pub const DEFAULT_MAX_PENDING_CASE: usize = 4;

/// The default number of Session Resumption States kept (4.14.2.2.1).
pub const DEFAULT_MAX_RESUMPTION_STATES: usize = 16;

/// The passcode verifier of the open commissioning window, which
/// passcodeId 0 names (CORE-4.14.1.2-015).
#[derive(Clone)]
pub struct PaseWindow {
    /// The SPAKE2+ verifier (w0, L).
    pub verifier: VerifierValues,
    /// The PBKDF parameters the verifier was made with.
    pub pbkdf: PbkdfParams,
}

/// Why a PASE or CASE attempt ended without a session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EstablishFailure {
    /// A step failed here and INVALID_PARAMETER went to the peer.
    Invalid,
    /// The peer sent this status report.
    Peer(StatusReport),
    /// PASE did not finish within [`PASE_ESTABLISHMENT_TIMEOUT`].
    Timeout,
    /// MRP gave up delivering a session establishment message.
    Unreachable,
    /// A newer CASE handshake took this one's place.
    Displaced,
}

/// What a secure session is: the session context of 4.13.3.1 that the
/// layers above use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionInfo {
    /// CASE or PASE.
    pub establishment: Establishment,
    /// Local Fabric Index; 0 for PASE before AddNOC (CORE-4.13.3.1-005).
    pub fabric_index: u8,
    /// This node's Node ID on the fabric; 0 for PASE.
    pub local_node_id: u64,
    /// The peer's Node ID; 0 for PASE (CORE-4.13.3.1-006).
    pub peer_node_id: u64,
    /// The peer's CASE Authenticated Tags, at most three
    /// (CORE-4.13.3.1-009..011).
    pub peer_cats: Vec<u32>,
    /// Whether the session came from CASE resumption.
    pub resumed: bool,
}

/// Why a secure session closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CloseReason {
    /// The peer sent CloseSession (4.11.1.4).
    ByPeer,
    /// Evicted as the least recently used session to make room for a new
    /// one (4.11.1.1), or to free a Session ID (4.13.2.4).
    Evicted,
    /// Its keys expired and it has to be established again (4.6.6).
    KeyExpired,
    /// The peer's certificate is no longer valid at the corrected time
    /// (Last Known Good UTC Time, 3.5.6.1).
    CertificateExpired,
    /// This node closed it: the layer above asked, through
    /// [`SessionManager::close_session`].
    Local,
}

/// Something the layer above should know.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionEvent {
    /// A PASE session is ready for application data.
    PaseEstablished {
        /// The new secure session.
        session: SessionHandle,
        /// The peer's session parameters, if it sent them.
        peer_params: Option<SessionParameters>,
    },
    /// A PASE attempt failed.
    PaseFailed(EstablishFailure),
    /// A CASE session is ready for application data.
    CaseEstablished {
        /// The new secure session.
        session: SessionHandle,
        /// The peer's session parameters, if it sent them.
        peer_params: Option<SessionParameters>,
        /// Whether it came from resumption.
        resumed: bool,
    },
    /// A CASE attempt failed.
    CaseFailed {
        /// The attempt: the exchange [`SessionManager::start_case`]
        /// returned, or the one Sigma1 arrived on.
        attempt: ExchangeHandle,
        /// The fabric and peer an initiator was after.
        target: Option<(u8, u64)>,
        /// Why.
        why: EstablishFailure,
    },
    /// The responder is busy: wait at least this long before trying CASE
    /// again (CORE-4.11.1.5-004).
    CaseBusy {
        /// The attempt.
        attempt: ExchangeHandle,
        /// The fabric and peer.
        target: (u8, u64),
        /// How long.
        wait: Duration,
    },
    /// The responder is busy: wait at least this long before trying again
    /// with fresh random values (CORE-4.11.1.5-004, CORE-4.11.1.5-005).
    PaseBusy(Duration),
    /// A secure session is gone, and with it all its state
    /// (CORE-4.11.1.4-003).
    SessionClosed {
        /// The session.
        session: SessionHandle,
        /// Whether the peer closed it with CloseSession.
        by_peer: bool,
        /// Why it closed.
        reason: CloseReason,
    },
    /// Anything else from the message layer, including every message that
    /// is not part of session establishment.
    Layer(Event),
}

enum PaseRole {
    Responder(Option<PaseResponder>),
    Initiator(Option<PaseInitiator>),
}

/// Where a handshake this node starts goes.
#[derive(Clone, Copy)]
enum Via {
    Udp(SocketAddr, MrpParameters),
    Tcp(ConnectionHandle),
}

struct PaseAttempt {
    role: PaseRole,
    exchange: ExchangeHandle,
    unsecured: SessionHandle,
    peer: SocketAddr,
    local_session_id: u16,
    deadline: Option<Instant>,
}

enum CaseRole {
    Responder(Option<CaseResponder>),
    Initiator(Option<CaseInitiator>),
}

struct CaseAttempt {
    role: CaseRole,
    unsecured: SessionHandle,
    peer: SocketAddr,
    local_session_id: u16,
    seq: u64,
    /// The fabric and peer an initiator is after.
    target: Option<(u8, u64)>,
}

struct SecureMeta {
    info: SessionInfo,
    attestation_challenge: Zeroizing<[u8; SYMMETRIC_KEY_LENGTH_BYTES]>,
    /// When the CASE peer's certificates are all valid.
    peer_validity: Option<weft_cert::Validity>,
}

/// The secure channel of one node.
pub struct SessionManager {
    layer: MessageLayer,
    local_params: SessionParameters,
    window: Option<PaseWindow>,
    pase: Option<PaseAttempt>,
    secure: HashMap<SessionHandle, SecureMeta>,
    max_secure_sessions: usize,
    next_session_id: u16,
    events: VecDeque<SessionEvent>,
    fabrics: Vec<OperationalCredentials>,
    chain_time: ChainTime,
    /// Whether a CASE session was set up while the time was only the Last
    /// Known Good UTC Time, so that its peer's certificates were not
    /// checked against real time.
    lkg_used: bool,
    cases: HashMap<ExchangeHandle, CaseAttempt>,
    case_seq: u64,
    max_pending_case: usize,
    resumption: VecDeque<ResumptionState>,
    max_resumption: usize,
    /// Unsecured sessions this node opened, kept until the last message
    /// on their exchange is acknowledged.
    lingering: Vec<(SessionHandle, ExchangeHandle)>,
    /// Displaced CASE exchanges still owed INVALID_PARAMETER.
    displaced: HashSet<ExchangeHandle>,
}

fn sc_status(general: GeneralCode, code: u16) -> StatusReport {
    StatusReport::secure_channel(general, code)
}

fn pake_finished() -> StatusReport {
    sc_status(
        GeneralCode::SUCCESS,
        secure_channel_code::SESSION_ESTABLISHMENT_SUCCESS,
    )
}

fn close_session() -> StatusReport {
    sc_status(GeneralCode::SUCCESS, secure_channel_code::CLOSE_SESSION)
}

impl SessionManager {
    /// A manager over `layer`, advertising `local_params` in session
    /// establishment. It takes unsolicited Secure Channel messages.
    pub fn new(mut layer: MessageLayer, local_params: SessionParameters) -> Self {
        layer.register_protocol(ProtocolId::SECURE_CHANNEL);
        let mut b = [0u8; 2];
        layer.drbg().generate(&mut b, &[]);
        Self {
            layer,
            local_params,
            window: None,
            pase: None,
            secure: HashMap::new(),
            max_secure_sessions: DEFAULT_MAX_SECURE_SESSIONS,
            next_session_id: u16::from_le_bytes(b),
            events: VecDeque::new(),
            fabrics: Vec::new(),
            chain_time: ChainTime::LastKnownGood(0),
            lkg_used: false,
            cases: HashMap::new(),
            case_seq: 0,
            max_pending_case: DEFAULT_MAX_PENDING_CASE,
            resumption: VecDeque::new(),
            max_resumption: DEFAULT_MAX_RESUMPTION_STATES,
            lingering: Vec::new(),
            displaced: HashSet::new(),
        }
    }

    /// Sets the fabrics this node can establish CASE on. Resumption state
    /// of fabrics no longer present is forgotten, and so is that of a
    /// fabric whose NOC changed: it reflects the prior operational
    /// identity, which UpdateNOC revokes (CORE-11.18.6.9-014).
    pub fn set_fabrics(&mut self, fabrics: Vec<OperationalCredentials>) {
        let noc = |fs: &[OperationalCredentials], index: u8| {
            fs.iter()
                .find(|f| f.fabric_index() == index)
                .map(|f| f.certificates().2.to_vec())
        };
        let old = std::mem::take(&mut self.fabrics);
        self.resumption.retain(|r| {
            let now = noc(&fabrics, r.fabric_index);
            now.is_some() && now == noc(&old, r.fabric_index)
        });
        self.fabrics = fabrics;
    }

    /// The fabrics CASE uses.
    pub fn fabrics(&self) -> &[OperationalCredentials] {
        &self.fabrics
    }

    /// Sets the "current time" of 3.5.6 for validating a CASE peer's
    /// certificates: a trusted clock, or else the Last Known Good UTC
    /// Time. Until set it is a Last Known Good UTC Time of 0.
    pub fn set_chain_time(&mut self, time: ChainTime) {
        self.chain_time = time;
    }

    /// [`Self::set_chain_time`], and, when the time becomes trusted after
    /// CASE sessions were set up under the Last Known Good UTC Time, a
    /// check of what was taken on trust (3.5.6.1): sessions whose peer
    /// certificates are not valid now are closed, and Session Resumption
    /// States of such peers are forgotten. Returns the sessions closed.
    pub fn update_chain_time(&mut self, time: ChainTime, now: Instant) -> Vec<SessionHandle> {
        let was_lkg = matches!(self.chain_time, ChainTime::LastKnownGood(_));
        self.chain_time = time;
        let ChainTime::Trusted(at) = time else {
            return Vec::new();
        };
        if !(was_lkg && self.lkg_used) {
            return Vec::new();
        }
        self.lkg_used = false;
        let valid = |v: &Option<weft_cert::Validity>| v.is_none_or(|v| v.contains(at));
        self.resumption.retain(|r| valid(&r.peer_validity));
        let stale: Vec<SessionHandle> = self
            .secure
            .iter()
            .filter(|(_, m)| !valid(&m.peer_validity))
            .map(|(h, _)| *h)
            .collect();
        for h in &stale {
            self.close_because(*h, CloseReason::CertificateExpired, now);
        }
        stale
    }

    /// Sets how many CASE handshakes a responder carries at once. At
    /// least 1.
    pub fn set_max_pending_case(&mut self, max: usize) {
        self.max_pending_case = max.max(1);
    }

    /// Sets how many Session Resumption States are kept. 0 disables
    /// resumption.
    pub fn set_max_resumption_states(&mut self, max: usize) {
        self.max_resumption = max;
        while self.resumption.len() > max {
            self.resumption.pop_front();
        }
    }

    /// Forgets the Session Resumption State for a peer, so the next CASE
    /// with it runs in full.
    pub fn forget_resumption(&mut self, fabric_index: u8, peer_node_id: u64) {
        self.resumption
            .retain(|r| !(r.fabric_index == fabric_index && r.peer_node_id == peer_node_id));
    }

    /// Keeps a Session Resumption State (CORE-4.13.2.3-001), replacing an
    /// older one for the same peer.
    fn remember(&mut self, r: ResumptionState) {
        if self.max_resumption == 0 {
            return;
        }
        self.forget_resumption(r.fabric_index, r.peer_node_id);
        self.resumption.push_back(r);
        while self.resumption.len() > self.max_resumption {
            self.resumption.pop_front();
        }
    }

    /// The message layer, for exchanges on established sessions.
    pub fn layer(&mut self) -> &mut MessageLayer {
        &mut self.layer
    }

    /// Replaces the parameters this node advertises in session
    /// establishments from now on, as an intermittently connected node
    /// does when its polling intervals change (Core 9.15.1.2). Sessions
    /// already established keep what was exchanged.
    pub fn set_local_parameters(&mut self, params: SessionParameters) {
        self.local_params = params;
    }

    /// The parameters this node advertises in session establishment.
    pub fn local_parameters(&self) -> SessionParameters {
        self.local_params
    }

    /// The message layer, to look at.
    pub fn message_layer(&self) -> &MessageLayer {
        &self.layer
    }

    /// Sets how many secure sessions may be established at once before the
    /// least recently used is evicted (4.11.1.1). At least 1.
    pub fn set_max_secure_sessions(&mut self, max: usize) {
        self.max_secure_sessions = max.max(1);
    }

    /// Opens PASE to `window`'s verifier.
    pub fn open_pase_window(&mut self, window: PaseWindow) {
        self.window = Some(window);
    }

    /// Stops accepting PASE. An attempt in progress carries on.
    pub fn close_pase_window(&mut self) {
        self.window = None;
    }

    /// Ends a PASE establishment in progress, if any: its exchange and
    /// unsecured session go and nothing is reported (RevokeCommissioning,
    /// CORE-11.19.8.3-003).
    pub fn cancel_pase(&mut self, now: Instant) {
        if let Some(a) = self.pase.take() {
            self.layer.close_exchange(a.exchange, now);
            self.layer.remove_session(a.unsecured);
        }
    }

    /// Whether a PASE establishment is in progress.
    pub fn pase_in_progress(&self) -> bool {
        self.pase.is_some()
    }

    /// Gives an established PASE session the fabric that AddNOC created on
    /// it (CORE-11.18.6.8-030). Returns whether the session exists.
    pub fn bind_fabric(&mut self, session: SessionHandle, fabric_index: u8) -> bool {
        let Some(m) = self.secure.get_mut(&session) else {
            return false;
        };
        m.info.fabric_index = fabric_index;
        self.layer.set_fabric_index(session, fabric_index)
    }

    /// The established secure sessions.
    pub fn sessions(&self) -> impl Iterator<Item = (SessionHandle, &SessionInfo)> {
        self.secure.iter().map(|(h, m)| (*h, &m.info))
    }

    /// Whether PASE is being accepted.
    pub fn pase_window_open(&self) -> bool {
        self.window.is_some()
    }

    /// The number of established secure sessions.
    pub fn secure_session_count(&self) -> usize {
        self.secure.len()
    }

    /// Whether `session` is an established secure session, and how it was
    /// established.
    pub fn establishment(&self, session: SessionHandle) -> Option<Establishment> {
        self.secure.get(&session).map(|m| m.info.establishment)
    }

    /// The session context of an established secure session.
    pub fn session_info(&self, session: SessionHandle) -> Option<&SessionInfo> {
        self.secure.get(&session).map(|m| &m.info)
    }

    /// The AttestationChallenge of an established secure session, for
    /// device attestation only (CORE-4.14.1.2-039, CORE-4.14.2.6-015,
    /// CORE-4.14.2.6-019).
    pub fn attestation_challenge(
        &self,
        session: SessionHandle,
    ) -> Option<[u8; SYMMETRIC_KEY_LENGTH_BYTES]> {
        self.secure.get(&session).map(|m| *m.attestation_challenge)
    }

    /// A Local Session Identifier unique among this node's PASE and CASE
    /// sessions, including one being established (CORE-4.13.2.4-003,
    /// CORE-4.13.2.4-004, CORE-4.14.1.2-012, CORE-4.14.1.2-022). If all
    /// 65,535 are taken, the least recently used session is closed to free
    /// one (CORE-4.13.2.4-005).
    fn allocate_session_id(&mut self, now: Instant) -> u16 {
        loop {
            for _ in 0..=u16::MAX {
                let id = self.next_session_id;
                self.next_session_id = self.next_session_id.wrapping_add(1);
                let pending = self.pase.as_ref().map(|p| p.local_session_id);
                let case = self.cases.values().any(|c| c.local_session_id == id);
                if id != 0
                    && self.layer.secure_session(id).is_none()
                    && pending != Some(id)
                    && !case
                {
                    return id;
                }
            }
            if !self.evict_lru(None, now) {
                // Only the attempt in progress holds an ID; nothing left
                // to evict cannot happen with 65,535 IDs.
                unreachable!("no secure session to evict");
            }
        }
    }

    /// Closes the least recently used secure session other than `keep`
    /// (4.11.1.1). Returns whether one was closed.
    fn evict_lru(&mut self, keep: Option<SessionHandle>, now: Instant) -> bool {
        // Each fabric keeps at least MIN_CASE_SESSIONS_PER_FABRIC CASE
        // sessions while another session can go instead (4.14.2.8,
        // CORE-4.14.2.8-001).
        let mut per_fabric: HashMap<u8, usize> = HashMap::new();
        for m in self.secure.values() {
            if m.info.establishment == Establishment::Case {
                *per_fabric.entry(m.info.fabric_index).or_default() += 1;
            }
        }
        let protected = |m: &SecureMeta| {
            m.info.establishment == Establishment::Case
                && per_fabric[&m.info.fabric_index] <= MIN_CASE_SESSIONS_PER_FABRIC
        };
        let candidates = |spare_protected: bool| {
            self.secure
                .iter()
                .filter(|(h, m)| Some(**h) != keep && (spare_protected || !protected(m)))
                .map(|(h, _)| *h)
                .min_by_key(|h| (self.layer.session_timestamp(*h), *h))
        };
        match candidates(false).or_else(|| candidates(true)) {
            Some(h) => {
                self.close_because(h, CloseReason::Evicted, now);
                true
            }
            None => false,
        }
    }

    /// Closes a secure session: CloseSession goes to the peer in a new
    /// exchange, encrypted and without the R Flag (CORE-4.11.1.4-001,
    /// CORE-4.11.1.4-002), and all state of the session goes
    /// (CORE-4.11.1.4-003).
    pub fn close_session(&mut self, session: SessionHandle, now: Instant) {
        self.close_because(session, CloseReason::Local, now);
    }

    /// [`SessionManager::close_session`], with the reason the
    /// [`SessionEvent::SessionClosed`] gives.
    fn close_because(&mut self, session: SessionHandle, reason: CloseReason, now: Instant) {
        if self.secure.remove(&session).is_none() {
            return;
        }
        if let Ok(ex) = self.layer.new_exchange(session) {
            let payload = close_session().encode();
            let _ = self.layer.send(
                ex,
                Outgoing {
                    protocol: ProtocolId::SECURE_CHANNEL,
                    opcode: opcode::STATUS_REPORT,
                    payload: &payload,
                    reliable: false,
                },
                now,
            );
        }
        self.layer.remove_session(session);
        self.events.push_back(SessionEvent::SessionClosed {
            session,
            by_peer: false,
            reason,
        });
    }

    /// Starts PASE with the node at `peer` as initiator (commissioner).
    /// Weft is a commissionee; this side is for tests and tools.
    pub fn start_pase(
        &mut self,
        peer: SocketAddr,
        passcode: u32,
        known_params: Option<PbkdfParams>,
        now: Instant,
    ) -> Result<(), SendError> {
        self.start_pase_via(
            Via::Udp(peer, MrpParameters::default()),
            passcode,
            known_params,
            now,
        )
    }

    /// Starts PASE over TCP connection `connection`; the session stays on
    /// it (4.13.2.2).
    pub fn start_pase_over(
        &mut self,
        connection: ConnectionHandle,
        passcode: u32,
        known_params: Option<PbkdfParams>,
        now: Instant,
    ) -> Result<(), SendError> {
        self.start_pase_via(Via::Tcp(connection), passcode, known_params, now)
    }

    fn open_via(
        &mut self,
        via: Via,
        now: Instant,
    ) -> Result<(SessionHandle, SocketAddr), SendError> {
        match via {
            Via::Udp(peer, mrp) => Ok((self.layer.open_unsecured_session(peer, mrp, now), peer)),
            Via::Tcp(c) => {
                let peer = self
                    .layer
                    .connection_peer(c)
                    .ok_or(SendError::NotConnected)?;
                let s = self
                    .layer
                    .open_unsecured_session_over(c, now)
                    .ok_or(SendError::NotConnected)?;
                Ok((s, peer))
            }
        }
    }

    fn start_pase_via(
        &mut self,
        via: Via,
        passcode: u32,
        known_params: Option<PbkdfParams>,
        now: Instant,
    ) -> Result<(), SendError> {
        if self.pase.is_some() {
            return Err(SendError::ReliablePending);
        }
        let local_session_id = self.allocate_session_id(now);
        let (unsecured, peer) = self.open_via(via, now)?;
        let exchange = self.layer.new_exchange(unsecured)?;
        let params = self.local_params;
        let (ini, request) = PaseInitiator::start(
            passcode,
            known_params,
            local_session_id,
            &params,
            self.layer.drbg(),
        );
        self.pase = Some(PaseAttempt {
            role: PaseRole::Initiator(Some(ini)),
            exchange,
            unsecured,
            peer,
            local_session_id,
            deadline: None,
        });
        // CORE-4.13.2.2-001, CORE-4.14.1.2-009
        self.send_pase(opcode::PBKDF_PARAM_REQUEST, &request, now)
    }

    fn send_on(
        &mut self,
        exchange: ExchangeHandle,
        op: u8,
        payload: &[u8],
        reliable: bool,
        now: Instant,
    ) -> Result<(), SendError> {
        self.layer.send(
            exchange,
            Outgoing {
                protocol: ProtocolId::SECURE_CHANNEL,
                opcode: op,
                payload,
                reliable,
            },
            now,
        )
    }

    /// Sends a PASE message on the attempt's exchange, reliably
    /// (CORE-4.14.1.2-008, CORE-4.14.1.2-009).
    fn send_pase(&mut self, op: u8, payload: &[u8], now: Instant) -> Result<(), SendError> {
        let ex = self.pase.as_ref().ok_or(SendError::NoExchange)?.exchange;
        self.send_on(ex, op, payload, true, now)
    }

    /// Ends the attempt in progress: sends `report` if given, closes the
    /// exchange and reports the failure.
    fn fail_pase(&mut self, report: Option<StatusReport>, why: EstablishFailure, now: Instant) {
        let Some(p) = self.pase.take() else {
            return;
        };
        if let Some(r) = report {
            let _ = self.send_on(p.exchange, opcode::STATUS_REPORT, &r.encode(), true, now);
        }
        self.layer.close_exchange(p.exchange, now);
        if matches!(p.role, PaseRole::Initiator(_)) {
            self.linger(p.unsecured, p.exchange);
        }
        self.events.push_back(SessionEvent::PaseFailed(why));
    }

    /// Installs a PASE session: no fabric, Unspecified peer Node ID
    /// (CORE-4.13.3.1-005, CORE-4.13.3.1-006); the initiator encrypts with
    /// I2RKey and the responder with R2IKey (CORE-4.14.1.2-037,
    /// CORE-4.14.1.2-038); counters and reception state start fresh
    /// (CORE-4.14.1.2-040, CORE-4.14.1.2-041); SessionTimestamp is now
    /// (CORE-4.14.1.2-033, CORE-4.14.1.2-036).
    fn install_pase(
        &mut self,
        link: Link,
        est: Established,
        role: Role,
        peer: SocketAddr,
        now: Instant,
    ) -> Result<SessionHandle, SendError> {
        let peer_mrp = est.peer_params.map(|p| p.mrp).unwrap_or_default();
        let est_tcp = est.peer_params.and_then(|p| p.max_tcp_message_size);
        let session = self.layer.add_secure_session(
            SecureSessionConfig {
                establishment: Establishment::Pase,
                role,
                local_session_id: est.local_session_id,
                peer_session_id: est.peer_session_id,
                i2r_key: est.keys.i2r,
                r2i_key: est.keys.r2i,
                local_node_id: 0,
                peer_node_id: 0,
                fabric_index: 0,
                peer_address: peer,
                peer_mrp,
            },
            now,
        )?;
        self.on_link(session, link, est_tcp);
        self.secure.insert(
            session,
            SecureMeta {
                info: SessionInfo {
                    establishment: Establishment::Pase,
                    fabric_index: 0,
                    local_node_id: 0,
                    peer_node_id: 0,
                    peer_cats: Vec::new(),
                    resumed: false,
                },
                attestation_challenge: est.keys.attestation_challenge.clone(),
                peer_validity: None,
            },
        );
        self.events.push_back(SessionEvent::PaseEstablished {
            session,
            peer_params: est.peer_params,
        });
        Ok(session)
    }

    /// Puts a new secure session on the transport its handshake ran on
    /// (4.13.2.2), with the peer's MAX_TCP_MESSAGE_SIZE when it gave one.
    fn on_link(&mut self, session: SessionHandle, link: Link, peer_max_tcp: Option<u32>) {
        self.layer.set_session_link(session, link);
        if let Some(n) = peer_max_tcp {
            self.layer
                .set_peer_max_tcp_message_size(session, n as usize);
        }
    }

    /// The transport of an unsecured session, while it exists.
    fn link_of(&self, unsecured: SessionHandle) -> Link {
        self.layer.session_link(unsecured).unwrap_or(Link::Udp)
    }

    /// Answers a PBKDFParamRequest that cannot start PASE now with BUSY:
    /// R Flag 0, on the request's exchange, with the wait in milliseconds
    /// in ProtocolData (CORE-4.11.1.5-001, CORE-4.11.1.5-003).
    fn send_busy(&mut self, exchange: ExchangeHandle, wait: Duration, now: Instant) {
        let mut r = sc_status(GeneralCode::BUSY, secure_channel_code::BUSY);
        let ms = u16::try_from(wait.as_millis()).unwrap_or(u16::MAX);
        r.data = ms.to_le_bytes().to_vec();
        let _ = self.send_on(exchange, opcode::STATUS_REPORT, &r.encode(), false, now);
        self.layer.close_exchange(exchange, now);
    }

    fn on_param_request(&mut self, m: &Received, now: Instant) {
        if let Some(p) = &self.pase {
            // One PASE at a time, so that a second commissioner cannot
            // break into the one in progress (5.5).
            let wait = p
                .deadline
                .map_or(Duration::ZERO, |d| d.saturating_duration_since(now));
            return self.send_busy(m.exchange, wait, now);
        }
        let Some(window) = self.window.clone() else {
            // No verifier for passcodeId 0 (CORE-4.14.1.2-015,
            // CORE-4.14.1.2-021).
            let r = invalid_parameter().encode();
            let _ = self.send_on(m.exchange, opcode::STATUS_REPORT, &r, true, now);
            self.layer.close_exchange(m.exchange, now);
            return;
        };
        let local_session_id = self.allocate_session_id(now);
        let params = self.local_params;
        match PaseResponder::on_param_request(
            &m.payload,
            local_session_id,
            &window.verifier,
            &window.pbkdf,
            &params,
            self.layer.drbg(),
        ) {
            Ok((res, response)) => {
                self.pase = Some(PaseAttempt {
                    role: PaseRole::Responder(Some(res)),
                    exchange: m.exchange,
                    unsecured: m.session,
                    peer: m.from,
                    local_session_id,
                    // CORE-5.5-009, CORE-5.5-010
                    deadline: Some(now + PASE_ESTABLISHMENT_TIMEOUT),
                });
                if let Some(pp) = self.peer_params_of_request(&m.payload) {
                    self.layer.set_peer_mrp(m.session, pp.mrp);
                }
                if self
                    .send_pase(opcode::PBKDF_PARAM_RESPONSE, &response, now)
                    .is_err()
                {
                    self.fail_pase(None, EstablishFailure::Invalid, now);
                }
            }
            Err(r) => {
                let _ = self.send_on(m.exchange, opcode::STATUS_REPORT, &r.encode(), true, now);
                self.layer.close_exchange(m.exchange, now);
                self.events
                    .push_back(SessionEvent::PaseFailed(EstablishFailure::Invalid));
            }
        }
    }

    fn peer_params_of_request(&self, payload: &[u8]) -> Option<SessionParameters> {
        let el = crate::fields::decode(payload).ok()?;
        let f = crate::fields::Fields::top(&el).ok()?;
        let s = f.structure(5, "initiatorSessionParams").ok()??;
        SessionParameters::read(&s).ok()
    }

    /// Handles a message on the exchange of the PASE attempt.
    fn on_pase_message(&mut self, m: Received, now: Instant) {
        let Some(mut p) = self.pase.take() else {
            return;
        };
        let status = (m.opcode == opcode::STATUS_REPORT)
            .then(|| StatusReport::decode(&m.payload).ok())
            .flatten();
        match (&mut p.role, m.opcode) {
            (PaseRole::Responder(slot), opcode::PASE_PAKE1) => {
                let mut res = slot.take().expect("present between messages");
                match res.on_pake1(&m.payload, self.layer.drbg()) {
                    Ok(pake2) => {
                        *slot = Some(res);
                        self.pase = Some(p);
                        if self.send_pase(opcode::PASE_PAKE2, &pake2, now).is_err() {
                            self.fail_pase(None, EstablishFailure::Invalid, now);
                        }
                    }
                    Err(r) => {
                        self.pase = Some(p);
                        self.fail_pase(Some(r), EstablishFailure::Invalid, now);
                    }
                }
            }
            (PaseRole::Responder(slot), opcode::PASE_PAKE3) => {
                let res = slot.take().expect("present between messages");
                match res.on_pake3(&m.payload) {
                    Ok(est) => {
                        let (ex, peer) = (p.exchange, p.peer);
                        let link = self.link_of(p.unsecured);
                        let installed = self.install_pase(link, est, Role::Responder, peer, now);
                        match installed {
                            Ok(session) => {
                                // Out of resources: evict before answering
                                // (4.11.1.1, CORE-4.11.1.1-001).
                                while self.secure.len() > self.max_secure_sessions {
                                    if !self.evict_lru(Some(session), now) {
                                        break;
                                    }
                                }
                                // PakeFinished (CORE-4.14.1.2-034,
                                // CORE-4.14.1.2-035).
                                let fin = pake_finished().encode();
                                let _ = self.send_on(ex, opcode::STATUS_REPORT, &fin, true, now);
                                self.layer.close_exchange(ex, now);
                                // The window has served its purpose; the
                                // layer above reopens it if commissioning
                                // fails.
                                self.window = None;
                            }
                            Err(_) => {
                                self.pase = Some(p);
                                self.fail_pase(
                                    Some(invalid_parameter()),
                                    EstablishFailure::Invalid,
                                    now,
                                );
                            }
                        }
                    }
                    Err(r) => {
                        self.pase = Some(p);
                        self.fail_pase(Some(r), EstablishFailure::Invalid, now);
                    }
                }
            }
            (PaseRole::Initiator(slot), opcode::PBKDF_PARAM_RESPONSE) => {
                let mut ini = slot.take().expect("present between messages");
                match ini.on_param_response(&m.payload, self.layer.drbg()) {
                    Ok(pake1) => {
                        *slot = Some(ini);
                        self.pase = Some(p);
                        if let Some(pp) = self.peer_params_of_response(&m.payload) {
                            self.layer.set_peer_mrp(m.session, pp.mrp);
                        }
                        if self.send_pase(opcode::PASE_PAKE1, &pake1, now).is_err() {
                            self.fail_pase(None, EstablishFailure::Invalid, now);
                        }
                    }
                    Err(r) => {
                        self.pase = Some(p);
                        self.fail_pase(Some(r), EstablishFailure::Invalid, now);
                    }
                }
            }
            (PaseRole::Initiator(slot), opcode::PASE_PAKE2) => {
                let mut ini = slot.take().expect("present between messages");
                match ini.on_pake2(&m.payload) {
                    Ok(pake3) => {
                        *slot = Some(ini);
                        self.pase = Some(p);
                        if self.send_pase(opcode::PASE_PAKE3, &pake3, now).is_err() {
                            self.fail_pase(None, EstablishFailure::Invalid, now);
                        }
                    }
                    Err(r) => {
                        self.pase = Some(p);
                        self.fail_pase(Some(r), EstablishFailure::Invalid, now);
                    }
                }
            }
            (PaseRole::Initiator(slot), opcode::STATUS_REPORT)
                if status.as_ref() == Some(&pake_finished()) && slot.is_some() =>
            {
                let ini = slot.take().expect("checked");
                let st = status.expect("checked");
                match ini.on_finished(&st) {
                    // Only now may the initiator send application data
                    // (CORE-4.14.1.2-007, CORE-4.14.1.2-030).
                    Ok(est) => {
                        let link = self.link_of(p.unsecured);
                        self.layer.close_exchange(p.exchange, now);
                        self.layer.remove_session(p.unsecured);
                        if self
                            .install_pase(link, est, Role::Initiator, p.peer, now)
                            .is_err()
                        {
                            self.events
                                .push_back(SessionEvent::PaseFailed(EstablishFailure::Invalid));
                        }
                    }
                    Err(_) => {
                        self.pase = Some(p);
                        self.fail_pase(None, EstablishFailure::Invalid, now);
                    }
                }
            }
            (_, opcode::STATUS_REPORT) => {
                self.pase = Some(p);
                match status {
                    Some(r)
                        if r.general == GeneralCode::BUSY
                            && r.code == secure_channel_code::BUSY =>
                    {
                        let ms = match r.data[..] {
                            [a, b, ..] => u16::from_le_bytes([a, b]),
                            _ => 0,
                        };
                        self.fail_pase(None, EstablishFailure::Peer(r), now);
                        self.events
                            .push_back(SessionEvent::PaseBusy(Duration::from_millis(ms.into())));
                    }
                    Some(r) => self.fail_pase(None, EstablishFailure::Peer(r), now),
                    None => {
                        self.fail_pase(Some(invalid_parameter()), EstablishFailure::Invalid, now)
                    }
                }
            }
            _ => {
                // A message out of order.
                self.pase = Some(p);
                self.fail_pase(Some(invalid_parameter()), EstablishFailure::Invalid, now);
            }
        }
    }

    fn peer_params_of_response(&self, payload: &[u8]) -> Option<SessionParameters> {
        let el = crate::fields::decode(payload).ok()?;
        let f = crate::fields::Fields::top(&el).ok()?;
        let s = f.structure(5, "responderSessionParams").ok()??;
        SessionParameters::read(&s).ok()
    }

    fn on_message(&mut self, m: Received, now: Instant) {
        let secure = self.secure.contains_key(&m.session);
        if m.protocol != ProtocolId::SECURE_CHANNEL {
            if !secure && m.protocol != ProtocolId::USER_DIRECTED_COMMISSIONING {
                // Only CASE, PASE, UDC and Secure Channel status reports
                // travel unencrypted (CORE-4.13.2-005).
                self.layer.close_exchange(m.exchange, now);
                return;
            }
            self.events
                .push_back(SessionEvent::Layer(Event::Message(m)));
            return;
        }
        if self.pase.as_ref().is_some_and(|p| p.exchange == m.exchange) {
            return self.on_pase_message(m, now);
        }
        if self.cases.contains_key(&m.exchange) {
            return self.on_case_message(m, now);
        }
        if self.displaced.contains(&m.exchange) {
            return self.tell_displaced(m.exchange, now);
        }
        match m.opcode {
            opcode::PBKDF_PARAM_REQUEST if m.new_exchange && !secure => {
                self.on_param_request(&m, now)
            }
            opcode::STATUS_REPORT if secure => {
                let close = StatusReport::decode(&m.payload).is_ok_and(|r| r == close_session());
                if close {
                    // CORE-4.11.1.4-003
                    self.layer.close_exchange(m.exchange, now);
                    self.secure.remove(&m.session);
                    self.layer.remove_session(m.session);
                    self.events.push_back(SessionEvent::SessionClosed {
                        session: m.session,
                        by_peer: true,
                        reason: CloseReason::ByPeer,
                    });
                } else {
                    self.events
                        .push_back(SessionEvent::Layer(Event::Message(m)));
                }
            }
            opcode::CASE_SIGMA1 if m.new_exchange && !secure => self.on_sigma1(&m, now),
            // A SigmaFinished out of order, or anything else unexpected, is
            // ignored (CORE-4.14.2.3-120).
            _ => self.layer.close_exchange(m.exchange, now),
        }
    }

    /// Sends a displaced handshake's peer INVALID_PARAMETER, now that the
    /// exchange is free for it.
    fn tell_displaced(&mut self, exchange: ExchangeHandle, now: Instant) {
        self.displaced.remove(&exchange);
        let r = invalid_parameter().encode();
        let _ = self.send_on(exchange, opcode::STATUS_REPORT, &r, true, now);
        self.layer.close_exchange(exchange, now);
    }

    fn linger(&mut self, unsecured: SessionHandle, exchange: ExchangeHandle) {
        self.lingering.push((unsecured, exchange));
        self.sweep();
    }

    /// Removes the unsecured sessions this node opened once nothing is
    /// left to deliver on them.
    fn sweep(&mut self) {
        let layer = &mut self.layer;
        self.lingering.retain(|(s, e)| {
            if layer.exchange_exists(*e) {
                true
            } else {
                layer.remove_session(*s);
                false
            }
        });
    }

    fn pump(&mut self, now: Instant) {
        while let Some(ev) = self.layer.poll_event() {
            match ev {
                Event::Message(m) => self.on_message(m, now),
                Event::DeliveryFailed { exchange, .. }
                    if self.pase.as_ref().is_some_and(|p| p.exchange == exchange) =>
                {
                    self.fail_pase(None, EstablishFailure::Unreachable, now);
                }
                Event::DeliveryFailed { exchange, .. } if self.cases.contains_key(&exchange) => {
                    self.fail_case(exchange, None, EstablishFailure::Unreachable, now);
                }
                Event::DeliveryFailed { exchange, .. } if self.displaced.remove(&exchange) => {
                    self.layer.close_exchange(exchange, now);
                }
                Event::Acknowledged { exchange, .. } if self.displaced.contains(&exchange) => {
                    self.tell_displaced(exchange, now);
                }
                Event::ConnectionClosed {
                    connection,
                    sessions,
                    exchanges,
                } => {
                    // Handshakes on the connection cannot go on.
                    for x in &exchanges {
                        if self.pase.as_ref().is_some_and(|p| p.exchange == *x) {
                            self.fail_pase(None, EstablishFailure::Unreachable, now);
                        }
                        if self.cases.contains_key(x) {
                            self.fail_case(*x, None, EstablishFailure::Unreachable, now);
                        }
                        self.displaced.remove(x);
                    }
                    self.events
                        .push_back(SessionEvent::Layer(Event::ConnectionClosed {
                            connection,
                            sessions,
                            exchanges,
                        }));
                }
                Event::SessionKeyExpired { session } if self.secure.contains_key(&session) => {
                    // The session has to be established again
                    // (CORE-4.6.6-005).
                    self.close_because(session, CloseReason::KeyExpired, now);
                }
                other => self.events.push_back(SessionEvent::Layer(other)),
            }
        }
        self.sweep();
    }

    /// Starts CASE with `peer_node_id` on the fabric `fabric_index`, at
    /// `peer` (4.14.2.3.3). A Session Resumption State for that peer makes
    /// Sigma1 ask to resume (CORE-4.14.2.2-001). Returns the attempt's
    /// exchange, which names it in [`SessionEvent::CaseFailed`]. An
    /// unknown fabric is [`SendError::NoSession`].
    pub fn start_case(
        &mut self,
        peer: SocketAddr,
        fabric_index: u8,
        peer_node_id: u64,
        peer_mrp: MrpParameters,
        now: Instant,
    ) -> Result<ExchangeHandle, SendError> {
        self.start_case_via(Via::Udp(peer, peer_mrp), fabric_index, peer_node_id, now)
    }

    /// Starts CASE as [`SessionManager::start_case`] does, over TCP
    /// connection `connection`; the session stays on it (4.13.2.2).
    pub fn start_case_over(
        &mut self,
        connection: ConnectionHandle,
        fabric_index: u8,
        peer_node_id: u64,
        now: Instant,
    ) -> Result<ExchangeHandle, SendError> {
        self.start_case_via(Via::Tcp(connection), fabric_index, peer_node_id, now)
    }

    fn start_case_via(
        &mut self,
        via: Via,
        fabric_index: u8,
        peer_node_id: u64,
        now: Instant,
    ) -> Result<ExchangeHandle, SendError> {
        let fabric = self
            .fabrics
            .iter()
            .find(|f| f.fabric_index() == fabric_index)
            .cloned()
            .ok_or(SendError::NoSession)?;
        // CORE-4.14.2.3-009, CORE-4.14.2.3-010
        let local_session_id = self.allocate_session_id(now);
        let (unsecured, peer) = self.open_via(via, now)?;
        let exchange = match self.layer.new_exchange(unsecured) {
            Ok(e) => e,
            Err(e) => {
                self.layer.remove_session(unsecured);
                return Err(e);
            }
        };
        let resume = self
            .resumption
            .iter()
            .rev()
            .find(|r| r.fabric_index == fabric_index && r.peer_node_id == peer_node_id)
            .cloned();
        let params = self.local_params;
        let (ini, msg1) = CaseInitiator::start(
            &fabric,
            peer_node_id,
            local_session_id,
            resume,
            &params,
            self.layer.drbg(),
        );
        self.case_seq += 1;
        self.cases.insert(
            exchange,
            CaseAttempt {
                role: CaseRole::Initiator(Some(ini)),
                unsecured,
                peer,
                local_session_id,
                seq: self.case_seq,
                target: Some((fabric_index, peer_node_id)),
            },
        );
        // CORE-4.14.2.3-007, CORE-4.14.2.3-015
        if let Err(e) = self.send_on(exchange, opcode::CASE_SIGMA1, &msg1, true, now) {
            self.cases.remove(&exchange);
            self.layer.close_exchange(exchange, now);
            self.layer.remove_session(unsecured);
            return Err(e);
        }
        Ok(exchange)
    }

    /// Abandons a CASE attempt this node started. No event follows.
    pub fn cancel_case(&mut self, attempt: ExchangeHandle, now: Instant) {
        if let Some(c) = self.cases.remove(&attempt) {
            self.layer.close_exchange(attempt, now);
            if matches!(c.role, CaseRole::Initiator(_)) {
                self.linger(c.unsecured, attempt);
            }
        }
    }

    /// Ends a CASE attempt: sends `report` if given, closes the exchange
    /// and reports the failure.
    fn fail_case(
        &mut self,
        exchange: ExchangeHandle,
        report: Option<StatusReport>,
        why: EstablishFailure,
        now: Instant,
    ) {
        let Some(c) = self.cases.remove(&exchange) else {
            return;
        };
        let mut close = true;
        if let Some(r) = report {
            let r = r.encode();
            if self.send_on(exchange, opcode::STATUS_REPORT, &r, true, now)
                == Err(SendError::ReliablePending)
            {
                // Our own message is still in flight (a displaced
                // handshake): the report goes once it is acknowledged or
                // the peer answers (CORE-4.10-003).
                self.displaced.insert(exchange);
                close = false;
            }
        }
        if close {
            self.layer.close_exchange(exchange, now);
        }
        if matches!(c.role, CaseRole::Initiator(_)) {
            self.linger(c.unsecured, exchange);
        }
        self.events.push_back(SessionEvent::CaseFailed {
            attempt: exchange,
            target: c.target,
            why,
        });
    }

    /// Installs a CASE session with the context of 4.14.2.7: the peer's
    /// Node ID, the fabric and the peer's CATs (CORE-4.14.2.7-001,
    /// CORE-4.14.2.7-002); the initiator encrypts with I2RKey and the
    /// responder with R2IKey (CORE-4.14.2.6-013, CORE-4.14.2.6-014,
    /// CORE-4.14.2.6-017, CORE-4.14.2.6-018); counters, reception state and
    /// SessionTimestamp start fresh (CORE-4.14.2.3-089..091,
    /// CORE-4.14.2.3-112..114, CORE-4.14.2.3-118, CORE-4.14.2.3-119). The
    /// Session Resumption State is kept for next time.
    fn install_case(
        &mut self,
        link: Link,
        est: CaseEstablished,
        role: Role,
        peer: SocketAddr,
        now: Instant,
    ) -> Result<SessionHandle, SendError> {
        let peer_mrp = est.peer_params.map(|p| p.mrp).unwrap_or_default();
        let est_tcp = est.peer_params.and_then(|p| p.max_tcp_message_size);
        let session = self.layer.add_secure_session(
            SecureSessionConfig {
                establishment: Establishment::Case,
                role,
                local_session_id: est.local_session_id,
                peer_session_id: est.peer_session_id,
                i2r_key: est.keys.i2r,
                r2i_key: est.keys.r2i,
                local_node_id: est.local_node_id,
                peer_node_id: est.peer_node_id,
                fabric_index: est.fabric_index,
                peer_address: peer,
                peer_mrp,
            },
            now,
        )?;
        self.on_link(session, link, est_tcp);
        if matches!(self.chain_time, ChainTime::LastKnownGood(_)) {
            self.lkg_used = true;
        }
        self.secure.insert(
            session,
            SecureMeta {
                info: SessionInfo {
                    establishment: Establishment::Case,
                    fabric_index: est.fabric_index,
                    local_node_id: est.local_node_id,
                    peer_node_id: est.peer_node_id,
                    peer_cats: est.peer_cats,
                    resumed: est.resumed,
                },
                attestation_challenge: est.keys.attestation_challenge,
                peer_validity: est.resumption.peer_validity,
            },
        );
        self.remember(est.resumption);
        // Out of resources: evict before answering (4.11.1.1).
        while self.secure.len() > self.max_secure_sessions {
            if !self.evict_lru(Some(session), now) {
                break;
            }
        }
        self.events.push_back(SessionEvent::CaseEstablished {
            session,
            peer_params: est.peer_params,
            resumed: est.resumed,
        });
        Ok(session)
    }

    /// Handles an unsolicited Sigma1 (4.14.2.3.4).
    fn on_sigma1(&mut self, m: &Received, now: Instant) {
        let pending: Vec<(u64, ExchangeHandle)> = self
            .cases
            .iter()
            .filter(|(_, c)| matches!(c.role, CaseRole::Responder(_)))
            .map(|(e, c)| (c.seq, *e))
            .collect();
        if pending.len() >= self.max_pending_case
            && let Some((_, oldest)) = pending.iter().min()
        {
            // The displaced initiator is told, so it does not wait on.
            let r = Some(invalid_parameter());
            self.fail_case(*oldest, r, EstablishFailure::Displaced, now);
        }
        // CORE-4.14.2.3-040..042, CORE-4.14.2.3-098..100
        let local_session_id = self.allocate_session_id(now);
        let params = self.local_params;
        let store = &self.resumption;
        let result = CaseResponder::on_sigma1(
            &m.payload,
            local_session_id,
            &self.fabrics,
            |rid| {
                // A single session with that Resumption ID
                // (CORE-4.14.2.3-019).
                let mut found = store.iter().filter(|s| &s.resumption_id == rid);
                match (found.next(), found.next()) {
                    (Some(s), None) => Some(s.clone()),
                    _ => None,
                }
            },
            &params,
            self.layer.drbg(),
        );
        match result {
            Ok((res, reply)) => {
                if let Some(pp) = res.peer_params() {
                    self.layer.set_peer_mrp(m.session, pp.mrp);
                }
                self.case_seq += 1;
                self.cases.insert(
                    m.exchange,
                    CaseAttempt {
                        role: CaseRole::Responder(Some(res)),
                        unsecured: m.session,
                        peer: m.from,
                        local_session_id,
                        seq: self.case_seq,
                        target: None,
                    },
                );
                // CORE-4.14.2.3-045, CORE-4.14.2.3-104
                if self
                    .send_on(m.exchange, reply.opcode, &reply.payload, true, now)
                    .is_err()
                {
                    self.fail_case(m.exchange, None, EstablishFailure::Invalid, now);
                }
            }
            Err(r) => {
                let _ = self.send_on(m.exchange, opcode::STATUS_REPORT, &r.encode(), true, now);
                self.layer.close_exchange(m.exchange, now);
                self.events.push_back(SessionEvent::CaseFailed {
                    attempt: m.exchange,
                    target: None,
                    why: EstablishFailure::Invalid,
                });
            }
        }
    }

    /// Handles a message on the exchange of a CASE attempt.
    fn on_case_message(&mut self, m: Received, now: Instant) {
        let ex = m.exchange;
        let Some(mut c) = self.cases.remove(&ex) else {
            return;
        };
        let status = (m.opcode == opcode::STATUS_REPORT)
            .then(|| StatusReport::decode(&m.payload).ok())
            .flatten();
        let finished = status.as_ref() == Some(&sigma_finished());
        let time = self.chain_time;
        match (&mut c.role, m.opcode) {
            (CaseRole::Responder(slot), opcode::CASE_SIGMA3)
                if slot.as_ref().is_some_and(|r| !r.resuming()) =>
            {
                let res = slot.take().expect("checked");
                let peer = c.peer;
                let link = self.link_of(c.unsecured);
                self.cases.insert(ex, c);
                match res.on_sigma3(&m.payload, time) {
                    Ok(est) => {
                        self.cases.remove(&ex);
                        match self.install_case(link, est, Role::Responder, peer, now) {
                            Ok(_) => {
                                // SigmaFinished (CORE-4.14.2.3-092,
                                // CORE-4.14.2.3-117).
                                let fin = sigma_finished().encode();
                                let _ = self.send_on(ex, opcode::STATUS_REPORT, &fin, true, now);
                                self.layer.close_exchange(ex, now);
                            }
                            Err(_) => {
                                let r = invalid_parameter().encode();
                                let _ = self.send_on(ex, opcode::STATUS_REPORT, &r, true, now);
                                self.layer.close_exchange(ex, now);
                                self.events.push_back(SessionEvent::CaseFailed {
                                    attempt: ex,
                                    target: None,
                                    why: EstablishFailure::Invalid,
                                });
                            }
                        }
                    }
                    Err(r) => self.fail_case(ex, Some(r), EstablishFailure::Invalid, now),
                }
            }
            (CaseRole::Responder(slot), opcode::STATUS_REPORT)
                if finished && slot.as_ref().is_some_and(CaseResponder::resuming) =>
            {
                let res = slot.take().expect("checked");
                let peer = c.peer;
                match res.on_finished(&sigma_finished()) {
                    Ok(est) => {
                        self.layer.close_exchange(ex, now);
                        let link = self.link_of(c.unsecured);
                        if self
                            .install_case(link, est, Role::Responder, peer, now)
                            .is_err()
                        {
                            self.events.push_back(SessionEvent::CaseFailed {
                                attempt: ex,
                                target: None,
                                why: EstablishFailure::Invalid,
                            });
                        }
                    }
                    Err(r) => {
                        self.cases.insert(ex, c);
                        self.fail_case(ex, Some(r), EstablishFailure::Invalid, now);
                    }
                }
            }
            (CaseRole::Initiator(slot), opcode::CASE_SIGMA2)
                if slot.as_ref().is_some_and(|i| !i.awaiting_finished()) =>
            {
                let mut ini = slot.take().expect("checked");
                let r = ini.on_sigma2(&m.payload, time, self.layer.drbg());
                *slot = Some(ini);
                self.cases.insert(ex, c);
                match r {
                    Ok(msg3) => {
                        if let Some(pp) = Self::params_at(&m.payload, 5) {
                            self.layer.set_peer_mrp(m.session, pp.mrp);
                        }
                        // CORE-4.14.2.3-071
                        if self
                            .send_on(ex, opcode::CASE_SIGMA3, &msg3, true, now)
                            .is_err()
                        {
                            self.fail_case(ex, None, EstablishFailure::Invalid, now);
                        }
                    }
                    Err(r) => self.fail_case(ex, Some(r), EstablishFailure::Invalid, now),
                }
            }
            (CaseRole::Initiator(slot), opcode::CASE_SIGMA2_RESUME)
                if slot.as_ref().is_some_and(CaseInitiator::resuming) =>
            {
                let ini = slot.take().expect("checked");
                match ini.on_sigma2_resume(&m.payload) {
                    Ok(est) => {
                        let (peer, unsecured) = (c.peer, c.unsecured);
                        let link = self.link_of(unsecured);
                        match self.install_case(link, est, Role::Initiator, peer, now) {
                            Ok(_) => {
                                // CORE-4.14.2.3-116, CORE-4.14.2.3-117
                                let fin = sigma_finished().encode();
                                let _ = self.send_on(ex, opcode::STATUS_REPORT, &fin, true, now);
                                self.layer.close_exchange(ex, now);
                                self.linger(unsecured, ex);
                            }
                            Err(_) => {
                                self.cases.insert(ex, c);
                                self.fail_case(
                                    ex,
                                    Some(invalid_parameter()),
                                    EstablishFailure::Invalid,
                                    now,
                                );
                            }
                        }
                    }
                    Err(r) => {
                        self.cases.insert(ex, c);
                        self.fail_case(ex, Some(r), EstablishFailure::Invalid, now);
                    }
                }
            }
            (CaseRole::Initiator(slot), opcode::STATUS_REPORT)
                if finished && slot.as_ref().is_some_and(CaseInitiator::awaiting_finished) =>
            {
                let ini = slot.take().expect("checked");
                match ini.on_finished(&sigma_finished()) {
                    Ok(est) => {
                        let link = self.link_of(c.unsecured);
                        self.layer.close_exchange(ex, now);
                        self.layer.remove_session(c.unsecured);
                        if self
                            .install_case(link, est, Role::Initiator, c.peer, now)
                            .is_err()
                        {
                            self.events.push_back(SessionEvent::CaseFailed {
                                attempt: ex,
                                target: c.target,
                                why: EstablishFailure::Invalid,
                            });
                        }
                    }
                    Err(r) => {
                        self.cases.insert(ex, c);
                        self.fail_case(ex, Some(r), EstablishFailure::Invalid, now);
                    }
                }
            }
            // SigmaFinished out of order: ignored (CORE-4.14.2.3-120).
            (_, opcode::STATUS_REPORT) if finished => {
                self.cases.insert(ex, c);
            }
            (_, opcode::STATUS_REPORT) => {
                let target = c.target;
                self.cases.insert(ex, c);
                match status {
                    Some(r) => {
                        if let (Some(t), true) = (
                            target,
                            r.general == GeneralCode::BUSY && r.code == secure_channel_code::BUSY,
                        ) {
                            let ms = match r.data[..] {
                                [a, b, ..] => u16::from_le_bytes([a, b]),
                                _ => 0,
                            };
                            self.events.push_back(SessionEvent::CaseBusy {
                                attempt: ex,
                                target: t,
                                wait: Duration::from_millis(ms.into()),
                            });
                        }
                        self.fail_case(ex, None, EstablishFailure::Peer(r), now);
                    }
                    None => self.fail_case(
                        ex,
                        Some(invalid_parameter()),
                        EstablishFailure::Invalid,
                        now,
                    ),
                }
            }
            _ => {
                // A message out of order.
                self.cases.insert(ex, c);
                self.fail_case(
                    ex,
                    Some(invalid_parameter()),
                    EstablishFailure::Invalid,
                    now,
                );
            }
        }
    }

    fn params_at(payload: &[u8], tag: u8) -> Option<SessionParameters> {
        let el = crate::fields::decode(payload).ok()?;
        let f = crate::fields::Fields::top(&el).ok()?;
        let s = f.structure(tag, "session parameters").ok()??;
        SessionParameters::read(&s).ok()
    }

    /// Processes a received datagram.
    pub fn receive(&mut self, data: &[u8], from: SocketAddr, now: Instant) {
        self.receive_at(data, from, None, now);
    }

    /// Processes a received datagram sent to `to`, when the transport
    /// tells the destination address.
    pub fn receive_at(
        &mut self,
        data: &[u8],
        from: SocketAddr,
        to: Option<std::net::IpAddr>,
        now: Instant,
    ) {
        self.layer.receive_at(data, from, to, now);
        self.pump(now);
    }

    /// A TCP connection from `peer` was accepted. Each session and each
    /// handshake needs at most one, so beyond that many the quietest
    /// connection no session uses is closed to make room
    /// (CORE-4.15.2.2-006); `None` when there is none to close, and the
    /// new connection is to be refused.
    pub fn accept_connection(
        &mut self,
        peer: SocketAddr,
        now: Instant,
    ) -> Option<ConnectionHandle> {
        let cap = self.max_secure_sessions + self.max_pending_case + 1;
        if self.layer.connections().count() >= cap {
            if !self.layer.reap_unused_connection(now) {
                return None;
            }
            self.pump(now);
        }
        Some(self.layer.add_connection(peer, now))
    }

    /// A TCP connection this side made to `peer` is up, for
    /// [`SessionManager::start_case_over`] and
    /// [`SessionManager::start_pase_over`].
    pub fn connected(&mut self, peer: SocketAddr, now: Instant) -> ConnectionHandle {
        self.layer.add_connection(peer, now)
    }

    /// Processes bytes that arrived on a TCP connection (4.5).
    pub fn receive_stream(&mut self, connection: ConnectionHandle, data: &[u8], now: Instant) {
        self.layer.receive_stream(connection, data, now);
        self.pump(now);
    }

    /// A TCP connection ended (CORE-4.15.2.2-001).
    pub fn connection_closed(&mut self, connection: ConnectionHandle, now: Instant) {
        self.layer.connection_closed(connection, now);
        self.pump(now);
    }

    /// The next thing for the TCP driver to do.
    pub fn poll_stream(&mut self) -> Option<StreamOutput> {
        self.layer.poll_stream()
    }

    /// A commissioning channel (BTP over BLE or Wi-Fi PAF, say) to a peer
    /// is up, either way: CASE or PASE can run over it with
    /// [`SessionManager::start_case_over`] or
    /// [`SessionManager::start_pase_over`], or be answered on it. It is
    /// closed with [`SessionManager::connection_closed`].
    pub fn channel_opened(&mut self, now: Instant) -> ConnectionHandle {
        self.layer.add_channel(now)
    }

    /// Processes one whole message that arrived on a commissioning
    /// channel.
    pub fn receive_channel(&mut self, channel: ConnectionHandle, message: &[u8], now: Instant) {
        self.layer.receive_channel(channel, message, now);
        self.pump(now);
    }

    /// The next thing for the commissioning channel driver to do: send a
    /// whole message, or close the channel.
    pub fn poll_channel(&mut self) -> Option<StreamOutput> {
        self.layer.poll_channel()
    }

    /// When [`SessionManager::handle_timeout`] next has work.
    pub fn poll_timeout(&self) -> Option<Instant> {
        let pase = self.pase.as_ref().and_then(|p| p.deadline);
        match (self.layer.poll_timeout(), pase) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Runs the timers due at `now`.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.layer.handle_timeout(now);
        self.pump(now);
        if self
            .pase
            .as_ref()
            .and_then(|p| p.deadline)
            .is_some_and(|d| d <= now)
        {
            // CORE-5.5-010: INVALID_PARAMETER ends the attempt.
            self.fail_pase(Some(invalid_parameter()), EstablishFailure::Timeout, now);
        }
    }

    /// The next datagram to send.
    pub fn poll_transmit(&mut self) -> Option<Transmit> {
        self.layer.poll_transmit()
    }

    /// The next event.
    pub fn poll_event(&mut self) -> Option<SessionEvent> {
        self.events.pop_front()
    }

    /// The DRBG.
    pub fn drbg(&mut self) -> &mut Drbg {
        self.layer.drbg()
    }
}

#[cfg(test)]
#[path = "manager_tests.rs"]
mod tests;
