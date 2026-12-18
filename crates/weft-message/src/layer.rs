//! The message layer state machine: session contexts as far as messaging
//! needs them, message transmission and reception (4.7), exchanges (4.10)
//! and the Message Reliability Protocol (4.12).
//!
//! [`MessageLayer`] does no I/O. Feed it datagrams with
//! [`MessageLayer::receive`] and the passing of time with
//! [`MessageLayer::handle_timeout`]; take datagrams to send from
//! [`MessageLayer::poll_transmit`] and events for the upper layer from
//! [`MessageLayer::poll_event`]. Every timer it keeps is one the spec sets:
//! the MRP retransmission timer and MRP_STANDALONE_ACK_TIMEOUT.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use weft_crypto::{Drbg, SymmetricKey};

use crate::counter::{CounterRule, OutgoingCounter, ReceptionState};
use crate::group::{GroupKey, PeerCounter, PeerLimits, PeerTable};
use crate::header::{
    Destination, FixedHeader, FrameError, MessageHeader, PayloadHeader, SessionType,
};
use crate::ids::{
    MAX_OPERATIONAL_NODE_ID, MIN_OPERATIONAL_NODE_ID, ProtocolId, UNSPECIFIED_NODE_ID,
};
use crate::mrp::{MRP_MAX_TRANSMISSIONS, MRP_STANDALONE_ACK_TIMEOUT, MrpParameters, backoff};
use crate::security::{NonceSource, encode_unsecured, open, seal};
use crate::status::opcode;

/// The largest message sent over UDP: the 1280-octet minimum IPv6 MTU less
/// the IPv6 and UDP headers (4.4.4, CORE-4.4.4-001, CORE-4.4.4-002).
pub const MAX_UDP_MESSAGE_SIZE: usize = 1280 - 40 - 8;

/// The largest message accepted from `from` over UDP: 1280 octets less
/// the IP and UDP headers of the datagram's address family
/// (CORE-4.4.4-003). See the development notes.
pub fn max_received_size(from: &SocketAddr) -> usize {
    match from {
        SocketAddr::V4(_) => 1280 - 20 - 8,
        SocketAddr::V6(_) => MAX_UDP_MESSAGE_SIZE,
    }
}

/// The most concurrent Initiator exchanges Weft opens on one secure
/// unicast session (CORE-4.10.2-004).
pub const MAX_INITIATOR_EXCHANGES_PER_SESSION: usize = 5;

/// How many unsecured responder contexts are kept at once. Each holds
/// little, but they are created by unauthenticated messages, so the oldest
/// without an open exchange is evicted beyond this.
pub const MAX_UNSECURED_RESPONDER_SESSIONS: usize = 32;

/// A session in the message layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionHandle(u64);

impl SessionHandle {
    /// The handle a group message is delivered under: it arrived on no
    /// unicast session, and nothing can be sent on it.
    pub const GROUP: Self = Self(u64::MAX);

    /// A number that names the session for as long as the layer lives;
    /// never reused.
    pub fn id(self) -> u64 {
        self.0
    }
}

/// An exchange in the message layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ExchangeHandle(u64);

impl ExchangeHandle {
    /// The handle a group message is delivered under: it opened no
    /// exchange, and nothing can be sent on it (4.10.4: no exchange
    /// state is kept for group messages that need no response).
    pub const GROUP: Self = Self(u64::MAX);
}

/// Initiator or responder, of a session (4.13.2.1, 4.13.3.1) or of an
/// exchange (4.10.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// Sent the first message.
    Initiator,
    /// Received the first message.
    Responder,
}

/// How a secure unicast session was established (4.13.3.1, Session Type).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Establishment {
    /// PASE (4.14.1).
    Pase,
    /// CASE (4.14.2).
    Case,
}

/// What the session layer hands over when a PASE or CASE session is
/// established: the parts of the Secure Session Context (4.13.3.1) that
/// message processing uses.
#[derive(Clone, Debug)]
pub struct SecureSessionConfig {
    /// CASE or PASE.
    pub establishment: Establishment,
    /// Session Role.
    pub role: Role,
    /// Local Session Identifier: the Session ID of incoming messages.
    pub local_session_id: u16,
    /// Peer Session Identifier: the Session ID of outgoing messages.
    pub peer_session_id: u16,
    /// I2RKey.
    pub i2r_key: SymmetricKey,
    /// R2IKey.
    pub r2i_key: SymmetricKey,
    /// This node's Operational Node ID on the session's fabric; the nonce
    /// of outgoing CASE messages uses it. Ignored for PASE.
    pub local_node_id: u64,
    /// Peer Node ID; the Unspecified Node ID for PASE.
    pub peer_node_id: u64,
    /// Local Fabric Index; 0 is "no fabric".
    pub fabric_index: u8,
    /// Where the peer is.
    pub peer_address: SocketAddr,
    /// The peer's session parameters.
    pub peer_mrp: MrpParameters,
}

struct Secure {
    cfg: SecureSessionConfig,
    counter: OutgoingCounter,
    reception: ReceptionState,
    expired: bool,
}

struct Unsecured {
    role: Role,
    ephemeral_initiator_node_id: u64,
    reception: Option<ReceptionState>,
}

enum SessionKind {
    Unsecured(Unsecured),
    Secure(Box<Secure>),
}

struct Session {
    kind: SessionKind,
    peer_address: SocketAddr,
    peer_mrp: MrpParameters,
    session_timestamp: Instant,
    active_timestamp: Instant,
}

impl Session {
    /// PeerActiveMode (4.13.3.1): `now - ActiveTimestamp <
    /// SESSION_ACTIVE_THRESHOLD`.
    fn peer_active(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.active_timestamp) < self.peer_mrp.active_threshold
    }

    fn fabric_index(&self) -> u8 {
        match &self.kind {
            SessionKind::Secure(s) => s.cfg.fabric_index,
            SessionKind::Unsecured(_) => 0,
        }
    }

    fn peer_node_id(&self) -> u64 {
        match &self.kind {
            SessionKind::Secure(s) => s.cfg.peer_node_id,
            SessionKind::Unsecured(_) => UNSPECIFIED_NODE_ID,
        }
    }
}

struct PendingAck {
    counter: u32,
    standalone_sent: bool,
    deadline: Instant,
}

struct Retransmission {
    counter: u32,
    datagram: Vec<u8>,
    to: SocketAddr,
    send_count: u32,
    deadline: Instant,
    first_sent: Instant,
}

struct Exchange {
    session: SessionHandle,
    id: u16,
    role: Role,
    closing: bool,
    pending_ack: Option<PendingAck>,
    retransmission: Option<Retransmission>,
}

/// A message for the upper layer to send on an exchange.
#[derive(Clone, Copy, Debug)]
pub struct Outgoing<'a> {
    /// Protocol ID and Protocol Vendor ID.
    pub protocol: ProtocolId,
    /// Protocol Opcode.
    pub opcode: u8,
    /// Application payload.
    pub payload: &'a [u8],
    /// Ask for reliable delivery. Over UDP this sets the R flag and uses
    /// MRP (CORE-4.12.4-001).
    pub reliable: bool,
}

/// A datagram to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transmit {
    /// Destination.
    pub to: SocketAddr,
    /// The encoded message.
    pub data: Vec<u8>,
}

/// A message delivered to the upper layer (4.10.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Received {
    /// The exchange it belongs to.
    pub exchange: ExchangeHandle,
    /// Whether the message created the exchange (an unsolicited message).
    pub new_exchange: bool,
    /// The session it arrived on.
    pub session: SessionHandle,
    /// The Local Fabric Index of the session; 0 means no fabric
    /// (CORE-2.5.1-002).
    pub fabric_index: u8,
    /// The authenticated peer, or the Unspecified Node ID (PASE and the
    /// unsecured session).
    pub peer_node_id: u64,
    /// Protocol.
    pub protocol: ProtocolId,
    /// Protocol Opcode.
    pub opcode: u8,
    /// Application payload.
    pub payload: Vec<u8>,
    /// Where it came from.
    pub from: SocketAddr,
}

/// Why a received message went no further.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    /// Larger than the UDP message size limit (CORE-4.4.4-003).
    TooLarge,
    /// 'message invalid' (CORE-4.7.2-002).
    Invalid(FrameError),
    /// 'message security failed': no keys for the Session ID, or the MIC
    /// did not verify (CORE-4.7.2-007, CORE-4.8.3-003, CORE-4.8.3-009).
    SecurityFailed,
    /// An unencrypted message that matches no unsecured session and has no
    /// Source Node ID (4.13.2.1).
    NoUnsecuredSession,
    /// A group message from a peer the Group Peer State table has no room
    /// for (CORE-4.16.1-003).
    UntrackedPeer,
    /// R or A set on a group data message (4.12.5.2 step 1).
    IllegalReliabilityFlags,
    /// A duplicate (CORE-4.6.5-001, CORE-4.12.2.2-006).
    Duplicate,
    /// An unsolicited message the exchange layer does not take
    /// (4.10.5.2), including unregistered protocols (CORE-4.10.3.1-001).
    Unsolicited,
}

/// A group message delivered to the upper layer, with its Groupcast
/// Session Context (4.16.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupReceived {
    /// The Fabric Index of the fabric the group is scoped to.
    pub fabric_index: u8,
    /// The Group ID it was sent to.
    pub group_id: u16,
    /// The sender's Source Node ID.
    pub source_node_id: u64,
    /// The Group Key Set ID of the operational group key that opened it.
    pub key_set_id: u16,
    /// The Group Session ID.
    pub group_session_id: u16,
    /// Where it came from: the sender's unicast address and port.
    pub from: SocketAddr,
    /// The address it was sent to, when the transport tells it.
    pub to: Option<IpAddr>,
    /// Whether the C flag was set.
    pub control: bool,
    /// Exchange ID of the payload header.
    pub exchange_id: u16,
    /// Protocol.
    pub protocol: ProtocolId,
    /// Protocol Opcode.
    pub opcode: u8,
    /// Application payload.
    pub payload: Vec<u8>,
}

/// Why a group message was not delivered, as Groupcast testing reports
/// it (11.27.5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupDropReason {
    /// No operational group key has the message's Group Session ID.
    NoAvailableKey,
    /// Keys with its Group Session ID were tried and none authenticated
    /// it for its group.
    FailedAuth,
    /// A duplicate by the Global Group Encrypted Message Counters.
    MessageReplay,
    /// Any other failure.
    GeneralError,
}

/// A group message that was not delivered (see [`GroupDropReason`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupDropped {
    /// Why.
    pub reason: GroupDropReason,
    /// The fabric and group, when a key authenticated it.
    pub group: Option<(u8, u16)>,
    /// Where it came from.
    pub from: SocketAddr,
    /// The address it was sent to, when the transport tells it.
    pub to: Option<IpAddr>,
}

/// Something the upper layer should know.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A message arrived.
    Message(Received),
    /// A group message arrived.
    GroupMessage(GroupReceived),
    /// A group message was dropped.
    GroupDropped(GroupDropped),
    /// The reliable message pending on the exchange was acknowledged.
    Acknowledged {
        /// The exchange.
        exchange: ExchangeHandle,
        /// The exchange's session.
        session: SessionHandle,
        /// How many times the message went out, the first included.
        transmissions: u32,
        /// From the first transmission to the acknowledgement.
        elapsed: Duration,
    },
    /// MRP gave up on the reliable message pending on the exchange after
    /// MRP_MAX_TRANSMISSIONS (CORE-4.12.2.1-002).
    DeliveryFailed {
        /// The exchange.
        exchange: ExchangeHandle,
        /// The exchange's session.
        session: SessionHandle,
    },
    /// The first retransmission to the peer went out: a cue to re-resolve
    /// its address and MRP parameters by operational discovery (4.12.2.1).
    PeerUnresponsive {
        /// The session.
        session: SessionHandle,
    },
    /// The session's outgoing counter wrapped, so its key has expired and
    /// the session has to be established again (CORE-4.6.6-005,
    /// CORE-4.6.2-005).
    SessionKeyExpired {
        /// The session.
        session: SessionHandle,
    },
    /// A received message was dropped.
    Dropped {
        /// Why.
        reason: DropReason,
        /// From where.
        from: SocketAddr,
    },
}

/// Why a send did not happen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    /// No such exchange.
    NoExchange,
    /// No such session.
    NoSession,
    /// A reliable message is still pending on the exchange
    /// (CORE-4.10-003).
    ReliablePending,
    /// The exchange is closing.
    Closing,
    /// The session key has expired (CORE-4.6.6-005).
    KeyExpired,
    /// The message would exceed the UDP size limit (CORE-4.4.4-001).
    TooLarge,
    /// Already MAX_INITIATOR_EXCHANGES_PER_SESSION exchanges are open
    /// (CORE-4.10.2-004).
    TooManyExchanges,
    /// The Local Session Identifier is 0 or already in use.
    SessionIdInUse,
    /// No operational group key for the group (CORE-4.16.2-002).
    NoGroupKey,
}

impl core::fmt::Display for SendError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for SendError {}

/// The message layer of one node.
pub struct MessageLayer {
    drbg: Drbg,
    unencrypted_counter: OutgoingCounter,
    next_exchange_id: u16,
    protocols: HashSet<ProtocolId>,
    sessions: HashMap<SessionHandle, Session>,
    secure_by_local_id: HashMap<u16, SessionHandle>,
    exchanges: HashMap<ExchangeHandle, Exchange>,
    exchange_index: HashMap<(SessionHandle, u16, Role), ExchangeHandle>,
    next_handle: u64,
    transmits: VecDeque<Transmit>,
    events: VecDeque<Event>,
    group_keys: Vec<GroupKey>,
    group_peers: PeerTable,
}

impl MessageLayer {
    /// A message layer drawing its randomness from `drbg`.
    ///
    /// The Global Unencrypted Message Counter starts at a random value
    /// (CORE-4.6.1.2-001, CORE-4.6.1.2-002), and so does the Exchange ID
    /// (CORE-4.10.2-002).
    pub fn new(mut drbg: Drbg) -> Self {
        let unencrypted_counter = OutgoingCounter::new(&mut drbg);
        let mut b = [0u8; 2];
        drbg.generate(&mut b, &[]);
        Self {
            drbg,
            unencrypted_counter,
            next_exchange_id: u16::from_le_bytes(b),
            protocols: HashSet::new(),
            sessions: HashMap::new(),
            secure_by_local_id: HashMap::new(),
            exchanges: HashMap::new(),
            exchange_index: HashMap::new(),
            next_handle: 1,
            transmits: VecDeque::new(),
            events: VecDeque::new(),
            group_keys: Vec::new(),
            group_peers: PeerTable::new(PeerLimits::default()),
        }
    }

    /// Sets the size of the Group Peer State table. Records already made
    /// are kept (CORE-4.16.1-002).
    pub fn set_group_peer_limits(&mut self, limits: PeerLimits) {
        let old = std::mem::take(&mut self.group_peers);
        self.group_peers = old.with_limits(limits);
    }

    /// The operational group keys incoming group messages are tried with,
    /// every key derived from an installed epoch key (CORE-4.17.3.1-002).
    pub fn set_group_keys(&mut self, keys: Vec<GroupKey>) {
        self.group_keys = keys;
    }

    /// Forgets the group peers of a fabric that has gone.
    pub fn remove_group_fabric(&mut self, fabric_index: u8) {
        self.group_peers.remove_fabric(fabric_index);
    }

    /// Sends a group message (4.16.2) to `group_id` under `key`, from
    /// `source_node_id`, with the Global Group Encrypted Data Message
    /// Counter value `counter`, which the caller keeps and persists
    /// (4.6.1.3). Group messages are not reliable and open no exchange
    /// state (4.12.5.2).
    pub fn send_group(
        &mut self,
        key: &GroupKey,
        source_node_id: u64,
        group_id: u16,
        counter: u32,
        msg: Outgoing<'_>,
        to: SocketAddr,
    ) -> Result<(), SendError> {
        if !key.groups.contains(&group_id) {
            return Err(SendError::NoGroupKey);
        }
        let exchange_id = self.next_exchange_id;
        self.next_exchange_id = self.next_exchange_id.wrapping_add(1);
        let ph = PayloadHeader {
            initiator: true,
            reliable: false,
            ack: None,
            opcode: msg.opcode,
            exchange_id,
            protocol: msg.protocol,
        };
        let mut plain = Vec::with_capacity(16 + msg.payload.len());
        ph.encode(&mut plain);
        plain.extend_from_slice(msg.payload);
        // 8 fixed octets, the source and the group, then the MIC.
        if 8 + 8 + 2 + plain.len() + 16 > MAX_UDP_MESSAGE_SIZE {
            return Err(SendError::TooLarge);
        }
        let h = MessageHeader {
            session_id: key.session_id,
            session_type: SessionType::Group,
            privacy: true,
            control: false,
            counter,
            source: Some(source_node_id),
            destination: Destination::Group(group_id),
        };
        let data = seal(&h, &plain, &key.key, source_node_id);
        self.transmits.push_back(Transmit { to, data });
        Ok(())
    }

    /// The DRBG, for layers above that need randomness.
    pub fn drbg(&mut self) -> &mut Drbg {
        &mut self.drbg
    }

    /// Accepts unsolicited messages of `protocol` (4.10.3.1).
    pub fn register_protocol(&mut self, protocol: ProtocolId) {
        self.protocols.insert(protocol);
    }

    fn handle(&mut self) -> u64 {
        let h = self.next_handle;
        self.next_handle += 1;
        h
    }

    /// Opens an unsecured session as its initiator, for the first message
    /// of PASE or CASE (4.13.2.1). The Ephemeral Initiator Node ID is a
    /// random Operational Node ID not used by another of this node's
    /// unsecured sessions.
    pub fn open_unsecured_session(
        &mut self,
        peer_address: SocketAddr,
        peer_mrp: MrpParameters,
        now: Instant,
    ) -> SessionHandle {
        let eph = loop {
            let mut b = [0u8; 8];
            self.drbg.generate(&mut b, &[]);
            let id = u64::from_le_bytes(b);
            let in_range = (MIN_OPERATIONAL_NODE_ID..=MAX_OPERATIONAL_NODE_ID).contains(&id);
            let taken = self.sessions.values().any(|s| {
                matches!(&s.kind, SessionKind::Unsecured(u) if u.role == Role::Initiator && u.ephemeral_initiator_node_id == id)
            });
            if in_range && !taken {
                break id;
            }
        };
        let h = SessionHandle(self.handle());
        let kind = SessionKind::Unsecured(Unsecured {
            role: Role::Initiator,
            ephemeral_initiator_node_id: eph,
            reception: None,
        });
        self.sessions.insert(
            h,
            Session {
                kind,
                peer_address,
                peer_mrp,
                session_timestamp: now,
                active_timestamp: now,
            },
        );
        h
    }

    /// Installs an established secure unicast session. Its message counter
    /// starts at a random value (CORE-4.6.2-003) and its message reception
    /// state at max 0 with a full bitmap (4.14, 4.6.5.4).
    pub fn add_secure_session(
        &mut self,
        cfg: SecureSessionConfig,
        now: Instant,
    ) -> Result<SessionHandle, SendError> {
        if cfg.local_session_id == 0 || self.secure_by_local_id.contains_key(&cfg.local_session_id)
        {
            return Err(SendError::SessionIdInUse);
        }
        let h = SessionHandle(self.handle());
        let counter = OutgoingCounter::new(&mut self.drbg);
        let peer_address = cfg.peer_address;
        let peer_mrp = cfg.peer_mrp;
        self.secure_by_local_id.insert(cfg.local_session_id, h);
        let secure = Secure {
            cfg,
            counter,
            reception: ReceptionState::new(CounterRule::SecureUnicast, 0),
            expired: false,
        };
        self.sessions.insert(
            h,
            Session {
                kind: SessionKind::Secure(Box::new(secure)),
                peer_address,
                peer_mrp,
                session_timestamp: now,
                active_timestamp: now,
            },
        );
        Ok(h)
    }

    /// Sets the Local Fabric Index of a secure session: a PASE session
    /// gains the fabric its AddNOC created (CORE-11.18.6.8-030). Returns
    /// whether the session exists and is secure.
    pub fn set_fabric_index(&mut self, session: SessionHandle, fabric_index: u8) -> bool {
        match self.sessions.get_mut(&session).map(|s| &mut s.kind) {
            Some(SessionKind::Secure(sec)) => {
                sec.cfg.fabric_index = fabric_index;
                true
            }
            _ => false,
        }
    }

    /// Removes a session with its counters, reception state and keys
    /// (CORE-4.6.2-002, CORE-4.6.2-004), and every exchange bound to it.
    pub fn remove_session(&mut self, session: SessionHandle) {
        if let Some(Session {
            kind: SessionKind::Secure(sec),
            ..
        }) = self.sessions.remove(&session)
        {
            self.secure_by_local_id.remove(&sec.cfg.local_session_id);
        }
        let gone: Vec<_> = self
            .exchanges
            .iter()
            .filter(|(_, e)| e.session == session)
            .map(|(h, _)| *h)
            .collect();
        for h in gone {
            self.drop_exchange(h);
        }
    }

    /// Updates the peer's MRP parameters, for example from operational
    /// discovery (CORE-4.12.2.1-003, CORE-4.12.2.1-010, CORE-4.12.2.1-012).
    pub fn set_peer_mrp(&mut self, session: SessionHandle, params: MrpParameters) {
        if let Some(s) = self.sessions.get_mut(&session) {
            s.peer_mrp = params;
        }
    }

    /// Updates where the peer is.
    pub fn set_peer_address(&mut self, session: SessionHandle, address: SocketAddr) {
        if let Some(s) = self.sessions.get_mut(&session) {
            s.peer_address = address;
        }
    }

    /// The SessionTimestamp of a session (4.13.3.1), for picking the least
    /// recently used one (4.11.1.1).
    pub fn session_timestamp(&self, session: SessionHandle) -> Option<Instant> {
        self.sessions.get(&session).map(|s| s.session_timestamp)
    }

    /// The secure session with this Local Session Identifier.
    pub fn secure_session(&self, local_session_id: u16) -> Option<SessionHandle> {
        self.secure_by_local_id.get(&local_session_id).copied()
    }

    /// The session an exchange is bound to (CORE-4.10-001).
    pub fn exchange_session(&self, exchange: ExchangeHandle) -> Option<SessionHandle> {
        self.exchanges.get(&exchange).map(|e| e.session)
    }

    /// Whether an exchange is still open.
    pub fn exchange_exists(&self, exchange: ExchangeHandle) -> bool {
        self.exchanges.contains_key(&exchange)
    }

    /// Starts a new exchange on `session` as its Initiator, with the next
    /// Exchange ID (CORE-4.10.2-001, CORE-4.10.2-003, CORE-4.10.4-001).
    pub fn new_exchange(&mut self, session: SessionHandle) -> Result<ExchangeHandle, SendError> {
        let s = self.sessions.get(&session).ok_or(SendError::NoSession)?;
        if matches!(s.kind, SessionKind::Secure(_)) {
            let open = self
                .exchanges
                .values()
                .filter(|e| e.session == session && e.role == Role::Initiator && !e.closing)
                .count();
            if open >= MAX_INITIATOR_EXCHANGES_PER_SESSION {
                return Err(SendError::TooManyExchanges);
            }
        }
        let id = loop {
            let id = self.next_exchange_id;
            self.next_exchange_id = self.next_exchange_id.wrapping_add(1);
            if !self
                .exchange_index
                .contains_key(&(session, id, Role::Initiator))
            {
                break id;
            }
        };
        Ok(self.create_exchange(session, id, Role::Initiator))
    }

    fn create_exchange(&mut self, session: SessionHandle, id: u16, role: Role) -> ExchangeHandle {
        let h = ExchangeHandle(self.handle());
        self.exchanges.insert(
            h,
            Exchange {
                session,
                id,
                role,
                closing: false,
                pending_ack: None,
                retransmission: None,
            },
        );
        self.exchange_index.insert((session, id, role), h);
        h
    }

    fn drop_exchange(&mut self, h: ExchangeHandle) {
        if let Some(e) = self.exchanges.remove(&h) {
            self.exchange_index.remove(&(e.session, e.id, e.role));
        }
    }

    fn random_unit(&mut self) -> f64 {
        let mut b = [0u8; 4];
        self.drbg.generate(&mut b, &[]);
        f64::from(u32::from_le_bytes(b)) / 4_294_967_296.0
    }

    /// Encodes a message on a session: counter processing (4.6.6), then
    /// security and privacy for secure sessions (4.7.1). Returns the
    /// datagram, its destination and its Message Counter.
    fn encode(
        &mut self,
        session: SessionHandle,
        ph: &PayloadHeader,
        app: &[u8],
        now: Instant,
    ) -> Result<(Vec<u8>, SocketAddr, u32), SendError> {
        let mut plain = Vec::with_capacity(16 + app.len());
        ph.encode(&mut plain);
        plain.extend_from_slice(app);
        let s = self
            .sessions
            .get_mut(&session)
            .ok_or(SendError::NoSession)?;
        let (data, counter) = match &mut s.kind {
            SessionKind::Unsecured(u) => {
                if 16 + plain.len() > MAX_UDP_MESSAGE_SIZE {
                    return Err(SendError::TooLarge);
                }
                // CORE-4.6.6-001
                let counter = self.unencrypted_counter.advance().value;
                let (source, destination) = match u.role {
                    Role::Initiator => (Some(u.ephemeral_initiator_node_id), Destination::None),
                    Role::Responder => (None, Destination::Node(u.ephemeral_initiator_node_id)),
                };
                let h = MessageHeader {
                    session_id: 0,
                    session_type: SessionType::Unicast,
                    privacy: false,
                    control: false,
                    counter,
                    source,
                    destination,
                };
                (encode_unsecured(&h, &plain), counter)
            }
            SessionKind::Secure(sec) => {
                if sec.expired {
                    return Err(SendError::KeyExpired);
                }
                if 8 + plain.len() + 16 > MAX_UDP_MESSAGE_SIZE {
                    return Err(SendError::TooLarge);
                }
                // CORE-4.6.6-002
                let next = sec.counter.advance();
                let h = MessageHeader {
                    session_id: sec.cfg.peer_session_id,
                    session_type: SessionType::Unicast,
                    privacy: false,
                    control: false,
                    counter: next.value,
                    source: None,
                    destination: Destination::None,
                };
                let key = match sec.cfg.role {
                    Role::Initiator => &sec.cfg.i2r_key,
                    Role::Responder => &sec.cfg.r2i_key,
                };
                let nonce_source = match sec.cfg.establishment {
                    Establishment::Case => sec.cfg.local_node_id,
                    Establishment::Pase => UNSPECIFIED_NODE_ID,
                };
                let data = seal(&h, &plain, key, nonce_source);
                if next.wrapped {
                    sec.expired = true;
                    self.events.push_back(Event::SessionKeyExpired { session });
                }
                (data, next.value)
            }
        };
        s.session_timestamp = now;
        Ok((data, s.peer_address, counter))
    }

    /// Sends a message on an exchange (4.10.4, 4.12.5.1). A pending
    /// acknowledgement on the exchange rides along (piggybacked); a
    /// reliable message is kept for retransmission until acknowledged.
    pub fn send(
        &mut self,
        exchange: ExchangeHandle,
        msg: Outgoing<'_>,
        now: Instant,
    ) -> Result<(), SendError> {
        let e = self.exchanges.get(&exchange).ok_or(SendError::NoExchange)?;
        if e.closing {
            return Err(SendError::Closing);
        }
        if e.retransmission.is_some() {
            return Err(SendError::ReliablePending);
        }
        let ph = PayloadHeader {
            initiator: e.role == Role::Initiator,
            reliable: msg.reliable,
            ack: e.pending_ack.as_ref().map(|a| a.counter),
            opcode: msg.opcode,
            exchange_id: e.id,
            protocol: msg.protocol,
        };
        let session = e.session;
        let (data, to, counter) = self.encode(session, &ph, msg.payload, now)?;
        if msg.reliable {
            let interval = self.interval(session, now);
            let deadline = now + backoff(interval, 0, self.random_unit());
            let e = self.exchanges.get_mut(&exchange).expect("checked above");
            e.retransmission = Some(Retransmission {
                counter,
                datagram: data.clone(),
                to,
                send_count: 1,
                deadline,
                first_sent: now,
            });
        }
        // A message that is not a standalone acknowledgement removes the
        // matching acknowledgement table entry (4.12.5.1.1 step 2b).
        self.exchanges
            .get_mut(&exchange)
            .expect("checked above")
            .pending_ack = None;
        self.transmits.push_back(Transmit { to, data });
        Ok(())
    }

    /// The base interval of the retransmission timer: the peer's active
    /// or idle interval as PeerActiveMode says (CORE-4.12.2.1-006,
    /// CORE-4.12.2.1-007).
    fn interval(&self, session: SessionHandle, now: Instant) -> Duration {
        let s = &self.sessions[&session];
        if s.peer_active(now) {
            s.peer_mrp.active_interval
        } else {
            s.peer_mrp.idle_interval
        }
    }

    /// Sends an MRP Standalone Acknowledgement of `counter` on the
    /// exchange (4.12.7.1).
    fn send_standalone_ack(&mut self, exchange: ExchangeHandle, counter: u32, now: Instant) {
        let Some(e) = self.exchanges.get(&exchange) else {
            return;
        };
        let ph = PayloadHeader {
            initiator: e.role == Role::Initiator,
            reliable: false,
            ack: Some(counter),
            opcode: opcode::MRP_STANDALONE_ACK,
            exchange_id: e.id,
            protocol: ProtocolId::SECURE_CHANNEL,
        };
        let session = e.session;
        if let Ok((data, to, _)) = self.encode(session, &ph, &[], now) {
            self.transmits.push_back(Transmit { to, data });
        }
    }

    /// Closes an exchange (4.10.5.3): a pending acknowledgement not yet
    /// sent standalone is sent now and its entry removed; the exchange goes
    /// once no retransmission is pending.
    pub fn close_exchange(&mut self, exchange: ExchangeHandle, now: Instant) {
        let Some(e) = self.exchanges.get_mut(&exchange) else {
            return;
        };
        e.closing = true;
        if let Some(ack) = e.pending_ack.take().filter(|a| !a.standalone_sent) {
            self.send_standalone_ack(exchange, ack.counter, now);
        }
        if self.exchanges[&exchange].retransmission.is_none() {
            self.drop_exchange(exchange);
        }
    }

    /// The next datagram to send.
    pub fn poll_transmit(&mut self) -> Option<Transmit> {
        self.transmits.pop_front()
    }

    /// The next event for the upper layer.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// When [`MessageLayer::handle_timeout`] next has work: the earliest
    /// retransmission or standalone acknowledgement timer.
    pub fn poll_timeout(&self) -> Option<Instant> {
        self.exchanges
            .values()
            .flat_map(|e| {
                let ack = e
                    .pending_ack
                    .as_ref()
                    .filter(|a| !a.standalone_sent)
                    .map(|a| a.deadline);
                let rt = e.retransmission.as_ref().map(|r| r.deadline);
                ack.into_iter().chain(rt)
            })
            .min()
    }

    /// Runs the timers that are due at `now`.
    pub fn handle_timeout(&mut self, now: Instant) {
        let mut handles: Vec<_> = self.exchanges.keys().copied().collect();
        handles.sort();
        for h in handles {
            // Acknowledgement timer (4.12.5.2.2 step 1b ii): send a
            // standalone ack, keep the entry, mark it sent
            // (CORE-4.12.5.2-005, CORE-4.12.5.2-006).
            let due_ack = self.exchanges.get(&h).and_then(|e| {
                e.pending_ack
                    .as_ref()
                    .filter(|a| !a.standalone_sent && a.deadline <= now)
                    .map(|a| a.counter)
            });
            if let Some(counter) = due_ack {
                self.send_standalone_ack(h, counter, now);
                if let Some(a) = self
                    .exchanges
                    .get_mut(&h)
                    .and_then(|e| e.pending_ack.as_mut())
                {
                    a.standalone_sent = true;
                }
            }
            // Retransmission timer (4.12.2.1).
            let due = self
                .exchanges
                .get(&h)
                .and_then(|e| e.retransmission.as_ref())
                .is_some_and(|r| r.deadline <= now);
            if !due {
                continue;
            }
            let session = self.exchanges[&h].session;
            let send_count = self.exchanges[&h]
                .retransmission
                .as_ref()
                .expect("due")
                .send_count;
            if send_count >= MRP_MAX_TRANSMISSIONS {
                // CORE-4.12.2.1-002
                let e = self.exchanges.get_mut(&h).expect("present");
                e.retransmission = None;
                let closing = e.closing;
                self.events.push_back(Event::DeliveryFailed {
                    exchange: h,
                    session,
                });
                if closing {
                    self.drop_exchange(h);
                }
                continue;
            }
            let interval = self.interval(session, now);
            let deadline = now + backoff(interval, send_count, self.random_unit());
            let r = self
                .exchanges
                .get_mut(&h)
                .and_then(|e| e.retransmission.as_mut())
                .expect("due");
            r.send_count += 1;
            r.deadline = deadline;
            // The same encoded message: same counter, session, flags and
            // destination (CORE-4.12.5.1-006).
            self.transmits.push_back(Transmit {
                to: r.to,
                data: r.datagram.clone(),
            });
            if send_count == 1 {
                self.events.push_back(Event::PeerUnresponsive { session });
            }
        }
    }

    fn dropped(&mut self, reason: DropReason, from: SocketAddr) {
        self.events.push_back(Event::Dropped { reason, from });
    }

    /// Processes a received UDP datagram (4.7.2).
    pub fn receive(&mut self, data: &[u8], from: SocketAddr, now: Instant) {
        self.receive_at(data, from, None, now);
    }

    /// Processes a received UDP datagram sent to `to`, when the transport
    /// tells the destination address (4.7.2).
    pub fn receive_at(&mut self, data: &[u8], from: SocketAddr, to: Option<IpAddr>, now: Instant) {
        if data.len() > max_received_size(&from) {
            return self.dropped(DropReason::TooLarge, from);
        }
        // Step 1: validity checks.
        let fixed = match FixedHeader::parse(data).and_then(|f| f.check_addressing().map(|()| f)) {
            Ok(f) => f,
            Err(e) => return self.dropped(DropReason::Invalid(e), from),
        };
        // Steps 2 and 3: security, then counter processing.
        let (session, header, payload, duplicate) = if fixed.is_unsecured() {
            match self.receive_unsecured(data, fixed, from, now) {
                Ok(v) => v,
                Err(r) => return self.dropped(r, from),
            }
        } else if fixed.session_type() == SessionType::Group {
            return self.receive_group(data, fixed, from, to);
        } else {
            match self.receive_secure(data, fixed) {
                Ok(v) => v,
                Err(r) => return self.dropped(r, from),
            }
        };
        let (ph, at) = match PayloadHeader::decode(&payload) {
            Ok(v) => v,
            Err(e) => return self.dropped(DropReason::Invalid(e), from),
        };
        let app = payload[at..].to_vec();
        // Step 4: reliability (4.12.5.2); group messages take
        // `receive_group`.
        // Exchange matching (4.10.5.1).
        let our_role = if ph.initiator {
            Role::Responder
        } else {
            Role::Initiator
        };
        let matched = self
            .exchange_index
            .get(&(session, ph.exchange_id, our_role))
            .copied();
        // Received acknowledgement processing (4.12.5.2.1).
        if let Some(acked) = ph.ack {
            self.process_ack(session, matched, acked, now);
        }
        let standalone_ack =
            ph.protocol == ProtocolId::SECURE_CHANNEL && ph.opcode == opcode::MRP_STANDALONE_ACK;
        // The exchange the message belongs to: matched, created for an
        // unsolicited message (4.10.5.2 step 1), or ephemeral for an
        // acknowledgement only (4.10.5.2 step 2).
        let (exchange, new_exchange, ephemeral) = match matched {
            Some(h) => (Some(h), false, false),
            None if !duplicate
                && !standalone_ack
                && ph.initiator
                && self.protocols.contains(&ph.protocol) =>
            {
                (
                    Some(self.create_exchange(session, ph.exchange_id, our_role)),
                    true,
                    false,
                )
            }
            None if ph.reliable => (
                Some(self.create_exchange(session, ph.exchange_id, our_role)),
                false,
                true,
            ),
            None => (None, false, false),
        };
        // Standalone acknowledgement processing (4.12.5.2.2).
        if ph.reliable {
            let ex = exchange.expect("an exchange exists for every reliable message");
            if duplicate || ephemeral {
                // An immediate standalone ack, for duplicates too
                // (CORE-4.12.2.2-004).
                self.send_standalone_ack(ex, header.counter, now);
                if ephemeral {
                    self.drop_exchange(ex); // CORE-4.12.5.2-002
                }
            } else {
                // One pending acknowledgement per exchange
                // (CORE-4.12.3-001): an earlier one not yet sent goes
                // now (CORE-4.12.5.2-004).
                let earlier = self
                    .exchanges
                    .get_mut(&ex)
                    .and_then(|e| e.pending_ack.take());
                if let Some(a) = earlier.filter(|a| !a.standalone_sent) {
                    self.send_standalone_ack(ex, a.counter, now);
                }
                if let Some(e) = self.exchanges.get_mut(&ex) {
                    e.pending_ack = Some(PendingAck {
                        counter: header.counter,
                        standalone_sent: false,
                        deadline: now + MRP_STANDALONE_ACK_TIMEOUT,
                    });
                }
            }
        }
        if duplicate {
            return self.dropped(DropReason::Duplicate, from);
        }
        // Step 5: timestamps of a unicast session.
        if let Some(s) = self.sessions.get_mut(&session) {
            s.session_timestamp = now;
            s.active_timestamp = now;
        }
        if standalone_ack {
            return;
        }
        let Some(exchange) = exchange.filter(|_| !ephemeral) else {
            return self.dropped(DropReason::Unsolicited, from);
        };
        // Step 6: exchange message processing (4.10.5).
        let s = &self.sessions[&session];
        let received = Received {
            exchange,
            new_exchange,
            session,
            fabric_index: s.fabric_index(),
            peer_node_id: s.peer_node_id(),
            protocol: ph.protocol,
            opcode: ph.opcode,
            payload: app,
            from,
        };
        self.events.push_back(Event::Message(received));
    }

    /// 4.12.5.2.1: a matching entry in the retransmission table is removed
    /// and its timer stopped.
    fn process_ack(
        &mut self,
        session: SessionHandle,
        matched: Option<ExchangeHandle>,
        acked: u32,
        now: Instant,
    ) {
        let hit = |e: &Exchange| {
            e.retransmission
                .as_ref()
                .is_some_and(|r| r.counter == acked)
        };
        let target = matched
            .filter(|h| self.exchanges.get(h).is_some_and(hit))
            .or_else(|| {
                self.exchanges
                    .iter()
                    .find(|(_, e)| e.session == session && hit(e))
                    .map(|(h, _)| *h)
            });
        let Some(h) = target else { return };
        let e = self.exchanges.get_mut(&h).expect("found");
        let r = e.retransmission.take().expect("matched");
        let closing = e.closing;
        self.events.push_back(Event::Acknowledged {
            exchange: h,
            session: e.session,
            transmissions: r.send_count,
            elapsed: now.saturating_duration_since(r.first_sent),
        });
        if closing {
            self.drop_exchange(h);
        }
    }

    /// Security and counter processing for the unsecured session, with the
    /// matching and creation rules of 4.13.2.1.
    fn receive_unsecured(
        &mut self,
        data: &[u8],
        fixed: FixedHeader,
        from: SocketAddr,
        now: Instant,
    ) -> Result<(SessionHandle, MessageHeader, Vec<u8>, bool), DropReason> {
        if fixed.privacy() {
            // The unsecured session has no privacy (CORE-4.4.1.3-008).
            return Err(DropReason::Invalid(FrameError::InvalidAddressing));
        }
        let (header, at) = MessageHeader::decode(data).map_err(DropReason::Invalid)?;
        let found = self.sessions.iter().find_map(|(h, s)| match &s.kind {
            SessionKind::Unsecured(u) => {
                let hit = match (u.role, header.source, header.destination) {
                    (Role::Responder, Some(src), _) => src == u.ephemeral_initiator_node_id,
                    (Role::Initiator, _, Destination::Node(dst)) => {
                        dst == u.ephemeral_initiator_node_id
                    }
                    _ => false,
                };
                hit.then_some(*h)
            }
            SessionKind::Secure(_) => None,
        });
        let session = match (found, header.source) {
            (Some(h), _) => h,
            (None, Some(src)) => self.new_unsecured_responder(src, from, now),
            (None, None) => return Err(DropReason::NoUnsecuredSession),
        };
        let s = self.sessions.get_mut(&session).expect("present");
        let SessionKind::Unsecured(u) = &mut s.kind else {
            unreachable!("unsecured")
        };
        let duplicate = match &mut u.reception {
            Some(r) => r.check_and_record(header.counter),
            None => {
                u.reception = Some(ReceptionState::first_unencrypted(header.counter));
                false
            }
        };
        Ok((session, header, data[at..].to_vec(), duplicate))
    }

    fn new_unsecured_responder(
        &mut self,
        eph: u64,
        from: SocketAddr,
        now: Instant,
    ) -> SessionHandle {
        let responders: Vec<(SessionHandle, Instant)> = self
            .sessions
            .iter()
            .filter(
                |(_, s)| matches!(&s.kind, SessionKind::Unsecured(u) if u.role == Role::Responder),
            )
            .map(|(h, s)| (*h, s.session_timestamp))
            .collect();
        if responders.len() >= MAX_UNSECURED_RESPONDER_SESSIONS {
            let idle = responders
                .iter()
                .filter(|(h, _)| !self.exchanges.values().any(|e| e.session == *h))
                .min_by_key(|(_, t)| *t)
                .or_else(|| responders.iter().min_by_key(|(_, t)| *t))
                .map(|(h, _)| *h);
            if let Some(h) = idle {
                self.remove_session(h);
            }
        }
        let h = SessionHandle(self.handle());
        let kind = SessionKind::Unsecured(Unsecured {
            role: Role::Responder,
            ephemeral_initiator_node_id: eph,
            reception: None,
        });
        self.sessions.insert(
            h,
            Session {
                kind,
                peer_address: from,
                peer_mrp: MrpParameters::default(),
                session_timestamp: now,
                active_timestamp: now,
            },
        );
        h
    }

    /// Reception of a group message (4.16.3, 4.7.2): every operational
    /// group key with the message's Group Session ID is tried, and the
    /// first that authenticates it and maps its Destination Group ID wins
    /// (CORE-4.17.3.6-003 to -005, CORE-4.9.4-006). Counters follow the
    /// trust-first policy (4.18.1.1).
    fn receive_group(
        &mut self,
        data: &[u8],
        fixed: FixedHeader,
        from: SocketAddr,
        to: Option<IpAddr>,
    ) {
        let drop = |l: &mut Self, r: DropReason, g: GroupDropReason, group: Option<(u8, u16)>| {
            l.dropped(r, from);
            l.events.push_back(Event::GroupDropped(GroupDropped {
                reason: g,
                group,
                from,
                to,
            }));
        };
        let mut candidates = self
            .group_keys
            .iter()
            .filter(|k| k.session_id == fixed.session_id)
            .peekable();
        if candidates.peek().is_none() {
            return drop(
                self,
                DropReason::SecurityFailed,
                GroupDropReason::NoAvailableKey,
                None,
            );
        }
        let opened = candidates
            .find_map(|k| {
                let o = open(data, &k.key, NonceSource::Header).ok()?;
                match o.header.destination {
                    Destination::Group(g) if k.groups.contains(&g) => Some((k, g, o)),
                    _ => None,
                }
            })
            .map(|(k, g, o)| (k.fabric_index, k.key_set_id, g, o));
        let Some((fabric_index, key_set_id, group_id, opened)) = opened else {
            return drop(
                self,
                DropReason::SecurityFailed,
                GroupDropReason::FailedAuth,
                None,
            );
        };
        let group = Some((fabric_index, group_id));
        let header = opened.header;
        let source = header
            .source
            .expect("open checks the source of a group message");
        match self
            .group_peers
            .check(fabric_index, source, header.control, header.counter)
        {
            PeerCounter::New => {}
            PeerCounter::Duplicate => {
                return drop(
                    self,
                    DropReason::Duplicate,
                    GroupDropReason::MessageReplay,
                    group,
                );
            }
            PeerCounter::Untracked => {
                return drop(
                    self,
                    DropReason::UntrackedPeer,
                    GroupDropReason::GeneralError,
                    group,
                );
            }
        }
        let (ph, at) = match PayloadHeader::decode(&opened.payload) {
            Ok(v) => v,
            Err(e) => {
                return drop(
                    self,
                    DropReason::Invalid(e),
                    GroupDropReason::GeneralError,
                    group,
                );
            }
        };
        // 4.12.5.2 step 1: no R or A on a group data message.
        if !header.control && (ph.reliable || ph.ack.is_some()) {
            return drop(
                self,
                DropReason::IllegalReliabilityFlags,
                GroupDropReason::GeneralError,
                group,
            );
        }
        self.events.push_back(Event::GroupMessage(GroupReceived {
            fabric_index,
            group_id,
            source_node_id: source,
            key_set_id,
            group_session_id: header.session_id,
            from,
            to,
            control: header.control,
            exchange_id: ph.exchange_id,
            protocol: ph.protocol,
            opcode: ph.opcode,
            payload: opened.payload[at..].to_vec(),
        }));
    }

    /// Security (4.8.3, 4.9.4) and counter processing for a secure unicast
    /// session.
    fn receive_secure(
        &mut self,
        data: &[u8],
        fixed: FixedHeader,
    ) -> Result<(SessionHandle, MessageHeader, Vec<u8>, bool), DropReason> {
        let session = *self
            .secure_by_local_id
            .get(&fixed.session_id)
            .ok_or(DropReason::SecurityFailed)?;
        let s = self.sessions.get_mut(&session).expect("indexed");
        let SessionKind::Secure(sec) = &mut s.kind else {
            unreachable!("indexed as secure")
        };
        let key = match sec.cfg.role {
            Role::Initiator => &sec.cfg.r2i_key,
            Role::Responder => &sec.cfg.i2r_key,
        };
        let nonce_source = match sec.cfg.establishment {
            Establishment::Case => sec.cfg.peer_node_id,
            Establishment::Pase => UNSPECIFIED_NODE_ID,
        };
        let opened = open(data, key, NonceSource::Node(nonce_source)).map_err(|e| match e {
            crate::security::OpenError::Frame(f) => DropReason::Invalid(f),
            _ => DropReason::SecurityFailed,
        })?;
        let duplicate = sec.reception.check_and_record(opened.header.counter);
        Ok((session, opened.header, opened.payload, duplicate))
    }
}

#[cfg(test)]
#[path = "layer_tests.rs"]
mod tests;
