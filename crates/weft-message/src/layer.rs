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
//!
//! TCP (4.5, 4.15) goes through the same layer: the driver announces each
//! connection with [`MessageLayer::add_connection`], feeds its bytes to
//! [`MessageLayer::receive_stream`], reports its end with
//! [`MessageLayer::connection_closed`], and carries out what
//! [`MessageLayer::poll_stream`] asks: framed messages to write and
//! connections to close. A session is bound to the transport it was
//! established on (4.13.2.2), and a session over TCP never uses MRP.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use weft_crypto::{Drbg, SymmetricKey};

use crate::counter::{CounterRule, OutgoingCounter, ReceptionState};
use crate::group::{
    GroupKey, MAX_MESSAGES_AWAITING_SYNC, MSG_COUNTER_SYNC_REQ_JITTER, MSG_COUNTER_SYNC_TIMEOUT,
    PeerCounter, PeerLimits, PeerTable,
};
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

/// A TCP connection in the message layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConnectionHandle(u64);

impl ConnectionHandle {
    /// A number that names the connection for as long as the layer lives;
    /// never reused.
    pub fn id(self) -> u64 {
        self.0
    }
}

/// The size of the Message Length field that precedes each message on a
/// TCP stream (4.5.1).
pub const TCP_LENGTH_FIELD_SIZE: usize = 4;

/// The default MAX_TCP_MESSAGE_SIZE of the session parameters (4.13.1):
/// the largest message, framing excluded, a node takes over TCP unless it
/// says otherwise.
pub const DEFAULT_MAX_TCP_MESSAGE_SIZE: usize = 64000;

/// Prefixes a message with its Message Length for a stream (4.5.1): four
/// octets, little-endian, not counting themselves.
pub fn frame_for_stream(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(TCP_LENGTH_FIELD_SIZE + message.len());
    out.extend_from_slice(&(message.len() as u32).to_le_bytes());
    out.extend_from_slice(message);
    out
}

/// How a session's messages travel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    /// UDP datagrams, with MRP for reliability.
    Udp,
    /// A TCP connection, which is reliable by itself.
    Tcp(ConnectionHandle),
    /// A commissioning channel other than IP (a BTP link over BLE or
    /// Wi-Fi PAF, say) that carries whole messages reliably; the driver
    /// of the channel does the framing. Made with
    /// [`MessageLayer::add_channel`]. No MRP, no Large Messages.
    Channel(ConnectionHandle),
    /// The TCP connection the session ran on has gone. The session is
    /// kept but carries nothing until the peer reaches it again over a
    /// new connection (CORE-4.15.1-002).
    Lost,
}

/// What the layer asks of the TCP driver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamOutput {
    /// Write these bytes, already framed, to the connection.
    Send {
        /// The connection.
        connection: ConnectionHandle,
        /// The framed message.
        data: Vec<u8>,
    },
    /// Close the connection.
    Close {
        /// The connection.
        connection: ConnectionHandle,
    },
}

struct Connection {
    peer: SocketAddr,
    inbound: Vec<u8>,
    /// When a message last went either way.
    active: Instant,
    /// A commissioning channel rather than a TCP connection.
    channel: bool,
}

/// The address a commissioning channel's sessions are given: they have
/// no IP peer.
pub const CHANNEL_PEER: SocketAddr = SocketAddr::V6(std::net::SocketAddrV6::new(
    std::net::Ipv6Addr::UNSPECIFIED,
    0,
    0,
    0,
));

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
    link: Link,
    /// The largest message the peer takes over TCP.
    peer_max_tcp: usize,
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
    /// A group data message under a cache-and-sync key from a peer whose
    /// counter is unknown, discarded because its synchronization (4.18.5)
    /// timed out or because too many already wait on it.
    Unsynchronized,
    /// An unsolicited message the exchange layer does not take
    /// (4.10.5.2), including unregistered protocols (CORE-4.10.3.1-001).
    Unsolicited,
    /// A message for a session that runs on another transport: a session
    /// stays on the transport it was established on (4.13.2.2).
    WrongTransport,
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
    /// A TCP connection ended (CORE-4.15.2.2-001). The exchanges listed
    /// are gone (CORE-4.15.2.2-002); of the sessions listed, the
    /// unsecured ones are gone and the secure ones are [`Link::Lost`].
    ConnectionClosed {
        /// The connection.
        connection: ConnectionHandle,
        /// The sessions that ran on it.
        sessions: Vec<SessionHandle>,
        /// The exchanges that were open on it.
        exchanges: Vec<ExchangeHandle>,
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
    /// The session's TCP connection is gone; the peer has to reach the
    /// session again first (CORE-4.15.1-002).
    NotConnected,
}

impl core::fmt::Display for SendError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for SendError {}

/// The context of a message counter synchronization this node started
/// (4.18.6): fabric, peer, role (always initiator here), the key and its
/// Group Session ID, the peer's address, and the messages waiting on it.
#[derive(Debug)]
struct CounterSync {
    fabric: u8,
    peer: u64,
    /// This node's Node ID on the fabric.
    local: u64,
    key: GroupKey,
    to: SocketAddr,
    exchange_id: u16,
    challenge: [u8; 8],
    /// When the request goes out, until it has.
    send_at: Option<Instant>,
    /// When the synchronization gives up, once the request is out.
    expires: Option<Instant>,
    /// The messages waiting, with their counters, in arrival order.
    waiting: Vec<(u32, GroupReceived)>,
}

impl CounterSync {
    fn deadline(&self) -> Instant {
        self.send_at
            .or(self.expires)
            .expect("a synchronization is waiting to send or for its answer")
    }
}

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
    /// The node's Node ID on each fabric, for the group control messages
    /// it sends to one peer (MCSP).
    group_node_ids: HashMap<u8, u64>,
    /// The Global Group Encrypted Control Message Counter (4.6.1.3).
    group_control: OutgoingCounter,
    /// The Global Group Encrypted Data Message Counter of a node that
    /// sends group messages: with it, MsgCounterSyncReqs are answered.
    group_data_counter: Option<u32>,
    /// Message counter synchronizations in progress (4.18.5, 4.18.6).
    counter_syncs: Vec<CounterSync>,
    /// Added to every retransmission timeout: an intermittently connected
    /// sender's fast polling interval (CORE-4.12.2.1-005).
    ack_wait_extra: Duration,
    connections: HashMap<ConnectionHandle, Connection>,
    stream: VecDeque<StreamOutput>,
    channel_out: VecDeque<StreamOutput>,
    max_tcp_message: usize,
}

impl MessageLayer {
    /// A message layer drawing its randomness from `drbg`.
    ///
    /// The Global Unencrypted Message Counter starts at a random value
    /// (CORE-4.6.1.2-001, CORE-4.6.1.2-002), and so does the Exchange ID
    /// (CORE-4.10.2-002).
    pub fn new(mut drbg: Drbg) -> Self {
        let unencrypted_counter = OutgoingCounter::new(&mut drbg);
        let group_control = OutgoingCounter::new(&mut drbg);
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
            group_node_ids: HashMap::new(),
            group_control,
            group_data_counter: None,
            counter_syncs: Vec::new(),
            connections: HashMap::new(),
            stream: VecDeque::new(),
            channel_out: VecDeque::new(),
            max_tcp_message: DEFAULT_MAX_TCP_MESSAGE_SIZE,
            ack_wait_extra: Duration::ZERO,
        }
    }

    /// Sets what every retransmission timeout is lengthened by: an
    /// intermittently connected node gives its fast polling interval, as
    /// an acknowledgement may wait that long to reach it in Active Mode
    /// (CORE-4.12.2.1-005). Zero for a node that is always listening.
    pub fn set_ack_wait_extra(&mut self, extra: Duration) {
        self.ack_wait_extra = extra;
    }

    /// Datagrams waiting for [`MessageLayer::poll_transmit`].
    pub fn pending_transmits(&self) -> usize {
        self.transmits.len()
    }

    /// The peer address a session sends to.
    pub fn peer_address(&self, session: SessionHandle) -> Option<SocketAddr> {
        self.sessions.get(&session).map(|s| s.peer_address)
    }

    /// Sends one message outside any session and exchange: unsecured, with
    /// Session ID 0, no Source or Destination Node ID, the next value of
    /// the Global Unencrypted Message Counter, a fresh Exchange ID with
    /// the I flag set, and no acknowledgement asked for. A sessionless
    /// notification such as the ICD Check-In message (Core 9.15.1.3) goes
    /// this way.
    pub fn send_sessionless(
        &mut self,
        to: SocketAddr,
        protocol: ProtocolId,
        opcode: u8,
        payload: &[u8],
    ) -> Result<u32, SendError> {
        let ph = PayloadHeader {
            initiator: true,
            reliable: false,
            ack: None,
            opcode,
            exchange_id: self.next_exchange_id,
            protocol,
        };
        let mut plain = Vec::with_capacity(8 + payload.len());
        ph.encode(&mut plain);
        plain.extend_from_slice(payload);
        if 8 + plain.len() > MAX_UDP_MESSAGE_SIZE {
            return Err(SendError::TooLarge);
        }
        self.next_exchange_id = self.next_exchange_id.wrapping_add(1);
        let counter = self.unencrypted_counter.advance().value;
        let h = MessageHeader {
            session_id: 0,
            session_type: SessionType::Unicast,
            privacy: false,
            control: false,
            counter,
            source: None,
            destination: Destination::None,
        };
        self.transmits.push_back(Transmit {
            to,
            data: encode_unsecured(&h, &plain),
        });
        Ok(counter)
    }

    // ----- TCP connections (4.5, 4.15) ---------------------------------------

    /// Sets the largest message, framing excluded, this node takes over
    /// TCP (4.15.2.3). It applies to TCP only: UDP keeps its own limit
    /// (CORE-4.15.2.3-002).
    pub fn set_max_tcp_message_size(&mut self, size: usize) {
        self.max_tcp_message = size;
    }

    /// The largest message this node takes over TCP.
    pub fn max_tcp_message_size(&self) -> usize {
        self.max_tcp_message
    }

    /// Records the largest message the peer of `session` takes over TCP,
    /// from its MAX_TCP_MESSAGE_SIZE session parameter.
    pub fn set_peer_max_tcp_message_size(&mut self, session: SessionHandle, size: usize) {
        if let Some(s) = self.sessions.get_mut(&session) {
            s.peer_max_tcp = size;
        }
    }

    /// A TCP connection to or from `peer` is up: one the driver accepted
    /// or one it made.
    pub fn add_connection(&mut self, peer: SocketAddr, now: Instant) -> ConnectionHandle {
        let c = ConnectionHandle(self.handle());
        self.connections.insert(
            c,
            Connection {
                peer,
                inbound: Vec::new(),
                active: now,
                channel: false,
            },
        );
        c
    }

    /// A commissioning channel to a peer is up ([`Link::Channel`]): its
    /// messages come whole through [`MessageLayer::receive_channel`] and
    /// go out whole through [`MessageLayer::poll_channel`]. It is closed
    /// with [`MessageLayer::close_connection`] or
    /// [`MessageLayer::connection_closed`], as a TCP connection is.
    pub fn add_channel(&mut self, now: Instant) -> ConnectionHandle {
        let c = ConnectionHandle(self.handle());
        self.connections.insert(
            c,
            Connection {
                peer: CHANNEL_PEER,
                inbound: Vec::new(),
                active: now,
                channel: true,
            },
        );
        c
    }

    /// Whether a connection is a commissioning channel.
    pub fn is_channel(&self, connection: ConnectionHandle) -> bool {
        self.connections.get(&connection).is_some_and(|c| c.channel)
    }

    /// One whole message arrived on a commissioning channel.
    pub fn receive_channel(&mut self, connection: ConnectionHandle, message: &[u8], now: Instant) {
        let Some(c) = self.connections.get_mut(&connection).filter(|c| c.channel) else {
            return;
        };
        c.active = now;
        let peer = c.peer;
        if message.len() > MAX_UDP_MESSAGE_SIZE {
            return self.dropped(DropReason::TooLarge, peer);
        }
        self.process(message, peer, None, Some(connection), now);
    }

    /// The next thing for the commissioning channel driver to do: send
    /// one whole message ([`StreamOutput::Send`], not framed), or close
    /// the channel.
    pub fn poll_channel(&mut self) -> Option<StreamOutput> {
        self.channel_out.pop_front()
    }

    /// The link a message arriving over `via` belongs to.
    fn link_via(&self, via: Option<ConnectionHandle>) -> Link {
        match via {
            None => Link::Udp,
            Some(c) if self.is_channel(c) => Link::Channel(c),
            Some(c) => Link::Tcp(c),
        }
    }

    /// Closes the connection no session uses that has been quiet longest,
    /// to make room (CORE-4.15.2.2-006). Whether there was one.
    pub fn reap_unused_connection(&mut self, now: Instant) -> bool {
        let victim = self
            .connections
            .iter()
            .filter(|(h, _)| !self.connection_in_use(**h))
            .min_by_key(|(h, c)| (c.active, **h))
            .map(|(h, _)| *h);
        match victim {
            Some(h) => {
                self.close_connection(h, now);
                true
            }
            None => false,
        }
    }

    /// The peer at the other end of a connection.
    pub fn connection_peer(&self, connection: ConnectionHandle) -> Option<SocketAddr> {
        self.connections.get(&connection).map(|c| c.peer)
    }

    /// The connections that are up.
    pub fn connections(&self) -> impl Iterator<Item = ConnectionHandle> + '_ {
        self.connections.keys().copied()
    }

    /// Whether any session or exchange still uses the connection: one
    /// that does not can be reaped (CORE-4.15.2.2-006).
    pub fn connection_in_use(&self, connection: ConnectionHandle) -> bool {
        self.sessions
            .values()
            .any(|s| s.link == Link::Tcp(connection) || s.link == Link::Channel(connection))
    }

    /// How a session's messages travel.
    pub fn session_link(&self, session: SessionHandle) -> Option<Link> {
        self.sessions.get(&session).map(|s| s.link)
    }

    /// Puts a session on a transport: a session established over an
    /// unsecured session stays on that session's transport (4.13.2.2).
    pub fn set_session_link(&mut self, session: SessionHandle, link: Link) {
        if let Some(s) = self.sessions.get_mut(&session) {
            s.link = link;
        }
    }

    /// The largest message, its header and MIC included, a session can
    /// carry: the UDP limit, or what the peer takes over TCP.
    pub fn max_message_size(&self, session: SessionHandle) -> Option<usize> {
        let s = self.sessions.get(&session)?;
        Some(match s.link {
            Link::Udp | Link::Channel(_) => MAX_UDP_MESSAGE_SIZE,
            Link::Tcp(_) | Link::Lost => s.peer_max_tcp,
        })
    }

    /// Bytes arrived on a connection. Each whole message is processed as
    /// it completes (4.7.2). A Message Length beyond what this node takes
    /// closes the connection (CORE-4.15.2.3-001).
    pub fn receive_stream(&mut self, connection: ConnectionHandle, data: &[u8], now: Instant) {
        let Some(c) = self.connections.get_mut(&connection) else {
            return;
        };
        c.inbound.extend_from_slice(data);
        c.active = now;
        loop {
            let Some(c) = self.connections.get_mut(&connection) else {
                return;
            };
            let peer = c.peer;
            if c.inbound.len() < TCP_LENGTH_FIELD_SIZE {
                return;
            }
            let mut len = [0u8; TCP_LENGTH_FIELD_SIZE];
            len.copy_from_slice(&c.inbound[..TCP_LENGTH_FIELD_SIZE]);
            let len = u32::from_le_bytes(len) as usize;
            if len > self.max_tcp_message {
                // The message is never read, so its exchange is unknown
                // and no Status Report can be addressed to it.
                self.dropped(DropReason::TooLarge, peer);
                self.close_connection(connection, now);
                return;
            }
            if c.inbound.len() < TCP_LENGTH_FIELD_SIZE + len {
                return;
            }
            let message: Vec<u8> = c
                .inbound
                .drain(..TCP_LENGTH_FIELD_SIZE + len)
                .skip(TCP_LENGTH_FIELD_SIZE)
                .collect();
            self.process(&message, peer, None, Some(connection), now);
        }
    }

    /// Closes a connection from this side, for example one no session
    /// uses any more (CORE-4.15.2.2-006): the driver is asked to close it,
    /// and the upper layer hears of it as of a connection the peer closed.
    pub fn close_connection(&mut self, connection: ConnectionHandle, now: Instant) {
        self.connection_closed(connection, now);
    }

    /// The connection has ended: the peer closed it, or it broke. This
    /// side's end is closed too (CORE-4.15.2.2-001), the exchanges on it
    /// end (CORE-4.15.2.2-002), unsecured sessions on it go, and secure
    /// sessions on it are kept as [`Link::Lost`] (CORE-4.15.1-002). The
    /// upper layer hears of it in [`Event::ConnectionClosed`].
    pub fn connection_closed(&mut self, connection: ConnectionHandle, _now: Instant) {
        let Some(c) = self.connections.remove(&connection) else {
            return;
        };
        if c.channel {
            self.channel_out
                .push_back(StreamOutput::Close { connection });
        } else {
            self.stream.push_back(StreamOutput::Close { connection });
        }
        let mut sessions: Vec<SessionHandle> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.link == Link::Tcp(connection) || s.link == Link::Channel(connection))
            .map(|(h, _)| *h)
            .collect();
        sessions.sort();
        let mut exchanges: Vec<ExchangeHandle> = self
            .exchanges
            .iter()
            .filter(|(_, e)| sessions.contains(&e.session))
            .map(|(h, _)| *h)
            .collect();
        exchanges.sort();
        for x in &exchanges {
            self.drop_exchange(*x);
        }
        for h in &sessions {
            let unsecured = matches!(
                self.sessions.get(h).map(|s| &s.kind),
                Some(SessionKind::Unsecured(_))
            );
            if unsecured {
                self.remove_session(*h);
            } else if let Some(s) = self.sessions.get_mut(h) {
                s.link = Link::Lost;
            }
        }
        self.events.push_back(Event::ConnectionClosed {
            connection,
            sessions,
            exchanges,
        });
    }

    /// The next thing for the TCP driver to do.
    pub fn poll_stream(&mut self) -> Option<StreamOutput> {
        self.stream.pop_front()
    }

    /// Whether [`MessageLayer::poll_stream`] has something.
    pub fn has_stream_output(&self) -> bool {
        !self.stream.is_empty()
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

    /// Forgets the group peers of a fabric that has gone, and its
    /// synchronizations.
    pub fn remove_group_fabric(&mut self, fabric_index: u8) {
        self.group_peers.remove_fabric(fabric_index);
        self.counter_syncs.retain(|s| s.fabric != fabric_index);
        self.group_node_ids.remove(&fabric_index);
    }

    /// The node's Node ID on each fabric: the source of the group control
    /// messages it sends to a single peer (MCSP, 4.18.5).
    pub fn set_group_node_ids(&mut self, ids: impl IntoIterator<Item = (u8, u64)>) {
        self.group_node_ids = ids.into_iter().collect();
    }

    /// The Global Group Encrypted Control Message Counter: the last value
    /// used. The owner persists it so that it never goes back (4.6.1.3).
    pub fn group_control_counter(&self) -> u32 {
        self.group_control.current()
    }

    /// Continues the Global Group Encrypted Control Message Counter from a
    /// stored value.
    pub fn set_group_control_counter(&mut self, value: u32) {
        self.group_control = OutgoingCounter::starting_at(value);
    }

    /// The current Global Group Encrypted Data Message Counter of a node
    /// that sends group messages, or `None` for one that does not. With a
    /// value, MsgCounterSyncReqs addressed to the node are answered with
    /// it (4.18.5).
    pub fn set_group_data_counter(&mut self, value: Option<u32>) {
        self.group_data_counter = value;
    }

    /// Whether a counter synchronization with `peer` on `fabric` is in
    /// progress.
    pub fn counter_sync_pending(&self, fabric: u8, peer: u64) -> bool {
        self.counter_syncs
            .iter()
            .any(|s| s.fabric == fabric && s.peer == peer)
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
        // A responder answers MCSP with the counter last used.
        if self.group_data_counter.is_some() {
            self.group_data_counter = Some(counter);
        }
        Ok(())
    }

    /// The datagram queued last and not yet polled, if any: for the owner
    /// of a message it has just sent to follow that datagram.
    pub fn last_queued(&self) -> Option<&Transmit> {
        self.transmits.back()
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
        self.open_unsecured(peer_address, Link::Udp, peer_mrp, now)
    }

    /// Opens an unsecured session as its initiator over TCP connection
    /// `connection`: the session established on it stays on it
    /// (4.13.2.2). `None` if there is no such connection.
    pub fn open_unsecured_session_over(
        &mut self,
        connection: ConnectionHandle,
        now: Instant,
    ) -> Option<SessionHandle> {
        let peer = self.connections.get(&connection)?.peer;
        let link = self.link_via(Some(connection));
        Some(self.open_unsecured(peer, link, MrpParameters::default(), now))
    }

    fn open_unsecured(
        &mut self,
        peer_address: SocketAddr,
        link: Link,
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
                link,
                peer_max_tcp: DEFAULT_MAX_TCP_MESSAGE_SIZE,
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
                link: Link::Udp,
                peer_max_tcp: DEFAULT_MAX_TCP_MESSAGE_SIZE,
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

    /// The ActiveTimestamp of a session (4.13.3.1): when a message from
    /// the peer was last received and authenticated on it.
    pub fn active_timestamp(&self, session: SessionHandle) -> Option<Instant> {
        self.sessions.get(&session).map(|s| s.active_timestamp)
    }

    /// The Local Session Identifier of a secure session (4.13.2.4): the
    /// Session ID its incoming messages carry.
    pub fn local_session_id(&self, session: SessionHandle) -> Option<u16> {
        match &self.sessions.get(&session)?.kind {
            SessionKind::Secure(s) => Some(s.cfg.local_session_id),
            SessionKind::Unsecured(_) => None,
        }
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
        if s.link == Link::Lost {
            return Err(SendError::NotConnected);
        }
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
        // The UDP limit (CORE-4.4.4-001), or over TCP what the peer takes.
        let limit = match s.link {
            Link::Udp | Link::Channel(_) => MAX_UDP_MESSAGE_SIZE,
            Link::Tcp(_) | Link::Lost => s.peer_max_tcp,
        };
        let (data, counter) = match &mut s.kind {
            SessionKind::Unsecured(u) => {
                if 16 + plain.len() > limit {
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
                if 8 + plain.len() + 16 > limit {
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
        let session = e.session;
        let link = self
            .sessions
            .get(&session)
            .ok_or(SendError::NoSession)?
            .link;
        if let Link::Tcp(connection) | Link::Channel(connection) = link {
            // TCP is reliable by itself: no R flag, no acknowledgements,
            // no retransmission (CORE-4.12.4-002, CORE-4.15-001). So is a
            // commissioning channel (BTP).
            let ph = PayloadHeader {
                initiator: e.role == Role::Initiator,
                reliable: false,
                ack: None,
                opcode: msg.opcode,
                exchange_id: e.id,
                protocol: msg.protocol,
            };
            let (data, _, _) = self.encode(session, &ph, msg.payload, now)?;
            if let Some(c) = self.connections.get_mut(&connection) {
                c.active = now;
            }
            if matches!(link, Link::Channel(_)) {
                self.channel_out
                    .push_back(StreamOutput::Send { connection, data });
            } else {
                self.stream.push_back(StreamOutput::Send {
                    connection,
                    data: frame_for_stream(&data),
                });
            }
            return Ok(());
        }
        if link == Link::Lost {
            return Err(SendError::NotConnected);
        }
        let ph = PayloadHeader {
            initiator: e.role == Role::Initiator,
            reliable: msg.reliable,
            ack: e.pending_ack.as_ref().map(|a| a.counter),
            opcode: msg.opcode,
            exchange_id: e.id,
            protocol: msg.protocol,
        };
        let (data, to, counter) = self.encode(session, &ph, msg.payload, now)?;
        if msg.reliable {
            let interval = self.interval(session, now);
            let deadline = now + backoff(interval, 0, self.random_unit()) + self.ack_wait_extra;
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
            .chain(self.counter_syncs.iter().map(CounterSync::deadline))
            .min()
    }

    /// Runs the timers that are due at `now`.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.counter_sync_timers(now);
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
            let deadline =
                now + backoff(interval, send_count, self.random_unit()) + self.ack_wait_extra;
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
        self.process(data, from, to, None, now);
    }

    /// Message reception (4.7.2) of one message, from a datagram (`via`
    /// `None`) or from a TCP connection.
    fn process(
        &mut self,
        data: &[u8],
        from: SocketAddr,
        to: Option<IpAddr>,
        via: Option<ConnectionHandle>,
        now: Instant,
    ) {
        // Step 1: validity checks.
        let fixed = match FixedHeader::parse(data).and_then(|f| f.check_addressing().map(|()| f)) {
            Ok(f) => f,
            Err(e) => return self.dropped(DropReason::Invalid(e), from),
        };
        // Steps 2 and 3: security, then counter processing.
        let (session, header, payload, duplicate) = if fixed.is_unsecured() {
            match self.receive_unsecured(data, fixed, from, via, now) {
                Ok(v) => v,
                Err(r) => return self.dropped(r, from),
            }
        } else if fixed.session_type() == SessionType::Group {
            if via.is_some() {
                // Group messages are multicast datagrams only.
                return self.dropped(DropReason::WrongTransport, from);
            }
            return self.receive_group(data, fixed, from, to, now);
        } else {
            match self.receive_secure(data, fixed, via) {
                Ok(v) => v,
                Err(r) => return self.dropped(r, from),
            }
        };
        let stream = via.is_some();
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
        // Received acknowledgement processing (4.12.5.2.1); over TCP
        // there is no MRP to acknowledge (CORE-4.15-001).
        let reliable = ph.reliable && !stream;
        if let Some(acked) = ph.ack.filter(|_| !stream) {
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
            None if reliable => (
                Some(self.create_exchange(session, ph.exchange_id, our_role)),
                false,
                true,
            ),
            None => (None, false, false),
        };
        // Standalone acknowledgement processing (4.12.5.2.2).
        if reliable {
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
        via: Option<ConnectionHandle>,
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
            (None, Some(src)) => self.new_unsecured_responder(src, from, via, now),
            (None, None) => return Err(DropReason::NoUnsecuredSession),
        };
        let expected = self.link_via(via);
        if self.sessions[&session].link != expected {
            return Err(DropReason::WrongTransport);
        }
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
        via: Option<ConnectionHandle>,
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
                link: self.link_via(via),
                peer_max_tcp: DEFAULT_MAX_TCP_MESSAGE_SIZE,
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
    /// key's policy: trust-first (4.18.1.1), or cache-and-sync (4.18.1.2),
    /// which holds a data message from a peer whose counter is unknown
    /// until message counter synchronization gives it. A group control
    /// message addressed to this node is MCSP.
    fn receive_group(
        &mut self,
        data: &[u8],
        fixed: FixedHeader,
        from: SocketAddr,
        to: Option<IpAddr>,
        now: Instant,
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
        let node_ids = &self.group_node_ids;
        let opened = candidates.find_map(|k| {
            let o = open(data, &k.key, NonceSource::Header).ok()?;
            match o.header.destination {
                Destination::Group(g) if k.groups.contains(&g) => Some((k.clone(), Some(g), o)),
                // MCSP: a group control message to this node, under a key
                // of the fabric it has that Node ID on.
                Destination::Node(n)
                    if o.header.control && node_ids.get(&k.fabric_index) == Some(&n) =>
                {
                    Some((k.clone(), None, o))
                }
                _ => None,
            }
        });
        let Some((key, group_id, opened)) = opened else {
            return drop(
                self,
                DropReason::SecurityFailed,
                GroupDropReason::FailedAuth,
                None,
            );
        };
        let fabric_index = key.fabric_index;
        let header = opened.header;
        let source = header
            .source
            .expect("open checks the source of a group message");
        let Some(group_id) = group_id else {
            return self.receive_counter_sync(&key, source, header, &opened.payload, from);
        };
        let group = Some((fabric_index, group_id));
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
        let received = GroupReceived {
            fabric_index,
            group_id,
            source_node_id: source,
            key_set_id: key.key_set_id,
            group_session_id: header.session_id,
            from,
            to,
            control: header.control,
            exchange_id: ph.exchange_id,
            protocol: ph.protocol,
            opcode: ph.opcode,
            payload: opened.payload[at..].to_vec(),
        };
        // 4.18.4 step 3c: a data message under a cache-and-sync key from a
        // peer whose data counter is not known waits for MCSP.
        if !header.control
            && key.cache_and_sync
            && !self.group_peers.knows(fabric_index, source, false)
        {
            return self.await_counter_sync(&key, source, header.counter, received, now);
        }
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
        self.events.push_back(Event::GroupMessage(received));
    }

    /// 4.18.4 step 3c: holds the message and starts a synchronization
    /// with its sender under its key, unless one is in progress, in which
    /// case the message waits on it too, room permitting.
    fn await_counter_sync(
        &mut self,
        key: &GroupKey,
        peer: u64,
        counter: u32,
        received: GroupReceived,
        now: Instant,
    ) {
        let fabric = key.fabric_index;
        let from = received.from;
        let group = Some((fabric, received.group_id));
        let to = received.to;
        let discard = |l: &mut Self, r: DropReason, g: GroupDropReason| {
            l.dropped(r, from);
            l.events.push_back(Event::GroupDropped(GroupDropped {
                reason: g,
                group,
                from,
                to,
            }));
        };
        // At most one synchronization per peer and key (CORE-4.18.4-004).
        if let Some(sync) = self
            .counter_syncs
            .iter_mut()
            .find(|s| s.fabric == fabric && s.peer == peer && s.key.key == key.key)
        {
            if sync.waiting.len() < MAX_MESSAGES_AWAITING_SYNC {
                sync.waiting.push((counter, received));
                return;
            }
            return discard(
                self,
                DropReason::Unsynchronized,
                GroupDropReason::GeneralError,
            );
        }
        // The peer will need a record: without room it cannot be tracked
        // (CORE-4.16.1-003).
        let Some(&local) = self.group_node_ids.get(&fabric) else {
            return discard(
                self,
                DropReason::Unsynchronized,
                GroupDropReason::GeneralError,
            );
        };
        if !self.group_peers.has_room(fabric, false) {
            return discard(
                self,
                DropReason::UntrackedPeer,
                GroupDropReason::GeneralError,
            );
        }
        let mut challenge = [0u8; 8];
        self.drbg.generate(&mut challenge, &[]);
        let exchange_id = self.next_exchange_id;
        self.next_exchange_id = self.next_exchange_id.wrapping_add(1);
        // A multicast message started it: a random wait first
        // (CORE-4.18.5-001).
        let jitter = MSG_COUNTER_SYNC_REQ_JITTER.mul_f64(self.random_unit());
        self.counter_syncs.push(CounterSync {
            fabric,
            peer,
            local,
            key: key.clone(),
            to: from,
            exchange_id,
            challenge,
            send_at: Some(now + jitter),
            expires: None,
            waiting: vec![(counter, received)],
        });
        if jitter.is_zero() {
            self.counter_sync_timers(now);
        }
    }

    /// The MCSP timers: requests whose wait is over go out and arm their
    /// timeout (4.18.5 steps 4 and 5); synchronizations whose timeout has
    /// passed close and discard what waits on them (CORE-4.18.5-015,
    /// -016).
    fn counter_sync_timers(&mut self, now: Instant) {
        let mut i = 0;
        while i < self.counter_syncs.len() {
            if self.counter_syncs[i].expires.is_some_and(|e| e <= now) {
                let sync = self.counter_syncs.remove(i);
                for (_, m) in sync.waiting {
                    self.drop_held(
                        &m,
                        DropReason::Unsynchronized,
                        GroupDropReason::GeneralError,
                    );
                }
                continue;
            }
            if self.counter_syncs[i].send_at.is_some_and(|t| t <= now) {
                let counter = self.group_control.advance().value;
                let sync = &mut self.counter_syncs[i];
                sync.send_at = None;
                sync.expires = Some(now + MSG_COUNTER_SYNC_TIMEOUT);
                let ph = PayloadHeader {
                    initiator: true,
                    reliable: true,
                    ack: None,
                    opcode: opcode::MSG_COUNTER_SYNC_REQ,
                    exchange_id: sync.exchange_id,
                    protocol: ProtocolId::SECURE_CHANNEL,
                };
                let mut plain = Vec::with_capacity(16);
                ph.encode(&mut plain);
                plain.extend_from_slice(&sync.challenge);
                let h = MessageHeader {
                    session_id: sync.key.session_id,
                    session_type: SessionType::Group,
                    privacy: true,
                    control: true,
                    counter,
                    source: Some(sync.local),
                    destination: Destination::Node(sync.peer),
                };
                let data = seal(&h, &plain, &sync.key.key, sync.local);
                let to = sync.to;
                self.transmits.push_back(Transmit { to, data });
            }
            i += 1;
        }
    }

    /// Discards a group message that was held for a synchronization,
    /// reporting it as every other undelivered group message is, so that
    /// Groupcast testing sees it too.
    fn drop_held(&mut self, m: &GroupReceived, r: DropReason, g: GroupDropReason) {
        self.dropped(r, m.from);
        self.events.push_back(Event::GroupDropped(GroupDropped {
            reason: g,
            group: Some((m.fabric_index, m.group_id)),
            from: m.from,
            to: m.to,
        }));
    }

    /// A group control message addressed to this node under `key`: a
    /// MsgCounterSyncReq to answer when the node sends group messages, or
    /// the MsgCounterSyncRsp of a synchronization in progress. Anything
    /// else, or a response that does not match, is ignored
    /// (CORE-4.18.5-037 to -042).
    fn receive_counter_sync(
        &mut self,
        key: &GroupKey,
        source: u64,
        header: MessageHeader,
        payload: &[u8],
        from: SocketAddr,
    ) {
        let fabric = key.fabric_index;
        // Control messages are trusted first (CORE-4.18.1.1-001).
        if self.group_peers.check(fabric, source, true, header.counter) != PeerCounter::New {
            return self.dropped(DropReason::Duplicate, from);
        }
        let Ok((ph, at)) = PayloadHeader::decode(payload) else {
            return;
        };
        if ph.protocol != ProtocolId::SECURE_CHANNEL {
            return;
        }
        let body = &payload[at..];
        match ph.opcode {
            opcode::MSG_COUNTER_SYNC_REQ => {
                let (Some(current), Ok(challenge)) =
                    (self.group_data_counter, <[u8; 8]>::try_from(body))
                else {
                    return;
                };
                let local = match header.destination {
                    Destination::Node(n) => n,
                    _ => return,
                };
                let rsp = PayloadHeader {
                    initiator: false,
                    reliable: true,
                    ack: Some(header.counter),
                    opcode: opcode::MSG_COUNTER_SYNC_RSP,
                    exchange_id: ph.exchange_id,
                    protocol: ProtocolId::SECURE_CHANNEL,
                };
                let mut plain = Vec::with_capacity(32);
                rsp.encode(&mut plain);
                plain.extend_from_slice(&current.to_le_bytes());
                plain.extend_from_slice(&challenge);
                let h = MessageHeader {
                    session_id: key.session_id,
                    session_type: SessionType::Group,
                    privacy: true,
                    control: true,
                    counter: self.group_control.advance().value,
                    source: Some(local),
                    destination: Destination::Node(source),
                };
                let data = seal(&h, &plain, &key.key, local);
                self.transmits.push_back(Transmit { to: from, data });
            }
            opcode::MSG_COUNTER_SYNC_RSP => {
                let Ok(body) = <[u8; 12]>::try_from(body) else {
                    return;
                };
                let synced = u32::from_le_bytes(body[..4].try_into().expect("4 bytes"));
                let response = &body[4..];
                let Some(i) = self.counter_syncs.iter().position(|s| {
                    s.fabric == fabric
                        && s.expires.is_some()
                        && s.peer == source
                        && header.destination == Destination::Node(s.local)
                        && s.exchange_id == ph.exchange_id
                        && s.challenge == response
                        && s.key.key == key.key
                }) else {
                    return;
                };
                let sync = self.counter_syncs.remove(i);
                if !self.group_peers.synchronize(fabric, source, synced) {
                    for (_, m) in sync.waiting {
                        self.drop_held(
                            &m,
                            DropReason::UntrackedPeer,
                            GroupDropReason::GeneralError,
                        );
                    }
                    return;
                }
                // The held messages, in the order they came
                // (CORE-4.18.5-043), through the usual counter checks.
                for (counter, m) in sync.waiting {
                    match self.group_peers.check(fabric, source, false, counter) {
                        PeerCounter::New => self.events.push_back(Event::GroupMessage(m)),
                        _ => self.drop_held(
                            &m,
                            DropReason::Duplicate,
                            GroupDropReason::MessageReplay,
                        ),
                    }
                }
            }
            _ => {}
        }
    }

    /// Security (4.8.3, 4.9.4) and counter processing for a secure unicast
    /// session.
    fn receive_secure(
        &mut self,
        data: &[u8],
        fixed: FixedHeader,
        via: Option<ConnectionHandle>,
    ) -> Result<(SessionHandle, MessageHeader, Vec<u8>, bool), DropReason> {
        let via_link = self.link_via(via);
        let channel_via = matches!(via_link, Link::Channel(_));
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
        // A session stays on its transport (4.13.2.2). A TCP session whose
        // connection went is reached again by an authentic, new message
        // over a new connection (CORE-4.15.1-002); a replay never moves it.
        let ok = match (s.link, via) {
            (Link::Udp, None) => true,
            (Link::Tcp(c) | Link::Channel(c), Some(v)) if c == v => true,
            // A commissioning channel's session stays on it.
            (Link::Tcp(_) | Link::Lost, Some(_)) => !channel_via,
            _ => false,
        };
        if !ok {
            return Err(DropReason::WrongTransport);
        }
        let duplicate = sec.reception.check_and_record(opened.header.counter);
        if via.is_some() && !duplicate {
            s.link = via_link;
        }
        Ok((session, opened.header, opened.payload, duplicate))
    }
}

#[cfg(test)]
#[path = "layer_tests.rs"]
mod tests;
