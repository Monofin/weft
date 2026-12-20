//! The Interaction Model engine (chapter 8): the server side of the Read,
//! Subscribe, Write, Invoke and Timed interactions, over a transport the
//! caller provides, without I/O of its own (CORE-8.1.2-001).
//!
//! The caller feeds it the IM messages of each exchange with the
//! session's facts ([`Peer`]), calls [`Engine::handle_timeout`] at
//! [`Engine::poll_timeout`], tells it of data changes with
//! [`Engine::changed`], and of exchanges and sessions that end.

pub mod client;
pub mod model;
pub(crate) mod paths;
pub(crate) mod report;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Debug;
use std::time::{Duration, Instant};

use weft_tlv::Value;

use crate::acl::{AccessStatus, RequestType, SubjectDescriptor};
use crate::clusters::access_control::{self, AccessControlCluster};
use crate::clusters::descriptor;
use crate::ib::{
    AttributeData, AttributeReport, AttributeStatus, CommandData, CommandStatus, DataVersionFilter,
    EventFilter, EventReport, EventStatus, InvokeResponse,
};
use crate::message::{
    ActionMessage, InvokeRequest, InvokeResponseMessage, Message, Opcode, ReadRequest, ReportData,
    StatusResponse, SubscribeRequest, SubscribeResponse, WriteRequest, WriteResponse,
};
use crate::model::cluster::{CommandDef, Privilege, Response, quality};
use crate::model::event::{EventLog, EventRecord, NewEvent, Timestamp};
use crate::model::fabric::{self, Accessing};
use crate::model::types::{Check, Invalid, Kind, validate_fields};
use crate::path::{AttributePath, AttributePathTracker, CommandPath, EventPath};
use crate::status::{Status, StatusIB};
pub use model::SessionContext;

use model::{ClusterServer, CompositionError, DataModel, Endpoint, Invoked, Request, WriteOp};
use paths::{AttrTarget, Missing};

/// A handle the transport uses for an exchange or a session.
pub trait Handle: Copy + Eq + Ord + Debug {}
impl<T: Copy + Eq + Ord + Debug> Handle for T {}

/// The message layer as the engine needs it (8.2.5.2).
pub trait Transport<X, S> {
    /// Sends an IM message on an exchange, reliably when unicast. An
    /// error means the message could not be conveyed (CORE-8.2.5.2-007).
    fn send(&mut self, exchange: X, opcode: Opcode, payload: Vec<u8>) -> Result<(), SendFailed>;
    /// Opens a new exchange on a session, as initiator.
    fn open(&mut self, session: S) -> Option<X>;
    /// Closes an exchange once its last message is acknowledged.
    fn close(&mut self, exchange: X);
    /// The largest IM payload a message on this exchange can carry.
    fn max_payload(&self, exchange: X) -> usize;
    /// The session to carry a subscription's next Report transaction to
    /// the subscriber whose subscription was made on, or last reported
    /// on, `session`. 8.5 leaves the choice to the publisher; a
    /// subscriber may have moved to a newer session with this node. The
    /// default keeps `session`.
    fn preferred_session(&self, session: S) -> S {
        session
    }
}

/// A concrete path a group Invoke expanded to, whose cluster and command
/// exist (11.27.7.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupInvoke {
    /// The group.
    pub group: u16,
    /// The endpoint.
    pub endpoint: u16,
    /// The cluster.
    pub cluster: u32,
    /// The command.
    pub command: u32,
    /// Whether Access Control allowed the invoke.
    pub allowed: bool,
}

/// A message could not be conveyed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SendFailed;

/// What the message layer knows of an incoming message's source
/// (CORE-6.6.2.1.2-022, CORE-8.2.5.3-001).
#[derive(Clone, Debug)]
pub struct Peer<S> {
    /// The session.
    pub session: S,
    /// The Incoming Subject Descriptor.
    pub isd: SubjectDescriptor,
    /// This node's Node ID on the session's fabric, when it has one.
    pub local_node: Option<u64>,
    /// The peer's Node ID, for a CASE session.
    pub peer_node: Option<u64>,
    /// Whether the session's transport carries Large Messages.
    pub large_transport: bool,
    /// For a group message, its Group ID.
    pub group: Option<u16>,
    /// The secure session's context, for commands that need it.
    pub context: Option<SessionContext>,
}

/// Limits of the engine (2.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// MaxPathsPerInvoke (11.1.5.23): at least 1.
    pub max_paths_per_invoke: u16,
    /// Subscriptions per fabric: at least 3 (CORE-2.11.2.2-001).
    pub subscriptions_per_fabric: usize,
    /// Request paths per subscription: at least 3 (CORE-2.11.2.2-001).
    pub paths_per_subscription: usize,
    /// Chunked Read interactions in progress per fabric, at least 1
    /// (CORE-2.11.2.1-001).
    pub reads_per_fabric: usize,
    /// Chunked Write interactions in progress at once, at least 1.
    pub writes_in_progress: usize,
    /// SUBSCRIPTION_MAX_INTERVAL_PUBLISHER_LIMIT in seconds: 60 minutes
    /// for a node that is not an ICD (CORE-2.11.2.2-003); for an ICD, the
    /// greater of that and its IdleModeDuration (CORE-2.11.2.2-002).
    pub max_interval_limit: u16,
    /// The MaxInterval the publisher would rather use, in seconds, when
    /// the request allows it: an ICD's IdleModeDuration, so that reports
    /// do not wake it sooner. 0 takes the requested ceiling.
    pub preferred_max_interval: u16,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_paths_per_invoke: 1,
            subscriptions_per_fabric: 3,
            paths_per_subscription: 16,
            reads_per_fabric: 1,
            writes_in_progress: 1,
            max_interval_limit: 3600,
            preferred_max_interval: 0,
        }
    }
}

impl Config {
    /// Whether the limits meet the minimums of 2.11.
    pub fn valid(&self) -> bool {
        self.max_paths_per_invoke >= 1
            && self.subscriptions_per_fabric >= 3
            && self.paths_per_subscription >= 3
            && self.reads_per_fabric >= 1
            && self.writes_in_progress >= 1
    }
}

/// Something the caller must act on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notice {
    /// Persist this value as the event number counter (7.14.1.1).
    PersistEventNumber(u64),
    /// A subscription became active.
    SubscriptionActive {
        /// The SubscriptionId.
        id: u32,
        /// The negotiated max interval in seconds.
        max_interval: u16,
    },
    /// A subscription ended.
    SubscriptionEnded(u32),
    /// The ConfigurationVersion increased; persist it (7.7.2).
    ConfigurationVersion(u32),
    /// Persistent data changed: an attribute with the N quality, or a
    /// writable attribute, which is configuration data (CORE-7.12.1-001).
    /// The node stores it to restore across a restart.
    Persist {
        /// Endpoint.
        endpoint: u16,
        /// Cluster.
        cluster: u32,
        /// Attribute.
        attribute: u32,
    },
}

/// Why a subscription ended on the publisher.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SubscriptionEndReason {
    /// A report, or the SubscribeResponse, could not be delivered: the
    /// message layer gave up or could not send (CORE-8.5-015).
    ReportFailed,
    /// The subscriber answered a report with this status, such as
    /// INVALID_SUBSCRIPTION (CORE-8.5-014).
    SubscriberStatus(Status),
    /// The subscriber answered a report with something other than a
    /// StatusResponse (CORE-8.2.5.3-002).
    InvalidResponse,
    /// The session it reported on closed.
    SessionClosed,
    /// The same subscriber subscribed again with KeepSubscriptions false
    /// (CORE-8.5.2.3-001).
    Replaced,
}

/// A subscription became active or ended, with its subscriber; see
/// [`Engine::record_subscription_changes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubscriptionChange<S> {
    /// The SubscriptionId.
    pub id: u32,
    /// The session it was made on, which its reports use.
    pub session: S,
    /// The subscriber's fabric.
    pub fabric_index: u8,
    /// The subscriber's Node ID, for a CASE session.
    pub peer_node: Option<u64>,
    /// What happened.
    pub kind: SubscriptionChangeKind<S>,
}

/// What happened to a subscription.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SubscriptionChangeKind<S> {
    /// Primed and active, with the negotiated MaxInterval in seconds.
    Active {
        /// MaxInterval.
        max_interval: u16,
    },
    /// Moved from `from`, which closed or on which a report failed, to
    /// the subscriber's session in [`SubscriptionChange::session`]; the
    /// next report re-synchronizes it with all its data (CORE-8.5-015).
    Moved {
        /// The session it reported on before.
        from: S,
    },
    /// Ended; `primed` is whether it had become active.
    Ended {
        /// Why.
        reason: SubscriptionEndReason,
        /// Whether it had become active.
        primed: bool,
    },
}

/// The Basic Information cluster and its ConfigurationVersion attribute
/// (11.1), which the engine keeps as [`DataModel::configuration_version`].
const BASIC_INFORMATION: u32 = 0x0028;
const CONFIGURATION_VERSION: u32 = 0x0018;

/// The state of an exchange between messages.
enum Pending<S> {
    /// After a Timed Request: the deadline for the Write or Invoke.
    Timed { session: S, deadline: Instant },
    /// A chunked Write: awaiting the next WriteRequestMessage. `acl` is
    /// the access control state the action's paths are checked against.
    WriteChunks {
        session: S,
        acl: Box<crate::acl::AccessControl>,
    },
    /// Report chunks awaiting a StatusResponse each.
    Report {
        session: S,
        kind: ReportKind,
        chunks: VecDeque<ReportData>,
    },
    /// Invoke response chunks awaiting a StatusResponse each.
    InvokeChunks {
        session: S,
        chunks: VecDeque<InvokeResponseMessage>,
    },
    /// An Invoke whose commands are not all done: some were deferred.
    Invoke {
        session: S,
        slots: Vec<Slot>,
        n: usize,
        suppress: bool,
    },
}

/// A command's place in an InvokeResponse.
enum Slot {
    Done(InvokeResponse),
    Waiting {
        ticket: u32,
        endpoint: u16,
        cluster: u32,
        def: &'static CommandDef,
        cref: Option<u16>,
    },
}

impl<S: Copy> Pending<S> {
    fn session(&self) -> S {
        match self {
            Self::Timed { session, .. }
            | Self::WriteChunks { session, .. }
            | Self::Report { session, .. }
            | Self::InvokeChunks { session, .. }
            | Self::Invoke { session, .. } => *session,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReportKind {
    Read { fabric: u8 },
    Priming(u32),
    Subscription(u32),
}

/// An existent event path of a subscription.
#[derive(Clone, Copy, Debug)]
struct SubEventPath {
    endpoint: u16,
    cluster: u32,
    event: u32,
    urgent: bool,
}

struct Subscription<X, S> {
    session: S,
    isd: SubjectDescriptor,
    peer_node: Option<u64>,
    fabric_filtered: bool,
    /// Whether the session carries Large Messages.
    large_transport: bool,
    attributes: Vec<(u16, u32, u32)>,
    events: Vec<SubEventPath>,
    /// The requested attribute paths with a wildcard, each with the
    /// WildcardPathFlags in effect when the subscription was made: an
    /// endpoint added later is expanded against them.
    attribute_wildcards: Vec<(AttributePath, u32)>,
    /// The requested event paths with a wildcard, likewise.
    event_wildcards: Vec<EventPath>,
    min_interval: Duration,
    max_interval: Duration,
    /// The requested floor and ceiling.
    requested: (u16, u16),
    active: bool,
    last_report: Instant,
    dirty: BTreeSet<(u16, u32, u32)>,
    urgent: bool,
    next_event: u64,
    /// The first event number the report in flight carries: the next
    /// report starts there again if this one has to be sent again.
    in_flight_events: u64,
    in_flight: Option<X>,
    /// The priming exchange while priming.
    priming: Option<X>,
}

/// The engine.
pub struct Engine<X: Handle, S: Handle> {
    /// The data model.
    pub model: DataModel,
    /// The Access Control cluster on endpoint 0.
    pub access_control: AccessControlCluster,
    /// The access control state the paths of the Write action being
    /// processed are checked against.
    write_acl: Option<Box<crate::acl::AccessControl>>,
    /// The event log.
    pub events: EventLog,
    /// Limits.
    pub config: Config,
    /// The client side.
    pub client: client::Client<X, S>,
    boot: Instant,
    exchanges: BTreeMap<X, Pending<S>>,
    subscriptions: BTreeMap<u32, Subscription<X, S>>,
    next_subscription: u32,
    notices: Vec<Notice>,
    group_invokes: Vec<GroupInvoke>,
    next_ticket: u32,
    deferred: BTreeMap<u32, X>,
    /// Subscription changes kept for the caller, when it asked for them.
    subscription_changes: Option<Vec<SubscriptionChange<S>>>,
}

fn missing_status(m: Missing, element: Status) -> Status {
    match m {
        Missing::Node => Status::UNSUPPORTED_NODE,
        Missing::Endpoint => Status::UNSUPPORTED_ENDPOINT,
        Missing::Cluster => Status::UNSUPPORTED_CLUSTER,
        Missing::Element => element,
    }
}

fn invalid_status(i: &Invalid) -> Status {
    match i {
        Invalid::WrongType(_) => Status::INVALID_DATA_TYPE,
        Invalid::MissingField(_) => Status::INVALID_ACTION,
        Invalid::Constraint(_) => Status::CONSTRAINT_ERROR,
    }
}

/// What a read or subscribe request resolved to (8.4.3.2).
struct Resolved {
    attributes: Vec<AttributeReport>,
    events: Vec<EventReport>,
    attribute_paths: Vec<(u16, u32, u32)>,
    event_paths: Vec<SubEventPath>,
    next_event: u64,
}

impl<X: Handle, S: Handle> Engine<X, S> {
    /// An engine. `now` is the time of boot, the origin of System
    /// timestamps.
    pub fn new(
        model: DataModel,
        access_control: AccessControlCluster,
        events: EventLog,
        config: Config,
        now: Instant,
    ) -> Self {
        assert!(config.valid(), "limits below the minimums of 2.11");
        Self {
            model,
            access_control,
            write_acl: None,
            events,
            config,
            client: client::Client::new(),
            boot: now,
            exchanges: BTreeMap::new(),
            subscriptions: BTreeMap::new(),
            next_subscription: 1,
            notices: Vec::new(),
            group_invokes: Vec::new(),
            next_ticket: 1,
            deferred: BTreeMap::new(),
            subscription_changes: None,
        }
    }

    /// The concrete paths group Invokes expanded to since the last call.
    pub fn take_group_invokes(&mut self) -> Vec<GroupInvoke> {
        std::mem::take(&mut self.group_invokes)
    }

    /// Notices since the last call.
    pub fn take_notices(&mut self) -> Vec<Notice> {
        std::mem::take(&mut self.notices)
    }

    /// The System timestamp of `now`.
    pub fn timestamp(&self, now: Instant) -> Timestamp {
        Timestamp::System(now.saturating_duration_since(self.boot).as_millis() as u64)
    }

    /// The active subscriptions' IDs.
    pub fn subscriptions(&self) -> Vec<u32> {
        self.subscriptions
            .iter()
            .filter(|(_, s)| s.active)
            .map(|(i, _)| *i)
            .collect()
    }

    /// The accessing fabric and subjects of each active subscription: what
    /// an ICD matches its registrations' MonitoredSubject against (Core
    /// 9.16.5.3).
    pub fn active_subscribers(&self) -> Vec<(u8, Vec<u64>)> {
        self.subscriptions
            .values()
            .filter(|s| s.active)
            .map(|s| (s.isd.fabric_index, s.isd.subjects.clone()))
            .collect()
    }

    /// The accessing fabric of each active subscription, for the
    /// DeviceLoadStatus of General Diagnostics (11.12.5.7).
    pub fn subscription_fabrics(&self) -> Vec<u8> {
        self.subscriptions
            .values()
            .filter(|s| s.active)
            .map(|s| s.isd.fabric_index)
            .collect()
    }

    // ---- inputs ------------------------------------------------------

    /// Handles an IM message received on an exchange.
    pub fn receive(
        &mut self,
        t: &mut dyn Transport<X, S>,
        exchange: X,
        peer: &Peer<S>,
        opcode: u8,
        payload: &[u8],
        now: Instant,
    ) {
        if self.client.owns(exchange) {
            self.client.receive(t, exchange, peer, opcode, payload, now);
            return;
        }
        let pending = self.exchanges.remove(&exchange);
        let msg = Opcode::from_u8(opcode)
            .ok_or(())
            .and_then(|op| Message::decode(op, payload).map_err(|_| ()));
        let Ok(msg) = msg else {
            // CORE-8.2.5.3-002: an invalid action ends the interaction.
            if let Some(p) = pending {
                self.abandon(p, SubscriptionEndReason::InvalidResponse);
            }
            self.fail(t, exchange, peer, Status::INVALID_ACTION);
            return;
        };
        // A Report Data on an exchange the peer opened reports on this
        // node's own subscriptions.
        if pending.is_none() && matches!(msg, Message::ReportData(_)) {
            self.client.receive(t, exchange, peer, opcode, payload, now);
            return;
        }
        if peer.group.is_some() {
            // Only Write and Invoke may be groupcast; nothing answers a
            // group message (CORE-8.3.1.2-002).
            match msg {
                Message::WriteRequest(r) if !r.timed_request && !r.more_chunked_messages => {
                    self.write(t, exchange, peer, r, false, None, now)
                }
                Message::InvokeRequest(r) if !r.timed_request => {
                    self.invoke(t, exchange, peer, r, false, now)
                }
                _ => {}
            }
            return;
        }
        match (pending, msg) {
            (None, Message::ReadRequest(r)) => self.read(t, exchange, peer, r, now),
            (None, Message::SubscribeRequest(r)) => self.subscribe(t, exchange, peer, r, now),
            (None, Message::WriteRequest(r)) => self.write(t, exchange, peer, r, false, None, now),
            (None, Message::InvokeRequest(r)) => self.invoke(t, exchange, peer, r, false, now),
            (None, Message::TimedRequest(r)) => {
                // CORE-8.7.4.3-001; the Timeout starts as the SUCCESS goes
                // (CORE-8.7.4-001, CORE-8.7.4.3-002).
                if self.status(t, exchange, Status::SUCCESS).is_ok() {
                    let deadline = now + Duration::from_millis(r.timeout_ms.into());
                    self.exchanges.insert(
                        exchange,
                        Pending::Timed {
                            session: peer.session,
                            deadline,
                        },
                    );
                } else {
                    t.close(exchange);
                }
            }
            (
                Some(Pending::Timed { deadline, .. }),
                m @ (Message::WriteRequest(_) | Message::InvokeRequest(_)),
            ) => {
                let flagged = match &m {
                    Message::WriteRequest(r) => r.timed_request,
                    Message::InvokeRequest(r) => r.timed_request,
                    _ => unreachable!(),
                };
                if now > deadline {
                    // CORE-8.7.2.3-002, CORE-8.8.2.3-001.
                    self.fail(t, exchange, peer, Status::TIMEOUT);
                } else if !flagged {
                    // CORE-8.7.2.3-003, CORE-8.8.2.3-002.
                    self.fail(t, exchange, peer, Status::TIMED_REQUEST_MISMATCH);
                } else {
                    match m {
                        Message::WriteRequest(r) => {
                            self.write(t, exchange, peer, r, true, None, now)
                        }
                        Message::InvokeRequest(r) => self.invoke(t, exchange, peer, r, true, now),
                        _ => unreachable!(),
                    }
                }
            }
            (Some(Pending::WriteChunks { acl, .. }), Message::WriteRequest(r)) => {
                self.write(t, exchange, peer, r, false, Some(acl), now)
            }
            (
                Some(Pending::Report {
                    session,
                    kind,
                    chunks,
                }),
                Message::StatusResponse(s),
            ) => self.report_status(t, exchange, session, kind, chunks, s.status, now),
            (
                Some(Pending::InvokeChunks {
                    session,
                    mut chunks,
                }),
                Message::StatusResponse(s),
            ) => {
                // CORE-10.7.10.3-004, -005.
                if s.status.is_success()
                    && let Some(next) = chunks.pop_front()
                    && self.send(t, exchange, &next).is_ok()
                    && !chunks.is_empty()
                {
                    self.exchanges
                        .insert(exchange, Pending::InvokeChunks { session, chunks });
                    return;
                }
                t.close(exchange);
            }
            (Some(p), _) => {
                // CORE-8.2.5.3-002: not expected here.
                self.abandon(p, SubscriptionEndReason::InvalidResponse);
                self.fail(t, exchange, peer, Status::INVALID_ACTION);
            }
            (None, _) => self.fail(t, exchange, peer, Status::INVALID_ACTION),
        }
    }

    /// The message layer could not deliver on an exchange, or the exchange
    /// closed under the engine: the action and its interaction end
    /// (CORE-8.2.5.2-008, CORE-8.2.5.3-004). Returns how many
    /// subscriptions ended because a report on the exchange failed.
    pub fn exchange_failed(&mut self, t: &mut dyn Transport<X, S>, exchange: X) -> usize {
        if self.client.owns(exchange) {
            self.client.exchange_failed(exchange);
            return 0;
        }
        let before = self.subscriptions.len();
        // A report the subscriber did not acknowledge on one session goes
        // again, re-synchronized, on a session it has moved to
        // (CORE-8.5-015); otherwise the subscription ends.
        if let Some(Pending::Report {
            kind: ReportKind::Subscription(id),
            ..
        }) = self.exchanges.get(&exchange)
        {
            let id = *id;
            if let Some(s) = self.subscriptions.get(&id) {
                let to = t.preferred_session(s.session);
                if to != s.session {
                    self.rehome(id, to);
                    t.close(exchange);
                    return 0;
                }
            }
        }
        if let Some(p) = self.exchanges.remove(&exchange) {
            self.abandon(p, SubscriptionEndReason::ReportFailed);
        }
        // A report transaction that failed ends its subscription: the
        // publisher MAY terminate rather than re-synchronize
        // (CORE-8.5-015).
        let ids: Vec<u32> = self
            .subscriptions
            .iter()
            .filter(|(_, s)| s.in_flight == Some(exchange))
            .map(|(i, _)| *i)
            .collect();
        for id in ids {
            self.end_subscription(id, SubscriptionEndReason::ReportFailed);
        }
        t.close(exchange);
        before - self.subscriptions.len()
    }

    /// Moves the active subscriptions on `from` to `to`, another session
    /// with the same subscriber, as when `from` is closing: the
    /// subscription belongs to the subscriber, not to a session (8.5,
    /// 8.5.2.3). A report in flight on `from` is dropped and the next one
    /// re-synchronizes the subscription with all its data (CORE-8.5-015).
    /// Subscriptions still priming stay, to end with `from`.
    pub fn move_subscriptions(&mut self, from: S, to: S) {
        let ids: Vec<u32> = self
            .subscriptions
            .iter()
            .filter(|(_, s)| s.session == from && s.active)
            .map(|(i, _)| *i)
            .collect();
        for id in ids {
            self.rehome(id, to);
        }
    }

    /// Points a subscription at another session of its subscriber. A
    /// report in flight is given up, and the next report carries all the
    /// subscription data and the events from the one given up
    /// (CORE-8.5-015).
    fn rehome(&mut self, id: u32, to: S) {
        let Some(s) = self.subscriptions.get_mut(&id) else {
            return;
        };
        let from = s.session;
        s.session = to;
        if let Some(x) = s.in_flight.take() {
            self.exchanges.remove(&x);
            s.next_event = s.in_flight_events;
            s.dirty.extend(s.attributes.iter().copied());
        }
        let change = SubscriptionChange {
            id,
            session: to,
            fabric_index: s.isd.fabric_index,
            peer_node: s.peer_node,
            kind: SubscriptionChangeKind::Moved { from },
        };
        if let Some(log) = &mut self.subscription_changes {
            log.push(change);
        }
    }

    /// A session ended: its exchanges end with it, and so do the
    /// subscriptions still on it (CORE-8.5-016); see
    /// [`Engine::move_subscriptions`] to keep them.
    pub fn session_closed(&mut self, session: S) {
        let xs: Vec<X> = self
            .exchanges
            .iter()
            .filter(|(_, p)| p.session() == session)
            .map(|(x, _)| *x)
            .collect();
        for x in xs {
            if let Some(p) = self.exchanges.remove(&x) {
                self.abandon(p, SubscriptionEndReason::SessionClosed);
            }
        }
        let ids: Vec<u32> = self
            .subscriptions
            .iter()
            .filter(|(_, s)| s.session == session)
            .map(|(i, _)| *i)
            .collect();
        for id in ids {
            self.end_subscription(id, SubscriptionEndReason::SessionClosed);
        }
        self.client.session_closed(session);
    }

    /// Attribute data changed outside an IM write: bumps the cluster's
    /// data version and queues the change for subscriptions (CORE-8.5-004,
    /// -007).
    pub fn changed(&mut self, endpoint: u16, cluster: u32, attribute: u32) {
        self.changed_all(&[(endpoint, cluster, attribute)]);
    }

    /// Attribute data changed in one action: each cluster's data version
    /// moves once, from the state before to the state after
    /// (CORE-7.10.3-004), however many of its attributes changed.
    pub fn changed_all(&mut self, attributes: &[(u16, u32, u32)]) {
        let mut bumped = std::collections::BTreeSet::new();
        for &(endpoint, cluster, attribute) in attributes {
            let (omitted, persistent) = match self.model.cluster_mut(endpoint, cluster) {
                Some(c) => {
                    if bumped.insert((endpoint, cluster)) {
                        c.instance.bump();
                    }
                    let d = c.instance.def.attribute(attribute);
                    (
                        d.is_some_and(|d| d.has(quality::CHANGES_OMITTED)),
                        d.is_some_and(|d| d.has(quality::NON_VOLATILE) || d.write.is_some()),
                    )
                }
                None => continue,
            };
            if persistent {
                self.notices.push(Notice::Persist {
                    endpoint,
                    cluster,
                    attribute,
                });
            }
            // CORE-8.5-004: no delta for Changes Omitted data.
            if omitted {
                continue;
            }
            let key = (endpoint, cluster, attribute);
            for s in self.subscriptions.values_mut() {
                if s.attributes.binary_search(&key).is_ok() {
                    s.dirty.insert(key);
                }
            }
        }
    }

    /// A Node Configuration Change (7.7.2): the attributes it changed, as
    /// one change. Each is reported as [`Engine::changed`] would; if any
    /// is Fixed, ConfigurationVersion increases, once for the whole change
    /// (CORE-7.7.2-002, -004).
    pub fn configuration_changed(&mut self, attributes: &[(u16, u32, u32)]) {
        let fixed = attributes.iter().any(|&(e, c, a)| {
            self.model
                .cluster(e, c)
                .and_then(|cl| cl.instance.def.attribute(a))
                .is_some_and(|d| d.has(quality::FIXED))
        });
        let mut all = attributes.to_vec();
        if fixed {
            self.model.configuration_version = self.model.configuration_version.wrapping_add(1);
            self.notices.push(Notice::ConfigurationVersion(
                self.model.configuration_version,
            ));
            all.push((0, BASIC_INFORMATION, CONFIGURATION_VERSION));
        }
        self.changed_all(&all);
    }

    /// A fabric is being removed: every cluster server drops the data
    /// scoped to it (CORE-11.18.6.12), and the attributes that changed are
    /// reported. Access Control is the caller's.
    pub fn remove_fabric_data(&mut self, fabric: u8) {
        let mut changed = Vec::new();
        for (&e, ep) in &mut self.model.endpoints {
            for (&c, cl) in &mut ep.clusters {
                if let Some(s) = cl.server.as_deref_mut() {
                    changed.extend(s.remove_fabric(fabric).into_iter().map(|a| (e, c, a)));
                }
            }
        }
        self.changed_all(&changed);
    }

    /// The last fabric is gone: every cluster server drops the data
    /// clients created (CORE-11.18.6.12-009), and the changes are
    /// reported.
    pub fn decommissioned(&mut self) {
        let mut changed = Vec::new();
        for (&e, ep) in &mut self.model.endpoints {
            for (&c, cl) in &mut ep.clusters {
                if let Some(s) = cl.server.as_deref_mut() {
                    changed.extend(s.decommissioned().into_iter().map(|a| (e, c, a)));
                }
            }
        }
        self.changed_all(&changed);
    }

    /// Adds an endpoint at run time (9.2.10), with its clusters and their
    /// initial data versions, the Descriptor included. The PartsLists that
    /// now name it change and, when `configuration_change`, so does the
    /// node's configuration (CORE-9.2.11-001); it is not one when an
    /// endpoint the node had before a restart comes back unchanged.
    /// Choosing the endpoint number is the caller's (CORE-9.2.10-002).
    pub fn add_endpoint(
        &mut self,
        number: u16,
        endpoint: Endpoint,
        configuration_change: bool,
    ) -> Result<(), CompositionError> {
        if number == 0 || self.model.endpoints.contains_key(&number) {
            return Err(CompositionError::InvalidEndpoint(number));
        }
        self.model.endpoints.insert(number, endpoint);
        if let Err(e) = self.model.check_composition() {
            self.model.endpoints.remove(&number);
            return Err(e);
        }
        self.endpoint_added(number, None);
        let mut owners = self.model.ancestors(number);
        owners.retain(|&a| self.model.parts_list(a).contains(&number));
        if configuration_change {
            self.composition_changed(&owners);
        } else {
            for e in owners {
                self.changed(e, descriptor::ID, descriptor::attr::PARTS_LIST);
            }
        }
        Ok(())
    }

    /// The subscription data of a wildcard path is its expansion into
    /// existent paths (CORE-8.2.1.6-004, CORE-8.5.3.4-001), so a new
    /// endpoint brings the paths it makes existent into each subscription
    /// whose wildcards match them and whose subscriber may read them, as
    /// at priming (step 1.c). Their current values are a delta in the
    /// subscription data (CORE-8.5-004) and go in the next report; its
    /// events are delivered from now on. With `fabric`, only that fabric's
    /// subscriptions, for an endpoint it now sees ([`Engine::set_hidden`]).
    fn endpoint_added(&mut self, number: u16, fabric: Option<u8>) {
        let ids: Vec<u32> = self.subscriptions.keys().copied().collect();
        for id in ids {
            let s = &self.subscriptions[&id];
            if fabric.is_some_and(|f| f != s.isd.fabric_index) {
                continue;
            }
            let mut attributes = Vec::new();
            for (p, flags) in &s.attribute_wildcards {
                if p.endpoint.is_some_and(|e| e != number) {
                    continue;
                }
                let q = AttributePath {
                    endpoint: Some(number),
                    ..*p
                };
                for t in
                    self.model
                        .expand_attribute(None, s.isd.fabric_index, &q, Some((*flags, None)))
                {
                    let Some(read) = t.def.read else { continue };
                    if self.access(
                        &s.isd,
                        read,
                        RequestType::AttributeRead,
                        t.endpoint,
                        t.cluster,
                        t.def.id,
                    ) == AccessStatus::Granted
                    {
                        attributes.push((t.endpoint, t.cluster, t.def.id));
                    }
                }
            }
            let mut events = Vec::new();
            for p in &s.event_wildcards {
                if p.endpoint.is_some_and(|e| e != number) {
                    continue;
                }
                let q = EventPath {
                    endpoint: Some(number),
                    ..*p
                };
                for (e, c, d) in self.model.expand_event(None, s.isd.fabric_index, &q) {
                    if self.access(&s.isd, d.read, RequestType::EventRead, e, c, d.id)
                        == AccessStatus::Granted
                    {
                        events.push(SubEventPath {
                            endpoint: e,
                            cluster: c,
                            event: d.id,
                            urgent: p.is_urgent == Some(true),
                        });
                    }
                }
            }
            let s = self.subscriptions.get_mut(&id).expect("listed");
            for key in attributes {
                if let Err(i) = s.attributes.binary_search(&key) {
                    s.attributes.insert(i, key);
                }
                s.dirty.insert(key);
            }
            for e in events {
                let known = s.events.iter().any(|k| {
                    (k.endpoint, k.cluster, k.event, k.urgent)
                        == (e.endpoint, e.cluster, e.event, e.urgent)
                });
                if !known {
                    s.events.push(e);
                }
            }
        }
    }

    /// Removes an endpoint that has no children (9.2.10), and returns it.
    /// The PartsLists that named it change, and so does the node's
    /// configuration (CORE-9.2.11-001). Its paths stay in subscriptions
    /// but are no longer existent, so nothing is reported for them;
    /// clients learn of the change from PartsList (CORE-9.2.10-005).
    pub fn remove_endpoint(&mut self, number: u16) -> Result<Endpoint, CompositionError> {
        if number == 0 || !self.model.endpoints.contains_key(&number) {
            return Err(CompositionError::InvalidEndpoint(number));
        }
        if !self.model.children(number).is_empty() {
            return Err(CompositionError::HasChildren(number));
        }
        let mut owners = self.model.ancestors(number);
        owners.retain(|&a| self.model.parts_list(a).contains(&number));
        let e = self.model.endpoints.remove(&number).expect("checked");
        self.composition_changed(&owners);
        Ok(e)
    }

    /// Sets the endpoints hidden from one fabric, replacing the set it had
    /// ([`DataModel::hidden`]); returns whether the set changed. To that
    /// fabric each endpoint that goes from seen to hidden, or back, is
    /// removed or added as [`Engine::remove_endpoint`] and
    /// [`Engine::add_endpoint`] do, as one Node Configuration Change:
    /// the PartsLists that name it change and ConfigurationVersion
    /// increases once (CORE-9.2.11-001), for every fabric alike, since it
    /// is one attribute of the node. A set that changes no endpoint any
    /// fabric sees (only absent ones) is no configuration change. Fabric
    /// index 0 names no fabric and is refused (`false`).
    pub fn set_hidden(&mut self, fabric: u8, endpoints: BTreeSet<u16>) -> bool {
        if fabric == 0 {
            return false;
        }
        let before = self.model.hidden.get(&fabric).cloned().unwrap_or_default();
        if before == endpoints {
            return false;
        }
        let seen: BTreeSet<u16> = self
            .model
            .endpoints
            .keys()
            .copied()
            .filter(|&e| self.model.visible(e, fabric))
            .collect();
        if endpoints.is_empty() {
            self.model.hidden.remove(&fabric);
        } else {
            self.model.hidden.insert(fabric, endpoints);
        }
        let now_seen: BTreeSet<u16> = self
            .model
            .endpoints
            .keys()
            .copied()
            .filter(|&e| self.model.visible(e, fabric))
            .collect();
        let gone: Vec<u16> = seen.difference(&now_seen).copied().collect();
        let back: Vec<u16> = now_seen.difference(&seen).copied().collect();
        if gone.is_empty() && back.is_empty() {
            return true;
        }
        // The fabric's subscriptions drop the paths of endpoints it no
        // longer sees, so neither their data nor their events reach it.
        for s in self.subscriptions.values_mut() {
            if s.isd.fabric_index == fabric {
                s.attributes.retain(|(e, _, _)| !gone.contains(e));
                s.dirty.retain(|(e, _, _)| !gone.contains(e));
                s.events.retain(|p| !gone.contains(&p.endpoint));
            }
        }
        for &e in &back {
            self.endpoint_added(e, Some(fabric));
        }
        let mut owners = BTreeSet::new();
        for &e in gone.iter().chain(&back) {
            for a in self.model.ancestors(e) {
                if self.model.parts_list(a).contains(&e) {
                    owners.insert(a);
                }
            }
        }
        let owners: Vec<u16> = owners.into_iter().collect();
        self.composition_changed(&owners);
        true
    }

    /// The PartsList of each of `endpoints` changed as one Node
    /// Configuration Change: ConfigurationVersion increases and goes in
    /// the same reports (CORE-9.2.11-001, -005). With no endpoints, only
    /// ConfigurationVersion changes.
    pub fn composition_changed(&mut self, endpoints: &[u16]) {
        let mut all: Vec<_> = endpoints
            .iter()
            .map(|&e| (e, descriptor::ID, descriptor::attr::PARTS_LIST))
            .collect();
        self.model.configuration_version = self.model.configuration_version.wrapping_add(1);
        self.notices.push(Notice::ConfigurationVersion(
            self.model.configuration_version,
        ));
        all.push((0, BASIC_INFORMATION, CONFIGURATION_VERSION));
        self.changed_all(&all);
    }

    /// Logs an event and queues it for subscriptions (CORE-8.5-008);
    /// returns its event number, or `None` when the buffer had no room.
    pub fn emit(&mut self, mut e: NewEvent) -> Option<u64> {
        let (ep, cl, id) = (e.endpoint, e.cluster, e.event);
        // Each integer as the TLV type its declared type takes (Core A.7).
        if let Some(d) = self
            .model
            .cluster(ep, cl)
            .and_then(|c| c.instance.def.event(id))
        {
            e.data = crate::model::types::conform_fields(d.fields, e.data);
        }
        let logged = self.events.log(e);
        if let Some(p) = logged.persist {
            self.notices.push(Notice::PersistEventNumber(p));
        }
        if logged.number.is_some() {
            // CORE-8.5-011: an urgent path triggers a report.
            for s in self.subscriptions.values_mut() {
                if s.events
                    .iter()
                    .any(|p| p.urgent && p.endpoint == ep && p.cluster == cl && p.event == id)
                {
                    s.urgent = true;
                }
            }
        }
        logged.number
    }

    /// Logs an event the specification asks to deliver urgently, such as
    /// ShutDown (CORE-11.1.6.2-003): every subscription with its path
    /// reports it at its next opportunity, whether or not the subscriber
    /// marked the path urgent.
    pub fn emit_urgent(&mut self, e: NewEvent) -> Option<u64> {
        let (ep, cl, id) = (e.endpoint, e.cluster, e.event);
        let n = self.emit(e);
        if n.is_some() {
            for s in self.subscriptions.values_mut() {
                if s.events
                    .iter()
                    .any(|p| p.endpoint == ep && p.cluster == cl && p.event == id)
                {
                    s.urgent = true;
                }
            }
        }
        n
    }

    /// When [`Self::handle_timeout`] is next due.
    pub fn poll_timeout(&self) -> Option<Instant> {
        let subs = self
            .subscriptions
            .values()
            .filter(|s| s.active && s.in_flight.is_none())
            .map(Self::due);
        subs.chain(self.client.poll_timeout()).min()
    }

    fn due(s: &Subscription<X, S>) -> Instant {
        // CORE-8.5-006, -007, -010.
        if !s.dirty.is_empty() || s.urgent {
            s.last_report + s.min_interval
        } else {
            s.last_report + s.max_interval
        }
    }

    /// Runs what is due: the subscriptions' Report transactions.
    pub fn handle_timeout(&mut self, t: &mut dyn Transport<X, S>, now: Instant) {
        let due: Vec<u32> = self
            .subscriptions
            .iter()
            .filter(|(_, s)| s.active && s.in_flight.is_none() && Self::due(s) <= now)
            .map(|(i, _)| *i)
            .collect();
        for id in due {
            self.start_report(t, id, now);
        }
        self.client.handle_timeout(now);
    }

    // ---- helpers -----------------------------------------------------

    fn send<M: ActionMessage>(
        &self,
        t: &mut dyn Transport<X, S>,
        x: X,
        m: &M,
    ) -> Result<(), SendFailed> {
        t.send(x, M::OPCODE, m.encode())
    }

    fn status(&self, t: &mut dyn Transport<X, S>, x: X, s: Status) -> Result<(), SendFailed> {
        self.send(t, x, &StatusResponse { status: s })
    }

    /// Ends an interaction with an error status (CORE-8.3.1.2-004), unless
    /// the message was groupcast (CORE-8.3.1.2-002).
    fn fail(&self, t: &mut dyn Transport<X, S>, x: X, peer: &Peer<S>, s: Status) {
        if peer.group.is_none() {
            let _ = self.status(t, x, s);
        }
        t.close(x);
    }

    fn abandon(&mut self, p: Pending<S>, reason: SubscriptionEndReason) {
        if let Pending::Invoke { slots, .. } = &p {
            for s in slots {
                if let Slot::Waiting { ticket, .. } = s {
                    self.deferred.remove(ticket);
                }
            }
        }
        if let Pending::Report {
            kind: ReportKind::Priming(id) | ReportKind::Subscription(id),
            ..
        } = p
        {
            self.end_subscription(id, reason);
        }
    }

    fn end_subscription(&mut self, id: u32, reason: SubscriptionEndReason) {
        if let Some(s) = self.subscriptions.remove(&id) {
            if let Some(x) = s.in_flight.or(s.priming) {
                self.exchanges.remove(&x);
            }
            if s.active {
                self.notices.push(Notice::SubscriptionEnded(id));
            }
            if let Some(log) = &mut self.subscription_changes {
                log.push(SubscriptionChange {
                    id,
                    session: s.session,
                    fabric_index: s.isd.fabric_index,
                    peer_node: s.peer_node,
                    kind: SubscriptionChangeKind::Ended {
                        reason,
                        primed: s.active,
                    },
                });
            }
        }
    }

    /// Keeps a record of each subscription that becomes active or ends,
    /// with its session and subscriber, for [`Engine::take_subscription_changes`];
    /// off by default. Turning it off drops what was kept.
    pub fn record_subscription_changes(&mut self, on: bool) {
        self.subscription_changes = on.then(Vec::new);
    }

    /// The subscription changes recorded since the last call, in order.
    pub fn take_subscription_changes(&mut self) -> Vec<SubscriptionChange<S>> {
        self.subscription_changes
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    }

    fn access(
        &self,
        isd: &SubjectDescriptor,
        p: Privilege,
        r: RequestType,
        ep: u16,
        cl: u32,
        el: u32,
    ) -> AccessStatus {
        self.write_acl
            .as_deref()
            .unwrap_or(&self.access_control.state)
            .check(&self.model, isd, p, r, ep, cl, el)
    }

    fn server(&mut self, endpoint: u16, cluster: u32) -> Option<&mut dyn ClusterServer> {
        let c = self.model.cluster_mut(endpoint, cluster)?;
        match c.server.as_deref_mut() {
            Some(s) => Some(s),
            None if endpoint == 0 && cluster == access_control::ID => {
                Some(&mut self.access_control)
            }
            None => None,
        }
    }

    /// Applies what a write or invoke did: its events and changes.
    fn effects(&mut self, events: Vec<NewEvent>, changed: Vec<(u16, u32, u32)>) {
        for e in events {
            self.emit(e);
        }
        self.changed_all(&changed);
    }

    /// Reads an attribute's value, shaped for the reader, with the
    /// cluster's data version.
    fn read_value(
        &self,
        isd: &SubjectDescriptor,
        filtered: bool,
        large: bool,
        target: AttrTarget,
        now: Instant,
    ) -> Result<(Value, u32), Status> {
        let AttrTarget {
            endpoint,
            cluster,
            def,
        } = target;
        let c = self
            .model
            .cluster(endpoint, cluster)
            .ok_or(Status::UNSUPPORTED_CLUSTER)?;
        let raw = match c.instance.global(def.id) {
            Some(v) => v,
            None => {
                let mut req =
                    Request::new(endpoint, isd, filtered, false, false, self.timestamp(now));
                req.large_transport = large;
                match c.server.as_deref() {
                    Some(s) => s.read(&req, def.id)?,
                    None if endpoint == 0 && cluster == access_control::ID => {
                        ClusterServer::read(&self.access_control, &req, def.id)?
                    }
                    None if cluster == descriptor::ID => {
                        descriptor::read(&self.model, endpoint, def.id, isd.fabric_index)?
                    }
                    None => return Err(Status::UNSUPPORTED_ATTRIBUTE),
                }
            }
        };
        // CORE-8.4.3.2-021: a fabric-sensitive attribute is always
        // filtered.
        let filtered = filtered || def.fabric_sensitive;
        Ok((
            // Each integer goes as the TLV type its declared type takes,
            // whatever the server built (Core A.7).
            report::shape(
                def.ty.conform(raw),
                def.ty,
                Accessing(isd.fabric_index),
                filtered,
            ),
            c.instance.data_version,
        ))
    }

    // ---- Read and Subscribe -------------------------------------------

    /// Incoming Read Request and Subscribe Request Action Processing
    /// (8.4.3.2). `Err` is the status that ends the interaction.
    #[allow(clippy::too_many_arguments)]
    fn resolve(
        &self,
        peer: &Peer<S>,
        attribute_requests: &[AttributePath],
        event_requests: &[EventPath],
        event_filters: &[EventFilter],
        fabric_filtered: bool,
        data_version_filters: &[DataVersionFilter],
        now: Instant,
    ) -> Result<Resolved, Status> {
        let isd = &peer.isd;
        let mut attributes = Vec::new();
        let mut kept: Vec<AttrTarget> = Vec::new();
        // The targets a concrete path named; the others came from a
        // wildcard.
        let mut named: Vec<(u16, u32, u32)> = Vec::new();
        for p in attribute_requests {
            // Step 1.a.
            if !paths::read_path_valid(p) {
                return Err(Status::INVALID_ACTION);
            }
            if let (Some(e), Some(c), Some(a)) = (p.endpoint, p.cluster, p.attribute) {
                // Step 1.b.
                match self.concrete_read(peer, p.node, e, c, a) {
                    Ok(target) => {
                        named.push((e, c, a));
                        kept.push(target);
                    }
                    Err(s) => attributes.push(AttributeReport::Status(AttributeStatus {
                        path: AttributePath {
                            node: p.node,
                            ..AttributePath::new(e, c, a)
                        },
                        status: StatusIB::new(s),
                    })),
                }
            } else {
                // Step 1.c, with WildcardPathFlags (CORE-8.2.1.6-005).
                let flags = Some((p.flags(), p.wildcard_filter_configuration_version));
                for target in
                    self.model
                        .expand_attribute(peer.local_node, isd.fabric_index, p, flags)
                {
                    let Some(read) = target.def.read else {
                        continue;
                    };
                    if self.access(
                        isd,
                        read,
                        RequestType::AttributeRead,
                        target.endpoint,
                        target.cluster,
                        target.def.id,
                    ) != AccessStatus::Granted
                    {
                        continue;
                    }
                    kept.push(target);
                }
            }
        }
        // Step 3.
        let mut attribute_paths = Vec::new();
        for target in kept {
            let key = (target.endpoint, target.cluster, target.def.id);
            if !attribute_paths.contains(&key) {
                attribute_paths.push(key);
            }
            let version = self
                .model
                .cluster(target.endpoint, target.cluster)
                .map(|c| c.instance.data_version);
            // Step 3.a (CORE-8.4.3.2-018).
            let matching: Vec<&DataVersionFilter> = data_version_filters
                .iter()
                .filter(|f| {
                    f.path.endpoint == Some(target.endpoint)
                        && f.path.cluster == Some(target.cluster)
                })
                .collect();
            if !matching.is_empty() && matching.iter().all(|f| Some(f.data_version) == version) {
                continue;
            }
            let path = AttributePath::new(target.endpoint, target.cluster, target.def.id);
            match self.read_value(isd, fabric_filtered, peer.large_transport, target, now) {
                Ok((data, v)) => attributes.push(AttributeReport::Data(AttributeData {
                    data_version: Some(v),
                    path,
                    data,
                })),
                // A cluster that refuses the requester beyond the ACL (such
                // as one accessible only on some fabrics) is left out of a
                // wildcard expansion, as an ACL refusal is (step 1.c).
                Err(Status::UNSUPPORTED_ACCESS) if !named.contains(&key) => {}
                Err(s) => attributes.push(AttributeReport::Status(AttributeStatus {
                    path,
                    status: StatusIB::new(s),
                })),
            }
        }
        // Step 4.
        let mut events = Vec::new();
        let mut event_paths: Vec<SubEventPath> = Vec::new();
        for p in event_requests {
            let urgent = p.is_urgent == Some(true);
            if let (Some(e), Some(c), Some(id)) = (p.endpoint, p.cluster, p.event) {
                match self.concrete_event(peer, p) {
                    Ok(()) => event_paths.push(SubEventPath {
                        endpoint: e,
                        cluster: c,
                        event: id,
                        urgent,
                    }),
                    Err(s) => events.push(EventReport::Status(EventStatus {
                        path: EventPath {
                            node: p.node,
                            ..EventPath::new(e, c, id)
                        },
                        status: StatusIB::new(s),
                    })),
                }
            } else if !paths::event_path_valid(p) {
                return Err(Status::INVALID_ACTION);
            } else {
                for (e, c, d) in self
                    .model
                    .expand_event(peer.local_node, isd.fabric_index, p)
                {
                    if self.access(isd, d.read, RequestType::EventRead, e, c, d.id)
                        != AccessStatus::Granted
                    {
                        continue;
                    }
                    event_paths.push(SubEventPath {
                        endpoint: e,
                        cluster: c,
                        event: d.id,
                        urgent,
                    });
                }
            }
        }
        // Step 6.
        let min = event_filters
            .iter()
            .filter(|f| paths::node_ok(f.node, peer.local_node))
            .map(|f| f.event_min)
            .max()
            .unwrap_or(0);
        if !event_paths.is_empty() {
            let accessing = Accessing(isd.fabric_index);
            for r in self.events.records() {
                if r.number < min || !r.visible_to(accessing) || !matches_event(&event_paths, r) {
                    continue;
                }
                events.push(EventReport::Data(r.to_ib()));
            }
        }
        Ok(Resolved {
            attributes,
            events,
            attribute_paths,
            event_paths,
            next_event: self.events.next_number(),
        })
    }

    /// Step 1.b of 8.4.3.2 for one concrete attribute path.
    fn concrete_read(
        &self,
        peer: &Peer<S>,
        node: Option<u64>,
        e: u16,
        c: u32,
        a: u32,
    ) -> Result<AttrTarget, Status> {
        let isd = &peer.isd;
        // i. View first.
        if let Some(s) = self
            .access(isd, Privilege::View, RequestType::AttributeRead, e, c, a)
            .status()
        {
            return Err(s);
        }
        // ii. Existence.
        let target = self
            .model
            .attribute_target(peer.local_node, peer.isd.fabric_index, node, e, c, a)
            .map_err(|m| missing_status(m, Status::UNSUPPORTED_ATTRIBUTE))?;
        let Some(read) = target.def.read else {
            return Err(Status::UNSUPPORTED_READ);
        };
        // iii. The attribute's own privilege.
        if let Some(s) = self
            .access(isd, read, RequestType::AttributeRead, e, c, a)
            .status()
        {
            return Err(s);
        }
        Ok(target)
    }

    /// Step 4.a of 8.4.3.2 for one concrete event path.
    fn concrete_event(&self, peer: &Peer<S>, p: &EventPath) -> Result<(), Status> {
        let isd = &peer.isd;
        let (e, c, id) = (
            p.endpoint.unwrap_or(0),
            p.cluster.unwrap_or(0),
            p.event.unwrap_or(0),
        );
        if let Some(s) = self
            .access(isd, Privilege::View, RequestType::EventRead, e, c, id)
            .status()
        {
            return Err(s);
        }
        let def = self
            .model
            .event_target(peer.local_node, peer.isd.fabric_index, p)
            .map_err(|m| missing_status(m, Status::UNSUPPORTED_EVENT))?;
        if let Some(s) = self
            .access(isd, def.read, RequestType::EventRead, e, c, id)
            .status()
        {
            return Err(s);
        }
        Ok(())
    }

    fn read(
        &mut self,
        t: &mut dyn Transport<X, S>,
        x: X,
        peer: &Peer<S>,
        r: ReadRequest,
        now: Instant,
    ) {
        let fabric = peer.isd.fabric_index;
        let resolved = self.resolve(
            peer,
            &r.attribute_requests,
            &r.event_requests,
            &r.event_filters,
            r.fabric_filtered,
            &r.data_version_filters,
            now,
        );
        let res = match resolved {
            Ok(res) => res,
            Err(s) => return self.fail(t, x, peer, s),
        };
        // CORE-8.4.3.3-003: SuppressResponse on the Read's report.
        let chunks = report::pack_report(res.attributes, res.events, t.max_payload(x), None, true);
        if chunks.len() > 1 {
            let busy = self
                .exchanges
                .values()
                .filter(|p| matches!(p, Pending::Report { kind: ReportKind::Read { fabric: f }, .. } if *f == fabric))
                .count();
            if busy >= self.config.reads_per_fabric {
                // CORE-8.2.5.3-006.
                return self.fail(t, x, peer, Status::BUSY);
            }
        }
        self.send_chunks(t, x, peer.session, ReportKind::Read { fabric }, chunks);
    }

    fn subscribe(
        &mut self,
        t: &mut dyn Transport<X, S>,
        x: X,
        peer: &Peer<S>,
        r: SubscribeRequest,
        now: Instant,
    ) {
        let fabric = peer.isd.fabric_index;
        // CORE-8.5.2.3-001.
        if !r.keep_subscriptions {
            let ids: Vec<u32> = self
                .subscriptions
                .iter()
                .filter(|(_, s)| s.isd.fabric_index == fabric && s.peer_node == peer.peer_node)
                .map(|(i, _)| *i)
                .collect();
            for id in ids {
                self.end_subscription(id, SubscriptionEndReason::Replaced);
            }
        }
        // CORE-8.2.5.3-005, -006: more paths than this node supports, past
        // the guaranteed three, or no room for another subscription.
        if r.attribute_requests.len() + r.event_requests.len() > self.config.paths_per_subscription
        {
            return self.fail(t, x, peer, Status::PATHS_EXHAUSTED);
        }
        if self
            .subscriptions
            .values()
            .filter(|s| s.isd.fabric_index == fabric)
            .count()
            >= self.config.subscriptions_per_fabric
        {
            return self.fail(t, x, peer, Status::RESOURCE_EXHAUSTED);
        }
        let resolved = self.resolve(
            peer,
            &r.attribute_requests,
            &r.event_requests,
            &r.event_filters,
            r.fabric_filtered,
            &r.data_version_filters,
            now,
        );
        let res = match resolved {
            Ok(res) => res,
            Err(s) => return self.fail(t, x, peer, s),
        };
        // Step 7.a, 7.b (CORE-8.4.3.2-039, -040).
        if (res.attribute_paths.is_empty() && res.event_paths.is_empty())
            || r.min_interval_floor > r.max_interval_ceiling
        {
            return self.fail(t, x, peer, Status::INVALID_ACTION);
        }
        // Step 7.c: an ID unique among this node's subscriptions
        // (CORE-8.4.3.2-041, CORE-8.5-003).
        let id = loop {
            let id = self.next_subscription;
            self.next_subscription = self.next_subscription.wrapping_add(1);
            if !self.subscriptions.contains_key(&id) {
                break id;
            }
        };
        let mut attribute_paths = res.attribute_paths;
        attribute_paths.sort_unstable();
        // Wildcard paths naming this node, kept for endpoints added later.
        let attribute_wildcards = r
            .attribute_requests
            .iter()
            .filter(|p| p.is_wildcard() && paths::node_ok(p.node, peer.local_node))
            .map(|p| {
                let flags = self
                    .model
                    .wildcard_flags(p.flags(), p.wildcard_filter_configuration_version);
                (AttributePath { node: None, ..*p }, flags)
            })
            .collect();
        let event_wildcards = r
            .event_requests
            .iter()
            .filter(|p| p.is_wildcard() && paths::node_ok(p.node, peer.local_node))
            .map(|p| EventPath { node: None, ..*p })
            .collect();
        // CORE-8.5.3.4-001: the error-free existent paths.
        let sub = Subscription {
            session: peer.session,
            isd: peer.isd.clone(),
            peer_node: peer.peer_node,
            fabric_filtered: r.fabric_filtered,
            large_transport: peer.large_transport,
            attributes: attribute_paths,
            events: res.event_paths,
            attribute_wildcards,
            event_wildcards,
            min_interval: Duration::ZERO,
            max_interval: Duration::ZERO,
            requested: (r.min_interval_floor, r.max_interval_ceiling),
            active: false,
            last_report: now,
            dirty: BTreeSet::new(),
            urgent: false,
            next_event: res.next_event,
            in_flight_events: res.next_event,
            in_flight: None,
            priming: Some(x),
        };
        self.subscriptions.insert(id, sub);
        // CORE-8.4.3.3-004: SuppressResponse false in a Subscribe
        // transaction.
        let chunks = report::pack_report(
            res.attributes,
            res.events,
            t.max_payload(x),
            Some(id),
            false,
        );
        self.send_chunks(t, x, peer.session, ReportKind::Priming(id), chunks);
    }

    /// Sends the next chunk of a report and waits for its StatusResponse.
    fn send_chunks(
        &mut self,
        t: &mut dyn Transport<X, S>,
        x: X,
        session: S,
        kind: ReportKind,
        mut chunks: VecDeque<ReportData>,
    ) {
        let first = chunks.pop_front().expect("at least one chunk");
        if self.send(t, x, &first).is_err() {
            if let ReportKind::Priming(id) | ReportKind::Subscription(id) = kind {
                self.end_subscription(id, SubscriptionEndReason::ReportFailed);
            }
            t.close(x);
            return;
        }
        if first.suppress_response {
            // Nothing answers it: the transaction is complete.
            if let ReportKind::Subscription(id) = kind
                && let Some(s) = self.subscriptions.get_mut(&id)
            {
                s.in_flight = None;
            }
            t.close(x);
            return;
        }
        self.exchanges.insert(
            x,
            Pending::Report {
                session,
                kind,
                chunks,
            },
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn report_status(
        &mut self,
        t: &mut dyn Transport<X, S>,
        x: X,
        session: S,
        kind: ReportKind,
        chunks: VecDeque<ReportData>,
        status: Status,
        now: Instant,
    ) {
        if !status.is_success() {
            // CORE-8.5-014, CORE-8.3.1.3-002.
            if let ReportKind::Priming(id) | ReportKind::Subscription(id) = kind {
                self.end_subscription(id, SubscriptionEndReason::SubscriberStatus(status));
            }
            t.close(x);
            return;
        }
        if !chunks.is_empty() {
            return self.send_chunks(t, x, session, kind, chunks);
        }
        match kind {
            ReportKind::Read { .. } => t.close(x),
            ReportKind::Priming(id) => {
                let limit = self.config.max_interval_limit;
                let Some(s) = self.subscriptions.get_mut(&id) else {
                    t.close(x);
                    return;
                };
                // CORE-8.5.3.2-004, -005: floor ≤ MaxInterval ≤
                // max(limit, ceiling).
                let (floor, ceiling) = s.requested;
                let preferred = self.config.preferred_max_interval;
                let max_interval = ceiling.max(floor).max(preferred).min(limit.max(ceiling));
                let sent = t.send(
                    x,
                    Opcode::SubscribeResponse,
                    SubscribeResponse {
                        subscription_id: id,
                        max_interval,
                    }
                    .encode(),
                );
                t.close(x);
                if sent.is_err() {
                    self.end_subscription(id, SubscriptionEndReason::ReportFailed);
                    return;
                }
                // CORE-8.5.3.2-006: active with the floor and MaxInterval.
                s.active = true;
                s.priming = None;
                s.min_interval = Duration::from_secs(floor.into());
                s.max_interval = Duration::from_secs(max_interval.into());
                s.last_report = now;
                let change = SubscriptionChange {
                    id,
                    session: s.session,
                    fabric_index: s.isd.fabric_index,
                    peer_node: s.peer_node,
                    kind: SubscriptionChangeKind::Active { max_interval },
                };
                if let Some(log) = &mut self.subscription_changes {
                    log.push(change);
                }
                self.notices
                    .push(Notice::SubscriptionActive { id, max_interval });
            }
            ReportKind::Subscription(id) => {
                if let Some(s) = self.subscriptions.get_mut(&id) {
                    s.in_flight = None;
                }
                t.close(x);
            }
        }
    }

    /// Starts a Report transaction on a new exchange (CORE-8.5-002).
    fn start_report(&mut self, t: &mut dyn Transport<X, S>, id: u32, now: Instant) {
        let Some(s) = self.subscriptions.get(&id) else {
            return;
        };
        let to = t.preferred_session(s.session);
        if to != s.session {
            self.rehome(id, to);
        }
        let Some(s) = self.subscriptions.get_mut(&id) else {
            return;
        };
        let Some(x) = t.open(s.session) else {
            self.end_subscription(id, SubscriptionEndReason::SessionClosed);
            return;
        };
        let dirty = std::mem::take(&mut s.dirty);
        s.urgent = false;
        s.last_report = now;
        s.in_flight = Some(x);
        let isd = s.isd.clone();
        let filtered = s.fabric_filtered;
        let large = s.large_transport;
        let event_paths = s.events.clone();
        let from = s.next_event;
        s.in_flight_events = from;
        let session = s.session;
        // Access is checked again for each report: data the subscriber
        // may no longer see is left out.
        let mut attributes = Vec::new();
        for (e, c, a) in dirty {
            let Ok(target) = self
                .model
                .attribute_target(None, isd.fabric_index, None, e, c, a)
            else {
                continue;
            };
            let Some(read) = target.def.read else {
                continue;
            };
            if self.access(&isd, read, RequestType::AttributeRead, e, c, a) != AccessStatus::Granted
            {
                continue;
            }
            let path = AttributePath::new(e, c, a);
            match self.read_value(&isd, filtered, large, target, now) {
                Ok((data, v)) => attributes.push(AttributeReport::Data(AttributeData {
                    data_version: Some(v),
                    path,
                    data,
                })),
                // Refused by the cluster itself: left out, as above.
                Err(Status::UNSUPPORTED_ACCESS) => {}
                Err(st) => attributes.push(AttributeReport::Status(AttributeStatus {
                    path,
                    status: StatusIB::new(st),
                })),
            }
        }
        // CORE-8.5-009: queued events in order.
        let accessing = Accessing(isd.fabric_index);
        let mut events = Vec::new();
        for r in self.events.since(from) {
            if !r.visible_to(accessing)
                || !matches_event(&event_paths, r)
                || !self.model.visible(r.endpoint, isd.fabric_index)
            {
                continue;
            }
            let Some(def) = self
                .model
                .cluster(r.endpoint, r.cluster)
                .and_then(|c| c.instance.def.event(r.event))
            else {
                continue;
            };
            if self.access(
                &isd,
                def.read,
                RequestType::EventRead,
                r.endpoint,
                r.cluster,
                r.event,
            ) != AccessStatus::Granted
            {
                continue;
            }
            events.push(EventReport::Data(r.to_ib()));
        }
        let next = self.events.next_number();
        if let Some(s) = self.subscriptions.get_mut(&id) {
            s.next_event = next;
        }
        // An empty report MAY suppress its response (8.4.3.3 item 4).
        let empty = attributes.is_empty() && events.is_empty();
        let chunks = report::pack_report(attributes, events, t.max_payload(x), Some(id), empty);
        self.send_chunks(t, x, session, ReportKind::Subscription(id), chunks);
    }

    // ---- Write ---------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    fn write(
        &mut self,
        t: &mut dyn Transport<X, S>,
        x: X,
        peer: &Peer<S>,
        r: WriteRequest,
        timed: bool,
        earlier: Option<Box<crate::acl::AccessControl>>,
        now: Instant,
    ) {
        let group = peer.group.is_some();
        let continuing = earlier.is_some();
        // The paths of one Write action are checked against the access
        // control state as the action began: a write that clears the ACL
        // and appends its entries (one of the list patterns of 10.6.4.3.1,
        // recommended there for the ACL) is not cut short by its own first
        // step. See the development notes.
        let acl = earlier.unwrap_or_else(|| Box::new(self.access_control.state.clone()));
        // CORE-8.7.2.3-004: TimedRequest outside a Timed transaction.
        if r.timed_request && !timed {
            return self.fail(t, x, peer, Status::TIMED_REQUEST_MISMATCH);
        }
        // CORE-10.7.6.2-004: a Timed Write is not chunked.
        if timed && r.more_chunked_messages {
            return self.fail(t, x, peer, Status::INVALID_ACTION);
        }
        if !continuing && r.more_chunked_messages {
            let busy = self
                .exchanges
                .values()
                .filter(|p| matches!(p, Pending::WriteChunks { .. }))
                .count();
            if busy >= self.config.writes_in_progress {
                // CORE-8.7.2.3-001.
                return self.fail(t, x, peer, Status::BUSY);
            }
        }
        // Tag compression is resolved first, and every path is checked
        // against the valid paths before any is processed, so an invalid
        // request changes nothing (CORE-8.7.3.2-003).
        let mut tracker = AttributePathTracker::new();
        let mut items = Vec::with_capacity(r.write_requests.len());
        for d in r.write_requests {
            let compressed = d.path.enable_tag_compression;
            let path = tracker.resolve(d.path);
            let version = tracker.resolve_version(compressed, d.data_version);
            if !paths::write_path_valid(&path, group) {
                return self.fail(t, x, peer, Status::INVALID_ACTION);
            }
            items.push(AttributeData {
                path,
                data_version: version,
                data: d.data,
            });
        }
        let mut statuses = Vec::new();
        self.write_acl = Some(acl);
        for d in items {
            self.write_path(peer, d, timed, now, &mut statuses);
        }
        let acl = self.write_acl.take().expect("set above");
        if group {
            return;
        }
        // CORE-8.7.2.3-005; every chunk is answered (CORE-10.7.6.2-003).
        if !r.suppress_response || r.more_chunked_messages {
            let sent = self.send(
                t,
                x,
                &WriteResponse {
                    write_responses: statuses,
                },
            );
            if sent.is_ok() && r.more_chunked_messages {
                self.exchanges.insert(
                    x,
                    Pending::WriteChunks {
                        session: peer.session,
                        acl,
                    },
                );
                return;
            }
        }
        t.close(x);
    }

    /// 8.7.3.2 step 2 for one AttributeDataIB.
    fn write_path(
        &mut self,
        peer: &Peer<S>,
        d: AttributeData,
        timed: bool,
        now: Instant,
        out: &mut Vec<AttributeStatus>,
    ) {
        let isd = &peer.isd;
        let (c, a) = (
            d.path.cluster.expect("valid"),
            d.path.attribute.expect("valid"),
        );
        if let (Some(e), None) = (d.path.endpoint, peer.group) {
            // Step 2.b: a concrete path.
            let path = AttributePath {
                list_append: d.path.list_append,
                node: d.path.node,
                ..AttributePath::new(e, c, a)
            };
            match self.concrete_write(peer, d.path.node, e, c, a, d.data_version, timed) {
                Ok(target) => {
                    let status =
                        self.write_data(peer, target, d.path.list_append, d.data, timed, now);
                    out.push(AttributeStatus { path, status });
                }
                Err(s) => out.push(AttributeStatus {
                    path,
                    status: StatusIB::new(s),
                }),
            }
            return;
        }
        // Step 2.c: a wildcard or group path; failures are silent.
        let group = peer.group.map(|g| (isd.fabric_index, g));
        for e in self
            .model
            .expand_endpoints(peer.isd.fabric_index, d.path.endpoint, group, c)
        {
            let Ok(target) = self.model.attribute_target(
                peer.local_node,
                peer.isd.fabric_index,
                d.path.node,
                e,
                c,
                a,
            ) else {
                continue;
            };
            let writable = self
                .model
                .cluster(e, c)
                .is_some_and(|cl| cl.instance.writable.contains(&a));
            let Some(write) = target.def.write.filter(|_| writable) else {
                continue;
            };
            if self.access(isd, write, RequestType::AttributeWrite, e, c, a)
                != AccessStatus::Granted
            {
                continue;
            }
            if target.def.timed && !timed {
                continue;
            }
            let status =
                self.write_data(peer, target, d.path.list_append, d.data.clone(), timed, now);
            let path = AttributePath {
                list_append: d.path.list_append,
                ..AttributePath::new(e, c, a)
            };
            out.push(AttributeStatus { path, status });
        }
    }

    /// Steps 2.b.i to vi of 8.7.3.2.
    #[allow(clippy::too_many_arguments)]
    fn concrete_write(
        &self,
        peer: &Peer<S>,
        node: Option<u64>,
        e: u16,
        c: u32,
        a: u32,
        data_version: Option<u32>,
        timed: bool,
    ) -> Result<AttrTarget, Status> {
        let isd = &peer.isd;
        if let Some(s) = self
            .access(isd, Privilege::View, RequestType::AttributeWrite, e, c, a)
            .status()
        {
            return Err(s);
        }
        let target = self
            .model
            .attribute_target(peer.local_node, peer.isd.fabric_index, node, e, c, a)
            .map_err(|m| missing_status(m, Status::UNSUPPORTED_ATTRIBUTE))?;
        let writable = self
            .model
            .cluster(e, c)
            .is_some_and(|cl| cl.instance.writable.contains(&a));
        let Some(write) = target.def.write.filter(|_| writable) else {
            return Err(Status::UNSUPPORTED_WRITE);
        };
        if let Some(s) = self
            .access(isd, write, RequestType::AttributeWrite, e, c, a)
            .status()
        {
            return Err(s);
        }
        if target.def.timed && !timed {
            return Err(Status::NEEDS_TIMED_INTERACTION);
        }
        if target.def.fabric_scoped && isd.fabric_index == 0 {
            return Err(Status::UNSUPPORTED_ACCESS);
        }
        let version = self.model.cluster(e, c).map(|cl| cl.instance.data_version);
        if data_version.is_some() && data_version != version {
            return Err(Status::DATA_VERSION_MISMATCH);
        }
        Ok(target)
    }

    /// Write Path Data Process (8.7.3.3).
    fn write_data(
        &mut self,
        peer: &Peer<S>,
        target: AttrTarget,
        append: bool,
        mut data: Value,
        timed: bool,
        now: Instant,
    ) -> StatusIB {
        let AttrTarget {
            endpoint,
            cluster,
            def,
        } = target;
        let accessing = Accessing(peer.isd.fabric_index);
        let Some(c) = self.model.cluster(endpoint, cluster) else {
            return StatusIB::new(Status::UNSUPPORTED_CLUSTER);
        };
        // CORE-8.7.3.3-001: fabric-scoped entries are the accessing
        // fabric's; the FabricIndex a client sends is replaced, or supplied
        // when omitted (7.19.1.9), before the data is checked.
        if def.fabric_scoped {
            match (&mut data, append) {
                (Value::Array(items), false) => items
                    .iter_mut()
                    .for_each(|e| fabric::load_accessing(&mut e.value, accessing)),
                (v, true) => fabric::load_accessing(v, accessing),
                _ => {}
            }
        }
        let check = Check { ctx: &c.instance };
        // CORE-8.9.2.8-008, -011, -012: REPLACE carries the attribute's
        // type, ADD an entry's; ADD needs a list (CORE-8.9.2.8-010).
        let checked = if append {
            match def.ty.kind {
                Kind::List(entry) => entry.validate(&data, &check),
                _ => return StatusIB::new(Status::INVALID_ACTION),
            }
        } else {
            def.ty.validate(&data, &check)
        };
        if let Err(i) = checked {
            return StatusIB::new(invalid_status(&i));
        }
        let op = if append {
            WriteOp::Append(data)
        } else {
            WriteOp::Replace(data)
        };
        let ts = self.timestamp(now);
        let isd = peer.isd.clone();
        let group = peer.group.is_some();
        let Some(server) = self.server(endpoint, cluster) else {
            return StatusIB::new(Status::UNSUPPORTED_WRITE);
        };
        let mut req = Request::new(endpoint, &isd, true, timed, group, ts);
        req.session = peer.context.clone();
        req.large_transport = peer.large_transport;
        let r = server.write(&mut req, def.id, op);
        let deferred = req.change_deferred();
        let (events, mut changed) = req.take();
        if r.is_ok() && !deferred {
            // CORE-8.7.3.3-004. A write whose data changes later, when the
            // thing it stands for applies it, changes nothing now: the
            // data version moves only on a change of data (7.10.3).
            changed.push((endpoint, cluster, def.id));
        }
        self.effects(events, changed);
        match r {
            Ok(()) => StatusIB::new(Status::SUCCESS),
            Err(s) => s,
        }
    }

    // ---- Invoke --------------------------------------------------------

    fn invoke(
        &mut self,
        t: &mut dyn Transport<X, S>,
        x: X,
        peer: &Peer<S>,
        r: InvokeRequest,
        timed: bool,
        now: Instant,
    ) {
        let group = peer.group.is_some();
        // CORE-8.8.2.3-003.
        if r.timed_request && !timed {
            return self.fail(t, x, peer, Status::TIMED_REQUEST_MISMATCH);
        }
        let n = r.invoke_requests.len();
        // CORE-8.8.2.3-004.
        if n == 0 || n > usize::from(self.config.max_paths_per_invoke) {
            return self.fail(t, x, peer, Status::INVALID_ACTION);
        }
        if r.invoke_requests
            .iter()
            .any(|c| !paths::command_path_valid(&c.path, group))
        {
            return self.fail(t, x, peer, Status::INVALID_ACTION);
        }
        if n > 1 {
            // CORE-8.8.2.2-004, CORE-8.9.4.3-001: concrete, unique paths
            // with unique CommandRefs.
            let mut seen_paths = BTreeSet::new();
            let mut seen_refs = BTreeSet::new();
            for c in &r.invoke_requests {
                let ok = c.path.endpoint.is_some()
                    && !group
                    && seen_paths.insert((c.path.endpoint, c.path.cluster, c.path.command))
                    && c.command_ref.is_some_and(|cr| seen_refs.insert(cr));
                if !ok {
                    return self.fail(t, x, peer, Status::INVALID_ACTION);
                }
            }
        }
        // CORE-8.8.2.3-030: executed in the order conveyed.
        let mut responses = Vec::new();
        for c in r.invoke_requests {
            // CORE-8.9.4.3-003, -004, CORE-8.9.5.1-003, -004: CommandRef
            // echoed when given, absent when not.
            let fields = c.fields.unwrap_or(Value::Structure(Vec::new()));
            self.invoke_path(
                peer,
                &c.path,
                &fields,
                c.command_ref,
                timed,
                now,
                &mut responses,
            );
        }
        // Invoke Response Generation (8.8.3.2).
        if group {
            return;
        }
        let waiting: Vec<u32> = responses
            .iter()
            .filter_map(|s| match s {
                Slot::Waiting { ticket, .. } => Some(*ticket),
                Slot::Done(_) => None,
            })
            .collect();
        if !waiting.is_empty() {
            // The exchange stays open until the last deferred command is
            // completed; the message layer acknowledges the request.
            for k in waiting {
                self.deferred.insert(k, x);
            }
            self.exchanges.insert(
                x,
                Pending::Invoke {
                    session: peer.session,
                    slots: responses,
                    n,
                    suppress: r.suppress_response,
                },
            );
            return;
        }
        let responses = responses
            .into_iter()
            .filter_map(|s| match s {
                Slot::Done(r) => Some(r),
                Slot::Waiting { .. } => None,
            })
            .collect();
        self.respond_invoke(t, x, peer.session, responses, n, r.suppress_response);
    }

    /// Sends the InvokeResponse of a request whose commands are done.
    fn respond_invoke(
        &mut self,
        t: &mut dyn Transport<X, S>,
        x: X,
        session: S,
        responses: Vec<InvokeResponse>,
        n: usize,
        suppress: bool,
    ) {
        let has_data = responses
            .iter()
            .any(|r| matches!(r, InvokeResponse::Command(_)));
        if suppress && !has_data {
            t.close(x);
            return;
        }
        let mut chunks = report::pack_invoke(responses, t.max_payload(x), n == 1, suppress);
        let first = chunks.pop_front().expect("one message");
        if self.send(t, x, &first).is_ok() && !chunks.is_empty() {
            self.exchanges
                .insert(x, Pending::InvokeChunks { session, chunks });
            return;
        }
        t.close(x);
    }

    /// Completes a command its server deferred ([`Invoked::Deferred`])
    /// with its outcome; the InvokeResponse goes when every command of the
    /// request is done. Returns false when the ticket names nothing
    /// waiting: a group command, or one whose exchange or session ended.
    pub fn complete_invoke(
        &mut self,
        t: &mut dyn Transport<X, S>,
        ticket: u32,
        outcome: Invoked,
    ) -> bool {
        let Some(x) = self.deferred.remove(&ticket) else {
            return false;
        };
        let Some(Pending::Invoke {
            session,
            mut slots,
            n,
            suppress,
        }) = self.exchanges.remove(&x)
        else {
            return false;
        };
        let Some(i) = slots
            .iter()
            .position(|s| matches!(s, Slot::Waiting { ticket: k, .. } if *k == ticket))
        else {
            self.exchanges.insert(
                x,
                Pending::Invoke {
                    session,
                    slots,
                    n,
                    suppress,
                },
            );
            return false;
        };
        if let Slot::Waiting {
            endpoint,
            cluster,
            def,
            cref,
            ..
        } = slots[i]
        {
            let outcome = match outcome {
                Invoked::Deferred => Invoked::Status(StatusIB::new(Status::FAILURE)),
                o => o,
            };
            slots[i] = Slot::Done(self.respond(endpoint, cluster, def, cref, outcome));
        }
        if slots.iter().any(|s| matches!(s, Slot::Waiting { .. })) {
            self.exchanges.insert(
                x,
                Pending::Invoke {
                    session,
                    slots,
                    n,
                    suppress,
                },
            );
            return true;
        }
        let responses = slots
            .into_iter()
            .filter_map(|s| match s {
                Slot::Done(r) => Some(r),
                Slot::Waiting { .. } => None,
            })
            .collect();
        self.respond_invoke(t, x, session, responses, n, suppress);
        true
    }

    /// The commands deferred and not yet completed.
    pub fn deferred_invokes(&self) -> usize {
        self.deferred.len()
    }

    #[allow(clippy::too_many_arguments)]
    fn invoke_path(
        &mut self,
        peer: &Peer<S>,
        p: &CommandPath,
        fields: &Value,
        cref: Option<u16>,
        timed: bool,
        now: Instant,
        out: &mut Vec<Slot>,
    ) {
        let (c, id) = (p.cluster.expect("valid"), p.command.expect("valid"));
        if let (Some(e), None) = (p.endpoint, peer.group) {
            // Step 5.b; a failure names the path processed
            // (CORE-8.8.2.3-008).
            match self.concrete_invoke(peer, e, c, id, timed) {
                Ok(def) => out.push(self.execute(peer, e, c, def, fields, cref, timed, now)),
                Err(s) => out.push(Slot::Done(InvokeResponse::Status(CommandStatus {
                    path: CommandPath::new(e, c, id),
                    status: StatusIB::new(s),
                    command_ref: cref,
                }))),
            }
            return;
        }
        // Step 5.c: a wildcard or group path; failures are silent.
        let isd = &peer.isd;
        let group = peer.group.map(|g| (isd.fabric_index, g));
        for e in self
            .model
            .expand_endpoints(peer.isd.fabric_index, p.endpoint, group, c)
        {
            let Ok(def) =
                self.model
                    .command_target(peer.local_node, peer.isd.fabric_index, e, c, id)
            else {
                continue;
            };
            let invoke = def.invoke.unwrap_or(Privilege::Operate);
            let allowed = self.access(isd, invoke, RequestType::CommandInvoke, e, c, id)
                == AccessStatus::Granted;
            if let Some(g) = peer.group {
                self.group_invokes.push(GroupInvoke {
                    group: g,
                    endpoint: e,
                    cluster: c,
                    command: id,
                    allowed,
                });
            }
            if !allowed
                || (def.large && !peer.large_transport)
                || (def.fabric_scoped && isd.fabric_index == 0)
                || (def.timed && !timed)
            {
                continue;
            }
            out.push(self.execute(peer, e, c, def, fields, cref, timed, now));
        }
    }

    /// Steps 5.b.i to vi of 8.8.2.3.
    fn concrete_invoke(
        &self,
        peer: &Peer<S>,
        e: u16,
        c: u32,
        id: u32,
        timed: bool,
    ) -> Result<&'static CommandDef, Status> {
        let isd = &peer.isd;
        if let Some(s) = self
            .access(
                isd,
                Privilege::Operate,
                RequestType::CommandInvoke,
                e,
                c,
                id,
            )
            .status()
        {
            return Err(s);
        }
        let def = self
            .model
            .command_target(peer.local_node, peer.isd.fabric_index, e, c, id)
            .map_err(|m| missing_status(m, Status::UNSUPPORTED_COMMAND))?;
        let invoke = def.invoke.unwrap_or(Privilege::Operate);
        if let Some(s) = self
            .access(isd, invoke, RequestType::CommandInvoke, e, c, id)
            .status()
        {
            return Err(s);
        }
        if def.large && !peer.large_transport {
            return Err(Status::INVALID_TRANSPORT_TYPE);
        }
        if def.fabric_scoped && isd.fabric_index == 0 {
            return Err(Status::UNSUPPORTED_ACCESS);
        }
        if def.timed && !timed {
            return Err(Status::NEEDS_TIMED_INTERACTION);
        }
        Ok(def)
    }

    /// Invoke Execution (8.8.2.3).
    #[allow(clippy::too_many_arguments)]
    fn execute(
        &mut self,
        peer: &Peer<S>,
        e: u16,
        c: u32,
        def: &'static CommandDef,
        fields: &Value,
        cref: Option<u16>,
        timed: bool,
        now: Instant,
    ) -> Slot {
        let path = CommandPath::new(e, c, def.id);
        let status = |s: Status| {
            Slot::Done(InvokeResponse::Status(CommandStatus {
                path,
                status: StatusIB::new(s),
                command_ref: cref,
            }))
        };
        let Some(cl) = self.model.cluster(e, c) else {
            return status(Status::UNSUPPORTED_CLUSTER);
        };
        // CORE-8.8.2.3-026, -027.
        if let Err(i) = validate_fields(def.fields, fields, &Check { ctx: &cl.instance }) {
            return status(match i {
                Invalid::Constraint(_) => Status::CONSTRAINT_ERROR,
                _ => Status::INVALID_COMMAND,
            });
        }
        let ts = self.timestamp(now);
        let isd = peer.isd.clone();
        let group = peer.group.is_some();
        let granted = self.access_control.state.granted(&self.model, &isd, e, c);
        let ticket = self.next_ticket;
        let Some(server) = self.server(e, c) else {
            return status(Status::UNSUPPORTED_COMMAND);
        };
        let mut req = Request::new(e, &isd, true, timed, group, ts);
        req.session = peer.context.clone();
        req.large_transport = peer.large_transport;
        req.granted = granted;
        req.ticket = ticket;
        let r = server.invoke(&mut req, def.id, fields);
        let (events, changed) = req.take();
        self.effects(events, changed);
        if r == Invoked::Deferred {
            self.next_ticket = self.next_ticket.wrapping_add(1).max(1);
            return Slot::Waiting {
                ticket,
                endpoint: e,
                cluster: c,
                def,
                cref,
            };
        }
        Slot::Done(self.respond(e, c, def, cref, r))
    }

    /// The InvokeResponseIB of a command's outcome.
    fn respond(
        &self,
        e: u16,
        c: u32,
        def: &'static CommandDef,
        cref: Option<u16>,
        r: Invoked,
    ) -> InvokeResponse {
        let path = CommandPath::new(e, c, def.id);
        let status = |s: Status| {
            InvokeResponse::Status(CommandStatus {
                path,
                status: StatusIB::new(s),
                command_ref: cref,
            })
        };
        let Some(cl) = self.model.cluster(e, c) else {
            return status(Status::UNSUPPORTED_CLUSTER);
        };
        let cluster_def = cl.instance.def;
        match r {
            // CORE-8.8.2.3-028: the path up to the cluster, with the
            // response's command ID.
            Invoked::Response(id, v) => {
                // A response the request's definition does not name, or
                // whose fields do not fit it, is an error with no
                // well-defined status: FAILURE (CORE-8.3.1.2-008).
                let v = match cluster_def.response(id) {
                    // Each integer as the TLV type its declared type takes
                    // (Core A.7).
                    Some(r) => crate::model::types::conform_fields(r.fields, v),
                    None => v,
                };
                let fits = def.response == Response::Command(id)
                    && cluster_def.response(id).is_some_and(|r| {
                        validate_fields(r.fields, &v, &Check { ctx: &cl.instance }).is_ok()
                    });
                if !fits {
                    return status(Status::FAILURE);
                }
                InvokeResponse::Command(CommandData {
                    path: CommandPath::new(e, c, id),
                    fields: Some(v),
                    command_ref: cref,
                })
            }
            // CORE-8.8.2.3-029.
            Invoked::Status(s) => InvokeResponse::Status(CommandStatus {
                path,
                status: s,
                command_ref: cref,
            }),
            Invoked::Deferred => status(Status::FAILURE),
        }
    }
}

fn matches_event(paths: &[SubEventPath], r: &EventRecord) -> bool {
    paths
        .iter()
        .any(|p| p.endpoint == r.endpoint && p.cluster == r.cluster && p.event == r.event)
}
