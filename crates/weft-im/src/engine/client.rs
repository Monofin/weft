//! The initiator side of the interactions: Read, Subscribe (as
//! subscriber), Write and Invoke, with Timed transactions and chunking.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use crate::ib::{
    AttributeData, AttributeReport, AttributeStatus, CommandData, CommandStatus, EventReport,
    EventReportTracker, InvokeResponse,
};
use crate::message::{
    ActionMessage, InvokeRequest, Message, Opcode, ReadRequest, ReportData, StatusResponse,
    SubscribeRequest, TimedRequest, WriteRequest,
};
use crate::path::{AttributePath, AttributePathTracker};
use crate::status::{Status, StatusIB};

use super::{Handle, Peer, SendFailed, Transport};

/// A handle for an interaction this node started.
pub type Interaction = u32;

/// What the client tells its user.
#[derive(Clone, Debug, PartialEq)]
pub enum ClientEvent {
    /// Report data: of a Read, of priming, or of an active subscription.
    Report {
        /// The interaction, for a Read or priming.
        interaction: Option<Interaction>,
        /// The subscription, for a Subscribe.
        subscription: Option<u32>,
        /// Attribute reports, paths resolved.
        attributes: Vec<AttributeReport>,
        /// Event reports, resolved.
        events: Vec<EventReport>,
        /// More chunks of the same Report Data action follow: a client
        /// that acts on a whole report waits for one with this unset
        /// (CORE-9.2.11-006).
        more: bool,
    },
    /// A Read completed.
    ReadDone(Interaction),
    /// A subscription became active (CORE-8.5.3.3-001).
    SubscriptionActive {
        /// The interaction that requested it.
        interaction: Interaction,
        /// Its SubscriptionId.
        id: u32,
        /// The negotiated max interval in seconds.
        max_interval: u16,
    },
    /// A subscription ended.
    SubscriptionEnded(u32),
    /// Write statuses, per chunk. An error on a list write does not mean
    /// the list is unchanged: the chunks and entries before it may have
    /// applied (CORE-10.6.4.3.1-010). The client keeps no copy of any
    /// attribute to assume otherwise; re-read the list to learn it.
    WriteStatuses(Interaction, Vec<AttributeStatus>),
    /// A Write completed.
    WriteDone(Interaction),
    /// One invoke response, in order (CORE-8.8.3.3-001).
    InvokeResponse(Interaction, InvokeResponse),
    /// An Invoke completed.
    InvokeDone(Interaction),
    /// An interaction ended with an error status from the peer
    /// (CORE-8.3.1.3-003), or `None` when the exchange failed.
    Failed(Interaction, Option<Status>),
}

/// One command of an invoke, with the response command it expects.
#[derive(Clone, Debug, PartialEq)]
pub struct Command {
    /// The request.
    pub data: CommandData,
    /// The response command ID the cluster defines, or `None` for a
    /// status response.
    pub response: Option<u32>,
}

enum Next {
    Write(VecDeque<WriteRequest>),
    Invoke(InvokeRequest, Vec<Command>),
}

enum State<S> {
    Read {
        session: S,
    },
    Priming {
        session: S,
        publisher: Option<u64>,
        id: Option<u32>,
    },
    /// A chunked report on an exchange the publisher opened.
    Report {
        id: u32,
    },
    Timed {
        session: S,
        next: Next,
    },
    Write {
        session: S,
        rest: VecDeque<WriteRequest>,
    },
    Invoke {
        session: S,
        commands: Vec<Command>,
        answered: Vec<bool>,
    },
}

impl<S: Copy> State<S> {
    fn session(&self) -> Option<S> {
        match self {
            Self::Read { session }
            | Self::Priming { session, .. }
            | Self::Timed { session, .. }
            | Self::Write { session, .. }
            | Self::Invoke { session, .. } => Some(*session),
            Self::Report { .. } => None,
        }
    }
}

struct Sub<S> {
    session: S,
    publisher: Option<u64>,
    max_interval: Duration,
    last: Instant,
}

/// The client side of the engine.
pub struct Client<X: Handle, S: Handle> {
    exchanges: BTreeMap<X, (Interaction, State<S>)>,
    subscriptions: BTreeMap<u32, Sub<S>>,
    next: Interaction,
    events: Vec<ClientEvent>,
}

impl<X: Handle, S: Handle> Default for Client<X, S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<X: Handle, S: Handle> Client<X, S> {
    /// A client with nothing in progress.
    pub fn new() -> Self {
        Self {
            exchanges: BTreeMap::new(),
            subscriptions: BTreeMap::new(),
            next: 1,
            events: Vec::new(),
        }
    }

    /// Events since the last call.
    pub fn take_events(&mut self) -> Vec<ClientEvent> {
        std::mem::take(&mut self.events)
    }

    /// Whether an exchange is one of the client's.
    pub fn owns(&self, x: X) -> bool {
        self.exchanges.contains_key(&x)
    }

    /// The active subscriptions.
    pub fn subscriptions(&self) -> Vec<u32> {
        self.subscriptions.keys().copied().collect()
    }

    fn interaction(&mut self) -> Interaction {
        let i = self.next;
        self.next = self.next.wrapping_add(1);
        i
    }

    fn start<M: ActionMessage>(
        &mut self,
        t: &mut dyn Transport<X, S>,
        session: S,
        m: &M,
        state: State<S>,
    ) -> Result<Interaction, SendFailed> {
        let x = t.open(session).ok_or(SendFailed)?;
        if let Err(e) = t.send(x, M::OPCODE, m.encode()) {
            t.close(x);
            return Err(e);
        }
        let i = self.interaction();
        self.exchanges.insert(x, (i, state));
        Ok(i)
    }

    /// Starts a Read (8.4.2.2).
    pub fn read(
        &mut self,
        t: &mut dyn Transport<X, S>,
        session: S,
        r: &ReadRequest,
    ) -> Result<Interaction, SendFailed> {
        self.start(t, session, r, State::Read { session })
    }

    /// Starts a Subscribe interaction (8.5.2.2).
    pub fn subscribe(
        &mut self,
        t: &mut dyn Transport<X, S>,
        session: S,
        publisher: Option<u64>,
        r: &SubscribeRequest,
    ) -> Result<Interaction, SendFailed> {
        self.start(
            t,
            session,
            r,
            State::Priming {
                session,
                publisher,
                id: None,
            },
        )
    }

    /// Ends a subscription on this side; the publisher learns of it from
    /// INVALID_SUBSCRIPTION on its next report.
    pub fn unsubscribe(&mut self, id: u32) {
        if self.subscriptions.remove(&id).is_some() {
            self.events.push(ClientEvent::SubscriptionEnded(id));
        }
    }

    /// Starts a Write of `items`, packed into WriteRequestMessages of at
    /// most `budget` bytes, all but the last with MoreChunkedMessages
    /// (CORE-10.7.6.2-001). `timed` gives the Timeout of a Timed Write,
    /// which is never chunked (CORE-10.7.6.2-004): if it needs more than
    /// one message, nothing is sent.
    pub fn write(
        &mut self,
        t: &mut dyn Transport<X, S>,
        session: S,
        items: Vec<AttributeData>,
        timed: Option<u16>,
        suppress: bool,
        budget: usize,
    ) -> Result<Interaction, SendFailed> {
        let items = items
            .into_iter()
            .map(|mut d| {
                strip_fabric_index(&mut d.data, true);
                d
            })
            .collect();
        let mut chunks = pack_write(items, budget, timed.is_some(), suppress);
        if timed.is_some() && chunks.len() > 1 {
            return Err(SendFailed);
        }
        match timed {
            Some(ms) => self.start(
                t,
                session,
                &TimedRequest { timeout_ms: ms },
                State::Timed {
                    session,
                    next: Next::Write(chunks),
                },
            ),
            None => {
                let first = chunks.pop_front().expect("one message");
                let state = State::Write {
                    session,
                    rest: chunks,
                };
                self.start(t, session, &first, state)
            }
        }
    }

    /// Starts an Invoke (8.8.2.2). More than one command needs concrete,
    /// unique paths and unique CommandRefs (CORE-8.8.2.2-004,
    /// CORE-8.9.4.3-001); a request that breaks this is not sent.
    pub fn invoke(
        &mut self,
        t: &mut dyn Transport<X, S>,
        session: S,
        commands: Vec<Command>,
        timed: Option<u16>,
        suppress: bool,
    ) -> Result<Interaction, SendFailed> {
        if commands.is_empty() {
            return Err(SendFailed);
        }
        if commands.len() > 1 {
            let mut paths = std::collections::BTreeSet::new();
            let mut refs = std::collections::BTreeSet::new();
            for c in &commands {
                let p = c.data.path;
                if p.endpoint.is_none()
                    || !paths.insert((p.endpoint, p.cluster, p.command))
                    || !c.data.command_ref.is_some_and(|r| refs.insert(r))
                {
                    return Err(SendFailed);
                }
            }
        }
        let r = InvokeRequest {
            suppress_response: suppress,
            timed_request: timed.is_some(),
            invoke_requests: commands
                .iter()
                .map(|c| {
                    let mut d = c.data.clone();
                    if let Some(f) = d.fields.as_mut() {
                        // The command's own fields are not a fabric-scoped
                        // struct; those nested in them may be.
                        strip_fabric_index(f, false);
                    }
                    d
                })
                .collect(),
        };
        match timed {
            Some(ms) => self.start(
                t,
                session,
                &TimedRequest { timeout_ms: ms },
                State::Timed {
                    session,
                    next: Next::Invoke(r, commands),
                },
            ),
            None => {
                let answered = vec![false; commands.len()];
                self.start(
                    t,
                    session,
                    &r,
                    State::Invoke {
                        session,
                        commands,
                        answered,
                    },
                )
            }
        }
    }

    /// When a subscription's liveness runs out.
    pub fn poll_timeout(&self) -> Option<Instant> {
        self.subscriptions
            .values()
            .map(|s| s.last + s.max_interval)
            .min()
    }

    /// Ends subscriptions with no report within their max interval
    /// (CORE-8.5-012).
    pub fn handle_timeout(&mut self, now: Instant) {
        let lapsed: Vec<u32> = self
            .subscriptions
            .iter()
            .filter(|(_, s)| s.last + s.max_interval <= now)
            .map(|(i, _)| *i)
            .collect();
        for id in lapsed {
            self.unsubscribe(id);
        }
    }

    /// An exchange failed (CORE-8.2.5.3-004).
    pub fn exchange_failed(&mut self, x: X) {
        if let Some((i, state)) = self.exchanges.remove(&x)
            && !matches!(state, State::Report { .. })
        {
            self.events.push(ClientEvent::Failed(i, None));
        }
    }

    /// A session ended.
    pub fn session_closed(&mut self, session: S) {
        let xs: Vec<X> = self
            .exchanges
            .iter()
            .filter(|(_, (_, s))| s.session() == Some(session))
            .map(|(x, _)| *x)
            .collect();
        for x in xs {
            self.exchange_failed(x);
        }
        let ids: Vec<u32> = self
            .subscriptions
            .iter()
            .filter(|(_, s)| s.session == session)
            .map(|(i, _)| *i)
            .collect();
        for id in ids {
            self.unsubscribe(id);
        }
    }

    fn reply(t: &mut dyn Transport<X, S>, x: X, s: Status) -> Result<(), SendFailed> {
        t.send(
            x,
            Opcode::StatusResponse,
            StatusResponse { status: s }.encode(),
        )
    }

    /// Handles a message on one of the client's exchanges, or a Report
    /// Data on an exchange a publisher opened.
    pub fn receive(
        &mut self,
        t: &mut dyn Transport<X, S>,
        x: X,
        peer: &Peer<S>,
        opcode: u8,
        payload: &[u8],
        now: Instant,
    ) {
        let msg = Opcode::from_u8(opcode)
            .ok_or(())
            .and_then(|op| Message::decode(op, payload).map_err(|_| ()));
        let entry = self.exchanges.remove(&x);
        let Ok(msg) = msg else {
            // CORE-8.2.5.3-002.
            let _ = Self::reply(t, x, Status::INVALID_ACTION);
            t.close(x);
            if let Some((i, _)) = entry {
                self.events
                    .push(ClientEvent::Failed(i, Some(Status::INVALID_ACTION)));
            }
            return;
        };
        match (entry, msg) {
            (None, Message::ReportData(r)) => self.subscription_report(t, x, peer, r, now),
            (Some((_, State::Report { id })), Message::ReportData(r)) => {
                // Every chunk carries the same SubscriptionId (CORE-8.5-003).
                if r.subscription_id != Some(id) {
                    let _ = Self::reply(t, x, Status::INVALID_SUBSCRIPTION);
                    t.close(x);
                    return;
                }
                self.subscription_report(t, x, peer, r, now)
            }
            (Some((i, State::Read { session })), Message::ReportData(r)) => {
                let more = r.more_chunked_messages;
                if self.report(t, x, Some(i), None, r).is_err() {
                    return;
                }
                if more {
                    self.exchanges.insert(x, (i, State::Read { session }));
                } else {
                    t.close(x);
                    self.events.push(ClientEvent::ReadDone(i));
                }
            }
            (
                Some((
                    i,
                    State::Priming {
                        session,
                        publisher,
                        id,
                    },
                )),
                Message::ReportData(r),
            ) => {
                // The SubscriptionId stays the same throughout.
                if r.subscription_id.is_none() || (id.is_some() && r.subscription_id != id) {
                    let _ = Self::reply(t, x, Status::INVALID_ACTION);
                    t.close(x);
                    self.events
                        .push(ClientEvent::Failed(i, Some(Status::INVALID_ACTION)));
                    return;
                }
                let sid = r.subscription_id;
                if self.report(t, x, Some(i), sid, r).is_err() {
                    return;
                }
                self.exchanges.insert(
                    x,
                    (
                        i,
                        State::Priming {
                            session,
                            publisher,
                            id: sid,
                        },
                    ),
                );
            }
            (
                Some((
                    i,
                    State::Priming {
                        session,
                        publisher,
                        id,
                    },
                )),
                Message::SubscribeResponse(r),
            ) => {
                t.close(x);
                if id != Some(r.subscription_id) {
                    self.events
                        .push(ClientEvent::Failed(i, Some(Status::INVALID_ACTION)));
                    return;
                }
                self.subscriptions.insert(
                    r.subscription_id,
                    Sub {
                        session,
                        publisher,
                        max_interval: Duration::from_secs(r.max_interval.into()),
                        last: now,
                    },
                );
                self.events.push(ClientEvent::SubscriptionActive {
                    interaction: i,
                    id: r.subscription_id,
                    max_interval: r.max_interval,
                });
            }
            (Some((i, State::Timed { session, next })), Message::StatusResponse(s)) => {
                if !s.status.is_success() {
                    t.close(x);
                    self.events.push(ClientEvent::Failed(i, Some(s.status)));
                    return;
                }
                let sent = match next {
                    Next::Write(mut chunks) => {
                        let first = chunks.pop_front().expect("one message");
                        let r = t.send(x, Opcode::WriteRequest, first.encode());
                        self.exchanges.insert(
                            x,
                            (
                                i,
                                State::Write {
                                    session,
                                    rest: chunks,
                                },
                            ),
                        );
                        r
                    }
                    Next::Invoke(r, commands) => {
                        let answered = vec![false; commands.len()];
                        let res = t.send(x, Opcode::InvokeRequest, r.encode());
                        self.exchanges.insert(
                            x,
                            (
                                i,
                                State::Invoke {
                                    session,
                                    commands,
                                    answered,
                                },
                            ),
                        );
                        res
                    }
                };
                if sent.is_err() {
                    self.exchanges.remove(&x);
                    t.close(x);
                    self.events.push(ClientEvent::Failed(i, None));
                }
            }
            (Some((i, State::Write { session, mut rest })), Message::WriteResponse(r)) => {
                // CORE-8.7.3.5-001.
                self.events
                    .push(ClientEvent::WriteStatuses(i, r.write_responses));
                // CORE-10.7.6.2-003: the next chunk after this response.
                match rest.pop_front() {
                    Some(next) => {
                        if t.send(x, Opcode::WriteRequest, next.encode()).is_ok() {
                            self.exchanges
                                .insert(x, (i, State::Write { session, rest }));
                        } else {
                            t.close(x);
                            self.events.push(ClientEvent::Failed(i, None));
                        }
                    }
                    None => {
                        t.close(x);
                        self.events.push(ClientEvent::WriteDone(i));
                    }
                }
            }
            (
                Some((
                    i,
                    State::Invoke {
                        session,
                        commands,
                        mut answered,
                    },
                )),
                Message::InvokeResponse(r),
            ) => {
                for entry in r.invoke_responses {
                    if let Some(k) = Self::accept(&commands, &entry) {
                        answered[k] = true;
                        self.events.push(ClientEvent::InvokeResponse(i, entry));
                    }
                }
                if r.more_chunked_messages {
                    // CORE-10.7.10.3-002.
                    if Self::reply(t, x, Status::SUCCESS).is_ok() {
                        self.exchanges.insert(
                            x,
                            (
                                i,
                                State::Invoke {
                                    session,
                                    commands,
                                    answered,
                                },
                            ),
                        );
                    } else {
                        t.close(x);
                        self.events.push(ClientEvent::Failed(i, None));
                    }
                    return;
                }
                t.close(x);
                // CORE-8.8.3.3-006, -007: after the last message, a
                // NO_COMMAND_RESPONSE for each request left unanswered.
                for (k, c) in commands.iter().enumerate() {
                    if !answered[k] {
                        let p = c.data.path;
                        self.events.push(ClientEvent::InvokeResponse(
                            i,
                            InvokeResponse::Status(CommandStatus {
                                path: p,
                                status: StatusIB::new(Status::NO_COMMAND_RESPONSE),
                                command_ref: c.data.command_ref,
                            }),
                        ));
                    }
                }
                self.events.push(ClientEvent::InvokeDone(i));
            }
            (Some((i, _)), Message::StatusResponse(s)) => {
                // CORE-8.3.1.3-002, -003.
                t.close(x);
                self.events.push(ClientEvent::Failed(
                    i,
                    Some(if s.status.is_success() {
                        Status::INVALID_ACTION
                    } else {
                        s.status
                    }),
                ));
            }
            (Some((i, _)), _) => {
                // CORE-8.2.5.3-002.
                let _ = Self::reply(t, x, Status::INVALID_ACTION);
                t.close(x);
                self.events
                    .push(ClientEvent::Failed(i, Some(Status::INVALID_ACTION)));
            }
            (None, _) => {
                let _ = Self::reply(t, x, Status::INVALID_ACTION);
                t.close(x);
            }
        }
    }

    /// Which request an invoke response entry answers (8.8.3.3); `None`
    /// discards it.
    fn accept(commands: &[Command], entry: &InvokeResponse) -> Option<usize> {
        let k = match (commands.len(), entry.command_ref()) {
            (1, _) => 0,
            (_, Some(r)) => commands
                .iter()
                .position(|c| c.data.command_ref == Some(r))?,
            (_, None) => return None,
        };
        let req = &commands[k];
        match entry {
            InvokeResponse::Status(_) => Some(k),
            InvokeResponse::Command(d) => {
                // CORE-8.8.3.3-003: the cluster path duplicates or matches
                // a wildcard of the request's.
                let rp = req.data.path;
                let matches = rp.endpoint.is_none_or(|e| Some(e) == d.path.endpoint)
                    && rp.cluster == d.path.cluster;
                // CORE-8.8.3.3-004: a response the cluster defines.
                (matches && req.response.is_some() && d.path.command == req.response).then_some(k)
            }
        }
    }

    /// Delivers a report message, acknowledging it unless SuppressResponse
    /// (CORE-8.4.3.4-001, -002, CORE-10.7.3-003).
    fn report(
        &mut self,
        t: &mut dyn Transport<X, S>,
        x: X,
        interaction: Option<Interaction>,
        subscription: Option<u32>,
        r: ReportData,
    ) -> Result<(), ()> {
        let resolved = resolve_report(r.attribute_reports, r.event_reports);
        let Some((attributes, events)) = resolved else {
            let _ = Self::reply(t, x, Status::INVALID_ACTION);
            t.close(x);
            if let Some(i) = interaction {
                self.events
                    .push(ClientEvent::Failed(i, Some(Status::INVALID_ACTION)));
            }
            return Err(());
        };
        if !r.suppress_response && Self::reply(t, x, Status::SUCCESS).is_err() {
            t.close(x);
            if let Some(i) = interaction {
                self.events.push(ClientEvent::Failed(i, None));
            }
            return Err(());
        }
        self.events.push(ClientEvent::Report {
            interaction,
            subscription,
            attributes,
            events,
            more: r.more_chunked_messages,
        });
        Ok(())
    }

    fn subscription_report(
        &mut self,
        t: &mut dyn Transport<X, S>,
        x: X,
        peer: &Peer<S>,
        r: ReportData,
        now: Instant,
    ) {
        let id = r.subscription_id;
        let known = id
            .and_then(|id| self.subscriptions.get_mut(&id))
            .filter(|s| {
                s.publisher.is_none() || peer.peer_node.is_none() || s.publisher == peer.peer_node
            });
        let Some(s) = known else {
            // CORE-8.5-013, CORE-8.4.3.4-002.
            let _ = Self::reply(t, x, Status::INVALID_SUBSCRIPTION);
            t.close(x);
            return;
        };
        s.last = now;
        let id = id.expect("known");
        let more = r.more_chunked_messages;
        if self.report(t, x, None, Some(id), r).is_err() {
            return;
        }
        if more {
            self.exchanges.insert(x, (0, State::Report { id }));
        } else {
            t.close(x);
        }
    }
}

/// Resolves tag compression in a report's paths (10.6.2.1, 10.7.3.1).
fn resolve_report(
    attributes: Vec<AttributeReport>,
    mut events: Vec<EventReport>,
) -> Option<(Vec<AttributeReport>, Vec<EventReport>)> {
    let mut at = AttributePathTracker::new();
    let attributes = attributes
        .into_iter()
        .map(|r| match r {
            AttributeReport::Data(mut d) => {
                let compressed = d.path.enable_tag_compression;
                d.path = at.resolve(d.path);
                d.data_version = at.resolve_version(compressed, d.data_version);
                AttributeReport::Data(d)
            }
            AttributeReport::Status(mut s) => {
                s.path = at.resolve(s.path);
                AttributeReport::Status(s)
            }
        })
        .collect();
    let mut et = EventReportTracker::new();
    for e in &mut events {
        if let EventReport::Data(d) = e {
            et.resolve(d).ok()?;
        }
    }
    Some((attributes, events))
}

/// Packs a Write's AttributeDataIBs into messages of at most `budget`
/// bytes (10.7.6.2).
pub(crate) fn pack_write(
    items: Vec<AttributeData>,
    budget: usize,
    timed: bool,
    suppress: bool,
) -> VecDeque<WriteRequest> {
    let empty = || WriteRequest {
        suppress_response: false,
        timed_request: timed,
        write_requests: Vec::new(),
        more_chunked_messages: false,
    };
    let fits = |m: &WriteRequest| {
        let mut t = m.clone();
        t.more_chunked_messages = true;
        t.encode().len() <= budget
    };
    let mut out = VecDeque::new();
    let mut cur = empty();
    for d in items {
        cur.write_requests.push(d);
        if fits(&cur) || cur.write_requests.len() == 1 {
            continue;
        }
        let d = cur.write_requests.pop().expect("just pushed");
        out.push_back(std::mem::replace(&mut cur, empty()));
        cur.write_requests.push(d);
    }
    out.push_back(cur);
    let n = out.len();
    for (i, m) in out.iter_mut().enumerate() {
        m.more_chunked_messages = i + 1 < n;
        m.suppress_response = i + 1 == n && suppress;
    }
    out
}

/// The AttributeDataIBs that write a list (10.6.4.3.1). For the ACL and
/// Extension attributes of the Access Control cluster (`whole_allowed`),
/// the whole list in one IB when it fits in `budget`, else a REPLACE with
/// the entries that fit and one ADD per remaining entry
/// (CORE-10.6.4.3.1-005, -008); for other lists, an empty REPLACE and one
/// ADD per entry, since both other options SHALL NOT be used for them
/// (CORE-10.6.4.3.1-006, -009).
pub fn list_write(
    path: AttributePath,
    entries: Vec<weft_tlv::Value>,
    data_version: Option<u32>,
    budget: usize,
    whole_allowed: bool,
) -> Vec<AttributeData> {
    use weft_tlv::{Element, Value};
    let path = AttributePath {
        list_append: false,
        ..path
    };
    // CORE-8.9.2.8-001: no DataVersion on a wildcard path.
    let data_version = data_version.filter(|_| !path.is_wildcard());
    let add = |v: Value| AttributeData {
        data_version: None,
        path: path.append(),
        data: v,
    };
    if !whole_allowed {
        let mut out = vec![AttributeData {
            data_version,
            path,
            data: Value::Array(Vec::new()),
        }];
        out.extend(entries.into_iter().map(add));
        return out;
    }
    let fits = |d: &AttributeData| {
        let m = WriteRequest {
            write_requests: vec![d.clone()],
            more_chunked_messages: true,
            ..WriteRequest::default()
        };
        m.encode().len() <= budget
    };
    let mut head = AttributeData {
        data_version,
        path,
        data: Value::Array(Vec::new()),
    };
    let mut n = 0;
    for e in &entries {
        let Value::Array(h) = &mut head.data else {
            unreachable!()
        };
        h.push(Element::anonymous(e.clone()));
        if !fits(&head) {
            let Value::Array(h) = &mut head.data else {
                unreachable!()
            };
            h.pop();
            break;
        }
        n += 1;
    }
    let mut out = vec![head];
    out.extend(entries.into_iter().skip(n).map(add));
    out
}

/// Takes the global FabricIndex field (0xFE) out of the structs in a value
/// the client sends: the server sets it (7.19.1.9), and it SHOULD NOT be
/// indicated in a write (CORE-7.19.1.9-011) or in a request command's
/// fields (CORE-7.19.1.9-013). Field 0xFE is the global FabricIndex
/// wherever it appears, since global field IDs are 0xE0 to 0xFE (7.21.2).
/// `here` includes `v` itself when it is a struct.
fn strip_fabric_index(v: &mut weft_tlv::Value, here: bool) {
    use weft_tlv::{Tag, Value};
    match v {
        Value::Structure(m) => {
            if here {
                m.retain(|e| e.tag != Tag::Context(crate::model::types::FABRIC_INDEX_FIELD as u8));
            }
            for e in m {
                strip_fabric_index(&mut e.value, true);
            }
        }
        Value::Array(items) | Value::List(items) => {
            for e in items {
                strip_fabric_index(&mut e.value, true);
            }
        }
        _ => {}
    }
}
