//! Commands the node itself sends to a peer node (Core 8.8: the node as
//! the client of an Invoke interaction): for the application, and for the
//! clusters whose server role includes sending commands to the peer of a
//! session, such as a WebRTC Provider's Answer and End (App 11.4.3.1).
//!
//! A command goes over a CASE session with the peer: one that exists, or
//! one the node sets up once the application tells it where the peer is.
//! A Large Message command (Core 4.4.4) goes only over a session on a
//! TCP connection; the application opens the connection when asked and
//! the node runs CASE over it.

use weft_im::engine::client::{ClientEvent, Command, Interaction};
use weft_im::{CommandData, CommandPath, InvokeResponse, StatusIB};
use weft_message::{ConnectionHandle, MrpParameters};

use super::*;
use crate::app::camera::{self, Activity};
use crate::app::webrtc::{self, ProviderSignal, RequestorSignal};

/// A command for a peer node.
#[derive(Clone, Debug, PartialEq)]
pub struct PeerCommand {
    /// The fabric the peer is on (its index on this node).
    pub fabric: u8,
    /// The peer's Node ID.
    pub node: u64,
    /// The peer's endpoint.
    pub endpoint: u16,
    /// Cluster.
    pub cluster: u32,
    /// Command.
    pub command: u32,
    /// The command's fields.
    pub fields: Value,
    /// The response command expected, or `None` for a status response.
    pub response: Option<u32>,
    /// A Large Message command: sent only over a session on TCP.
    pub large: bool,
    /// A timed invoke, with this timeout in milliseconds.
    pub timed: Option<u16>,
}

/// How a command for a peer ended.
#[derive(Clone, Debug, PartialEq)]
pub enum PeerOutcome {
    /// The response command's fields.
    Response(Value),
    /// A status response (SUCCESS or the error).
    Status(StatusIB),
    /// No answer: no session could be had, or the exchange failed.
    Failed,
}

/// A session the node needs with a peer: the application finds the peer
/// (operational discovery) and calls [`Node::peer_found`] (`tcp` unset),
/// or opens a TCP connection to it and calls [`Node::peer_tcp_connected`]
/// (`tcp` set); or [`Node::peer_unreachable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerConnect {
    /// The fabric index.
    pub fabric: u8,
    /// The peer's Node ID.
    pub node: u64,
    /// The session is to run over TCP.
    pub tcp: bool,
}

/// Where a command for a peer came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerOrigin {
    /// The application ([`Node::invoke_peer`]).
    Application,
    /// A cluster of an endpoint of the node.
    Cluster {
        /// The endpoint.
        endpoint: u16,
        /// The cluster.
        cluster: u32,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Connecting,
    Sent(Interaction),
}

struct Job {
    id: u32,
    origin: PeerOrigin,
    command: PeerCommand,
    stage: Stage,
    answer: Option<PeerOutcome>,
}

/// The commands the node sends to peers.
#[derive(Default)]
pub(super) struct PeerInvokes {
    next: u32,
    jobs: Vec<Job>,
    /// Sessions asked of the application and not yet given.
    asked: BTreeSet<(u8, u64, bool)>,
    connects: Vec<PeerConnect>,
    outcomes: Vec<(u32, PeerOrigin, PeerOutcome)>,
}

impl<St: Store> Node<St> {
    // ----- the application's side -------------------------------------

    /// Sends `command` to a peer node; its outcome comes later from
    /// [`Node::take_peer_outcomes`] under the returned ID. Without a
    /// session to use, the node asks the application for one
    /// ([`Node::take_peer_connects`]).
    pub fn invoke_peer(&mut self, command: PeerCommand, now: Instant) -> io::Result<u32> {
        let id = self.peer_job(PeerOrigin::Application, command, now);
        self.pump(now)?;
        Ok(id)
    }

    /// Sessions the node needs with peers, for commands waiting to go.
    pub fn take_peer_connects(&mut self) -> Vec<PeerConnect> {
        std::mem::take(&mut self.peers.connects)
    }

    /// The peer `node` of fabric `fabric` is at `addr` (with these MRP
    /// parameters, from its operational record): the node sets up CASE
    /// with it over UDP.
    pub fn peer_found(
        &mut self,
        fabric: u8,
        node: u64,
        addr: SocketAddr,
        mrp: MrpParameters,
        now: Instant,
    ) -> io::Result<()> {
        self.peers.asked.remove(&(fabric, node, false));
        if self
            .sessions
            .start_case(addr, fabric, node, mrp, now)
            .is_err()
        {
            self.peer_failed(fabric, node, false);
        }
        self.pump(now)
    }

    /// The application opened a TCP connection to the peer `node` of
    /// fabric `fabric` at `addr`: the returned handle names it in
    /// [`Node::receive_tcp`], [`Node::tcp_closed`] and [`Node::poll_tcp`],
    /// and the node sets up CASE over it.
    pub fn peer_tcp_connected(
        &mut self,
        fabric: u8,
        node: u64,
        addr: SocketAddr,
        now: Instant,
    ) -> io::Result<ConnectionHandle> {
        self.peers.asked.remove(&(fabric, node, true));
        let c = self.sessions.connected(addr, now);
        if self.sessions.start_case_over(c, fabric, node, now).is_err() {
            self.peer_failed(fabric, node, true);
        }
        self.pump(now)?;
        Ok(c)
    }

    /// The peer could not be found or reached: the commands waiting for
    /// it fail.
    pub fn peer_unreachable(&mut self, fabric: u8, node: u64, now: Instant) -> io::Result<()> {
        self.peers
            .asked
            .retain(|(f, n, _)| (*f, *n) != (fabric, node));
        self.peer_failed(fabric, node, false);
        self.peer_failed(fabric, node, true);
        self.pump(now)
    }

    /// How the commands sent to peers ended, by the ID
    /// [`Node::invoke_peer`] gave (or one a cluster's command was given),
    /// with where each came from.
    pub fn take_peer_outcomes(&mut self) -> Vec<(u32, PeerOrigin, PeerOutcome)> {
        std::mem::take(&mut self.peers.outcomes)
    }

    // ----- the runtime's side -------------------------------------------

    pub(super) fn peer_job(
        &mut self,
        origin: PeerOrigin,
        command: PeerCommand,
        now: Instant,
    ) -> u32 {
        self.peers.next = self.peers.next.wrapping_add(1).max(1);
        let id = self.peers.next;
        let (fabric, node, tcp) = (command.fabric, command.node, command.large);
        self.peers.jobs.push(Job {
            id,
            origin,
            command,
            stage: Stage::Connecting,
            answer: None,
        });
        match self.peer_session(fabric, node, tcp) {
            Some(s) => self.peer_session_ready(s, now),
            None => {
                if self.peers.asked.insert((fabric, node, tcp)) {
                    self.peers.connects.push(PeerConnect { fabric, node, tcp });
                }
            }
        }
        id
    }

    /// A CASE session with the peer, on TCP when `tcp`, that can send.
    fn peer_session(&self, fabric: u8, node: u64, tcp: bool) -> Option<SessionHandle> {
        let layer = self.sessions.message_layer();
        self.sessions
            .sessions()
            .filter(|(_, i)| {
                i.establishment == Establishment::Case
                    && i.fabric_index == fabric
                    && i.peer_node_id == node
            })
            .map(|(h, _)| h)
            .find(|h| match layer.session_link(*h) {
                Some(Link::Tcp(_)) => true,
                Some(Link::Udp) => !tcp,
                _ => false,
            })
    }

    /// A session event the commands for peers wait on.
    pub(super) fn peer_session_event(&mut self, e: &SessionEvent, now: Instant) {
        match e {
            SessionEvent::CaseEstablished { session, .. } => self.peer_session_ready(*session, now),
            SessionEvent::CaseFailed {
                target: Some((f, n)),
                ..
            }
            | SessionEvent::CaseBusy { target: (f, n), .. } => {
                // Only commands still waiting for a session of the kind
                // that failed: a UDP attempt failing leaves TCP ones be.
                let (f, n) = (*f, *n);
                let tcp = self.peer_session(f, n, true).is_none();
                self.peer_failed(f, n, false);
                if tcp && !self.peers.asked.contains(&(f, n, true)) {
                    self.peer_failed(f, n, true);
                }
            }
            _ => {}
        }
    }

    fn peer_session_ready(&mut self, session: SessionHandle, now: Instant) {
        let Some((fabric, node)) = self
            .sessions
            .session_info(session)
            .filter(|i| i.establishment == Establishment::Case)
            .map(|i| (i.fabric_index, i.peer_node_id))
        else {
            return;
        };
        let tcp = matches!(
            self.sessions.message_layer().session_link(session),
            Some(Link::Tcp(_))
        );
        let mut failed = Vec::new();
        for (i, j) in self.peers.jobs.iter_mut().enumerate() {
            let c = &j.command;
            if j.stage != Stage::Connecting || c.fabric != fabric || c.node != node {
                continue;
            }
            if c.large && !tcp {
                continue;
            }
            let cmd = Command {
                data: CommandData {
                    path: CommandPath::new(c.endpoint, c.cluster, c.command),
                    fields: Some(c.fields.clone()),
                    command_ref: None,
                },
                response: c.response,
            };
            let mut t = Glue {
                sessions: &mut self.sessions,
                now,
                sent: &mut self.im_sent,
                reports: &mut self.reports_pending,
            };
            match self
                .engine
                .client
                .invoke(&mut t, session, vec![cmd], c.timed, false)
            {
                Ok(x) => j.stage = Stage::Sent(x),
                Err(_) => failed.push(i),
            }
        }
        for i in failed.into_iter().rev() {
            let j = self.peers.jobs.remove(i);
            self.peers
                .outcomes
                .push((j.id, j.origin, PeerOutcome::Failed));
        }
    }

    fn peer_failed(&mut self, fabric: u8, node: u64, tcp: bool) {
        let mut i = 0;
        while i < self.peers.jobs.len() {
            let j = &self.peers.jobs[i];
            let c = &j.command;
            if j.stage == Stage::Connecting
                && c.fabric == fabric
                && c.node == node
                && c.large == tcp
            {
                let j = self.peers.jobs.remove(i);
                self.peers
                    .outcomes
                    .push((j.id, j.origin, PeerOutcome::Failed));
            } else {
                i += 1;
            }
        }
    }

    /// Takes the client events of the commands for peers out of those
    /// kept for the application. Whether any was.
    pub(super) fn pump_peer_invokes(&mut self, events: &mut Vec<ClientEvent>) -> bool {
        if self.peers.jobs.is_empty() {
            return false;
        }
        let mut any = false;
        let mut rest = Vec::new();
        for e in events.drain(..) {
            let x = match &e {
                ClientEvent::InvokeResponse(x, _)
                | ClientEvent::InvokeDone(x)
                | ClientEvent::Failed(x, _) => *x,
                _ => {
                    rest.push(e);
                    continue;
                }
            };
            let Some(i) = self
                .peers
                .jobs
                .iter()
                .position(|j| j.stage == Stage::Sent(x))
            else {
                rest.push(e);
                continue;
            };
            any = true;
            match e {
                ClientEvent::InvokeResponse(_, InvokeResponse::Command(d)) => {
                    let j = &mut self.peers.jobs[i];
                    j.answer = Some(
                        if j.command.response.is_some() && d.path.command == j.command.response {
                            PeerOutcome::Response(d.fields.unwrap_or(Value::Structure(Vec::new())))
                        } else {
                            PeerOutcome::Failed
                        },
                    );
                }
                ClientEvent::InvokeResponse(_, InvokeResponse::Status(s)) => {
                    self.peers.jobs[i].answer = Some(PeerOutcome::Status(s.status));
                }
                ClientEvent::InvokeDone(_) => {
                    let j = self.peers.jobs.remove(i);
                    let o = j.answer.unwrap_or(PeerOutcome::Failed);
                    self.peers.outcomes.push((j.id, j.origin, o));
                }
                ClientEvent::Failed(_, s) => {
                    let j = self.peers.jobs.remove(i);
                    let o = match (j.answer, s) {
                        (Some(a), _) => a,
                        (None, Some(s)) => PeerOutcome::Status(StatusIB::new(s)),
                        (None, None) => PeerOutcome::Failed,
                    };
                    self.peers.outcomes.push((j.id, j.origin, o));
                }
                _ => {}
            }
        }
        *events = rest;
        any
    }

    // ----- WebRTC signaling (App 11.4.3) ----------------------------------

    /// Sends `signal` for session `session` of the entity's WebRTC
    /// Transport Provider cluster to the session's peer, its Requestor at
    /// PeerNodeID and PeerEndpointID, over a session on TCP (the
    /// Requestor's commands are Large Messages). An End also takes the
    /// session out of CurrentSessions. The returned ID names the outcome
    /// in [`Node::take_peer_outcomes`]. A session the cluster lacks, or a
    /// signal outside its command's constraints
    /// ([`ProviderSignal::sound`]), is [`ExposeError::InvalidValue`].
    pub fn webrtc_provider_send(
        &mut self,
        key: &[u8],
        session: u16,
        signal: ProviderSignal,
        now: Instant,
    ) -> Result<u32, ExposeError> {
        if !signal.sound() {
            return Err(ExposeError::InvalidValue);
        }
        let (endpoint, peer) = self.webrtc_peer(key, webrtc::PROVIDER_ID, session, None)?;
        if let ProviderSignal::End(_) = signal {
            self.camera_activity(key, Activity::ProviderSessionEnded { session }, now)?;
        }
        let (command, fields) = signal.command(session);
        let id = self.webrtc_job(
            endpoint,
            webrtc::PROVIDER_ID,
            peer,
            webrtc::REQUESTOR_ID,
            command,
            fields,
            now,
        );
        self.pump(now).map_err(ExposeError::Io)?;
        Ok(id)
    }

    /// Sends `signal` for session `session` of fabric `fabric` in the
    /// entity's WebRTC Transport Requestor cluster to the session's peer,
    /// its Provider, over a session on TCP. An EndSession also takes the
    /// session out of CurrentSessions. As [`Node::webrtc_provider_send`]
    /// otherwise.
    pub fn webrtc_requestor_send(
        &mut self,
        key: &[u8],
        fabric: u8,
        session: u16,
        signal: RequestorSignal,
        now: Instant,
    ) -> Result<u32, ExposeError> {
        if !signal.sound() {
            return Err(ExposeError::InvalidValue);
        }
        let (endpoint, peer) =
            self.webrtc_peer(key, webrtc::REQUESTOR_ID, session, Some(fabric))?;
        if let RequestorSignal::End(_) = signal {
            self.camera_activity(
                key,
                Activity::RequestorSessionEnded { fabric, session },
                now,
            )?;
        }
        let (command, fields) = signal.command(session);
        let id = self.webrtc_job(
            endpoint,
            webrtc::REQUESTOR_ID,
            peer,
            webrtc::PROVIDER_ID,
            command,
            fields,
            now,
        );
        self.pump(now).map_err(ExposeError::Io)?;
        Ok(id)
    }

    /// The endpoint of the entity, and the fabric, node and endpoint of
    /// the peer of a session in its `cluster`'s CurrentSessions.
    fn webrtc_peer(
        &mut self,
        key: &[u8],
        cluster: u32,
        session: u16,
        fabric: Option<u8>,
    ) -> Result<(u16, (u8, u64, u16)), ExposeError> {
        let n = self.entity(key)?;
        let e = self
            .engine
            .model
            .endpoints
            .get_mut(&n)
            .ok_or(ExposeError::NotExposed)?;
        let d = device_of(e).ok_or(ExposeError::NotApplication)?;
        let list = app::lock(&d)
            .read(cluster, webrtc::attr::CURRENT_SESSIONS, 0, None)
            .map_err(|_| ExposeError::InvalidValue)?;
        let peer = webrtc::session_peer(&list, session, fabric).ok_or(ExposeError::InvalidValue)?;
        Ok((n, peer))
    }

    #[allow(clippy::too_many_arguments)]
    fn webrtc_job(
        &mut self,
        endpoint: u16,
        cluster: u32,
        (fabric, node, peer_endpoint): (u8, u64, u16),
        peer_cluster: u32,
        command: u32,
        fields: Value,
        now: Instant,
    ) -> u32 {
        self.peer_job(
            PeerOrigin::Cluster { endpoint, cluster },
            PeerCommand {
                fabric,
                node,
                endpoint: peer_endpoint,
                cluster: peer_cluster,
                command,
                fields,
                response: None,
                large: true,
                timed: None,
            },
            now,
        )
    }

    /// The Provider clusters' sessions the camera ended (App 11.4.3.1):
    /// the node sends each peer the Requestor's End itself.
    pub(super) fn webrtc_camera_ended(
        &mut self,
        endpoint: u16,
        effects: &[app::Effect],
        now: Instant,
    ) {
        for e in effects {
            let app::Effect::Camera(camera::Action::Provider(webrtc::ProviderAction::End {
                session,
                reason,
            })) = e
            else {
                continue;
            };
            // A session opened over PASE has no operational peer to reach.
            if session.fabric == 0 || session.peer_node == 0 {
                continue;
            }
            let (command, fields) = ProviderSignal::End(*reason).command(session.id);
            self.webrtc_job(
                endpoint,
                webrtc::PROVIDER_ID,
                (session.fabric, session.peer_node, session.peer_endpoint),
                webrtc::REQUESTOR_ID,
                command,
                fields,
                now,
            );
        }
    }
}
