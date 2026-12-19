//! BDX transfers on the node's exchanges (Core 11.22): the responder
//! role for peers' Inits, the initiator role for the application and for
//! the Diagnostic Logs cluster (11.11).

use std::collections::VecDeque;

use weft_im::engine::model::Invoked;
use weft_message::Received;
use weft_message::status::{StatusReport, opcode as sc_opcode};

use super::*;
use crate::bdx::{self, Message, Transfer, TransferEvent};
use crate::clusters::diagnostic_logs::{self as dlog, Pending};

/// How long an initiator leaves a responder that answered RESPONDER_BUSY
/// before proposing to it again (11.22.5.1).
pub const BDX_BUSY_BACKOFF: Duration = Duration::from_secs(60);

/// The largest block the node sends or takes: what fits in one message
/// after the block counter.
pub const BDX_MAX_BLOCK: u16 = (MAX_IM_PAYLOAD - 4) as u16;

/// The node's transfers.
#[derive(Default)]
pub(super) struct Bdx {
    transfers: BTreeMap<ExchangeHandle, Slot>,
    files: Option<Box<dyn bdx::Files>>,
    events: Vec<(ExchangeHandle, TransferEvent)>,
    /// How long the node waits on a response as driver or initiator;
    /// `None`, the default, waits as long as the exchange lives.
    timeout: Option<Duration>,
    /// Peers (fabric index, Node ID) that answered RESPONDER_BUSY, and
    /// until when the node leaves them be.
    busy: BTreeMap<(u8, u64), Instant>,
}

struct Slot {
    transfer: Transfer,
    session: SessionHandle,
    /// Messages waiting for the exchange's reliable message to be
    /// acknowledged: MRP allows one at a time.
    outbox: VecDeque<bdx::Outgoing>,
    /// The log request this transfer answers, if any.
    logs: Option<Pending>,
    accepted: bool,
    /// When the peer last sent something, or the transfer began.
    heard: Instant,
}

fn wire(o: &bdx::Outgoing) -> (ProtocolId, u8, Vec<u8>) {
    match o {
        bdx::Outgoing::Bdx(m) => (ProtocolId::BDX, m.opcode(), m.encode()),
        bdx::Outgoing::Status(r) => (
            ProtocolId::SECURE_CHANNEL,
            sc_opcode::STATUS_REPORT,
            r.encode(),
        ),
    }
}

impl<St: Store> Node<St> {
    /// What the node offers peers that start a BDX transfer with it; with
    /// none set every Init is refused FILE_DESIGNATOR_UNKNOWN.
    pub fn set_bdx_files(&mut self, files: Box<dyn bdx::Files>) {
        self.bdx.files = Some(files);
    }

    /// Starts an upload on a secure session, this node the Initiator and
    /// Sender: `init` is the SendInit (its block size capped at
    /// [`BDX_MAX_BLOCK`]). The returned exchange names the transfer in
    /// [`Node::take_bdx_events`].
    pub fn bdx_send(
        &mut self,
        session: SessionHandle,
        mut init: bdx::Init,
        source: Box<dyn bdx::Source>,
        now: Instant,
    ) -> io::Result<ExchangeHandle> {
        init.max_block_size = init.max_block_size.min(self.bdx_block_cap(session));
        let (t, m) = Transfer::send_init(init, source);
        let x = self.bdx_open(session, t, m, None, now)?;
        self.pump(now)?;
        Ok(x)
    }

    /// Starts a download on a secure session, this node the Initiator and
    /// Receiver: `init` is the ReceiveInit.
    pub fn bdx_receive(
        &mut self,
        session: SessionHandle,
        init: bdx::Init,
        sink: Box<dyn bdx::Sink>,
        now: Instant,
    ) -> io::Result<ExchangeHandle> {
        let x = self.bdx_start_receive(session, init, sink, now)?;
        self.pump(now)?;
        Ok(x)
    }

    /// [`Self::bdx_receive`] without running the node's other work, for
    /// callers inside that work (the OTA Requestor's download).
    pub(super) fn bdx_start_receive(
        &mut self,
        session: SessionHandle,
        mut init: bdx::Init,
        sink: Box<dyn bdx::Sink>,
        now: Instant,
    ) -> io::Result<ExchangeHandle> {
        init.max_block_size = init.max_block_size.min(self.bdx_block_cap(session));
        let (t, m) = Transfer::receive_init(init, sink);
        self.bdx_open(session, t, m, None, now)
    }

    /// Ends a transfer, telling the peer `code`, without running the
    /// node's other work. False when no such transfer is running.
    pub(super) fn bdx_end(&mut self, exchange: ExchangeHandle, code: u16, now: Instant) -> bool {
        let Some(s) = self.bdx.transfers.get_mut(&exchange) else {
            return false;
        };
        if let Some(o) = s.transfer.abort(Some(code)) {
            s.outbox.push_back(o);
        }
        self.bdx_flush(exchange, now);
        true
    }

    /// Takes the events of one transfer, leaving the others' for
    /// [`Self::take_bdx_events`].
    pub(super) fn take_bdx_events_of(&mut self, exchange: ExchangeHandle) -> Vec<TransferEvent> {
        let mut out = Vec::new();
        self.bdx.events.retain(|(x, e)| {
            if *x == exchange {
                out.push(e.clone());
                false
            } else {
                true
            }
        });
        out
    }

    /// Ends a transfer: with a BDX code the peer is told by a status
    /// report. False when no such transfer is running.
    pub fn bdx_abort(
        &mut self,
        exchange: ExchangeHandle,
        code: Option<u16>,
        now: Instant,
    ) -> io::Result<bool> {
        let Some(s) = self.bdx.transfers.get_mut(&exchange) else {
            return Ok(false);
        };
        if let Some(o) = s.transfer.abort(code) {
            s.outbox.push_back(o);
        }
        self.bdx_flush(exchange, now);
        self.pump(now)?;
        Ok(true)
    }

    /// What happened to transfers the application started or peers
    /// started with it, by exchange, in order.
    pub fn take_bdx_events(&mut self) -> Vec<(ExchangeHandle, TransferEvent)> {
        std::mem::take(&mut self.bdx.events)
    }

    /// How long the node waits for the peer's answer to its own request
    /// (its Init, or its Block or BlockQuery when it drives) before it
    /// ends the transfer (11.22.2.6): an application choice; `None`, the
    /// default, leaves it to the exchange's reliability.
    pub fn set_bdx_response_timeout(&mut self, timeout: Option<Duration>) {
        self.bdx.timeout = timeout;
    }

    /// When a transfer's response timeout next runs out.
    pub(super) fn bdx_due(&self) -> Option<Instant> {
        let t = self.bdx.timeout?;
        self.bdx
            .transfers
            .iter()
            .filter(|(_, s)| s.transfer.awaiting_response())
            .map(|(x, s)| s.heard + self.ota_bdx_wait(*x, t))
            .min()
    }

    /// Ends transfers whose peer did not answer in time.
    pub(super) fn bdx_tick(&mut self, now: Instant) {
        let Some(t) = self.bdx.timeout else {
            return;
        };
        let late: Vec<_> = self
            .bdx
            .transfers
            .iter()
            .filter(|(x, s)| {
                s.transfer.awaiting_response() && s.heard + self.ota_bdx_wait(**x, t) <= now
            })
            .map(|(x, _)| *x)
            .collect();
        for x in late {
            if let Some(s) = self.bdx.transfers.get_mut(&x) {
                let o = s
                    .transfer
                    .abort(Some(bdx::code::TRANSFER_FAILED_UNKNOWN_ERROR));
                s.outbox.extend(o);
            }
            self.bdx_flush(x, now);
        }
    }

    fn peer_key(&self, session: SessionHandle) -> Option<(u8, u64)> {
        self.sessions
            .session_info(session)
            .map(|i| (i.fabric_index, i.peer_node_id))
    }

    /// The transfers running now.
    pub fn bdx_transfers(&self) -> Vec<ExchangeHandle> {
        self.bdx.transfers.keys().copied().collect()
    }

    fn bdx_open(
        &mut self,
        session: SessionHandle,
        transfer: Transfer,
        first: Message,
        logs: Option<Pending>,
        now: Instant,
    ) -> io::Result<ExchangeHandle> {
        // CORE-11.22.4-001: secure sessions only.
        let Some(key) = self.peer_key(session) else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "no secure session",
            ));
        };
        if self.bdx.busy.get(&key).is_some_and(|until| *until > now) {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "the peer said it was busy",
            ));
        }
        let x = self
            .sessions
            .layer()
            .new_exchange(session)
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        let (p, op, payload) = wire(&bdx::Outgoing::Bdx(first));
        let sent = self.sessions.layer().send(
            x,
            Outgoing {
                protocol: p,
                opcode: op,
                payload: &payload,
                reliable: true,
            },
            now,
        );
        if let Err(e) = sent {
            self.sessions.layer().close_exchange(x, now);
            return Err(io::Error::other(format!("{e:?}")));
        }
        self.bdx.transfers.insert(
            x,
            Slot {
                transfer,
                session,
                outbox: VecDeque::new(),
                logs,
                accepted: false,
                heard: now,
            },
        );
        Ok(x)
    }

    /// Log requests the Diagnostic Logs server deferred while handling a
    /// message from `session`: each gets its SendInit (11.11.5.1).
    pub(super) fn start_log_transfers(&mut self, session: SessionHandle, now: Instant) {
        let pending = std::mem::take(&mut self.core().diagnostics.log_requests);
        for p in pending {
            let init = bdx::Init {
                control: bdx::Control::proposal(),
                max_block_size: BDX_MAX_BLOCK,
                start_offset: None,
                length: Some(p.data.len() as u64),
                wide: false,
                designator: p.designator.clone(),
                metadata: Vec::new(),
            };
            let (t, m) = Transfer::send_init(init, Box::new(bdx::Bytes::new(p.data.clone())));
            let (ticket, fallback) = (p.ticket, p.fallback.clone());
            let opened = if p.session == session.id() {
                self.bdx_open(session, t, m, Some(p), now).is_ok()
            } else {
                false
            };
            if !opened {
                // No transfer could start: as much as fits goes in the
                // response (CORE-11.11.5.1-012).
                self.core().diagnostics.log_transfer = false;
                self.complete_logs(ticket, fallback, now);
            }
        }
    }

    fn complete_logs(&mut self, ticket: u32, fields: Value, now: Instant) {
        let mut t = Glue {
            sessions: &mut self.sessions,
            now,
            sent: &mut self.im_sent,
            reports: &mut self.reports_pending,
        };
        self.engine.complete_invoke(
            &mut t,
            ticket,
            Invoked::Response(dlog::cmd::RETRIEVE_LOGS_RESPONSE, fields),
        );
    }

    /// A message for BDX: a BDX message, or a status report on a
    /// transfer's exchange. False when it is not one.
    pub(super) fn bdx_message(&mut self, r: &Received, now: Instant) -> bool {
        let ours = self.bdx.transfers.contains_key(&r.exchange);
        let status = r.protocol == ProtocolId::SECURE_CHANNEL
            && r.opcode == sc_opcode::STATUS_REPORT
            && ours;
        if r.protocol != ProtocolId::BDX && !status {
            return false;
        }
        if ours {
            let s = self.bdx.transfers.get_mut(&r.exchange).expect("checked");
            s.heard = now;
            if status {
                match StatusReport::decode(&r.payload) {
                    Ok(report) => s.transfer.on_status(report),
                    Err(_) => {
                        let o = s.transfer.abort(Some(bdx::code::BAD_MESSAGE_CONTENTS));
                        s.outbox.extend(o);
                    }
                }
            } else {
                let out = s.transfer.on_message(r.opcode, &r.payload);
                s.outbox.extend(out);
            }
            self.bdx_flush(r.exchange, now);
            return true;
        }
        // CORE-11.22.4-001: never outside a PASE or CASE session; and only
        // an Init starts a transfer.
        if !r.new_exchange || self.sessions.session_info(r.session).is_none() {
            self.sessions.layer().close_exchange(r.exchange, now);
            return true;
        }
        let peer = bdx::Peer {
            session: r.session,
            fabric_index: r.fabric_index,
            node_id: r.peer_node_id,
        };
        let accepted = match Message::decode(r.opcode, &r.payload) {
            Err(c) => Err(c),
            Ok(Message::SendInit(i)) => self.answer_upload(&peer, &i),
            Ok(Message::ReceiveInit(i)) => self.answer_download(&peer, &i),
            Ok(_) => Err(bdx::code::UNEXPECTED_MESSAGE),
        };
        match accepted {
            Ok((transfer, out)) => {
                self.bdx.transfers.insert(
                    r.exchange,
                    Slot {
                        transfer,
                        session: r.session,
                        outbox: out.into(),
                        logs: None,
                        accepted: true,
                        heard: now,
                    },
                );
                self.bdx_flush(r.exchange, now);
            }
            Err(c) => {
                let report = bdx::failure(c).encode();
                let _ = self.sessions.layer().send(
                    r.exchange,
                    Outgoing {
                        protocol: ProtocolId::SECURE_CHANNEL,
                        opcode: sc_opcode::STATUS_REPORT,
                        payload: &report,
                        reliable: true,
                    },
                    now,
                );
                self.sessions.layer().close_exchange(r.exchange, now);
            }
        }
        true
    }

    /// The largest block a transfer on `session` carries: what fits in one
    /// message after the block counter, which over TCP is what the peer
    /// takes, and over UDP [`BDX_MAX_BLOCK`].
    pub(super) fn bdx_block_cap(&self, session: SessionHandle) -> u16 {
        let layer = self.sessions.message_layer();
        if !matches!(layer.session_link(session), Some(Link::Tcp(_))) {
            return BDX_MAX_BLOCK;
        }
        layer.max_message_size(session).map_or(BDX_MAX_BLOCK, |m| {
            let room = m.saturating_sub(24 + 12 + 16 + 4);
            u16::try_from(room).unwrap_or(u16::MAX).max(BDX_MAX_BLOCK)
        })
    }

    fn answer_upload(
        &mut self,
        peer: &bdx::Peer,
        init: &bdx::Init,
    ) -> Result<(Transfer, Vec<bdx::Outgoing>), u16> {
        Transfer::choose(init.control)?;
        let cap = self.bdx_block_cap(peer.session);
        let files = self
            .bdx
            .files
            .as_mut()
            .ok_or(bdx::code::FILE_DESIGNATOR_UNKNOWN)?;
        let (sink, mut answer) = files.upload(peer, init)?;
        answer.max_block_size = answer.max_block_size.min(cap);
        Transfer::accept_send(init, sink, answer)
    }

    fn answer_download(
        &mut self,
        peer: &bdx::Peer,
        init: &bdx::Init,
    ) -> Result<(Transfer, Vec<bdx::Outgoing>), u16> {
        // OTA Software Images the node offers as an OTA Provider.
        if let Some(r) = self.ota_serve(peer.session, init) {
            return r;
        }
        Transfer::choose(init.control)?;
        let cap = self.bdx_block_cap(peer.session);
        let files = self
            .bdx
            .files
            .as_mut()
            .ok_or(bdx::code::FILE_DESIGNATOR_UNKNOWN)?;
        let (source, mut answer) = files.download(peer, init)?;
        answer.max_block_size = answer.max_block_size.min(cap);
        Transfer::accept_receive(init, source, answer)
    }

    /// The exchange's reliable message was acknowledged: the next one may
    /// go. False when it is not a transfer's.
    pub(super) fn bdx_acknowledged(&mut self, x: ExchangeHandle, now: Instant) -> bool {
        if !self.bdx.transfers.contains_key(&x) {
            return false;
        }
        self.bdx_flush(x, now);
        true
    }

    /// MRP gave up on the exchange: the transfer ends (CORE-11.22.2.6-001).
    /// False when it is not a transfer's.
    pub(super) fn bdx_delivery_failed(&mut self, x: ExchangeHandle, now: Instant) -> bool {
        let Some(s) = self.bdx.transfers.get_mut(&x) else {
            return false;
        };
        s.transfer.abort(None);
        s.outbox.clear();
        self.bdx_flush(x, now);
        true
    }

    /// The session ended: so do its transfers.
    pub(super) fn bdx_session_closed(&mut self, session: SessionHandle, now: Instant) {
        let gone: Vec<_> = self
            .bdx
            .transfers
            .iter()
            .filter(|(_, s)| s.session == session)
            .map(|(x, _)| *x)
            .collect();
        for x in gone {
            if let Some(s) = self.bdx.transfers.get_mut(&x) {
                s.transfer.abort(None);
                s.outbox.clear();
            }
            self.bdx_flush(x, now);
        }
    }

    /// Sends what may go, reports what happened, and lets go of an ended
    /// transfer once its last message is out.
    fn bdx_flush(&mut self, x: ExchangeHandle, now: Instant) {
        let Some(mut s) = self.bdx.transfers.remove(&x) else {
            return;
        };
        while let Some(o) = s.outbox.front() {
            let (p, op, payload) = wire(o);
            let r = self.sessions.layer().send(
                x,
                Outgoing {
                    protocol: p,
                    opcode: op,
                    payload: &payload,
                    reliable: true,
                },
                now,
            );
            match r {
                Ok(()) => {
                    s.outbox.pop_front();
                }
                Err(weft_message::SendError::ReliablePending) => break,
                Err(_) => {
                    s.outbox.clear();
                    s.transfer.abort(None);
                }
            }
        }
        for e in s.transfer.take_events() {
            if let TransferEvent::Failed(bdx::Failure::Received(r)) = &e
                && s.transfer.is_initiator()
                && r.protocol == ProtocolId::BDX
                && r.code == bdx::code::RESPONDER_BUSY
                && let Some(key) = self.peer_key(s.session)
            {
                self.bdx.busy.insert(key, now + BDX_BUSY_BACKOFF);
            }
            match &s.logs {
                Some(p) => {
                    let answer = match &e {
                        TransferEvent::Accepted => {
                            s.accepted = true;
                            Some(p.accepted.clone())
                        }
                        // CORE-11.11.5.1-010: the client refused the
                        // SendInit.
                        TransferEvent::Failed(bdx::Failure::Received(_)) if !s.accepted => {
                            Some(p.refused.clone())
                        }
                        // No session could be established.
                        TransferEvent::Failed(_) if !s.accepted => Some(p.fallback.clone()),
                        _ => None,
                    };
                    if !matches!(e, TransferEvent::Accepted) {
                        self.core().diagnostics.log_transfer = false;
                    }
                    if let Some(fields) = answer {
                        self.complete_logs(p.ticket, fields, now);
                    }
                }
                None => self.bdx.events.push((x, e)),
            }
        }
        if s.transfer.is_ended() && s.outbox.is_empty() {
            self.sessions.layer().close_exchange(x, now);
        } else {
            self.bdx.transfers.insert(x, s);
        }
    }
}
