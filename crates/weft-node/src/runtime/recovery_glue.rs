//! Network Recovery (Core 5.9), provisional: the runtime side of
//! [`crate::recovery`]. The application tells the node when its
//! operational network goes and comes back, carries the recovery channel
//! (BTP over BLE or Wi-Fi PAF, its own) to and from the node, and carries
//! out the [`RecoveryAction`]s.

use super::*;
use crate::clusters::general_commissioning::NetworkRecoveryReason;
use crate::recovery::{Phase, RecoveryAction};

impl<St: Store> Node<St> {
    /// The operational network is lost, or the node could not join it,
    /// for `reason`. The node keeps trying it, then enters Network
    /// Recovery (5.9.3 step 3): see [`Node::take_recovery_actions`].
    /// `false` (and nothing happens) for a node without Network Recovery
    /// or on no fabric: an uncommissioned node has nothing to recover.
    pub fn network_lost(
        &mut self,
        reason: NetworkRecoveryReason,
        now: Instant,
    ) -> io::Result<bool> {
        let commissioned = !self.core().fabrics.is_empty();
        let Some(f) = self.recovery_flow().filter(|_| commissioned) else {
            return Ok(false);
        };
        f.lost(reason, now);
        self.recovery_sync(now);
        self.pump(now)?;
        Ok(true)
    }

    /// The node is on its operational network again: on its own, or by
    /// the ConnectNetwork of a recovery session (5.9.3 step 14). Without
    /// a recovery session the flow is over; with one, it goes on over the
    /// operational network until CommissioningComplete.
    pub fn network_restored(&mut self, now: Instant) -> io::Result<()> {
        if let Some(f) = self.recovery_flow() {
            f.restored(now);
            self.recovery_sync(now);
        }
        // Operational discovery on the network again (5.9.3 step 15).
        self.network_interfaces_changed(now)
    }

    /// The user did what CommissioningModeInitialStepsHint says, while
    /// the node is in Network Recovery: the procedure starts again, with
    /// a new announcement (5.9.3 step 5). [`Node::open_window_by_user`]
    /// does the same. Whether it restarted.
    pub fn recovery_initial_steps(&mut self, now: Instant) -> io::Result<bool> {
        let r = self.recovery_restart(now);
        self.pump(now)?;
        Ok(r)
    }

    pub(super) fn recovery_restart(&mut self, now: Instant) -> bool {
        let Some(f) = self.recovery_flow() else {
            return false;
        };
        let r = f.initial_steps(now);
        self.recovery_sync(now);
        r
    }

    /// What the radios are to do, in order.
    pub fn take_recovery_actions(&mut self) -> Vec<RecoveryAction> {
        self.recovery
            .as_mut()
            .map(|f| f.take_actions())
            .unwrap_or_default()
    }

    /// Where the node is in the flow; `None` without Network Recovery.
    pub fn recovery_phase(&self) -> Option<Phase> {
        self.recovery.as_ref().map(|f| f.phase())
    }

    /// An Administrator connected to the node over a commissioning
    /// channel while it announces its need for recovery: the handle
    /// names the channel in [`Node::receive_recovery_channel`],
    /// [`Node::recovery_channel_closed`] and
    /// [`Node::poll_recovery_channel`]. Only CASE is answered on it
    /// (5.9.1). `None` when the node is not announcing, or a recovery
    /// session is already up: the channel is to be refused.
    pub fn recovery_channel_opened(&mut self, now: Instant) -> Option<ConnectionHandle> {
        self.recovery.as_ref().filter(|f| f.reachable())?;
        Some(self.sessions.channel_opened(now))
    }

    /// One whole Matter message arrived on a recovery channel (the
    /// channel's own framing, BTP, already undone).
    pub fn receive_recovery_channel(
        &mut self,
        channel: ConnectionHandle,
        message: &[u8],
        now: Instant,
    ) -> io::Result<()> {
        if !self.sessions.message_layer().is_channel(channel) {
            return Ok(());
        }
        if !recovery_channel_admits(message) {
            // Not CASE: dropped, so that nothing but a CASE session (and
            // what it carries) runs on the channel (5.9.1, 5.9.3 step 9).
            return Ok(());
        }
        self.sessions.receive_channel(channel, message, now);
        self.pump(now)
    }

    /// A recovery channel ended.
    pub fn recovery_channel_closed(
        &mut self,
        channel: ConnectionHandle,
        now: Instant,
    ) -> io::Result<()> {
        if !self.sessions.message_layer().is_channel(channel) {
            return Ok(());
        }
        self.sessions.connection_closed(channel, now);
        self.pump(now)
    }

    /// The next thing for the recovery channel driver to do: send one
    /// whole message, or close the channel.
    pub fn poll_recovery_channel(&mut self) -> Option<StreamOutput> {
        self.sessions.poll_channel()
    }

    // ----- hooks -------------------------------------------------------------

    /// The flow, with the node's current Recovery Identifier.
    fn recovery_flow(&mut self) -> Option<&mut crate::recovery::Flow> {
        let id = self.core().network_recovery.map(|r| r.identifier);
        let f = self.recovery.as_mut()?;
        if let Some(id) = id {
            f.set_identifier(id);
        }
        Some(f)
    }

    pub(super) fn recovery_tick(&mut self, now: Instant) {
        if let Some(f) = self.recovery_flow()
            && f.poll_timeout().is_some_and(|t| t <= now)
        {
            f.tick(now);
            self.recovery_sync(now);
        }
    }

    pub(super) fn recovery_factory_reset(&mut self, now: Instant) {
        if let Some(f) = self.recovery.as_mut() {
            *f = crate::recovery::Flow::new(f.config().clone(), [0; 8]);
            self.recovery_sync(now);
        }
    }

    /// A CASE session is up. Over a recovery channel it is the recovery
    /// session (5.9.3 steps 9, 10), or it is closed: such a channel is for
    /// recovery alone (5.9.1).
    pub(super) fn recovery_case(&mut self, session: SessionHandle, now: Instant) {
        let Some(Link::Channel(_)) = self.sessions.message_layer().session_link(session) else {
            return;
        };
        let fabric = self
            .sessions
            .session_info(session)
            .map_or(0, |i| i.fabric_index);
        let taken = self
            .recovery_flow()
            .is_some_and(|f| f.secured(session.id(), now));
        if taken {
            self.core().recovery_secured(session.id(), fabric);
            self.recovery_sync(now);
        } else {
            self.sessions.close_session(session, now);
        }
    }

    /// The recovery session, while there is one.
    fn recovery_session(&self) -> Option<u64> {
        self.recovery.as_ref().and_then(|f| f.session())
    }

    /// A session closed. When it is the recovery session and the node has
    /// not joined its network yet, the procedure failed (5.9.3 step 9).
    pub(super) fn recovery_session_closed(&mut self, session: SessionHandle, now: Instant) {
        if self.recovery_session() != Some(session.id()) {
            return;
        }
        self.core().recovery_session_ended();
        let before = Phase::Recovering {
            session: session.id(),
            operational: false,
        };
        if let Some(f) = self.recovery.as_mut()
            && f.phase() == before
        {
            f.failed(now);
            self.recovery_sync(now);
        }
    }

    /// A connection ended: the recovery session on a recovery channel
    /// goes with it; a TCP session would wait for its peer to come back
    /// (4.15.1), a recovery channel's does not.
    pub(super) fn recovery_channel_gone(&mut self, sessions: &[SessionHandle], now: Instant) {
        for s in sessions {
            if self.recovery_session() == Some(s.id()) {
                self.sessions.close_session(*s, now);
            }
        }
    }

    /// The fail-safe ended: committed by CommissioningComplete over the
    /// operational network (the flow is over, 5.9.3 step 16), or expired
    /// (the procedure failed; autonomous attempts resume, 5.9.3 step 9).
    pub(super) fn recovery_fail_safe_ended(&mut self, committed: bool, now: Instant) {
        let Some(session) = self.recovery_session() else {
            return;
        };
        let Some(f) = self.recovery.as_mut() else {
            return;
        };
        if committed {
            // CommissioningComplete is only taken over the operational
            // network (5.9.3 step 16): the node is on it, whether or not
            // the application has said so yet.
            f.restored(now);
            if !f.completed() {
                return;
            }
        } else {
            f.failed(now);
        }
        self.core().recovery_session_ended();
        self.recovery_sync(now);
        // The recovery session was for the recovery only (5.9.1).
        let found = self
            .sessions
            .sessions()
            .map(|(h, _)| h)
            .find(|h| h.id() == session);
        if let Some(s) = found {
            self.sessions.close_session(s, now);
        }
    }

    /// Keeps NetworkRecoveryReason as the flow has it, and closes the
    /// recovery channels once the node is back online.
    fn recovery_sync(&mut self, now: Instant) {
        let Some(f) = self.recovery.as_ref() else {
            return;
        };
        let reason = f.reason();
        let online = f.phase() == Phase::Online;
        self.core().set_network_recovery_reason(reason);
        if online {
            let layer = self.sessions.message_layer();
            let channels: Vec<ConnectionHandle> = layer
                .connections()
                .filter(|c| layer.is_channel(*c))
                .collect();
            for c in channels {
                self.sessions.layer().close_connection(c, now);
            }
        }
    }
}

/// Whether a message that came on a recovery channel may go on: secured
/// messages (the session layer then checks they belong to a session on
/// that channel), and of the unsecured ones only those an initiator sends
/// in CASE. PASE, User Directed Commissioning and the rest are not for a
/// recovery channel.
fn recovery_channel_admits(message: &[u8]) -> bool {
    use weft_message::status::opcode;
    use weft_message::{MessageHeader, PayloadHeader, ProtocolId};
    let Ok((h, n)) = MessageHeader::decode(message) else {
        return false;
    };
    if !h.is_unsecured() {
        return true;
    }
    let Some(Ok((p, _))) = message.get(n..).map(PayloadHeader::decode) else {
        return false;
    };
    p.protocol == ProtocolId::SECURE_CHANNEL
        && matches!(
            p.opcode,
            opcode::CASE_SIGMA1 | opcode::CASE_SIGMA3 | opcode::STATUS_REPORT
        )
}
