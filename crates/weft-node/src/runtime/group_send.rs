//! Groupcast messages the node itself sends (the Sender feature of the
//! Groupcast cluster, Core 11.27.4.2): a command to every member of one of
//! the node's groups, as an unacknowledged group message (4.16.2) to the
//! group's multicast address, and, with the `provisional` feature, the
//! GroupcastTesting events of EnableSenderTesting (11.27.7.6).
//!
//! The node prepares the message; the application sends the datagram from
//! [`Node::poll_transmit`] and, to have sender testing report it, tells
//! the node how that went with [`Node::group_transmit_done`].

use std::net::{Ipv6Addr, SocketAddr};

use weft_im::message::{ActionMessage, InvokeRequest};
use weft_im::{CommandData, CommandPath};
use weft_message::group::{GroupKey, IANA_MULTICAST, group_session_id, per_group_multicast};
use weft_message::{Outgoing, ProtocolId};

use super::*;
use crate::groups::McastPolicy;

/// A command for every member of a group.
#[derive(Clone, Debug, PartialEq)]
pub struct GroupCommand {
    /// The fabric the group is on (its index on this node).
    pub fabric: u8,
    /// The Group ID.
    pub group: u16,
    /// Cluster.
    pub cluster: u32,
    /// Command.
    pub command: u32,
    /// The command's fields.
    pub fields: Value,
}

/// Why a group command was not sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupSendError {
    /// The node is not configured to send groupcast messages.
    NotSender,
    /// The node is not a member of the group on that fabric.
    NotMember,
    /// The group's key set has no key usable now.
    NoKey,
    /// The message would not fit in a UDP datagram.
    TooLarge,
    /// The advanced message counter could not be stored; nothing was
    /// sent.
    Store,
}

/// A prepared group message whose transmission sender testing reports.
#[derive(Clone, Debug)]
#[cfg_attr(not(feature = "provisional"), allow(dead_code))]
pub(super) struct PendingGroupSend {
    fabric: u8,
    group: u16,
    to: SocketAddr,
    data: Vec<u8>,
}

impl<S: Store> Node<S> {
    /// Sends `cmd` to every member of its group: an InvokeRequest with a
    /// group path and no response asked for, encrypted with the current
    /// epoch key of the group's key set and the node's Global Group
    /// Encrypted Data Message Counter, to the group's multicast address on
    /// the Matter port. The node must be a member of the group, if only
    /// for sending. The datagram it is in comes from
    /// [`Node::poll_transmit`]; the address it goes to is returned.
    pub fn send_group_command(
        &mut self,
        cmd: &GroupCommand,
        now: Instant,
    ) -> Result<SocketAddr, GroupSendError> {
        let now_us = self.clock.map(|c| c.utc_ms_at(self.ms(now)) * 1000);
        // A node without a data counter yet starts from a random value
        // (4.6.1.3).
        let fresh = if self.core().group_data_counter.is_none() {
            Some(weft_message::counter::initial_counter(&mut self.drbg))
        } else {
            None
        };
        let (key, source, to, counter) = {
            let mut c = self.core();
            if !c.groups.sender {
                return Err(GroupSendError::NotSender);
            }
            let f = c
                .groups
                .fabric(cmd.fabric)
                .ok_or(GroupSendError::NotMember)?;
            let m = f.member(cmd.group).ok_or(GroupSendError::NotMember)?;
            let mcast = m.mcast;
            let set = f.key_set_of(cmd.group);
            let epoch = c
                .groups
                .current_epoch(cmd.fabric, set, now_us)
                .ok_or(GroupSendError::NoKey)?;
            let k = weft_crypto::SymmetricKey(epoch.key);
            let key = GroupKey {
                fabric_index: cmd.fabric,
                key_set_id: set,
                session_id: group_session_id(&k),
                key: k,
                groups: vec![cmd.group],
                cache_and_sync: false,
            };
            let fabric = c.fabrics.get(cmd.fabric).ok_or(GroupSendError::NotMember)?;
            let (source, fabric_id) = (fabric.node_id, fabric.fabric_id);
            let ip = match mcast {
                McastPolicy::PerGroup => per_group_multicast(fabric_id, cmd.group),
                McastPolicy::IanaAddr => IANA_MULTICAST,
            };
            // The counter goes up by one for each message.
            let counter = match (c.group_data_counter, fresh) {
                (Some(v), _) => v.wrapping_add(1),
                (None, f) => f.unwrap_or(1),
            };
            c.group_data_counter = Some(counter);
            (
                key,
                source,
                SocketAddr::new(ip.into(), weft_message::udp::MATTER_PORT),
                counter,
            )
        };
        // The counter is stored before the message can go out, so that
        // it never goes back.
        self.dirty = true;
        self.save().map_err(|_| GroupSendError::Store)?;
        let payload = InvokeRequest {
            suppress_response: true,
            timed_request: false,
            invoke_requests: vec![CommandData {
                path: CommandPath {
                    endpoint: None,
                    cluster: Some(cmd.cluster),
                    command: Some(cmd.command),
                },
                fields: Some(cmd.fields.clone()),
                command_ref: None,
            }],
        }
        .encode();
        let layer = self.sessions.layer();
        // MCSP requests about this node's messages are answered with the
        // counter (4.18.5).
        layer.set_group_data_counter(Some(counter));
        let sent = layer.send_group(
            &key,
            source,
            cmd.group,
            counter,
            Outgoing {
                protocol: ProtocolId::INTERACTION_MODEL,
                opcode: InvokeRequest::OPCODE as u8,
                payload: &payload,
                reliable: false,
            },
            to,
        );
        match sent {
            Ok(()) => {}
            Err(weft_message::SendError::TooLarge) => return Err(GroupSendError::TooLarge),
            Err(_) => return Err(GroupSendError::NoKey),
        }
        #[cfg(feature = "provisional")]
        self.note_group_send(cmd.fabric, cmd.group, to);
        Ok(to)
    }

    /// Remembers the datagram just queued for `to` when sender testing is
    /// on for `fabric`, so that its transmission can be reported.
    #[cfg(feature = "provisional")]
    fn note_group_send(&mut self, fabric: u8, group: u16, to: SocketAddr) {
        if self.core().sender_under_test() != fabric {
            return;
        }
        let data = match self.sessions.layer().last_queued() {
            Some(t) if t.to == to => t.data.clone(),
            _ => return,
        };
        self.group_sends.push(PendingGroupSend {
            fabric,
            group,
            to,
            data,
        });
    }

    /// How the application's transmission of a datagram from
    /// [`Node::poll_transmit`] went: sent from `source` (when known), or
    /// not. Only groupcast messages the node prepared while sender testing
    /// was on matter: each is reported with a GroupcastTesting event,
    /// Success or SendFailure (11.27.7.6). Other datagrams are ignored.
    pub fn group_transmit_done(
        &mut self,
        t: &weft_message::Transmit,
        source: Option<Ipv6Addr>,
        sent: bool,
        now: Instant,
    ) {
        let Some(i) = self
            .group_sends
            .iter()
            .position(|p| p.to == t.to && p.data == t.data)
        else {
            return;
        };
        let p = self.group_sends.remove(i);
        #[cfg(feature = "provisional")]
        {
            if self.core().sender_under_test() != p.fabric {
                return;
            }
            let report = clusters::groupcast::TestReport {
                source,
                destination: v6(p.to.ip()),
                group: Some(p.group),
                ..Default::default()
            };
            let result = if sent {
                clusters::groupcast::TestResult::Success
            } else {
                clusters::groupcast::TestResult::SendFailure
            };
            let ts = self.engine.timestamp(now);
            self.engine.emit(clusters::groupcast::testing_event(
                p.fabric, &report, result, ts,
            ));
        }
        #[cfg(not(feature = "provisional"))]
        let _ = (p, source, sent, now);
    }

    /// Forgets the prepared messages of sender testing once it has ended.
    pub(super) fn group_sends_tick(&mut self) {
        if self.group_sends.is_empty() {
            return;
        }
        let fut = self.core().sender_under_test();
        self.group_sends.retain(|p| p.fabric == fut);
    }
}
