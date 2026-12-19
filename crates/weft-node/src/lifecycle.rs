//! Lifecycle diagnostics: secure sessions and subscriptions as they start
//! and end, with the peer each belongs to, for a host that logs or counts
//! them. Set an observer with [`crate::runtime::Node::set_lifecycle_observer`].
//!
//! This interface is additive and stable: new events and reasons may be
//! added (the enums are `#[non_exhaustive]`), and existing ones keep their
//! fields and meaning.

pub use weft_im::engine::SubscriptionEndReason;
pub use weft_session::CloseReason as SessionCloseReason;

/// How a secure session was established.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SessionKind {
    /// CASE (4.14.2), in full.
    Case,
    /// CASE by Session Resumption (4.14.2.2).
    CaseResumed,
    /// PASE (4.14.1).
    Pase,
}

/// The peer a session or subscription belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Peer {
    /// The local Fabric Index; 0 for a PASE session before AddNOC.
    pub fabric_index: u8,
    /// The peer's Node ID; 0 for PASE.
    pub node_id: u64,
    /// The Local Session Identifier: the Session ID the peer puts on its
    /// messages to this node (4.13.2.4). Reused once the session is gone.
    pub session_id: u16,
}

/// Something that happened to a session or a subscription.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LifecycleEvent {
    /// A secure session is ready for application data.
    SessionEstablished {
        /// The peer and session.
        peer: Peer,
        /// How.
        kind: SessionKind,
    },
    /// A secure session closed. The subscriptions reporting on it moved
    /// to the subscriber's other session, or ended; each is reported
    /// first.
    SessionClosed {
        /// The peer and session.
        peer: Peer,
        /// Why.
        reason: SessionCloseReason,
    },
    /// A subscription was primed and is active.
    SubscriptionCreated {
        /// The SubscriptionId.
        subscription_id: u32,
        /// The subscriber, and the session its reports use.
        peer: Peer,
        /// The negotiated MaxInterval, in seconds.
        max_interval: u16,
    },
    /// A subscription moved to another session with the same subscriber:
    /// the one it reported on closed, or the subscriber has since been
    /// heard on a newer one. If a report was in flight, the next report
    /// carries all its data again.
    SubscriptionMoved {
        /// The SubscriptionId.
        subscription_id: u32,
        /// The subscriber, and the session its reports use now.
        peer: Peer,
        /// The Local Session ID it reported on before.
        from_session_id: u16,
    },
    /// A subscription ended. One that ends with
    /// [`SubscriptionEndReason::Replaced`] gave way to a new subscription
    /// from the same subscriber, reported as created once it is primed.
    SubscriptionEnded {
        /// The SubscriptionId.
        subscription_id: u32,
        /// The subscriber, and the session its reports used.
        peer: Peer,
        /// Why.
        reason: SubscriptionEndReason,
        /// Whether it had been primed; if not, it was never reported as
        /// created.
        was_active: bool,
    },
}

/// Receives lifecycle events, in the order they happen, on the thread that
/// drives the node.
pub type LifecycleObserver = Box<dyn FnMut(&LifecycleEvent) + Send>;
