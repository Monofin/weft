//! The Matter message layer, as chapter 4 of the Matter 1.6.1 Core
//! Specification defines it: message frames (4.4), message counters (4.6),
//! message processing (4.7), message security (4.8) and privacy (4.9),
//! exchanges (4.10), the Message Reliability Protocol (4.12), message
//! framing over TCP (4.5, 4.15) and Status Reports (Appendix D).
//!
//! The crate does no I/O and reads no clock: callers pass in the current
//! time and received datagrams, and take out datagrams to send and the
//! time of the next timer.

#![forbid(unsafe_code)]

pub mod counter;
pub mod group;
pub mod header;
pub mod ids;
pub mod layer;
pub mod mrp;
pub mod security;
pub mod status;
pub mod tcp;
pub mod udp;

pub use header::{Destination, FixedHeader, FrameError, MessageHeader, PayloadHeader, SessionType};
pub use ids::ProtocolId;
pub use layer::{
    ConnectionHandle, DropReason, Establishment, Event, ExchangeHandle, GroupDropReason,
    GroupDropped, GroupReceived, Link, MessageLayer, Outgoing, Received, Role, SecureSessionConfig,
    SendError, SessionHandle, StreamOutput, Transmit,
};
pub use mrp::MrpParameters;
pub use status::{GeneralCode, StatusReport};
