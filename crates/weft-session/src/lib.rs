//! The Matter secure channel above the message layer: session parameters
//! (4.13.1), PASE (4.14.1), Secure Channel status reports (4.11.1) and
//! session management.

#![forbid(unsafe_code)]

pub mod case;
pub mod fabric;
pub mod fields;
pub mod manager;
pub mod params;
pub mod pase;
#[cfg(test)]
pub(crate) mod testing;

pub use manager::{
    CloseReason, EstablishFailure, PaseWindow, SessionEvent, SessionInfo, SessionManager,
};
pub use params::SessionParameters;
