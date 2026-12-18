//! The Matter Interaction Model, per the Matter 1.6.1 Core Specification.
//!
//! * [`message`], [`ib`], [`path`], [`status`]: the TLV encoding of every
//!   Interaction Model message and information block (chapter 10, with the
//!   field rules of 8.9 and the status codes of 8.10).
//!
//! Requirement IDs (for example `CORE-10.7.3-004`) refer to rows of
//! `docs/requirements/requirements.csv`.

#![forbid(unsafe_code)]

pub mod acl;
pub mod clusters;
#[doc(hidden)]
pub mod codec;
pub mod engine;
mod error;
pub mod ib;
pub mod message;
pub mod model;
pub mod path;
pub mod status;

pub use error::DecodeError;
pub use ib::*;
pub use message::*;
pub use path::*;
pub use status::*;
