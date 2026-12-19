//! The controller side of Matter 1.6.1: what a client, commissioner or
//! administrator does toward Matter nodes. Device discovery as a
//! commissioner (4.3, 5.4), the commissioning flows (5.5, 5.7), device
//! attestation verification (6.2, 6.3), operational credential issuance
//! (6.4), administrator tasks (11.19, 12.3, 12.4), Interaction Model
//! client policy, User Directed Commissioning, group and access
//! administration, ICD clients, Fabric Synchronization and the
//! Distributed Compliance Ledger (11.23).
//!
//! Like the node, the crate is sans-IO and reads no clock: each part
//! builds the requests a controller sends and interprets what comes back,
//! keeping the state the specification asks a controller to keep. The
//! caller carries datagrams and requests over its own transport and
//! Interaction Model client (for example `weft_im::engine::client`) and
//! passes in the current time.

#![forbid(unsafe_code)]

pub mod aac;
pub mod acl;
pub mod admin;
pub mod app;
pub mod attestation;
pub mod casting;
pub mod commissioner;
pub mod commissioning;
pub mod composition;
#[cfg(feature = "provisional")]
pub mod content_control;
pub mod dcl;
pub mod discovery;
pub mod fabric_admin;
pub mod fabric_sync;
pub mod fields;
pub mod flows;
pub mod groups;
pub mod guide;
pub mod heuristics;
pub mod icd;
pub mod ids;
pub mod im;
pub mod issuer;
pub mod joint_fabric;
pub mod location;
pub mod policy;
#[cfg(feature = "provisional")]
pub mod recovery;
pub mod revocation;
pub mod setup;
pub mod tags;
pub mod tls;
pub mod udc;
