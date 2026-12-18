//! The data model (chapter 7): conformance, data types and constraints,
//! identifiers, and the definitions of clusters and their elements.

pub mod cluster;
pub mod common;
pub mod conformance;
pub mod event;
pub mod fabric;
pub mod mei;
pub mod money;
pub mod types;

/// The Data Model revision Weft implements: the highest in the 7.1.1
/// revision history of Matter 1.6.1.
pub const DATA_MODEL_REVISION: u16 = 21;

/// The revision to compare against the 7.1.1 history: Matter 1.0 counts
/// as revision 16, and each later release numbers from 17 (CORE-7.1.1-001).
pub fn effective_data_model_revision(revision: u16) -> u16 {
    if revision == 1 { 16 } else { revision }
}
