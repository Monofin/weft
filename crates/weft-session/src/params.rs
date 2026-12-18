//! Session parameters (Core 4.13.1) and the revision numbers they carry.

use std::time::Duration;

use weft_message::MrpParameters;
use weft_tlv::{Tag, Writer};

use crate::fields::{Fields, SchemaError};

/// The Data Model revision of this implementation: 21 in the 1.6.1
/// revision history (7.1.1).
pub const DATA_MODEL_REVISION: u16 = 21;
/// The Interaction Model revision: 13 in the 1.6.1 revision history
/// (8.1.1).
pub const INTERACTION_MODEL_REVISION: u16 = 13;
/// SpecificationVersion for Matter 1.6.1 (11.1.5.22): 0x01060100.
pub const SPECIFICATION_VERSION: u32 = 0x0106_0100;
/// MaxPathsPerInvoke (11.1.5.23) this node supports.
pub const MAX_PATHS_PER_INVOKE: u16 = 1;
/// SUPPORTED_TRANSPORTS: no bits set, MRP only (Table 7).
pub const SUPPORTED_TRANSPORTS: u16 = 0;

/// The session-parameter-struct of 4.13.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionParameters {
    /// SESSION_IDLE_INTERVAL, SESSION_ACTIVE_INTERVAL and
    /// SESSION_ACTIVE_THRESHOLD.
    pub mrp: MrpParameters,
    /// DATA_MODEL_REVISION; absent means 16 or 17.
    pub data_model_revision: Option<u16>,
    /// INTERACTION_MODEL_REVISION; absent means 10 or 11.
    pub interaction_model_revision: Option<u16>,
    /// SPECIFICATION_VERSION; absent means below 0x01030000.
    pub specification_version: Option<u32>,
    /// MAX_PATHS_PER_INVOKE; absent means 1.
    pub max_paths_per_invoke: u16,
    /// SUPPORTED_TRANSPORTS; absent means MRP only.
    pub supported_transports: u16,
    /// MAX_TCP_MESSAGE_SIZE; only with TCP in `supported_transports`.
    pub max_tcp_message_size: Option<u32>,
}

impl SessionParameters {
    /// This node's parameters: the default MRP intervals of Table 23 (a
    /// mains-powered node answers well within them) and the revisions of
    /// this implementation.
    pub fn local() -> Self {
        Self {
            mrp: MrpParameters::default(),
            data_model_revision: Some(DATA_MODEL_REVISION),
            interaction_model_revision: Some(INTERACTION_MODEL_REVISION),
            specification_version: Some(SPECIFICATION_VERSION),
            max_paths_per_invoke: MAX_PATHS_PER_INVOKE,
            supported_transports: SUPPORTED_TRANSPORTS,
            max_tcp_message_size: None,
        }
    }

    /// Writes the structure with `tag`. Every field this node knows is
    /// sent, which includes SESSION_ACTIVE_INTERVAL whenever a later tag is
    /// (CORE-4.13.1-005, CORE-4.13.1-006); MAX_TCP_MESSAGE_SIZE only with
    /// TCP (CORE-4.13.1-007).
    pub fn write(&self, w: &mut Writer, tag: Tag) -> Result<(), weft_tlv::Error> {
        w.start_structure(tag)?;
        w.unsigned(Tag::Context(1), self.mrp.idle_interval.as_millis() as u64)?;
        w.unsigned(Tag::Context(2), self.mrp.active_interval.as_millis() as u64)?;
        w.unsigned(
            Tag::Context(3),
            self.mrp.active_threshold.as_millis() as u64,
        )?;
        if let Some(v) = self.data_model_revision {
            w.unsigned(Tag::Context(4), v.into())?;
        }
        if let Some(v) = self.interaction_model_revision {
            w.unsigned(Tag::Context(5), v.into())?;
        }
        if let Some(v) = self.specification_version {
            w.unsigned(Tag::Context(6), v.into())?;
        }
        w.unsigned(Tag::Context(7), self.max_paths_per_invoke.into())?;
        w.unsigned(Tag::Context(8), self.supported_transports.into())?;
        if self.supported_transports & TCP_TRANSPORTS != 0
            && let Some(v) = self.max_tcp_message_size
        {
            w.unsigned(Tag::Context(9), v.into())?;
        }
        w.end_container()
    }

    /// Reads a received structure. Absent MRP fields take the defaults of
    /// Table 23 (CORE-4.13.1-001); the receiver does not assume
    /// SESSION_ACTIVE_INTERVAL is present.
    pub fn read(f: &Fields<'_>) -> Result<Self, SchemaError> {
        let d = MrpParameters::default();
        let ms = |v: Option<u64>, dflt: Duration| v.map(Duration::from_millis).unwrap_or(dflt);
        Ok(Self {
            mrp: MrpParameters {
                idle_interval: ms(
                    f.uint(1, u32::MAX.into(), "SESSION_IDLE_INTERVAL")?,
                    d.idle_interval,
                ),
                active_interval: ms(
                    f.uint(2, u32::MAX.into(), "SESSION_ACTIVE_INTERVAL")?,
                    d.active_interval,
                ),
                active_threshold: ms(
                    f.uint(3, u16::MAX.into(), "SESSION_ACTIVE_THRESHOLD")?,
                    d.active_threshold,
                ),
            },
            data_model_revision: f
                .uint(4, u16::MAX.into(), "DATA_MODEL_REVISION")?
                .map(|v| v as u16),
            interaction_model_revision: f
                .uint(5, u16::MAX.into(), "INTERACTION_MODEL_REVISION")?
                .map(|v| v as u16),
            specification_version: f
                .uint(6, u32::MAX.into(), "SPECIFICATION_VERSION")?
                .map(|v| v as u32),
            max_paths_per_invoke: f
                .uint(7, u16::MAX.into(), "MAX_PATHS_PER_INVOKE")?
                .map_or(1, |v| v as u16),
            supported_transports: f
                .uint(8, u16::MAX.into(), "SUPPORTED_TRANSPORTS")?
                .map_or(0, |v| v as u16),
            max_tcp_message_size: f
                .uint(9, u32::MAX.into(), "MAX_TCP_MESSAGE_SIZE")?
                .map(|v| v as u32),
        })
    }
}

/// The TCP client and server bits of SUPPORTED_TRANSPORTS (Table 7).
const TCP_TRANSPORTS: u16 = 0b0000_0110;

#[cfg(test)]
mod tests {
    use super::*;
    use weft_tlv::{Element, Value};

    // req: CORE-4.13.1-001, CORE-4.13.1-005, CORE-4.13.1-006, CORE-4.13.1-007
    #[test]
    fn round_trip_and_defaults() {
        let mut w = Writer::new();
        SessionParameters::local()
            .write(&mut w, Tag::Anonymous)
            .unwrap();
        let b = w.finish().unwrap();
        let el = Element::decode(&b).unwrap();
        let Value::Structure(m) = &el.value else {
            panic!()
        };
        let tags: Vec<_> = m.iter().map(|e| e.tag).collect();
        assert_eq!(
            tags,
            (1..=8).map(Tag::Context).collect::<Vec<_>>(),
            "2 is present with 4..8; 9 is not"
        );
        assert_eq!(
            SessionParameters::read(&Fields(m)).unwrap(),
            SessionParameters::local()
        );

        // Only an idle interval: everything else takes its default.
        let mut w = Writer::new();
        w.start_structure(Tag::Anonymous).unwrap();
        w.unsigned(Tag::Context(1), 5000).unwrap();
        w.end_container().unwrap();
        let el = Element::decode(&w.finish().unwrap()).unwrap();
        let Value::Structure(m) = &el.value else {
            panic!()
        };
        let p = SessionParameters::read(&Fields(m)).unwrap();
        assert_eq!(p.mrp.idle_interval, Duration::from_millis(5000));
        assert_eq!(p.mrp.active_interval, Duration::from_millis(300));
        assert_eq!(p.mrp.active_threshold, Duration::from_millis(4000));
        assert_eq!((p.max_paths_per_invoke, p.supported_transports), (1, 0));
        assert_eq!(p.data_model_revision, None);
    }

    // A mains-powered node answers well within the default intervals, so
    // it advertises them.
    // req: CORE-4.13.1-002, CORE-4.13.1-003, CORE-4.13.1-004
    #[test]
    fn local_mrp_defaults() {
        let m = SessionParameters::local().mrp;
        assert_eq!(m.idle_interval, Duration::from_millis(500));
        assert_eq!(m.active_interval, Duration::from_millis(300));
        assert_eq!(m.active_threshold, Duration::from_millis(4000));
    }

    #[test]
    fn revisions() {
        assert_eq!(SPECIFICATION_VERSION >> 24, 1);
        assert_eq!((SPECIFICATION_VERSION >> 16) & 0xFF, 6);
        assert_eq!((SPECIFICATION_VERSION >> 8) & 0xFF, 1);
    }
}
