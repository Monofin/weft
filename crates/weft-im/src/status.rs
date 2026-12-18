//! Interaction Model status codes (8.10) and StatusIB (8.9.5.4, 10.6.17).

use weft_tlv::{Tag, Value, Writer};

use crate::DecodeError;
use crate::codec::{Fields, U8, ctx};

/// An Interaction Model status code (8.10).
///
/// Kept as the raw octet so that a code this build does not know can still
/// be carried and reported; [`Status::is_common`] tells the defined common
/// codes apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Status(pub u8);

macro_rules! codes {
    ($($name:ident = $v:literal,)*) => {
        impl Status {
            $(
                #[allow(missing_docs)]
                pub const $name: Status = Status($v);
            )*

            /// The code's name in the 8.10.1 table, if it is a defined
            /// common code.
            pub fn name(self) -> Option<&'static str> {
                match self.0 {
                    $($v => Some(stringify!($name)),)*
                    _ => None,
                }
            }
        }
    };
}

codes! {
    SUCCESS = 0x00,
    FAILURE = 0x01,
    INVALID_SUBSCRIPTION = 0x7D,
    UNSUPPORTED_ACCESS = 0x7E,
    UNSUPPORTED_ENDPOINT = 0x7F,
    INVALID_ACTION = 0x80,
    UNSUPPORTED_COMMAND = 0x81,
    INVALID_COMMAND = 0x85,
    UNSUPPORTED_ATTRIBUTE = 0x86,
    CONSTRAINT_ERROR = 0x87,
    UNSUPPORTED_WRITE = 0x88,
    RESOURCE_EXHAUSTED = 0x89,
    NOT_FOUND = 0x8B,
    INVALID_DATA_TYPE = 0x8D,
    UNSUPPORTED_READ = 0x8F,
    DATA_VERSION_MISMATCH = 0x92,
    TIMEOUT = 0x94,
    UNSUPPORTED_NODE = 0x9B,
    BUSY = 0x9C,
    ACCESS_RESTRICTED = 0x9D,
    UNSUPPORTED_CLUSTER = 0xC3,
    NEEDS_TIMED_INTERACTION = 0xC6,
    UNSUPPORTED_EVENT = 0xC7,
    PATHS_EXHAUSTED = 0xC8,
    TIMED_REQUEST_MISMATCH = 0xC9,
    FAILSAFE_REQUIRED = 0xCA,
    INVALID_IN_STATE = 0xCB,
    NO_COMMAND_RESPONSE = 0xCC,
    TERMS_AND_CONDITIONS_CHANGED = 0xCD,
    MAINTENANCE_REQUIRED = 0xCE,
    DYNAMIC_CONSTRAINT_ERROR = 0xCF,
    ALREADY_EXISTS = 0xD0,
    INVALID_TRANSPORT_TYPE = 0xD1,
}

impl Status {
    /// Whether this is SUCCESS.
    pub fn is_success(self) -> bool {
        self == Self::SUCCESS
    }

    /// Whether this is one of the common codes defined in 8.10.1.
    pub fn is_common(self) -> bool {
        self.name().is_some()
    }

    /// Whether this value lies in the cluster-scoped range 0x02..=0x10
    /// (8.10, status code ranges).
    pub fn is_cluster_range(self) -> bool {
        (0x02..=0x10).contains(&self.0)
    }

    /// Whether a sender may indicate this code (CORE-8.10-002: a code that
    /// is not defined, in any range, is reserved and never sent).
    pub fn may_send(self) -> bool {
        self.is_common() || self.is_cluster_range()
    }
}

/// A status with an optional cluster-specific status (8.9.5.4, 10.6.17).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatusIB {
    /// The common status code.
    pub status: Status,
    /// A cluster-defined status code, when the cluster defines one.
    pub cluster_status: Option<u8>,
}

impl StatusIB {
    /// A status with no cluster status.
    pub fn new(status: Status) -> Self {
        Self {
            status,
            cluster_status: None,
        }
    }

    /// A cluster-specific status code associated with FAILURE, the default
    /// association (7.10.7).
    pub fn cluster(code: u8) -> Self {
        Self {
            status: Status::FAILURE,
            cluster_status: Some(code),
        }
    }

    /// A cluster-specific status code the cluster defines as associated
    /// with SUCCESS (7.10.7).
    pub fn cluster_success(code: u8) -> Self {
        Self {
            status: Status::SUCCESS,
            cluster_status: Some(code),
        }
    }

    /// SUCCESS.
    pub const SUCCESS: Self = Self {
        status: Status::SUCCESS,
        cluster_status: None,
    };

    pub(crate) fn write(&self, tag: Tag, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        w.start_structure(tag)?;
        w.unsigned(ctx(0), self.status.0.into())?;
        if let Some(c) = self.cluster_status {
            w.unsigned(ctx(1), c.into())?;
        }
        w.end_container()
    }

    pub(crate) fn from_value(v: &Value) -> Result<Self, DecodeError> {
        let f = Fields::structure(v, "StatusIB")?;
        Ok(Self {
            status: Status(f.uint_req(0, U8, "StatusIB.Status")? as u8),
            cluster_status: f.uint(1, U8, "StatusIB.ClusterStatus")?.map(|c| c as u8),
        })
    }
}

impl From<Status> for StatusIB {
    fn from(s: Status) -> Self {
        Self::new(s)
    }
}
