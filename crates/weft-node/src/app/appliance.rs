//! What the appliance clusters of App 8 share: a setting that the thing
//! cannot take in some states of its operation.
//!
//! Temperature Control (App 8.2.6.1.3), Laundry Washer Controls (App
//! 8.6.6.3) and Laundry Dryer Controls (App 8.9.5.2) answer a change the
//! thing cannot take at that moment with INVALID_IN_STATE. When that is
//! depends on the appliance; an [`Interlock`] states it as the
//! OperationalState values of an Operational State cluster (or one
//! derived from it) on the same endpoint in which changes are refused.

use weft_tlv::Value;

/// The OperationalState attribute of Operational State and the clusters
/// derived from it (App 1.14.5.5).
pub const OPERATIONAL_STATE: u32 = 0x0004;

/// Settings are refused while the Operational State cluster `cluster`
/// on the endpoint is in one of `states`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interlock {
    /// The Operational State cluster, or one derived from it (Oven
    /// Cavity Operational State, say), which must be on the endpoint.
    pub cluster: u32,
    /// The OperationalState values in which a change is refused.
    pub states: Vec<u8>,
}

impl Interlock {
    /// Refused while the Operational State cluster (0x0060) is Running
    /// or Paused: a cycle under way.
    pub fn during_operation() -> Self {
        Self {
            cluster: super::operational_state::ID,
            states: vec![
                super::operational_state::state::RUNNING,
                super::operational_state::state::PAUSED,
            ],
        }
    }
}

/// The state an interlock follows, as last passed.
#[derive(Clone, Debug, Default)]
pub(crate) struct Lock {
    pub interlock: Option<Interlock>,
    pub state: Option<u8>,
}

impl Lock {
    pub fn new(interlock: Option<Interlock>) -> Self {
        Self {
            interlock,
            state: None,
        }
    }

    pub fn watches(&self) -> Option<(u32, u32)> {
        self.interlock
            .as_ref()
            .map(|i| (i.cluster, OPERATIONAL_STATE))
    }

    pub fn watched(&mut self, v: &Value) {
        self.state = super::uint(v).and_then(|n| u8::try_from(n).ok());
    }

    /// Whether a change is refused now.
    pub fn locked(&self) -> bool {
        match (&self.interlock, self.state) {
            (Some(i), Some(s)) => i.states.contains(&s),
            _ => false,
        }
    }
}
