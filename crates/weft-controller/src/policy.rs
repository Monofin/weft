//! Commissioner and sender policies that sit beside the protocol: test
//! Vendor IDs (Core 2.5.2) and re-resolving an ICD that stops answering
//! (Core 4.12.2.1).

use std::collections::BTreeMap;
use std::ops::RangeInclusive;

use weft_dnssd::matter::{OperationalTxt, operational_instance_name};
use weft_message::{Event, MrpParameters, SessionHandle};
use weft_tlv::Value;

use crate::im::entries;

/// The Vendor IDs reserved for testing and development.
pub const TEST_VENDOR_IDS: RangeInclusive<u16> = 0xFFF1..=0xFFF4;

/// The ICD Management cluster.
pub const ICD_MANAGEMENT: u32 = 0x0046;

/// Whether `vendor_id` is one of the test Vendor IDs.
pub fn is_test_vendor(vendor_id: u16) -> bool {
    TEST_VENDOR_IDS.contains(&vendor_id)
}

/// Whether a device attested with `vendor_id` may be given operational
/// credentials: a test vendor's only once the user was told what that
/// risks and agreed (CORE-2.5.2-001).
pub fn may_commission(vendor_id: u16, user_accepted_risk: bool) -> bool {
    !is_test_vendor(vendor_id) || user_accepted_risk
}

/// Whether a node is an ICD: its root endpoint's ServerList holds ICD
/// Management.
pub fn is_icd(root_server_list: &Value) -> bool {
    entries(root_server_list)
        .iter()
        .any(|e| e.value == Value::Unsigned(ICD_MANAGEMENT.into()))
}

/// The sessions to ICDs, and when to look them up again.
#[derive(Clone, Debug, Default)]
pub struct IcdRediscovery {
    peers: BTreeMap<SessionHandle, (u64, u64)>,
}

impl IcdRediscovery {
    /// No sessions yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Notes that `session` is with `node_id` on the fabric of
    /// `compressed_fabric_id`, and whether that node is an ICD.
    pub fn session(
        &mut self,
        session: SessionHandle,
        compressed_fabric_id: u64,
        node_id: u64,
        icd: bool,
    ) {
        if icd {
            self.peers.insert(session, (compressed_fabric_id, node_id));
        } else {
            self.peers.remove(&session);
        }
    }

    /// Forgets a session.
    pub fn closed(&mut self, session: SessionHandle) {
        self.peers.remove(&session);
    }

    /// Takes a message layer event. When the first retransmission to an
    /// ICD went out, the operational instance to resolve, alongside the
    /// retries (CORE-4.12.2.1-011).
    pub fn on_event(&self, e: &Event) -> Option<String> {
        let Event::PeerUnresponsive { session } = e else {
            return None;
        };
        let (cfid, node) = self.peers.get(session)?;
        Some(operational_instance_name(*cfid, *node))
    }

    /// The MRP parameters to use from the resolved TXT record: the latest
    /// the node advertises.
    pub fn resolved(txt: &OperationalTxt) -> MrpParameters {
        txt.common.mrp()
    }
}
