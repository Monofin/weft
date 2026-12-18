//! Node identifiers (Core 2.5.5) and protocol identifiers (Core 4.4.3.4).

/// The Unspecified Node ID (2.5.5.6). It never appears in messages; the
/// nonce of a PASE session uses it (4.8.1.1).
pub const UNSPECIFIED_NODE_ID: u64 = 0;

/// The first Operational Node ID (Table 4).
pub const MIN_OPERATIONAL_NODE_ID: u64 = 0x0000_0000_0000_0001;
/// The last Operational Node ID (Table 4).
pub const MAX_OPERATIONAL_NODE_ID: u64 = 0xFFFF_FFEF_FFFF_FFFF;

/// Whether `id` lies in the Operational Node ID range (Table 4).
pub fn is_operational_node_id(id: u64) -> bool {
    (MIN_OPERATIONAL_NODE_ID..=MAX_OPERATIONAL_NODE_ID).contains(&id)
}

/// The Group Node ID of a Group ID: `0xFFFF_FFFF_FFFF_xxxx` (2.5.5.2).
pub fn group_node_id(group_id: u16) -> u64 {
    0xFFFF_FFFF_FFFF_0000 | u64::from(group_id)
}

/// The Group ID inside a Group Node ID, if `id` is one (2.5.5.2).
pub fn group_id_of(id: u64) -> Option<u16> {
    (id >> 16 == 0xFFFF_FFFF_FFFF).then_some(id as u16)
}

/// A fully qualified protocol: Protocol Vendor ID and Protocol ID
/// (4.4.3.4, 4.4.3.5). In a status report it is the 32-bit value
/// `vendor << 16 | id` (D.3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProtocolId {
    /// Protocol Vendor ID; 0 is the Matter Standard Vendor ID.
    pub vendor: u16,
    /// Protocol ID within the vendor's space.
    pub id: u16,
}

impl ProtocolId {
    /// PROTOCOL_ID_SECURE_CHANNEL (Table 14).
    pub const SECURE_CHANNEL: Self = Self::standard(0x0000);
    /// PROTOCOL_ID_INTERACTION_MODEL (Table 14).
    pub const INTERACTION_MODEL: Self = Self::standard(0x0001);
    /// PROTOCOL_ID_BDX (Table 14).
    pub const BDX: Self = Self::standard(0x0002);
    /// PROTOCOL_ID_USER_DIRECTED_COMMISSIONING (Table 14).
    pub const USER_DIRECTED_COMMISSIONING: Self = Self::standard(0x0003);
    /// PROTOCOL_ID_FOR_TESTING (Table 14).
    pub const FOR_TESTING: Self = Self::standard(0x0004);

    /// A protocol of the Matter Standard Vendor ID.
    pub const fn standard(id: u16) -> Self {
        Self { vendor: 0, id }
    }

    /// The 32-bit form used in status reports (D.3.2).
    pub const fn to_u32(self) -> u32 {
        (self.vendor as u32) << 16 | self.id as u32
    }

    /// Parses the 32-bit form used in status reports (D.3.2).
    pub const fn from_u32(v: u32) -> Self {
        Self {
            vendor: (v >> 16) as u16,
            id: v as u16,
        }
    }

    /// Whether this is a defined protocol when the vendor is the Matter
    /// Standard Vendor ID: Table 14 reserves 0x0005 to 0xFFFF
    /// (CORE-4.4.3.4-001).
    pub const fn is_known_standard(self) -> bool {
        self.vendor != 0 || self.id <= 0x0004
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_node_ids() {
        assert_eq!(group_node_id(0x1234), 0xFFFF_FFFF_FFFF_1234);
        assert_eq!(group_id_of(0xFFFF_FFFF_FFFF_1234), Some(0x1234));
        assert_eq!(group_id_of(0xFFFF_FFFE_0000_1234), None);
        assert!(is_operational_node_id(1));
        assert!(!is_operational_node_id(0));
        assert!(!is_operational_node_id(0xFFFF_FFF0_0000_0000));
    }

    // req: CORE-4.4.3.4-001
    #[test]
    fn standard_protocols() {
        assert!(ProtocolId::FOR_TESTING.is_known_standard());
        assert!(!ProtocolId::standard(5).is_known_standard());
        assert!(
            ProtocolId {
                vendor: 0xFFF1,
                id: 0xAABB
            }
            .is_known_standard()
        );
        assert_eq!(
            ProtocolId::from_u32(0xFFF1_AABB),
            ProtocolId {
                vendor: 0xFFF1,
                id: 0xAABB
            }
        );
    }
}
