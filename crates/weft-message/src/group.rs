//! Group communication (Core 4.16) and the parts of group key management
//! (4.17) the message layer needs: the operational group key and the Group
//! Session ID derived from it, the receiver's candidate keys, and the Group
//! Peer State table of trust-first counters (4.18.1.1, 4.18.2).

use std::collections::HashMap;

use weft_crypto::{SymmetricKey, kdf};

use crate::counter::{CounterRule, ReceptionState};

/// The group security info (CORE-4.17.2.1-001).
pub const GROUP_SECURITY_INFO: &[u8] = b"GroupKey v1.0";

/// The operational group key of an epoch key on a fabric (4.17.2):
/// `Crypto_KDF(EpochKey, CompressedFabricIdentifier, "GroupKey v1.0", 128)`.
pub fn operational_group_key(epoch_key: &[u8; 16], compressed_fabric_id: &[u8; 8]) -> SymmetricKey {
    let mut k = [0u8; 16];
    kdf(epoch_key, compressed_fabric_id, GROUP_SECURITY_INFO, &mut k)
        .expect("16 bytes is within HKDF's limit");
    SymmetricKey(k)
}

/// The Group Session ID of an operational group key (4.17.3.6): the
/// 16-bit `Crypto_KDF(key, [], "GroupKeyHash", 16)`, big-endian.
pub fn group_session_id(key: &SymmetricKey) -> u16 {
    let mut h = [0u8; 2];
    kdf(&key.0, &[], b"GroupKeyHash", &mut h).expect("2 bytes is within HKDF's limit");
    u16::from_be_bytes(h)
}

/// The IANA-assigned site-scoped IPv6 multicast address for Matter,
/// FF05::FA (2.5.6.2).
pub const IANA_MULTICAST: std::net::Ipv6Addr =
    std::net::Ipv6Addr::new(0xff05, 0, 0, 0, 0, 0, 0, 0xfa);

/// The PerGroup IPv6 multicast address of a group on a fabric (2.5.6.2):
/// `FF35:0040:FD<Fabric ID>00:<Group ID>`.
pub fn per_group_multicast(fabric_id: u64, group_id: u16) -> std::net::Ipv6Addr {
    let f = fabric_id.to_be_bytes();
    let g = group_id.to_be_bytes();
    std::net::Ipv6Addr::from([
        0xff, 0x35, 0x00, 0x40, 0xfd, f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7], 0x00, g[0],
        g[1],
    ])
}

/// An operational group key the node holds: derived from one of the
/// epoch keys of a key set (CORE-4.17.3.1-002), with the Group IDs the
/// fabric's GroupKeyMap maps to that key set.
#[derive(Clone, Debug)]
pub struct GroupKey {
    /// The fabric the key set belongs to.
    pub fabric_index: u8,
    /// The Group Key Set ID.
    pub key_set_id: u16,
    /// The operational group key.
    pub key: SymmetricKey,
    /// Its Group Session ID.
    pub session_id: u16,
    /// The Group IDs mapped to the key set.
    pub groups: Vec<u16>,
    /// Whether the key set's security policy is cache-and-sync (4.18.1.2):
    /// a data message from a peer whose counter is not known yet is held
    /// until MCSP gives the counter. Otherwise trust-first (4.18.1.1).
    pub cache_and_sync: bool,
}

impl GroupKey {
    /// The key derived from `epoch_key` on the fabric with
    /// `compressed_fabric_id`.
    pub fn derive(
        fabric_index: u8,
        key_set_id: u16,
        epoch_key: &[u8; 16],
        compressed_fabric_id: &[u8; 8],
        groups: Vec<u16>,
    ) -> Self {
        let key = operational_group_key(epoch_key, compressed_fabric_id);
        Self {
            fabric_index,
            key_set_id,
            session_id: group_session_id(&key),
            key,
            groups,
            cache_and_sync: false,
        }
    }
}

/// MSG_COUNTER_SYNC_REQ_JITTER (4.11.2): the longest random wait before a
/// MsgCounterSyncReq that a multicast message started.
pub const MSG_COUNTER_SYNC_REQ_JITTER: std::time::Duration = std::time::Duration::from_millis(500);

/// MSG_COUNTER_SYNC_TIMEOUT (4.11.2): how long a MsgCounterSyncRsp is
/// waited for after the MsgCounterSyncReq went out.
pub const MSG_COUNTER_SYNC_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(400);

/// How many messages from one peer under one key wait for its
/// synchronization, the one that started it included; later ones are
/// dropped (4.18.4 lets a node queue them if resources allow).
pub const MAX_MESSAGES_AWAITING_SYNC: usize = 8;

/// How many peers the Group Peer State table tracks per fabric.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerLimits {
    /// Peers whose encrypted group data messages are tracked: at least 10
    /// (4.18.2).
    pub data_per_fabric: usize,
    /// Peers whose encrypted group control messages are tracked: at least
    /// 2 (4.18.2).
    pub control_per_fabric: usize,
}

impl Default for PeerLimits {
    fn default() -> Self {
        Self {
            data_per_fabric: 32,
            control_per_fabric: 8,
        }
    }
}

impl PeerLimits {
    /// Whether the limits meet the minima of 4.18.2.
    pub fn valid(&self) -> bool {
        self.data_per_fabric >= 10 && self.control_per_fabric >= 2
    }

    /// The default limits with at least five data peers per fabric for
    /// each of `n` Groups cluster instances (4.18.2).
    pub fn for_groups_clusters(n: usize) -> Self {
        let d = Self::default();
        Self {
            data_per_fabric: d.data_per_fabric.max(5 * n),
            ..d
        }
    }
}

/// The Group Peer State table (4.18.2) under the trust-first policy
/// (4.18.1.1): one reception state per peer and message type, created by
/// the peer's first authenticated message. A record stays until the node
/// restarts (CORE-4.16.1-002); a peer for which there is no room is not
/// tracked, and its messages are dropped (CORE-4.16.1-003).
#[derive(Debug, Default)]
pub struct PeerTable {
    limits: PeerLimits,
    data: HashMap<(u8, u64), ReceptionState>,
    control: HashMap<(u8, u64), ReceptionState>,
}

/// What the table makes of a counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerCounter {
    /// New: process the message.
    New,
    /// A duplicate.
    Duplicate,
    /// The peer cannot be tracked: the table is full for its fabric.
    Untracked,
}

impl PeerTable {
    /// An empty table with these limits.
    pub fn new(limits: PeerLimits) -> Self {
        Self {
            limits,
            ..Default::default()
        }
    }

    /// Checks and records `counter` from `peer` on `fabric`, of a control
    /// message or a data message.
    pub fn check(&mut self, fabric: u8, peer: u64, control: bool, counter: u32) -> PeerCounter {
        let (table, limit) = if control {
            (&mut self.control, self.limits.control_per_fabric)
        } else {
            (&mut self.data, self.limits.data_per_fabric)
        };
        if let Some(s) = table.get_mut(&(fabric, peer)) {
            return if s.check_and_record(counter) {
                PeerCounter::Duplicate
            } else {
                PeerCounter::New
            };
        }
        if table.keys().filter(|(f, _)| *f == fabric).count() >= limit {
            return PeerCounter::Untracked;
        }
        // Trust-first: the first authenticated counter is new and becomes
        // the max_message_counter (4.18.1.1, 4.6.5.4).
        table.insert(
            (fabric, peer),
            ReceptionState::new(CounterRule::Group, counter),
        );
        PeerCounter::New
    }

    /// Whether the data or control counter of `peer` on `fabric` is known
    /// (synchronized).
    pub fn knows(&self, fabric: u8, peer: u64, control: bool) -> bool {
        let table = if control { &self.control } else { &self.data };
        table.contains_key(&(fabric, peer))
    }

    /// Whether a new data or control peer of `fabric` would fit.
    pub fn has_room(&self, fabric: u8, control: bool) -> bool {
        let (table, limit) = if control {
            (&self.control, self.limits.control_per_fabric)
        } else {
            (&self.data, self.limits.data_per_fabric)
        };
        table.keys().filter(|(f, _)| *f == fabric).count() < limit
    }

    /// Sets the data counter of `peer` on `fabric` to the Synchronized
    /// Counter of a MsgCounterSyncRsp, its reception bitmap cleared, and
    /// marks it synchronized (4.18.5). `false` when there is no room for
    /// a new peer.
    pub fn synchronize(&mut self, fabric: u8, peer: u64, counter: u32) -> bool {
        if !self.data.contains_key(&(fabric, peer)) && !self.has_room(fabric, false) {
            return false;
        }
        self.data
            .insert((fabric, peer), ReceptionState::synchronized(counter));
        true
    }

    /// The table with other limits, keeping every record.
    pub fn with_limits(self, limits: PeerLimits) -> Self {
        Self { limits, ..self }
    }

    /// Forgets a fabric's peers, when the fabric goes: its keys are gone
    /// with it, so nothing it sent can be replayed.
    pub fn remove_fabric(&mut self, fabric: u8) {
        self.data.retain(|(f, _), _| *f != fabric);
        self.control.retain(|(f, _), _| *f != fabric);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        s.split(':')
            .map(|b| u8::from_str_radix(b, 16).unwrap())
            .collect()
    }

    // The examples of 4.17.2 and 4.17.3.6.
    #[test]
    fn the_spec_examples_derive() {
        let epoch: [u8; 16] = hex("23:5b:f7:e6:28:23:d3:58:dc:a4:ba:50:b1:53:5f:4b")
            .try_into()
            .unwrap();
        let cfid: [u8; 8] = hex("87:e1:b0:04:e2:35:a1:30").try_into().unwrap();
        let k = operational_group_key(&epoch, &cfid);
        assert_eq!(
            k.0.to_vec(),
            hex("a6:f5:30:6b:af:6d:05:0a:f2:3b:a4:bd:6b:9d:d9:60")
        );
        assert_eq!(group_session_id(&k), 0xB9F7);
        assert_eq!(
            GROUP_SECURITY_INFO,
            &hex("47:72:6f:75:70:4b:65:79:20:76:31:2e:30")[..]
        );
    }

    // The example of 2.5.6.2.
    #[test]
    fn multicast_addresses() {
        assert_eq!(
            per_group_multicast(0x1122_AABB_CCDD_EEFF, 0x3344).to_string(),
            "ff35:40:fd11:22aa:bbcc:ddee:ff00:3344"
        );
        assert_eq!(IANA_MULTICAST.to_string(), "ff05::fa");
    }

    // Group messages from an unknown peer are trusted first, data and
    // control counters apart; the table holds at least 10 data and 2
    // control peers per fabric by default.
    // req: CORE-4.18.1.1-001, CORE-4.18.2-001, CORE-4.18.2-003, CORE-4.18.4-001, CORE-4.18.4-002
    #[test]
    fn peers_are_trusted_first_kept_and_bounded() {
        assert!(PeerLimits::default().valid());
        assert!(
            !PeerLimits {
                data_per_fabric: 9,
                control_per_fabric: 2
            }
            .valid()
        );
        let mut t = PeerTable::new(PeerLimits {
            data_per_fabric: 2,
            control_per_fabric: 1,
        });
        assert_eq!(t.check(1, 10, false, 500), PeerCounter::New);
        assert_eq!(t.check(1, 10, false, 500), PeerCounter::Duplicate);
        assert_eq!(t.check(1, 10, false, 499), PeerCounter::Duplicate);
        assert_eq!(t.check(1, 10, false, 501), PeerCounter::New);
        // Control counters are separate.
        assert_eq!(t.check(1, 10, true, 7), PeerCounter::New);
        assert_eq!(t.check(1, 11, true, 7), PeerCounter::Untracked);
        assert_eq!(t.check(1, 11, false, 1), PeerCounter::New);
        assert_eq!(t.check(1, 12, false, 1), PeerCounter::Untracked);
        // Another fabric has its own room.
        assert_eq!(t.check(2, 12, false, 1), PeerCounter::New);
        // Records are not recycled: peer 12 stays untracked on fabric 1.
        assert_eq!(t.check(1, 12, false, 2), PeerCounter::Untracked);
        t.remove_fabric(1);
        assert_eq!(t.check(1, 12, false, 3), PeerCounter::New);
    }
}
