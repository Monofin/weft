//! Groups as the Administrator that distributes keys and the client that
//! sends to them (Core 4.6.1.3, 4.6.4, 4.17, 4.18.5, 9.11, 11.2, 11.27):
//! group and key set allocation, key sets and their roll-over, Groupcast
//! memberships, the sender's group counters and the answer to a
//! message counter synchronization request.

use std::collections::{BTreeMap, BTreeSet};

use weft_crypto::{Drbg, SymmetricKey};
use weft_im::engine::client::Command;
use weft_message::counter::OutgoingCounter;
use weft_message::header::{Destination, MessageHeader, PayloadHeader, SessionType};
use weft_message::ids::ProtocolId;
use weft_message::security::{NonceSource, open, seal};
use weft_message::status::opcode;
use weft_tlv::Value;

use crate::im::{command, entries, field_u64, fields};

/// Group Key Management (11.2).
pub mod gkm {
    pub use weft_node::clusters::group_key_management::{ID, attr, cmd, feature};
}

/// Groupcast (11.27).
pub mod groupcast {
    pub use weft_node::clusters::groupcast::{ID, attr, cmd, feature};
}

/// The KeySetID of the IPK, never allocated for a group.
pub const IPK_KEY_SET: u16 = 0;
/// The KeySetID a membership shows when no key set is mapped; valid, but
/// never allocated so that it keeps meaning "none" (CORE-11.2.6.1-006).
pub const PLACEHOLDER_KEY_SET: u16 = 0xFFFF;
/// The most epoch keys a key set holds.
pub const MAX_EPOCH_KEYS: usize = 3;
/// The Group IDs an Administrator may assign: the application range. The
/// IDs above it are the universal groups, and 0 means none (2.5.4).
pub const APPLICATION_GROUP_IDS: std::ops::RangeInclusive<u16> = 0x0001..=0xFEFF;
/// The most endpoints a listener names in JoinGroup.
pub const MAX_JOIN_ENDPOINTS: usize = 20;

/// Why a group operation was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupError {
    /// A key set needs one to three epoch keys, in increasing start time.
    EpochKeys,
    /// The KeySetID is reserved.
    KeySetId,
    /// No Group ID is left.
    Exhausted,
    /// The per-group multicast budget is spent.
    PerGroupBudget,
    /// A listener joins with 1 to 20 endpoints, never the root endpoint;
    /// a sender joins with none (11.27.7.1).
    Endpoints,
    /// The key was used up: a new one has to be installed over a unicast
    /// session first.
    KeyRetired,
}

/// One epoch key with its start time (epoch-us).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochKey {
    /// The key.
    pub key: [u8; 16],
    /// When it becomes active.
    pub start_time: u64,
}

/// A group key set as the key distribution Administrator publishes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeySet {
    id: u16,
    epochs: Vec<EpochKey>,
}

impl KeySet {
    /// A key set with one to three epoch keys in rotation
    /// (CORE-4.17.3.2-001), never with a reserved ID. The first start time
    /// is never 0, which KeySetWrite refuses from a client (11.2.7.1).
    pub fn new(id: u16, epochs: Vec<EpochKey>) -> Result<Self, GroupError> {
        if id == IPK_KEY_SET || id == PLACEHOLDER_KEY_SET {
            return Err(GroupError::KeySetId);
        }
        if epochs.is_empty()
            || epochs[0].start_time == 0
            || epochs.len() > MAX_EPOCH_KEYS
            || epochs
                .windows(2)
                .any(|w| w[0].start_time >= w[1].start_time)
        {
            return Err(GroupError::EpochKeys);
        }
        Ok(Self { id, epochs })
    }

    /// Its ID.
    pub fn id(&self) -> u16 {
        self.id
    }

    /// Its epoch keys.
    pub fn epochs(&self) -> &[EpochKey] {
        &self.epochs
    }

    /// Adds a new epoch key at the end, dropping the oldest when three are
    /// already in rotation.
    pub fn roll(&mut self, next: EpochKey) -> Result<(), GroupError> {
        if self
            .epochs
            .last()
            .is_some_and(|l| l.start_time >= next.start_time)
        {
            return Err(GroupError::EpochKeys);
        }
        if self.epochs.len() == MAX_EPOCH_KEYS {
            self.epochs.remove(0);
        }
        self.epochs.push(next);
        Ok(())
    }

    /// The set as one node receives it at `now`. A node without time
    /// gets every key in rotation it can hold, so it can follow the group
    /// through the change of key (CORE-4.17.3.4-001); a node with time
    /// needs only the current key and those after it. A node whose Group
    /// Key Management has the Groupcast feature (`gcast`) holds two keys
    /// per set.
    pub fn for_node(&self, has_time: bool, now: u64, gcast: bool) -> KeySet {
        let limit = if gcast { 2 } else { MAX_EPOCH_KEYS };
        let current = self
            .epochs
            .iter()
            .rposition(|e| e.start_time <= now)
            .unwrap_or(0);
        let end = (current + limit).min(self.epochs.len());
        let begin = if has_time {
            current
        } else {
            end.saturating_sub(limit)
        };
        KeySet {
            id: self.id,
            epochs: self.epochs[begin..end].to_vec(),
        }
    }

    /// KeySetWrite with this set: the way a new key reaches an existing
    /// key set (CORE-11.27.9-001).
    pub fn write(&self) -> Command {
        let mut m = vec![
            (0, Value::Unsigned(self.id.into())),
            // TrustFirst: the only security policy that is not provisional.
            (1, Value::Unsigned(0)),
        ];
        for i in 0..MAX_EPOCH_KEYS {
            let e = self.epochs.get(i);
            let n = 2 + 2 * i as u8;
            m.push((n, e.map_or(Value::Null, |e| Value::Bytes(e.key.to_vec()))));
            m.push((
                n + 1,
                e.map_or(Value::Null, |e| Value::Unsigned(e.start_time)),
            ));
        }
        command(
            0,
            gkm::ID,
            gkm::cmd::KEY_SET_WRITE,
            fields(vec![(0, fields(m))]),
            None,
        )
    }
}

/// The order to update nodes in for a new epoch key: those without time
/// first, before the key becomes active, then those with time, which
/// switch together at its start time (CORE-4.17.3.4-002).
pub fn rollout_order(nodes: &[(u64, bool)]) -> Vec<u64> {
    let mut out: Vec<u64> = nodes.iter().filter(|n| !n.1).map(|n| n.0).collect();
    out.extend(nodes.iter().filter(|n| n.1).map(|n| n.0));
    out
}

/// How a group's messages are addressed (11.27.5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum McastPolicy {
    /// The IANA-assigned address shared by every group.
    IanaAddr,
    /// An address of the group's own.
    PerGroup,
}

/// A group the Administrator created.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    /// Its Group ID.
    pub id: u16,
    /// What it does, such as "lighting"; groups of different purposes get
    /// different keys.
    pub purpose: String,
    /// Its key set.
    pub key_set: u16,
    /// How it is addressed.
    pub policy: McastPolicy,
}

/// The Administrator's groups on one fabric.
#[derive(Clone, Debug)]
pub struct Groups {
    groups: BTreeMap<u16, Group>,
    in_use: BTreeSet<u16>,
    key_sets: BTreeMap<String, u16>,
    per_group_budget: usize,
}

impl Groups {
    /// No groups yet; at most `per_group_budget` may use their own
    /// multicast address (CORE-11.27.5.1-005).
    pub fn new(per_group_budget: usize) -> Self {
        Self {
            groups: BTreeMap::new(),
            in_use: BTreeSet::new(),
            key_sets: BTreeMap::new(),
            per_group_budget,
        }
    }

    /// Notes the Group IDs a node already uses on the fabric, from its
    /// Groupcast Membership attribute, so that a candidate ID is known to
    /// be unique (CORE-9.11-001).
    pub fn observe_membership(&mut self, list: &Value) {
        self.observe(list, 0);
    }

    /// The same from a Group Key Management GroupKeyMap.
    pub fn observe_key_map(&mut self, list: &Value) {
        self.observe(list, 1);
    }

    fn observe(&mut self, list: &Value, tag: u8) {
        for e in entries(list) {
            if let Some(id) = field_u64(&e.value, tag).and_then(|v| u16::try_from(v).ok()) {
                self.in_use.insert(id);
            }
        }
    }

    /// Whether `id` is free: in the application range and not in use.
    pub fn is_free(&self, id: u16) -> bool {
        APPLICATION_GROUP_IDS.contains(&id)
            && !self.in_use.contains(&id)
            && !self.groups.contains_key(&id)
    }

    /// Creates a group: a Group ID chosen by the Administrator and unique
    /// on the fabric (CORE-4.17.1.1-001, CORE-11.27.5.4-002), with the key
    /// set of groups of the same purpose and a new one otherwise
    /// (CORE-4.17.1.1-002), addressed through the shared address unless
    /// asked otherwise (CORE-11.27.5.1-002).
    pub fn create(
        &mut self,
        drbg: &mut Drbg,
        purpose: &str,
        policy: Option<McastPolicy>,
    ) -> Result<Group, GroupError> {
        let policy = policy.unwrap_or(McastPolicy::IanaAddr);
        if policy == McastPolicy::PerGroup
            && self
                .groups
                .values()
                .filter(|g| g.policy == McastPolicy::PerGroup)
                .count()
                >= self.per_group_budget
        {
            return Err(GroupError::PerGroupBudget);
        }
        let id = self.fresh(drbg, |s, v| s.is_free(v))?;
        let key_set = match self.key_sets.get(purpose) {
            Some(k) => *k,
            None => {
                let used: BTreeSet<u16> = self.key_sets.values().copied().collect();
                let k = self.fresh(drbg, |_, v| {
                    v != IPK_KEY_SET && v != PLACEHOLDER_KEY_SET && !used.contains(&v)
                })?;
                self.key_sets.insert(purpose.to_owned(), k);
                k
            }
        };
        let g = Group {
            id,
            purpose: purpose.to_owned(),
            key_set,
            policy,
        };
        self.groups.insert(id, g.clone());
        Ok(g)
    }

    fn fresh(&self, drbg: &mut Drbg, ok: impl Fn(&Self, u16) -> bool) -> Result<u16, GroupError> {
        // Random tries first, then a scan, so a nearly full space still
        // finds the free values.
        for _ in 0..64 {
            let mut b = [0u8; 2];
            drbg.generate(&mut b, &[]);
            let v = u16::from_le_bytes(b);
            if ok(self, v) {
                return Ok(v);
            }
        }
        (1..=u16::MAX)
            .find(|v| ok(self, *v))
            .ok_or(GroupError::Exhausted)
    }

    /// The groups.
    pub fn groups(&self) -> impl Iterator<Item = &Group> {
        self.groups.values()
    }
}

fn policy_value(p: McastPolicy) -> Value {
    Value::Unsigned(match p {
        McastPolicy::IanaAddr => 0,
        McastPolicy::PerGroup => 1,
    })
}

/// JoinGroup for a listener's `endpoints`: 1 to 20 of them, never the
/// root endpoint (11.27.7.1).
pub fn join_group(
    g: &Group,
    endpoints: &[u16],
    key: Option<[u8; 16]>,
    auxiliary_acl: Option<bool>,
) -> Result<Command, GroupError> {
    if endpoints.is_empty() || endpoints.len() > MAX_JOIN_ENDPOINTS || endpoints.contains(&0) {
        return Err(GroupError::Endpoints);
    }
    Ok(join(g, endpoints, key, auxiliary_acl))
}

fn join(
    g: &Group,
    endpoints: &[u16],
    key: Option<[u8; 16]>,
    auxiliary_acl: Option<bool>,
) -> Command {
    let mut f = vec![
        (0, Value::Unsigned(g.id.into())),
        (
            1,
            Value::Array(
                endpoints
                    .iter()
                    .map(|e| weft_tlv::Element::anonymous(Value::Unsigned((*e).into())))
                    .collect(),
            ),
        ),
        (2, Value::Unsigned(g.key_set.into())),
    ];
    if let Some(k) = key {
        f.push((3, Value::Bytes(k.to_vec())));
    }
    if let Some(a) = auxiliary_acl {
        f.push((4, Value::Bool(a)));
    }
    f.push((6, policy_value(g.policy)));
    command(
        0,
        groupcast::ID,
        groupcast::cmd::JOIN_GROUP,
        fields(f),
        None,
    )
}

/// JoinGroup for a node that only sends to the group: no endpoints
/// (CORE-11.27.7.1-008).
pub fn join_as_sender(g: &Group, key: Option<[u8; 16]>) -> Command {
    join(g, &[], key, None)
}

/// UpdateGroupKey: the way to change only the key set of a group a node
/// already joined (CORE-11.27.7.1-003).
pub fn update_group_key(group: u16, key_set: u16, key: Option<[u8; 16]>) -> Command {
    let mut f = vec![
        (0, Value::Unsigned(group.into())),
        (1, Value::Unsigned(key_set.into())),
    ];
    if let Some(k) = key {
        f.push((2, Value::Bytes(k.to_vec())));
    }
    command(
        0,
        groupcast::ID,
        groupcast::cmd::UPDATE_GROUP_KEY,
        fields(f),
        None,
    )
}

/// Whether a node's group-to-key mapping is managed through Groupcast:
/// with Group Key Management's Groupcast feature, that cluster is used
/// only for key sets (CORE-11.2.4.2-002).
pub fn mapping_through_groupcast(gkm_feature_map: u32) -> bool {
    gkm_feature_map & gkm::feature::GROUPCAST != 0
}

/// Follows a node's SoftwareVersion and ConfigurationVersion so that the
/// Administrator reviews its auxiliary ACL choices when either changes
/// (CORE-11.27.10-006, -007).
#[derive(Clone, Debug, Default)]
pub struct AuxiliaryAclReview {
    seen: BTreeMap<u64, (u64, u64)>,
}

impl AuxiliaryAclReview {
    /// Nothing seen yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// The versions read or reported for `node`, on session
    /// re-establishment or from a subscription; `true` when the groups
    /// with auxiliary ACL entries on it are to be reviewed.
    pub fn observe(
        &mut self,
        node: u64,
        software_version: u64,
        configuration_version: u64,
    ) -> bool {
        let now = (software_version, configuration_version);
        match self.seen.insert(node, now) {
            Some(before) => before != now,
            None => false,
        }
    }
}

/// The margin before a group key's counter space is used up at which the
/// sender asks for a new key.
pub const ROTATE_MARGIN: u32 = 1 << 24;

/// A group sender's Global Group Encrypted counters (4.6.1.3) and its use
/// of each key.
#[derive(Clone, Debug)]
pub struct GroupSender {
    data: OutgoingCounter,
    control: OutgoingCounter,
    // The first data counter used with each key set.
    first: BTreeMap<u16, u32>,
}

impl GroupSender {
    /// Counters with random initial values, as after a factory reset
    /// (CORE-4.6.1.3-001).
    pub fn new(drbg: &mut Drbg) -> Self {
        Self {
            data: OutgoingCounter::new(drbg),
            control: OutgoingCounter::new(drbg),
            first: BTreeMap::new(),
        }
    }

    /// Counters restored from storage, with the first data counter used
    /// under each key set ([`GroupSender::history`]).
    pub fn restore(data: u32, control: u32, history: &[(u16, u32)]) -> Self {
        Self {
            data: OutgoingCounter::starting_at(data),
            control: OutgoingCounter::starting_at(control),
            first: history.iter().copied().collect(),
        }
    }

    /// The first data counter used under each key set, to persist with
    /// the counters.
    pub fn history(&self) -> Vec<(u16, u32)> {
        self.first.iter().map(|(k, v)| (*k, *v)).collect()
    }

    /// A factory reset: new random counters and no key history.
    pub fn factory_reset(&mut self, drbg: &mut Drbg) {
        *self = Self::new(drbg);
    }

    /// The current data and control counters, to persist.
    pub fn counters(&self) -> (u32, u32) {
        (self.data.current(), self.control.current())
    }

    fn used(&self, key_set: u16) -> u32 {
        self.first
            .get(&key_set)
            .map_or(0, |f| self.data.current().wrapping_sub(*f))
    }

    /// Whether the key set should be given a new key now, well before the
    /// counter could come back to a value already used with it
    /// (CORE-4.6.4-001, -003).
    pub fn needs_rotation(&self, key_set: u16) -> bool {
        self.used(key_set) >= u32::MAX - ROTATE_MARGIN
    }

    /// The data counter for the next message under `key_set`. Once the
    /// key's counter space is used up the key is retired, and nothing is
    /// sent under it until a new key is installed over a unicast session
    /// (CORE-4.6.4-002).
    pub fn next_data(&mut self, key_set: u16) -> Result<u32, GroupError> {
        if self.first.contains_key(&key_set) && self.used(key_set) == u32::MAX {
            return Err(GroupError::KeyRetired);
        }
        let v = self.data.advance().value;
        self.first.entry(key_set).or_insert(v);
        Ok(v)
    }

    /// A new key was installed for `key_set`: its counter space starts
    /// over.
    pub fn key_installed(&mut self, key_set: u16) {
        self.first.remove(&key_set);
    }

    /// The control counter for the next control message.
    pub fn next_control(&mut self) -> u32 {
        self.control.advance().value
    }
}

/// The answer to a MsgCounterSyncReq received under one of `keys` (each
/// with its Group Session ID) and addressed to `own_node_id`: the sealed
/// MsgCounterSyncRsp to send back to the requester's unicast address
/// (CORE-4.18.5-022 to -036), or `None` when the request is not for this
/// node or does not open.
pub fn answer_counter_sync(
    datagram: &[u8],
    keys: &[(SymmetricKey, u16)],
    own_node_id: u64,
    sender: &mut GroupSender,
) -> Option<Vec<u8>> {
    let session = u16::from_le_bytes(datagram.get(1..3)?.try_into().ok()?);
    let (opened, key, session_id) =
        keys.iter()
            .filter(|(_, s)| *s == session)
            .find_map(|(k, s)| {
                open(datagram, k, NonceSource::Header)
                    .ok()
                    .map(|o| (o, k, *s))
            })?;
    let h = &opened.header;
    if h.session_type != SessionType::Group
        || !h.control
        || h.destination != Destination::Node(own_node_id)
    {
        return None;
    }
    let requester = h.source?;
    let (ph, n) = PayloadHeader::decode(&opened.payload).ok()?;
    if ph.protocol != ProtocolId::SECURE_CHANNEL || ph.opcode != opcode::MSG_COUNTER_SYNC_REQ {
        return None;
    }
    let challenge: [u8; 8] = opened.payload.get(n..n + 8)?.try_into().ok()?;
    let rsp = PayloadHeader {
        initiator: false,
        reliable: true,
        ack: Some(h.counter),
        opcode: opcode::MSG_COUNTER_SYNC_RSP,
        exchange_id: ph.exchange_id,
        protocol: ProtocolId::SECURE_CHANNEL,
    };
    let mut plain = Vec::with_capacity(32);
    rsp.encode(&mut plain);
    plain.extend_from_slice(&sender.data.current().to_le_bytes());
    plain.extend_from_slice(&challenge);
    let header = MessageHeader {
        session_id,
        session_type: SessionType::Group,
        privacy: true,
        control: true,
        counter: sender.next_control(),
        source: Some(own_node_id),
        destination: Destination::Node(requester),
    };
    Some(seal(&header, &plain, key, own_node_id))
}
