//! The node's group state (Core 4.17, 11.2, 11.27; App 1.3): per fabric,
//! the group key sets with their operational group keys, the GroupKeyMap
//! from groups to key sets, and the group memberships. The Groupcast
//! cluster on the root and the Groups cluster on each endpoint both manage
//! the memberships; the Group Key Management cluster shows them with the
//! GCAST feature (11.2.4.2), and legacy groups are memberships with
//! HasAuxiliaryACL false on the PerGroup address (2.12.2).
//!
//! Epoch keys are never stored: each is turned into its operational group
//! key as it arrives (CORE-11.2.5.4, 11.27.7.1). Key set 0 is the fabric's
//! IPK, which the fabric table keeps.

use std::collections::{BTreeMap, BTreeSet};

use weft_im::Status;
use weft_message::group::{GroupKey, group_session_id, operational_group_key};
use weft_tlv::{Element, Value};

use crate::persist::{Corrupt, Fields, c, fixed};

/// The GroupKeySetID of the IPK (CORE-4.17.3.5-001).
pub const IPK_KEY_SET: u16 = 0;
/// The KeySetID a membership shows when the GroupKeyMap has no entry for
/// its group (11.2.6.1).
pub const NO_KEY_SET: u16 = 0xFFFF;
/// The most endpoints one Membership entry lists (11.27.5.4).
pub const ENDPOINTS_PER_ENTRY: usize = 255;
/// The most endpoints JoinGroup and LeaveGroup name (11.27.7.1,
/// 11.27.7.2).
pub const ENDPOINTS_PER_COMMAND: usize = 20;
/// The EpochStartTime0 of a key set made by JoinGroup or UpdateGroupKey
/// (11.27.7.1).
pub const GROUPCAST_EPOCH_START: u64 = 1;

/// GroupKeySecurityPolicyEnum (11.2.5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecurityPolicy {
    /// TrustFirst (0).
    TrustFirst = 0,
    /// CacheAndSync (1), with the provisional CS feature: only with the
    /// `provisional` cargo feature.
    CacheAndSync = 1,
}

/// Whether the node offers the provisional CacheAndSync policy and MCSP
/// (Core 4.18.1.2, 11.2.4.1): with the `provisional` cargo feature.
pub const CACHE_AND_SYNC: bool = cfg!(feature = "provisional");

impl SecurityPolicy {
    /// The policy with this value; anything but 1 is TrustFirst (the
    /// value is checked before it gets here).
    pub fn from_u8(v: u8) -> Self {
        if v == 1 {
            Self::CacheAndSync
        } else {
            Self::TrustFirst
        }
    }
}

/// MulticastAddrPolicyEnum (11.27.5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum McastPolicy {
    /// The IANA-assigned address (0).
    #[default]
    IanaAddr = 0,
    /// The PerGroup address (1).
    PerGroup = 1,
}

/// One epoch of a key set: its start time and the operational group key
/// derived from its epoch key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Epoch {
    /// EpochStartTime, epoch-us.
    pub start: u64,
    /// The operational group key.
    pub key: [u8; 16],
}

/// A Group Key Set (4.17.2.2, 11.2.5.4) other than the IPK's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeySet {
    /// GroupKeySetID.
    pub id: u16,
    /// GroupKeySecurityPolicy.
    pub policy: SecurityPolicy,
    /// One to three epochs, oldest first (CORE-4.17.3.2-001, -002).
    pub epochs: Vec<Epoch>,
}

/// A group membership of the node on a fabric (11.27.5.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Membership {
    /// GroupID.
    pub group: u16,
    /// The endpoints in the group.
    pub endpoints: BTreeSet<u16>,
    /// HasAuxiliaryACL.
    pub aux_acl: bool,
    /// McastAddrPolicy.
    pub mcast: McastPolicy,
    /// The group's name, from the Groups cluster (11.2.5.5).
    pub name: String,
}

/// What one fabric has.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FabricGroups {
    /// Key sets other than the IPK's.
    pub key_sets: BTreeMap<u16, KeySet>,
    /// The GroupKeyMap: group to key set.
    pub key_map: BTreeMap<u16, u16>,
    /// Memberships, in the order they were joined.
    pub members: Vec<Membership>,
    /// The fabric's GroupcastAdoption entry (provisional, 11.2.6.5):
    /// `None` until it writes one, which counts as not adopted.
    pub groupcast_adopted: Option<bool>,
}

impl FabricGroups {
    /// The membership of a group.
    pub fn member(&self, group: u16) -> Option<&Membership> {
        self.members.iter().find(|m| m.group == group)
    }

    fn member_mut(&mut self, group: u16) -> Option<&mut Membership> {
        self.members.iter_mut().find(|m| m.group == group)
    }

    /// The KeySetID of a membership: its GroupKeyMap entry, or the
    /// placeholder (11.2.6.1).
    pub fn key_set_of(&self, group: u16) -> u16 {
        self.key_map.get(&group).copied().unwrap_or(NO_KEY_SET)
    }

    /// Ends a membership: its GroupKeyMap entry goes, and with it the
    /// operational keys of its key set when no other group of the fabric
    /// maps to that set (11.27.7.2 step 4.c.iii, 5.b; the development notes).
    fn drop_member(&mut self, group: u16) {
        self.members.retain(|m| m.group != group);
        if let Some(set) = self.key_map.remove(&group)
            && !self.key_map.values().any(|s| *s == set)
        {
            self.key_sets.remove(&set);
        }
    }
}

/// The capacities the node offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupLimits {
    /// MaxGroupKeysPerFabric, the IPK's set included: at least four with
    /// Groupcast (2.11.1.2).
    pub key_sets_per_fabric: u16,
    /// MaxMembershipCount: at least 10 (11.27.6.2). A fabric uses at most
    /// half of it (11.27.6.1).
    pub memberships: u16,
    /// MaxMcastAddrCount: at least 4 with PerGroup (11.27.6.3).
    pub mcast_addrs: u16,
}

impl Default for GroupLimits {
    fn default() -> Self {
        // MaxMcastAddrCount SHOULD equal MaxMembershipCount with PerGroup
        // (11.27.6.3).
        Self {
            key_sets_per_fabric: 8,
            memberships: 32,
            mcast_addrs: 32,
        }
    }
}

impl GroupLimits {
    /// Whether the limits meet the minima.
    pub fn valid(&self) -> bool {
        self.key_sets_per_fabric >= 4 && self.memberships >= 10 && self.mcast_addrs >= 4
    }

    /// GroupIDs one fabric may use (11.27.6.1).
    pub fn per_fabric(&self) -> usize {
        usize::from(self.memberships / 2)
    }
}

/// A key set as KeySetWrite gives it: each slot's epoch key and start
/// time, either possibly null.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeySetWrite {
    /// GroupKeySetID.
    pub id: u16,
    /// GroupKeySecurityPolicy, raw.
    pub policy: u8,
    /// EpochKey0..2 and EpochStartTime0..2.
    pub slots: [(Option<Vec<u8>>, Option<u64>); 3],
}

impl KeySetWrite {
    /// The KeySetWrite validations of 11.2.7.1, in the order given there,
    /// with the security policy check of 11.2.5.4 first and, with the
    /// GCAST feature, the null third slot of a set other than the IPK's
    /// (11.2.5.4, EpochKey2) last. On success, the epoch keys and start
    /// times of the non-null slots, oldest first.
    pub fn epochs(&self, gcast: bool) -> Result<Vec<([u8; 16], u64)>, Status> {
        let bad = Status::INVALID_COMMAND;
        // CacheAndSync without the CS feature (11.2.5.4); any other value
        // is outside the enum.
        match self.policy {
            0 => {}
            1 if CACHE_AND_SYNC => {}
            1 => return Err(bad),
            _ => return Err(Status::CONSTRAINT_ERROR),
        }
        let [(k0, t0), (k1, t1), (k2, t2)] = &self.slots;
        let key = |k: &Vec<u8>| -> Result<[u8; 16], Status> {
            k.as_slice()
                .try_into()
                .map_err(|_| Status::CONSTRAINT_ERROR)
        };
        let (Some(k0), Some(t0)) = (k0, t0) else {
            return Err(bad);
        };
        let k0 = key(k0)?;
        if *t0 == 0 {
            return Err(bad);
        }
        let mut out = vec![(k0, *t0)];
        // EpochKey1, then EpochKey2, each needing the slots before it.
        for (n, (k, t)) in [(k1, t1), (k2, t2)].into_iter().enumerate() {
            if k.is_some() && out.len() != n + 1 {
                return Err(bad);
            }
            match (k, t) {
                (None, None) => {}
                (Some(k), Some(t)) => {
                    let k = key(k)?;
                    if *t <= out[n].1 {
                        return Err(bad);
                    }
                    out.push((k, *t));
                }
                (Some(k), None) => {
                    key(k)?;
                    return Err(bad);
                }
                (None, Some(_)) => return Err(bad),
            }
        }
        if gcast && self.id != IPK_KEY_SET && (k2.is_some() || t2.is_some()) {
            return Err(bad);
        }
        // An epoch key with the maximum start time is disabled: its slot
        // is unused (CORE-4.17.3.1-003). The fields are nullable, so the
        // maximum is one below the null value (7.18.2).
        out.retain(|(_, t)| *t != MAX_START_TIME);
        Ok(out)
    }
}

/// The largest value of a nullable epoch-us field.
pub const MAX_START_TIME: u64 = u64::MAX - 1;

/// The fields of a JoinGroup (11.27.7.1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Join {
    /// GroupID.
    pub group: u16,
    /// Endpoints.
    pub endpoints: Vec<u16>,
    /// KeySetID.
    pub key_set: u16,
    /// Key, 16 bytes.
    pub key: Option<[u8; 16]>,
    /// UseAuxiliaryACL.
    pub use_aux_acl: Option<bool>,
    /// ReplaceEndpoints.
    pub replace: Option<bool>,
    /// McastAddrPolicy.
    pub mcast: Option<McastPolicy>,
    /// Whether the client holds Administer on the cluster.
    pub admin: bool,
}

/// The node's group state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupStore {
    /// Capacities.
    pub limits: GroupLimits,
    /// The endpoints the node has now, other than the root: those a group
    /// can hold (11.27.7.1 step 3.b). Kept up to date by the node, not
    /// saved.
    pub endpoints: BTreeSet<u16>,
    /// Whether the node has the Groupcast Sender feature as well as the
    /// Listener one: a membership may then have no endpoints, joined only
    /// for sending (11.27.5.4). Set by the node, not saved.
    pub sender: bool,
    fabrics: BTreeMap<u8, FabricGroups>,
}

impl GroupStore {
    /// An empty store with these limits.
    pub fn new(limits: GroupLimits) -> Self {
        Self {
            limits,
            ..Default::default()
        }
    }

    /// A fabric's state.
    pub fn fabric(&self, fabric: u8) -> Option<&FabricGroups> {
        self.fabrics.get(&fabric)
    }

    /// Every fabric's state.
    pub fn fabrics(&self) -> impl Iterator<Item = (u8, &FabricGroups)> {
        self.fabrics.iter().map(|(f, g)| (*f, g))
    }

    fn fabric_mut(&mut self, fabric: u8) -> &mut FabricGroups {
        self.fabrics.entry(fabric).or_default()
    }

    /// Forgets a fabric.
    pub fn remove_fabric(&mut self, fabric: u8) {
        self.fabrics.remove(&fabric);
    }

    /// Forgets everything.
    pub fn clear(&mut self) {
        self.fabrics.clear();
    }

    // ----- key sets (11.2.7) -------------------------------------------

    fn room_for_key_set(&self, fabric: u8, id: u16) -> bool {
        let f = self.fabrics.get(&fabric);
        // The IPK's set counts towards MaxGroupKeysPerFabric.
        f.is_some_and(|f| f.key_sets.contains_key(&id))
            || f.map_or(0, |f| f.key_sets.len()) + 1 < usize::from(self.limits.key_sets_per_fabric)
    }

    /// KeySetWrite (11.2.7.1) for a key set other than the IPK's, on the
    /// fabric with this Compressed Fabric Identifier, with the GCAST
    /// feature.
    pub fn key_set_write(&mut self, fabric: u8, cfid: &[u8; 8], w: &KeySetWrite) -> Status {
        debug_assert_ne!(w.id, IPK_KEY_SET);
        let epochs = match w.epochs(true) {
            Ok(e) => e,
            Err(s) => return s,
        };
        if !self.room_for_key_set(fabric, w.id) {
            return Status::RESOURCE_EXHAUSTED;
        }
        let set = KeySet {
            id: w.id,
            policy: SecurityPolicy::from_u8(w.policy),
            epochs: epochs
                .into_iter()
                .map(|(k, start)| Epoch {
                    start,
                    key: operational_group_key(&k, cfid).0,
                })
                .collect(),
        };
        self.fabric_mut(fabric).key_sets.insert(w.id, set);
        Status::SUCCESS
    }

    /// A key set of a fabric, other than the IPK's.
    pub fn key_set(&self, fabric: u8, id: u16) -> Option<&KeySet> {
        self.fabrics.get(&fabric)?.key_sets.get(&id)
    }

    /// KeySetRemove (11.2.7.4): the set goes, and with it the GroupKeyMap
    /// entries that use it; memberships stay, with the placeholder
    /// KeySetID.
    pub fn key_set_remove(&mut self, fabric: u8, id: u16) -> Status {
        if id == IPK_KEY_SET {
            return Status::INVALID_COMMAND;
        }
        let Some(f) = self.fabrics.get_mut(&fabric) else {
            return Status::NOT_FOUND;
        };
        if f.key_sets.remove(&id).is_none() {
            return Status::NOT_FOUND;
        }
        f.key_map.retain(|_, s| *s != id);
        Status::SUCCESS
    }

    /// The GroupKeySetIDs of a fabric's sets, other than the IPK's.
    pub fn key_set_ids(&self, fabric: u8) -> Vec<u16> {
        self.fabrics
            .get(&fabric)
            .map(|f| f.key_sets.keys().copied().collect())
            .unwrap_or_default()
    }

    // ----- GroupcastAdoption (11.2.6.5, provisional) ------------------

    /// Whether a fabric has adopted Groupcast: its GroupcastAdoption
    /// entry, or not adopted without one (CORE-11.2.6.5-003).
    pub fn groupcast_adopted(&self, fabric: u8) -> bool {
        self.fabrics
            .get(&fabric)
            .and_then(|f| f.groupcast_adopted)
            .unwrap_or(false)
    }

    /// A fabric's GroupcastAdoption entry, if it wrote one.
    pub fn groupcast_adoption(&self, fabric: u8) -> Option<bool> {
        self.fabrics.get(&fabric).and_then(|f| f.groupcast_adopted)
    }

    /// Sets or clears a fabric's GroupcastAdoption entry: one at most per
    /// fabric (CORE-11.2.6.5-002).
    pub fn set_groupcast_adoption(&mut self, fabric: u8, entry: Option<bool>) {
        self.fabric_mut(fabric).groupcast_adopted = entry;
    }

    // ----- GroupKeyMap (11.2.6.1) --------------------------------------

    /// The GroupKeyMap entries of a fabric.
    pub fn key_map(&self, fabric: u8) -> Vec<(u16, u16)> {
        self.fabrics
            .get(&fabric)
            .map(|f| f.key_map.iter().map(|(g, s)| (*g, *s)).collect())
            .unwrap_or_default()
    }

    /// Replaces a fabric's GroupKeyMap. A group appears once
    /// (11.2); the entries are bounded by the groups a fabric may join.
    pub fn set_key_map(&mut self, fabric: u8, entries: &[(u16, u16)]) -> Status {
        let mut map = BTreeMap::new();
        for &(g, s) in entries {
            if s == IPK_KEY_SET || map.insert(g, s).is_some() {
                return Status::CONSTRAINT_ERROR;
            }
        }
        if map.len() > self.limits.per_fabric() {
            return Status::RESOURCE_EXHAUSTED;
        }
        self.fabric_mut(fabric).key_map = map;
        Status::SUCCESS
    }

    /// Appends one GroupKeyMap entry.
    pub fn add_key_map(&mut self, fabric: u8, group: u16, set: u16) -> Status {
        let mut entries = self.key_map(fabric);
        entries.push((group, set));
        self.set_key_map(fabric, &entries)
    }

    // ----- memberships ---------------------------------------------------

    /// The groups an endpoint is in, on a fabric, ascending.
    pub fn groups_of(&self, fabric: u8, endpoint: u16) -> Vec<u16> {
        self.fabrics
            .get(&fabric)
            .map(|f| {
                let mut g: Vec<u16> = f
                    .members
                    .iter()
                    .filter(|m| m.endpoints.contains(&endpoint))
                    .map(|m| m.group)
                    .collect();
                g.sort_unstable();
                g
            })
            .unwrap_or_default()
    }

    /// The endpoints of a group on a fabric: Request Path Expansion of a
    /// group message (11.27.5.4).
    pub fn endpoints_of(&self, fabric: u8, group: u16) -> BTreeSet<u16> {
        self.fabrics
            .get(&fabric)
            .and_then(|f| f.member(group))
            .map(|m| m.endpoints.clone())
            .unwrap_or_default()
    }

    /// The name of a group on a fabric.
    pub fn name_of(&self, fabric: u8, group: u16) -> Option<&str> {
        self.fabrics
            .get(&fabric)
            .and_then(|f| f.member(group))
            .map(|m| m.name.as_str())
    }

    /// UsedMcastAddrCount (11.27.6.4): the IANA address when some group
    /// uses it, and one per group on its PerGroup address.
    pub fn mcast_used(&self) -> usize {
        let all = || self.fabrics.values().flat_map(|f| &f.members);
        let iana = all().any(|m| m.mcast == McastPolicy::IanaAddr);
        usize::from(iana) + all().filter(|m| m.mcast == McastPolicy::PerGroup).count()
    }

    /// The multicast addresses the node listens on: `(fabric, group)` for
    /// each PerGroup membership, and whether the IANA address is in use.
    pub fn mcast_groups(&self) -> (Vec<(u8, u16)>, bool) {
        let mut per = Vec::new();
        let mut iana = false;
        for (f, g) in &self.fabrics {
            // A membership for sending only does not listen.
            for m in g.members.iter().filter(|m| !m.endpoints.is_empty()) {
                match m.mcast {
                    McastPolicy::PerGroup => per.push((*f, m.group)),
                    McastPolicy::IanaAddr => iana = true,
                }
            }
        }
        (per, iana)
    }

    /// Whether a new membership of `fabric` with this policy fits, or an
    /// existing one may move to it.
    fn room_for(&self, fabric: u8, group: u16, mcast: McastPolicy) -> bool {
        let f = self.fabrics.get(&fabric);
        let existing = f.and_then(|f| f.member(group));
        if existing.is_none() {
            let mine = f.map_or(0, |f| f.members.len());
            let all: usize = self.fabrics.values().map(|f| f.members.len()).sum();
            if mine >= self.limits.per_fabric() || all >= usize::from(self.limits.memberships) {
                return false;
            }
        }
        let mut after = self.clone();
        let m = after.fabric_mut(fabric);
        match m.member_mut(group) {
            Some(x) => x.mcast = mcast,
            None => m.members.push(Membership {
                group,
                endpoints: BTreeSet::new(),
                aux_acl: false,
                mcast,
                name: String::new(),
            }),
        }
        after.mcast_used() <= usize::from(self.limits.mcast_addrs)
    }

    /// Adds `endpoint` to `group` on `fabric` (AddGroup, App 1.3.7.1
    /// steps 2 to 5): the group needs a GroupKeyMap entry; the name is the
    /// group's, for every endpoint. A group made this way is a legacy one:
    /// HasAuxiliaryACL false, on the PerGroup address (2.12.2).
    pub fn add_group(&mut self, fabric: u8, endpoint: u16, group: u16, name: &str) -> Status {
        let Some(f) = self.fabrics.get(&fabric) else {
            return Status::UNSUPPORTED_ACCESS;
        };
        if !f.key_map.contains_key(&group) {
            return Status::UNSUPPORTED_ACCESS;
        }
        if f.member(group)
            .is_some_and(|m| m.endpoints.contains(&endpoint))
        {
            self.set_name(fabric, group, name);
            return Status::SUCCESS;
        }
        let mcast = f.member(group).map_or(McastPolicy::PerGroup, |m| m.mcast);
        if !self.room_for(fabric, group, mcast) {
            return Status::RESOURCE_EXHAUSTED;
        }
        let f = self.fabric_mut(fabric);
        match f.member_mut(group) {
            Some(m) => {
                m.endpoints.insert(endpoint);
            }
            None => f.members.push(Membership {
                group,
                endpoints: BTreeSet::from([endpoint]),
                aux_acl: false,
                mcast,
                name: String::new(),
            }),
        }
        self.set_name(fabric, group, name);
        Status::SUCCESS
    }

    fn set_name(&mut self, fabric: u8, group: u16, name: &str) {
        if let Some(m) = self.fabric_mut(fabric).member_mut(group) {
            m.name = name.into();
        }
    }

    /// Removes `endpoint` from `group` (RemoveGroup, App 1.3.7.4). A
    /// membership left without endpoints goes (11.2.6.2).
    pub fn remove_group(&mut self, fabric: u8, endpoint: u16, group: u16) -> Status {
        let Some(f) = self.fabrics.get_mut(&fabric) else {
            return Status::NOT_FOUND;
        };
        let Some(m) = f.member_mut(group) else {
            return Status::NOT_FOUND;
        };
        if !m.endpoints.remove(&endpoint) {
            return Status::NOT_FOUND;
        }
        f.members.retain(|m| !m.endpoints.is_empty());
        Status::SUCCESS
    }

    /// Removes `endpoint` from every group of `fabric` (RemoveAllGroups,
    /// App 1.3.7.5).
    pub fn remove_all_groups(&mut self, fabric: u8, endpoint: u16) {
        if let Some(f) = self.fabrics.get_mut(&fabric) {
            for m in &mut f.members {
                m.endpoints.remove(&endpoint);
            }
            f.members.retain(|m| !m.endpoints.is_empty());
        }
    }

    /// Removes an endpoint that went away from every group; returns
    /// whether any membership changed.
    pub fn remove_endpoint(&mut self, endpoint: u16) -> bool {
        self.endpoints.remove(&endpoint);
        let mut changed = false;
        for f in self.fabrics.values_mut() {
            for m in &mut f.members {
                changed |= m.endpoints.remove(&endpoint);
            }
            f.members.retain(|m| !m.endpoints.is_empty());
        }
        changed
    }

    /// How many more groups `fabric` could join: the Capacity of
    /// GetGroupMembershipResponse (App 1.3.7.9.1).
    pub fn capacity(&self, fabric: u8) -> u8 {
        let mine = self.fabrics.get(&fabric).map_or(0, |f| f.members.len());
        let all: usize = self.fabrics.values().map(|f| f.members.len()).sum();
        let left = self
            .limits
            .per_fabric()
            .saturating_sub(mine)
            .min(usize::from(self.limits.memberships).saturating_sub(all));
        u8::try_from(left).unwrap_or(0xFE).min(0xFE)
    }

    // ----- Groupcast (11.27.7) ------------------------------------------

    /// JoinGroup (11.27.7.1), for a Listener without the Sender feature,
    /// on the fabric with this Compressed Fabric Identifier.
    pub fn join_group(&mut self, fabric: u8, cfid: &[u8; 8], j: &Join) -> Status {
        if j.endpoints.len() > ENDPOINTS_PER_COMMAND {
            return Status::CONSTRAINT_ERROR;
        }
        let mcast = j.mcast.unwrap_or_default();
        // Step 1.
        if !self.room_for(fabric, j.group, mcast) {
            return Status::RESOURCE_EXHAUSTED;
        }
        // Step 2: no endpoints is a membership for sending only. Step 3:
        // Weft is always a Listener.
        if j.endpoints.is_empty() && !self.sender {
            return Status::CONSTRAINT_ERROR;
        }
        if j.endpoints
            .iter()
            .any(|e| *e == 0 || !self.endpoints.contains(e))
        {
            return Status::UNSUPPORTED_ENDPOINT;
        }
        // Step 4.
        if (j.use_aux_acl.is_some() || j.key.is_some()) && !j.admin {
            return Status::UNSUPPORTED_ACCESS;
        }
        // Steps 5 and 6.
        if let Err(s) = self.new_or_existing_key(fabric, cfid, j.key_set, j.key) {
            return s;
        }
        // Step 7.
        let f = self.fabric_mut(fabric);
        f.key_map.insert(j.group, j.key_set);
        match f.member_mut(j.group) {
            Some(m) => {
                if j.replace == Some(true) {
                    m.endpoints.clear();
                }
                m.endpoints.extend(&j.endpoints);
                m.mcast = mcast;
            }
            None => f.members.push(Membership {
                group: j.group,
                endpoints: j.endpoints.iter().copied().collect(),
                aux_acl: false,
                mcast,
                name: String::new(),
            }),
        }
        // Step 8.
        if let Some(a) = j.use_aux_acl {
            self.configure_aux_acl(fabric, j.group, a);
        }
        Status::SUCCESS
    }

    /// Steps 5 and 6 of JoinGroup, 2 and 3 of UpdateGroupKey: a new key
    /// set from `key`, or an existing one.
    fn new_or_existing_key(
        &mut self,
        fabric: u8,
        cfid: &[u8; 8],
        id: u16,
        key: Option<[u8; 16]>,
    ) -> Result<(), Status> {
        let exists = self.key_set(fabric, id).is_some();
        match key {
            Some(_) if exists => Err(Status::ALREADY_EXISTS),
            Some(k) => {
                if !self.room_for_key_set(fabric, id) {
                    return Err(Status::RESOURCE_EXHAUSTED);
                }
                self.fabric_mut(fabric).key_sets.insert(
                    id,
                    KeySet {
                        id,
                        policy: SecurityPolicy::TrustFirst,
                        epochs: vec![Epoch {
                            start: GROUPCAST_EPOCH_START,
                            key: operational_group_key(&k, cfid).0,
                        }],
                    },
                );
                Ok(())
            }
            None if exists => Ok(()),
            None => Err(Status::NOT_FOUND),
        }
    }

    /// LeaveGroup (11.27.7.2): the endpoints that left, for the
    /// LeaveGroupResponse.
    pub fn leave_group(
        &mut self,
        fabric: u8,
        group: u16,
        endpoints: Option<&[u16]>,
    ) -> Result<Vec<u16>, Status> {
        let Some(f) = self.fabrics.get_mut(&fabric) else {
            return Err(Status::NOT_FOUND);
        };
        let groups: Vec<u16> = if group == 0 {
            f.members.iter().map(|m| m.group).collect()
        } else {
            f.member(group).map(|m| m.group).into_iter().collect()
        };
        if groups.is_empty() {
            return Err(Status::NOT_FOUND);
        }
        let mut removed = Vec::new();
        for g in groups {
            let m = f.member_mut(g).expect("listed");
            match endpoints {
                Some(eps) => {
                    for e in eps {
                        if m.endpoints.remove(e) && !removed.contains(e) {
                            removed.push(*e);
                        }
                    }
                    // A Sender keeps the membership, for sending, once its
                    // endpoints are gone (11.27.7.2 step 3.c).
                    if m.endpoints.is_empty() && !self.sender {
                        f.drop_member(g);
                    }
                }
                None => {
                    removed.extend(m.endpoints.iter().copied());
                    f.drop_member(g);
                }
            }
        }
        // 11.27.7.3: empty for all groups, or when too long.
        if group == 0 || removed.len() > ENDPOINTS_PER_COMMAND {
            removed.clear();
        }
        Ok(removed)
    }

    /// UpdateGroupKey (11.27.7.4).
    pub fn update_group_key(
        &mut self,
        fabric: u8,
        cfid: &[u8; 8],
        group: u16,
        id: u16,
        key: Option<[u8; 16]>,
        admin: bool,
    ) -> Status {
        if self.fabric(fabric).and_then(|f| f.member(group)).is_none() {
            return Status::NOT_FOUND;
        }
        if key.is_some() && !admin {
            return Status::UNSUPPORTED_ACCESS;
        }
        if let Err(s) = self.new_or_existing_key(fabric, cfid, id, key) {
            return s;
        }
        self.fabric_mut(fabric).key_map.insert(group, id);
        Status::SUCCESS
    }

    /// ConfigureAuxiliaryACL (11.27.7.5).
    pub fn configure_aux_acl(&mut self, fabric: u8, group: u16, on: bool) -> Status {
        match self
            .fabrics
            .get_mut(&fabric)
            .and_then(|f| f.member_mut(group))
        {
            Some(m) => {
                m.aux_acl = on;
                Status::SUCCESS
            }
            None => Status::NOT_FOUND,
        }
    }

    /// The AuxiliaryACL a fabric's memberships call for (11.27.10): for
    /// each endpoint, the groups with HasAuxiliaryACL that hold it.
    pub fn aux_acl(&self, fabric: u8) -> BTreeMap<u16, Vec<u16>> {
        let mut out: BTreeMap<u16, Vec<u16>> = BTreeMap::new();
        if let Some(f) = self.fabrics.get(&fabric) {
            for m in f.members.iter().filter(|m| m.aux_acl) {
                for e in &m.endpoints {
                    out.entry(*e).or_default().push(m.group);
                }
            }
        }
        out
    }

    // ----- message layer ------------------------------------------------

    /// The operational group keys incoming messages are tried with: every
    /// epoch of every key set some joined group maps to, with those
    /// groups (CORE-4.17.3.1-002). The IPK is never one
    /// (CORE-4.14.2.6-003).
    pub fn message_keys(&self) -> Vec<GroupKey> {
        let mut out = Vec::new();
        for (&fabric, f) in &self.fabrics {
            for (id, set) in &f.key_sets {
                let groups: Vec<u16> = f
                    .members
                    .iter()
                    .filter(|m| f.key_map.get(&m.group) == Some(id))
                    .map(|m| m.group)
                    .collect();
                if groups.is_empty() {
                    continue;
                }
                for e in &set.epochs {
                    let key = weft_crypto::SymmetricKey(e.key);
                    out.push(GroupKey {
                        fabric_index: fabric,
                        key_set_id: *id,
                        session_id: group_session_id(&key),
                        key,
                        groups: groups.clone(),
                        cache_and_sync: set.policy == SecurityPolicy::CacheAndSync,
                    });
                }
            }
        }
        out
    }

    /// The key a sender uses for a key set: the epoch with the latest
    /// start time not in the future (CORE-4.17.3.1-001), or, without
    /// time, the second newest (4.17.3.4).
    pub fn current_epoch(&self, fabric: u8, id: u16, now_us: Option<u64>) -> Option<&Epoch> {
        let set = self.key_set(fabric, id)?;
        match now_us {
            Some(now) => set.epochs.iter().rev().find(|e| e.start <= now),
            None => set.epochs.get(set.epochs.len().saturating_sub(2)),
        }
    }

    // ----- persistence --------------------------------------------------

    /// The state as a TLV value.
    pub fn to_value(&self) -> Value {
        let list =
            |items: Vec<Value>| Value::Array(items.into_iter().map(Element::anonymous).collect());
        let fabrics = self
            .fabrics
            .iter()
            .map(|(idx, f)| {
                let sets = f
                    .key_sets
                    .values()
                    .map(|s| {
                        Value::Structure(vec![
                            c(0, Value::Unsigned(s.id.into())),
                            c(1, Value::Unsigned(s.policy as u64)),
                            c(
                                2,
                                list(
                                    s.epochs
                                        .iter()
                                        .map(|e| {
                                            Value::Structure(vec![
                                                c(0, Value::Unsigned(e.start)),
                                                c(1, Value::Bytes(e.key.to_vec())),
                                            ])
                                        })
                                        .collect(),
                                ),
                            ),
                        ])
                    })
                    .collect();
                let map = f
                    .key_map
                    .iter()
                    .map(|(g, s)| {
                        Value::Structure(vec![
                            c(0, Value::Unsigned((*g).into())),
                            c(1, Value::Unsigned((*s).into())),
                        ])
                    })
                    .collect();
                let members = f
                    .members
                    .iter()
                    .map(|m| {
                        Value::Structure(vec![
                            c(0, Value::Unsigned(m.group.into())),
                            c(
                                1,
                                list(
                                    m.endpoints
                                        .iter()
                                        .map(|e| Value::Unsigned((*e).into()))
                                        .collect(),
                                ),
                            ),
                            c(2, Value::Bool(m.aux_acl)),
                            c(3, Value::Unsigned(m.mcast as u64)),
                            c(4, Value::Utf8(m.name.clone())),
                        ])
                    })
                    .collect();
                let mut v = vec![
                    c(0, Value::Unsigned((*idx).into())),
                    c(1, list(sets)),
                    c(2, list(map)),
                    c(3, list(members)),
                ];
                if let Some(a) = f.groupcast_adopted {
                    v.push(c(4, Value::Bool(a)));
                }
                Value::Structure(v)
            })
            .collect();
        list(fabrics)
    }

    /// Restores [`Self::to_value`] into this store, keeping its limits and
    /// endpoints.
    pub fn restore(&mut self, v: &Value) -> Result<(), Corrupt> {
        let Value::Array(items) = v else {
            return Err(Corrupt("group state"));
        };
        let mut fabrics = BTreeMap::new();
        for e in items {
            let m = Fields::of(&e.value)?;
            let mut f = FabricGroups::default();
            for s in m.array(1)? {
                let sm = Fields::of(&s.value)?;
                let id: u16 = sm.small(0)?;
                // CacheAndSync only where the build offers it, as
                // KeySetWrite does; elsewhere the record is not ours.
                let policy = match sm.uint(1)? {
                    0 => SecurityPolicy::TrustFirst,
                    1 if CACHE_AND_SYNC => SecurityPolicy::CacheAndSync,
                    _ => return Err(Corrupt("security policy")),
                };
                let mut epochs = Vec::new();
                for x in sm.array(2)? {
                    let xm = Fields::of(&x.value)?;
                    epochs.push(Epoch {
                        start: xm.uint(0)?,
                        key: fixed(xm.bytes(1)?, "group key")?,
                    });
                }
                f.key_sets.insert(id, KeySet { id, policy, epochs });
            }
            for x in m.array(2)? {
                let xm = Fields::of(&x.value)?;
                f.key_map.insert(xm.small(0)?, xm.small(1)?);
            }
            for x in m.array(3)? {
                let xm = Fields::of(&x.value)?;
                f.members.push(Membership {
                    group: xm.small(0)?,
                    endpoints: xm
                        .array(1)?
                        .iter()
                        .map(|e| match e.value {
                            Value::Unsigned(n) => u16::try_from(n).map_err(|_| Corrupt("endpoint")),
                            _ => Err(Corrupt("endpoint")),
                        })
                        .collect::<Result<_, _>>()?,
                    aux_acl: xm.boolean(2)?,
                    mcast: match xm.uint(3)? {
                        0 => McastPolicy::IanaAddr,
                        1 => McastPolicy::PerGroup,
                        _ => return Err(Corrupt("multicast policy")),
                    },
                    name: xm.string(4)?,
                });
            }
            // GroupcastAdoption is provisional: a build without it acts as
            // if no fabric had written an entry.
            if let Some(e) = m.get(4).filter(|_| cfg!(feature = "provisional")) {
                f.groupcast_adopted = Some(matches!(e, Value::Bool(true)));
            }
            fabrics.insert(m.small(0)?, f);
        }
        self.fabrics = fabrics;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CFID: [u8; 8] = [9; 8];

    fn write(id: u16, slots: [(Option<Vec<u8>>, Option<u64>); 3]) -> KeySetWrite {
        KeySetWrite {
            id,
            policy: 0,
            slots,
        }
    }

    fn one(id: u16) -> KeySetWrite {
        write(
            id,
            [(Some(vec![1; 16]), Some(10)), (None, None), (None, None)],
        )
    }

    fn store() -> GroupStore {
        GroupStore {
            endpoints: (1..=40).collect(),
            ..Default::default()
        }
    }

    fn join(group: u16, endpoints: &[u16], key_set: u16, key: Option<u8>) -> Join {
        Join {
            group,
            endpoints: endpoints.to_vec(),
            key_set,
            key: key.map(|k| [k; 16]),
            admin: true,
            ..Default::default()
        }
    }

    // req: CORE-11.2.7.1-002, CORE-11.2.7.1-003, CORE-11.2.7.1-004, CORE-11.2.7.1-005, CORE-11.2.7.1-006, CORE-11.2.7.1-007, CORE-11.2.7.1-008, CORE-11.2.7.1-009, CORE-11.2.7.1-010, CORE-11.2.7.1-011, CORE-11.2.7.1-012, CORE-11.2.7.1-013, CORE-11.2.7.1-014, CORE-11.2.7.1-015, CORE-11.2.7.1-016, CORE-11.2.5.4-002
    #[test]
    fn key_set_write_validates_in_order() {
        let k = || Some(vec![1u8; 16]);
        for (w, st) in [
            (
                write(1, [(None, Some(1)), (None, None), (None, None)]),
                Status::INVALID_COMMAND,
            ),
            (
                write(1, [(k(), None), (None, None), (None, None)]),
                Status::INVALID_COMMAND,
            ),
            (
                write(
                    1,
                    [(Some(vec![1; 15]), Some(1)), (None, None), (None, None)],
                ),
                Status::CONSTRAINT_ERROR,
            ),
            (
                write(1, [(k(), Some(0)), (None, None), (None, None)]),
                Status::INVALID_COMMAND,
            ),
            (
                write(1, [(k(), Some(5)), (k(), Some(5)), (None, None)]),
                Status::INVALID_COMMAND,
            ),
            (
                write(1, [(k(), Some(5)), (k(), None), (None, None)]),
                Status::INVALID_COMMAND,
            ),
            (
                write(1, [(k(), Some(5)), (None, Some(6)), (None, None)]),
                Status::INVALID_COMMAND,
            ),
            (
                write(
                    1,
                    [(k(), Some(5)), (Some(vec![1; 17]), Some(6)), (None, None)],
                ),
                Status::CONSTRAINT_ERROR,
            ),
            (
                write(1, [(k(), Some(5)), (None, None), (k(), Some(7))]),
                Status::INVALID_COMMAND,
            ),
            (
                write(1, [(k(), Some(5)), (k(), Some(6)), (k(), Some(6))]),
                Status::INVALID_COMMAND,
            ),
            (
                write(
                    1,
                    [(k(), Some(5)), (k(), Some(6)), (Some(vec![1; 3]), Some(7))],
                ),
                Status::CONSTRAINT_ERROR,
            ),
            (
                write(1, [(k(), Some(5)), (k(), Some(6)), (None, Some(7))]),
                Status::INVALID_COMMAND,
            ),
        ] {
            assert_eq!(w.epochs(false).err(), Some(st), "{w:?}");
        }
        let three = write(1, [(k(), Some(5)), (k(), Some(6)), (k(), Some(7))]);
        assert_eq!(three.epochs(false).unwrap().len(), 3);
        let mut cs = one(2);
        cs.policy = 1;
        if CACHE_AND_SYNC {
            assert!(cs.epochs(false).is_ok());
        } else {
            assert_eq!(cs.epochs(false).err(), Some(Status::INVALID_COMMAND));
        }
    }

    // req: CORE-11.2.5.4-001, CORE-11.2.5.4-003, CORE-11.2.5.4-004, CORE-11.2.5.4-012, CORE-11.2.5.4-013, CORE-11.2.7.1-017, CORE-11.2.7.1-018, CORE-11.2.7.1-019, CORE-11.2.7.1-022
    #[test]
    fn with_groupcast_a_set_has_two_epochs_and_keeps_only_operational_keys() {
        let mut s = store();
        let k = || Some(vec![1u8; 16]);
        let three = write(1, [(k(), Some(5)), (k(), Some(6)), (k(), Some(7))]);
        assert_eq!(s.key_set_write(1, &CFID, &three), Status::INVALID_COMMAND);
        let mut ipk = three.clone();
        ipk.id = 0;
        assert!(ipk.epochs(true).is_ok());
        let two = write(
            1,
            [(k(), Some(5)), (Some(vec![2; 16]), Some(6)), (None, None)],
        );
        assert_eq!(s.key_set_write(1, &CFID, &two), Status::SUCCESS);
        let set = s.key_set(1, 1).unwrap();
        assert_eq!(set.epochs.len(), 2);
        assert_eq!(set.epochs[1].key, operational_group_key(&[2; 16], &CFID).0);
        // A second write replaces the set whole.
        assert_eq!(s.key_set_write(1, &CFID, &one(1)), Status::SUCCESS);
        assert_eq!(s.key_set(1, 1).unwrap().epochs.len(), 1);
    }

    // req: CORE-11.2.7.4-001, CORE-11.2.7.4-002, CORE-11.2.7.4-003, CORE-11.2.7.4-004, CORE-11.2.7.4-005, CORE-11.2.6.1-004
    #[test]
    fn a_remove_takes_the_map_entries_and_leaves_the_memberships() {
        let mut s = store();
        assert_eq!(s.key_set_write(1, &CFID, &one(1)), Status::SUCCESS);
        assert_eq!(s.set_key_map(1, &[(7, 1), (8, 1)]), Status::SUCCESS);
        assert_eq!(s.add_group(1, 3, 7, "hall"), Status::SUCCESS);
        assert_eq!(s.key_set_remove(1, 0), Status::INVALID_COMMAND);
        assert_eq!(s.key_set_remove(1, 2), Status::NOT_FOUND);
        assert_eq!(s.key_set_remove(2, 1), Status::NOT_FOUND);
        assert_eq!(s.key_set_remove(1, 1), Status::SUCCESS);
        assert!(s.key_map(1).is_empty());
        assert_eq!(s.groups_of(1, 3), vec![7]);
        assert_eq!(s.name_of(1, 7), Some("hall"));
        assert_eq!(s.fabric(1).unwrap().key_set_of(7), NO_KEY_SET);
    }

    // req: CORE-11.2.7.1-023, CORE-11.2.6.4-001
    #[test]
    fn key_sets_are_limited_per_fabric_with_the_ipk() {
        let mut s = GroupStore::new(GroupLimits {
            key_sets_per_fabric: 4,
            ..Default::default()
        });
        for id in 1..=3 {
            assert_eq!(s.key_set_write(1, &CFID, &one(id)), Status::SUCCESS);
        }
        assert_eq!(
            s.key_set_write(1, &CFID, &one(4)),
            Status::RESOURCE_EXHAUSTED
        );
        assert_eq!(s.key_set_write(1, &CFID, &one(3)), Status::SUCCESS);
        assert_eq!(s.key_set_write(2, &CFID, &one(4)), Status::SUCCESS);
    }

    // req: CORE-11.2.5.3-001, CORE-11.2.6.2-003, CORE-11.27.6.1-001
    #[test]
    fn legacy_groups_need_keys_share_names_and_are_bounded() {
        let mut s = GroupStore::new(GroupLimits {
            memberships: 10,
            ..Default::default()
        });
        assert_eq!(s.add_group(1, 1, 5, "a"), Status::UNSUPPORTED_ACCESS);
        let map: Vec<(u16, u16)> = (1..=6).map(|g| (g, 1)).collect();
        assert_eq!(s.set_key_map(1, &map), Status::RESOURCE_EXHAUSTED);
        assert_eq!(
            s.set_key_map(1, &[(1, 1), (1, 2)]),
            Status::CONSTRAINT_ERROR
        );
        assert_eq!(s.set_key_map(1, &[(1, 0)]), Status::CONSTRAINT_ERROR);
        assert_eq!(s.set_key_map(1, &map[..5]), Status::SUCCESS);
        assert_eq!(s.add_group(1, 1, 5, "a"), Status::SUCCESS);
        assert_eq!(s.add_group(1, 2, 5, "b"), Status::SUCCESS);
        assert_eq!(s.name_of(1, 5), Some("b"));
        let m = s.fabric(1).unwrap().member(5).unwrap();
        assert!(!m.aux_acl);
        assert_eq!(m.mcast, McastPolicy::PerGroup);
        for g in 1..=4 {
            assert_eq!(s.add_group(1, 1, g, ""), Status::SUCCESS);
        }
        assert_eq!(s.capacity(1), 0);
        assert_eq!(s.remove_group(1, 1, 9), Status::NOT_FOUND);
        assert_eq!(s.remove_group(1, 1, 5), Status::SUCCESS);
        assert_eq!(s.endpoints_of(1, 5), BTreeSet::from([2]));
        s.remove_all_groups(1, 1);
        assert_eq!(s.groups_of(1, 1), Vec::<u16>::new());
        assert_eq!(s.capacity(1), 4);
        assert!(s.remove_endpoint(2));
        assert!(s.fabric(1).unwrap().members.is_empty());
    }

    // req: CORE-11.27.7.1-012, CORE-11.27.7.1-013, CORE-11.27.7.1-014, CORE-11.27.7.1-015, CORE-11.27.7.1-016, CORE-11.27.7.1-017, CORE-11.27.7.1-018, CORE-11.27.7.1-019, CORE-11.27.7.1-020
    #[test]
    fn join_group_checks_in_order() {
        let mut s = GroupStore::new(GroupLimits {
            memberships: 10,
            mcast_addrs: 4,
            ..Default::default()
        });
        s.endpoints = BTreeSet::from([1, 2, 3]);
        for g in 1..=5 {
            assert_eq!(
                s.join_group(1, &CFID, &join(g, &[1], 1, (g == 1).then_some(7))),
                Status::SUCCESS
            );
        }
        // Step 1: the fabric's half of MaxMembershipCount.
        assert_eq!(
            s.join_group(1, &CFID, &join(6, &[], 1, None)),
            Status::RESOURCE_EXHAUSTED
        );
        let mut s = store();
        let too_many: Vec<u16> = (1..=21).collect();
        assert_eq!(
            s.join_group(1, &CFID, &join(1, &too_many, 1, Some(1))),
            Status::CONSTRAINT_ERROR
        );
        assert_eq!(
            s.join_group(1, &CFID, &join(1, &[], 1, Some(1))),
            Status::CONSTRAINT_ERROR
        );
        assert_eq!(
            s.join_group(1, &CFID, &join(1, &[0], 1, Some(1))),
            Status::UNSUPPORTED_ENDPOINT
        );
        assert_eq!(
            s.join_group(1, &CFID, &join(1, &[99], 1, Some(1))),
            Status::UNSUPPORTED_ENDPOINT
        );
        let mut j = join(1, &[1], 1, Some(1));
        j.admin = false;
        assert_eq!(s.join_group(1, &CFID, &j), Status::UNSUPPORTED_ACCESS);
        j.key = None;
        j.use_aux_acl = Some(true);
        assert_eq!(s.join_group(1, &CFID, &j), Status::UNSUPPORTED_ACCESS);
        assert_eq!(
            s.join_group(1, &CFID, &join(1, &[1], 1, None)),
            Status::NOT_FOUND
        );
        assert_eq!(
            s.join_group(1, &CFID, &join(1, &[1], 1, Some(1))),
            Status::SUCCESS
        );
        assert_eq!(
            s.join_group(1, &CFID, &join(2, &[1], 1, Some(2))),
            Status::ALREADY_EXISTS
        );
        // The new set: TrustFirst, one epoch starting at 1.
        let set = s.key_set(1, 1).unwrap();
        assert_eq!(
            set.epochs,
            vec![Epoch {
                start: 1,
                key: operational_group_key(&[1; 16], &CFID).0
            }]
        );
    }

    // req: CORE-11.27.7.1-021, CORE-11.27.7.1-022, CORE-11.27.7.1-023, CORE-11.27.7.1-024, CORE-11.27.7.1-025, CORE-11.27.5.4-004, CORE-11.27.6.4-001, CORE-11.27.6.3-002
    #[test]
    fn join_group_adds_or_replaces_endpoints_and_counts_addresses() {
        let mut s = GroupStore::new(GroupLimits {
            mcast_addrs: 4,
            ..Default::default()
        });
        s.endpoints = (1..=9).collect();
        assert_eq!(
            s.join_group(1, &CFID, &join(1, &[1, 2, 2], 1, Some(1))),
            Status::SUCCESS
        );
        assert_eq!(
            s.join_group(1, &CFID, &join(1, &[3], 1, None)),
            Status::SUCCESS
        );
        assert_eq!(s.endpoints_of(1, 1), BTreeSet::from([1, 2, 3]));
        let mut j = join(1, &[4], 1, None);
        j.replace = Some(true);
        assert_eq!(s.join_group(1, &CFID, &j), Status::SUCCESS);
        assert_eq!(s.endpoints_of(1, 1), BTreeSet::from([4]));
        assert_eq!(s.fabric(1).unwrap().key_set_of(1), 1);
        // IANA counts once; each PerGroup group once.
        assert_eq!(
            s.join_group(1, &CFID, &join(2, &[4], 1, None)),
            Status::SUCCESS
        );
        assert_eq!(s.mcast_used(), 1);
        for g in 3..=5 {
            let mut j = join(g, &[5], 1, None);
            j.mcast = Some(McastPolicy::PerGroup);
            assert_eq!(s.join_group(1, &CFID, &j), Status::SUCCESS);
        }
        assert_eq!(s.mcast_used(), 4);
        let mut j = join(6, &[5], 1, None);
        j.mcast = Some(McastPolicy::PerGroup);
        assert_eq!(s.join_group(1, &CFID, &j), Status::RESOURCE_EXHAUSTED);
        // Moving to the IANA address frees one.
        assert_eq!(
            s.join_group(1, &CFID, &join(5, &[5], 1, None)),
            Status::SUCCESS
        );
        assert_eq!(s.mcast_used(), 3);
        // UseAuxiliaryACL applies ConfigureAuxiliaryACL.
        let mut j = join(2, &[6], 1, None);
        j.use_aux_acl = Some(true);
        assert_eq!(s.join_group(1, &CFID, &j), Status::SUCCESS);
        assert_eq!(s.aux_acl(1), BTreeMap::from([(4, vec![2]), (6, vec![2])]));
    }

    // req: CORE-11.27.7.2-003, CORE-11.27.7.2-004, CORE-11.27.7.2-005, CORE-11.27.7.2-006, CORE-11.27.7.2-007, CORE-11.27.7.2-008, CORE-11.27.7.2-009, CORE-11.27.7.2-010, CORE-11.27.7.2-011, CORE-11.27.7.2-012, CORE-11.27.7.3-002, CORE-11.27.7.3-003, CORE-11.27.7.3-004
    #[test]
    fn leave_group_removes_endpoints_memberships_and_unshared_keys() {
        let mut s = store();
        assert_eq!(s.leave_group(1, 0, None), Err(Status::NOT_FOUND));
        s.join_group(1, &CFID, &join(1, &[1, 2, 3], 1, Some(1)));
        s.join_group(1, &CFID, &join(2, &[1], 2, Some(2)));
        s.join_group(1, &CFID, &join(3, &[1], 2, None));
        assert_eq!(s.leave_group(1, 9, None), Err(Status::NOT_FOUND));
        assert_eq!(s.leave_group(1, 1, Some(&[2, 7])), Ok(vec![2]));
        assert_eq!(s.leave_group(1, 1, Some(&[1, 3])), Ok(vec![1, 3]));
        // The last endpoint gone, the membership and its key set go.
        assert!(s.fabric(1).unwrap().member(1).is_none());
        assert!(s.key_set(1, 1).is_none());
        // A set another group still uses stays.
        assert_eq!(s.leave_group(1, 2, None), Ok(vec![1]));
        assert!(s.key_set(1, 2).is_some());
        assert_eq!(s.leave_group(1, 0, None), Ok(vec![]));
        assert!(s.key_set(1, 2).is_none());
        let many: Vec<u16> = (1..=21).collect();
        s.join_group(1, &CFID, &join(4, &many[..20], 3, Some(3)));
        s.join_group(1, &CFID, &join(4, &many[20..], 3, None));
        assert_eq!(s.leave_group(1, 4, None), Ok(vec![]));
    }

    // req: CORE-11.27.7.4-001, CORE-11.27.7.4-002, CORE-11.27.7.4-003, CORE-11.27.7.4-004, CORE-11.27.7.4-005, CORE-11.27.7.4-006, CORE-11.27.7.5-001, CORE-11.27.7.5-002, CORE-11.27.7.5-003
    #[test]
    fn update_group_key_and_auxiliary_acl() {
        let mut s = store();
        assert_eq!(
            s.update_group_key(1, &CFID, 1, 2, Some([2; 16]), true),
            Status::NOT_FOUND
        );
        s.join_group(1, &CFID, &join(1, &[1], 1, Some(1)));
        assert_eq!(
            s.update_group_key(1, &CFID, 1, 2, Some([2; 16]), false),
            Status::UNSUPPORTED_ACCESS
        );
        assert_eq!(
            s.update_group_key(1, &CFID, 1, 1, Some([2; 16]), true),
            Status::ALREADY_EXISTS
        );
        assert_eq!(
            s.update_group_key(1, &CFID, 1, 3, None, true),
            Status::NOT_FOUND
        );
        assert_eq!(
            s.update_group_key(1, &CFID, 1, 2, Some([2; 16]), true),
            Status::SUCCESS
        );
        assert_eq!(s.fabric(1).unwrap().key_set_of(1), 2);
        assert_eq!(
            s.update_group_key(1, &CFID, 1, 1, None, false),
            Status::SUCCESS
        );
        assert_eq!(s.configure_aux_acl(1, 5, true), Status::NOT_FOUND);
        assert_eq!(s.configure_aux_acl(1, 1, true), Status::SUCCESS);
        assert_eq!(s.aux_acl(1), BTreeMap::from([(1, vec![1])]));
        assert_eq!(s.configure_aux_acl(1, 1, false), Status::SUCCESS);
        assert!(s.aux_acl(1).is_empty());
    }

    // req: CORE-4.17.3.1-001, CORE-4.17.3.1-002, CORE-4.14.2.6-003
    #[test]
    fn message_keys_cover_joined_groups_and_epochs() {
        let mut s = store();
        let w = write(
            1,
            [
                (Some(vec![1; 16]), Some(5)),
                (Some(vec![2; 16]), Some(50)),
                (None, None),
            ],
        );
        assert_eq!(s.key_set_write(1, &CFID, &w), Status::SUCCESS);
        assert_eq!(s.set_key_map(1, &[(7, 1), (8, 1)]), Status::SUCCESS);
        assert!(s.message_keys().is_empty(), "no group joined");
        s.add_group(1, 3, 7, "");
        let keys = s.message_keys();
        assert_eq!(keys.len(), 2);
        assert!(keys.iter().all(|k| k.groups == vec![7]));
        assert_eq!(s.current_epoch(1, 1, Some(6)).unwrap().start, 5);
        assert_eq!(s.current_epoch(1, 1, Some(60)).unwrap().start, 50);
        assert_eq!(s.current_epoch(1, 1, None).unwrap().start, 5);
    }

    #[test]
    fn the_state_round_trips() {
        let mut s = store();
        s.key_set_write(1, &CFID, &one(1));
        s.set_key_map(1, &[(7, 1)]);
        s.add_group(1, 3, 7, "hall");
        s.join_group(2, &CFID, &join(4, &[1, 2], 5, Some(5)));
        s.configure_aux_acl(2, 4, true);
        let mut back = store();
        back.restore(&s.to_value()).unwrap();
        assert_eq!(back, s);
    }

    // A record holding the provisional state (a GroupcastAdoption entry,
    // a CacheAndSync key set) comes back whole with the feature. A build
    // without it takes no adoption from it, so the fabric keeps its
    // GroupKeyMap, and refuses a CacheAndSync key set as KeySetWrite does.
    // req: CORE-11.2.6.5-003, CORE-11.2.5.4-002
    #[test]
    fn provisional_group_state_restores_only_with_the_feature() {
        let mut s = store();
        s.key_set_write(1, &CFID, &one(1));
        s.set_groupcast_adoption(1, Some(true));
        let mut back = store();
        back.restore(&s.to_value()).unwrap();
        assert_eq!(back.groupcast_adopted(1), cfg!(feature = "provisional"));
        // What a build with the feature stores for a CacheAndSync set.
        let mut cs = store();
        cs.key_set_write(1, &CFID, &one(2));
        cs.fabric_mut(1).key_sets.get_mut(&2).unwrap().policy = SecurityPolicy::CacheAndSync;
        let mut back = store();
        let r = back.restore(&cs.to_value());
        if CACHE_AND_SYNC {
            assert!(r.is_ok());
            assert_eq!(back, cs);
        } else {
            assert!(r.is_err());
        }
    }
}
