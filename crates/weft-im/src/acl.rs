//! Access control (6.6): Incoming Subject Descriptors, Access Control
//! Entries, Access Restriction Entries and the Access Control Privilege
//! Granting algorithm (6.6.6).

use weft_message::ids::is_operational_node_id;

use crate::model::cluster::Privilege;
use crate::status::Status;

/// AccessControlEntryAuthModeEnum (9.10.5.4); `None` in an ISD is the
/// conceptual "no auth" (6.6.6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuthMode {
    /// PASE (1).
    Pase = 1,
    /// CASE (2).
    Case = 2,
    /// Group (3).
    Group = 3,
}

impl AuthMode {
    /// The mode with this enum value.
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::Pase,
            2 => Self::Case,
            3 => Self::Group,
            _ => return None,
        })
    }
}

/// The upper 32 bits of a CAT encoded as a subject (CORE-6.6.2.1.2-012).
pub const CAT_PREFIX: u64 = 0xFFFF_FFFD;
/// The Administrator CAT identifier (CORE-6.6.2.1.2-004).
pub const CAT_ADMINISTRATOR: u16 = 0xFFFF;
/// The Anchor CAT identifier (CORE-6.6.2.1.2-007).
pub const CAT_ANCHOR: u16 = 0xFFFE;
/// The initial version of the Administrator and Anchor CATs
/// (CORE-6.6.2.1.2-006, -009).
pub const CAT_INITIAL_VERSION: u16 = 0x0001;
/// The default commissioning Passcode ID (6.6.6.3).
pub const DEFAULT_COMMISSIONING_PASSCODE: u64 = 0;

/// A CAT as a subject ID.
pub fn cat_subject(cat: u32) -> u64 {
    CAT_PREFIX << 32 | u64::from(cat)
}

/// Whether a subject ID is in the CAT sub-space.
pub fn is_cat(subject: u64) -> bool {
    subject >> 32 == CAT_PREFIX
}

/// A CAT's identifier value.
pub fn cat_id(subject: u64) -> u16 {
    (subject >> 16) as u16
}

/// A CAT's version.
pub fn cat_version(subject: u64) -> u16 {
    subject as u16
}

/// Whether a CAT is valid: version 0 is invalid (CORE-6.6.2.1.2-010).
pub fn is_valid_cat(cat: u32) -> bool {
    cat as u16 != 0
}

/// `subject_matches` of 6.6.6.2: equal, or both CATs with the same
/// identifier and an acceptable version.
pub fn subject_matches(acl_subject: u64, isd_subject: u64) -> bool {
    acl_subject == isd_subject
        || (is_cat(acl_subject)
            && is_cat(isd_subject)
            && cat_id(acl_subject) == cat_id(isd_subject)
            && cat_version(isd_subject) >= cat_version(acl_subject))
}

/// An Incoming Subject Descriptor (6.6.6.1.3).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct SubjectDescriptor {
    /// Whether this is a commissioning channel for an ongoing commissioning.
    pub is_commissioning: bool,
    /// The authentication mode; `None` is no authentication.
    pub auth_mode: Option<AuthMode>,
    /// The subjects: a Passcode ID, a Node ID and its CATs, or a Group ID.
    pub subjects: Vec<u64>,
    /// The fabric index; 0 is none.
    pub fabric_index: u8,
}

impl SubjectDescriptor {
    /// The ISD of a PASE session (6.6.6.3); its fabric index may be zero.
    pub fn pase(fabric_index: u8) -> Self {
        Self {
            is_commissioning: true,
            auth_mode: Some(AuthMode::Pase),
            subjects: vec![DEFAULT_COMMISSIONING_PASSCODE],
            fabric_index,
        }
    }

    /// The ISD of a CASE session (6.6.6.3): the source Node ID then its
    /// CATs; commissioning when its fabric is the one pending in an
    /// ongoing commissioning.
    pub fn case(node_id: u64, cats: &[u32], fabric_index: u8, pending_fabric: Option<u8>) -> Self {
        assert!(fabric_index != 0, "a CASE session has a fabric");
        let mut subjects = vec![node_id];
        subjects.extend(cats.iter().map(|c| cat_subject(*c)));
        Self {
            is_commissioning: pending_fabric == Some(fabric_index),
            auth_mode: Some(AuthMode::Case),
            subjects,
            fabric_index,
        }
    }

    /// The ISD of a group message (6.6.6.3): Group mode only when the Group
    /// Key Map maps the group to the key used, otherwise no auth.
    pub fn group(group_id: u16, fabric_index: u8, key_mapped: bool) -> Self {
        if !key_mapped {
            return Self::default();
        }
        assert!(fabric_index != 0, "a group message has a fabric");
        Self {
            is_commissioning: false,
            auth_mode: Some(AuthMode::Group),
            subjects: vec![u64::from(group_id)],
            fabric_index,
        }
    }
}

/// AccessControlTargetStruct (9.10.5.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Target {
    /// Cluster.
    pub cluster: Option<u32>,
    /// Endpoint.
    pub endpoint: Option<u16>,
    /// Device type.
    pub device_type: Option<u32>,
}

/// AccessControlAuxiliaryTypeEnum (9.10.5.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuxiliaryType {
    /// System (0).
    System = 0,
    /// Groupcast (1).
    Groupcast = 1,
}

/// An Access Control Entry (AccessControlEntryStruct, 9.10.5.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The associated fabric.
    pub fabric_index: u8,
    /// The privilege granted.
    pub privilege: Privilege,
    /// The authentication mode.
    pub auth_mode: AuthMode,
    /// Subjects; empty is a wildcard (CORE-6.6.2.1.2-013).
    pub subjects: Vec<u64>,
    /// Targets; empty is a wildcard (CORE-6.6.2.1.2-014).
    pub targets: Vec<Target>,
    /// Set only on AuxiliaryACL entries.
    pub auxiliary: Option<AuxiliaryType>,
}

/// AccessRestrictionTypeEnum (9.10.5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestrictionType {
    /// AttributeAccessForbidden (0).
    AttributeAccessForbidden = 0,
    /// AttributeWriteForbidden (1).
    AttributeWriteForbidden = 1,
    /// CommandForbidden (2).
    CommandForbidden = 2,
    /// EventForbidden (3).
    EventForbidden = 3,
}

impl RestrictionType {
    /// The type with this enum value.
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::AttributeAccessForbidden,
            1 => Self::AttributeWriteForbidden,
            2 => Self::CommandForbidden,
            3 => Self::EventForbidden,
            _ => return None,
        })
    }
}

/// AccessRestrictionStruct (9.10.5.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Restriction {
    /// The kind of element restricted.
    pub kind: RestrictionType,
    /// The element's ID; `None` is every element of the kind
    /// (CORE-9.10.5.9-006).
    pub id: Option<u32>,
}

/// An Access Restriction Entry (AccessRestrictionEntryStruct or
/// CommissioningAccessRestrictionEntryStruct, 9.10.5.10, 9.10.5.11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestrictionEntry {
    /// The associated fabric; `None` for a CommissioningARL entry.
    pub fabric_index: Option<u8>,
    /// Endpoint.
    pub endpoint: u16,
    /// Cluster.
    pub cluster: u32,
    /// Restrictions; never empty (CORE-9.10.5.10-004, CORE-9.10.5.11-004).
    pub restrictions: Vec<Restriction>,
}

/// The kind of request a privilege is checked for (6.6.6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestType {
    /// Read or subscribe to an attribute.
    AttributeRead,
    /// Write an attribute.
    AttributeWrite,
    /// Invoke a command.
    CommandInvoke,
    /// Read or subscribe to an event.
    EventRead,
}

/// The outcome of the algorithm (6.6.6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessStatus {
    /// AccessGranted.
    Granted,
    /// AccessRestricted: granted by the ACL but restricted by the ARL.
    Restricted,
    /// AccessDenied.
    Denied,
}

impl AccessStatus {
    /// The IM status for a failed check: UNSUPPORTED_ACCESS or
    /// ACCESS_RESTRICTED (CORE-9.10.4.2-001); `None` when granted.
    pub fn status(self) -> Option<Status> {
        match self {
            Self::Granted => None,
            Self::Restricted => Some(Status::ACCESS_RESTRICTED),
            Self::Denied => Some(Status::UNSUPPORTED_ACCESS),
        }
    }
}

/// A set of granted privileges.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Granted(u8);

impl Granted {
    /// `add_granted_privilege` of 6.6.6.2: a privilege and those it
    /// subsumes. ProxyView subsumes nothing and nothing subsumes it.
    pub fn add(&mut self, p: Privilege) {
        let bit = |p: Privilege| 1u8 << (p as u8);
        self.0 |= bit(p);
        match p {
            Privilege::Operate => self.0 |= bit(Privilege::View),
            Privilege::Manage => self.0 |= bit(Privilege::Operate) | bit(Privilege::View),
            Privilege::Administer => {
                self.0 |= bit(Privilege::Manage) | bit(Privilege::Operate) | bit(Privilege::View);
            }
            Privilege::View | Privilege::ProxyView => {}
        }
    }

    /// Whether a privilege is in the set.
    pub fn contains(self, p: Privilege) -> bool {
        self.0 & 1 << (p as u8) != 0
    }

    /// Whether the set is empty.
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// What the algorithm needs to know about the node's endpoints.
pub trait Topology {
    /// Whether the endpoint's Descriptor lists the device type.
    fn endpoint_has_device_type(&self, endpoint: u16, device_type: u32) -> bool;

    /// Whether the ARL may restrict this cluster on this endpoint: only
    /// mandatory clusters of endpoints whose device type permits the
    /// Managed Device feature (CORE-9.10.4.2-007). The excluded clusters and
    /// global attributes are handled by [`restrictions_disallowed`].
    fn restrictable(&self, endpoint: u16, cluster: u32) -> bool;
}

/// Clusters the ARL never restricts (CORE-9.10.4.2-008, -009).
pub const NEVER_RESTRICTED: [u32; 5] = [0x001D, 0x001E, 0x0031, 0x0003, 0x0004];

/// `are_restrictions_disallowed` of 6.6.6.2 (9.10.4.2.1): the excluded
/// clusters, global attributes, and anything the topology rules out. The
/// Access Control cluster and the root endpoint's commissioning clusters
/// are also never restricted, since restrictions SHALL NOT prevent
/// commissioning (CORE-6.6.5-001, -002).
pub fn restrictions_disallowed(
    t: &dyn Topology,
    request: RequestType,
    endpoint: u16,
    cluster: u32,
    element: u32,
) -> bool {
    if NEVER_RESTRICTED.contains(&cluster) || endpoint == 0 {
        return true;
    }
    let global_attribute = matches!(
        request,
        RequestType::AttributeRead | RequestType::AttributeWrite
    ) && element >> 16 == 0
        && crate::model::mei::suffix(element) >= 0xF000;
    global_attribute || !t.restrictable(endpoint, cluster)
}

/// The node's access control state: ACL, AuxiliaryACL and ARLs.
#[derive(Clone, Debug, Default)]
pub struct AccessControl {
    /// The ACL attribute's entries, all fabrics.
    pub acl: Vec<Entry>,
    /// AuxiliaryACL entries (Auxiliary feature).
    pub auxiliary: Vec<Entry>,
    /// Whether the Auxiliary feature is supported.
    pub auxiliary_feature: bool,
    /// ARL entries, all fabrics (ManagedDevice feature).
    pub arl: Vec<RestrictionEntry>,
    /// CommissioningARL entries (ManagedDevice feature).
    pub commissioning_arl: Vec<RestrictionEntry>,
}

impl AccessControl {
    /// `get_granted_privileges` of 6.6.6.2.
    pub fn granted(
        &self,
        t: &dyn Topology,
        isd: &SubjectDescriptor,
        endpoint: u16,
        cluster: u32,
    ) -> Granted {
        let mut g = Granted::default();
        // The implicit PASE entry on the commissionee (6.6.2.9). Weft is
        // always the commissionee of a PASE session it accepts.
        if isd.auth_mode == Some(AuthMode::Pase) && isd.is_commissioning {
            g.add(Privilege::Administer);
        }
        for e in self.acl.iter().chain(&self.auxiliary) {
            if g.contains(Privilege::Administer) {
                break;
            }
            if e.fabric_index == 0 || e.fabric_index != isd.fabric_index {
                continue;
            }
            if Some(e.auth_mode) != isd.auth_mode {
                continue;
            }
            if !e.subjects.is_empty()
                && !e
                    .subjects
                    .iter()
                    .any(|a| isd.subjects.iter().any(|s| subject_matches(*a, *s)))
            {
                continue;
            }
            if e.targets.is_empty() {
                // CORE-9.10.5.7-018: Group wildcard skips endpoint 0 with AUX.
                if e.auth_mode == AuthMode::Group && self.auxiliary_feature && endpoint == 0 {
                    continue;
                }
            } else if !e
                .targets
                .iter()
                .any(|tg| target_matches(t, tg, endpoint, cluster))
            {
                continue;
            }
            // Extensions are not interpreted by Weft, so never fail.
            g.add(e.privilege);
        }
        // Never Administer to a Group (CORE-6.6.2.1.2-030); entry
        // validation keeps such entries out of the ACL.
        debug_assert!(isd.auth_mode != Some(AuthMode::Group) || !g.contains(Privilege::Administer));
        g
    }

    /// `is_request_restricted` of 6.6.6.2.
    pub fn restricted(
        &self,
        t: &dyn Topology,
        isd: &SubjectDescriptor,
        request: RequestType,
        endpoint: u16,
        cluster: u32,
        element: u32,
    ) -> bool {
        if restrictions_disallowed(t, request, endpoint, cluster, element) {
            return false;
        }
        let arl = if isd.is_commissioning {
            &self.commissioning_arl
        } else {
            &self.arl
        };
        for a in arl {
            if !isd.is_commissioning && a.fabric_index != Some(isd.fabric_index) {
                continue;
            }
            if a.endpoint != endpoint || a.cluster != cluster {
                continue;
            }
            for r in &a.restrictions {
                let applies = match r.kind {
                    RestrictionType::AttributeAccessForbidden => {
                        matches!(
                            request,
                            RequestType::AttributeRead | RequestType::AttributeWrite
                        )
                    }
                    RestrictionType::AttributeWriteForbidden => {
                        request == RequestType::AttributeWrite
                    }
                    RestrictionType::CommandForbidden => request == RequestType::CommandInvoke,
                    RestrictionType::EventForbidden => request == RequestType::EventRead,
                };
                if applies && r.id.is_none_or(|id| id == element) {
                    return true;
                }
            }
        }
        false
    }

    /// `get_access_status` of 6.6.6.2.
    #[allow(clippy::too_many_arguments)]
    pub fn check(
        &self,
        t: &dyn Topology,
        isd: &SubjectDescriptor,
        privilege: Privilege,
        request: RequestType,
        endpoint: u16,
        cluster: u32,
        element: u32,
    ) -> AccessStatus {
        if !self.granted(t, isd, endpoint, cluster).contains(privilege) {
            return AccessStatus::Denied;
        }
        if self.restricted(t, isd, request, endpoint, cluster, element) {
            AccessStatus::Restricted
        } else {
            AccessStatus::Granted
        }
    }
}

fn target_matches(t: &dyn Topology, tg: &Target, endpoint: u16, cluster: u32) -> bool {
    tg.cluster.is_none_or(|c| c == cluster)
        && tg.endpoint.is_none_or(|e| e == endpoint)
        && tg
            .device_type
            .is_none_or(|d| t.endpoint_has_device_type(endpoint, d))
}

/// The node's ACL limits (9.10.6.5 to 9.10.6.7, 2.11.1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// SubjectsPerAccessControlEntry, at least 4.
    pub subjects_per_entry: u16,
    /// TargetsPerAccessControlEntry, at least 3.
    pub targets_per_entry: u16,
    /// AccessControlEntriesPerFabric, at least 4 (CORE-2.11.1.1-001).
    pub entries_per_fabric: u16,
}

impl Limits {
    /// The minimums the specification allows.
    pub const MINIMUM: Self = Self {
        subjects_per_entry: 4,
        targets_per_entry: 3,
        entries_per_fabric: 4,
    };

    /// Whether the limits meet the minimums of 9.10.6 and 2.11.1.1.
    pub fn valid(&self) -> bool {
        (4..=65534).contains(&self.subjects_per_entry)
            && (3..=65534).contains(&self.targets_per_entry)
            && (4..=65534).contains(&self.entries_per_fabric)
    }
}

/// The minimums: reporting more than the required minimum can help
/// fingerprint a device, so it is RECOMMENDED to report only the minimum
/// (CORE-9.10.6.5-003, CORE-9.10.6.6-003, CORE-9.10.6.7-003).
impl Default for Limits {
    fn default() -> Self {
        Self::MINIMUM
    }
}

/// Validates an entry written to the ACL attribute (9.10.5.7, 9.10.7).
pub fn validate_entry(e: &Entry, limits: &Limits) -> Result<(), Status> {
    // CORE-9.10.5.7-012, CORE-6.6.2.1-002: no PASE entries.
    if e.auth_mode == AuthMode::Pase {
        return Err(Status::CONSTRAINT_ERROR);
    }
    // CORE-9.10.5.7-005, CORE-6.6.2.1.2-029: Administer only with CASE.
    if e.privilege == Privilege::Administer && e.auth_mode != AuthMode::Case {
        return Err(Status::CONSTRAINT_ERROR);
    }
    // CORE-9.10.6.3-002, CORE-9.10.5.7-021.
    if e.auxiliary.is_some() {
        return Err(Status::CONSTRAINT_ERROR);
    }
    for s in &e.subjects {
        let ok = match e.auth_mode {
            AuthMode::Case => is_operational_node_id(*s) || (is_cat(*s) && is_valid_cat(*s as u32)),
            // Lower 16 bits a Group ID, upper 48 clear (CORE-9.10.5.7-010).
            AuthMode::Group => *s >> 16 == 0 && *s != 0,
            AuthMode::Pase => *s >> 16 == 0,
        };
        if !ok {
            return Err(Status::CONSTRAINT_ERROR);
        }
    }
    for t in &e.targets {
        // CORE-9.10.5.7-016.
        if (t.cluster.is_none() && t.endpoint.is_none() && t.device_type.is_none())
            || (t.endpoint.is_some() && t.device_type.is_some())
        {
            return Err(Status::CONSTRAINT_ERROR);
        }
        if t.cluster
            .is_some_and(|c| !crate::model::mei::valid(crate::model::mei::IdKind::Cluster, c))
            || t.device_type.is_some_and(|d| {
                !crate::model::mei::valid(crate::model::mei::IdKind::DeviceType, d)
            })
            || t.endpoint == Some(0xFFFF)
        {
            return Err(Status::CONSTRAINT_ERROR);
        }
    }
    // CORE-9.10.5.7-008, -015.
    if e.subjects.len() > usize::from(limits.subjects_per_entry)
        || e.targets.len() > usize::from(limits.targets_per_entry)
    {
        return Err(Status::RESOURCE_EXHAUSTED);
    }
    Ok(())
}
