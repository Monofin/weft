//! Administering a node's Access Control cluster (Core 9.10): entries
//! merged rather than multiplied, targets chosen from the node's
//! composition, changes to the Administrator's own entry that never lock
//! it out, conditional writes, and the Managed Device feature's
//! restrictions and review flow.

use std::collections::BTreeMap;

use weft_im::Status;
use weft_im::engine::client::Command;
use weft_tlv::{Element, Value};

use crate::im::{command, entries, field, field_str, field_u64, fields};

/// Access Control (9.10).
pub mod ids {
    /// Cluster ID.
    pub const ID: u32 = 0x001F;
    /// ACL attribute.
    pub const ACL: u32 = 0x0000;
    /// SubjectsPerAccessControlEntry.
    pub const SUBJECTS_PER_ENTRY: u32 = 0x0002;
    /// TargetsPerAccessControlEntry.
    pub const TARGETS_PER_ENTRY: u32 = 0x0003;
    /// ARL.
    pub const ARL: u32 = 0x0006;
    /// ReviewFabricRestrictions.
    pub const REVIEW_FABRIC_RESTRICTIONS: u32 = 0x00;
    /// ReviewFabricRestrictionsResponse.
    pub const REVIEW_FABRIC_RESTRICTIONS_RESPONSE: u32 = 0x01;
    /// FabricRestrictionReviewUpdate event.
    pub const FABRIC_RESTRICTION_REVIEW_UPDATE: u32 = 0x02;
}

/// Privilege (9.10.5.2).
pub mod privilege {
    /// View.
    pub const VIEW: u8 = 1;
    /// Operate.
    pub const OPERATE: u8 = 3;
    /// Manage.
    pub const MANAGE: u8 = 4;
    /// Administer.
    pub const ADMINISTER: u8 = 5;
}

/// AuthMode CASE.
pub const AUTH_CASE: u8 = 2;
/// AuthMode Group.
pub const AUTH_GROUP: u8 = 3;

/// One target of an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Target {
    /// Cluster.
    pub cluster: Option<u32>,
    /// Endpoint.
    pub endpoint: Option<u16>,
    /// DeviceType.
    pub device_type: Option<u32>,
}

/// One Access Control Entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Privilege.
    pub privilege: u8,
    /// AuthMode.
    pub auth_mode: u8,
    /// Subjects; empty for every subject of the auth mode.
    pub subjects: Vec<u64>,
    /// Targets; empty for the whole node.
    pub targets: Vec<Target>,
}

impl Entry {
    /// Reads an AccessControlEntryStruct.
    pub fn from_value(v: &Value) -> Option<Self> {
        let list = |t: u8| match field(v, t) {
            Some(Value::Null) | None => Some(Vec::new()),
            Some(l @ Value::Array(_)) => Some(entries(l).to_vec()),
            _ => None,
        };
        Some(Self {
            privilege: u8::try_from(field_u64(v, 1)?).ok()?,
            auth_mode: u8::try_from(field_u64(v, 2)?).ok()?,
            subjects: list(3)?
                .iter()
                .map(|e| match e.value {
                    Value::Unsigned(n) => Some(n),
                    _ => None,
                })
                .collect::<Option<_>>()?,
            targets: list(4)?
                .iter()
                .map(|e| Target {
                    cluster: field_u64(&e.value, 0).and_then(|x| u32::try_from(x).ok()),
                    endpoint: field_u64(&e.value, 1).and_then(|x| u16::try_from(x).ok()),
                    device_type: field_u64(&e.value, 2).and_then(|x| u32::try_from(x).ok()),
                })
                .collect(),
        })
    }

    /// The struct to write; the node fills in the fabric.
    pub fn to_value(&self) -> Value {
        let opt = |v: Option<u64>| v.map_or(Value::Null, Value::Unsigned);
        let list = |items: Vec<Value>| {
            if items.is_empty() {
                Value::Null
            } else {
                Value::Array(items.into_iter().map(Element::anonymous).collect())
            }
        };
        fields(vec![
            (1, Value::Unsigned(self.privilege.into())),
            (2, Value::Unsigned(self.auth_mode.into())),
            (
                3,
                list(self.subjects.iter().map(|s| Value::Unsigned(*s)).collect()),
            ),
            (
                4,
                list(
                    self.targets
                        .iter()
                        .map(|t| {
                            fields(vec![
                                (0, opt(t.cluster.map(u64::from))),
                                (1, opt(t.endpoint.map(u64::from))),
                                (2, opt(t.device_type.map(u64::from))),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
    }

    /// Whether the entry gives `node` (or one of its CASE Authenticated
    /// Tags) Administer over the whole node. A CAT subject covers every
    /// held tag with its identifier and the same or a later version
    /// (6.6.2.1.2).
    pub fn administers(&self, node: u64, cats: &[u32]) -> bool {
        self.privilege == privilege::ADMINISTER
            && self.auth_mode == AUTH_CASE
            && self.targets.is_empty()
            && self.subjects.iter().any(|s| {
                *s == node
                    || (*s >> 32 == 0xFFFF_FFFD && {
                        let (id, version) = ((*s >> 16) as u16, *s as u16);
                        cats.iter()
                            .any(|c| (*c >> 16) as u16 == id && *c as u16 >= version)
                    })
            })
    }
}

/// The entries of an ACL attribute value.
pub fn parse(acl: &Value) -> Vec<Entry> {
    entries(acl)
        .iter()
        .filter_map(|e| Entry::from_value(&e.value))
        .collect()
}

/// The ACL attribute value to write.
pub fn encode(list: &[Entry]) -> Value {
    Value::Array(
        list.iter()
            .map(|e| Element::anonymous(e.to_value()))
            .collect(),
    )
}

/// Grants `privilege` to `subject` over `targets`: added to an entry
/// that already grants the same under the same conditions, while it has
/// room for another subject, rather than a new entry
/// (CORE-9.10.6.2-002, -003).
pub fn grant(
    list: &mut Vec<Entry>,
    privilege: u8,
    auth_mode: u8,
    subject: u64,
    targets: Vec<Target>,
    subjects_per_entry: usize,
) {
    let mut targets = targets;
    targets.sort();
    let same = list.iter_mut().find(|e| {
        let mut t = e.targets.clone();
        t.sort();
        e.privilege == privilege
            && e.auth_mode == auth_mode
            && t == targets
            && !e.subjects.is_empty()
            && (e.subjects.contains(&subject) || e.subjects.len() < subjects_per_entry)
    });
    match same {
        Some(e) => {
            if !e.subjects.contains(&subject) {
                e.subjects.push(subject);
            }
        }
        None => list.push(Entry {
            privilege,
            auth_mode,
            subjects: vec![subject],
            targets,
        }),
    }
}

/// Narrows a device type target to what it covers today: each endpoint
/// whose Descriptor lists the type, with each of its server clusters when
/// `clusters` is given (to keep a grant to those clusters), else the
/// endpoint. A device type target grants every cluster on those endpoints
/// now and later, so the Administrator looks at the composition first
/// (CORE-9.10.6.2-004, -005, -006).
pub fn narrow_device_type(
    device_type: u32,
    endpoints: &BTreeMap<u16, (Vec<u32>, Vec<u32>)>,
    clusters: Option<&[u32]>,
) -> Vec<Target> {
    let mut out = Vec::new();
    for (ep, (types, servers)) in endpoints {
        if !types.contains(&device_type) {
            continue;
        }
        match clusters {
            None => out.push(Target {
                cluster: None,
                endpoint: Some(*ep),
                device_type: None,
            }),
            Some(cs) => out.extend(cs.iter().filter(|c| servers.contains(c)).map(|c| Target {
                cluster: Some(*c),
                endpoint: Some(*ep),
                device_type: None,
            })),
        }
    }
    out
}

/// Why an ACL change was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AclError {
    /// The change would remove the Administrator's own administrative
    /// access.
    LocksOut,
}

/// The ACL writes that replace the Administrator's own administrative
/// entry at `index` with `new`: first a list with both, then the list
/// without the old one, so no step leaves it without access
/// (CORE-9.10.6.2-007, -008).
pub fn replace_own_admin(
    list: &[Entry],
    index: usize,
    new: Entry,
    own_node: u64,
    cats: &[u32],
) -> Result<Vec<Vec<Entry>>, AclError> {
    let mut first = list.to_vec();
    first.push(new);
    let mut second = first.clone();
    second.remove(index);
    for step in [&first, &second] {
        check_keeps_admin(step, own_node, cats)?;
    }
    Ok(vec![first, second])
}

/// Refuses a list that leaves the Administrator without Administer over
/// the node.
pub fn check_keeps_admin(list: &[Entry], own_node: u64, cats: &[u32]) -> Result<(), AclError> {
    if list.iter().any(|e| e.administers(own_node, cats)) {
        Ok(())
    } else {
        Err(AclError::LocksOut)
    }
}

/// How a status from the node is handled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// It worked.
    Done,
    /// The device's maker restricts this for the fabric: not an error of
    /// the client's, something to show the user, who may ask for a review
    /// (CORE-9.10.4.2-004).
    Restricted,
    /// Any other failure.
    Failed(Status),
}

/// Classifies a status.
pub fn outcome(s: Status) -> Outcome {
    if s == Status::SUCCESS {
        Outcome::Done
    } else if s == Status::ACCESS_RESTRICTED {
        Outcome::Restricted
    } else {
        Outcome::Failed(s)
    }
}

/// One review of the fabric's restrictions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Review {
    /// Its token.
    pub token: u64,
    /// The VendorID of the device that runs it.
    pub vendor_id: u16,
}

/// What the user is shown when a review completes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewUpdate {
    /// The device's VendorID, shown with anything it sends so the user
    /// can judge whether to trust it (CORE-9.10.9.3-014, -015).
    pub vendor_id: u16,
    /// The device's instructions.
    pub instruction: Option<String>,
    /// The URL to follow, expanded; only an https URL is offered.
    pub url: Option<String>,
}

/// ReviewFabricRestrictions asking for every restriction to be reviewed.
pub fn review_request() -> Command {
    command(
        0,
        ids::ID,
        ids::REVIEW_FABRIC_RESTRICTIONS,
        fields(vec![(0, Value::Array(vec![]))]),
        Some(ids::REVIEW_FABRIC_RESTRICTIONS_RESPONSE),
    )
}

impl Review {
    /// The review the response started on a device of `vendor_id`.
    pub fn started(response: &Value, vendor_id: u16) -> Option<Self> {
        Some(Self {
            token: field_u64(response, 0)?,
            vendor_id,
        })
    }

    /// Takes a FabricRestrictionReviewUpdate event: for this review, what
    /// to show the user.
    pub fn update(&self, event: &Value, callback: Option<&str>) -> Option<ReviewUpdate> {
        if field_u64(event, 0)? != self.token {
            return None;
        }
        let url = field_str(event, 2)
            .filter(|u| u.starts_with("https://"))
            .map(|u| expand_flow_url(u, callback));
        Some(ReviewUpdate {
            vendor_id: self.vendor_id,
            instruction: field_str(event, 1).map(str::to_owned),
            url,
        })
    }
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Expands an ARLRequestFlowUrl: the `MTcu=_` placeholder takes the
/// escaped callback URL when one is given; everything else stays as it
/// is, in order.
pub fn expand_flow_url(url: &str, callback: Option<&str>) -> String {
    let Some(cb) = callback else {
        return url.to_owned();
    };
    let (head, frag) = match url.split_once('#') {
        Some((h, f)) => (h, Some(f)),
        None => (url, None),
    };
    let Some((base, query)) = head.split_once('?') else {
        return url.to_owned();
    };
    let q: Vec<String> = query
        .split('&')
        .map(|kv| {
            if kv == "MTcu=_" {
                format!("MTcu={}", percent_encode(cb))
            } else {
                kv.to_owned()
            }
        })
        .collect();
    let mut out = format!("{base}?{}", q.join("&"));
    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }
    out
}
