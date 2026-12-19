//! Fabric Synchronization from the synchronizing Administrator's side
//! (Core 12.6) and the client of the Commissioner Control cluster (Core
//! 11.26): asking another ecosystem's Aggregator to commission a device,
//! opening the window it asks for, choosing which bridged devices to
//! commission, and keeping duplicates off the fabric.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use weft_crypto::Drbg;
use weft_im::Status;
use weft_im::engine::client::Command;
use weft_tlv::{Element, Tag, Value};

use crate::aac::{Ecm, admin_commissioning};
use crate::composition::{BridgedDevice, Composition, ids};
use crate::im::{command, entries, field, field_u64, fields};

pub use weft_node::clusters::commissioner_control::{ID, attr, category, cmd, event};
pub use weft_node::clusters::ecosystem_information::{
    EcosystemDevice, EcosystemDirectory, EcosystemLocation, LocationDescriptor,
};

/// FeatureMap bit of Bridged Device Basic Information: BridgedICDSupport.
pub const BRIDGED_ICD_SUPPORT: u64 = 1 << 20;
/// The shortest and longest ResponseTimeoutSeconds a client may give.
pub const RESPONSE_TIMEOUT_RANGE: (u16, u16) = (30, 120);

/// Why a Commissioner Control step was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlError {
    /// The server's SupportedDeviceCategories does not cover the device.
    CategoryUnsupported,
    /// No request with that ID is waiting for this step.
    UnknownRequest,
    /// The response came after the timeout the client gave.
    Expired,
    /// The response's fields are not a window.
    Malformed,
    /// ResponseTimeoutSeconds out of range.
    Timeout,
}

/// The device a client wants the server to commission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wanted {
    /// The VendorID of the device's Device Attestation Certificate.
    pub vendor_id: u16,
    /// Its ProductID, also as attested.
    pub product_id: u16,
    /// A name a user recognizes it by.
    pub label: Option<String>,
    /// The device categories it falls under ([`category`] bits).
    pub categories: u32,
}

#[derive(Clone, Debug)]
enum Stage {
    Asked,
    Commissioning { deadline: Instant },
}

#[derive(Clone, Debug)]
struct Pending {
    wanted: Wanted,
    stage: Stage,
}

/// A window the client opens because the server asked for it.
#[derive(Clone, Debug, PartialEq)]
pub struct ReverseWindow {
    /// The request it answers.
    pub request_id: u64,
    /// The device to open it on: the one with these VendorID and
    /// ProductID.
    pub vendor_id: u16,
    /// ProductID.
    pub product_id: u16,
    /// OpenCommissioningWindow fields, as the server gave them.
    pub fields: Value,
}

impl ReverseWindow {
    /// The OpenCommissioningWindow for the device's Administrator
    /// Commissioning cluster on `endpoint`, sent as a timed invoke.
    pub fn open_window(&self, endpoint: u16) -> Command {
        command(
            endpoint,
            admin_commissioning::ID,
            admin_commissioning::OPEN_COMMISSIONING_WINDOW,
            self.fields.clone(),
            None,
        )
    }

    /// Whether `device` is the one the window is meant for.
    pub fn matches(&self, vendor_id: u16, product_id: u16) -> bool {
        (self.vendor_id, self.product_id) == (vendor_id, product_id)
    }
}

/// What came of a request.
#[derive(Clone, Debug, PartialEq)]
pub enum ControlEvent {
    /// The server refused or the user did not answer in time.
    Refused {
        /// The request.
        request_id: u64,
        /// The StatusCode it gave.
        status: u8,
    },
    /// No window came within the response timeout: any that comes later
    /// is not used.
    Expired {
        /// The request.
        request_id: u64,
    },
}

/// The client of a Commissioner Control server.
#[derive(Clone, Debug)]
pub struct ControlClient {
    endpoint: u16,
    used: BTreeSet<u64>,
    pending: BTreeMap<u64, Pending>,
    response_timeout: u16,
    events: Vec<ControlEvent>,
}

impl ControlClient {
    /// A client of the cluster on `endpoint`, waiting `response_timeout`
    /// seconds (30 to 120) for each window.
    pub fn new(endpoint: u16, response_timeout: u16) -> Result<Self, ControlError> {
        let (lo, hi) = RESPONSE_TIMEOUT_RANGE;
        if !(lo..=hi).contains(&response_timeout) {
            return Err(ControlError::Timeout);
        }
        Ok(Self {
            endpoint,
            used: BTreeSet::new(),
            pending: BTreeMap::new(),
            response_timeout,
            events: Vec::new(),
        })
    }

    /// RequestCommissioningApproval for `wanted`, with a fresh random
    /// RequestID that this client never used before (CORE-11.26.6.1-003),
    /// kept for the later steps (CORE-11.26.6.2-001). Refused when the
    /// server's SupportedDeviceCategories (read beforehand) does not cover
    /// the device (CORE-11.26.5.1-002, CORE-12.6.3.2-002).
    pub fn request_approval(
        &mut self,
        drbg: &mut Drbg,
        supported_categories: u32,
        wanted: Wanted,
    ) -> Result<(u64, Command), ControlError> {
        // One category in common is enough: the device has to conform to
        // any of the server's categories, not to all of its own.
        if wanted.categories & supported_categories == 0 {
            return Err(ControlError::CategoryUnsupported);
        }
        let id = loop {
            let mut b = [0u8; 8];
            drbg.generate(&mut b, &[]);
            let id = u64::from_le_bytes(b);
            if self.used.insert(id) {
                break id;
            }
        };
        let mut f = vec![
            (0, Value::Unsigned(id)),
            (1, Value::Unsigned(wanted.vendor_id.into())),
            (2, Value::Unsigned(wanted.product_id.into())),
        ];
        if let Some(l) = &wanted.label {
            // The field holds at most 64 bytes; cut on a character edge.
            let mut end = l.len().min(64);
            while !l.is_char_boundary(end) {
                end -= 1;
            }
            f.push((3, Value::Utf8(l[..end].to_owned())));
        }
        self.pending.insert(
            id,
            Pending {
                wanted,
                stage: Stage::Asked,
            },
        );
        Ok((
            id,
            command(
                self.endpoint,
                ID,
                cmd::REQUEST_COMMISSIONING_APPROVAL,
                fields(f),
                None,
            ),
        ))
    }

    /// Takes a CommissioningRequestResult event's data. For one of this
    /// client's requests (its own Node ID), a success yields at once the
    /// CommissionNode to send, with the same RequestID and the client's
    /// response timeout (CORE-11.26.6.6-001, CORE-11.26.6.7-001,
    /// CORE-11.26.7.1-002); a failure ends the request.
    pub fn on_result(&mut self, data: &Value, own_node_id: u64, now: Instant) -> Option<Command> {
        let id = field_u64(data, 0)?;
        if field_u64(data, 1)? != own_node_id {
            return None;
        }
        let status = u8::try_from(field_u64(data, 2)?).ok()?;
        let p = self.pending.get_mut(&id)?;
        if !matches!(p.stage, Stage::Asked) {
            return None;
        }
        if status != Status::SUCCESS.0 {
            self.pending.remove(&id);
            self.events.push(ControlEvent::Refused {
                request_id: id,
                status,
            });
            return None;
        }
        p.stage = Stage::Commissioning {
            deadline: now + Duration::from_secs(self.response_timeout.into()),
        };
        Some(command(
            self.endpoint,
            ID,
            cmd::COMMISSION_NODE,
            fields(vec![
                (0, Value::Unsigned(id)),
                (1, Value::Unsigned(self.response_timeout.into())),
            ]),
            Some(cmd::REVERSE_OPEN_COMMISSIONING_WINDOW),
        ))
    }

    /// Takes the ReverseOpenCommissioningWindow answering CommissionNode
    /// for `request_id`. Only within the response timeout is it used: the
    /// window to open on the device matching the request's VendorID and
    /// ProductID (CORE-11.26.6.7-001, CORE-11.26.6.8-001).
    pub fn on_reverse_window(
        &mut self,
        request_id: u64,
        response: &Value,
        now: Instant,
    ) -> Result<ReverseWindow, ControlError> {
        let Some(Pending {
            wanted,
            stage: Stage::Commissioning { deadline },
        }) = self.pending.get(&request_id).cloned()
        else {
            return Err(ControlError::UnknownRequest);
        };
        self.pending.remove(&request_id);
        if now > deadline {
            return Err(ControlError::Expired);
        }
        let ok = field_u64(response, 0).is_some()
            && matches!(field(response, 1), Some(Value::Bytes(v)) if v.len() == 97)
            && field_u64(response, 2).is_some_and(|d| d <= 0x0FFF)
            && field_u64(response, 3).is_some_and(|i| (1000..=100_000).contains(&i))
            && matches!(field(response, 4), Some(Value::Bytes(s)) if (16..=32).contains(&s.len()));
        if !ok {
            return Err(ControlError::Malformed);
        }
        Ok(ReverseWindow {
            request_id,
            vendor_id: wanted.vendor_id,
            product_id: wanted.product_id,
            fields: response.clone(),
        })
    }

    /// When the earliest response timeout runs out.
    pub fn poll_timeout(&self) -> Option<Instant> {
        self.pending
            .values()
            .filter_map(|p| match p.stage {
                Stage::Commissioning { deadline } => Some(deadline),
                Stage::Asked => None,
            })
            .min()
    }

    /// Gives up on the requests whose window did not come in time.
    pub fn handle_timeout(&mut self, now: Instant) {
        let late: Vec<u64> = self
            .pending
            .iter()
            .filter(
                |(_, p)| matches!(p.stage, Stage::Commissioning { deadline } if now >= deadline),
            )
            .map(|(id, _)| *id)
            .collect();
        for id in late {
            self.pending.remove(&id);
            self.events.push(ControlEvent::Expired { request_id: id });
        }
    }

    /// Takes what came of requests.
    pub fn take_events(&mut self) -> Vec<ControlEvent> {
        std::mem::take(&mut self.events)
    }
}

/// The server's side once the device is on its fabric: the VendorID and
/// ProductID the client asked for must be those the Basic Information
/// cluster reports after attestation; otherwise commissioning is not
/// completed and the user is told (CORE-11.26.6.8-002, -003).
pub fn attested_matches(
    asked: (u16, u16),
    basic_vendor_id: &Value,
    basic_product_id: &Value,
) -> bool {
    matches!((basic_vendor_id, basic_product_id),
        (Value::Unsigned(v), Value::Unsigned(p)) if (*v, *p) == (asked.0.into(), asked.1.into()))
}

/// A device already on this Administrator's fabric, as it knows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownDevice {
    /// Its UniqueID.
    pub unique_id: Option<String>,
    /// VendorID.
    pub vendor_id: Option<u16>,
    /// ProductID.
    pub product_id: Option<u16>,
}

/// A bridged device another ecosystem's Aggregator offers to commission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    /// Its Bridged Node endpoint, where its Administrator Commissioning
    /// cluster is.
    pub endpoint: u16,
    /// UniqueID.
    pub unique_id: Option<String>,
    /// VendorID.
    pub vendor_id: Option<u16>,
    /// ProductID.
    pub product_id: Option<u16>,
    /// It supports BridgedICDSupport, so the client can keep it active
    /// while commissioning.
    pub icd_support: bool,
}

/// What a PASE session's look at the device's fabric table says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaseCheck {
    /// The intended fabric is not there: go on.
    Proceed,
    /// The device is already on the intended fabric: stop.
    AlreadyOnFabric,
}

/// The user's consent to synchronize with another ecosystem, asked by
/// each ecosystem on its own (CORE-12.6.8.2-001, -002).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Consent {
    /// Not asked yet, or refused.
    #[default]
    None,
    /// Every synchronized device.
    All,
    /// Only the devices with these UniqueIDs.
    Some(BTreeSet<String>),
}

/// The fewest prior UniqueIDs kept per Node ID.
pub const UNIQUE_ID_CACHE: usize = 8;

/// One Fabric Synchronizing Administrator's view of the devices another
/// ecosystem offers.
#[derive(Clone, Debug, Default)]
pub struct Synchronizer {
    /// Whether the user enabled synchronization with the other ecosystem.
    pub consent: Consent,
    /// Devices already on this Administrator's fabric.
    pub known: Vec<KnownDevice>,
    /// UniqueID as the other Administrator exposes it, to the Node ID it
    /// has on this fabric.
    associations: BTreeMap<String, u64>,
    /// UniqueIDs not to try again.
    avoid: BTreeSet<String>,
    /// Prior UniqueIDs per Node ID.
    prior: BTreeMap<u64, Vec<String>>,
}

impl Synchronizer {
    /// A synchronizer with nothing known.
    pub fn new() -> Self {
        Self::default()
    }

    fn allowed(&self, unique_id: Option<&str>) -> bool {
        match &self.consent {
            Consent::None => false,
            Consent::All => true,
            Consent::Some(ids) => unique_id.is_some_and(|u| ids.contains(u)),
        }
    }

    /// Whether `d` is a device already on this fabric: every value it
    /// gives of UniqueID, VendorID and ProductID matches a known device
    /// (CORE-12.6.4-001, -002, -003).
    pub fn duplicate(&self, d: &BridgedDevice) -> bool {
        let Some(u) = &d.unique_id else { return false };
        if self.associations.contains_key(u) || self.avoid.contains(u) {
            return true;
        }
        self.known.iter().any(|k| {
            k.unique_id.as_ref() == Some(u)
                && d.vendor_id.is_none_or(|v| k.vendor_id == Some(v))
                && d.product_id.is_none_or(|p| k.product_id == Some(p))
        })
    }

    /// The devices to commission, found through the PartsList of the
    /// other Administrator's Aggregators, with whether each can be kept
    /// active; nothing without the user's consent, and nothing already on
    /// this fabric (CORE-12.6.8.4-009, -010).
    pub fn candidates(&self, composition: &Composition) -> Vec<Candidate> {
        composition
            .bridged_devices()
            .into_iter()
            .filter(|d| self.allowed(d.unique_id.as_deref()) && !self.duplicate(d))
            .map(|d| Candidate {
                icd_support: composition
                    .cache()
                    .get(d.endpoint, ids::BRIDGED_BASIC, 0xFFFC)
                    .and_then(|v| match v {
                        Value::Unsigned(f) => Some(f & BRIDGED_ICD_SUPPORT != 0),
                        _ => None,
                    })
                    .unwrap_or(false),
                endpoint: d.endpoint,
                unique_id: d.unique_id,
                vendor_id: d.vendor_id,
                product_id: d.product_id,
            })
            .collect()
    }

    /// The OpenCommissioningWindow for a candidate, on its Bridged Node
    /// endpoint, for commissioning by the Enhanced method.
    pub fn open_window(c: &Candidate, ecm: &Ecm) -> Command {
        ecm.open_window(c.endpoint)
    }

    /// Looks at the device's Fabrics attribute, read over the PASE
    /// session, before going on: when the intended fabric (its root
    /// public key and Fabric ID) is already there, commissioning stops and
    /// the device's UniqueID is not tried again (CORE-12.6.4.2-001, -002,
    /// -003).
    pub fn check_fabrics(
        &mut self,
        unique_id: Option<&str>,
        fabrics: &Value,
        root_public_key: &[u8],
        fabric_id: u64,
    ) -> PaseCheck {
        let present = entries(fabrics).iter().any(|e| {
            matches!(field(&e.value, 1), Some(Value::Bytes(k)) if k.as_slice() == root_public_key)
                && field_u64(&e.value, 3) == Some(fabric_id)
        });
        if !present {
            return PaseCheck::Proceed;
        }
        if let Some(u) = unique_id {
            self.avoid.insert(u.to_owned());
        }
        PaseCheck::AlreadyOnFabric
    }

    /// Records that the device the other Administrator exposes with
    /// `unique_id` is now `node_id` on this fabric (CORE-12.6.4.1-001).
    pub fn commissioned(&mut self, unique_id: &str, node_id: u64) {
        self.associations.insert(unique_id.to_owned(), node_id);
        self.remember(node_id, unique_id);
    }

    /// The Node ID a UniqueID is associated with.
    pub fn node_of(&self, unique_id: &str) -> Option<u64> {
        self.associations.get(unique_id).copied()
    }

    /// Adds a UniqueID to the cache of those known for `node_id`
    /// (CORE-12.6.4.2-005, -006); the oldest goes when full.
    pub fn remember(&mut self, node_id: u64, unique_id: &str) {
        let c = self.prior.entry(node_id).or_default();
        if c.iter().any(|x| x == unique_id) {
            return;
        }
        if c.len() == UNIQUE_ID_CACHE {
            c.remove(0);
        }
        c.push(unique_id.to_owned());
    }

    /// The UniqueIDs cached for `node_id`.
    pub fn prior(&self, node_id: u64) -> &[String] {
        self.prior.get(&node_id).map_or(&[], Vec::as_slice)
    }

    /// The UniqueID to present for `node_id` after the other
    /// Administrator showed `received`: when `received` is cached but is
    /// not what this Administrator presents, the smallest cached one
    /// (CORE-12.6.4.2-004, -007); otherwise nothing changes.
    pub fn unique_id_to_present(
        &self,
        node_id: u64,
        received: &str,
        presented: &str,
    ) -> Option<String> {
        let c = self.prior.get(&node_id)?;
        if received == presented || !c.iter().any(|x| x == received) {
            return None;
        }
        c.iter().min().filter(|m| m.as_str() != presented).cloned()
    }

    /// What is kept across restarts, as TLV.
    pub fn to_tlv(&self) -> Value {
        let s = |x: &String| Element::anonymous(Value::Utf8(x.clone()));
        Value::Structure(vec![
            Element::new(
                Tag::Context(0),
                Value::Array(
                    self.associations
                        .iter()
                        .map(|(u, n)| {
                            Element::anonymous(fields(vec![
                                (0, Value::Utf8(u.clone())),
                                (1, Value::Unsigned(*n)),
                            ]))
                        })
                        .collect(),
                ),
            ),
            Element::new(
                Tag::Context(1),
                Value::Array(self.avoid.iter().map(s).collect()),
            ),
            Element::new(
                Tag::Context(2),
                Value::Array(
                    self.prior
                        .iter()
                        .map(|(n, l)| {
                            Element::anonymous(fields(vec![
                                (0, Value::Unsigned(*n)),
                                (1, Value::Array(l.iter().map(s).collect())),
                            ]))
                        })
                        .collect(),
                ),
            ),
        ])
    }

    /// Restores what [`Synchronizer::to_tlv`] kept; consent and known
    /// devices are the application's.
    pub fn from_tlv(v: &Value) -> Option<Self> {
        let text = |v: &Value| match v {
            Value::Utf8(s) => Some(s.clone()),
            _ => None,
        };
        let mut out = Self::new();
        for e in entries(field(v, 0)?) {
            out.associations
                .insert(text(field(&e.value, 0)?)?, field_u64(&e.value, 1)?);
        }
        for e in entries(field(v, 1)?) {
            out.avoid.insert(text(&e.value)?);
        }
        for e in entries(field(v, 2)?) {
            let l = entries(field(&e.value, 1)?)
                .iter()
                .map(|x| text(&x.value))
                .collect::<Option<Vec<_>>>()?;
            out.prior.insert(field_u64(&e.value, 0)?, l);
        }
        Some(out)
    }
}

/// What this Administrator's user calls a synchronized device and where
/// it is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncedNames {
    /// The device's Bridged Node endpoint, which holds its Ecosystem
    /// Information cluster.
    pub bridged_endpoint: u16,
    /// Its name.
    pub name: Option<String>,
    /// Its locations: a stable ID for each, with its name, floor and area.
    pub locations: Vec<(String, LocationDescriptor)>,
}

/// The Ecosystem Information directory that shares a synchronized
/// device's name and grouping with another fabric (CORE-12.6.5-001,
/// -003); empty when the user chose not to share them.
pub fn ecosystem_directory(names: &SyncedNames, shared: bool) -> EcosystemDirectory {
    if !shared {
        return EcosystemDirectory::default();
    }
    EcosystemDirectory {
        devices: vec![EcosystemDevice {
            device_name: names.name.clone(),
            bridged_endpoint: Some(names.bridged_endpoint),
            unique_location_ids: names.locations.iter().map(|(id, _)| id.clone()).collect(),
            ..Default::default()
        }],
        locations: names
            .locations
            .iter()
            .map(|(id, d)| EcosystemLocation {
                unique_location_id: id.clone(),
                descriptor: d.clone(),
                descriptor_last_edit: None,
            })
            .collect(),
    }
}
