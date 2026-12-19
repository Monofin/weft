//! A node's composition as a client learns and follows it (9.2, 9.12,
//! 9.13, 9.17, 12.6.5): endpoints by walking PartsList, bridged devices
//! with their names and power, groupings, ecosystem names and locations,
//! and the changes a client watches for.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use weft_im::engine::client::ClientEvent;
use weft_im::model::cluster::global;
use weft_im::{AttributePath, AttributeReport};
use weft_tlv::Value;

use crate::im::{AttributeCache, Report, ReportAssembler, entries, field, field_str, field_u64};

/// Cluster and attribute IDs the composition reads.
pub mod ids {
    /// Descriptor.
    pub const DESCRIPTOR: u32 = 0x001D;
    /// Descriptor DeviceTypeList.
    pub const DEVICE_TYPE_LIST: u32 = 0x0000;
    /// Descriptor ServerList.
    pub const SERVER_LIST: u32 = 0x0001;
    /// Descriptor PartsList.
    pub const PARTS_LIST: u32 = 0x0003;
    /// Basic Information.
    pub const BASIC: u32 = 0x0028;
    /// Bridged Device Basic Information.
    pub const BRIDGED_BASIC: u32 = 0x0039;
    /// VendorID, in both Basic clusters.
    pub const VENDOR_ID: u32 = 0x0002;
    /// ProductID, in both Basic clusters.
    pub const PRODUCT_ID: u32 = 0x0004;
    /// NodeLabel, in both Basic clusters.
    pub const NODE_LABEL: u32 = 0x0005;
    /// ProductName, in both Basic clusters.
    pub const PRODUCT_NAME: u32 = 0x0003;
    /// Reachable, in both Basic clusters.
    pub const REACHABLE: u32 = 0x0011;
    /// UniqueID, in both Basic clusters.
    pub const UNIQUE_ID: u32 = 0x0012;
    /// ConfigurationVersion, in both Basic clusters.
    pub const CONFIGURATION_VERSION: u32 = 0x0018;
    /// Power Source.
    pub const POWER_SOURCE: u32 = 0x002F;
    /// Power Source Status.
    pub const POWER_STATUS: u32 = 0x0000;
    /// Power Source BatPercentRemaining.
    pub const BAT_PERCENT_REMAINING: u32 = 0x000C;
    /// Power Source BatChargeLevel.
    pub const BAT_CHARGE_LEVEL: u32 = 0x000E;
    /// Power Source EndpointList.
    pub const POWER_ENDPOINT_LIST: u32 = 0x001F;
    /// Actions.
    pub const ACTIONS: u32 = 0x0025;
    /// Actions EndpointLists.
    pub const ENDPOINT_LISTS: u32 = 0x0001;
    /// Ecosystem Information.
    pub const ECOSYSTEM: u32 = 0x0750;
    /// Ecosystem Information DeviceDirectory.
    pub const DEVICE_DIRECTORY: u32 = 0x0000;
    /// Ecosystem Information LocationDirectory.
    pub const LOCATION_DIRECTORY: u32 = 0x0001;
    /// The Aggregator device type.
    pub const AGGREGATOR: u32 = 0x000E;
    /// The Bridged Node device type.
    pub const BRIDGED_NODE: u32 = 0x0013;
}

use ids::*;

/// A change the composition noticed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// Endpoints no longer exposed; what was known of them is dropped
    /// (CORE-9.2.10-004).
    EndpointsRemoved(Vec<u16>),
    /// Endpoints newly exposed.
    EndpointsAdded(Vec<u16>),
    /// A ConfigurationVersion or a fixed attribute changed on the endpoint
    /// (0 for the node itself) (CORE-9.2.11-004).
    ConfigurationChanged(u16),
    /// The hold-off after configuration changes has passed: the client
    /// re-evaluates the node's capabilities now (CORE-9.2.11-007).
    Reevaluate(Vec<u16>),
    /// A bridged device's name or grouping changed (CORE-9.12.7-004).
    NamesChanged(u16),
    /// The Ecosystem Information of an endpoint changed
    /// (CORE-12.6.5-004).
    EcosystemChanged(u16),
    /// A location of an Ecosystem Information cluster was edited since
    /// this client last saw that instance's entry.
    LocationEdited {
        /// The endpoint of the cluster instance.
        endpoint: u16,
        /// UniqueLocationID, meaningful only within that instance.
        id: String,
    },
}

/// A bridged device as a client presents it (9.12.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgedDevice {
    /// The endpoint of the Bridged Node.
    pub endpoint: u16,
    /// The endpoints of the device: the Bridged Node endpoint and its
    /// descendants.
    pub endpoints: Vec<u16>,
    /// What to call it: its NodeLabel, else its ProductName, else its
    /// endpoint (CORE-9.12.3-003).
    pub label: String,
    /// Device types over its endpoints, the Bridged Node type left out.
    pub device_types: Vec<u32>,
    /// UniqueID.
    pub unique_id: Option<String>,
    /// VendorID.
    pub vendor_id: Option<u16>,
    /// ProductID.
    pub product_id: Option<u16>,
    /// Reachable.
    pub reachable: Option<bool>,
    /// Power, from a Power Source cluster on its endpoints
    /// (CORE-9.12.3-004).
    pub power: Option<Power>,
}

/// What a Power Source cluster says, read the same for a bridged device as
/// for a native node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Power {
    /// The endpoint of the Power Source cluster.
    pub endpoint: u16,
    /// Status.
    pub status: Option<u64>,
    /// BatPercentRemaining, in half percent.
    pub battery_half_percent: Option<u64>,
    /// BatChargeLevel.
    pub charge_level: Option<u64>,
}

/// A grouping of endpoints from an EndpointLists entry (9.12.2.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grouping {
    /// EndpointListID.
    pub id: u64,
    /// Name.
    pub name: String,
    /// Type: Other, Room or Zone.
    pub kind: u64,
    /// The endpoints.
    pub endpoints: Vec<u16>,
}

/// A device named in an Ecosystem Information cluster.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EcosystemDevice {
    /// The endpoint of the Ecosystem Information cluster.
    pub endpoint: u16,
    /// DeviceName.
    pub name: Option<String>,
    /// The location names, resolved through the LocationDirectory.
    pub locations: Vec<String>,
}

/// The configuration a client keeps for a node.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// How long to wait after a configuration change before re-evaluating
    /// the node, so that every related change has been reported
    /// (CORE-9.2.11-007). The client chooses it.
    pub holdoff: Duration,
}

/// A node's composition as reported to the client.
pub struct Composition {
    config: Config,
    cache: AttributeCache,
    assembler: ReportAssembler,
    exposed: BTreeSet<u16>,
    versions: BTreeMap<u16, u64>,
    pending: BTreeSet<u16>,
    due: Option<Instant>,
    changes: Vec<Change>,
    location_edits: BTreeMap<(u16, String), u64>,
}

impl Composition {
    /// Nothing known yet.
    pub fn new(config: Config) -> Self {
        Self {
            config,
            cache: AttributeCache::new(),
            assembler: ReportAssembler::new(),
            exposed: BTreeSet::new(),
            versions: BTreeMap::new(),
            pending: BTreeSet::new(),
            due: None,
            changes: Vec::new(),
            location_edits: BTreeMap::new(),
        }
    }

    /// The paths a client subscribes to so that it learns every change of
    /// composition it acts on: the Descriptor of every endpoint (PartsList
    /// on the root and on aggregators, CORE-9.12.6-002), both Basic
    /// clusters (ConfigurationVersion, names: CORE-9.12.5-002,
    /// CORE-9.12.7-004), Actions groupings, Power Source, and Ecosystem
    /// Information (CORE-12.6.5-004).
    pub fn watch_paths() -> Vec<AttributePath> {
        [
            DESCRIPTOR,
            BASIC,
            BRIDGED_BASIC,
            ACTIONS,
            POWER_SOURCE,
            ECOSYSTEM,
        ]
        .into_iter()
        .map(|c| AttributePath {
            cluster: Some(c),
            ..AttributePath::default()
        })
        .collect()
    }

    /// The cache of everything reported.
    pub fn cache(&self) -> &AttributeCache {
        &self.cache
    }

    /// Takes a client event. Reports are acted on only once whole
    /// (CORE-9.2.11-006).
    pub fn take(&mut self, e: &ClientEvent, now: Instant) {
        if let Some(r) = self.assembler.push(e) {
            self.apply(&r, now);
        }
    }

    /// Takes a whole report.
    pub fn apply(&mut self, r: &Report, now: Instant) {
        let changed = self.cache.apply(&r.attributes);
        // Endpoints come and go with the root's PartsList.
        let mut eps: BTreeSet<u16> = self.walk().into_iter().collect();
        if self.cache.get(0, DESCRIPTOR, PARTS_LIST).is_none() {
            eps = self.cache.endpoints().into_iter().collect();
        }
        let gone: Vec<u16> = self.exposed.difference(&eps).copied().collect();
        let new: Vec<u16> = eps.difference(&self.exposed).copied().collect();
        let first = self.exposed.is_empty();
        if !gone.is_empty() {
            for e in &gone {
                self.cache.remove_endpoint(*e);
                self.versions.remove(e);
                self.pending.remove(e);
                self.location_edits.retain(|(x, _), _| x != e);
            }
            self.changes.push(Change::EndpointsRemoved(gone));
        }
        if !new.is_empty() && !first {
            self.changes.push(Change::EndpointsAdded(new));
        }
        self.exposed = eps;
        let mut config = BTreeSet::new();
        let mut names = BTreeSet::new();
        let mut eco = BTreeSet::new();
        for &(e, c, a) in &changed {
            let cv = (c == BASIC || c == BRIDGED_BASIC) && a == CONFIGURATION_VERSION;
            if cv {
                let v = match self.cache.get(e, c, a) {
                    Some(Value::Unsigned(v)) => *v,
                    _ => continue,
                };
                let old = self.versions.insert(e, v);
                if old.is_some_and(|o| o != v) {
                    config.insert(e);
                }
            } else if global::ALL.contains(&a) && !first && self.known_before(e) {
                config.insert(e);
            }
            if (c == BRIDGED_BASIC || c == BASIC) && a == NODE_LABEL || c == ACTIONS {
                names.insert(e);
            }
            if c == ECOSYSTEM {
                eco.insert(e);
                if a == LOCATION_DIRECTORY {
                    for id in self.record_locations(e) {
                        if !first {
                            self.changes
                                .push(Change::LocationEdited { endpoint: e, id });
                        }
                    }
                }
            }
        }
        if !first {
            for e in names {
                self.changes.push(Change::NamesChanged(e));
            }
            for e in eco {
                self.changes.push(Change::EcosystemChanged(e));
            }
        }
        if !config.is_empty() {
            for e in &config {
                self.changes.push(Change::ConfigurationChanged(*e));
            }
            self.pending.extend(config);
            // Each further change starts the hold-off again.
            self.due = Some(now + self.config.holdoff);
        }
    }

    fn known_before(&self, e: u16) -> bool {
        self.versions.contains_key(&e) || self.exposed.contains(&e)
    }

    /// Records the newest LastEdit of each location of the Ecosystem
    /// Information cluster on `endpoint`, comparing only with this server
    /// instance's own history, as IDs are not shared between instances
    /// (CORE-9.17.4.3-002); the locations edited since last seen.
    fn record_locations(&mut self, endpoint: u16) -> Vec<String> {
        let Some(l) = self
            .cache
            .get(endpoint, ECOSYSTEM, LOCATION_DIRECTORY)
            .cloned()
        else {
            return Vec::new();
        };
        let mut moved = Vec::new();
        for e in entries(&l) {
            let (Some(id), Some(at)) = (field_str(&e.value, 0), field_u64(&e.value, 2)) else {
                continue;
            };
            let k = (endpoint, id.to_owned());
            if self.location_edits.get(&k).is_none_or(|p| *p < at) {
                self.location_edits.insert(k, at);
                moved.push(id.to_owned());
            }
        }
        moved
    }

    /// When the hold-off ends.
    pub fn poll_timeout(&self) -> Option<Instant> {
        self.due
    }

    /// Runs the hold-off timer.
    pub fn handle_timeout(&mut self, now: Instant) {
        if self.due.is_some_and(|d| d <= now) {
            self.due = None;
            let e: Vec<u16> = std::mem::take(&mut self.pending).into_iter().collect();
            self.changes.push(Change::Reevaluate(e));
        }
    }

    /// The changes since the last call.
    pub fn take_changes(&mut self) -> Vec<Change> {
        std::mem::take(&mut self.changes)
    }

    fn parts(&self, endpoint: u16) -> Vec<u16> {
        self.cache
            .get(endpoint, DESCRIPTOR, PARTS_LIST)
            .map(entries)
            .unwrap_or_default()
            .iter()
            .filter_map(|e| match e.value {
                Value::Unsigned(n) => u16::try_from(n).ok(),
                _ => None,
            })
            .collect()
    }

    /// Every endpoint, by walking PartsList from the root through each
    /// endpoint it names (CORE-9.12.3-001).
    pub fn walk(&self) -> Vec<u16> {
        let mut seen = BTreeSet::from([0u16]);
        let mut queue = vec![0u16];
        while let Some(e) = queue.pop() {
            for p in self.parts(e) {
                if seen.insert(p) {
                    queue.push(p);
                }
            }
        }
        seen.into_iter().collect()
    }

    /// The device types of an endpoint.
    pub fn device_types(&self, endpoint: u16) -> Vec<(u32, u16)> {
        self.cache
            .get(endpoint, DESCRIPTOR, DEVICE_TYPE_LIST)
            .map(entries)
            .unwrap_or_default()
            .iter()
            .filter_map(|e| {
                Some((
                    u32::try_from(field_u64(&e.value, 0)?).ok()?,
                    u16::try_from(field_u64(&e.value, 1)?).ok()?,
                ))
            })
            .collect()
    }

    fn has_type(&self, endpoint: u16, t: u32) -> bool {
        self.device_types(endpoint).iter().any(|(d, _)| *d == t)
    }

    /// The endpoints with the Aggregator device type.
    pub fn aggregators(&self) -> Vec<u16> {
        self.walk()
            .into_iter()
            .filter(|e| self.has_type(*e, AGGREGATOR))
            .collect()
    }

    fn descendants(&self, endpoint: u16) -> Vec<u16> {
        let mut out = vec![endpoint];
        let mut i = 0;
        while i < out.len() {
            for p in self.parts(out[i]) {
                if !out.contains(&p) {
                    out.push(p);
                }
            }
            i += 1;
        }
        out
    }

    fn string(&self, e: u16, c: u32, a: u32) -> Option<String> {
        match self.cache.get(e, c, a) {
            Some(Value::Utf8(s)) => Some(crate::im::display_text(s).to_owned()),
            _ => None,
        }
    }

    fn unsigned(&self, e: u16, c: u32, a: u32) -> Option<u64> {
        match self.cache.get(e, c, a) {
            Some(Value::Unsigned(n)) => Some(*n),
            _ => None,
        }
    }

    /// The Power Source information for an endpoint: a Power Source
    /// cluster on it, or one whose EndpointList names it.
    pub fn power(&self, endpoint: u16) -> Option<Power> {
        let on = |e: u16| -> Option<Power> {
            self.cache.get(e, POWER_SOURCE, POWER_STATUS)?;
            Some(Power {
                endpoint: e,
                status: self.unsigned(e, POWER_SOURCE, POWER_STATUS),
                battery_half_percent: self.unsigned(e, POWER_SOURCE, BAT_PERCENT_REMAINING),
                charge_level: self.unsigned(e, POWER_SOURCE, BAT_CHARGE_LEVEL),
            })
        };
        on(endpoint).or_else(|| {
            self.exposed.iter().find_map(|&e| {
                let l = self.cache.get(e, POWER_SOURCE, POWER_ENDPOINT_LIST)?;
                entries(l)
                    .iter()
                    .any(|x| x.value == Value::Unsigned(endpoint.into()))
                    .then(|| on(e))
                    .flatten()
            })
        })
    }

    /// The bridged devices under every aggregator, each with what a user
    /// recognizes it by (CORE-9.12.3-002, -003, -004).
    pub fn bridged_devices(&self) -> Vec<BridgedDevice> {
        let mut out = Vec::new();
        for a in self.aggregators() {
            for e in self.parts(a) {
                if !self.has_type(e, BRIDGED_NODE)
                    || out.iter().any(|d: &BridgedDevice| d.endpoint == e)
                {
                    continue;
                }
                let endpoints = self.descendants(e);
                let mut device_types: Vec<u32> = endpoints
                    .iter()
                    .flat_map(|x| self.device_types(*x))
                    .map(|(t, _)| t)
                    .filter(|t| *t != BRIDGED_NODE)
                    .collect();
                device_types.dedup();
                let label = self
                    .string(e, BRIDGED_BASIC, NODE_LABEL)
                    .filter(|s| !s.is_empty())
                    .or_else(|| self.string(e, BRIDGED_BASIC, PRODUCT_NAME))
                    .unwrap_or_else(|| format!("Endpoint {e}"));
                out.push(BridgedDevice {
                    endpoint: e,
                    label,
                    device_types,
                    unique_id: self.string(e, BRIDGED_BASIC, UNIQUE_ID),
                    vendor_id: self
                        .unsigned(e, BRIDGED_BASIC, VENDOR_ID)
                        .and_then(|v| u16::try_from(v).ok()),
                    product_id: self
                        .unsigned(e, BRIDGED_BASIC, PRODUCT_ID)
                        .and_then(|v| u16::try_from(v).ok()),
                    reachable: match self.cache.get(e, BRIDGED_BASIC, REACHABLE) {
                        Some(Value::Bool(b)) => Some(*b),
                        _ => None,
                    },
                    power: endpoints.iter().find_map(|x| self.power(*x)),
                    endpoints,
                });
            }
        }
        out
    }

    /// The groupings the node exposes through Actions EndpointLists, which
    /// a client derives rooms and zones from (CORE-9.12.2.1-002).
    pub fn groupings(&self) -> Vec<Grouping> {
        let mut out = Vec::new();
        for e in &self.exposed {
            let Some(l) = self.cache.get(*e, ACTIONS, ENDPOINT_LISTS) else {
                continue;
            };
            for x in entries(l) {
                let v = &x.value;
                out.push(Grouping {
                    id: field_u64(v, 0).unwrap_or(0),
                    name: field_str(v, 1)
                        .map(|s| crate::im::display_text(s).to_owned())
                        .unwrap_or_default(),
                    kind: field_u64(v, 2).unwrap_or(0),
                    endpoints: field(v, 3)
                        .map(entries)
                        .unwrap_or_default()
                        .iter()
                        .filter_map(|p| match p.value {
                            Value::Unsigned(n) => u16::try_from(n).ok(),
                            _ => None,
                        })
                        .collect(),
                });
            }
        }
        out
    }

    /// The devices named by Ecosystem Information clusters, with their
    /// locations by name, for organizing them for the user
    /// (CORE-9.17-001).
    pub fn ecosystem_devices(&self) -> Vec<EcosystemDevice> {
        let mut out = Vec::new();
        for e in &self.exposed {
            let Some(d) = self.cache.get(*e, ECOSYSTEM, DEVICE_DIRECTORY) else {
                continue;
            };
            let locs: BTreeMap<String, String> = self
                .cache
                .get(*e, ECOSYSTEM, LOCATION_DIRECTORY)
                .map(entries)
                .unwrap_or_default()
                .iter()
                .filter_map(|l| {
                    let id = field_str(&l.value, 0)?;
                    let name = field_str(field(&l.value, 1)?, 0)?;
                    Some((id.to_owned(), crate::im::display_text(name).to_owned()))
                })
                .collect();
            for x in entries(d) {
                let v = &x.value;
                out.push(EcosystemDevice {
                    endpoint: *e,
                    name: field_str(v, 0).map(|s| crate::im::display_text(s).to_owned()),
                    locations: field(v, 5)
                        .map(entries)
                        .unwrap_or_default()
                        .iter()
                        .filter_map(|i| match &i.value {
                            Value::Utf8(id) => locs.get(id).cloned(),
                            _ => None,
                        })
                        .collect(),
                });
            }
        }
        out
    }

    /// Endpoints exposed at the last whole report.
    pub fn exposed(&self) -> Vec<u16> {
        self.exposed.iter().copied().collect()
    }
}

/// Whether a report holds data for `cluster`.
pub fn reports_cluster(r: &[AttributeReport], cluster: u32) -> bool {
    r.iter()
        .any(|a| matches!(a, AttributeReport::Data(d) if d.path.cluster == Some(cluster)))
}
