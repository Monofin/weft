//! The node's data model as the engine sees it: endpoints, cluster
//! instances and the servers behind them.

use std::collections::{BTreeMap, BTreeSet};

use weft_tlv::Value;

use crate::acl::{SubjectDescriptor, Topology};
use crate::ib::Priority;
use crate::model::cluster::ClusterInstance;
use crate::model::common::SemanticTag;
use crate::model::event::{NewEvent, Timestamp};
use crate::model::fabric::Accessing;
use crate::status::{Status, StatusIB};

/// A write to an attribute (10.6.4.3.1).
#[derive(Clone, Debug, PartialEq)]
pub enum WriteOp {
    /// Replace the value (for a list, the whole list: REPLACE).
    Replace(Value),
    /// Append one entry to a list (ADD).
    Append(Value),
}

/// What a cluster server may need of the secure session a request came
/// on (4.13.3.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionContext {
    /// Identifies the session for as long as it lives, so state can be tied
    /// to "the same secure session" (11.18.6.7).
    pub id: u64,
    /// The session's AttestationChallenge (CORE-6.4.6.1-011).
    pub attestation_challenge: [u8; 16],
}

/// What a cluster server is told about the request it serves.
pub struct Request<'a> {
    /// The endpoint.
    pub endpoint: u16,
    /// The ISD of the request.
    pub isd: &'a SubjectDescriptor,
    /// Whether reads of fabric-scoped lists are fabric-filtered.
    pub fabric_filtered: bool,
    /// Whether the action is part of a Timed transaction.
    pub timed: bool,
    /// Whether the request came in a group message.
    pub group: bool,
    /// Now, for event timestamps.
    pub now: Timestamp,
    /// The secure session of a write or invoke, when the node supplied it.
    pub session: Option<SessionContext>,
    /// The privileges the requester holds on the cluster instance, for
    /// commands whose effect depends on more than the invoke privilege
    /// (such as JoinGroup, CORE-11.27.7.1 step 4). Empty for reads.
    pub granted: crate::acl::Granted,
    /// The command's ticket, for an invoke whose server answers
    /// [`Invoked::Deferred`]; 0 for other actions.
    pub ticket: u32,
    /// Whether the request came over a transport that carries Large
    /// Messages (7.7.5), for data shaped by it.
    pub large_transport: bool,
    effects: Effects,
    /// Whether a write succeeded without changing the data yet
    /// ([`Request::defer_change`]).
    change_deferred: bool,
}

/// Side effects of a write or invoke.
#[derive(Default)]
struct Effects {
    events: Vec<NewEvent>,
    changed: Vec<(u16, u32, u32)>,
}

impl<'a> Request<'a> {
    pub(crate) fn new(
        endpoint: u16,
        isd: &'a SubjectDescriptor,
        fabric_filtered: bool,
        timed: bool,
        group: bool,
        now: Timestamp,
    ) -> Self {
        Self {
            endpoint,
            isd,
            fabric_filtered,
            timed,
            group,
            now,
            session: None,
            granted: crate::acl::Granted::default(),
            ticket: 0,
            large_transport: false,
            effects: Effects::default(),
            change_deferred: false,
        }
    }

    /// The accessing fabric.
    pub fn accessing(&self) -> Accessing {
        Accessing(self.isd.fabric_index)
    }

    /// Records an event the action generated.
    pub fn event(&mut self, e: NewEvent) {
        self.effects.events.push(e);
    }

    /// Records a change to attribute data, here or elsewhere, so the data
    /// version moves and subscribers hear of it.
    pub fn changed(&mut self, endpoint: u16, cluster: u32, attribute: u32) {
        self.effects.changed.push((endpoint, cluster, attribute));
    }

    /// The write is accepted but its data has not changed yet: the
    /// attribute stands for the state of something else (a bridged
    /// device) that applies the value first, and the data changes when it
    /// does, by [`Request::changed`] or the node's own report of the
    /// change. The engine then neither moves the data version nor
    /// reports the attribute for this write.
    pub fn defer_change(&mut self) {
        self.change_deferred = true;
    }

    pub(crate) fn change_deferred(&self) -> bool {
        self.change_deferred
    }

    pub(crate) fn take(self) -> (Vec<NewEvent>, Vec<(u16, u32, u32)>) {
        (self.effects.events, self.effects.changed)
    }

    /// A new event on this endpoint at `now`.
    pub fn new_event(
        &self,
        cluster: u32,
        event: u32,
        priority: Priority,
        fabric: Option<u8>,
        data: Value,
    ) -> NewEvent {
        NewEvent {
            priority,
            endpoint: self.endpoint,
            cluster,
            event,
            timestamp: self.now,
            fabric,
            data,
        }
    }
}

/// The outcome of a command.
#[derive(Clone, Debug, PartialEq)]
pub enum Invoked {
    /// A status (SUCCESS or an error), as a CommandStatusIB.
    Status(StatusIB),
    /// A response command and its fields.
    Response(u32, Value),
    /// The outcome comes later: the server keeps the request's
    /// [`Request::ticket`] and the node completes the command with it
    /// (`Engine::complete_invoke`), as when a bridged device must act
    /// first. The InvokeResponse waits for every command of the request.
    Deferred,
}

/// The server side of one cluster instance. Values are whole attributes;
/// the engine handles paths, access control, fabric filtering, data
/// versions, chunking and reporting.
pub trait ClusterServer: Send {
    /// Reads an attribute (never a global one). A fabric-scoped list is
    /// returned in full, entries with their FabricIndex; the engine
    /// filters it.
    fn read(&self, req: &Request<'_>, attribute: u32) -> Result<Value, Status>;

    /// Writes an attribute. The value has been checked against the
    /// attribute's type and fabric-scoped entries carry the accessing
    /// fabric's index. The engine records the change.
    fn write(
        &mut self,
        req: &mut Request<'_>,
        attribute: u32,
        op: WriteOp,
    ) -> Result<(), StatusIB> {
        let _ = (req, attribute, op);
        Err(StatusIB::new(Status::UNSUPPORTED_WRITE))
    }

    /// Invokes a command whose fields have been checked against the
    /// command's definition.
    fn invoke(&mut self, req: &mut Request<'_>, command: u32, fields: &Value) -> Invoked {
        let _ = (req, command, fields);
        Invoked::Status(StatusIB::new(Status::UNSUPPORTED_COMMAND))
    }

    /// A fabric is being removed: drops the data scoped to it
    /// (CORE-11.18.6.12) and returns the attributes that changed.
    fn remove_fabric(&mut self, fabric: u8) -> Vec<u32> {
        let _ = fabric;
        Vec::new()
    }

    /// The last fabric is gone: drops whatever data clients created since
    /// the node was commissioned (CORE-11.18.6.12-009), and returns the
    /// attributes that changed. Fabric-scoped data went with
    /// [`ClusterServer::remove_fabric`] before.
    fn decommissioned(&mut self) -> Vec<u32> {
        Vec::new()
    }

    /// The instance's non-volatile data (7.12.1), for the node to keep
    /// across restarts; `None` when it keeps none this way.
    fn save(&self) -> Option<Value> {
        None
    }

    /// Restores what [`ClusterServer::save`] returned.
    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let _ = saved;
        Ok(())
    }

    /// The server as [`std::any::Any`], for the node that built it to reach
    /// it again; `None` for a server that needs no such access.
    fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
        None
    }
}

/// A cluster on an endpoint.
pub struct Cluster {
    /// What it supports, and its data version.
    pub instance: ClusterInstance,
    /// Its server; `None` for one the engine serves itself.
    pub server: Option<Box<dyn ClusterServer>>,
}

/// An endpoint.
#[derive(Default)]
pub struct Endpoint {
    /// Device types (the Descriptor's DeviceTypeList), with revisions.
    pub device_types: Vec<(u32, u16)>,
    /// Clusters by ID: the server clusters.
    pub clusters: BTreeMap<u32, Cluster>,
    /// The parent endpoint in the composition (9.2): this endpoint is in
    /// the parent's PartsList. Endpoint 0's is ignored; 0 makes a child of
    /// the root node endpoint.
    pub parent: u16,
    /// Whether the endpoint's device type uses the full-family pattern
    /// (9.2.7.2), so that its PartsList holds every descendant, not only
    /// its children (the tree pattern, 9.2.7.1). The root node endpoint
    /// always lists every other endpoint (9.2.8).
    pub full_family: bool,
    /// Client clusters (the Descriptor's ClientList).
    pub client_clusters: BTreeSet<u32>,
    /// Semantic tags (the Descriptor's TagList); empty without the
    /// TagList feature.
    pub tags: Vec<SemanticTag>,
    /// The Descriptor's EndpointUniqueID, when the endpoint has one.
    pub unique_id: Option<String>,
    /// Device type conformance conditions the application states for the
    /// endpoint, such as BridgedPowerSourceInfo or ControllableESA (Device
    /// Library 1.1.3 to 1.1.6 and each device type's conditions).
    pub conditions: BTreeSet<String>,
}

/// The node's endpoints and the facts access control needs.
#[derive(Default)]
pub struct DataModel {
    /// Endpoints by number.
    pub endpoints: BTreeMap<u16, Endpoint>,
    /// Group membership: endpoints of a group on a fabric.
    pub groups: BTreeMap<(u8, u16), BTreeSet<u16>>,
    /// Endpoint and cluster pairs the ARL may restrict (9.10.4.2.1).
    pub restrictable: BTreeSet<(u16, u32)>,
    /// ConfigurationVersion of the Basic Information cluster.
    pub configuration_version: u32,
    /// Endpoints left out of the node as one fabric sees it, by fabric
    /// index: to a request on that fabric they and their descendants do
    /// not exist, so they are in no PartsList, no wildcard expansion, and
    /// a concrete path to them is an unsupported endpoint. Requests with
    /// no accessing fabric (PASE before AddNOC) see every endpoint. Set
    /// through [`super::Engine::set_hidden`].
    pub hidden: BTreeMap<u8, BTreeSet<u16>>,
}

impl DataModel {
    /// A cluster instance.
    pub fn cluster(&self, endpoint: u16, cluster: u32) -> Option<&Cluster> {
        self.endpoints.get(&endpoint)?.clusters.get(&cluster)
    }

    /// A cluster instance, mutably.
    pub fn cluster_mut(&mut self, endpoint: u16, cluster: u32) -> Option<&mut Cluster> {
        self.endpoints
            .get_mut(&endpoint)?
            .clusters
            .get_mut(&cluster)
    }

    /// Publishes the model: every cluster's data version starts at a
    /// random value (CORE-7.10.3-003). `random` is the node's random
    /// number source.
    pub fn publish(&mut self, mut random: impl FnMut() -> u32) {
        for ep in self.endpoints.values_mut() {
            for c in ep.clusters.values_mut() {
                c.instance.data_version = random();
            }
        }
    }

    /// Whether `endpoint` exists for a request on `fabric`: it does, and
    /// neither it nor any of its ancestors is hidden from that fabric.
    pub fn visible(&self, endpoint: u16, fabric: u8) -> bool {
        if !self.endpoints.contains_key(&endpoint) {
            return false;
        }
        let Some(hidden) = self.hidden.get(&fabric).filter(|_| fabric != 0) else {
            return true;
        };
        endpoint == 0
            || (!hidden.contains(&endpoint)
                && !self.ancestors(endpoint).iter().any(|a| hidden.contains(a)))
    }

    /// The PartsList of `endpoint` as a request on `fabric` sees it:
    /// [`DataModel::parts_list`] less the endpoints hidden from that
    /// fabric.
    pub fn parts_list_for(&self, endpoint: u16, fabric: u8) -> Vec<u16> {
        let mut parts = self.parts_list(endpoint);
        parts.retain(|&n| self.visible(n, fabric));
        parts
    }

    /// The endpoints in an endpoint's PartsList (9.2, 9.5.6.4): for the
    /// root node endpoint every other endpoint (CORE-9.2.8-003); for a
    /// full-family endpoint all its descendants (CORE-9.2.7.2-002);
    /// otherwise its children. Ascending, without duplicates
    /// (CORE-9.2.7.3-005), never the endpoint itself (CORE-9.2.7.3-001).
    pub fn parts_list(&self, endpoint: u16) -> Vec<u16> {
        let Some(e) = self.endpoints.get(&endpoint) else {
            return Vec::new();
        };
        if endpoint == 0 {
            return self.endpoints.keys().copied().filter(|&n| n != 0).collect();
        }
        if e.full_family {
            self.descendants(endpoint).into_iter().collect()
        } else {
            self.children(endpoint)
        }
    }

    /// The endpoints whose parent is `endpoint` (9.2), endpoint 0 aside.
    pub fn children(&self, endpoint: u16) -> Vec<u16> {
        self.endpoints
            .iter()
            .filter(|(n, e)| **n != 0 && **n != endpoint && e.parent == endpoint)
            .map(|(n, _)| *n)
            .collect()
    }

    /// The endpoints below `endpoint` in the composition.
    pub fn descendants(&self, endpoint: u16) -> BTreeSet<u16> {
        let mut out = BTreeSet::new();
        let mut todo = vec![endpoint];
        while let Some(e) = todo.pop() {
            for c in self.children(e) {
                if out.insert(c) {
                    todo.push(c);
                }
            }
        }
        out.remove(&endpoint);
        out
    }

    /// The endpoints from `endpoint`'s parent up to the root node
    /// endpoint, nearest first.
    pub fn ancestors(&self, endpoint: u16) -> Vec<u16> {
        let mut out = Vec::new();
        let mut at = endpoint;
        while at != 0 {
            let Some(e) = self.endpoints.get(&at) else {
                break;
            };
            at = e.parent;
            if out.contains(&at) {
                break;
            }
            out.push(at);
        }
        out
    }

    /// Checks the composition rules of 9.2.7.3, 9.2.8, 2.10 and 9.5.6.1.
    pub fn check_composition(&self) -> Result<(), CompositionError> {
        // CORE-2.10-001
        if !self.endpoints.contains_key(&0) {
            return Err(CompositionError::NoRootEndpoint);
        }
        for (&n, e) in &self.endpoints {
            // CORE-7.19.2.27-001
            if n == 0xFFFF {
                return Err(CompositionError::InvalidEndpoint(n));
            }
            // CORE-9.5.6.1-001
            if e.device_types.is_empty() {
                return Err(CompositionError::NoDeviceType(n));
            }
            if n == 0 {
                continue;
            }
            // CORE-9.2.7.3-004: the parent exists.
            if !self.endpoints.contains_key(&e.parent) {
                return Err(CompositionError::UnknownParent(n, e.parent));
            }
            // CORE-9.2.7.3-001, -002: no endpoint is its own ancestor.
            let mut seen = BTreeSet::from([n]);
            let mut at = e.parent;
            while at != 0 {
                if !seen.insert(at) {
                    return Err(CompositionError::Cycle(n));
                }
                at = self.endpoints[&at].parent;
            }
        }
        Ok(())
    }

    /// The endpoints of a group on a fabric.
    pub fn group_endpoints(&self, fabric: u8, group: u16) -> Vec<u16> {
        self.groups
            .get(&(fabric, group))
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default()
    }
}

/// Why a data model breaks the composition rules (9.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompositionError {
    /// There is no endpoint 0 (CORE-2.10-001).
    NoRootEndpoint,
    /// Endpoint 0xFFFF (CORE-7.19.2.27-001).
    InvalidEndpoint(u16),
    /// An endpoint without device types (CORE-9.5.6.1-001).
    NoDeviceType(u16),
    /// An endpoint whose parent does not exist (CORE-9.2.7.3-004).
    UnknownParent(u16, u16),
    /// An endpoint is its own ancestor (CORE-9.2.7.3-002).
    Cycle(u16),
    /// An endpoint removed while it still has children.
    HasChildren(u16),
}

impl Topology for DataModel {
    fn endpoint_has_device_type(&self, endpoint: u16, device_type: u32) -> bool {
        self.endpoints
            .get(&endpoint)
            .is_some_and(|e| e.device_types.iter().any(|(d, _)| *d == device_type))
    }

    fn restrictable(&self, endpoint: u16, cluster: u32) -> bool {
        self.restrictable.contains(&(endpoint, cluster))
    }
}
