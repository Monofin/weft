//! The node runtime: one Matter node over IP, gluing the session manager,
//! the Interaction Model engine, the node core, Multicast DNS and the
//! store.
//!
//! [`Node`] does no I/O of its own: datagrams go in through
//! [`Node::receive`] and [`Node::receive_mdns`] and come out of
//! [`Node::poll_transmit`] and [`Node::poll_mdns_transmit`], and time goes
//! in through [`Node::handle_timeout`]. [`crate::io`] drives it on real
//! sockets.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use weft_crypto::Drbg;
use weft_dnssd::matter::{CommissioningMode, CommonTxt, OperationalTxt, VendorProduct};
use weft_dnssd::wire::Name;
use weft_dnssd::{
    AnnouncementConfig, CommissionableAdvertiser, CommissionableIdentity, Responder,
    ResponderEvent, ServiceSpec, operational_service,
};
use weft_im::acl::{Limits, SubjectDescriptor};
use weft_im::clusters::access_control::{
    self, AccessControlCluster, entry_from_value, entry_to_value,
};
use weft_im::clusters::descriptor;
use weft_im::engine::model::{Cluster, CompositionError, DataModel, Endpoint};
use weft_im::engine::{
    Config as EngineConfig, Engine, Notice, Peer, SendFailed, SessionContext, Transport,
};
use weft_im::model::cluster::{ClusterInstance, InstanceConfig};
use weft_im::model::event::{EventLog, NewEvent, Timestamp};
use weft_im::{Opcode, Priority};
use weft_message::layer::MAX_UDP_MESSAGE_SIZE;
use weft_message::{
    Establishment, Event, ExchangeHandle, MessageLayer, Outgoing, ProtocolId, SessionHandle,
};
use weft_onboarding::CommissioningFlow;
use weft_session::{SessionEvent, SessionManager, SessionParameters};
use weft_tlv::{Element, Value};
use zeroize::Zeroizing;

use crate::app;
use crate::clusters::actions::{self as act, ActionError, ActionState, Actions};
use crate::clusters::bridged_device::{self, BridgedDevice};
use crate::clusters::general_diagnostics as gd;
use crate::clusters::power_source::{self, PowerSource};
use crate::clusters::power_topology::{self, PowerTopology};
use crate::clusters::{self, RootConfig, Shared, basic_information as bi, root_clusters};
use crate::core::{Action, NodeCore, Terms, WindowKind};
use crate::device::ConfigError;
use crate::diagnostics::{FaultKind, Platform};
use crate::endpoints::{self, Allocation, Exposed};
use crate::factory::FactoryData;
use crate::persist::{Corrupt, Fields, c};

fn v6(a: std::net::IpAddr) -> Option<std::net::Ipv6Addr> {
    match a {
        std::net::IpAddr::V6(a) => Some(a),
        std::net::IpAddr::V4(a) => Some(a.to_ipv6_mapped()),
    }
}

/// The Root Node device type and its revision in the Device Library of
/// Matter 1.6.1.
pub const ROOT_NODE_DEVICE_TYPE: (u32, u16) = (0x0016, 5);

/// The protocol and capability conditions of the node (DEV 1.1.3,
/// 1.1.4): an always-on Ethernet node with IPv6 over UDP.
pub const NODE_PROTOCOLS: [&str; 5] = ["Ethernet", "IP", "UDP", "IPv6", "Active"];

/// The largest IM payload a message carries over UDP: the UDP message
/// limit less the largest secure unicast message header (24 octets with
/// both node IDs), the payload header with an acknowledgement (12) and
/// the MIC (16).
pub const MAX_IM_PAYLOAD: usize = MAX_UDP_MESSAGE_SIZE - 24 - 12 - 16;

// ----- the store --------------------------------------------------------

/// Where the node keeps its state between runs.
pub trait Store {
    /// The last record saved, or `None` before the first save.
    fn load(&mut self) -> io::Result<Option<Zeroizing<Vec<u8>>>>;
    /// Replaces the record. A save either happens whole or not at all.
    fn save(&mut self, record: &[u8]) -> io::Result<()>;
}

/// A record in a file, replaced atomically: written to a temporary file,
/// synced, then renamed over the old one. Only the owner may read it: it
/// holds the fabrics' private keys.
pub struct FileStore {
    path: PathBuf,
}

impl FileStore {
    /// A store at `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl Store for FileStore {
    fn load(&mut self) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        match std::fs::read(&self.path) {
            Ok(b) => Ok(Some(Zeroizing::new(b))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn save(&mut self, record: &[u8]) -> io::Result<()> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let tmp = self.path.with_extension("tmp");
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        // A file left from before keeps its mode: set it again.
        f.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        f.write_all(record)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, &self.path)?;
        if let Some(dir) = self.path.parent() {
            let dir = if dir.as_os_str().is_empty() {
                std::path::Path::new(".")
            } else {
                dir
            };
            std::fs::File::open(dir)?.sync_all()?;
        }
        Ok(())
    }
}

/// A record in memory, shared with whoever holds a clone: for tests, and
/// for restarting a node in the same process.
#[derive(Clone, Default)]
pub struct MemoryStore(pub Arc<Mutex<Option<Vec<u8>>>>);

impl Store for MemoryStore {
    fn load(&mut self) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .map(Zeroizing::new))
    }

    fn save(&mut self, record: &[u8]) -> io::Result<()> {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(record.to_vec());
        Ok(())
    }
}

/// The state record format.
const STATE_VERSION: u64 = 1;

/// What the store holds: the node core's record, the Access Control
/// cluster's ACL and Extension entries, the event number reservation
/// (7.14.1.1) and ConfigurationVersion (11.1.5.24).
#[derive(Default)]
struct State {
    core: Option<Zeroizing<Vec<u8>>>,
    acl: Vec<weft_im::acl::Entry>,
    extensions: Vec<(u8, Vec<u8>)>,
    event_number: u64,
    configuration_version: u32,
    allocation: Allocation,
    clusters: BTreeMap<(u16, u32), Value>,
    entity_secret: Option<[u8; 16]>,
    /// The digest of the root endpoint's clusters at the last start.
    root_digest: Option<[u8; 32]>,
}

/// What [`encode_state`] writes.
struct Snapshot<'a> {
    core: &'a [u8],
    ac: &'a AccessControlCluster,
    event_number: u64,
    configuration_version: u32,
    allocation: &'a Allocation,
    clusters: &'a BTreeMap<(u16, u32), Value>,
    entity_secret: &'a [u8; 16],
    root_digest: &'a [u8; 32],
}

fn encode_state(st: Snapshot<'_>) -> Zeroizing<Vec<u8>> {
    let Snapshot {
        core,
        ac,
        event_number,
        configuration_version,
        allocation,
        clusters,
        entity_secret,
        root_digest,
    } = st;
    let acl = ac
        .state
        .acl
        .iter()
        .map(|e| {
            Element::anonymous(Value::Structure(vec![
                c(0, Value::Unsigned(e.fabric_index.into())),
                c(1, entry_to_value(e)),
            ]))
        })
        .collect();
    let ext = ac
        .extensions
        .iter()
        .map(|(f, d)| {
            Element::anonymous(Value::Structure(vec![
                c(0, Value::Unsigned((*f).into())),
                c(1, Value::Bytes(d.clone())),
            ]))
        })
        .collect();
    Zeroizing::new(
        Element::anonymous(Value::Structure(vec![
            c(0, Value::Unsigned(STATE_VERSION)),
            c(1, Value::Bytes(core.to_vec())),
            c(2, Value::Array(acl)),
            c(3, Value::Unsigned(event_number)),
            c(4, Value::Unsigned(configuration_version.into())),
            c(5, Value::Array(ext)),
            c(6, allocation.to_value()),
            c(
                7,
                Value::Array(
                    clusters
                        .iter()
                        .map(|((e, cl), v)| {
                            Element::anonymous(Value::Structure(vec![
                                c(0, Value::Unsigned((*e).into())),
                                c(1, Value::Unsigned((*cl).into())),
                                c(2, v.clone()),
                            ]))
                        })
                        .collect(),
                ),
            ),
            c(8, Value::Bytes(entity_secret.to_vec())),
            c(9, Value::Bytes(root_digest.to_vec())),
        ]))
        .encode()
        .expect("encodable"),
    )
}

fn decode_state(record: &[u8]) -> Result<State, Corrupt> {
    let root = Element::decode(record).map_err(|_| Corrupt("not TLV"))?;
    let m = Fields::of(&root.value)?;
    if m.uint(0)? != STATE_VERSION {
        return Err(Corrupt("unknown state version"));
    }
    let mut acl = Vec::new();
    for e in m.array(2)? {
        let f = Fields::of(&e.value)?;
        let fabric: u8 = f.small(0)?;
        let v = f.get(1).ok_or(Corrupt("ACL entry"))?;
        acl.push(entry_from_value(v, fabric).map_err(|_| Corrupt("ACL entry"))?);
    }
    let mut extensions = Vec::new();
    for e in m.array(5)? {
        let f = Fields::of(&e.value)?;
        extensions.push((f.small(0)?, f.bytes(1)?.to_vec()));
    }
    Ok(State {
        core: Some(Zeroizing::new(m.bytes(1)?.to_vec())),
        acl,
        extensions,
        event_number: m.uint(3)?,
        configuration_version: m.small(4)?,
        allocation: match m.get(6) {
            Some(v) => Allocation::from_value(v)?,
            None => Allocation::default(),
        },
        clusters: match m.get(7) {
            Some(Value::Array(items)) => items
                .iter()
                .map(|e| {
                    let f = Fields::of(&e.value)?;
                    let v = f.get(2).ok_or(Corrupt("cluster data"))?.clone();
                    Ok(((f.small(0)?, f.small(1)?), v))
                })
                .collect::<Result<_, Corrupt>>()?,
            Some(_) => return Err(Corrupt("cluster data")),
            None => BTreeMap::new(),
        },
        entity_secret: match m.opt_bytes(8)? {
            Some(b) => Some(b.try_into().map_err(|_| Corrupt("entity secret"))?),
            None => None,
        },
        root_digest: match m.opt_bytes(9)? {
            Some(b) => Some(b.try_into().map_err(|_| Corrupt("root digest"))?),
            None => None,
        },
    })
}

// ----- configuration ------------------------------------------------------

/// The host this node publishes its services from.
#[derive(Clone, Debug)]
pub struct MdnsHost {
    /// The host name (4.3.1.2), from the interface's MAC address.
    pub host: Name,
    /// The addresses to publish.
    pub addresses: Vec<Ipv6Addr>,
}

/// How the node runs.
#[derive(Clone, Debug)]
pub struct Config {
    /// The root node clusters' configuration.
    pub root: RootConfig,
    /// The Interaction Model engine's limits.
    pub engine: EngineConfig,
    /// Access Control limits.
    pub acl_limits: Limits,
    /// The UDP port Matter listens on.
    pub port: u16,
    /// Event buffer capacity in bytes.
    pub event_capacity: usize,
    /// How far ahead event numbers are reserved (7.14.1.1).
    pub event_step: u64,
    /// The DT key of Commissionable Node Discovery, if published.
    pub device_type: Option<u32>,
    /// Whether the device is a lock or barrier access device, which does
    /// not announce at power-on (CORE-5.4.2.2-007).
    pub lock_or_barrier: bool,
    /// Whether the Access Control cluster offers the Extension feature
    /// (9.10.4). A node with a Door Lock endpoint must (Device Library
    /// 8.1.4, ACLExtensionCond): such an endpoint is refused without it.
    pub acl_extension: bool,
    /// The group capacities: MaxGroupKeysPerFabric, MaxMembershipCount
    /// and MaxMcastAddrCount. A fabric may use half the memberships
    /// (11.27.6.1), and each endpoint with a Groups cluster needs four of
    /// them per fabric (2.11.1.2), so this bounds how many such endpoints
    /// can be exposed.
    pub group_limits: crate::groups::GroupLimits,
    /// Terms and Conditions the user must accept during commissioning
    /// (the TC feature of General Commissioning, 11.10): TCMinRequiredVersion
    /// and the required acknowledgement bits, from the Enhanced Setup Flow.
    /// `None`: the node offers no terms.
    pub terms: Option<(u16, u16)>,
}

/// Request paths the node accepts in one subscription by default.
pub const PATHS_PER_SUBSCRIPTION: usize = 128;

/// Subscriptions the node accepts per fabric by default.
pub const SUBSCRIPTIONS_PER_FABRIC: usize = 16;

impl Config {
    /// The defaults on Ethernet interface `interface`.
    pub fn new(interface: &str) -> Self {
        Self {
            root: RootConfig {
                minima: bi::CapabilityMinima {
                    case_sessions_per_fabric: 3,
                    // 2.11.2.2 sets a floor of three; a bridge's
                    // controllers each hold several, so it offers more.
                    subscriptions_per_fabric: SUBSCRIPTIONS_PER_FABRIC as u16,
                    simultaneous_invocations: 1,
                    simultaneous_writes: 1,
                    read_paths: 9,
                    subscribe_paths: 3,
                },
                max_paths_per_invoke: 1,
                interface: interface.into(),
                diagnostics: Default::default(),
                localization: Default::default(),
                power_source_configuration: false,
            },
            engine: EngineConfig {
                subscriptions_per_fabric: SUBSCRIPTIONS_PER_FABRIC,
                // A bridge carries many clusters, and controllers name
                // them one path each; past the floor of three (2.11.2.2)
                // the number is the node's to choose.
                paths_per_subscription: PATHS_PER_SUBSCRIPTION,
                ..EngineConfig::default()
            },
            acl_limits: Limits::default(),
            port: weft_message::udp::MATTER_PORT,
            event_capacity: 64 * 1024,
            event_step: 1000,
            device_type: None,
            lock_or_barrier: false,
            acl_extension: false,
            group_limits: crate::groups::GroupLimits::default(),
            terms: None,
        }
    }
}

/// Why a node could not start.
#[derive(Debug)]
pub enum StartError {
    /// The factory data or configuration is invalid.
    Config(ConfigError),
    /// A data model cluster could not be configured.
    Cluster(weft_im::model::cluster::ConfigError),
    /// The stored state is corrupt.
    Corrupt(Corrupt),
    /// The store failed.
    Io(io::Error),
    /// The engine's limits are below the minima the node reports, or
    /// below those of 2.11.
    Limits,
}

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(e) => write!(f, "configuration: {e:?}"),
            Self::Cluster(e) => write!(f, "cluster configuration: {e:?}"),
            Self::Corrupt(e) => write!(f, "stored state: {}", e.0),
            Self::Io(e) => write!(f, "store: {e}"),
            Self::Limits => write!(f, "engine limits below the reported capability minima"),
        }
    }
}

impl std::error::Error for StartError {}

// ----- the transport glue ---------------------------------------------------

/// The engine's view of the message layer: IM messages go reliably over
/// the exchange (CORE-8.2.5.2-007).
struct Glue<'a> {
    sessions: &'a mut SessionManager,
    now: Instant,
    /// IM messages sent, for DeviceLoadStatus (11.12.5.7); MRP's
    /// retransmissions do not come through here.
    sent: &'a mut u32,
    /// Exchanges whose pending reliable message is a Report Data.
    reports: &'a mut BTreeSet<ExchangeHandle>,
}

impl Transport<ExchangeHandle, SessionHandle> for Glue<'_> {
    fn send(
        &mut self,
        exchange: ExchangeHandle,
        opcode: Opcode,
        payload: Vec<u8>,
    ) -> Result<(), SendFailed> {
        self.sessions
            .layer()
            .send(
                exchange,
                Outgoing {
                    protocol: ProtocolId::INTERACTION_MODEL,
                    opcode: opcode as u8,
                    payload: &payload,
                    reliable: true,
                },
                self.now,
            )
            .inspect(|_| {
                *self.sent = self.sent.saturating_add(1);
                if opcode == Opcode::ReportData {
                    self.reports.insert(exchange);
                } else {
                    self.reports.remove(&exchange);
                }
            })
            .map_err(|_| SendFailed)
    }

    fn open(&mut self, session: SessionHandle) -> Option<ExchangeHandle> {
        self.sessions.layer().new_exchange(session).ok()
    }

    fn close(&mut self, exchange: ExchangeHandle) {
        self.sessions.layer().close_exchange(exchange, self.now);
    }

    fn max_payload(&self, _exchange: ExchangeHandle) -> usize {
        MAX_IM_PAYLOAD
    }
}

// ----- Multicast DNS --------------------------------------------------------

struct Mdns {
    responder: Responder,
    identity: CommissionableIdentity,
    advertiser: Option<CommissionableAdvertiser>,
    /// The Commissionable Node service as published.
    commissionable: Option<ServiceSpec>,
    /// The Operational services as published, by instance.
    operational: BTreeMap<String, ServiceSpec>,
    /// When the advertiser's decision changes by itself next.
    next_change: Option<Instant>,
}

impl Mdns {
    fn publish(&mut self, want: Option<ServiceSpec>, now: Instant) {
        if self.commissionable == want {
            return;
        }
        if let Some(old) = self.commissionable.take() {
            match &want {
                Some(w) if w.instance == old.instance => {
                    let _ = self.responder.update(
                        &w.service,
                        &w.instance,
                        w.subtypes.clone(),
                        w.txt.clone(),
                        now,
                    );
                    self.commissionable = want;
                    return;
                }
                _ => {
                    let _ = self.responder.withdraw(&old.service, &old.instance);
                }
            }
        }
        if let Some(w) = want
            && self.responder.register(w.clone(), now).is_ok()
        {
            self.commissionable = Some(w);
        }
    }
}

/// Why an entity could not be exposed, withdrawn or forgotten.
#[derive(Debug)]
pub enum ExposeError {
    /// It is exposed already.
    AlreadyExposed,
    /// It is not exposed (or not known).
    NotExposed,
    /// Every endpoint address is in use.
    NoAddress,
    /// The endpoint breaks the composition rules (9.2.7.3).
    Composition(CompositionError),
    /// Its Descriptor could not be configured.
    Cluster(weft_im::model::cluster::ConfigError),
    /// Saving the node's state failed.
    Io(io::Error),
    /// The endpoint breaks the composition rules of a bridge (Core 9.13,
    /// DEV 2.5, 11.2).
    Bridge(crate::bridge::BridgeError),
    /// The entity's endpoint has no Bridged Device Basic Information
    /// cluster, or not the element asked for.
    NotBridged,
    /// The entity's endpoint has no Actions cluster, or not the action
    /// named.
    NoAction,
    /// Actions refused (9.14).
    Actions(act::ActionsError),
    /// The endpoint does not conform to its device types (Device
    /// Library; CORE-9.5.6.1-003).
    DeviceType(Vec<crate::device_types::Violation>),
    /// One more endpoint with a Groups cluster would need more group
    /// table entries per fabric than the group limits give: four per such
    /// endpoint (CORE-2.11.1.2-005).
    GroupCapacity,
    /// The endpoint has a Groups cluster but no Identify cluster
    /// (App 1.3.7.6).
    GroupsWithoutIdentify,
    /// The endpoint has a Power Source cluster but not the Power Source
    /// device type (CORE-9.12.2.3-005).
    PowerSourceWithoutDeviceType,
    /// The entity's endpoint has no Power Source cluster, or not the
    /// attribute named.
    NoPowerSource,
    /// The endpoint has no application clusters.
    NotApplication,
    /// The value does not fit the attribute's type and constraints.
    InvalidValue,
    /// An EndpointList that leaves out the cluster's own endpoint
    /// (CORE-11.7.7.32-004), or, on a bridged device, is empty or lists
    /// an endpoint not of that device (CORE-9.12.2.3-004).
    EndpointList,
    /// The entity's endpoint has no Power Topology cluster, or the
    /// endpoints were refused (11.8.5).
    PowerTopology(Option<crate::clusters::power_topology::TopologyError>),
}

/// The Identify cluster (App 1.2).
const IDENTIFY: u32 = 0x0003;

/// The Actions server of an endpoint.
fn actions_of(e: &mut Endpoint) -> Option<&mut Actions> {
    e.clusters
        .get_mut(&act::ID)?
        .server
        .as_deref_mut()?
        .as_any_mut()?
        .downcast_mut::<Actions>()
}

/// The Power Source server of an endpoint.
fn power_source_of(e: &mut Endpoint) -> Option<&mut PowerSource> {
    e.clusters
        .get_mut(&power_source::ID)?
        .server
        .as_deref_mut()?
        .as_any_mut()?
        .downcast_mut::<PowerSource>()
}

/// The application device of an endpoint's clusters.
fn device_of(e: &mut Endpoint) -> Option<app::SharedDevice> {
    e.clusters.values_mut().find_map(|c| {
        c.server
            .as_deref_mut()?
            .as_any_mut()?
            .downcast_mut::<app::Server>()
            .map(|s| s.device().clone())
    })
}

/// The Bridged Device Basic Information server of an endpoint.
fn bridged_of(e: &mut Endpoint) -> Option<&mut BridgedDevice> {
    e.clusters
        .get_mut(&bridged_device::ID)?
        .server
        .as_deref_mut()?
        .as_any_mut()?
        .downcast_mut::<BridgedDevice>()
}

// ----- the node ---------------------------------------------------------------

/// How reliable messages to one operational peer have fared since
/// start-up (4.12): what the Message Reliability Protocol saw on CASE
/// sessions with that peer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerDelivery {
    /// The peer's fabric.
    pub fabric_index: u8,
    /// The peer's Node ID on that fabric.
    pub node_id: u64,
    /// Reliable messages acknowledged.
    pub acknowledged: u64,
    /// Retransmissions: transmissions beyond the first, of messages
    /// acknowledged and of messages given up on.
    pub retransmissions: u64,
    /// Reliable messages given up on after MRP_MAX_TRANSMISSIONS.
    pub failed: u64,
    /// Of those, Report Data messages: subscription reports and answers
    /// to reads.
    pub reports_failed: u64,
    /// Subscriptions ended because a report to the peer failed
    /// (CORE-8.5-015). A report that asks for no answer (an empty one
    /// at MaxInterval, say) does not end its subscription when it fails.
    pub subscriptions_ended: u64,
    /// From the first transmission to the acknowledgement, for the latest
    /// acknowledged message.
    pub last_ack: Option<Duration>,
    /// The longest such time.
    pub max_ack: Option<Duration>,
    /// The sum of such times; with `acknowledged`, the mean.
    pub total_ack: Duration,
    /// When the latest acknowledgement came.
    pub last_acknowledged: Option<Instant>,
    /// When a message was last given up on.
    pub last_failed: Option<Instant>,
}

impl PeerDelivery {
    /// The mean time to an acknowledgement.
    pub fn mean_ack(&self) -> Option<Duration> {
        u32::try_from(self.acknowledged)
            .ok()
            .filter(|n| *n > 0)
            .map(|n| self.total_ack / n)
    }
}

/// A Matter node over IP.
pub struct Node<St: Store> {
    core: Shared,
    /// The Interaction Model engine, with the data model.
    pub engine: Engine<ExchangeHandle, SessionHandle>,
    sessions: SessionManager,
    mdns: Option<Mdns>,
    store: St,
    port: u16,
    flow: CommissioningFlow,
    lock_or_barrier: bool,
    /// The PASE session established in the open window, which holds off
    /// any other (CORE-5.5-006).
    pase: Option<SessionHandle>,
    event_number: u64,
    dirty: bool,
    /// When the next timed change of an action is due (9.14.6).
    actions_due: Option<Instant>,
    /// Endpoint addresses of exposed entities (9.2.10).
    allocation: Allocation,
    /// Entities exposed before the restart and not exposed again yet.
    returning: BTreeSet<Vec<u8>>,
    /// Non-volatile cluster data of application endpoints (7.12.1), kept
    /// for endpoints not exposed now too.
    clusters: BTreeMap<(u16, u32), Value>,
    /// Keys the UniqueIDs the node generates for bridged devices
    /// (9.13.5.3); a new one at each factory reset.
    entity_secret: [u8; 16],
    /// The root endpoint's digest at this start.
    root_digest: [u8; 32],
    drbg: Drbg,
    /// IM messages sent and received since start-up, and subscriptions
    /// established (11.12.5.7).
    im_sent: u32,
    im_received: u32,
    subscriptions_established: u32,
    /// Delivery outcomes by fabric index and peer Node ID.
    delivery: BTreeMap<(u8, u64), PeerDelivery>,
    /// Exchanges whose pending reliable message is a Report Data.
    reports_pending: BTreeSet<ExchangeHandle>,
    /// When a held-back Power Source change is due to be reported.
    power_due: Option<Instant>,
    /// When an application cluster next has something to do.
    app_due: Option<Instant>,
    /// The platform's wall clock (App 4.3.4.2).
    clock: Option<app::WallClock>,
    /// The Primary Device Type, when the configuration names it.
    primary_device_type: Option<u32>,
    /// Effects for the application, by endpoint.
    effects: Vec<(u16, app::Effect)>,
    /// Commands handed to the application and not yet taken.
    commands: Vec<(u16, app::DeviceCommand)>,
    /// The responses of commands taken and not yet completed, by ticket.
    /// Commands handed to the application, by ticket: the response on
    /// success, and where and how to undo the command on failure.
    #[allow(clippy::type_complexity)]
    awaiting: BTreeMap<
        u32,
        (
            weft_im::engine::model::Invoked,
            Option<(u16, u32, u32, (Value, Value))>,
        ),
    >,
}

fn now_event(
    engine: &Engine<ExchangeHandle, SessionHandle>,
    now: Instant,
    event: u32,
    priority: Priority,
    data: Value,
) -> NewEvent {
    NewEvent {
        priority,
        endpoint: clusters::ROOT,
        cluster: bi::ID,
        event,
        timestamp: engine.timestamp(now),
        fabric: None,
        data,
    }
}

impl<St: Store> Node<St> {
    /// Boots a node from its factory data and whatever `store` holds.
    /// StartUp is the first event it records (CORE-11.1.6.1-002). An
    /// uncommissioned Standard Commissioning Flow device opens its
    /// commissioning window and announces (CORE-5.7.1-002); any other
    /// waits for the user (CORE-5.7.2-002).
    pub fn new(
        factory: FactoryData,
        cfg: Config,
        mut store: St,
        host: Option<MdnsHost>,
        now: Instant,
    ) -> Result<Self, StartError> {
        // CapabilityMinima is a promise the engine has to keep (2.11.2).
        let m = &cfg.root.minima;
        if !cfg.engine.valid()
            || cfg.engine.subscriptions_per_fabric < usize::from(m.subscriptions_per_fabric)
            || cfg.engine.paths_per_subscription < usize::from(m.subscribe_paths)
            || !cfg.group_limits.valid()
        {
            return Err(StartError::Limits);
        }
        let flow = factory.commissioning.flow;
        let mut core = NodeCore::new(
            factory.info,
            factory.attestation,
            factory.commissioning,
            cfg.terms
                .map(|(version, required)| Terms::new(version, required)),
            now,
        )
        .map_err(StartError::Config)?;
        core.groups = crate::groups::GroupStore::new(cfg.group_limits);
        core.diagnostics.config = cfg.root.diagnostics.clone();
        core.diagnostics.matter_interface = cfg.root.interface.clone();
        core.localization_config = cfg.root.localization.clone();
        core.localization = crate::diagnostics::Localization::defaults(&cfg.root.localization);
        let state = match store.load().map_err(StartError::Io)? {
            Some(r) => decode_state(&r).map_err(StartError::Corrupt)?,
            None => State::default(),
        };
        if let Some(r) = &state.core {
            core.restore(r).map_err(StartError::Corrupt)?;
            // A start with saved state is a reboot (11.12.6.2).
            core.diagnostics.reboot_count = core.diagnostics.reboot_count.saturating_add(1);
        }
        let boot_reason = cfg.root.diagnostics.boot_reason;
        let mut drbg = Drbg::new(b"weft-node runtime");
        let software_version = core.info.software_version;
        let core: Shared = Arc::new(Mutex::new(core));

        // The data model: endpoint 0.
        let mut model = DataModel::default();
        // CORE-2.10-001, -002; the Root Node device type uses the
        // full-family pattern (DEV 2.1.7).
        let mut ep0 = Endpoint {
            device_types: vec![ROOT_NODE_DEVICE_TYPE],
            full_family: true,
            ..Default::default()
        };
        // The Auxiliary feature: Groupcast generates AuxiliaryACL entries
        // (9.10.4.3, 11.27.10).
        let acl_features = access_control::feature::AUXILIARY
            | if cfg.acl_extension {
                access_control::feature::EXTENSION
            } else {
                0
            };
        let ac = ClusterInstance::new(
            &access_control::DEF,
            &InstanceConfig {
                feature_map: acl_features,
                ..Default::default()
            },
            0,
        )
        .map_err(StartError::Cluster)?;
        ep0.clusters.insert(
            access_control::ID,
            Cluster {
                instance: ac,
                server: None,
            },
        );
        for (id, cl) in root_clusters(&core, &cfg.root, || 0).map_err(StartError::Cluster)? {
            ep0.clusters.insert(id, cl);
        }
        descriptor::install(&mut ep0, 0).map_err(StartError::Cluster)?;
        // CORE-9.2.11-002: a firmware update that changed what the root
        // endpoint offers is a configuration change.
        let root_digest = endpoints::digest(&ep0);
        let mut configuration_version = state.configuration_version.max(1);
        if state.root_digest.is_some_and(|d| d != root_digest) {
            configuration_version = configuration_version.wrapping_add(1);
        }
        model.endpoints.insert(clusters::ROOT, ep0);
        model.publish(|| {
            let mut b = [0u8; 4];
            drbg.generate(&mut b, &[]);
            u32::from_le_bytes(b)
        });
        model.configuration_version = configuration_version;
        clusters::lock(&core).configuration_version = model.configuration_version;

        let mut acl = AccessControlCluster::new(cfg.acl_limits, acl_features);
        acl.state.auxiliary_feature = true;
        acl.state.acl = state.acl;
        acl.extensions = state.extensions;
        let (log, reserved) = EventLog::new(state.event_number, cfg.event_step, cfg.event_capacity);
        let engine = Engine::new(model, acl, log, cfg.engine, now);

        let mut layer = MessageLayer::new(Drbg::new(b"weft-node message layer"));
        layer.register_protocol(ProtocolId::INTERACTION_MODEL);
        let local = SessionParameters::local();
        let mrp = local.mrp;
        let sessions = SessionManager::new(layer, local);

        let mdns = host.map(|h| {
            let (vendor_id, product_id) = {
                let c = clusters::lock(&core);
                (c.info.vendor_id, c.info.product_id)
            };
            Mdns {
                responder: Responder::new(h.host, h.addresses, now, Drbg::new(b"weft-node mdns")),
                identity: CommissionableIdentity {
                    vendor_product: Some(VendorProduct {
                        vendor_id,
                        product_id: Some(product_id),
                    }),
                    device_type: cfg.device_type,
                    common: CommonTxt::from_mrp(&mrp),
                    ..Default::default()
                },
                advertiser: None,
                commissionable: None,
                operational: BTreeMap::new(),
                next_change: None,
            }
        });

        let mut node = Self {
            core,
            engine,
            sessions,
            mdns,
            store,
            port: cfg.port,
            flow,
            lock_or_barrier: cfg.lock_or_barrier,
            pase: None,
            event_number: reserved,
            dirty: true,
            actions_due: None,
            returning: state
                .allocation
                .entities
                .iter()
                .filter(|(_, e)| e.live)
                .map(|(k, _)| k.clone())
                .collect(),
            allocation: state.allocation,
            clusters: state.clusters,
            root_digest,
            entity_secret: match state.entity_secret {
                Some(k) => k,
                None => {
                    let mut k = [0u8; 16];
                    drbg.generate(&mut k, &[]);
                    k
                }
            },
            drbg,
            im_sent: 0,
            im_received: 0,
            subscriptions_established: 0,
            delivery: BTreeMap::new(),
            reports_pending: BTreeSet::new(),
            power_due: None,
            app_due: None,
            clock: None,
            primary_device_type: cfg.device_type,
            effects: Vec::new(),
            commands: Vec::new(),
            awaiting: BTreeMap::new(),
        };
        // 7.14.1.1: the reservation is stored before any number is used.
        node.save().map_err(StartError::Io)?;
        node.engine.emit(now_event(
            &node.engine,
            now,
            bi::event::START_UP,
            Priority::Critical,
            bi::start_up_data(software_version),
        ));
        // 11.12.8.4.
        let ts = node.engine.timestamp(now);
        node.engine
            .emit(clusters::general_diagnostics::boot_reason_event(
                boot_reason,
                ts,
            ));
        node.core().diagnostics.refresh_interfaces();
        node.fabrics_changed(now);
        node.groups_changed(now, false);
        let commissioned = !node.core().fabrics.is_empty();
        if weft_dnssd::advertise::announces_at_power_on(
            dnssd_flow(flow),
            commissioned,
            node.lock_or_barrier,
        ) {
            node.core().open_initial_window();
        }
        node.pump(now).map_err(StartError::Io)?;
        Ok(node)
    }

    /// The node core.
    pub fn core(&self) -> std::sync::MutexGuard<'_, NodeCore> {
        clusters::lock(&self.core)
    }

    /// A Groups cluster (App 1.3) for an endpoint the application
    /// exposes, sharing the node's group state; `names` is the GroupNames
    /// feature and `identifying` tells whether the endpoint identifies.
    pub fn groups_cluster(
        &self,
        names: bool,
        identifying: clusters::groups::Identifying,
    ) -> weft_im::engine::model::Cluster {
        clusters::groups::cluster(self.core.clone(), names, identifying)
            .expect("the Groups definition takes its own configuration")
    }

    /// The session manager.
    pub fn sessions(&mut self) -> &mut SessionManager {
        &mut self.sessions
    }

    /// The Device Commissioning Flow.
    pub fn flow(&self) -> CommissioningFlow {
        self.flow
    }

    /// The services published over DNS-SD, probing ones included.
    pub fn advertised(&self) -> Vec<ServiceSpec> {
        self.mdns
            .as_ref()
            .map(|m| m.responder.services().cloned().collect())
            .unwrap_or_default()
    }

    // ----- inputs -----------------------------------------------------

    /// A Matter datagram arrived.
    pub fn receive(&mut self, data: &[u8], from: SocketAddr, now: Instant) -> io::Result<()> {
        self.receive_at(data, from, None, now)
    }

    /// A Matter datagram arrived, sent to `to` when the socket tells it.
    pub fn receive_at(
        &mut self,
        data: &[u8],
        from: SocketAddr,
        to: Option<std::net::IpAddr>,
        now: Instant,
    ) -> io::Result<()> {
        self.sessions.receive_at(data, from, to, now);
        self.pump(now)
    }

    /// A Multicast DNS datagram arrived.
    pub fn receive_mdns(&mut self, data: &[u8], from: SocketAddr, now: Instant) -> io::Result<()> {
        if let Some(m) = &mut self.mdns {
            m.responder.receive(data, from, now);
        }
        self.pump(now)
    }

    /// When [`Self::handle_timeout`] is next due.
    pub fn poll_timeout(&self) -> Option<Instant> {
        let core = self.core().poll_timeout();
        let mdns = self.mdns.as_ref().and_then(|m| {
            [m.responder.poll_timeout(), m.next_change]
                .into_iter()
                .flatten()
                .min()
        });
        [
            self.sessions.poll_timeout(),
            self.engine.poll_timeout(),
            core,
            mdns,
            self.actions_due,
            self.power_due,
            self.app_due,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Runs what is due at `now`.
    pub fn handle_timeout(&mut self, now: Instant) -> io::Result<()> {
        self.sessions.handle_timeout(now);
        self.core().handle_timeout(now);
        if self.power_due.is_some_and(|d| d <= now) {
            self.report_power_due(now);
        }
        self.refresh_load();
        let mut t = Glue {
            sessions: &mut self.sessions,
            now,
            sent: &mut self.im_sent,
            reports: &mut self.reports_pending,
        };
        self.engine.handle_timeout(&mut t, now);
        if let Some(m) = &mut self.mdns {
            m.responder.handle_timeout(now);
        }
        if self.actions_due.is_some_and(|d| d <= now) {
            self.run_actions(now);
        }
        if self.app_due.is_some_and(|d| d <= now) {
            let ms = self.ms(now);
            for (_, d) in self.devices() {
                app::lock(&d).tick(ms);
            }
        }
        self.pump(now)
    }

    fn ms(&self, now: Instant) -> u64 {
        match self.engine.timestamp(now) {
            Timestamp::System(ms) | Timestamp::Posix(ms) => ms,
        }
    }

    /// The application devices of the endpoints, by endpoint.
    fn devices(&mut self) -> Vec<(u16, app::SharedDevice)> {
        let mut out = Vec::new();
        for (&n, e) in self.engine.model.endpoints.iter_mut() {
            if let Some(d) = device_of(e) {
                out.push((n, d));
            }
        }
        out
    }

    /// Takes what the application devices did: effects for the
    /// application, changes and events for the engine, and when they are
    /// next due.
    fn pump_devices(&mut self, now: Instant) {
        let ms = self.ms(now);
        let removals = std::mem::take(&mut self.core().scene_removals);
        let mut due = None::<u64>;
        for (n, d) in self.devices() {
            let mut d = app::lock(&d);
            for (fabric, ep, group) in &removals {
                if *ep == n {
                    d.groups_removed(*fabric, *group);
                }
            }
            let out = d.take_out(ms);
            due = [due, d.next_due()].into_iter().flatten().min();
            drop(d);
            let changed: Vec<_> = out.changed.into_iter().map(|(c, a)| (n, c, a)).collect();
            self.engine.changed_all(&changed);
            for (c, e, p, data) in out.events {
                let mut ev = self.event_at(n, c, e, p, data, now);
                ev.fabric = app::event_fabric(&ev.data);
                // A switch's presses go to subscribers without delay (DEV
                // 6.6.4.1), so they trigger a report as an urgent path
                // would; Core 8.5 lets queued events go at any report.
                // A smoke or CO alarm's events are life safety alerts, and
                // go out at once the same way.
                if c == crate::app::switch::ID || c == crate::app::smoke_co_alarm::ID {
                    self.engine.emit_urgent(ev);
                } else {
                    self.engine.emit(ev);
                }
            }
            self.effects.extend(out.effects.into_iter().map(|e| (n, e)));
            for c in out.commands {
                if c.ticket != 0 {
                    let undo = c.undo.clone().map(|u| (n, c.cluster, c.command, u));
                    self.awaiting.insert(c.ticket, (c.response.clone(), undo));
                }
                self.commands.push((n, c));
            }
            if out.persist {
                self.dirty = true;
            }
        }
        self.app_due = due.map(|d| now + std::time::Duration::from_millis(d.saturating_sub(ms)));
    }

    /// Makes the timed changes of actions that are due (9.14.6).
    fn run_actions(&mut self, now: Instant) {
        let ms = match self.engine.timestamp(now) {
            Timestamp::System(ms) | Timestamp::Posix(ms) => ms,
        };
        let mut events = Vec::new();
        let mut changed = Vec::new();
        for (&n, e) in self.engine.model.endpoints.iter_mut() {
            if let Some(a) = actions_of(e) {
                let (fired, due) = a.run_due(ms);
                if fired {
                    changed.push((n, act::ID, act::attr::ACTION_LIST));
                }
                events.extend(due.into_iter().map(|ev| (n, ev)));
            }
        }
        self.engine.changed_all(&changed);
        for (n, ev) in events {
            let e = self.event_at(n, act::ID, ev.event, Priority::Info, ev.data, now);
            self.engine.emit(e);
        }
    }

    /// Recomputes when the next timed change of an action is due.
    fn schedule_actions(&mut self, now: Instant) {
        let ms = match self.engine.timestamp(now) {
            Timestamp::System(ms) | Timestamp::Posix(ms) => ms,
        };
        let next = self
            .engine
            .model
            .endpoints
            .values_mut()
            .filter_map(|e| actions_of(e).and_then(|a| a.next_due()))
            .min();
        self.actions_due =
            next.map(|d| now + std::time::Duration::from_millis(d.saturating_sub(ms)));
    }

    /// The next Matter datagram to send.
    pub fn poll_transmit(&mut self) -> Option<weft_message::Transmit> {
        self.sessions.poll_transmit()
    }

    /// The next Multicast DNS datagram to send.
    pub fn poll_mdns_transmit(&mut self) -> Option<weft_dnssd::Transmit> {
        self.mdns.as_mut().and_then(|m| m.responder.poll_transmit())
    }

    /// The user asked the device to enter Commissioning Mode, as a
    /// User-Intent Commissioning Flow device needs before it announces
    /// (5.7.2): the device's own passcode and discriminator, for the
    /// announcement duration. Refused while a window is open or a
    /// fail-safe is armed.
    pub fn open_window_by_user(&mut self, now: Instant) -> io::Result<bool> {
        let opened = {
            let mut c = self.core();
            c.set_now(now);
            if c.window().is_some() || c.fail_safe_armed() {
                false
            } else {
                c.open_initial_window();
                true
            }
        };
        self.pump(now)?;
        Ok(opened)
    }

    /// Factory Data Reset.
    pub fn factory_reset(&mut self, now: Instant) -> io::Result<()> {
        {
            let mut c = self.core();
            c.set_now(now);
            c.factory_reset();
        }
        // 9.13.5.3: the UniqueIDs generated for bridged devices change.
        self.drbg.generate(&mut self.entity_secret, &[]);
        let exposed: Vec<(Vec<u8>, u16)> = self
            .allocation
            .entities
            .iter()
            .filter(|(_, e)| e.live)
            .map(|(k, e)| (k.clone(), e.endpoint))
            .collect();
        for (k, n) in exposed {
            let id = self.generated_unique_id(&k);
            if let Some(b) = self.engine.model.endpoints.get_mut(&n).and_then(bridged_of)
                && !b.has_unique_id()
                && b.set_generated_unique_id(id)
            {
                self.engine
                    .changed(n, bridged_device::ID, bridged_device::attr::UNIQUE_ID);
            }
        }
        self.dirty = true;
        self.pump(now)
    }

    /// An orderly shutdown begins: ShutDown is recorded as the last event
    /// (CORE-11.1.6.2-001, -002) and reported to subscribers urgently, on
    /// a best-effort basis (CORE-11.1.6.2-003): the reports due go out
    /// now, and nothing waits for their acknowledgement.
    pub fn shut_down(&mut self, now: Instant) -> io::Result<()> {
        let e = now_event(
            &self.engine,
            now,
            bi::event::SHUT_DOWN,
            Priority::Critical,
            Value::Structure(vec![]),
        );
        self.engine.emit_urgent(e);
        let mut t = Glue {
            sessions: &mut self.sessions,
            now,
            sent: &mut self.im_sent,
            reports: &mut self.reports_pending,
        };
        self.engine.handle_timeout(&mut t, now);
        self.pump(now)
    }

    // ----- exposed entities (9.2.10) -----------------------------------

    /// Exposes an entity on an endpoint of its own, and returns the
    /// endpoint's address: the one the entity had before, or else a new one
    /// above every address ever used (CORE-9.2.10-001..003). `key`
    /// identifies the entity for the application, stably across restarts.
    /// The endpoint comes with its server clusters; the Descriptor is added
    /// here, and each cluster gets a random initial data version. Exposing
    /// is a Node Configuration Change (CORE-9.2.11-001, CORE-7.7.2-005),
    /// except when an entity exposed before a restart returns unchanged.
    pub fn expose(
        &mut self,
        key: &[u8],
        mut endpoint: Endpoint,
        now: Instant,
    ) -> Result<u16, ExposeError> {
        if self
            .allocation
            .entities
            .get(key)
            .is_some_and(|e| e.live && self.engine.model.endpoints.contains_key(&e.endpoint))
        {
            return Err(ExposeError::AlreadyExposed);
        }
        descriptor::install(&mut endpoint, 0).map_err(ExposeError::Cluster)?;
        if endpoint.clusters.contains_key(&clusters::groups::ID) {
            // AddGroupIfIdentifying needs the endpoint's Identify server
            // (App 1.3.7.6).
            if !endpoint.clusters.contains_key(&IDENTIFY) {
                return Err(ExposeError::GroupsWithoutIdentify);
            }
            if 4 * (self.groups_instances() + 1) > self.core().groups.limits.per_fabric() {
                return Err(ExposeError::GroupCapacity);
            }
        }
        // CORE-9.12.2.3-005, and the SHOULD of CORE-11.7.5-001 for any
        // endpoint: a power source is the Power Source device type's.
        if endpoint.clusters.contains_key(&power_source::ID)
            && !endpoint
                .device_types
                .iter()
                .any(|(t, _)| *t == power_source::DEVICE_TYPE)
        {
            return Err(ExposeError::PowerSourceWithoutDeviceType);
        }
        crate::bridge::check(&self.engine.model, &endpoint).map_err(ExposeError::Bridge)?;
        let generated = self.generated_unique_id(key);
        if let Some(b) = bridged_of(&mut endpoint)
            && !b.has_unique_id()
        {
            b.set_generated_unique_id(generated);
        }
        for c in endpoint.clusters.values_mut() {
            c.instance.data_version = self.random_u32();
        }
        let digest = endpoints::digest(&endpoint);
        let mut trial = self.allocation.clone();
        let number = trial.address(key).ok_or(ExposeError::NoAddress)?;
        let node = crate::device_types::node_conditions(&self.engine.model, &NODE_PROTOCOLS);
        let mut violations =
            crate::device_types::check(&self.engine.model, number, &endpoint, &node);
        if let Some(p) = self.primary_device_type {
            violations.extend(crate::device_types::check_primary(p, &endpoint));
        }
        if !violations.is_empty() {
            return Err(ExposeError::DeviceType(violations));
        }
        // 7.12.1: the endpoint's non-volatile data comes back. Data its
        // clusters no longer take is dropped.
        for (&c, cl) in endpoint.clusters.iter_mut() {
            if let (Some(v), Some(s)) = (self.clusters.get(&(number, c)), cl.server.as_deref_mut())
                && s.restore(v).is_err()
            {
                self.clusters.remove(&(number, c));
            }
        }
        let known = self.allocation.entities.get(key).map(|e| e.digest);
        // 9.13.5.4: an entity back with other endpoints has a new
        // configuration.
        if known.is_some_and(|d| d != digest)
            && let Some(b) = bridged_of(&mut endpoint)
        {
            b.bump_configuration_version();
        }
        let returning = self.returning.contains(key) && known == Some(digest);
        if self.returning.contains(key)
            && let Some(d) = device_of(&mut endpoint)
        {
            let mut d = app::lock(&d);
            if d.power_up == app::PowerUp::WithNode {
                let ms = self.ms(now);
                d.powered_up(ms);
            }
        }
        self.engine
            .add_endpoint(number, endpoint, !returning)
            .map_err(ExposeError::Composition)?;
        self.allocation = trial;
        self.returning.remove(key);
        self.allocation.entities.insert(
            key.to_vec(),
            Exposed {
                endpoint: number,
                digest,
                live: true,
            },
        );
        self.dirty = true;
        self.pump(now).map_err(ExposeError::Io)?;
        Ok(number)
    }

    /// The parts the device types of an exposed entity's endpoint need
    /// below it, such as the Electrical Sensor of an Electrical Meter (DEV
    /// 14.8.3): what is missing. Parts are exposed after the endpoint they
    /// belong to, so the application asks once it has exposed them all.
    pub fn check_parts(
        &self,
        key: &[u8],
    ) -> Result<Vec<crate::device_types::Violation>, ExposeError> {
        let n = self.entity(key)?;
        let node = crate::device_types::node_conditions(&self.engine.model, &NODE_PROTOCOLS);
        Ok(crate::device_types::check_parts(
            &self.engine.model,
            n,
            &node,
        ))
    }

    /// Withdraws an exposed entity: its endpoint goes away, a Node
    /// Configuration Change. The address stays the entity's, and no other
    /// entity gets it (CORE-9.2.10-003). Endpoints below it go first.
    pub fn withdraw(&mut self, key: &[u8], now: Instant) -> Result<Endpoint, ExposeError> {
        let n = match self.allocation.entities.get(key) {
            Some(e) if e.live => e.endpoint,
            _ => return Err(ExposeError::NotExposed),
        };
        let e = self
            .engine
            .remove_endpoint(n)
            .map_err(ExposeError::Composition)?;
        if let Some(x) = self.allocation.entities.get_mut(key) {
            x.live = false;
        }
        self.dirty = true;
        self.pump(now).map_err(ExposeError::Io)?;
        Ok(e)
    }

    /// Forgets an entity that is not exposed: should it come back, it is a
    /// new one, with a new address. The address itself is never reused
    /// (CORE-9.2.10-002), short of the wrap-around.
    pub fn forget(&mut self, key: &[u8], now: Instant) -> Result<(), ExposeError> {
        match self.allocation.entities.get(key) {
            Some(e) if e.live => return Err(ExposeError::AlreadyExposed),
            Some(e) => {
                let n = e.endpoint;
                self.allocation.entities.remove(key);
                self.clusters.retain(|(e, _), _| *e != n);
                // The endpoint is gone for good: so are its memberships.
                let mut c = self.core();
                if c.groups.remove_endpoint(n) {
                    c.groups_changed(None);
                }
            }
            None => return Err(ExposeError::NotExposed),
        }
        self.dirty = true;
        self.pump(now).map_err(ExposeError::Io)
    }

    /// The application has exposed again every entity it still has after
    /// a restart. Entities exposed before it and not now are gone: their
    /// absence is a Node Configuration Change (CORE-9.2.11-001).
    pub fn exposure_restored(&mut self, now: Instant) -> io::Result<()> {
        let gone = std::mem::take(&mut self.returning);
        if gone.is_empty() {
            return Ok(());
        }
        for k in gone {
            if let Some(e) = self.allocation.entities.get_mut(&k) {
                e.live = false;
            }
        }
        self.engine.composition_changed(&[]);
        self.dirty = true;
        self.pump(now)
    }

    /// The endpoint address of an entity, exposed or not.
    pub fn endpoint_of(&self, key: &[u8]) -> Option<u16> {
        self.allocation.entities.get(key).map(|e| e.endpoint)
    }

    /// The UniqueID the node generates for an entity that brings none of
    /// its own (9.13.5.3): keyed by a secret that a factory reset replaces,
    /// so it reveals nothing of `key` and changes with the reset.
    fn generated_unique_id(&self, key: &[u8]) -> String {
        let mut m = b"weft bridged UniqueID".to_vec();
        m.extend_from_slice(key);
        let h = weft_crypto::hmac(&self.entity_secret, &m);
        h[..16].iter().map(|b| format!("{b:02X}")).collect()
    }

    fn entity(&self, key: &[u8]) -> Result<u16, ExposeError> {
        match self.allocation.entities.get(key) {
            Some(e) if e.live && self.engine.model.endpoints.contains_key(&e.endpoint) => {
                Ok(e.endpoint)
            }
            _ => Err(ExposeError::NotExposed),
        }
    }

    fn bridged(&mut self, key: &[u8]) -> Result<(u16, &mut BridgedDevice), ExposeError> {
        let n = self.entity(key)?;
        let e = self
            .engine
            .model
            .endpoints
            .get_mut(&n)
            .ok_or(ExposeError::NotExposed)?;
        Ok((n, bridged_of(e).ok_or(ExposeError::NotBridged)?))
    }

    fn event_at(
        &self,
        endpoint: u16,
        cluster: u32,
        event: u32,
        priority: Priority,
        data: Value,
        now: Instant,
    ) -> NewEvent {
        NewEvent {
            priority,
            endpoint,
            cluster,
            event,
            timestamp: self.engine.timestamp(now),
            fabric: None,
            data,
        }
    }

    /// Attributes of an exposed entity's cluster changed: data versions
    /// move and subscribers hear of it (CORE-7.10.3-004, CORE-8.5-004).
    pub fn attributes_changed(
        &mut self,
        key: &[u8],
        cluster: u32,
        attributes: &[u32],
        now: Instant,
    ) -> Result<(), ExposeError> {
        let n = self.entity(key)?;
        let all: Vec<_> = attributes.iter().map(|&a| (n, cluster, a)).collect();
        self.engine.changed_all(&all);
        self.pump(now).map_err(ExposeError::Io)
    }

    /// Records an event of an exposed entity's cluster; its event number,
    /// or `None` when the log had no room for it.
    pub fn emit_event(
        &mut self,
        key: &[u8],
        cluster: u32,
        event: u32,
        priority: Priority,
        data: Value,
        now: Instant,
    ) -> Result<Option<u64>, ExposeError> {
        let n = self.entity(key)?;
        let e = self.event_at(n, cluster, event, priority, data, now);
        let number = self.engine.emit(e);
        self.pump(now).map_err(ExposeError::Io)?;
        Ok(number)
    }

    /// The bridge found a bridged device reachable or not: Reachable
    /// follows, with a ReachableChanged event when it changed (9.13.5.2,
    /// 9.13.7.2).
    pub fn set_reachable(
        &mut self,
        key: &[u8],
        reachable: bool,
        now: Instant,
    ) -> Result<(), ExposeError> {
        let (n, b) = self.bridged(key)?;
        if !b.set_reachable(reachable) {
            return Ok(());
        }
        self.engine
            .changed(n, bridged_device::ID, bridged_device::attr::REACHABLE);
        let e = self.event_at(
            n,
            bridged_device::ID,
            bridged_device::event::REACHABLE_CHANGED,
            Priority::Info,
            bridged_device::reachable_changed(reachable),
            now,
        );
        self.engine.emit(e);
        self.pump(now).map_err(ExposeError::Io)
    }

    /// The bridge learnt a new name for a bridged device whose NodeLabel
    /// it exposes.
    pub fn set_bridged_node_label(
        &mut self,
        key: &[u8],
        label: &str,
        now: Instant,
    ) -> Result<(), ExposeError> {
        let (n, b) = self.bridged(key)?;
        match b.set_node_label(label) {
            None => Err(ExposeError::NotBridged),
            Some(false) => Ok(()),
            Some(true) => {
                self.engine
                    .changed(n, bridged_device::ID, bridged_device::attr::NODE_LABEL);
                self.pump(now).map_err(ExposeError::Io)
            }
        }
    }

    /// The bridge deems a change on a bridged device a change of its
    /// configuration: the device's ConfigurationVersion and the node's
    /// increase, in one report (9.13.5.4, 9.2.11).
    pub fn bridged_configuration_changed(
        &mut self,
        key: &[u8],
        now: Instant,
    ) -> Result<(), ExposeError> {
        let (n, b) = self.bridged(key)?;
        if !b.bump_configuration_version() {
            return Err(ExposeError::NotBridged);
        }
        self.engine.changed(
            n,
            bridged_device::ID,
            bridged_device::attr::CONFIGURATION_VERSION,
        );
        self.engine.composition_changed(&[]);
        self.dirty = true;
        self.pump(now).map_err(ExposeError::Io)
    }

    /// The bridged device left its non-Matter network: the Leave event
    /// (9.13.7.1). Withdrawing its endpoints is the application's to do.
    pub fn bridged_left(&mut self, key: &[u8], now: Instant) -> Result<(), ExposeError> {
        let (n, _) = self.bridged(key)?;
        let e = self.event_at(
            n,
            bridged_device::ID,
            bridged_device::event::LEAVE,
            Priority::Info,
            Value::Structure(vec![]),
            now,
        );
        self.engine.emit(e);
        self.pump(now).map_err(ExposeError::Io)
    }

    /// The StayActiveDuration a client asked for with KeepActive, while
    /// the request is pending (9.13.6.1): the bridge keeps the device
    /// awake that long when it is next active.
    pub fn keep_active_request(
        &mut self,
        key: &[u8],
        now: Instant,
    ) -> Result<Option<u32>, ExposeError> {
        let t = self.engine.timestamp(now);
        let (_, b) = self.bridged(key)?;
        Ok(b.pending_stay_active(t))
    }

    /// The bridged device became active. With a KeepActive request
    /// pending, the request is done and ActiveChanged reports the time the
    /// device will stay active (9.13.7.3); returns whether one was.
    pub fn bridged_active(
        &mut self,
        key: &[u8],
        promised_active_duration: u32,
        now: Instant,
    ) -> Result<bool, ExposeError> {
        let t = self.engine.timestamp(now);
        let (n, b) = self.bridged(key)?;
        if !b.take_pending(t) {
            return Ok(false);
        }
        let e = self.event_at(
            n,
            bridged_device::ID,
            bridged_device::event::ACTIVE_CHANGED,
            Priority::Info,
            bridged_device::active_changed(promised_active_duration),
            now,
        );
        self.engine.emit(e);
        self.pump(now).map_err(ExposeError::Io)?;
        Ok(true)
    }

    fn actions(&mut self, key: &[u8]) -> Result<(u16, &mut Actions), ExposeError> {
        let n = self.entity(key)?;
        let e = self
            .engine
            .model
            .endpoints
            .get_mut(&n)
            .ok_or(ExposeError::NotExposed)?;
        Ok((n, actions_of(e).ok_or(ExposeError::NoAction)?))
    }

    /// What clients asked of the actions of every exposed endpoint, and
    /// the timed changes the node made, for the application to carry out
    /// (9.14.6): each with the endpoint of its Actions cluster.
    pub fn take_action_requests(&mut self) -> Vec<(u16, act::ActionRequest)> {
        let mut out = Vec::new();
        for (&n, e) in self.engine.model.endpoints.iter_mut() {
            if let Some(a) = actions_of(e) {
                out.extend(a.take_requests().into_iter().map(|r| (n, r)));
            }
        }
        out
    }

    /// The application changed its actions or endpoint lists (9.14.5): an
    /// action the cluster already has keeps its state.
    pub fn set_actions(
        &mut self,
        key: &[u8],
        actions: Vec<act::ActionDef>,
        endpoint_lists: Vec<act::EndpointList>,
        now: Instant,
    ) -> Result<(), ExposeError> {
        let (n, a) = self.actions(key)?;
        a.set(actions, endpoint_lists)
            .map_err(ExposeError::Actions)?;
        self.engine.changed_all(&[
            (n, act::ID, act::attr::ACTION_LIST),
            (n, act::ID, act::attr::ENDPOINT_LISTS),
        ]);
        self.pump(now).map_err(ExposeError::Io)
    }

    /// The application moved an action to another state, such as an
    /// automation that ran or a sequence that ended; a timed change still
    /// to come is cancelled. StateChanged follows for a client that gave
    /// an InvokeID (9.14.7.1).
    pub fn set_action_state(
        &mut self,
        key: &[u8],
        action: u16,
        state: ActionState,
        now: Instant,
    ) -> Result<(), ExposeError> {
        let (n, a) = self.actions(key)?;
        let before = a.state(action).ok_or(ExposeError::NoAction)?;
        let ev = a.set_state(action, state).ok_or(ExposeError::NoAction)?;
        if before != state {
            self.engine.changed(n, act::ID, act::attr::ACTION_LIST);
        }
        if let Some(ev) = ev {
            let e = self.event_at(n, act::ID, ev.event, Priority::Info, ev.data, now);
            self.engine.emit(e);
        }
        self.pump(now).map_err(ExposeError::Io)
    }

    /// An action could not run as planned, and is now in `state`:
    /// ActionFailed for a client that gave an InvokeID (9.14.7.2), then
    /// StateChanged if the state changed.
    pub fn action_failed(
        &mut self,
        key: &[u8],
        action: u16,
        state: ActionState,
        error: ActionError,
        now: Instant,
    ) -> Result<(), ExposeError> {
        let (n, a) = self.actions(key)?;
        let before = a.state(action).ok_or(ExposeError::NoAction)?;
        let evs = a
            .failed(action, state, error)
            .ok_or(ExposeError::NoAction)?;
        if before != state {
            self.engine.changed(n, act::ID, act::attr::ACTION_LIST);
        }
        for ev in evs {
            let e = self.event_at(n, act::ID, ev.event, Priority::Info, ev.data, now);
            self.engine.emit(e);
        }
        self.pump(now).map_err(ExposeError::Io)
    }

    // ----- diagnostics (11.12, 11.13, 11.16) ------------------------------

    /// The platform the diagnostics clusters read from; its network
    /// interfaces are read at once.
    pub fn set_platform(&mut self, platform: Box<dyn Platform>, now: Instant) -> io::Result<()> {
        self.core().diagnostics.platform = platform;
        self.network_interfaces_changed(now)
    }

    /// The platform's network interfaces may have changed: they are read
    /// again, and NetworkInterfaces is reported when they did.
    pub fn network_interfaces_changed(&mut self, now: Instant) -> io::Result<()> {
        if self.core().diagnostics.refresh_interfaces() {
            self.engine
                .changed(clusters::ROOT, gd::ID, gd::attr::NETWORK_INTERFACES);
        }
        self.pump(now)
    }

    /// The faults of a kind the node detects now (11.12.6.6 to 11.12.6.8):
    /// on a change, the attribute is reported and the change event
    /// recorded (11.12.8.1 to 11.12.8.3). Values outside the enumeration
    /// and repeats are dropped.
    pub fn set_faults(&mut self, kind: FaultKind, current: &[u8], now: Instant) -> io::Result<()> {
        let change = {
            let mut c = self.core();
            c.diagnostics
                .faults
                .set(kind, current)
                .map(|prev| (c.diagnostics.faults.of(kind).to_vec(), prev))
        };
        if let Some((cur, prev)) = change {
            self.engine
                .changed(clusters::ROOT, gd::ID, gd::fault_attribute(kind));
            let ts = self.engine.timestamp(now);
            self.engine.emit(gd::fault_event(kind, &cur, &prev, ts));
        }
        self.pump(now)
    }

    /// A software fault occurred: the SoftwareFault event (11.13.8.1), when
    /// the node has Software Diagnostics. Its event number, if recorded.
    pub fn software_fault(
        &mut self,
        fault: &clusters::software_diagnostics::SoftwareFault,
        now: Instant,
    ) -> io::Result<Option<u64>> {
        let present = self
            .engine
            .model
            .cluster(clusters::ROOT, clusters::software_diagnostics::ID)
            .is_some();
        let n = if present {
            let ts = self.engine.timestamp(now);
            self.engine
                .emit(clusters::software_diagnostics::fault_event(fault, ts))
        } else {
            None
        };
        self.pump(now)?;
        Ok(n)
    }

    /// The test event triggers clients invoked (11.12.7.1), for the
    /// application to carry out. Whatever they do must not outlast the
    /// removal of the last fabric (CORE-11.12.7.1-002).
    pub fn take_test_triggers(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.core().diagnostics.triggers)
    }

    fn refresh_load(&mut self) {
        let subs = self.engine.subscription_fabrics();
        let (sent, received, established) = (
            self.im_sent,
            self.im_received,
            self.subscriptions_established,
        );
        let mut c = self.core();
        let l = &mut c.diagnostics.load;
        l.subscriptions = subs;
        l.sent = sent;
        l.received = received;
        l.established = established;
    }

    // ----- power sources (11.6 to 11.8) -------------------------------------

    /// The application learnt a value of a power source: `value` for
    /// `attribute` of the Power Source cluster on the entity's endpoint
    /// (11.7.7). It is checked against the attribute; EndpointList must
    /// hold the cluster's own endpoint when not empty, and on a bridged
    /// device be the device's own endpoints (CORE-9.12.2.3-004).
    pub fn set_power_source(
        &mut self,
        key: &[u8],
        attribute: u32,
        value: Value,
        now: Instant,
    ) -> Result<(), ExposeError> {
        let n = self.entity(key)?;
        if attribute == power_source::attr::ENDPOINT_LIST {
            self.check_endpoint_list(n, &value)?;
        }
        let e = self
            .engine
            .model
            .endpoints
            .get_mut(&n)
            .ok_or(ExposeError::NotExposed)?;
        let cl = e
            .clusters
            .get(&power_source::ID)
            .ok_or(ExposeError::NoPowerSource)?;
        if !cl.instance.has_attribute(attribute) {
            return Err(ExposeError::NoPowerSource);
        }
        let def = cl
            .instance
            .def
            .attribute(attribute)
            .ok_or(ExposeError::NoPowerSource)?;
        def.ty
            .validate(&value, &weft_im::model::types::Check { ctx: &cl.instance })
            .map_err(|_| ExposeError::InvalidValue)?;
        let has_event = |id: u32| cl.instance.has_event(id);
        let events_on: Vec<u32> = [
            power_source::event::WIRED_FAULT_CHANGE,
            power_source::event::BAT_FAULT_CHANGE,
            power_source::event::BAT_CHARGE_FAULT_CHANGE,
        ]
        .into_iter()
        .filter(|id| has_event(*id))
        .collect();
        let ps = power_source_of(e).ok_or(ExposeError::NoPowerSource)?;
        let change = ps.set(attribute, value, now);
        if change.report {
            self.engine.changed(n, power_source::ID, attribute);
        }
        if let Some((ev, data)) = change.event
            && events_on.contains(&ev)
        {
            let e = self.event_at(n, power_source::ID, ev, Priority::Info, data, now);
            self.engine.emit(e);
        }
        self.pump(now).map_err(ExposeError::Io)
    }

    fn check_endpoint_list(&self, n: u16, value: &Value) -> Result<(), ExposeError> {
        let Value::Array(items) = value else {
            return Err(ExposeError::InvalidValue);
        };
        let list: Vec<u16> = items
            .iter()
            .filter_map(|e| match e.value {
                Value::Unsigned(v) => u16::try_from(v).ok(),
                _ => None,
            })
            .collect();
        if !list.is_empty() && !list.contains(&n) {
            return Err(ExposeError::EndpointList);
        }
        let model = &self.engine.model;
        let top = std::iter::once(n)
            .chain(model.ancestors(n))
            .find(|a| model.cluster(*a, bridged_device::ID).is_some());
        if let Some(top) = top {
            let mut device = model.descendants(top);
            device.insert(top);
            if list.is_empty() || list.iter().any(|e| !device.contains(e)) {
                return Err(ExposeError::EndpointList);
            }
        }
        Ok(())
    }

    /// The application changed which endpoints power flows to or from:
    /// ActiveEndpoints of the Power Topology cluster on the entity's
    /// endpoint (11.8.5.2).
    pub fn set_power_topology(
        &mut self,
        key: &[u8],
        active: Vec<u16>,
        now: Instant,
    ) -> Result<(), ExposeError> {
        let n = self.entity(key)?;
        let e = self
            .engine
            .model
            .endpoints
            .get_mut(&n)
            .ok_or(ExposeError::NotExposed)?;
        let cl = e
            .clusters
            .get_mut(&power_topology::ID)
            .ok_or(ExposeError::PowerTopology(None))?;
        if !cl
            .instance
            .has_attribute(power_topology::attr::ACTIVE_ENDPOINTS)
        {
            return Err(ExposeError::PowerTopology(None));
        }
        let pt = cl
            .server
            .as_deref_mut()
            .and_then(|s| s.as_any_mut())
            .and_then(|a| a.downcast_mut::<PowerTopology>())
            .ok_or(ExposeError::PowerTopology(None))?;
        if pt
            .set_active(active)
            .map_err(|e| ExposeError::PowerTopology(Some(e)))?
        {
            self.engine.changed(
                n,
                power_topology::ID,
                power_topology::attr::ACTIVE_ENDPOINTS,
            );
            self.dirty = true;
        }
        self.pump(now).map_err(ExposeError::Io)
    }

    // ----- application clusters (App 1 to 4) -----------------------------

    /// The clusters of an application device, for an endpoint the
    /// application then exposes, and the device they share.
    pub fn device(
        &self,
        mut device: app::Device,
    ) -> Result<(app::SharedDevice, Vec<(u32, Cluster)>), app::DeviceError> {
        device.clock = self.clock;
        device.build(&self.core)
    }

    /// The platform's wall clock: UTC now and the local time's offset
    /// from it in seconds, while the platform's time is synchronized; or
    /// `None` when it is not (App 4.3.4.2, 4.3.4.3). Set it again when the
    /// time zone, daylight saving time or the time itself is corrected.
    pub fn set_wall_clock(
        &mut self,
        time: Option<(std::time::SystemTime, i32)>,
        now: Instant,
    ) -> io::Result<()> {
        let ms = self.ms(now);
        self.clock = time.and_then(|(utc, offset)| app::WallClock::new(utc, offset, ms));
        for (_, d) in self.devices() {
            app::lock(&d).set_clock(self.clock, ms);
        }
        self.pump(now)
    }

    /// How reliable messages to each operational peer have fared since
    /// start-up, by fabric index and Node ID. Peers of fabrics since
    /// removed are left out.
    pub fn peer_delivery(&self) -> Vec<PeerDelivery> {
        let c = self.core();
        self.delivery
            .values()
            .filter(|d| c.fabrics.get(d.fabric_index).is_some())
            .cloned()
            .collect()
    }

    /// The entry for the operational peer of `session`; none for a PASE
    /// or unsecured session. Entries of removed fabrics go first.
    fn delivery_of(&mut self, session: SessionHandle) -> Option<&mut PeerDelivery> {
        let info = self.sessions.session_info(session)?;
        if info.establishment != Establishment::Case || info.fabric_index == 0 {
            return None;
        }
        let key = (info.fabric_index, info.peer_node_id);
        let live: BTreeSet<u8> = {
            let c = self.core();
            self.delivery
                .keys()
                .map(|(f, _)| *f)
                .filter(|f| c.fabrics.get(*f).is_some())
                .collect()
        };
        self.delivery.retain(|(f, _), _| live.contains(f));
        // Exchanges that ended without an outcome, with their session.
        let layer = self.sessions.layer();
        self.reports_pending.retain(|x| layer.exchange_exists(*x));
        Some(self.delivery.entry(key).or_insert_with(|| PeerDelivery {
            fabric_index: key.0,
            node_id: key.1,
            ..Default::default()
        }))
    }

    /// Commands for devices that follow their thing's reports
    /// ([`app::Device::following_reports`]), by endpoint, in order: the
    /// application carries out each one's effects and then completes it
    /// with [`Node::complete_command`].
    pub fn take_commands(&mut self) -> Vec<(u16, app::DeviceCommand)> {
        std::mem::take(&mut self.commands)
    }

    /// The application finished a command from [`Node::take_commands`]:
    /// `Ok` once the thing acted (the client gets the command's usual
    /// response), or the status to answer with when it could not (FAILURE
    /// or TIMEOUT, say). The attributes change by the thing's reports, not
    /// by this. Returns false for a ticket no client still awaits: its
    /// exchange or session ended, or it was completed before.
    pub fn complete_command(
        &mut self,
        ticket: u32,
        outcome: Result<(), weft_im::Status>,
        now: Instant,
    ) -> io::Result<bool> {
        let Some((response, undo)) = self.awaiting.remove(&ticket) else {
            return Ok(false);
        };
        let outcome = match outcome {
            Ok(()) => response,
            Err(s) => {
                // What the command changed of the node's own state goes
                // back: the thing did not take it.
                if let Some((n, cluster, command, undo)) = undo {
                    let ms = self.ms(now);
                    if let Some(d) = self.engine.model.endpoints.get_mut(&n).and_then(device_of) {
                        app::lock(&d).command_failed(cluster, command, &undo, ms);
                    }
                }
                weft_im::engine::model::Invoked::Status(weft_im::StatusIB::new(s))
            }
        };
        let mut t = Glue {
            sessions: &mut self.sessions,
            now,
            sent: &mut self.im_sent,
            reports: &mut self.reports_pending,
        };
        let done = self.engine.complete_invoke(&mut t, ticket, outcome);
        self.pump(now)?;
        Ok(done)
    }

    /// Completes a command from [`Node::take_commands`] whose answer is a
    /// response command with `fields` in place of those the node prepared,
    /// for a thing that reports its own outcome in the response (an
    /// Operational State command it could not carry out, say:
    /// [`app::operational_state::response_fields`]). Returns false, and
    /// leaves the command waiting, for a ticket no client awaits or a
    /// command answered by a status.
    pub fn complete_command_response(
        &mut self,
        ticket: u32,
        fields: Value,
        now: Instant,
    ) -> io::Result<bool> {
        let Some((weft_im::engine::model::Invoked::Response(id, _), undo)) =
            self.awaiting.get(&ticket)
        else {
            return Ok(false);
        };
        let (id, undo) = (*id, undo.clone());
        self.awaiting.insert(
            ticket,
            (weft_im::engine::model::Invoked::Response(id, fields), undo),
        );
        self.complete_command(ticket, Ok(()), now)
    }

    /// What the application is to do to the things its endpoints stand
    /// for, in order (CORE-9.12.4.1-001).
    pub fn take_effects(&mut self) -> Vec<(u16, app::Effect)> {
        std::mem::take(&mut self.effects)
    }

    /// The application learnt `value` of `attribute` from the thing an
    /// entity's endpoint stands for: a manual change or a reading
    /// (CORE-9.12.4.2-001).
    pub fn report_attribute(
        &mut self,
        key: &[u8],
        cluster: u32,
        attribute: u32,
        value: Value,
        now: Instant,
    ) -> Result<(), ExposeError> {
        let n = self.entity(key)?;
        let e = self
            .engine
            .model
            .endpoints
            .get_mut(&n)
            .ok_or(ExposeError::NotExposed)?;
        let mirror = cluster == app::smoke_co_alarm::ID
            && attribute == app::smoke_co_alarm::attr::BATTERY_ALERT
            && e.clusters.get(&power_source::ID).is_some_and(|c| {
                c.instance
                    .has_attribute(power_source::attr::BAT_CHARGE_LEVEL)
            });
        let d = device_of(e).ok_or(ExposeError::NotApplication)?;
        let ms = self.ms(now);
        app::lock(&d)
            .report(cluster, attribute, &value, ms)
            .map_err(|_| ExposeError::InvalidValue)?;
        // A smoke or CO alarm's battery alert shows in the Power Source
        // cluster of its battery too (App 2.11.6.4): BatChargeLevel has the
        // same three levels.
        if mirror {
            return self.set_power_source(key, power_source::attr::BAT_CHARGE_LEVEL, value, now);
        }
        self.pump(now).map_err(ExposeError::Io)
    }

    /// Something happened at the thing an entity's endpoint stands for
    /// that a cluster reports as `event`, with these fields: a
    /// manufacturer's event ([`app::vendor`]), or a message the user
    /// confirmed ([`app::messages::completion`]). The node checks the
    /// fields against the event's definition; a fabric-sensitive event
    /// carries its FabricIndex (tag 0xFE) among them.
    pub fn report_event(
        &mut self,
        key: &[u8],
        cluster: u32,
        event: u32,
        fields: Value,
        now: Instant,
    ) -> Result<(), ExposeError> {
        let n = self.entity(key)?;
        let e = self
            .engine
            .model
            .endpoints
            .get_mut(&n)
            .ok_or(ExposeError::NotExposed)?;
        let d = device_of(e).ok_or(ExposeError::NotApplication)?;
        let ms = self.ms(now);
        app::lock(&d)
            .occurred(cluster, event, &fields, ms)
            .map_err(|_| ExposeError::InvalidValue)?;
        self.pump(now).map_err(ExposeError::Io)
    }

    /// The thing behind an entity's Switch cluster classified a press
    /// itself (a bridged button that reports single, double or held
    /// presses): the node moves CurrentPosition and generates the
    /// cluster's events in order, at once ([`app::switch::Gesture`]).
    pub fn switch_gesture(
        &mut self,
        key: &[u8],
        gesture: app::switch::Gesture,
        now: Instant,
    ) -> Result<(), ExposeError> {
        let n = self.entity(key)?;
        let e = self
            .engine
            .model
            .endpoints
            .get_mut(&n)
            .ok_or(ExposeError::NotExposed)?;
        let d = device_of(e).ok_or(ExposeError::NotApplication)?;
        let ms = self.ms(now);
        app::lock(&d)
            .gesture(&gesture, ms)
            .map_err(|_| ExposeError::InvalidValue)?;
        self.pump(now).map_err(ExposeError::Io)
    }

    /// What happened at the door lock behind an entity's Door Lock
    /// cluster itself: an operation it made or failed on its own account,
    /// credentials presented at it for the node to check, or an alarm
    /// ([`app::door_lock::Activity`]).
    pub fn door_lock_activity(
        &mut self,
        key: &[u8],
        activity: app::door_lock::Activity,
        now: Instant,
    ) -> Result<(), ExposeError> {
        let n = self.entity(key)?;
        let e = self
            .engine
            .model
            .endpoints
            .get_mut(&n)
            .ok_or(ExposeError::NotExposed)?;
        let d = device_of(e).ok_or(ExposeError::NotApplication)?;
        let ms = self.ms(now);
        app::lock(&d)
            .door_lock_activity(&activity, ms)
            .map_err(|_| ExposeError::InvalidValue)?;
        self.pump(now).map_err(ExposeError::Io)
    }

    /// The tariff behind an entity's Commodity Tariff cluster, as its
    /// provider published it, whole; or `None` when no tariff is
    /// available. A tariff that breaks the cluster's rules is refused
    /// with [`ExposeError::InvalidValue`] and the one before stays
    /// ([`app::commodity_tariff::Tariff`]).
    pub fn publish_tariff(
        &mut self,
        key: &[u8],
        tariff: Option<app::commodity_tariff::Tariff>,
        now: Instant,
    ) -> Result<(), ExposeError> {
        let n = self.entity(key)?;
        let e = self
            .engine
            .model
            .endpoints
            .get_mut(&n)
            .ok_or(ExposeError::NotExposed)?;
        let d = device_of(e).ok_or(ExposeError::NotApplication)?;
        let ms = self.ms(now);
        app::lock(&d)
            .publish_tariff(tariff, ms)
            .map_err(|_| ExposeError::InvalidValue)?;
        self.pump(now).map_err(ExposeError::Io)
    }

    /// The thing an entity's endpoint stands for was supplied with power:
    /// the StartUp attributes apply (App 1.5.6.6, 1.6.6.15).
    pub fn powered_up(&mut self, key: &[u8], now: Instant) -> Result<(), ExposeError> {
        let n = self.entity(key)?;
        let e = self
            .engine
            .model
            .endpoints
            .get_mut(&n)
            .ok_or(ExposeError::NotExposed)?;
        let d = device_of(e).ok_or(ExposeError::NotApplication)?;
        let ms = self.ms(now);
        app::lock(&d).powered_up(ms);
        self.pump(now).map_err(ExposeError::Io)
    }

    /// Reports the held-back Power Source changes now due.
    fn report_power_due(&mut self, now: Instant) {
        let mut changed = Vec::new();
        for (&n, e) in self.engine.model.endpoints.iter_mut() {
            if let Some(ps) = power_source_of(e) {
                for a in ps.take_due(now) {
                    changed.push((n, power_source::ID, a));
                }
            }
        }
        self.engine.changed_all(&changed);
    }

    /// Sources of Power Source Configuration and the next held-back
    /// Power Source report follow the endpoints.
    fn power_sources_changed(&mut self) {
        let mut by_order = Vec::new();
        let mut due = None::<Instant>;
        for (&n, e) in self.engine.model.endpoints.iter_mut() {
            if let Some(ps) = power_source_of(e) {
                by_order.push((ps.order(), n));
                due = [due, ps.next_due()].into_iter().flatten().min();
            }
        }
        self.power_due = due;
        let sources = power_source::sources(by_order);
        let changed = {
            let mut c = self.core();
            if c.power_sources == sources {
                false
            } else {
                c.power_sources = sources;
                true
            }
        };
        if changed
            && self
                .engine
                .model
                .cluster(clusters::ROOT, power_source::CONFIGURATION_ID)
                .is_some()
        {
            self.engine
                .changed(clusters::ROOT, power_source::CONFIGURATION_ID, 0);
            self.dirty = true;
        }
    }

    fn random_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.drbg.generate(&mut b, &[]);
        u32::from_le_bytes(b)
    }

    /// The endpoints with a Groups cluster.
    fn groups_instances(&self) -> usize {
        self.engine
            .model
            .endpoints
            .values()
            .filter(|e| e.clusters.contains_key(&clusters::groups::ID))
            .count()
    }

    // ----- the work -----------------------------------------------------

    /// Carries out everything that follows from the last input, until
    /// nothing more does, then saves what changed.
    fn pump(&mut self, now: Instant) -> io::Result<()> {
        self.core().set_now(now);
        let live: BTreeSet<u16> = self
            .engine
            .model
            .endpoints
            .keys()
            .copied()
            .filter(|e| *e != clusters::ROOT)
            .collect();
        self.core().groups.endpoints = live;
        // At least five data peers per fabric for each Groups cluster
        // (CORE-4.18.2-002).
        let peers = weft_message::group::PeerLimits::for_groups_clusters(self.groups_instances());
        self.sessions.layer().set_group_peer_limits(peers);
        loop {
            let mut busy = false;
            while let Some(e) = self.sessions.poll_event() {
                busy = true;
                self.session_event(e, now);
            }
            let actions = self.core().take_actions();
            for a in actions {
                busy = true;
                self.action(a, now);
            }
            let (changes, leaving) = {
                let mut c = self.core();
                (c.take_changes(), c.take_leaving())
            };
            let changes: Vec<_> = changes
                .into_iter()
                .map(|(cl, at)| (clusters::ROOT, cl, at))
                .collect();
            self.engine.changed_all(&changes);
            for f in leaving {
                busy = true;
                self.leave_event(f, now);
            }
            for n in self.engine.take_notices() {
                match n {
                    Notice::PersistEventNumber(p) => {
                        self.event_number = p;
                        self.dirty = true;
                    }
                    Notice::ConfigurationVersion(v) => {
                        self.core().configuration_version = v;
                        self.dirty = true;
                    }
                    Notice::Persist { .. } => self.dirty = true,
                    Notice::SubscriptionActive { .. } => {
                        self.subscriptions_established =
                            self.subscriptions_established.saturating_add(1);
                    }
                    Notice::SubscriptionEnded(_) => {}
                }
            }
            if !busy {
                break;
            }
        }
        self.pump_devices(now);
        self.schedule_actions(now);
        self.power_sources_changed();
        let chain_time = self.core().chain_time();
        self.sessions.set_chain_time(chain_time);
        self.advertise(now);
        if self.dirty {
            self.save()?;
        }
        Ok(())
    }

    fn save(&mut self) -> io::Result<()> {
        for (&e, ep) in &self.engine.model.endpoints {
            if e == clusters::ROOT {
                continue;
            }
            for (&c, cl) in &ep.clusters {
                if let Some(v) = cl.server.as_deref().and_then(|s| s.save()) {
                    self.clusters.insert((e, c), v);
                }
            }
        }
        let core = self.core().snapshot();
        let rec = encode_state(Snapshot {
            core: &core,
            ac: &self.engine.access_control,
            event_number: self.event_number,
            configuration_version: self.engine.model.configuration_version,
            allocation: &self.allocation,
            clusters: &self.clusters,
            entity_secret: &self.entity_secret,
            root_digest: &self.root_digest,
        });
        self.store.save(&rec)?;
        self.dirty = false;
        Ok(())
    }

    fn leave_event(&mut self, fabric: u8, now: Instant) {
        let e = now_event(
            &self.engine,
            now,
            bi::event::LEAVE,
            Priority::Info,
            Value::Structure(vec![c(0, Value::Unsigned(fabric.into()))]),
        );
        self.engine.emit(e);
    }

    fn peer(
        &self,
        session: SessionHandle,
        fabric_index: u8,
        peer_node_id: u64,
    ) -> Option<Peer<SessionHandle>> {
        let info = self.sessions.session_info(session)?;
        let isd = match info.establishment {
            Establishment::Pase => SubjectDescriptor::pase(fabric_index),
            Establishment::Case => SubjectDescriptor::case(
                peer_node_id,
                &info.peer_cats,
                fabric_index,
                self.core().fail_safe_fabric(),
            ),
        };
        let case = info.establishment == Establishment::Case;
        Some(Peer {
            session,
            isd,
            local_node: (fabric_index != 0 && info.local_node_id != 0)
                .then_some(info.local_node_id),
            peer_node: case.then_some(peer_node_id),
            large_transport: false,
            group: None,
            context: Some(SessionContext {
                id: session.id(),
                attestation_challenge: self.sessions.attestation_challenge(session)?,
            }),
        })
    }

    fn session_event(&mut self, e: SessionEvent, now: Instant) {
        match e {
            SessionEvent::PaseEstablished { session, .. } => {
                // CORE-5.5-006: no more PASE until this one ends.
                self.pase = Some(session);
                self.sessions.close_pase_window();
                self.core().pase_established();
            }
            SessionEvent::PaseFailed(_) => self.core().pase_failed(),
            SessionEvent::SessionClosed { session, .. } => {
                self.engine.session_closed(session);
                if self.pase == Some(session) {
                    self.pase = None;
                    // 5.5: an armed fail-safe counts as expired, and an
                    // open window goes on listening (CORE-5.5-008).
                    self.core().pase_closed();
                    self.sync_pase_window();
                }
            }
            SessionEvent::Layer(Event::Message(r)) => {
                if r.protocol != ProtocolId::INTERACTION_MODEL {
                    self.sessions.layer().close_exchange(r.exchange, now);
                    return;
                }
                // IM messages need a secure session; the unsecured session
                // carries only session establishment.
                let Some(peer) = self.peer(r.session, r.fabric_index, r.peer_node_id) else {
                    self.sessions.layer().close_exchange(r.exchange, now);
                    return;
                };
                self.im_received = self.im_received.saturating_add(1);
                self.refresh_load();
                let mut t = Glue {
                    sessions: &mut self.sessions,
                    now,
                    sent: &mut self.im_sent,
                    reports: &mut self.reports_pending,
                };
                self.engine
                    .receive(&mut t, r.exchange, &peer, r.opcode, &r.payload, now);
            }
            SessionEvent::Layer(Event::GroupMessage(g)) => self.group_message(g, now),
            SessionEvent::Layer(Event::GroupDropped(d)) => {
                let fut = self.core().fabric_under_test();
                if fut != 0 {
                    let report = clusters::groupcast::TestReport {
                        source: v6(d.from.ip()),
                        destination: d.to.and_then(v6),
                        group: d.group.filter(|(f, _)| *f == fut).map(|(_, g)| g),
                        ..Default::default()
                    };
                    use weft_message::GroupDropReason as R;
                    let result = match d.reason {
                        R::FailedAuth => clusters::groupcast::TestResult::FailedAuth,
                        R::MessageReplay => clusters::groupcast::TestResult::MessageReplay,
                        R::NoAvailableKey => clusters::groupcast::TestResult::NoAvailableKey,
                        R::GeneralError => clusters::groupcast::TestResult::GeneralError,
                    };
                    let ts = self.engine.timestamp(now);
                    self.engine
                        .emit(clusters::groupcast::testing_event(fut, &report, result, ts));
                }
            }
            SessionEvent::Layer(Event::DeliveryFailed { exchange, session }) => {
                let report = self.reports_pending.remove(&exchange);
                let mut t = Glue {
                    sessions: &mut self.sessions,
                    now,
                    sent: &mut self.im_sent,
                    reports: &mut self.reports_pending,
                };
                let ended = self.engine.exchange_failed(&mut t, exchange) as u64;
                if let Some(d) = self.delivery_of(session) {
                    d.failed += 1;
                    d.reports_failed += u64::from(report);
                    d.subscriptions_ended += ended;
                    d.retransmissions += u64::from(weft_message::mrp::MRP_MAX_TRANSMISSIONS - 1);
                    d.last_failed = Some(now);
                }
            }
            SessionEvent::Layer(Event::Acknowledged {
                exchange,
                session,
                transmissions,
                elapsed,
            }) => {
                self.reports_pending.remove(&exchange);
                if let Some(d) = self.delivery_of(session) {
                    d.acknowledged += 1;
                    d.retransmissions += u64::from(transmissions.saturating_sub(1));
                    d.last_ack = Some(elapsed);
                    d.max_ack = d.max_ack.max(Some(elapsed));
                    d.total_ack = d.total_ack.saturating_add(elapsed);
                    d.last_acknowledged = Some(now);
                }
            }
            SessionEvent::Layer(Event::SessionKeyExpired { session }) => {
                self.sessions.close_session(session, now);
            }
            _ => {}
        }
    }

    /// A group message: an IM Write or Invoke to the group's endpoints,
    /// never answered (CORE-8.3.1.2-002). With listener testing on for
    /// its fabric, each concrete path an Invoke reached is reported
    /// (11.27.7.6).
    fn group_message(&mut self, g: weft_message::GroupReceived, now: Instant) {
        if g.protocol != ProtocolId::INTERACTION_MODEL {
            return;
        }
        let (mapped, local, fut) = {
            let c = self.core();
            let mapped = c
                .groups
                .fabric(g.fabric_index)
                .is_some_and(|f| f.key_set_of(g.group_id) == g.key_set_id);
            let local = c.fabrics.get(g.fabric_index).map(|f| f.node_id);
            (mapped, local, c.fabric_under_test())
        };
        let peer = Peer {
            session: SessionHandle::GROUP,
            isd: SubjectDescriptor::group(g.group_id, g.fabric_index, mapped),
            local_node: local,
            peer_node: None,
            large_transport: false,
            group: Some(g.group_id),
            context: None,
        };
        self.im_received = self.im_received.saturating_add(1);
        self.refresh_load();
        let mut t = Glue {
            sessions: &mut self.sessions,
            now,
            sent: &mut self.im_sent,
            reports: &mut self.reports_pending,
        };
        self.engine.receive(
            &mut t,
            ExchangeHandle::GROUP,
            &peer,
            g.opcode,
            &g.payload,
            now,
        );
        let invokes = self.engine.take_group_invokes();
        if fut == g.fabric_index {
            let ts = self.engine.timestamp(now);
            for i in invokes {
                let report = clusters::groupcast::TestReport {
                    source: v6(g.from.ip()),
                    destination: g.to.and_then(v6),
                    group: Some(i.group),
                    path: Some((i.endpoint, i.cluster, i.command)),
                    access_allowed: Some(i.allowed),
                };
                self.engine.emit(clusters::groupcast::testing_event(
                    fut,
                    &report,
                    clusters::groupcast::TestResult::Success,
                    ts,
                ));
            }
        }
    }

    /// The session manager's PASE window follows the commissioning window,
    /// except while a PASE session holds it (CORE-5.5-006,
    /// CORE-5.5.1-014).
    fn sync_pase_window(&mut self) {
        let w = self.core().pase_window().cloned();
        match w {
            Some(w) if self.pase.is_none() => self.sessions.open_pase_window(w),
            _ => self.sessions.close_pase_window(),
        }
    }

    fn sessions_where(
        &self,
        f: impl Fn(SessionHandle, &weft_session::SessionInfo) -> bool,
    ) -> Vec<SessionHandle> {
        self.sessions
            .sessions()
            .filter(|(h, i)| f(*h, i))
            .map(|(h, _)| h)
            .collect()
    }

    fn action(&mut self, a: Action, now: Instant) {
        match a {
            Action::WindowChanged => {
                self.sync_pase_window();
                self.window_advertising(now);
            }
            Action::ClosePaseSessions => {
                for s in self.sessions_where(|_, i| i.establishment == Establishment::Pase) {
                    self.sessions.close_session(s, now);
                }
                self.sessions.cancel_pase(now);
            }
            Action::CloseFabricSessions { fabric, except } => {
                for s in
                    self.sessions_where(|h, i| i.fabric_index == fabric && Some(h.id()) != except)
                {
                    self.sessions.close_session(s, now);
                }
            }
            Action::BindSession { session, fabric } => {
                if let Some(s) = self.sessions_where(|h, _| h.id() == session).first() {
                    self.sessions.bind_fabric(*s, fabric);
                }
            }
            Action::FabricsChanged => self.fabrics_changed(now),
            Action::AddAdminEntry(e) => {
                self.engine.access_control.state.acl.push(e);
                self.engine.changed(
                    clusters::ROOT,
                    access_control::ID,
                    access_control::attr::ACL,
                );
                self.dirty = true;
            }
            Action::FabricRemoved(f) => {
                self.engine.remove_fabric_data(f);
                // Kept data of endpoints not exposed now: entries of
                // fabric-scoped lists go the same way.
                for v in self.clusters.values_mut() {
                    if let Value::Array(items) = v {
                        items.retain(|e| weft_im::model::fabric::associated(&e.value) != Some(f));
                    }
                }
                self.engine.access_control.remove_fabric(f);
                for at in [access_control::attr::ACL, access_control::attr::EXTENSION] {
                    self.engine.changed(clusters::ROOT, access_control::ID, at);
                }
                self.dirty = true;
            }
            Action::LastFabricRemoved => {
                // 11.18.6.12 outcome 1: logs, secure sessions, exchanges
                // and interaction model constructs go too.
                self.engine.events.clear();
                self.engine.decommissioned();
                // CORE-11.18.6.12-009: kept data of endpoints not exposed
                // now goes too; that of exposed ones is saved again.
                self.clusters.clear();
                for s in self.sessions_where(|_, _| true) {
                    self.sessions.close_session(s, now);
                }
                self.dirty = true;
            }
            Action::Persist => self.dirty = true,
            Action::GroupsChanged => self.groups_changed(now, true),
        }
    }

    /// Brings what follows the group state into line with it: the group
    /// keys the message layer tries, the group membership request path
    /// expansion uses, and the generated AuxiliaryACL (11.27.10), with
    /// one AuxiliaryAccessUpdated event per fabric whose entries changed
    /// when `events` (CORE-9.10.9.4-001). At start the entries are only
    /// derived again.
    fn groups_changed(&mut self, now: Instant, events: bool) {
        let (members, keys, aux, admin) = {
            let mut c = self.core();
            let mut members = BTreeMap::new();
            for (f, g) in c.groups.fabrics() {
                for m in &g.members {
                    members.insert((f, m.group), m.endpoints.clone());
                }
            }
            let aux: Vec<(u8, BTreeMap<u16, Vec<u16>>)> = c
                .fabrics
                .iter()
                .map(|f| (f.index, c.groups.aux_acl(f.index)))
                .collect();
            (members, c.groups.message_keys(), aux, c.take_groups_admin())
        };
        self.engine.model.groups = members;
        self.sessions.layer().set_group_keys(keys);
        let limits = self.engine.access_control.limits;
        let subjects = usize::from(limits.subjects_per_entry);
        let targets = usize::from(limits.targets_per_entry);
        let ts = self.engine.timestamp(now);
        for (fabric, map) in aux {
            // As few entries as the limits allow (CORE-9.10.6.10-003):
            // endpoints with the same groups share entries.
            let mut by_groups: BTreeMap<Vec<u16>, Vec<u16>> = BTreeMap::new();
            for (endpoint, groups) in map {
                by_groups.entry(groups).or_default().push(endpoint);
            }
            let mut entries: Vec<weft_im::acl::Entry> = Vec::new();
            for (groups, endpoints) in &by_groups {
                for s in groups.chunks(subjects) {
                    for t in endpoints.chunks(targets) {
                        entries.push(weft_im::acl::Entry {
                            fabric_index: fabric,
                            privilege: weft_im::model::cluster::Privilege::Operate,
                            auth_mode: weft_im::acl::AuthMode::Group,
                            subjects: s.iter().map(|g| u64::from(*g)).collect(),
                            targets: t
                                .iter()
                                .map(|e| weft_im::acl::Target {
                                    endpoint: Some(*e),
                                    ..Default::default()
                                })
                                .collect(),
                            auxiliary: Some(weft_im::acl::AuxiliaryType::Groupcast),
                        });
                    }
                }
            }
            if events {
                if let Some(e) = self
                    .engine
                    .access_control
                    .set_auxiliary(fabric, entries, admin, ts)
                {
                    self.engine.emit(e);
                    self.engine.changed(
                        clusters::ROOT,
                        access_control::ID,
                        access_control::attr::AUXILIARY_ACL,
                    );
                }
            } else {
                let st = &mut self.engine.access_control.state.auxiliary;
                st.retain(|e| e.fabric_index != fabric);
                st.extend(entries);
            }
        }
        self.dirty = true;
    }

    /// The multicast addresses the node listens on for its groups
    /// (11.27.5.1): the IANA address when a group uses it, and the
    /// PerGroup address of each group that uses that.
    pub fn multicast_addresses(&self) -> Vec<std::net::Ipv6Addr> {
        let c = self.core();
        let (per, iana) = c.groups.mcast_groups();
        let mut out: Vec<std::net::Ipv6Addr> = per
            .into_iter()
            .filter_map(|(f, g)| {
                c.fabrics
                    .get(f)
                    .map(|fb| weft_message::group::per_group_multicast(fb.fabric_id, g))
            })
            .collect();
        if iana {
            out.push(weft_message::group::IANA_MULTICAST);
        }
        out.sort();
        out.dedup();
        out
    }

    fn fabrics_changed(&mut self, now: Instant) {
        let creds: Vec<_> = self
            .core()
            .fabrics
            .iter()
            .map(|f| f.credentials())
            .collect();
        self.sessions.set_fabrics(creds);
        self.dirty = true;
        self.operational_advertising(now);
    }

    /// Commissionable Node Discovery follows the commissioning window: a
    /// window opens with a new instance name, the window's discriminator
    /// (CORE-11.19.8.1-016) and its Commissioning Mode, and its records
    /// go when it closes (CORE-11.19.8.3-008).
    fn window_advertising(&mut self, now: Instant) {
        let w = self.core().window().map(|w| (w.kind, w.discriminator));
        let Some(m) = &mut self.mdns else {
            return;
        };
        match w {
            Some((kind, discriminator)) => {
                let mode = match kind {
                    WindowKind::Initial | WindowKind::Basic => CommissioningMode::Basic,
                    WindowKind::Enhanced => CommissioningMode::Enhanced,
                };
                let id = CommissionableIdentity {
                    discriminator,
                    ..m.identity.clone()
                };
                let counter = m.advertiser.as_ref().map_or(0, |a| a.rotation_counter());
                if let Ok(mut a) = CommissionableAdvertiser::new(
                    AnnouncementConfig::default(),
                    id,
                    counter,
                    now,
                    Drbg::new(b"weft-node commissionable"),
                ) {
                    a.enter_commissioning(mode, now);
                    m.advertiser = Some(a);
                }
            }
            None => {
                if let Some(a) = &mut m.advertiser {
                    a.leave_commissioning(now);
                }
            }
        }
    }

    /// Operational Discovery: one service per fabric, under the fabric's
    /// current operational identity (CORE-5.5-045, CORE-11.18.6.8-025,
    /// CORE-11.18.6.9-013).
    fn operational_advertising(&mut self, now: Instant) {
        let port = self.port;
        let ids: Vec<(u64, u64)> = self
            .core()
            .fabrics
            .iter()
            .map(|f| {
                let cr = f.credentials();
                (u64::from_be_bytes(cr.compressed_fabric_id()), cr.node_id())
            })
            .collect();
        let Some(m) = &mut self.mdns else {
            return;
        };
        let txt = OperationalTxt {
            common: m.identity.common,
            ..Default::default()
        };
        let want: BTreeMap<String, ServiceSpec> = ids
            .into_iter()
            .filter_map(|(cfid, node)| operational_service(cfid, node, port, &txt).ok())
            .map(|s| (s.instance.clone(), s))
            .collect();
        let gone: Vec<ServiceSpec> = m
            .operational
            .iter()
            .filter(|(k, _)| !want.contains_key(*k))
            .map(|(_, s)| s.clone())
            .collect();
        for s in gone {
            let _ = m.responder.withdraw(&s.service, &s.instance);
            m.operational.remove(&s.instance);
        }
        for (k, s) in want {
            if !m.operational.contains_key(&k) && m.responder.register(s.clone(), now).is_ok() {
                m.operational.insert(k, s);
            }
        }
    }

    /// Publishes what the commissionable advertiser decides at `now`, and
    /// handles the responder's conflicts.
    fn advertise(&mut self, now: Instant) {
        let port = self.port;
        let Some(m) = &mut self.mdns else {
            return;
        };
        while let Some(e) = m.responder.poll_event() {
            if let ResponderEvent::Conflict(name) = e {
                // CORE-4.3.1-007: the responder dropped the instance; pick
                // a new name and publish again.
                let ours = m
                    .commissionable
                    .as_ref()
                    .is_some_and(|s| name.to_string().starts_with(&s.instance));
                if ours {
                    m.commissionable = None;
                    if let Some(a) = &mut m.advertiser {
                        let mode = a.mode();
                        a.enter_commissioning(mode, now);
                    }
                }
            }
        }
        let want = m.advertiser.as_ref().and_then(|a| a.service(port, now));
        m.publish(want, now);
        m.next_change = m.advertiser.as_ref().and_then(|a| a.next_change_after(now));
    }
}

fn dnssd_flow(f: CommissioningFlow) -> weft_dnssd::advertise::CommissioningFlow {
    use weft_dnssd::advertise::CommissioningFlow as D;
    match f {
        CommissioningFlow::Standard => D::Standard,
        CommissioningFlow::UserIntent => D::UserIntent,
        CommissioningFlow::Custom => D::Custom,
    }
}
