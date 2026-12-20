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
    ConnectionHandle, Establishment, Event, ExchangeHandle, Link, MessageLayer, Outgoing,
    ProtocolId, SessionHandle, StreamOutput,
};
use weft_onboarding::CommissioningFlow;
use weft_session::{SessionEvent, SessionManager, SessionParameters};
use weft_tlv::{Element, Value};
use zeroize::Zeroizing;

use crate::app;
use crate::clusters::actions::{self as act, ActionError, ActionState, Actions};
use crate::clusters::bridged_device::{self, BridgedDevice};
use crate::clusters::commissioner_control as cctrl;
use crate::clusters::ecosystem_information as eco;
use crate::clusters::general_diagnostics as gd;
use crate::clusters::joint_fabric_datastore as jfds;
use crate::clusters::power_source::{self, PowerSource};
use crate::clusters::power_topology::{self, PowerTopology};
use crate::clusters::{self, RootConfig, Shared, basic_information as bi, root_clusters};
use crate::core::{Action, NodeCore, Terms, WindowKind};
use crate::device::ConfigError;
use crate::diagnostics::{FaultKind, Platform};
use crate::endpoints::{self, Allocation, Exposed};
use crate::factory::FactoryData;
use crate::persist::{Corrupt, Fields, c};

mod bdx_glue;
mod group_send;
mod ota_glue;
mod peer_invoke;
#[cfg(feature = "provisional")]
mod recovery_glue;
mod udc_glue;
pub use bdx_glue::BDX_MAX_BLOCK;
pub use group_send::{GroupCommand, GroupSendError};
pub use ota_glue::{OTA_BLOCK, OTA_DOWNLOAD_IDLE};
pub use peer_invoke::{PeerCommand, PeerConnect, PeerOrigin, PeerOutcome};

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

/// The Universal Group ID of the All non-ICD Nodes group (2.5.4.1).
pub const ALL_NON_ICD_NODES: u16 = 0xFFFE;

/// What an ICD reports of its state (Core 9.15.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IcdStatus {
    /// Idle or Active Mode.
    pub mode: crate::icd::Mode,
    /// The polling interval the network interface is to use now: the Fast
    /// Polling interval in Active Mode, the Slow Polling interval in Idle
    /// Mode (9.15.1.1).
    pub polling: Duration,
    /// Operating as SIT or LIT (9.16.6.9).
    pub operating_mode: crate::icd::OperatingMode,
    /// The ICD Counter.
    pub counter: u32,
}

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
pub struct MemoryStore(
    pub Arc<Mutex<Option<Vec<u8>>>>,
    /// How many of the next saves fail, as a broken medium's would.
    Arc<std::sync::atomic::AtomicU32>,
);

impl MemoryStore {
    /// Makes the next `n` saves fail, leaving the record as it was: for
    /// testing how the node meets a store that cannot be written.
    pub fn refuse_saves(&self, n: u32) {
        self.1.store(n, std::sync::atomic::Ordering::SeqCst);
    }
}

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
        use std::sync::atomic::Ordering;
        let mut n = self.1.load(Ordering::SeqCst);
        while n > 0 {
            match self
                .1
                .compare_exchange(n, n - 1, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return Err(io::Error::other("the store refused the save")),
                Err(m) => n = m,
            }
        }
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
    /// The endpoints hidden from each fabric (`DataModel::hidden`).
    hidden: BTreeMap<u8, BTreeSet<u16>>,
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
    hidden: &'a BTreeMap<u8, BTreeSet<u16>>,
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
        hidden,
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
            c(
                10,
                Value::Array(
                    hidden
                        .iter()
                        .map(|(f, eps)| {
                            Element::anonymous(Value::Structure(vec![
                                c(0, Value::Unsigned((*f).into())),
                                c(
                                    1,
                                    Value::Array(
                                        eps.iter()
                                            .map(|e| {
                                                Element::anonymous(Value::Unsigned((*e).into()))
                                            })
                                            .collect(),
                                    ),
                                ),
                            ]))
                        })
                        .collect(),
                ),
            ),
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
        hidden: match m.get(10) {
            Some(Value::Array(items)) => {
                let mut hidden = BTreeMap::new();
                for e in items {
                    let f = Fields::of(&e.value)?;
                    let mut eps = BTreeSet::new();
                    for x in f.array(1)? {
                        match x.value {
                            Value::Unsigned(n) => {
                                eps.insert(
                                    u16::try_from(n).map_err(|_| Corrupt("hidden endpoint"))?,
                                );
                            }
                            _ => return Err(Corrupt("hidden endpoint")),
                        }
                    }
                    hidden.insert(f.small(0)?, eps);
                }
                hidden
            }
            Some(_) => return Err(Corrupt("hidden endpoints")),
            None => BTreeMap::new(),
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
    /// Whether the node sends groupcast messages: its Groupcast cluster
    /// then has the Sender feature, a group may be joined for sending
    /// only, and [`Node::send_group_command`] sends to its groups.
    pub groupcast_sender: bool,
    /// Terms and Conditions the user must accept during commissioning
    /// (the TC feature of General Commissioning, 11.10): TCMinRequiredVersion
    /// and the required acknowledgement bits, from the Enhanced Setup Flow.
    /// `None`: the node offers no terms.
    pub terms: Option<(u16, u16)>,
    /// The provisional NetworkRecovery feature of General Commissioning
    /// (5.9, 11.10.4): RecoveryIdentifier, NetworkRecoveryReason and the
    /// Network Recovery flow over the commissioning channels named
    /// (see [`crate::recovery`]). `None`: no Network Recovery. A
    /// configuration with no channel is refused at start.
    #[cfg(feature = "provisional")]
    pub network_recovery: Option<crate::recovery::RecoveryConfig>,
    /// The node as an Intermittently Connected Device (Core 9.15), with
    /// the ICD Management cluster on its root endpoint (9.16). `None`: the
    /// node is always active, as a mains-powered bridge is.
    pub icd: Option<crate::icd::IcdConfig>,
    /// Matter over TCP (4.15): the node is a TCP Server on [`Config::port`],
    /// says so in SUPPORTED_TRANSPORTS and in the T key of its operational
    /// services, and takes messages over TCP up to this size, framing
    /// excluded (MAX_TCP_MESSAGE_SIZE, 4.13.1). `None`: UDP only. The
    /// driver of the node then listens: [`crate::io::run_with`] does when
    /// given a listener.
    pub tcp: Option<usize>,
    /// The node as a Joint Fabric Administrator (Core 12.2), which then
    /// takes [`Node::joint_fabric_administrator`] for the endpoint of the
    /// Joint Fabric Administrator device type and publishes the JF key.
    /// `None`: the node takes no part in a Joint Fabric.
    pub joint_fabric: Option<crate::joint_fabric::Config>,
    /// The established secure sessions (CASE and PASE) the node keeps at
    /// once. When a new session would pass it, the least recently used
    /// one is closed (4.11.1.1), sparing each fabric its
    /// CaseSessionsPerFabric share while another session can go instead
    /// (4.14.2.8). At least CaseSessionsPerFabric times SupportedFabrics,
    /// plus one for PASE; a bridge with many controllers sets more.
    pub max_secure_sessions: usize,
}

/// Request paths the node accepts in one subscription by default.
pub const PATHS_PER_SUBSCRIPTION: usize = 128;

/// Subscriptions the node accepts per fabric by default.
pub const SUBSCRIPTIONS_PER_FABRIC: usize = 16;

impl Config {
    /// The defaults on Ethernet interface `interface`.
    pub fn new(interface: &str) -> Self {
        Self {
            max_secure_sessions: weft_session::manager::DEFAULT_MAX_SECURE_SESSIONS,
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
                time_sync: None,
                ota_requestor: None,
                ota_provider: None,
                tls: None,
                joint_fabric_datastore: None,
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
            groupcast_sender: false,
            terms: None,
            #[cfg(feature = "provisional")]
            network_recovery: None,
            icd: None,
            tcp: None,
            joint_fabric: None,
        }
    }
}

/// The PBKDF iterations of a Joint Commissioning window the node opens
/// itself.
pub const JOINT_WINDOW_ITERATIONS: u32 = 10_000;

/// A Joint Commissioning window the node opened itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JointWindow {
    /// The new passcode.
    pub passcode: u32,
    /// The window's discriminator.
    pub discriminator: u16,
    /// The 11-digit Manual Pairing Code to present (5.6.3.1).
    pub manual_code: String,
    /// The QR code string to present as well where a display allows
    /// (5.6.3.1 item 2): the node's Vendor ID and Product ID, standard
    /// flow, on-network discovery only.
    pub qr_code: String,
}

/// Why a Joint Fabric request of the application failed.
#[derive(Debug)]
pub enum JointFabricError {
    /// The node is not configured as a Joint Fabric Administrator.
    NotConfigured,
    /// No such fabric in the node's table.
    NoSuchFabric,
    /// Refused as the command would be.
    Refused(crate::core::Refused),
    /// The store failed.
    Io(io::Error),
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
    /// The ICD configuration breaks the rules of Core 9.15 or 9.16.
    Icd(crate::icd::IcdConfigError),
    /// Network Recovery was asked for with no commissioning channel to
    /// recover over (5.9.1).
    #[cfg(feature = "provisional")]
    NoRecoveryChannel,
}

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(e) => write!(f, "configuration: {e:?}"),
            Self::Cluster(e) => write!(f, "cluster configuration: {e:?}"),
            Self::Corrupt(e) => write!(f, "stored state: {}", e.0),
            Self::Io(e) => write!(f, "store: {e}"),
            Self::Limits => write!(f, "engine limits below the reported capability minima"),
            Self::Icd(e) => write!(f, "ICD configuration: {e:?}"),
            #[cfg(feature = "provisional")]
            Self::NoRecoveryChannel => write!(f, "Network Recovery without a recovery channel"),
        }
    }
}

impl std::error::Error for StartError {}

// ----- the transport glue ---------------------------------------------------

/// The engine's view of the message layer: IM messages go reliably over
/// the exchange (CORE-8.2.5.2-007).
/// The CASE session with the peer `node` on `fabric` that last received an
/// authenticated message from it: the one the peer surely still holds, for
/// a subscription's reports (8.5 leaves the session to the publisher).
fn subscriber_session(sessions: &SessionManager, fabric: u8, node: u64) -> Option<SessionHandle> {
    let layer = sessions.message_layer();
    sessions
        .sessions()
        .filter(|(_, i)| {
            i.establishment == Establishment::Case
                && i.fabric_index == fabric
                && i.peer_node_id == node
        })
        .max_by_key(|(h, _)| (layer.active_timestamp(*h), *h))
        .map(|(h, _)| h)
}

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

    fn max_payload(&self, exchange: ExchangeHandle) -> usize {
        max_im_payload(self.sessions.message_layer(), exchange)
    }

    fn preferred_session(&self, session: SessionHandle) -> SessionHandle {
        match self.sessions.session_info(session) {
            Some(i) if i.establishment == Establishment::Case => {
                subscriber_session(self.sessions, i.fabric_index, i.peer_node_id).unwrap_or(session)
            }
            _ => session,
        }
    }
}

/// The largest IM payload an exchange carries: [`MAX_IM_PAYLOAD`] over
/// UDP, and over TCP what the peer takes less the same headers and MIC.
fn max_im_payload(layer: &MessageLayer, exchange: ExchangeHandle) -> usize {
    layer
        .exchange_session(exchange)
        .filter(|s| matches!(layer.session_link(*s), Some(Link::Tcp(_))))
        .and_then(|s| layer.max_message_size(s))
        .map_or(MAX_IM_PAYLOAD, |m| {
            m.saturating_sub(24 + 12 + 16).max(MAX_IM_PAYLOAD)
        })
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
    /// Resolves the operational addresses of ICD Check-In destinations
    /// (Core 9.15.1.3).
    querier: weft_dnssd::Querier,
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

/// Why [`Node::set_hidden`] refused.
#[derive(Debug)]
pub enum HideError {
    /// The node has no fabric with that Fabric Index.
    NoFabric,
    /// The root node endpoint is the node itself and cannot be hidden.
    RootEndpoint,
    /// Saving the node's state failed.
    Io(io::Error),
}

impl std::fmt::Display for HideError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoFabric => f.write_str("no fabric with that index"),
            Self::RootEndpoint => f.write_str("the root node endpoint cannot be hidden"),
            Self::Io(e) => write!(f, "saving the node's state: {e}"),
        }
    }
}

impl std::error::Error for HideError {}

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
    /// The entity's endpoint has no Ecosystem Information cluster, or the
    /// directory was refused (9.17).
    Ecosystem(Option<clusters::ecosystem_information::DirectoryError>),
    /// The entity's endpoint has no Commissioner Control cluster, or no
    /// approval is pending for the request (11.26).
    Commissioner,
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

/// The Commissioner Control server of an endpoint.
fn commissioner_of(e: &mut Endpoint) -> Option<&mut cctrl::CommissionerControl> {
    e.clusters
        .get_mut(&cctrl::ID)?
        .server
        .as_deref_mut()?
        .as_any_mut()?
        .downcast_mut::<cctrl::CommissionerControl>()
}

/// The Ecosystem Information server of an endpoint.
fn ecosystem_of(e: &mut Endpoint) -> Option<&mut eco::EcosystemInformation> {
    e.clusters
        .get_mut(&eco::ID)?
        .server
        .as_deref_mut()?
        .as_any_mut()?
        .downcast_mut::<eco::EcosystemInformation>()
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
    /// Whether the node is a TCP Server (4.15).
    tcp: bool,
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
    /// Where lifecycle events go, if anywhere.
    lifecycle: Option<crate::lifecycle::LifecycleObserver>,
    /// The peer of each live secure session, for lifecycle events.
    session_peers: BTreeMap<SessionHandle, crate::lifecycle::Peer>,
    /// Exchanges whose pending reliable message is a Report Data.
    reports_pending: BTreeSet<ExchangeHandle>,
    /// When a held-back Power Source change is due to be reported.
    power_due: Option<Instant>,
    /// When an application cluster next has something to do.
    app_due: Option<Instant>,
    /// When the Time Synchronization cluster next has something to do.
    time_due: Option<Instant>,
    /// The platform's wall clock (App 4.3.4.2).
    clock: Option<app::WallClock>,
    /// The Primary Device Type, when the configuration names it.
    primary_device_type: Option<u32>,
    /// Effects for the application, by endpoint.
    effects: Vec<(u16, app::Effect)>,
    /// Commands handed to the application and not yet taken.
    commands: Vec<(u16, app::DeviceCommand)>,
    /// Commands handed to the application and not yet completed, by
    /// ticket: the response on success, and the endpoint and the command
    /// as the node runs it again on completion.
    awaiting: BTreeMap<u32, (weft_im::engine::model::Invoked, u16, app::Replay)>,
    /// BDX transfers (11.22).
    bdx: bdx_glue::Bdx,
    /// OTA Software Update work (11.20).
    ota: ota_glue::Ota,
    /// Commands the node sends to peers.
    peers: peer_invoke::PeerInvokes,
    /// ICD: whether something holds the node in Active Mode, as of the
    /// last round.
    icd_held: bool,
    /// The Commissionee's side of User Directed Commissioning (5.3).
    udc: crate::udc::Commissionee,
    /// ICD: the last address each client node spoke from, by fabric and
    /// Node ID, for Check-In messages.
    icd_addresses: BTreeMap<(u8, u64), SocketAddr>,
    /// ICD: Check-In messages waiting for their destination's address.
    icd_pending: Vec<(weft_dnssd::QueryId, Vec<u8>)>,
    /// ICD: the session parameters and DNS-SD keys in use.
    icd_published: Option<(weft_message::MrpParameters, weft_dnssd::matter::CommonTxt)>,
    /// The Network Recovery flow (5.9), provisional.
    #[cfg(feature = "provisional")]
    recovery: Option<crate::recovery::Flow>,
    /// Groupcast messages prepared during sender testing whose
    /// transmission is still to be reported.
    group_sends: Vec<group_send::PendingGroupSend>,
}

/// `t` in microseconds since the Matter epoch; none before it.
fn epoch_us(t: std::time::SystemTime) -> Option<u64> {
    let unix = t.duration_since(std::time::UNIX_EPOCH).ok()?;
    u64::try_from(unix.as_micros())
        .ok()?
        .checked_sub(946_684_800_000_000)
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
            || cfg.max_secure_sessions
                < usize::from(m.case_sessions_per_fabric)
                    * usize::from(factory.commissioning.supported_fabrics)
                    + 1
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
        core.groups.sender = cfg.groupcast_sender;
        #[cfg(feature = "provisional")]
        if let Some(r) = &cfg.network_recovery {
            if !r.has_channel() {
                return Err(StartError::NoRecoveryChannel);
            }
            core.enable_network_recovery();
        }
        core.diagnostics.config = cfg.root.diagnostics.clone();
        core.diagnostics.matter_interface = cfg.root.interface.clone();
        core.localization_config = cfg.root.localization.clone();
        core.localization = crate::diagnostics::Localization::defaults(&cfg.root.localization);
        core.time_sync = cfg
            .root
            .time_sync
            .clone()
            .map(clusters::time_synchronization::TimeSync::new);
        let mut drbg = Drbg::new(b"weft-node runtime");
        core.ota_requestor = cfg
            .root
            .ota_requestor
            .clone()
            .map(clusters::ota_requestor::Requestor::new);
        core.ota_provider = cfg.root.ota_provider.map(|c| {
            let mut secret = [0u8; 16];
            drbg.generate(&mut secret, &[]);
            clusters::ota_provider::Provider::new(c, secret)
        });
        if let Some(ic) = &cfg.icd {
            ic.validate().map_err(StartError::Icd)?;
            let mut b = [0u8; 4];
            Drbg::new(b"weft-node icd counter").generate(&mut b, &[]);
            let initial = crate::icd::Icd::initial_counter(u32::from_le_bytes(b));
            core.icd = Some(crate::icd::Icd::new(ic.clone(), initial, now));
        }
        core.tls = cfg.root.tls.map(clusters::tls::Tls::new);
        core.jf_datastore = cfg
            .root
            .joint_fabric_datastore
            .clone()
            .map(|c| clusters::joint_fabric_datastore::Datastore::new(c, now));
        core.joint_fabric = cfg
            .joint_fabric
            .clone()
            .map(crate::joint_fabric::JointFabric::new);
        let state = match store.load().map_err(StartError::Io)? {
            Some(r) => decode_state(&r).map_err(StartError::Corrupt)?,
            None => State::default(),
        };
        if let Some(r) = &state.core {
            core.restore(r).map_err(StartError::Corrupt)?;
            // A start with saved state is a reboot (11.12.6.2).
            core.diagnostics.reboot_count = core.diagnostics.reboot_count.saturating_add(1);
        }
        let mut boot_reason = cfg.root.diagnostics.boot_reason;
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
        // TimeSyncClient: the node is a Time Synchronization client too
        // (Core 11.17.5.4).
        if cfg
            .root
            .time_sync
            .as_ref()
            .is_some_and(|t| t.time_sync_client)
        {
            ep0.client_clusters
                .insert(clusters::time_synchronization::ID);
        }
        // The OTA Requestor and Provider device types go on the root
        // endpoint, and each is a client of the other's cluster (11.20).
        if cfg.root.ota_requestor.is_some() {
            ep0.device_types.push((
                crate::device_types::OTA_REQUESTOR.id,
                crate::device_types::OTA_REQUESTOR.revision,
            ));
            ep0.client_clusters.insert(clusters::ota_provider::ID);
        }
        if cfg.root.ota_provider.is_some() {
            ep0.device_types.push((
                crate::device_types::OTA_PROVIDER.id,
                crate::device_types::OTA_PROVIDER.revision,
            ));
            ep0.client_clusters.insert(clusters::ota_requestor::ID);
        }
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
        if let Some(ic) = &cfg.icd {
            use clusters::icd_management as icdm;
            let instance = ClusterInstance::new(
                &icdm::DEF,
                &InstanceConfig {
                    feature_map: ic.feature_map(),
                    attributes: icdm::optional_attributes(ic).into_iter().collect(),
                    commands: icdm::optional_commands().into_iter().collect(),
                    ..Default::default()
                },
                0,
            )
            .map_err(StartError::Cluster)?;
            ep0.clusters.insert(
                icdm::ID,
                Cluster {
                    instance,
                    server: Some(Box::new(icdm::IcdManagement::new(core.clone()))),
                },
            );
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
        model.hidden = state.hidden;
        clusters::lock(&core).configuration_version = model.configuration_version;

        let mut acl = AccessControlCluster::new(cfg.acl_limits, acl_features);
        acl.state.auxiliary_feature = true;
        acl.state.acl = state.acl;
        acl.extensions = state.extensions;
        let (log, reserved) = EventLog::new(state.event_number, cfg.event_step, cfg.event_capacity);
        let mut engine_cfg = cfg.engine;
        if let Some(ic) = &cfg.icd {
            // CORE-2.11.2.2-002: an ICD's limit is the greater of its
            // IdleModeDuration and an hour; it would rather report no more
            // often than it wakes anyway.
            let imd = u16::try_from(ic.idle_mode_duration).unwrap_or(u16::MAX);
            engine_cfg.max_interval_limit = engine_cfg.max_interval_limit.max(imd);
            engine_cfg.preferred_max_interval = imd;
        }
        let engine = Engine::new(model, acl, log, engine_cfg, now);

        let mut layer = MessageLayer::new(Drbg::new(b"weft-node message layer"));
        layer.register_protocol(ProtocolId::INTERACTION_MODEL);
        layer.register_protocol(ProtocolId::BDX);
        let mut local = SessionParameters::local();
        let icd_published = clusters::lock(&core)
            .icd
            .as_ref()
            .map(|i| (i.mrp(), i.txt()));
        if let (Some((mrp, _)), Some(ic)) = (icd_published, &cfg.icd) {
            local.mrp = mrp;
            layer.set_ack_wait_extra(ic.fast_polling);
        }
        if let Some(max) = cfg.tcp {
            // A TCP Server, never a client: the node starts no sessions
            // (Table 7; CORE-4.13.1-007).
            local.supported_transports = weft_dnssd::matter::transport::TCP_SERVER;
            local.max_tcp_message_size = Some(u32::try_from(max).unwrap_or(u32::MAX));
            layer.set_max_tcp_message_size(max);
        }
        let mrp = local.mrp;
        let mut sessions = SessionManager::new(layer, local);
        sessions.set_max_secure_sessions(cfg.max_secure_sessions);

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
                    common: icd_published.map_or(CommonTxt::from_mrp(&mrp), |(_, t)| t),
                    ..Default::default()
                },
                advertiser: None,
                commissionable: None,
                operational: BTreeMap::new(),
                next_change: None,
                querier: weft_dnssd::Querier::new(
                    cfg.icd.as_ref().map_or(0, |i| i.interface_index),
                    Drbg::new(b"weft-node querier"),
                ),
            }
        });

        let mut node = Self {
            core,
            engine,
            sessions,
            mdns,
            store,
            port: cfg.port,
            tcp: cfg.tcp.is_some(),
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
            lifecycle: None,
            session_peers: BTreeMap::new(),
            reports_pending: BTreeSet::new(),
            power_due: None,
            app_due: None,
            time_due: None,
            clock: None,
            primary_device_type: cfg.device_type,
            effects: Vec::new(),
            commands: Vec::new(),
            awaiting: BTreeMap::new(),
            bdx: Default::default(),
            ota: Default::default(),
            peers: Default::default(),
            icd_held: false,
            udc: crate::udc::Commissionee::default(),
            #[cfg(feature = "provisional")]
            recovery: cfg
                .network_recovery
                .clone()
                .map(|c| crate::recovery::Flow::new(c, [0; 8])),
            icd_addresses: BTreeMap::new(),
            icd_pending: Vec::new(),
            icd_published,
            group_sends: Vec::new(),
        };
        // An image this node applied is running now.
        if node.ota_started() {
            boot_reason = crate::diagnostics::BootReason::SoftwareUpdateCompleted;
            node.core().diagnostics.config.boot_reason = boot_reason;
        }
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
        // A message reaching an ICD is network activity (9.15.1.6).
        if let Some(icd) = self.core().icd.as_mut() {
            icd.activity(now);
        }
        if self.udc_receive(data, from, now) {
            return Ok(());
        }
        self.sessions.receive_at(data, from, to, now);
        self.pump(now)
    }

    /// A TCP connection to the node's port was accepted from `peer`: the
    /// handle names it in [`Self::receive_tcp`], [`Self::tcp_closed`] and
    /// [`Self::poll_tcp`].
    /// `None`: the node has no room for it, and the driver closes it.
    pub fn tcp_accepted(
        &mut self,
        peer: SocketAddr,
        now: Instant,
    ) -> io::Result<Option<ConnectionHandle>> {
        let c = self.sessions.accept_connection(peer, now);
        self.pump(now)?;
        Ok(c)
    }

    /// Whether the node is a TCP Server ([`Config::tcp`]): it says so in
    /// its T key and session parameters, so its driver has to listen.
    pub fn tcp_server(&self) -> bool {
        self.tcp
    }

    /// Bytes arrived on a TCP connection.
    pub fn receive_tcp(
        &mut self,
        connection: ConnectionHandle,
        data: &[u8],
        now: Instant,
    ) -> io::Result<()> {
        self.sessions.receive_stream(connection, data, now);
        self.pump(now)
    }

    /// A TCP connection ended: the peer closed it or it broke
    /// (CORE-4.15.2.2-001).
    pub fn tcp_closed(&mut self, connection: ConnectionHandle, now: Instant) -> io::Result<()> {
        self.sessions.connection_closed(connection, now);
        self.pump(now)
    }

    /// The next thing for the TCP driver to do: write a framed message,
    /// or close a connection.
    pub fn poll_tcp(&mut self) -> Option<StreamOutput> {
        self.sessions.poll_stream()
    }

    /// Whether [`Self::poll_tcp`] has something.
    pub fn has_tcp_output(&self) -> bool {
        self.sessions.message_layer().has_stream_output()
    }

    /// A Multicast DNS datagram arrived.
    pub fn receive_mdns(&mut self, data: &[u8], from: SocketAddr, now: Instant) -> io::Result<()> {
        if let Some(m) = &mut self.mdns {
            m.responder.receive(data, from, now);
            if !self.icd_pending.is_empty() {
                m.querier.receive(data, from, now);
            }
        }
        self.pump(now)
    }

    /// When [`Self::handle_timeout`] is next due.
    pub fn poll_timeout(&self) -> Option<Instant> {
        let core = self.core().poll_timeout();
        let mdns = self.mdns.as_ref().and_then(|m| {
            [
                m.responder.poll_timeout(),
                m.next_change,
                m.querier.poll_timeout(),
            ]
            .into_iter()
            .flatten()
            .min()
        });
        let icd = self
            .core()
            .icd
            .as_ref()
            .and_then(|i| i.poll_timeout(self.icd_held));
        [
            self.sessions.poll_timeout(),
            self.engine.poll_timeout(),
            core,
            mdns,
            self.actions_due,
            self.power_due,
            self.app_due,
            self.time_due,
            self.bdx_due(),
            self.ota_due(),
            icd,
            self.udc.retries.poll_timeout(),
            self.recovery_due(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// When the Network Recovery flow next has something to do.
    fn recovery_due(&self) -> Option<Instant> {
        #[cfg(feature = "provisional")]
        return self.recovery.as_ref().and_then(|f| f.poll_timeout());
        #[cfg(not(feature = "provisional"))]
        None
    }

    /// Runs what is due at `now`.
    pub fn handle_timeout(&mut self, now: Instant) -> io::Result<()> {
        self.sessions.handle_timeout(now);
        #[cfg(feature = "provisional")]
        self.recovery_tick(now);
        self.udc_retries(now);
        self.core().handle_timeout(now);
        self.group_sends_tick();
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
            m.querier.handle_timeout(now);
        }
        if self.actions_due.is_some_and(|d| d <= now) {
            self.run_actions(now);
        }
        self.bdx_tick(now);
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
        let devices = self.devices();
        // The Thread networks of the node's border routers, for the
        // directories wherever they are (App 10.4.5.2).
        let thread_networks: Vec<Vec<u8>> = devices
            .iter()
            .filter_map(|(_, d)| app::lock(d).thread_network())
            .collect();
        // An interface about to connect: the others drop connections to
        // networks they no longer list (Core 11.9.7.8).
        let connecting: Vec<u16> = devices
            .iter()
            .filter(|(_, d)| app::lock(d).connect_starting())
            .map(|(n, _)| *n)
            .collect();
        for (n, d) in devices {
            let mut d = app::lock(&d);
            d.node_thread_networks(&thread_networks);
            if connecting.iter().any(|c| *c != n) {
                d.other_connecting();
            }
            for (fabric, ep, group) in &removals {
                if *ep == n {
                    d.groups_removed(*fabric, *group);
                }
            }
            let out = d.take_out(ms);
            due = [due, d.next_due()].into_iter().flatten().min();
            drop(d);
            if let Some(b) = out.breadcrumb {
                self.core().write_breadcrumb(b);
            }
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
            let mut effects = out.effects;
            for e in &mut effects {
                if let app::Effect::Camera(app::camera::Action::Chime(p)) = e {
                    p.speaker = self.chime_speaker(n, ms);
                }
            }
            self.webrtc_camera_ended(n, &effects, now);
            self.effects.extend(effects.into_iter().map(|e| (n, e)));
            for c in out.commands {
                if c.ticket != 0 {
                    self.awaiting
                        .insert(c.ticket, (c.response.clone(), n, c.replay.clone()));
                }
                self.commands.push((n, c));
            }
            if out.persist {
                self.dirty = true;
            }
        }
        self.app_due = due.map(|d| now + std::time::Duration::from_millis(d.saturating_sub(ms)));
    }

    /// The Speaker composed below chime endpoint `chime`, as it stands
    /// (DEV 16.7.3): the first child endpoint listing the Speaker device
    /// type that has an On/Off cluster.
    fn chime_speaker(&mut self, chime: u16, ms: u64) -> Option<app::chime::Speaker> {
        let speaker = crate::device_types::SPEAKER.id;
        let d = self
            .engine
            .model
            .endpoints
            .iter_mut()
            .filter(|(_, e)| e.parent == chime && e.device_types.iter().any(|&(t, _)| t == speaker))
            .find_map(|(_, e)| device_of(e))?;
        let d = app::lock(&d);
        let on = match d.peek(app::on_off::ID, 0x0000, ms)? {
            Value::Bool(b) => b,
            _ => return None,
        };
        let level = match d.peek(app::level::ID, 0x0000, ms) {
            Some(Value::Unsigned(l)) => u8::try_from(l).ok(),
            _ => None,
        };
        Some(app::chime::Speaker { on, level })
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
        self.mdns.as_mut().and_then(|m| {
            m.responder
                .poll_transmit()
                .or_else(|| m.querier.poll_transmit())
        })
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
            } else if cfg!(feature = "provisional") && self.recovery_in_progress() {
                // A node in Network Recovery takes the steps as a restart
                // of the recovery procedure (5.9.3 step 5).
                false
            } else {
                c.open_initial_window();
                true
            }
        };
        #[cfg(feature = "provisional")]
        let opened = opened || self.recovery_restart(now);
        self.pump(now)?;
        Ok(opened)
    }

    /// Whether the node is in the Network Recovery flow.
    fn recovery_in_progress(&self) -> bool {
        #[cfg(feature = "provisional")]
        return self
            .recovery
            .as_ref()
            .is_some_and(|f| f.phase() != crate::recovery::Phase::Online);
        #[cfg(not(feature = "provisional"))]
        false
    }

    /// Factory Data Reset.
    pub fn factory_reset(&mut self, now: Instant) -> io::Result<()> {
        {
            let mut c = self.core();
            c.set_now(now);
            c.factory_reset();
        }
        #[cfg(feature = "provisional")]
        self.recovery_factory_reset(now);
        for (_, d) in self.devices() {
            app::lock(&d).factory_reset();
        }
        // 4.6.1.3: the group control message counter starts again from a
        // new random value.
        let counter = weft_message::counter::initial_counter(&mut self.drbg);
        self.sessions.layer().set_group_control_counter(counter);
        self.core().group_control_counter = Some(counter);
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
        let node = crate::device_types::node_conditions(&self.engine.model, &self.node_protocols());
        let mut violations =
            crate::device_types::check(&self.engine.model, number, &endpoint, &node);
        if let Some(p) = self.primary_device_type {
            violations.extend(crate::device_types::check_primary(p, &endpoint));
        }
        violations.extend(self.name_clash(&mut endpoint));
        if let Some(d) = device_of(&mut endpoint) {
            let d = app::lock(&d);
            violations.extend(crate::device_types::check_values(&endpoint, &|c, a| {
                d.peek(c, a, 0)
            }));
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
        let joint = endpoint
            .clusters
            .contains_key(&clusters::joint_fabric_administrator::ID);
        self.engine
            .add_endpoint(number, endpoint, !returning)
            .map_err(ExposeError::Composition)?;
        if joint && let Some(j) = &mut self.core().joint_fabric {
            j.endpoint = Some(number);
        }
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

    /// DEV 10.5.7: a Content App's ApplicationName that a sibling Content
    /// App has already.
    fn name_clash(&mut self, e: &mut Endpoint) -> Option<crate::device_types::Violation> {
        let content_app = crate::device_types::CONTENT_APP.id;
        let is_app = |x: &Endpoint| x.device_types.iter().any(|&(t, _)| t == content_app);
        if !is_app(e) {
            return None;
        }
        let name = |x: &mut Endpoint| device_of(x).and_then(|d| app::lock(&d).application_name());
        let mine = name(e)?;
        let parent = e.parent;
        let clash = self
            .engine
            .model
            .endpoints
            .iter_mut()
            .filter(|(n, x)| **n != 0 && x.parent == parent && is_app(x))
            .any(|(_, x)| name(x).as_ref() == Some(&mine));
        clash.then_some(crate::device_types::Violation::NotUnique {
            device_type: content_app,
            cluster: app::application_basic::ID,
            name: "ApplicationName",
        })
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
        let node = crate::device_types::node_conditions(&self.engine.model, &self.node_protocols());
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

    /// Sets the endpoints hidden from the fabric with Fabric Index `fabric`,
    /// replacing the set it had: to requests on that fabric they and their
    /// descendants do not exist, while every other fabric still sees them
    /// (`Engine::set_hidden`). The set may name endpoints not exposed now;
    /// it applies when they are. It is kept with the node's state, so the
    /// same set given after a restart changes nothing, and it goes with
    /// the fabric. Returns whether the set changed; a change that hides or
    /// shows an endpoint the fabric could see is a Node Configuration
    /// Change (CORE-9.2.11-001).
    pub fn set_hidden(
        &mut self,
        fabric: u8,
        endpoints: BTreeSet<u16>,
        now: Instant,
    ) -> Result<bool, HideError> {
        if self.core().fabrics.get(fabric).is_none() {
            return Err(HideError::NoFabric);
        }
        if endpoints.contains(&clusters::ROOT) {
            return Err(HideError::RootEndpoint);
        }
        if !self.engine.set_hidden(fabric, endpoints) {
            return Ok(false);
        }
        self.dirty = true;
        self.pump(now).map_err(HideError::Io)?;
        Ok(true)
    }

    /// The endpoints hidden from each fabric, by Fabric Index.
    pub fn hidden(&self) -> &BTreeMap<u8, BTreeSet<u16>> {
        &self.engine.model.hidden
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
        // An EVSE's events are its diagnostic log, best read against the
        // user's own account of when things went wrong: they carry UTC
        // when the node knows it (App 9.3.5.1).
        let timestamp = match self.clock {
            Some(c) if cluster == app::energy_evse::ID => {
                Timestamp::Posix(c.posix_ms_at(self.ms(now)))
            }
            _ => self.engine.timestamp(now),
        };
        NewEvent {
            priority,
            endpoint,
            cluster,
            event,
            timestamp,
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
                // The same name in every Ecosystem Information entry for the
                // device (Core 12.6.5).
                if !label.is_empty() {
                    let now_us = self.clock.map(|c| c.utc_ms_at(self.ms(now)) * 1000);
                    let mut all = Vec::new();
                    for (&e, ep) in self.engine.model.endpoints.iter_mut() {
                        if let Some(eco) = ecosystem_of(ep) {
                            all.extend(
                                eco.rename(n, label, now_us)
                                    .into_iter()
                                    .map(|a| (e, eco::ID, a)),
                            );
                        }
                    }
                    if !all.is_empty() {
                        self.engine.changed_all(&all);
                        self.dirty = true;
                    }
                }
                self.pump(now).map_err(ExposeError::Io)
            }
        }
    }

    /// The Joint Fabric Administrator cluster (11.25) for the endpoint of
    /// the Joint Fabric Administrator device type (DEV 2.9), which also
    /// needs the Joint Fabric Datastore cluster. The node must be
    /// configured with [`Config::joint_fabric`].
    pub fn joint_fabric_administrator(
        &self,
    ) -> Result<Cluster, weft_im::model::cluster::ConfigError> {
        clusters::joint_fabric_administrator::cluster(self.core.clone())
    }

    fn with_joint_fabric<T>(
        &mut self,
        now: Instant,
        f: impl FnOnce(&mut NodeCore) -> Result<T, JointFabricError>,
    ) -> Result<T, JointFabricError> {
        let out = {
            let mut c = self.core();
            c.set_now(now);
            if c.joint_fabric.is_none() {
                return Err(JointFabricError::NotConfigured);
            }
            f(&mut c)?
        };
        self.pump(now).map_err(JointFabricError::Io)?;
        Ok(out)
    }

    /// The key that signs the ICA CSR: that of the ICA of the node's own
    /// ecosystem, whose ICAC is in the fabric AdministratorFabricIndex
    /// names (12.2.5.4).
    pub fn set_joint_fabric_signer(
        &mut self,
        signer: Box<dyn crate::joint_fabric::IcaSigner>,
    ) -> Result<(), JointFabricError> {
        let mut c = self.core();
        let j = c
            .joint_fabric
            .as_mut()
            .ok_or(JointFabricError::NotConfigured)?;
        j.set_signer(Some(signer));
        Ok(())
    }

    /// Sets AdministratorFabricIndex (11.25.5.1): the fabric of the node's
    /// table it administers as a Joint Fabric Administrator, or none.
    pub fn set_administrator_fabric_index(
        &mut self,
        fabric: Option<u8>,
        now: Instant,
    ) -> Result<(), JointFabricError> {
        self.with_joint_fabric(now, |c| {
            if fabric.is_some_and(|f| c.fabrics.get(f).is_none()) {
                return Err(JointFabricError::NoSuchFabric);
            }
            let j = c.joint_fabric.as_mut().expect("checked");
            if j.set_admin_fabric(fabric) {
                c.joint_fabric_attribute_changed();
            }
            Ok(())
        })
    }

    /// The node's role in the Joint Fabric, as the application decides it
    /// with the user: an anchor that created the Joint Fabric, or the
    /// anchor a transfer made of it (12.2.6 step 4.g). The JF key follows
    /// (4.3.1.13).
    pub fn set_joint_fabric_role(
        &mut self,
        role: crate::joint_fabric::Role,
        now: Instant,
    ) -> Result<(), JointFabricError> {
        self.with_joint_fabric(now, |c| {
            c.joint_fabric.as_mut().expect("checked").set_role(role);
            c.joint_fabric_attribute_changed();
            Ok(())
        })
    }

    /// Whether the user consents to hand the anchor role to another
    /// administrator (12.2.6): checked when a TransferAnchorRequest comes.
    pub fn set_anchor_transfer_consent(&mut self, consent: bool) -> Result<(), JointFabricError> {
        let mut c = self.core();
        let j = c
            .joint_fabric
            .as_mut()
            .ok_or(JointFabricError::NotConfigured)?;
        j.set_transfer_consent(consent);
        Ok(())
    }

    /// Whether a Joint Fabric Datastore entry is Pending or DeletePending,
    /// which holds off an Anchor Transfer (12.2.6 step 2.c).
    pub fn set_joint_fabric_datastore_busy(&mut self, busy: bool) -> Result<(), JointFabricError> {
        let mut c = self.core();
        let j = c
            .joint_fabric
            .as_mut()
            .ok_or(JointFabricError::NotConfigured)?;
        j.set_datastore_busy(busy);
        Ok(())
    }

    /// What the Joint Fabric Administrator cluster asks of the
    /// application.
    pub fn take_joint_fabric_events(&mut self) -> Vec<crate::joint_fabric::JointFabricEvent> {
        self.core()
            .joint_fabric
            .as_mut()
            .map(|j| j.take_events())
            .unwrap_or_default()
    }

    /// JFCrossSignedICAC: the ICAC the Joint Fabric's anchor cross-signed
    /// for the node's ICA (12.2.5 step 8).
    pub fn joint_fabric_icac(&self) -> Option<crate::joint_fabric::CrossSigned> {
        self.core().joint_fabric.as_ref()?.cross_signed().cloned()
    }

    /// AdministratorFabricIndex.
    pub fn administrator_fabric_index(&self) -> Option<u8> {
        self.core().joint_fabric.as_ref()?.admin_fabric()
    }

    /// The VendorID the node's fabric table holds for the fabric
    /// AdministratorFabricIndex names: the AdminVendorId of AddNOC when a
    /// node is moved onto the Joint Fabric (12.2.5).
    pub fn joint_fabric_vendor(&self) -> Option<u16> {
        let c = self.core();
        let f = c.joint_fabric.as_ref()?.admin_fabric()?;
        c.fabrics.get(f).map(|x| x.vendor_id)
    }

    /// The JF value the node publishes (4.3.1.13), if any.
    pub fn joint_fabric_txt(&self) -> Option<u8> {
        self.core().joint_fabric.as_ref()?.txt()
    }

    /// The user enabled the Joint Commissioning Method on the node itself
    /// (12.2.5 step 1.b, 12.2.5.2): a window for it with a new random
    /// passcode (12.2.5 step 2), open for `timeout_s` seconds. The
    /// application presents the code as for ECM (5.6.3.1).
    pub fn open_joint_commissioning_window(
        &mut self,
        timeout_s: u16,
        now: Instant,
    ) -> Result<JointWindow, JointFabricError> {
        self.with_joint_fabric(now, |c| {
            let (passcode, discriminator, salt) = {
                let d = c.drbg();
                let passcode = weft_onboarding::Passcode::generate(d);
                let discriminator = weft_onboarding::Discriminator::random(d);
                let mut salt = vec![0u8; 32];
                d.generate(&mut salt, &[]);
                (passcode, discriminator, salt)
            };
            let pbkdf = weft_crypto::PbkdfParams {
                iterations: JOINT_WINDOW_ITERATIONS,
                salt,
            };
            let verifier = weft_crypto::spake2p::VerifierValues::derive(passcode.value(), &pbkdf)
                .map_err(|_| JointFabricError::Refused(crate::core::Refused::Failure))?;
            c.open_joint_commissioning_window(
                None,
                timeout_s,
                &verifier.to_bytes()[..],
                discriminator.value(),
                pbkdf.iterations,
                &pbkdf.salt,
            )
            .map_err(JointFabricError::Refused)?;
            // 5.6.3.1 item 1: the 11-digit Manual Pairing Code, with no
            // VendorID or ProductID.
            let manual = weft_onboarding::ManualCode {
                short_discriminator: discriminator.short(),
                passcode: passcode.clone(),
                vendor_product: None,
            }
            .encode();
            let qr = weft_onboarding::Payload {
                vendor_id: c.info.vendor_id,
                product_id: c.info.product_id,
                flow: weft_onboarding::CommissioningFlow::Standard,
                capabilities: weft_onboarding::Capabilities::ON_NETWORK,
                discriminator,
                passcode: passcode.clone(),
                extensions: Default::default(),
            }
            .to_qr_string()
            .map_err(|_| JointFabricError::Refused(crate::core::Refused::Failure))?;
            Ok(JointWindow {
                passcode: passcode.value(),
                discriminator: discriminator.value(),
                manual_code: manual,
                qr_code: qr,
            })
        })
    }

    /// A Commissioner Control cluster (11.26) for the endpoint of the
    /// Aggregator that commissions devices onto the node's fabrics, as
    /// Fabric Synchronization needs (Core 12.6.3, DEV 11.2).
    pub fn commissioner_control(
        &self,
        config: cctrl::Config,
    ) -> Result<Cluster, weft_im::model::cluster::ConfigError> {
        cctrl::cluster(self.core.clone(), config)
    }

    /// What clients asked of the Commissioner Control clusters of the
    /// exposed endpoints, for the application to carry out: each with the
    /// cluster's endpoint.
    pub fn take_commissioner_requests(&mut self) -> Vec<(u16, cctrl::CommissionerRequest)> {
        let mut out = Vec::new();
        for (&n, e) in self.engine.model.endpoints.iter_mut() {
            if let Some(c) = commissioner_of(e) {
                out.extend(c.take_requests().into_iter().map(|r| (n, r)));
            }
        }
        out
    }

    /// The application's answer to a request for commissioning approval:
    /// the CommissioningRequestResult event, for the requester's fabric
    /// (11.26.7.1). Once approved, the client may ask for the window.
    pub fn commissioning_approval(
        &mut self,
        key: &[u8],
        request: cctrl::RequestKey,
        approval: cctrl::Approval,
        now: Instant,
    ) -> Result<(), ExposeError> {
        let n = self.entity(key)?;
        let e = self
            .engine
            .model
            .endpoints
            .get_mut(&n)
            .ok_or(ExposeError::NotExposed)?;
        let c = commissioner_of(e).ok_or(ExposeError::Commissioner)?;
        if !c.approve(request, approval) {
            return Err(ExposeError::Commissioner);
        }
        let mut ev = self.event_at(
            n,
            cctrl::ID,
            cctrl::event::COMMISSIONING_REQUEST_RESULT,
            Priority::Info,
            cctrl::result_event(request, approval),
            now,
        );
        ev.fabric = Some(request.fabric);
        self.engine.emit(ev);
        self.pump(now).map_err(ExposeError::Io)
    }

    /// The Joint Fabric Datastore (11.24), for the application to act on:
    /// to anchor a Joint Fabric ([`jfds::Datastore::form`]), set its
    /// Status, answer the Datastore's requests, run commands as a local
    /// administrator, or review it. What changes is reported and saved.
    /// `None` when the node has no Datastore.
    pub fn joint_fabric_datastore<R>(
        &mut self,
        now: Instant,
        f: impl FnOnce(&mut jfds::Datastore) -> R,
    ) -> io::Result<Option<R>> {
        let r = {
            let mut c = self.core();
            let utc = c.utc_s().unwrap_or(c.last_known_good);
            let Some(ds) = c.jf_datastore.as_mut() else {
                return Ok(None);
            };
            ds.set_utc(utc);
            let r = f(ds);
            c.jf_datastore_flush();
            r
        };
        self.pump(now)?;
        Ok(Some(r))
    }

    /// What the Joint Fabric Datastore asks of the application: changes
    /// to carry to nodes, reads of nodes, and full lists to tell the user
    /// of.
    pub fn take_joint_fabric_requests(&mut self) -> Vec<jfds::DatastoreRequest> {
        self.core()
            .jf_datastore
            .as_mut()
            .map(|d| d.take_requests())
            .unwrap_or_default()
    }

    /// What the ecosystem shows `fabric` of the devices behind an exposed
    /// Bridged Node, on its Ecosystem Information cluster (9.17): checked,
    /// with the locations no device is in dropped and the edit times the
    /// application leaves out stamped with the node's UTC time. An empty
    /// directory shows the fabric nothing, as when the user shares no
    /// names or locations with it.
    pub fn set_ecosystem_directory(
        &mut self,
        key: &[u8],
        fabric: u8,
        directory: eco::EcosystemDirectory,
        now: Instant,
    ) -> Result<(), ExposeError> {
        if self.core().fabrics.get(fabric).is_none() {
            return Err(ExposeError::Ecosystem(Some(eco::DirectoryError::Fabric)));
        }
        let endpoints: eco::Endpoints = self
            .engine
            .model
            .endpoints
            .iter()
            .map(|(&n, e)| (n, e.device_types.clone()))
            .collect();
        let mut directory = directory;
        directory.fill_device_types(&endpoints);
        // A name the node shows in a device's Bridged Device Basic
        // Information goes with the device here too (Core 12.6.5).
        let labels: BTreeMap<u16, String> = self
            .engine
            .model
            .endpoints
            .iter_mut()
            .filter_map(|(&n, e)| Some((n, bridged_of(e)?.node_label()?.to_owned())))
            .collect();
        for d in &mut directory.devices {
            let Some((ep, label)) = d
                .bridged_endpoint
                .and_then(|ep| Some((ep, labels.get(&ep)?)))
            else {
                continue;
            };
            match &d.device_name {
                None => d.device_name = Some(label.clone()),
                Some(name) if name != label => {
                    return Err(ExposeError::Ecosystem(Some(
                        eco::DirectoryError::NameDiffers(ep),
                    )));
                }
                Some(_) => {}
            }
        }
        directory
            .check(&endpoints)
            .map_err(|e| ExposeError::Ecosystem(Some(e)))?;
        let now_us = self.clock.map(|c| c.utc_ms_at(self.ms(now)) * 1000);
        let n = self.entity(key)?;
        let e = self
            .engine
            .model
            .endpoints
            .get_mut(&n)
            .ok_or(ExposeError::NotExposed)?;
        let changed = ecosystem_of(e)
            .ok_or(ExposeError::Ecosystem(None))?
            .set(fabric, directory, now_us);
        if changed.is_empty() {
            return Ok(());
        }
        let all: Vec<_> = changed.iter().map(|&a| (n, eco::ID, a)).collect();
        self.engine.changed_all(&all);
        self.dirty = true;
        self.pump(now).map_err(ExposeError::Io)
    }

    /// What an exposed Bridged Node's Ecosystem Information cluster shows
    /// `fabric`, edit times included.
    pub fn ecosystem_directory(
        &mut self,
        key: &[u8],
        fabric: u8,
    ) -> Result<eco::EcosystemDirectory, ExposeError> {
        let n = self.entity(key)?;
        let e = self
            .engine
            .model
            .endpoints
            .get_mut(&n)
            .ok_or(ExposeError::NotExposed)?;
        Ok(ecosystem_of(e)
            .ok_or(ExposeError::Ecosystem(None))?
            .directory(fabric))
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
    ///
    /// With the Time Synchronization cluster this is a synchronization of
    /// SecondsGranularity from an unnamed source, or the loss of time;
    /// [`Self::time_synchronized`] says more. The offset is then used
    /// only without the TimeZone feature, whose tables decide otherwise.
    pub fn set_wall_clock(
        &mut self,
        time: Option<(std::time::SystemTime, i32)>,
        now: Instant,
    ) -> io::Result<()> {
        let ms = self.ms(now);
        let has_cluster = {
            let mut c = self.core();
            let t = time.and_then(|(utc, off)| Some((epoch_us(utc)?, off)));
            match &mut c.time_sync {
                Some(ts) => {
                    ts.platform_clock(ms, t);
                    if let Some((u, _)) = t {
                        c.last_known_good_at_least(u / 1_000_000);
                    }
                    true
                }
                None => false,
            }
        };
        if has_cluster {
            return self.pump(now);
        }
        self.clock = time.and_then(|(utc, offset)| app::WallClock::new(utc, offset, ms));
        for (_, d) in self.devices() {
            app::lock(&d).set_clock(self.clock, ms);
        }
        self.pump(now)
    }

    /// Installs the platform's time sources, which the Time
    /// Synchronization cluster asks for the time (11.17.13).
    pub fn set_time_platform(
        &mut self,
        platform: Box<dyn clusters::time_synchronization::TimePlatform>,
        now: Instant,
    ) -> io::Result<()> {
        if let Some(ts) = &mut self.core().time_sync {
            ts.set_platform(platform);
        }
        self.pump(now)
    }

    /// The platform synchronized the node's time: UTC `utc`, which it
    /// vouches for to `granularity`, from `source` (11.17.8.2, 11.17.8.3).
    /// Ignored without the Time Synchronization cluster.
    pub fn time_synchronized(
        &mut self,
        utc: std::time::SystemTime,
        granularity: clusters::time_synchronization::Granularity,
        source: clusters::time_synchronization::TimeSource,
        now: Instant,
    ) -> io::Result<()> {
        let ms = self.ms(now);
        let Some(u) = epoch_us(utc) else {
            return self.pump(now);
        };
        let s = {
            let mut c = self.core();
            c.time_sync
                .as_mut()
                .map(|ts| ts.synchronized(ms, u, granularity, source))
        };
        if let Some(s) = s {
            self.core().last_known_good_at_least(s);
        }
        self.pump(now)
    }

    /// The platform could not get the time from any source (11.17.10.4,
    /// 11.17.10.5).
    pub fn time_sync_failed(
        &mut self,
        failure: clusters::time_synchronization::SyncFailure,
        now: Instant,
    ) -> io::Result<()> {
        let ms = self.ms(now);
        if let Some(ts) = &mut self.core().time_sync {
            ts.failed(ms, failure);
        }
        self.pump(now)
    }

    /// What a TLS client connection to TLS Endpoint `id` of fabric
    /// `fabric` uses (14.5.7.1): the hostname and port, the root that
    /// authenticates the server, and the client chain and key when the
    /// endpoint names client certificate details. `None` when there is
    /// no such endpoint, or its client certificate is not provisioned.
    pub fn tls_endpoint(&self, fabric: u8, id: u16) -> Option<clusters::tls::EndpointMaterial> {
        self.core().tls.as_ref()?.material(fabric, id)
    }

    /// How the application's TLS stack connects to TLS Endpoint `id` of
    /// `fabric`, and the judge of its handshake (Core 14.2, 14.5.7.1).
    /// `None` as for [`Self::tls_endpoint`].
    pub fn tls_client(&self, fabric: u8, id: u16) -> Option<crate::tls_client::TlsClient> {
        let m = self.tls_endpoint(fabric, id)?;
        Some(crate::tls_client::TlsClient::new(fabric, id, m))
    }

    /// Counts a user of TLS Endpoint `id` of `fabric` in (`true`) or out
    /// (`false`): its ReferenceCount (14.5.4.2.6), which keeps the
    /// endpoint from being removed while it is in use. Whether the count
    /// moved. Users that hold an endpoint across a restart count
    /// themselves in again, as the count starts at 0.
    pub fn tls_endpoint_in_use(
        &mut self,
        fabric: u8,
        id: u16,
        in_use: bool,
        now: Instant,
    ) -> io::Result<bool> {
        let moved = {
            let mut c = self.core();
            let moved = c
                .tls
                .as_mut()
                .is_some_and(|t| t.reference(fabric, id, in_use));
            c.tls_flush();
            moved
        };
        self.pump(now)?;
        Ok(moved)
    }

    /// Whether the platform runs an NTP server on port 123 now
    /// (NTPServerAvailable, 11.17.8.10).
    pub fn set_ntp_server_available(&mut self, running: bool, now: Instant) -> io::Result<()> {
        if let Some(ts) = &mut self.core().time_sync {
            ts.set_ntp_server(running);
        }
        self.pump(now)
    }

    /// Brings the Time Synchronization cluster up to `now`: its events,
    /// its changes, and the wall clock of the application clusters.
    /// Whether it recorded anything.
    fn pump_time(&mut self, now: Instant) -> bool {
        let ms = self.ms(now);
        let (events, clock, due) = {
            let mut c = self.core();
            let Some(ts) = &mut c.time_sync else {
                return false;
            };
            ts.tick(ms);
            let events = ts.take_events();
            let clock = ts.take_clock_changed().then(|| ts.wall_clock(ms));
            let due = ts.next_due(ms);
            c.time_sync_flush();
            (events, clock, due)
        };
        self.time_due = due.map(|d| now + Duration::from_millis(d.saturating_sub(ms)));
        let busy = !events.is_empty();
        for (e, data) in events {
            let ev = NewEvent {
                priority: Priority::Info,
                endpoint: clusters::ROOT,
                cluster: clusters::time_synchronization::ID,
                event: e,
                timestamp: self.engine.timestamp(now),
                fabric: None,
                data,
            };
            self.engine.emit(ev);
        }
        if let Some(clock) = clock {
            let wall = clock.map(|(utc_ms, off)| app::WallClock::from_epoch_ms(utc_ms, off, ms));
            if wall != self.clock {
                self.clock = wall;
                for (_, d) in self.devices() {
                    app::lock(&d).set_clock(wall, ms);
                }
            }
        }
        busy
    }

    /// Sets where lifecycle events go: sessions established and closed,
    /// subscriptions created and ended, each with its peer
    /// ([`crate::lifecycle`]). `None` stops them.
    pub fn set_lifecycle_observer(
        &mut self,
        observer: Option<crate::lifecycle::LifecycleObserver>,
    ) {
        self.engine.record_subscription_changes(observer.is_some());
        self.lifecycle = observer;
    }

    fn lifecycle_event(&mut self, e: crate::lifecycle::LifecycleEvent) {
        if let Some(o) = &mut self.lifecycle {
            o(&e);
        }
    }

    /// A secure session is ready: remember its peer and say so.
    fn session_up(&mut self, session: SessionHandle) {
        use crate::lifecycle::{LifecycleEvent, Peer, SessionKind};
        let Some(info) = self.sessions.session_info(session) else {
            return;
        };
        let kind = match (info.establishment, info.resumed) {
            (Establishment::Pase, _) => SessionKind::Pase,
            (_, true) => SessionKind::CaseResumed,
            (_, false) => SessionKind::Case,
        };
        let peer = Peer {
            fabric_index: info.fabric_index,
            node_id: info.peer_node_id,
            session_id: self
                .sessions
                .message_layer()
                .local_session_id(session)
                .unwrap_or(0),
        };
        self.session_peers.insert(session, peer);
        self.lifecycle_event(LifecycleEvent::SessionEstablished { peer, kind });
    }

    /// Reports the subscriptions that became active or ended.
    fn subscription_changes(&mut self) {
        use crate::lifecycle::{LifecycleEvent, Peer};
        use weft_im::engine::SubscriptionChangeKind as K;
        for c in self.engine.take_subscription_changes() {
            let peer = Peer {
                fabric_index: c.fabric_index,
                node_id: c.peer_node.unwrap_or(0),
                session_id: self
                    .session_peers
                    .get(&c.session)
                    .map_or(0, |p| p.session_id),
            };
            let e = match c.kind {
                K::Active { max_interval } => LifecycleEvent::SubscriptionCreated {
                    subscription_id: c.id,
                    peer,
                    max_interval,
                },
                K::Moved { from } => LifecycleEvent::SubscriptionMoved {
                    subscription_id: c.id,
                    peer,
                    from_session_id: self.session_peers.get(&from).map_or(0, |p| p.session_id),
                },
                K::Ended { reason, primed } => LifecycleEvent::SubscriptionEnded {
                    subscription_id: c.id,
                    peer,
                    reason,
                    was_active: primed,
                },
                _ => continue,
            };
            self.lifecycle_event(e);
        }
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

    /// The fail-safe expired: commands that waited within it end with
    /// TIMEOUT (App 10.3.6.4).
    fn fail_safe_expired(&mut self, now: Instant) {
        let ms = self.ms(now);
        let mut ended = Vec::new();
        for (n, d) in self.devices() {
            for (cluster, command) in app::lock(&d).fail_safe_expired(ms) {
                ended.push((n, cluster, command));
            }
        }
        let tickets: Vec<u32> = self
            .awaiting
            .iter()
            .filter(|(_, (_, n, r))| ended.contains(&(*n, r.cluster, r.command)))
            .map(|(t, _)| *t)
            .collect();
        for t in tickets {
            let _ = self.complete_command(t, Err(weft_im::Status::TIMEOUT), now);
        }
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
    /// by this, but for the data the node keeps of the command itself (a
    /// door lock's users, the countdown of Identify): that changes now, on
    /// success only. Returns false for a ticket no client still awaits:
    /// its exchange or session ended, or it was completed before.
    pub fn complete_command(
        &mut self,
        ticket: u32,
        outcome: Result<(), weft_im::Status>,
        now: Instant,
    ) -> io::Result<bool> {
        self.finish_command(
            ticket,
            outcome.map(|()| None).map_err(weft_im::StatusIB::new),
            now,
        )
    }

    /// Completes a command from [`Node::take_commands`] that the thing
    /// refused with a status of the command's cluster (an Administrator
    /// Commissioning command a bridged node refused as Busy, say):
    /// `status` as the thing gave it, cluster-specific code included.
    /// Returns false for a ticket no client awaits.
    pub fn complete_command_status(
        &mut self,
        ticket: u32,
        status: weft_im::StatusIB,
        now: Instant,
    ) -> io::Result<bool> {
        if status.status == weft_im::Status::SUCCESS && status.cluster_status.is_none() {
            return self.complete_command(ticket, Ok(()), now);
        }
        self.finish_command(ticket, Err(status), now)
    }

    /// Completes a command handed to the application: on success with
    /// the thing's own response fields when it gave them, else with the
    /// node's response (from the run that changed the data the node
    /// keeps, when there was one).
    fn finish_command(
        &mut self,
        ticket: u32,
        outcome: Result<Option<Value>, weft_im::StatusIB>,
        now: Instant,
    ) -> io::Result<bool> {
        let Some((mut response, n, replay)) = self.awaiting.remove(&ticket) else {
            return Ok(false);
        };
        let ms = self.ms(now);
        if let Some(d) = self.engine.model.endpoints.get_mut(&n).and_then(device_of) {
            let again = app::lock(&d).completed(&replay, outcome.is_ok(), ms);
            if let Some(again) = again {
                response = again;
            }
        }
        let mut outcome = match outcome {
            Ok(Some(fields)) => match response {
                weft_im::engine::model::Invoked::Response(id, _) => {
                    weft_im::engine::model::Invoked::Response(id, fields)
                }
                r => r,
            },
            Ok(None) => response,
            Err(s) => weft_im::engine::model::Invoked::Status(s),
        };
        // The cluster takes the outcome into its attributes before the
        // response goes (Core 11.9.7.2, 11.9.7.9).
        if let weft_im::engine::model::Invoked::Response(_, fields) = &mut outcome
            && let Some(d) = self.engine.model.endpoints.get_mut(&n).and_then(device_of)
            && let Some(f) = app::lock(&d).answered(&replay, fields, ms)
        {
            *fields = f;
        }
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
        if !matches!(
            self.awaiting.get(&ticket),
            Some((weft_im::engine::model::Invoked::Response(..), ..))
        ) {
            return Ok(false);
        }
        self.finish_command(ticket, Ok(Some(fields)), now)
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

    /// The thermostat of an entity suggests a preset of its own accord,
    /// as it acts on what an Ambient Context Sensing server tells it (DEV
    /// 9.1.6): the suggestion joins the clients' Thermostat Suggestions
    /// (App 4.3.12.4.4) rather than changing the setpoints directly, and
    /// the node weighs them all. `effective` is in epoch-s, now when
    /// `None`; `minutes` is how long it lasts. Answers the suggestion's
    /// UniqueID, or the status AddThermostatSuggestion would answer.
    /// Provisional, with the `provisional` cargo feature only.
    #[cfg(feature = "provisional")]
    pub fn suggest_thermostat(
        &mut self,
        key: &[u8],
        preset: &[u8],
        effective: Option<u32>,
        minutes: u16,
        now: Instant,
    ) -> Result<Result<u8, weft_im::Status>, ExposeError> {
        let n = self.entity(key)?;
        let e = self
            .engine
            .model
            .endpoints
            .get_mut(&n)
            .ok_or(ExposeError::NotExposed)?;
        let d = device_of(e).ok_or(ExposeError::NotApplication)?;
        let ms = self.ms(now);
        let r = app::lock(&d).thermostat_suggest(preset, effective, minutes, ms);
        self.pump(now).map_err(ExposeError::Io)?;
        Ok(r)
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

    /// What the camera behind an entity did, for its WebRTC Transport
    /// Provider or Requestor, Push AV Stream Transport or Chime cluster
    /// ([`app::camera::Activity`]): an activity for a cluster the
    /// entity lacks, or one the cluster refuses (an unknown session),
    /// is [`ExposeError::InvalidValue`].
    pub fn camera_activity(
        &mut self,
        key: &[u8],
        activity: app::camera::Activity,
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
            .camera_activity(&activity, ms)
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

    // ----- Intermittently Connected Device (Core 9.15) ------------------

    /// The node-wide conditions of the Device Library its own transport
    /// gives (DEV 1.1.3, 1.1.4): SIT or LIT for an ICD, Active otherwise.
    pub fn node_protocols(&self) -> Vec<&'static str> {
        let mut p: Vec<&'static str> = NODE_PROTOCOLS.to_vec();
        if let Some(icd) = &self.core().icd {
            let tag = if icd.config.long_idle_time {
                "LIT"
            } else {
                "SIT"
            };
            for x in &mut p {
                if *x == "Active" {
                    *x = tag;
                }
            }
        }
        p
    }

    /// The ICD's state; `None` for a node that is not an ICD. The platform
    /// polls its radio at [`IcdStatus::polling`].
    pub fn icd_status(&self) -> Option<IcdStatus> {
        self.core().icd.as_ref().map(|i| IcdStatus {
            mode: i.mode(),
            polling: i.polling(),
            operating_mode: i.operating_mode(),
            counter: i.counter(),
        })
    }

    /// The user's Active Mode trigger happened, such as the button the
    /// UserActiveModeTriggerHint names (9.15.1.4): the ICD becomes active,
    /// and the clients' missed Check-In counts start again (9.15.1.3).
    /// Nothing for a node that is not an ICD.
    pub fn icd_user_active_mode_trigger(&mut self, now: Instant) -> io::Result<()> {
        if let Some(icd) = self.core().icd.as_mut() {
            icd.user_active_mode_trigger(now);
        }
        self.pump(now)
    }

    /// With DynamicSitLitSupport, chooses LIT operation (when a client is
    /// registered) or SIT operation (9.15.1.6), as a smoke alarm might on
    /// losing and regaining line power. False when the node lacks the
    /// feature.
    pub fn set_icd_operating_mode(&mut self, lit: bool, now: Instant) -> io::Result<bool> {
        let done = self
            .core()
            .icd
            .as_mut()
            .is_some_and(|i| i.set_prefer_lit(lit));
        self.pump(now)?;
        Ok(done)
    }

    /// Changes the ICD's polling intervals at run time (9.15.1.6): the Fast
    /// Polling interval, the Slow Polling interval of its configured
    /// operation and that of a LIT ICD operating as SIT. Session
    /// parameters and DNS-SD keys follow. False when the values break
    /// 9.15's rules or the node is not an ICD.
    pub fn set_icd_polling(
        &mut self,
        fast: Duration,
        slow: Duration,
        sit_slow: Duration,
        now: Instant,
    ) -> io::Result<bool> {
        let done = self
            .core()
            .icd
            .as_mut()
            .is_some_and(|i| i.set_polling(fast, slow, sit_slow).is_ok());
        self.pump(now)?;
        Ok(done)
    }

    /// A CASE message from a peer: an ICD remembers where the peer spoke
    /// from, for Check-In messages, and clears the missed counts of the
    /// registrations it answers for.
    fn icd_heard(&mut self, fabric: u8, node: u64, subjects: &[u64], from: SocketAddr) {
        let mut c = self.core();
        let Some(icd) = c.icd.as_mut() else {
            return;
        };
        icd.client_seen(fabric, subjects);
        drop(c);
        self.icd_addresses.insert((fabric, node), from);
    }

    /// Whether something keeps an ICD active: an open commissioning window
    /// or an armed fail-safe (CORE-11.19.8.1-023), or exchanges with
    /// messages still to acknowledge or acknowledgements to send
    /// (9.15.1.1).
    fn icd_hold(&mut self) -> bool {
        let busy = self.sessions.layer().poll_timeout().is_some();
        let c = self.core();
        busy || c.window().is_some() || c.fail_safe_armed()
    }

    /// The ICD's round: the mode timers, Check-In messages on each wake,
    /// attribute changes, and the session parameters and DNS-SD keys of
    /// the current operating mode.
    fn icd_step(&mut self, now: Instant) {
        if self.core().icd.is_none() {
            return;
        }
        self.icd_resolved();
        let held = self.icd_hold();
        let sending = self.sessions.layer().pending_transmits() > 0;
        let woke = {
            let mut c = self.core();
            let icd = c.icd.as_mut().expect("checked above");
            if sending {
                icd.activity(now);
            }
            icd.handle_timeout(now, held);
            icd.take_woke()
        };
        if woke {
            self.send_check_ins(now);
        }
        self.icd_held = self.icd_hold();
        let (changes, persist) = {
            let mut c = self.core();
            let icd = c.icd.as_mut().expect("checked above");
            (icd.take_changes(), icd.take_persist())
        };
        let changes: Vec<_> = changes
            .into_iter()
            .map(|a| (clusters::ROOT, clusters::icd_management::ID, a))
            .collect();
        self.engine.changed_all(&changes);
        if persist {
            self.dirty = true;
        }
        self.icd_publish(now);
    }

    /// Sends the Check-In messages due on a wake (9.15.1.3), each to the
    /// address the client last spoke from, or to the one Operational
    /// Discovery resolves for it.
    fn send_check_ins(&mut self, now: Instant) {
        // Lookups of the last wake that never finished are given up.
        if let Some(m) = &mut self.mdns {
            for (q, _) in self.icd_pending.drain(..) {
                m.querier.stop(q);
            }
        }
        let subscribers = self.engine.active_subscribers();
        let due = {
            let mut c = self.core();
            let icd = c.icd.as_mut().expect("an ICD");
            icd.due_check_ins(now, |r| subscribers.iter().any(|(f, s)| r.monitors(*f, s)))
        };
        let mut sent = false;
        for ci in due {
            if let Some(to) = self.check_in_address(ci.fabric, ci.node) {
                sent |= self
                    .sessions
                    .layer()
                    .send_sessionless(
                        to,
                        ProtocolId::SECURE_CHANNEL,
                        weft_message::status::opcode::ICD_CHECK_IN,
                        &ci.payload,
                    )
                    .is_ok();
                continue;
            }
            let cfid = self
                .core()
                .fabrics
                .get(ci.fabric)
                .map(|f| u64::from_be_bytes(f.credentials().compressed_fabric_id()));
            let (Some(cfid), Some(m)) = (cfid, &mut self.mdns) else {
                continue;
            };
            let instance = weft_dnssd::matter::operational_instance_name(cfid, ci.node);
            if let Ok(name) = Name::parse(&format!("{instance}._matter._tcp.local")) {
                let q = m.querier.resolve(name, now);
                self.icd_pending.push((q, ci.payload));
            }
        }
        if sent && let Some(icd) = self.core().icd.as_mut() {
            // The threshold runs from the Check-In message (9.15.1.6).
            icd.activity(now);
        }
    }

    /// Where a Check-In message to `node` on `fabric` goes: the peer
    /// address of a CASE session with it, or where it last spoke from.
    fn check_in_address(&mut self, fabric: u8, node: u64) -> Option<SocketAddr> {
        let session = self
            .sessions_where(|_, i| {
                i.establishment == Establishment::Case
                    && i.fabric_index == fabric
                    && i.peer_node_id == node
            })
            .into_iter()
            .next();
        session
            .and_then(|s| self.sessions.layer().peer_address(s))
            .or_else(|| self.icd_addresses.get(&(fabric, node)).copied())
    }

    /// Sends the Check-In messages whose destination Operational
    /// Discovery has resolved.
    fn icd_resolved(&mut self) {
        let Some(m) = &mut self.mdns else {
            return;
        };
        let mut ready = Vec::new();
        while let Some(e) = m.querier.poll_event() {
            if let weft_dnssd::QuerierEvent::Resolved { query, service } = e
                && let Some(a) = service.addresses.first()
                && let Some(i) = self.icd_pending.iter().position(|(q, _)| *q == query)
            {
                let (q, payload) = self.icd_pending.remove(i);
                m.querier.stop(q);
                let mut to = *a;
                to.set_port(service.port);
                ready.push((SocketAddr::V6(to), payload));
            }
        }
        for (to, payload) in ready {
            let _ = self.sessions.layer().send_sessionless(
                to,
                ProtocolId::SECURE_CHANNEL,
                weft_message::status::opcode::ICD_CHECK_IN,
                &payload,
            );
        }
    }

    /// Brings the session parameters, the retransmission allowance and the
    /// DNS-SD keys in line with the ICD's current operating mode and
    /// intervals (9.15.1.2, 9.15.1.6).
    fn icd_publish(&mut self, now: Instant) {
        let (want, fast) = {
            let c = self.core();
            let Some(icd) = c.icd.as_ref() else {
                return;
            };
            ((icd.mrp(), icd.txt()), icd.config.fast_polling)
        };
        if self.icd_published == Some(want) {
            return;
        }
        self.icd_published = Some(want);
        let mut p = self.sessions.local_parameters();
        p.mrp = want.0;
        self.sessions.set_local_parameters(p);
        self.sessions.layer().set_ack_wait_extra(fast);
        if let Some(m) = &mut self.mdns {
            m.identity.common = want.1;
            if let Some(a) = &mut m.advertiser {
                let _ = a.set_common(want.1);
            }
        }
        self.operational_advertising(now);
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
            let mut busy = self.pump_time(now);
            while let Some(e) = self.sessions.poll_event() {
                busy = true;
                self.ota_session_event(&e, now);
                self.peer_session_event(&e, now);
                self.session_event(e, now);
            }
            busy |= self.pump_ota(now);
            let mut other = std::mem::take(&mut self.ota.other);
            busy |= self.pump_peer_invokes(&mut other);
            self.ota.other = other;
            #[cfg(feature = "provisional")]
            self.keep_group_control_counter();
            let actions = self.core().take_actions();
            for a in actions {
                busy = true;
                self.action(a, now);
            }
            let (changes, leaving) = {
                let mut c = self.core();
                (c.take_changes(), c.take_leaving())
            };
            let changes: Vec<_> = {
                let c = self.core();
                changes
                    .into_iter()
                    .map(|(cl, at)| (c.change_endpoint(cl), cl, at))
                    .collect()
            };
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
            self.subscription_changes();
            if !busy {
                break;
            }
        }
        self.pump_devices(now);
        self.schedule_actions(now);
        self.power_sources_changed();
        self.icd_step(now);
        let chain_time = self.core().chain_time();
        // Time achieved after the Last Known Good UTC Time served: sessions
        // whose peer is not valid now are closed (3.5.6.1); their events
        // are handled at once.
        if !self.sessions.update_chain_time(chain_time, now).is_empty() {
            return self.pump(now);
        }
        self.advertise(now);
        self.store_icd_registrations(now);
        if self.dirty {
            self.save()?;
        }
        Ok(())
    }

    /// Stores the registration changes RegisterClient and UnregisterClient
    /// made, then answers them: as prepared when the store took the
    /// record, FAILURE with the change undone when it did not (9.16.7.1
    /// steps 4 and 5, 9.16.7.3 step 5).
    fn store_icd_registrations(&mut self, now: Instant) {
        let saves = std::mem::take(&mut self.core().icd_saves);
        if saves.is_empty() {
            return;
        }
        let stored = self.save().is_ok();
        if !stored {
            let mut c = self.core();
            if let Some(icd) = c.icd.as_mut() {
                for s in saves.iter().rev() {
                    icd.put_back(s.table.clone());
                }
            }
            c.icd_flush();
            drop(c);
            self.dirty = true;
        }
        let mut t = Glue {
            sessions: &mut self.sessions,
            now,
            sent: &mut self.im_sent,
            reports: &mut self.reports_pending,
        };
        for s in saves {
            let answer = if stored {
                s.answer
            } else {
                weft_im::engine::model::Invoked::Status(weft_im::StatusIB::new(
                    weft_im::Status::FAILURE,
                ))
            };
            self.engine.complete_invoke(&mut t, s.ticket, answer);
        }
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
            hidden: &self.engine.model.hidden,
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
            // Only TCP carries Large Messages (7.7.5).
            large_transport: matches!(
                self.sessions.message_layer().session_link(session),
                Some(Link::Tcp(_))
            ),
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
                self.session_up(session);
                // CORE-5.5-006: no more PASE until this one ends.
                self.pase = Some(session);
                self.sessions.close_pase_window();
                self.core().pase_established();
            }
            SessionEvent::PaseFailed(_) => self.core().pase_failed(),
            SessionEvent::CaseEstablished { session, .. } => {
                self.session_up(session);
                #[cfg(feature = "provisional")]
                self.recovery_case(session, now);
            }
            SessionEvent::SessionClosed {
                session, reason, ..
            } => {
                #[cfg(feature = "provisional")]
                self.recovery_session_closed(session, now);
                self.bdx_session_closed(session, now);
                // Its subscriptions go on with the subscriber's other
                // session, if it has one (8.5, 8.5.2.3).
                if let Some(p) = self.session_peers.get(&session).copied()
                    && p.node_id != 0
                    && let Some(to) = subscriber_session(&self.sessions, p.fabric_index, p.node_id)
                {
                    self.engine.move_subscriptions(session, to);
                }
                self.engine.session_closed(session);
                // Its subscriptions moved or ended first.
                self.subscription_changes();
                if let Some(peer) = self.session_peers.remove(&session) {
                    self.lifecycle_event(crate::lifecycle::LifecycleEvent::SessionClosed {
                        peer,
                        reason,
                    });
                }
                if self.pase == Some(session) {
                    self.pase = None;
                    // 5.5: an armed fail-safe counts as expired, and an
                    // open window goes on listening (CORE-5.5-008).
                    self.core().pase_closed();
                    self.sync_pase_window();
                }
            }
            SessionEvent::Layer(Event::Message(r)) => {
                if self.bdx_message(&r, now) {
                    return;
                }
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
                if r.peer_node_id != 0 && r.fabric_index != 0 {
                    self.icd_heard(r.fabric_index, r.peer_node_id, &peer.isd.subjects, r.from);
                }
                let mut t = Glue {
                    sessions: &mut self.sessions,
                    now,
                    sent: &mut self.im_sent,
                    reports: &mut self.reports_pending,
                };
                self.engine
                    .receive(&mut t, r.exchange, &peer, r.opcode, &r.payload, now);
                self.start_log_transfers(r.session, now);
            }
            SessionEvent::Layer(Event::GroupMessage(g)) => self.group_message(g, now),
            SessionEvent::Layer(Event::GroupDropped(d)) => {
                let fut = self.core().listener_under_test();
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
                if self.bdx_delivery_failed(exchange, now) {
                    if let Some(d) = self.delivery_of(session) {
                        d.failed += 1;
                        d.last_failed = Some(now);
                    }
                    return;
                }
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
                self.bdx_acknowledged(exchange, now);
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
            SessionEvent::Layer(Event::ConnectionClosed {
                exchanges,
                sessions: _sessions,
                ..
            }) => {
                #[cfg(feature = "provisional")]
                self.recovery_channel_gone(&_sessions, now);
                // The application hears of it: every exchange that ran on
                // the connection has ended (CORE-4.15.2.2-001,
                // CORE-4.15.2.2-002).
                for x in exchanges {
                    if self.bdx_delivery_failed(x, now) {
                        continue;
                    }
                    self.reports_pending.remove(&x);
                    let mut t = Glue {
                        sessions: &mut self.sessions,
                        now,
                        sent: &mut self.im_sent,
                        reports: &mut self.reports_pending,
                    };
                    self.engine.exchange_failed(&mut t, x);
                }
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
            (mapped, local, c.listener_under_test())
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
            Action::FailSafeExpired => {
                #[cfg(feature = "provisional")]
                self.recovery_fail_safe_ended(false, now);
                self.fail_safe_expired(now)
            }
            Action::FailSafeCommitted => {
                #[cfg(feature = "provisional")]
                self.recovery_fail_safe_ended(true, now);
                let ms = self.ms(now);
                for (_, d) in self.devices() {
                    app::lock(&d).fail_safe_committed(ms);
                }
            }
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
                    if let Some(p) = self.session_peers.get_mut(s) {
                        p.fabric_index = fabric;
                    }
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
                // Nobody sees the node through that fabric any more.
                self.engine.model.hidden.remove(&f);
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
                self.engine.model.hidden.clear();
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

    /// Saves the Global Group Encrypted Control Message Counter when MCSP
    /// has used it (4.6.1.3).
    #[cfg(feature = "provisional")]
    fn keep_group_control_counter(&mut self) {
        let v = self.sessions.layer().group_control_counter();
        let mut c = self.core();
        if c.group_control_counter != Some(v) {
            c.group_control_counter = Some(v);
            c.push_persist();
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
            let icd = c.icd.is_some();
            let mut members = BTreeMap::new();
            for (f, g) in c.groups.fabrics() {
                for m in &g.members {
                    // CORE-2.5.4.1-001: an ICD is never a member of the
                    // All non-ICD Nodes group.
                    if icd && m.group == ALL_NON_ICD_NODES {
                        continue;
                    }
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
        // MCSP requests come from the node's Node ID on the key's fabric
        // (CORE-4.18.5-009); the control counter carries on from where it
        // was (4.6.1.3).
        let (ids, counter) = {
            let c = self.core();
            let ids: Vec<(u8, u64)> = c.fabrics.iter().map(|f| (f.index, f.node_id)).collect();
            (ids, c.group_control_counter)
        };
        self.sessions.layer().set_group_node_ids(ids);
        if let (false, Some(v)) = (events, counter) {
            self.sessions.layer().set_group_control_counter(v);
        }
        // A sender answers MCSP requests with its data counter (4.18.5).
        let data = self.core().group_data_counter;
        if !events && data.is_some() {
            self.sessions.layer().set_group_data_counter(data);
        }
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
        let icd = c.icd.is_some();
        let mut out: Vec<std::net::Ipv6Addr> = per
            .into_iter()
            // CORE-2.5.4.1-001: an ICD does not listen for the All
            // non-ICD Nodes group.
            .filter(|(_, g)| !(icd && *g == ALL_NON_ICD_NODES))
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
        let ids: Vec<(u8, u64)> = self
            .core()
            .fabrics
            .iter()
            .map(|f| (f.index, f.node_id))
            .collect();
        self.sessions.layer().set_group_node_ids(ids);
        self.dirty = true;
        self.operational_advertising(now);
    }

    /// Commissionable Node Discovery follows the commissioning window: a
    /// window opens with a new instance name, the window's discriminator
    /// (CORE-11.19.8.1-016) and its Commissioning Mode, and its records
    /// go when it closes (CORE-11.19.8.3-008).
    fn window_advertising(&mut self, now: Instant) {
        let (w, jf) = {
            let c = self.core();
            (
                c.window().map(|w| (w.kind, w.discriminator)),
                c.joint_fabric.as_ref().and_then(|j| j.txt()),
            )
        };
        let Some(m) = &mut self.mdns else {
            return;
        };
        // CORE-4.3.1.13: the JF key follows the node's Joint Fabric role.
        m.identity.joint_fabric = jf;
        match w {
            Some((kind, discriminator)) => {
                let mode = match kind {
                    WindowKind::Initial | WindowKind::Basic => CommissioningMode::Basic,
                    WindowKind::Enhanced => CommissioningMode::Enhanced,
                    WindowKind::Joint => CommissioningMode::JointFabric,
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
            // T: a TCP Server (4.3.4, Table 7).
            transports: if self.tcp {
                weft_dnssd::matter::transport::TCP_SERVER
            } else {
                0
            },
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
            match m.operational.get(&k) {
                None => {
                    if m.responder.register(s.clone(), now).is_ok() {
                        m.operational.insert(k, s);
                    }
                }
                // New keys, such as an ICD's on a change of operating mode
                // (CORE-9.15.1.6-023, -024), go out as an update.
                Some(old) if *old != s => {
                    if m.responder
                        .update(
                            &s.service,
                            &s.instance,
                            s.subtypes.clone(),
                            s.txt.clone(),
                            now,
                        )
                        .is_ok()
                    {
                        m.operational.insert(k, s);
                    }
                }
                Some(_) => {}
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
