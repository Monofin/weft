//! The Network Commissioning cluster (Core 11.9) for a Wi-Fi or Thread
//! interface the node has besides its primary one: a Secondary Network
//! Interface (DEV 2.8) on an endpoint other than the root, such as the
//! Thread interface of a border router.
//!
//! The radio is the application's. The node keeps the network
//! configurations (the Networks list, with the credentials or operational
//! datasets it never shows), runs the commands' rules, keeps the list
//! tentative while the fail-safe is armed and goes back to the configuration
//! it had when the fail-safe expires; it tells the radio what to do with
//! [`Effect::NetworkCommissioning`]:
//!
//! - [`Action::Configure`]: the configured networks, in the order of
//!   precedence, after a command changed them. No new connection is to be
//!   made for it (11.9.8.3).
//! - [`Action::Scan`] and [`Action::Connect`] come with the
//!   ScanNetworks or ConnectNetwork command, which is always handed over
//!   as a [`super::DeviceCommand`]: the application completes it with
//!   [`crate::runtime::Node::complete_command_response`] and the
//!   ScanNetworksResponse or ConnectNetworkResponse fields the radio's
//!   outcome gives ([`scan_response`], [`connect_response`]), or with
//!   [`crate::runtime::Node::complete_command`] (`Ok` for a plain success,
//!   or the status to answer with). The node takes the outcome into
//!   LastNetworkingStatus, LastNetworkID, LastConnectErrorValue and the
//!   Connected flags before the response goes.
//! - [`Action::Disconnect`]: another interface is about to connect; drop
//!   a connection to a network this interface no longer lists
//!   (11.9.7.8).
//! - [`Action::Revert`]: the fail-safe expired; go back to these networks
//!   and connect as at start (11.9.8.2, 11.9.8.3).
//!
//! What the radio does on its own it reports with
//! [`crate::runtime::Node::report_attribute`]: Networks with the NetworkID
//! it is connected to (octets) or null; LastNetworkingStatus,
//! LastNetworkID and LastConnectErrorValue after an attempt of its own
//! (a reconnection after a loss of connectivity); InterfaceEnabled.
//!
//! On the endpoint of a Thread Border Router (DEV 15.4.4) the cluster and
//! the Thread Border Router Management cluster beside it are one network
//! configuration: the Networks list is the border router's active dataset,
//! a network added, updated or removed here is set on the border router
//! (`Effect::ThreadBorderRouter`), and MaxNetworks must be 1.

use std::collections::BTreeMap;

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{ClusterDef, InstanceConfig};
use weft_tlv::{Element, Value};

use super::thread_border_router as tbr;
use super::thread_dataset::Dataset;
use super::{Call, Effect, Out, Part, ctx, member, status};
use crate::clusters::network_commissioning::{self as nc, attr, cmd, feature};

pub use nc::status as networking;
pub use nc::{DEF, ID};

/// The interface a cluster instance configures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Interface {
    /// Wi-Fi (WI): the frequency bands it supports (WiFiBandEnum values,
    /// at least one).
    WiFi {
        /// SupportedWiFiBands.
        bands: Vec<u8>,
    },
    /// Thread (TH).
    Thread {
        /// SupportedThreadFeatures (ThreadCapabilitiesBitmap).
        features: u16,
        /// ThreadVersion: the Version TLV value of the Thread stack (4
        /// for Thread 1.3.0).
        version: u16,
    },
}

/// A network configuration: its NetworkID (the SSID for Wi-Fi, the
/// Extended PAN ID for Thread) and what the radio joins it with (the
/// credentials, or the operational dataset as raw MeshCoP TLVs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    /// NetworkID.
    pub id: Vec<u8>,
    /// Credentials (Wi-Fi) or OperationalDataset (Thread).
    pub secret: Vec<u8>,
}

impl Network {
    /// A Wi-Fi network: its SSID and credentials.
    pub fn wifi(ssid: &[u8], credentials: &[u8]) -> Self {
        Self {
            id: ssid.to_vec(),
            secret: credentials.to_vec(),
        }
    }

    /// A Thread network from its operational dataset; `None` for a
    /// dataset that is not a complete active dataset.
    pub fn thread(dataset: &[u8]) -> Option<Self> {
        let d = Dataset::parse(dataset).filter(Dataset::complete)?;
        Some(Self {
            id: d.extended_pan_id()?.to_vec(),
            secret: dataset.to_vec(),
        })
    }
}

/// What the radio is to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// The configured networks changed (added, updated, removed or
    /// re-ordered): use these, in this order of precedence, when a
    /// connection is next to be made. Make no new connection for it.
    Configure(Vec<Network>),
    /// Scan for networks: all, or (Wi-Fi) the SSID given; answer the
    /// ScanNetworks command it came with.
    Scan {
        /// The SSID of a directed scan.
        ssid: Option<Vec<u8>>,
    },
    /// Connect to this network, after the node told the other
    /// interfaces to drop connections they no longer list; answer the
    /// ConnectNetwork command it came with.
    Connect(Network),
    /// Another interface of the node is about to connect: drop the
    /// connection to a network this interface no longer lists. It is
    /// queued (`Node::take_effects`) in the same round as the other
    /// interface's ConnectNetwork is handed over (`Node::take_commands`):
    /// carry it out before that connection is attempted (11.9.7.8).
    Disconnect,
    /// The fail-safe expired: go back to these networks and connect as
    /// at start, trying them in order.
    Revert(Vec<Network>),
}

/// A Network Commissioning cluster's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The interface.
    pub interface: Interface,
    /// MaxNetworks, at least 1 (1 beside a Thread Border Router).
    pub max_networks: u8,
    /// ScanMaxTimeSeconds: the longest a scan takes.
    pub scan_max_time_s: u8,
    /// ConnectMaxTimeSeconds: the longest a connection attempt takes.
    pub connect_max_time_s: u8,
    /// InterfaceEnabled at the first start.
    pub interface_enabled: bool,
    /// The networks configured at the first start, in order (none
    /// beside a Thread Border Router, whose active dataset is the list).
    pub networks: Vec<Network>,
}

impl Config {
    /// A Thread interface with room for one network and nothing
    /// configured, enabled.
    pub fn thread(features: u16, version: u16) -> Self {
        Self {
            interface: Interface::Thread { features, version },
            max_networks: 1,
            scan_max_time_s: 30,
            connect_max_time_s: 60,
            interface_enabled: true,
            networks: Vec::new(),
        }
    }

    /// A Wi-Fi interface on these bands with room for `max_networks`,
    /// nothing configured, enabled.
    pub fn wifi(bands: &[u8], max_networks: u8) -> Self {
        Self {
            interface: Interface::WiFi {
                bands: bands.to_vec(),
            },
            max_networks,
            scan_max_time_s: 10,
            connect_max_time_s: 30,
            interface_enabled: true,
            networks: Vec::new(),
        }
    }
}

/// The ScanNetworksResponse fields for a radio's scan: the status, the
/// debug text if any, and the results. Results go in the field of the
/// interface's kind: [`ScanResult::WiFi`] or [`ScanResult::Thread`]; the
/// node orders them and keeps only those of a directed scan's SSID.
pub fn scan_response(status: u8, debug: Option<&str>, results: &[ScanResult]) -> Value {
    let mut m = vec![ctx(0, Value::Unsigned(status.into()))];
    if let Some(t) = debug {
        m.push(ctx(1, Value::Utf8(t.into())));
    }
    let wifi: Vec<Element> = results
        .iter()
        .filter(|r| matches!(r, ScanResult::WiFi { .. }))
        .map(|r| Element::anonymous(r.encode()))
        .collect();
    let thread: Vec<Element> = results
        .iter()
        .filter(|r| matches!(r, ScanResult::Thread { .. }))
        .map(|r| Element::anonymous(r.encode()))
        .collect();
    if !wifi.is_empty() || thread.is_empty() {
        m.push(ctx(2, Value::Array(wifi)));
    }
    if !thread.is_empty() {
        m.push(ctx(3, Value::Array(thread)));
    }
    Value::Structure(m)
}

/// The ConnectNetworkResponse fields for a radio's connection attempt:
/// the status, the debug text if any, and the error value (an IEEE
/// 802.11 Status Code for a Wi-Fi association failure; the node makes it
/// null on success).
pub fn connect_response(status: u8, debug: Option<&str>, error: Option<i32>) -> Value {
    let mut m = vec![ctx(0, Value::Unsigned(status.into()))];
    if let Some(t) = debug {
        m.push(ctx(1, Value::Utf8(t.into())));
    }
    m.push(ctx(
        2,
        error.map_or(Value::Null, |e| Value::Signed(e.into())),
    ));
    Value::Structure(m)
}

/// One network a scan found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScanResult {
    /// WiFiInterfaceScanResultStruct (11.9.5.6).
    WiFi {
        /// Security (WiFiSecurityBitmap).
        security: u8,
        /// SSID.
        ssid: Vec<u8>,
        /// BSSID, 6 bytes.
        bssid: [u8; 6],
        /// Channel.
        channel: u16,
        /// WiFiBand, if known.
        band: Option<u8>,
        /// RSSI in dBm, if known.
        rssi: Option<i8>,
    },
    /// ThreadInterfaceScanResultStruct (11.9.5.7).
    Thread {
        /// PanId.
        pan_id: u16,
        /// ExtendedPanId.
        extended_pan_id: u64,
        /// NetworkName, 1 to 16 bytes.
        network_name: String,
        /// Channel.
        channel: u16,
        /// Version.
        version: u8,
        /// ExtendedAddress, 8 bytes.
        extended_address: [u8; 8],
        /// RSSI.
        rssi: i8,
        /// LQI.
        lqi: u8,
    },
}

impl ScanResult {
    fn encode(&self) -> Value {
        match self {
            Self::WiFi {
                security,
                ssid,
                bssid,
                channel,
                band,
                rssi,
            } => {
                let mut m = vec![
                    ctx(0, Value::Unsigned((*security).into())),
                    ctx(1, Value::Bytes(ssid.clone())),
                    ctx(2, Value::Bytes(bssid.to_vec())),
                    ctx(3, Value::Unsigned((*channel).into())),
                ];
                if let Some(b) = band {
                    m.push(ctx(4, Value::Unsigned((*b).into())));
                }
                if let Some(r) = rssi {
                    m.push(ctx(5, Value::Signed((*r).into())));
                }
                Value::Structure(m)
            }
            Self::Thread {
                pan_id,
                extended_pan_id,
                network_name,
                channel,
                version,
                extended_address,
                rssi,
                lqi,
            } => Value::Structure(vec![
                ctx(0, Value::Unsigned((*pan_id).into())),
                ctx(1, Value::Unsigned(*extended_pan_id)),
                ctx(2, Value::Utf8(network_name.clone())),
                ctx(3, Value::Unsigned((*channel).into())),
                ctx(4, Value::Unsigned((*version).into())),
                ctx(5, Value::Bytes(extended_address.to_vec())),
                ctx(6, Value::Signed((*rssi).into())),
                ctx(7, Value::Unsigned((*lqi).into())),
            ]),
        }
    }
}

/// What the configuration was when the fail-safe context first changed
/// it.
#[derive(Clone, Debug)]
struct Tentative {
    networks: Vec<Network>,
    connected: Option<Vec<u8>>,
}

/// A scan or connection the radio is carrying out.
#[derive(Clone, Debug)]
enum Busy {
    Scan { ssid: Option<Vec<u8>> },
    Connect { id: Vec<u8> },
}

#[derive(Clone)]
pub(crate) struct NetworkCommissioning {
    interface: Interface,
    max: u8,
    scan_max: u8,
    connect_max: u8,
    enabled: bool,
    networks: Vec<Network>,
    /// The NetworkID the interface is connected to, listed or not.
    connected: Option<Vec<u8>>,
    last_status: Option<u8>,
    last_id: Option<Vec<u8>>,
    last_error: Option<i32>,
    tentative: Option<Tentative>,
    busy: Option<Busy>,
    follows: bool,
    /// Beside a Thread Border Router Management cluster (DEV 15.4.4).
    mirror: bool,
    /// The border router's active dataset as last seen, and whether its
    /// interface is enabled.
    router: (Option<Vec<u8>>, bool),
    /// For the border router beside it, on a device that does not follow
    /// its thing: the active dataset a command set (`Some(None)`: none).
    to_router: Option<Option<Vec<u8>>>,
    /// Likewise, InterfaceEnabled as a client wrote it here, for the
    /// border router's interface.
    router_enable: Option<bool>,
    /// A ConnectNetwork is starting: the other interfaces drop the
    /// connections they no longer list.
    starting: bool,
}

/// Whether Wi-Fi credentials have one of the lengths and forms 11.9.7.3
/// lists.
fn credentials_ok(c: &[u8]) -> bool {
    let hex = || c.iter().all(u8::is_ascii_hexdigit);
    match c.len() {
        0 | 5 | 13 => true,
        8..=63 => true,
        64 => hex(),
        _ => false,
    }
}

fn int(v: &Value) -> Option<i64> {
    match v {
        Value::Signed(n) => Some(*n),
        Value::Unsigned(n) => i64::try_from(*n).ok(),
        _ => None,
    }
}

impl NetworkCommissioning {
    pub(crate) fn new(config: Config) -> Self {
        Self {
            interface: config.interface,
            max: config.max_networks,
            scan_max: config.scan_max_time_s,
            connect_max: config.connect_max_time_s,
            enabled: config.interface_enabled,
            networks: config.networks,
            connected: None,
            last_status: None,
            last_id: None,
            last_error: None,
            tentative: None,
            busy: None,
            follows: false,
            mirror: false,
            router: (None, false),
            to_router: None,
            router_enable: None,
            starting: false,
        }
    }

    fn thread(&self) -> bool {
        matches!(self.interface, Interface::Thread { .. })
    }

    fn index(&self, id: &[u8]) -> Option<usize> {
        self.networks.iter().position(|n| n.id == id)
    }

    fn networks_value(&self) -> Value {
        Value::Array(
            self.networks
                .iter()
                .map(|n| {
                    Element::anonymous(Value::Structure(vec![
                        ctx(0, Value::Bytes(n.id.clone())),
                        ctx(
                            1,
                            Value::Bool(self.connected.as_deref() == Some(n.id.as_slice())),
                        ),
                    ]))
                })
                .collect(),
        )
    }

    fn set_last(
        &mut self,
        status: Option<u8>,
        id: Option<Vec<u8>>,
        error: Option<i32>,
        out: &mut Out,
    ) {
        // Success as the last status leaves no error value (11.9.6.8).
        let error = error.filter(|_| status != Some(networking::SUCCESS));
        if self.last_status != status {
            self.last_status = status;
            out.changed.push((ID, attr::LAST_NETWORKING_STATUS));
        }
        if self.last_id != id {
            self.last_id = id;
            out.changed.push((ID, attr::LAST_NETWORK_ID));
        }
        if self.last_error != error {
            self.last_error = error;
            out.changed.push((ID, attr::LAST_CONNECT_ERROR_VALUE));
        }
    }

    /// With no network configured any more, the outcome of earlier
    /// attempts is gone: the three Last* attributes go back to null
    /// (11.9.6.6 to 11.9.6.8).
    fn none_configured(&mut self, out: &mut Out) {
        self.set_last(None, None, None, out);
    }

    fn set_connected(&mut self, id: Option<Vec<u8>>, out: &mut Out) {
        if self.connected != id {
            let shown = |c: &Option<Vec<u8>>| {
                c.as_ref()
                    .is_some_and(|c| self.networks.iter().any(|n| &n.id == c))
            };
            if shown(&self.connected) || shown(&id) {
                out.changed.push((ID, attr::NETWORKS));
            }
            self.connected = id;
        }
    }

    fn set_enabled(&mut self, on: bool, out: &mut Out) {
        if self.enabled != on {
            self.enabled = on;
            out.changed.push((ID, attr::INTERFACE_ENABLED));
            out.persist = true;
        }
    }

    /// A NetworkConfigResponse, after setting LastNetworkingStatus and
    /// LastNetworkID (11.9.7.7).
    fn config_response(
        &mut self,
        st: u8,
        id: Option<Vec<u8>>,
        index: Option<usize>,
        out: &mut Out,
    ) -> Invoked {
        let error = self.last_error;
        self.set_last(Some(st), id, error, out);
        let mut m = vec![ctx(0, Value::Unsigned(st.into()))];
        if let Some(i) = index.filter(|_| st == networking::SUCCESS) {
            m.push(ctx(2, Value::Unsigned(i as u64)));
        }
        Invoked::Response(cmd::NETWORK_CONFIG_RESPONSE, Value::Structure(m))
    }

    /// The list before the first change of the fail-safe context.
    fn note_tentative(&mut self) {
        if self.tentative.is_none() {
            self.tentative = Some(Tentative {
                networks: self.networks.clone(),
                connected: self.connected.clone(),
            });
        }
    }

    /// The new list goes to the radio (or, beside a border router, its
    /// active dataset to the border router); `changed` when the list as
    /// clients read it changed.
    fn apply(&mut self, list: Vec<Network>, out: &mut Out) {
        self.note_tentative();
        if self.mirror {
            let d = list.first().map(|n| n.secret.clone());
            out.effects.push(Effect::ThreadBorderRouter(match &d {
                Some(raw) => tbr::Action::SetActiveDataset(raw.clone()),
                None => tbr::Action::Abandon,
            }));
            if !self.follows {
                self.to_router = Some(d);
            }
            return;
        }
        if self.networks != list {
            let shown = |l: &[Network]| l.iter().map(|n| n.id.clone()).collect::<Vec<_>>();
            if shown(&self.networks) != shown(&list) {
                out.changed.push((ID, attr::NETWORKS));
            }
            self.networks = list.clone();
        }
        out.effects
            .push(Effect::NetworkCommissioning(Action::Configure(list)));
        // On a device that follows its thing the change is the node's
        // own data and comes back with the command's completion; it is
        // saved once the fail-safe context commits it.
    }

    fn breadcrumb(&self, fields: &Value, tag: u8, call: &Call, out: &mut Out) {
        // On a following device a successful change is applied when the
        // radio took it: the Breadcrumb goes with it then.
        if !self.follows || call.completing {
            out.breadcrumb = member(fields, tag).and_then(super::uint);
        }
    }

    fn checks(&self, call: &Call) -> Option<Invoked> {
        if call.fail_safe.is_none() {
            return Some(status(Status::FAILSAFE_REQUIRED));
        }
        None
    }

    fn network_id(fields: &Value) -> Option<Vec<u8>> {
        match member(fields, 0) {
            Some(Value::Bytes(b)) if (1..=32).contains(&b.len()) => Some(b.clone()),
            _ => None,
        }
    }

    fn add_or_update(
        &mut self,
        command: u32,
        fields: &Value,
        call: &Call,
        out: &mut Out,
    ) -> Invoked {
        if let Some(r) = self.checks(call) {
            return r;
        }
        let (id, secret, sound) = if command == cmd::ADD_OR_UPDATE_WIFI_NETWORK {
            let (Some(Value::Bytes(ssid)), Some(Value::Bytes(creds))) =
                (member(fields, 0), member(fields, 1))
            else {
                return status(Status::INVALID_COMMAND);
            };
            if !(1..=32).contains(&ssid.len()) {
                return self.config_response(networking::OUT_OF_RANGE, None, None, out);
            }
            let ok = creds.len() <= 64 && credentials_ok(creds);
            (ssid.clone(), creds.clone(), ok)
        } else {
            let Some(Value::Bytes(raw)) = member(fields, 0) else {
                return status(Status::INVALID_COMMAND);
            };
            let parsed = Dataset::parse(raw);
            let Some(xpan) = parsed.as_ref().and_then(Dataset::extended_pan_id) else {
                return self.config_response(networking::OUT_OF_RANGE, None, None, out);
            };
            let ok = parsed.as_ref().is_some_and(Dataset::complete);
            (xpan.to_vec(), raw.clone(), ok)
        };
        let at = self.index(&id);
        if at.is_none() && self.networks.len() >= usize::from(self.max) {
            return self.config_response(networking::BOUNDS_EXCEEDED, Some(id), None, out);
        }
        if !sound {
            return self.config_response(networking::OUT_OF_RANGE, Some(id), None, out);
        }
        let mut list = self.networks.clone();
        let index = match at {
            Some(i) => {
                list[i].secret = secret;
                i
            }
            None => {
                list.push(Network {
                    id: id.clone(),
                    secret,
                });
                list.len() - 1
            }
        };
        self.apply(list, out);
        let tag = if command == cmd::ADD_OR_UPDATE_WIFI_NETWORK {
            2
        } else {
            1
        };
        self.breadcrumb(fields, tag, call, out);
        self.config_response(networking::SUCCESS, Some(id), Some(index), out)
    }

    fn remove(&mut self, fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        if let Some(r) = self.checks(call) {
            return r;
        }
        let Some(id) = Self::network_id(fields) else {
            return self.config_response(networking::OUT_OF_RANGE, None, None, out);
        };
        let Some(i) = self.index(&id) else {
            return self.config_response(networking::NETWORK_ID_NOT_FOUND, Some(id), None, out);
        };
        let mut list = self.networks.clone();
        list.remove(i);
        let emptied = list.is_empty();
        self.apply(list, out);
        self.breadcrumb(fields, 1, call, out);
        let r = self.config_response(networking::SUCCESS, Some(id), Some(i), out);
        if emptied {
            self.none_configured(out);
        }
        r
    }

    fn reorder(&mut self, fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        if let Some(r) = self.checks(call) {
            return r;
        }
        let Some(id) = Self::network_id(fields) else {
            return self.config_response(networking::OUT_OF_RANGE, None, None, out);
        };
        let Some(to) = member(fields, 1).and_then(super::uint) else {
            return status(Status::INVALID_COMMAND);
        };
        let Some(from) = self.index(&id) else {
            return self.config_response(networking::NETWORK_ID_NOT_FOUND, Some(id), None, out);
        };
        let Some(to) = usize::try_from(to)
            .ok()
            .filter(|t| *t < self.networks.len())
        else {
            return self.config_response(networking::OUT_OF_RANGE, Some(id), None, out);
        };
        if from != to {
            let mut list = self.networks.clone();
            let n = list.remove(from);
            list.insert(to, n);
            self.apply(list, out);
        }
        self.breadcrumb(fields, 2, call, out);
        self.config_response(networking::SUCCESS, Some(id), Some(to), out)
    }

    fn scan(&mut self, fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        if let Some(r) = self.checks(call) {
            return r;
        }
        if self.busy.is_some() {
            return status(Status::BUSY);
        }
        // The SSID only means something to a Wi-Fi interface.
        let ssid = match (self.thread(), member(fields, 0)) {
            (true, _) | (false, None | Some(Value::Null)) => None,
            (false, Some(Value::Bytes(b))) if (1..=32).contains(&b.len()) => Some(b.clone()),
            (false, Some(Value::Bytes(_))) => {
                let error = self.last_error;
                let id = self.last_id.clone();
                self.set_last(Some(networking::OUT_OF_RANGE), id, error, out);
                return Invoked::Response(
                    cmd::SCAN_NETWORKS_RESPONSE,
                    self.empty_scan(networking::OUT_OF_RANGE),
                );
            }
            (false, Some(_)) => return status(Status::INVALID_COMMAND),
        };
        self.busy = Some(Busy::Scan { ssid: ssid.clone() });
        out.effects
            .push(Effect::NetworkCommissioning(Action::Scan { ssid }));
        Invoked::Response(
            cmd::SCAN_NETWORKS_RESPONSE,
            self.empty_scan(networking::SUCCESS),
        )
    }

    fn empty_scan(&self, st: u8) -> Value {
        let results = if self.thread() { 3 } else { 2 };
        Value::Structure(vec![
            ctx(0, Value::Unsigned(st.into())),
            ctx(results, Value::Array(Vec::new())),
        ])
    }

    fn connect(&mut self, fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        if let Some(r) = self.checks(call) {
            return r;
        }
        if self.busy.is_some() {
            return status(Status::BUSY);
        }
        let respond = |s: &mut Self, st: u8, id: Option<Vec<u8>>, out: &mut Out| {
            s.set_last(Some(st), id, None, out);
            Invoked::Response(
                cmd::CONNECT_NETWORK_RESPONSE,
                connect_response(st, None, None),
            )
        };
        let Some(id) = Self::network_id(fields) else {
            return respond(self, networking::OUT_OF_RANGE, None, out);
        };
        let Some(i) = self.index(&id) else {
            return respond(self, networking::NETWORK_ID_NOT_FOUND, Some(id), out);
        };
        self.note_tentative();
        self.busy = Some(Busy::Connect { id });
        self.starting = true;
        out.effects
            .push(Effect::NetworkCommissioning(Action::Connect(
                self.networks[i].clone(),
            )));
        Invoked::Response(
            cmd::CONNECT_NETWORK_RESPONSE,
            connect_response(networking::SUCCESS, None, None),
        )
    }

    /// The radio's ScanNetworksResponse, as the node is to send it.
    fn scanned(
        &mut self,
        ssid: Option<&[u8]>,
        request: &Value,
        fields: &Value,
        out: &mut Out,
    ) -> Value {
        let st = member(fields, 0)
            .and_then(super::uint)
            .and_then(|s| u8::try_from(s).ok())
            .filter(|s| *s <= networking::UNKNOWN_ERROR)
            .unwrap_or(networking::UNKNOWN_ERROR);
        let error = self.last_error;
        let id = self.last_id.clone();
        self.set_last(Some(st), id, error, out);
        let tag = if self.thread() { 3 } else { 2 };
        let mut results: Vec<Element> = match member(fields, tag) {
            Some(Value::Array(l) | Value::List(l)) if st == networking::SUCCESS => l.clone(),
            _ => Vec::new(),
        };
        if let Some(ssid) = ssid {
            // A directed scan is restricted to its SSID.
            results.retain(|e| member(&e.value, 1) == Some(&Value::Bytes(ssid.to_vec())));
        }
        // The strongest first: by RSSI for Wi-Fi (those without one
        // last), by LQI for Thread.
        let key = |e: &Element| -> i64 {
            if tag == 3 {
                member(&e.value, 7).and_then(int).unwrap_or(0)
            } else {
                member(&e.value, 5).and_then(int).unwrap_or(i64::MIN)
            }
        };
        results.sort_by_key(|e| std::cmp::Reverse(key(e)));
        let mut m = vec![ctx(0, Value::Unsigned(st.into()))];
        if let Some(Value::Utf8(t)) = member(fields, 1) {
            // DebugText is at most 512 bytes here (11.9.7.2): a longer
            // text from the radio is cut at a character boundary.
            let mut end = t.len().min(512);
            while !t.is_char_boundary(end) {
                end -= 1;
            }
            m.push(ctx(1, Value::Utf8(t[..end].to_string())));
        }
        m.push(ctx(tag, Value::Array(results)));
        if st == networking::SUCCESS {
            out.breadcrumb = member(request, 1).and_then(super::uint);
        }
        Value::Structure(m)
    }

    /// The radio's ConnectNetworkResponse, as the node is to send it.
    fn connected_to(
        &mut self,
        id: Vec<u8>,
        request: &Value,
        fields: &Value,
        out: &mut Out,
    ) -> Value {
        let st = member(fields, 0)
            .and_then(super::uint)
            .and_then(|s| u8::try_from(s).ok())
            .filter(|s| *s <= networking::UNKNOWN_ERROR)
            .unwrap_or(networking::UNKNOWN_ERROR);
        let error = if st == networking::SUCCESS {
            None
        } else {
            member(fields, 2)
                .and_then(int)
                .and_then(|e| i32::try_from(e).ok())
        };
        self.set_last(Some(st), Some(id.clone()), error, out);
        if st == networking::SUCCESS {
            if !self.mirror {
                self.set_connected(Some(id), out);
            }
            out.breadcrumb = member(request, 1).and_then(super::uint);
        } else if self.connected.as_ref() == Some(&id) && !self.mirror {
            self.set_connected(None, out);
        }
        let debug = match member(fields, 1) {
            Some(Value::Utf8(t)) => Some(t.as_str()),
            _ => None,
        };
        connect_response(st, debug, error)
    }

    /// The border router's dataset and interface, as the list.
    fn follow_router(&mut self, out: &mut Out) {
        let list: Vec<Network> = self
            .router
            .0
            .as_deref()
            .and_then(Network::thread)
            .into_iter()
            .collect();
        let connected = list.first().filter(|_| self.router.1).map(|n| n.id.clone());
        if list.is_empty() && !self.networks.is_empty() {
            self.none_configured(out);
        }
        if self.networks != list {
            let ids = |l: &[Network]| l.iter().map(|n| n.id.clone()).collect::<Vec<_>>();
            if ids(&self.networks) != ids(&list) {
                out.changed.push((ID, attr::NETWORKS));
            }
            self.networks = list;
        }
        self.set_connected(connected, out);
    }
}

impl Part for NetworkCommissioning {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        InstanceConfig {
            feature_map: if self.thread() {
                feature::THREAD
            } else {
                feature::WIFI
            },
            ..Default::default()
        }
    }

    fn built(&mut self, endpoint_clusters: &[u32], _supported_fabrics: u8) {
        self.mirror = self.thread() && endpoint_clusters.contains(&tbr::ID);
    }

    fn check(&self) -> Result<(), ()> {
        let mut ok = self.max >= 1 && self.networks.len() <= usize::from(self.max);
        let mut ids: Vec<&[u8]> = self.networks.iter().map(|n| n.id.as_slice()).collect();
        ids.sort_unstable();
        ids.dedup();
        ok &= ids.len() == self.networks.len();
        ok &= match &self.interface {
            Interface::WiFi { bands } => {
                !bands.is_empty()
                    && bands.iter().all(|b| *b <= 5)
                    && self
                        .networks
                        .iter()
                        .all(|n| (1..=32).contains(&n.id.len()) && credentials_ok(&n.secret))
            }
            Interface::Thread { features, .. } => {
                *features < 1 << 5
                    && self
                        .networks
                        .iter()
                        .all(|n| Network::thread(&n.secret).as_ref() == Some(n))
            }
        };
        // DEV 15.4.4: one network beside a border router, whose active
        // dataset it is.
        if self.mirror {
            ok &= self.max == 1 && self.networks.is_empty();
        }
        if ok { Ok(()) } else { Err(()) }
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        Ok(match attribute {
            attr::MAX_NETWORKS => Value::Unsigned(self.max.into()),
            attr::NETWORKS => self.networks_value(),
            attr::SCAN_MAX_TIME_SECONDS => Value::Unsigned(self.scan_max.into()),
            attr::CONNECT_MAX_TIME_SECONDS => Value::Unsigned(self.connect_max.into()),
            attr::INTERFACE_ENABLED => Value::Bool(self.enabled),
            attr::LAST_NETWORKING_STATUS => super::opt_u(self.last_status),
            attr::LAST_NETWORK_ID => self
                .last_id
                .as_ref()
                .map_or(Value::Null, |i| Value::Bytes(i.clone())),
            attr::LAST_CONNECT_ERROR_VALUE => self
                .last_error
                .map_or(Value::Null, |e| Value::Signed(e.into())),
            attr::SUPPORTED_WIFI_BANDS => match &self.interface {
                Interface::WiFi { bands } => Value::Array(
                    bands
                        .iter()
                        .map(|b| Element::anonymous(Value::Unsigned((*b).into())))
                        .collect(),
                ),
                Interface::Thread { .. } => return Err(Status::UNSUPPORTED_ATTRIBUTE),
            },
            attr::SUPPORTED_THREAD_FEATURES | attr::THREAD_VERSION => match &self.interface {
                Interface::Thread { features, version } => Value::Unsigned(
                    if attribute == attr::THREAD_VERSION {
                        *version
                    } else {
                        *features
                    }
                    .into(),
                ),
                Interface::WiFi { .. } => return Err(Status::UNSUPPORTED_ATTRIBUTE),
            },
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    fn write(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match (attribute, value) {
            (attr::INTERFACE_ENABLED, Value::Bool(b)) => {
                self.set_enabled(*b, out);
                // Beside a border router it is the router's interface
                // too (DEV 15.4.4).
                if self.mirror && !self.follows {
                    self.router_enable = Some(*b);
                }
                Ok(())
            }
            (attr::INTERFACE_ENABLED, _) => Err(Status::INVALID_DATA_TYPE),
            _ => Err(Status::UNSUPPORTED_WRITE),
        }
    }

    fn invoke(&mut self, command: u32, fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        match command {
            cmd::SCAN_NETWORKS => self.scan(fields, call, out),
            cmd::ADD_OR_UPDATE_WIFI_NETWORK if !self.thread() => {
                self.add_or_update(command, fields, call, out)
            }
            cmd::ADD_OR_UPDATE_THREAD_NETWORK if self.thread() => {
                self.add_or_update(command, fields, call, out)
            }
            cmd::REMOVE_NETWORK => self.remove(fields, call, out),
            cmd::CONNECT_NETWORK => self.connect(fields, call, out),
            cmd::REORDER_NETWORK => self.reorder(fields, call, out),
            _ => status(Status::UNSUPPORTED_COMMAND),
        }
    }

    fn defers_command(&self, command: u32) -> bool {
        // The radio's outcome is the answer to a scan or connection it
        // was given; one the node refused itself is answered at once.
        matches!(
            (command, &self.busy),
            (cmd::SCAN_NETWORKS, Some(Busy::Scan { .. }))
                | (cmd::CONNECT_NETWORK, Some(Busy::Connect { .. }))
        )
    }

    fn keeps(&self, command: u32) -> bool {
        // The list and its credentials are the node's own data; the
        // radio is told of each change.
        matches!(
            command,
            cmd::ADD_OR_UPDATE_WIFI_NETWORK
                | cmd::ADD_OR_UPDATE_THREAD_NETWORK
                | cmd::REMOVE_NETWORK
                | cmd::REORDER_NETWORK
        )
    }

    fn keep_pending(&mut self, ran: &dyn Part) {
        if let Some(r) = ran.as_any().downcast_ref::<Self>() {
            self.busy = r.busy.clone();
            self.starting |= r.starting;
            if self.tentative.is_none() && matches!(r.busy, Some(Busy::Connect { .. })) {
                self.tentative = r.tentative.clone();
            }
        }
    }

    fn command_failed(&mut self, command: u32, _now: u64, _out: &mut Out) {
        if matches!(command, cmd::SCAN_NETWORKS | cmd::CONNECT_NETWORK) {
            self.busy = None;
        }
    }

    fn answered(
        &mut self,
        command: u32,
        request: &Value,
        response: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Option<Value> {
        match (command, self.busy.take()) {
            (cmd::SCAN_NETWORKS, Some(Busy::Scan { ssid })) => {
                Some(self.scanned(ssid.as_deref(), request, response, out))
            }
            (cmd::CONNECT_NETWORK, Some(Busy::Connect { id })) => {
                Some(self.connected_to(id, request, response, out))
            }
            (_, b) => {
                self.busy = b;
                None
            }
        }
    }

    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match (attribute, value) {
            (attr::INTERFACE_ENABLED, Value::Bool(b)) if !self.mirror => self.set_enabled(*b, out),
            (attr::NETWORKS, Value::Null) if !self.mirror => self.set_connected(None, out),
            (attr::NETWORKS, Value::Bytes(id)) if !self.mirror => {
                if !(1..=32).contains(&id.len()) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.set_connected(Some(id.clone()), out);
            }
            (attr::LAST_NETWORKING_STATUS, v) => {
                let st = match v {
                    Value::Null => None,
                    Value::Unsigned(s) if *s <= u64::from(networking::UNKNOWN_ERROR) => {
                        Some(*s as u8)
                    }
                    _ => return Err(Status::CONSTRAINT_ERROR),
                };
                let (id, error) = (self.last_id.clone(), self.last_error);
                // A success leaves no error value (11.9.6.8).
                let error = error.filter(|_| st != Some(networking::SUCCESS));
                self.set_last(st, id, error, out);
            }
            (attr::LAST_NETWORK_ID, v) => {
                let id = match v {
                    Value::Null => None,
                    Value::Bytes(b) if (1..=32).contains(&b.len()) => Some(b.clone()),
                    _ => return Err(Status::CONSTRAINT_ERROR),
                };
                let (st, error) = (self.last_status, self.last_error);
                self.set_last(st, id, error, out);
            }
            (attr::LAST_CONNECT_ERROR_VALUE, v) => {
                let error = match v {
                    Value::Null => None,
                    v => Some(
                        int(v)
                            .and_then(|e| i32::try_from(e).ok())
                            .ok_or(Status::CONSTRAINT_ERROR)?,
                    ),
                };
                if error.is_some() && self.last_status == Some(networking::SUCCESS) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                let (st, id) = (self.last_status, self.last_id.clone());
                self.set_last(st, id, error, out);
            }
            (attr::INTERFACE_ENABLED | attr::NETWORKS, _) if !self.mirror => {
                return Err(Status::CONSTRAINT_ERROR);
            }
            (attr::INTERFACE_ENABLED | attr::NETWORKS, _) => {
                // Beside a border router they follow its reports.
                return Err(Status::UNSUPPORTED_WRITE);
            }
            (
                attr::MAX_NETWORKS
                | attr::SCAN_MAX_TIME_SECONDS
                | attr::CONNECT_MAX_TIME_SECONDS
                | attr::SUPPORTED_WIFI_BANDS
                | attr::SUPPORTED_THREAD_FEATURES
                | attr::THREAD_VERSION,
                _,
            ) => return Err(Status::UNSUPPORTED_WRITE),
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
        Ok(())
    }

    fn follow_reports(&mut self) {
        self.follows = true;
    }

    fn power_up(&mut self, _starts_on: bool, out: &mut Out) {
        if !self.mirror {
            out.effects
                .push(Effect::NetworkCommissioning(Action::Configure(
                    self.networks.clone(),
                )));
        }
    }

    fn watches_all(&self) -> Vec<(u32, u32)> {
        if self.mirror {
            vec![
                (tbr::ID, tbr::OWN_NETWORK),
                (tbr::ID, tbr::attr::INTERFACE_ENABLED),
            ]
        } else {
            Vec::new()
        }
    }

    fn watched_at(&mut self, _cluster: u32, attribute: u32, value: &Value, out: &mut Out) {
        match (attribute, value) {
            (tbr::OWN_NETWORK, Value::Bytes(raw)) => self.router.0 = Some(raw.clone()),
            (tbr::OWN_NETWORK, _) => self.router.0 = None,
            (tbr::attr::INTERFACE_ENABLED, Value::Bool(b)) => {
                self.router.1 = *b;
                self.set_enabled(*b, out);
            }
            _ => return,
        }
        self.follow_router(out);
    }

    fn acts_among(&self) -> bool {
        self.mirror
    }

    fn among(&mut self, _now: u64, peers: &mut BTreeMap<u32, Box<dyn Part>>, out: &mut Out) {
        if let Some(on) = self.router_enable.take()
            && let Some(r) = peers.get_mut(&tbr::ID)
        {
            let _ = r.report(tbr::attr::INTERFACE_ENABLED, &Value::Bool(on), 0, out);
        }
        let Some(d) = self.to_router.take() else {
            return;
        };
        if let Some(r) = peers.get_mut(&tbr::ID) {
            let _ = r.report(
                tbr::attr::ACTIVE_DATASET_TIMESTAMP,
                &d.map_or(Value::Null, Value::Bytes),
                0,
                out,
            );
            if !self.router.1 {
                let _ = r.report(tbr::attr::INTERFACE_ENABLED, &Value::Bool(true), 0, out);
            }
        }
    }

    fn fail_safe_committed(&mut self, _now: u64, out: &mut Out) {
        if self.tentative.take().is_some() {
            out.persist = true;
        }
    }

    fn fail_safe_expired(&mut self, _now: u64, out: &mut Out) -> Option<u32> {
        let waiting = match self.busy {
            Some(Busy::Connect { .. }) => {
                self.busy = None;
                Some(cmd::CONNECT_NETWORK)
            }
            _ => None,
        };
        let Some(t) = self.tentative.take() else {
            return waiting;
        };
        if self.mirror {
            let now = self.networks.first().map(|n| n.secret.clone());
            let before = t.networks.first().map(|n| n.secret.clone());
            if now != before {
                out.effects.push(Effect::ThreadBorderRouter(match &before {
                    Some(raw) => tbr::Action::SetActiveDataset(raw.clone()),
                    None => tbr::Action::Abandon,
                }));
                if !self.follows {
                    self.to_router = Some(before);
                }
            }
            return waiting;
        }
        let ids = |l: &[Network]| l.iter().map(|n| n.id.clone()).collect::<Vec<_>>();
        if ids(&self.networks) != ids(&t.networks) {
            out.changed.push((ID, attr::NETWORKS));
        }
        self.networks = t.networks.clone();
        if self.networks.is_empty() {
            self.none_configured(out);
        }
        out.effects
            .push(Effect::NetworkCommissioning(Action::Revert(t.networks)));
        if !self.follows {
            let c = t.connected;
            self.set_connected(c, out);
        }
        waiting
    }

    fn connect_starting(&mut self) -> bool {
        std::mem::take(&mut self.starting)
    }

    fn other_connecting(&mut self, out: &mut Out) {
        let unlisted = self
            .connected
            .as_ref()
            .is_some_and(|c| self.index(c).is_none());
        if unlisted {
            out.effects
                .push(Effect::NetworkCommissioning(Action::Disconnect));
            if !self.follows {
                self.connected = None;
            }
        }
    }

    fn save(&self) -> Option<Value> {
        // What is saved is the configuration the fail-safe context last
        // committed (11.9.8.3).
        let list = self
            .tentative
            .as_ref()
            .map_or(&self.networks, |t| &t.networks);
        let list = if self.mirror { &Vec::new() } else { list };
        Some(Value::Structure(vec![
            ctx(0, Value::Bool(self.enabled)),
            ctx(
                1,
                Value::Array(
                    list.iter()
                        .map(|n| {
                            Element::anonymous(Value::Structure(vec![
                                ctx(0, Value::Bytes(n.id.clone())),
                                ctx(1, Value::Bytes(n.secret.clone())),
                            ]))
                        })
                        .collect(),
                ),
            ),
        ]))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        if let Some(Value::Bool(b)) = member(saved, 0) {
            self.enabled = *b;
        }
        if self.mirror {
            return Ok(());
        }
        if let Some(Value::Array(l)) = member(saved, 1) {
            let list: Vec<Network> = l
                .iter()
                .filter_map(|e| match (member(&e.value, 0), member(&e.value, 1)) {
                    (Some(Value::Bytes(id)), Some(Value::Bytes(s))) => Some(Network {
                        id: id.clone(),
                        secret: s.clone(),
                    }),
                    _ => None,
                })
                .take(usize::from(self.max))
                .collect();
            self.networks = list;
        }
        Ok(())
    }
}

impl super::Device {
    /// With a Network Commissioning cluster for a Wi-Fi or Thread
    /// interface (Core 11.9), on an endpoint that is a Secondary Network
    /// Interface (DEV 2.8). Beside a Thread Border Router Management
    /// cluster it shows the border router's network (DEV 15.4.4). A
    /// configuration outside the cluster's rules fails the build: no
    /// room for a network, more networks than room, a NetworkID twice, a
    /// Wi-Fi interface without a band or with credentials of a length
    /// 11.9.7.3 does not list, a Thread network whose dataset is not a
    /// complete active dataset, or, beside a border router, MaxNetworks
    /// other than 1 or networks of its own.
    pub fn with_network_commissioning(self, config: Config) -> Self {
        self.with_part(NetworkCommissioning::new(config))
    }
}
