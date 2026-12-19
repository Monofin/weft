//! Network Recovery (Core 5.9), the Administrator's side, provisional.
//!
//! Before a network change, an Administrator keeps each node's
//! RecoveryIdentifier ([`RecoveryDirectory`], read with
//! [`recovery_identifier_path`]). When a node it knows announces its need
//! for recovery ([`parse_ble_advertising_data`], [`parse_ble_service_data`],
//! [`parse_paf_service_info`]), the [`RecoveryFlow`] takes it through the
//! steps of 5.9.3 as a state machine with no I/O, as
//! [`crate::commissioning::Commissioning`] does for commissioning:
//!
//! - [`Output::Ask`]: the user's consent ([`Question::Consent`], asked
//!   before anything is given to the node; without it the flow ends), and
//!   the notices about the change ([`Question::Notices`]).
//! - [`Output::ConnectChannel`]: open a recovery channel to the node and
//!   CASE over it ([`crate::commissioner::Commissioner::recovery_channel_opened`],
//!   [`crate::commissioner::Commissioner::connect_over_channel`]); reply
//!   [`Reply::CaseOpen`].
//! - [`Output::Send`]: send a request on the recovery session or on the
//!   operational session ([`crate::commissioner::Commissioner::request`]),
//!   and reply with its outcome.
//! - [`Output::CloseRecoverySession`]: close the recovery session and its
//!   channel; reply [`Input::Closed`].
//! - [`Output::OpenCase`]: find the node with operational discovery and
//!   open CASE ([`crate::commissioner::Commissioner::connect`]); reply
//!   [`Reply::CaseOpen`] or [`Reply::Failed`].
//! - [`Output::Done`].

use std::time::{Duration, Instant};

use weft_im::AttributePath;
use weft_tlv::Value;

use crate::commissioning::{NetworkCredentials, Reply, Request, transport_margin};
use crate::fields::{self, Attributes, structure};
use crate::ids::{general_commissioning as gc, network_commissioning as nc};
use crate::setup::{NetworkNotice, network_change_notices};

/// RecoveryIdentifier (General Commissioning 0x000A).
pub const RECOVERY_IDENTIFIER: u32 = 0x000A;

/// How long a Recovery Node keeps its own fail-safe after CASE over the
/// recovery channel; the Administrator arms it within that (5.9.3 steps
/// 10, 11).
pub const ARM_WITHIN: Duration = Duration::from_secs(60);

/// The path of a node's RecoveryIdentifier, to read before the network's
/// credentials change, during commissioning for instance (5.9.3 step 1).
pub fn recovery_identifier_path() -> AttributePath {
    AttributePath::new(0, gc::ID, RECOVERY_IDENTIFIER)
}

/// The RecoveryIdentifiers of the nodes an Administrator looks after.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveryDirectory {
    nodes: Vec<(u64, [u8; 8])>,
}

impl RecoveryDirectory {
    /// Keeps `node_id`'s RecoveryIdentifier, as read. Whether it was one.
    pub fn remember(&mut self, node_id: u64, identifier: &Value) -> bool {
        let Value::Bytes(b) = identifier else {
            return false;
        };
        let Ok(id) = <[u8; 8]>::try_from(b.as_slice()) else {
            return false;
        };
        self.nodes.retain(|(n, _)| *n != node_id);
        self.nodes.push((node_id, id));
        true
    }

    /// The node announcing `identifier`, if it is one of ours.
    pub fn node_of(&self, identifier: [u8; 8]) -> Option<u64> {
        self.nodes
            .iter()
            .find(|(_, id)| *id == identifier)
            .map(|(n, _)| *n)
    }

    /// Forgets a node (it left the fabric, say).
    pub fn forget(&mut self, node_id: u64) {
        self.nodes.retain(|(n, _)| *n != node_id);
    }
}

/// A Network Recovery advertisement (Core 5.4.2.5.6 Table 74, 5.4.2.6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryAdvertisement {
    /// The Recovery ID.
    pub recovery_id: [u8; 8],
    /// GATT-based Additional Data is offered.
    pub additional_data: bool,
}

/// The Matter service data of a BLE advertisement, when it is a Network
/// Recovery one (OpCode 0x01, version 0): the Recovery ID it carries.
pub fn parse_ble_service_data(d: &[u8]) -> Option<RecoveryAdvertisement> {
    if d.len() < 11 || d[0] != 0x01 || d[1] >> 4 != 0 {
        return None;
    }
    Some(RecoveryAdvertisement {
        recovery_id: d[2..10].try_into().ok()?,
        additional_data: d[10] & 1 != 0,
    })
}

/// A whole BLE advertising data block: the Matter service data (16-bit
/// UUID 0xFFF6) in it, when it is a Network Recovery one.
pub fn parse_ble_advertising_data(adv: &[u8]) -> Option<RecoveryAdvertisement> {
    let mut i = 0;
    while i < adv.len() {
        let len = usize::from(adv[i]);
        if len == 0 {
            break;
        }
        let ad = adv.get(i + 1..i + 1 + len)?;
        if ad[0] == 0x16 && ad.len() >= 3 && ad[1..3] == 0xFFF6u16.to_le_bytes() {
            return parse_ble_service_data(&ad[3..]);
        }
        i += 1 + len;
    }
    None
}

/// The service_specific_info of a Wi-Fi USD publish, when it is a
/// Network Recovery one (Device OpCode 0x01, Table 77).
pub fn parse_paf_service_info(d: &[u8]) -> Option<RecoveryAdvertisement> {
    parse_ble_service_data(d)
}

/// What the flow needs.
#[derive(Clone, Debug, PartialEq)]
pub struct Params {
    /// The Recovery Node.
    pub node_id: u64,
    /// The endpoint of its Network Commissioning cluster for the network.
    pub endpoint: u16,
    /// The operational network's new credentials. The flow does not start
    /// without them (5.9.3 step 2).
    pub network: Option<NetworkCredentials>,
    /// The NetworkID of a configuration to remove first, if wanted (5.9.3
    /// step 12).
    pub remove: Option<Vec<u8>>,
    /// The fail-safe expiry to arm with.
    pub fail_safe_seconds: u16,
    /// The user's consent was obtained earlier (5.9.3 step 6 may come
    /// first): the flow does not ask again.
    pub consent: bool,
}

/// Which session a request goes over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Session {
    /// The CASE session over the recovery channel.
    Recovery,
    /// The CASE session over the operational network.
    Operational,
}

/// Something to put to the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Question {
    /// May this node be given the new credentials (5.9.2, 5.9.3 step 6)?
    Consent {
        /// The node.
        node_id: u64,
    },
    /// What changing the node's networks may do (11.9.8.3); proceed or
    /// not.
    Notices(Vec<NetworkNotice>),
}

/// What the flow wants done next.
#[derive(Clone, Debug, PartialEq)]
pub enum Output {
    /// Ask the user; answer with [`Input::Answer`].
    Ask(Question),
    /// Open a recovery channel to the node and CASE over it.
    ConnectChannel {
        /// The node.
        node_id: u64,
    },
    /// Send a request and reply with its outcome.
    Send(Session, Request),
    /// Close the recovery session and its channel; reply
    /// [`Input::Closed`].
    CloseRecoverySession,
    /// Find the node on the operational network and open CASE.
    OpenCase {
        /// The node.
        node_id: u64,
        /// How long to look before giving up.
        wait: Duration,
    },
    /// The flow is over.
    Done(Result<Recovered, Failure>),
}

/// A recovered node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recovered {
    /// The node.
    pub node_id: u64,
    /// The NetworkID it is on now.
    pub network_id: Vec<u8>,
}

/// Why the flow ended without recovering the node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// No new credentials were given (5.9.3 step 2).
    NoCredentials,
    /// The user did not consent, or declined after the notices.
    Declined,
    /// CASE over the recovery channel or the operational network failed.
    Unreachable,
    /// The fail-safe could not be armed (5.9.3 step 11): the session was
    /// closed. The ErrorCode, or `None` without a response.
    FailSafe(Option<u64>),
    /// A NetworkingStatus other than Success.
    Networking(u64),
    /// A request failed without a usable answer.
    Request,
    /// CommissioningComplete answered this ErrorCode.
    Complete(u64),
}

/// What came in.
#[derive(Clone, Debug, PartialEq)]
pub enum Input {
    /// Begin.
    Start,
    /// The user's answer.
    Answer(bool),
    /// The outcome of the last connection or request.
    Reply(Reply),
    /// The recovery session is closed.
    Closed,
}

#[derive(Clone, Debug, PartialEq)]
enum State {
    Idle,
    Consent,
    Channel,
    Arm,
    Read,
    Notices,
    Remove,
    Add,
    Rearm,
    Connect,
    CloseThen(Box<Option<Failure>>),
    Case,
    Complete,
    Disarm(Failure),
    Done,
}

/// The Administrator's Network Recovery flow for one node.
#[derive(Clone, Debug)]
pub struct RecoveryFlow {
    params: Params,
    state: State,
    attrs: Attributes,
    case_at: Option<Instant>,
    concurrent: bool,
}

fn invoke(
    endpoint: u16,
    cluster: u32,
    command: u32,
    f: Vec<(u8, Value)>,
    response: Option<u32>,
    wait: bool,
) -> Request {
    Request::Invoke {
        endpoint,
        cluster,
        command,
        fields: structure(f),
        response,
        timed: false,
        wait,
    }
}

fn arm(seconds: u64) -> Request {
    invoke(
        0,
        gc::ID,
        gc::ARM_FAIL_SAFE,
        vec![(0, Value::Unsigned(seconds)), (1, Value::Unsigned(0))],
        Some(gc::ARM_FAIL_SAFE_RESPONSE),
        true,
    )
}

fn response_fields(input: &Input) -> Option<&Value> {
    match input {
        Input::Reply(Reply::Invoke(Some(r))) => fields::response_fields(r),
        _ => None,
    }
}

impl RecoveryFlow {
    /// A flow with these parameters.
    pub fn new(params: Params) -> Self {
        Self {
            params,
            state: State::Idle,
            attrs: Attributes::default(),
            case_at: None,
            concurrent: true,
        }
    }

    /// By when the fail-safe must be armed, once CASE over the recovery
    /// channel is up (5.9.3 step 11).
    pub fn arm_deadline(&self) -> Option<Instant> {
        self.case_at.map(|t| t + ARM_WITHIN)
    }

    /// The least time to wait for the response to `request`: a scan or a
    /// connection is given its interface's time and the transport's
    /// retries (Core 11.9.7.1, 11.9.7.8).
    pub fn response_wait(&self, request: &Request) -> Option<Duration> {
        let Request::Invoke {
            cluster: nc::ID,
            command,
            endpoint,
            ..
        } = request
        else {
            return None;
        };
        let a = match *command {
            nc::CONNECT_NETWORK => nc::CONNECT_MAX_TIME_SECONDS,
            nc::SCAN_NETWORKS => nc::SCAN_MAX_TIME_SECONDS,
            _ => return None,
        };
        let s = self
            .attrs
            .get(*endpoint, nc::ID, a)
            .and_then(fields::as_uint)?;
        Some(Duration::from_secs(s) + transport_margin())
    }

    fn connect_max(&self) -> u64 {
        self.attrs
            .get(self.params.endpoint, nc::ID, nc::CONNECT_MAX_TIME_SECONDS)
            .and_then(fields::as_uint)
            .unwrap_or(0)
    }

    fn done(&mut self, r: Result<Recovered, Failure>) -> Output {
        self.state = State::Done;
        Output::Done(r)
    }

    /// Ends the flow over the recovery session: closes it first.
    fn terminate(&mut self, f: Failure) -> Output {
        self.state = State::CloseThen(Box::new(Some(f)));
        Output::CloseRecoverySession
    }

    /// Feeds the flow and gets what to do next.
    pub fn step(&mut self, input: Input, now: Instant) -> Output {
        let state = std::mem::replace(&mut self.state, State::Done);
        match (state, input) {
            (State::Idle, Input::Start) => {
                if self.params.network.is_none() {
                    return self.done(Err(Failure::NoCredentials));
                }
                if self.params.consent {
                    self.state = State::Channel;
                    return Output::ConnectChannel {
                        node_id: self.params.node_id,
                    };
                }
                self.state = State::Consent;
                Output::Ask(Question::Consent {
                    node_id: self.params.node_id,
                })
            }
            (State::Consent, Input::Answer(true)) => {
                self.state = State::Channel;
                Output::ConnectChannel {
                    node_id: self.params.node_id,
                }
            }
            // Without consent nothing more is done (5.9.3 step 7).
            (State::Consent, _) => self.done(Err(Failure::Declined)),
            (State::Channel, Input::Reply(Reply::CaseOpen)) => {
                self.case_at = Some(now);
                self.state = State::Arm;
                Output::Send(Session::Recovery, arm(self.params.fail_safe_seconds.into()))
            }
            (State::Channel, _) => self.done(Err(Failure::Unreachable)),
            (State::Arm, input) => {
                let late = self.arm_deadline().is_some_and(|d| now > d);
                match response_fields(&input).and_then(|f| fields::uint(f, 0)) {
                    Some(0) if !late => {
                        self.state = State::Read;
                        let ep = self.params.endpoint;
                        let mut fabrics = AttributePath::new(
                            0,
                            crate::ids::operational_credentials::ID,
                            crate::ids::operational_credentials::FABRICS,
                        );
                        fabrics.endpoint = Some(0);
                        Output::Send(
                            Session::Recovery,
                            Request::ReadAll(vec![
                                AttributePath::new(0, gc::ID, gc::SUPPORTS_CONCURRENT_CONNECTION),
                                AttributePath::new(ep, nc::ID, nc::NETWORKS),
                                AttributePath::new(ep, nc::ID, nc::SCAN_MAX_TIME_SECONDS),
                                AttributePath::new(ep, nc::ID, nc::CONNECT_MAX_TIME_SECONDS),
                                fabrics,
                            ]),
                        )
                    }
                    Some(0) => self.terminate(Failure::FailSafe(None)),
                    e => self.terminate(Failure::FailSafe(e)),
                }
            }
            (State::Read, Input::Reply(Reply::Read(r))) => {
                self.attrs.extend(&r);
                self.concurrent = self
                    .attrs
                    .get(0, gc::ID, gc::SUPPORTS_CONCURRENT_CONNECTION)
                    .and_then(fields::as_bool)
                    .unwrap_or(true);
                let empty = Value::Array(vec![]);
                let networks = self
                    .attrs
                    .get(self.params.endpoint, nc::ID, nc::NETWORKS)
                    .cloned()
                    .unwrap_or_else(|| empty.clone());
                let fabrics = self
                    .attrs
                    .get(
                        0,
                        crate::ids::operational_credentials::ID,
                        crate::ids::operational_credentials::FABRICS,
                    )
                    .cloned()
                    .unwrap_or(empty);
                // Replacing a configuration with new credentials for the
                // same network adds nothing; any other NetworkID does.
                let id = self.params.network.as_ref().and_then(|n| n.network_id());
                let adding = !fields::items(&networks)
                    .iter()
                    .any(|e| fields::bytes(e, 0) == id.as_deref());
                let removing = self.params.remove.as_ref().is_some_and(|r| {
                    fields::items(&networks)
                        .iter()
                        .any(|e| fields::bytes(e, 0) == Some(r.as_slice()))
                });
                let notices = network_change_notices(&networks, &fabrics, adding, removing);
                if notices.is_empty() {
                    return self.remove_or_add();
                }
                self.state = State::Notices;
                Output::Ask(Question::Notices(notices))
            }
            (State::Read, _) => self.terminate(Failure::Request),
            (State::Notices, Input::Answer(true)) => self.remove_or_add(),
            (State::Notices, _) => {
                // Leave the node as it was: the fail-safe goes now.
                self.state = State::Disarm(Failure::Declined);
                Output::Send(Session::Recovery, arm(0))
            }
            (State::Disarm(f), _) => self.terminate(f),
            (State::Remove, _) => self.add(),
            (State::Add, input) => match response_fields(&input).and_then(|f| fields::uint(f, 0)) {
                Some(0) => {
                    // The fail-safe has to cover the connection and the
                    // discovery after it (11.9.7.8).
                    self.state = State::Rearm;
                    let s = u64::from(self.params.fail_safe_seconds) + self.connect_max();
                    Output::Send(Session::Recovery, arm(s))
                }
                Some(s) => self.terminate(Failure::Networking(s)),
                None => self.terminate(Failure::Request),
            },
            (State::Rearm, input) => match response_fields(&input).and_then(|f| fields::uint(f, 0))
            {
                Some(0) => {
                    self.state = State::Connect;
                    let id = self
                        .params
                        .network
                        .as_ref()
                        .and_then(|n| n.network_id())
                        .unwrap_or_default();
                    Output::Send(
                        Session::Recovery,
                        invoke(
                            self.params.endpoint,
                            nc::ID,
                            nc::CONNECT_NETWORK,
                            vec![(0, Value::Bytes(id)), (1, Value::Unsigned(0))],
                            Some(nc::CONNECT_NETWORK_RESPONSE),
                            self.concurrent,
                        ),
                    )
                }
                e => self.terminate(Failure::FailSafe(e)),
            },
            (State::Connect, input) => {
                if self.concurrent {
                    match response_fields(&input).and_then(|f| fields::uint(f, 0)) {
                        Some(0) => {}
                        Some(s) => return self.terminate(Failure::Networking(s)),
                        None => return self.terminate(Failure::Request),
                    }
                }
                // The rest goes over the operational network (5.9.3 step
                // 14); the recovery session is done with (5.9.1).
                self.state = State::CloseThen(Box::new(None));
                Output::CloseRecoverySession
            }
            (State::CloseThen(f), _) => match *f {
                Some(f) => self.done(Err(f)),
                None => {
                    self.state = State::Case;
                    // Discovery is given the connection's time and the
                    // fail-safe's margin (11.9.7.8).
                    let wait = Duration::from_secs(
                        self.connect_max() + u64::from(self.params.fail_safe_seconds),
                    );
                    Output::OpenCase {
                        node_id: self.params.node_id,
                        wait,
                    }
                }
            },
            (State::Case, Input::Reply(Reply::CaseOpen)) => {
                self.state = State::Complete;
                Output::Send(
                    Session::Operational,
                    invoke(
                        0,
                        gc::ID,
                        gc::COMMISSIONING_COMPLETE,
                        vec![],
                        Some(gc::COMMISSIONING_COMPLETE_RESPONSE),
                        true,
                    ),
                )
            }
            (State::Case, _) => self.done(Err(Failure::Unreachable)),
            (State::Complete, input) => {
                match response_fields(&input).and_then(|f| fields::uint(f, 0)) {
                    Some(0) => {
                        let network_id = self
                            .params
                            .network
                            .as_ref()
                            .and_then(|n| n.network_id())
                            .unwrap_or_default();
                        self.done(Ok(Recovered {
                            node_id: self.params.node_id,
                            network_id,
                        }))
                    }
                    Some(e) => self.done(Err(Failure::Complete(e))),
                    None => self.done(Err(Failure::Request)),
                }
            }
            (State::Done, _) => Output::Done(Err(Failure::Request)),
            (s, _) => {
                self.state = s;
                Output::Done(Err(Failure::Request))
            }
        }
    }

    fn remove_or_add(&mut self) -> Output {
        match self.params.remove.clone() {
            Some(id) => {
                self.state = State::Remove;
                Output::Send(
                    Session::Recovery,
                    invoke(
                        self.params.endpoint,
                        nc::ID,
                        nc::REMOVE_NETWORK,
                        vec![(0, Value::Bytes(id)), (1, Value::Unsigned(0))],
                        Some(nc::NETWORK_CONFIG_RESPONSE),
                        true,
                    ),
                )
            }
            None => self.add(),
        }
    }

    fn add(&mut self) -> Output {
        self.state = State::Add;
        let (cmd, f) = match self.params.network.clone().expect("checked at start") {
            NetworkCredentials::WiFi { ssid, credentials } => (
                nc::ADD_OR_UPDATE_WIFI_NETWORK,
                vec![(0, Value::Bytes(ssid)), (1, Value::Bytes(credentials))],
            ),
            NetworkCredentials::Thread { dataset } => (
                nc::ADD_OR_UPDATE_THREAD_NETWORK,
                vec![(0, Value::Bytes(dataset))],
            ),
        };
        Output::Send(
            Session::Recovery,
            invoke(
                self.params.endpoint,
                nc::ID,
                cmd,
                f,
                Some(nc::NETWORK_CONFIG_RESPONSE),
                true,
            ),
        )
    }
}
