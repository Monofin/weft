//! The client of Intermittently Connected Devices (Core 9.15.2, 9.16): who
//! to register and with which key, Check-In messages and what follows
//! them, interactions held for a Long Idle Time ICD until it is reachable,
//! the polling rates a client keeps to, the user's instructions for waking
//! the device, and noticing a device that became LIT-capable.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};

use weft_crypto::Drbg;
use weft_im::engine::client::Command;
use weft_im::{AttributePath, SubscribeRequest};
use weft_message::header::{MessageHeader, PayloadHeader};
use weft_message::ids::ProtocolId;
use weft_message::status::opcode;
use weft_tlv::Value;

use crate::im::{command, field_u64, fields};

pub use weft_node::clusters::icd_management::{ID, attr, cmd};
pub use weft_node::icd::check_in::ClientCounter;

/// The LongIdleTimeSupport feature bit.
pub const LONG_IDLE_TIME_SUPPORT: u32 = 1 << 2;
/// ClientTypeEnum: Permanent.
pub const PERMANENT: u8 = 0;
/// ClientTypeEnum: Ephemeral.
pub const EPHEMERAL: u8 = 1;

/// A registration to make: who receives Check-In messages, whose
/// subscriptions count, and how it lives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    /// CheckInNodeID.
    pub check_in_node: u64,
    /// MonitoredSubject.
    pub subject: u64,
    /// ClientType.
    pub client_type: u8,
}

/// Why a step was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IcdError {
    /// Already registered with this ICD on this fabric: one slot is all
    /// an ICD promises per fabric.
    AlreadyRegistered,
    /// The ICD is not known to this client.
    Unknown,
}

/// A Long Idle Time ICD this client deals with.
#[derive(Clone, Debug)]
struct Peer {
    key: [u8; 16],
    counter: ClientCounter,
    registration: Registration,
    lit: bool,
    instructions: Option<Instructions>,
    buffered: VecDeque<Command>,
    subscribed: bool,
    /// The new key of a refresh under way, until the ICD accepts it.
    refreshing: Option<[u8; 16]>,
}

/// How the user wakes the ICD, as it describes it (9.16.6.7, 9.16.6.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instructions {
    /// UserActiveModeTriggerHint bits.
    pub hint: u32,
    /// UserActiveModeTriggerInstruction.
    pub instruction: Option<String>,
}

impl Instructions {
    /// Text for the user (CORE-9.15.2.5-011).
    pub fn describe(&self) -> Vec<String> {
        use weft_node::icd::trigger as h;
        let n = self.instruction.as_deref().unwrap_or("");
        let mut out = Vec::new();
        let add = |bit: u32, text: String, out: &mut Vec<String>| {
            if self.hint & bit != 0 {
                out.push(text);
            }
        };
        add(h::POWER_CYCLE, "Power cycle the device".into(), &mut out);
        add(
            h::SETTINGS_MENU,
            "Use the device's settings menu".into(),
            &mut out,
        );
        add(h::CUSTOM_INSTRUCTION, n.to_owned(), &mut out);
        add(h::DEVICE_MANUAL, "See the device's manual".into(), &mut out);
        add(h::ACTUATE_SENSOR, "Actuate the sensor".into(), &mut out);
        add(
            h::ACTUATE_SENSOR_SECONDS,
            format!("Actuate the sensor for {n} seconds"),
            &mut out,
        );
        add(
            h::ACTUATE_SENSOR_TIMES,
            format!("Actuate the sensor {n} times"),
            &mut out,
        );
        add(
            h::ACTUATE_SENSOR_LIGHTS_BLINK,
            format!("Actuate the sensor until the light blinks {n}"),
            &mut out,
        );
        add(h::RESET_BUTTON, "Press the reset button".into(), &mut out);
        add(
            h::RESET_BUTTON_LIGHTS_BLINK,
            format!("Press the reset button until the light blinks {n}"),
            &mut out,
        );
        add(
            h::RESET_BUTTON_SECONDS,
            format!("Press the reset button for {n} seconds"),
            &mut out,
        );
        add(
            h::RESET_BUTTON_TIMES,
            format!("Press the reset button {n} times"),
            &mut out,
        );
        add(h::SETUP_BUTTON, "Press the setup button".into(), &mut out);
        add(
            h::SETUP_BUTTON_SECONDS,
            format!("Press the setup button for {n} seconds"),
            &mut out,
        );
        add(
            h::SETUP_BUTTON_LIGHTS_BLINK,
            format!("Press the setup button until the light blinks {n}"),
            &mut out,
        );
        add(
            h::SETUP_BUTTON_TIMES,
            format!("Press the setup button {n} times"),
            &mut out,
        );
        add(
            h::APP_DEFINED_BUTTON,
            format!("Press the button labelled {n}"),
            &mut out,
        );
        out
    }
}

/// What a Check-In message calls for.
#[derive(Clone, Debug, PartialEq)]
pub struct CheckedIn {
    /// The ICD that checked in: the one whose key opened the message.
    pub node: u64,
    /// The interactions held for it, to send now, in order
    /// (CORE-9.15.2.5-004).
    pub send: Vec<Command>,
    /// Subscribe again: the client has no subscription with it
    /// (CORE-9.15.2.5-005).
    pub subscribe: Option<SubscribeRequest>,
    /// The ICD is active: a session started now uses the active interval
    /// for MRP (CORE-9.15.2.5-006).
    pub active: bool,
    /// Half the key's counter space is used and no refresh is under way
    /// yet: register a new key with [`IcdClient::refresh`].
    pub refresh_key: bool,
}

/// The ICD client of one node on one fabric.
#[derive(Clone, Debug)]
pub struct IcdClient {
    own_node: u64,
    ephemeral: bool,
    administrator: bool,
    stationary: Option<u64>,
    peers: BTreeMap<u64, Peer>,
    keys: BTreeSet<[u8; 16]>,
}

impl IcdClient {
    /// A client that is `own_node`, ephemeral (a phone, say) or not, with
    /// Administer privilege on the ICDs or not; `stationary` names a
    /// controller that stays on the network, to register in its place.
    pub fn new(
        own_node: u64,
        ephemeral: bool,
        administrator: bool,
        stationary: Option<u64>,
    ) -> Self {
        Self {
            own_node,
            ephemeral,
            administrator,
            stationary,
            peers: BTreeMap::new(),
            keys: BTreeSet::new(),
        }
    }

    /// Who to register with an ICD: a stationary controller rather than
    /// an ephemeral client (CORE-9.15.2.2-003, -008, -010), the client
    /// itself as ephemeral when there is none (CORE-9.15.2.2-009), else
    /// the client itself.
    pub fn who(&self) -> Registration {
        match (self.ephemeral, self.stationary) {
            (true, Some(s)) => Registration {
                check_in_node: s,
                subject: s,
                client_type: PERMANENT,
            },
            (true, None) => Registration {
                check_in_node: self.own_node,
                subject: self.own_node,
                client_type: EPHEMERAL,
            },
            (false, _) => Registration {
                check_in_node: self.own_node,
                subject: self.own_node,
                client_type: PERMANENT,
            },
        }
    }

    /// RegisterClient for `icd` with a fresh key used with no other ICD
    /// (CORE-9.15.2.2-001, -002), only once per ICD on this fabric
    /// (CORE-9.15.2.2-004).
    pub fn register(&mut self, drbg: &mut Drbg, icd: u64, lit: bool) -> Result<Command, IcdError> {
        if self.peers.contains_key(&icd) {
            return Err(IcdError::AlreadyRegistered);
        }
        let key = self.fresh_key(drbg);
        let who = self.who();
        let f = vec![
            (0, Value::Unsigned(who.check_in_node)),
            (1, Value::Unsigned(who.subject)),
            (2, Value::Bytes(key.to_vec())),
            (4, Value::Unsigned(who.client_type.into())),
        ];
        self.peers.insert(
            icd,
            Peer {
                key,
                counter: ClientCounter::new(0),
                registration: who,
                lit,
                instructions: None,
                buffered: VecDeque::new(),
                subscribed: false,
                refreshing: None,
            },
        );
        Ok(command(
            0,
            ID,
            cmd::REGISTER_CLIENT,
            fields(f),
            Some(cmd::REGISTER_CLIENT_RESPONSE),
        ))
    }

    /// RegisterClient again with a new key, when the old one has used
    /// half its counter space. A client without Administer proves itself
    /// with the old key; an Administrator gives no VerificationKey
    /// (CORE-9.16.7.1-008). The old key stays in use, for Check-In
    /// messages sent meanwhile, until [`Self::registered`] takes the
    /// ICD's answer; [`Self::refresh_failed`] gives the attempt up.
    pub fn refresh(&mut self, drbg: &mut Drbg, icd: u64) -> Result<Command, IcdError> {
        if !self.peers.contains_key(&icd) {
            return Err(IcdError::Unknown);
        }
        let fresh = self.fresh_key(drbg);
        let administrator = self.administrator;
        let p = self.peers.get_mut(&icd).ok_or(IcdError::Unknown)?;
        if let Some(stale) = p.refreshing.replace(fresh) {
            self.keys.remove(&stale);
        }
        let mut f = vec![
            (0, Value::Unsigned(p.registration.check_in_node)),
            (1, Value::Unsigned(p.registration.subject)),
            (2, Value::Bytes(fresh.to_vec())),
        ];
        if !administrator {
            f.push((3, Value::Bytes(p.key.to_vec())));
        }
        f.push((4, Value::Unsigned(p.registration.client_type.into())));
        Ok(command(
            0,
            ID,
            cmd::REGISTER_CLIENT,
            fields(f),
            Some(cmd::REGISTER_CLIENT_RESPONSE),
        ))
    }

    /// Whether a key refresh with `icd` is under way.
    pub fn refreshing(&self, icd: u64) -> bool {
        self.peers.get(&icd).is_some_and(|p| p.refreshing.is_some())
    }

    /// The refresh with `icd` failed: the old key stays, and the next
    /// Check-In message that calls for a refresh asks for one again.
    pub fn refresh_failed(&mut self, icd: u64) {
        if let Some(k) = self.peers.get_mut(&icd).and_then(|p| p.refreshing.take()) {
            self.keys.remove(&k);
        }
    }

    fn fresh_key(&mut self, drbg: &mut Drbg) -> [u8; 16] {
        loop {
            let mut k = [0u8; 16];
            drbg.generate(&mut k, &[]);
            if self.keys.insert(k) {
                return k;
            }
        }
    }

    /// The key registered with `icd`.
    pub fn key(&self, icd: u64) -> Option<[u8; 16]> {
        self.peers.get(&icd).map(|p| p.key)
    }

    /// RegisterClientResponse: the ICDCounter the Check-In counter starts
    /// from. After a refresh, the new key takes over from the old one.
    pub fn registered(&mut self, icd: u64, response: &Value) -> Result<(), IcdError> {
        let p = self.peers.get_mut(&icd).ok_or(IcdError::Unknown)?;
        let c = field_u64(response, 0).and_then(|v| u32::try_from(v).ok());
        p.counter = ClientCounter::new(c.ok_or(IcdError::Unknown)?);
        if let Some(k) = p.refreshing.take() {
            let old = std::mem::replace(&mut p.key, k);
            self.keys.remove(&old);
        }
        Ok(())
    }

    /// UnregisterClient, when this client leaves the network for good or
    /// no longer cares for the ICD (CORE-9.15.2.3-001, CORE-9.15.2.5-007);
    /// with the key as proof unless the client is an Administrator
    /// (CORE-9.16.7.3-007).
    pub fn unregister(&mut self, icd: u64) -> Result<Command, IcdError> {
        let p = self.peers.remove(&icd).ok_or(IcdError::Unknown)?;
        self.keys.remove(&p.key);
        if let Some(k) = p.refreshing {
            self.keys.remove(&k);
        }
        let mut f = vec![(0, Value::Unsigned(p.registration.check_in_node))];
        if !self.administrator {
            f.push((1, Value::Bytes(p.key.to_vec())));
        }
        Ok(command(0, ID, cmd::UNREGISTER_CLIENT, fields(f), None))
    }

    /// Records the ICD's operating mode from its OperatingMode attribute
    /// (0 SIT, 1 LIT) or the ICD key of its DNS-SD record.
    pub fn operating_mode(&mut self, icd: u64, lit: bool) {
        if let Some(p) = self.peers.get_mut(&icd) {
            p.lit = lit;
        }
    }

    /// Records the wake instructions read at registration, to keep
    /// (CORE-9.15.2.5-010).
    pub fn instructions(&mut self, icd: u64, hint: &Value, instruction: Option<&Value>) {
        if let (Some(p), Value::Unsigned(h)) = (self.peers.get_mut(&icd), hint) {
            p.instructions = Some(Instructions {
                hint: *h as u32,
                instruction: instruction.and_then(|v| match v {
                    Value::Utf8(s) => Some(s.clone()),
                    _ => None,
                }),
            });
        }
    }

    /// The instructions kept for `icd`.
    pub fn instructions_of(&self, icd: u64) -> Option<&Instructions> {
        self.peers.get(&icd)?.instructions.as_ref()
    }

    /// Whether the client has a subscription with `icd` (for the
    /// registered subject).
    pub fn subscription(&mut self, icd: u64, active: bool) {
        if let Some(p) = self.peers.get_mut(&icd) {
            p.subscribed = active;
        }
    }

    /// Whether a subscription for the registered subject is still to be
    /// set up, after registration or after one was lost
    /// (CORE-9.15.2.4-001).
    pub fn needs_subscription(&self, icd: u64) -> bool {
        self.peers.get(&icd).is_some_and(|p| {
            !p.subscribed && p.registration.subject == self.own_node && !self.ephemeral
        })
    }

    /// Sends `c` to `icd` now if it is reachable without notice: a SIT ICD
    /// is (CORE-9.15.1.6-006). For a LIT ICD it is held until the device
    /// checks in or reports (CORE-9.15.1.6-004); ephemeral clients rely on
    /// this (CORE-9.15.2.5-003).
    pub fn send_or_hold(&mut self, icd: u64, c: Command) -> Option<Command> {
        match self.peers.get_mut(&icd) {
            Some(p) if p.lit => {
                p.buffered.push_back(c);
                None
            }
            _ => Some(c),
        }
    }

    /// A report from `icd` on a subscription: it is active, so what was
    /// held goes now, in order.
    pub fn reported(&mut self, icd: u64) -> Vec<Command> {
        self.peers
            .get_mut(&icd)
            .map(|p| p.buffered.drain(..).collect())
            .unwrap_or_default()
    }

    /// Takes a datagram that may be a Check-In message (4.22, 9.15.2.1):
    /// the ICD it came from, found by the key that opens it, and what
    /// the client does next (CORE-9.15.2.1-001).
    pub fn check_in(&mut self, datagram: &[u8]) -> Option<CheckedIn> {
        let (h, n) = MessageHeader::decode(datagram).ok()?;
        if !h.is_unsecured() {
            return None;
        }
        let (ph, m) = PayloadHeader::decode(&datagram[n..]).ok()?;
        if ph.protocol != ProtocolId::SECURE_CHANNEL || ph.opcode != opcode::ICD_CHECK_IN {
            return None;
        }
        let payload = &datagram[n + m..];
        let order: Vec<u64> = self.peers.keys().copied().collect();
        let mut keys: Vec<([u8; 16], ClientCounter)> = order
            .iter()
            .map(|i| (self.peers[i].key, self.peers[i].counter))
            .collect();
        let acc = weft_node::icd::check_in::receive(&mut keys, payload)?;
        let node = order[acc.index];
        let p = self.peers.get_mut(&node)?;
        p.counter = keys[acc.index].1;
        let subscribe = (!p.subscribed).then(icd_subscription);
        Some(CheckedIn {
            node,
            send: p.buffered.drain(..).collect(),
            subscribe,
            active: true,
            // One refresh at a time for a key: none is asked for while
            // one is already under way with this ICD.
            refresh_key: acc.refresh && p.refreshing.is_none(),
        })
    }
}

/// A subscription to every attribute of ICD Management on the root
/// endpoint, and the root's ConfigurationVersion, so that changes of
/// operating mode and capability are reported (CORE-9.15.2.6-004, -005).
pub fn icd_subscription() -> SubscribeRequest {
    let paths = vec![
        AttributePath {
            endpoint: Some(0),
            cluster: Some(ID),
            ..Default::default()
        },
        AttributePath::new(0, 0x0028, 0x0018),
    ];
    crate::im::subscribe_request(paths, vec![], true, 0, 3600)
}

/// The fewest seconds between two sends of the same message to an ICD:
/// its slow polling interval in Idle Mode, its fast one in Active Mode
/// (CORE-9.15.1.2-001, -003).
#[derive(Clone, Debug)]
pub struct Pacer {
    slow: Duration,
    fast: Duration,
    last: BTreeMap<(u64, u64), Instant>,
}

impl Pacer {
    /// The intervals the ICD advertises: SII for Idle Mode, SAI for
    /// Active Mode.
    pub fn new(slow: Duration, fast: Duration) -> Self {
        Self {
            slow,
            fast,
            last: BTreeMap::new(),
        }
    }

    /// Whether message `what` may go to `icd` again at `now`; recorded
    /// when it may.
    pub fn may_send(&mut self, icd: u64, what: u64, active: bool, now: Instant) -> bool {
        let gap = if active { self.fast } else { self.slow };
        match self.last.get(&(icd, what)) {
            Some(t) if now.duration_since(*t) < gap => false,
            _ => {
                self.last.insert((icd, what), now);
                true
            }
        }
    }
}

/// What the client concludes about a device that may have become an ICD
/// (9.15.2.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Upgrade {
    /// Nothing new.
    None,
    /// ConfigurationVersion went up: read the device's capabilities again
    /// (ICD Management present, its LongIdleTimeSupport feature, the ICD
    /// DNS-SD key).
    Query,
    /// It is now LIT-capable: register with it (CORE-9.15.2.2-006, -007).
    Register,
}

/// Watches one device for an upgrade from SIT to LIT
/// (CORE-9.15.2.6-001, -002).
#[derive(Clone, Copy, Debug, Default)]
pub struct UpgradeWatch {
    version: Option<u64>,
    lit: bool,
}

impl UpgradeWatch {
    /// A ConfigurationVersion read or reported.
    pub fn configuration_version(&mut self, v: u64) -> Upgrade {
        let up = self.version.is_some_and(|o| v > o);
        self.version = Some(v);
        if up && !self.lit {
            Upgrade::Query
        } else {
            Upgrade::None
        }
    }

    /// The capabilities found: whether the root ServerList holds ICD
    /// Management, its FeatureMap, and whether the DNS-SD record has the
    /// ICD key.
    pub fn capabilities(
        &mut self,
        has_cluster: bool,
        feature_map: Option<u32>,
        txt_icd: bool,
    ) -> Upgrade {
        let lit =
            has_cluster && feature_map.is_some_and(|f| f & LONG_IDLE_TIME_SUPPORT != 0) && txt_icd;
        let was = self.lit;
        self.lit = lit;
        if lit && !was {
            Upgrade::Register
        } else {
            Upgrade::None
        }
    }
}

/// A bridge's promise to keep a bridged ICD active: a KeepActive asked for
/// `stay_active_ms` until `until`; at the device's next Check-In the bridge
/// sends it a StayActiveRequest with that duration (CORE-9.13.6.1-002).
#[derive(Clone, Debug, Default)]
pub struct BridgedKeepActive {
    pending: BTreeMap<u64, (u32, Instant)>,
}

impl BridgedKeepActive {
    /// Nothing pending.
    pub fn new() -> Self {
        Self::default()
    }

    /// A KeepActive for the bridged ICD `node`, valid for `timeout`.
    pub fn keep_active(&mut self, node: u64, stay_active_ms: u32, timeout: Duration, now: Instant) {
        self.pending.insert(node, (stay_active_ms, now + timeout));
    }

    /// The device checked in: the StayActiveRequest to send it, if a
    /// KeepActive is still pending.
    pub fn checked_in(&mut self, node: u64, now: Instant) -> Option<Command> {
        let (ms, until) = self.pending.remove(&node)?;
        (now <= until).then(|| {
            command(
                0,
                ID,
                cmd::STAY_ACTIVE_REQUEST,
                fields(vec![(0, Value::Unsigned(ms.into()))]),
                Some(cmd::STAY_ACTIVE_RESPONSE),
            )
        })
    }
}
