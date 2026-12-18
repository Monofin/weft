//! The Wi-Fi Network Management cluster (App 10.2): the SSID and the
//! WPA-Personal credential of the primary Wi-Fi network the thing (an
//! access point) provides. The node keeps what the thing told it and
//! serves the credential only on request, over CASE.
//!
//! The thing reports a change of its network with
//! [`crate::runtime::Node::report_attribute`]: SSID with the new SSID
//! (octets) or null when it has no primary network, and
//! PassphraseSurrogate with the new passphrase or PSK itself (octets),
//! or null. The node never shows the credential as an attribute: it
//! moves PassphraseSurrogate on instead.

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, InstanceConfig, Privilege, Response,
    quality,
};
use weft_im::model::types::{Constraint, DataType, Field, t};
use weft_tlv::Value;

use super::{Call, Out, Part, ctx, status};
use crate::clusters::{f, octstr};

/// Cluster ID.
pub const ID: u32 = 0x0451;
/// ClusterRevision (App 10.2.1).
pub const REVISION: u16 = 1;

/// Attribute IDs (App 10.2.4).
pub mod attr {
    #![allow(missing_docs)]
    pub const SSID: u32 = 0x0000;
    pub const PASSPHRASE_SURROGATE: u32 = 0x0001;
}

/// Command IDs (App 10.2.5).
pub mod cmd {
    #![allow(missing_docs)]
    pub const NETWORK_PASSPHRASE_REQUEST: u32 = 0x00;
    pub const NETWORK_PASSPHRASE_RESPONSE: u32 = 0x01;
}

const NX: u16 = quality::NON_VOLATILE;

static SSID_T: DataType = octstr(Constraint::Range(1, 32)).nullable();
static SURROGATE_T: DataType = t::UINT64.nullable();
static PASSPHRASE_T: DataType = octstr(Constraint::Max(64));

static ATTRIBUTES: [AttributeDef; 2] = [
    AttributeDef::ro(attr::SSID, "SSID", &SSID_T, "M").q(NX),
    AttributeDef::ro(
        attr::PASSPHRASE_SURROGATE,
        "PassphraseSurrogate",
        &SURROGATE_T,
        "M",
    )
    .q(NX)
    .access(Some(Privilege::Manage), None),
];

static RESPONSE_FIELDS: [Field; 1] = [f(0, "Passphrase", &PASSPHRASE_T, "M")];
static COMMANDS: [CommandDef; 2] = [
    CommandDef::request(
        cmd::NETWORK_PASSPHRASE_REQUEST,
        "NetworkPassphraseRequest",
        Response::Command(cmd::NETWORK_PASSPHRASE_RESPONSE),
        &[],
        "M",
    )
    .privilege(Privilege::Manage),
    CommandDef::response(
        cmd::NETWORK_PASSPHRASE_RESPONSE,
        "NetworkPassphraseResponse",
        &RESPONSE_FIELDS,
        "M",
    ),
];

/// The cluster definition (App 10.2).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Wi-Fi Network Management",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &[],
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// The primary Wi-Fi network of an access point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    /// The SSID: 1 to 32 octets, in no particular encoding.
    pub ssid: Vec<u8>,
    /// The WPA-Personal credential: a passphrase of 8 to 63 bytes, or a
    /// raw PSK as 64 ASCII hex digits.
    pub passphrase: Vec<u8>,
}

/// A Wi-Fi Network Management cluster's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The primary network at start, or `None` while the user has not
    /// set one up.
    pub network: Option<Network>,
    /// Where PassphraseSurrogate starts counting the first time the node
    /// runs: a random number is best (App 10.2.4.2). The node keeps the
    /// count from then on, across restarts.
    pub surrogate_start: u64,
}

/// Whether a credential has one of the two forms the cluster carries.
pub fn passphrase_ok(p: &[u8]) -> bool {
    match p.len() {
        8..=63 => true,
        64 => p.iter().all(u8::is_ascii_hexdigit),
        _ => false,
    }
}

#[derive(Clone)]
pub(crate) struct WifiNetworkManagement {
    ssid: Option<Vec<u8>>,
    passphrase: Option<Vec<u8>>,
    /// The count PassphraseSurrogate shows while there is a network.
    surrogate: u64,
}

impl WifiNetworkManagement {
    pub(crate) fn new(config: Config) -> Self {
        let (ssid, passphrase) = match config.network {
            Some(n) => (Some(n.ssid), Some(n.passphrase)),
            None => (None, None),
        };
        Self {
            ssid,
            passphrase,
            surrogate: config.surrogate_start,
        }
    }

    /// The primary network, when the thing has both its SSID and its
    /// credential.
    fn network(&self) -> Option<(&Vec<u8>, &Vec<u8>)> {
        self.ssid.as_ref().zip(self.passphrase.as_ref())
    }

    /// Sets the SSID or the credential, telling subscribers what they
    /// see change.
    fn set(&mut self, which: u32, v: Option<Vec<u8>>, out: &mut Out) {
        let had = self.network().is_some();
        let slot = if which == attr::SSID {
            &mut self.ssid
        } else {
            &mut self.passphrase
        };
        if *slot == v {
            return;
        }
        *slot = v;
        out.persist = true;
        let has = self.network().is_some();
        if had != has {
            out.changed.push((ID, attr::SSID));
            out.changed.push((ID, attr::PASSPHRASE_SURROGATE));
        } else if has && which == attr::SSID {
            out.changed.push((ID, attr::SSID));
        }
        // Any new credential moves the count on (App 10.2.4.2).
        if which == attr::PASSPHRASE_SURROGATE && self.passphrase.is_some() {
            self.surrogate = self.surrogate.wrapping_add(1);
            if has && had {
                out.changed.push((ID, attr::PASSPHRASE_SURROGATE));
            }
        }
    }
}

impl Part for WifiNetworkManagement {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        InstanceConfig::default()
    }

    fn check(&self) -> Result<(), ()> {
        let ssid = self
            .ssid
            .as_ref()
            .is_none_or(|s| (1..=32).contains(&s.len()));
        let pass = self.passphrase.as_deref().is_none_or(passphrase_ok);
        if ssid && pass { Ok(()) } else { Err(()) }
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        let n = self.network();
        match attribute {
            attr::SSID => Ok(n.map_or(Value::Null, |(s, _)| Value::Bytes(s.clone()))),
            attr::PASSPHRASE_SURROGATE => {
                Ok(n.map_or(Value::Null, |_| Value::Unsigned(self.surrogate)))
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn invoke(&mut self, command: u32, _fields: &Value, call: &Call, _out: &mut Out) -> Invoked {
        if command != cmd::NETWORK_PASSPHRASE_REQUEST {
            return status(Status::UNSUPPORTED_COMMAND);
        }
        // Only a CASE session has a writer.
        if call.writer.is_none() {
            return status(Status::UNSUPPORTED_ACCESS);
        }
        let Some((_, p)) = self.network() else {
            return status(Status::INVALID_IN_STATE);
        };
        Invoked::Response(
            cmd::NETWORK_PASSPHRASE_RESPONSE,
            Value::Structure(vec![ctx(0, Value::Bytes(p.clone()))]),
        )
    }

    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        let v = match (attribute, value) {
            (attr::SSID | attr::PASSPHRASE_SURROGATE, Value::Null) => None,
            (attr::SSID, Value::Bytes(s)) if (1..=32).contains(&s.len()) => Some(s.clone()),
            (attr::PASSPHRASE_SURROGATE, Value::Bytes(p)) if passphrase_ok(p) => Some(p.clone()),
            (attr::SSID | attr::PASSPHRASE_SURROGATE, _) => return Err(Status::CONSTRAINT_ERROR),
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        };
        self.set(attribute, v, out);
        Ok(())
    }

    fn save(&self) -> Option<Value> {
        // The count, and the credential it stands for, so that a
        // credential changed while the node was off still moves it on.
        let mut v = vec![ctx(0, Value::Unsigned(self.surrogate))];
        if let Some(p) = &self.passphrase {
            v.push(ctx(1, Value::Bytes(p.clone())));
        }
        Some(Value::Structure(v))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let Some(count) = super::member(saved, 0).and_then(super::uint) else {
            return Ok(());
        };
        let before = match super::member(saved, 1) {
            Some(Value::Bytes(p)) => Some(p.clone()),
            _ => None,
        };
        self.surrogate = count;
        if self.passphrase.is_some() && before != self.passphrase {
            self.surrogate = count.wrapping_add(1);
        }
        Ok(())
    }
}

impl super::Device {
    /// With a Wi-Fi Network Management cluster (App 10.2), for an access
    /// point's primary network. A network whose SSID or credential has
    /// no valid form fails the build.
    pub fn with_wifi_network_management(self, config: Config) -> Self {
        self.with_part(WifiNetworkManagement::new(config))
    }
}
