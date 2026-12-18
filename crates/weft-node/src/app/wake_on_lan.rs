//! The Wake On LAN cluster (App 1.12): the addresses a client needs to
//! wake the thing from its low power mode with a magic packet. Both are
//! Fixed: they come from the configuration and never change while the
//! node runs.

use weft_im::Status;
use weft_im::model::cluster::{AttributeDef, ClusterDef, InstanceConfig, quality};
use weft_im::model::types::{DataType, t};
use weft_tlv::Value;

use super::{Out, Part};
use crate::clusters::string;

/// Cluster ID.
pub const ID: u32 = 0x0503;
/// ClusterRevision (App 1.12.1).
pub const REVISION: u16 = 1;

/// Attribute IDs (App 1.12.4).
pub mod attr {
    #![allow(missing_docs)]
    pub const MAC_ADDRESS: u32 = 0x0000;
    pub const LINK_LOCAL_ADDRESS: u32 = 0x0001;
}

static MAC: DataType = string(12);
static IPV6: DataType = t::IPV6ADR;

static ATTRIBUTES: [AttributeDef; 2] = [
    AttributeDef::ro(attr::MAC_ADDRESS, "MACAddress", &MAC, "O").q(quality::FIXED),
    AttributeDef::ro(attr::LINK_LOCAL_ADDRESS, "LinkLocalAddress", &IPV6, "O").q(quality::FIXED),
];

/// The cluster definition (App 1.12).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Wake on LAN",
    revision: REVISION,
    classification: weft_im::model::cluster::Classification::Application,
    quality: 0,
    features: &[],
    attributes: &ATTRIBUTES,
    commands: &[],
    events: &[],
};

/// A Wake On LAN cluster's configuration; an address left out is an
/// attribute the cluster does not have.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// MACAddress: the 48-bit MAC address as twelve upper-case hex
    /// digits, such as "12345678ABCD" (App 1.12.4.1).
    pub mac_address: Option<String>,
    /// LinkLocalAddress: an IPv6 link-local address, fe80::/10 (App
    /// 1.12.4.2). The thing's radio answers neighbour solicitations for
    /// it while asleep.
    pub link_local_address: Option<[u8; 16]>,
}

impl Config {
    /// The MAC address of `bytes`, in the form the attribute takes.
    pub fn mac(bytes: [u8; 6]) -> String {
        bytes.iter().map(|b| format!("{b:02X}")).collect()
    }
}

#[derive(Clone)]
pub(crate) struct WakeOnLan {
    config: Config,
}

impl WakeOnLan {
    pub(crate) fn new(config: Config) -> Self {
        Self { config }
    }
}

/// Twelve upper-case hex digits: a 48-bit address and nothing else.
fn mac_ok(s: &str) -> bool {
    s.len() == 12
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

/// In fe80::/10.
fn link_local(a: &[u8; 16]) -> bool {
    a[0] == 0xFE && a[1] & 0xC0 == 0x80
}

impl Part for WakeOnLan {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut c = InstanceConfig::default();
        if self.config.mac_address.is_some() {
            c.attributes.insert(attr::MAC_ADDRESS);
        }
        if self.config.link_local_address.is_some() {
            c.attributes.insert(attr::LINK_LOCAL_ADDRESS);
        }
        c
    }

    fn check(&self) -> Result<(), ()> {
        let mac = self.config.mac_address.as_deref().is_none_or(mac_ok);
        let ll = self
            .config
            .link_local_address
            .as_ref()
            .is_none_or(link_local);
        if mac && ll { Ok(()) } else { Err(()) }
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        match attribute {
            attr::MAC_ADDRESS => self.config.mac_address.clone().map(Value::Utf8),
            attr::LINK_LOCAL_ADDRESS => self
                .config
                .link_local_address
                .map(|a| Value::Bytes(a.to_vec())),
            _ => None,
        }
        .ok_or(Status::UNSUPPORTED_ATTRIBUTE)
    }

    fn report(
        &mut self,
        attribute: u32,
        _value: &Value,
        _now: u64,
        _out: &mut Out,
    ) -> Result<(), Status> {
        // Both are Fixed; nothing the thing reports changes them.
        match attribute {
            attr::MAC_ADDRESS | attr::LINK_LOCAL_ADDRESS => Err(Status::UNSUPPORTED_WRITE),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }
}
