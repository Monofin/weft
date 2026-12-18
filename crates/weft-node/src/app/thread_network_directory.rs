//! The Thread Network Directory cluster (App 10.4): Thread networks and
//! their operational datasets, kept by the node for the fabrics to share,
//! and the user's preferred one. The node owns all of it; nothing here
//! is the thing's. The network of every Thread Border Router Management
//! cluster on the node is kept in the list (App 10.4.5.2): entered when
//! the router has it, entered again should a client remove it, and
//! brought up to date when the router moves to a newer dataset. A place
//! is kept free for the network of a router on the same endpoint that
//! has none yet.

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, InstanceConfig, Privilege, Response,
    quality,
};
use weft_im::model::types::{Constraint, DataType, Field, Kind, StructDef, t};
use weft_tlv::Value;

use super::thread_dataset::Dataset;
use super::{Call, Out, Part, ctx, member, status};
use crate::clusters::{f, octstr, string};

/// Cluster ID.
pub const ID: u32 = 0x0453;
/// ClusterRevision (App 10.4.1).
pub const REVISION: u16 = 1;

/// Attribute IDs (App 10.4.5).
pub mod attr {
    #![allow(missing_docs)]
    pub const PREFERRED_EXTENDED_PAN_ID: u32 = 0x0000;
    pub const THREAD_NETWORKS: u32 = 0x0001;
    pub const THREAD_NETWORK_TABLE_SIZE: u32 = 0x0002;
}

/// Command IDs (App 10.4.6).
pub mod cmd {
    #![allow(missing_docs)]
    pub const ADD_NETWORK: u32 = 0x00;
    pub const REMOVE_NETWORK: u32 = 0x01;
    pub const GET_OPERATIONAL_DATASET: u32 = 0x02;
    pub const OPERATIONAL_DATASET_RESPONSE: u32 = 0x03;
}

static XPAN_T: DataType = octstr(Constraint::Exact(8));
static XPAN_N: DataType = octstr(Constraint::Exact(8)).nullable();
static NAME_T: DataType = string(16).constrained(Constraint::Range(1, 16));
static DATASET_T: DataType = octstr(Constraint::Max(254));

static NETWORK_FIELDS: [Field; 4] = [
    f(0, "ExtendedPanID", &XPAN_T, "M"),
    f(1, "NetworkName", &NAME_T, "M"),
    f(2, "Channel", &t::UINT16, "M"),
    f(3, "ActiveTimestamp", &t::UINT64, "M"),
];
static NETWORK_STRUCT: StructDef = StructDef {
    name: "ThreadNetworkStruct",
    fields: &NETWORK_FIELDS,
    fabric_scoped: false,
};
static NETWORK_T: DataType = DataType {
    kind: Kind::Struct(&NETWORK_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static NETWORKS_T: DataType = DataType {
    kind: Kind::List(&NETWORK_T),
    nullable: false,
    constraint: Constraint::Max(255),
};

static ATTRIBUTES: [AttributeDef; 3] = [
    AttributeDef::rw(
        attr::PREFERRED_EXTENDED_PAN_ID,
        "PreferredExtendedPanID",
        &XPAN_N,
        "M",
    )
    .access(Some(Privilege::View), Some(Privilege::Manage))
    .q(quality::NON_VOLATILE),
    AttributeDef::ro(attr::THREAD_NETWORKS, "ThreadNetworks", &NETWORKS_T, "M")
        .q(quality::NON_VOLATILE),
    AttributeDef::ro(
        attr::THREAD_NETWORK_TABLE_SIZE,
        "ThreadNetworkTableSize",
        &t::UINT8,
        "M",
    )
    .q(quality::FIXED),
];

static ADD_FIELDS: [Field; 1] = [f(0, "OperationalDataset", &DATASET_T, "M")];
static XPAN_FIELDS: [Field; 1] = [f(0, "ExtendedPanID", &XPAN_T, "M")];
static RESPONSE_FIELDS: [Field; 1] = [f(0, "OperationalDataset", &DATASET_T, "M")];

static COMMANDS: [CommandDef; 4] = [
    CommandDef::request(
        cmd::ADD_NETWORK,
        "AddNetwork",
        Response::Status,
        &ADD_FIELDS,
        "M",
    )
    .privilege(Privilege::Manage)
    .timed(),
    CommandDef::request(
        cmd::REMOVE_NETWORK,
        "RemoveNetwork",
        Response::Status,
        &XPAN_FIELDS,
        "M",
    )
    .privilege(Privilege::Manage)
    .timed(),
    CommandDef::request(
        cmd::GET_OPERATIONAL_DATASET,
        "GetOperationalDataset",
        Response::Command(cmd::OPERATIONAL_DATASET_RESPONSE),
        &XPAN_FIELDS,
        "M",
    )
    .privilege(Privilege::Manage),
    CommandDef::response(
        cmd::OPERATIONAL_DATASET_RESPONSE,
        "OperationalDatasetResponse",
        &RESPONSE_FIELDS,
        "M",
    ),
];

/// The cluster definition (App 10.4).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Thread Network Directory",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &[],
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// A Thread Network Directory cluster's configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// ThreadNetworkTableSize: at least twice the node's SupportedFabrics
    /// (App 10.4.5.3), or the build fails.
    pub table_size: u8,
    /// Make the first network added the preferred one, while none is
    /// (App 10.4.5.1 allows it).
    pub prefer_first: bool,
}

#[derive(Clone)]
pub(crate) struct ThreadNetworkDirectory {
    config: Config,
    preferred: Option<[u8; 8]>,
    networks: Vec<Dataset>,
    /// SupportedFabrics of the node.
    fabrics: u8,
    /// A Thread Border Router Management cluster is on the endpoint.
    border_router: bool,
    /// The active datasets of the node's border routers, as last given.
    own: Vec<Vec<u8>>,
}

fn entry(d: &Dataset) -> Value {
    Value::Structure(vec![
        ctx(
            0,
            Value::Bytes(d.extended_pan_id().unwrap_or_default().to_vec()),
        ),
        ctx(1, Value::Utf8(d.network_name().unwrap_or_default().into())),
        ctx(2, Value::Unsigned(d.channel().unwrap_or_default().into())),
        ctx(3, Value::Unsigned(d.active_timestamp().unwrap_or_default())),
    ])
}

fn xpan_of(v: Option<&Value>) -> Option<[u8; 8]> {
    match v {
        Some(Value::Bytes(b)) => <[u8; 8]>::try_from(b.as_slice()).ok(),
        _ => None,
    }
}

impl ThreadNetworkDirectory {
    pub(crate) fn new(config: Config) -> Self {
        Self {
            config,
            preferred: None,
            networks: Vec::new(),
            fabrics: 0,
            border_router: false,
            own: Vec::new(),
        }
    }

    fn find(&self, xpan: [u8; 8]) -> Option<usize> {
        self.networks
            .iter()
            .position(|d| d.extended_pan_id() == Some(xpan))
    }

    /// The Extended PAN IDs of the routers' networks.
    fn own_xpans(&self) -> Vec<[u8; 8]> {
        let mut x: Vec<[u8; 8]> = self
            .own
            .iter()
            .filter_map(|r| Dataset::parse(r).filter(Dataset::complete))
            .filter_map(|d| d.extended_pan_id())
            .collect();
        x.sort_unstable();
        x.dedup();
        x
    }

    /// Room for clients' networks: the table, less the places the
    /// routers' networks not yet listed are owed, or the one kept for a
    /// router on the endpoint that has no network yet.
    fn room(&self) -> usize {
        let xpans = self.own_xpans();
        let unlisted = xpans.iter().filter(|x| self.find(**x).is_none()).count();
        let reserve = unlisted + usize::from(self.border_router && xpans.is_empty());
        usize::from(self.config.table_size).saturating_sub(reserve)
    }

    fn changed(out: &mut Out, attribute: u32) {
        out.changed.push((ID, attribute));
        out.persist = true;
    }

    fn add(&mut self, fields: &Value, out: &mut Out) -> Invoked {
        let Some(Value::Bytes(raw)) = member(fields, 0) else {
            return status(Status::CONSTRAINT_ERROR);
        };
        let Some(d) = Dataset::parse(raw).filter(Dataset::complete) else {
            return status(Status::CONSTRAINT_ERROR);
        };
        let Some(xpan) = d.extended_pan_id() else {
            return status(Status::CONSTRAINT_ERROR);
        };
        if let Some(i) = self.find(xpan) {
            if d.active_timestamp() <= self.networks[i].active_timestamp() {
                return status(Status::INVALID_IN_STATE);
            }
            self.networks[i] = d;
        } else {
            if self.networks.len() >= self.room() {
                return status(Status::RESOURCE_EXHAUSTED);
            }
            self.networks.push(d);
            if self.config.prefer_first && self.preferred.is_none() {
                self.preferred = Some(xpan);
                Self::changed(out, attr::PREFERRED_EXTENDED_PAN_ID);
            }
        }
        Self::changed(out, attr::THREAD_NETWORKS);
        status(Status::SUCCESS)
    }

    fn remove(&mut self, fields: &Value, out: &mut Out) -> Invoked {
        let Some(xpan) = xpan_of(member(fields, 0)) else {
            return status(Status::CONSTRAINT_ERROR);
        };
        let Some(i) = self.find(xpan) else {
            return status(Status::NOT_FOUND);
        };
        if self.preferred == Some(xpan) {
            return status(Status::CONSTRAINT_ERROR);
        }
        self.networks.remove(i);
        Self::changed(out, attr::THREAD_NETWORKS);
        // A router's own network stays listed: it comes straight back.
        self.own_networks(out);
        status(Status::SUCCESS)
    }

    fn get(&self, fields: &Value, call: &Call) -> Invoked {
        if call.writer.is_none() {
            return status(Status::UNSUPPORTED_ACCESS);
        }
        let Some(xpan) = xpan_of(member(fields, 0)) else {
            return status(Status::CONSTRAINT_ERROR);
        };
        let Some(i) = self.find(xpan) else {
            return status(Status::NOT_FOUND);
        };
        Invoked::Response(
            cmd::OPERATIONAL_DATASET_RESPONSE,
            Value::Structure(vec![ctx(0, Value::Bytes(self.networks[i].raw().to_vec()))]),
        )
    }

    /// The routers' networks: each entered when missing, and replaced
    /// when the router's dataset is newer than the entry (a client may
    /// have given a newer one, which stays).
    fn own_networks(&mut self, out: &mut Out) {
        let own = std::mem::take(&mut self.own);
        for raw in &own {
            let Some(d) = Dataset::parse(raw).filter(Dataset::complete) else {
                continue;
            };
            let Some(xpan) = d.extended_pan_id() else {
                continue;
            };
            match self.find(xpan) {
                Some(i) if d.active_timestamp() > self.networks[i].active_timestamp() => {
                    self.networks[i] = d
                }
                Some(_) => continue,
                None if self.networks.len() < usize::from(self.config.table_size) => {
                    self.networks.push(d)
                }
                None => continue,
            }
            Self::changed(out, attr::THREAD_NETWORKS);
        }
        self.own = own;
    }
}

impl Part for ThreadNetworkDirectory {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        InstanceConfig::default()
    }

    fn built(&mut self, endpoint_clusters: &[u32], supported_fabrics: u8) {
        self.fabrics = supported_fabrics;
        self.border_router = endpoint_clusters.contains(&super::thread_border_router::ID);
    }

    fn check(&self) -> Result<(), ()> {
        if u16::from(self.config.table_size) >= 2 * u16::from(self.fabrics) {
            Ok(())
        } else {
            Err(())
        }
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        Ok(match attribute {
            attr::PREFERRED_EXTENDED_PAN_ID => self
                .preferred
                .map_or(Value::Null, |x| Value::Bytes(x.to_vec())),
            attr::THREAD_NETWORKS => Value::Array(
                self.networks
                    .iter()
                    .map(|d| weft_tlv::Element::new(weft_tlv::Tag::Anonymous, entry(d)))
                    .collect(),
            ),
            attr::THREAD_NETWORK_TABLE_SIZE => Value::Unsigned(self.config.table_size.into()),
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
        if attribute != attr::PREFERRED_EXTENDED_PAN_ID {
            return Err(Status::UNSUPPORTED_WRITE);
        }
        let v = match value {
            Value::Null => None,
            v => {
                let x = xpan_of(Some(v)).ok_or(Status::CONSTRAINT_ERROR)?;
                if self.find(x).is_none() {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                Some(x)
            }
        };
        if self.preferred != v {
            self.preferred = v;
            Self::changed(out, attr::PREFERRED_EXTENDED_PAN_ID);
        }
        Ok(())
    }

    fn invoke(&mut self, command: u32, fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        match command {
            cmd::ADD_NETWORK => self.add(fields, out),
            cmd::REMOVE_NETWORK => self.remove(fields, out),
            cmd::GET_OPERATIONAL_DATASET => self.get(fields, call),
            _ => status(Status::UNSUPPORTED_COMMAND),
        }
    }

    fn report(
        &mut self,
        attribute: u32,
        _value: &Value,
        _now: u64,
        _out: &mut Out,
    ) -> Result<(), Status> {
        // The directory is the node's own: the thing reports none of it.
        match attribute {
            attr::PREFERRED_EXTENDED_PAN_ID
            | attr::THREAD_NETWORKS
            | attr::THREAD_NETWORK_TABLE_SIZE => Err(Status::UNSUPPORTED_WRITE),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn keeps_write(&self, attribute: u32) -> bool {
        // The preferred network is the node's own, like the list.
        attribute == attr::PREFERRED_EXTENDED_PAN_ID
    }

    fn node_thread_networks(&mut self, active: &[Vec<u8>], out: &mut Out) {
        if self.own != active {
            self.own = active.to_vec();
        }
        self.own_networks(out);
    }

    fn factory_reset(&mut self, out: &mut Out) {
        if self.preferred.take().is_some() {
            Self::changed(out, attr::PREFERRED_EXTENDED_PAN_ID);
        }
        if !self.networks.is_empty() {
            self.networks.clear();
            Self::changed(out, attr::THREAD_NETWORKS);
        }
        out.persist = true;
    }

    fn save(&self) -> Option<Value> {
        let list = self
            .networks
            .iter()
            .map(|d| {
                weft_tlv::Element::new(weft_tlv::Tag::Anonymous, Value::Bytes(d.raw().to_vec()))
            })
            .collect();
        Some(Value::Structure(vec![
            ctx(
                0,
                self.preferred
                    .map_or(Value::Null, |x| Value::Bytes(x.to_vec())),
            ),
            ctx(1, Value::Array(list)),
        ]))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        if let Some(Value::Array(list)) = member(saved, 1) {
            self.networks = list
                .iter()
                .filter_map(|e| match &e.value {
                    Value::Bytes(r) => Dataset::parse(r).filter(Dataset::complete),
                    _ => None,
                })
                .take(usize::from(self.config.table_size))
                .collect();
        }
        self.preferred = xpan_of(member(saved, 0)).filter(|x| self.find(*x).is_some());
        Ok(())
    }
}

impl super::Device {
    /// With a Thread Network Directory cluster (App 10.4). A table
    /// smaller than twice the node's SupportedFabrics fails the build.
    pub fn with_thread_network_directory(self, config: Config) -> Self {
        self.with_part(ThreadNetworkDirectory::new(config))
    }
}
