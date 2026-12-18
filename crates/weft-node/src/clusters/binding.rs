//! The Binding cluster (9.6): the targets a client endpoint is directed
//! to. The node keeps the table; the application reads it through a
//! [`BindingTable`] handle to set up and end the relationships.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, MutexGuard};

use weft_im::engine::model::{ClusterServer, Request, WriteOp};
use weft_im::model::cluster::{AttributeDef, Classification, ClusterDef, Privilege, quality};
use weft_im::model::fabric::FABRIC_INDEX_TAG;
use weft_im::model::types::{Constraint, DataType, Kind, StructDef, t};
use weft_im::{Status, StatusIB};
use weft_tlv::{Element, Tag, Value};

use super::f;

/// Cluster ID.
pub const ID: u32 = 0x001E;
/// ClusterRevision: the highest revision of 9.6.2 (CORE-9.6.2-001).
pub const REVISION: u16 = 1;

/// Attribute IDs (9.6.6).
pub mod attr {
    /// Binding.
    pub const BINDING: u32 = 0x0000;
}

static GROUP: DataType = t::GROUP_ID.constrained(Constraint::Min(1));

static TARGET_FIELDS: [weft_im::model::types::Field; 4] = [
    f(1, "Node", &t::NODE_ID, "Endpoint"),
    f(2, "Group", &GROUP, "!Endpoint"),
    f(3, "Endpoint", &t::ENDPOINT_NO, "!Group"),
    f(4, "Cluster", &t::CLUSTER_ID, "O"),
];
/// TargetStruct (9.6.5.1), fabric-scoped.
pub static TARGET_STRUCT: StructDef = StructDef {
    name: "TargetStruct",
    fields: &TARGET_FIELDS,
    fabric_scoped: true,
};
static TARGET: DataType = DataType {
    kind: Kind::Struct(&TARGET_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static TARGETS: DataType = DataType {
    kind: Kind::List(&TARGET),
    nullable: false,
    constraint: Constraint::Desc,
};

static ATTRIBUTES: [AttributeDef; 1] = [
    // RW VM F, N (9.6.6).
    AttributeDef::rw(attr::BINDING, "Binding", &TARGETS, "M")
        .access(Some(Privilege::View), Some(Privilege::Manage))
        .fabric(false)
        .q(quality::NON_VOLATILE),
];

/// The cluster definition (9.6).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Binding",
    revision: REVISION,
    classification: Classification::Utility,
    quality: 0,
    features: &[],
    attributes: &ATTRIBUTES,
    commands: &[],
    events: &[],
};

/// Where a binding points (9.6.5.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// A unicast binding: an endpoint on a node.
    Unicast {
        /// The remote node ID.
        node: u64,
        /// The remote endpoint.
        endpoint: u16,
    },
    /// A groupcast binding: a group.
    Group(u16),
}

/// One binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    /// The fabric it is scoped to.
    pub fabric: u8,
    /// Its target.
    pub target: Target,
    /// The cluster it is for, both the local client and the target server.
    pub cluster: Option<u32>,
}

impl Binding {
    fn to_value(&self) -> Value {
        let mut m = Vec::new();
        match self.target {
            Target::Unicast { node, endpoint } => {
                m.push(ctx(1, Value::Unsigned(node)));
                m.push(ctx(3, Value::Unsigned(endpoint.into())));
            }
            Target::Group(g) => m.push(ctx(2, Value::Unsigned(g.into()))),
        }
        if let Some(c) = self.cluster {
            m.push(ctx(4, Value::Unsigned(c.into())));
        }
        m.push(Element {
            tag: FABRIC_INDEX_TAG,
            value: Value::Unsigned(self.fabric.into()),
        });
        Value::Structure(m)
    }

    /// From a TargetStruct, checked against the field conformance of
    /// 9.6.5.1 and the client clusters of the endpoint (CORE-9.6.1-003).
    /// `clients` is `None` for an entry restored from storage, checked
    /// when it was written.
    fn from_value(v: &Value, fabric: u8, clients: Option<&BTreeSet<u32>>) -> Result<Self, Status> {
        let Value::Structure(m) = v else {
            return Err(Status::INVALID_DATA_TYPE);
        };
        let get = |n: u8| {
            m.iter()
                .find(|e| e.tag == Tag::Context(n))
                .map(|e| &e.value)
        };
        let num = |n: u8| -> Result<Option<u64>, Status> {
            match get(n) {
                None => Ok(None),
                Some(Value::Unsigned(x)) => Ok(Some(*x)),
                Some(_) => Err(Status::INVALID_DATA_TYPE),
            }
        };
        let (node, group, endpoint, cluster) = (num(1)?, num(2)?, num(3)?, num(4)?);
        let target = match (node, group, endpoint) {
            // CORE-9.6.5.1-001..004: Node with Endpoint; Group without.
            (Some(node), None, Some(e)) => Target::Unicast {
                node,
                endpoint: u16::try_from(e).map_err(|_| Status::CONSTRAINT_ERROR)?,
            },
            (None, Some(g), None) => Target::Group(
                u16::try_from(g)
                    .ok()
                    .filter(|g| *g >= 1)
                    .ok_or(Status::CONSTRAINT_ERROR)?,
            ),
            _ => return Err(Status::CONSTRAINT_ERROR),
        };
        let cluster = cluster
            .map(|c| u32::try_from(c).map_err(|_| Status::CONSTRAINT_ERROR))
            .transpose()?;
        // CORE-9.6.1-003, CORE-9.6.5.1-005: the client cluster exists here.
        if let (Some(c), Some(clients)) = (cluster, clients)
            && !clients.contains(&c)
        {
            return Err(Status::CONSTRAINT_ERROR);
        }
        Ok(Self {
            fabric,
            target,
            cluster,
        })
    }
}

fn ctx(n: u8, value: Value) -> Element {
    Element {
        tag: Tag::Context(n),
        value,
    }
}

/// The binding table of one endpoint, shared between the node and the
/// application.
#[derive(Clone, Default)]
pub struct BindingTable {
    list: Arc<Mutex<Vec<Binding>>>,
    removed: Arc<Mutex<Vec<Binding>>>,
}

impl BindingTable {
    /// The bindings now, in order.
    pub fn lock(&self) -> MutexGuard<'_, Vec<Binding>> {
        self.list.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The bindings removed since the last call, by a write or with their
    /// fabric: the client endpoint ends its relationship with each target
    /// (CORE-9.6.1-005).
    pub fn take_removed(&self) -> Vec<Binding> {
        std::mem::take(&mut *self.removed.lock().unwrap_or_else(|e| e.into_inner()))
    }

    fn note_removed(&self, gone: impl IntoIterator<Item = Binding>) {
        self.removed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend(gone);
    }
}

/// The Binding cluster on one endpoint.
pub struct BindingServer {
    table: BindingTable,
    /// The endpoint's client clusters.
    clients: BTreeSet<u32>,
    /// How many bindings each fabric may have (9.6.1).
    per_fabric: usize,
    /// How many bindings the endpoint holds in all.
    total: usize,
}

impl BindingServer {
    /// A server over `table` for an endpoint with these client clusters,
    /// holding up to `per_fabric` bindings for each fabric and `total` in
    /// all.
    pub fn new(
        table: BindingTable,
        clients: BTreeSet<u32>,
        per_fabric: usize,
        total: usize,
    ) -> Self {
        Self {
            table,
            clients,
            per_fabric,
            total,
        }
    }

    fn fabric(req: &Request<'_>) -> Result<u8, StatusIB> {
        req.accessing()
            .fabric()
            .ok_or(StatusIB::new(Status::UNSUPPORTED_ACCESS))
    }

    /// Whether `incoming` more bindings fit for `fabric`, beside `kept`
    /// (CORE-9.6.1-001).
    fn fits(&self, kept: &[Binding], fabric: u8, incoming: usize) -> bool {
        let mine = kept.iter().filter(|b| b.fabric == fabric).count();
        mine + incoming <= self.per_fabric && kept.len() + incoming <= self.total
    }
}

impl ClusterServer for BindingServer {
    fn read(&self, _req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        match attribute {
            attr::BINDING => Ok(Value::Array(
                self.table
                    .lock()
                    .iter()
                    .map(|b| Element::anonymous(b.to_value()))
                    .collect(),
            )),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn write(
        &mut self,
        req: &mut Request<'_>,
        attribute: u32,
        op: WriteOp,
    ) -> Result<(), StatusIB> {
        if attribute != attr::BINDING {
            return Err(StatusIB::new(Status::UNSUPPORTED_WRITE));
        }
        let fabric = Self::fabric(req)?;
        let mut table = self.table.lock();
        match op {
            // The accessing fabric's entries are replaced; others stay.
            WriteOp::Replace(Value::Array(items)) => {
                let new = items
                    .iter()
                    .map(|e| Binding::from_value(&e.value, fabric, Some(&self.clients)))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(StatusIB::new)?;
                let (kept, old): (Vec<Binding>, Vec<Binding>) =
                    table.iter().cloned().partition(|b| b.fabric != fabric);
                // CORE-9.6.1-001: nothing is created without room for all.
                if !self.fits(&kept, fabric, new.len()) {
                    return Err(StatusIB::new(Status::RESOURCE_EXHAUSTED));
                }
                self.table
                    .note_removed(old.into_iter().filter(|b| !new.contains(b)));
                *table = kept;
                table.extend(new);
            }
            WriteOp::Append(v) => {
                let b =
                    Binding::from_value(&v, fabric, Some(&self.clients)).map_err(StatusIB::new)?;
                if !self.fits(&table, fabric, 1) {
                    return Err(StatusIB::new(Status::RESOURCE_EXHAUSTED));
                }
                table.push(b);
            }
            WriteOp::Replace(_) => return Err(StatusIB::new(Status::INVALID_DATA_TYPE)),
        }
        Ok(())
    }

    fn remove_fabric(&mut self, fabric: u8) -> Vec<u32> {
        let mut table = self.table.lock();
        let (kept, gone): (Vec<Binding>, Vec<Binding>) =
            table.iter().cloned().partition(|b| b.fabric != fabric);
        *table = kept;
        let none = gone.is_empty();
        self.table.note_removed(gone);
        if none {
            Vec::new()
        } else {
            vec![attr::BINDING]
        }
    }

    fn save(&self) -> Option<Value> {
        Some(Value::Array(
            self.table
                .lock()
                .iter()
                .map(|b| Element::anonymous(b.to_value()))
                .collect(),
        ))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let Value::Array(items) = saved else {
            return Err(Status::FAILURE);
        };
        let mut out = Vec::new();
        for e in items {
            let fabric = weft_im::model::fabric::associated(&e.value).ok_or(Status::FAILURE)?;
            out.push(Binding::from_value(&e.value, fabric, None)?);
        }
        *self.table.lock() = out;
        Ok(())
    }
}
