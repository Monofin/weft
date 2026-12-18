//! Endpoint addresses for exposed entities (Core 9.2.10): the endpoints an
//! application adds and removes at run time, such as the bridged devices
//! of a bridge. Each entity has a stable key chosen by the application; its
//! address is allocated once, from the highest address ever used, and kept
//! across restarts.

use std::collections::BTreeMap;

use weft_crypto::hash;
use weft_im::engine::model::Endpoint;
use weft_tlv::{Element, Tag, Value};

use crate::persist::{Corrupt, Fields};

/// The highest endpoint number (7.19.2.27: 0xFFFF is not one).
pub const MAX_ENDPOINT: u16 = 0xFFFE;

/// One exposed entity's record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exposed {
    /// Its endpoint address.
    pub endpoint: u16,
    /// A digest of how the endpoint represents it (see [`digest`]).
    pub digest: [u8; 32],
    /// Whether it is exposed now.
    pub live: bool,
}

/// The allocation state of 9.2.10, persisted with the node.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Allocation {
    /// Entities by key.
    pub entities: BTreeMap<Vec<u8>, Exposed>,
    /// The highest endpoint address ever used for an exposed entity.
    pub highest: u16,
}

impl Allocation {
    /// The address for `key`: the one it had, or else a new one, above
    /// every address used before (CORE-9.2.10-002, -003). When the
    /// addresses run out it wraps to the lowest one free, from 1; an entity
    /// not exposed now gives up its address then. `None` when every
    /// address is in use.
    pub fn address(&mut self, key: &[u8]) -> Option<u16> {
        if let Some(e) = self.entities.get(key) {
            return Some(e.endpoint);
        }
        if self.highest < MAX_ENDPOINT {
            self.highest += 1;
            return Some(self.highest);
        }
        let held: BTreeMap<u16, (&Vec<u8>, bool)> = self
            .entities
            .iter()
            .map(|(k, e)| (e.endpoint, (k, e.live)))
            .collect();
        let free = (1..=MAX_ENDPOINT).find(|n| !held.contains_key(n));
        let n = match free {
            Some(n) => n,
            None => {
                let (&n, (k, _)) = held.iter().find(|(_, (_, live))| !live)?;
                let k = (*k).clone();
                self.entities.remove(&k);
                n
            }
        };
        Some(n)
    }

    /// As TLV, for the node's state record.
    pub fn to_value(&self) -> Value {
        let entities = self
            .entities
            .iter()
            .map(|(k, e)| {
                Element::anonymous(Value::Structure(vec![
                    ctx(0, Value::Bytes(k.clone())),
                    ctx(1, Value::Unsigned(e.endpoint.into())),
                    ctx(2, Value::Bytes(e.digest.to_vec())),
                    ctx(3, Value::Bool(e.live)),
                ]))
            })
            .collect();
        Value::Structure(vec![
            ctx(0, Value::Array(entities)),
            ctx(1, Value::Unsigned(self.highest.into())),
        ])
    }

    /// From [`Allocation::to_value`].
    pub fn from_value(v: &Value) -> Result<Self, Corrupt> {
        let m = Fields::of(v)?;
        let mut entities = BTreeMap::new();
        for e in m.array(0)? {
            let f = Fields::of(&e.value)?;
            let digest = f
                .bytes(2)?
                .try_into()
                .map_err(|_| Corrupt("endpoint digest"))?;
            entities.insert(
                f.bytes(0)?.to_vec(),
                Exposed {
                    endpoint: f.small(1)?,
                    digest,
                    live: f.boolean(3)?,
                },
            );
        }
        Ok(Self {
            entities,
            highest: m.small(1)?,
        })
    }
}

fn ctx(n: u8, value: Value) -> Element {
    Element {
        tag: Tag::Context(n),
        value,
    }
}

fn u(v: impl Into<u64>) -> Element {
    Element::anonymous(Value::Unsigned(v.into()))
}

/// A digest of everything about an endpoint that its Fixed attributes
/// and composition show: device types, parent and pattern, each server
/// cluster's FeatureMap and element lists, client clusters, tags and
/// unique ID. Re-exposing an entity with the same digest after a restart
/// is no Node Configuration Change.
pub fn digest(endpoint: &Endpoint) -> [u8; 32] {
    let clusters = endpoint
        .clusters
        .iter()
        .map(|(id, c)| {
            let i = &c.instance;
            Element::anonymous(Value::Structure(vec![
                ctx(0, Value::Unsigned((*id).into())),
                ctx(1, Value::Unsigned(i.feature_map.into())),
                ctx(
                    2,
                    Value::Array(i.attributes.iter().map(|&a| u(a)).collect()),
                ),
                ctx(
                    3,
                    Value::Array(i.accepted_commands.iter().map(|&a| u(a)).collect()),
                ),
                ctx(
                    4,
                    Value::Array(i.generated_commands.iter().map(|&a| u(a)).collect()),
                ),
                ctx(5, Value::Array(i.events.iter().map(|&a| u(a)).collect())),
            ]))
        })
        .collect();
    let v = Value::Structure(vec![
        ctx(
            0,
            Value::Array(
                endpoint
                    .device_types
                    .iter()
                    .map(|&(d, r)| {
                        Element::anonymous(Value::Structure(vec![
                            ctx(0, Value::Unsigned(d.into())),
                            ctx(1, Value::Unsigned(r.into())),
                        ]))
                    })
                    .collect(),
            ),
        ),
        ctx(1, Value::Unsigned(endpoint.parent.into())),
        ctx(2, Value::Bool(endpoint.full_family)),
        ctx(3, Value::Array(clusters)),
        ctx(
            4,
            Value::Array(endpoint.client_clusters.iter().map(|&c| u(c)).collect()),
        ),
        ctx(
            5,
            Value::Array(
                endpoint
                    .tags
                    .iter()
                    .map(|t| Element::anonymous(t.to_value()))
                    .collect(),
            ),
        ),
        ctx(
            6,
            endpoint.unique_id.clone().map_or(Value::Null, Value::Utf8),
        ),
    ]);
    hash(&Element::anonymous(v).encode().expect("encodable"))
}
