//! Fabric-scoped and fabric-sensitive data (7.5, 7.6.4, 7.6.5, 7.13.6,
//! 7.19.1.8, 7.19.1.9).
//!
//! An accessing fabric index of 0 means there is no accessing fabric
//! (CORE-7.5.2-001, CORE-7.5.2-003); it never equals any fabric
//! (CORE-7.5.1-001).

use weft_tlv::{Element, Tag, Value};

use super::types::{FABRIC_INDEX_FIELD, StructDef};
use crate::status::Status;

/// The context tag of the global FabricIndex field.
pub const FABRIC_INDEX_TAG: Tag = Tag::Context(FABRIC_INDEX_FIELD as u8);

/// The fabric index of an accessing context; 0 is no fabric.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct Accessing(pub u8);

impl Accessing {
    /// No accessing fabric (e.g. a PASE session before AddNOC).
    pub const NONE: Self = Self(0);

    /// The fabric index, if there is an accessing fabric.
    pub fn fabric(self) -> Option<u8> {
        (self.0 != 0).then_some(self.0)
    }

    /// Whether this accessing fabric is the associated fabric `f`.
    /// No fabric is never equal to any fabric (CORE-7.5.1-001).
    pub fn is(self, f: Option<u8>) -> bool {
        matches!((self.fabric(), f), (Some(a), Some(b)) if a == b)
    }
}

/// The associated fabric of a fabric-scoped struct value: its FabricIndex
/// field, where 0 or null (or absence) is no fabric (CORE-7.5.2-001).
pub fn associated(entry: &Value) -> Option<u8> {
    let Value::Structure(m) = entry else {
        return None;
    };
    match m
        .iter()
        .find(|e| e.tag == FABRIC_INDEX_TAG)
        .map(|e| &e.value)
    {
        Some(Value::Unsigned(v)) if (1..=254).contains(v) => Some(*v as u8),
        _ => None,
    }
}

/// Sets the FabricIndex of a fabric-scoped struct to the accessing fabric,
/// replacing whatever the client sent, which is ignored (CORE-7.13.6-003,
/// CORE-7.19.1.9-012, -014, -015, -016). Fields are kept in tag order
/// with FabricIndex last, as it has the highest field ID.
pub fn load_accessing(entry: &mut Value, accessing: Accessing) {
    if let Value::Structure(m) = entry {
        m.retain(|e| e.tag != FABRIC_INDEX_TAG);
        let v = match accessing.fabric() {
            Some(f) => Value::Unsigned(f.into()),
            None => Value::Null,
        };
        m.push(Element {
            tag: FABRIC_INDEX_TAG,
            value: v,
        });
    }
}

/// A fabric-scoped struct as reported to `accessing`: FabricIndex is
/// always included (CORE-7.13.6-001, -004), and fabric-sensitive fields
/// are omitted when the struct has an associated fabric that is not the
/// accessing one (CORE-7.19.1.9-017, CORE-7.6.5-001).
pub fn for_report(entry: &Value, def: &StructDef, accessing: Accessing) -> Value {
    let Value::Structure(m) = entry else {
        return entry.clone();
    };
    let owner = associated(entry);
    let hide = owner.is_some() && !accessing.is(owner);
    let mut out: Vec<Element> = m
        .iter()
        .filter(|e| {
            let Tag::Context(t) = e.tag else { return true };
            if e.tag == FABRIC_INDEX_TAG {
                return false;
            }
            !(hide
                && def
                    .fields
                    .iter()
                    .any(|f| f.id == u32::from(t) && f.fabric_sensitive))
        })
        .cloned()
        .collect();
    out.push(Element {
        tag: FABRIC_INDEX_TAG,
        value: owner.map_or(Value::Null, |f| Value::Unsigned(f.into())),
    });
    Value::Structure(out)
}

/// A fabric-filtered view of a fabric-scoped list: the entries whose
/// associated fabric is the accessing fabric, in list order, indexed from
/// zero with no gaps (CORE-7.19.1.8-014, -015, -016). Each item is the
/// index into the full list and the entry.
pub fn filtered(list: &[Element], accessing: Accessing) -> Vec<(usize, &Element)> {
    list.iter()
        .enumerate()
        .filter(|(_, e)| accessing.is(associated(&e.value)))
        .collect()
}

/// The entries of a fabric-scoped list as read: fabric-filtered or, with
/// filtering off, the full list (CORE-7.19.1.8-019), each reported per
/// [`for_report`].
pub fn read_list(
    list: &[Element],
    def: &StructDef,
    accessing: Accessing,
    fabric_filtered: bool,
) -> Vec<Value> {
    list.iter()
        .filter(|e| !fabric_filtered || accessing.is(associated(&e.value)))
        .map(|e| for_report(&e.value, def, accessing))
        .collect()
}

/// Whether an interaction on `accessing` may modify fabric-scoped data
/// associated with `owner` (CORE-7.5.3-006).
pub fn may_modify(owner: Option<u8>, accessing: Accessing) -> bool {
    accessing.is(owner)
}

/// Writes to a fabric-scoped list: always fabric-filtered
/// (CORE-7.19.1.8-017), on an accessing fabric (CORE-7.19.1.8-018), and
/// never touching another fabric's entries (CORE-7.5.3-006).
pub struct ListWrite<'a> {
    list: &'a mut Vec<Element>,
    accessing: Accessing,
}

impl<'a> ListWrite<'a> {
    /// Starts a write; fails with UNSUPPORTED_ACCESS without an accessing
    /// fabric (8.7.3.2: fabric-scoped list with no accessing fabric).
    pub fn new(list: &'a mut Vec<Element>, accessing: Accessing) -> Result<Self, Status> {
        if accessing.fabric().is_none() {
            return Err(Status::UNSUPPORTED_ACCESS);
        }
        Ok(Self { list, accessing })
    }

    /// Replaces the accessing fabric's entries with `entries`, keeping the
    /// other fabrics' entries (CORE-7.19.1.8-008).
    pub fn replace(&mut self, entries: Vec<Value>) {
        let a = self.accessing;
        self.list.retain(|e| !a.is(associated(&e.value)));
        for v in entries {
            self.append(v);
        }
    }

    /// Appends an entry loaded with the accessing fabric
    /// (CORE-7.19.1.8-011, CORE-7.19.1.9-015).
    pub fn append(&mut self, mut v: Value) {
        load_accessing(&mut v, self.accessing);
        self.list.push(Element::anonymous(v));
    }

    /// Replaces the entry at a fabric-filtered index (CORE-7.19.1.8-009).
    pub fn update(&mut self, index: usize, mut v: Value) -> Result<(), Status> {
        let full = self.full_index(index)?;
        load_accessing(&mut v, self.accessing);
        self.list[full].value = v;
        Ok(())
    }

    /// Deletes the entry at a fabric-filtered index (CORE-7.19.1.8-010).
    pub fn delete(&mut self, index: usize) -> Result<(), Status> {
        let full = self.full_index(index)?;
        self.list.remove(full);
        Ok(())
    }

    fn full_index(&self, index: usize) -> Result<usize, Status> {
        filtered(self.list, self.accessing)
            .get(index)
            .map(|(i, _)| *i)
            .ok_or(Status::NOT_FOUND)
    }
}
