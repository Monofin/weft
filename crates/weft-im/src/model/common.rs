//! Common struct types of 7.19.2: SemanticTagStruct (7.19.2.46) and
//! LocationDescriptorStruct (7.19.2.49).

use weft_tlv::{Element, Tag, Value};

use super::types::{Constraint, DataType, Field, Kind, StructDef, t};

static VENDOR_N: DataType = t::VENDOR_ID.nullable();
static NAMESPACE: DataType = t::NAMESPACE;
static TAG: DataType = t::TAG;
static TAG_N: DataType = t::TAG.nullable();
static LABEL: DataType = DataType {
    kind: Kind::String(None),
    nullable: true,
    constraint: Constraint::Max(64),
};
static LOCATION: DataType = DataType {
    kind: Kind::String(None),
    nullable: false,
    constraint: Constraint::Max(128),
};
static FLOOR: DataType = t::INT16.nullable();

static SEMANTIC_TAG_FIELDS: [Field; 4] = [
    Field {
        id: 0,
        name: "MfgCode",
        ty: &VENDOR_N,
        conformance: "M",
        fabric_sensitive: false,
    },
    Field {
        id: 1,
        name: "NamespaceID",
        ty: &NAMESPACE,
        conformance: "M",
        fabric_sensitive: false,
    },
    Field {
        id: 2,
        name: "Tag",
        ty: &TAG,
        conformance: "M",
        fabric_sensitive: false,
    },
    // CORE-7.19.2.46-008: present when MfgCode is not NULL.
    Field {
        id: 3,
        name: "Label",
        ty: &LABEL,
        conformance: "MfgCode != NULL, O",
        fabric_sensitive: false,
    },
];

/// SemanticTagStruct (CORE-7.19.2.46-001, -002).
pub static SEMANTIC_TAG: StructDef = StructDef {
    name: "SemanticTagStruct",
    fields: &SEMANTIC_TAG_FIELDS,
    fabric_scoped: false,
};

static LOCATION_FIELDS: [Field; 3] = [
    Field {
        id: 0,
        name: "LocationName",
        ty: &LOCATION,
        conformance: "M",
        fabric_sensitive: false,
    },
    Field {
        id: 1,
        name: "FloorNumber",
        ty: &FLOOR,
        conformance: "M",
        fabric_sensitive: false,
    },
    Field {
        id: 2,
        name: "AreaType",
        ty: &TAG_N,
        conformance: "M",
        fabric_sensitive: false,
    },
];

/// LocationDescriptorStruct (CORE-7.19.2.49-001, -002).
pub static LOCATION_DESCRIPTOR: StructDef = StructDef {
    name: "LocationDescriptorStruct",
    fields: &LOCATION_FIELDS,
    fabric_scoped: false,
};

/// A semantic tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemanticTag {
    /// The Vendor ID of a manufacturer namespace; `None` for a standard one.
    pub mfg_code: Option<u16>,
    /// The namespace.
    pub namespace: u8,
    /// The tag within the namespace.
    pub tag: u8,
    /// A label, `Some(None)` for an explicit NULL.
    pub label: Option<Option<String>>,
}

impl SemanticTag {
    /// As a TLV structure.
    pub fn to_value(&self) -> Value {
        let mut m = vec![
            Element {
                tag: Tag::Context(0),
                value: self
                    .mfg_code
                    .map_or(Value::Null, |v| Value::Unsigned(v.into())),
            },
            Element {
                tag: Tag::Context(1),
                value: Value::Unsigned(self.namespace.into()),
            },
            Element {
                tag: Tag::Context(2),
                value: Value::Unsigned(self.tag.into()),
            },
        ];
        if let Some(l) = &self.label {
            m.push(Element {
                tag: Tag::Context(3),
                value: l.clone().map_or(Value::Null, Value::Utf8),
            });
        }
        Value::Structure(m)
    }
}

/// Why a tag list breaks the rules of 7.19.2.46.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TagListError {
    /// Entry with MfgCode NULL is not in a standard namespace
    /// (CORE-7.19.2.46-004).
    NotStandard(usize),
    /// Entry whose Tag is not in its namespace (CORE-7.19.2.46-006).
    UnknownTag(usize),
    /// Entry with a MfgCode lacks a Label (CORE-7.19.2.46-008).
    MissingLabel(usize),
    /// A label longer than 64 bytes.
    LabelTooLong(usize),
    /// Manufacturer tags without any standard tag (CORE-7.19.2.46-003).
    NoStandardTag,
}

/// Checks a list of semantic tags, given which namespaces are standard and
/// which tags each defines (from the Standard Namespaces specification or
/// a manufacturer's own).
pub fn check_tag_list(
    tags: &[SemanticTag],
    is_standard_namespace: impl Fn(u8) -> bool,
    is_tag: impl Fn(Option<u16>, u8, u8) -> bool,
) -> Result<(), TagListError> {
    for (i, t) in tags.iter().enumerate() {
        if t.mfg_code.is_none() && !is_standard_namespace(t.namespace) {
            return Err(TagListError::NotStandard(i));
        }
        if !is_tag(t.mfg_code, t.namespace, t.tag) {
            return Err(TagListError::UnknownTag(i));
        }
        match &t.label {
            Some(Some(l)) if l.len() > 64 => return Err(TagListError::LabelTooLong(i)),
            None | Some(None) if t.mfg_code.is_some() => return Err(TagListError::MissingLabel(i)),
            _ => {}
        }
    }
    if tags.iter().any(|t| t.mfg_code.is_some()) && tags.iter().all(|t| t.mfg_code.is_some()) {
        return Err(TagListError::NoStandardTag);
    }
    Ok(())
}
