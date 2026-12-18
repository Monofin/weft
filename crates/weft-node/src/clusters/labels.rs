//! The Label clusters (9.7): Fixed Label (9.8), read-only labels set by
//! the device, and User Label (9.9), labels clients write.

use weft_im::engine::model::{ClusterServer, Request, WriteOp};
use weft_im::model::cluster::{AttributeDef, Classification, ClusterDef, Privilege, quality};
use weft_im::model::types::{Constraint, DataType, Kind, StructDef};
use weft_im::{Status, StatusIB};
use weft_tlv::{Element, Tag, Value};

use super::{f, string};

/// Fixed Label cluster ID (9.8.3).
pub const FIXED_LABEL: u32 = 0x0040;
/// User Label cluster ID (9.9.3).
pub const USER_LABEL: u32 = 0x0041;
/// ClusterRevision of both: the highest of 9.8.1 and 9.9.1
/// (CORE-9.8.1-001, CORE-9.9.1-001).
pub const REVISION: u16 = 1;
/// LabelList (9.7.5, 9.8.4, 9.9.4).
pub const LABEL_LIST: u32 = 0x0000;
/// The User Label entries every server stores at least
/// (CORE-9.9.4.1-001).
pub const MIN_USER_LABELS: usize = 4;

static TEXT: DataType = string(16);
static LABEL_FIELDS: [weft_im::model::types::Field; 2] =
    [f(0, "Label", &TEXT, "M"), f(1, "Value", &TEXT, "M")];
/// LabelStruct (9.7.4.1).
pub static LABEL_STRUCT: StructDef = StructDef {
    name: "LabelStruct",
    fields: &LABEL_FIELDS,
    fabric_scoped: false,
};
static LABEL: DataType = DataType {
    kind: Kind::Struct(&LABEL_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static LABELS: DataType = DataType {
    kind: Kind::List(&LABEL),
    nullable: false,
    constraint: Constraint::Desc,
};

static FIXED_ATTRIBUTES: [AttributeDef; 1] =
    [AttributeDef::ro(LABEL_LIST, "LabelList", &LABELS, "M").q(quality::NON_VOLATILE)];
static USER_ATTRIBUTES: [AttributeDef; 1] = [
    // RW VM, N (9.9.4).
    AttributeDef::rw(LABEL_LIST, "LabelList", &LABELS, "M")
        .access(Some(Privilege::View), Some(Privilege::Manage))
        .q(quality::NON_VOLATILE),
];

/// The Fixed Label cluster definition (9.8).
pub static FIXED_DEF: ClusterDef = ClusterDef {
    id: FIXED_LABEL,
    name: "FixedLabel",
    revision: REVISION,
    classification: Classification::Utility,
    quality: 0,
    features: &[],
    attributes: &FIXED_ATTRIBUTES,
    commands: &[],
    events: &[],
};

/// The User Label cluster definition (9.9).
pub static USER_DEF: ClusterDef = ClusterDef {
    id: USER_LABEL,
    name: "UserLabel",
    revision: REVISION,
    classification: Classification::Utility,
    quality: 0,
    features: &[],
    attributes: &USER_ATTRIBUTES,
    commands: &[],
    events: &[],
};

/// A label and its value, each at most 16 bytes (9.7.4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Label {
    /// The label, such as "room".
    pub label: String,
    /// Its value, such as "bedroom 2".
    pub value: String,
}

impl Label {
    fn to_value(&self) -> Value {
        Value::Structure(vec![
            Element::new(Tag::Context(0), Value::Utf8(self.label.clone())),
            Element::new(Tag::Context(1), Value::Utf8(self.value.clone())),
        ])
    }

    fn from_value(v: &Value) -> Result<Self, Status> {
        let Value::Structure(m) = v else {
            return Err(Status::INVALID_DATA_TYPE);
        };
        let s = |n: u8| match m
            .iter()
            .find(|e| e.tag == Tag::Context(n))
            .map(|e| &e.value)
        {
            Some(Value::Utf8(s)) if s.len() <= 16 => Ok(s.clone()),
            Some(Value::Utf8(_)) => Err(Status::CONSTRAINT_ERROR),
            _ => Err(Status::INVALID_DATA_TYPE),
        };
        Ok(Self {
            label: s(0)?,
            value: s(1)?,
        })
    }
}

fn list(labels: &[Label]) -> Value {
    Value::Array(
        labels
            .iter()
            .map(|l| Element::anonymous(l.to_value()))
            .collect(),
    )
}

/// The Fixed Label cluster on one endpoint: labels the device sets.
pub struct FixedLabelServer(pub Vec<Label>);

impl ClusterServer for FixedLabelServer {
    fn read(&self, _req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        match attribute {
            LABEL_LIST => Ok(list(&self.0)),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }
}

/// The User Label cluster on one endpoint.
pub struct UserLabelServer {
    labels: Vec<Label>,
    capacity: usize,
}

impl UserLabelServer {
    /// A server storing up to `capacity` labels, at least 4
    /// (CORE-9.9.4.1-001).
    pub fn new(capacity: usize) -> Self {
        Self {
            labels: Vec::new(),
            capacity: capacity.max(MIN_USER_LABELS),
        }
    }

    /// The labels now.
    pub fn labels(&self) -> &[Label] {
        &self.labels
    }
}

impl ClusterServer for UserLabelServer {
    fn read(&self, _req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        match attribute {
            // CORE-9.9.4.1-002: the actual contents.
            LABEL_LIST => Ok(list(&self.labels)),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn write(
        &mut self,
        _req: &mut Request<'_>,
        attribute: u32,
        op: WriteOp,
    ) -> Result<(), StatusIB> {
        if attribute != LABEL_LIST {
            return Err(StatusIB::new(Status::UNSUPPORTED_WRITE));
        }
        match op {
            WriteOp::Replace(Value::Array(items)) => {
                // CORE-9.9.4.1-003: a length the server cannot hold.
                if items.len() > self.capacity {
                    return Err(StatusIB::new(Status::RESOURCE_EXHAUSTED));
                }
                self.labels = items
                    .iter()
                    .map(|e| Label::from_value(&e.value))
                    .collect::<Result<_, _>>()
                    .map_err(StatusIB::new)?;
            }
            WriteOp::Append(v) => {
                let l = Label::from_value(&v).map_err(StatusIB::new)?;
                if self.labels.len() >= self.capacity {
                    return Err(StatusIB::new(Status::RESOURCE_EXHAUSTED));
                }
                self.labels.push(l);
            }
            WriteOp::Replace(_) => return Err(StatusIB::new(Status::INVALID_DATA_TYPE)),
        }
        Ok(())
    }

    // CORE-11.18.6.12-009: labels clients wrote go with the last fabric.
    fn decommissioned(&mut self) -> Vec<u32> {
        if self.labels.is_empty() {
            return Vec::new();
        }
        self.labels.clear();
        vec![LABEL_LIST]
    }

    fn save(&self) -> Option<Value> {
        Some(list(&self.labels))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let Value::Array(items) = saved else {
            return Err(Status::FAILURE);
        };
        self.labels = items
            .iter()
            .map(|e| Label::from_value(&e.value))
            .collect::<Result<_, _>>()?;
        Ok(())
    }
}
