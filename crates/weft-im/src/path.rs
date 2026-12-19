//! Paths as encoded in chapter 10: AttributePathIB (10.6.2), ClusterPathIB
//! (10.6.7), EventPathIB (10.6.8) and CommandPathIB (10.6.11).
//!
//! An absent field is a wildcard, except Node, whose absence means the node
//! the server itself is (10.6.2.2), and except under tag compression
//! (10.6.2.1), which [`AttributePathTracker`] resolves.

use weft_tlv::{Tag, Value, Writer};

use crate::DecodeError;
use crate::codec::{Fields, U16, U32, U64, ctx};

/// Bits of WildcardPathFlagsBitmap (8.9.2.5).
pub mod wildcard_flags {
    /// Skip the Root Node endpoint (endpoint 0).
    pub const SKIP_ROOT_NODE: u32 = 1 << 0;
    /// Skip GeneratedCommandList, AcceptedCommandList and AttributeList.
    pub const SKIP_GLOBAL_ATTRIBUTES: u32 = 1 << 1;
    /// Skip AttributeList.
    pub const SKIP_ATTRIBUTE_LIST: u32 = 1 << 2;
    /// Skip AcceptedCommandList and GeneratedCommandList.
    pub const SKIP_COMMAND_LISTS: u32 = 1 << 4;
    /// Skip manufacturer-specific clusters and attributes.
    pub const SKIP_CUSTOM_ELEMENTS: u32 = 1 << 5;
    /// Skip attributes with the Fixed (F) quality.
    pub const SKIP_FIXED_ATTRIBUTES: u32 = 1 << 6;
    /// Skip attributes with the Changes Omitted (C) quality.
    pub const SKIP_CHANGES_OMITTED_ATTRIBUTES: u32 = 1 << 7;
    /// Skip clusters with the Diagnostics (K) quality.
    pub const SKIP_DIAGNOSTICS_CLUSTERS: u32 = 1 << 8;
}

/// The WildcardFilterConfigurationVersion that stands for the server's
/// current ConfigurationVersion (8.9.2.4).
pub const CURRENT_CONFIGURATION: u32 = 0xFFFF_FFFF;

/// AttributePathIB (10.6.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AttributePath {
    /// EnableTagCompression (10.6.2.1, provisional). Weft never sets it when
    /// sending; see [`AttributePathTracker`] for receiving.
    pub enable_tag_compression: bool,
    /// Node; `None` is the server's own node.
    pub node: Option<u64>,
    /// Endpoint; `None` is a wildcard.
    pub endpoint: Option<u16>,
    /// Cluster; `None` is a wildcard.
    pub cluster: Option<u32>,
    /// Attribute; `None` is a wildcard.
    pub attribute: Option<u32>,
    /// ListIndex present and null: append one entry to the list
    /// (10.6.2.4, 10.6.4.3.1). Only valid in an AttributeDataIB.
    pub list_append: bool,
    /// WildcardPathFlags (8.9.2.3); `None` is all flags unset.
    pub wildcard_path_flags: Option<u32>,
    /// WildcardFilterConfigurationVersion (8.9.2.4): the ConfigurationVersion
    /// the flags were chosen against. `None` is the server's current one,
    /// and is sent as [`CURRENT_CONFIGURATION`] whenever flags are.
    pub wildcard_filter_configuration_version: Option<u32>,
}

impl AttributePath {
    /// A concrete path to one attribute on the server's own node.
    pub fn new(endpoint: u16, cluster: u32, attribute: u32) -> Self {
        Self {
            endpoint: Some(endpoint),
            cluster: Some(cluster),
            attribute: Some(attribute),
            ..Self::default()
        }
    }

    /// Whether the endpoint, cluster or attribute is a wildcard.
    pub fn is_wildcard(&self) -> bool {
        self.endpoint.is_none() || self.cluster.is_none() || self.attribute.is_none()
    }

    /// The path with the list append marker set.
    pub fn append(mut self) -> Self {
        self.list_append = true;
        self
    }

    /// The WildcardPathFlags value, absent meaning none set (8.9.2.3).
    pub fn flags(&self) -> u32 {
        self.wildcard_path_flags.unwrap_or(0)
    }

    pub(crate) fn write(&self, tag: Tag, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        w.start_list(tag)?;
        if self.enable_tag_compression {
            w.bool(ctx(0), true)?;
        }
        if let Some(n) = self.node {
            w.unsigned(ctx(1), n)?;
        }
        if let Some(e) = self.endpoint {
            w.unsigned(ctx(2), e.into())?;
        }
        if let Some(c) = self.cluster {
            w.unsigned(ctx(3), c.into())?;
        }
        if let Some(a) = self.attribute {
            w.unsigned(ctx(4), a.into())?;
        }
        if self.list_append {
            w.null(ctx(5))?;
        }
        // A zero WildcardPathFlags SHOULD be omitted (CORE-8.9.2.3-002),
        // and a WildcardFilterConfigurationVersion SHOULD only go with
        // flags (CORE-8.9.2.4-002): without them it filters nothing.
        // Flags always carry a version (CORE-8.9.2.3-003): the one the
        // caller filtered against, or else the value that stands for the
        // server's current ConfigurationVersion, which is what an absent
        // field would have meant.
        if let Some(f) = self.wildcard_path_flags.filter(|f| *f != 0) {
            w.unsigned(ctx(6), f.into())?;
            let v = self
                .wildcard_filter_configuration_version
                .unwrap_or(CURRENT_CONFIGURATION);
            w.unsigned(ctx(7), v.into())?;
        }
        w.end_container()
    }

    pub(crate) fn from_value(v: &Value) -> Result<Self, DecodeError> {
        let f = Fields::list(v, "AttributePathIB")?;
        let list_append = match f.get(5) {
            None => false,
            Some(Value::Null) => true,
            // CORE-10.6.4.3.1-002: a ListIndex other than absent or null
            // is an error.
            Some(Value::Unsigned(_)) => {
                return Err(DecodeError::Invalid("ListIndex other than null"));
            }
            Some(_) => return Err(DecodeError::WrongType("AttributePathIB.ListIndex")),
        };
        Ok(Self {
            enable_tag_compression: f
                .boolean(0, "AttributePathIB.EnableTagCompression")?
                .unwrap_or(false),
            node: f.uint(1, U64, "AttributePathIB.Node")?,
            endpoint: f
                .uint(2, U16, "AttributePathIB.Endpoint")?
                .map(|v| v as u16),
            cluster: f.uint(3, U32, "AttributePathIB.Cluster")?.map(|v| v as u32),
            attribute: f
                .uint(4, U32, "AttributePathIB.Attribute")?
                .map(|v| v as u32),
            list_append,
            wildcard_path_flags: f
                .uint(6, U32, "AttributePathIB.WildcardPathFlags")?
                .map(|v| v as u32),
            // The all-ones value means the same as no value (8.9.2.4).
            wildcard_filter_configuration_version: f
                .uint(7, U32, "AttributePathIB.WildcardFilterConfigurationVersion")?
                .map(|v| v as u32)
                .filter(|v| *v != CURRENT_CONFIGURATION),
        })
    }
}

/// Resolves EnableTagCompression in the AttributePathIBs of one action
/// (10.6.2.1) and, alongside, the DataVersion of AttributeDataIBs (10.6.4.1).
///
/// Feed every path of the action, across all its messages, in order.
#[derive(Clone, Debug, Default)]
pub struct AttributePathTracker {
    last: Option<AttributePath>,
    last_version: Option<u32>,
}

impl AttributePathTracker {
    /// A tracker for a new action.
    pub fn new() -> Self {
        Self::default()
    }

    /// Resolves one path. A path without compression becomes the new anchor;
    /// a compressed path takes each omitted Node, Endpoint, Cluster and
    /// Attribute from the anchor, which may itself leave them absent
    /// (wildcards).
    pub fn resolve(&mut self, mut p: AttributePath) -> AttributePath {
        if !p.enable_tag_compression {
            self.last = Some(p);
            return p;
        }
        if let Some(a) = self.last {
            p.node = p.node.or(a.node);
            p.endpoint = p.endpoint.or(a.endpoint);
            p.cluster = p.cluster.or(a.cluster);
            p.attribute = p.attribute.or(a.attribute);
        }
        p.enable_tag_compression = false;
        p
    }

    /// Resolves the DataVersion of an AttributeDataIB whose path was just
    /// given to [`resolve`](Self::resolve) with compression `compressed`.
    /// CORE-10.6.4.1-001 / -002.
    pub fn resolve_version(&mut self, compressed: bool, version: Option<u32>) -> Option<u32> {
        if compressed && version.is_none() {
            self.last_version
        } else {
            if !compressed {
                self.last_version = version;
            }
            version
        }
    }
}

/// ClusterPathIB (10.6.7).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClusterPath {
    /// Node; `None` is the server's own node.
    pub node: Option<u64>,
    /// Endpoint.
    pub endpoint: Option<u16>,
    /// Cluster.
    pub cluster: Option<u32>,
}

impl ClusterPath {
    /// A concrete cluster path on the server's own node.
    pub fn new(endpoint: u16, cluster: u32) -> Self {
        Self {
            node: None,
            endpoint: Some(endpoint),
            cluster: Some(cluster),
        }
    }

    pub(crate) fn write(&self, tag: Tag, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        w.start_list(tag)?;
        if let Some(n) = self.node {
            w.unsigned(ctx(0), n)?;
        }
        if let Some(e) = self.endpoint {
            w.unsigned(ctx(1), e.into())?;
        }
        if let Some(c) = self.cluster {
            w.unsigned(ctx(2), c.into())?;
        }
        w.end_container()
    }

    pub(crate) fn from_value(v: &Value) -> Result<Self, DecodeError> {
        let f = Fields::list(v, "ClusterPathIB")?;
        Ok(Self {
            node: f.uint(0, U64, "ClusterPathIB.Node")?,
            endpoint: f.uint(1, U16, "ClusterPathIB.Endpoint")?.map(|v| v as u16),
            cluster: f.uint(2, U32, "ClusterPathIB.Cluster")?.map(|v| v as u32),
        })
    }
}

/// EventPathIB (10.6.8).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EventPath {
    /// Node; `None` is the server's own node (or, in an EventReport,
    /// possibly compressed).
    pub node: Option<u64>,
    /// Endpoint.
    pub endpoint: Option<u16>,
    /// Cluster.
    pub cluster: Option<u32>,
    /// Event.
    pub event: Option<u32>,
    /// IsUrgent: queueing a matching event triggers a report (8.5).
    pub is_urgent: Option<bool>,
}

impl EventPath {
    /// A concrete event path on the server's own node.
    pub fn new(endpoint: u16, cluster: u32, event: u32) -> Self {
        Self {
            endpoint: Some(endpoint),
            cluster: Some(cluster),
            event: Some(event),
            ..Self::default()
        }
    }

    /// Whether the endpoint, cluster or event is a wildcard.
    pub fn is_wildcard(&self) -> bool {
        self.endpoint.is_none() || self.cluster.is_none() || self.event.is_none()
    }

    pub(crate) fn write(&self, tag: Tag, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        w.start_list(tag)?;
        if let Some(n) = self.node {
            w.unsigned(ctx(0), n)?;
        }
        if let Some(e) = self.endpoint {
            w.unsigned(ctx(1), e.into())?;
        }
        if let Some(c) = self.cluster {
            w.unsigned(ctx(2), c.into())?;
        }
        if let Some(e) = self.event {
            w.unsigned(ctx(3), e.into())?;
        }
        if let Some(u) = self.is_urgent {
            w.bool(ctx(4), u)?;
        }
        w.end_container()
    }

    pub(crate) fn from_value(v: &Value) -> Result<Self, DecodeError> {
        let f = Fields::list(v, "EventPathIB")?;
        Ok(Self {
            node: f.uint(0, U64, "EventPathIB.Node")?,
            endpoint: f.uint(1, U16, "EventPathIB.Endpoint")?.map(|v| v as u16),
            cluster: f.uint(2, U32, "EventPathIB.Cluster")?.map(|v| v as u32),
            event: f.uint(3, U32, "EventPathIB.Event")?.map(|v| v as u32),
            is_urgent: f.boolean(4, "EventPathIB.IsUrgent")?,
        })
    }
}

/// CommandPathIB (10.6.11). The Node is the server of the exchange and the
/// Group travels in the message header, so neither is encoded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CommandPath {
    /// Endpoint; `None` is a wildcard (or a group command).
    pub endpoint: Option<u16>,
    /// Cluster.
    pub cluster: Option<u32>,
    /// Command.
    pub command: Option<u32>,
}

impl CommandPath {
    /// A concrete command path.
    pub fn new(endpoint: u16, cluster: u32, command: u32) -> Self {
        Self {
            endpoint: Some(endpoint),
            cluster: Some(cluster),
            command: Some(command),
        }
    }

    pub(crate) fn write(&self, tag: Tag, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        w.start_list(tag)?;
        if let Some(e) = self.endpoint {
            w.unsigned(ctx(0), e.into())?;
        }
        if let Some(c) = self.cluster {
            w.unsigned(ctx(1), c.into())?;
        }
        if let Some(c) = self.command {
            w.unsigned(ctx(2), c.into())?;
        }
        w.end_container()
    }

    pub(crate) fn from_value(v: &Value) -> Result<Self, DecodeError> {
        let f = Fields::list(v, "CommandPathIB")?;
        Ok(Self {
            endpoint: f.uint(0, U16, "CommandPathIB.Endpoint")?.map(|v| v as u16),
            cluster: f.uint(1, U32, "CommandPathIB.Cluster")?.map(|v| v as u32),
            command: f.uint(2, U32, "CommandPathIB.Command")?.map(|v| v as u32),
        })
    }
}
