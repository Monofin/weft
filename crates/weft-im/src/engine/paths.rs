//! Request paths: validity (8.9.2.6, 8.9.2.7, 8.9.3.3, 8.9.4.2) and
//! expansion of group and wildcard paths into existent paths (8.2.1.6,
//! 8.2.1.7).

use crate::model::cluster::{AttributeDef, CommandDef, EventDef, global, quality};
use crate::model::mei;
use crate::path::{AttributePath, CommandPath, EventPath, wildcard_flags as wf};

use super::model::DataModel;

/// Whether a path names this node: an absent Node is the action's target
/// (CORE-8.9.1-002), so only a different Node ID fails.
pub(crate) fn node_ok(node: Option<u64>, local: Option<u64>) -> bool {
    match (node, local) {
        (None, _) => true,
        (Some(n), Some(l)) => n == l,
        (Some(_), None) => false,
    }
}

/// Whether an attribute ID is one of the global attributes.
pub(crate) fn is_global(id: u32) -> bool {
    global::ALL.contains(&id)
}

/// Valid Read Attribute Paths (8.9.2.6). A wildcard cluster requires a
/// global or wildcard attribute; ListIndex, a Change for a write
/// (8.9.2.8), has no meaning in a read path.
pub(crate) fn read_path_valid(p: &AttributePath) -> bool {
    if p.list_append {
        return false;
    }
    !(p.cluster.is_none() && p.attribute.is_some_and(|a| !is_global(a)))
}

/// Valid Write Attribute Paths (8.9.2.7): cluster and attribute specific;
/// the endpoint may be a wildcard, and in a group path it is absent.
pub(crate) fn write_path_valid(p: &AttributePath, group: bool) -> bool {
    p.cluster.is_some() && p.attribute.is_some() && !(group && p.endpoint.is_some())
}

/// Valid Event Paths (8.9.3.3): a specific event needs a specific cluster.
pub(crate) fn event_path_valid(p: &EventPath) -> bool {
    !(p.cluster.is_none() && p.event.is_some())
}

/// Valid Command Paths (8.9.4.2): cluster and command specific; the
/// endpoint may be a wildcard (provisional) and is absent in a group path.
pub(crate) fn command_path_valid(p: &CommandPath, group: bool) -> bool {
    p.cluster.is_some() && p.command.is_some() && !(group && p.endpoint.is_some())
}

/// An existent attribute path with its definition.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AttrTarget {
    pub endpoint: u16,
    pub cluster: u32,
    pub def: &'static AttributeDef,
}

/// The outcome of looking up a concrete path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Missing {
    Node,
    Endpoint,
    Cluster,
    Element,
}

impl DataModel {
    /// An endpoint that exists for a request on `fabric`
    /// ([`DataModel::visible`]).
    fn shown(&self, endpoint: u16, fabric: u8) -> Result<&super::model::Endpoint, Missing> {
        match self.endpoints.get(&endpoint) {
            Some(ep) if self.visible(endpoint, fabric) => Ok(ep),
            _ => Err(Missing::Endpoint),
        }
    }

    /// Looks up a concrete attribute path (8.4.3.2 step 1.b.ii).
    pub(crate) fn attribute_target(
        &self,
        local: Option<u64>,
        fabric: u8,
        node: Option<u64>,
        endpoint: u16,
        cluster: u32,
        attribute: u32,
    ) -> Result<AttrTarget, Missing> {
        if !node_ok(node, local) {
            return Err(Missing::Node);
        }
        let ep = self.shown(endpoint, fabric)?;
        let c = ep.clusters.get(&cluster).ok_or(Missing::Cluster)?;
        if !c.instance.has_attribute(attribute) {
            return Err(Missing::Element);
        }
        let def = c
            .instance
            .def
            .attribute(attribute)
            .ok_or(Missing::Element)?;
        Ok(AttrTarget {
            endpoint,
            cluster,
            def,
        })
    }

    /// Looks up a concrete command path.
    pub(crate) fn command_target(
        &self,
        local: Option<u64>,
        fabric: u8,
        endpoint: u16,
        cluster: u32,
        command: u32,
    ) -> Result<&'static CommandDef, Missing> {
        let _ = local;
        let ep = self.shown(endpoint, fabric)?;
        let c = ep.clusters.get(&cluster).ok_or(Missing::Cluster)?;
        if !c.instance.accepts(command) {
            return Err(Missing::Element);
        }
        let def: &'static crate::model::cluster::ClusterDef = c.instance.def;
        def.request(command).ok_or(Missing::Element)
    }

    /// Looks up a concrete event path.
    pub(crate) fn event_target(
        &self,
        local: Option<u64>,
        fabric: u8,
        p: &EventPath,
    ) -> Result<&'static EventDef, Missing> {
        if !node_ok(p.node, local) {
            return Err(Missing::Node);
        }
        let (Some(e), Some(c), Some(id)) = (p.endpoint, p.cluster, p.event) else {
            return Err(Missing::Element);
        };
        let ep = self.shown(e, fabric)?;
        let cl = ep.clusters.get(&c).ok_or(Missing::Cluster)?;
        if !cl.instance.has_event(id) {
            return Err(Missing::Element);
        }
        let def: &'static crate::model::cluster::ClusterDef = cl.instance.def;
        def.event(id).ok_or(Missing::Element)
    }

    /// Expands an attribute path into its existent paths, in endpoint,
    /// cluster and attribute order (8.2.1.6). `flags` applies
    /// WildcardPathFlags; the caller passes it only for a read or
    /// subscribe (CORE-8.2.1.6-005, -006, CORE-8.2.1.7-003). A path naming
    /// another node expands to nothing.
    pub(crate) fn expand_attribute(
        &self,
        local: Option<u64>,
        fabric: u8,
        p: &AttributePath,
        flags: Option<(u32, Option<u32>)>,
    ) -> Vec<AttrTarget> {
        let mut out = Vec::new();
        if !node_ok(p.node, local) {
            return out;
        }
        // CORE-8.9.2.4-001: an absent or all-ones filter version is the
        // current ConfigurationVersion; the flags apply only while the
        // filter version is at least the current one (CORE-8.2.1.7-002).
        // The conditions apply to every path the expansion produces, whichever
        // component was the wildcard; the caller passes flags only for a
        // wildcard path, since only expansion is affected.
        let flags = flags.map(|(f, v)| self.wildcard_flags(f, v)).unwrap_or(0);
        for (&e, ep) in &self.endpoints {
            if p.endpoint.is_some_and(|x| x != e) {
                continue;
            }
            if flags & wf::SKIP_ROOT_NODE != 0 && e == 0 {
                continue;
            }
            if !self.visible(e, fabric) {
                continue;
            }
            for (&c, cl) in &ep.clusters {
                if p.cluster.is_some_and(|x| x != c) {
                    continue;
                }
                let def = cl.instance.def;
                if (flags & wf::SKIP_CUSTOM_ELEMENTS != 0 && mei::is_custom(c))
                    || (flags & wf::SKIP_DIAGNOSTICS_CLUSTERS != 0
                        && def.quality & quality::DIAGNOSTICS != 0)
                {
                    continue;
                }
                for &a in &cl.instance.attributes {
                    if p.attribute.is_some_and(|x| x != a) {
                        continue;
                    }
                    let Some(ad) = def.attribute(a) else { continue };
                    if skipped(flags, a, ad) {
                        continue;
                    }
                    out.push(AttrTarget {
                        endpoint: e,
                        cluster: c,
                        def: ad,
                    });
                }
            }
        }
        out
    }

    /// The WildcardPathFlags in effect for a path with these flags and
    /// WildcardFilterConfigurationVersion: an absent or all-ones version is
    /// the current ConfigurationVersion, and the flags apply only while the
    /// version is at least the current one (CORE-8.9.2.4-001,
    /// CORE-8.2.1.7-002).
    pub(crate) fn wildcard_flags(&self, flags: u32, version: Option<u32>) -> u32 {
        let v = version
            .filter(|v| *v != u32::MAX)
            .unwrap_or(self.configuration_version);
        if v >= self.configuration_version {
            flags
        } else {
            0
        }
    }

    /// Expands a write or command path's endpoint wildcard, or a group
    /// path into its member endpoints (CORE-8.2.1.6-001), keeping only
    /// endpoints where the cluster exists.
    pub(crate) fn expand_endpoints(
        &self,
        fabric: u8,
        endpoint: Option<u16>,
        group: Option<(u8, u16)>,
        cluster: u32,
    ) -> Vec<u16> {
        let candidates: Vec<u16> = match (endpoint, group) {
            (_, Some((f, g))) => self.group_endpoints(f, g),
            (Some(e), None) => vec![e],
            (None, None) => self.endpoints.keys().copied().collect(),
        };
        candidates
            .into_iter()
            .filter(|e| self.visible(*e, fabric) && self.cluster(*e, cluster).is_some())
            .collect()
    }

    /// Expands an event path into existent event paths (8.2.1.6).
    pub(crate) fn expand_event(
        &self,
        local: Option<u64>,
        fabric: u8,
        p: &EventPath,
    ) -> Vec<(u16, u32, &'static EventDef)> {
        let mut out = Vec::new();
        if !node_ok(p.node, local) {
            return out;
        }
        for (&e, ep) in &self.endpoints {
            if p.endpoint.is_some_and(|x| x != e) || !self.visible(e, fabric) {
                continue;
            }
            for (&c, cl) in &ep.clusters {
                if p.cluster.is_some_and(|x| x != c) {
                    continue;
                }
                let def: &'static crate::model::cluster::ClusterDef = cl.instance.def;
                for &id in &cl.instance.events {
                    if p.event.is_some_and(|x| x != id) {
                        continue;
                    }
                    if let Some(d) = def.event(id) {
                        out.push((e, c, d));
                    }
                }
            }
        }
        out
    }
}

/// The attribute-level WildcardPathFlags conditions (8.2.1.7).
fn skipped(flags: u32, id: u32, def: &AttributeDef) -> bool {
    let lists = [
        global::GENERATED_COMMAND_LIST,
        global::ACCEPTED_COMMAND_LIST,
        global::ATTRIBUTE_LIST,
    ];
    (flags & wf::SKIP_GLOBAL_ATTRIBUTES != 0 && lists.contains(&id))
        || (flags & wf::SKIP_ATTRIBUTE_LIST != 0 && id == global::ATTRIBUTE_LIST)
        || (flags & wf::SKIP_COMMAND_LISTS != 0
            && (id == global::GENERATED_COMMAND_LIST || id == global::ACCEPTED_COMMAND_LIST))
        || (flags & wf::SKIP_CUSTOM_ELEMENTS != 0 && mei::is_custom(id))
        || (flags & wf::SKIP_FIXED_ATTRIBUTES != 0 && def.has(quality::FIXED))
        || (flags & wf::SKIP_CHANGES_OMITTED_ATTRIBUTES != 0 && def.has(quality::CHANGES_OMITTED))
}
