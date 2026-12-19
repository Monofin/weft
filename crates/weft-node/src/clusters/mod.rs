//! The root node clusters this crate serves, each a definition and a
//! server over the shared [`NodeCore`].

use std::sync::{Arc, Mutex, MutexGuard};

use std::collections::BTreeSet;

use weft_im::engine::model::{Cluster, ClusterServer, Request};
use weft_im::model::cluster::{ClusterDef, ClusterInstance, ConfigError, InstanceConfig};
use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind};
use weft_im::{Status, StatusIB};

use crate::core::{Ctx, NodeCore, Refused};

pub mod actions;
pub mod administrator_commissioning;
pub mod basic_information;
pub mod binding;
pub mod bridged_device;
pub mod commissioner_control;
pub mod diagnostic_logs;
pub mod ecosystem_information;
pub mod ethernet_diagnostics;
pub mod general_commissioning;
pub mod general_diagnostics;
pub mod group_key_management;
pub mod groupcast;
pub mod groups;
pub mod icd_management;
pub mod joint_fabric_administrator;
pub mod joint_fabric_datastore;
pub mod labels;
pub mod localization;
pub mod network_commissioning;
pub mod operational_credentials;
pub mod ota_provider;
pub mod ota_requestor;
pub mod power_source;
pub mod power_topology;
pub mod software_diagnostics;
pub mod time_synchronization;
pub mod tls;

/// The node core, shared by the cluster servers and the node runtime.
pub type Shared = Arc<Mutex<NodeCore>>;

/// The root endpoint.
pub const ROOT: u16 = 0;

/// What the root node clusters need beyond the node core.
#[derive(Clone, Debug)]
pub struct RootConfig {
    /// CapabilityMinima of the Basic Information cluster.
    pub minima: basic_information::CapabilityMinima,
    /// MaxPathsPerInvoke, as the engine is configured.
    pub max_paths_per_invoke: u16,
    /// The operating system name of the Ethernet interface.
    pub interface: String,
    /// The diagnostics clusters.
    pub diagnostics: crate::diagnostics::DiagnosticsConfig,
    /// The localization clusters, each present when configured.
    pub localization: crate::diagnostics::LocalizationConfig,
    /// Whether the root has the Power Source Configuration cluster
    /// (11.6), which the Root Node device type allows but deprecates.
    pub power_source_configuration: bool,
    /// The Time Synchronization cluster (11.17), when the node has it.
    pub time_sync: Option<time_synchronization::Config>,
    /// The OTA Software Update Requestor cluster (11.20.7) and device type,
    /// when the node updates itself through it.
    pub ota_requestor: Option<ota_requestor::Config>,
    /// The OTA Software Update Provider cluster (11.20.6) and device type,
    /// when the node serves updates to others.
    pub ota_provider: Option<ota_provider::Config>,
    /// TLS Certificate Management (14.4) and, when it has endpoints, TLS
    /// Client Management (14.5). They need `time_sync` with the NTPClient
    /// or TimeSyncClient feature.
    pub tls: Option<tls::Config>,
    /// The Joint Fabric Datastore cluster (11.24), when the node can act
    /// as a Joint Fabric Anchor Administrator. It is accessible on the
    /// fabrics the node anchors.
    pub joint_fabric_datastore: Option<joint_fabric_datastore::Config>,
}

/// The root node clusters of this crate, ready for endpoint 0. `random`
/// gives each its initial data version (CORE-7.10.3-003).
pub fn root_clusters(
    core: &Shared,
    cfg: &RootConfig,
    mut random: impl FnMut() -> u32,
) -> Result<Vec<(u32, Cluster)>, ConfigError> {
    let gkm = {
        // The Root Node device type requires GCAST of a node with a
        // Groupcast Listener (DEV 2.1.4), as 11.2.4.2 does; the
        // cluster's own conformance is "P, O", though 2.13 does not
        // list it as provisional.
        #[allow(unused_mut)]
        let mut ic = InstanceConfig {
            feature_map: group_key_management::feature::GROUPCAST,
            feature_conformance: [("GCAST", "M")].into_iter().collect(),
            ..Default::default()
        };
        // The provisional CacheAndSync feature and GroupcastAdoption
        // attribute, with the cargo feature.
        #[cfg(feature = "provisional")]
        {
            ic.feature_map |= group_key_management::feature::CACHE_AND_SYNC;
            ic.feature_conformance.insert("CS", "O");
            ic.attributes
                .insert(group_key_management::attr::GROUPCAST_ADOPTION);
        }
        (
            group_key_management::ID,
            Cluster {
                instance: ClusterInstance::new(&group_key_management::DEF, &ic, random())?,
                server: Some(Box::new(group_key_management::GroupKeyManagement::new(
                    core.clone(),
                ))),
            },
        )
    };
    let gd = {
        // DEV 2.1.5: General Diagnostics on the root. DMTEST's conformance
        // is "desc": 11.12.4.1 makes it mandatory when MaxPathsPerInvoke
        // is above 1, and the node has it exactly then.
        let fm = general_diagnostics::feature_map(cfg.max_paths_per_invoke);
        let ic = InstanceConfig {
            feature_map: fm,
            attributes: general_diagnostics::OPTIONAL_ATTRIBUTES
                .into_iter()
                .collect(),
            events: general_diagnostics::EVENTS_SUPPORTED.into_iter().collect(),
            feature_conformance: if fm != 0 {
                [("DMTEST", "M")].into_iter().collect()
            } else {
                Default::default()
            },
            ..Default::default()
        };
        (
            general_diagnostics::ID,
            Cluster {
                instance: ClusterInstance::new(&general_diagnostics::DEF, &ic, random())?,
                server: Some(Box::new(general_diagnostics::GeneralDiagnostics::new(
                    core.clone(),
                ))),
            },
        )
    };
    // AnnounceOTAProvider is optional; the node takes it.
    let ota_req = match cfg.ota_requestor {
        Some(_) => {
            let ic = InstanceConfig {
                commands: [ota_requestor::cmd::ANNOUNCE_OTA_PROVIDER]
                    .into_iter()
                    .collect(),
                events: ota_requestor::EVENTS_SUPPORTED.into_iter().collect(),
                ..Default::default()
            };
            Some((
                ota_requestor::ID,
                Cluster {
                    instance: ClusterInstance::new(&ota_requestor::DEF, &ic, random())?,
                    server: Some(Box::new(ota_requestor::OtaRequestor::new(core.clone()))),
                },
            ))
        }
        None => None,
    };
    // General Commissioning with the provisional NetworkRecovery
    // feature, when the node has it.
    #[cfg(feature = "provisional")]
    let gc_recovery = general_commissioning::recovery_instance(core, random()).transpose()?;
    #[cfg(not(feature = "provisional"))]
    let gc_recovery: Option<(u32, Cluster)> = None;
    let mut make = |def: &'static ClusterDef,
                    feature_map: u32,
                    attributes: Vec<u32>,
                    events: &[u32],
                    server: Box<dyn ClusterServer>| {
        let ic = InstanceConfig {
            feature_map,
            attributes: attributes.into_iter().collect::<BTreeSet<_>>(),
            events: events.iter().copied().collect(),
            ..Default::default()
        };
        ClusterInstance::new(def, &ic, random()).map(|instance| {
            (
                def.id,
                Cluster {
                    instance,
                    server: Some(server),
                },
            )
        })
    };
    cfg.minima.validate()?;
    let net =
        network_commissioning::EthernetNetworkCommissioning::new(core.clone(), &cfg.interface)
            .ok_or(ConfigError::Unknown(network_commissioning::ID))?;
    let mut optional = Vec::new();
    if let Some(sw) = &cfg.diagnostics.software {
        let (fm, attrs) = software_diagnostics::config(sw);
        optional.push(make(
            &software_diagnostics::DEF,
            fm,
            attrs,
            &[software_diagnostics::event::SOFTWARE_FAULT],
            Box::new(software_diagnostics::SoftwareDiagnostics::new(
                core.clone(),
                *sw,
            )),
        )?);
    }
    if cfg.diagnostics.logs {
        optional.push(make(
            &diagnostic_logs::DEF,
            0,
            vec![],
            &[],
            Box::new(diagnostic_logs::DiagnosticLogs::new(core.clone())),
        )?);
    }
    if let Some(eth) = &cfg.diagnostics.ethernet {
        let (fm, attrs) = ethernet_diagnostics::config(eth);
        optional.push(make(
            &ethernet_diagnostics::DEF,
            fm,
            attrs,
            &[],
            Box::new(ethernet_diagnostics::EthernetDiagnostics::new(core.clone())),
        )?);
    }
    if !cfg.localization.valid() {
        return Err(ConfigError::Unknown(
            localization::LOCALIZATION_CONFIGURATION,
        ));
    }
    use localization::{Localization, Which};
    if cfg.localization.locales.is_some() {
        optional.push(make(
            &localization::LCFG_DEF,
            0,
            vec![],
            &[],
            Box::new(Localization::new(core.clone(), Which::Locale)),
        )?);
    }
    if let Some(t) = &cfg.localization.time_format {
        let fm = if t.calendars.is_some() {
            localization::feature::CALFMT
        } else {
            0
        };
        optional.push(make(
            &localization::LTIME_DEF,
            fm,
            vec![],
            &[],
            Box::new(Localization::new(core.clone(), Which::TimeFormat)),
        )?);
    }
    if let Some(u) = &cfg.localization.units {
        let fm = if u.is_some() {
            localization::feature::TEMP
        } else {
            0
        };
        optional.push(make(
            &localization::LUNIT_DEF,
            fm,
            vec![],
            &[],
            Box::new(Localization::new(core.clone(), Which::Unit)),
        )?);
    }
    if let Some(ts) = &cfg.time_sync {
        if !ts.valid() {
            return Err(ConfigError::Unknown(time_synchronization::ID));
        }
        let fm = ts.feature_map();
        optional.push(make(
            &time_synchronization::DEF,
            fm,
            time_synchronization::OPTIONAL_ATTRIBUTES.to_vec(),
            &time_synchronization::events(fm),
            Box::new(time_synchronization::TimeSynchronization::new(core.clone())),
        )?);
    }
    if let Some(r) = ota_req {
        optional.push(r);
    }
    if cfg.ota_provider.is_some() {
        optional.push(make(
            &ota_provider::DEF,
            0,
            vec![],
            &[],
            Box::new(ota_provider::OtaProvider::new(core.clone())),
        )?);
    }
    if let Some(t) = &cfg.tls {
        let synced = cfg.time_sync.as_ref().is_some_and(|ts| {
            ts.feature_map()
                & (time_synchronization::feature::NTPC | time_synchronization::feature::TSC)
                != 0
        });
        if !t.valid() || !synced {
            return Err(ConfigError::Unknown(tls::CERTIFICATE_MANAGEMENT_ID));
        }
        optional.push(make(
            &tls::CERTIFICATE_MANAGEMENT_DEF,
            0,
            vec![],
            &[],
            Box::new(tls::TlsCertificateManagement::new(core.clone())),
        )?);
        if t.max_endpoints.is_some() {
            optional.push(make(
                &tls::CLIENT_MANAGEMENT_DEF,
                0,
                vec![],
                &[],
                Box::new(tls::TlsClientManagement::new(core.clone())),
            )?);
        }
    }
    if cfg.joint_fabric_datastore.is_some() {
        optional.push(make(
            &joint_fabric_datastore::DEF,
            0,
            vec![],
            &[],
            Box::new(joint_fabric_datastore::JointFabricDatastore::new(
                core.clone(),
            )),
        )?);
    }
    if cfg.power_source_configuration {
        optional.push(make(
            &power_source::CONFIGURATION_DEF,
            0,
            vec![],
            &[],
            Box::new(power_source::PowerSourceConfiguration::new(core.clone())),
        )?);
    }
    let mut out = vec![
        make(
            &basic_information::DEF,
            0,
            basic_information::optional_attributes(core),
            // The node records ShutDown (11.1.6.2) and Leave (11.1.6.3).
            &[
                basic_information::event::SHUT_DOWN,
                basic_information::event::LEAVE,
            ],
            Box::new(basic_information::BasicInformation::new(
                core.clone(),
                cfg.minima,
                cfg.max_paths_per_invoke,
            )),
        )?,
        match gc_recovery {
            Some(gc) => gc,
            None => make(
                &general_commissioning::DEF,
                general_commissioning::feature_map(core),
                vec![],
                &[],
                Box::new(general_commissioning::GeneralCommissioning::new(
                    core.clone(),
                )),
            )?,
        },
        make(
            &network_commissioning::DEF,
            network_commissioning::feature::ETHERNET,
            vec![],
            &[],
            Box::new(net),
        )?,
        make(
            &administrator_commissioning::DEF,
            administrator_commissioning::feature_map(core),
            vec![],
            &[],
            Box::new(administrator_commissioning::AdministratorCommissioning::new(core.clone())),
        )?,
        gkm,
        make(
            &groupcast::DEF,
            groupcast::feature_map(core),
            vec![],
            &[groupcast::event::GROUPCAST_TESTING],
            Box::new(groupcast::Groupcast::new(core.clone())),
        )?,
        make(
            &operational_credentials::DEF,
            0,
            vec![],
            &[],
            Box::new(operational_credentials::OperationalCredentials::new(
                core.clone(),
            )),
        )?,
        gd,
    ];
    out.extend(optional);
    Ok(out)
}

/// A cluster for an application endpoint: its definition, configuration
/// and server. The node gives it its initial data version when the
/// endpoint is exposed.
pub fn cluster(
    def: &'static ClusterDef,
    config: &InstanceConfig,
    server: impl ClusterServer + 'static,
) -> Result<Cluster, ConfigError> {
    Ok(Cluster {
        instance: ClusterInstance::new(def, config, 0)?,
        server: Some(Box::new(server)),
    })
}

pub(crate) fn lock(core: &Shared) -> MutexGuard<'_, NodeCore> {
    core.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The accessing side of a request.
pub(crate) fn ctx(req: &Request<'_>) -> Ctx {
    Ctx {
        fabric: req.isd.fabric_index,
        auth: req.isd.auth_mode,
        session: req.session.clone(),
    }
}

/// The Node ID of a CASE requester, for events that name the
/// administrator behind a change.
pub(crate) fn admin_node(req: &Request<'_>) -> Option<u64> {
    (req.isd.auth_mode == Some(weft_im::acl::AuthMode::Case))
        .then(|| req.isd.subjects.first().copied())
        .flatten()
}

/// Moves what the core changed into the request: attribute changes, so
/// data versions move inside the action, and Leave events.
pub(crate) fn flush(core: &mut NodeCore, req: &mut Request<'_>) {
    for f in core.take_leaving() {
        let e = basic_information::leave_event(req, f);
        req.event(e);
    }
    for (c, a) in core.take_changes() {
        req.changed(core.change_endpoint(c), c, a);
    }
}

pub(crate) fn refused(r: Refused) -> StatusIB {
    match r {
        Refused::FailsafeRequired => StatusIB::new(Status::FAILSAFE_REQUIRED),
        Refused::ConstraintError => StatusIB::new(Status::CONSTRAINT_ERROR),
        Refused::InvalidCommand => StatusIB::new(Status::INVALID_COMMAND),
        Refused::Failure => StatusIB::new(Status::FAILURE),
        Refused::UnsupportedAccess => StatusIB::new(Status::UNSUPPORTED_ACCESS),
        Refused::InvalidInState => StatusIB::new(Status::INVALID_IN_STATE),
        Refused::Cluster(c) => StatusIB::cluster(c),
    }
}

pub(crate) const fn f(
    id: u32,
    name: &'static str,
    ty: &'static DataType,
    conformance: &'static str,
) -> Field {
    Field {
        id,
        name,
        ty,
        conformance,
        fabric_sensitive: false,
    }
}

pub(crate) const fn ev(value: u16, name: &'static str, conformance: &'static str) -> EnumValue {
    EnumValue {
        value,
        name,
        conformance,
    }
}

pub(crate) const fn enum8(values: &'static [EnumValue]) -> DataType {
    DataType {
        kind: Kind::Enum { bytes: 1, values },
        nullable: false,
        constraint: Constraint::All,
    }
}

pub(crate) const fn string(max: i128) -> DataType {
    DataType {
        kind: Kind::String(None),
        nullable: false,
        constraint: Constraint::Max(max),
    }
}

pub(crate) const fn octstr(c: Constraint) -> DataType {
    DataType {
        kind: Kind::OctStr,
        nullable: false,
        constraint: c,
    }
}
