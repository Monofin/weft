//! The node's commissioning state and the behaviour of the root node
//! commissioning commands, free of the Interaction Model encoding: the
//! fail-safe (11.10.7.2), commissioning windows (5.4.2, 11.19), the
//! fabric table and its commands (11.18), regulatory configuration and
//! Terms and Conditions (11.10).
//!
//! Effects outside this state, such as closing sessions, advertising or
//! adding an Access Control entry, come out as [`Action`]s for the node
//! runtime to carry out.

use std::time::{Duration, Instant};

use weft_cert::cert::MatterCert;
use weft_cert::chain::{ChainTime, verify_noc_chain_at};
use weft_cert::csr;
use weft_cert::vid::{self, FABRIC_BINDING_VERSION_1, FabricReference, VerificationRequest};
use weft_crypto::spake2p::VerifierValues;
use weft_crypto::{Drbg, KeyPair, PbkdfParams};
use weft_im::acl::{AuthMode, Entry, Limits, validate_entry};
use weft_im::engine::SessionContext;
use weft_im::model::cluster::Privilege;
use weft_message::ids::is_operational_node_id;
use weft_session::PaseWindow;
use weft_tlv::{Element, Tag, Value};

use crate::device::{Attestation, Commissioning, ConfigError, DeviceInfo};
use crate::fabric::{Fabric, FabricTable, VID_STATEMENT_LEN};

/// How long the fail-safe is armed when a PASE session is established
/// (5.5, initial phase step 6).
pub const PASE_FAIL_SAFE: Duration = Duration::from_secs(60);
/// The fail-safe a Recovery Node arms itself once CASE is up over a
/// recovery channel (5.9.3 step 10).
#[cfg(feature = "provisional")]
pub const RECOVERY_FAIL_SAFE: Duration = Duration::from_secs(60);
/// After this many failed PASE attempts the node leaves Commissioning Mode
/// (5.5.1).
pub const MAX_FAILED_PASE: u32 = 20;
/// RESP_MAX (11.18.4.1).
pub const RESP_MAX: usize = 900;
/// The shortest and longest commissioning window (5.4.2.3.1), seconds.
pub const WINDOW_SECONDS: core::ops::RangeInclusive<u16> = 180..=900;

/// CommissioningErrorEnum (11.10.5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CommissioningError {
    /// OK.
    Ok = 0,
    /// ValueOutsideRange.
    ValueOutsideRange = 1,
    /// InvalidAuthentication.
    InvalidAuthentication = 2,
    /// NoFailSafe.
    NoFailSafe = 3,
    /// BusyWithOtherAdmin.
    BusyWithOtherAdmin = 4,
    /// RequiredTCNotAccepted.
    RequiredTcNotAccepted = 5,
    /// TCAcknowledgementsNotReceived.
    TcAcknowledgementsNotReceived = 6,
    /// TCMinVersionNotMet.
    TcMinVersionNotMet = 7,
}

/// NodeOperationalCertStatusEnum (11.18.4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum NocStatus {
    /// OK.
    Ok = 0,
    /// InvalidPublicKey.
    InvalidPublicKey = 1,
    /// InvalidNodeOpId.
    InvalidNodeOpId = 2,
    /// InvalidNOC.
    InvalidNoc = 3,
    /// MissingCsr.
    MissingCsr = 4,
    /// TableFull.
    TableFull = 5,
    /// InvalidAdminSubject.
    InvalidAdminSubject = 6,
    /// FabricConflict.
    FabricConflict = 9,
    /// LabelConflict.
    LabelConflict = 10,
    /// InvalidFabricIndex.
    InvalidFabricIndex = 11,
}

/// A command failed with an Interaction Model status rather than its
/// response command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// FAILSAFE_REQUIRED.
    FailsafeRequired,
    /// CONSTRAINT_ERROR.
    ConstraintError,
    /// INVALID_COMMAND.
    InvalidCommand,
    /// FAILURE.
    Failure,
    /// UNSUPPORTED_ACCESS.
    UnsupportedAccess,
    /// INVALID_IN_STATE.
    InvalidInState,
    /// A cluster-specific status (11.19.6).
    Cluster(u8),
}

/// StatusCodeEnum of the Administrator Commissioning cluster (11.19.6.1).
pub mod admin_status {
    /// Busy.
    pub const BUSY: u8 = 0x02;
    /// PAKEParameterError.
    pub const PAKE_PARAMETER_ERROR: u8 = 0x03;
    /// WindowNotOpen.
    pub const WINDOW_NOT_OPEN: u8 = 0x04;
}

/// What kind of commissioning window is open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowKind {
    /// The initial window of an uncommissioned device (5.4.2.2), or one a
    /// user opened on the device itself.
    Initial,
    /// Opened with OpenCommissioningWindow (ECM).
    Enhanced,
    /// Opened with OpenBasicCommissioningWindow (BCM).
    Basic,
    /// Opened for the Joint Commissioning Method, with
    /// OpenJointCommissioningWindow or by the node itself (12.2.5 step 1).
    Joint,
}

/// An open commissioning window.
#[derive(Clone)]
pub struct Window {
    /// The kind.
    pub kind: WindowKind,
    /// When it stops accepting new PASE sessions.
    pub deadline: Instant,
    /// The discriminator to advertise.
    pub discriminator: u16,
    /// The verifier and PBKDF parameters PASE uses.
    pub pase: PaseWindow,
    /// AdminFabricIndex: `None` before an Administrator opened it or after
    /// its fabric left.
    pub admin_fabric: Option<u8>,
    /// AdminVendorId at opening.
    pub admin_vendor: Option<u16>,
}

/// The Terms and Conditions of the Enhanced Setup Flow (11.10.4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Terms {
    /// TCMinRequiredVersion.
    pub min_required_version: u16,
    /// The bits of the required terms, from the ESF file.
    pub required: u16,
    /// TCAcceptedVersion.
    pub accepted_version: u16,
    /// TCAcknowledgements.
    pub acknowledgements: u16,
    /// TCAcknowledgementsRequired.
    pub acknowledgements_required: bool,
    /// TCUpdateDeadline, System Time in seconds.
    pub update_deadline: Option<u32>,
}

impl Terms {
    /// Terms in their factory state: nothing accepted, acknowledgements
    /// required (11.10.6.6, 11.10.6.8, 11.10.6.9).
    pub fn new(min_required_version: u16, required: u16) -> Self {
        Self {
            min_required_version,
            required,
            accepted_version: 0,
            acknowledgements: 0,
            acknowledgements_required: true,
            update_deadline: None,
        }
    }

    /// Whether the user's acknowledgements meet the requirements.
    pub fn satisfied(&self) -> bool {
        self.accepted_version >= self.min_required_version
            && self.acknowledgements & self.required == self.required
    }

    /// A software update changed the minimum version or the required terms
    /// (11.10.6.7): acknowledgements are required again if the accepted
    /// ones no longer meet them.
    pub fn update(&mut self, min_required_version: u16, required: u16) {
        self.min_required_version = min_required_version;
        self.required = required;
        if !self.satisfied() {
            self.acknowledgements_required = true;
        }
    }
}

/// Something the node runtime does on the node's behalf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// The commissioning window opened, closed or changed: update the PASE
    /// window and Commissionable Node Discovery.
    WindowChanged,
    /// Clear every PASE session, and any PASE session being established.
    ClosePaseSessions,
    /// Clear the secure sessions of a fabric, except one if given.
    CloseFabricSessions {
        /// The fabric.
        fabric: u8,
        /// A session to keep for now.
        except: Option<u64>,
    },
    /// A PASE session now has this fabric (11.18.6.8 step 10).
    BindSession {
        /// The session.
        session: u64,
        /// The fabric.
        fabric: u8,
    },
    /// The fabric table changed: update CASE's credentials and Operational
    /// Discovery.
    FabricsChanged,
    /// Add the Access Control entry of AddNOC's CaseAdminSubject.
    AddAdminEntry(Entry),
    /// A fabric is gone: remove its fabric-scoped data everywhere.
    FabricRemoved(u8),
    /// The last fabric is gone: all Matter data created since
    /// commissioning goes too (11.18.6.12 outcome 1).
    LastFabricRemoved,
    /// Persistent state changed.
    Persist,
    /// The group state changed: update the group keys the message layer
    /// tries, the multicast addresses listened on, the group membership
    /// request path expansion uses and the generated AuxiliaryACL.
    GroupsChanged,
    /// The fail-safe expired, or counted as expired: commands that wait
    /// within it end (App 10.3.6.4).
    FailSafeExpired,
    /// CommissioningComplete committed the fail-safe context: what was
    /// tentative within it stays (Core 11.9.8.3).
    FailSafeCommitted,
}

/// Cluster and attribute IDs the core reports changes of.
pub mod ids {
    /// Basic Information.
    pub const BASIC_INFORMATION: u32 = 0x0028;
    /// General Commissioning.
    pub const GENERAL_COMMISSIONING: u32 = 0x0030;
    /// Operational Credentials.
    pub const OPERATIONAL_CREDENTIALS: u32 = 0x003E;
    /// Administrator Commissioning.
    pub const ADMINISTRATOR_COMMISSIONING: u32 = 0x003C;
    /// Group Key Management.
    pub const GROUP_KEY_MANAGEMENT: u32 = 0x003F;
    /// Groupcast.
    pub const GROUPCAST: u32 = 0x0065;
    /// General Diagnostics.
    pub const GENERAL_DIAGNOSTICS: u32 = 0x0033;
    /// Localization Configuration.
    pub const LOCALIZATION_CONFIGURATION: u32 = 0x002B;
    /// Time Format Localization.
    pub const TIME_FORMAT_LOCALIZATION: u32 = 0x002C;
    /// Unit Localization.
    pub const UNIT_LOCALIZATION: u32 = 0x002D;
    /// Joint Fabric Administrator, on its own endpoint.
    pub const JOINT_FABRIC_ADMINISTRATOR: u32 = 0x0753;
}

/// The accessing side of a command.
#[derive(Clone, Debug)]
pub struct Ctx {
    /// Accessing fabric index; 0 for none.
    pub fabric: u8,
    /// Authentication mode.
    pub auth: Option<AuthMode>,
    /// The secure session.
    pub session: Option<SessionContext>,
}

impl Ctx {
    fn is_case(&self) -> bool {
        self.auth == Some(AuthMode::Case)
    }
    fn is_pase(&self) -> bool {
        self.auth == Some(AuthMode::Pase)
    }
    fn session_id(&self) -> Option<u64> {
        self.session.as_ref().map(|s| s.id)
    }
}

#[derive(Clone)]
struct Saved {
    regulatory_config: u8,
    location: String,
}

#[derive(Clone)]
struct FailSafe {
    expiry: Instant,
    cumulative: Instant,
    fabric: u8,
    /// Armed by or held over a PASE session.
    pase: bool,
    added: Option<u8>,
    updated: Option<Fabric>,
    root: Option<Vec<u8>>,
    saved: Saved,
}

struct PendingCsr {
    key: KeyPair,
    for_update: bool,
    session: Option<u64>,
}

/// What a fail-safe left uncommitted, for cleanup after a restart
/// (CORE-11.10.7.2-010).
#[derive(Clone, Default)]
pub struct Uncommitted {
    /// A fabric AddNOC added.
    pub added: Option<u8>,
    /// The record UpdateNOC replaced.
    pub updated: Option<Fabric>,
}

/// A registration change answered once it is stored: the answer to give,
/// and the table before the change, to put back if storing fails.
pub struct IcdSave {
    /// The command's ticket.
    pub ticket: u32,
    /// The answer when the change is stored.
    pub answer: weft_im::engine::model::Invoked,
    /// The table before the change.
    pub table: Vec<crate::icd::Registration>,
}

/// What Groupcast testing reports (11.27.7.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupTest {
    /// Groupcast messages the node receives.
    Listener,
    /// Groupcast messages the node sends.
    Sender,
}

/// The node's commissioning state.
pub struct NodeCore {
    /// Basic Information.
    pub info: DeviceInfo,
    /// Attestation credentials.
    pub attestation: Attestation,
    /// Commissioning configuration.
    pub commissioning: Commissioning,
    /// The fabric table.
    pub fabrics: FabricTable,
    /// Breadcrumb (11.10.6.1).
    pub breadcrumb: u64,
    /// RegulatoryConfig (11.10.6.3).
    pub regulatory_config: u8,
    /// Location of the Basic Information cluster (11.1.5.7).
    pub location: String,
    /// NodeLabel (11.1.5.6).
    pub node_label: String,
    /// LocalConfigDisabled (11.1.5.17).
    pub local_config_disabled: bool,
    /// Terms and Conditions, with the TC feature.
    pub terms: Option<Terms>,
    /// Last Known Good UTC Time, epoch-s (3.5.6.1).
    pub last_known_good: u32,
    /// UniqueID (11.1.5.19).
    pub unique_id: String,
    /// ConfigurationVersion as the engine last reported it.
    pub configuration_version: u32,
    /// UTC now in epoch-s, when the platform has a trusted time source.
    pub utc_now: Option<u32>,
    /// Whether the operational link is up (Ethernet media connected).
    pub link_up: bool,
    /// Group key sets and memberships (4.17, 11.2, 11.27).
    pub groups: crate::groups::GroupStore,
    /// The Global Group Encrypted Control Message Counter last used, which
    /// the node keeps so that it never goes back (4.6.1.3): with the
    /// `provisional` feature, MCSP requests use it.
    pub group_control_counter: Option<u32>,
    /// The Global Group Encrypted Data Message Counter last used by a
    /// node that sends groupcast messages, kept so that it never goes
    /// back (4.6.1.3); `None` until the first such message.
    pub group_data_counter: Option<u32>,
    /// The provisional NetworkRecovery feature of General Commissioning
    /// (5.9): `None` for a node without it.
    #[cfg(feature = "provisional")]
    pub network_recovery: Option<crate::clusters::general_commissioning::NetworkRecovery>,
    /// Scenes to remove with groups removed by the Groups cluster:
    /// (fabric, endpoint, group or every group but 0) (App 1.3.7.1.3).
    pub(crate) scene_removals: Vec<(u8, u16, Option<u16>)>,
    /// What the diagnostics clusters report (11.12, 11.13, 11.16).
    pub diagnostics: crate::diagnostics::Diagnostics,
    /// The vendor's localization settings (11.3 to 11.5).
    pub localization_config: crate::diagnostics::LocalizationConfig,
    /// The localization values clients set.
    pub localization: crate::diagnostics::Localization,
    /// Sources of the Power Source Configuration cluster (11.6.4.1).
    pub power_sources: Vec<u16>,
    /// The Time Synchronization cluster's state, when the node has it
    /// (11.17).
    pub time_sync: Option<crate::clusters::time_synchronization::TimeSync>,
    /// The OTA Software Update Requestor's state, when the node has the
    /// cluster (11.20.7).
    pub ota_requestor: Option<crate::clusters::ota_requestor::Requestor>,
    /// The OTA Software Update Provider's state, when the node has the
    /// cluster (11.20.6).
    pub ota_provider: Option<crate::clusters::ota_provider::Provider>,
    /// AnnounceOTAProvider commands taken and not yet handed to the
    /// requestor.
    pub ota_announcements: Vec<crate::clusters::ota_requestor::Announcement>,
    /// The device's secure subsystem, when it has one that measures the
    /// boot chain and holds the attestation key (6.3.2).
    pub secure_subsystem: Option<Box<dyn crate::device::SecureSubsystem>>,
    /// The ICD state, when the node is an Intermittently Connected Device
    /// (9.15).
    pub icd: Option<crate::icd::Icd>,
    /// RegisterClient and UnregisterClient commands whose change waits to
    /// be stored before they are answered (9.16.7.1 step 5, 9.16.7.3
    /// step 5).
    pub icd_saves: Vec<IcdSave>,
    /// TLS Certificate and Client Management state, when the node has
    /// those clusters.
    pub tls: Option<crate::clusters::tls::Tls>,
    /// The Joint Fabric Datastore (11.24), when the node has the cluster.
    pub jf_datastore: Option<crate::clusters::joint_fabric_datastore::Datastore>,
    /// The Joint Fabric state, when the node is a Joint Fabric
    /// Administrator (12.2, 11.25).
    pub joint_fabric: Option<crate::joint_fabric::JointFabric>,
    /// Groupcast listener testing (11.27.7.6): the fabric under test and
    /// when the test ends. Never saved: FabricUnderTest is 0 at start.
    group_testing: Option<(u8, Instant, GroupTest)>,
    groups_admin: Option<u64>,
    window: Option<Window>,
    failsafe: Option<FailSafe>,
    csr: Option<PendingCsr>,
    failed_pase: u32,
    now: Instant,
    drbg: Drbg,
    actions: Vec<Action>,
    changes: Vec<(u32, u32)>,
    leaving: Vec<u8>,
}

fn random_unique_id(drbg: &mut Drbg) -> String {
    let mut b = [0u8; 16];
    drbg.generate(&mut b, &[]);
    b.iter().map(|x| format!("{x:02X}")).collect()
}

impl NodeCore {
    /// A node in its factory state.
    pub fn new(
        info: DeviceInfo,
        attestation: Attestation,
        commissioning: Commissioning,
        terms: Option<Terms>,
        now: Instant,
    ) -> Result<Self, ConfigError> {
        info.validate()?;
        commissioning.validate()?;
        let mut drbg = Drbg::new(b"weft-node");
        let mut unique_id = random_unique_id(&mut drbg);
        if info.serial_number.as_deref() == Some(unique_id.as_str()) {
            unique_id = random_unique_id(&mut drbg);
        }
        Ok(Self {
            regulatory_config: commissioning.location_capability,
            last_known_good: info.build_time,
            info,
            attestation,
            commissioning,
            fabrics: FabricTable::default(),
            breadcrumb: 0,
            location: "XX".into(),
            node_label: String::new(),
            local_config_disabled: false,
            terms,
            unique_id,
            configuration_version: 1,
            utc_now: None,
            link_up: true,
            groups: crate::groups::GroupStore::default(),
            group_control_counter: None,
            group_data_counter: None,
            #[cfg(feature = "provisional")]
            network_recovery: None,
            scene_removals: Vec::new(),
            diagnostics: crate::diagnostics::Diagnostics::new(now),
            localization_config: Default::default(),
            localization: Default::default(),
            power_sources: Vec::new(),
            time_sync: None,
            ota_requestor: None,
            ota_provider: None,
            ota_announcements: Vec::new(),
            secure_subsystem: None,
            icd: None,
            icd_saves: Vec::new(),
            tls: None,
            jf_datastore: None,
            joint_fabric: None,
            group_testing: None,
            groups_admin: None,
            window: None,
            failsafe: None,
            csr: None,
            failed_pase: 0,
            now,
            drbg,
            actions: Vec::new(),
            changes: Vec::new(),
            leaving: Vec::new(),
        })
    }

    /// Moves what the ICD state changed into the core's changes, and asks
    /// for a save when its stored part changed.
    pub(crate) fn icd_flush(&mut self) {
        let Some(icd) = &mut self.icd else {
            return;
        };
        let changed = icd.take_changes();
        let persist = icd.take_persist();
        for a in changed {
            self.changed(crate::clusters::icd_management::ID, a);
        }
        if persist {
            self.push_action(Action::Persist);
        }
    }

    /// The node's DRBG.
    pub fn drbg(&mut self) -> &mut Drbg {
        &mut self.drbg
    }

    /// Advances the clock the timers run on.
    pub fn set_now(&mut self, now: Instant) {
        self.now = now;
    }

    /// The clock.
    pub fn now(&self) -> Instant {
        self.now
    }

    /// The Access Control Entry the last AddNOC is about to add, until the
    /// node takes the actions.
    pub fn pending_admin_entry(&self) -> Option<&Entry> {
        self.actions.iter().rev().find_map(|a| match a {
            Action::AddAdminEntry(e) => Some(e),
            _ => None,
        })
    }

    /// Notes that the group state changed (see [`Action::GroupsChanged`]),
    /// by the administrator with this Node ID when there is one: the
    /// root's group attributes change with it.
    pub fn groups_changed(&mut self, admin: Option<u64>) {
        self.groups_admin = admin;
        self.push_action(Action::GroupsChanged);
        self.push_action(Action::Persist);
        for (c, a) in [
            (ids::GROUP_KEY_MANAGEMENT, 0x0000),
            (ids::GROUP_KEY_MANAGEMENT, 0x0001),
            (ids::GROUPCAST, 0x0000),
            (ids::GROUPCAST, 0x0003),
        ] {
            self.changed(c, a);
        }
    }

    /// Asks the node to save its state.
    pub(crate) fn push_persist(&mut self) {
        self.push_action(Action::Persist);
    }

    /// Queues an action once.
    pub(crate) fn push_action(&mut self, a: Action) {
        if !self.actions.contains(&a) {
            self.actions.push(a);
        }
    }

    /// The administrator whose action last changed the group state, for
    /// AuxiliaryAccessUpdated (9.10.9.4); cleared.
    pub fn take_groups_admin(&mut self) -> Option<u64> {
        self.groups_admin.take()
    }

    /// Takes the actions queued so far.
    pub fn take_actions(&mut self) -> Vec<Action> {
        std::mem::take(&mut self.actions)
    }

    /// Takes the root endpoint attributes that changed, as (cluster,
    /// attribute).
    pub fn take_changes(&mut self) -> Vec<(u32, u32)> {
        std::mem::take(&mut self.changes)
    }

    /// Takes the fabrics about to be left, for their Leave events
    /// (11.1.6.3), which come before anything else of the removal.
    pub fn take_leaving(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.leaving)
    }

    /// Moves the TLS clusters' attribute changes into the core's, and asks
    /// for a save when anything changed.
    pub fn tls_flush(&mut self) {
        let Some(tls) = &mut self.tls else {
            return;
        };
        let changes = tls.take_changes();
        if changes.is_empty() {
            return;
        }
        for (c, a) in changes {
            self.changed(c, a);
        }
        self.push_action(Action::Persist);
    }

    /// Moves the Joint Fabric Datastore's attribute changes into the
    /// core's, and asks for a save when its data changed.
    pub fn jf_datastore_flush(&mut self) {
        let Some(ds) = &mut self.jf_datastore else {
            return;
        };
        let changes = ds.take_changes();
        let dirty = ds.take_dirty();
        for a in changes {
            self.changed(crate::clusters::joint_fabric_datastore::ID, a);
        }
        if dirty {
            self.push_action(Action::Persist);
        }
    }

    /// Moves the Time Synchronization cluster's attribute changes into
    /// the core's, and asks for a save when its settings changed.
    pub fn time_sync_flush(&mut self) {
        let Some(ts) = &mut self.time_sync else {
            return;
        };
        let changes = ts.take_changes();
        let dirty = ts.take_dirty();
        for a in changes {
            self.changed(crate::clusters::time_synchronization::ID, a);
        }
        if dirty {
            self.push_action(Action::Persist);
        }
    }

    /// Moves Last Known Good UTC Time up to `s` epoch-s (3.5.6.1).
    pub fn last_known_good_at_least(&mut self, s: u64) {
        if let Ok(s) = u32::try_from(s)
            && s > self.last_known_good
        {
            self.last_known_good = s;
            self.push_action(Action::Persist);
        }
    }

    /// UTC in epoch-s now, when the node's time is synchronized.
    pub fn utc_s(&self) -> Option<u32> {
        if self.utc_now.is_some() {
            return self.utc_now;
        }
        self.time_sync.as_ref()?.last_utc_s()
    }

    /// The endpoint a change the core records is on: the root, but for
    /// the Joint Fabric Administrator cluster.
    pub fn change_endpoint(&self, cluster: u32) -> u16 {
        if cluster == ids::JOINT_FABRIC_ADMINISTRATOR {
            self.joint_fabric
                .as_ref()
                .and_then(|j| j.endpoint)
                .unwrap_or(crate::clusters::ROOT)
        } else {
            crate::clusters::ROOT
        }
    }

    /// AdministratorFabricIndex or the role changed by the application.
    pub(crate) fn joint_fabric_attribute_changed(&mut self) {
        self.joint_fabric_changed(true);
    }

    /// The JF key changed: Commissionable Node Discovery follows.
    fn joint_fabric_changed(&mut self, admin_fabric: bool) {
        if admin_fabric {
            self.changed(
                ids::JOINT_FABRIC_ADMINISTRATOR,
                crate::joint_fabric::ADMIN_FABRIC_ATTR,
            );
        }
        self.push_action(Action::WindowChanged);
        self.push_action(Action::Persist);
    }

    pub(crate) fn changed(&mut self, cluster: u32, attribute: u32) {
        if !self.changes.contains(&(cluster, attribute)) {
            self.changes.push((cluster, attribute));
        }
    }

    /// A write of Breadcrumb (11.10.6.1).
    pub fn write_breadcrumb(&mut self, v: u64) {
        self.set_breadcrumb(v);
    }

    fn set_breadcrumb(&mut self, v: u64) {
        if self.breadcrumb != v {
            self.breadcrumb = v;
            self.changed(ids::GENERAL_COMMISSIONING, 0x0000);
        }
    }

    // ----- timers -------------------------------------------------------

    /// When [`Self::handle_timeout`] is next due.
    pub fn poll_timeout(&self) -> Option<Instant> {
        let fs = self.failsafe.as_ref().map(|f| f.expiry.min(f.cumulative));
        let w = self.window.as_ref().map(|w| w.deadline);
        let t = self.group_testing.map(|(_, until, _)| until);
        // TotalOperationalHours is saved as each hour passes (11.12.6.4).
        let h = Some(self.diagnostics.next_hour(self.now));
        let r = self.jf_datastore.as_ref().and_then(|d| d.poll_timeout());
        fs.into_iter().chain(w).chain(t).chain(h).chain(r).min()
    }

    /// Expires what is due: the fail-safe and its cumulative timer
    /// (CORE-11.10.7.2-015), and the commissioning window.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.now = now;
        if self.jf_datastore.is_some() {
            let utc = self.utc_s().unwrap_or(self.last_known_good);
            if let Some(ds) = &mut self.jf_datastore {
                ds.set_utc(utc);
                ds.handle_timeout(now);
            }
            self.jf_datastore_flush();
        }
        if self
            .failsafe
            .as_ref()
            .is_some_and(|f| now >= f.expiry || now >= f.cumulative)
        {
            self.expire_fail_safe();
        }
        if self.window.as_ref().is_some_and(|w| now >= w.deadline) {
            self.close_window();
        }
        if self.group_testing.is_some_and(|(_, until, _)| now >= until) {
            self.set_group_testing(None);
        }
        if self.diagnostics.hour_passed(now) {
            self.push_action(Action::Persist);
        }
    }

    // ----- Groupcast testing (11.27.7.6) --------------------------------

    /// FabricUnderTest (11.27.6.5): 0 when testing is off.
    pub fn fabric_under_test(&self) -> u8 {
        self.group_testing.map_or(0, |(f, _, _)| f)
    }

    /// The fabric whose received groupcast messages are reported, or 0.
    pub fn listener_under_test(&self) -> u8 {
        match self.group_testing {
            Some((f, _, GroupTest::Listener)) => f,
            _ => 0,
        }
    }

    /// The fabric whose groupcast messages sent by the node are reported,
    /// or 0.
    pub fn sender_under_test(&self) -> u8 {
        match self.group_testing {
            Some((f, _, GroupTest::Sender)) => f,
            _ => 0,
        }
    }

    /// Starts testing of this kind for `fabric` for `duration`, or, with
    /// `None`, ends any testing.
    pub fn set_group_testing(&mut self, t: Option<(u8, Duration, GroupTest)>) {
        let before = self.fabric_under_test();
        self.group_testing = t.map(|(f, d, k)| (f, self.now + d, k));
        if before != self.fabric_under_test() {
            self.changed(ids::GROUPCAST, 0x0004);
        }
    }

    // ----- commissioning window ----------------------------------------

    /// The open commissioning window.
    pub fn window(&self) -> Option<&Window> {
        self.window.as_ref()
    }

    /// WindowStatus (11.19.7.1): the initial window counts as not open.
    pub fn window_status(&self) -> u8 {
        match self.window.as_ref().map(|w| w.kind) {
            None | Some(WindowKind::Initial) => 0,
            // A Joint Commissioning window is one with its own verifier,
            // as OpenCommissioningWindow opens.
            Some(WindowKind::Enhanced | WindowKind::Joint) => 1,
            Some(WindowKind::Basic) => 2,
        }
    }

    /// Opens the window an uncommissioned device opens at power-on, or one
    /// the user opens on the device, with the device's own passcode.
    pub fn open_initial_window(&mut self) {
        let c = &self.commissioning;
        self.window = Some(Window {
            kind: WindowKind::Initial,
            deadline: self.now + Duration::from_secs(c.announcement_duration.into()),
            discriminator: c.discriminator.value(),
            pase: PaseWindow {
                verifier: c.verifier.clone(),
                pbkdf: c.pbkdf.clone(),
            },
            admin_fabric: None,
            admin_vendor: None,
        });
        self.failed_pase = 0;
        self.window_changed();
    }

    fn window_changed(&mut self) {
        self.actions.push(Action::WindowChanged);
        for a in [0x0000, 0x0001, 0x0002] {
            self.changed(ids::ADMINISTRATOR_COMMISSIONING, a);
        }
    }

    /// The open window takes a new verifier for PASE: one made from a
    /// passcode a Commissioner showed and the user entered here
    /// (5.3.5.1.4). `false` when no window is open.
    pub fn use_passcode(&mut self, pase: PaseWindow) -> bool {
        match self.window.as_mut() {
            Some(w) => {
                w.pase = pase;
                self.failed_pase = 0;
                self.window_changed();
                true
            }
            None => false,
        }
    }

    /// Closes the window: the verifier goes and advertising stops
    /// (11.19.8.1).
    pub fn close_window(&mut self) {
        if self.window.take().is_some() {
            self.window_changed();
        }
    }

    /// The verifier PASE may use now: only while a window is open
    /// (CORE-5.5-...: no PASE once commissioned unless in Commissioning
    /// Mode).
    pub fn pase_window(&self) -> Option<&PaseWindow> {
        self.window.as_ref().map(|w| &w.pase)
    }

    /// A PASE session was established: arm the fail-safe for 60 seconds
    /// unless it is armed (5.5, initial phase step 6).
    pub fn pase_established(&mut self) {
        self.failed_pase = 0;
        if self.failsafe.is_none() {
            self.arm(PASE_FAIL_SAFE, 0, true);
        }
    }

    /// A PASE attempt failed; the 20th failure in a window closes it
    /// (5.5.1).
    pub fn pase_failed(&mut self) {
        self.failed_pase += 1;
        if self.failed_pase >= MAX_FAILED_PASE {
            self.close_window();
        }
    }

    /// A PASE session closed (CloseSession sent or received, or cleared):
    /// an armed fail-safe counts as expired (5.5).
    pub fn pase_closed(&mut self) {
        if self.failsafe.is_some() {
            self.expire_fail_safe();
        }
    }

    // ----- fail-safe ----------------------------------------------------

    /// Whether the fail-safe is armed.
    pub fn fail_safe_armed(&self) -> bool {
        self.failsafe.is_some()
    }

    /// The fabric of the fail-safe context.
    pub fn fail_safe_fabric(&self) -> Option<u8> {
        self.failsafe.as_ref().map(|f| f.fabric)
    }

    fn arm(&mut self, d: Duration, fabric: u8, pase: bool) {
        let max = Duration::from_secs(self.commissioning.max_cumulative_failsafe.into());
        self.failsafe = Some(FailSafe {
            expiry: self.now + d,
            // The CFSC timer is set once, at creation (CORE-11.10.7.2-013,
            // -014).
            cumulative: self.now + max,
            fabric,
            pase,
            added: None,
            updated: None,
            root: None,
            saved: Saved {
                regulatory_config: self.regulatory_config,
                location: self.location.clone(),
            },
        });
    }

    /// ArmFailSafe (11.10.7.2). Returns the ErrorCode.
    pub fn arm_fail_safe(&mut self, ctx: &Ctx, expiry: u16, breadcrumb: u64) -> CommissioningError {
        let open = self.window.is_some();
        if self.failsafe.is_none() && open && ctx.is_case() {
            return CommissioningError::BusyWithOtherAdmin;
        }
        match (&mut self.failsafe, expiry) {
            (Some(f), 0) if f.fabric == ctx.fabric => {
                // The expiry's cleanup ends with Breadcrumb at zero
                // (11.10.7.2.2 step 10): the context, and the progress it
                // tracked, are gone.
                self.expire_fail_safe();
                return CommissioningError::Ok;
            }
            (None, 0) => {}
            (None, n) => self.arm(Duration::from_secs(n.into()), ctx.fabric, ctx.is_pase()),
            (Some(f), n) if f.fabric == ctx.fabric => {
                f.expiry = self.now + Duration::from_secs(n.into());
                f.pase |= ctx.is_pase();
            }
            _ => return CommissioningError::BusyWithOtherAdmin,
        }
        self.set_breadcrumb(breadcrumb);
        CommissioningError::Ok
    }

    /// The fail-safe expired, or counts as expired: the cleanup steps of
    /// 11.10.7.2.2, in order.
    pub fn expire_fail_safe(&mut self) {
        let Some(f) = self.failsafe.take() else {
            return;
        };
        // What AddICAC set goes first, before step 7 removes the fabric
        // it named.
        if let Some(j) = &mut self.joint_fabric {
            let changed = j.failsafe_ended(false, |_| 0);
            self.joint_fabric_changed(changed);
        }
        // 2, 3: PASE sessions and their administrative privileges.
        self.actions.push(Action::ClosePaseSessions);
        // 4.
        if f.added.is_some() || f.updated.is_some() {
            self.actions.push(Action::CloseFabricSessions {
                fabric: f.fabric,
                except: None,
            });
        }
        // 5: an Ethernet interface has no network configurations to reset.
        // 6.
        if let Some(prev) = f.updated {
            let i = prev.index;
            if let Some(cur) = self.fabrics.get_mut(i) {
                *cur = prev;
            }
            self.fabrics_changed();
        }
        // 7.
        if let Some(i) = f.added {
            self.remove_fabric_data(i);
        }
        // 8.
        self.csr = None;
        // 9: a root added by AddTrustedRootCertificate and not used by a
        // fabric goes with the context.
        if f.root.is_some() {
            self.changed(ids::OPERATIONAL_CREDENTIALS, 0x0004);
        }
        // 10.
        self.set_breadcrumb(0);
        // 11: roll back what SetRegulatoryConfig changed.
        if self.regulatory_config != f.saved.regulatory_config {
            self.regulatory_config = f.saved.regulatory_config;
            self.changed(ids::GENERAL_COMMISSIONING, 0x0002);
        }
        if self.location != f.saved.location {
            self.location = f.saved.location;
            self.changed(ids::BASIC_INFORMATION, 0x0006);
        }
        self.actions.push(Action::Persist);
        self.actions.push(Action::FailSafeExpired);
    }

    /// What is uncommitted, to persist alongside the fabric table.
    pub fn uncommitted(&self) -> Uncommitted {
        self.failsafe
            .as_ref()
            .map(|f| Uncommitted {
                added: f.added,
                updated: f.updated.clone(),
            })
            .unwrap_or_default()
    }

    /// After a restart: what an interrupted fail-safe left is undone, as
    /// if it had expired (CORE-11.10.7.2-010).
    pub fn recover(&mut self, u: Uncommitted) {
        if u.added.is_none() && u.updated.is_none() {
            return;
        }
        if let Some(prev) = u.updated
            && let Some(cur) = self.fabrics.get_mut(prev.index)
        {
            *cur = prev;
        }
        if let Some(i) = u.added {
            self.remove_fabric_data(i);
        }
        self.actions.push(Action::FabricsChanged);
        self.actions.push(Action::Persist);
    }

    // ----- Basic Information --------------------------------------------

    /// Writes NodeLabel (11.1.5.6).
    pub fn set_node_label(&mut self, label: String) {
        if self.node_label != label {
            self.node_label = label;
            self.changed(ids::BASIC_INFORMATION, 0x0005);
            self.actions.push(Action::Persist);
        }
    }

    /// Writes Location (11.1.5.7).
    pub fn set_location(&mut self, location: String) {
        if self.location != location {
            self.location = location;
            self.changed(ids::BASIC_INFORMATION, 0x0006);
            self.actions.push(Action::Persist);
        }
    }

    /// Writes LocalConfigDisabled (11.1.5.17).
    pub fn set_local_config_disabled(&mut self, disabled: bool) {
        if self.local_config_disabled != disabled {
            self.local_config_disabled = disabled;
            self.changed(ids::BASIC_INFORMATION, 0x0010);
            self.actions.push(Action::Persist);
        }
    }

    // ----- General Commissioning -----------------------------------------

    /// SetRegulatoryConfig (11.10.7.4). Returns the ErrorCode.
    pub fn set_regulatory_config(
        &mut self,
        config: u8,
        country: &str,
        breadcrumb: u64,
    ) -> CommissioningError {
        // The country code sets Location in every case (CORE-11.10.7.4-003,
        // -004); Weft holds no regional limits of its own.
        if country.len() == 2 && self.location != country {
            self.location = country.into();
            self.changed(ids::BASIC_INFORMATION, 0x0006);
            self.actions.push(Action::Persist);
        }
        let cap = self.commissioning.location_capability;
        if cap != 2 && config != cap {
            return CommissioningError::ValueOutsideRange;
        }
        if self.regulatory_config != config {
            self.regulatory_config = config;
            self.changed(ids::GENERAL_COMMISSIONING, 0x0002);
            self.actions.push(Action::Persist);
        }
        self.set_breadcrumb(breadcrumb);
        CommissioningError::Ok
    }

    /// CommissioningComplete (11.10.7.6). Returns the ErrorCode.
    pub fn commissioning_complete(&mut self, ctx: &Ctx) -> CommissioningError {
        let Some(f) = &self.failsafe else {
            return CommissioningError::NoFailSafe;
        };
        if self.terms.as_ref().is_some_and(|t| !t.satisfied()) {
            return CommissioningError::TcAcknowledgementsNotReceived;
        }
        if !ctx.is_case() || ctx.fabric != f.fabric {
            return CommissioningError::InvalidAuthentication;
        }
        // Network Recovery ends over the operational network only
        // (5.9.3 step 16): not over the recovery channel.
        #[cfg(feature = "provisional")]
        if self.over_recovery_channel(ctx) {
            return CommissioningError::InvalidAuthentication;
        }
        // Commit: the context goes without cleanup (1).
        self.failsafe = None;
        self.actions.push(Action::FailSafeCommitted);
        self.csr = None;
        if let Some(j) = &mut self.joint_fabric {
            let fabrics = &self.fabrics;
            let changed = j.failsafe_ended(true, |i| fabrics.get(i).map_or(0, |f| f.vendor_id));
            self.joint_fabric_changed(changed);
        }
        // 3.5.6.1: Last Known Good UTC Time moves up at commissioning.
        let nb = self
            .fabrics
            .iter()
            .map(Fabric::not_before)
            .max()
            .unwrap_or(0);
        self.last_known_good = self.last_known_good.max(nb);
        // 2.
        self.close_window();
        // 3, 4.
        self.actions.push(Action::ClosePaseSessions);
        // 5.
        self.set_breadcrumb(0);
        self.actions.push(Action::Persist);
        CommissioningError::Ok
    }

    /// SetTCAcknowledgements (11.10.7.8). Returns the ErrorCode.
    pub fn set_tc_acknowledgements(&mut self, version: u16, response: u16) -> CommissioningError {
        let Some(t) = &mut self.terms else {
            return CommissioningError::Ok;
        };
        if version < t.min_required_version {
            return CommissioningError::TcMinVersionNotMet;
        }
        if response & t.required != t.required {
            return CommissioningError::RequiredTcNotAccepted;
        }
        t.accepted_version = version;
        t.acknowledgements = response;
        t.acknowledgements_required = false;
        for a in [0x0005, 0x0007, 0x0008] {
            self.changed(ids::GENERAL_COMMISSIONING, a);
        }
        self.actions.push(Action::Persist);
        CommissioningError::Ok
    }

    /// Whether interactions limited by unaccepted updated Terms and
    /// Conditions must fail with TERMS_AND_CONDITIONS_CHANGED
    /// (CORE-5.7.4.2.1-012): the deadline has passed and the terms are not
    /// satisfied. `system_seconds` is the System Time.
    pub fn terms_limit(&self, system_seconds: u32) -> bool {
        self.terms.as_ref().is_some_and(|t| {
            !t.satisfied() && t.update_deadline.is_some_and(|d| system_seconds >= d)
        })
    }

    // ----- Operational Credentials: attestation and CSR -----------------

    fn challenge(ctx: &Ctx) -> Result<[u8; 16], Refused> {
        ctx.session
            .as_ref()
            .map(|s| s.attestation_challenge)
            .ok_or(Refused::Failure)
    }

    /// AttestationRequest (11.18.6.1): the AttestationElements and their
    /// signature with the Device Attestation key over elements ||
    /// AttestationChallenge.
    pub fn attestation_request(
        &mut self,
        ctx: &Ctx,
        nonce: &[u8],
    ) -> Result<(Vec<u8>, [u8; 64]), Refused> {
        if nonce.len() != 32 {
            return Err(Refused::InvalidCommand);
        }
        let challenge = Self::challenge(ctx)?;
        // firmware_information only comes from a secure subsystem that
        // measured the boot chain (CORE-6.3.2-008, -011); it is an octet
        // string the node passes on as it is (CORE-11.18.4.7-002).
        let firmware = self
            .secure_subsystem
            .as_mut()
            .and_then(|s| s.firmware_information());
        let mut fields = vec![
            Element::new(
                Tag::Context(1),
                Value::Bytes(self.attestation.certification_declaration.clone()),
            ),
            Element::new(Tag::Context(2), Value::Bytes(nonce.to_vec())),
            Element::new(
                Tag::Context(3),
                Value::Unsigned(self.utc_now.unwrap_or(0).into()),
            ),
        ];
        if let Some(fw) = firmware {
            fields.push(Element::new(Tag::Context(4), Value::Bytes(fw)));
        }
        let elements = Element::anonymous(Value::Structure(fields))
            .encode()
            .map_err(|_| Refused::Failure)?;
        if elements.len() > RESP_MAX {
            return Err(Refused::Failure);
        }
        let sig = match &mut self.secure_subsystem {
            // The subsystem holds the key and signs (CORE-6.3.2-005).
            Some(s) => s
                .sign_attestation(&elements, &challenge)
                .ok_or(Refused::Failure)?,
            None => self.sign_with_dac(&elements, &challenge),
        };
        Ok((elements, sig))
    }

    fn sign_with_dac(&mut self, message: &[u8], challenge: &[u8; 16]) -> [u8; 64] {
        let mut tbs = message.to_vec();
        tbs.extend_from_slice(challenge);
        self.attestation.dac_key.sign(&mut self.drbg, &tbs).0
    }

    /// CertificateChainRequest (11.18.6.3): 1 is the DAC, 2 the PAI.
    pub fn certificate_chain(&self, which: u64) -> Result<Vec<u8>, Refused> {
        match which {
            1 => Ok(self.attestation.dac.clone()),
            2 => Ok(self.attestation.pai.clone()),
            _ => Err(Refused::InvalidCommand),
        }
    }

    /// CSRRequest (11.18.6.5): a new candidate Node Operational Key Pair
    /// and the NOCSR Information.
    pub fn csr_request(
        &mut self,
        ctx: &Ctx,
        nonce: &[u8],
        for_update: bool,
    ) -> Result<(Vec<u8>, [u8; 64]), Refused> {
        if nonce.len() != 32 || (for_update && ctx.is_pase()) {
            return Err(Refused::InvalidCommand);
        }
        let Some(f) = &self.failsafe else {
            return Err(Refused::FailsafeRequired);
        };
        if f.added.is_some() || f.updated.is_some() {
            return Err(Refused::ConstraintError);
        }
        let challenge = Self::challenge(ctx)?;
        let key = KeyPair::generate(&mut self.drbg);
        // CORE-6.4.6.1-004, -005: the candidate must not be a key pair in
        // use.
        let public = key.public_key().to_uncompressed();
        if self
            .fabrics
            .iter()
            .any(|f| f.key.public_key().to_uncompressed() == public)
        {
            return Err(Refused::Failure);
        }
        let request = csr::generate(&key, &mut self.drbg);
        let elements = Element::anonymous(Value::Structure(vec![
            Element::new(Tag::Context(1), Value::Bytes(request)),
            Element::new(Tag::Context(2), Value::Bytes(nonce.to_vec())),
        ]))
        .encode()
        .map_err(|_| Refused::Failure)?;
        if elements.len() > RESP_MAX {
            return Err(Refused::Failure);
        }
        let sig = match &mut self.secure_subsystem {
            // The subsystem holds the attestation key and signs the NOCSR
            // elements too (CORE-6.3.2-005).
            Some(s) => s
                .sign_nocsr(&elements, &challenge)
                .ok_or(Refused::Failure)?,
            None => self.sign_with_dac(&elements, &challenge),
        };
        // Held in memory only, until AddNOC or UpdateNOC uses it
        // (CORE-6.4.6.1-006).
        self.csr = Some(PendingCsr {
            key,
            for_update,
            session: ctx.session_id(),
        });
        Ok((elements, sig))
    }

    // ----- Operational Credentials: roots and NOCs ----------------------

    /// AddTrustedRootCertificate (11.18.6.13).
    pub fn add_trusted_root(&mut self, rcac: &[u8]) -> Result<(), Refused> {
        let Some(f) = &self.failsafe else {
            return Err(Refused::FailsafeRequired);
        };
        if f.root.is_some() || f.added.is_some() || f.updated.is_some() {
            return Err(Refused::ConstraintError);
        }
        let ok = MatterCert::decode(rcac)
            .ok()
            .is_some_and(|c| weft_cert::chain::check_root(&c).is_ok());
        if !ok {
            return Err(Refused::InvalidCommand);
        }
        self.failsafe.as_mut().expect("armed").root = Some(rcac.to_vec());
        if !self.fabrics.iter().any(|f| f.rcac == rcac) {
            self.changed(ids::OPERATIONAL_CREDENTIALS, 0x0004);
        }
        Ok(())
    }

    /// TrustedRootCertificates (11.18.5.5): the fabrics' roots, then a
    /// root added in the fail-safe that no fabric uses yet; identical roots
    /// are listed once.
    pub fn trusted_roots(&self) -> Vec<Vec<u8>> {
        let mut out: Vec<Vec<u8>> = Vec::new();
        let pending = self.failsafe.as_ref().and_then(|f| f.root.clone());
        for r in self.fabrics.iter().map(|f| f.rcac.clone()).chain(pending) {
            if !out.contains(&r) {
                out.push(r);
            }
        }
        out
    }

    /// The time certificate chains are checked against: UTC when trusted,
    /// else Last Known Good UTC Time (3.5.6.1).
    pub fn chain_time(&self) -> ChainTime {
        match self.utc_s() {
            Some(t) => ChainTime::Trusted(t),
            None => ChainTime::LastKnownGood(self.last_known_good),
        }
    }

    /// The common NOC chain checks of 11.18.6.7, steps 1 to 3.
    fn check_chain(
        &self,
        noc: &[u8],
        icac: Option<&[u8]>,
        rcac: &[u8],
        key: &KeyPair,
    ) -> Result<weft_cert::NodeIdentity, NocStatus> {
        let id = match verify_noc_chain_at(noc, icac, rcac, self.chain_time()) {
            Ok(id) => id,
            Err(e) => {
                log::warn!(
                    "NOC chain refused ({} ICAC): {e:?}",
                    if icac.is_some() { "with" } else { "without" }
                );
                // Step 3: a Node ID outside the operational range is
                // InvalidNodeOpId, after step 2's key check; every other
                // failure InvalidNOC. Such a NOC breaks the DN rules, so
                // the chain check cannot say whether its signature would
                // verify (the development notes).
                let raw = raw_noc(noc);
                if raw.node_id.is_some_and(|n| !is_operational_node_id(n)) {
                    if raw
                        .public_key
                        .is_some_and(|k| k != key.public_key().to_uncompressed())
                    {
                        return Err(NocStatus::InvalidPublicKey);
                    }
                    return Err(NocStatus::InvalidNodeOpId);
                }
                return Err(NocStatus::InvalidNoc);
            }
        };
        if id.public_key != key.public_key().to_uncompressed() {
            return Err(NocStatus::InvalidPublicKey);
        }
        Ok(id)
    }

    /// AddNOC (11.18.6.8). `Ok` carries the NOCResponse status and, on
    /// success, the new Fabric Index.
    pub fn add_noc(
        &mut self,
        ctx: &Ctx,
        noc: &[u8],
        icac: Option<&[u8]>,
        ipk: [u8; 16],
        admin_subject: u64,
        admin_vendor: u16,
    ) -> Result<(NocStatus, Option<u8>), Refused> {
        let icac = present(icac);
        // A field constraint, checked before the effect on receipt.
        if !admin_vendor_allowed(admin_vendor) {
            return Err(Refused::ConstraintError);
        }
        let Some(f) = &self.failsafe else {
            return Err(Refused::FailsafeRequired);
        };
        if f.added.is_some() || f.updated.is_some() {
            return Err(Refused::ConstraintError);
        }
        if self.csr.as_ref().is_some_and(|c| c.for_update) {
            return Err(Refused::ConstraintError);
        }
        let Some(csr) = self.csr.as_ref().filter(|c| c.session == ctx.session_id()) else {
            return Ok((NocStatus::MissingCsr, None));
        };
        if self.fabrics.len() >= usize::from(self.commissioning.supported_fabrics) {
            return Ok((NocStatus::TableFull, None));
        }
        let Some(rcac) = f.root.clone() else {
            return Ok((NocStatus::InvalidNoc, None));
        };
        let id = match self.check_chain(noc, icac, &rcac, &csr.key) {
            Ok(id) => id,
            Err(s) => return Ok((s, None)),
        };
        // 12.2.5 step 5: a node commissioned with the Joint Commissioning
        // Method becomes an administrator of the Joint Fabric, under its
        // anchor.
        let joint = self
            .window
            .as_ref()
            .is_some_and(|w| w.kind == WindowKind::Joint);
        if joint {
            use crate::joint_fabric::{ADMINISTRATOR_CAT_ID, ANCHOR_CAT_ID, cat_version};
            if cat_version(&id.cats, ADMINISTRATOR_CAT_ID).is_none() {
                return Ok((NocStatus::InvalidNoc, None));
            }
            let anchor = admin_subject >> 32 == 0xFFFF_FFFD
                && (admin_subject >> 16) & 0xFFFF == u64::from(ANCHOR_CAT_ID)
                && admin_subject & 0xFFFF != 0;
            if !anchor {
                return Ok((NocStatus::InvalidAdminSubject, None));
            }
        }
        if self
            .fabrics
            .iter()
            .any(|x| x.root_public_key == id.root_public_key && x.fabric_id == id.fabric_id)
        {
            return Ok((NocStatus::FabricConflict, None));
        }
        let Some(index) = self.fabrics.next_index() else {
            return Ok((NocStatus::TableFull, None));
        };
        let ace = Entry {
            fabric_index: index,
            privilege: Privilege::Administer,
            auth_mode: AuthMode::Case,
            subjects: vec![admin_subject],
            targets: vec![],
            auxiliary: None,
        };
        if validate_entry(&ace, &Limits::default()).is_err() {
            return Ok((NocStatus::InvalidAdminSubject, None));
        }
        let key = self.csr.take().expect("checked").key;
        self.fabrics.insert(Fabric {
            index,
            rcac,
            icac: icac.map(<[u8]>::to_vec),
            noc: noc.to_vec(),
            vvsc: None,
            key,
            // Kept as Group Key Set 0's operational key, epoch start 0
            // (CORE-11.18.6.8-007, -028).
            ipks: vec![(
                0,
                weft_session::fabric::operational_group_key(
                    &ipk,
                    &weft_session::fabric::compressed_fabric_id(&id.root_public_key, id.fabric_id),
                ),
            )],
            vendor_id: admin_vendor,
            label: String::new(),
            vid_statement: None,
            fabric_id: id.fabric_id,
            node_id: id.node_id,
            root_public_key: id.root_public_key,
        });
        let f = self.failsafe.as_mut().expect("armed");
        f.added = Some(index);
        f.fabric = index;
        self.actions.push(Action::AddAdminEntry(ace));
        if ctx.is_pase()
            && let Some(s) = ctx.session_id()
        {
            self.actions.push(Action::BindSession {
                session: s,
                fabric: index,
            });
        }
        self.fabrics_changed();
        Ok((NocStatus::Ok, Some(index)))
    }

    fn fabrics_changed(&mut self) {
        self.actions.push(Action::FabricsChanged);
        // IsOperational follows whether the node has a fabric.
        self.changed(ids::GENERAL_DIAGNOSTICS, 0x0000);
        for a in [0x0000, 0x0001, 0x0003, 0x0004] {
            self.changed(ids::OPERATIONAL_CREDENTIALS, a);
        }
        self.actions.push(Action::Persist);
    }

    /// UpdateNOC (11.18.6.9).
    pub fn update_noc(
        &mut self,
        ctx: &Ctx,
        noc: &[u8],
        icac: Option<&[u8]>,
    ) -> Result<(NocStatus, Option<u8>), Refused> {
        let icac = present(icac);
        let Some(f) = &self.failsafe else {
            return Err(Refused::FailsafeRequired);
        };
        if f.added.is_some() || f.updated.is_some() || f.root.is_some() {
            return Err(Refused::ConstraintError);
        }
        if self.csr.as_ref().is_some_and(|c| !c.for_update) {
            return Err(Refused::ConstraintError);
        }
        let Some(csr) = self.csr.as_ref().filter(|c| c.session == ctx.session_id()) else {
            return Ok((NocStatus::MissingCsr, None));
        };
        let Some(fabric) = self.fabrics.get(ctx.fabric) else {
            return Ok((NocStatus::InvalidFabricIndex, None));
        };
        let id = match self.check_chain(noc, icac, &fabric.rcac, &csr.key) {
            Ok(id) => id,
            Err(s) => return Ok((s, None)),
        };
        // The chain's Fabric IDs match the NOC's, which must be the
        // accessing fabric's.
        if id.fabric_id != fabric.fabric_id {
            return Ok((NocStatus::InvalidNoc, None));
        }
        let key = self.csr.take().expect("checked").key;
        let prev = fabric.clone();
        let cur = self.fabrics.get_mut(ctx.fabric).expect("present");
        cur.noc = noc.to_vec();
        cur.icac = icac.map(<[u8]>::to_vec);
        cur.key = key;
        cur.node_id = id.node_id;
        if cur.icac.is_some() {
            cur.vvsc = None;
        }
        self.failsafe.as_mut().expect("armed").updated = Some(prev);
        // The old identity goes, except the session the response goes on
        // (11.18.6.9 step 1.c).
        self.actions.push(Action::CloseFabricSessions {
            fabric: ctx.fabric,
            except: ctx.session_id(),
        });
        self.fabrics_changed();
        Ok((NocStatus::Ok, Some(ctx.fabric)))
    }

    /// UpdateFabricLabel (11.18.6.11).
    pub fn update_fabric_label(&mut self, ctx: &Ctx, label: &str) -> (NocStatus, Option<u8>) {
        if !label.is_empty()
            && self
                .fabrics
                .iter()
                .any(|f| f.index != ctx.fabric && f.label == label)
        {
            return (NocStatus::LabelConflict, None);
        }
        let Some(f) = self.fabrics.get_mut(ctx.fabric) else {
            return (NocStatus::InvalidFabricIndex, None);
        };
        if f.label != label {
            f.label = label.into();
            self.changed(ids::OPERATIONAL_CREDENTIALS, 0x0001);
            self.actions.push(Action::Persist);
        }
        (NocStatus::Ok, Some(ctx.fabric))
    }

    /// RemoveFabric (11.18.6.12).
    pub fn remove_fabric(&mut self, index: u8) -> (NocStatus, Option<u8>) {
        if self.fabrics.get(index).is_none() {
            return (NocStatus::InvalidFabricIndex, None);
        }
        self.remove_fabric_data(index);
        (NocStatus::Ok, Some(index))
    }

    fn remove_fabric_data(&mut self, index: u8) {
        if self.fabrics.get(index).is_none() {
            return;
        }
        // The Leave event comes first (11.1.6.3).
        self.leaving.push(index);
        self.fabrics.remove(index);
        self.groups.remove_fabric(index);
        self.actions.push(Action::GroupsChanged);
        if self.fabric_under_test() == index {
            self.set_group_testing(None);
        }
        if let Some(w) = &mut self.window
            && w.admin_fabric == Some(index)
        {
            // CORE-11.19.7.2: AdminFabricIndex goes null; AdminVendorId
            // stays.
            w.admin_fabric = None;
            self.changed(ids::ADMINISTRATOR_COMMISSIONING, 0x0001);
        }
        if let Some(f) = &mut self.failsafe {
            if f.added == Some(index) {
                f.added = None;
            }
            if f.updated.as_ref().is_some_and(|u| u.index == index) {
                f.updated = None;
            }
        }
        if let Some(j) = &mut self.joint_fabric {
            let changed = j.fabric_removed(index);
            self.joint_fabric_changed(changed);
        }
        if let Some(ts) = &mut self.time_sync {
            // CORE-11.18.6.12-011, -016, -021.
            ts.fabric_removed(index, self.fabrics.is_empty());
        }
        // CORE-9.15.2.3-002: the fabric's ICD registrations go with it.
        if let Some(icd) = &mut self.icd {
            icd.remove_fabric(index);
        }
        self.icd_flush();
        self.time_sync_flush();
        if let Some(tls) = &mut self.tls {
            tls.fabric_removed(index);
        }
        self.tls_flush();
        if let Some(ds) = &mut self.jf_datastore {
            ds.fabric_removed(index);
        }
        self.jf_datastore_flush();
        self.actions.push(Action::FabricRemoved(index));
        self.actions.push(Action::CloseFabricSessions {
            fabric: index,
            except: None,
        });
        if self.fabrics.is_empty() {
            self.actions.push(Action::LastFabricRemoved);
        }
        self.fabrics_changed();
    }

    /// SetVIDVerificationStatement (11.18.6.14).
    pub fn set_vid_verification_statement(
        &mut self,
        ctx: &Ctx,
        vendor_id: Option<u16>,
        statement: Option<&[u8]>,
        vvsc: Option<&[u8]>,
    ) -> Result<(), Refused> {
        if vendor_id.is_none() && statement.is_none() && vvsc.is_none() {
            return Err(Refused::InvalidCommand);
        }
        let Some(f) = self.fabrics.get(ctx.fabric) else {
            return Err(Refused::UnsupportedAccess);
        };
        if vvsc.is_some() && f.icac.is_some() {
            return Err(Refused::InvalidCommand);
        }
        if statement.is_some_and(|s| !s.is_empty() && s.len() != VID_STATEMENT_LEN) {
            return Err(Refused::ConstraintError);
        }
        // The Fabrics entry's VendorID takes the values AdminVendorID
        // allows (11.18.4.5).
        if vendor_id.is_some_and(|v| !admin_vendor_allowed(v)) {
            return Err(Refused::ConstraintError);
        }
        let f = self.fabrics.get_mut(ctx.fabric).expect("present");
        if let Some(v) = vendor_id {
            f.vendor_id = v;
        }
        if let Some(s) = statement {
            f.vid_statement = s.try_into().ok();
        }
        if let Some(c) = vvsc {
            f.vvsc = (!c.is_empty()).then(|| c.to_vec());
        }
        for a in [0x0000, 0x0001] {
            self.changed(ids::OPERATIONAL_CREDENTIALS, a);
        }
        self.actions.push(Action::Persist);
        Ok(())
    }

    /// SignVIDVerificationRequest (11.18.6.15): the binding version and
    /// signature.
    pub fn sign_vid_verification(
        &mut self,
        ctx: &Ctx,
        index: u8,
        client_challenge: &[u8],
    ) -> Result<(u8, [u8; 64]), Refused> {
        let challenge = Self::challenge(ctx)?;
        let client: &[u8; 32] = client_challenge
            .try_into()
            .map_err(|_| Refused::ConstraintError)?;
        let Some(f) = self.fabrics.get(index) else {
            return Err(Refused::ConstraintError);
        };
        let req = VerificationRequest {
            version: FABRIC_BINDING_VERSION_1,
            client_challenge: client,
            attestation_challenge: &challenge,
            fabric_index: index,
            fabric: FabricReference {
                root_public_key: &f.root_public_key,
                fabric_id: f.fabric_id,
                vendor_id: f.vendor_id,
            },
            statement: f.vid_statement.as_ref().map(|s| &s[..]),
        };
        let key = f.key.clone();
        let sig =
            vid::sign_verification(&key, &mut self.drbg, &req).map_err(|_| Refused::Failure)?;
        // The Joint Commissioning Method asks this of the commissioner
        // before ICACCSRRequest, within the same fail-safe (11.25.6.1).
        if self.failsafe.is_some()
            && let Some(j) = &mut self.joint_fabric
        {
            j.vid_verified(index);
        }
        Ok((FABRIC_BINDING_VERSION_1, sig.0))
    }

    // ----- Administrator Commissioning ----------------------------------

    /// OpenCommissioningWindow (11.19.8.1).
    pub fn open_commissioning_window(
        &mut self,
        ctx: &Ctx,
        timeout: u16,
        verifier: &[u8],
        discriminator: u16,
        iterations: u32,
        salt: &[u8],
    ) -> Result<(), Refused> {
        if !ctx.is_case() {
            return Err(Refused::UnsupportedAccess);
        }
        let pbkdf = PbkdfParams {
            iterations,
            salt: salt.to_vec(),
        };
        let parsed = VerifierValues::from_bytes(verifier);
        let Ok(verifier) = parsed.and_then(|v| pbkdf.validate().map(|_| v)) else {
            return Err(Refused::Cluster(admin_status::PAKE_PARAMETER_ERROR));
        };
        self.window_preconditions()?;
        if !WINDOW_SECONDS.contains(&timeout) || discriminator > 0x0FFF {
            return Err(Refused::InvalidCommand);
        }
        self.open_admin_window(
            Some(ctx.fabric),
            WindowKind::Enhanced,
            timeout,
            discriminator,
            PaseWindow { verifier, pbkdf },
        );
        Ok(())
    }

    /// OpenJointCommissioningWindow (11.25.6.5): OpenCommissioningWindow's
    /// behaviour for a Joint Commissioning window, with the statuses of
    /// ICACCSRResponseStatusCodeEnum. `ctx` is `None` when the node opens
    /// it itself (12.2.5 step 1.b).
    pub fn open_joint_commissioning_window(
        &mut self,
        ctx: Option<&Ctx>,
        timeout: u16,
        verifier: &[u8],
        discriminator: u16,
        iterations: u32,
        salt: &[u8],
    ) -> Result<(), Refused> {
        use crate::joint_fabric::csr_status as st;
        if ctx.is_some_and(|c| !c.is_case()) {
            return Err(Refused::UnsupportedAccess);
        }
        let Some(j) = &self.joint_fabric else {
            return Err(Refused::Failure);
        };
        if j.admin_fabric().is_none() {
            return Err(Refused::Cluster(st::INVALID_ADMINISTRATOR_FABRIC_INDEX));
        }
        let pbkdf = PbkdfParams {
            iterations,
            salt: salt.to_vec(),
        };
        let parsed = VerifierValues::from_bytes(verifier);
        let Ok(verifier) = parsed.and_then(|v| pbkdf.validate().map(|_| v)) else {
            return Err(Refused::Cluster(st::PAKE_PARAMETER_ERROR));
        };
        if self.window.is_some() || self.failsafe.is_some() {
            return Err(Refused::Cluster(st::BUSY));
        }
        if !WINDOW_SECONDS.contains(&timeout) || discriminator > 0x0FFF {
            return Err(Refused::InvalidCommand);
        }
        self.open_admin_window(
            ctx.map(|c| c.fabric),
            WindowKind::Joint,
            timeout,
            discriminator,
            PaseWindow { verifier, pbkdf },
        );
        Ok(())
    }

    fn window_preconditions(&self) -> Result<(), Refused> {
        // A window opened by the device itself counts too: only one window
        // at a time (11.19.8).
        if self.window.is_some() || self.failsafe.is_some() {
            return Err(Refused::Cluster(admin_status::BUSY));
        }
        Ok(())
    }

    fn open_admin_window(
        &mut self,
        admin_fabric: Option<u8>,
        kind: WindowKind,
        timeout: u16,
        discriminator: u16,
        pase: PaseWindow,
    ) {
        self.window = Some(Window {
            kind,
            deadline: self.now + Duration::from_secs(timeout.into()),
            discriminator,
            pase,
            admin_fabric,
            admin_vendor: admin_fabric
                .and_then(|i| self.fabrics.get(i))
                .map(|f| f.vendor_id),
        });
        self.failed_pase = 0;
        self.window_changed();
    }

    /// OpenBasicCommissioningWindow (11.19.8.2), with the device's own
    /// passcode and discriminator.
    pub fn open_basic_commissioning_window(
        &mut self,
        ctx: &Ctx,
        timeout: u16,
    ) -> Result<(), Refused> {
        if !ctx.is_case() {
            return Err(Refused::UnsupportedAccess);
        }
        self.window_preconditions()?;
        if !WINDOW_SECONDS.contains(&timeout) {
            return Err(Refused::InvalidCommand);
        }
        let c = &self.commissioning;
        let pase = PaseWindow {
            verifier: c.verifier.clone(),
            pbkdf: c.pbkdf.clone(),
        };
        let d = c.discriminator.value();
        self.open_admin_window(Some(ctx.fabric), WindowKind::Basic, timeout, d, pase);
        Ok(())
    }

    /// RevokeCommissioning (11.19.8.3).
    pub fn revoke_commissioning(&mut self) -> Result<(), Refused> {
        // 1.a to 1.c, whatever the window's state.
        self.actions.push(Action::ClosePaseSessions);
        if self.failsafe.as_ref().is_some_and(|f| f.pase) {
            self.expire_fail_safe();
        }
        if self.window.is_none() {
            return Err(Refused::Cluster(admin_status::WINDOW_NOT_OPEN));
        }
        // 3.
        self.close_window();
        Ok(())
    }

    // ----- network recovery (provisional) ---------------------------------

    /// Gives the node the NetworkRecovery feature, with a new random
    /// RecoveryIdentifier from the DRBG (11.10.6.11); a node that has it
    /// keeps its identifier.
    #[cfg(feature = "provisional")]
    pub fn enable_network_recovery(&mut self) {
        if self.network_recovery.is_none() {
            let mut identifier = [0u8; 8];
            self.drbg.generate(&mut identifier, &[]);
            self.network_recovery = Some(crate::clusters::general_commissioning::NetworkRecovery {
                identifier,
                reason: None,
                channel_session: None,
            });
        }
    }

    /// An Administrator opened CASE over a recovery channel (5.9.3 step
    /// 9): the session is the recovery session, and the fail-safe is
    /// armed by the node itself for 60 seconds on its fabric (step 10),
    /// unless a fail-safe is already armed. Whether it armed it.
    #[cfg(feature = "provisional")]
    pub fn recovery_secured(&mut self, session: u64, fabric: u8) -> bool {
        let Some(r) = &mut self.network_recovery else {
            return false;
        };
        r.channel_session = Some(session);
        if self.failsafe.is_some() {
            return false;
        }
        self.arm(RECOVERY_FAIL_SAFE, fabric, false);
        true
    }

    /// The recovery session is over.
    #[cfg(feature = "provisional")]
    pub fn recovery_session_ended(&mut self) {
        if let Some(r) = &mut self.network_recovery {
            r.channel_session = None;
        }
    }

    /// Whether `ctx` came over the recovery channel's session.
    #[cfg(feature = "provisional")]
    fn over_recovery_channel(&self, ctx: &Ctx) -> bool {
        let s = self.network_recovery.and_then(|r| r.channel_session);
        s.is_some() && s == ctx.session_id()
    }

    /// Sets NetworkRecoveryReason (11.10.6.12): the reason the node is
    /// in the Network Recovery flow, `None` once it is not. The transport
    /// that runs the flow calls this. Does nothing without the feature.
    #[cfg(feature = "provisional")]
    pub fn set_network_recovery_reason(
        &mut self,
        reason: Option<crate::clusters::general_commissioning::NetworkRecoveryReason>,
    ) {
        if let Some(r) = &mut self.network_recovery
            && r.reason != reason
        {
            r.reason = reason;
            self.changed(
                crate::clusters::general_commissioning::ID,
                crate::clusters::general_commissioning::attr::NETWORK_RECOVERY_REASON,
            );
        }
    }

    // ----- factory reset -------------------------------------------------

    /// Factory Data Reset: every fabric is left, with its Leave event
    /// (11.1.6.3), and the node goes back to its factory state. Persistent
    /// attributes take their factory values (11.10.6.6, 11.10.6.8,
    /// 11.10.6.9, 11.18.5) and UniqueID changes (11.1.5.19).
    pub fn factory_reset(&mut self) {
        self.failsafe = None;
        self.csr = None;
        self.actions.push(Action::ClosePaseSessions);
        let indices: Vec<u8> = self.fabrics.iter().map(|f| f.index).collect();
        for i in indices {
            self.remove_fabric_data(i);
        }
        if !self.actions.contains(&Action::LastFabricRemoved) {
            self.actions.push(Action::LastFabricRemoved);
        }
        self.fabrics = FabricTable::default();
        if self.window.take().is_some() {
            self.window_changed();
        }
        self.failed_pase = 0;
        // The data counter starts again from a new random value.
        self.group_data_counter = None;
        self.set_breadcrumb(0);
        self.regulatory_config = self.commissioning.location_capability;
        self.location = "XX".into();
        self.node_label = String::new();
        self.local_config_disabled = false;
        if let Some(t) = &mut self.terms {
            *t = Terms::new(t.min_required_version, t.required);
        }
        let mut id = random_unique_id(&mut self.drbg);
        while id == self.unique_id || self.info.serial_number.as_deref() == Some(id.as_str()) {
            id = random_unique_id(&mut self.drbg);
        }
        self.unique_id = id;
        #[cfg(feature = "provisional")]
        if let Some(old) = self.network_recovery {
            self.network_recovery = None;
            self.enable_network_recovery();
            // A new identifier, never the one before.
            while self.network_recovery.map(|r| r.identifier) == Some(old.identifier) {
                self.network_recovery = None;
                self.enable_network_recovery();
            }
            for a in [
                crate::clusters::general_commissioning::attr::RECOVERY_IDENTIFIER,
                crate::clusters::general_commissioning::attr::NETWORK_RECOVERY_REASON,
            ] {
                self.changed(crate::clusters::general_commissioning::ID, a);
            }
        }
        let now = self.now;
        self.diagnostics.factory_reset(now);
        self.localization = crate::diagnostics::Localization::defaults(&self.localization_config);
        if let Some(ts) = &mut self.time_sync {
            ts.factory_reset();
        }
        if let Some(j) = &mut self.joint_fabric {
            j.factory_reset();
        }
        // CORE-4.6.3-002: a new random ICD Counter.
        if self.icd.is_some() {
            let mut b = [0u8; 4];
            self.drbg.generate(&mut b, &[]);
            if let Some(icd) = &mut self.icd {
                icd.factory_reset(u32::from_le_bytes(b));
            }
        }
        self.icd_flush();
        self.time_sync_flush();
        // 11.20.5.2: a factory reset ends the override of standard images.
        if let Some(r) = &mut self.ota_requestor {
            r.factory_reset();
            for a in r.take_changes() {
                self.changed(crate::clusters::ota_requestor::ID, a);
            }
            self.changed(
                crate::clusters::ota_requestor::ID,
                crate::clusters::ota_requestor::attr::DEFAULT_OTA_PROVIDERS,
            );
        }
        self.ota_announcements.clear();
        if let Some(tls) = &mut self.tls {
            tls.factory_reset();
        }
        self.tls_flush();
        if let Some(ds) = &mut self.jf_datastore {
            ds.factory_reset();
        }
        self.jf_datastore_flush();
        for (c, a) in [
            (ids::GENERAL_DIAGNOSTICS, 0x0001),
            (ids::LOCALIZATION_CONFIGURATION, 0x0000),
            (ids::TIME_FORMAT_LOCALIZATION, 0x0000),
            (ids::TIME_FORMAT_LOCALIZATION, 0x0001),
            (ids::UNIT_LOCALIZATION, 0x0000),
        ] {
            self.changed(c, a);
        }
        for (c, a) in [
            (ids::BASIC_INFORMATION, 0x0005),
            (ids::BASIC_INFORMATION, 0x0006),
            (ids::BASIC_INFORMATION, 0x0010),
            (ids::BASIC_INFORMATION, 0x0012),
            (ids::GENERAL_COMMISSIONING, 0x0002),
            (ids::GENERAL_COMMISSIONING, 0x0005),
            (ids::GENERAL_COMMISSIONING, 0x0006),
            (ids::GENERAL_COMMISSIONING, 0x0007),
            (ids::GENERAL_COMMISSIONING, 0x0008),
            (ids::GENERAL_COMMISSIONING, 0x0009),
        ] {
            self.changed(c, a);
        }
        self.fabrics_changed();
    }
}

#[derive(Default)]
struct RawNoc {
    node_id: Option<u64>,
    public_key: Option<[u8; 65]>,
}

/// The matter-node-id of a NOC's subject and its ec-pub-key (6.5.2), read
/// without the other rules.
fn raw_noc(noc: &[u8]) -> RawNoc {
    let Some(Value::Structure(m)) = Element::decode(noc).ok().map(|e| e.value) else {
        return RawNoc::default();
    };
    let field = |n: u8| {
        m.iter()
            .find(|e| e.tag == Tag::Context(n))
            .map(|e| &e.value)
    };
    let node_id = match field(6) {
        Some(Value::List(dn)) => dn.iter().find_map(|e| match (&e.tag, &e.value) {
            (Tag::Context(t), Value::Unsigned(v)) if *t == weft_cert::dn::NODE_ID => Some(*v),
            _ => None,
        }),
        _ => None,
    };
    let public_key = match field(9) {
        Some(Value::Bytes(b)) => b.as_slice().try_into().ok(),
        _ => None,
    };
    RawNoc {
        node_id,
        public_key,
    }
}

/// Whether `v` may be an AdminVendorID: not one of the values Table 1
/// (2.5.2) reserves, which leaves the Manufacturer Codes 0x0001 to 0xFFF0
/// and the Test Vendors 0xFFF1 to 0xFFF4 (11.18.6.8). 0x0000 is the Matter
/// Standard, not a vendor; Table 1 allocates nothing above 0xFFF4.
pub fn admin_vendor_allowed(v: u16) -> bool {
    (0x0001..=0xFFF4).contains(&v)
}

/// An ICACValue that carries a certificate. A zero-length one is taken
/// as absent: 11.18.6 says only that the field is optional, and Apple's
/// commissioner sends it empty for a chain without an ICAC
/// (the development notes).
fn present(icac: Option<&[u8]>) -> Option<&[u8]> {
    icac.filter(|c| !c.is_empty())
}
