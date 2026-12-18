//! OTA Software Update Requestor (Core 11.20.7) on the root endpoint, and
//! the requestor's side of the update workflow (11.20.3).
//!
//! [`Requestor`] is the workflow without I/O: it decides when to query
//! which provider, what to do with each answer, when to download, ask for
//! leave to apply, and apply. It hands what it wants done as
//! [`Request`]s; the node runtime carries them out (QueryImage and
//! ApplyUpdateRequest to the provider, the BDX download) and brings the
//! outcomes back. Storing and applying the image is the platform's
//! ([`crate::runtime::OtaPlatform`]).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use weft_im::engine::model::{ClusterServer, Invoked, Request as ImRequest, WriteOp};
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, EventDef, Privilege, Response, quality,
};
use weft_im::model::fabric::FABRIC_INDEX_TAG;
use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_im::{Status, StatusIB};
use weft_tlv::{Element, Tag, Value};

use super::{Shared, enum8, ev, f, lock, octstr};
use crate::fields;

/// Cluster ID.
pub const ID: u32 = 0x002A;
/// ClusterRevision (11.20.7.1).
pub const REVISION: u16 = 1;

/// The shortest time between two queries of one provider (11.20.3.2).
pub const MIN_QUERY_INTERVAL: Duration = Duration::from_secs(120);
/// The shortest AwaitNextAction delay a requestor takes (11.20.3.6.2).
pub const MIN_APPLY_DELAY: Duration = Duration::from_secs(120);
/// The longest ApplyUpdateResponse delay the requestor waits
/// (11.20.6.5.4): a day. Query delays are never cut short.
pub const MAX_PROVIDER_DELAY: Duration = Duration::from_secs(86_400);
/// Transfers in a row without progress before the requestor gives up
/// (11.20.3.5).
pub const MAX_STALLED_TRANSFERS: u32 = 3;
/// Failed attempts to get leave to apply before the requestor applies a
/// verified image anyway (11.20.3.6.2).
pub const MAX_APPLY_ATTEMPTS: u32 = 3;
/// Providers learnt from announcements, at most.
pub const MAX_ANNOUNCED: usize = 8;

/// Attribute IDs (11.20.7.5).
pub mod attr {
    #![allow(missing_docs)]
    pub const DEFAULT_OTA_PROVIDERS: u32 = 0x0000;
    pub const UPDATE_POSSIBLE: u32 = 0x0001;
    pub const UPDATE_STATE: u32 = 0x0002;
    pub const UPDATE_STATE_PROGRESS: u32 = 0x0003;
}

/// Command IDs (11.20.7.6).
pub mod cmd {
    #![allow(missing_docs)]
    pub const ANNOUNCE_OTA_PROVIDER: u32 = 0x00;
}

/// Event IDs (11.20.7.7).
pub mod event {
    #![allow(missing_docs)]
    pub const STATE_TRANSITION: u32 = 0x00;
    pub const VERSION_APPLIED: u32 = 0x01;
    pub const DOWNLOAD_ERROR: u32 = 0x02;
}

/// UpdateStateEnum (11.20.7.4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateState {
    /// Unknown.
    Unknown = 0,
    /// Idle.
    Idle = 1,
    /// Querying.
    Querying = 2,
    /// DelayedOnQuery.
    DelayedOnQuery = 3,
    /// Downloading.
    Downloading = 4,
    /// Applying.
    Applying = 5,
    /// DelayedOnApply.
    DelayedOnApply = 6,
    /// RollingBack.
    RollingBack = 7,
    /// DelayedOnUserConsent.
    DelayedOnUserConsent = 8,
}

/// ChangeReasonEnum (11.20.7.4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeReason {
    /// Unknown.
    Unknown = 0,
    /// Success.
    Success = 1,
    /// Failure.
    Failure = 2,
    /// TimeOut.
    TimeOut = 3,
    /// DelayByProvider.
    DelayByProvider = 4,
}

/// AnnouncementReasonEnum (11.20.7.4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnnouncementReason {
    /// SimpleAnnouncement.
    SimpleAnnouncement = 0,
    /// UpdateAvailable.
    UpdateAvailable = 1,
    /// UrgentUpdateAvailable.
    UrgentUpdateAvailable = 2,
}

impl AnnouncementReason {
    /// The value from its number.
    pub fn from_u64(v: u64) -> Option<Self> {
        Some(match v {
            0 => Self::SimpleAnnouncement,
            1 => Self::UpdateAvailable,
            2 => Self::UrgentUpdateAvailable,
            _ => return None,
        })
    }
}

/// ProviderLocation (11.20.7.4.4): an OTA Provider on a fabric.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProviderLocation {
    /// The fabric.
    pub fabric_index: u8,
    /// ProviderNodeID.
    pub node_id: u64,
    /// Endpoint of the OTA Provider cluster server.
    pub endpoint: u16,
}

impl ProviderLocation {
    pub(crate) fn key(&self) -> (u8, u64) {
        (self.fabric_index, self.node_id)
    }

    fn to_value(self) -> Value {
        Value::Structure(vec![
            ctx(1, Value::Unsigned(self.node_id)),
            ctx(2, Value::Unsigned(self.endpoint.into())),
            Element::new(FABRIC_INDEX_TAG, Value::Unsigned(self.fabric_index.into())),
        ])
    }

    fn from_value(v: &Value, fabric: u8) -> Result<Self, Status> {
        let node = fields::uint(v, 1).ok_or(Status::INVALID_DATA_TYPE)?;
        let endpoint = fields::uint(v, 2)
            .and_then(|e| u16::try_from(e).ok())
            .ok_or(Status::INVALID_DATA_TYPE)?;
        Ok(Self {
            fabric_index: fabric,
            node_id: node,
            endpoint,
        })
    }
}

static STATE_VALUES: [EnumValue; 9] = [
    ev(0, "Unknown", "M"),
    ev(1, "Idle", "M"),
    ev(2, "Querying", "M"),
    ev(3, "DelayedOnQuery", "M"),
    ev(4, "Downloading", "M"),
    ev(5, "Applying", "M"),
    ev(6, "DelayedOnApply", "M"),
    ev(7, "RollingBack", "M"),
    ev(8, "DelayedOnUserConsent", "M"),
];
static STATE: DataType = enum8(&STATE_VALUES);
static REASON_VALUES: [EnumValue; 5] = [
    ev(0, "Unknown", "M"),
    ev(1, "Success", "M"),
    ev(2, "Failure", "M"),
    ev(3, "TimeOut", "M"),
    ev(4, "DelayByProvider", "O"),
];
static REASON: DataType = enum8(&REASON_VALUES);
static ANNOUNCE_VALUES: [EnumValue; 3] = [
    ev(0, "SimpleAnnouncement", "M"),
    ev(1, "UpdateAvailable", "M"),
    ev(2, "UrgentUpdateAvailable", "M"),
];
static ANNOUNCE_REASON: DataType = enum8(&ANNOUNCE_VALUES);
static PROGRESS: DataType = DataType {
    kind: Kind::UInt(1),
    nullable: true,
    constraint: Constraint::Range(0, 100),
};
static TARGET_VERSION: DataType = t::UINT32.nullable();
static PLATFORM_CODE: DataType = t::INT64.nullable();
static METADATA: DataType = octstr(Constraint::Max(512));

static LOCATION_FIELDS: [Field; 2] = [
    f(1, "ProviderNodeID", &t::NODE_ID, "M"),
    f(2, "Endpoint", &t::ENDPOINT_NO, "M"),
];
/// ProviderLocation (11.20.7.4.4), fabric-scoped.
pub static PROVIDER_LOCATION: StructDef = StructDef {
    name: "ProviderLocation",
    fields: &LOCATION_FIELDS,
    fabric_scoped: true,
};
static LOCATION: DataType = DataType {
    kind: Kind::Struct(&PROVIDER_LOCATION),
    nullable: false,
    constraint: Constraint::All,
};
static LOCATIONS: DataType = DataType {
    kind: Kind::List(&LOCATION),
    nullable: false,
    constraint: Constraint::Desc,
};

static ATTRIBUTES: [AttributeDef; 4] = [
    // RW F VA, N (11.20.7.5).
    AttributeDef::rw(
        attr::DEFAULT_OTA_PROVIDERS,
        "DefaultOTAProviders",
        &LOCATIONS,
        "M",
    )
    .access(Some(Privilege::View), Some(Privilege::Administer))
    .fabric(false)
    .q(quality::NON_VOLATILE),
    AttributeDef::ro(attr::UPDATE_POSSIBLE, "UpdatePossible", &t::BOOL, "M"),
    AttributeDef::ro(attr::UPDATE_STATE, "UpdateState", &STATE, "M"),
    AttributeDef::ro(
        attr::UPDATE_STATE_PROGRESS,
        "UpdateStateProgress",
        &PROGRESS,
        "M",
    ),
];

static ANNOUNCE_FIELDS: [Field; 5] = [
    f(0, "ProviderNodeID", &t::NODE_ID, "M"),
    f(1, "VendorID", &t::VENDOR_ID, "M"),
    f(2, "AnnouncementReason", &ANNOUNCE_REASON, "M"),
    f(3, "MetadataForNode", &METADATA, "O"),
    f(4, "Endpoint", &t::ENDPOINT_NO, "M"),
];

static COMMANDS: [CommandDef; 1] = [CommandDef::request(
    cmd::ANNOUNCE_OTA_PROVIDER,
    "AnnounceOTAProvider",
    Response::Status,
    &ANNOUNCE_FIELDS,
    "O",
)
.privilege(Privilege::Administer)
.fabric()];

static TRANSITION_FIELDS: [Field; 4] = [
    f(0, "PreviousState", &STATE, "M"),
    f(1, "NewState", &STATE, "M"),
    f(2, "Reason", &REASON, "M"),
    f(3, "TargetSoftwareVersion", &TARGET_VERSION, "M"),
];
static APPLIED_FIELDS: [Field; 2] = [
    f(0, "SoftwareVersion", &t::UINT32, "M"),
    f(1, "ProductID", &t::UINT16, "M"),
];
static DOWNLOAD_ERROR_FIELDS: [Field; 4] = [
    f(0, "SoftwareVersion", &t::UINT32, "M"),
    f(1, "BytesDownloaded", &t::UINT64, "M"),
    f(2, "ProgressPercent", &PROGRESS, "M"),
    f(3, "PlatformCode", &PLATFORM_CODE, "M"),
];

const fn event_def(
    id: u32,
    name: &'static str,
    priority: Priority,
    fields: &'static [Field],
) -> EventDef {
    EventDef {
        id,
        name,
        priority,
        read: Privilege::View,
        fabric_sensitive: false,
        fields,
        conformance: "M",
    }
}

static EVENTS: [EventDef; 3] = [
    event_def(
        event::STATE_TRANSITION,
        "StateTransition",
        Priority::Info,
        &TRANSITION_FIELDS,
    ),
    event_def(
        event::VERSION_APPLIED,
        "VersionApplied",
        Priority::Critical,
        &APPLIED_FIELDS,
    ),
    event_def(
        event::DOWNLOAD_ERROR,
        "DownloadError",
        Priority::Info,
        &DOWNLOAD_ERROR_FIELDS,
    ),
];

/// The cluster definition (11.20.7).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "OTASoftwareUpdateRequestor",
    revision: REVISION,
    classification: Classification::Utility,
    quality: 0,
    features: &[],
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

/// The events the node records.
pub const EVENTS_SUPPORTED: [u32; 3] = [
    event::STATE_TRANSITION,
    event::VERSION_APPLIED,
    event::DOWNLOAD_ERROR,
];

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

// ----- configuration and the workflow ---------------------------------------

/// What the requestor can do.
#[derive(Clone, Debug)]
pub struct Config {
    /// Whether the node can ask its user for consent itself, by a display
    /// or voice (RequestorCanConsent, 11.20.3.4.1). Never used while
    /// LocalConfigDisabled is true.
    pub can_consent: bool,
    /// Whether the platform can download over HTTPS, having found it
    /// reaches the servers beyond the fabric (11.20.3.5).
    pub https: bool,
    /// Whether the platform has a vendor-specific way to download.
    pub vendor_specific: bool,
    /// MetadataForProvider to send in each query.
    pub metadata_for_provider: Option<Vec<u8>>,
    /// How often the node queries when nothing else asks it to: a day by
    /// default, as 11.20.3.2 recommends; never under two minutes.
    pub query_interval: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            can_consent: false,
            https: false,
            vendor_specific: false,
            metadata_for_provider: None,
            query_interval: Duration::from_secs(86_400),
        }
    }
}

/// What the node is, for the fields of its requests.
#[derive(Clone, Debug, Default)]
pub struct Identity {
    /// VendorID of Basic Information.
    pub vendor_id: u16,
    /// ProductID.
    pub product_id: u16,
    /// SoftwareVersion now running.
    pub software_version: u32,
    /// HardwareVersion.
    pub hardware_version: u16,
    /// Location, when set to a two-letter code.
    pub location: Option<String>,
    /// LocalConfigDisabled.
    pub local_config_disabled: bool,
    /// This node's Node ID on each fabric.
    pub node_ids: BTreeMap<u8, u64>,
}

/// The update the node is working on, kept across restarts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Update {
    /// The provider that offered it.
    pub provider: ProviderLocation,
    /// UpdateToken; `None` when lost.
    pub token: Option<Vec<u8>>,
    /// SoftwareVersion of the new image.
    pub version: u32,
    /// SoftwareVersionString of the new image.
    pub version_string: String,
    /// ImageURI.
    pub uri: String,
    /// Whether the whole image is stored and verified.
    pub downloaded: bool,
    /// Whether the platform was told to apply it.
    pub applying: bool,
}

/// Where an image is to be downloaded from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// Over BDX from a node on the provider's fabric, under a file
    /// designator (taken verbatim from the URI).
    Bdx {
        /// The fabric.
        fabric_index: u8,
        /// The node serving the image.
        node_id: u64,
        /// The file designator.
        designator: Vec<u8>,
    },
    /// By the platform itself: an https or vendor-specific URI.
    Platform(String),
}

/// What the requestor wants done.
#[derive(Clone, Debug, PartialEq)]
pub enum Request {
    /// Invoke QueryImage at `provider` with these fields.
    Query {
        /// The provider.
        provider: ProviderLocation,
        /// QueryImage fields.
        fields: Value,
    },
    /// Download version `version` from `source` into the platform's store.
    Download {
        /// Where from.
        source: Source,
        /// The version.
        version: u32,
    },
    /// Stop the download under way.
    CancelDownload,
    /// Ask the user for consent to `version`.
    Consent {
        /// The version.
        version: u32,
        /// Its SoftwareVersionString.
        version_string: String,
    },
    /// Invoke ApplyUpdateRequest at `provider`.
    ApplyUpdate {
        /// The provider.
        provider: ProviderLocation,
        /// UpdateToken.
        token: Vec<u8>,
        /// NewVersion.
        version: u32,
    },
    /// Invoke NotifyUpdateApplied at `provider`, once, never retried.
    Notify {
        /// The provider.
        provider: ProviderLocation,
        /// UpdateToken.
        token: Vec<u8>,
        /// SoftwareVersion now running.
        version: u32,
    },
    /// The platform applies the stored image of `version`.
    Apply {
        /// The version.
        version: u32,
    },
    /// The platform drops its stored image.
    Discard,
}

/// What the node's platform does for the OTA Requestor: find providers on
/// the network, keep the image, check it beyond its digest, and run it.
pub trait Platform: Send {
    /// The address of a node on one of this node's fabrics, from
    /// operational discovery; `None` when it cannot be found now.
    fn resolve(&mut self, fabric_index: u8, node_id: u64) -> Option<std::net::SocketAddr> {
        let _ = (fabric_index, node_id);
        None
    }

    /// Where the image of `version` goes, and how many bytes of it are
    /// already stored: a download goes on from there. A store holding
    /// another version's bytes drops them first.
    fn store(&mut self, version: u32) -> std::io::Result<(Box<dyn crate::bdx::Sink>, u64)>;

    /// The image stored so far, from its first byte.
    fn stored(&mut self) -> std::io::Result<Box<dyn crate::bdx::Source>>;

    /// The platform's own checks of a stored image whose header, size and
    /// digest the node has checked: a signature, say. True by default.
    fn verify(&mut self, header: &crate::ota_image::ImageHeader) -> bool {
        let _ = header;
        true
    }

    /// Drops the stored image.
    fn discard(&mut self);

    /// Applies the stored image of `version`, typically by restarting into
    /// it; false when it cannot.
    fn apply(&mut self, version: u32) -> bool;

    /// Starts downloading `uri` (https or vendor-specific) into the store;
    /// false when it cannot. The platform reports through
    /// `Node::ota_download_progress` and `Node::ota_download_done`.
    fn fetch(&mut self, uri: &str, version: u32) -> bool {
        let _ = (uri, version);
        false
    }

    /// Stops the fetch under way.
    fn cancel_fetch(&mut self) {}

    /// Asks the user whether to update to `version`; the answer goes to
    /// `Node::ota_user_consent`.
    fn ask_consent(&mut self, version: u32, version_string: &str) {
        let _ = (version, version_string);
    }
}

/// A QueryImageResponse as the requestor reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryAnswer {
    /// Status.
    pub status: crate::clusters::ota_provider::QueryStatus,
    /// DelayedActionTime, seconds.
    pub delay_s: Option<u32>,
    /// ImageURI.
    pub uri: Option<String>,
    /// SoftwareVersion.
    pub version: Option<u32>,
    /// SoftwareVersionString.
    pub version_string: Option<String>,
    /// UpdateToken.
    pub token: Option<Vec<u8>>,
    /// UserConsentNeeded.
    pub consent_needed: bool,
    /// MetadataForRequestor.
    pub metadata: Option<Vec<u8>>,
}

impl QueryAnswer {
    /// From QueryImageResponse fields.
    pub fn from_fields(v: &Value) -> Option<Self> {
        Some(Self {
            status: crate::clusters::ota_provider::QueryStatus::from_u64(fields::uint(v, 0)?)?,
            delay_s: fields::uint(v, 1).map(|d| u32::try_from(d).unwrap_or(u32::MAX)),
            uri: fields::string(v, 2).map(str::to_owned),
            version: fields::uint(v, 3).and_then(|x| u32::try_from(x).ok()),
            version_string: fields::string(v, 4).map(str::to_owned),
            token: fields::bytes(v, 5).map(<[u8]>::to_vec),
            consent_needed: fields::boolean(v, 6).unwrap_or(false),
            metadata: fields::bytes(v, 7).map(<[u8]>::to_vec),
        })
    }
}

/// Why a download ended without an image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownloadFailure {
    /// Bytes downloaded in the failing transfer.
    pub bytes: u64,
    /// The image's whole size, when known.
    pub total: Option<u64>,
    /// Whether this transfer moved the download forward.
    pub progressed: bool,
    /// A platform-specific code, if any.
    pub platform_code: Option<i64>,
    /// Whether the image itself is bad (wrong header, digest or
    /// signature): no retry can help.
    pub bad_image: bool,
    /// Whether it ended because the peer went quiet for too long.
    pub timed_out: bool,
}

/// Parses an ImageURI of the bdx scheme (11.20.6.5.2): the Node ID and
/// the file designator, or `None` when the URI breaks the rules.
pub fn parse_bdx_uri(uri: &str) -> Option<(u64, Vec<u8>)> {
    if uri.len() < 24 {
        return None;
    }
    let rest = uri.strip_prefix("bdx://")?;
    let (host, path) = (rest.get(..16)?, rest.get(16..)?);
    if !host
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
    {
        return None;
    }
    let node = u64::from_str_radix(host, 16).ok()?;
    let designator = path.strip_prefix('/')?;
    if designator.is_empty() || designator.contains(['?', '#']) || !designator.bytes().all(uri_char)
    {
        return None;
    }
    Some((node, designator.as_bytes().to_vec()))
}

/// Characters a URI may hold (RFC 3986, unreserved, reserved and %).
fn uri_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=%".contains(&b)
}

#[derive(Clone, Debug, PartialEq)]
enum Step {
    Idle,
    Querying(ProviderLocation),
    Busy(ProviderLocation, Instant),
    Consent,
    BeforeDownload(Instant),
    Downloading,
    AskApply,
    AwaitApply(Instant),
    Proceeding(Instant),
    Applying,
    RollingBack,
}

#[derive(Clone, Debug)]
struct Announced {
    location: ProviderLocation,
    vendor_id: u16,
    metadata: Option<Vec<u8>>,
}

/// The requestor's state, kept in the node core.
pub struct Requestor {
    /// What it can do.
    pub config: Config,
    defaults: Vec<ProviderLocation>,
    announced: Vec<Announced>,
    update_possible: bool,
    state: UpdateState,
    progress: Option<u8>,
    step: Step,
    /// When each provider (fabric, Node ID) was last queried, and the
    /// earliest the next query to it may go.
    last_query: BTreeMap<(u8, u64), Instant>,
    hold: BTreeMap<(u8, u64), Instant>,
    /// When the next round of queries is due.
    next_round: Option<Instant>,
    /// Providers still to try in this round.
    round: Vec<ProviderLocation>,
    /// A provider that announced an update: queried first.
    preferred: Option<ProviderLocation>,
    update: Option<Update>,
    stalled: u32,
    apply_attempts: u32,
    apply_since: Option<Instant>,
    /// A non-standard image is running and standard ones are refused
    /// (11.20.5.2); cleared by a factory reset.
    override_standard: bool,
    /// The version that ran at the last start.
    last_version: Option<u32>,
    /// The version of the last update applied, kept from the start after
    /// it, for a later RollingBack (11.20.7.7.1).
    last_applied: Option<u32>,
    /// The version a rollback is about, while it runs.
    rollback_target: Option<u32>,
    requests: Vec<Request>,
    changes: Vec<u32>,
    events: Vec<(u32, Priority, Value)>,
    dirty: bool,
}

impl Requestor {
    /// A requestor in its factory state.
    pub fn new(config: Config) -> Self {
        Self {
            config,
            defaults: Vec::new(),
            announced: Vec::new(),
            update_possible: true,
            state: UpdateState::Idle,
            progress: None,
            step: Step::Idle,
            last_query: BTreeMap::new(),
            hold: BTreeMap::new(),
            next_round: None,
            round: Vec::new(),
            preferred: None,
            update: None,
            stalled: 0,
            apply_attempts: 0,
            apply_since: None,
            override_standard: false,
            last_version: None,
            last_applied: None,
            rollback_target: None,
            requests: Vec::new(),
            changes: Vec::new(),
            events: Vec::new(),
            dirty: false,
        }
    }

    // ----- reading ----------------------------------------------------------

    /// DefaultOTAProviders.
    pub fn default_providers(&self) -> &[ProviderLocation] {
        &self.defaults
    }

    /// UpdateState.
    pub fn state(&self) -> UpdateState {
        self.state
    }

    /// UpdateStateProgress.
    pub fn progress(&self) -> Option<u8> {
        self.progress
    }

    /// UpdatePossible.
    pub fn update_possible(&self) -> bool {
        self.update_possible
    }

    /// The update being worked on.
    pub fn update(&self) -> Option<&Update> {
        self.update.as_ref()
    }

    /// Whether standard images are refused (11.20.5.2).
    pub fn overridden(&self) -> bool {
        self.override_standard
    }

    /// Providers known from announcements: location, VendorID and
    /// MetadataForNode.
    pub fn announced(&self) -> Vec<(ProviderLocation, u16, Option<Vec<u8>>)> {
        self.announced
            .iter()
            .map(|a| (a.location, a.vendor_id, a.metadata.clone()))
            .collect()
    }

    /// What it wants done, in order.
    pub fn take_requests(&mut self) -> Vec<Request> {
        std::mem::take(&mut self.requests)
    }

    /// Attributes changed since the last call.
    pub fn take_changes(&mut self) -> Vec<u32> {
        std::mem::take(&mut self.changes)
    }

    /// Events since the last call: ID, priority, data.
    pub fn take_events(&mut self) -> Vec<(u32, Priority, Value)> {
        std::mem::take(&mut self.events)
    }

    /// Whether its persistent data changed since the last call.
    pub fn take_dirty(&mut self) -> bool {
        std::mem::replace(&mut self.dirty, false)
    }

    // ----- state ---------------------------------------------------------------

    fn change(&mut self, a: u32) {
        if !self.changes.contains(&a) {
            self.changes.push(a);
        }
    }

    fn set_progress(&mut self, p: Option<u8>) {
        if self.progress != p {
            self.progress = p;
            self.change(attr::UPDATE_STATE_PROGRESS);
        }
    }

    /// Moves to `new`, with a StateTransition event when it is a change
    /// (11.20.7.7.1).
    fn set_state(&mut self, new: UpdateState, reason: ChangeReason) {
        if self.state == new {
            return;
        }
        let previous = self.state;
        self.state = new;
        self.change(attr::UPDATE_STATE);
        if !matches!(new, UpdateState::Downloading) {
            self.set_progress(None);
        }
        let target = match new {
            UpdateState::Downloading | UpdateState::Applying | UpdateState::RollingBack => self
                .update
                .as_ref()
                .map(|u| u.version)
                .or(self.rollback_target)
                .map_or(Value::Null, |v| Value::Unsigned(v.into())),
            _ => Value::Null,
        };
        self.events.push((
            event::STATE_TRANSITION,
            Priority::Info,
            transition(previous, new, reason, target),
        ));
    }

    /// Sets UpdatePossible.
    pub fn set_update_possible(&mut self, possible: bool) {
        if self.update_possible != possible {
            self.update_possible = possible;
            self.change(attr::UPDATE_POSSIBLE);
        }
    }

    /// Refuses (or again takes) standard images, while a non-standard one
    /// runs (11.20.5.2).
    pub fn set_override(&mut self, on: bool) {
        if self.override_standard != on {
            self.override_standard = on;
            self.dirty = true;
        }
    }

    /// Every provider known, the preferred first, then the default
    /// providers, then those announced; each once.
    fn providers(&self) -> Vec<ProviderLocation> {
        let mut out: Vec<ProviderLocation> = Vec::new();
        let all = self
            .preferred
            .iter()
            .copied()
            .chain(self.defaults.iter().copied())
            .chain(self.announced.iter().map(|a| a.location));
        for p in all {
            if !out.iter().any(|o| o.key() == p.key()) {
                out.push(p);
            }
        }
        out
    }

    fn may_query(&self, p: &ProviderLocation, now: Instant) -> bool {
        self.hold.get(&p.key()).is_none_or(|h| *h <= now)
    }

    /// Holds a provider for at least two minutes after its last query, and
    /// for the whole of `delay` from now: a QueryImageResponse delay is a
    /// minimum the requestor may not shorten (11.20.6.5.2).
    fn hold_provider(&mut self, p: ProviderLocation, now: Instant, delay: Option<Duration>) {
        let mut until = self
            .last_query
            .get(&p.key())
            .map_or(now, |l| *l + MIN_QUERY_INTERVAL);
        if let Some(d) = delay {
            until = until.max(now + d);
        }
        self.hold.insert(p.key(), until);
    }

    // ----- the workflow --------------------------------------------------------

    /// When [`Self::tick`] next has something to do.
    pub fn next_due(&self) -> Option<Instant> {
        match &self.step {
            Step::Idle => {
                if !self.update_possible || self.providers().is_empty() {
                    return None;
                }
                let round = self.next_round?;
                // Waiting on a held provider when the round has begun.
                let held = self
                    .round
                    .iter()
                    .filter_map(|p| self.hold.get(&p.key()))
                    .min()
                    .copied();
                Some(match (self.round.is_empty(), held) {
                    (false, Some(h)) => round.max(h),
                    _ => round,
                })
            }
            Step::Busy(_, t)
            | Step::BeforeDownload(t)
            | Step::AwaitApply(t)
            | Step::Proceeding(t) => Some(*t),
            _ => None,
        }
    }

    /// Does what is due at `now`.
    pub fn tick(&mut self, now: Instant, id: &Identity) {
        match self.step.clone() {
            Step::Idle => {
                if !self.update_possible {
                    return;
                }
                if self.next_round.is_none() && !self.providers().is_empty() {
                    // No query yet since the start, or since a provider
                    // became known: one now.
                    self.next_round = Some(now);
                }
                if self.next_round.is_some_and(|t| t <= now) {
                    self.query_next(now, id);
                }
            }
            Step::Busy(p, t) if t <= now => self.query(p, now, id),
            Step::BeforeDownload(t) if t <= now => self.start_download(),
            Step::AwaitApply(t) if t <= now => self.ask_apply(now, id),
            Step::Proceeding(t) if t <= now => {
                if let Some(u) = &mut self.update {
                    u.applying = true;
                    let version = u.version;
                    self.dirty = true;
                    self.step = Step::Applying;
                    self.requests.push(Request::Apply { version });
                }
            }
            _ => {}
        }
    }

    /// Queries the next provider of the round that may be queried now.
    fn query_next(&mut self, now: Instant, id: &Identity) {
        if self.round.is_empty() {
            // After an UpdateAvailable or UrgentUpdateAvailable
            // announcement, that provider alone (11.20.7.4.1).
            self.round = match self.preferred.take() {
                Some(p) => vec![p],
                None => self.providers(),
            };
        }
        let Some(i) = self.round.iter().position(|p| self.may_query(p, now)) else {
            if self.round.is_empty() {
                self.end_round(now, ChangeReason::Success);
            }
            // Otherwise wait for a held provider.
            return;
        };
        let p = self.round.remove(i);
        self.query(p, now, id);
    }

    fn end_round(&mut self, now: Instant, reason: ChangeReason) {
        self.round.clear();
        self.step = Step::Idle;
        self.next_round = Some(now + self.config.query_interval.max(MIN_QUERY_INTERVAL));
        self.set_state(UpdateState::Idle, reason);
    }

    fn query(&mut self, p: ProviderLocation, now: Instant, id: &Identity) {
        self.last_query.insert(p.key(), now);
        self.hold_provider(p, now, None);
        self.step = Step::Querying(p);
        self.set_state(UpdateState::Querying, ChangeReason::Success);
        let mut protocols = vec![Element::anonymous(Value::Unsigned(0))];
        if self.config.https {
            protocols.push(Element::anonymous(Value::Unsigned(2)));
        }
        if self.config.vendor_specific {
            protocols.push(Element::anonymous(Value::Unsigned(3)));
        }
        let mut m = vec![
            ctx(0, Value::Unsigned(id.vendor_id.into())),
            ctx(1, Value::Unsigned(id.product_id.into())),
            ctx(2, Value::Unsigned(id.software_version.into())),
            ctx(3, Value::Array(protocols)),
            ctx(4, Value::Unsigned(id.hardware_version.into())),
        ];
        if let Some(l) = id.location.as_ref().filter(|l| l.len() == 2) {
            m.push(ctx(5, Value::Utf8(l.clone())));
        }
        m.push(ctx(6, Value::Bool(self.can_consent(id))));
        if let Some(md) = &self.config.metadata_for_provider {
            m.push(ctx(7, Value::Bytes(md.clone())));
        }
        self.requests.push(Request::Query {
            provider: p,
            fields: Value::Structure(m),
        });
    }

    fn can_consent(&self, id: &Identity) -> bool {
        // 11.20.3.4.1: not while LocalConfigDisabled is set.
        self.config.can_consent && !id.local_config_disabled
    }

    /// The answer to the query under way: `None` when none came, which
    /// counts as NotAvailable (11.20.3.2).
    pub fn query_answered(&mut self, now: Instant, answer: Option<QueryAnswer>, id: &Identity) {
        use crate::clusters::ota_provider::QueryStatus as S;
        let Step::Querying(p) = self.step.clone() else {
            return;
        };
        let delay = answer
            .as_ref()
            .and_then(|a| a.delay_s)
            .map(|s| Duration::from_secs(s.into()));
        match answer {
            Some(a) if a.status == S::UpdateAvailable => self.available(p, a, now, id),
            Some(a) if a.status == S::Busy => {
                self.hold_provider(p, now, delay);
                // With a verified image already stored, straight on to the
                // apply step (11.20.3.2, the first case after Busy).
                if self.update.as_ref().is_some_and(|u| u.downloaded) {
                    self.ask_apply(now, id);
                    return;
                }
                // Otherwise ask the same provider again, no sooner than
                // allowed.
                let until = self.hold[&p.key()];
                self.step = Step::Busy(p, until);
                self.set_state(UpdateState::DelayedOnQuery, ChangeReason::DelayByProvider);
            }
            Some(a) if a.status == S::NotAvailable => {
                self.hold_provider(p, now, delay);
                self.step = Step::Idle;
                self.after_unanswered(now, id, ChangeReason::Success);
            }
            _ => {
                // An error, no answer, or DownloadProtocolNotSupported.
                self.hold_provider(p, now, delay);
                self.step = Step::Idle;
                self.after_unanswered(now, id, ChangeReason::Failure);
            }
        }
    }

    /// No update from that provider: a stored image goes to the apply
    /// step; otherwise the next provider of the round, or the end of it.
    fn after_unanswered(&mut self, now: Instant, id: &Identity, reason: ChangeReason) {
        if self.update.as_ref().is_some_and(|u| u.downloaded) {
            self.ask_apply(now, id);
            return;
        }
        if self.round.iter().any(|p| self.may_query(p, now)) {
            self.query_next(now, id);
        } else {
            self.end_round(now, reason);
        }
    }

    fn available(&mut self, p: ProviderLocation, a: QueryAnswer, now: Instant, id: &Identity) {
        let (Some(version), Some(uri)) = (a.version, a.uri.clone()) else {
            self.step = Step::Idle;
            return self.end_round(now, ChangeReason::Failure);
        };
        let source = self.source_of(p, &uri);
        // Only a newer version, at a usable location, and no standard image
        // over a non-standard one (11.20.3.2, 11.20.5.2).
        if version <= id.software_version || source.is_none() || self.override_standard {
            self.step = Step::Idle;
            return self.end_round(now, ChangeReason::Success);
        }
        self.round.clear();
        self.preferred = None;
        let same = self.update.as_ref().is_some_and(|u| u.version == version);
        if same {
            let u = self.update.as_mut().expect("checked");
            u.provider = p;
            u.uri = uri;
            if a.token.is_some() {
                u.token = a.token.clone();
            }
        } else {
            if self.update.is_some() {
                self.requests.push(Request::Discard);
            }
            self.update = Some(Update {
                provider: p,
                token: a.token.clone(),
                version,
                version_string: a.version_string.clone().unwrap_or_default(),
                uri,
                downloaded: false,
                applying: false,
            });
            self.stalled = 0;
            self.apply_attempts = 0;
            self.apply_since = None;
        }
        self.dirty = true;
        if self.update.as_ref().is_some_and(|u| u.downloaded) {
            // Already stored and verified: straight to the apply step.
            return self.ask_apply(now, id);
        }
        // 11.20.6.5.2: UserConsentNeeded counts only after we said we can.
        if a.consent_needed && self.can_consent(id) {
            self.step = Step::Consent;
            self.set_state(UpdateState::DelayedOnUserConsent, ChangeReason::Success);
            self.requests.push(Request::Consent {
                version,
                version_string: a.version_string.unwrap_or_default(),
            });
            return;
        }
        self.wait_or_download(now, a.delay_s);
    }

    fn wait_or_download(&mut self, now: Instant, delay_s: Option<u32>) {
        match delay_s.filter(|d| *d > 0) {
            Some(d) => {
                // The whole delay: only ApplyUpdateResponse delays may be
                // taken as a day at most.
                let d = Duration::from_secs(d.into());
                self.step = Step::BeforeDownload(now + d);
                self.set_state(UpdateState::DelayedOnQuery, ChangeReason::DelayByProvider);
            }
            None => self.start_download(),
        }
    }

    fn source_of(&self, p: ProviderLocation, uri: &str) -> Option<Source> {
        if uri.starts_with("bdx:") {
            let (node, designator) = parse_bdx_uri(uri)?;
            // The download is from the provider itself (11.20.6.5.2).
            if node != p.node_id {
                return None;
            }
            return Some(Source::Bdx {
                fabric_index: p.fabric_index,
                node_id: node,
                designator,
            });
        }
        if uri.starts_with("https://") && self.config.https
            || !uri.starts_with("https:")
                && !uri.starts_with("http:")
                && self.config.vendor_specific
        {
            return Some(Source::Platform(uri.to_owned()));
        }
        None
    }

    /// The user's answer to [`Request::Consent`].
    pub fn consent(&mut self, now: Instant, granted: bool) {
        if self.step != Step::Consent {
            return;
        }
        if granted {
            self.wait_or_download(now, None);
        } else {
            self.requests.push(Request::Discard);
            self.update = None;
            self.dirty = true;
            self.end_round(now, ChangeReason::Failure);
        }
    }

    fn start_download(&mut self) {
        let Some(u) = &self.update else {
            self.step = Step::Idle;
            return;
        };
        let Some(source) = self.source_of(u.provider, &u.uri) else {
            self.step = Step::Idle;
            return;
        };
        let version = u.version;
        self.step = Step::Downloading;
        self.set_state(UpdateState::Downloading, ChangeReason::Success);
        // A retry goes on from where the last transfer left the progress.
        if self.progress.is_none() {
            self.set_progress(Some(0));
        }
        self.requests.push(Request::Download { source, version });
    }

    /// How far the download is: `moved` of `total` bytes. The progress
    /// attribute moves in steps of five percent, so as not to report
    /// every block.
    pub fn download_progress(&mut self, moved: u64, total: Option<u64>) {
        if self.step != Step::Downloading {
            return;
        }
        let Some(total) = total.filter(|t| *t > 0) else {
            return;
        };
        let pct = (moved.min(total) * 100 / total) as u8;
        let shown = self.progress.unwrap_or(0);
        if pct >= shown.saturating_add(5) || pct == 100 && shown != 100 {
            self.set_progress(Some(pct - pct % 5));
        }
    }

    /// The download ended: the image is stored and verified, or not.
    pub fn download_finished(
        &mut self,
        now: Instant,
        outcome: Result<(), DownloadFailure>,
        id: &Identity,
    ) {
        if self.step != Step::Downloading {
            return;
        }
        let Some(version) = self.update.as_ref().map(|u| u.version) else {
            return;
        };
        match outcome {
            Ok(()) => {
                self.set_progress(Some(100));
                if let Some(u) = &mut self.update {
                    u.downloaded = true;
                }
                self.stalled = 0;
                self.dirty = true;
                self.ask_apply(now, id);
            }
            Err(f) => {
                let pct = f.total.filter(|t| *t > 0).map(|t| {
                    let p = (f.bytes.min(t) as u128 * 100 + u128::from(t) / 2) / u128::from(t);
                    Value::Unsigned(p as u64)
                });
                self.events.push((
                    event::DOWNLOAD_ERROR,
                    Priority::Info,
                    Value::Structure(vec![
                        ctx(0, Value::Unsigned(version.into())),
                        ctx(1, Value::Unsigned(f.bytes)),
                        ctx(2, pct.unwrap_or(Value::Null)),
                        ctx(3, f.platform_code.map_or(Value::Null, Value::Signed)),
                    ]),
                ));
                if f.progressed {
                    self.stalled = 0;
                } else {
                    self.stalled += 1;
                }
                if f.bad_image || self.stalled >= MAX_STALLED_TRANSFERS {
                    // 11.20.3.5: give the whole update up, and query again
                    // at the next scheduled time.
                    let reason = if f.timed_out {
                        ChangeReason::TimeOut
                    } else {
                        ChangeReason::Failure
                    };
                    self.reset(now, reason);
                } else {
                    self.start_download();
                }
            }
        }
    }

    /// Forgets the update and its image, back to Idle.
    fn reset(&mut self, now: Instant, reason: ChangeReason) {
        self.requests.push(Request::Discard);
        self.update = None;
        self.stalled = 0;
        self.apply_attempts = 0;
        self.apply_since = None;
        self.dirty = true;
        self.end_round(now, reason);
    }

    fn ask_apply(&mut self, now: Instant, id: &Identity) {
        let Some(u) = &self.update else {
            return;
        };
        let p = u.provider;
        // 11.20.3.6.1: a lost token is replaced by the Node ID.
        let token = u.token.clone().unwrap_or_else(|| {
            id.node_ids
                .get(&p.fabric_index)
                .copied()
                .unwrap_or(0)
                .to_be_bytes()
                .to_vec()
        });
        let version = u.version;
        self.apply_since.get_or_insert(now);
        self.step = Step::AskApply;
        self.set_state(UpdateState::Applying, ChangeReason::Success);
        self.requests.push(Request::ApplyUpdate {
            provider: p,
            token,
            version,
        });
    }

    /// The answer to ApplyUpdateRequest: the action and its delay, or
    /// `None` when none came.
    pub fn apply_answered(
        &mut self,
        now: Instant,
        answer: Option<(crate::clusters::ota_provider::ApplyAction, u32)>,
        id: &Identity,
    ) {
        use crate::clusters::ota_provider::ApplyAction as A;
        if self.step != Step::AskApply {
            return;
        }
        match answer {
            Some((A::Proceed, d)) => {
                let d = Duration::from_secs(d.into()).min(MAX_PROVIDER_DELAY);
                self.step = Step::Proceeding(now + d);
                self.tick(now, id);
            }
            Some((A::AwaitNextAction, d)) => {
                let d = Duration::from_secs(d.into()).clamp(MIN_APPLY_DELAY, MAX_PROVIDER_DELAY);
                self.step = Step::AwaitApply(now + d);
                self.set_state(UpdateState::DelayedOnApply, ChangeReason::DelayByProvider);
            }
            Some((A::Discontinue, _)) => {
                // The provider rescinds the image it gave.
                self.reset(now, ChangeReason::Failure);
            }
            None => {
                self.apply_attempts += 1;
                let long = self
                    .apply_since
                    .is_some_and(|s| now.saturating_duration_since(s) > MAX_PROVIDER_DELAY);
                if self.apply_attempts >= MAX_APPLY_ATTEMPTS || long {
                    // The last resort of 11.20.3.6.2: the image is
                    // verified, so it is applied.
                    self.step = Step::Proceeding(now);
                    self.tick(now, id);
                } else {
                    // Back to querying (11.20.3.6.2), as soon as allowed.
                    self.step = Step::Idle;
                    self.round.clear();
                    self.next_round = Some(now);
                    self.set_state(UpdateState::Idle, ChangeReason::Failure);
                }
            }
        }
    }

    /// The platform could not apply the image.
    pub fn apply_failed(&mut self, now: Instant) {
        if self.step == Step::Applying {
            self.reset(now, ChangeReason::Failure);
        }
    }

    /// The platform is going back to the previous version, away from the
    /// update being applied, or the last one applied, or else the version
    /// `running` now: the event names that version (11.20.7.7.1).
    pub fn rolling_back(&mut self, running: u32) {
        self.rollback_target = Some(
            self.update
                .as_ref()
                .map(|u| u.version)
                .or(self.last_applied)
                .unwrap_or(running),
        );
        self.step = Step::RollingBack;
        self.set_state(UpdateState::RollingBack, ChangeReason::Failure);
    }

    /// The platform is back on the previous version.
    pub fn rolled_back(&mut self, now: Instant) {
        if self.step == Step::RollingBack {
            self.rollback_target = None;
            self.last_applied = None;
            self.reset(now, ChangeReason::Failure);
        }
    }

    /// The node started, running `id.software_version`: VersionApplied
    /// when it is a new version, and NotifyUpdateApplied to the provider
    /// of the update that brought it (11.20.3.6.2, 11.20.7.7.2). Whether
    /// the start completed an update this node applied.
    pub fn started(&mut self, id: &Identity) -> bool {
        let now_version = id.software_version;
        let changed = self.last_version.is_some_and(|v| v != now_version);
        if changed {
            self.events.push((
                event::VERSION_APPLIED,
                Priority::Critical,
                Value::Structure(vec![
                    ctx(0, Value::Unsigned(now_version.into())),
                    ctx(1, Value::Unsigned(id.product_id.into())),
                ]),
            ));
        }
        if self.last_version != Some(now_version) {
            self.last_version = Some(now_version);
            self.dirty = true;
        }
        let mut completed = false;
        match self.update.take() {
            Some(u) if u.applying => {
                self.last_applied = Some(u.version);
                if u.version == now_version {
                    completed = true;
                    let token = u.token.unwrap_or_else(|| self.lost_token(&u.provider, id));
                    self.requests.push(Request::Notify {
                        provider: u.provider,
                        token,
                        version: now_version,
                    });
                    self.state = UpdateState::Unknown;
                    self.set_state(UpdateState::Idle, ChangeReason::Success);
                } else {
                    self.state = UpdateState::Unknown;
                    self.set_state(UpdateState::Idle, ChangeReason::Failure);
                }
                self.requests.push(Request::Discard);
                self.dirty = true;
            }
            Some(u) => {
                // An update still to finish: a stored image goes to the
                // apply step at the first query; a partial one is resumed.
                self.update = Some(u);
            }
            None if changed => {
                // Updated by other means: the default provider learns of
                // it too, with the Node ID for a token.
                if let Some(p) = self.defaults.first().copied() {
                    let token = self.lost_token(&p, id);
                    self.requests.push(Request::Notify {
                        provider: p,
                        token,
                        version: now_version,
                    });
                }
            }
            None => {}
        }
        completed
    }

    fn lost_token(&self, p: &ProviderLocation, id: &Identity) -> Vec<u8> {
        id.node_ids
            .get(&p.fabric_index)
            .copied()
            .unwrap_or(0)
            .to_be_bytes()
            .to_vec()
    }

    /// AnnounceOTAProvider from `fabric`; `jitter` is a random delay of 1
    /// to 600 seconds for an urgent one (11.20.7.4.1).
    pub fn announce(
        &mut self,
        now: Instant,
        location: ProviderLocation,
        vendor_id: u16,
        reason: AnnouncementReason,
        metadata: Option<Vec<u8>>,
        jitter: Duration,
    ) {
        // Announcements never touch DefaultOTAProviders (11.20.7.5.1).
        let entry = Announced {
            location,
            vendor_id,
            metadata,
        };
        match self
            .announced
            .iter()
            .position(|a| a.location.key() == location.key())
        {
            Some(i) => self.announced[i] = entry,
            None if self.announced.len() < MAX_ANNOUNCED => self.announced.push(entry),
            // A full list: the announcement is ignored.
            None => return,
        }
        match reason {
            AnnouncementReason::SimpleAnnouncement => {}
            AnnouncementReason::UpdateAvailable => self.preferred = Some(location),
            AnnouncementReason::UrgentUpdateAvailable => {
                self.preferred = Some(location);
                if self.step == Step::Idle {
                    let at = now + jitter;
                    self.round.clear();
                    self.next_round = Some(self.next_round.map_or(at, |t| t.min(at)));
                }
            }
        }
    }

    /// Replaces the accessing fabric's DefaultOTAProviders entries.
    fn write_defaults(&mut self, fabric: u8, new: Vec<ProviderLocation>) -> Result<(), Status> {
        // 11.20.7.5.1: one entry per fabric at most.
        if new.len() > 1 {
            return Err(Status::CONSTRAINT_ERROR);
        }
        let had = !self.providers().is_empty();
        self.defaults.retain(|d| d.fabric_index != fabric);
        self.defaults.extend(new);
        self.defaults_changed(had);
        Ok(())
    }

    fn append_default(&mut self, entry: ProviderLocation) -> Result<(), Status> {
        if self
            .defaults
            .iter()
            .any(|d| d.fabric_index == entry.fabric_index)
        {
            return Err(Status::CONSTRAINT_ERROR);
        }
        let had = !self.providers().is_empty();
        self.defaults.push(entry);
        self.defaults_changed(had);
        Ok(())
    }

    fn defaults_changed(&mut self, had: bool) {
        self.dirty = true;
        // The first provider known is queried at the next tick, so that
        // the first query follows commissioning closely (11.20.3.1).
        if !had && self.step == Step::Idle {
            self.next_round = None;
        }
    }

    fn take_change(&mut self, a: u32) -> bool {
        let had = self.changes.contains(&a);
        self.changes.retain(|c| *c != a);
        had
    }

    /// A fabric is gone: its providers too.
    pub fn fabric_removed(&mut self, fabric: u8) {
        let before = self.defaults.len();
        self.defaults.retain(|d| d.fabric_index != fabric);
        if self.defaults.len() != before {
            self.dirty = true;
            self.change(attr::DEFAULT_OTA_PROVIDERS);
        }
        self.announced.retain(|a| a.location.fabric_index != fabric);
        self.round.retain(|p| p.fabric_index != fabric);
        self.hold.retain(|(f, _), _| *f != fabric);
        self.last_query.retain(|(f, _), _| *f != fabric);
        if self.preferred.is_some_and(|p| p.fabric_index == fabric) {
            self.preferred = None;
        }
    }

    /// A factory reset: the providers and the override go (11.20.5.2).
    pub fn factory_reset(&mut self) {
        let last = self.last_version;
        let config = self.config.clone();
        *self = Self::new(config);
        self.last_version = last;
        self.dirty = true;
    }

    // ----- persistence -------------------------------------------------------------

    /// The persistent data as TLV.
    pub fn to_value(&self) -> Value {
        let defaults = self
            .defaults
            .iter()
            .map(|d| Element::anonymous(d.to_value()))
            .collect();
        let mut m = vec![
            ctx(0, Value::Array(defaults)),
            ctx(1, Value::Bool(self.override_standard)),
        ];
        if let Some(v) = self.last_version {
            m.push(ctx(2, Value::Unsigned(v.into())));
        }
        if let Some(u) = &self.update {
            let mut um = vec![
                ctx(0, Value::Unsigned(u.provider.fabric_index.into())),
                ctx(1, Value::Unsigned(u.provider.node_id)),
                ctx(2, Value::Unsigned(u.provider.endpoint.into())),
                ctx(4, Value::Unsigned(u.version.into())),
                ctx(5, Value::Utf8(u.version_string.clone())),
                ctx(6, Value::Utf8(u.uri.clone())),
                ctx(7, Value::Bool(u.downloaded)),
                ctx(8, Value::Bool(u.applying)),
            ];
            if let Some(t) = &u.token {
                um.push(ctx(3, Value::Bytes(t.clone())));
            }
            m.push(ctx(3, Value::Structure(um)));
        }
        Value::Structure(m)
    }

    /// Restores [`Self::to_value`]; what does not read is left out.
    pub fn restore(&mut self, v: &Value) {
        if let Some(Value::Array(items)) = fields::get(v, 0) {
            self.defaults = items
                .iter()
                .filter_map(|e| {
                    let f = weft_im::model::fabric::associated(&e.value)?;
                    ProviderLocation::from_value(&e.value, f).ok()
                })
                .collect();
        }
        self.override_standard = fields::boolean(v, 1).unwrap_or(false);
        self.last_version = fields::uint(v, 2).and_then(|x| u32::try_from(x).ok());
        self.update = fields::get(v, 3).and_then(|u| {
            Some(Update {
                provider: ProviderLocation {
                    fabric_index: u8::try_from(fields::uint(u, 0)?).ok()?,
                    node_id: fields::uint(u, 1)?,
                    endpoint: u16::try_from(fields::uint(u, 2)?).ok()?,
                },
                token: fields::bytes(u, 3).map(<[u8]>::to_vec),
                version: u32::try_from(fields::uint(u, 4)?).ok()?,
                version_string: fields::string(u, 5)?.to_owned(),
                uri: fields::string(u, 6)?.to_owned(),
                downloaded: fields::boolean(u, 7)?,
                applying: fields::boolean(u, 8)?,
            })
        });
    }
}

/// StateTransition event data.
fn transition(
    previous: UpdateState,
    new: UpdateState,
    reason: ChangeReason,
    target: Value,
) -> Value {
    Value::Structure(vec![
        ctx(0, Value::Unsigned(previous as u64)),
        ctx(1, Value::Unsigned(new as u64)),
        ctx(2, Value::Unsigned(reason as u64)),
        ctx(3, target),
    ])
}

// ----- the server --------------------------------------------------------------

/// An AnnounceOTAProvider the runtime still has to hand to the requestor
/// (it supplies the random jitter).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Announcement {
    /// The provider.
    pub location: ProviderLocation,
    /// VendorID.
    pub vendor_id: u16,
    /// AnnouncementReason.
    pub reason: AnnouncementReason,
    /// MetadataForNode.
    pub metadata: Option<Vec<u8>>,
}

/// The OTA Software Update Requestor server.
pub struct OtaRequestor {
    core: Shared,
}

impl OtaRequestor {
    /// A server over the node core.
    pub fn new(core: Shared) -> Self {
        Self { core }
    }
}

impl ClusterServer for OtaRequestor {
    fn read(&self, _req: &ImRequest<'_>, attribute: u32) -> Result<Value, Status> {
        let c = lock(&self.core);
        let r = c
            .ota_requestor
            .as_ref()
            .ok_or(Status::UNSUPPORTED_CLUSTER)?;
        Ok(match attribute {
            attr::DEFAULT_OTA_PROVIDERS => Value::Array(
                r.defaults
                    .iter()
                    .map(|d| Element::anonymous(d.to_value()))
                    .collect(),
            ),
            attr::UPDATE_POSSIBLE => Value::Bool(r.update_possible),
            attr::UPDATE_STATE => Value::Unsigned(r.state as u64),
            attr::UPDATE_STATE_PROGRESS => r
                .progress
                .map_or(Value::Null, |p| Value::Unsigned(p.into())),
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    fn write(
        &mut self,
        req: &mut ImRequest<'_>,
        attribute: u32,
        op: WriteOp,
    ) -> Result<(), StatusIB> {
        if attribute != attr::DEFAULT_OTA_PROVIDERS {
            return Err(StatusIB::new(Status::UNSUPPORTED_WRITE));
        }
        let fabric = req
            .accessing()
            .fabric()
            .ok_or(StatusIB::new(Status::UNSUPPORTED_ACCESS))?;
        let mut c = lock(&self.core);
        let r = c
            .ota_requestor
            .as_mut()
            .ok_or(StatusIB::new(Status::UNSUPPORTED_CLUSTER))?;
        let result = match op {
            WriteOp::Replace(Value::Array(items)) => items
                .iter()
                .map(|e| ProviderLocation::from_value(&e.value, fabric))
                .collect::<Result<Vec<_>, _>>()
                .and_then(|new| r.write_defaults(fabric, new)),
            WriteOp::Append(v) => {
                ProviderLocation::from_value(&v, fabric).and_then(|e| r.append_default(e))
            }
            WriteOp::Replace(_) => Err(Status::INVALID_DATA_TYPE),
        };
        if r.take_dirty() {
            c.push_persist();
        }
        result.map_err(StatusIB::new)
    }

    fn invoke(&mut self, req: &mut ImRequest<'_>, command: u32, fv: &Value) -> Invoked {
        if command != cmd::ANNOUNCE_OTA_PROVIDER {
            return Invoked::Status(StatusIB::new(Status::UNSUPPORTED_COMMAND));
        }
        // 11.20.7.6.1: scoped to the accessing fabric, none without one.
        let Some(fabric) = req.accessing().fabric() else {
            return Invoked::Status(StatusIB::new(Status::UNSUPPORTED_ACCESS));
        };
        let (Some(node), Some(vendor), Some(reason), Some(endpoint)) = (
            fields::uint(fv, 0),
            fields::uint(fv, 1).and_then(|v| u16::try_from(v).ok()),
            fields::uint(fv, 2).and_then(AnnouncementReason::from_u64),
            fields::uint(fv, 4).and_then(|v| u16::try_from(v).ok()),
        ) else {
            return Invoked::Status(StatusIB::new(Status::INVALID_COMMAND));
        };
        let a = Announcement {
            location: ProviderLocation {
                fabric_index: fabric,
                node_id: node,
                endpoint,
            },
            vendor_id: vendor,
            reason,
            metadata: fields::bytes(fv, 3).map(<[u8]>::to_vec),
        };
        lock(&self.core).ota_announcements.push(a);
        // Taken or ignored, the answer is SUCCESS (11.20.7.6.1).
        Invoked::Status(StatusIB::new(Status::SUCCESS))
    }

    fn remove_fabric(&mut self, fabric: u8) -> Vec<u32> {
        let mut c = lock(&self.core);
        let Some(r) = c.ota_requestor.as_mut() else {
            return Vec::new();
        };
        r.fabric_removed(fabric);
        if r.take_dirty() {
            c.push_persist();
        }
        let Some(r) = c.ota_requestor.as_mut() else {
            return Vec::new();
        };
        if r.take_change(attr::DEFAULT_OTA_PROVIDERS) {
            vec![attr::DEFAULT_OTA_PROVIDERS]
        } else {
            Vec::new()
        }
    }
}
