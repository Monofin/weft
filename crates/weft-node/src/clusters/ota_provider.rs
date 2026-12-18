//! OTA Software Update Provider (Core 11.20.6) on the root endpoint: the
//! node answers other nodes' queries for newer software, serves the
//! images over BDX (11.22), and says when an update may be applied.
//!
//! The application keeps the images on offer ([`OfferedImage`], set with
//! [`crate::runtime::Node::ota_offer`]); a local copy is served over BDX
//! from [`ImageFile`], and an image the application has to fetch first is
//! handled through [`ProviderPolicy::prepare`]. User consent and the
//! moment an update is applied are the application's choice too, through
//! [`ProviderPolicy`]. The node picks the image (11.20.3.3) and the
//! download location, and builds the answers.

use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;
use std::time::Instant;

use weft_im::engine::model::{ClusterServer, Invoked, Request};
use weft_im::model::cluster::{Classification, ClusterDef, CommandDef, Privilege, Response};
use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind, t};
use weft_im::{Status, StatusIB};
use weft_tlv::{Element, Tag, Value};

use super::{Shared, enum8, ev, f, lock, octstr, string};
use crate::bdx::Source;
use crate::fields;
use crate::ota_image::ImageHeader;

/// Cluster ID.
pub const ID: u32 = 0x0029;
/// ClusterRevision (11.20.6.1).
pub const REVISION: u16 = 1;
/// The endpoint the node serves the cluster on.
pub const ENDPOINT: u16 = 0;
/// The longest ImageURI (11.20.6.5.2).
pub const MAX_URI: usize = 256;
/// The longest delay AwaitNextAction may add up to (11.20.3.6.2): a day.
pub const MAX_APPLY_DELAY_S: u32 = 86_400;

/// Command IDs (11.20.6.5).
pub mod cmd {
    #![allow(missing_docs)]
    pub const QUERY_IMAGE: u32 = 0x00;
    pub const QUERY_IMAGE_RESPONSE: u32 = 0x01;
    pub const APPLY_UPDATE_REQUEST: u32 = 0x02;
    pub const APPLY_UPDATE_RESPONSE: u32 = 0x03;
    pub const NOTIFY_UPDATE_APPLIED: u32 = 0x04;
}

/// StatusEnum (11.20.6.4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryStatus {
    /// UpdateAvailable.
    UpdateAvailable = 0,
    /// Busy.
    Busy = 1,
    /// NotAvailable.
    NotAvailable = 2,
    /// DownloadProtocolNotSupported.
    DownloadProtocolNotSupported = 3,
}

impl QueryStatus {
    /// The value from its number.
    pub fn from_u64(v: u64) -> Option<Self> {
        Some(match v {
            0 => Self::UpdateAvailable,
            1 => Self::Busy,
            2 => Self::NotAvailable,
            3 => Self::DownloadProtocolNotSupported,
            _ => return None,
        })
    }
}

/// ApplyUpdateActionEnum (11.20.6.4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyAction {
    /// Proceed.
    Proceed = 0,
    /// AwaitNextAction.
    AwaitNextAction = 1,
    /// Discontinue.
    Discontinue = 2,
}

impl ApplyAction {
    /// The value from its number.
    pub fn from_u64(v: u64) -> Option<Self> {
        Some(match v {
            0 => Self::Proceed,
            1 => Self::AwaitNextAction,
            2 => Self::Discontinue,
            _ => return None,
        })
    }
}

/// DownloadProtocolEnum (11.20.6.4.3). BDXAsynchronous is provisional:
/// the node never offers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DownloadProtocol {
    /// BDXSynchronous.
    BdxSynchronous = 0,
    /// BDXAsynchronous.
    BdxAsynchronous = 1,
    /// HTTPS.
    Https = 2,
    /// VendorSpecific.
    VendorSpecific = 3,
}

impl DownloadProtocol {
    /// The value from its number.
    pub fn from_u64(v: u64) -> Option<Self> {
        Some(match v {
            0 => Self::BdxSynchronous,
            1 => Self::BdxAsynchronous,
            2 => Self::Https,
            3 => Self::VendorSpecific,
            _ => return None,
        })
    }
}

static STATUS_VALUES: [EnumValue; 4] = [
    ev(0, "UpdateAvailable", "M"),
    ev(1, "Busy", "M"),
    ev(2, "NotAvailable", "M"),
    ev(3, "DownloadProtocolNotSupported", "M"),
];
static STATUS: DataType = enum8(&STATUS_VALUES);
static ACTION_VALUES: [EnumValue; 3] = [
    ev(0, "Proceed", "M"),
    ev(1, "AwaitNextAction", "M"),
    ev(2, "Discontinue", "M"),
];
static ACTION: DataType = enum8(&ACTION_VALUES);
static PROTOCOL_VALUES: [EnumValue; 4] = [
    ev(0, "BDXSynchronous", "M"),
    ev(1, "BDXAsynchronous", "O"),
    ev(2, "HTTPS", "O"),
    ev(3, "VendorSpecific", "O"),
];
/// DownloadProtocolEnum (11.20.6.4.3).
pub static PROTOCOL: DataType = enum8(&PROTOCOL_VALUES);
static PROTOCOLS: DataType = DataType {
    kind: Kind::List(&PROTOCOL),
    nullable: false,
    constraint: Constraint::Max(8),
};
static LOCATION: DataType = DataType {
    kind: Kind::String(None),
    nullable: false,
    constraint: Constraint::Exact(2),
};
static METADATA: DataType = octstr(Constraint::Max(512));
static TOKEN: DataType = octstr(Constraint::Range(8, 32));
static URI: DataType = string(MAX_URI as i128);
static VERSION_STRING: DataType = DataType {
    kind: Kind::String(None),
    nullable: false,
    constraint: Constraint::Range(1, 64),
};

static QUERY_FIELDS: [Field; 8] = [
    f(0, "VendorID", &t::VENDOR_ID, "M"),
    f(1, "ProductID", &t::UINT16, "M"),
    f(2, "SoftwareVersion", &t::UINT32, "M"),
    f(3, "ProtocolsSupported", &PROTOCOLS, "M"),
    f(4, "HardwareVersion", &t::UINT16, "O"),
    f(5, "Location", &LOCATION, "O"),
    f(6, "RequestorCanConsent", &t::BOOL, "O"),
    f(7, "MetadataForProvider", &METADATA, "O"),
];
static QUERY_RESPONSE_FIELDS: [Field; 8] = [
    f(0, "Status", &STATUS, "M"),
    f(1, "DelayedActionTime", &t::UINT32, "O"),
    f(2, "ImageURI", &URI, "O"),
    f(3, "SoftwareVersion", &t::UINT32, "O"),
    f(4, "SoftwareVersionString", &VERSION_STRING, "O"),
    f(5, "UpdateToken", &TOKEN, "O"),
    f(6, "UserConsentNeeded", &t::BOOL, "O"),
    f(7, "MetadataForRequestor", &METADATA, "O"),
];
static APPLY_FIELDS: [Field; 2] = [
    f(0, "UpdateToken", &TOKEN, "M"),
    f(1, "NewVersion", &t::UINT32, "M"),
];
static APPLY_RESPONSE_FIELDS: [Field; 2] = [
    f(0, "Action", &ACTION, "M"),
    f(1, "DelayedActionTime", &t::UINT32, "M"),
];
static NOTIFY_FIELDS: [Field; 2] = [
    f(0, "UpdateToken", &TOKEN, "M"),
    f(1, "SoftwareVersion", &t::UINT32, "M"),
];

static COMMANDS: [CommandDef; 5] = [
    CommandDef::request(
        cmd::QUERY_IMAGE,
        "QueryImage",
        Response::Command(cmd::QUERY_IMAGE_RESPONSE),
        &QUERY_FIELDS,
        "M",
    )
    .privilege(Privilege::Operate),
    CommandDef::response(
        cmd::QUERY_IMAGE_RESPONSE,
        "QueryImageResponse",
        &QUERY_RESPONSE_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::APPLY_UPDATE_REQUEST,
        "ApplyUpdateRequest",
        Response::Command(cmd::APPLY_UPDATE_RESPONSE),
        &APPLY_FIELDS,
        "M",
    )
    .privilege(Privilege::Operate),
    CommandDef::response(
        cmd::APPLY_UPDATE_RESPONSE,
        "ApplyUpdateResponse",
        &APPLY_RESPONSE_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::NOTIFY_UPDATE_APPLIED,
        "NotifyUpdateApplied",
        Response::Status,
        &NOTIFY_FIELDS,
        "M",
    )
    .privilege(Privilege::Operate),
];

/// The cluster definition (11.20.6).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "OTASoftwareUpdateProvider",
    revision: REVISION,
    classification: Classification::Utility,
    quality: 0,
    features: &[],
    attributes: &[],
    commands: &COMMANDS,
    events: &[],
};

// ----- the images -------------------------------------------------------

/// The bytes of an image file the node can serve over BDX.
pub trait ImageFile: Send + Sync {
    /// The file's length in bytes.
    fn len(&self) -> u64;

    /// Whether the file is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The file's bytes from `offset` on.
    fn open(&self, offset: u64) -> io::Result<Box<dyn Source>>;
}

/// An image file in memory.
#[derive(Clone, Debug)]
pub struct MemoryImage(pub Arc<Vec<u8>>);

impl ImageFile for MemoryImage {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }

    fn open(&self, offset: u64) -> io::Result<Box<dyn Source>> {
        Ok(Box::new(crate::bdx::Bytes::from_offset(
            self.0.as_ref().clone(),
            offset,
        )))
    }
}

/// A Software Image the node offers to OTA Requestors.
#[derive(Clone)]
pub struct OfferedImage {
    /// The image's header (11.21.2.4): which vendor, product and versions
    /// it is for, and its version.
    pub header: ImageHeader,
    /// A local copy, served over BDX as it is.
    pub file: Option<Arc<dyn ImageFile>>,
    /// Where the image is on an HTTPS server, for requestors that
    /// download over HTTPS, and for the application to fetch from.
    pub https_uri: Option<String>,
    /// A vendor-specific URI, for requestors that support VendorSpecific
    /// downloads of this product.
    pub vendor_uri: Option<String>,
    /// The hardware versions the image is for, inclusive; any when none.
    pub hardware_versions: Option<(u16, u16)>,
    /// The locations (two-letter codes) the image is for; any when empty.
    pub locations: Vec<String>,
    /// MetadataForRequestor to send with this image, for requestors known
    /// to use it.
    pub metadata_for_requestor: Option<Vec<u8>>,
}

impl OfferedImage {
    /// An image served from a local copy, its header read from the file.
    /// The whole file is checked first: sizes and digest (11.21.2.4), so
    /// that no requestor is offered an image that cannot verify.
    pub fn local(file: Arc<dyn ImageFile>) -> io::Result<Self> {
        let mut src = file.open(0)?;
        let mut reader = crate::ota_image::Reader::new();
        let bad = |e: crate::ota_image::ImageError| {
            io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}"))
        };
        loop {
            let more = src.read(4096)?;
            if more.is_empty() {
                break;
            }
            reader.feed(&more).map_err(bad)?;
        }
        let header = reader.finish().map_err(bad)?;
        Ok(Self {
            header,
            file: Some(file),
            https_uri: None,
            vendor_uri: None,
            hardware_versions: None,
            locations: Vec::new(),
            metadata_for_requestor: None,
        })
    }

    /// The BDX file designator the node serves this image under: what
    /// the header says it is, in URI-safe characters.
    pub fn designator(&self) -> String {
        let h = &self.header;
        format!(
            "ota-{:04X}-{:04X}-{:08X}.bin",
            h.vendor_id, h.product_id, h.software_version
        )
    }
}

/// A QueryImage as the application's policy sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query {
    /// The requestor's fabric.
    pub fabric_index: u8,
    /// The requestor's Node ID; 0 when it did not come over CASE.
    pub node_id: u64,
    /// VendorID.
    pub vendor_id: u16,
    /// ProductID.
    pub product_id: u16,
    /// SoftwareVersion.
    pub software_version: u32,
    /// ProtocolsSupported.
    pub protocols: Vec<DownloadProtocol>,
    /// HardwareVersion.
    pub hardware_version: Option<u16>,
    /// Location.
    pub location: Option<String>,
    /// RequestorCanConsent.
    pub requestor_can_consent: bool,
    /// MetadataForProvider. It never decides whether an update is
    /// available (11.20.6.5.1.8).
    pub metadata: Option<Vec<u8>>,
}

/// What the user said about an update (11.20.3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Consent {
    /// Consent is given: the update is offered.
    Granted,
    /// Consent is given, and the requestor waits this many seconds
    /// before downloading.
    GrantedAfter(u32),
    /// The requestor asks its own user (UserConsentNeeded), when it said
    /// it can; otherwise as [`Consent::Denied`].
    Delegate,
    /// Consent is being asked for: the requestor is told Busy and to come
    /// back in this many seconds.
    Pending(u32),
    /// No consent: no update is offered.
    Denied,
}

/// How an image without a local copy can reach a BDX requestor.
#[derive(Clone)]
pub enum Prepare {
    /// The application is fetching it: the requestor comes back in this
    /// many seconds (Busy).
    Fetching(u32),
    /// The application serves it as it fetches it (synchronous proxying).
    /// `ranges`: the remote server takes range requests.
    Proxy {
        /// The bytes as they arrive.
        file: Arc<dyn ImageFile>,
        /// Whether the remote server takes range requests.
        ranges: bool,
    },
    /// It cannot be had over BDX.
    Unavailable,
}

/// An ApplyUpdateRequest as the application's policy sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyRequest {
    /// The requestor's fabric.
    pub fabric_index: u8,
    /// The requestor's Node ID; 0 when it did not come over CASE.
    pub node_id: u64,
    /// UpdateToken.
    pub token: Vec<u8>,
    /// NewVersion.
    pub new_version: u32,
    /// Whether the node gave out this token. An unknown one is no reason
    /// to deny or delay (11.20.3.6.1).
    pub known_token: bool,
    /// Seconds since the first ApplyUpdateRequest with this token.
    pub waited_s: u32,
}

/// The application's say in the provider's answers. Every method has a
/// default: consent given, nothing to fetch, apply at once.
pub trait ProviderPolicy: Send {
    /// Whether the user consents to `image` going to the requestor of
    /// `query` (11.20.3.4).
    fn consent(&mut self, query: &Query, image: &ImageHeader) -> Consent {
        let _ = (query, image);
        Consent::Granted
    }

    /// An image with no local copy, for a requestor that downloads over
    /// BDX: how it can be served.
    fn prepare(&mut self, image: &OfferedImage) -> Prepare {
        let _ = image;
        Prepare::Unavailable
    }

    /// When the requestor may apply its update: the action and its delay
    /// in seconds (11.20.3.6.2).
    fn apply(&mut self, request: &ApplyRequest) -> (ApplyAction, u32) {
        let _ = request;
        (ApplyAction::Proceed, 0)
    }
}

/// The default policy.
pub struct DefaultPolicy;

impl ProviderPolicy for DefaultPolicy {}

/// What the provider did, for the application's records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProviderEvent {
    /// A QueryImage and the status it got.
    Queried(Query, QueryStatus),
    /// An ApplyUpdateRequest and the action it got.
    ApplyRequested(ApplyRequest, ApplyAction),
    /// A NotifyUpdateApplied: (fabric, node, token, version).
    UpdateApplied(u8, u64, Vec<u8>, u32),
}

/// What the provider offers.
#[derive(Clone, Copy, Debug, Default)]
pub struct Config {
    /// Whether the application can keep a fetched image to serve later
    /// (asynchronous proxying, download-then-serve), so that a remote
    /// server without range requests is no obstacle (11.20.3.2).
    pub fetch_then_serve: bool,
}

/// The provider's state, kept in the node core.
pub struct Provider {
    /// What it offers.
    pub config: Config,
    images: Vec<OfferedImage>,
    policy: Box<dyn ProviderPolicy>,
    /// Keys the UpdateTokens: the same query gets the same token.
    secret: [u8; 16],
    /// When each token was first in an ApplyUpdateRequest; only the token and the history of these requests are kept
    /// (11.20.6.5.3).
    applies: BTreeMap<Vec<u8>, Instant>,
    /// Images served over BDX by designator, as last answered.
    served: BTreeMap<String, Arc<dyn ImageFile>>,
    events: Vec<ProviderEvent>,
}

impl Provider {
    /// A provider with no images; `secret` keys its UpdateTokens.
    pub fn new(config: Config, secret: [u8; 16]) -> Self {
        Self {
            config,
            images: Vec::new(),
            policy: Box::new(DefaultPolicy),
            secret,
            applies: BTreeMap::new(),
            served: BTreeMap::new(),
            events: Vec::new(),
        }
    }

    /// Sets the application's policy.
    pub fn set_policy(&mut self, policy: Box<dyn ProviderPolicy>) {
        self.policy = policy;
    }

    /// Offers an image, in place of one with the same vendor, product and
    /// version.
    pub fn offer(&mut self, image: OfferedImage) {
        let h = &image.header;
        self.images.retain(|i| {
            (
                i.header.vendor_id,
                i.header.product_id,
                i.header.software_version,
            ) != (h.vendor_id, h.product_id, h.software_version)
        });
        if let Some(f) = &image.file {
            self.served.insert(image.designator(), f.clone());
        }
        self.images.push(image);
    }

    /// Takes an image off offer. A transfer under way keeps its bytes;
    /// later transfers of it are refused.
    pub fn withdraw(&mut self, vendor_id: u16, product_id: u16, version: u32) {
        self.images.retain(|i| {
            (
                i.header.vendor_id,
                i.header.product_id,
                i.header.software_version,
            ) != (vendor_id, product_id, version)
        });
        let live: Vec<String> = self.images.iter().map(OfferedImage::designator).collect();
        self.served.retain(|d, _| live.contains(d));
    }

    /// The images on offer.
    pub fn images(&self) -> &[OfferedImage] {
        &self.images
    }

    /// What happened since the last call.
    pub fn take_events(&mut self) -> Vec<ProviderEvent> {
        std::mem::take(&mut self.events)
    }

    /// The file served under `designator`, if any.
    pub fn file(&self, designator: &[u8]) -> Option<Arc<dyn ImageFile>> {
        let d = std::str::from_utf8(designator).ok()?;
        self.served.get(d).cloned()
    }

    /// The newest image for the query, by the conceptual algorithm of
    /// 11.20.3.3.2, with the hardware version and location narrowing it
    /// when the image names them. MetadataForProvider plays no part.
    pub fn select(&self, q: &Query) -> Option<&OfferedImage> {
        let mut best: Option<&OfferedImage> = None;
        for i in &self.images {
            let h = &i.header;
            if h.software_version <= q.software_version
                || !h.applies_to(q.vendor_id, q.product_id, q.software_version)
            {
                continue;
            }
            if let (Some((lo, hi)), Some(hw)) = (i.hardware_versions, q.hardware_version)
                && !(lo..=hi).contains(&hw)
            {
                continue;
            }
            if !i.locations.is_empty()
                && q.location
                    .as_ref()
                    .is_some_and(|l| !i.locations.contains(l))
            {
                continue;
            }
            if best.is_none_or(|b| b.header.software_version < h.software_version) {
                best = Some(i);
            }
        }
        best
    }

    /// The UpdateToken for a requestor and a version: the same each time,
    /// so a repeated query gets the same answer (11.20.3.2), and
    /// recognisable later without keeping a list.
    fn token(&self, fabric: u8, node: u64, version: u32) -> Vec<u8> {
        let mut m = Vec::new();
        m.push(fabric);
        m.extend_from_slice(&node.to_be_bytes());
        m.extend_from_slice(&version.to_be_bytes());
        weft_crypto::hmac(&self.secret, &m)[..16].to_vec()
    }

    /// Answers a QueryImage: the QueryImageResponse fields. `local_node`
    /// is this node's ID on the requestor's fabric, for BDX URIs.
    pub fn query(&mut self, q: &Query, local_node: u64) -> Value {
        let (status, fields) = self.answer(q, local_node);
        self.events.push(ProviderEvent::Queried(q.clone(), status));
        fields
    }

    fn answer(&mut self, q: &Query, local_node: u64) -> (QueryStatus, Value) {
        let not_available = (
            QueryStatus::NotAvailable,
            response(QueryStatus::NotAvailable),
        );
        let Some(image) = self.select(q).cloned() else {
            return not_available;
        };
        let has = |p| q.protocols.contains(&p);
        // Download Protocol selection (11.20.3.3.1): BDX when the node can
        // serve it, then HTTPS, then a vendor-specific URI.
        let mut uri = None;
        let mut busy = None;
        let mut refuse = false;
        if has(DownloadProtocol::BdxSynchronous) {
            let file = match &image.file {
                Some(f) => Some(f.clone()),
                None => match self.policy.prepare(&image) {
                    Prepare::Fetching(delay) => {
                        busy = Some(delay);
                        None
                    }
                    Prepare::Proxy { file, ranges } => {
                        // 11.20.3.2: proxying a server without ranges to a
                        // requestor with nothing but BDX, with no
                        // fetch-then-serve.
                        let only_bdx = q.protocols.iter().all(|p| {
                            matches!(
                                p,
                                DownloadProtocol::BdxSynchronous
                                    | DownloadProtocol::BdxAsynchronous
                            )
                        });
                        if !ranges && only_bdx && !self.config.fetch_then_serve {
                            refuse = true;
                            None
                        } else {
                            Some(file)
                        }
                    }
                    Prepare::Unavailable => None,
                },
            };
            if let Some(file) = file {
                let d = image.designator();
                let u = format!("bdx://{local_node:016X}/{d}");
                if u.len() <= MAX_URI {
                    self.served.insert(d, file);
                    uri = Some(u);
                }
            }
        }
        if uri.is_none() && busy.is_none() && refuse {
            return (
                QueryStatus::DownloadProtocolNotSupported,
                response(QueryStatus::DownloadProtocolNotSupported),
            );
        }
        if uri.is_none() && busy.is_none() && has(DownloadProtocol::Https) {
            uri = image
                .https_uri
                .clone()
                .filter(|u| u.starts_with("https://") && u.len() <= MAX_URI);
        }
        if uri.is_none() && busy.is_none() && has(DownloadProtocol::VendorSpecific) {
            uri = image.vendor_uri.clone().filter(|u| u.len() <= MAX_URI);
        }
        if let Some(delay) = busy {
            return (QueryStatus::Busy, busy_response(delay));
        }
        let Some(uri) = uri else {
            return (
                QueryStatus::DownloadProtocolNotSupported,
                response(QueryStatus::DownloadProtocolNotSupported),
            );
        };
        let (delay, consent_needed) = match self.policy.consent(q, &image.header) {
            Consent::Granted => (None, false),
            Consent::GrantedAfter(d) => (Some(d), false),
            Consent::Delegate if q.requestor_can_consent => (None, true),
            Consent::Delegate | Consent::Denied => return not_available,
            Consent::Pending(d) => return (QueryStatus::Busy, busy_response(d)),
        };
        let h = &image.header;
        let mut m = vec![ctx(0, Value::Unsigned(QueryStatus::UpdateAvailable as u64))];
        if let Some(d) = delay {
            m.push(ctx(1, Value::Unsigned(d.into())));
        }
        m.push(ctx(2, Value::Utf8(uri)));
        m.push(ctx(3, Value::Unsigned(h.software_version.into())));
        m.push(ctx(4, Value::Utf8(h.software_version_string.clone())));
        m.push(ctx(
            5,
            Value::Bytes(self.token(q.fabric_index, q.node_id, h.software_version)),
        ));
        if consent_needed {
            m.push(ctx(6, Value::Bool(true)));
        }
        if let Some(md) = &image.metadata_for_requestor {
            m.push(ctx(7, Value::Bytes(md.clone())));
        }
        (QueryStatus::UpdateAvailable, Value::Structure(m))
    }

    /// Answers an ApplyUpdateRequest at `now`: the
    /// ApplyUpdateResponse fields.
    pub fn apply(
        &mut self,
        fabric_index: u8,
        node_id: u64,
        token: &[u8],
        new_version: u32,
        now: Instant,
    ) -> Value {
        let known_token = self.token(fabric_index, node_id, new_version) == token
            || self.applies.contains_key(token);
        let first = *self.applies.entry(token.to_vec()).or_insert(now);
        let waited_s =
            u32::try_from(now.saturating_duration_since(first).as_secs()).unwrap_or(u32::MAX);
        let request = ApplyRequest {
            fabric_index,
            node_id,
            token: token.to_vec(),
            new_version,
            known_token,
            waited_s,
        };
        let (mut action, mut delay) = self.policy.apply(&request);
        // 11.20.3.6.2: never more than a day of delay in all.
        let left = MAX_APPLY_DELAY_S.saturating_sub(waited_s);
        if action == ApplyAction::AwaitNextAction && left == 0 {
            action = ApplyAction::Proceed;
            delay = 0;
        }
        if action != ApplyAction::Discontinue {
            delay = delay.min(left);
        }
        if action == ApplyAction::Discontinue {
            self.applies.remove(token);
        }
        self.events
            .push(ProviderEvent::ApplyRequested(request, action));
        Value::Structure(vec![
            ctx(0, Value::Unsigned(action as u64)),
            ctx(1, Value::Unsigned(delay.into())),
        ])
    }

    /// Takes a NotifyUpdateApplied: the token's history ends.
    pub fn applied(&mut self, fabric_index: u8, node_id: u64, token: &[u8], version: u32) {
        self.applies.remove(token);
        self.events.push(ProviderEvent::UpdateApplied(
            fabric_index,
            node_id,
            token.to_vec(),
            version,
        ));
    }

    /// A fabric is gone: its requestors' tokens go too (they are not kept
    /// by fabric, so all with no other use are dropped).
    pub fn fabric_removed(&mut self) {
        self.applies.clear();
    }
}

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

fn response(status: QueryStatus) -> Value {
    Value::Structure(vec![ctx(0, Value::Unsigned(status as u64))])
}

fn busy_response(delay: u32) -> Value {
    Value::Structure(vec![
        ctx(0, Value::Unsigned(QueryStatus::Busy as u64)),
        ctx(1, Value::Unsigned(delay.into())),
    ])
}

/// The query in a QueryImage's fields, from `fabric_index` and `node_id`.
pub fn query_of(fv: &Value, fabric_index: u8, node_id: u64) -> Option<Query> {
    let protocols = match fields::get(fv, 3)? {
        Value::Array(a) | Value::List(a) => a
            .iter()
            .filter_map(|e| match e.value {
                Value::Unsigned(n) => DownloadProtocol::from_u64(n),
                _ => None,
            })
            .collect(),
        _ => return None,
    };
    Some(Query {
        fabric_index,
        node_id,
        vendor_id: u16::try_from(fields::uint(fv, 0)?).ok()?,
        product_id: u16::try_from(fields::uint(fv, 1)?).ok()?,
        software_version: u32::try_from(fields::uint(fv, 2)?).ok()?,
        protocols,
        hardware_version: fields::uint(fv, 4).and_then(|v| u16::try_from(v).ok()),
        location: fields::string(fv, 5).map(str::to_owned),
        requestor_can_consent: fields::boolean(fv, 6).unwrap_or(false),
        metadata: fields::bytes(fv, 7).map(<[u8]>::to_vec),
    })
}

/// The OTA Software Update Provider server.
pub struct OtaProvider {
    core: Shared,
}

impl OtaProvider {
    /// A server over the node core.
    pub fn new(core: Shared) -> Self {
        Self { core }
    }
}

impl ClusterServer for OtaProvider {
    fn read(&self, _req: &Request<'_>, _attribute: u32) -> Result<Value, Status> {
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    }

    fn invoke(&mut self, req: &mut Request<'_>, command: u32, fv: &Value) -> Invoked {
        let fabric = req.isd.fabric_index;
        let node = super::admin_node(req).unwrap_or(0);
        let c = &mut *lock(&self.core);
        let now = c.now();
        let local_node = c.fabrics.get(fabric).map(|f| f.node_id).unwrap_or(0);
        let Some(p) = c.ota_provider.as_mut() else {
            return Invoked::Status(StatusIB::new(Status::UNSUPPORTED_CLUSTER));
        };
        match command {
            cmd::QUERY_IMAGE => {
                let Some(q) = query_of(fv, fabric, node) else {
                    return Invoked::Status(StatusIB::new(Status::INVALID_COMMAND));
                };
                Invoked::Response(cmd::QUERY_IMAGE_RESPONSE, p.query(&q, local_node))
            }
            cmd::APPLY_UPDATE_REQUEST => {
                let (Some(token), Some(v)) = (fields::bytes(fv, 0), fields::uint(fv, 1)) else {
                    return Invoked::Status(StatusIB::new(Status::INVALID_COMMAND));
                };
                let v = u32::try_from(v).unwrap_or(u32::MAX);
                let token = token.to_vec();
                Invoked::Response(
                    cmd::APPLY_UPDATE_RESPONSE,
                    p.apply(fabric, node, &token, v, now),
                )
            }
            cmd::NOTIFY_UPDATE_APPLIED => {
                let (Some(token), Some(v)) = (fields::bytes(fv, 0), fields::uint(fv, 1)) else {
                    return Invoked::Status(StatusIB::new(Status::INVALID_COMMAND));
                };
                let token = token.to_vec();
                p.applied(fabric, node, &token, u32::try_from(v).unwrap_or(u32::MAX));
                Invoked::Status(StatusIB::new(Status::SUCCESS))
            }
            _ => Invoked::Status(StatusIB::new(Status::UNSUPPORTED_COMMAND)),
        }
    }

    fn remove_fabric(&mut self, _fabric: u8) -> Vec<u32> {
        if let Some(p) = lock(&self.core).ota_provider.as_mut() {
            p.fabric_removed();
        }
        Vec::new()
    }
}
