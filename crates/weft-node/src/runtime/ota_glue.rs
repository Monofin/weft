//! OTA Software Update (Core 11.20) on the node's sessions: the
//! requestor's QueryImage, ApplyUpdateRequest and NotifyUpdateApplied,
//! its BDX download, the provider's AnnounceOTAProvider, and the images
//! the provider serves over BDX.

use std::collections::VecDeque;

use weft_im::engine::client::{ClientEvent, Command, Interaction};
use weft_im::{CommandData, CommandPath, InvokeResponse};
use weft_message::MrpParameters;

use super::*;
use crate::bdx::{self, Transfer, TransferEvent};
use crate::clusters::ota_provider::{self as prov, ApplyAction};
use crate::clusters::ota_requestor::{
    self as req, AnnouncementReason, DownloadFailure, Identity, ProviderLocation, QueryAnswer,
    Request,
};
use crate::ota_image::{self, ImageHeader};

/// How long a download may go without a byte before the node gives it up:
/// the shortest idle time 11.20.3.5 allows.
pub const OTA_DOWNLOAD_IDLE: Duration = Duration::from_secs(300);

/// The block size the node asks for: the most 11.20.3.5 allows a
/// requestor over UDP.
pub const OTA_BLOCK: u16 = 1024;

/// The block size the requestor asks for, and the most the provider uses,
/// on a session over TCP (11.20.3.5).
pub const OTA_BLOCK_TCP: u16 = 8192;

/// The least time between two AnnounceOTAProvider the node sends, and the
/// most it waits before the first of a round (11.20.7.4.1 asks for spread
/// announcements).
const ANNOUNCE_SPACING: Duration = Duration::from_secs(1);
const ANNOUNCE_JITTER_S: u64 = 60;
/// How often one node may be told of the same provider, unless urgent.
const ANNOUNCE_REPEAT: Duration = Duration::from_secs(86_400);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Work {
    Query,
    ApplyUpdate,
    Notify,
    Announce,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// Waiting for a CASE session to the peer.
    Connecting,
    /// The invoke is out.
    Sent(Interaction),
}

struct Job {
    work: Work,
    fabric: u8,
    node: u64,
    endpoint: u16,
    cluster: u32,
    command: u32,
    response: Option<u32>,
    fields: Value,
    stage: Stage,
    answer: Option<Value>,
}

#[derive(Default)]
struct Received {
    bytes: u64,
    /// The first bytes of the file, enough for its header.
    prefix: Vec<u8>,
}

/// A sink that counts what passes into the platform's store.
struct Counting {
    inner: Box<dyn bdx::Sink>,
    seen: Arc<Mutex<Received>>,
}

impl bdx::Sink for Counting {
    fn write(&mut self, data: &[u8]) -> io::Result<()> {
        self.inner.write(data)?;
        let mut s = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        s.bytes += data.len() as u64;
        let room =
            (ota_image::PREFIX_LEN + ota_image::MAX_HEADER_LEN).saturating_sub(s.prefix.len());
        s.prefix.extend_from_slice(&data[..room.min(data.len())]);
        Ok(())
    }
}

enum DownloadStage {
    Connecting,
    Moving(ExchangeHandle),
}

struct Download {
    version: u32,
    fabric: u8,
    node: u64,
    designator: Vec<u8>,
    stage: DownloadStage,
    seen: Arc<Mutex<Received>>,
    /// Bytes stored before this transfer.
    start: u64,
    /// Bytes counted at the last look, and when they last grew.
    last: u64,
    heard: Instant,
}

struct Announce {
    fabric: u8,
    node: u64,
    endpoint: u16,
    reason: AnnouncementReason,
    metadata: Option<Vec<u8>>,
}

/// The OTA work of the node.
#[derive(Default)]
pub(super) struct Ota {
    platform: Option<Box<dyn req::Platform>>,
    jobs: Vec<Job>,
    download: Option<Download>,
    /// The version the platform is fetching itself.
    fetching: Option<u32>,
    /// Client events of interactions the OTA work did not start.
    pub(super) other: Vec<ClientEvent>,
    /// Requests for the platform made before it was set.
    waiting: Vec<Request>,
    announcements: VecDeque<Announce>,
    announce_at: Option<Instant>,
    /// When the last AnnounceOTAProvider went: the next one waits a second
    /// from it, whichever round it belongs to.
    last_announce: Option<Instant>,
    announced: BTreeMap<(u8, u64), Instant>,
    /// When the requestor next has something to do.
    due: Option<Instant>,
}

impl<St: Store> Node<St> {
    // ----- the application's side ---------------------------------------------

    /// The platform the OTA Requestor stores, checks and applies images
    /// with, and finds providers through. Requests that waited for it to
    /// reach a provider go now.
    pub fn set_ota_platform(
        &mut self,
        platform: Box<dyn req::Platform>,
        now: Instant,
    ) -> io::Result<()> {
        self.ota.platform = Some(platform);
        for r in std::mem::take(&mut self.ota.waiting) {
            self.ota_request(r, now);
        }
        let mut peers: Vec<(u8, u64)> = self
            .ota
            .jobs
            .iter()
            .filter(|j| j.stage == Stage::Connecting)
            .map(|j| (j.fabric, j.node))
            .collect();
        if let Some(d) = &self.ota.download
            && matches!(d.stage, DownloadStage::Connecting)
        {
            peers.push((d.fabric, d.node));
        }
        peers.sort_unstable();
        peers.dedup();
        for (f, n) in peers {
            self.ota_connect(f, n, now);
        }
        self.pump(now)
    }

    /// The device's secure subsystem: it supplies firmware_information and
    /// signs attestation elements in place of the node (Core 6.3.2).
    pub fn set_secure_subsystem(&mut self, subsystem: Box<dyn crate::device::SecureSubsystem>) {
        self.core().secure_subsystem = Some(subsystem);
    }

    /// The user's answer to [`req::Platform::ask_consent`].
    pub fn ota_user_consent(&mut self, granted: bool, now: Instant) -> io::Result<()> {
        if let Some(r) = &mut self.core().ota_requestor {
            r.consent(now, granted);
        }
        self.pump(now)
    }

    /// How far a fetch the platform runs has come.
    pub fn ota_download_progress(
        &mut self,
        moved: u64,
        total: Option<u64>,
        now: Instant,
    ) -> io::Result<()> {
        if self.ota.fetching.is_some()
            && let Some(r) = &mut self.core().ota_requestor
        {
            r.download_progress(moved, total);
        }
        self.pump(now)
    }

    /// A fetch the platform ran ended: stored (the node then checks the
    /// image), or failed with the platform's code after `bytes`.
    pub fn ota_download_done(
        &mut self,
        outcome: Result<(), (u64, Option<i64>)>,
        now: Instant,
    ) -> io::Result<()> {
        if let Some(version) = self.ota.fetching.take() {
            let result = match outcome {
                Ok(()) => self.ota_check_stored(version),
                Err((bytes, code)) => Err(DownloadFailure {
                    bytes,
                    total: None,
                    progressed: bytes > 0,
                    platform_code: code,
                    bad_image: false,
                    timed_out: false,
                }),
            };
            let id = self.ota_identity();
            if let Some(r) = &mut self.core().ota_requestor {
                r.download_finished(now, result, &id);
            }
        }
        self.pump(now)
    }

    /// Whether the node may update now (UpdatePossible); while it may not,
    /// it queries no provider.
    pub fn set_ota_update_possible(&mut self, possible: bool, now: Instant) -> io::Result<()> {
        if let Some(r) = &mut self.core().ota_requestor {
            r.set_update_possible(possible);
        }
        self.pump(now)
    }

    /// The platform could not apply the image it was given.
    pub fn ota_apply_failed(&mut self, now: Instant) -> io::Result<()> {
        if let Some(r) = &mut self.core().ota_requestor {
            r.apply_failed(now);
        }
        self.pump(now)
    }

    /// The platform is going back to the previous image.
    pub fn ota_rolling_back(&mut self, now: Instant) -> io::Result<()> {
        let running = self.core().info.software_version;
        if let Some(r) = &mut self.core().ota_requestor {
            r.rolling_back(running);
        }
        self.pump(now)
    }

    /// The platform is back on the previous image.
    pub fn ota_rolled_back(&mut self, now: Instant) -> io::Result<()> {
        if let Some(r) = &mut self.core().ota_requestor {
            r.rolled_back(now);
        }
        self.pump(now)
    }

    /// A non-standard image runs and standard ones are to be refused until
    /// a factory reset (11.20.5.2); or not.
    pub fn ota_set_override(&mut self, on: bool, now: Instant) -> io::Result<()> {
        if let Some(r) = &mut self.core().ota_requestor {
            r.set_override(on);
        }
        self.pump(now)
    }

    /// Offers an image as OTA Provider.
    pub fn ota_offer(&mut self, image: prov::OfferedImage) {
        if let Some(p) = &mut self.core().ota_provider {
            p.offer(image);
        }
    }

    /// Withdraws an offered image.
    pub fn ota_withdraw(&mut self, vendor_id: u16, product_id: u16, version: u32) {
        if let Some(p) = &mut self.core().ota_provider {
            p.withdraw(vendor_id, product_id, version);
        }
    }

    /// How the OTA Provider answers queries and apply requests.
    pub fn set_ota_provider_policy(&mut self, policy: Box<dyn prov::ProviderPolicy>) {
        if let Some(p) = &mut self.core().ota_provider {
            p.set_policy(policy);
        }
    }

    /// What the OTA Provider answered since the last call.
    pub fn take_ota_provider_events(&mut self) -> Vec<prov::ProviderEvent> {
        self.core()
            .ota_provider
            .as_mut()
            .map(|p| p.take_events())
            .unwrap_or_default()
    }

    /// Tells requestors of this OTA Provider by AnnounceOTAProvider: each
    /// target is (fabric index, Node ID, endpoint). A target told within
    /// the last day is left out unless the update is urgent. How many were
    /// queued.
    pub fn ota_announce(
        &mut self,
        targets: &[(u8, u64, u16)],
        reason: AnnouncementReason,
        metadata: Option<Vec<u8>>,
        now: Instant,
    ) -> io::Result<usize> {
        let mut n = 0;
        for &(fabric, node, endpoint) in targets {
            let recent = self
                .ota
                .announced
                .get(&(fabric, node))
                .is_some_and(|t| now.saturating_duration_since(*t) < ANNOUNCE_REPEAT);
            if recent && reason != AnnouncementReason::UrgentUpdateAvailable {
                continue;
            }
            self.ota.announced.insert((fabric, node), now);
            self.ota.announcements.push_back(Announce {
                fabric,
                node,
                endpoint,
                reason,
                metadata: metadata.clone(),
            });
            n += 1;
        }
        if n > 0 && self.ota.announce_at.is_none() {
            let mut b = [0u8; 8];
            self.drbg.generate(&mut b, &[]);
            let jitter = u64::from_le_bytes(b) % (ANNOUNCE_JITTER_S * 1000 + 1);
            let at = now + Duration::from_millis(jitter);
            let spaced = self.ota.last_announce.map(|t| t + ANNOUNCE_SPACING);
            self.ota.announce_at = Some(spaced.map_or(at, |s| s.max(at)));
        }
        self.pump(now)?;
        Ok(n)
    }

    /// Client events of interactions the application started on
    /// [`Node::engine`]'s client.
    pub fn take_client_events(&mut self) -> Vec<ClientEvent> {
        let mut out = std::mem::take(&mut self.ota.other);
        out.extend(self.engine.client.take_events());
        self.pump_peer_invokes(&mut out);
        out
    }

    // ----- the runtime's side --------------------------------------------------

    /// How long a transfer may wait for its peer before the BDX response
    /// timeout ends it: an OTA download never less than the five minutes
    /// of 11.20.3.5, whatever the application set.
    pub(super) fn ota_bdx_wait(&self, x: ExchangeHandle, t: Duration) -> Duration {
        match self.ota.download.as_ref().map(|d| &d.stage) {
            Some(DownloadStage::Moving(d)) if *d == x => t.max(OTA_DOWNLOAD_IDLE),
            _ => t,
        }
    }

    pub(super) fn ota_due(&self) -> Option<Instant> {
        let dl = self.ota.download.as_ref().and_then(|d| match d.stage {
            DownloadStage::Moving(_) => Some(d.heard + OTA_DOWNLOAD_IDLE),
            DownloadStage::Connecting => None,
        });
        [self.ota.due, dl, self.ota.announce_at]
            .into_iter()
            .flatten()
            .min()
    }

    /// What the node is, as the requestor's requests tell it.
    fn ota_identity(&self) -> Identity {
        let c = self.core();
        Identity {
            vendor_id: c.info.vendor_id,
            product_id: c.info.product_id,
            software_version: c.info.software_version,
            hardware_version: c.info.hardware_version,
            location: Some(c.location.clone()),
            local_config_disabled: c.local_config_disabled,
            node_ids: c.fabrics.iter().map(|f| (f.index, f.node_id)).collect(),
        }
    }

    /// The node started: the requestor learns which version runs. Whether
    /// this start completed an update the node applied.
    pub(super) fn ota_started(&mut self) -> bool {
        let id = self.ota_identity();
        self.core()
            .ota_requestor
            .as_mut()
            .is_some_and(|r| r.started(&id))
    }

    /// Brings the OTA work up to `now`. Whether it did anything.
    pub(super) fn pump_ota(&mut self, now: Instant) -> bool {
        let mut busy = false;
        self.ota_client_events(now);
        busy |= self.ota_download_poll(now);
        if self.core().ota_requestor.is_some() {
            let announced = std::mem::take(&mut self.core().ota_announcements);
            for a in announced {
                let mut b = [0u8; 8];
                self.drbg.generate(&mut b, &[]);
                // 11.20.7.4.1: an urgent announcement is acted on after a
                // random wait of one to six hundred seconds.
                let jitter = Duration::from_millis(1000 + u64::from_le_bytes(b) % 599_001);
                if let Some(r) = &mut self.core().ota_requestor {
                    r.announce(now, a.location, a.vendor_id, a.reason, a.metadata, jitter);
                }
            }
            let id = self.ota_identity();
            let (requests, changes, events, dirty, due) = {
                let mut c = self.core();
                let r = c.ota_requestor.as_mut().expect("checked");
                r.tick(now, &id);
                (
                    r.take_requests(),
                    r.take_changes(),
                    r.take_events(),
                    r.take_dirty(),
                    r.next_due(),
                )
            };
            self.ota.due = due;
            busy |= !requests.is_empty() || !changes.is_empty() || !events.is_empty() || dirty;
            for a in changes {
                self.core().changed(req::ID, a);
            }
            for (event, priority, data) in events {
                let e = NewEvent {
                    priority,
                    endpoint: clusters::ROOT,
                    cluster: req::ID,
                    event,
                    timestamp: self.engine.timestamp(now),
                    fabric: None,
                    data,
                };
                self.engine.emit(e);
            }
            if dirty {
                self.dirty = true;
            }
            for r in requests {
                self.ota_request(r, now);
            }
        }
        busy |= self.ota_send_announcements(now);
        busy
    }

    fn ota_request(&mut self, r: Request, now: Instant) {
        let for_platform = !matches!(
            r,
            Request::Query { .. } | Request::ApplyUpdate { .. } | Request::Notify { .. }
        );
        if for_platform && self.ota.platform.is_none() {
            // Before the application has set its platform (at start-up):
            // the request waits for it.
            self.ota.waiting.push(r);
            return;
        }
        match r {
            Request::Query { provider, fields } => self.ota_job(
                Work::Query,
                provider,
                prov::ID,
                prov::cmd::QUERY_IMAGE,
                Some(prov::cmd::QUERY_IMAGE_RESPONSE),
                fields,
                now,
            ),
            Request::ApplyUpdate {
                provider,
                token,
                version,
            } => self.ota_job(
                Work::ApplyUpdate,
                provider,
                prov::ID,
                prov::cmd::APPLY_UPDATE_REQUEST,
                Some(prov::cmd::APPLY_UPDATE_RESPONSE),
                Value::Structure(vec![
                    c(0, Value::Bytes(token)),
                    c(1, Value::Unsigned(version.into())),
                ]),
                now,
            ),
            Request::Notify {
                provider,
                token,
                version,
            } => self.ota_job(
                Work::Notify,
                provider,
                prov::ID,
                prov::cmd::NOTIFY_UPDATE_APPLIED,
                None,
                Value::Structure(vec![
                    c(0, Value::Bytes(token)),
                    c(1, Value::Unsigned(version.into())),
                ]),
                now,
            ),
            Request::Download { source, version } => match source {
                req::Source::Bdx {
                    fabric_index,
                    node_id,
                    designator,
                } => self.ota_download(version, fabric_index, node_id, designator, now),
                req::Source::Platform(uri) => {
                    let started = self
                        .ota
                        .platform
                        .as_mut()
                        .is_some_and(|p| p.fetch(&uri, version));
                    if started {
                        self.ota.fetching = Some(version);
                    } else {
                        self.ota_download_failed(0, now);
                    }
                }
            },
            Request::CancelDownload => {
                if let Some(d) = self.ota.download.take()
                    && let DownloadStage::Moving(x) = d.stage
                {
                    self.bdx_end(x, bdx::code::TRANSFER_FAILED_UNKNOWN_ERROR, now);
                    self.take_bdx_events_of(x);
                }
                if self.ota.fetching.take().is_some()
                    && let Some(p) = &mut self.ota.platform
                {
                    p.cancel_fetch();
                }
            }
            Request::Consent {
                version,
                version_string,
            } => {
                if let Some(p) = &mut self.ota.platform {
                    p.ask_consent(version, &version_string);
                }
            }
            Request::Apply { version } => {
                let ok = self.ota.platform.as_mut().is_some_and(|p| p.apply(version));
                if !ok && let Some(r) = &mut self.core().ota_requestor {
                    r.apply_failed(now);
                }
            }
            Request::Discard => {
                if let Some(p) = &mut self.ota.platform {
                    p.discard();
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn ota_job(
        &mut self,
        work: Work,
        to: ProviderLocation,
        cluster: u32,
        command: u32,
        response: Option<u32>,
        fields: Value,
        now: Instant,
    ) {
        let job = Job {
            work,
            fabric: to.fabric_index,
            node: to.node_id,
            endpoint: to.endpoint,
            cluster,
            command,
            response,
            fields,
            stage: Stage::Connecting,
            answer: None,
        };
        self.ota.jobs.push(job);
        self.ota_connect(to.fabric_index, to.node_id, now);
    }

    /// A CASE session to the peer: an existing one is used at once, or one
    /// is set up. Jobs and downloads waiting for it go on when it is ready
    /// and fail when it cannot be had.
    fn ota_connect(&mut self, fabric: u8, node: u64, now: Instant) {
        if let Some(s) = self.case_session(fabric, node) {
            self.ota_session_ready(s, now);
            return;
        }
        // Without a platform yet, the request waits for it, or for a
        // session the peer sets up.
        let Some(platform) = self.ota.platform.as_mut() else {
            return;
        };
        let addr = platform.resolve(fabric, node);
        let started = addr.is_some_and(|a| {
            self.sessions
                .start_case(a, fabric, node, MrpParameters::default(), now)
                .is_ok()
        });
        if !started {
            self.ota_unreachable(fabric, node, now);
        }
    }

    /// A CASE session with the peer; one over TCP when there is one, for
    /// its larger blocks.
    fn case_session(&self, fabric: u8, node: u64) -> Option<SessionHandle> {
        let layer = self.sessions.message_layer();
        let found: Vec<SessionHandle> = self
            .sessions
            .sessions()
            .filter(|(_, i)| {
                i.establishment == Establishment::Case
                    && i.fabric_index == fabric
                    && i.peer_node_id == node
            })
            .map(|(h, _)| h)
            .collect();
        found
            .iter()
            .find(|h| matches!(layer.session_link(**h), Some(Link::Tcp(_))))
            .or(found.first())
            .copied()
    }

    /// A session event the OTA work waits on.
    pub(super) fn ota_session_event(&mut self, e: &SessionEvent, now: Instant) {
        match e {
            SessionEvent::CaseEstablished { session, .. } => self.ota_session_ready(*session, now),
            SessionEvent::CaseFailed {
                target: Some((f, n)),
                ..
            }
            | SessionEvent::CaseBusy { target: (f, n), .. } => self.ota_unreachable(*f, *n, now),
            _ => {}
        }
    }

    fn ota_session_ready(&mut self, session: SessionHandle, now: Instant) {
        let Some((fabric, node)) = self
            .sessions
            .session_info(session)
            .filter(|i| i.establishment == Establishment::Case)
            .map(|i| (i.fabric_index, i.peer_node_id))
        else {
            return;
        };
        let mut failed = Vec::new();
        for (i, j) in self.ota.jobs.iter_mut().enumerate() {
            if j.stage != Stage::Connecting || j.fabric != fabric || j.node != node {
                continue;
            }
            let cmd = Command {
                data: CommandData {
                    path: CommandPath::new(j.endpoint, j.cluster, j.command),
                    fields: Some(j.fields.clone()),
                    command_ref: None,
                },
                response: j.response,
            };
            let mut t = Glue {
                sessions: &mut self.sessions,
                now,
                sent: &mut self.im_sent,
                reports: &mut self.reports_pending,
            };
            match self
                .engine
                .client
                .invoke(&mut t, session, vec![cmd], None, false)
            {
                Ok(x) => j.stage = Stage::Sent(x),
                Err(_) => failed.push(i),
            }
        }
        for i in failed.into_iter().rev() {
            let j = self.ota.jobs.remove(i);
            self.ota_job_done(j, now);
        }
        let start = self.ota.download.as_ref().is_some_and(|d| {
            matches!(d.stage, DownloadStage::Connecting) && d.fabric == fabric && d.node == node
        });
        if start {
            self.ota_download_start(session, now);
        }
    }

    fn ota_unreachable(&mut self, fabric: u8, node: u64, now: Instant) {
        let mut i = 0;
        while i < self.ota.jobs.len() {
            let j = &self.ota.jobs[i];
            if j.stage == Stage::Connecting && j.fabric == fabric && j.node == node {
                let j = self.ota.jobs.remove(i);
                self.ota_job_done(j, now);
            } else {
                i += 1;
            }
        }
        let waiting = self.ota.download.as_ref().is_some_and(|d| {
            matches!(d.stage, DownloadStage::Connecting) && d.fabric == fabric && d.node == node
        });
        if waiting {
            self.ota.download = None;
            self.ota_download_failed(0, now);
        }
    }

    /// The client's events: those of OTA invokes end their jobs; the rest
    /// are kept for the application.
    fn ota_client_events(&mut self, now: Instant) {
        for e in self.engine.client.take_events() {
            let x = match &e {
                ClientEvent::InvokeResponse(x, _)
                | ClientEvent::InvokeDone(x)
                | ClientEvent::Failed(x, _) => *x,
                _ => {
                    self.ota.other.push(e);
                    continue;
                }
            };
            let Some(i) = self.ota.jobs.iter().position(|j| j.stage == Stage::Sent(x)) else {
                self.ota.other.push(e);
                continue;
            };
            match e {
                ClientEvent::InvokeResponse(_, InvokeResponse::Command(d)) => {
                    let j = &mut self.ota.jobs[i];
                    if d.path.command == j.response {
                        j.answer = d.fields.or(Some(Value::Structure(Vec::new())));
                    }
                }
                ClientEvent::InvokeResponse(_, InvokeResponse::Status(_)) => {}
                _ => {
                    let j = self.ota.jobs.remove(i);
                    self.ota_job_done(j, now);
                }
            }
        }
    }

    fn ota_job_done(&mut self, j: Job, now: Instant) {
        let id = self.ota_identity();
        let mut c = self.core();
        let Some(r) = c.ota_requestor.as_mut() else {
            return;
        };
        match j.work {
            Work::Query => {
                let a = j.answer.as_ref().and_then(QueryAnswer::from_fields);
                r.query_answered(now, a, &id);
            }
            Work::ApplyUpdate => {
                let a = j.answer.as_ref().and_then(|v| {
                    let action = ApplyAction::from_u64(crate::fields::uint(v, 0)?)?;
                    let delay = u32::try_from(crate::fields::uint(v, 1)?).unwrap_or(u32::MAX);
                    Some((action, delay))
                });
                r.apply_answered(now, a, &id);
            }
            // Never retried (11.20.3.6.2); nothing to learn from an
            // announcement's answer.
            Work::Notify | Work::Announce => {}
        }
    }

    // ----- the download -------------------------------------------------------

    fn ota_download(
        &mut self,
        version: u32,
        fabric: u8,
        node: u64,
        designator: Vec<u8>,
        now: Instant,
    ) {
        self.ota.download = Some(Download {
            version,
            fabric,
            node,
            designator,
            stage: DownloadStage::Connecting,
            seen: Arc::default(),
            start: 0,
            last: 0,
            heard: now,
        });
        self.ota_connect(fabric, node, now);
    }

    fn ota_download_start(&mut self, session: SessionHandle, now: Instant) {
        let Some(d) = self.ota.download.as_ref() else {
            return;
        };
        let version = d.version;
        let designator = d.designator.clone();
        let Some(platform) = self.ota.platform.as_mut() else {
            self.ota.download = None;
            return self.ota_download_failed(0, now);
        };
        let Ok((sink, offset)) = platform.store(version) else {
            self.ota.download = None;
            return self.ota_download_failed(0, now);
        };
        // What is stored already holds the header, when it does.
        let mut prefix = Vec::new();
        if offset > 0
            && let Ok(mut src) = platform.stored()
        {
            let want = (ota_image::PREFIX_LEN + ota_image::MAX_HEADER_LEN).min(offset as usize);
            while prefix.len() < want {
                match src.read(want - prefix.len()) {
                    Ok(b) if !b.is_empty() => prefix.extend(b),
                    _ => break,
                }
            }
        }
        let seen = Arc::new(Mutex::new(Received { bytes: 0, prefix }));
        // Larger blocks over TCP, within what 11.20.3.5 allows there.
        let block = if matches!(
            self.sessions.message_layer().session_link(session),
            Some(Link::Tcp(_))
        ) {
            OTA_BLOCK_TCP.min(self.bdx_block_cap(session))
        } else {
            OTA_BLOCK
        };
        let init = bdx::Init {
            // The provider drives nothing over UDP (11.20.3.5).
            control: bdx::Control {
                version: bdx::VERSION,
                sender_drive: false,
                receiver_drive: true,
                asynchronous: false,
            },
            max_block_size: block,
            start_offset: (offset > 0).then_some(offset),
            length: None,
            // A resume point past 4 GiB needs the 64-bit fields.
            wide: offset > u64::from(u32::MAX),
            designator,
            metadata: Vec::new(),
        };
        let counting = Box::new(Counting {
            inner: sink,
            seen: seen.clone(),
        });
        match self.bdx_start_receive(session, init, counting, now) {
            Ok(x) => {
                let d = self.ota.download.as_mut().expect("checked");
                d.stage = DownloadStage::Moving(x);
                d.seen = seen;
                d.start = offset;
                d.last = 0;
                d.heard = now;
            }
            Err(_) => {
                self.ota.download = None;
                self.ota_download_failed(0, now);
            }
        }
    }

    fn ota_download_failed(&mut self, bytes: u64, now: Instant) {
        let id = self.ota_identity();
        if let Some(r) = &mut self.core().ota_requestor {
            r.download_finished(
                now,
                Err(DownloadFailure {
                    bytes,
                    total: None,
                    progressed: bytes > 0,
                    platform_code: None,
                    bad_image: false,
                    timed_out: false,
                }),
                &id,
            );
        }
    }

    /// Follows the BDX download: progress, the end, and the idle time.
    fn ota_download_poll(&mut self, now: Instant) -> bool {
        let Some(d) = self.ota.download.as_mut() else {
            return false;
        };
        let DownloadStage::Moving(x) = d.stage else {
            return false;
        };
        let (bytes, total) = {
            let s = d.seen.lock().unwrap_or_else(|e| e.into_inner());
            let total = ota_image::peek_header(&s.prefix)
                .ok()
                .flatten()
                .map(|(_, t)| t);
            (s.bytes, total)
        };
        let mut busy = false;
        if bytes != d.last {
            d.last = bytes;
            d.heard = now;
            let moved = d.start + bytes;
            if let Some(r) = &mut self.core().ota_requestor {
                r.download_progress(moved, total);
            }
            busy = true;
        }
        let Some((heard, version)) = self.ota.download.as_ref().map(|d| (d.heard, d.version))
        else {
            return busy;
        };
        let timed_out = now >= heard + OTA_DOWNLOAD_IDLE;
        if timed_out {
            self.bdx_end(x, bdx::code::TRANSFER_FAILED_UNKNOWN_ERROR, now);
        }
        let events = self.take_bdx_events_of(x);
        for e in events {
            match e {
                TransferEvent::Accepted => {}
                TransferEvent::Completed => {
                    self.ota.download = None;
                    let result = self.ota_check_stored(version);
                    let id = self.ota_identity();
                    if let Some(r) = &mut self.core().ota_requestor {
                        r.download_finished(now, result, &id);
                    }
                    return true;
                }
                TransferEvent::Failed(_) => {
                    self.ota.download = None;
                    let id = self.ota_identity();
                    if let Some(r) = &mut self.core().ota_requestor {
                        r.download_finished(
                            now,
                            Err(DownloadFailure {
                                bytes,
                                total,
                                progressed: bytes > 0,
                                platform_code: None,
                                bad_image: false,
                                timed_out,
                            }),
                            &id,
                        );
                    }
                    return true;
                }
            }
        }
        busy
    }

    /// Checks the stored image of `version` (11.21): its header, size and
    /// digest, that it applies to this node, then the platform's checks.
    fn ota_check_stored(&mut self, version: u32) -> Result<(), DownloadFailure> {
        let (vendor, product, running) = {
            let c = self.core();
            (c.info.vendor_id, c.info.product_id, c.info.software_version)
        };
        let bad = |bytes: u64| DownloadFailure {
            bytes,
            total: None,
            progressed: true,
            platform_code: None,
            bad_image: true,
            timed_out: false,
        };
        let Some(platform) = self.ota.platform.as_mut() else {
            return Err(bad(0));
        };
        let Ok(mut src) = platform.stored() else {
            return Err(bad(0));
        };
        let mut reader = ota_image::Reader::new();
        loop {
            match src.read(4096) {
                Ok(b) if b.is_empty() => break,
                Ok(b) => {
                    if reader.feed(&b).is_err() {
                        return Err(bad(reader.read()));
                    }
                }
                Err(_) => return Err(bad(reader.read())),
            }
        }
        let read = reader.read();
        let header: ImageHeader = reader.finish().map_err(|_| bad(read))?;
        if header.software_version != version
            || !header.applies_to(vendor, product, running)
            || !platform.verify(&header)
        {
            return Err(bad(read));
        }
        Ok(())
    }

    // ----- the provider's side -------------------------------------------------

    /// A ReceiveInit for an image the OTA Provider offers on `session`:
    /// block sizes as 11.20.3.5 sets them, and Receiver drive unless the
    /// session is over TCP and the requestor proposed only Sender drive.
    /// `None` when the designator names no such image.
    pub(super) fn ota_serve(
        &mut self,
        session: SessionHandle,
        init: &bdx::Init,
    ) -> Option<Result<(Transfer, Vec<bdx::Outgoing>), u16>> {
        let file = self.core().ota_provider.as_ref()?.file(&init.designator)?;
        let tcp = matches!(
            self.sessions.message_layer().session_link(session),
            Some(Link::Tcp(_))
        );
        // Over TCP up to 8192 octets when the session takes them; elsewhere
        // up to 1024.
        let most = if tcp {
            OTA_BLOCK_TCP.min(self.bdx_block_cap(session))
        } else {
            OTA_BLOCK
        };
        Some((|| {
            let mut init = init.clone();
            if init.control.receiver_drive {
                init.control.sender_drive = false;
            } else if !tcp || !init.control.sender_drive {
                return Err(bdx::code::TRANSFER_METHOD_NOT_SUPPORTED);
            }
            let asked = init.max_block_size;
            // Up to 128 bytes exactly as asked; above, a power of two.
            let block = if asked <= 128 {
                asked
            } else {
                let cap = asked.min(most);
                1u16 << (15 - cap.leading_zeros())
            };
            let offset = init.start_offset.unwrap_or(0);
            let len = file.len();
            if offset > len {
                return Err(bdx::code::BAD_MESSAGE_CONTENTS);
            }
            let source = file
                .open(offset)
                .map_err(|_| bdx::code::TRANSFER_FAILED_UNKNOWN_ERROR)?;
            Transfer::accept_receive(
                &init,
                source,
                bdx::Answer {
                    max_block_size: block,
                    remaining: Some(len - offset),
                    metadata: Vec::new(),
                },
            )
        })())
    }

    fn ota_send_announcements(&mut self, now: Instant) -> bool {
        if self.ota.announce_at.is_none_or(|t| t > now) {
            return false;
        }
        let Some(a) = self.ota.announcements.pop_front() else {
            self.ota.announce_at = None;
            return false;
        };
        self.ota.announce_at =
            (!self.ota.announcements.is_empty()).then_some(now + ANNOUNCE_SPACING);
        self.ota.last_announce = Some(now);
        let (local, vendor) = {
            let c = self.core();
            (c.fabrics.get(a.fabric).map(|f| f.node_id), c.info.vendor_id)
        };
        let Some(local) = local else {
            return true;
        };
        let mut m = vec![
            c(0, Value::Unsigned(local)),
            c(1, Value::Unsigned(vendor.into())),
            c(2, Value::Unsigned(a.reason as u64)),
        ];
        if let Some(md) = a.metadata {
            m.push(c(3, Value::Bytes(md)));
        }
        m.push(c(4, Value::Unsigned(prov::ENDPOINT.into())));
        let to = ProviderLocation {
            fabric_index: a.fabric,
            node_id: a.node,
            endpoint: a.endpoint,
        };
        self.ota_job(
            Work::Announce,
            to,
            req::ID,
            req::cmd::ANNOUNCE_OTA_PROVIDER,
            None,
            Value::Structure(m),
            now,
        );
        true
    }
}
