//! The commissioning flow as a commissioner runs it (5.5), as a state
//! machine with no I/O: it says what to send next and is told what came
//! back, one step at a time. Each step waits for its response before the
//! next begins.
//!
//! The flow, after a PASE session is up on the commissioning channel:
//! read what the commissionee offers, arm the fail-safe, set the
//! regulatory configuration when there is a Wi-Fi or Thread interface,
//! send the user's Terms and Conditions acknowledgements, attest the
//! device, have it make an operational key, install the root and the NOC,
//! label the fabric, read access restrictions, write the access control
//! list, configure and join the operational network, then (as the
//! administrator) open CASE over the operational network and send
//! CommissioningComplete. Time setup and the restriction review follow.

use std::time::{Duration, Instant};

use weft_crypto::Drbg;
use weft_im::{AttributeData, AttributePath, AttributeReport, InvokeResponse, Status};
use weft_tlv::Value;

use crate::attestation::{self, BasicInfo, Evidence, Ledger, NONCE_LEN, Report, TrustStore};
use crate::fields::{self, Attributes, structure};
use crate::ids::{
    access_control as ac, basic_information as bi, general_commissioning as gc,
    network_commissioning as nc, operational_credentials as oc, time_synchronization as ts,
};
use crate::issuer::{Authority, Cat, IssueError, NocChain};
use crate::joint_fabric as jf;
use crate::revocation::RevocationSource;

/// Where the commissionee is to be used (RegulatoryLocationTypeEnum).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Location {
    /// Indoor.
    Indoor = 0,
    /// Outdoor.
    Outdoor = 1,
    /// Indoor and outdoor.
    IndoorOutdoor = 2,
}

/// The regulatory information a commissioner must have (5.5 step 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Regulatory {
    /// Where the device will be.
    pub location: Location,
    /// ISO 3166-1 alpha-2 country code, or "XX".
    pub country_code: String,
}

/// Credentials for the operational network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetworkCredentials {
    /// A Wi-Fi network.
    WiFi {
        /// The SSID, which is also its NetworkID.
        ssid: Vec<u8>,
        /// The passphrase or PSK.
        credentials: Vec<u8>,
    },
    /// A Thread network.
    Thread {
        /// The Operational Dataset TLVs.
        dataset: Vec<u8>,
    },
}

impl NetworkCredentials {
    /// The NetworkID: the SSID, or the Thread Extended PAN ID.
    pub fn network_id(&self) -> Option<Vec<u8>> {
        match self {
            Self::WiFi { ssid, .. } => Some(ssid.clone()),
            Self::Thread { dataset } => thread_extended_pan_id(dataset).map(|x| x.to_vec()),
        }
    }

    fn feature(&self) -> u32 {
        match self {
            Self::WiFi { .. } => nc::FEATURE_WIFI,
            Self::Thread { .. } => nc::FEATURE_THREAD,
        }
    }
}

/// The Extended PAN ID (TLV type 2) of a Thread Operational Dataset.
pub fn thread_extended_pan_id(dataset: &[u8]) -> Option<[u8; 8]> {
    let mut i = 0;
    while i + 2 <= dataset.len() {
        let (t, l) = (dataset[i], usize::from(dataset[i + 1]));
        let v = dataset.get(i + 2..i + 2 + l)?;
        if t == 2 {
            return v.try_into().ok();
        }
        i += 2 + l;
    }
    None
}

/// One time zone (TimeZoneStruct).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimeZone {
    /// Offset from UTC in seconds.
    pub offset: i32,
    /// UTC time, epoch-us, from which it applies.
    pub valid_at: u64,
    /// Its name.
    pub name: Option<String>,
}

/// One DST offset (DSTOffsetStruct).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DstOffset {
    /// The offset in seconds.
    pub offset: i32,
    /// Epoch-us from which it applies.
    pub valid_starting: u64,
    /// Epoch-us until which it applies; `None` for ever.
    pub valid_until: Option<u64>,
}

/// What to set on a commissionee with a Time Synchronization server after
/// commissioning completes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimeSetup {
    /// The time zones, for the TimeZone feature.
    pub time_zones: Vec<TimeZone>,
    /// The DST offsets, sent when the device says it needs them.
    pub dst_offsets: Vec<DstOffset>,
    /// A default NTP server, for the NTPClient feature when none is set.
    pub default_ntp: Option<String>,
    /// A trusted time source on the fabric (Node ID, endpoint), for the
    /// TimeSyncClient feature when none is set.
    pub trusted_time_source: Option<(u64, u16)>,
}

/// What to do when attestation fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttestationPolicy {
    /// Stop commissioning.
    Deny,
    /// Ask the user, with the report.
    Ask,
    /// Carry on (development and homebrew devices).
    Allow,
}

/// Terms and Conditions as this commissioner handles them (5.7.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Terms {
    /// Whether this commissioner supports the Enhanced Setup Flow's TC
    /// step.
    pub supported: bool,
    /// Responses already given by the user (presented before PASE, or
    /// cached): the version accepted and the acknowledgement bits.
    pub responses: Option<(u16, u16)>,
}

/// Everything the flow needs to know up front.
#[derive(Clone, Debug)]
pub struct Params {
    /// The fabric to commission into, issued by the authority.
    pub fabric_id: u64,
    /// The Node ID to give the commissionee; `None` to allocate one.
    pub node_id: Option<u64>,
    /// CATs for the commissionee's NOC.
    pub cats: Vec<Cat>,
    /// Fail-safe expiry in seconds; `None` to use what the device
    /// suggests in BasicCommissioningInfo.
    pub fail_safe_seconds: Option<u16>,
    /// Regulatory information.
    pub regulatory: Regulatory,
    /// The operational network, if the commissionee is not on it yet.
    pub network: Option<NetworkCredentials>,
    /// The fabric label shown to the user.
    pub fabric_label: String,
    /// AdminVendorId: the commissioner's own Vendor ID, as listed in the
    /// ledger's vendor schema.
    pub admin_vendor_id: u16,
    /// CaseAdminSubject: the administrator's Node ID or a CAT subject.
    pub case_admin_subject: u64,
    /// The whole Access Control list to write for the fabric, in one
    /// write, if the entry AddNOC makes is not enough.
    pub acl: Option<Value>,
    /// Terms and Conditions support.
    pub terms: Terms,
    /// Attestation failure policy.
    pub attestation_policy: AttestationPolicy,
    /// Time setup after commissioning.
    pub time: Option<TimeSetup>,
    /// Whether to end the fail-safe at once (ArmFailSafe with 0) when the
    /// flow fails, instead of waiting for it to run out.
    pub expire_fail_safe_on_failure: bool,
    /// Whether to start the review of fabric restrictions after
    /// commissioning, when the device reports any.
    pub review_restrictions: bool,
    /// Whether only the concurrent connection flow will do: a commissionee
    /// that cannot keep its commissioning channel while it joins the
    /// operational network is refused (as when one Fabric Synchronizing
    /// Administrator commissions another, 12.6.8.4).
    pub concurrent_only: bool,
    /// The Joint Commissioning Method (Core 12.2.5), when the
    /// commissionee is another ecosystem's Joint Fabric Administrator and
    /// this commissioner the Anchor Administrator: set with
    /// [`crate::joint_fabric::jcm_params`].
    pub joint: Option<crate::joint_fabric::Jcm>,
}

impl Params {
    /// Defaults for commissioning into `fabric_id` by an administrator
    /// with Node ID `admin`.
    pub fn new(fabric_id: u64, admin: u64, admin_vendor_id: u16) -> Self {
        Self {
            fabric_id,
            node_id: None,
            cats: Vec::new(),
            fail_safe_seconds: None,
            regulatory: Regulatory {
                location: Location::Indoor,
                country_code: "XX".into(),
            },
            network: None,
            fabric_label: String::new(),
            admin_vendor_id,
            case_admin_subject: admin,
            acl: None,
            terms: Terms::default(),
            attestation_policy: AttestationPolicy::Deny,
            time: None,
            expire_fail_safe_on_failure: true,
            review_restrictions: false,
            concurrent_only: false,
            joint: None,
        }
    }
}

/// Which session a request goes over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    /// The PASE session on the commissioning channel.
    Pase,
    /// The CASE session over the operational network.
    Case,
}

/// A request to send.
#[derive(Clone, Debug, PartialEq)]
pub enum Request {
    /// Read these attributes, fabric-filtered.
    Read(Vec<AttributePath>),
    /// Read these attributes without fabric filtering: every fabric's
    /// entries of fabric-scoped lists, sensitive fields left out.
    ReadAll(Vec<AttributePath>),
    /// Invoke one command.
    Invoke {
        /// Endpoint.
        endpoint: u16,
        /// Cluster.
        cluster: u32,
        /// Command.
        command: u32,
        /// Its fields.
        fields: Value,
        /// The response command expected, or `None` for a status.
        response: Option<u32>,
        /// Whether it needs a Timed Invoke.
        timed: bool,
        /// Whether to wait for the response; when not, the next step
        /// follows as soon as it is sent.
        wait: bool,
    },
    /// Write attributes.
    Write(Vec<AttributeData>),
}

/// What the flow wants done next.
#[derive(Clone, Debug, PartialEq)]
pub enum Output {
    /// Send a request and reply with its outcome.
    Send(Channel, Request),
    /// Find the commissionee on the operational network (operational
    /// discovery) and open CASE with it on the fabric.
    OpenCase {
        /// The fabric.
        fabric_id: u64,
        /// The commissionee's Node ID.
        node_id: u64,
    },
    /// Close the PASE session.
    ClosePase,
    /// Ask the user or application.
    Ask(Question),
    /// The flow is over.
    Done(Box<Result<Commissioned, Failed>>),
}

/// Something to decide.
#[derive(Clone, Debug, PartialEq)]
pub enum Question {
    /// Attestation failed: proceed anyway? The report says why, so that
    /// the warning can fit the reason.
    Attestation(Box<Report>),
    /// The device needs Terms and Conditions accepted, at least this
    /// version, and no responses were given.
    Terms {
        /// TCMinRequiredVersion.
        min_version: u16,
    },
    /// The device runs without operational power: answer once it is
    /// powered and able to join the network.
    Power,
    /// Joint Commissioning Method, step 4.d: onboard this fabric of the
    /// other ecosystem? Proceed to go on, decline to end.
    JointFabric(Box<crate::joint_fabric::JointPrompt>),
    /// A step of the network or setup part failed and the flow can go
    /// back to the step its restart names, over the same PASE session:
    /// proceed to try again (new network credentials may be given
    /// first), decline to end with this failure.
    Retry(Box<Failed>),
}

/// The answer to a [`Question`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// Go on.
    Proceed,
    /// Stop.
    Decline,
    /// The user's Terms and Conditions responses: version and bits.
    Terms(u16, u16),
}

/// The outcome of a request.
#[derive(Clone, Debug, PartialEq)]
pub enum Reply {
    /// Read: the attribute reports.
    Read(Vec<AttributeReport>),
    /// Invoke: the response, or `None` if it was not waited for.
    Invoke(Option<InvokeResponse>),
    /// Write: one status per path written.
    Write(Vec<Status>),
    /// CASE is up.
    CaseOpen,
    /// The PASE session is closed.
    PaseClosed,
    /// The request failed: an error status for the whole interaction, or
    /// `None` when no response came (delivery failed or timed out).
    Failed(Option<Status>),
}

/// The steps of the flow, as named in a failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Reading what the commissionee offers.
    ReadInfo,
    /// ArmFailSafe.
    ArmFailSafe,
    /// SetRegulatoryConfig.
    Regulatory,
    /// SetTCAcknowledgements.
    Terms,
    /// Device attestation.
    Attestation,
    /// CSRRequest.
    Csr,
    /// AddTrustedRootCertificate.
    AddRoot,
    /// AddNOC.
    AddNoc,
    /// UpdateFabricLabel.
    FabricLabel,
    /// Reading the Commissioning Access Restriction List.
    Restrictions,
    /// Writing the ACL.
    Acl,
    /// Configuring and joining the operational network.
    Network,
    /// Waiting for operational power.
    Power,
    /// Operational discovery and CASE.
    Case,
    /// CommissioningComplete.
    Complete,
    /// Time setup.
    Time,
    /// The steps of the Joint Commissioning Method (12.2.5 steps 4, 6, 7).
    Joint,
    /// ReviewFabricRestrictions.
    Review,
}

/// Why the flow failed.
#[derive(Clone, Debug, PartialEq)]
pub enum Reason {
    /// An interaction failed with this status, or without a response.
    Status(Option<Status>),
    /// A General Commissioning ErrorCode other than OK.
    CommissioningError(u64),
    /// A NOCResponse StatusCode other than OK.
    NocStatus(u64),
    /// A NetworkingStatus other than Success, on every interface tried.
    Networking(u64),
    /// Attestation failed and the policy or the user said no.
    Attestation(Box<Report>),
    /// The CSRResponse is not acceptable.
    Csr(attestation::CsrError),
    /// No NOC could be issued.
    Issue(IssueError),
    /// The user declined (the Terms and Conditions, or after a warning).
    Declined,
    /// The response was not what the command defines.
    Malformed(&'static str),
    /// No usable network interface matches the credentials.
    NoInterface,
    /// The commissionee does not support the concurrent connection flow,
    /// and the parameters asked for it.
    NotConcurrent,
    /// A step of the Joint Commissioning Method failed.
    Joint(crate::joint_fabric::JcmFailure),
}

/// Where the flow must go back to (5.5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Restart {
    /// Discovery and a new commissioning channel.
    Discovery,
    /// The operational network configuration, over the same PASE session.
    Network,
    /// Operational discovery and CASE again (setup phase step 1): a
    /// device commissioned without operational power over a
    /// non-concurrent channel.
    Setup,
    /// Nothing: the user chose to stop.
    None,
}

/// A failed flow.
#[derive(Clone, Debug, PartialEq)]
pub struct Failed {
    /// The step that failed.
    pub step: Step,
    /// Why.
    pub reason: Reason,
    /// Where to start again.
    pub restart: Restart,
}

/// A commissioned node.
#[derive(Clone, Debug, PartialEq)]
pub struct Commissioned {
    /// Its Node ID.
    pub node_id: u64,
    /// The fabric.
    pub fabric_id: u64,
    /// The FabricIndex the node gave the fabric.
    pub fabric_index: u8,
    /// The attestation report, including notices for the user.
    pub attestation: Report,
    /// The network interface configured: endpoint and NetworkID.
    pub network: Option<(u16, Vec<u8>)>,
    /// The Commissioning Access Restriction List entries read.
    pub restrictions: Vec<Value>,
    /// The review token, if a review was started.
    pub review_token: Option<u64>,
    /// The time source node (Node ID, endpoint) whose ACL should grant
    /// the new node View on Time Synchronization.
    pub time_source_access: Option<(u64, u16)>,
    /// The Terms and Conditions version and bits sent, for caching.
    pub terms: Option<(u16, u16)>,
    /// Whether the concurrent connection flow was used.
    pub concurrent: bool,
    /// What the Joint Commissioning Method gave, when it ran.
    pub joint: Option<crate::joint_fabric::Joined>,
}

/// What the flow borrows from its owner at each step.
pub struct Env<'a> {
    /// The certificate authority of the fabric.
    pub authority: &'a mut Authority,
    /// The random source for nonces and keys.
    pub drbg: &'a mut Drbg,
    /// The trusted PAAs and CD signers.
    pub trust: &'a TrustStore,
    /// Revocation information.
    pub revocation: &'a dyn RevocationSource,
    /// The ledger.
    pub ledger: &'a dyn Ledger,
    /// The attestation challenge of the PASE session.
    pub challenge: [u8; 16],
    /// The current time.
    pub now: Instant,
    /// The UTC time, as microseconds since 1970-01-01 (Unix), at some
    /// instant, if known.
    pub utc: Option<(u64, Instant)>,
}

impl Env<'_> {
    fn utc_now(&self) -> Option<u64> {
        self.utc
            .map(|(us, at)| us + self.now.saturating_duration_since(at).as_micros() as u64)
    }
}

/// What came in for the current step.
#[derive(Clone, Debug, PartialEq)]
pub enum Input {
    /// Begin, with PASE established.
    Start,
    /// The outcome of the last request.
    Reply(Reply),
    /// The answer to the last question.
    Answer(Answer),
}

#[derive(Clone, Debug, PartialEq)]
enum State {
    Idle,
    ReadInfo,
    ReadMore,
    Arm,
    Regulatory,
    TermsAsk,
    Terms,
    Dac,
    Pai,
    Attest,
    AttestAsk,
    Csr,
    AddRoot,
    AddNoc,
    Label,
    Restrictions,
    Acl,
    NetAdd(usize),
    NetArm(usize),
    NetConnect(usize),
    NetRemove(usize),
    PowerAsk,
    Case,
    Complete,
    ClosePase,
    TimeUtc,
    TimeZone,
    TimeDst,
    TimeNtp,
    TimeTrusted,
    Review,
    Expire(Box<Failed>),
    RetryAsk(Box<Failed>),
    NetUndo,
    JcmDescriptor,
    JcmFabric,
    JcmVid,
    JcmAsk,
    JcmAnnounce,
    JcmCsr,
    JcmIcac,
    Done,
}

/// The commissioning flow for one commissionee.
pub struct Commissioning {
    params: Params,
    state: State,
    breadcrumb: u64,
    attrs: Attributes,
    concurrent: bool,
    without_power: bool,
    dac: Vec<u8>,
    pai: Vec<u8>,
    attestation_nonce: [u8; NONCE_LEN],
    csr_nonce: [u8; NONCE_LEN],
    report: Option<Report>,
    node_id: u64,
    fabric_index: u8,
    interfaces: Vec<u16>,
    network: Option<(u16, Vec<u8>)>,
    network_error: Option<u64>,
    restrictions: Vec<Value>,
    review_token: Option<u64>,
    terms_sent: Option<(u16, u16)>,
    dst_required: bool,
    pase_open: bool,
    armed: bool,
    pending_noc: Option<NocChain>,
    jcm: crate::joint_fabric::JcmRun,
}

fn invoke(
    endpoint: u16,
    cluster: u32,
    command: u32,
    f: Vec<(u8, Value)>,
    response: Option<u32>,
) -> Request {
    Request::Invoke {
        endpoint,
        cluster,
        command,
        fields: structure(f),
        response,
        timed: false,
        wait: true,
    }
}

fn u(v: u64) -> Value {
    Value::Unsigned(v)
}

fn b(v: &[u8]) -> Value {
    Value::Bytes(v.to_vec())
}

/// The minimum time a commissioner waits for a response while the
/// fail-safe is armed (5.5.1).
pub const MIN_RESPONSE_WAIT: Duration = Duration::from_secs(30);

/// The time the message layer may take to get one request and its
/// response through with every retransmission MRP allows, at the default
/// idle interval and the largest jitter (4.12.2.1, 4.12.8): what a client
/// adds to an operation's own time before calling it timed out
/// (CORE-11.9.7.1-005).
pub fn transport_margin() -> Duration {
    use weft_message::mrp::{MRP_MAX_TRANSMISSIONS, MrpParameters, backoff};
    let idle = MrpParameters::default().idle_interval;
    let one: Duration = (0..MRP_MAX_TRANSMISSIONS)
        .map(|n| backoff(idle, n, 0.999_999))
        .sum();
    2 * one
}

impl Commissioning {
    /// A flow with these parameters.
    pub fn new(params: Params) -> Self {
        Self {
            params,
            state: State::Idle,
            breadcrumb: 0,
            attrs: Attributes::default(),
            concurrent: true,
            without_power: false,
            dac: Vec::new(),
            pai: Vec::new(),
            attestation_nonce: [0; NONCE_LEN],
            csr_nonce: [0; NONCE_LEN],
            report: None,
            node_id: 0,
            fabric_index: 0,
            interfaces: Vec::new(),
            network: None,
            network_error: None,
            restrictions: Vec::new(),
            review_token: None,
            terms_sent: None,
            dst_required: false,
            pase_open: true,
            armed: false,
            pending_noc: None,
            jcm: Default::default(),
        }
    }

    /// The parameters.
    pub fn params(&self) -> &Params {
        &self.params
    }

    /// Whether the fail-safe is armed on the commissionee as far as the
    /// flow knows: responses are then given at least
    /// [`MIN_RESPONSE_WAIT`].
    pub fn fail_safe_armed(&self) -> bool {
        self.armed
    }

    /// The Node ID allocated to the commissionee, once it is.
    pub fn node_id(&self) -> Option<u64> {
        (self.node_id != 0).then_some(self.node_id)
    }

    /// Replaces the operational network credentials, for instance before
    /// answering [`Question::Retry`] with new ones.
    pub fn set_network(&mut self, network: Option<NetworkCredentials>) {
        self.params.network = network;
    }

    /// Whether the commissionee keeps the commissioning channel while it
    /// joins the operational network.
    pub fn concurrent(&self) -> bool {
        self.concurrent
    }

    fn next_breadcrumb(&mut self) -> Value {
        self.breadcrumb += 1;
        u(self.breadcrumb)
    }

    fn fail(&mut self, step: Step, reason: Reason) -> Output {
        let joint = self.params.joint.is_some();
        let restart = match (&reason, step) {
            (Reason::Declined, _) => Restart::None,
            // The Joint Commissioning Method ends on a failure of its own
            // steps, or of AddNOC (12.2.5 steps 4, 5, 7).
            (_, Step::Joint) => Restart::None,
            (Reason::NocStatus(_), Step::AddNoc) if joint => Restart::None,
            (_, Step::Network | Step::Power | Step::Case | Step::Complete) if self.concurrent => {
                Restart::Network
            }
            (_, Step::Case | Step::Complete) if self.without_power => Restart::Setup,
            (_, Step::Time | Step::Review) => Restart::None,
            _ => Restart::Discovery,
        };
        let f = Failed {
            step,
            reason,
            restart,
        };
        // Failures from the network configuration on go back to that step
        // (or to the setup phase) rather than to discovery (5.5.1): the
        // owner decides whether to go again.
        if matches!(restart, Restart::Network | Restart::Setup) {
            self.state = State::RetryAsk(Box::new(f.clone()));
            return Output::Ask(Question::Retry(Box::new(f)));
        }
        // A commissioner going back to discovery may end the fail-safe at
        // once instead of waiting for it to expire.
        if self.armed
            && self.pase_open
            && (restart == Restart::Discovery || (joint && restart == Restart::None))
            && self.params.expire_fail_safe_on_failure
        {
            self.state = State::Expire(Box::new(f));
            return Output::Send(
                Channel::Pase,
                invoke(
                    0,
                    gc::ID,
                    gc::ARM_FAIL_SAFE,
                    vec![(0, u(0)), (1, u(self.breadcrumb))],
                    Some(gc::ARM_FAIL_SAFE_RESPONSE),
                ),
            );
        }
        self.state = State::Done;
        Output::Done(Box::new(Err(f)))
    }

    /// Feeds the flow and gets what to do next.
    pub fn step(&mut self, env: &mut Env<'_>, input: Input) -> Output {
        match self.advance(env, input) {
            Ok(o) => o,
            Err((step, reason)) => self.fail(step, reason),
        }
    }

    fn command_response(reply: &Input, step: Step) -> Result<&Value, (Step, Reason)> {
        match reply {
            Input::Reply(Reply::Invoke(Some(r))) => match r {
                InvokeResponse::Command(c) => c
                    .fields
                    .as_ref()
                    .ok_or((step, Reason::Malformed("no fields"))),
                InvokeResponse::Status(s) => Err((step, Reason::Status(Some(s.status.status)))),
            },
            Input::Reply(Reply::Failed(s)) => Err((step, Reason::Status(*s))),
            _ => Err((step, Reason::Malformed("unexpected reply"))),
        }
    }

    fn status_ok(reply: &Input, step: Step) -> Result<(), (Step, Reason)> {
        match reply {
            Input::Reply(Reply::Invoke(Some(InvokeResponse::Status(s)))) => {
                if s.status.status == Status::SUCCESS {
                    Ok(())
                } else {
                    Err((step, Reason::Status(Some(s.status.status))))
                }
            }
            Input::Reply(Reply::Invoke(_)) => Ok(()),
            Input::Reply(Reply::Failed(s)) => Err((step, Reason::Status(*s))),
            _ => Err((step, Reason::Malformed("unexpected reply"))),
        }
    }

    fn gc_error(f: &Value, step: Step) -> Result<(), (Step, Reason)> {
        match fields::uint(f, 0) {
            Some(0) => Ok(()),
            Some(e) => Err((step, Reason::CommissioningError(e))),
            None => Err((step, Reason::Malformed("ErrorCode"))),
        }
    }

    fn feature(&self, endpoint: u16, cluster: u32) -> Option<u32> {
        self.attrs
            .get(endpoint, cluster, crate::ids::FEATURE_MAP)
            .and_then(fields::as_uint)
            .map(|v| v as u32)
    }

    /// The fail-safe expiry to arm with: the one asked for, else the
    /// commissionee's FailSafeExpiryLengthSeconds.
    fn fail_safe_expiry(&self) -> u64 {
        self.params
            .fail_safe_seconds
            .map(u64::from)
            .unwrap_or_else(|| {
                self.attr(gc::ID, gc::BASIC_COMMISSIONING_INFO)
                    .and_then(|v| fields::uint(v, 0))
                    .unwrap_or(60)
            })
    }

    /// ConnectMaxTimeSeconds of the interface on endpoint `ep`.
    fn connect_max(&self, ep: u16) -> u64 {
        self.attrs
            .get(ep, nc::ID, nc::CONNECT_MAX_TIME_SECONDS)
            .and_then(fields::as_uint)
            .unwrap_or(0)
    }

    /// The least time to wait for the response to `request` to the
    /// commissionee, beyond the general minimum: a ConnectNetwork is not
    /// given up on before its interface's ConnectMaxTimeSeconds, nor a
    /// ScanNetworks before its ScanMaxTimeSeconds (Core 11.9.7.1,
    /// 11.9.7.8).
    pub fn response_wait(&self, request: &Request) -> Option<Duration> {
        let Request::Invoke {
            endpoint,
            cluster: nc::ID,
            command,
            ..
        } = request
        else {
            return None;
        };
        let attribute = match *command {
            nc::CONNECT_NETWORK => nc::CONNECT_MAX_TIME_SECONDS,
            nc::SCAN_NETWORKS => nc::SCAN_MAX_TIME_SECONDS,
            _ => return None,
        };
        let s = self
            .attrs
            .get(*endpoint, nc::ID, attribute)
            .and_then(fields::as_uint)?;
        // Beyond the interface's own time, the message layer's retries of
        // the request and of its response (CORE-11.9.7.1-005).
        Some(Duration::from_secs(s) + transport_margin())
    }

    /// How long to look for the commissionee on the operational network,
    /// with operational discovery and CASE, after a ConnectNetwork it does
    /// not answer because it left the commissioning channel to join
    /// (non-concurrent connection): its ConnectMaxTimeSeconds and then the
    /// fail-safe expiry the flow armed for the discovery that follows
    /// (CORE-11.9.7.8-009). After that the commissionee has gone back to
    /// its previous configuration. `None` while the flow is not there, or
    /// with concurrent connection (the response says how it went).
    pub fn case_wait(&self) -> Option<Duration> {
        if self.concurrent {
            return None;
        }
        let (ep, _) = self.network.as_ref()?;
        Some(Duration::from_secs(
            self.fail_safe_expiry() + self.connect_max(*ep),
        ))
    }

    fn attr(&self, cluster: u32, attribute: u32) -> Option<&Value> {
        self.attrs.get(0, cluster, attribute)
    }

    fn has_radio(&self) -> bool {
        self.attrs
            .on_all(nc::ID, crate::ids::FEATURE_MAP)
            .iter()
            .any(|(_, v)| {
                fields::as_uint(v)
                    .is_some_and(|f| f as u32 & (nc::FEATURE_WIFI | nc::FEATURE_THREAD) != 0)
            })
    }

    fn advance(&mut self, env: &mut Env<'_>, input: Input) -> Result<Output, (Step, Reason)> {
        let state = std::mem::replace(&mut self.state, State::Done);
        match state {
            State::Idle => {
                if input != Input::Start {
                    return Err((Step::ReadInfo, Reason::Malformed("not started")));
                }
                // The commissionee arms its fail-safe by itself once PASE
                // is up (5.5 step 6).
                self.armed = true;
                self.state = State::ReadInfo;
                let p = |c, a| AttributePath::new(0, c, a);
                let mut nc_all = AttributePath::new(0, nc::ID, crate::ids::FEATURE_MAP);
                nc_all.endpoint = None;
                // How long each interface may take to scan and to
                // connect (Core 11.9.6.3, 11.9.6.4): the fail-safe and
                // the waits for the responses allow for it.
                let mut nc_scan = AttributePath::new(0, nc::ID, nc::SCAN_MAX_TIME_SECONDS);
                nc_scan.endpoint = None;
                let mut nc_connect = AttributePath::new(0, nc::ID, nc::CONNECT_MAX_TIME_SECONDS);
                nc_connect.endpoint = None;
                Ok(Output::Send(
                    Channel::Pase,
                    Request::Read(vec![
                        p(gc::ID, gc::BASIC_COMMISSIONING_INFO),
                        p(gc::ID, gc::SUPPORTS_CONCURRENT_CONNECTION),
                        p(gc::ID, gc::LOCATION_CAPABILITY),
                        p(gc::ID, crate::ids::FEATURE_MAP),
                        p(bi::ID, bi::VENDOR_ID),
                        p(bi::ID, bi::PRODUCT_ID),
                        p(bi::ID, bi::SOFTWARE_VERSION),
                        nc_all,
                        nc_scan,
                        nc_connect,
                        p(ts::ID, crate::ids::FEATURE_MAP),
                    ]),
                ))
            }
            State::ReadInfo => {
                let Input::Reply(Reply::Read(r)) = &input else {
                    return Err((Step::ReadInfo, Reason::Status(failed_status(&input))));
                };
                self.attrs.extend(r);
                self.concurrent = self
                    .attr(gc::ID, gc::SUPPORTS_CONCURRENT_CONNECTION)
                    .and_then(fields::as_bool)
                    .unwrap_or(true);
                if self.params.concurrent_only && !self.concurrent {
                    return Err((Step::ReadInfo, Reason::NotConcurrent));
                }
                self.state = State::ReadMore;
                let p = |c, a| AttributePath::new(0, c, a);
                Ok(Output::Send(
                    Channel::Pase,
                    Request::Read(vec![
                        p(gc::ID, gc::TC_ACKNOWLEDGEMENTS_REQUIRED),
                        p(gc::ID, gc::TC_MIN_REQUIRED_VERSION),
                        p(gc::ID, gc::IS_COMMISSIONING_WITHOUT_POWER),
                        p(ts::ID, ts::TRUSTED_TIME_SOURCE),
                        p(ts::ID, ts::DEFAULT_NTP),
                        p(ac::ID, crate::ids::FEATURE_MAP),
                    ]),
                ))
            }
            State::ReadMore => {
                let Input::Reply(Reply::Read(r)) = &input else {
                    return Err((Step::ReadInfo, Reason::Status(failed_status(&input))));
                };
                self.attrs.extend(r);
                self.without_power = self
                    .attr(gc::ID, gc::IS_COMMISSIONING_WITHOUT_POWER)
                    .and_then(fields::as_bool)
                    .unwrap_or(false);
                let expiry = self.fail_safe_expiry();
                self.state = State::Arm;
                let bc = self.next_breadcrumb();
                Ok(Output::Send(
                    Channel::Pase,
                    invoke(
                        0,
                        gc::ID,
                        gc::ARM_FAIL_SAFE,
                        vec![(0, u(expiry)), (1, bc)],
                        Some(gc::ARM_FAIL_SAFE_RESPONSE),
                    ),
                ))
            }
            State::Arm => {
                let f = Self::command_response(&input, Step::ArmFailSafe)?;
                Self::gc_error(f, Step::ArmFailSafe)?;
                self.armed = true;
                if self.has_radio() {
                    // Stay within what the device can do.
                    let cap = self
                        .attr(gc::ID, gc::LOCATION_CAPABILITY)
                        .and_then(fields::as_uint)
                        .unwrap_or(2);
                    let want = self.params.regulatory.location as u64;
                    let location = if cap == 2 { want } else { cap };
                    self.state = State::Regulatory;
                    let bc = self.next_breadcrumb();
                    return Ok(Output::Send(
                        Channel::Pase,
                        invoke(
                            0,
                            gc::ID,
                            gc::SET_REGULATORY_CONFIG,
                            vec![
                                (0, u(location)),
                                (1, Value::Utf8(self.params.regulatory.country_code.clone())),
                                (2, bc),
                            ],
                            Some(gc::SET_REGULATORY_CONFIG_RESPONSE),
                        ),
                    ));
                }
                self.after_regulatory()
            }
            State::Regulatory => {
                let f = Self::command_response(&input, Step::Regulatory)?;
                Self::gc_error(f, Step::Regulatory)?;
                self.after_regulatory()
            }
            State::TermsAsk => match input {
                Input::Answer(Answer::Terms(v, acks)) => self.send_terms(v, acks),
                _ => Err((Step::Terms, Reason::Declined)),
            },
            State::Terms => {
                let f = Self::command_response(&input, Step::Terms)?;
                Self::gc_error(f, Step::Terms)?;
                self.start_attestation()
            }
            State::Dac => {
                let f = Self::command_response(&input, Step::Attestation)?;
                self.dac = fields::bytes(f, 0)
                    .ok_or((Step::Attestation, Reason::Malformed("Certificate")))?
                    .to_vec();
                self.state = State::Pai;
                Ok(Output::Send(
                    Channel::Pase,
                    invoke(
                        0,
                        oc::ID,
                        oc::CERTIFICATE_CHAIN_REQUEST,
                        vec![(0, u(2))],
                        Some(oc::CERTIFICATE_CHAIN_RESPONSE),
                    ),
                ))
            }
            State::Pai => {
                let f = Self::command_response(&input, Step::Attestation)?;
                self.pai = fields::bytes(f, 0)
                    .ok_or((Step::Attestation, Reason::Malformed("Certificate")))?
                    .to_vec();
                env.drbg.generate(&mut self.attestation_nonce, &[]);
                self.state = State::Attest;
                Ok(Output::Send(
                    Channel::Pase,
                    invoke(
                        0,
                        oc::ID,
                        oc::ATTESTATION_REQUEST,
                        vec![(0, b(&self.attestation_nonce))],
                        Some(oc::ATTESTATION_RESPONSE),
                    ),
                ))
            }
            State::Attest => {
                let f = Self::command_response(&input, Step::Attestation)?;
                let elements = fields::bytes(f, 0)
                    .ok_or((Step::Attestation, Reason::Malformed("AttestationElements")))?;
                let signature: [u8; 64] = fields::bytes(f, 1)
                    .and_then(|s| s.try_into().ok())
                    .ok_or((Step::Attestation, Reason::Malformed("AttestationSignature")))?;
                let basic = BasicInfo {
                    vendor_id: self
                        .attr(bi::ID, bi::VENDOR_ID)
                        .and_then(fields::as_uint)
                        .unwrap_or(0) as u16,
                    product_id: self
                        .attr(bi::ID, bi::PRODUCT_ID)
                        .and_then(fields::as_uint)
                        .unwrap_or(0) as u16,
                    software_version: self
                        .attr(bi::ID, bi::SOFTWARE_VERSION)
                        .and_then(fields::as_uint)
                        .unwrap_or(0) as u32,
                };
                let report = attestation::verify(
                    &Evidence {
                        dac: &self.dac,
                        pai: &self.pai,
                        elements,
                        signature: &signature,
                        nonce: &self.attestation_nonce,
                        challenge: &env.challenge,
                        basic,
                    },
                    env.trust,
                    env.revocation,
                    env.ledger,
                );
                let attested = report.attested();
                self.report = Some(report.clone());
                if attested || self.params.attestation_policy == AttestationPolicy::Allow {
                    return self.after_attestation(env);
                }
                match self.params.attestation_policy {
                    AttestationPolicy::Ask => {
                        self.state = State::AttestAsk;
                        Ok(Output::Ask(Question::Attestation(Box::new(report))))
                    }
                    _ => Err((Step::Attestation, Reason::Attestation(Box::new(report)))),
                }
            }
            State::AttestAsk => match input {
                Input::Answer(Answer::Proceed) => self.after_attestation(env),
                _ => Err((Step::Attestation, Reason::Declined)),
            },
            State::Csr => {
                let f = Self::command_response(&input, Step::Csr)?;
                let elements =
                    fields::bytes(f, 0).ok_or((Step::Csr, Reason::Malformed("NOCSRElements")))?;
                let signature: [u8; 64] = fields::bytes(f, 1)
                    .and_then(|s| s.try_into().ok())
                    .ok_or((Step::Csr, Reason::Malformed("AttestationSignature")))?;
                let dac_key = self
                    .report
                    .as_ref()
                    .and_then(|r| r.device.as_ref())
                    .map(|d| d.dac_public_key)
                    .ok_or((Step::Csr, Reason::Csr(attestation::CsrError::Signature)))?;
                let key = attestation::verify_csr_response(
                    elements,
                    &signature,
                    &dac_key,
                    &env.challenge,
                    &self.csr_nonce,
                )
                .map_err(|e| (Step::Csr, Reason::Csr(e)))?;
                let fabric = self.params.fabric_id;
                let node = env
                    .authority
                    .allocate_node_id(fabric, self.params.node_id, env.drbg)
                    .map_err(|e| (Step::Csr, Reason::Issue(e)))?;
                self.node_id = node;
                let chain = env
                    .authority
                    .issue_noc(fabric, node, &key, &self.params.cats, env.drbg)
                    .map_err(|e| (Step::Csr, Reason::Issue(e)))?;
                self.pending_noc = Some(chain.clone());
                self.state = State::AddRoot;
                Ok(Output::Send(
                    Channel::Pase,
                    invoke(
                        0,
                        oc::ID,
                        oc::ADD_TRUSTED_ROOT_CERTIFICATE,
                        vec![(0, b(&chain.rcac))],
                        None,
                    ),
                ))
            }
            State::AddRoot => {
                Self::status_ok(&input, Step::AddRoot)?;
                let chain = self.pending_noc.clone().expect("issued");
                let ipk = env
                    .authority
                    .fabric(self.params.fabric_id)
                    .map(|f| f.ipk)
                    .ok_or((Step::AddNoc, Reason::Issue(IssueError::FabricId)))?;
                let mut f = vec![(0, b(&chain.noc))];
                if let Some(i) = &chain.icac {
                    f.push((1, b(i)));
                }
                f.push((2, b(&ipk)));
                f.push((3, u(self.params.case_admin_subject)));
                f.push((4, u(u64::from(self.params.admin_vendor_id))));
                self.state = State::AddNoc;
                Ok(Output::Send(
                    Channel::Pase,
                    invoke(0, oc::ID, oc::ADD_NOC, f, Some(oc::NOC_RESPONSE)),
                ))
            }
            State::AddNoc => {
                let f = Self::command_response(&input, Step::AddNoc)?;
                match fields::uint(f, 0) {
                    Some(0) => {}
                    Some(s) => {
                        env.authority
                            .release_node_id(self.params.fabric_id, self.node_id);
                        return Err((Step::AddNoc, Reason::NocStatus(s)));
                    }
                    None => return Err((Step::AddNoc, Reason::Malformed("StatusCode"))),
                }
                self.fabric_index = fields::uint(f, 1)
                    .ok_or((Step::AddNoc, Reason::Malformed("FabricIndex")))?
                    as u8;
                self.state = State::Label;
                Ok(Output::Send(
                    Channel::Pase,
                    invoke(
                        0,
                        oc::ID,
                        oc::UPDATE_FABRIC_LABEL,
                        vec![(0, Value::Utf8(self.params.fabric_label.clone()))],
                        Some(oc::NOC_RESPONSE),
                    ),
                ))
            }
            State::Label => {
                let f = Self::command_response(&input, Step::FabricLabel)?;
                match fields::uint(f, 0) {
                    Some(0) => {}
                    Some(s) => return Err((Step::FabricLabel, Reason::NocStatus(s))),
                    None => return Err((Step::FabricLabel, Reason::Malformed("StatusCode"))),
                }
                let managed = self
                    .feature(0, ac::ID)
                    .is_some_and(|f| f & ac::feature::MANAGED_DEVICE != 0);
                if managed {
                    self.state = State::Restrictions;
                    return Ok(Output::Send(
                        Channel::Pase,
                        Request::Read(vec![AttributePath::new(
                            0,
                            ac::ID,
                            ac::attr::COMMISSIONING_ARL,
                        )]),
                    ));
                }
                self.after_restrictions()
            }
            State::Restrictions => {
                if let Input::Reply(Reply::Read(r)) = &input {
                    let mut a = Attributes::default();
                    a.extend(r);
                    if let Some(v) = a.get(0, ac::ID, ac::attr::COMMISSIONING_ARL) {
                        self.restrictions = fields::items(v).into_iter().cloned().collect();
                    }
                }
                self.after_restrictions()
            }
            State::Acl => {
                match &input {
                    Input::Reply(Reply::Write(st)) if st.iter().all(|s| *s == Status::SUCCESS) => {}
                    Input::Reply(Reply::Write(st)) => {
                        let bad = st.iter().find(|s| **s != Status::SUCCESS).copied();
                        return Err((Step::Acl, Reason::Status(bad)));
                    }
                    _ => return Err((Step::Acl, Reason::Status(failed_status(&input)))),
                }
                self.start_network()
            }
            State::NetAdd(i) => {
                let ep = self.interfaces[i];
                let r = Self::command_response(&input, Step::Network);
                match r.map(|f| fields::uint(f, 0)) {
                    Ok(Some(0)) => {
                        let id = self.params.network.as_ref().and_then(|n| n.network_id());
                        let id = id.ok_or((Step::Network, Reason::Malformed("NetworkID")))?;
                        self.network = Some((ep, id));
                        // Re-arm first, so that the fail-safe covers the
                        // connection as well as what follows it (Core
                        // 11.9.7.8): the usual expiry plus the interface's
                        // ConnectMaxTimeSeconds, within the commissionee's
                        // MaxCumulativeFailsafeSeconds.
                        let mut expiry = self.fail_safe_expiry() + self.connect_max(ep);
                        if let Some(max) = self
                            .attr(gc::ID, gc::BASIC_COMMISSIONING_INFO)
                            .and_then(|v| fields::uint(v, 1))
                        {
                            expiry = expiry.min(max);
                        }
                        self.state = State::NetArm(i);
                        let bc = self.next_breadcrumb();
                        Ok(Output::Send(
                            Channel::Pase,
                            invoke(
                                0,
                                gc::ID,
                                gc::ARM_FAIL_SAFE,
                                vec![(0, u(expiry)), (1, bc)],
                                Some(gc::ARM_FAIL_SAFE_RESPONSE),
                            ),
                        ))
                    }
                    Ok(Some(s)) => {
                        self.network_error = Some(s);
                        self.next_interface(i + 1)
                    }
                    _ => self.next_interface(i + 1),
                }
            }
            State::NetArm(i) => {
                let f = Self::command_response(&input, Step::ArmFailSafe)?;
                Self::gc_error(f, Step::ArmFailSafe)?;
                let (ep, id) = self.network.clone().expect("added");
                self.state = State::NetConnect(i);
                let bc = self.next_breadcrumb();
                Ok(Output::Send(
                    Channel::Pase,
                    Request::Invoke {
                        endpoint: ep,
                        cluster: nc::ID,
                        command: nc::CONNECT_NETWORK,
                        fields: structure(vec![(0, b(&id)), (1, bc)]),
                        response: Some(nc::CONNECT_NETWORK_RESPONSE),
                        timed: false,
                        // Without concurrent connection the device
                        // leaves the commissioning channel to join.
                        wait: self.concurrent,
                    },
                ))
            }
            State::NetConnect(i) => {
                if !self.concurrent {
                    self.state = State::ClosePase;
                    return Ok(Output::ClosePase);
                }
                let ok = match Self::command_response(&input, Step::Network) {
                    Ok(f) => {
                        let s = fields::uint(f, 0);
                        if s != Some(0) {
                            self.network_error = s;
                        }
                        s == Some(0)
                    }
                    Err(_) => false,
                };
                if ok {
                    return self.before_case();
                }
                // Undo this attempt before trying another interface.
                let (ep, id) = self.network.take().expect("added");
                self.state = State::NetRemove(i);
                let bc = self.next_breadcrumb();
                Ok(Output::Send(
                    Channel::Pase,
                    invoke(
                        ep,
                        nc::ID,
                        nc::REMOVE_NETWORK,
                        vec![(0, b(&id)), (1, bc)],
                        Some(nc::NETWORK_CONFIG_RESPONSE),
                    ),
                ))
            }
            State::NetRemove(i) => self.next_interface(i + 1),
            State::PowerAsk => match input {
                Input::Answer(Answer::Proceed) => self.open_case(),
                _ => Err((Step::Power, Reason::Declined)),
            },
            State::Case => match input {
                Input::Reply(Reply::CaseOpen) => {
                    if let Some(j) = &self.params.joint {
                        // 12.2.5 step 6.a, over CASE on the Joint Fabric.
                        self.state = State::JcmAnnounce;
                        return Ok(Output::Send(
                            Channel::Case,
                            jf::announce(self.jcm.endpoint_b, j.own_endpoint),
                        ));
                    }
                    self.complete()
                }
                _ => Err((Step::Case, Reason::Status(failed_status(&input)))),
            },
            State::JcmDescriptor => {
                let Input::Reply(Reply::Read(r)) = &input else {
                    return Err((Step::Joint, Reason::Status(failed_status(&input))));
                };
                self.jcm.endpoint_b = jf::joint_endpoint(r).map_err(joint)?;
                self.state = State::JcmFabric;
                Ok(Output::Send(
                    Channel::Pase,
                    jf::fabric_read(self.jcm.endpoint_b),
                ))
            }
            State::JcmFabric => {
                let Input::Reply(Reply::Read(r)) = &input else {
                    return Err((Step::Joint, Reason::Status(failed_status(&input))));
                };
                let (ev, label) =
                    jf::administrator_fabric(r, self.jcm.endpoint_b).map_err(joint)?;
                let (c, req) = crate::admin::sign_vid_verification(ev.fabric_index, env.drbg);
                self.jcm.challenge = c;
                self.jcm.evidence = Some(ev);
                self.jcm.label = label;
                self.state = State::JcmVid;
                Ok(Output::Send(Channel::Pase, req))
            }
            State::JcmVid => {
                let f = Self::command_response(&input, Step::Joint)?;
                let j = self.params.joint.as_ref().expect("joint");
                let ev = self.jcm.evidence.as_ref().expect("read");
                // Without a clock, the NOC's own start of validity.
                let at = env.utc_now().map(jf::matter_seconds).unwrap_or_else(|| {
                    weft_cert::MatterCert::decode(&ev.noc).map_or(0, |c| c.not_before)
                });
                jf::verify_fabric_vendor(
                    ev,
                    &self.jcm.challenge,
                    &env.challenge,
                    f,
                    &j.trust_anchors,
                    at,
                )
                .map_err(joint)?;
                let p = jf::prompt(ev, &self.jcm.label, j).map_err(joint)?;
                self.jcm.prompt = Some(p.clone());
                self.state = State::JcmAsk;
                Ok(Output::Ask(Question::JointFabric(Box::new(p))))
            }
            State::JcmAsk => match input {
                Input::Answer(Answer::Proceed) => {
                    let ev = self.jcm.evidence.as_ref().expect("read");
                    self.jcm.trusted_key = Some(jf::trusted_key(ev).map_err(joint)?);
                    self.request_csr(env)
                }
                _ => Err((Step::Joint, Reason::Declined)),
            },
            State::JcmAnnounce => {
                Self::status_ok(&input, Step::Joint)?;
                self.state = State::JcmCsr;
                Ok(Output::Send(
                    Channel::Case,
                    jf::icac_csr_request(self.jcm.endpoint_b),
                ))
            }
            State::JcmCsr => {
                let f = Self::command_response(&input, Step::Joint)?;
                let csr = jf::csr_of(f).map_err(joint)?;
                let j = self.params.joint.as_ref().expect("joint");
                let key = self.jcm.trusted_key.expect("saved at step 4.e");
                let icac = jf::cross_sign(
                    env.authority,
                    self.params.fabric_id,
                    &csr,
                    &key,
                    j.icac_id,
                    j.validity,
                    env.drbg,
                )
                .map_err(joint)?;
                self.jcm.cross_signed = Some(icac.clone());
                self.state = State::JcmIcac;
                Ok(Output::Send(
                    Channel::Case,
                    jf::add_icac(self.jcm.endpoint_b, &icac),
                ))
            }
            State::JcmIcac => {
                let f = Self::command_response(&input, Step::Joint)?;
                jf::icac_ok(f).map_err(joint)?;
                self.complete()
            }
            State::Complete => {
                let f = Self::command_response(&input, Step::Complete)?;
                Self::gc_error(f, Step::Complete)?;
                self.armed = false;
                if self.pase_open {
                    self.state = State::ClosePase;
                    return Ok(Output::ClosePase);
                }
                self.after_complete(env)
            }
            State::ClosePase => {
                self.pase_open = false;
                if self.armed {
                    // Non-concurrent: the channel closed after the network
                    // was joined; CASE follows.
                    return self.before_case();
                }
                self.after_complete(env)
            }
            State::TimeUtc => {
                // Time setup is best effort: a refusal does not undo the
                // commissioning.
                self.time_zone(env)
            }
            State::TimeZone => {
                if let Ok(f) = Self::command_response(&input, Step::Time) {
                    self.dst_required = matches!(fields::field(f, 0), Some(Value::Bool(true)));
                }
                self.time_dst(env)
            }
            State::TimeDst => self.time_ntp(env),
            State::TimeNtp => self.time_trusted(env),
            State::TimeTrusted => self.review(),
            State::Review => {
                if let Ok(f) = Self::command_response(&input, Step::Review) {
                    self.review_token = fields::uint(f, 0);
                }
                self.finish()
            }
            State::RetryAsk(f) => match (input, f.restart) {
                (Input::Answer(Answer::Proceed), Restart::Network) => self.retry_network(),
                (Input::Answer(Answer::Proceed), Restart::Setup) => self.open_case(),
                _ => {
                    self.state = State::Done;
                    Ok(Output::Done(Box::new(Err(*f))))
                }
            },
            State::NetUndo => self.start_network(),
            State::Expire(f) => {
                self.armed = false;
                self.state = State::Done;
                Ok(Output::Done(Box::new(Err(*f))))
            }
            State::Done => Err((Step::Complete, Reason::Malformed("flow is over"))),
        }
    }

    /// Back to the network configuration step: whatever the last attempt
    /// left configured is removed first, so that only the network that
    /// ends up working is committed.
    fn retry_network(&mut self) -> Result<Output, (Step, Reason)> {
        self.network_error = None;
        let Some((ep, id)) = self.network.take() else {
            return self.start_network();
        };
        self.state = State::NetUndo;
        let bc = self.next_breadcrumb();
        Ok(Output::Send(
            Channel::Pase,
            invoke(
                ep,
                nc::ID,
                nc::REMOVE_NETWORK,
                vec![(0, b(&id)), (1, bc)],
                Some(nc::NETWORK_CONFIG_RESPONSE),
            ),
        ))
    }

    fn after_regulatory(&mut self) -> Result<Output, (Step, Reason)> {
        let device_tc = self
            .feature(0, gc::ID)
            .is_some_and(|f| f & gc::FEATURE_TC != 0);
        let required = self
            .attr(gc::ID, gc::TC_ACKNOWLEDGEMENTS_REQUIRED)
            .and_then(fields::as_bool)
            .unwrap_or(false);
        if device_tc && self.params.terms.supported && required {
            if let Some((v, acks)) = self.params.terms.responses {
                return self.send_terms(v, acks);
            }
            let min_version = self
                .attr(gc::ID, gc::TC_MIN_REQUIRED_VERSION)
                .and_then(fields::as_uint)
                .unwrap_or(0) as u16;
            self.state = State::TermsAsk;
            return Ok(Output::Ask(Question::Terms { min_version }));
        }
        self.start_attestation()
    }

    fn send_terms(&mut self, version: u16, acks: u16) -> Result<Output, (Step, Reason)> {
        self.terms_sent = Some((version, acks));
        self.state = State::Terms;
        Ok(Output::Send(
            Channel::Pase,
            invoke(
                0,
                gc::ID,
                gc::SET_TC_ACKNOWLEDGEMENTS,
                vec![(0, u(u64::from(version))), (1, u(u64::from(acks)))],
                Some(gc::SET_TC_ACKNOWLEDGEMENTS_RESPONSE),
            ),
        ))
    }

    fn start_attestation(&mut self) -> Result<Output, (Step, Reason)> {
        // The chain is read first, so that the report can say as much as
        // possible about the device.
        self.state = State::Dac;
        Ok(Output::Send(
            Channel::Pase,
            invoke(
                0,
                oc::ID,
                oc::CERTIFICATE_CHAIN_REQUEST,
                vec![(0, u(1))],
                Some(oc::CERTIFICATE_CHAIN_RESPONSE),
            ),
        ))
    }

    fn after_attestation(&mut self, env: &mut Env<'_>) -> Result<Output, (Step, Reason)> {
        if self.params.joint.is_some() {
            // 12.2.5 step 4, between attestation and the CSR.
            self.state = State::JcmDescriptor;
            return Ok(Output::Send(Channel::Pase, jf::descriptor_read()));
        }
        self.request_csr(env)
    }

    fn complete(&mut self) -> Result<Output, (Step, Reason)> {
        self.state = State::Complete;
        Ok(Output::Send(
            Channel::Case,
            invoke(
                0,
                gc::ID,
                gc::COMMISSIONING_COMPLETE,
                vec![],
                Some(gc::COMMISSIONING_COMPLETE_RESPONSE),
            ),
        ))
    }

    fn request_csr(&mut self, env: &mut Env<'_>) -> Result<Output, (Step, Reason)> {
        env.drbg.generate(&mut self.csr_nonce, &[]);
        self.state = State::Csr;
        Ok(Output::Send(
            Channel::Pase,
            invoke(
                0,
                oc::ID,
                oc::CSR_REQUEST,
                vec![(0, b(&self.csr_nonce))],
                Some(oc::CSR_RESPONSE),
            ),
        ))
    }

    fn after_restrictions(&mut self) -> Result<Output, (Step, Reason)> {
        if let Some(acl) = self.params.acl.clone() {
            self.state = State::Acl;
            return Ok(Output::Send(
                Channel::Pase,
                Request::Write(vec![AttributeData {
                    data_version: None,
                    path: AttributePath::new(0, ac::ID, ac::attr::ACL),
                    data: acl,
                }]),
            ));
        }
        self.start_network()
    }

    fn start_network(&mut self) -> Result<Output, (Step, Reason)> {
        let Some(net) = &self.params.network else {
            return self.before_case();
        };
        let want = net.feature();
        // The root endpoint's interface first, then the others.
        let mut eps: Vec<u16> = self
            .attrs
            .on_all(nc::ID, crate::ids::FEATURE_MAP)
            .into_iter()
            .filter(|(_, v)| fields::as_uint(v).is_some_and(|f| f as u32 & want != 0))
            .map(|(e, _)| e)
            .collect();
        eps.sort_by_key(|e| (*e != 0, *e));
        if eps.is_empty() {
            return Err((Step::Network, Reason::NoInterface));
        }
        self.interfaces = eps;
        self.next_interface(0)
    }

    fn next_interface(&mut self, i: usize) -> Result<Output, (Step, Reason)> {
        let Some(&ep) = self.interfaces.get(i) else {
            return Err((
                Step::Network,
                self.network_error
                    .map_or(Reason::Status(None), Reason::Networking),
            ));
        };
        let net = self.params.network.clone().expect("checked");
        let bc = self.next_breadcrumb();
        let (cmd, f) = match net {
            NetworkCredentials::WiFi { ssid, credentials } => (
                nc::ADD_OR_UPDATE_WIFI_NETWORK,
                vec![(0, b(&ssid)), (1, b(&credentials)), (2, bc)],
            ),
            NetworkCredentials::Thread { dataset } => (
                nc::ADD_OR_UPDATE_THREAD_NETWORK,
                vec![(0, b(&dataset)), (1, bc)],
            ),
        };
        self.state = State::NetAdd(i);
        Ok(Output::Send(
            Channel::Pase,
            invoke(ep, nc::ID, cmd, f, Some(nc::NETWORK_CONFIG_RESPONSE)),
        ))
    }

    fn before_case(&mut self) -> Result<Output, (Step, Reason)> {
        if self.without_power {
            self.state = State::PowerAsk;
            return Ok(Output::Ask(Question::Power));
        }
        self.open_case()
    }

    fn open_case(&mut self) -> Result<Output, (Step, Reason)> {
        self.state = State::Case;
        Ok(Output::OpenCase {
            fabric_id: self.params.fabric_id,
            node_id: self.node_id,
        })
    }

    fn time_feature(&self) -> Option<u32> {
        self.feature(0, ts::ID)
    }

    fn after_complete(&mut self, env: &mut Env<'_>) -> Result<Output, (Step, Reason)> {
        if self.time_feature().is_none() || self.params.time.is_none() {
            return self.review();
        }
        // SetUTCTime takes Matter epoch-us: from 2000-01-01.
        let since_2000 = env
            .utc_now()
            .and_then(|us| us.checked_sub(weft_cert::time::MATTER_EPOCH_UNIX * 1_000_000));
        match since_2000 {
            Some(matter_us) => {
                self.state = State::TimeUtc;
                // Granularity: what the commissioner's own clock offers is
                // not known here; seconds granularity is a safe claim.
                Ok(Output::Send(
                    Channel::Case,
                    Request::Invoke {
                        endpoint: 0,
                        cluster: ts::ID,
                        command: ts::SET_UTC_TIME,
                        fields: structure(vec![(0, u(matter_us)), (1, u(2))]),
                        response: None,
                        timed: false,
                        wait: true,
                    },
                ))
            }
            None => self.time_zone(env),
        }
    }

    fn time_zone(&mut self, env: &mut Env<'_>) -> Result<Output, (Step, Reason)> {
        let t = self.params.time.clone().expect("checked");
        if self.time_feature().is_some_and(|f| f & ts::FEATURE_TZ != 0) && !t.time_zones.is_empty()
        {
            let list = t
                .time_zones
                .iter()
                .map(|z| {
                    let mut f = vec![(0, Value::Signed(i64::from(z.offset))), (1, u(z.valid_at))];
                    if let Some(n) = &z.name {
                        f.push((2, Value::Utf8(n.clone())));
                    }
                    weft_tlv::Element::anonymous(structure(f))
                })
                .collect();
            self.state = State::TimeZone;
            return Ok(Output::Send(
                Channel::Case,
                invoke(
                    0,
                    ts::ID,
                    ts::SET_TIME_ZONE,
                    vec![(0, Value::Array(list))],
                    Some(ts::SET_TIME_ZONE_RESPONSE),
                ),
            ));
        }
        self.time_ntp(env)
    }

    fn time_dst(&mut self, env: &mut Env<'_>) -> Result<Output, (Step, Reason)> {
        let t = self.params.time.clone().expect("checked");
        if self.dst_required && !t.dst_offsets.is_empty() {
            let list = t
                .dst_offsets
                .iter()
                .map(|d| {
                    weft_tlv::Element::anonymous(structure(vec![
                        (0, Value::Signed(i64::from(d.offset))),
                        (1, u(d.valid_starting)),
                        (2, d.valid_until.map_or(Value::Null, u)),
                    ]))
                })
                .collect();
            self.state = State::TimeDst;
            return Ok(Output::Send(
                Channel::Case,
                invoke(
                    0,
                    ts::ID,
                    ts::SET_DST_OFFSET,
                    vec![(0, Value::Array(list))],
                    None,
                ),
            ));
        }
        self.time_ntp(env)
    }

    fn time_ntp(&mut self, _env: &mut Env<'_>) -> Result<Output, (Step, Reason)> {
        let t = self.params.time.clone().expect("checked");
        let unset = matches!(self.attr(ts::ID, ts::DEFAULT_NTP), Some(Value::Null));
        if let Some(ntp) = t.default_ntp.filter(|_| unset)
            && self
                .time_feature()
                .is_some_and(|f| f & ts::FEATURE_NTPC != 0)
        {
            self.state = State::TimeNtp;
            return Ok(Output::Send(
                Channel::Case,
                invoke(
                    0,
                    ts::ID,
                    ts::SET_DEFAULT_NTP,
                    vec![(0, Value::Utf8(ntp))],
                    None,
                ),
            ));
        }
        self.time_trusted(_env)
    }

    fn time_trusted(&mut self, _env: &mut Env<'_>) -> Result<Output, (Step, Reason)> {
        let t = self.params.time.clone().expect("checked");
        let unset = matches!(
            self.attr(ts::ID, ts::TRUSTED_TIME_SOURCE),
            Some(Value::Null)
        );
        if let Some((node, ep)) = t.trusted_time_source.filter(|_| unset)
            && self
                .time_feature()
                .is_some_and(|f| f & ts::FEATURE_TSC != 0)
        {
            self.state = State::TimeTrusted;
            return Ok(Output::Send(
                Channel::Case,
                invoke(
                    0,
                    ts::ID,
                    ts::SET_TRUSTED_TIME_SOURCE,
                    vec![(0, structure(vec![(0, u(node)), (1, u(u64::from(ep)))]))],
                    None,
                ),
            ));
        }
        self.review()
    }

    fn review(&mut self) -> Result<Output, (Step, Reason)> {
        // Only once commissioning is complete.
        if self.params.review_restrictions && !self.restrictions.is_empty() {
            let list = self
                .restrictions
                .iter()
                .cloned()
                .map(weft_tlv::Element::anonymous)
                .collect();
            self.state = State::Review;
            return Ok(Output::Send(
                Channel::Case,
                invoke(
                    0,
                    ac::ID,
                    ac::cmd::REVIEW_FABRIC_RESTRICTIONS,
                    vec![(0, Value::Array(list))],
                    Some(ac::cmd::REVIEW_FABRIC_RESTRICTIONS_RESPONSE),
                ),
            ));
        }
        self.finish()
    }

    fn finish(&mut self) -> Result<Output, (Step, Reason)> {
        self.state = State::Done;
        let time_source_access = self
            .params
            .time
            .as_ref()
            .and_then(|t| t.trusted_time_source)
            .filter(|_| self.time_feature().is_some());
        Ok(Output::Done(Box::new(Ok(Commissioned {
            node_id: self.node_id,
            fabric_id: self.params.fabric_id,
            fabric_index: self.fabric_index,
            attestation: self.report.clone().expect("attested"),
            network: self.network.clone(),
            restrictions: self.restrictions.clone(),
            review_token: self.review_token,
            time_source_access,
            terms: self.terms_sent,
            concurrent: self.concurrent,
            joint: self.params.joint.as_ref().and_then(|_| {
                Some(jf::Joined {
                    endpoint: self.jcm.endpoint_b,
                    peer: self.jcm.prompt.clone()?,
                    cross_signed_icac: self.jcm.cross_signed.clone()?,
                })
            }),
        }))))
    }
}

fn joint(e: jf::JcmFailure) -> (Step, Reason) {
    (Step::Joint, Reason::Joint(e))
}

fn failed_status(i: &Input) -> Option<Status> {
    match i {
        Input::Reply(Reply::Failed(s)) => *s,
        _ => None,
    }
}
