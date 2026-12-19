//! What a Commissioner or Administrator sets up on a node and how it
//! reads the node's general clusters (Core 11.1, 11.9, 11.10, 11.11, 11.17,
//! 11.20): location, fail-safe length, responses and timeouts, Terms and
//! Conditions, logs, networks, time, OTA providers and the access they
//! need, and limits that change with software versions.

use std::net::SocketAddr;

use weft_im::engine::client::{ClientEvent, Command};
use weft_im::{AttributeData, AttributePath};
use weft_tlv::{Element, Value};

use crate::acl::{AUTH_CASE, Entry, Target, privilege};
use crate::im::{command, entries, field, field_str, field_u64, fields};

/// Basic Information (11.1).
pub mod basic {
    /// Cluster ID.
    pub const ID: u32 = 0x0028;
    /// Location.
    pub const LOCATION: u32 = 0x0006;
    /// SoftwareVersion.
    pub const SOFTWARE_VERSION: u32 = 0x0009;
    /// CapabilityMinima.
    pub const CAPABILITY_MINIMA: u32 = 0x0013;
    /// MaxPathsPerInvoke.
    pub const MAX_PATHS_PER_INVOKE: u32 = 0x0016;
}

/// General Commissioning (11.10).
pub mod general {
    pub use weft_node::clusters::general_commissioning::{ID, attr, cmd};
}

/// Time Synchronization (11.17).
pub mod time {
    pub use weft_node::clusters::time_synchronization::{ID, attr, cmd, event};
}

/// The Location attribute, an ISO 3166-1 alpha-2 country code, written
/// during commissioning (CORE-11.1.5.6-002).
pub fn set_location(country: &str) -> Option<AttributeData> {
    let ok = country.len() == 2 && country.bytes().all(|b| b.is_ascii_uppercase());
    ok.then(|| AttributeData {
        data_version: None,
        path: AttributePath::new(0, basic::ID, basic::LOCATION),
        data: Value::Utf8(country.to_owned()),
    })
}

/// A node's limits, kept only while its SoftwareVersion stays the same:
/// they can change either way with a new version, so they are never
/// kept for good from commissioning (CORE-11.1.5.20-003,
/// CORE-11.1.5.23-002), and only the stated amounts are counted on
/// (CORE-11.1.5.20-002).
#[derive(Clone, Debug, Default)]
pub struct NodeLimits {
    software_version: Option<u64>,
    case_sessions_per_fabric: Option<u64>,
    subscriptions_per_fabric: Option<u64>,
    max_paths_per_invoke: Option<u64>,
}

impl NodeLimits {
    /// Nothing known.
    pub fn new() -> Self {
        Self::default()
    }

    /// The SoftwareVersion read or reported: a different one forgets the
    /// limits, to be read again.
    pub fn software_version(&mut self, v: u64) -> bool {
        if self.software_version != Some(v) {
            *self = Self {
                software_version: Some(v),
                ..Self::default()
            };
            return true;
        }
        false
    }

    /// CapabilityMinima and MaxPathsPerInvoke as read.
    pub fn read(&mut self, capability_minima: &Value, max_paths: Option<&Value>) {
        self.case_sessions_per_fabric = field_u64(capability_minima, 0);
        self.subscriptions_per_fabric = field_u64(capability_minima, 1);
        self.max_paths_per_invoke = max_paths.and_then(|v| match v {
            Value::Unsigned(n) => Some(*n),
            _ => None,
        });
    }

    /// CASE sessions per fabric the client counts on; none until read.
    pub fn case_sessions_per_fabric(&self) -> Option<u64> {
        self.case_sessions_per_fabric
    }

    /// Subscriptions per fabric the client counts on.
    pub fn subscriptions_per_fabric(&self) -> Option<u64> {
        self.subscriptions_per_fabric
    }

    /// Paths per Invoke; one when the attribute is absent.
    pub fn max_paths_per_invoke(&self) -> Option<u64> {
        self.software_version
            .map(|_| self.max_paths_per_invoke.unwrap_or(1).max(1))
    }
}

/// The fail-safe length for ArmFailSafe: the node's own estimate of what
/// a nominal commissioning needs, with a margin, so the fail-safe need
/// not be re-armed (CORE-11.10.5.4-002).
pub fn fail_safe_expiry(basic_commissioning_info: &Value) -> u16 {
    let s = field_u64(basic_commissioning_info, 0).unwrap_or(60);
    let with_margin = s + s / 2 + 10;
    u16::try_from(with_margin).unwrap_or(u16::MAX)
}

/// ArmFailSafe for `expiry` seconds.
pub fn arm_fail_safe(expiry: u16, breadcrumb: u64) -> Command {
    command(
        0,
        general::ID,
        general::cmd::ARM_FAIL_SAFE,
        fields(vec![
            (0, Value::Unsigned(expiry.into())),
            (1, Value::Unsigned(breadcrumb)),
        ]),
        Some(general::cmd::ARM_FAIL_SAFE_RESPONSE),
    )
}

/// How a General Commissioning step came out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// The response came with ErrorCode OK.
    Ok,
    /// The response came with another ErrorCode: shown to the user by
    /// code, the DebugText kept for logs only (CORE-11.10.7.1-001).
    Error {
        /// CommissioningErrorEnum.
        code: u64,
        /// The DebugText, for logs.
        debug: Option<String>,
    },
    /// No response: the step failed (CORE-11.10.7-001).
    Failed,
}

/// The outcome of a step from the client events of its Invoke.
pub fn step(events: &[ClientEvent]) -> Step {
    for e in events {
        match e {
            ClientEvent::InvokeResponse(_, weft_im::InvokeResponse::Command(d)) => {
                let Some(f) = &d.fields else {
                    return Step::Failed;
                };
                return match field_u64(f, 0) {
                    Some(0) => Step::Ok,
                    Some(code) => Step::Error {
                        code,
                        debug: field_str(f, 1).map(str::to_owned),
                    },
                    None => Step::Failed,
                };
            }
            ClientEvent::Failed(..) => return Step::Failed,
            _ => {}
        }
    }
    Step::Failed
}

/// What the user sees of a step's error: never the DebugText.
pub fn user_message(s: &Step) -> Option<String> {
    match s {
        Step::Ok => None,
        Step::Error { code, .. } => Some(match code {
            1 => "The fail-safe time asked for is too long".into(),
            2 => "The device cannot work in this region".into(),
            3 => "Another commissioning is in progress".into(),
            4 => "No fail-safe is armed".into(),
            5 => "The required terms were not accepted".into(),
            6 => "The terms accepted are too old".into(),
            7 => "Terms and conditions were not accepted".into(),
            8 => "The terms version is not supported".into(),
            _ => format!("Commissioning error {code}"),
        }),
        Step::Failed => Some("The device did not answer".into()),
    }
}

/// After a manufacturer's flow for Terms and Conditions, the device has
/// what it needs: the accepted version at least the minimum, and no
/// acknowledgement still required (CORE-11.10.6.6-003, CORE-11.10.6.9-003).
pub fn terms_satisfied(accepted_version: u64, min_required: u64, ack_required: bool) -> bool {
    accepted_version >= min_required && !ack_required
}

/// SetTCAcknowledgements, which a manufacturer's consent flow sends
/// before handing the user back, so the device holds an accepted version
/// and the acknowledgements it requires.
pub fn set_tc_acknowledgements(version: u16, acknowledgements: u16) -> Command {
    command(
        0,
        general::ID,
        general::cmd::SET_TC_ACKNOWLEDGEMENTS,
        fields(vec![
            (0, Value::Unsigned(version.into())),
            (1, Value::Unsigned(acknowledgements.into())),
        ]),
        Some(general::cmd::SET_TC_ACKNOWLEDGEMENTS_RESPONSE),
    )
}

/// Diagnostic Logs (11.11).
pub mod logs {
    /// Cluster ID.
    pub const ID: u32 = 0x0032;
    /// RetrieveLogsRequest.
    pub const RETRIEVE_LOGS_REQUEST: u32 = 0x00;
    /// RetrieveLogsResponse.
    pub const RETRIEVE_LOGS_RESPONSE: u32 = 0x01;
}

/// RetrieveLogsRequest: logs come in the response when the client cannot
/// take a BDX transfer, else over BDX to the designator given
/// (CORE-11.11.4.3-001).
pub fn retrieve_logs(intent: u8, bdx: Option<&str>) -> Command {
    let mut f = vec![(0, Value::Unsigned(intent.into()))];
    match bdx {
        Some(d) => {
            f.push((1, Value::Unsigned(1)));
            f.push((2, Value::Utf8(d.chars().take(32).collect())));
        }
        None => f.push((1, Value::Unsigned(0))),
    }
    command(
        0,
        logs::ID,
        logs::RETRIEVE_LOGS_REQUEST,
        fields(f),
        Some(logs::RETRIEVE_LOGS_RESPONSE),
    )
}

/// A NetworkID as shown: decoded only by the Commissioner that set it,
/// which knows its encoding; as hex otherwise (CORE-11.9.5.5-001).
pub fn network_id_text(id: &[u8], commissioner: bool) -> String {
    if commissioner && let Ok(s) = std::str::from_utf8(id) {
        return s.to_owned();
    }
    id.iter().map(|b| format!("{b:02X}")).collect()
}

/// The configured networks of a Network Commissioning cluster's Networks
/// attribute.
pub fn network_count(networks: &Value) -> usize {
    entries(networks).len()
}

/// Whether adding another network configuration to an interface that
/// already has one would leave the user unsure which network the node
/// ends up on; the Administrator then asks before going on
/// (CORE-11.9.8.3-008).
pub fn adding_is_ambiguous(networks: &Value) -> bool {
    network_count(networks) >= 1
}

/// Something to tell the user before changing a node's network
/// configuration (11.9.8.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkNotice {
    /// The interface would then hold more than one configuration, any of
    /// which could connect: the node might settle on one where this
    /// fabric's administrators cannot reach it (CORE-11.9.8.3-007).
    SeveralConfigurations,
    /// The node is on other fabrics too; their administrators may lose it
    /// and report connectivity failures (CORE-11.9.8.3-010). The number
    /// of other fabrics.
    OtherFabrics(usize),
}

/// What to tell the user before changing the configured networks of an
/// interface whose Networks attribute is `networks`, on a node whose
/// Operational Credentials Fabrics attribute, read unfiltered, is
/// `fabrics`. `adding` when the change adds a configuration, `removing`
/// when it takes one away; updating the credentials of a configuration
/// already there does neither.
pub fn network_change_notices(
    networks: &Value,
    fabrics: &Value,
    adding: bool,
    removing: bool,
) -> Vec<NetworkNotice> {
    let mut out = Vec::new();
    if adding && adding_is_ambiguous(networks) {
        out.push(NetworkNotice::SeveralConfigurations);
    }
    // Other fabrics are told of only when the set of configured networks
    // changes (CORE-11.9.8.3-010).
    let n = entries(fabrics).len();
    if n > 1 && (adding || removing) {
        out.push(NetworkNotice::OtherFabrics(n - 1));
    }
    out
}

/// The addresses to try to reach a node, each one rather than the first
/// alone, those on `preferred` (the technology the final state needs)
/// first (CORE-11.9.8-001, -002).
pub fn reachability_attempts(
    addresses: &[SocketAddr],
    preferred: impl Fn(&SocketAddr) -> bool,
) -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = addresses.iter().copied().filter(|a| preferred(a)).collect();
    out.extend(addresses.iter().copied().filter(|a| !preferred(a)));
    out
}

/// The client's own time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientTime {
    /// UTC in epoch-us.
    pub utc_us: u64,
    /// GranularityEnum of the client's clock.
    pub granularity: u8,
    /// TimeSourceEnum of the client's clock.
    pub source: Option<u8>,
}

/// SetUTCTime with the client's own UTC time, granularity and source
/// (CORE-11.17.9.1-008, -009, -010).
pub fn set_utc_time(t: &ClientTime) -> Command {
    let mut f = vec![
        (0, Value::Unsigned(t.utc_us)),
        (1, Value::Unsigned(t.granularity.into())),
    ];
    if let Some(s) = t.source {
        f.push((2, Value::Unsigned(s.into())));
    }
    command(0, time::ID, time::cmd::SET_UTC_TIME, fields(f), None)
}

/// SetTrustedTimeSource, as the Commissioner sets it
/// (CORE-11.17.8.5-002).
pub fn set_trusted_time_source(node: u64, endpoint: u16) -> Command {
    command(
        0,
        time::ID,
        time::cmd::SET_TRUSTED_TIME_SOURCE,
        fields(vec![(
            0,
            fields(vec![
                (0, Value::Unsigned(node)),
                (1, Value::Unsigned(endpoint.into())),
            ]),
        )]),
        None,
    )
}

/// SetDefaultNTP.
pub fn set_default_ntp(server: Option<&str>) -> Command {
    command(
        0,
        time::ID,
        time::cmd::SET_DEFAULT_NTP,
        fields(vec![(
            0,
            server.map_or(Value::Null, |s| Value::Utf8(s.to_owned())),
        )]),
        None,
    )
}

/// Whether a time zone name has the IANA database's Area/City form
/// (CORE-11.17.6.6-002, CORE-11.17.10.3-003).
pub fn iana_name(name: &str) -> bool {
    let mut parts = name.split('/');
    let area = parts.next().unwrap_or("");
    let rest: Vec<&str> = parts.collect();
    !area.is_empty()
        && !rest.is_empty()
        && name.len() <= 64
        && name.split('/').all(|p| {
            !p.is_empty()
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_-+".contains(c))
        })
}

/// One period of a zone's rules: the standard offset, and the daylight
/// saving offset on top of it between two times.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneRules {
    /// IANA name.
    pub name: String,
    /// The standard offset from UTC in seconds, without daylight saving.
    pub standard_offset: i32,
    /// Daylight saving periods: offset in seconds, start, end (epoch-us).
    pub dst: Vec<(i32, u64, Option<u64>)>,
}

/// SetTimeZone: the standard offset only, daylight saving being the
/// DSTOffset list's (CORE-11.17.8.6-002), with the zone's IANA name. The
/// list holds one entry, and a first entry is always valid from 0
/// (11.17.8.6).
pub fn set_time_zone(z: &ZoneRules) -> Command {
    let mut f = vec![
        (0, Value::Signed(z.standard_offset.into())),
        (1, Value::Unsigned(0)),
    ];
    if iana_name(&z.name) {
        f.push((2, Value::Utf8(z.name.clone())));
    }
    command(
        0,
        time::ID,
        time::cmd::SET_TIME_ZONE,
        fields(vec![(0, Value::Array(vec![Element::anonymous(fields(f))]))]),
        Some(time::cmd::SET_TIME_ZONE_RESPONSE),
    )
}

/// SetDSTOffset with the periods not over at `now_us`, up to `max`.
pub fn set_dst_offset(z: &ZoneRules, now_us: u64, max: usize) -> Command {
    let list = z
        .dst
        .iter()
        .filter(|(_, _, until)| until.is_none_or(|u| u > now_us))
        .take(max)
        .map(|(o, start, until)| {
            Element::anonymous(fields(vec![
                (0, Value::Signed((*o).into())),
                (1, Value::Unsigned(*start)),
                (2, until.map_or(Value::Null, Value::Unsigned)),
            ]))
        })
        .collect();
    command(
        0,
        time::ID,
        time::cmd::SET_DST_OFFSET,
        fields(vec![(0, Value::Array(list))]),
        None,
    )
}

/// The time set-up during commissioning: UTC time, the trusted time
/// source, the default NTP server and the time zone, with daylight saving
/// when the node asks for it (CORE-11.17.11-001, CORE-11.17.16.2-001).
pub fn commissioning_time(
    t: &ClientTime,
    trusted: Option<(u64, u16)>,
    ntp: Option<&str>,
    zone: &ZoneRules,
) -> Vec<Command> {
    let mut out = vec![set_utc_time(t)];
    if let Some((n, e)) = trusted {
        out.push(set_trusted_time_source(n, e));
    }
    if ntp.is_some() {
        out.push(set_default_ntp(ntp));
    }
    out.push(set_time_zone(zone));
    out
}

/// Whether the SetTimeZoneResponse asks for DST offsets.
pub fn dst_required(response: &Value) -> bool {
    matches!(field(response, 0), Some(Value::Bool(true)))
}

/// A node without a time zone database ran out of DST offsets: the
/// client works out the next ones and writes them (CORE-11.17.16.3-003).
pub fn on_dst_table_empty(z: &ZoneRules, now_us: u64, max: usize) -> Command {
    set_dst_offset(z, now_us, max)
}

/// OTA Software Update Requestor (11.20.7).
pub mod ota {
    /// Requestor cluster ID.
    pub const REQUESTOR: u32 = 0x002A;
    /// Provider cluster ID.
    pub const PROVIDER: u32 = 0x0029;
    /// DefaultOTAProviders.
    pub const DEFAULT_OTA_PROVIDERS: u32 = 0x0000;
}

/// DefaultOTAProviders with a known provider, written at commissioning
/// so the first query does not wait (CORE-11.20.3.1-003).
pub fn default_ota_provider(provider: u64, endpoint: u16) -> AttributeData {
    AttributeData {
        data_version: None,
        path: AttributePath::new(0, ota::REQUESTOR, ota::DEFAULT_OTA_PROVIDERS),
        data: Value::Array(vec![Element::anonymous(fields(vec![
            (1, Value::Unsigned(provider)),
            (2, Value::Unsigned(endpoint.into())),
        ]))]),
    }
}

/// The ACL entries that let OTA work: on the requestor, Operate for the
/// provider on the requestor's endpoint, for AnnounceOTAProvider
/// (CORE-11.20.3.2-010); on the provider, Operate for the requestor on
/// the provider's endpoint, for QueryImage (CORE-11.20.3.2-011).
pub fn ota_entries(
    requestor: u64,
    requestor_endpoint: u16,
    provider: u64,
    provider_endpoint: u16,
) -> (Entry, Entry) {
    let e = |subject, endpoint| Entry {
        privilege: privilege::OPERATE,
        auth_mode: AUTH_CASE,
        subjects: vec![subject],
        targets: vec![Target {
            cluster: None,
            endpoint: Some(endpoint),
            device_type: None,
        }],
    };
    (
        e(provider, requestor_endpoint),
        e(requestor, provider_endpoint),
    )
}
