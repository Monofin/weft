//! Client helpers for application clusters: how a controller drives and
//! reads the clusters of the Application Cluster specification where that
//! specification asks something of the client.
//!
//! * Countdowns the server does not report as they run (Identify, Level
//!   Control, Operational State, Valve, Closure Control, Color Control).
//! * Groups, Level Control, Switch, Occupancy Sensing, Smoke CO Alarm,
//!   Zone Management, Closure Control and Service Area readings.
//! * Color Control steps and stops.
//! * Door Lock settings and the Aliro reader configuration.
//! * Account Login, its LoggedOut event, and Content App Observer data.
//! * Device Energy Management and EVSE requests.
//! * The Thread Network Directory as a fabric uses it.
//! * Cameras: stream allocation and privacy, viewports, and the WebRTC
//!   Requestor's side of a session.

use std::time::{Duration, Instant};

use weft_im::engine::client::Command;
use weft_im::{AttributeData, AttributePath};
use weft_tlv::{Element, Value};

use crate::acl::{Entry, privilege};
use crate::im::{command, entries, field, field_bool, field_str, field_u64, fields};

fn write(endpoint: u16, cluster: u32, attribute: u32, data: Value) -> AttributeData {
    AttributeData {
        data_version: None,
        path: AttributePath::new(endpoint, cluster, attribute),
        data,
    }
}

// ----- countdowns ------------------------------------------------------------

/// The unit a countdown attribute counts in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tick {
    /// Seconds: Identify's IdentifyTime, Operational State's
    /// CountdownTime, Valve's RemainingDuration, Closure Control's
    /// CountdownTime.
    Seconds,
    /// Tenths of a second: Level Control's and Color Control's
    /// RemainingTime.
    Tenths,
}

/// A countdown the client runs itself. These attributes change on the
/// server every tick but are only reported when something other than
/// time moves them, so the client keeps its own clock from the last value
/// it read or was sent, instead of waiting for reports to tell it the
/// time left (APP-1.2.5.1-007, APP-1.6.6.3-004, APP-1.14.5.3-004,
/// APP-3.2.7.4-004, APP-4.6.7.4-004, APP-5.4.7.1-004).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Countdown {
    tick: Tick,
    ends: Option<Instant>,
}

impl Countdown {
    /// No countdown known yet.
    pub fn new(tick: Tick) -> Self {
        Self { tick, ends: None }
    }

    /// Takes a value read, reported or set at `now`; null means none is
    /// running.
    pub fn observe(&mut self, value: &Value, now: Instant) {
        self.ends = match value {
            Value::Unsigned(n) => {
                let d = match self.tick {
                    Tick::Seconds => Duration::from_secs(*n),
                    Tick::Tenths => Duration::from_millis(n.saturating_mul(100)),
                };
                Some(now + d)
            }
            _ => None,
        };
    }

    /// The time left at `now`, from the client's own clock; `None` if no
    /// countdown is known.
    pub fn remaining(&self, now: Instant) -> Option<Duration> {
        self.ends.map(|e| e.saturating_duration_since(now))
    }

    /// The time left in the attribute's own unit, rounded up.
    pub fn remaining_ticks(&self, now: Instant) -> Option<u64> {
        let r = self.remaining(now)?;
        let unit = match self.tick {
            Tick::Seconds => 1000,
            Tick::Tenths => 100,
        };
        Some((r.as_millis() as u64).div_ceil(unit))
    }
}

// ----- Groups (App 1.3) ------------------------------------------------------

/// The Groups cluster (App 1.3).
pub mod groups {
    pub use weft_node::clusters::groups::{ID, NAME_MAX, attr, cmd};
}

/// The Groupcast cluster (Core 11.27).
pub const GROUPCAST: u32 = 0x0065;

/// Whether group management goes through Groupcast: it does whenever the
/// node's root endpoint serves it, the Groups cluster being kept for nodes
/// from before Groupcast (APP-1.3-001).
pub fn use_groupcast(root_server_list: &Value) -> bool {
    entries(root_server_list)
        .iter()
        .any(|e| e.value == Value::Unsigned(GROUPCAST.into()))
}

/// AddGroup on `endpoint`. A client with no name for the group sends an
/// empty GroupName rather than leaving it out (APP-1.3.7.1.2-001,
/// APP-1.3.7.1.3-034).
pub fn add_group(endpoint: u16, group: u16, name: Option<&str>) -> Command {
    command(
        endpoint,
        groups::ID,
        groups::cmd::ADD_GROUP,
        fields(vec![
            (0, Value::Unsigned(group.into())),
            (1, Value::Utf8(name.unwrap_or("").into())),
        ]),
        Some(groups::cmd::ADD_GROUP_RESPONSE),
    )
}

// ----- Level Control (App 1.6) -----------------------------------------------

/// Level Control's OnLevel attribute.
pub const ON_LEVEL: u32 = 0x0011;

/// The level an On command brings the light to, from the OnLevel the
/// server reported: older servers may lack the attribute, and null means
/// the same as its absence, the level before Off being restored
/// (APP-1.6.6.9.2-007).
pub fn on_level(value: Option<&Value>) -> Option<u8> {
    match value {
        Some(Value::Unsigned(n)) => u8::try_from(*n).ok(),
        _ => None,
    }
}

// ----- Switch (App 1.13) -----------------------------------------------------

/// What a MultiPressComplete event says the user did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presses {
    /// The sequence went past MultiPressMax and was abandoned.
    Aborted,
    /// Exactly this many presses: one, two and three presses are
    /// different actions.
    Count(u8),
}

/// Reads a MultiPressComplete event by its TotalNumberOfPressesCounted,
/// which decides the action (APP-1.13.6.1.1-031). A count above
/// `multi_press_max` is not one the server may send, so it is taken as
/// aborted too.
pub fn multi_press(event: &Value, multi_press_max: u8) -> Option<Presses> {
    let n = u8::try_from(field_u64(event, 1)?).ok()?;
    Some(if n == 0 || n > multi_press_max {
        Presses::Aborted
    } else {
        Presses::Count(n)
    })
}

// ----- Service Area (App 1.17) -----------------------------------------------

/// The Common Relative Position namespace's tags, by value.
pub const RELATIVE_POSITIONS: [&str; 7] = [
    "Under", "Next To", "Around", "On", "Above", "Front Of", "Behind",
];

/// How a client names an area: its own location name if it has one,
/// otherwise the landmark it is by and where it is relative to it
/// (APP-1.17.5.1.2-017). `landmark` names a landmark tag.
pub fn area_name(area: &Value, landmark: impl Fn(u8) -> Option<String>) -> Option<String> {
    let info = field(area, 2)?;
    if let Some(loc @ Value::Structure(_)) = field(info, 0)
        && let Some(name) = field_str(loc, 0).filter(|n| !n.is_empty())
    {
        return Some(name.to_string());
    }
    let mark = field(info, 1).filter(|v| matches!(v, Value::Structure(_)))?;
    let tag = u8::try_from(field_u64(mark, 0)?).ok()?;
    let name = landmark(tag)?;
    let rel = field_u64(mark, 1).and_then(|r| RELATIVE_POSITIONS.get(r as usize));
    Some(match rel {
        Some(r) => format!("{r} {name}"),
        None => name,
    })
}

/// The areas a Progress list marks Completed: once the operation ends the
/// client reads Progress and shows these as done (APP-1.17.6.6-008).
pub fn completed_areas(progress: &Value) -> Vec<u32> {
    const COMPLETED: u64 = 3;
    entries(progress)
        .iter()
        .filter(|e| field_u64(&e.value, 1) == Some(COMPLETED))
        .filter_map(|e| u32::try_from(field_u64(&e.value, 0)?).ok())
        .collect()
}

// ----- Messages (App 1.16) ---------------------------------------------------

/// A label for a node, from whatever the node offers: NodeLabel, then a
/// "name" user label, then ProductLabel, ProductName and VendorName. No
/// single place is relied on, since nodes differ in where they keep a
/// friendly name (APP-1.16.7.1-004). Each argument is the value read, if
/// any.
pub fn node_label<'a>(
    node_label: Option<&'a str>,
    user_labels: &'a [(String, String)],
    product_label: Option<&'a str>,
    product_name: Option<&'a str>,
    vendor_name: Option<&'a str>,
) -> Option<&'a str> {
    let named = user_labels
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("name"))
        .map(|(_, v)| v.as_str());
    [node_label, named, product_label, product_name, vendor_name]
        .into_iter()
        .flatten()
        .find(|s| !s.trim().is_empty())
}

// ----- Occupancy Sensing (App 2.7) -------------------------------------------

/// Occupancy Sensing (App 2.7).
pub mod occupancy {
    /// Cluster ID.
    pub const ID: u32 = 0x0406;
    /// HoldTime.
    pub const HOLD_TIME: u32 = 0x0003;
    /// HoldTimeLimits.
    pub const HOLD_TIME_LIMITS: u32 = 0x0004;
}

/// The sensing technologies, as FeatureMap bits. A client of revision 5
/// or later takes them from the FeatureMap and leaves the legacy
/// OccupancySensorTypeBitmap alone; only an older server's bitmap is
/// translated (APP-2.7.1.1-003).
pub fn sensing(revision: u16, feature_map: u32, legacy_bitmap: Option<u8>) -> u32 {
    if revision >= 5 {
        return feature_map;
    }
    let b = u32::from(legacy_bitmap.unwrap_or(0));
    // PIR, Ultrasonic and PhysicalContact sit one bit higher as features.
    (b & 0b111) << 1
}

/// Puts HoldTime back to the server's default, taken from the
/// HoldTimeDefault of HoldTimeLimits (APP-2.7.5.1.1-007).
pub fn reset_hold_time(endpoint: u16, hold_time_limits: &Value) -> Option<AttributeData> {
    let d = field_u64(hold_time_limits, 2)?;
    Some(write(
        endpoint,
        occupancy::ID,
        occupancy::HOLD_TIME,
        Value::Unsigned(d),
    ))
}

// ----- Smoke CO Alarm (App 2.11) ---------------------------------------------

/// Smoke CO Alarm (App 2.11).
pub mod smoke_co {
    pub use weft_node::app::smoke_co_alarm::{ID, attr};
}

/// Every condition attribute to read beside ExpressedState, which shows
/// only the condition of highest priority (APP-2.11.6.1-005).
pub fn alarm_paths(endpoint: u16) -> Vec<AttributePath> {
    use smoke_co::attr::*;
    [
        EXPRESSED_STATE,
        SMOKE_STATE,
        CO_STATE,
        BATTERY_ALERT,
        DEVICE_MUTED,
        TEST_IN_PROGRESS,
        HARDWARE_FAULT_ALERT,
        END_OF_SERVICE_ALERT,
        INTERCONNECT_SMOKE_ALARM,
        INTERCONNECT_CO_ALARM,
        CONTAMINATION_STATE,
    ]
    .into_iter()
    .map(|a| AttributePath::new(endpoint, smoke_co::ID, a))
    .collect()
}

// ----- Zone Management (App 2.14) --------------------------------------------

/// A zone's Color as red, green, blue and alpha. The short #RRGGBB form
/// has no alpha and stands for a fully transparent interior
/// (APP-2.14.5.2.3-008).
pub fn zone_color(s: &str) -> Option<[u8; 4]> {
    let hex = s.strip_prefix('#')?;
    if !(hex.len() == 6 || hex.len() == 8) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let byte = |i: usize| u8::from_str_radix(&hex[i..i + 2], 16).ok();
    let a = if hex.len() == 8 { byte(6)? } else { 0 };
    Some([byte(0)?, byte(2)?, byte(4)?, a])
}

// ----- Color Control (App 3.2) -----------------------------------------------

/// Color Control (App 3.2).
pub mod color {
    /// Cluster ID.
    pub const ID: u32 = 0x0300;
    /// StepColor.
    pub const STEP_COLOR: u32 = 0x09;
    /// StopMoveStep.
    pub const STOP_MOVE_STEP: u32 = 0x47;
}

/// Stops whatever Color Control is doing with StopMoveStep, not with a
/// MoveColor of zero rates (APP-3.2.8.4.5-045).
pub fn stop_color(endpoint: u16) -> Command {
    command(
        endpoint,
        color::ID,
        color::STOP_MOVE_STEP,
        fields(vec![(0, Value::Unsigned(0)), (1, Value::Unsigned(0))]),
        None,
    )
}

/// StepColor commands that move the chromaticity by (`dx`, `dy`): a step
/// beyond what a signed 16 bit field holds is sent as several, each
/// within it, the transition time shared out between them
/// (APP-3.2.8.4.5-055).
pub fn step_color(endpoint: u16, dx: i32, dy: i32, transition: u16) -> Vec<Command> {
    let span = |d: i32| d.unsigned_abs().div_ceil(i16::MAX as u32);
    let n = span(dx).max(span(dy)).max(1);
    // Spread the remainder one unit at a time over the first steps, so
    // that no step goes past the field's range.
    let share = |d: i32, i: u32| {
        let (q, r) = (d.unsigned_abs() / n, d.unsigned_abs() % n);
        let m = (q + u32::from(i < r)) as i32;
        if d < 0 { -m } else { m }
    };
    (0..n)
        .map(|i| {
            let t = if i + 1 == n {
                transition - (transition / n as u16) * (n as u16 - 1)
            } else {
                transition / n as u16
            };
            command(
                endpoint,
                color::ID,
                color::STEP_COLOR,
                fields(vec![
                    (0, Value::Signed(share(dx, i).into())),
                    (1, Value::Signed(share(dy, i).into())),
                    (2, Value::Unsigned(t.into())),
                    (3, Value::Unsigned(0)),
                    (4, Value::Unsigned(0)),
                ]),
                None,
            )
        })
        .collect()
}

/// The color mode to drive a light in: the one it is already in when
/// that is among `usable`, since moving to a narrower mode while in use
/// can land on a color the new mode cannot show (APP-3.2.8.2-001).
pub fn keep_color_mode(current: u8, usable: &[u8]) -> Option<u8> {
    if usable.contains(&current) {
        Some(current)
    } else {
        usable.first().copied()
    }
}

// ----- Door Lock (App 5.2) ---------------------------------------------------

/// Door Lock (App 5.2).
pub mod door_lock {
    pub use weft_node::app::door_lock::{ID, attr, cmd};
}

/// The attributes that hold a lock's settings, each read and written on
/// its own rather than through DefaultConfigurationRegister, which shows
/// only whether each is at its default (APP-5.2.9.26-002,
/// APP-5.2.9.26-003).
pub fn lock_setting_paths(endpoint: u16) -> Vec<AttributePath> {
    use door_lock::attr::*;
    [
        ENABLE_LOCAL_PROGRAMMING,
        ENABLE_ONE_TOUCH_LOCKING,
        ENABLE_INSIDE_STATUS_LED,
        ENABLE_PRIVACY_MODE_BUTTON,
        LED_SETTINGS,
        AUTO_RELOCK_TIME,
        SOUND_VOLUME,
        OPERATING_MODE,
    ]
    .into_iter()
    .map(|a| AttributePath::new(endpoint, door_lock::ID, a))
    .collect()
}

/// Why an Aliro reader configuration change was not built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AliroError {
    /// A configuration is set: it is to be cleared first, by a deliberate
    /// ClearAliroReaderConfig.
    ClearFirst,
    /// The user has not allowed clearing it.
    NeedsPermission,
}

/// The Aliro reader keys to set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AliroReader {
    /// SigningKey.
    pub signing_key: [u8; 32],
    /// VerificationKey.
    pub verification_key: [u8; 65],
    /// GroupIdentifier.
    pub group_identifier: [u8; 16],
    /// GroupResolvingKey, with the Aliro BLE UWB feature.
    pub group_resolving_key: Option<[u8; 16]>,
}

/// SetAliroReaderConfig, only when the lock has none
/// (`existing_verification_key` is the AliroReaderVerificationKey read):
/// another administrator's configuration is not overwritten
/// (APP-5.2.10.10.5-190).
pub fn set_aliro_reader(
    endpoint: u16,
    existing_verification_key: &Value,
    r: &AliroReader,
) -> Result<Command, AliroError> {
    if !matches!(existing_verification_key, Value::Null) {
        return Err(AliroError::ClearFirst);
    }
    let mut f = vec![
        (0, Value::Bytes(r.signing_key.to_vec())),
        (1, Value::Bytes(r.verification_key.to_vec())),
        (2, Value::Bytes(r.group_identifier.to_vec())),
    ];
    if let Some(k) = r.group_resolving_key {
        f.push((3, Value::Bytes(k.to_vec())));
    }
    Ok(command(
        endpoint,
        door_lock::ID,
        door_lock::cmd::SET_ALIRO_READER_CONFIG,
        fields(f),
        None,
    ))
}

/// ClearAliroReaderConfig, only with the user's explicit permission
/// (APP-5.2.10.10.5-196, APP-5.2.10.10.5-190).
pub fn clear_aliro_reader(endpoint: u16, user_permission: bool) -> Result<Command, AliroError> {
    if !user_permission {
        return Err(AliroError::NeedsPermission);
    }
    Ok(command(
        endpoint,
        door_lock::ID,
        door_lock::cmd::CLEAR_ALIRO_READER_CONFIG,
        fields(vec![]),
        None,
    ))
}

// ----- Closure Control (App 5.4) ---------------------------------------------

/// Whether a closure is closed, for a client that knows only open and
/// closed: closed exactly when the Position is FullyClosed, open for any
/// other position; `None` when the position is null or unknown
/// (APP-5.4.6.1.1-007, APP-5.4.6.1.1-008).
pub fn is_closed(position: Option<&Value>) -> Option<bool> {
    const FULLY_CLOSED: u64 = 0;
    match position? {
        Value::Unsigned(p) => Some(*p == FULLY_CLOSED),
        _ => None,
    }
}

// ----- Account Login and Content App Observer (App 6.2, 6.12) ---------------

/// Account Login (App 6.2).
pub mod account_login {
    /// Cluster ID.
    pub const ID: u32 = 0x050E;
    /// GetSetupPIN.
    pub const GET_SETUP_PIN: u32 = 0x00;
    /// GetSetupPINResponse.
    pub const GET_SETUP_PIN_RESPONSE: u32 = 0x01;
    /// Logout.
    pub const LOGOUT: u32 = 0x03;
}

/// The shortest TempAccountIdentifier.
pub const TEMP_ACCOUNT_ID_MIN: usize = 16;

/// A TempAccountIdentifier made from a commissionee's Rotating ID, each
/// octet as two upper-case hex digits; `None` when that is too short.
pub fn temp_account_identifier(rotating_id: &[u8]) -> Option<String> {
    let s: String = rotating_id.iter().map(|b| format!("{b:02X}")).collect();
    (s.len() >= TEMP_ACCOUNT_ID_MIN).then_some(s)
}

/// GetSetupPIN for `temp_account_id`, which is to be long enough.
pub fn get_setup_pin(endpoint: u16, temp_account_id: &str) -> Option<Command> {
    (temp_account_id.chars().count() >= TEMP_ACCOUNT_ID_MIN).then(|| {
        command(
            endpoint,
            account_login::ID,
            account_login::GET_SETUP_PIN,
            fields(vec![(0, Value::Utf8(temp_account_id.into()))]),
            Some(account_login::GET_SETUP_PIN_RESPONSE),
        )
    })
}

/// What GetSetupPINResponse said.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetupPin {
    /// The accounts do not match.
    Mismatch,
    /// The Setup PIN.
    Pin(String),
}

/// Reads GetSetupPINResponse. Any PIN of 8 characters or more is taken:
/// the first revision asked for 11, but current servers may send fewer
/// (APP-6.2.4.1.1-004, APP-6.2.4.1.1-011).
pub fn setup_pin(response: &Value) -> Option<SetupPin> {
    match field(response, 0)? {
        Value::Null => Some(SetupPin::Mismatch),
        Value::Utf8(s) if s.is_empty() => Some(SetupPin::Mismatch),
        Value::Utf8(s) if s.chars().count() >= 8 => Some(SetupPin::Pin(s.clone())),
        _ => None,
    }
}

/// Logout, which a client of a Content App sends when its user session
/// ends (APP-6.2.4.1.1-013).
pub fn logout(endpoint: u16, node: Option<u64>) -> Command {
    let f = node
        .map(|n| vec![(0, Value::Unsigned(n))])
        .unwrap_or_default();
    command(
        endpoint,
        account_login::ID,
        account_login::LOGOUT,
        fields(f),
        None,
    )
}

/// The Access Control list after a Content App's LoggedOut event, as the
/// Fabric Admin answers it: access to the app's endpoint is taken from the
/// Node named in the event, or from every node that does not administer
/// when none is named (APP-6.2.5.1-001, APP-6.2.5.1-002). An entry that
/// targets other endpoints too keeps those; one left with no targets goes,
/// since an empty target list would mean the whole node.
pub fn on_logged_out(acl: &[Entry], app_endpoint: u16, event: &Value) -> Vec<Entry> {
    let node = field_u64(event, 0);
    let mut out = Vec::new();
    for e in acl {
        let affected = e.privilege != privilege::ADMINISTER
            && match node {
                Some(n) => e.subjects.contains(&n),
                None => true,
            };
        let on_app = |t: &crate::acl::Target| t.endpoint == Some(app_endpoint);
        if !affected || !e.targets.iter().any(on_app) {
            out.push(e.clone());
            continue;
        }
        let mut kept = e.clone();
        kept.targets.retain(|t| !on_app(t));
        match node {
            // Only the named node loses access: others in the entry keep it.
            Some(n) if e.subjects.len() > 1 => {
                let mut rest = e.clone();
                rest.subjects.retain(|s| *s != n);
                out.push(rest);
                if !kept.targets.is_empty() {
                    kept.subjects = vec![n];
                    out.push(kept);
                }
            }
            _ => {
                if !kept.targets.is_empty() {
                    out.push(kept);
                }
            }
        }
    }
    out
}

/// The Data of a Content App Observer response, kept only when its
/// EncodingHint is one the app knows; blank or unknown hints mean the data
/// is ignored (APP-6.12-002).
pub fn observer_data<'a>(response: &'a Value, known_hints: &[&str]) -> Option<&'a str> {
    let hint = field_str(response, 2).unwrap_or("");
    if hint.trim().is_empty() || !known_hints.contains(&hint) {
        return None;
    }
    field_str(response, 1)
}

// ----- energy (App 9.2, 9.3) -------------------------------------------------

/// Device Energy Management (App 9.2).
pub mod device_energy {
    pub use weft_node::app::device_energy::{ID, adjustment_cause, cmd};
}

/// Energy EVSE (App 9.3).
pub mod evse {
    pub use weft_node::app::energy_evse::{ID, cmd};
}

/// RequestConstraintBasedForecast: an energy manager asking for a new
/// forecast that keeps within `constraints` (StartTime, Duration, and an
/// optional nominal power), for a grid event or to use local generation
/// (APP-9.2.9.1.4-065).
pub fn request_constraint_forecast(
    endpoint: u16,
    constraints: &[(u32, u32, Option<i64>)],
    grid: bool,
) -> Command {
    let c = Value::Array(
        constraints
            .iter()
            .map(|(start, dur, power)| {
                let mut f = vec![
                    (0, Value::Unsigned((*start).into())),
                    (1, Value::Unsigned((*dur).into())),
                ];
                if let Some(p) = power {
                    f.push((2, Value::Signed(*p)));
                }
                Element::anonymous(fields(f))
            })
            .collect(),
    );
    let cause = if grid {
        device_energy::adjustment_cause::GRID_OPTIMIZATION
    } else {
        device_energy::adjustment_cause::LOCAL_OPTIMIZATION
    };
    command(
        endpoint,
        device_energy::ID,
        device_energy::cmd::REQUEST_CONSTRAINT_BASED_FORECAST,
        fields(vec![(0, c), (1, Value::Unsigned(cause.into()))]),
        None,
    )
}

/// An energy manager's view of whether what it last read from an energy
/// appliance still stands. A server need not keep its forecasts and
/// power adjustments across a reboot, so the manager notices the reboot
/// (the subscription is lost, or a StartUp event arrives) and reads them
/// again (APP-9.2.7.10.4-007).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EsaView {
    stale: bool,
}

impl EsaView {
    /// Fresh from a read.
    pub fn new() -> Self {
        Self::default()
    }

    /// The subscription to the appliance ended without the client ending
    /// it.
    pub fn subscription_lost(&mut self) {
        self.stale = true;
    }

    /// A Basic Information StartUp event from the appliance.
    pub fn started_up(&mut self) {
        self.stale = true;
    }

    /// The forecast and adjustments were read again.
    pub fn refreshed(&mut self) {
        self.stale = false;
    }

    /// Whether the view is to be read again before it is used.
    pub fn stale(&self) -> bool {
        self.stale
    }
}

/// A typical vehicle battery, in milliwatt hours.
pub const TYPICAL_BATTERY_MWH: i64 = 70_000_000;

/// The AddedEnergy of a charging target, kept below the client's ceiling
/// (by default a typical vehicle battery): too large a value has the EVSE
/// charge until the vehicle is full (APP-9.3.7.6.3-002).
pub fn added_energy(wanted_mwh: i64, ceiling_mwh: Option<i64>) -> i64 {
    wanted_mwh.clamp(0, ceiling_mwh.unwrap_or(TYPICAL_BATTERY_MWH))
}

// ----- Thread Network Directory (App 10.4) -----------------------------------

/// Thread Network Directory (App 10.4).
pub mod thread_directory {
    pub use weft_node::app::thread_network_directory::{ID, attr, cmd};
}

/// Network Infrastructure Manager device type.
pub const NETWORK_INFRASTRUCTURE_MANAGER: u32 = 0x0090;
/// Thread Border Router device type.
pub const THREAD_BORDER_ROUTER: u32 = 0x0091;

/// Whether a fabric deals with a directory on an endpoint of these device
/// types: only those that allow the cluster (APP-10.4.7-001).
pub fn directory_allowed(device_types: &[u32]) -> bool {
    device_types
        .iter()
        .any(|d| [NETWORK_INFRASTRUCTURE_MANAGER, THREAD_BORDER_ROUTER].contains(d))
}

/// One directory instance as read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Directory {
    /// The device types of its endpoint.
    pub device_types: Vec<u32>,
    /// Its PreferredExtendedPanID, if set.
    pub preferred: Option<u64>,
    /// The ExtendedPanIDs of its ThreadNetworks.
    pub networks: Vec<u64>,
}

/// The Thread networks a fabric may use: those of every allowed
/// directory and the Active Datasets of border routers (`border_routers`,
/// as ExtendedPanIDs), without repeats (APP-10.4.7-002).
pub fn available_networks(dirs: &[Directory], border_routers: &[u64]) -> Vec<u64> {
    let mut out = Vec::new();
    let all = dirs
        .iter()
        .filter(|d| directory_allowed(&d.device_types))
        .flat_map(|d| d.networks.iter())
        .chain(border_routers);
    for n in all {
        if !out.contains(n) {
            out.push(*n);
        }
    }
    out
}

/// The user's preferred network: a Network Infrastructure Manager's
/// directory comes before any other's (APP-10.4.7-003).
pub fn preferred_network(dirs: &[Directory]) -> Option<u64> {
    let allowed = || dirs.iter().filter(|d| directory_allowed(&d.device_types));
    allowed()
        .filter(|d| d.device_types.contains(&NETWORK_INFRASTRUCTURE_MANAGER))
        .find_map(|d| d.preferred)
        .or_else(|| allowed().find_map(|d| d.preferred))
}

/// Why a directory change was not built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectoryError {
    /// The user has not agreed.
    NeedsConsent,
    /// The network is not likely reachable from where the directory is.
    Unreachable,
}

/// A write of PreferredExtendedPanID. Changing a value already set needs
/// the user's consent (APP-10.4.5.1-004).
pub fn set_preferred(
    endpoint: u16,
    current: Option<u64>,
    new: Option<u64>,
    user_consent: bool,
) -> Result<AttributeData, DirectoryError> {
    if current.is_some() && current != new && !user_consent {
        return Err(DirectoryError::NeedsConsent);
    }
    let data = new.map_or(Value::Null, |p| Value::Bytes(p.to_be_bytes().to_vec()));
    Ok(write(
        endpoint,
        thread_directory::ID,
        thread_directory::attr::PREFERRED_EXTENDED_PAN_ID,
        data,
    ))
}

/// AddNetwork of an Operational Dataset to a directory: only once the user
/// agreed to share Thread credentials with it (APP-10.4.7-004), and only
/// for a network likely reachable from the directory's infrastructure
/// network (APP-10.4.7-005).
pub fn contribute(
    endpoint: u16,
    dataset: &[u8],
    user_consent: bool,
    reachable: bool,
) -> Result<Command, DirectoryError> {
    if !user_consent {
        return Err(DirectoryError::NeedsConsent);
    }
    if !reachable {
        return Err(DirectoryError::Unreachable);
    }
    Ok(command(
        endpoint,
        thread_directory::ID,
        thread_directory::cmd::ADD_NETWORK,
        fields(vec![(0, Value::Bytes(dataset.to_vec()))]),
        None,
    ))
}

// ----- cameras (App 11.2, 11.3) ----------------------------------------------

/// Camera AV Stream Management (App 11.2).
pub mod av_stream {
    pub use weft_node::app::camera_av_stream::{ID, attr, cmd, usage};
}

/// Camera AV Settings User Level Management (App 11.3).
pub mod av_settings {
    pub use weft_node::app::camera_av_settings::{ID, cmd};
}

/// The key frame interval for a stream carried by push transports, in
/// milliseconds (APP-11.2.6.10.4-013).
pub const PUSH_KEY_FRAME_INTERVAL_MS: u16 = 4000;

/// A video stream's parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VideoParams {
    /// VideoCodec.
    pub codec: u8,
    /// MinFrameRate and MaxFrameRate.
    pub frame_rate: (u16, u16),
    /// MinResolution and MaxResolution, as width and height.
    pub resolution: ((u16, u16), (u16, u16)),
    /// MinBitRate and MaxBitRate.
    pub bit_rate: (u32, u32),
    /// Whether the stream goes out over push transports.
    pub push: bool,
    /// KeyFrameInterval otherwise.
    pub key_frame_ms: u16,
}

/// The streams a camera is to be given for the usages expected of it,
/// leaving out those already allocated: the commissioner allocates them
/// once, when commissioning, and they stay (APP-11.2.1.1-001,
/// APP-11.2.1.1-002).
pub fn stream_plan(
    endpoint: u16,
    expected: &[(u8, VideoParams)],
    allocated_video: &Value,
) -> Vec<Command> {
    let have: Vec<u64> = entries(allocated_video)
        .iter()
        .filter_map(|e| field_u64(&e.value, 1))
        .collect();
    expected
        .iter()
        .filter(|(u, _)| !have.contains(&u64::from(*u)))
        .map(|(u, p)| video_allocate(endpoint, *u, p))
        .collect()
}

/// VideoStreamAllocate for `usage`; a stream for push transports gets
/// the recommended key frame interval.
pub fn video_allocate(endpoint: u16, usage: u8, p: &VideoParams) -> Command {
    let res = |(w, h): (u16, u16)| {
        fields(vec![
            (0, Value::Unsigned(w.into())),
            (1, Value::Unsigned(h.into())),
        ])
    };
    let key = if p.push {
        PUSH_KEY_FRAME_INTERVAL_MS
    } else {
        p.key_frame_ms
    };
    command(
        endpoint,
        av_stream::ID,
        av_stream::cmd::VIDEO_STREAM_ALLOCATE,
        fields(vec![
            (0, Value::Unsigned(usage.into())),
            (1, Value::Unsigned(p.codec.into())),
            (2, Value::Unsigned(p.frame_rate.0.into())),
            (3, Value::Unsigned(p.frame_rate.1.into())),
            (4, res(p.resolution.0)),
            (5, res(p.resolution.1)),
            (6, Value::Unsigned(p.bit_rate.0.into())),
            (7, Value::Unsigned(p.bit_rate.1.into())),
            (8, Value::Unsigned(key.into())),
        ]),
        Some(av_stream::cmd::VIDEO_STREAM_ALLOCATE_RESPONSE),
    )
}

/// Pauses or resumes recording and live streaming through the soft privacy
/// attributes, keeping the streams allocated (APP-11.2.1.1-003).
pub fn soft_privacy(endpoint: u16, recording: bool, livestream: bool) -> Vec<AttributeData> {
    vec![
        write(
            endpoint,
            av_stream::ID,
            av_stream::attr::SOFT_RECORDING_PRIVACY_MODE_ENABLED,
            Value::Bool(recording),
        ),
        write(
            endpoint,
            av_stream::ID,
            av_stream::attr::SOFT_LIVESTREAM_PRIVACY_MODE_ENABLED,
            Value::Bool(livestream),
        ),
    ]
}

/// The sensor's width and height, from VideoSensorParams.
pub fn sensor_size(video_sensor_params: &Value) -> Option<(u32, u32)> {
    Some((
        u32::try_from(field_u64(video_sensor_params, 0)?).ok()?,
        u32::try_from(field_u64(video_sensor_params, 1)?).ok()?,
    ))
}

/// A Viewport `width` wide about (`cx`, `cy`), as tall as the sensor's
/// aspect ratio makes it and kept on the sensor (APP-11.2.7.25-002).
pub fn viewport(sensor: (u32, u32), cx: u32, cy: u32, width: u32) -> Value {
    let (sw, sh) = (sensor.0.max(1), sensor.1.max(1));
    let w = width.clamp(1, sw);
    let h = ((u64::from(w) * u64::from(sh)) / u64::from(sw)).max(1) as u32;
    let x1 = cx.saturating_sub(w / 2).min(sw - w);
    let y1 = cy.saturating_sub(h / 2).min(sh.saturating_sub(h));
    let c = |v: u32| Value::Unsigned(u64::from(v.min(u32::from(u16::MAX))));
    fields(vec![(0, c(x1)), (1, c(y1)), (2, c(x1 + w)), (3, c(y1 + h))])
}

/// Viewport of the stream, written to the Viewport attribute.
pub fn set_viewport(endpoint: u16, viewport: Value) -> AttributeData {
    write(endpoint, av_stream::ID, av_stream::attr::VIEWPORT, viewport)
}

/// The direction of a digital pan or tilt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pan {
    /// Left.
    Left,
    /// Right.
    Right,
    /// Up.
    Up,
    /// Down.
    Down,
}

/// DPTZRelativeMove one step in `dir`: a tenth of the sensor's width or
/// height, so that arrows pressed by several users move the view alike
/// (APP-11.3.7.1.4-026).
pub fn dptz_step(endpoint: u16, stream: u16, sensor: (u32, u32), dir: Pan) -> Command {
    let step = |s: u32| i64::from((s / 10).min(i16::MAX as u32));
    let (dx, dy) = match dir {
        Pan::Left => (-step(sensor.0), 0),
        Pan::Right => (step(sensor.0), 0),
        Pan::Up => (0, -step(sensor.1)),
        Pan::Down => (0, step(sensor.1)),
    };
    command(
        endpoint,
        av_settings::ID,
        av_settings::cmd::DPTZ_RELATIVE_MOVE,
        fields(vec![
            (0, Value::Unsigned(stream.into())),
            (1, Value::Signed(dx)),
            (2, Value::Signed(dy)),
        ]),
        None,
    )
}

// ----- WebRTC Requestor (App 11.4, 11.5) -------------------------------------

/// WebRTC Transport Provider and Requestor (App 11.5, 11.6).
pub mod webrtc {
    pub use weft_node::app::webrtc::{PROVIDER_ID, REQUESTOR_ID, Session, cmd, requestor_cmd};
}

/// The SDP attribute a Requestor adds to its media description to say the
/// screen size it wants video in (APP-11.4.1-003).
pub fn imageattr(payload_type: u8, width: u16, height: u16) -> String {
    format!("a=imageattr:{payload_type} recv [x={width},y={height}]")
}

/// Whether a camera is running on battery, from its Power Source clusters
/// as (FeatureMap, Status) pairs: a source in use that has the Battery
/// feature, with no wired source in use (APP-11.4.3.4.2-001).
pub fn on_battery(sources: &[(u32, u8)]) -> bool {
    const WIRED: u32 = 1 << 0;
    const BATTERY: u32 = 1 << 1;
    const ACTIVE: u8 = 1;
    let active = || sources.iter().filter(|(_, s)| *s == ACTIVE);
    active().any(|(f, _)| f & BATTERY != 0) && !active().any(|(f, _)| f & WIRED != 0)
}

/// Where a Requestor's session stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// The camera's Offer is to come; with a deferred offer the Requestor
    /// gathers its ICE candidates meanwhile.
    AwaitingOffer {
        /// The camera said it is waking from standby.
        deferred: bool,
    },
    /// The Offer arrived; the Answer is to go, with every candidate.
    Offered,
    /// The Answer went.
    Answered,
}

/// One session a Requestor opened with a camera's Provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestorSession {
    /// The session for the Requestor cluster's CurrentSessions.
    pub session: webrtc::Session,
    /// Where it stands.
    pub stage: Stage,
}

impl RequestorSession {
    /// The session from a SolicitOfferResponse (`solicited`) or
    /// ProvideOfferResponse, with the peer and fabric of the secure session
    /// it came over and the usage asked for. The Requestor stores it in
    /// its own CurrentSessions (APP-11.5.6.1.10-005,
    /// APP-11.5.6.1.10-033).
    pub fn from_response(
        response: &Value,
        solicited: bool,
        peer_node: u64,
        peer_endpoint: u16,
        fabric: u8,
        stream_usage: u8,
    ) -> Option<Self> {
        let id = u16::try_from(field_u64(response, 0)?).ok()?;
        let (deferred, v, a) = if solicited {
            (field_bool(response, 1)?, 2, 3)
        } else {
            (false, 1, 2)
        };
        let stream = |t: u8| {
            field_u64(response, t)
                .and_then(|s| u16::try_from(s).ok())
                .into_iter()
                .collect::<Vec<_>>()
        };
        Some(Self {
            session: webrtc::Session {
                id,
                fabric,
                peer_node,
                peer_endpoint,
                stream_usage,
                metadata: false,
                video: stream(v),
                audio: stream(a),
            },
            stage: if solicited {
                Stage::AwaitingOffer { deferred }
            } else {
                Stage::Offered
            },
        })
    }

    /// Whether to start gathering ICE candidates now: on a deferred offer,
    /// using the camera's wake-up time to have them all ready for the
    /// Answer (APP-11.5.6.1.10-010, APP-11.4.3.2-001).
    pub fn gather_early(&self) -> bool {
        self.stage == (Stage::AwaitingOffer { deferred: true })
    }

    /// The camera's Offer for this session arrived.
    pub fn offered(&mut self) {
        if matches!(self.stage, Stage::AwaitingOffer { .. }) {
            self.stage = Stage::Offered;
        }
    }

    /// ProvideAnswer, only in reply to an Offer received
    /// (APP-11.5.6.1.10-037). The `sdp` carries every candidate gathered,
    /// so none follow by trickle from this side (APP-11.4.3.2-002).
    pub fn answer(&mut self, endpoint: u16, sdp: &str) -> Option<Command> {
        if self.stage != Stage::Offered {
            return None;
        }
        self.stage = Stage::Answered;
        Some(command(
            endpoint,
            webrtc::PROVIDER_ID,
            webrtc::cmd::PROVIDE_ANSWER,
            fields(vec![
                (0, Value::Unsigned(self.session.id.into())),
                (1, Value::Utf8(sdp.into())),
            ]),
            None,
        ))
    }
}
