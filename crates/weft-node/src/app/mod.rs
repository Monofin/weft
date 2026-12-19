//! Application clusters (Application Cluster Specification 1 to 4) for the
//! endpoints the application exposes: the clusters of lights, plugs,
//! sensors and thermostats a bridge maps its devices to.
//!
//! The clusters of one endpoint share a [`Device`], because they act on
//! each other: an On command fades the level, a level command with on/off
//! turns the light on, a scene sets them all. The node runs each cluster's
//! behaviour itself (timers, transitions, the global scene) and tells the
//! application what to do to the thing it controls through [`Effect`]s,
//! which it takes from the node ([`crate::runtime::Node::take_effects`]).
//! What the application learns from the thing (a manual switch, a sensor
//! reading) it reports to the node
//! ([`crate::runtime::Node::report_attribute`]).
//!
//! Times are System Time in milliseconds, as the engine stamps events,
//! so a cluster can tell a value between ticks from the time alone.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use weft_im::engine::model::{Cluster, ClusterServer, Invoked, Request, WriteOp};
use weft_im::ib::Priority;
use weft_im::model::cluster::{ClusterDef, ClusterInstance, ConfigError, InstanceConfig};
use weft_im::model::event::Timestamp;
use weft_im::{Status, StatusIB};
use weft_tlv::{Element, Tag, Value};

pub mod account_login;
pub mod accuracy;
pub mod air_quality;
pub mod alarm;
#[cfg(feature = "provisional")]
pub mod ambient_context_sensing;
pub mod appliance;
pub mod application_basic;
pub mod application_launcher;
pub mod atomic;
pub mod audio_output;
pub mod boolean_state;
pub mod boolean_state_configuration;
pub mod bridged_commissioning;
pub mod camera;
pub mod camera_av_settings;
pub mod camera_av_stream;
pub mod channel;
pub mod chime;
pub mod closure_control;
pub mod closure_dimension;
pub mod color;
pub mod commodity_metering;
pub mod commodity_price;
pub mod commodity_tariff;
pub mod concentration;
pub mod content_app_observer;
#[cfg(feature = "provisional")]
pub mod content_control;
pub mod content_launcher;
pub mod device_energy;
pub mod door_lock;
pub mod electrical_energy;
pub mod electrical_grid_conditions;
pub mod electrical_power;
pub mod energy_evse;
pub mod energy_preference;
pub mod energy_types;
pub mod fan_control;
#[cfg(feature = "provisional")]
pub mod identified_object;
pub mod identify;
pub mod keypad_input;
pub mod laundry_dryer_controls;
pub mod laundry_washer_controls;
pub mod level;
pub mod low_power;
pub mod measurement;
pub mod media;
pub mod media_input;
pub mod media_playback;
pub mod messages;
pub mod meter_identification;
pub mod microwave_oven_control;
pub mod mode_base;
pub mod mode_select;
pub mod network_commissioning;
pub mod occupancy;
pub mod on_off;
pub mod operational_state;
pub mod oven_cavity_operational_state;
pub mod pump;
pub mod push_av;
pub(crate) mod quiet;
pub mod resource_monitoring;
pub mod scenes;
pub mod service_area;
pub mod smoke_co_alarm;
pub mod soil;
pub mod switch;
pub mod target_navigator;
#[cfg(feature = "provisional")]
pub mod temperature_alarm;
pub mod temperature_control;
pub mod thermostat;
#[cfg(feature = "provisional")]
pub mod thermostat_events;
pub mod thread_border_router;
pub mod thread_dataset;
pub mod thread_network_diagnostics;
pub mod thread_network_directory;
pub mod ui_configuration;
pub mod valve;
pub mod vendor;
pub mod wake_on_lan;
pub mod water_heater;
pub mod webrtc;
pub mod webrtc_types;
pub mod wifi_network_management;
pub mod window_covering;
pub mod zone_management;

/// One endpoint's application clusters, shared by their servers.
pub type SharedDevice = Arc<Mutex<Device>>;

/// What the application is to do to the thing an endpoint stands for.
/// Each follows a command, a timer or a recalled scene the node ran; the
/// attributes already show the outcome, but on a device that follows its
/// thing's reports ([`Device::following_reports`]), where they show it
/// once the thing reports.
#[derive(Clone, Debug, PartialEq)]
pub enum Effect {
    /// Start identifying for `time` seconds, or stop when 0 (App 1.2.5.1).
    Identify {
        /// IdentifyTime, in seconds.
        time: u16,
    },
    /// Show an effect (App 1.2.6.2).
    TriggerEffect {
        /// EffectIdentifierEnum.
        effect: u8,
        /// EffectVariantEnum.
        variant: u8,
    },
    /// Turn on or off, fading over `transition_ms` when the endpoint has a
    /// level (App 1.5, 1.6.4.1).
    OnOff {
        /// The new state.
        on: bool,
        /// The fade, in milliseconds; 0 for at once.
        transition_ms: u32,
    },
    /// Turn off with an effect (App 1.5.7.4); the variant is one the
    /// node supports for the effect, the default otherwise.
    OffWithEffect {
        /// EffectIdentifierEnum of the On/Off cluster.
        effect: u8,
        /// The variant.
        variant: u8,
    },
    /// Move the level to `level` over `transition_ms` (App 1.6).
    Level {
        /// The target level.
        level: u8,
        /// The time to take, in milliseconds; 0 for as fast as able.
        transition_ms: u32,
    },
    /// Run at `frequency` (Level Control's provisional Frequency feature,
    /// App 1.6.7.5).
    #[cfg(feature = "provisional")]
    Frequency {
        /// The frequency, within MinFrequency and MaxFrequency.
        frequency: u16,
    },
    /// Change the color (App 3.2).
    Color(color::ColorEffect),
    /// Heat or cool to these setpoints in this SystemMode (App 4.3).
    Thermostat(thermostat::ThermostatEffect),
    /// Run a fan with these settings (App 4.4).
    Fan(fan_control::Fan),
    /// Move a window covering (App 5.3.7).
    WindowCovering(window_covering::Motion),
    /// Open or close a valve (App 4.6).
    Valve(valve::Motion),
    /// Operate a door lock, or keep its credentials (App 5.2).
    DoorLock(door_lock::DoorLockEffect),
    /// Act for a camera transport (WebRTC, push uploads) or a chime
    /// (App 11.5 to 11.8).
    Camera(camera::Action),
    /// Stop, move or calibrate a closure (App 5.4.8).
    ClosureControl(closure_control::Action),
    /// Move one dimension of a closure: a panel (App 5.5.8).
    ClosureDimension(closure_dimension::Target),
    /// Put a mode cluster (Mode Select, App 1.9, or one derived from
    /// Mode Base, App 1.10) in a mode.
    Mode {
        /// The cluster.
        cluster: u32,
        /// The mode.
        mode: u8,
    },
    /// Show or sound the alarm modes active and not suppressed, and
    /// those enabled when the sensor triggers (Boolean State
    /// Configuration, App 1.8).
    Alarms(boolean_state_configuration::Alarms),
    /// Act on a smoke or CO alarm (App 2.11).
    SmokeCoAlarm(smoke_co_alarm::Action),
    /// Pause, stop, start or resume the operation of an Operational
    /// State cluster (App 1.14.6) or one derived from it.
    Operation {
        /// The cluster.
        cluster: u32,
        /// The command.
        command: operational_state::Command,
        /// The OperationalState the command leads to.
        state: u8,
    },
    /// Charge or discharge an electric vehicle within these limits, or
    /// run self-diagnostics (Energy EVSE, App 9.3).
    Evse(energy_evse::EvseEffect),
    /// Start or end a boost of a water heater (App 9.5).
    WaterHeater(water_heater::WaterHeaterEffect),
    /// Set the temperature setpoint or level of an appliance (Temperature
    /// Control, App 8.2).
    TemperatureControl(temperature_control::Target),
    /// Reset alarms or change which are enabled (a cluster derived from
    /// Alarm Base, App 1.15).
    Alarm {
        /// The cluster.
        cluster: u32,
        /// What to do.
        action: alarm::Action,
    },
    /// Set the thresholds of a Temperature Alarm cluster, all of them as
    /// they are to stand (App 2.17.7.1; provisional).
    #[cfg(feature = "provisional")]
    TemperatureAlarm(temperature_alarm::Target),
    /// Set the cooking parameters of a microwave oven, or add time
    /// (Microwave Oven Control, App 8.13).
    MicrowaveOven(microwave_oven_control::Action),
    /// Set a resource back to fresh: a filter replaced, a tank refilled
    /// (Resource Monitoring, App 2.8.7.1).
    ResetCondition {
        /// The cluster: the alias of the resource.
        cluster: u32,
    },
    /// Go into low power mode (Low Power, App 1.11.4.1).
    Sleep,
    /// Present a message, or stop presenting one (Messages, App 1.16).
    Messages(messages::MessageEffect),
    /// Act on a request of the Device Energy Management cluster, or end
    /// one the node ran (App 9.2).
    DeviceEnergy(device_energy::Action),
    /// Set the datasets of a Thread Border Router's radio (App 10.3).
    ThreadBorderRouter(thread_border_router::Action),
    /// Configure, scan with or connect a Wi-Fi or Thread interface the
    /// node has besides its primary one (Network Commissioning, Core
    /// 11.9).
    NetworkCommissioning(network_commissioning::Action),
    /// Reset the counts of a diagnostics cluster that ResetCounts covers
    /// (for Thread Network Diagnostics, Core 11.14.7.1, OverrunCount
    /// only: the other counters go back to 0 only when the radio
    /// restarts).
    ResetCounts {
        /// The cluster.
        cluster: u32,
    },
    /// Select or rename an audio output (Audio Output, App 6.5.7).
    AudioOutput(audio_output::Action),
    /// Tune to a channel the node picked from the channel list (Channel,
    /// App 6.6.7).
    Channel(channel::Action),
    /// Act on a request of a media cluster: a key, an input, a playback
    /// command, a navigation target or a content app's message (App 6.8
    /// to 6.12).
    Media(media::Request),
    /// Set up, change or release a camera's streams, or take a snapshot
    /// (Camera AV Stream Management, App 11.2).
    CameraAvStream(camera_av_stream::Action),
    /// Move a camera mechanically, or apply a stream's digital viewport
    /// (Camera AV Settings User Level Management, App 11.3).
    CameraAvSettings(camera_av_settings::Action),
    /// Operate in the selected areas, or skip one (App 1.17.7).
    ServiceArea(service_area::Action),
    /// Apply a change of the zones or their triggers (App 2.14.7).
    ZoneManagement(zone_management::Change),
    /// Apply a parental control setting, or block what is playing
    /// (Content Control, App 6.13, provisional).
    #[cfg(feature = "provisional")]
    ContentControl(content_control::Action),
    /// A client changed a setting the thing may keep itself.
    Written {
        /// Cluster.
        cluster: u32,
        /// Attribute.
        attribute: u32,
        /// The new value.
        value: Value,
    },
}

/// Who supplies the thing an endpoint stands for with power, and so
/// when its StartUp attributes apply.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PowerUp {
    /// The node's own: each time the node starts.
    #[default]
    WithNode,
    /// Its own, as for a bridged device: when the application says so
    /// ([`crate::runtime::Node::powered_up`]).
    Application,
}

/// The wall clock of a platform whose time is synchronized (App
/// 4.3.4.2, 4.3.4.3): UTC, and the local time people read, kept as
/// offsets from System Time so that it runs with the node's own clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WallClock {
    /// UTC at System Time `at`, in milliseconds since the Matter epoch
    /// (Core 7.19.2.6).
    utc_ms: u64,
    /// The System Time it was read at, in milliseconds.
    at: u64,
    /// Local time less UTC, in seconds: the time zone and daylight saving
    /// time.
    offset_s: i32,
}

/// The Matter epoch, 2000-01-01 00:00:00 UTC, in Unix seconds.
const MATTER_EPOCH_UNIX_S: u64 = 946_684_800;

impl WallClock {
    /// UTC `utc` at System Time `now_ms`, local time being `offset_s`
    /// ahead of UTC; `None` before the Matter epoch.
    pub fn new(utc: std::time::SystemTime, offset_s: i32, now_ms: u64) -> Option<Self> {
        let unix = utc.duration_since(std::time::UNIX_EPOCH).ok()?;
        let ms = u64::try_from(unix.as_millis())
            .ok()?
            .checked_sub(MATTER_EPOCH_UNIX_S * 1000)?;
        Some(Self {
            utc_ms: ms,
            at: now_ms,
            offset_s,
        })
    }

    /// UTC `utc_ms` in milliseconds since the Matter epoch at System Time
    /// `now_ms`, local time being `offset_s` ahead.
    pub fn from_epoch_ms(utc_ms: u64, offset_s: i32, now_ms: u64) -> Self {
        Self {
            utc_ms,
            at: now_ms,
            offset_s,
        }
    }

    /// UTC at System Time `now`, in milliseconds since the Unix epoch
    /// (POSIX time, as event timestamps take it).
    pub(crate) fn posix_ms_at(&self, now: u64) -> u64 {
        self.utc_ms_at(now) + MATTER_EPOCH_UNIX_S * 1000
    }

    pub(crate) fn utc_ms_at(&self, now: u64) -> u64 {
        if now >= self.at {
            self.utc_ms + (now - self.at)
        } else {
            self.utc_ms.saturating_sub(self.at - now)
        }
    }

    /// UTC in epoch-s at System Time `now`.
    pub fn utc_s(&self, now: u64) -> u64 {
        self.utc_ms_at(now) / 1000
    }

    fn local_ms(&self, now: u64) -> u64 {
        let l = i128::from(self.utc_ms_at(now)) + i128::from(self.offset_s) * 1000;
        u64::try_from(l.max(0)).unwrap_or(0)
    }

    /// The local day of the week (Sunday 0) and minute of the day.
    pub fn local(&self, now: u64) -> (u8, u16) {
        let l = self.local_ms(now);
        let days = l / 86_400_000;
        // 2000-01-01 was a Saturday.
        let day = ((6 + days) % 7) as u8;
        let minute = ((l % 86_400_000) / 60_000) as u16;
        (day, minute)
    }

    /// Local time in seconds since the Matter epoch, as the year day and
    /// holiday schedules of a door lock count it (App 5.2.10.8.3).
    pub fn local_s(&self, now: u64) -> u64 {
        self.local_ms(now) / 1000
    }

    pub(crate) fn ms_into_minute(&self, now: u64) -> u64 {
        self.local_ms(now) % 60_000
    }

    pub(crate) fn ms_into_second(&self, now: u64) -> u64 {
        self.utc_ms_at(now) % 1000
    }
}

/// What a request does besides its answer.
#[derive(Clone)]
pub(crate) struct Call {
    /// Now, in System Time milliseconds.
    pub now: u64,
    /// The accessing fabric.
    pub fabric: Option<u8>,
    /// Whether the request came in a group message.
    pub group: bool,
    /// The Peer Node ID of a CASE session (Core 7.15.2).
    pub writer: Option<u64>,
    /// The privileges the requester holds on the cluster instance.
    pub granted: weft_im::acl::Granted,
    /// The fabric of the armed fail-safe, if one is armed.
    pub fail_safe: Option<u8>,
    /// The command is being run again because the thing completed it
    /// with success ([`Device::completed`]).
    pub completing: bool,
}

/// What changed in a device since the node last looked.
#[derive(Default)]
pub(crate) struct Out {
    pub effects: Vec<Effect>,
    /// Commands the application is to carry out and complete, on a
    /// device that follows its thing's reports.
    pub commands: Vec<DeviceCommand>,
    pub changed: Vec<(u32, u32)>,
    pub events: Vec<(u32, u32, Priority, Value)>,
    pub persist: bool,
    /// A new value for the General Commissioning cluster's Breadcrumb,
    /// set by a command that carries one.
    pub breadcrumb: Option<u64>,
}

/// A command a device that follows its thing's reports hands to the
/// application ([`Device::following_reports`]): the command as received,
/// after the node's checks, the effects it would have had on the node's
/// own state, and the ticket to complete it with
/// ([`crate::runtime::Node::complete_command`]) once the thing has acted.
/// The InvokeResponse waits for it. An application can forward the
/// command itself from `cluster`, `command` and `fields` (a Move, Step
/// or Stop of Level Control, say, whose effect depends on the thing's
/// own ramp), or carry out `effects` (the targets of a scene recalled).
#[derive(Clone, Debug, PartialEq)]
pub struct DeviceCommand {
    /// The ticket; 0 for a group command, which no one awaits and which
    /// is not completed.
    pub ticket: u32,
    /// The cluster.
    pub cluster: u32,
    /// The command ID.
    pub command: u32,
    /// The command's fields as received: its CommandFields, checked
    /// against the command's constraints.
    pub fields: Value,
    /// The group the command came to, for a group command.
    pub group: Option<u16>,
    /// What the thing is to do, as the node would have done it: empty
    /// when the command changes nothing the node can know (a Stop with
    /// no transition of the node's own, say).
    pub effects: Vec<Effect>,
    /// The response the node sends on success.
    pub(crate) response: Invoked,
    /// What the node runs again once the thing has carried the command
    /// out, for the data the node keeps itself.
    pub(crate) replay: Replay,
}

/// A command handed to the thing, as the node is to run it again when
/// the thing completes it: for the data the node keeps of it alone
/// ([`Device::keeps`]) on success, and for a cluster that reacts to the
/// thing's failure ([`Part::command_failed`]).
#[derive(Clone)]
pub(crate) struct Replay {
    pub cluster: u32,
    pub command: u32,
    pub fields: Value,
    pub call: Call,
    /// The groups of the accessing fabric the endpoint is in, for a
    /// Scenes Management command.
    pub groups: Option<Vec<u16>>,
    /// The clusters whose state the node keeps from the command.
    pub keep: Vec<u32>,
}

impl std::fmt::Debug for Replay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Replay")
            .field("keep", &self.keep)
            .finish_non_exhaustive()
    }
}

/// Two commands are alike by what they ask, whoever asked.
impl PartialEq for Replay {
    fn eq(&self, other: &Self) -> bool {
        (self.cluster, self.command, &self.fields, &self.keep)
            == (other.cluster, other.command, &other.fields, &other.keep)
    }
}

/// A copy of a part, as a box: the state a command or write on a device
/// that follows its thing's reports is run against and then dropped.
pub(crate) trait PartClone {
    fn clone_part(&self) -> Box<dyn Part>;
    /// The part as itself, for [`Part::keep_pending`].
    fn as_any(&self) -> &dyn std::any::Any;
}

impl<T: Part + Clone + 'static> PartClone for T {
    fn clone_part(&self) -> Box<dyn Part> {
        Box::new(self.clone())
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// A cluster that keeps to itself on its endpoint: its state, its
/// behaviour, what it saves. The clusters that act on each other (On/Off,
/// Level Control, Scenes) are the device's own fields instead.
pub(crate) trait Part: Send + PartClone {
    fn def(&self) -> &'static ClusterDef;
    fn instance_config(&self) -> InstanceConfig;
    /// Whether the configuration is one the cluster allows.
    fn check(&self) -> Result<(), ()> {
        Ok(())
    }
    fn read(&self, attribute: u32, now: u64) -> Result<Value, Status>;
    fn write(
        &mut self,
        _attribute: u32,
        _value: &Value,
        _now: u64,
        _out: &mut Out,
    ) -> Result<(), Status> {
        Err(Status::UNSUPPORTED_WRITE)
    }
    /// A write as the engine passes it, with the accessing fabric, for a
    /// cluster that takes list appends or fabric-scoped lists; the value
    /// the attribute has after it.
    fn write_op(
        &mut self,
        attribute: u32,
        op: WriteOp,
        _fabric: Option<u8>,
        now: u64,
        out: &mut Out,
    ) -> Result<Value, Status> {
        let WriteOp::Replace(value) = op else {
            return Err(Status::UNSUPPORTED_WRITE);
        };
        self.write(attribute, &value, now, out).map(|()| value)
    }
    /// Whether every command is the thing's to carry out and answer, as a
    /// [`DeviceCommand`], whether or not the device follows its thing.
    fn defers(&self) -> bool {
        false
    }
    /// Whether this command is the thing's to carry out and answer, as a
    /// [`DeviceCommand`]; [`Part::defers`] by default. Asked after the
    /// part ran the command, so a part may answer some requests itself.
    fn defers_command(&self, _command: u32) -> bool {
        self.defers()
    }
    /// The cluster's scene attributes as they stand, for a scene; `None`
    /// for a cluster with none.
    fn scene_capture(&self) -> Option<scenes::FieldSet> {
        None
    }
    /// A scene recalled sets the cluster's scene attributes.
    fn scene_apply(&mut self, _set: &scenes::FieldSet, _out: &mut Out) {}
    /// An event the thing reported, with its fields.
    fn occurred(
        &mut self,
        _event: u32,
        _fields: &Value,
        _now: u64,
        _out: &mut Out,
    ) -> Result<(), Status> {
        Err(Status::UNSUPPORTED_EVENT)
    }
    fn invoke(&mut self, _command: u32, _fields: &Value, _call: &Call, _out: &mut Out) -> Invoked {
        status(Status::UNSUPPORTED_COMMAND)
    }
    /// A command for a cluster that acts on the other clusters of its
    /// endpoint (`peers`, without this one) as part of it: Microwave Oven
    /// Control starting the operation or setting the mode.
    fn invoke_among(
        &mut self,
        command: u32,
        fields: &Value,
        call: &Call,
        _peers: &mut BTreeMap<u32, Box<dyn Part>>,
        out: &mut Out,
    ) -> Invoked {
        self.invoke(command, fields, call, out)
    }
    /// A value the application learnt from the thing.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status>;
    /// A press the thing classified itself (Switch only).
    fn gesture(&mut self, _g: &switch::Gesture, _now: u64, _out: &mut Out) -> Result<(), Status> {
        Err(Status::UNSUPPORTED_CLUSTER)
    }
    fn next_due(&self) -> Option<u64> {
        None
    }
    fn tick(&mut self, _now: u64, _out: &mut Out) {}
    /// The device follows its thing's reports: a state the cluster sets
    /// is the thing's to report back.
    fn follow_reports(&mut self) {}
    /// The platform's wall clock was set, lost or corrected; `now` is
    /// unknown while the device is being built.
    fn set_clock(&mut self, _clock: Option<WallClock>, _now: Option<u64>, _out: &mut Out) {}
    /// The thing was supplied with power; `starts_on` when the On/Off
    /// cluster's StartUpOnOff is On.
    fn power_up(&mut self, _starts_on: bool, _out: &mut Out) {}
    /// The On/Off cluster on the endpoint went from off to on.
    fn turned_on(&mut self, _out: &mut Out) {}
    /// Whether the cluster, as configured, needs the node's Time
    /// Synchronization cluster (the Valve's TimeSync feature, say).
    fn needs_time_sync(&self) -> bool {
        false
    }

    /// Whether the cluster needs the node's TLS Client Management cluster
    /// (Push AV Stream Transport, App 11.7).
    fn needs_tls_client(&self) -> bool {
        false
    }

    /// Whether the cluster needs an On/Off cluster on the endpoint.
    fn needs_on_off(&self) -> bool {
        false
    }
    /// The attribute of another cluster on the endpoint this one acts
    /// on, by cluster and attribute.
    fn watches(&self) -> Option<(u32, u32)> {
        None
    }
    /// The watched attribute's value, at start and after it may have
    /// changed.
    fn watched(&mut self, _value: &Value, _out: &mut Out) {}
    /// Every attribute of other clusters on the endpoint this one acts
    /// on, the Thermostat's included; [`Part::watches`] alone by default.
    fn watches_all(&self) -> Vec<(u32, u32)> {
        self.watches().into_iter().collect()
    }
    /// The value of one of [`Part::watches_all`], at start and after it
    /// may have changed; [`Part::watched`] by default.
    fn watched_at(&mut self, _cluster: u32, _attribute: u32, value: &Value, out: &mut Out) {
        self.watched(value, out);
    }
    /// Called each time the node takes the device's changes: for a
    /// cluster that follows state kept outside its endpoint (the Closure
    /// Control and Closure Dimension clusters of one closure).
    fn poll(&mut self, _now: u64, _out: &mut Out) {}
    /// The base cluster this one is derived from, when the base has a
    /// cluster ID of its own: with both on one endpoint, the two are one
    /// instance (Core 7.10.6), and each attribute they share follows the
    /// other's.
    fn base(&self) -> Option<u32> {
        None
    }
    fn save(&self) -> Option<Value> {
        None
    }
    fn restore(&mut self, _saved: &Value) -> Result<(), Status> {
        Ok(())
    }
    /// A fabric left.
    fn remove_fabric(&mut self, _fabric: u8, _out: &mut Out) {}
    /// Whether the node itself keeps what `command` changes of this
    /// cluster on a device that follows its thing's reports, as data the
    /// thing has no part in (a door lock's users, say). The command
    /// changes it only once the thing completes the command with
    /// success, by running it again then; the other commands change
    /// nothing until the thing reports.
    fn keeps(&self, _command: u32) -> bool {
        false
    }
    /// Whether a write of `attribute` is the node's own data alone, with
    /// nothing for the thing to apply (a Thread Network Directory's
    /// preferred network, say): the write stands at once, even on a
    /// device that follows its thing's reports, and the thing is not
    /// handed it.
    fn keeps_write(&self, _attribute: u32) -> bool {
        false
    }
    /// A command on a device that follows its thing's reports ran on a
    /// copy of the cluster (`ran`) and was handed to the thing: the
    /// cluster takes what the copy noted, unseen by clients, to read the
    /// thing's coming reports by (the source of a lock operation, say).
    fn keep_pending(&mut self, _ran: &dyn Part) {}
    /// The thing failed `command`, handed to it on a device that follows
    /// its thing's reports: nothing of the cluster had changed, but the
    /// cluster may tell of the failure (LockOperationError) or forget
    /// what it noted with [`Part::keep_pending`].
    fn command_failed(&mut self, _command: u32, _now: u64, _out: &mut Out) {}
    /// The fail-safe expired (Core 11.10.7.2.2): the command of the
    /// cluster that was waiting on it, if any, which then ends with
    /// TIMEOUT.
    fn fail_safe_expired(&mut self, _now: u64, _out: &mut Out) -> Option<u32> {
        None
    }
    /// CommissioningComplete ended the fail-safe context with success
    /// (Core 11.10.7.6): what it changed is kept.
    fn fail_safe_committed(&mut self, _now: u64, _out: &mut Out) {}
    /// A command handed to the thing is being answered with this
    /// response (`response`, the thing's fields or the node's own) to the
    /// request `request`: the cluster may take the outcome into its
    /// attributes first, and give the fields to answer with instead.
    fn answered(
        &mut self,
        _command: u32,
        _request: &Value,
        _response: &Value,
        _now: u64,
        _out: &mut Out,
    ) -> Option<Value> {
        None
    }
    /// Whether the cluster started connecting an interface since last
    /// asked (Network Commissioning, Core 11.9.7.8).
    fn connect_starting(&mut self) -> bool {
        false
    }
    /// Another interface of the node is about to connect (Network
    /// Commissioning, Core 11.9.7.8).
    fn other_connecting(&mut self, _out: &mut Out) {}
    /// The device is being built: the clusters on the endpoint and the
    /// node's SupportedFabrics, before [`Part::check`].
    fn built(&mut self, _endpoint_clusters: &[u32], _supported_fabrics: u8) {}
    /// The node is being reset to factory defaults.
    fn factory_reset(&mut self, _out: &mut Out) {}
    /// The active datasets of every Thread Border Router Management
    /// cluster on the node, each time the node takes the devices'
    /// changes (for the Thread Network Directory, App 10.4.5.2).
    fn node_thread_networks(&mut self, _active: &[Vec<u8>], _out: &mut Out) {}
    /// A tariff the application published (Commodity Tariff only).
    fn tariff(
        &mut self,
        _t: Option<commodity_tariff::Tariff>,
        _now: u64,
        _out: &mut Out,
    ) -> Result<(), Status> {
        Err(Status::UNSUPPORTED_CLUSTER)
    }
    /// What happened at a door lock itself (Door Lock only).
    fn door_lock(
        &mut self,
        _a: &door_lock::Activity,
        _now: u64,
        _out: &mut Out,
    ) -> Result<(), Status> {
        Err(Status::UNSUPPORTED_CLUSTER)
    }
    /// What the camera behind the endpoint did (the camera transports
    /// and Chime only).
    fn camera_activity(
        &mut self,
        _a: &camera::Activity,
        _now: u64,
        _out: &mut Out,
    ) -> Result<(), Status> {
        Err(Status::UNSUPPORTED_CLUSTER)
    }
    /// Streams (by ID) a transport took into use (`add`) or let go of
    /// (Camera AV Stream Management only, for its ReferenceCount).
    fn stream_references(&mut self, _video: &[u16], _audio: &[u16], _add: bool, _out: &mut Out) {}
    /// The answer to a command of another cluster of the endpoint that
    /// this one forbids now (Content Control refusing to play content in
    /// a blocked time window, say); `None` lets it run.
    fn refuses(&self, _cluster: u32, _command: u32, _fields: &Value, _now: u64) -> Option<Invoked> {
        None
    }
    /// Whether the cluster follows the other clusters of its endpoint
    /// with [`Part::among`].
    fn acts_among(&self) -> bool {
        false
    }
    /// Looks at the other clusters of the endpoint (`peers`, without
    /// this one) whenever the node takes the device's changes: the
    /// camera transports ending sessions a privacy mode now forbids.
    fn among(&mut self, _now: u64, _peers: &mut BTreeMap<u32, Box<dyn Part>>, _out: &mut Out) {}
}

/// Why an endpoint's clusters cannot be built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceError {
    /// A cluster's configuration.
    Cluster(ConfigError),
    /// A setting outside what its cluster allows, by cluster ID.
    Setting(u32),
}

/// The application clusters of one endpoint.
#[derive(Default)]
pub struct Device {
    pub(crate) identify: Option<identify::Identify>,
    pub(crate) on_off: Option<on_off::OnOff>,
    pub(crate) level: Option<level::Level>,
    pub(crate) scenes: Option<scenes::Scenes>,
    pub(crate) color: Option<color::Color>,
    pub(crate) thermostat: Option<thermostat::Thermostat>,
    /// The platform's wall clock, when its time is synchronized.
    pub(crate) clock: Option<WallClock>,
    /// The temporary Options bitmap of the Level Control command being
    /// run (App 1.6.7.1.1), for the coupling of the color temperature.
    pub(crate) level_command_options: Option<u8>,
    /// The clusters that keep to themselves, by ID.
    pub(crate) parts: BTreeMap<u32, Box<dyn Part>>,
    /// Groups cluster with GroupNames, when the endpoint has one.
    groups: Option<bool>,
    /// The global scene of each fabric, without a Scenes Management
    /// cluster to keep it (App 1.5.7.4.3).
    pub(crate) global: BTreeMap<u8, Vec<scenes::FieldSet>>,
    /// The fabric whose scene is being recalled.
    pub(crate) recalling: Option<u8>,
    /// When the StartUp attributes apply.
    pub(crate) power_up: PowerUp,
    /// Whether On/Off, Level Control and Color Control follow the
    /// thing's reports only.
    pub(crate) follows_reports: bool,
    /// OnOff as last seen, to tell the parts it turned on.
    last_on: Option<bool>,
    /// Manufacturers' elements added to standard clusters, by cluster.
    pub(crate) extensions: BTreeMap<u32, (Vec<vendor::VendorExtension>, Option<vendor::Store>)>,
    /// A manufacturer's cluster whose description broke a rule.
    invalid: Option<u32>,
    /// On a device that follows its thing's reports: for each attribute
    /// a write handed to the thing and whose value the thing has not
    /// echoed yet, how many such writes are outstanding and the value
    /// the last one asked for. A list written in chunks (a REPLACE then
    /// ADDs, Core 8.7.3.2) builds each ADD on that value, not on the
    /// list still shown.
    unechoed: BTreeMap<(u32, u32), (u32, Value)>,
    /// A water heater's Thermostat SystemMode and Water Heater Mode
    /// CurrentMode as last seen ([`water_heater::couple_off`]).
    water_heater_off: Option<(u8, u8)>,
    pub(crate) out: Out,
}

/// Every cluster of a device as it stood, and how far its [`Out`] had
/// got ([`Device::snapshot`]).
struct Snapshot {
    identify: Option<identify::Identify>,
    on_off: Option<on_off::OnOff>,
    level: Option<level::Level>,
    color: Option<color::Color>,
    thermostat: Option<thermostat::Thermostat>,
    scenes: Option<scenes::Scenes>,
    parts: BTreeMap<u32, Box<dyn Part>>,
    stores: BTreeMap<u32, Option<vendor::Store>>,
    global: BTreeMap<u8, Vec<scenes::FieldSet>>,
    recalling: Option<u8>,
    level_command_options: Option<u8>,
    last_on: Option<bool>,
    marks: (usize, usize, usize, usize, bool),
}

impl Device {
    /// A device with no clusters yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// With an Identify cluster.
    pub fn with_identify(mut self, config: identify::Config) -> Self {
        self.identify = Some(identify::Identify::new(config));
        self
    }

    /// With an On/Off cluster.
    pub fn with_on_off(mut self, config: on_off::Config) -> Self {
        self.on_off = Some(on_off::OnOff::new(config));
        self
    }

    /// With a Level Control cluster.
    pub fn with_level(mut self, config: level::Config) -> Self {
        self.level = Some(level::Level::new(config));
        self
    }

    fn with_part(mut self, p: impl Part + 'static) -> Self {
        self.parts.insert(p.def().id, Box::new(p));
        self
    }

    /// With a Boolean State cluster (App 1.7).
    pub fn with_boolean_state(self, config: boolean_state::Config) -> Self {
        self.with_part(boolean_state::BooleanState::new(config))
    }

    /// With a Switch cluster (App 1.13).
    pub fn with_switch(self, config: switch::Config) -> Self {
        self.with_part(switch::Switch::new(config))
    }

    /// With a measurement cluster (App 2.2 to 2.6).
    pub fn with_measurement(self, config: measurement::Config) -> Self {
        self.with_part(measurement::Measurement::new(config))
    }

    /// With an Occupancy Sensing cluster (App 2.7).
    pub fn with_occupancy(self, config: occupancy::Config) -> Self {
        self.with_part(occupancy::Occupancy::new(config))
    }

    /// With a Low Power cluster (App 1.11).
    pub fn with_low_power(self) -> Self {
        self.with_part(low_power::LowPower)
    }

    /// With a Wake On LAN cluster (App 1.12).
    pub fn with_wake_on_lan(self, config: wake_on_lan::Config) -> Self {
        self.with_part(wake_on_lan::WakeOnLan::new(config))
    }

    /// With a Messages cluster (App 1.16).
    pub fn with_messages(self, config: messages::Config) -> Self {
        self.with_part(messages::Messages::new(config))
    }

    /// With a manufacturer's own cluster (Core 7.21), served from its
    /// description. One that breaks a rule of Core
    /// ([`vendor::VendorCluster::problems`]) fails the build with
    /// [`DeviceError::Setting`] and its ID.
    pub fn with_vendor_cluster(mut self, cluster: &vendor::VendorCluster) -> Self {
        match vendor::VendorPart::new(cluster) {
            Some(p) => self.with_part(p),
            None => {
                self.invalid = Some(cluster.id);
                self
            }
        }
    }

    /// With a manufacturer's attributes, commands and events on one of
    /// the device's standard clusters (Core 7.21.3); several
    /// manufacturers may extend the same cluster. One that breaks a rule
    /// ([`vendor::VendorExtension::problems`]), or names a cluster the
    /// device lacks, fails the build with [`DeviceError::Setting`] and
    /// the cluster's ID.
    pub fn with_vendor_extension(mut self, extension: vendor::VendorExtension) -> Self {
        if !extension.problems().is_empty() {
            self.invalid = Some(extension.cluster);
        }
        self.extensions
            .entry(extension.cluster)
            .or_default()
            .0
            .push(extension);
        self
    }

    /// The thing's state is what it reports: no command and no write
    /// changes an attribute, a data version or an event of the device
    /// before the thing reports, by
    /// [`crate::runtime::Node::report_attribute`] or a cluster's own
    /// report (such as [`crate::runtime::Node::door_lock_activity`]).
    ///
    /// A command, or a scene recalled, is checked as usual and, when it
    /// has something for the thing to do, handed to the application as a
    /// [`DeviceCommand`] with its fields and effects; its response waits
    /// until the application completes it, after the thing acted (or
    /// failed to). Every command of On/Off, Level Control and Color
    /// Control that passes the checks comes so, even one with no effect
    /// on the node's state (a Stop, say). The data the node keeps of a
    /// command itself, which the thing has no part in (a door lock's
    /// users and schedules, the countdown of Identify or of a valve's
    /// open duration, the messages queued, a thermostat's presets and
    /// schedules, the scene recalled), changes when the application
    /// completes the command with success, never before. A command the
    /// node serves alone, with nothing for the thing (adding a scene,
    /// reading a user), takes effect at once. Group commands come the
    /// same way, with ticket 0 and their group, and are answered by no
    /// one; what the node keeps of them takes effect at once.
    ///
    /// A write is checked and answered (SUCCESS or the error) and handed
    /// to the application as [`Effect::Written`]; the attribute, its data
    /// version and its reports change when the application reports the
    /// value the thing applied with
    /// [`crate::runtime::Node::report_attribute`], which takes any
    /// writable attribute of a following device as a write would be
    /// taken. For a bridged device whose commands go over another
    /// network.
    pub fn following_reports(mut self) -> Self {
        self.follows_reports = true;
        self
    }

    /// Powered by itself, not with the node (see [`PowerUp`]).
    pub fn powered_by_application(mut self) -> Self {
        self.power_up = PowerUp::Application;
        self
    }

    /// With a Groups cluster, with or without GroupNames (App 1.3).
    pub fn with_groups(mut self, names: bool) -> Self {
        self.groups = Some(names);
        self
    }

    /// With a Scenes Management cluster (App 1.4), which needs a Groups
    /// cluster beside it (App 1.4.5).
    pub fn with_scenes(mut self, config: scenes::Config) -> Self {
        self.scenes = Some(scenes::Scenes::new(config));
        self
    }

    /// The clusters, ready for the endpoint, and the device they share.
    pub(crate) fn build(
        mut self,
        core: &crate::clusters::Shared,
    ) -> Result<(SharedDevice, Vec<(u32, Cluster)>), DeviceError> {
        if self.scenes.is_some() && self.groups.is_none() {
            return Err(DeviceError::Setting(scenes::ID));
        }
        if let Some(id) = self.invalid {
            return Err(DeviceError::Setting(id));
        }
        let groups = self.groups;
        let mut parts: Vec<(
            u32,
            InstanceConfig,
            &'static weft_im::model::cluster::ClusterDef,
        )> = Vec::new();
        if let Some(i) = &self.identify {
            parts.push((identify::ID, i.instance_config(), &identify::DEF));
        }
        if let Some(o) = &self.on_off {
            parts.push((on_off::ID, o.instance_config(), &on_off::DEF));
        }
        if let Some(l) = &self.level {
            l.check().map_err(|_| DeviceError::Setting(level::ID))?;
            parts.push((level::ID, l.instance_config(), &level::DEF));
        }
        if let Some(c) = &self.color {
            c.check().map_err(|_| DeviceError::Setting(color::ID))?;
            parts.push((color::ID, c.instance_config(), &color::DEF));
        }
        if let Some(t) = &mut self.thermostat {
            t.check()
                .map_err(|_| DeviceError::Setting(thermostat::ID))?;
            let mut ignore = Out::default();
            t.set_clock(self.clock, 0, &mut ignore);
            parts.push((thermostat::ID, t.instance_config(), &thermostat::DEF));
        }
        if let Some(s) = &self.scenes {
            s.check().map_err(|_| DeviceError::Setting(scenes::ID))?;
            parts.push((scenes::ID, s.instance_config(), &scenes::DEF));
        }
        let follows = self.follows_reports;
        for p in self.parts.values_mut().filter(|_| follows) {
            p.follow_reports();
        }
        let mut ignore = Out::default();
        for p in self.parts.values_mut() {
            p.set_clock(self.clock, None, &mut ignore);
        }
        if self.on_off.is_none()
            && self.parts.get(&mode_select::ID).is_some_and(|p| {
                p.instance_config().feature_map & mode_select::feature::DEPONOFF != 0
            })
        {
            return Err(DeviceError::Setting(mode_select::ID));
        }
        if self.on_off.is_none()
            && let Some(id) = self
                .parts
                .iter()
                .find_map(|(id, p)| p.needs_on_off().then_some(*id))
        {
            return Err(DeviceError::Setting(id));
        }
        if crate::clusters::lock(core).time_sync.is_none()
            && let Some(id) = self
                .parts
                .iter()
                .find_map(|(id, p)| p.needs_time_sync().then_some(*id))
        {
            return Err(DeviceError::Setting(id));
        }
        let tls_client = crate::clusters::lock(core)
            .tls
            .as_ref()
            .is_some_and(|t| t.config.max_endpoints.is_some());
        if !tls_client
            && let Some(id) = self
                .parts
                .iter()
                .find_map(|(id, p)| p.needs_tls_client().then_some(*id))
        {
            return Err(DeviceError::Setting(id));
        }
        self.last_on = self.on_off.as_ref().map(|o| o.on);
        let ids: Vec<u32> = self.parts.keys().copied().collect();
        let fabrics = crate::clusters::lock(core).commissioning.supported_fabrics;
        for p in self.parts.values_mut() {
            p.built(&ids, fabrics);
        }
        for (id, p) in &self.parts {
            p.check().map_err(|_| DeviceError::Setting(*id))?;
            if p.watches_all().iter().any(|(c, _)| {
                !self.parts.contains_key(c) && !(*c == thermostat::ID && self.thermostat.is_some())
            }) {
                return Err(DeviceError::Setting(*id));
            }
            parts.push((*id, p.instance_config(), p.def()));
        }
        if let (Some(z), Some(c)) = (
            self.parts.get(&zone_management::ID),
            self.parts.get(&camera_av_stream::ID),
        ) && !zone_management::fits_sensor(z.as_ref(), c.as_ref())
        {
            return Err(DeviceError::Setting(zone_management::ID));
        }
        self.pass_watched();
        // Manufacturers' extensions go into their clusters' definitions.
        for (id, (ext, store)) in self.extensions.iter_mut() {
            let Some(p) = parts.iter_mut().find(|p| p.0 == *id) else {
                return Err(DeviceError::Setting(*id));
            };
            let all: Vec<_> = ext.clone();
            let base = p.2.check().len();
            p.2 = vendor::extended(p.2, &all);
            // The extension adds no breach of Core's rules of its own.
            if p.2.check().len() > base {
                return Err(DeviceError::Setting(*id));
            }
            let x = vendor::Store::for_extensions(p.2, &all);
            if !x.bad_values().is_empty() {
                return Err(DeviceError::Setting(*id));
            }
            *store = Some(x);
        }
        let dev = Arc::new(Mutex::new(self));
        let mut out = Vec::new();
        for (id, config, def) in parts {
            let instance = ClusterInstance::new(def, &config, 0).map_err(DeviceError::Cluster)?;
            out.push((
                id,
                Cluster {
                    instance,
                    server: Some(Box::new(Server {
                        cluster: id,
                        dev: dev.clone(),
                        core: core.clone(),
                    })),
                },
            ));
        }
        if let Some(names) = groups {
            let d = dev.clone();
            let identifying: crate::clusters::groups::Identifying =
                Arc::new(move || lock(&d).identifying());
            let g = crate::clusters::groups::cluster(core.clone(), names, identifying)
                .map_err(DeviceError::Cluster)?;
            out.push((crate::clusters::groups::ID, g));
        }
        Ok((dev, out))
    }

    /// The next time a cluster has something to do.
    pub(crate) fn next_due(&self) -> Option<u64> {
        [
            self.identify.as_ref().and_then(|i| i.next_due()),
            self.on_off.as_ref().and_then(|o| o.next_due()),
            self.level.as_ref().and_then(|l| l.next_due()),
            self.color.as_ref().and_then(|c| c.next_due()),
            self.thermostat.as_ref().and_then(|t| t.next_due()),
        ]
        .into_iter()
        .chain(self.parts.values().map(|p| p.next_due()))
        .flatten()
        .min()
    }

    /// A Thermostat Suggestion of the thermostat's own (DEV 9.1.6).
    #[cfg(feature = "provisional")]
    pub(crate) fn thermostat_suggest(
        &mut self,
        preset: &[u8],
        effective: Option<u32>,
        minutes: u16,
        now: u64,
    ) -> Result<u8, Status> {
        match &mut self.thermostat {
            Some(t) => t.suggest(preset, effective, minutes, now, &mut self.out),
            None => Err(Status::UNSUPPORTED_CLUSTER),
        }
    }

    /// Runs what is due at `now`.
    pub(crate) fn tick(&mut self, now: u64) {
        if let Some(i) = &mut self.identify {
            i.tick(now, &mut self.out);
        }
        self.level_tick(now);
        if let Some(c) = &mut self.color {
            c.tick(now, &mut self.out);
        }
        self.on_off_tick(now);
        if let Some(t) = &mut self.thermostat {
            t.tick(now, &mut self.out);
        }
        for p in self.parts.values_mut() {
            p.tick(now, &mut self.out);
        }
    }

    /// Every cluster's state as it stands, to put back with
    /// [`Device::restore_except`].
    fn snapshot(&self) -> Snapshot {
        Snapshot {
            identify: self.identify.clone(),
            on_off: self.on_off.clone(),
            level: self.level.clone(),
            color: self.color.clone(),
            thermostat: self.thermostat.clone(),
            scenes: self.scenes.clone(),
            parts: self
                .parts
                .iter()
                .map(|(id, p)| (*id, p.clone_part()))
                .collect(),
            stores: self
                .extensions
                .iter()
                .map(|(id, x)| (*id, x.1.clone()))
                .collect(),
            global: self.global.clone(),
            recalling: self.recalling,
            level_command_options: self.level_command_options,
            last_on: self.last_on,
            marks: (
                self.out.effects.len(),
                self.out.commands.len(),
                self.out.changed.len(),
                self.out.events.len(),
                self.out.persist,
            ),
        }
    }

    /// Puts every cluster back as it was at the snapshot, but those
    /// `keep` names, and drops what the others changed and told since;
    /// returns the effects since the snapshot, which leave the device's
    /// own. A part put back takes what its copy noted for the thing's
    /// reports to come ([`Part::keep_pending`]), unless `pending` is
    /// false: a command run again on completion took its notes the first
    /// time.
    fn restore_except(
        &mut self,
        s: Snapshot,
        keep: impl Fn(u32) -> bool,
        pending: bool,
    ) -> Vec<Effect> {
        let Snapshot {
            identify,
            on_off,
            level,
            color,
            thermostat,
            scenes,
            parts,
            stores,
            global,
            recalling,
            level_command_options,
            last_on,
            marks,
        } = s;
        if !keep(identify::ID) {
            self.identify = identify;
        }
        if !keep(on_off::ID) {
            self.on_off = on_off;
            self.last_on = last_on;
            self.global = global;
        }
        if !keep(level::ID) {
            self.level = level;
            self.level_command_options = level_command_options;
        }
        if !keep(color::ID) {
            self.color = color;
        }
        if !keep(thermostat::ID) {
            self.thermostat = thermostat;
        }
        if !keep(scenes::ID) {
            self.scenes = scenes;
            self.recalling = recalling;
        }
        for (id, mut p) in parts {
            if keep(id) {
                continue;
            }
            if let Some(ran) = self.parts.remove(&id)
                && pending
            {
                p.keep_pending(ran.as_ref());
            }
            self.parts.insert(id, p);
        }
        for (id, store) in stores {
            if !keep(id)
                && let Some(x) = self.extensions.get_mut(&id)
            {
                x.1 = store;
            }
        }
        let (effects, commands, changed, events, persist) = marks;
        self.out.commands.truncate(commands);
        let mut kept = self.out.changed.split_off(changed);
        kept.retain(|(c, _)| keep(*c));
        self.out.changed.extend(kept);
        let mut kept = self.out.events.split_off(events);
        kept.retain(|(c, ..)| keep(*c));
        self.out.events.extend(kept);
        // A save more than needed does no harm.
        self.out.persist |= persist;
        self.out.effects.split_off(effects)
    }

    /// The clusters whose state the node keeps itself from `command`,
    /// on a device that follows its thing's reports: the state changes
    /// when the thing completes the command with success, not before.
    /// Identify counts IdentifyTime down itself, the Scenes Management
    /// cluster keeps the scene last recalled and whether the scenes are
    /// still valid after any command, a thermostat its presets and
    /// schedules, and a part says so for its own ([`Part::keeps`]).
    pub(crate) fn keeps(&self, cluster: u32, command: u32) -> Vec<u32> {
        let own = match cluster {
            identify::ID | scenes::ID => true,
            // The presets and schedules are the node's to keep and run.
            thermostat::ID => matches!(
                command,
                atomic::ATOMIC_REQUEST
                    | thermostat::cmd::SET_ACTIVE_SCHEDULE_REQUEST
                    | thermostat::cmd::SET_ACTIVE_PRESET_REQUEST
            ),
            on_off::ID | level::ID | color::ID => false,
            _ => self.parts.get(&cluster).is_some_and(|p| p.keeps(command)),
        };
        let mut keep = if own { vec![cluster] } else { Vec::new() };
        // The scenes' validity is the node's: a command that changes a
        // scene's attributes ends it when the thing has carried it out.
        if self.scenes.is_some() && cluster != scenes::ID {
            keep.push(scenes::ID);
        }
        keep
    }

    /// A command handed to the thing completed: on success, the node
    /// runs it again for the data it keeps itself, now that the thing
    /// has acted; on failure, the cluster hears of it.
    pub(crate) fn completed(&mut self, r: &Replay, ok: bool, now: u64) -> Option<Invoked> {
        if !ok {
            if let Some(p) = self.parts.get_mut(&r.cluster) {
                p.command_failed(r.command, now, &mut self.out);
            }
            return None;
        }
        if r.keep.is_empty() {
            return None;
        }
        let snap = self.snapshot();
        let call = Call {
            now,
            completing: true,
            ..r.call.clone()
        };
        let again = self.run_command(r.cluster, r.command, &r.fields, &call, r.groups.as_deref());
        // The replay is not a second request: what it noted (a key
        // pressed again, say) is dropped with the rest.
        self.restore_except(snap, |c| r.keep.contains(&c), false);
        // The answer is the one the data the node keeps was changed by:
        // another command may have taken the slot or index the first run
        // found free while the thing was acting.
        (r.keep.contains(&r.cluster) && !matches!(again, Invoked::Deferred)).then_some(again)
    }

    fn run_command(
        &mut self,
        cluster: u32,
        command: u32,
        fields: &Value,
        call: &Call,
        groups: Option<&[u16]>,
    ) -> Invoked {
        match groups {
            Some(groups) => self.scenes_invoke(command, fields, call, &|g| groups.contains(&g)),
            None => self.invoke(cluster, command, fields, call),
        }
    }

    pub(crate) fn take_out(&mut self, now: u64) -> Out {
        let on = self.on_off.as_ref().map(|o| o.on);
        if self.last_on == Some(false) && on == Some(true) {
            for p in self.parts.values_mut() {
                p.turned_on(&mut self.out);
            }
        }
        for p in self.parts.values_mut() {
            p.poll(now, &mut self.out);
        }
        let among: Vec<u32> = self
            .parts
            .iter()
            .filter(|(_, p)| p.acts_among())
            .map(|(id, _)| *id)
            .collect();
        for id in among {
            if let Some(mut p) = self.parts.remove(&id) {
                p.among(now, &mut self.parts, &mut self.out);
                self.parts.insert(id, p);
            }
        }
        self.last_on = on;
        self.mirror_derived(now);
        water_heater::couple_off(
            self.thermostat.as_mut(),
            &mut self.parts,
            &mut self.water_heater_off,
            now,
            &mut self.out,
        );
        #[cfg(feature = "provisional")]
        if let Some(t) = &mut self.thermostat {
            t.observe_events(now, &mut self.out);
        }
        self.pass_watched();
        std::mem::take(&mut self.out)
    }

    /// A derived cluster and its base on one endpoint are one instance
    /// (Core 7.10.6): an attribute of one that changed is given to the
    /// other as the thing's report, when the two differ.
    fn mirror_derived(&mut self, now: u64) {
        let pairs: Vec<(u32, u32)> = self
            .parts
            .iter()
            .filter_map(|(id, p)| p.base().map(|b| (*id, b)))
            .filter(|(_, b)| self.parts.contains_key(b))
            .collect();
        if pairs.is_empty() {
            return;
        }
        let changed = self.out.changed.clone();
        for (derived, base) in pairs {
            for &(c, a) in &changed {
                let to = match c {
                    _ if c == derived => base,
                    _ if c == base => derived,
                    _ => continue,
                };
                let (Some(from), Some(other)) = (self.parts.get(&c), self.parts.get(&to)) else {
                    continue;
                };
                // Only what the base defines is shared.
                if self.parts[&base].def().attribute(a).is_none() {
                    continue;
                }
                let Ok(v) = from.read(a, now) else {
                    continue;
                };
                if other.read(a, now).as_ref() == Ok(&v) {
                    continue;
                }
                if let Some(p) = self.parts.get_mut(&to) {
                    // A value the other cannot take (a phase outside a
                    // derived cluster's own) leaves it as it was.
                    let _ = p.report(a, &v, now, &mut self.out);
                }
            }
        }
    }

    /// Gives each part that watches another's attribute its value.
    fn pass_watched(&mut self) {
        let watching: Vec<(u32, (u32, u32))> = self
            .parts
            .iter()
            .flat_map(|(id, p)| p.watches_all().into_iter().map(|w| (*id, w)))
            .collect();
        for (id, (c, a)) in watching {
            let v = if c == thermostat::ID {
                self.thermostat.as_ref().map(|t| t.read(a, None))
            } else {
                self.parts.get(&c).map(|p| p.read(a, 0))
            };
            let Some(Ok(v)) = v else {
                continue;
            };
            if let Some(p) = self.parts.get_mut(&id) {
                p.watched_at(c, a, &v, &mut self.out);
            }
        }
    }

    /// An attribute of one of the device's clusters as it stands at
    /// `now`, for what the node decides across endpoints: the checks of
    /// the device types an endpoint lists, a chime's Speaker.
    pub(crate) fn peek(&self, cluster: u32, attribute: u32, now: u64) -> Option<Value> {
        self.read(cluster, attribute, now, None).ok()
    }

    /// Whether the endpoint is identifying (App 1.3.7.6).
    pub fn identifying(&self) -> bool {
        self.identify.as_ref().is_some_and(|i| i.time > 0)
    }

    /// The store of a manufacturer's extension of `cluster`.
    fn extension(&self, cluster: u32) -> Option<&vendor::Store> {
        self.extensions.get(&cluster).and_then(|x| x.1.as_ref())
    }

    fn extension_mut(&mut self, cluster: u32) -> Option<&mut vendor::Store> {
        self.extensions.get_mut(&cluster).and_then(|x| x.1.as_mut())
    }

    /// Whether a command is the thing's to carry out and answer.
    fn defers(&self, cluster: u32, command: u32) -> bool {
        self.extension(cluster)
            .is_some_and(|x| x.has_command(command))
            || self
                .parts
                .get(&cluster)
                .is_some_and(|p| p.defers_command(command))
    }

    /// An event the thing reported.
    pub(crate) fn occurred(
        &mut self,
        cluster: u32,
        event: u32,
        fields: &Value,
        now: u64,
    ) -> Result<(), Status> {
        if let Some(x) = self.extensions.get(&cluster).and_then(|x| x.1.as_ref())
            && x.has_event(event)
        {
            return x.occurred(event, fields, &mut self.out);
        }
        match self.parts.get_mut(&cluster) {
            Some(p) => p.occurred(event, fields, now, &mut self.out),
            None => Err(Status::UNSUPPORTED_CLUSTER),
        }
    }

    pub(crate) fn read(
        &self,
        cluster: u32,
        attribute: u32,
        now: u64,
        writer: Option<atomic::Writer>,
    ) -> Result<Value, Status> {
        if let Some(x) = self.extension(cluster)
            && x.has_attribute(attribute)
        {
            return x.read(attribute);
        }
        match cluster {
            thermostat::ID => self.thermostat.as_ref().map(|t| t.read(attribute, writer)),
            identify::ID => self.identify.as_ref().map(|i| i.read(attribute)),
            on_off::ID => self.on_off.as_ref().map(|o| o.read(attribute)),
            level::ID => self.level.as_ref().map(|l| l.read(attribute, now)),
            color::ID => self.color.as_ref().map(|c| c.read(attribute, now)),
            _ => self.parts.get(&cluster).map(|p| p.read(attribute, now)),
        }
        .unwrap_or(Err(Status::UNSUPPORTED_ATTRIBUTE))
    }

    fn write(
        &mut self,
        cluster: u32,
        attribute: u32,
        op: WriteOp,
        now: u64,
        writer: Option<atomic::Writer>,
        fabric: Option<u8>,
    ) -> Result<(), Status> {
        if let Some(x) = self.extensions.get_mut(&cluster).and_then(|x| x.1.as_mut())
            && x.has_attribute(attribute)
        {
            let r = x.write(attribute, op, fabric, &mut self.out);
            return self.written(cluster, attribute, r);
        }
        if cluster == thermostat::ID {
            return match &mut self.thermostat {
                Some(t) => t.write(attribute, op, writer, now, &mut self.out),
                None => Err(Status::UNSUPPORTED_ATTRIBUTE),
            };
        }
        if !matches!(cluster, identify::ID | on_off::ID | level::ID | color::ID) {
            let r = match self.parts.get_mut(&cluster) {
                Some(p) => p.write_op(attribute, op, fabric, now, &mut self.out),
                None => Err(Status::UNSUPPORTED_ATTRIBUTE),
            };
            return self.written(cluster, attribute, r);
        }
        let WriteOp::Replace(value) = op else {
            return Err(Status::UNSUPPORTED_WRITE);
        };
        let r = match cluster {
            identify::ID => match &mut self.identify {
                Some(i) => i.write(attribute, &value, now, &mut self.out),
                None => Err(Status::UNSUPPORTED_ATTRIBUTE),
            },
            on_off::ID => match &mut self.on_off {
                Some(o) => o.write(attribute, &value, &mut self.out),
                None => Err(Status::UNSUPPORTED_ATTRIBUTE),
            },
            level::ID => match &mut self.level {
                Some(l) => l.write(attribute, &value, &mut self.out),
                None => Err(Status::UNSUPPORTED_ATTRIBUTE),
            },
            color::ID => match &mut self.color {
                Some(c) => c.write(attribute, &value, &mut self.out),
                None => Err(Status::UNSUPPORTED_ATTRIBUTE),
            },
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        };
        self.written(cluster, attribute, r.map(|()| value))
    }

    /// A write's outcome: the thing hears of the new value.
    fn written(
        &mut self,
        cluster: u32,
        attribute: u32,
        r: Result<Value, Status>,
    ) -> Result<(), Status> {
        let value = r?;
        self.scene_attribute_changed(cluster, attribute);
        if self
            .parts
            .get(&cluster)
            .is_some_and(|p| p.keeps_write(attribute))
        {
            self.out.persist = true;
            return Ok(());
        }
        self.out.effects.push(Effect::Written {
            cluster,
            attribute,
            value,
        });
        self.out.persist = true;
        Ok(())
    }

    fn invoke(&mut self, cluster: u32, command: u32, fields: &Value, call: &Call) -> Invoked {
        let mark = self.out.effects.len();
        let r = self.invoke_cluster(cluster, command, fields, call);
        // DEV 10.1.4: a command for a Content App that reaches the thing
        // launches the app first, unless it is in the foreground already.
        let ok = match &r {
            Invoked::Status(s) => s.status == Status::SUCCESS,
            Invoked::Response(..) | Invoked::Deferred => true,
        };
        if ok
            && (self.out.effects.len() > mark || self.defers(cluster, command))
            && let Some(application) = self.content_app_to_launch(cluster)
        {
            self.out.effects.insert(
                mark.min(self.out.effects.len()),
                Effect::Media(media::Request::LaunchContentApp { application }),
            );
        }
        r
    }

    /// The Content App to launch before a command of `cluster` (DEV
    /// 10.1.4, App 6.11): on an endpoint with an Application Basic
    /// cluster, which stands for a Content App, when the app is not
    /// running in the foreground. The Application Launcher's own
    /// commands start, stop and hide the app themselves.
    fn content_app_to_launch(&self, cluster: u32) -> Option<application_basic::Application> {
        if cluster == application_launcher::ID {
            return None;
        }
        let basic = self.parts.get(&application_basic::ID)?;
        let focus = application_basic::ApplicationStatus::ActiveVisibleFocus as u64;
        if basic.read(application_basic::attr::STATUS, 0) == Ok(Value::Unsigned(focus)) {
            return None;
        }
        application_basic::Application::decode(
            &basic.read(application_basic::attr::APPLICATION, 0).ok()?,
        )
    }

    /// The ApplicationName of the endpoint's Application Basic cluster,
    /// if it has one.
    pub(crate) fn application_name(&self) -> Option<Value> {
        self.parts
            .get(&application_basic::ID)?
            .read(application_basic::attr::APPLICATION_NAME, 0)
            .ok()
    }

    fn invoke_cluster(
        &mut self,
        cluster: u32,
        command: u32,
        fields: &Value,
        call: &Call,
    ) -> Invoked {
        if let Some(x) = self.extension(cluster)
            && x.has_command(command)
        {
            return x.invoke(command);
        }
        if let Some(r) = self
            .parts
            .iter()
            .filter(|(id, _)| **id != cluster)
            .find_map(|(_, p)| p.refuses(cluster, command, fields, call.now))
        {
            return r;
        }
        match cluster {
            identify::ID => self.identify_invoke(command, fields, call),
            on_off::ID => self.on_off_invoke(command, fields, call),
            level::ID => self.level_invoke(command, fields, call),
            color::ID => self.color_invoke(command, fields, call),
            thermostat::ID => match &mut self.thermostat {
                Some(t) => t.invoke(command, fields, call, &mut self.out),
                None => Invoked::Status(StatusIB::new(Status::UNSUPPORTED_COMMAND)),
            },
            _ => match self.parts.remove(&cluster) {
                Some(mut p) => {
                    let r = p.invoke_among(command, fields, call, &mut self.parts, &mut self.out);
                    self.parts.insert(cluster, p);
                    r
                }
                None => Invoked::Status(StatusIB::new(Status::UNSUPPORTED_COMMAND)),
            },
        }
    }

    fn save(&self, cluster: u32) -> Option<Value> {
        let own = self.save_own(cluster);
        // A cluster with a manufacturer's extension keeps both.
        match self.extension(cluster).and_then(|x| x.save()) {
            Some(x) => Some(Value::Structure(vec![
                ctx(0, own.unwrap_or(Value::Null)),
                ctx(1, x),
            ])),
            None => own,
        }
    }

    fn restore(&mut self, cluster: u32, saved: &Value) -> Result<(), Status> {
        if let Some(x) = self.extension_mut(cluster)
            && x.save().is_some()
        {
            if let Some(v) = member(saved, 1) {
                x.restore(v);
            }
            return match member(saved, 0) {
                Some(Value::Null) | None => Ok(()),
                Some(own) => {
                    let own = own.clone();
                    self.restore_own(cluster, &own)
                }
            };
        }
        self.restore_own(cluster, saved)
    }

    fn save_own(&self, cluster: u32) -> Option<Value> {
        match cluster {
            on_off::ID => self.on_off.as_ref().map(|o| o.save()),
            level::ID => self.level.as_ref().map(|l| l.save()),
            color::ID => self.color.as_ref().map(|c| c.save()),
            thermostat::ID => self.thermostat.as_ref().map(|t| t.save()),
            scenes::ID => self.scenes.as_ref().map(|s| s.save()),
            _ => self.parts.get(&cluster).and_then(|p| p.save()),
        }
    }

    fn restore_own(&mut self, cluster: u32, saved: &Value) -> Result<(), Status> {
        match cluster {
            on_off::ID => self.on_off.as_mut().map(|o| o.restore(saved)),
            level::ID => self.level.as_mut().map(|l| l.restore(saved)),
            color::ID => self.color.as_mut().map(|c| c.restore(saved)),
            thermostat::ID => self.thermostat.as_mut().map(|t| {
                t.restore(saved);
                let now = t.now();
                t.resume(now, &mut self.out);
                Ok(())
            }),
            scenes::ID => self.scenes.as_mut().map(|s| s.restore(saved)),
            _ => self.parts.get_mut(&cluster).map(|p| p.restore(saved)),
        }
        .unwrap_or(Ok(()))
    }

    /// A fabric left: its scenes go (App 1.4.6).
    fn remove_fabric(&mut self, cluster: u32, fabric: u8) -> Vec<u32> {
        if let Some(p) = self.parts.get_mut(&cluster) {
            p.remove_fabric(fabric, &mut self.out);
        }
        // A manufacturer's fabric-scoped lists on a standard cluster.
        if let Some(x) = self.extensions.get_mut(&cluster).and_then(|x| x.1.as_mut()) {
            x.remove_fabric(fabric, &mut self.out);
        }
        if cluster == thermostat::ID
            && let Some(t) = &mut self.thermostat
        {
            t.remove_fabric(fabric);
        }
        if cluster == scenes::ID {
            self.global.remove(&fabric);
            if let Some(s) = &mut self.scenes
                && s.remove_fabric(fabric)
            {
                self.out.persist = true;
                return vec![scenes::attr::FABRIC_SCENE_INFO];
            }
        }
        Vec::new()
    }

    /// RemoveGroup or RemoveAllGroups on the endpoint (App 1.3.7.1.3).
    pub(crate) fn groups_removed(&mut self, fabric: u8, group: Option<u16>) {
        if let Some(s) = &mut self.scenes
            && s.remove_group(fabric, group)
        {
            self.out.persist = true;
            self.out
                .changed
                .push((scenes::ID, scenes::attr::FABRIC_SCENE_INFO));
        }
    }

    /// The thing the endpoint stands for was supplied with power: the
    /// StartUp attributes set the state (App 1.5.6.6, 1.6.6.15), and the
    /// thing is put in the state the attributes show (CORE-7.12.1-002).
    pub(crate) fn powered_up(&mut self, now: u64) {
        let mut level = None;
        if let Some(l) = &mut self.level {
            l.power_up(now, &mut self.out);
            level = l.current;
        }
        let mut on = None;
        let mut starts_on = false;
        if let Some(o) = &mut self.on_off {
            o.power_up(&mut self.out);
            on = Some(o.on);
            starts_on = o.starts_on();
        }
        for p in self.parts.values_mut() {
            p.power_up(starts_on, &mut self.out);
        }
        if let Some(level) = level {
            self.out.effects.push(Effect::Level {
                level,
                transition_ms: 0,
            });
        }
        if let Some(on) = on {
            self.out.effects.push(Effect::OnOff {
                on,
                transition_ms: 0,
            });
        }
        self.color_power_up(now);
    }

    /// The platform's wall clock changed: set, lost or corrected.
    pub(crate) fn set_clock(&mut self, clock: Option<WallClock>, now: u64) {
        self.clock = clock;
        if let Some(t) = &mut self.thermostat {
            t.set_clock(clock, now, &mut self.out);
        }
        for p in self.parts.values_mut() {
            p.set_clock(clock, Some(now), &mut self.out);
        }
    }

    /// The fail-safe expired: the clusters and commands that waited on
    /// it.
    pub(crate) fn fail_safe_expired(&mut self, now: u64) -> Vec<(u32, u32)> {
        let mut waiting = Vec::new();
        for (id, p) in self.parts.iter_mut() {
            if let Some(command) = p.fail_safe_expired(now, &mut self.out) {
                waiting.push((*id, command));
            }
        }
        waiting
    }

    /// The fail-safe context was committed.
    pub(crate) fn fail_safe_committed(&mut self, now: u64) {
        for p in self.parts.values_mut() {
            p.fail_safe_committed(now, &mut self.out);
        }
    }

    /// A command handed to the thing is answered with `response`: the
    /// fields to send instead, if its cluster changes them.
    pub(crate) fn answered(&mut self, r: &Replay, response: &Value, now: u64) -> Option<Value> {
        let p = self.parts.get_mut(&r.cluster)?;
        p.answered(r.command, &r.fields, response, now, &mut self.out)
    }

    /// Whether a cluster of the endpoint started connecting an interface.
    pub(crate) fn connect_starting(&mut self) -> bool {
        self.parts
            .values_mut()
            .fold(false, |a, p| p.connect_starting() | a)
    }

    /// An interface on another endpoint is about to connect.
    pub(crate) fn other_connecting(&mut self) {
        for p in self.parts.values_mut() {
            p.other_connecting(&mut self.out);
        }
    }

    /// The active dataset of this endpoint's Thread Border Router
    /// Management cluster, if it has one.
    pub(crate) fn thread_network(&self) -> Option<Vec<u8>> {
        match self
            .parts
            .get(&thread_border_router::ID)?
            .read(thread_border_router::OWN_NETWORK, 0)
        {
            Ok(Value::Bytes(b)) => Some(b),
            _ => None,
        }
    }

    /// The active datasets of the node's border routers.
    pub(crate) fn node_thread_networks(&mut self, active: &[Vec<u8>]) {
        for p in self.parts.values_mut() {
            p.node_thread_networks(active, &mut self.out);
        }
    }

    /// The node is being reset to factory defaults.
    pub(crate) fn factory_reset(&mut self) {
        for p in self.parts.values_mut() {
            p.factory_reset(&mut self.out);
        }
    }

    /// What happened at a door lock itself, on the Door Lock cluster.
    pub(crate) fn door_lock_activity(
        &mut self,
        a: &door_lock::Activity,
        now: u64,
    ) -> Result<(), Status> {
        let p = self
            .parts
            .get_mut(&door_lock::ID)
            .ok_or(Status::UNSUPPORTED_CLUSTER)?;
        p.door_lock(a, now, &mut self.out)
    }

    /// What the camera behind the endpoint did, on the cluster it is for.
    pub(crate) fn camera_activity(&mut self, a: &camera::Activity, now: u64) -> Result<(), Status> {
        let p = self
            .parts
            .get_mut(&a.cluster())
            .ok_or(Status::UNSUPPORTED_CLUSTER)?;
        p.camera_activity(a, now, &mut self.out)
    }

    /// A tariff the application published, on the Commodity Tariff
    /// cluster.
    pub(crate) fn publish_tariff(
        &mut self,
        t: Option<commodity_tariff::Tariff>,
        now: u64,
    ) -> Result<(), Status> {
        let p = self
            .parts
            .get_mut(&commodity_tariff::ID)
            .ok_or(Status::UNSUPPORTED_CLUSTER)?;
        p.tariff(t, now, &mut self.out)
    }

    /// A press the thing classified itself, on the Switch cluster.
    pub(crate) fn gesture(&mut self, g: &switch::Gesture, now: u64) -> Result<(), Status> {
        let p = self
            .parts
            .get_mut(&switch::ID)
            .ok_or(Status::UNSUPPORTED_CLUSTER)?;
        p.gesture(g, now, &mut self.out)
    }

    /// The application reports a value it learnt from the thing (CORE
    /// 9.12.4.2): a manual change of a controlled state, or a reading. On
    /// a device that follows its thing's reports, a writable attribute
    /// the cluster takes no report of otherwise is the setting the thing
    /// applied, after a write or of its own accord: it is taken as a
    /// write would be, the thing hearing nothing of it again.
    pub(crate) fn report(
        &mut self,
        cluster: u32,
        attribute: u32,
        value: &Value,
        now: u64,
    ) -> Result<(), Status> {
        // The thing echoes one write it was handed (or a value of its
        // own, which ends the writes' wait all the same once it is the
        // value last asked for).
        if let Some(e) = self.unechoed.get_mut(&(cluster, attribute)) {
            e.0 -= 1;
            if e.0 == 0 || e.1 == *value {
                self.unechoed.remove(&(cluster, attribute));
            }
        }
        match self.report_own(cluster, attribute, value, now) {
            Err(Status::UNSUPPORTED_ATTRIBUTE)
                if self.follows_reports && self.writable(cluster, attribute) =>
            {
                self.apply_setting(cluster, attribute, value, now)
            }
            r => r,
        }
    }

    /// The definition of one of the endpoint's clusters.
    fn def_of(&self, cluster: u32) -> Option<&'static ClusterDef> {
        match cluster {
            identify::ID => self.identify.as_ref().map(|_| &identify::DEF),
            on_off::ID => self.on_off.as_ref().map(|_| &on_off::DEF),
            level::ID => self.level.as_ref().map(|_| &level::DEF),
            color::ID => self.color.as_ref().map(|_| &color::DEF),
            thermostat::ID => self.thermostat.as_ref().map(|_| &thermostat::DEF),
            scenes::ID => None,
            _ => self.parts.get(&cluster).map(|p| p.def()),
        }
    }

    /// Whether the endpoint's `cluster` has `attribute` and clients may
    /// write it.
    fn writable(&self, cluster: u32, attribute: u32) -> bool {
        self.def_of(cluster)
            .and_then(|d| d.attribute(attribute))
            .is_some_and(|a| a.write.is_some())
            && self.read(cluster, attribute, 0, None).is_ok()
    }

    /// Every attribute value of `cluster`, as clients read them.
    fn values(&self, cluster: u32, now: u64) -> Vec<(u32, Result<Value, Status>)> {
        self.def_of(cluster).map_or(Vec::new(), |d| {
            d.attributes
                .iter()
                .map(|a| (a.id, self.read(cluster, a.id, now, None)))
                .collect()
        })
    }

    /// A setting the thing applied: the cluster takes it as a write
    /// (with the write's checks and consequences), the effects for the
    /// thing dropped. The data changes only if the value did.
    fn apply_setting(
        &mut self,
        cluster: u32,
        attribute: u32,
        value: &Value,
        now: u64,
    ) -> Result<(), Status> {
        let before = self.values(cluster, now);
        let marks = (self.out.effects.len(), self.out.changed.len());
        let r = self.write(
            cluster,
            attribute,
            WriteOp::Replace(value.clone()),
            now,
            None,
            None,
        );
        self.out.effects.truncate(marks.0);
        // Only what really changed is a change of data: the setting the
        // thing applied may be the one shown already.
        let after = self.values(cluster, now);
        let differs = |a: u32| before.iter().find(|b| b.0 == a) != after.iter().find(|b| b.0 == a);
        let mut kept = self.out.changed.split_off(marks.1);
        kept.retain(|(c, a)| *c != cluster || differs(*a));
        self.out.changed.extend(kept);
        r?;
        if differs(attribute) {
            self.out.changed.push((cluster, attribute));
        }
        Ok(())
    }

    fn report_own(
        &mut self,
        cluster: u32,
        attribute: u32,
        value: &Value,
        now: u64,
    ) -> Result<(), Status> {
        if let Some(x) = self.extensions.get_mut(&cluster).and_then(|x| x.1.as_mut())
            && x.has_attribute(attribute)
        {
            return x.report(attribute, value, &mut self.out);
        }
        match cluster {
            // A device that follows its thing's reports takes the
            // clusters' other attributes from the thing too.
            on_off::ID => {
                let follows = self.follows_reports;
                let o = self.on_off.as_mut().ok_or(Status::UNSUPPORTED_CLUSTER)?;
                match o.report(attribute, value, &mut self.out) {
                    Err(Status::UNSUPPORTED_ATTRIBUTE) if follows => {
                        o.report_setting(attribute, value, &mut self.out)
                    }
                    r => r,
                }
            }
            level::ID => {
                let follows = self.follows_reports;
                let l = self.level.as_mut().ok_or(Status::UNSUPPORTED_CLUSTER)?;
                let reading = matches!(
                    attribute,
                    level::attr::CURRENT_LEVEL | level::attr::CURRENT_FREQUENCY
                );
                if !reading && follows {
                    return l.report_setting(attribute, value, now, &mut self.out);
                }
                l.report(attribute, value, now, &mut self.out)?;
                let options = l.options;
                self.color_follow_level(options, now);
                Ok(())
            }
            color::ID => {
                let follows = self.follows_reports;
                let c = self.color.as_mut().ok_or(Status::UNSUPPORTED_CLUSTER)?;
                match c.report(attribute, value, now, &mut self.out) {
                    Err(Status::UNSUPPORTED_ATTRIBUTE) if follows => {
                        c.report_setting(attribute, value, now, &mut self.out)
                    }
                    r => r,
                }
            }
            thermostat::ID => {
                let t = self
                    .thermostat
                    .as_mut()
                    .ok_or(Status::UNSUPPORTED_CLUSTER)?;
                t.report(attribute, value, now, &mut self.out)
            }
            // IdentifyTime is the node's to count down; a following
            // device takes it as the thing applied it.
            identify::ID if self.identify.is_some() => Err(Status::UNSUPPORTED_ATTRIBUTE),
            _ => {
                match self.parts.get_mut(&cluster) {
                    Some(p) => p.report(attribute, value, now, &mut self.out),
                    None => Err(Status::UNSUPPORTED_CLUSTER),
                }?;
                self.scene_attribute_changed(cluster, attribute);
                Ok(())
            }
        }
    }

    /// A part's scene attribute may have changed other than by a recall
    /// (App 1.4.7.2.4).
    fn scene_attribute_changed(&mut self, cluster: u32, attribute: u32) {
        let scene = self
            .parts
            .get(&cluster)
            .and_then(|p| p.def().attribute(attribute))
            .is_some_and(|a| a.has(weft_im::model::cluster::quality::SCENE));
        if scene && self.recalling.is_none() {
            self.scene_state_changed();
        }
    }
}

/// The server of one application cluster on an endpoint.
pub struct Server {
    cluster: u32,
    dev: SharedDevice,
    core: crate::clusters::Shared,
}

impl Server {
    /// The device the cluster belongs to.
    pub fn device(&self) -> &SharedDevice {
        &self.dev
    }
}

pub(crate) fn lock(dev: &SharedDevice) -> MutexGuard<'_, Device> {
    dev.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The Peer Node ID of a request on a CASE session.
fn peer_node(req: &Request<'_>) -> Option<u64> {
    (req.isd.auth_mode == Some(weft_im::acl::AuthMode::Case))
        .then(|| req.isd.subjects.first().copied())
        .flatten()
}

/// System Time in milliseconds.
pub(crate) fn ms(t: Timestamp) -> u64 {
    match t {
        Timestamp::System(ms) | Timestamp::Posix(ms) => ms,
    }
}

fn flush(out: &mut Out, req: &mut Request<'_>) {
    for (c, a) in out.changed.drain(..) {
        req.changed(req.endpoint, c, a);
    }
    for (c, e, p, data) in out.events.drain(..) {
        let ev = req.new_event(c, e, p, event_fabric(&data), data);
        req.event(ev);
    }
}

impl ClusterServer for Server {
    fn read(&self, req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        if self.cluster == scenes::ID {
            let fabrics: Vec<u8> = crate::clusters::lock(&self.core)
                .fabrics
                .iter()
                .map(|f| f.index)
                .collect();
            let fabric = req.accessing().fabric();
            return lock(&self.dev).scenes_read(attribute, fabric, &fabrics);
        }
        let writer = atomic::Writer::of(req.accessing().fabric(), peer_node(req));
        lock(&self.dev).read(self.cluster, attribute, ms(req.now), writer)
    }

    fn write(
        &mut self,
        req: &mut Request<'_>,
        attribute: u32,
        op: WriteOp,
    ) -> Result<(), StatusIB> {
        if self.cluster == scenes::ID && req.accessing().fabric().is_none() {
            return Err(StatusIB::new(Status::UNSUPPORTED_ACCESS));
        }
        let writer = atomic::Writer::of(req.accessing().fabric(), peer_node(req));
        let mut d = lock(&self.dev);
        let fabric = req.accessing().fabric();
        // On a device that follows its thing's reports, a write that goes
        // to the thing is checked and answered, and then taken back: the
        // value, and the data version with it, changes when the thing
        // reports it applied ([`Device::report`]). A write the node keeps
        // alone (staged in an atomic write) stands.
        let snap = d.follows_reports.then(|| d.snapshot());
        let now = ms(req.now);
        // An ADD after a write the thing has not echoed yet adds to the
        // list that write asked for: the shown list is put to it first,
        // silently, on the copy that is then taken back.
        let primed = match (&op, &snap) {
            (WriteOp::Append(_), Some(_)) => {
                match d.unechoed.get(&(self.cluster, attribute)).cloned() {
                    Some((_, list)) => {
                        let at = (d.out.effects.len(), d.out.changed.len(), d.out.events.len());
                        let p = d.write(
                            self.cluster,
                            attribute,
                            WriteOp::Replace(list),
                            now,
                            None,
                            None,
                        );
                        d.out.effects.truncate(at.0);
                        d.out.changed.truncate(at.1);
                        d.out.events.truncate(at.2);
                        p.is_ok()
                    }
                    None => true,
                }
            }
            _ => true,
        };
        let r = if primed {
            d.write(self.cluster, attribute, op, now, writer, fabric)
        } else {
            Err(Status::FAILURE)
        };
        if let Some(s) = snap
            && d.out.effects.len() > s.marks.0
        {
            let effects = d.restore_except(s, |_| false, true);
            if r.is_ok() {
                req.defer_change();
                if let Some(v) = effects.iter().rev().find_map(|e| match e {
                    Effect::Written {
                        cluster,
                        attribute: a,
                        value,
                    } if *cluster == self.cluster && *a == attribute => Some(value.clone()),
                    _ => None,
                }) {
                    let e = d
                        .unechoed
                        .entry((self.cluster, attribute))
                        .or_insert((0, Value::Null));
                    *e = (e.0 + 1, v);
                }
            }
            d.out.effects.extend(effects);
        }
        d.mirror_derived(ms(req.now));
        flush(&mut d.out, req);
        r.map_err(StatusIB::new)
    }

    fn invoke(&mut self, req: &mut Request<'_>, command: u32, fields: &Value) -> Invoked {
        let call = Call {
            now: ms(req.now),
            fabric: req.accessing().fabric(),
            group: req.group,
            writer: peer_node(req),
            granted: req.granted,
            fail_safe: crate::clusters::lock(&self.core).fail_safe_fabric(),
            completing: false,
        };
        let cluster = self.cluster;
        let groups = (cluster == scenes::ID).then(|| {
            crate::clusters::lock(&self.core)
                .groups
                .groups_of(call.fabric.unwrap_or(0), req.endpoint)
        });
        let mut d = lock(&self.dev);
        let follows = d.follows_reports;
        // On a device that follows its thing's reports, the command runs
        // against the clusters as they stand and is then taken back if it
        // goes to the thing: nothing a client can see changes until the
        // thing reports, or, for what the node keeps itself, until the
        // thing completes the command.
        let snap = follows.then(|| d.snapshot());
        let r = d.run_command(cluster, command, fields, &call, groups.as_deref());
        let ok = match &r {
            Invoked::Status(s) => s.status == Status::SUCCESS,
            Invoked::Response(..) => true,
            Invoked::Deferred => false,
        };
        let followed = matches!(cluster, on_off::ID | level::ID | color::ID);
        let defers = d.defers(cluster, command);
        let effects_now = snap
            .as_ref()
            .map_or(0, |s| d.out.effects.len().saturating_sub(s.marks.0));
        let forwarded = ok && (defers || follows && (followed || effects_now > 0));
        let keep = d.keeps(cluster, command);
        let effects = match snap {
            Some(s) if forwarded => {
                // A group command is completed by no one: what the node
                // keeps of it takes effect at once.
                let k: &[u32] = if req.group { &keep } else { &[] };
                d.restore_except(s, |c| k.contains(&c), true)
            }
            Some(s) => {
                // A command the node serves alone, or one that failed:
                // its own changes stand (a wrong code counted, say); the
                // thing hears of nothing.
                let at = s.marks.0.min(d.out.effects.len());
                d.out.effects.split_off(at)
            }
            None => Vec::new(),
        };
        let replay = Replay {
            cluster,
            command,
            fields: fields.clone(),
            call: call.clone(),
            groups,
            keep,
        };
        let r = if !forwarded {
            r
        } else if req.group {
            // No one awaits a group command's response.
            let isd = req.isd;
            let group = (isd.auth_mode == Some(weft_im::acl::AuthMode::Group))
                .then(|| isd.subjects.first().map(|g| *g as u16))
                .flatten();
            d.out.commands.push(DeviceCommand {
                ticket: 0,
                cluster,
                command,
                fields: fields.clone(),
                group,
                effects,
                response: r.clone(),
                replay,
            });
            r
        } else {
            d.out.commands.push(DeviceCommand {
                ticket: req.ticket,
                cluster,
                command,
                fields: fields.clone(),
                group: None,
                effects,
                response: r,
                replay,
            });
            Invoked::Deferred
        };
        d.mirror_derived(ms(req.now));
        flush(&mut d.out, req);
        r
    }

    fn remove_fabric(&mut self, fabric: u8) -> Vec<u32> {
        lock(&self.dev).remove_fabric(self.cluster, fabric)
    }

    fn save(&self) -> Option<Value> {
        lock(&self.dev).save(self.cluster)
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        lock(&self.dev).restore(self.cluster, saved)
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
        Some(self)
    }
}

// ----- helpers for the clusters --------------------------------------------

/// The fabric of a fabric-sensitive event: the FabricIndex field its
/// cluster put in the event's fields (Core 7.14.4).
pub(crate) fn event_fabric(data: &Value) -> Option<u8> {
    match member(data, 0xFE) {
        Some(Value::Unsigned(f)) => u8::try_from(*f).ok().filter(|f| *f != 0),
        _ => None,
    }
}

pub(crate) fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

pub(crate) fn status(s: Status) -> Invoked {
    Invoked::Status(StatusIB::new(s))
}

pub(crate) fn uint(v: &Value) -> Option<u64> {
    match v {
        Value::Unsigned(n) => Some(*n),
        _ => None,
    }
}

/// A nullable unsigned value: `Some(None)` for null.
pub(crate) fn nullable(v: &Value) -> Option<Option<u64>> {
    match v {
        Value::Null => Some(None),
        Value::Unsigned(n) => Some(Some(*n)),
        _ => None,
    }
}

pub(crate) fn opt_u(v: Option<impl Into<u64>>) -> Value {
    v.map_or(Value::Null, |n| Value::Unsigned(n.into()))
}

/// A saved structure's unsigned member.
pub(crate) fn member(v: &Value, tag: u8) -> Option<&Value> {
    crate::fields::get(v, tag)
}
