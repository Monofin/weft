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

pub mod accuracy;
pub mod air_quality;
pub mod alarm;
pub mod appliance;
pub mod atomic;
pub mod boolean_state;
pub mod boolean_state_configuration;
pub mod closure_control;
pub mod closure_dimension;
pub mod color;
pub mod commodity_metering;
pub mod commodity_price;
pub mod commodity_tariff;
pub mod concentration;
pub mod device_energy;
pub mod door_lock;
pub mod electrical_energy;
pub mod electrical_grid_conditions;
pub mod electrical_power;
pub mod energy_evse;
pub mod energy_preference;
pub mod energy_types;
pub mod fan_control;
pub mod identify;
pub mod laundry_dryer_controls;
pub mod laundry_washer_controls;
pub mod level;
pub mod low_power;
pub mod measurement;
pub mod messages;
pub mod meter_identification;
pub mod microwave_oven_control;
pub mod mode_base;
pub mod mode_select;
pub mod occupancy;
pub mod on_off;
pub mod operational_state;
pub mod oven_cavity_operational_state;
pub mod pump;
pub(crate) mod quiet;
pub mod resource_monitoring;
pub mod scenes;
pub mod smoke_co_alarm;
pub mod soil;
pub mod switch;
pub mod temperature_control;
pub mod thermostat;
pub mod ui_configuration;
pub mod valve;
pub mod vendor;
pub mod wake_on_lan;
pub mod water_heater;
pub mod window_covering;

/// One endpoint's application clusters, shared by their servers.
pub type SharedDevice = Arc<Mutex<Device>>;

/// What the application is to do to the thing an endpoint stands for.
/// Each follows a command, a timer or a recalled scene the node ran; the
/// attributes already show the outcome.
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
    /// The cluster's state before and after the command, to undo it by
    /// if the thing fails it ([`Part::undo_point`]).
    pub(crate) undo: Option<(Value, Value)>,
}

/// A cluster that keeps to itself on its endpoint: its state, its
/// behaviour, what it saves. The clusters that act on each other (On/Off,
/// Level Control, Scenes) are the device's own fields instead.
pub(crate) trait Part: Send {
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
    fn save(&self) -> Option<Value> {
        None
    }
    fn restore(&mut self, _saved: &Value) -> Result<(), Status> {
        Ok(())
    }
    /// A fabric left.
    fn remove_fabric(&mut self, _fabric: u8, _out: &mut Out) {}
    /// The state a command on a device that follows its thing's reports
    /// changes before the thing has acted, to put back if the thing
    /// fails the command; `None` for a cluster whose commands change
    /// nothing of the node's own until the thing reports.
    fn undo_point(&self, _now: u64) -> Option<Value> {
        None
    }
    /// The thing failed `command`: what it changed, from `before` to
    /// `after` (two [`Part::undo_point`]s), goes back.
    fn command_failed(
        &mut self,
        _command: u32,
        _before: &Value,
        _after: &Value,
        _now: u64,
        _out: &mut Out,
    ) {
    }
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
    pub(crate) out: Out,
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

    /// The thing's state is what it reports: the On/Off, Level Control
    /// and Color Control attributes change only by
    /// [`crate::runtime::Node::report_attribute`], never by a command
    /// itself. A command, or a scene recalled, that would change them is
    /// checked as usual and handed to the application as a
    /// [`DeviceCommand`]; its response waits until the application
    /// completes it, after the thing acted (or failed to). Every command
    /// of those clusters that passes the checks comes so, with its fields,
    /// even one with no effect on the node's state (a Stop, say). For a
    /// bridged device whose commands go over another network. Group
    /// commands come the same way, with ticket 0 and their group, and are
    /// answered by no one. Attribute writes and other clusters are
    /// unchanged; a command of another cluster with such effects (a scene
    /// recalled) comes as a [`DeviceCommand`] too.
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
        self.last_on = self.on_off.as_ref().map(|o| o.on);
        for (id, p) in &self.parts {
            p.check().map_err(|_| DeviceError::Setting(*id))?;
            if p.watches_all().iter().any(|(c, _)| {
                !self.parts.contains_key(c) && !(*c == thermostat::ID && self.thermostat.is_some())
            }) {
                return Err(DeviceError::Setting(*id));
            }
            parts.push((*id, p.instance_config(), p.def()));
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

    /// What changed since the last call.
    /// Runs a command on a device that follows its thing's reports: the
    /// state clusters are put back as they were, and what the command
    /// would have done is returned as effects instead.
    pub(crate) fn as_request(
        &mut self,
        run: impl FnOnce(&mut Self) -> Invoked,
    ) -> (Invoked, Vec<Effect>) {
        if !self.follows_reports {
            return (run(self), Vec::new());
        }
        let state = (self.on_off.clone(), self.level.clone(), self.color.clone());
        let marks = (
            self.out.effects.len(),
            self.out.changed.len(),
            self.out.events.len(),
        );
        let r = run(self);
        (self.on_off, self.level, self.color) = state;
        let followed = |c: u32| matches!(c, on_off::ID | level::ID | color::ID);
        let mut kept = self.out.changed.split_off(marks.1);
        kept.retain(|(c, _)| !followed(*c));
        self.out.changed.extend(kept);
        let mut kept = self.out.events.split_off(marks.2);
        kept.retain(|(c, ..)| !followed(*c));
        self.out.events.extend(kept);
        let effects = self.out.effects.split_off(marks.0);
        (r, effects)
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
        self.last_on = on;
        self.pass_watched();
        std::mem::take(&mut self.out)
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
            || self.parts.get(&cluster).is_some_and(|p| p.defers())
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

    fn read(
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
        self.out.effects.push(Effect::Written {
            cluster,
            attribute,
            value,
        });
        self.out.persist = true;
        Ok(())
    }

    fn invoke(&mut self, cluster: u32, command: u32, fields: &Value, call: &Call) -> Invoked {
        if let Some(x) = self.extension(cluster)
            && x.has_command(command)
        {
            return x.invoke(command);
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

    fn undo_point(&self, cluster: u32, now: u64) -> Option<Value> {
        self.parts.get(&cluster).and_then(|p| p.undo_point(now))
    }

    /// The thing failed a command it was handed: the cluster undoes what
    /// the command changed.
    pub(crate) fn command_failed(
        &mut self,
        cluster: u32,
        command: u32,
        (before, after): &(Value, Value),
        now: u64,
    ) {
        if let Some(p) = self.parts.get_mut(&cluster) {
            p.command_failed(command, before, after, now, &mut self.out);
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
    /// 9.12.4.2): a manual change of a controlled state, or a reading.
    pub(crate) fn report(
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
                if attribute != level::attr::CURRENT_LEVEL && follows {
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
        let r = d.write(self.cluster, attribute, op, ms(req.now), writer, fabric);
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
        };
        let cluster = self.cluster;
        let groups = (cluster == scenes::ID).then(|| {
            crate::clusters::lock(&self.core)
                .groups
                .groups_of(call.fabric.unwrap_or(0), req.endpoint)
        });
        let mut d = lock(&self.dev);
        let follows = d.follows_reports;
        let before = if follows {
            d.undo_point(cluster, call.now)
        } else {
            None
        };
        let (r, effects) = d.as_request(|d| match &groups {
            Some(groups) => d.scenes_invoke(command, fields, &call, &|g| groups.contains(&g)),
            None => d.invoke(cluster, command, fields, &call),
        });
        let ok = match &r {
            Invoked::Status(s) => s.status == Status::SUCCESS,
            Invoked::Response(..) => true,
            Invoked::Deferred => false,
        };
        let followed = matches!(cluster, on_off::ID | level::ID | color::ID);
        let defers = d.defers(cluster, command);
        let r = if !ok || !(follows && followed) && !defers && effects.is_empty() {
            // A failed command did nothing.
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
                undo: None,
            });
            r
        } else {
            let undo = before.and_then(|b| Some((b, d.undo_point(cluster, call.now)?)));
            d.out.commands.push(DeviceCommand {
                ticket: req.ticket,
                cluster,
                command,
                fields: fields.clone(),
                group: None,
                effects,
                response: r,
                undo,
            });
            Invoked::Deferred
        };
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
