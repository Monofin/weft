//! A demonstration bridge: an Aggregator with an Actions cluster and a few
//! bridged devices, for trying the node with controllers and the test
//! harness. It bridges nothing real; its devices are made up: an extended
//! color light, a dimmable light, a thermostat and temperature, occupancy
//! and contact sensors, each a Bridged Node with its device type.
//!
//! SIGUSR2 adds a bridged device, or removes the one it added: a Node
//! Configuration Change that adds or removes functionality (9.2.11), as
//! TC-BINFO-3.2 asks the operator to make.

use std::io;
use std::time::Instant;

use weft_im::engine::model::Endpoint;
use weft_im::model::cluster::InstanceConfig;

use crate::app::boolean_state as bs;
use crate::app::color as cc;
use crate::app::identify::{self as idf, IdentifyType};
use crate::app::level as lvl;
use crate::app::measurement::{self as ms, Measure};
use crate::app::occupancy as oc;
use crate::app::on_off::{self as oo, feature as oof};
use crate::app::thermostat as th;
use crate::app::{Device, scenes};
use crate::clusters;
use crate::clusters::actions::{
    self as act, ActionDef, ActionState, ActionType, ActionsInfo, Command, EndpointList,
    EndpointListType,
};
use crate::clusters::bridged_device::{self as bd, BridgedInfo};
use crate::clusters::labels::{self, UserLabelServer};
use crate::clusters::power_source as ps;
use crate::io::Application;
use crate::runtime::{ExposeError, Node, Store};

const AGGREGATOR: (u32, u16) = (bd::AGGREGATOR, 2);
const BRIDGED_NODE: (u32, u16) = (bd::BRIDGED_NODE, 3);
const AGG: &[u8] = b"demo/aggregator";
const LAMPS: [&[u8]; 2] = [b"demo/lamp-1", b"demo/lamp-2"];
/// The other bridged things: key, label and what they are.
const THINGS: [(&[u8], &str, Thing); 4] = [
    (b"demo/thermostat", "Thermostat", Thing::Thermostat),
    (b"demo/temperature", "Temperature", Thing::Temperature),
    (b"demo/occupancy", "Hall motion", Thing::Occupancy),
    (CONTACT, "Front door", Thing::Contact),
];
const CONTACT: &[u8] = b"demo/contact";
const EXTRA: &[u8] = b"demo/lamp-3";
/// The ActionID of the demo's scene.
pub const EVENING: u16 = 1;
const LIVING_ROOM: u16 = 1;

fn err(e: ExposeError) -> io::Error {
    match e {
        ExposeError::Io(e) => e,
        e => io::Error::other(format!("demo bridge: {e:?}")),
    }
}

/// "Evening": a scene on the living room's lamps (9.14.8.1, 9.14.8.2).
fn evening() -> ActionDef {
    ActionDef {
        id: EVENING,
        name: "Evening".into(),
        action_type: ActionType::Scene,
        endpoint_list: LIVING_ROOM,
        supported: [
            Command::InstantAction,
            Command::InstantActionWithTransition,
            Command::StartAction,
            Command::StartActionWithDuration,
            Command::StopAction,
        ]
        .iter()
        .fold(0, |b, c| b | c.bit()),
        state: ActionState::Inactive,
        after_disable: ActionState::Inactive,
    }
}

fn living_room(endpoints: Vec<u16>) -> EndpointList {
    EndpointList {
        id: LIVING_ROOM,
        name: "Living room".into(),
        list_type: EndpointListType::Room,
        endpoints,
    }
}

fn aggregator() -> Result<Endpoint, ExposeError> {
    let mut e = Endpoint {
        device_types: vec![AGGREGATOR],
        full_family: true,
        ..Default::default()
    };
    let info = ActionsInfo {
        actions: vec![evening()],
        // The lamps' endpoints are filled in once they are known.
        endpoint_lists: vec![living_room(vec![])],
        setup_url: None,
        commands: 0,
    };
    e.clusters
        .insert(act::ID, act::cluster(info).map_err(ExposeError::Cluster)?);
    Ok(e)
}

/// What a made-up bridged thing is.
#[derive(Clone, Copy)]
enum Thing {
    ExtendedColorLight,
    DimmableLight,
    OnOffLight,
    Thermostat,
    Temperature,
    Occupancy,
    Contact,
}

impl Thing {
    /// Its device type (Device Library) and the device behind it.
    fn device(self) -> ((u32, u16), Device) {
        let light = |trigger_effect| {
            Device::new()
                .with_identify(idf::Config {
                    identify_type: IdentifyType::LightOutput,
                    trigger_effect,
                })
                .with_groups(true)
                .with_on_off(oo::Config {
                    features: oof::LT,
                    on: false,
                })
                .with_scenes(scenes::Config::default())
        };
        let sensor = || {
            Device::new().with_identify(idf::Config {
                identify_type: IdentifyType::None,
                trigger_effect: false,
            })
        };
        match self {
            Self::ExtendedColorLight => (
                (0x010D, 5),
                light(true)
                    .with_level(lvl::Config::light())
                    .with_color(cc::Config::extended_color()),
            ),
            Self::DimmableLight => ((0x0101, 4), light(true).with_level(lvl::Config::light())),
            Self::OnOffLight => ((0x0100, 4), light(true)),
            Self::Thermostat => (
                (0x0301, 7),
                Device::new()
                    .with_identify(idf::Config {
                        identify_type: IdentifyType::Display,
                        trigger_effect: false,
                    })
                    .with_groups(false)
                    .with_thermostat(thermostat()),
            ),
            Self::Temperature => (
                (0x0302, 3),
                sensor().with_measurement(ms::Config::new(
                    Measure::Temperature,
                    Some(-4000),
                    Some(8500),
                )),
            ),
            Self::Occupancy => (
                (0x0107, 4),
                sensor().with_occupancy(oc::Config::new(oc::feature::PIR)),
            ),
            Self::Contact => (
                (0x0015, 2),
                sensor().with_boolean_state(bs::Config::default()),
            ),
        }
    }
}

fn lamp(node: &Node<impl Store>, parent: u16, n: usize) -> Result<Endpoint, ExposeError> {
    let thing = match n {
        1 => Thing::ExtendedColorLight,
        2 => Thing::DimmableLight,
        _ => Thing::OnOffLight,
    };
    bridged(node, parent, &format!("Lamp {n}"), n, thing)
}

fn bridged(
    node: &Node<impl Store>,
    parent: u16,
    label: &str,
    n: usize,
    thing: Thing,
) -> Result<Endpoint, ExposeError> {
    let (device_type, device) = thing.device();
    let (_, clusters) = node
        .device(device)
        .map_err(|e| ExposeError::Io(io::Error::other(format!("{label}: {e:?}"))))?;
    let product = match thing {
        Thing::ExtendedColorLight | Thing::DimmableLight | Thing::OnOffLight => "Demo lamp",
        Thing::Thermostat => "Demo thermostat",
        _ => "Demo sensor",
    };
    let mut e = Endpoint {
        device_types: vec![BRIDGED_NODE, device_type],
        parent,
        ..Default::default()
    };
    e.clusters.extend(clusters);
    if matches!(thing, Thing::Contact) {
        // The door sensor runs on a battery (11.7; DEV 2.5.3).
        e.device_types.push((ps::DEVICE_TYPE, 1));
        let ic = InstanceConfig {
            feature_map: ps::feature::BAT,
            attributes: [ps::attr::BAT_PERCENT_REMAINING, ps::attr::BAT_PRESENT]
                .into_iter()
                .collect(),
            ..Default::default()
        };
        e.clusters
            .insert(ps::ID, ps::cluster(&ic).map_err(ExposeError::Cluster)?);
    }
    let info = BridgedInfo {
        vendor_name: Some("Weft demo".into()),
        product_name: Some(product.into()),
        node_label: Some(label.into()),
        serial_number: Some(format!("DEMO-{n:04}")),
        configuration_version: true,
        reachable: true,
        ..Default::default()
    };
    e.clusters
        .insert(bd::ID, bd::cluster(info).map_err(ExposeError::Cluster)?);
    e.clusters.insert(
        labels::USER_LABEL,
        clusters::cluster(
            &labels::USER_DEF,
            &InstanceConfig::default(),
            UserLabelServer::new(4),
        )
        .map_err(ExposeError::Cluster)?,
    );
    Ok(e)
}

/// The demonstration bridge.
pub struct DemoBridge {
    aggregator: u16,
    lamps: Vec<u16>,
    extra: bool,
}

impl DemoBridge {
    /// Exposes the bridge's endpoints on `node`.
    pub fn start<St: Store>(node: &mut Node<St>, now: Instant) -> io::Result<Self> {
        let aggregator = node
            .expose(AGG, aggregator().map_err(err)?, now)
            .map_err(err)?;
        let mut lamps = Vec::new();
        for (i, k) in LAMPS.iter().enumerate() {
            lamps.push(
                node.expose(k, lamp(node, aggregator, i + 1).map_err(err)?, now)
                    .map_err(err)?,
            );
        }
        let mut things = Vec::new();
        for (i, (k, label, thing)) in THINGS.into_iter().enumerate() {
            let e = bridged(node, aggregator, label, 10 + i, thing).map_err(err)?;
            things.push((label, node.expose(k, e, now).map_err(err)?));
        }
        node.exposure_restored(now)?;
        if let Some(e) = node.endpoint_of(CONTACT) {
            use weft_tlv::Value;
            for (at, v) in [
                (ps::attr::STATUS, Value::Unsigned(1)),
                (ps::attr::DESCRIPTION, Value::Utf8("Battery".into())),
                (ps::attr::BAT_PRESENT, Value::Bool(true)),
                (ps::attr::BAT_PERCENT_REMAINING, Value::Unsigned(180)),
                (
                    ps::attr::ENDPOINT_LIST,
                    Value::Array(vec![weft_tlv::Element::anonymous(Value::Unsigned(
                        e.into(),
                    ))]),
                ),
            ] {
                node.set_power_source(CONTACT, at, v, now).map_err(err)?;
            }
        }
        let mut d = Self {
            aggregator,
            lamps,
            extra: false,
        };
        d.update_room(node, now)?;
        eprintln!(
            "weft-node: demo bridge: aggregator on endpoint {aggregator}, lamps on {:?}, {}",
            d.lamps,
            things
                .iter()
                .map(|(l, e)| format!("{l} on {e}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        Ok(d)
    }

    fn update_room<St: Store>(&mut self, node: &mut Node<St>, now: Instant) -> io::Result<()> {
        let mut endpoints = self.lamps.clone();
        if self.extra
            && let Some(e) = node.endpoint_of(EXTRA)
        {
            endpoints.push(e);
        }
        node.set_actions(AGG, vec![evening()], vec![living_room(endpoints)], now)
            .map_err(err)
    }

    /// The endpoint of the Aggregator.
    pub fn aggregator(&self) -> u16 {
        self.aggregator
    }
}

impl<St: Store> Application<St> for DemoBridge {
    fn signal(&mut self, node: &mut Node<St>, now: Instant) -> io::Result<()> {
        if self.extra {
            node.withdraw(EXTRA, now).map_err(err)?;
            self.extra = false;
            eprintln!("weft-node: demo bridge: lamp 3 removed");
        } else {
            let e = node
                .expose(EXTRA, lamp(node, self.aggregator, 3).map_err(err)?, now)
                .map_err(err)?;
            self.extra = true;
            eprintln!("weft-node: demo bridge: lamp 3 added on endpoint {e}");
        }
        self.update_room(node, now)
    }

    fn command(&mut self, node: &mut Node<St>, line: &str, now: Instant) -> io::Result<()> {
        let Some(c) = DemoCommand::parse(line) else {
            eprintln!("weft-node: demo bridge: not a command: {line}");
            return Ok(());
        };
        let key_at = |node: &Node<St>, ep: u16| {
            LAMPS
                .iter()
                .copied()
                .chain(THINGS.iter().map(|t| t.0))
                .chain([EXTRA])
                .find(|k| node.endpoint_of(k) == Some(ep))
        };
        let r = match c {
            DemoCommand::SetOccupancy(ep, v) => match key_at(node, ep) {
                Some(k) => node.report_attribute(
                    k,
                    oc::ID,
                    oc::attr::OCCUPANCY,
                    weft_tlv::Value::Unsigned(v.into()),
                    now,
                ),
                None => Err(ExposeError::NotExposed),
            },
            DemoCommand::SetBooleanState(ep, v) => match key_at(node, ep) {
                Some(k) => node.report_attribute(
                    k,
                    bs::ID,
                    bs::attr::STATE_VALUE,
                    weft_tlv::Value::Bool(v),
                    now,
                ),
                None => Err(ExposeError::NotExposed),
            },
            DemoCommand::ConfigurationChange => {
                // Every bridged thing's configuration is deemed changed.
                let mut r = Ok(());
                for k in LAMPS.iter().copied().chain(THINGS.iter().map(|t| t.0)) {
                    r = r.and(node.bridged_configuration_changed(k, now));
                }
                r
            }
        };
        match r {
            Ok(()) => eprintln!("weft-node: demo bridge: {c:?}"),
            Err(e) => eprintln!("weft-node: demo bridge: {c:?}: {e:?}"),
        }
        Ok(())
    }

    fn poll(&mut self, node: &mut Node<St>, _now: Instant) -> io::Result<()> {
        // The made-up lamps follow at once; a transition or duration runs
        // on the node's timer and ends by itself.
        for (ep, r) in node.take_action_requests() {
            eprintln!("weft-node: demo bridge: endpoint {ep}: {r:?}");
        }
        for (ep, e) in node.take_effects() {
            eprintln!("weft-node: demo bridge: endpoint {ep}: {e:?}");
        }
        Ok(())
    }
}

/// A command on the demo's control pipe: a JSON object on one line, as
/// the test harness writes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DemoCommand {
    /// `{"Name": "SetOccupancy", "EndpointId": E, "Occupancy": 0|1}`.
    SetOccupancy(u16, u8),
    /// `{"Name": "SetBooleanState", "EndpointId": E, "NewState": B}`.
    SetBooleanState(u16, bool),
    /// `{"Name": "SimulateConfigurationVersionChange"}`.
    ConfigurationChange,
}

/// A value in a command's object.
#[derive(Debug, Clone, PartialEq)]
enum Json {
    Str(String),
    Num(i64),
    Bool(bool),
}

impl DemoCommand {
    /// The command a line holds, if it is one.
    pub fn parse(line: &str) -> Option<Self> {
        let fields = flat_object(line)?;
        let get = |k: &str| fields.iter().find(|(n, _)| n == k).map(|(_, v)| v);
        let num = |k: &str| match get(k) {
            Some(Json::Num(n)) => Some(*n),
            _ => None,
        };
        match get("Name")? {
            Json::Str(n) if n == "SetOccupancy" => Some(Self::SetOccupancy(
                num("EndpointId")?.try_into().ok()?,
                num("Occupancy")?.try_into().ok()?,
            )),
            Json::Str(n) if n == "SetBooleanState" => Some(Self::SetBooleanState(
                num("EndpointId")?.try_into().ok()?,
                match get("NewState")? {
                    Json::Bool(b) => *b,
                    Json::Num(n) => *n != 0,
                    Json::Str(_) => return None,
                },
            )),
            Json::Str(n) if n == "SimulateConfigurationVersionChange" => {
                Some(Self::ConfigurationChange)
            }
            _ => None,
        }
    }
}

/// A JSON object of strings, integers and booleans, without nesting.
fn flat_object(s: &str) -> Option<Vec<(String, Json)>> {
    let mut c = s.trim().strip_prefix('{')?.strip_suffix('}')?.trim();
    let mut out = Vec::new();
    while !c.is_empty() {
        let (k, rest) = string(c)?;
        c = rest.trim_start().strip_prefix(':')?.trim_start();
        let v;
        if c.starts_with('"') {
            let (t, rest) = string(c)?;
            v = Json::Str(t);
            c = rest;
        } else {
            let end = c.find([',', ' ']).unwrap_or(c.len());
            v = match &c[..end] {
                "true" => Json::Bool(true),
                "false" => Json::Bool(false),
                n => Json::Num(n.parse().ok()?),
            };
            c = &c[end..];
        }
        out.push((k, v));
        c = c.trim_start();
        c = match c.strip_prefix(',') {
            Some(r) => r.trim_start(),
            None if c.is_empty() => c,
            None => return None,
        };
    }
    Some(out)
}

/// A JSON string without escapes, and what follows it.
fn string(s: &str) -> Option<(String, &str)> {
    let s = s.strip_prefix('"')?;
    let end = s.find('"')?;
    let t = &s[..end];
    if t.contains('\\') {
        return None;
    }
    Some((t.to_string(), &s[end + 1..]))
}

/// The demo thermostat: heating and cooling with Auto and occupancy, and
/// presets, schedules and suggestions, so a client can try each of them.
fn thermostat() -> th::Config {
    use th::preset_features as pf;
    use th::scenario as sc;
    use th::schedule_features as sf;
    let mut c = th::Config::heat_cool();
    c.features |= th::feature::PRES | th::feature::MSCH | th::feature::TSUGGEST;
    let kind = |scenario, number, features| th::PresetType {
        scenario,
        number,
        features,
    };
    let preset = |h: u8, scenario, heating, cooling| th::Preset {
        handle: Some(vec![h]),
        scenario,
        name: None,
        cooling: Some(cooling),
        heating: Some(heating),
        built_in: true,
    };
    c.presets = Some(th::Presets {
        types: vec![
            kind(sc::OCCUPIED, 1, pf::AUTOMATIC),
            kind(sc::UNOCCUPIED, 1, pf::AUTOMATIC),
            kind(sc::SLEEP, 1, 0),
            kind(sc::WAKE, 1, 0),
            kind(sc::VACATION, 1, 0),
            kind(sc::USER_DEFINED, 3, pf::SUPPORTS_NAMES),
        ],
        number: 8,
        presets: vec![
            preset(1, sc::OCCUPIED, 2100, 2500),
            preset(2, sc::UNOCCUPIED, 1700, 2800),
            preset(3, sc::SLEEP, 1800, 2700),
            preset(4, sc::WAKE, 2000, 2600),
            preset(5, sc::VACATION, 1600, 3000),
        ],
    });
    let schedule = |system_mode| th::ScheduleType {
        system_mode,
        number: 1,
        features: sf::SUPPORTS_PRESETS | sf::SUPPORTS_SETPOINTS | sf::SUPPORTS_NAMES,
    };
    c.schedules = Some(th::Schedules {
        types: vec![
            schedule(th::mode::HEAT),
            schedule(th::mode::COOL),
            schedule(th::mode::AUTO),
        ],
        number: 3,
        transitions: 24,
        per_day: Some(4),
        schedules: Vec::new(),
    });
    c
}
