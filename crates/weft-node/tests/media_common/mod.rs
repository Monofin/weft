//! What the media cluster tests share: a commissioned node with one media
//! endpoint (or more), and ways to drive it.

#![allow(dead_code)]

use std::time::Duration;

use super::support;
use super::support::NODE;
use super::support::wire::*;
use weft_im::engine::client::{ClientEvent, Interaction};
use weft_im::engine::model::{Cluster, Endpoint};
use weft_im::ib::EventReport;
use weft_im::model::cluster::InstanceConfig;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::media::Request;
use weft_node::app::on_off as oo;
use weft_node::app::{Device, DeviceCommand, Effect};
use weft_node::clusters::binding::{self, BindingServer, BindingTable};
use weft_node::runtime::ExposeError;
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

pub const FEATURE_MAP: u32 = 0xFFFC;
pub const CLUSTER_REVISION: u32 = 0xFFFD;
pub const ATTRIBUTE_LIST: u32 = 0xFFFB;
pub const ACCEPTED_COMMANDS: u32 = 0xFFF9;
pub const GENERATED_COMMANDS: u32 = 0xFFF8;

pub const BASIC_VIDEO_PLAYER: u32 = 0x0028;
pub const CASTING_VIDEO_PLAYER: u32 = 0x0023;
pub const SPEAKER: u32 = 0x0022;
pub const CONTENT_APP: u32 = 0x0024;
pub const CASTING_VIDEO_CLIENT: u32 = 0x0029;
pub const VIDEO_REMOTE_CONTROL: u32 = 0x002A;
/// A manufacturer's player device type, for a second endpoint.
pub const OTHER_PLAYER: u32 = 0xFFF1_0001;

pub struct T {
    pub w: World,
    pub a: usize,
    pub c: SessionHandle,
    pub n: u16,
}

pub fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

pub fn s(x: &str) -> Value {
    Value::Utf8(x.into())
}

pub fn fields(f: Vec<(u8, Value)>) -> Value {
    Value::Structure(
        f.into_iter()
            .map(|(t, v)| Element::new(Tag::Context(t), v))
            .collect(),
    )
}

pub fn get(v: &Value, tag: u8) -> Option<&Value> {
    support::field(v, tag)
}

pub fn on_off() -> oo::Config {
    oo::Config {
        features: 0,
        on: true,
    }
}

/// The endpoint of `d` as these device types, with these client clusters
/// (and a Binding then), under `key`.
pub fn expose(
    w: &mut World,
    key: &[u8],
    d: Device,
    types: &[(u32, u16)],
    clients: &[u32],
    conditions: &[&str],
) -> Result<u16, ExposeError> {
    expose_with(w, key, d, Vec::new(), types, clients, conditions)
}

/// As [`expose`], with clusters of other kinds beside the device's.
pub fn expose_with(
    w: &mut World,
    key: &[u8],
    d: Device,
    extra: Vec<(u32, Cluster)>,
    types: &[(u32, u16)],
    clients: &[u32],
    conditions: &[&str],
) -> Result<u16, ExposeError> {
    let (_, mut clusters) = w.node.device(d).unwrap();
    clusters.extend(extra);
    if !clients.is_empty() {
        let server = BindingServer::new(
            BindingTable::default(),
            clients.iter().copied().collect(),
            3,
            9,
        );
        let b = weft_node::clusters::cluster(&binding::DEF, &InstanceConfig::default(), server)
            .unwrap();
        clusters.push((binding::ID, b));
    }
    let mut e = Endpoint {
        device_types: types.to_vec(),
        ..Default::default()
    };
    e.clusters.extend(clusters);
    e.client_clusters.extend(clients.iter().copied());
    e.conditions
        .extend(conditions.iter().map(|c| c.to_string()));
    let now = w.now;
    w.node.expose(key, e, now)
}

/// A commissioned node with `d` as a Basic Video Player.
pub fn setup(d: Device) -> T {
    setup_as(d, &[(BASIC_VIDEO_PLAYER, 2)], &[], &[])
}

pub fn setup_as(d: Device, types: &[(u32, u16)], clients: &[u32], conditions: &[&str]) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let n = expose(&mut w, b"thing", d, types, clients, conditions).expect("exposed");
    w.node.take_effects();
    T { w, a, c, n }
}

/// The bare Basic Video Player: On/Off, Media Playback, Keypad Input.
pub fn player() -> Device {
    Device::new()
        .with_on_off(on_off())
        .with_media_playback(weft_node::app::media_playback::Config::new(0))
        .with_keypad_input(Default::default())
}

impl T {
    /// The node restarted, with `d` exposed again under the same key, and
    /// a new CASE session.
    pub fn restart(self, d: Device, types: &[(u32, u16)]) -> T {
        let T { w, .. } = self;
        let mut w = w.restart();
        let n = expose(&mut w, b"thing", d, types, &[], &[]).expect("exposed");
        let now = w.now;
        w.node.exposure_restored(now).unwrap();
        let a = w.admin();
        let mut drbg = support::drbg();
        w.admins[a].join_fabric(&mut drbg);
        let c = w.case(a, NODE).expect("case");
        T { w, a, c, n }
    }

    pub fn rd(&mut self, cl: u32, at: u32) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, cl, at).expect("readable")
    }

    pub fn try_rd(&mut self, cl: u32, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, cl, at)
    }

    /// Invokes a command, expecting response command `resp` if any.
    pub fn invoke(&mut self, cl: u32, command: u32, f: Value, resp: Option<u32>) -> InvokeResponse {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .invoke_at(a, c, n, cl, command, f, resp)
            .expect("response")
    }

    /// A command's status, for a command answered by status.
    pub fn status(&mut self, cl: u32, command: u32, f: Value) -> Status {
        let r = self.invoke(cl, command, f, None);
        support::status(&r).status
    }

    /// A command's response, `resp`: its ID and fields, or the status
    /// sent instead.
    pub fn response(
        &mut self,
        cl: u32,
        command: u32,
        f: Value,
        resp: u32,
    ) -> Result<(u32, Value), Status> {
        let r = self.invoke(cl, command, f, Some(resp));
        support::response(&r).map_err(|s| s.status)
    }

    pub fn report(&mut self, cl: u32, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(b"thing", cl, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    pub fn report_event(&mut self, cl: u32, ev: u32, f: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_event(b"thing", cl, ev, f, now);
        self.w.pump();
        r.is_ok()
    }

    /// The media requests the node handed out as effects, by endpoint.
    pub fn requests(&mut self) -> Vec<(u16, Request)> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter_map(|(n, e)| match e {
                Effect::Media(r) => Some((n, r)),
                _ => None,
            })
            .collect()
    }

    /// Starts a command and returns its interaction and the command the
    /// node handed to the application.
    pub fn start(
        &mut self,
        cl: u32,
        command: u32,
        f: Value,
        resp: Option<u32>,
    ) -> (Interaction, Vec<(u16, DeviceCommand)>) {
        let (a, c, n) = (self.a, self.c, self.n);
        let i = self.w.start_invoke_at(a, c, n, cl, command, f, resp);
        (i, self.w.node.take_commands())
    }

    /// The answer to an interaction started with [`T::start`].
    pub fn answer(&mut self, i: Interaction) -> Option<InvokeResponse> {
        let a = self.a;
        self.w.events_of(a, i).into_iter().find_map(|e| match e {
            ClientEvent::InvokeResponse(_, r) => Some(r),
            _ => None,
        })
    }

    pub fn complete(&mut self, ticket: u32) {
        let now = self.w.now;
        assert!(self.w.node.complete_command(ticket, Ok(()), now).unwrap());
        self.w.pump();
    }

    pub fn complete_with(&mut self, ticket: u32, f: Value) {
        let now = self.w.now;
        assert!(
            self.w
                .node
                .complete_command_response(ticket, f, now)
                .unwrap()
        );
        self.w.pump();
    }

    pub fn subscribe_events(&mut self, cl: u32) {
        let (a, c, n) = (self.a, self.c, self.n);
        // Urgent, so that each event is reported at once.
        let path = EventPath {
            node: None,
            endpoint: Some(n),
            cluster: Some(cl),
            event: None,
            is_urgent: Some(true),
        };
        self.w
            .subscribe_event_paths(a, c, vec![path], 3600)
            .expect("subscribed");
        self.w.take_event_reports(a);
    }

    /// The events reported since the last call: ID and fields.
    pub fn events(&mut self) -> Vec<(u32, Value)> {
        self.w.advance(Duration::ZERO);
        let a = self.a;
        self.w
            .take_event_reports(a)
            .into_iter()
            .filter_map(|r| match r {
                EventReport::Data(d) => Some((d.path.event?, d.data)),
                _ => None,
            })
            .collect()
    }
}
