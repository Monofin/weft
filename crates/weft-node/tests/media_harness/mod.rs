//! A commissioned node with one application endpoint, for the media
//! cluster tests (App 6).
#![allow(dead_code)]

use weft_im::engine::client::{ClientEvent, Interaction};
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::{Device, DeviceCommand, Effect};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

use crate::support::NODE;
use crate::support::wire::*;

pub const FEATURE_MAP: u32 = 0xFFFC;
pub const CLUSTER_REVISION: u32 = 0xFFFD;
pub const ATTRIBUTE_LIST: u32 = 0xFFFB;
pub const ACCEPTED_COMMAND_LIST: u32 = 0xFFF9;
pub const KEY: &[u8] = b"player";

pub struct T {
    pub w: World,
    pub a: usize,
    pub c: SessionHandle,
    pub n: u16,
}

pub fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

pub fn s(t: &str) -> Value {
    Value::Utf8(t.into())
}

pub fn c(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

pub fn st(f: Vec<Element>) -> Value {
    Value::Structure(f)
}

pub fn list(v: Vec<Value>) -> Value {
    Value::Array(v.into_iter().map(Element::anonymous).collect())
}

pub fn get(v: &Value, tag: u8) -> Option<&Value> {
    crate::support::field(v, tag)
}

fn expose(w: &mut World, d: Device) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(KEY, e, now).unwrap()
}

pub fn setup(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let n = expose(&mut w, d);
    w.node.take_effects();
    T { w, a, c, n }
}

impl T {
    /// The node restarted with the same device built anew.
    pub fn restart(self, d: Device) -> T {
        let T { w, .. } = self;
        let mut w = w.restart();
        let n = expose(&mut w, d);
        let now = w.now;
        w.node.exposure_restored(now).unwrap();
        let a = w.admin();
        let mut drbg = crate::support::drbg();
        w.admins[a].join_fabric(&mut drbg);
        let c = w.case(a, NODE).expect("case");
        w.node.take_effects();
        T { w, a, c, n }
    }

    pub fn rd(&mut self, cl: u32, at: u32) -> Value {
        self.try_rd(cl, at).expect("readable")
    }

    pub fn try_rd(&mut self, cl: u32, at: u32) -> Result<Value, Status> {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, cl, at)
    }

    /// Whether the attribute is in the AttributeList.
    pub fn listed(&mut self, cl: u32, at: u32) -> bool {
        let Value::Array(l) = self.rd(cl, ATTRIBUTE_LIST) else {
            panic!()
        };
        l.iter().any(|e| e.value == u(at.into()))
    }

    /// An invoke answered at once.
    pub fn call(&mut self, cl: u32, cmd: u32, fields: Vec<Element>) -> InvokeResponse {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .invoke_at(a, c, n, cl, cmd, st(fields), None)
            .expect("response")
    }

    /// A timed invoke answered at once.
    pub fn call_timed(&mut self, cl: u32, cmd: u32, fields: Vec<Element>) -> InvokeResponse {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .invoke_timed_at(a, c, n, cl, cmd, st(fields), None)
            .expect("response")
    }

    pub fn status(&mut self, cl: u32, cmd: u32, fields: Vec<Element>) -> Status {
        let r = self.call(cl, cmd, fields);
        crate::support::status(&r).status
    }

    /// An invoke the application is to answer.
    pub fn start(&mut self, cl: u32, cmd: u32, fields: Vec<Element>) -> Interaction {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.start_invoke_at(a, c, n, cl, cmd, st(fields), None)
    }

    pub fn start_timed(&mut self, cl: u32, cmd: u32, fields: Vec<Element>) -> Interaction {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .start_invoke_timed_at(a, c, n, cl, cmd, st(fields), None)
    }

    /// The response, if the interaction has one yet.
    pub fn answer(&mut self, i: Interaction) -> Option<InvokeResponse> {
        let a = self.a;
        self.w.events_of(a, i).into_iter().find_map(|e| match e {
            ClientEvent::InvokeResponse(_, r) => Some(r),
            _ => None,
        })
    }

    pub fn commands(&mut self) -> Vec<DeviceCommand> {
        self.w
            .node
            .take_commands()
            .into_iter()
            .map(|(_, c)| c)
            .collect()
    }

    pub fn complete(&mut self, ticket: u32, outcome: Result<(), Status>) {
        let now = self.w.now;
        assert!(self.w.node.complete_command(ticket, outcome, now).unwrap());
        self.w.pump();
    }

    pub fn complete_with(&mut self, ticket: u32, fields: Value) {
        let now = self.w.now;
        assert!(
            self.w
                .node
                .complete_command_response(ticket, fields, now)
                .unwrap()
        );
        self.w.pump();
    }

    pub fn report(&mut self, cl: u32, at: u32, v: Value) -> bool {
        let now = self.w.now;
        let r = self.w.node.report_attribute(KEY, cl, at, v, now);
        self.w.pump();
        r.is_ok()
    }

    pub fn effects(&mut self) -> Vec<Effect> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .map(|(_, e)| e)
            .collect()
    }

    /// An invoke with a response command, the application to answer.
    pub fn ask(&mut self, cl: u32, cmd: u32, resp: u32, fields: Vec<Element>) -> Interaction {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .start_invoke_at(a, c, n, cl, cmd, st(fields), Some(resp))
    }

    pub fn ask_timed(&mut self, cl: u32, cmd: u32, resp: u32, fields: Vec<Element>) -> Interaction {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .start_invoke_timed_at(a, c, n, cl, cmd, st(fields), Some(resp))
    }

    /// An invoke with a response command, answered at once.
    pub fn call_r(&mut self, cl: u32, cmd: u32, resp: u32, fields: Vec<Element>) -> InvokeResponse {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w
            .invoke_at(a, c, n, cl, cmd, st(fields), Some(resp))
            .expect("response")
    }
}
