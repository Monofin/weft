//! The Content App Observer cluster (App 6.12): a casting client (a
//! phone app, say) takes messages from the content app it casts to.
//!
//! The data and its encoding hint are the content app's own, so the node
//! passes a ContentAppMessage to the thing as it came
//! ([`Request::ContentAppMessage`]); the thing answers with
//! [`response_fields`], with UnexpectedData for data it did not understand,
//! or leaves the node's answer, Success with no data.

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{Classification, ClusterDef, CommandDef, InstanceConfig, Response};
use weft_im::model::types::{DataType, Field};
use weft_tlv::Value;

use super::media::{Request, text};
use super::{Call, Effect, Out, Part, ctx, status};
use crate::clusters::{enum8, ev, f, string};

/// Cluster ID.
pub const ID: u32 = 0x0510;
/// ClusterRevision (App 6.12.1).
pub const REVISION: u16 = 1;

/// Command IDs (App 6.12.5).
pub mod cmd {
    #![allow(missing_docs)]
    pub const CONTENT_APP_MESSAGE: u32 = 0x00;
    pub const CONTENT_APP_MESSAGE_RESPONSE: u32 = 0x01;
}

/// StatusEnum (App 6.12.4.1).
pub mod message_status {
    #![allow(missing_docs)]
    pub const SUCCESS: u8 = 0;
    pub const UNEXPECTED_DATA: u8 = 1;
}

static STATUS: DataType = enum8(&[ev(0, "Success", "M"), ev(1, "UnexpectedData", "M")]);
static DATA: DataType = string(500);
static HINT: DataType = string(100);
static MESSAGE_FIELDS: [Field; 2] = [f(0, "Data", &DATA, "M"), f(1, "EncodingHint", &HINT, "O")];
static RESPONSE_FIELDS: [Field; 3] = [
    f(0, "Status", &STATUS, "M"),
    f(1, "Data", &DATA, "O"),
    f(2, "EncodingHint", &HINT, "O"),
];
static COMMANDS: [CommandDef; 2] = [
    CommandDef::request(
        cmd::CONTENT_APP_MESSAGE,
        "ContentAppMessage",
        Response::Command(cmd::CONTENT_APP_MESSAGE_RESPONSE),
        &MESSAGE_FIELDS,
        "M",
    ),
    CommandDef::response(
        cmd::CONTENT_APP_MESSAGE_RESPONSE,
        "ContentAppMessageResponse",
        &RESPONSE_FIELDS,
        "M",
    ),
];

/// The cluster definition (App 6.12).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Content App Observer",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &[],
    attributes: &[],
    commands: &COMMANDS,
    events: &[],
};

/// The fields of a ContentAppMessageResponse, for a thing that answers a
/// message itself ([`crate::runtime::Node::complete_command_response`]):
/// data within 500 bytes and a hint within 100.
pub fn response_fields(message_status: u8, data: Option<&str>, hint: Option<&str>) -> Value {
    let mut m = vec![ctx(0, Value::Unsigned(message_status.into()))];
    if let Some(d) = data {
        m.push(ctx(1, Value::Utf8(d.into())));
    }
    if let Some(h) = hint {
        m.push(ctx(2, Value::Utf8(h.into())));
    }
    Value::Structure(m)
}

#[derive(Clone)]
pub(crate) struct ContentAppObserver;

impl Part for ContentAppObserver {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        InstanceConfig::default()
    }

    fn read(&self, _attribute: u32, _now: u64) -> Result<Value, Status> {
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    }

    /// ContentAppMessage (App 6.12.5.1): for the thing to interpret.
    fn invoke(&mut self, command: u32, fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        if command != cmd::CONTENT_APP_MESSAGE {
            return status(Status::UNSUPPORTED_COMMAND);
        }
        let Some(data) = text(fields, 0, 500) else {
            return status(Status::INVALID_COMMAND);
        };
        out.effects.push(Effect::Media(Request::ContentAppMessage {
            data,
            encoding_hint: text(fields, 1, 100),
            fabric: call.fabric,
            node: call.writer,
        }));
        Invoked::Response(
            cmd::CONTENT_APP_MESSAGE_RESPONSE,
            response_fields(message_status::SUCCESS, None, None),
        )
    }

    fn report(
        &mut self,
        _attribute: u32,
        _value: &Value,
        _now: u64,
        _out: &mut Out,
    ) -> Result<(), Status> {
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    }
}

impl super::Device {
    /// With a Content App Observer cluster (App 6.12), as on a Casting
    /// Video Client.
    pub fn with_content_app_observer(self) -> Self {
        self.with_part(ContentAppObserver)
    }
}
