//! What the media clusters (App 6.8 to 6.12) ask of the thing: the one
//! [`Effect::Media`](super::Effect::Media) they share.
//!
//! A media player decides the outcome of most of its commands itself
//! (whether a key is known, whether fast-forward is allowed during an
//! advert), so on a device that follows its thing's reports every media
//! command goes to the application as a
//! [`DeviceCommand`](super::DeviceCommand) carrying this request, and the
//! thing answers it: [`crate::runtime::Node::complete_command`] for the
//! node's prepared response (Success), or
//! [`crate::runtime::Node::complete_command_response`] with the fields of
//! another, built by the cluster's `response_fields`. On a device that does
//! not follow its thing, the node answers Success itself, sets what the
//! command certainly changes, and the request comes as an effect.

use weft_tlv::Value;

/// A request of a media cluster to the thing.
#[derive(Clone, Debug, PartialEq)]
pub enum Request {
    /// Process a key (Keypad Input SendKey, App 6.8.6.1). `held` when
    /// the same key came again within 200 ms of the last: the key is
    /// being held down.
    SendKey {
        /// CecKeyCodeEnum.
        code: u8,
        /// A repeat of a key held down.
        held: bool,
    },
    /// A held key was let go: no repeat came within 200 ms (App 6.8.6.1).
    KeyReleased {
        /// CecKeyCodeEnum.
        code: u8,
    },
    /// Change to the input with this index (Media Input, App 6.9.7.1).
    SelectInput {
        /// The input's Index.
        index: u8,
    },
    /// Show the input list on screen (App 6.9.7.2).
    ShowInputStatus,
    /// Hide the input list (App 6.9.7.3).
    HideInputStatus,
    /// Rename an input, in the device's menus too (App 6.9.7.4).
    RenameInput {
        /// The input's Index.
        index: u8,
        /// The new name.
        name: String,
    },
    /// A Media Playback command (App 6.10.7).
    Playback(Playback),
    /// Navigate the UX to a target (Target Navigator, App 6.11.6.1).
    NavigateTarget {
        /// The target's Identifier.
        target: u8,
        /// App-specific data, when given.
        data: Option<String>,
    },
    /// Launch the Content App of the endpoint, starting it if it is
    /// stopped and bringing it to the foreground, before the command that
    /// comes with this request is carried out (DEV 10.1.4: a Casting
    /// Video Player launches a Content App for any command targeted to
    /// its endpoint; App 6.11: NavigateTarget on a Content App).
    LaunchContentApp {
        /// The app, as its Application Basic cluster names it.
        application: super::application_basic::Application,
    },
    /// A message from a Content App to its observer (Content App
    /// Observer, App 6.12.5.1).
    ContentAppMessage {
        /// The content app's data.
        data: String,
        /// The hint to its encoding, when given.
        encoding_hint: Option<String>,
        /// The fabric index of the sender's session, so the thing can
        /// tell a content app it knows from one it does not and ignore
        /// the latter's data (App 6.12).
        fabric: Option<u8>,
        /// The sender's Node ID (the content app platform's node), when
        /// it came over CASE.
        node: Option<u64>,
    },
}

/// A Media Playback command (App 6.10.7).
#[derive(Clone, Debug, PartialEq)]
pub enum Playback {
    /// Play, at normal speed.
    Play,
    /// Pause.
    Pause,
    /// Stop.
    Stop,
    /// Start the current item over.
    StartOver,
    /// The previous item.
    Previous,
    /// The next item.
    Next,
    /// Play backward, or faster backward.
    Rewind {
        /// AudioAdvanceUnmuted, with AA.
        audio_unmuted: Option<bool>,
    },
    /// Play forward, or faster forward.
    FastForward {
        /// AudioAdvanceUnmuted, with AA.
        audio_unmuted: Option<bool>,
    },
    /// Skip forward by milliseconds.
    SkipForward(u64),
    /// Skip backward by milliseconds.
    SkipBackward(u64),
    /// Seek to a position, in milliseconds; within the seek range.
    Seek(u64),
    /// Activate an audio track of AvailableAudioTracks.
    ActivateAudioTrack {
        /// The track's ID.
        track: String,
        /// The Audio Output index to play it on; `Some(None)` for the
        /// server's choice; `None` when absent.
        output: Option<Option<u8>>,
    },
    /// Activate a text track of AvailableTextTracks.
    ActivateTextTrack {
        /// The track's ID.
        track: String,
    },
    /// Stop showing the active text track.
    DeactivateTextTrack,
}

/// A list's entries.
pub(crate) fn entries(v: &Value) -> Option<&[weft_tlv::Element]> {
    match v {
        Value::Array(e) | Value::List(e) => Some(e),
        _ => None,
    }
}

/// A string member of a struct, within `max` bytes.
pub(crate) fn text(v: &Value, tag: u8, max: usize) -> Option<String> {
    crate::fields::string(v, tag)
        .filter(|s| s.len() <= max)
        .map(str::to_owned)
}

/// A uint8 member.
pub(crate) fn u8_of(v: &Value, tag: u8) -> Option<u8> {
    crate::fields::uint(v, tag).and_then(|n| u8::try_from(n).ok())
}
