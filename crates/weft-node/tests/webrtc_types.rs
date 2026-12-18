//! The WebRTC transport data types (App 11.4.5) and the per stream SDP
//! line of a Provider (App 11.4.4).

use weft_node::app::camera_av_stream::{Resolution, VideoStream, usage, video_codec};
use weft_node::app::webrtc_types::{
    IceCandidate, IceServer, IceServerError, Session, SessionIds, end_reason, rid_line,
};
use weft_tlv::{Element, Tag, Value};

fn field(v: &Value, t: u8) -> Option<&Value> {
    match v {
        Value::Structure(f) => f
            .iter()
            .find(|e| e.tag == Tag::Context(t))
            .map(|e| &e.value),
        _ => None,
    }
}

// WebRTCSessionIDs count up from 0, back to 0 after 65534, skipping the
// IDs of sessions still active.
// req: APP-11.4.5.1-001, APP-11.4.5.1-002, APP-11.4.5.1-003
#[test]
fn session_ids() {
    let mut ids = SessionIds::default();
    assert_eq!(ids.allocate(|_| false), Some(0));
    assert_eq!(ids.allocate(|i| i == 1 || i == 2), Some(3));
    let mut ids = SessionIds::from_next(65534);
    assert_eq!(ids.allocate(|i| i == 0), Some(65534));
    assert_eq!(ids.next(), 0);
    assert_eq!(ids.allocate(|i| i == 0), Some(1));
    assert_eq!(SessionIds::default().allocate(|_| true), None);
    assert_eq!(end_reason::PRIVACY_MODE, 11);
}

// ICEServerStruct: STUN and TURN URLs only, at most ten of at most 2000
// bytes; the username and credential within their lengths; a CAID
// needed with a stuns: or turns: URL, to validate its TLS certificate.
// req: APP-11.4.5.3-001, APP-11.4.5.3.1-001, APP-11.4.5.3.4-001
#[test]
fn ice_servers() {
    let server = |urls: &[&str], caid: Option<u16>| IceServer {
        urls: urls.iter().map(|s| s.to_string()).collect(),
        username: Some("cam".into()),
        credential: Some("secret".into()),
        caid,
    };
    let s = server(
        &["stun:stun.example.org:3478", "turn:turn.example.org"],
        None,
    );
    assert_eq!(s.check(), Ok(()));
    assert_eq!(IceServer::from_value(&s.to_value()), Some(s));
    assert_eq!(
        server(&["turns:turn.example.org:5349"], None).check(),
        Err(IceServerError::NoCaid)
    );
    let secure = server(&["turns:turn.example.org:5349", "STUNS:x"], Some(3));
    assert_eq!(secure.check(), Ok(()));
    assert_eq!(field(&secure.to_value(), 3), Some(&Value::Unsigned(3)));
    assert_eq!(
        server(&["https://example.org"], None).check(),
        Err(IceServerError::Scheme)
    );
    let many: Vec<&str> = vec!["stun:a"; 11];
    assert_eq!(server(&many, None).check(), Err(IceServerError::Constraint));
    let long = format!("stun:{}", "a".repeat(2000));
    assert_eq!(
        server(&[long.as_str()], None).check(),
        Err(IceServerError::Constraint)
    );
    let mut s = server(&["stun:a"], None);
    s.username = Some("u".repeat(509));
    assert_eq!(s.check(), Err(IceServerError::Constraint));
}

// ICECandidateStruct: the candidate string, the media stream tag (null,
// or at least a byte) and the media line index (null or a number), as
// TLV both ways.
// req: APP-11.4.5.3.4-002, APP-11.4.5.3.4-003, APP-11.4.5.3.4-004, APP-11.4.5.3.4-005
#[test]
fn ice_candidates() {
    let c = IceCandidate {
        candidate: "candidate:1 1 udp 2122260223 192.168.1.20 49152 typ host".into(),
        sdp_mid: Some("0".into()),
        sdp_mline_index: Some(0),
    };
    let v = c.to_value();
    assert_eq!(field(&v, 2), Some(&Value::Unsigned(0)));
    assert_eq!(IceCandidate::from_value(&v), Some(c.clone()));
    let unbound = IceCandidate {
        sdp_mid: None,
        sdp_mline_index: None,
        ..c
    };
    let v = unbound.to_value();
    assert_eq!(field(&v, 1), Some(&Value::Null));
    assert_eq!(IceCandidate::from_value(&v), Some(unbound));
    let empty_mid = Value::Structure(vec![
        Element::new(Tag::Context(0), Value::Utf8("candidate:1".into())),
        Element::new(Tag::Context(1), Value::Utf8(String::new())),
        Element::new(Tag::Context(2), Value::Null),
    ]);
    assert_eq!(IceCandidate::from_value(&empty_mid), None);
}

// WebRTCSessionStruct: its streams are 1 to 16 of the allocated ones of
// each kind it has, at least one kind; it is fabric-scoped and carries
// no deprecated single stream IDs.
// req: APP-11.4.5.3.4-008, APP-11.4.5.3.4-009, APP-11.4.5.3.4-010, APP-11.4.5.3.4-011
#[test]
fn sessions() {
    let s = Session {
        id: 4,
        peer_node: 0x1122,
        peer_endpoint: 1,
        usage: usage::LIVE_VIEW,
        metadata_enabled: true,
        video_streams: Some(vec![0, 2]),
        audio_streams: Some(vec![1]),
        fabric: 1,
    };
    assert!(s.streams_valid(&[0, 1, 2], &[1]));
    assert!(!s.streams_valid(&[0, 1], &[1]));
    assert!(!s.streams_valid(&[0, 2], &[]));
    let no_audio = Session {
        audio_streams: None,
        ..s.clone()
    };
    assert!(no_audio.streams_valid(&[0, 2], &[]));
    let nothing = Session {
        video_streams: None,
        ..no_audio.clone()
    };
    assert!(!nothing.streams_valid(&[0, 2], &[1]));
    let too_many = Session {
        video_streams: Some((0..17).collect()),
        ..no_audio
    };
    assert!(!too_many.streams_valid(&(0..20).collect::<Vec<_>>(), &[]));
    let v = s.to_value();
    assert!(field(&v, 4).is_none() && field(&v, 5).is_none());
    assert_eq!(field(&v, 0xFE), Some(&Value::Unsigned(1)));
    assert_eq!(
        field(&v, 7),
        Some(&Value::Array(vec![
            Element::anonymous(Value::Unsigned(0)),
            Element::anonymous(Value::Unsigned(2))
        ]))
    );
}

// Each video stream's media section carries an RFC 8851 rid line with
// the stream's largest width and height, frame rate and bitrate.
// req: APP-11.4.4-003, APP-11.4.4-004
#[test]
fn rid_lines() {
    let s = VideoStream {
        id: 3,
        usage: usage::LIVE_VIEW,
        codec: video_codec::H264,
        min_frame_rate: 15,
        max_frame_rate: 30,
        min_resolution: Resolution::new(640, 360),
        max_resolution: Resolution::new(1920, 1080),
        min_bit_rate: 1_000_000,
        max_bit_rate: 4_000_000,
        key_frame_interval: 4000,
        watermark: None,
        osd: None,
        references: 0,
    };
    assert_eq!(
        rid_line(&s),
        "a=rid:3 send max-width=1920;max-height=1080;max-fps=30;max-br=4000000"
    );
}
