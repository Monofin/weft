//! No optimistic state on a device that follows its thing's reports, for
//! every application cluster the node serves: each command and each
//! write is checked and handed to the thing, and no attribute value, data
//! version or event changes before the thing reports.

mod support;

use std::collections::{BTreeMap, BTreeSet};

use support::NODE;
use support::wire::*;
use weft_im::engine::model::Endpoint;
use weft_im::model::cluster::Response;
use weft_im::model::types::{Constraint, DataType, Kind};
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::*;
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

/// What a client can see of the endpoint: every attribute's value, each
/// cluster's data version, and the last event number.
#[derive(Debug, PartialEq)]
struct Seen {
    values: BTreeMap<(u32, u32), Result<Value, Status>>,
    versions: BTreeMap<u32, u32>,
    last_event: Option<u64>,
}

fn setup(d: Device, name: &str) -> T {
    // TLS Client Management on the root node, which Push AV Stream
    // Transport needs.
    let mut cfg = weft_node::runtime::Config::new("eth0");
    cfg.root.tls = Some(Default::default());
    cfg.root.time_sync = Some(weft_node::clusters::time_synchronization::Config {
        time_sync_client: true,
        ..Default::default()
    });
    let mut w = World::configured(
        CommissioningFlow::Standard,
        cfg,
        weft_node::runtime::MemoryStore::default(),
        std::time::Instant::now(),
    );
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let (_, clusters) = w.node.device(d).unwrap_or_else(|e| panic!("{name}: {e:?}"));
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    // Network Commissioning off the root is on a Secondary Network
    // Interface (Core 11.9.8.1).
    if e.clusters.contains_key(&network_commissioning::ID) {
        e.device_types.push((0x0019, 1));
    }
    let now = w.now;
    let n = w
        .node
        .expose(b"thing", e, now)
        .unwrap_or_else(|e| panic!("{name}: {e:?}"));
    w.node.take_effects();
    T { w, a, c, n }
}

impl T {
    fn clusters(&self) -> Vec<u32> {
        self.w.node.engine.model.endpoints[&self.n]
            .clusters
            .keys()
            .copied()
            .collect()
    }

    fn instance(&self, cluster: u32) -> &weft_im::model::cluster::ClusterInstance {
        &self
            .w
            .node
            .engine
            .model
            .cluster(self.n, cluster)
            .unwrap()
            .instance
    }

    fn seen(&mut self) -> Seen {
        let (a, c, n) = (self.a, self.c, self.n);
        let mut values = BTreeMap::new();
        let mut versions = BTreeMap::new();
        for cl in self.clusters() {
            let attrs: Vec<u32> = self
                .instance(cl)
                .attributes
                .iter()
                .copied()
                .filter(|a| *a < 0xFFF8)
                .collect();
            versions.insert(cl, self.instance(cl).data_version);
            for at in attrs {
                values.insert((cl, at), self.w.read_unfiltered_at(a, c, n, cl, at));
            }
        }
        let last_event = self
            .w
            .node
            .engine
            .events
            .records()
            .filter(|r| r.endpoint == n)
            .map(|r| r.number)
            .max();
        Seen {
            values,
            versions,
            last_event,
        }
    }
}

// ----- values made from a type ----------------------------------------------

/// The bounds of a constraint, as far as a value can be picked from them.
fn bounds(c: &Constraint) -> (Option<i128>, Option<i128>) {
    match *c {
        Constraint::Exact(x) => (Some(x), Some(x)),
        Constraint::Range(x, y) => (Some(x), Some(y)),
        Constraint::Min(x) => (Some(x), None),
        Constraint::Max(y) => (None, Some(y)),
        Constraint::Union(cs) => cs.first().map_or((None, None), bounds),
        Constraint::All | Constraint::Desc => (None, None),
    }
}

/// A value of type `ty` for try `k`: 0 the lowest, 1 a small one, 2 a
/// larger one, 3 null where allowed.
fn make(ty: &DataType, k: usize) -> Value {
    if k == 3 && ty.nullable {
        return Value::Null;
    }
    let (lo, hi) = bounds(&ty.constraint);
    let pick = |min: i128, max: i128| -> i128 {
        let (lo, hi) = (lo.unwrap_or(min).max(min), hi.unwrap_or(max).min(max));
        let v = match k {
            0 => lo,
            1 => lo.max(1),
            _ => (lo.max(1) * 50).min(hi).max(lo),
        };
        v.min(hi)
    };
    match ty.kind {
        Kind::Bool => Value::Bool(k % 2 == 1),
        Kind::UInt(b) => {
            let max = if b >= 8 {
                i128::from(u64::MAX)
            } else {
                (1i128 << (8 * b)) - 1
            };
            Value::Unsigned(pick(0, max) as u64)
        }
        Kind::Int(b) => {
            let max = (1i128 << (8 * b - 1)) - 1;
            Value::Signed(pick(-max, max) as i64)
        }
        Kind::Single => Value::F32(k as f32),
        Kind::Double => Value::F64(k as f64),
        Kind::OctStr => {
            let len = match k {
                0 => lo.unwrap_or(0).max(0) as usize,
                1 => lo.unwrap_or(4).max(4) as usize,
                _ => lo.unwrap_or(16).max(16) as usize,
            };
            let len = hi.map_or(len, |h| len.min(h.max(0) as usize));
            Value::Bytes((0..len).map(|i| b'1' + (i % 9) as u8).collect())
        }
        Kind::String(_) => Value::Utf8(if k == 0 { String::new() } else { "a".into() }),
        Kind::Enum { values, .. } => {
            let v = match k {
                0 => values.first(),
                1 => values.get(1).or(values.first()),
                _ => values.last(),
            };
            Value::Unsigned(v.map_or(0, |e| e.value.into()))
        }
        Kind::Bitmap { bits, .. } => {
            let v = match k {
                0 => 0,
                1 => bits.first().map_or(0, |b| 1u64 << b.bit),
                _ => bits.last().map_or(0, |b| 1u64 << b.bit),
            };
            Value::Unsigned(v)
        }
        Kind::List(entry) => Value::Array(if k == 0 {
            Vec::new()
        } else {
            vec![Element::anonymous(make(entry, k))]
        }),
        Kind::Struct(s) => Value::Structure(
            s.fields
                .iter()
                .filter(|f| !(k == 3 && optional(f.conformance)))
                .map(|f| Element::new(Tag::Context(f.id as u8), make(f.ty, k)))
                .collect(),
        ),
    }
}

fn optional(conformance: &str) -> bool {
    !(conformance.is_empty() || conformance == "M")
}

/// The fields of a command for try `k`.
fn command_fields(fields: &[weft_im::model::types::Field], k: usize) -> Value {
    Value::Structure(
        fields
            .iter()
            .filter(|f| !(k == 3 && optional(f.conformance)))
            .filter(|f| f.id <= 0xFF)
            .map(|f| Element::new(Tag::Context(f.id as u8), make(f.ty, k)))
            .collect(),
    )
}

/// Values to write over `now`, other than it.
fn candidates(ty: &DataType, now: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    match now {
        Value::Unsigned(n) => {
            if *n > 0 {
                out.push(Value::Unsigned(n - 1));
            }
            out.push(Value::Unsigned(n + 1));
        }
        Value::Signed(n) => {
            out.push(Value::Signed(n - 1));
            out.push(Value::Signed(n + 1));
        }
        Value::Bool(b) => out.push(Value::Bool(!b)),
        _ => {}
    }
    out.extend((0..4).map(|k| make(ty, k)));
    out.retain(|v| v != now);
    out
}

// ----- the check ----------------------------------------------------------------

/// What one device's run handed to the thing.
#[derive(Default, Debug)]
struct Tally {
    commands: BTreeSet<(u32, u32)>,
    writes: BTreeSet<(u32, u32)>,
}

/// Runs a command and completes it, on whatever device: the command
/// handed to the thing is carried out.
fn run(t: &mut T, cl: u32, cd: &weft_im::model::cluster::CommandDef, fields: Value) {
    let (a, c, n) = (t.a, t.c, t.n);
    let response = match cd.response {
        Response::Command(r) => Some(r),
        _ => None,
    };
    let i = if cd.timed {
        t.w.start_invoke_timed_at(a, c, n, cl, cd.id, fields, response)
    } else {
        t.w.start_invoke_at(a, c, n, cl, cd.id, fields, response)
    };
    let now = t.w.now;
    for (_, h) in t.w.node.take_commands() {
        t.w.node.complete_command(h.ticket, Ok(()), now).unwrap();
    }
    t.w.events_of(a, i);
    t.w.node.take_effects();
}

/// The thing carries out the command on the following device `t`, and
/// reports what a device running the command itself (`twin`) shows
/// changed: the following device then shows the same. Every state a
/// command changes has a way for the thing to report it, or is the
/// node's to keep and shows once the thing completed the command.
fn carried_out(
    t: &mut T,
    twin: &mut T,
    cl: u32,
    cd: &weft_im::model::cluster::CommandDef,
    fields: &Value,
    name: &str,
) {
    let before = twin.seen();
    run(twin, cl, cd, fields.clone());
    let after = twin.seen();
    run(t, cl, cd, fields.clone());
    let changed: Vec<(u32, u32)> = after
        .values
        .iter()
        .filter(|(k, v)| before.values.get(k) != Some(v))
        .map(|(k, _)| *k)
        .collect();
    // Twice: a value worked out from others settles once they are in.
    for _ in 0..2 {
        let seen = t.seen();
        for k in &changed {
            if seen.values.get(k) == after.values.get(k) {
                continue;
            }
            if let Some(Ok(v)) = after.values.get(k) {
                let now = t.w.now;
                let _ =
                    t.w.node
                        .report_attribute(b"thing", k.0, k.1, v.clone(), now);
                t.w.pump();
            }
        }
    }
    t.w.node.take_effects();
    let seen = t.seen();
    let wrong: Vec<_> = changed
        .iter()
        .filter(|k| seen.values.get(k) != after.values.get(k))
        .map(|k| (k, seen.values.get(k), after.values.get(k)))
        .collect();
    assert!(
        wrong.is_empty(),
        "{name}: command {:#x} of cluster {cl:#06x}: no way to report {wrong:x?}",
        cd.id
    );
}

/// One try of a command on the following device `t`: if it goes to the
/// thing, nothing shows before the thing reports, nor after the thing
/// fails it, and the thing can then carry it out ([`carried_out`]). A
/// command the node serves alone runs on the twin too, to keep the two
/// alike.
fn try_command(
    t: &mut T,
    twin: &mut T,
    cl: u32,
    cd: &weft_im::model::cluster::CommandDef,
    fields: Value,
    label: &str,
    tally: &mut Tally,
) {
    let (a, c, n) = (t.a, t.c, t.n);
    let response = match cd.response {
        Response::Command(r) => Some(r),
        _ => None,
    };
    let before = t.seen();
    let i = if cd.timed {
        t.w.start_invoke_timed_at(a, c, n, cl, cd.id, fields.clone(), response)
    } else {
        t.w.start_invoke_at(a, c, n, cl, cd.id, fields.clone(), response)
    };
    let handed = t.w.node.take_commands();
    if handed.is_empty() {
        t.w.events_of(a, i);
        t.w.node.take_effects();
        run(twin, cl, cd, fields);
        return;
    }
    tally.commands.insert((cl, cd.id));
    assert_eq!(t.seen(), before, "{label}");
    let now = t.w.now;
    for (_, h) in handed {
        t.w.node
            .complete_command(h.ticket, Err(Status::FAILURE), now)
            .unwrap();
    }
    t.w.events_of(a, i);
    t.w.node.take_effects();
    let after = t.seen();
    assert_eq!(
        (after.values, after.versions),
        (before.values, before.versions),
        "failed: {label}"
    );
    carried_out(t, twin, cl, cd, &fields, label);
}

/// Commands with fields of their meaning, for clusters whose commands
/// the fields made from the definition do not reach.
fn extra(cluster: u32) -> Vec<(u32, Value)> {
    let st = |f: Vec<(u8, Value)>| {
        Value::Structure(
            f.into_iter()
                .map(|(t, v)| Element::new(Tag::Context(t), v))
                .collect(),
        )
    };
    let u = Value::Unsigned;
    match cluster {
        door_lock::ID => {
            use door_lock::{cmd, credential, data_operation};
            let cred = || st(vec![(0, u(credential::PIN.into())), (1, u(1))]);
            vec![
                (
                    cmd::SET_USER,
                    st(vec![
                        (0, u(data_operation::ADD.into())),
                        (1, u(1)),
                        (2, Value::Null),
                        (3, Value::Null),
                        (4, Value::Null),
                        (5, Value::Null),
                        (6, Value::Null),
                    ]),
                ),
                (
                    cmd::SET_CREDENTIAL,
                    st(vec![
                        (0, u(data_operation::ADD.into())),
                        (1, cred()),
                        (2, Value::Bytes(b"1234".to_vec())),
                        (3, u(1)),
                        (4, Value::Null),
                        (5, Value::Null),
                    ]),
                ),
                (
                    cmd::UNLOCK_DOOR,
                    st(vec![(0, Value::Bytes(b"1234".to_vec()))]),
                ),
                (cmd::CLEAR_CREDENTIAL, st(vec![(0, cred())])),
            ]
        }
        messages::ID => vec![
            (
                messages::cmd::PRESENT_MESSAGES_REQUEST,
                st(vec![
                    (0, Value::Bytes(vec![7; 16])),
                    (1, u(messages::priority::HIGH.into())),
                    (2, u(0)),
                    (3, Value::Null),
                    (4, Value::Null),
                    (5, Value::Utf8("Bin day".into())),
                    (6, Value::Array(Vec::new())),
                ]),
            ),
            (
                messages::cmd::CANCEL_MESSAGES_REQUEST,
                st(vec![(
                    0,
                    Value::Array(vec![Element::anonymous(Value::Bytes(vec![7; 16]))]),
                )]),
            ),
        ],
        camera_av_stream::ID => {
            use camera_av_stream::cmd;
            let res = |w: u64, h: u64| st(vec![(0, u(w)), (1, u(h))]);
            vec![
                (
                    cmd::VIDEO_STREAM_ALLOCATE,
                    st(vec![
                        (0, u(3)),
                        (1, u(0)),
                        (2, u(15)),
                        (3, u(30)),
                        (4, res(640, 360)),
                        (5, res(1920, 1080)),
                        (6, u(1_000_000)),
                        (7, u(4_000_000)),
                        (8, u(4000)),
                        (9, Value::Bool(false)),
                        (10, Value::Bool(true)),
                    ]),
                ),
                (
                    cmd::VIDEO_STREAM_MODIFY,
                    st(vec![(0, u(0)), (1, Value::Bool(true))]),
                ),
                (
                    cmd::AUDIO_STREAM_ALLOCATE,
                    st(vec![
                        (0, u(3)),
                        (1, u(0)),
                        (2, u(1)),
                        (3, u(48_000)),
                        (4, u(64_000)),
                        (5, u(16)),
                    ]),
                ),
                (
                    cmd::SNAPSHOT_STREAM_ALLOCATE,
                    st(vec![
                        (0, u(0)),
                        (1, u(5)),
                        (2, res(640, 360)),
                        (3, res(1920, 1080)),
                        (4, u(80)),
                        (5, Value::Bool(false)),
                        (6, Value::Bool(false)),
                    ]),
                ),
                (
                    cmd::CAPTURE_SNAPSHOT,
                    st(vec![(0, Value::Null), (1, res(640, 360))]),
                ),
                (cmd::AUDIO_STREAM_DEALLOCATE, st(vec![(0, u(0))])),
            ]
        }
        camera_av_settings::ID => {
            use camera_av_settings::cmd;
            let vp = st(vec![(0, u(0)), (1, u(0)), (2, u(960)), (3, u(540))]);
            vec![
                (
                    cmd::MPTZ_SAVE_PRESET,
                    st(vec![(1, Value::Utf8("Door".into()))]),
                ),
                (cmd::MPTZ_SET_POSITION, st(vec![(0, Value::Signed(20))])),
                (cmd::MPTZ_MOVE_TO_PRESET, st(vec![(0, u(1))])),
                (cmd::DPTZ_SET_VIEWPORT, st(vec![(0, u(0)), (1, vp)])),
                (
                    cmd::DPTZ_RELATIVE_MOVE,
                    st(vec![(0, u(0)), (1, Value::Signed(100))]),
                ),
            ]
        }
        zone_management::ID => {
            use zone_management::cmd;
            let vertex = |x: u64, y: u64| st(vec![(0, u(x)), (1, u(y))]);
            let square = Value::Array(
                [(0, 0), (10, 0), (10, 10), (0, 10)]
                    .into_iter()
                    .map(|(x, y)| Element::anonymous(vertex(x, y)))
                    .collect(),
            );
            vec![
                (
                    cmd::CREATE_TWO_D_CARTESIAN_ZONE,
                    st(vec![(
                        0,
                        st(vec![
                            (0, Value::Utf8("Gate".into())),
                            (1, u(0)),
                            (2, square),
                        ]),
                    )]),
                ),
                (
                    cmd::CREATE_OR_UPDATE_TRIGGER,
                    st(vec![(
                        0,
                        st(vec![
                            (0, u(0)),
                            (1, u(10)),
                            (2, u(5)),
                            (3, u(60)),
                            (4, u(0)),
                        ]),
                    )]),
                ),
                (cmd::REMOVE_TRIGGER, st(vec![(0, u(0))])),
            ]
        }
        fan_control::ID => vec![(
            fan_control::cmd::STEP,
            st(vec![
                (0, u(0)),
                (1, Value::Bool(true)),
                (2, Value::Bool(false)),
            ]),
        )],
        account_login::ID => {
            let id = || Value::Utf8("0123456789ABCDEF".into());
            vec![
                (account_login::cmd::GET_SETUP_PIN, st(vec![(0, id())])),
                (
                    account_login::cmd::LOGIN,
                    st(vec![
                        (0, id()),
                        (1, Value::Utf8("20202021".into())),
                        (2, u(0x1234)),
                    ]),
                ),
                (account_login::cmd::LOGOUT, st(vec![(0, u(0x1234))])),
            ]
        }
        channel::ID => vec![
            (
                channel::cmd::CHANGE_CHANNEL_BY_NUMBER,
                st(vec![(0, u(2)), (1, u(1))]),
            ),
            (
                channel::cmd::CHANGE_CHANNEL,
                st(vec![(0, Value::Utf8("two".into()))]),
            ),
            (
                channel::cmd::GET_PROGRAM_GUIDE,
                st(vec![(0, u(1_000)), (1, u(2_000))]),
            ),
        ],
        content_launcher::ID => vec![(
            content_launcher::cmd::LAUNCH_URL,
            st(vec![
                (0, Value::Utf8("https://example.com/film".into())),
                (1, Value::Utf8("Film".into())),
            ]),
        )],
        _ => Vec::new(),
    }
}

/// Runs every command and every writable attribute of every cluster of
/// the endpoint on a following device, and checks that nothing a client
/// sees changes before the thing reports.
fn check(d: fn() -> Device, name: &str) -> Tally {
    let mut t = setup(d().following_reports(), name);
    let mut twin = setup(d(), name);
    let mut tally = Tally::default();
    let (a, c, n) = (t.a, t.c, t.n);
    for cl in t.clusters() {
        let inst = t.instance(cl);
        let def = inst.def;
        let accepted = inst.accepted_commands.clone();
        for id in accepted {
            let Some(cd) = def.command(id) else { continue };
            for k in 0..4 {
                let fields = command_fields(cd.fields, k);
                let label = format!("{name}: command {id:#x} of cluster {cl:#06x}, try {k}");
                try_command(&mut t, &mut twin, cl, cd, fields, &label, &mut tally);
            }
        }
        for (id, fields) in extra(cl) {
            let Some(cd) = def.command(id) else { continue };
            let label = format!("{name}: command {id:#x} of cluster {cl:#06x}, {fields:?}");
            try_command(&mut t, &mut twin, cl, cd, fields, &label, &mut tally);
        }
        let writable: Vec<u32> = t.instance(cl).writable.iter().copied().collect();
        for at in writable {
            let ad = def.attribute(at).unwrap();
            if ad.timed {
                continue;
            }
            let Ok(now_v) = t.w.read_unfiltered_at(a, c, n, cl, at) else {
                continue;
            };
            for v in candidates(ad.ty, &now_v) {
                let before = t.seen();
                let st =
                    t.w.write(a, c, AttributePath::new(n, cl, at), v.clone())
                        .unwrap();
                let effects = t.w.node.take_effects();
                if st != [Status::SUCCESS] {
                    continue;
                }
                assert!(
                    effects.iter().any(|(_, e)| matches!(e,
                        Effect::Written { cluster, attribute, .. }
                            if *cluster == cl && *attribute == at)),
                    "{name}: write of {at:#x} of cluster {cl:#06x} not handed over"
                );
                tally.writes.insert((cl, at));
                assert_eq!(
                    t.seen(),
                    before,
                    "{name}: write of {at:#x} of cluster {cl:#06x} to {v:?}"
                );
                // The thing applies it: now it shows, with a new version.
                let now = t.w.now;
                t.w.node
                    .report_attribute(b"thing", cl, at, v.clone(), now)
                    .unwrap_or_else(|e| {
                        panic!("{name}: report of {at:#x} of cluster {cl:#06x}: {e:?}")
                    });
                t.w.pump();
                t.w.node.take_effects();
                let (ta, tc, tn) = (twin.a, twin.c, twin.n);
                twin.w
                    .write(ta, tc, AttributePath::new(tn, cl, at), v.clone())
                    .unwrap();
                twin.w.node.take_effects();
                // A cluster may hold a setting within what the thing can
                // do (a current within the circuit's capacity, say): the
                // value shows as the cluster takes it, and the data
                // version moves with it.
                let after = t.seen();
                let moved = after.versions[&cl] != before.versions[&cl];
                let differs = after
                    .values
                    .iter()
                    .any(|(k, v)| k.0 == cl && before.values.get(k) != Some(v));
                assert_eq!(
                    moved,
                    differs,
                    "{name}: report of {at:#x} of cluster {cl:#06x}: {:?}",
                    after.values.get(&(cl, at))
                );
                break;
            }
        }
    }
    tally
}

// ----- every part ------------------------------------------------------------

fn identify() -> identify::Config {
    identify::Config {
        identify_type: identify::IdentifyType::LightOutput,
        trigger_effect: true,
    }
}

type Case = (&'static [&'static str], fn() -> Device);

fn cases() -> Vec<Case> {
    vec![
        (&["AirQuality"], || {
            Device::new().with_air_quality(air_quality::Config::all())
        }),
        (&["Alarm"], || {
            Device::new()
                .with_dishwasher_alarm(alarm::Config::dishwasher())
                .with_refrigerator_alarm(alarm::Config::refrigerator())
        }),
        (&["BridgedCommissioning"], || {
            Device::new().with_bridged_commissioning(bridged_commissioning::Config { basic: true })
        }),
        (&["BooleanState", "BooleanStateConfiguration"], || {
            Device::new()
                .with_boolean_state(boolean_state::Config {
                    change_event: true,
                    state: false,
                })
                .with_boolean_state_configuration({
                    use boolean_state_configuration as bsc;
                    let mut c = bsc::Config::alarms(bsc::Trigger::StateValue(true), 0b11);
                    c.suppress = true;
                    c.sensitivity =
                        bsc::Config::sensitivity(bsc::Trigger::StateValue(true), 3, 1).sensitivity;
                    c
                })
        }),
        (&["Chime"], || {
            Device::new().with_chime(chime::Config::new(vec![
                chime::Sound {
                    id: 1,
                    name: "Ding Dong".into(),
                    duration_ms: Some(2000),
                },
                chime::Sound {
                    id: 2,
                    name: "Westminster".into(),
                    duration_ms: None,
                },
            ]))
        }),
        (&["ClosureControl"], || {
            Device::new().with_closure_control(closure_control::Config::new(
                closure_control::feature::PS | closure_control::feature::LT,
            ))
        }),
        (&["ClosureDimension"], || {
            use closure_dimension::{self as cd, feature as f};
            let mut c = cd::Config::new(f::PS | f::LT | f::UT | f::LM | f::SP | f::TR);
            c.resolution = 250;
            c.step_value = 500;
            c.unit_range = Some((0, 2400));
            c.limit_range = (500, 9500);
            c.translation_direction = cd::translation::UPWARD;
            c.latch_control_modes = closure_control::latch_control::REMOTE_LATCHING
                | closure_control::latch_control::REMOTE_UNLATCHING;
            Device::new().with_closure_dimension(c)
        }),
        (&["CameraAvStreams", "CameraAvSettings"], || {
            Device::new()
                .with_camera_av_stream_management(camera_av_stream::Config::full())
                .with_camera_av_settings(camera_av_settings::Config::full())
        }),
        (&["CommodityMetering"], || {
            Device::new().with_commodity_metering()
        }),
        (&["CommodityPriceCluster"], || {
            Device::new().with_commodity_price(commodity_price::Config::all(0))
        }),
        (&["CommodityTariff"], || {
            Device::new().with_commodity_tariff(commodity_tariff::Config {
                features: 0x3F,
                tariff: None,
            })
        }),
        (&["Concentration", "Measurement"], || {
            Device::new()
                .with_measurement(measurement::Config::new(
                    measurement::Measure::Temperature,
                    None,
                    None,
                ))
                .with_concentration(concentration::Config::levels(
                    concentration::substance::CARBON_DIOXIDE,
                    concentration::Levels::default(),
                ))
        }),
        (&["DeviceEnergy"], || {
            Device::new().with_device_energy(device_energy::Config {
                power_adjustment: true,
                reporting: Some(device_energy::Reporting::Power),
                start_time_adjustment: true,
                pausable: true,
                forecast_adjustment: true,
                constraint_based: true,
                ..device_energy::Config::new(device_energy::esa_type::EVSE, 0, 7_400_000)
            })
        }),
        (&["DoorLock"], || {
            Device::new().with_door_lock(door_lock::Config::full(door_lock::lock_type::DEAD_BOLT))
        }),
        (&["ElectricalEnergy", "ElectricalPower"], || {
            Device::new()
                .with_electrical_power(electrical_power::Config::ac(
                    &[(
                        accuracy::measurement_type::ACTIVE_POWER,
                        -4_000_000,
                        4_000_000,
                    )],
                    100,
                ))
                .with_electrical_energy(electrical_energy::Config::imported(1 << 40, 100))
        }),
        (&["ElectricalGridConditions"], || {
            Device::new().with_electrical_grid_conditions(electrical_grid_conditions::Config::all())
        }),
        (&["EnergyPreference"], || {
            use energy_preference::{Balance, EnergyBalance, LowPower, priority};
            Device::new().with_energy_preference(energy_preference::Config {
                energy_balance: Some(EnergyBalance {
                    balances: vec![Balance::new(0, "Comfort"), Balance::new(100, "Efficient")],
                    priorities: [priority::COMFORT, priority::EFFICIENCY],
                    current: 1,
                }),
                low_power: Some(LowPower {
                    sensitivities: vec![Balance::new(10, "Short"), Balance::new(90, "Long")],
                    current: 1,
                }),
            })
        }),
        (&["Evse"], || {
            Device::new().with_energy_evse(energy_evse::Config::full(32_000))
        }),
        (&["FanControl"], || {
            Device::new().with_fan_control(fan_control::Config::new(0))
        }),
        (
            &[
                "LaundryDryerControls",
                "LaundryWasherControls",
                "OperationalState",
            ],
            || {
                Device::new()
                    .with_operational_state(operational_state::Config::new())
                    .with_laundry_washer_controls(laundry_washer_controls::Config {
                        spin: Some(laundry_washer_controls::Spin {
                            speeds: vec!["Off".into(), "Fast".into()],
                            current: None,
                        }),
                        rinse: None,
                        interlock: None,
                    })
                    .with_laundry_dryer_controls(laundry_dryer_controls::Config {
                        supported: vec![laundry_dryer_controls::dryness::NORMAL],
                        selected: None,
                        interlock: None,
                    })
            },
        ),
        (&["LowPower", "WakeOnLan"], || {
            Device::new()
                .with_low_power()
                .with_wake_on_lan(wake_on_lan::Config {
                    mac_address: Some(wake_on_lan::Config::mac([1, 2, 3, 4, 5, 6])),
                    link_local_address: None,
                })
        }),
        (&["Messages"], || {
            Device::new().with_messages(messages::Config {
                confirmation: true,
                response: true,
                reply: true,
                protected: true,
                capacity: 8,
            })
        }),
        (
            &["AccountLogin", "ApplicationBasic", "ContentAppObserver"],
            || {
                use application_basic::{self as ab, Application};
                let mut basic = ab::Config::new("Films", "1.0", Application::new(0x1234, "films"));
                basic.vendor_name = Some("Studio".into());
                basic.vendor_id = Some(0xFFF1);
                basic.product_id = Some(0x8000);
                basic.allowed_vendors = vec![0xFFF1];
                Device::new()
                    .with_account_login(account_login::Config { logged_out: true })
                    .with_application_basic(basic)
                    .with_content_app_observer()
            },
        ),
        (&["ApplicationLauncher"], || {
            use application_basic::Application;
            Device::new().with_application_launcher(application_launcher::Config {
                catalogs: Some(vec![0, 0x1234]),
                current_app: Some(Some(application_launcher::ApplicationEp {
                    application: Application::new(0x1234, "films"),
                    endpoint: Some(3),
                })),
            })
        }),
        (&["AudioOutput", "MediaInput", "KeypadInput"], || {
            use audio_output::{OutputInfo, OutputType};
            use media_input::{InputInfo, input_type};
            let mut out = audio_output::Config::new(vec![
                OutputInfo::new(1, OutputType::Hdmi, "TV"),
                OutputInfo::new(2, OutputType::Optical, "Soundbar"),
            ]);
            out.name_updates = true;
            out.current = 1;
            Device::new()
                .with_audio_output(out)
                .with_media_input(media_input::Config {
                    name_updates: true,
                    inputs: vec![
                        InputInfo::new(1, input_type::HDMI, "HDMI 1"),
                        InputInfo::new(2, input_type::COAX, "Aerial"),
                    ],
                    current: 1,
                })
                .with_keypad_input(keypad_input::Config {
                    features: keypad_input::feature::NV
                        | keypad_input::feature::LK
                        | keypad_input::feature::NK,
                })
        }),
        (&["Channel"], || {
            use channel::{ChannelInfo, LineupInfo};
            let list = vec![
                ChannelInfo::number(1, 0).named("One"),
                ChannelInfo::number(2, 1).named("Two"),
                ChannelInfo::number(50, 0).named("a"),
            ];
            Device::new().with_channel(channel::Config {
                current: Some(Some(list[0].clone())),
                channels: Some(list),
                lineup: Some(Some(LineupInfo {
                    operator_name: "Cable".into(),
                    lineup_name: None,
                    postal_code: None,
                    lineup_info_type: 0,
                })),
                guide: true,
                record: true,
            })
        }),
        (&["Channel"], || {
            Device::new().with_channel(channel::Config {
                channels: None,
                lineup: Some(None),
                current: Some(None),
                guide: true,
                record: true,
            })
        }),
        (&["ContentLauncher"], || {
            Device::new().with_content_launcher(content_launcher::Config {
                content_search: true,
                url_playback: Some(content_launcher::UrlPlayback {
                    accept_header: vec!["video/mp4".into()],
                    protocols: content_launcher::protocols::DASH,
                }),
                advanced_seek: true,
                text_tracks: true,
                audio_tracks: true,
            })
        }),
        (&["MediaPlayback"], || {
            use media_playback::{Position, Track, feature as f, state};
            let mut c = media_playback::Config::new(f::AS | f::VS | f::TT | f::AT | f::AA);
            c.state = media_playback::PlaybackState {
                current: state::PLAYING,
                duration: Some(600_000),
                sampled: Some(Position {
                    updated_at: 0,
                    position: Some(60_000),
                }),
                speed: 1.0,
                seek_start: Some(0),
                seek_end: Some(600_000),
                active_audio: Some(Track::new("a1", "en")),
                audio_tracks: Some(vec![Track::new("a1", "en"), Track::new("a", "fr")]),
                active_text: None,
                text_tracks: Some(vec![Track::new("a", "en")]),
                ..Default::default()
            };
            Device::new().with_media_playback(c)
        }),
        (&["TargetNavigator"], || {
            use target_navigator::TargetInfo;
            Device::new().with_target_navigator(target_navigator::Config {
                targets: vec![TargetInfo::new(1, "Home"), TargetInfo::new(2, "Guide")],
                current: Some(1),
                target_updated: true,
            })
        }),
        (&["MeterIdentification"], || {
            Device::new().with_meter_identification(meter_identification::Config::all())
        }),
        (&["MicrowaveOvenControl"], || {
            Device::new()
                .with_operational_state(operational_state::Config::new())
                .with_microwave_oven_control(microwave_oven_control::Config::new(600))
        }),
        #[cfg(feature = "provisional")]
        (&["ContentControl"], || {
            use content_control::{BlockChannel, TimePeriod, TimeWindow, days};
            let mut c = content_control::Config::all("1234");
            c.enabled = true;
            c.block_channels = vec![BlockChannel {
                index: Some(0),
                ..BlockChannel::numbered(5, 1)
            }];
            c.block_applications = vec![content_control::AppInfo::new(0, "PruneVideo")];
            c.time_windows = vec![TimeWindow {
                index: Some(0),
                ..TimeWindow::new(days::MONDAY, vec![TimePeriod::new((20, 0), (22, 30))])
            }];
            Device::new().with_content_control(c)
        }),
        (&["ModeBase"], || {
            use mode_base::{ModeOption as M, refrigerator, tag};
            Device::new().with_mode(
                &mode_base::REFRIGERATOR,
                mode_base::Config::new(vec![
                    M::new("Normal", 0, &[tag::AUTO]),
                    M::new("Energy Save", 1, &[tag::LOW_ENERGY]),
                    M::new("Rapid Cool", 2, &[refrigerator::tag::RAPID_COOL]),
                ]),
            )
        }),
        (&["ModeSelect"], || {
            Device::new()
                .with_on_off(on_off::Config::default())
                .with_mode_select(mode_select::Config::new(
                    "Wash",
                    &["Normal", "Quick", "Delicate"],
                ))
        }),
        (&["Occupancy"], || {
            Device::new().with_occupancy(occupancy::Config {
                features: occupancy::feature::PIR,
                hold: Some(occupancy::HoldLimits {
                    min: 5,
                    max: 600,
                    default: 30,
                }),
                legacy: true,
                hold_by_node: true,
            })
        }),
        (&["OvenCavity", "TemperatureControl"], || {
            Device::new()
                .with_oven_cavity_operational_state(operational_state::Config::oven_cavity())
                .with_temperature_control(temperature_control::Config::number(5000, 25000, 18000))
        }),
        (&["Provider", "Requestor"], || {
            Device::new()
                .with_camera_av_stream_management(camera_av_stream::Config::full())
                .with_webrtc_provider(webrtc::ProviderConfig::new(4))
                .with_webrtc_requestor()
        }),
        (&["PushAv"], || {
            Device::new().with_push_av_stream_transport(push_av::Config::new(std::sync::Arc::new(
                |_, _| push_av::TlsEndpoint::Valid,
            )))
        }),
        (&["Pump"], || {
            use pump::Range;
            Device::new().with_pump(pump::Config {
                max_pressure: Some(1000),
                max_speed: Some(3000),
                max_flow: Some(120),
                const_pressure: Some(Range::new(-50, 900)),
                comp_pressure: Some(Range::new(100, 800)),
                const_speed: Some(Range::new(500, 2800)),
                const_flow: Some(Range::new(5, 110)),
                const_temp: Some(Range::new(-1000, 9000)),
                pump_status: true,
                speed: true,
                lifetime_running_hours: true,
                power: true,
                lifetime_energy_consumed: true,
                ..pump::Config::new(pump::feature::ALL)
            })
        }),
        (&["ResourceMonitoring"], || {
            Device::new().with_resource_monitoring(resource_monitoring::Config::all(
                resource_monitoring::Resource::HepaFilter,
                Vec::new(),
            ))
        }),
        (&["ServiceArea"], || {
            use service_area as sa;
            // Small area IDs, which the fields made from the definition
            // reach.
            let areas = (0..4)
                .map(|i| sa::Area::named(i, &format!("Room {i}")).on(i % 2))
                .collect();
            let mut c =
                sa::Config::all(vec![sa::Map::new(0, "Down"), sa::Map::new(1, "Up")], areas);
            c.operation = Some(operational_state::ID);
            Device::new()
                .with_operational_state(operational_state::Config::new())
                .with_service_area(c)
        }),
        (&["SmokeCoAlarm"], || {
            Device::new().with_smoke_co_alarm(smoke_co_alarm::Config::all())
        }),
        (&["Soil"], || {
            Device::new().with_soil_measurement(soil::Config {
                min: 0,
                max: 100,
                percent_max: 100,
                measured: true,
            })
        }),
        (&["Switch"], || {
            Device::new().with_switch(switch::Config::latching(3))
        }),
        (&["UiConfiguration"], || {
            Device::new()
                .with_thermostat(thermostat::Config::heat_cool())
                .with_ui_configuration(ui_configuration::Config::default())
        }),
        (
            &[
                "ThreadBorderRouter",
                "ThreadNetworkDirectory",
                "ThreadNetworkDiagnostics",
                "WifiNetworkManagement",
            ],
            || {
                Device::new()
                    .with_thread_border_router_management(thread_border_router::Config {
                        pan_change: true,
                        border_router_name: "Router._meshcop._udp".into(),
                        border_agent_id: [0xA5; 16],
                        thread_version: 4,
                        interface_enabled: false,
                        active_dataset: None,
                        pending_dataset: None,
                    })
                    .with_thread_network_directory(thread_network_directory::Config {
                        table_size: 32,
                        prefer_first: false,
                    })
                    .with_thread_network_diagnostics(thread_network_diagnostics::Config::full())
                    .with_wifi_network_management(wifi_network_management::Config {
                        network: Some(wifi_network_management::Network {
                            ssid: b"home-net".to_vec(),
                            passphrase: b"correct horse".to_vec(),
                        }),
                        surrogate_start: 1,
                    })
            },
        ),
        (&["NetworkCommissioning"], || {
            Device::new().with_network_commissioning(network_commissioning::Config::thread(0x0F, 4))
        }),
        (&["Valve"], || {
            Device::new().with_valve(valve::Config::with_level(1))
        }),
        (&["VendorPart"], || {
            Device::new().with_vendor_cluster(&vendor::VendorCluster {
                id: 0xFFF1_FC00,
                name: "Gadget".into(),
                revision: 1,
                features: Vec::new(),
                feature_map: 0,
                elements: vendor::VendorElements {
                    attributes: vec![
                        vendor::VendorAttribute::writable(
                            0,
                            "Sensitivity",
                            vendor::VendorType::of(vendor::VendorKind::UInt(1)),
                        )
                        .value(Value::Unsigned(5)),
                    ],
                    commands: vec![vendor::VendorCommand::new(0, "Reset", vec![])],
                    responses: Vec::new(),
                    events: Vec::new(),
                },
            })
        }),
        (&["WaterHeater"], || {
            Device::new()
                .with_thermostat(thermostat::Config::heating())
                .with_water_heater(water_heater::Config::new(1))
        }),
        (&["WindowCovering"], || {
            Device::new().with_window_covering(window_covering::Config::lift())
        }),
        (&["ZoneManagement"], || {
            use zone_management as zm;
            let doorstep = zm::Zone::new(
                zm::zone_use::MOTION,
                &[(100, 600), (500, 600), (500, 1000), (100, 1000)],
            );
            let mut c = zm::Config::all(zm::Vertex { x: 1919, y: 1079 }, vec![doorstep], 5);
            c.per_zone_sensitivity = false;
            Device::new().with_zone_management(c)
        }),
        // The clusters of a light and a thermostat, which are the
        // device's own rather than parts.
        (&[], || {
            Device::new()
                .with_identify(identify())
                .with_on_off(on_off::Config::default())
                .with_level(level::Config::light())
                .with_color(color::Config::extended_color())
                .with_groups(true)
                .with_scenes(scenes::Config::default())
        }),
        (&[], || {
            Device::new().with_thermostat(thermostat::Config::heat_cool())
        }),
    ]
}

/// The parts built only with the `provisional` cargo feature, by the
/// name of their type: defined in the sources either way.
const PROVISIONAL_PARTS: &[&str] = &["AmbientContextSensing", "TemperatureAlarm"];

/// The cases of [`PROVISIONAL_PARTS`], with the feature.
fn provisional_cases() -> Vec<Case> {
    #[cfg(feature = "provisional")]
    {
        vec![
            (&["AmbientContextSensing"], || {
                use ambient_context_sensing as acs;
                let mut c = acs::Config::new(vec![
                    acs::tag(acs::namespace::IDENTIFIED_HUMAN_ACTIVITY, 1),
                    acs::tag(acs::namespace::IDENTIFIED_OBJECT, 0),
                ]);
                c.features |= acs::feature::OC | acs::feature::PRED;
                c.object_count = true;
                c.object_count_config = Some(acs::ObjectCountConfig {
                    counting_object: acs::tag(acs::namespace::IDENTIFIED_OBJECT, 0),
                    threshold: 2,
                });
                Device::new().with_ambient_context_sensing(c)
            }),
            (&["TemperatureAlarm"], || {
                use temperature_alarm as ta;
                Device::new()
                    .with_measurement(measurement::Config::new(
                        measurement::Measure::Temperature,
                        None,
                        None,
                    ))
                    .with_temperature_alarm(ta::Config::new(ta::Thresholds {
                        critical_over: Some(1000),
                        major_over: Some(800),
                        minor_over: Some(600),
                        minor_under: Some(200),
                        major_under: Some(0),
                        critical_under: Some(-2000),
                    }))
            }),
        ]
    }
    #[cfg(not(feature = "provisional"))]
    {
        Vec::new()
    }
}

/// The application clusters kept as parts, by the name of their type, as
/// the sources define them.
fn part_types() -> BTreeSet<String> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src/app");
    let mut out = BTreeSet::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let text = std::fs::read_to_string(e.unwrap().path()).unwrap();
        // A provisional cluster is built only with the feature.
        if !cfg!(feature = "provisional") && text.contains("#![cfg(feature = \"provisional\")]") {
            continue;
        }
        // A part defined only for a module's own tests is not served.
        let text = text.split("#[cfg(test)]").next().unwrap_or("");
        for line in text.lines() {
            if let Some(rest) = line.trim().strip_prefix("impl Part for ") {
                out.insert(rest.trim_end_matches(" {").to_string());
            }
        }
    }
    out
}

// Every application cluster a following device can carry, each command
// (with fields made from its definition, several tries) and each
// writable attribute: what goes to the thing changes no attribute value,
// data version or event before the thing reports, nor after the thing
// fails it; a write is answered SUCCESS without a data change, and its
// value shows, with a new data version, once the thing reports it. A
// cluster added to the sources and not listed here fails the test.
// req: CORE-9.12.4.1-001, CORE-9.12.4.2-001, CORE-9.12.4.2-002, CORE-7.10.3-004, CORE-8.7.3.3-005
#[test]
fn nothing_changes_before_the_thing_reports() {
    let mut all = cases();
    all.extend(provisional_cases());
    let mut listed: BTreeSet<String> = all
        .iter()
        .flat_map(|(names, _)| names.iter().map(|s| s.to_string()))
        .collect();
    listed.extend(PROVISIONAL_PARTS.iter().map(|s| s.to_string()));
    let defined = part_types();
    let missing: Vec<_> = defined.difference(&listed).collect();
    assert!(missing.is_empty(), "parts not checked: {missing:?}");
    let mut commands = 0;
    let mut writes = 0;
    for (names, d) in all {
        let tally = check(d, &format!("{names:?}"));
        commands += tally.commands.len();
        writes += tally.writes.len();
    }
    // The tries reach a good part of the commands and settings.
    assert!(commands > 60, "{commands} commands handed over");
    assert!(writes > 40, "{writes} writes handed over");
}

// A write on a following device is answered after its checks, SUCCESS or
// the error, and changes no data: no new data version, no report to a
// subscriber. The thing's report of the value it applied is the change,
// reported as any other; a report of the same value again is none.
// req: CORE-8.7.3.3-003, CORE-8.7.3.3-005, CORE-7.10.3-004, CORE-9.12.4.2-001
#[test]
fn a_write_changes_the_data_when_the_thing_applies_it() {
    let mut t = setup(
        Device::new()
            .with_fan_control(fan_control::Config::new(0))
            .following_reports(),
        "fan",
    );
    let (a, c, n) = (t.a, t.c, t.n);
    let at = fan_control::attr::PERCENT_SETTING;
    let path = AttributePath::new(n, fan_control::ID, at);
    t.w.subscribe_attributes(a, c, vec![path], 60).unwrap();
    t.w.take_attribute_reports(a);
    let was = t.w.read_at(a, c, n, fan_control::ID, at).unwrap();
    let version = t.instance(fan_control::ID).data_version;
    assert_eq!(
        t.w.write(a, c, path, Value::Unsigned(40)).unwrap(),
        vec![Status::SUCCESS]
    );
    assert_eq!(
        t.w.write(a, c, path, Value::Unsigned(101)).unwrap(),
        vec![Status::CONSTRAINT_ERROR]
    );
    // The thing hears of the setting, and of how to run the fan by it.
    let effects = t.w.node.take_effects();
    assert!(effects.contains(&(
        n,
        Effect::Written {
            cluster: fan_control::ID,
            attribute: at,
            value: Value::Unsigned(40)
        }
    )));
    t.w.advance(std::time::Duration::from_secs(1));
    assert!(t.w.take_attribute_reports(a).iter().all(|r| r.is_empty()));
    assert_eq!(t.w.read_at(a, c, n, fan_control::ID, at), Ok(was));
    assert_eq!(t.instance(fan_control::ID).data_version, version);
    // The thing took 40.
    let now = t.w.now;
    t.w.node
        .report_attribute(b"thing", fan_control::ID, at, Value::Unsigned(40), now)
        .unwrap();
    t.w.advance(std::time::Duration::from_secs(1));
    let reports = t.w.take_attribute_reports(a);
    assert!(
        reports
            .iter()
            .flatten()
            .any(|(p, v)| p.attribute == Some(at) && *v == Value::Unsigned(40))
    );
    assert!(t.w.node.take_effects().is_empty());
    let version = t.instance(fan_control::ID).data_version;
    let now = t.w.now;
    t.w.node
        .report_attribute(b"thing", fan_control::ID, at, Value::Unsigned(40), now)
        .unwrap();
    assert_eq!(t.instance(fan_control::ID).data_version, version);
}

// What the node keeps of a command itself changes once the thing has
// carried the command out, not before, and not for a command the thing
// fails: Identify counts IdentifyTime down only after the thing started
// identifying.
// req: CORE-9.12.4.1-001, APP-1.2.6.1.1-001
#[test]
fn kept_data_changes_when_the_thing_completes() {
    let mut t = setup(
        Device::new().with_identify(identify()).following_reports(),
        "identify",
    );
    let (a, c, n) = (t.a, t.c, t.n);
    let time = |t: &mut T| t.w.read_at(a, c, n, identify::ID, 0).unwrap();
    let run = |t: &mut T, ok: bool| {
        let i = t.w.start_invoke_at(
            a,
            c,
            n,
            identify::ID,
            0,
            Value::Structure(vec![Element::new(Tag::Context(0), Value::Unsigned(30))]),
            None,
        );
        let cmds = t.w.node.take_commands();
        assert_eq!(cmds.len(), 1);
        assert_eq!(time(t), Value::Unsigned(0));
        let now = t.w.now;
        let outcome = if ok { Ok(()) } else { Err(Status::FAILURE) };
        t.w.node
            .complete_command(cmds[0].1.ticket, outcome, now)
            .unwrap();
        t.w.events_of(a, i);
    };
    run(&mut t, false);
    assert_eq!(time(&mut t), Value::Unsigned(0));
    run(&mut t, true);
    assert_eq!(time(&mut t), Value::Unsigned(30));
    t.w.advance(std::time::Duration::from_secs(10));
    assert_eq!(time(&mut t), Value::Unsigned(20));
}

// A list written in chunks (a REPLACE, then ADDs) on a following device:
// each ADD is handed to the thing as the list the earlier chunks asked
// for, not added to the list still shown, and the list shows once the
// thing echoes it. An ADD after every write is echoed adds to the list
// shown.
// req: CORE-8.9.2.8-006, CORE-8.9.2.8-009, CORE-9.12.4.1-001, CORE-7.10.3-004
#[test]
fn a_list_written_in_chunks_reaches_the_thing_whole() {
    use vendor::*;
    const CL: u32 = 0xFFF1_FC00;
    let items = VendorAttribute::writable(
        0,
        "Items",
        VendorType::of(VendorKind::List(Box::new(VendorType::of(
            VendorKind::UInt(1),
        )))),
    )
    .value(Value::Array(vec![Element::anonymous(Value::Unsigned(9))]));
    let cl = VendorCluster {
        id: CL,
        name: "Gadget".into(),
        revision: 1,
        features: Vec::new(),
        feature_map: 0,
        elements: VendorElements {
            attributes: vec![items],
            ..Default::default()
        },
    };
    let mut t = setup(
        Device::new().with_vendor_cluster(&cl).following_reports(),
        "vendor",
    );
    let (a, c, n) = (t.a, t.c, t.n);
    let list = |v: &[u64]| {
        Value::Array(
            v.iter()
                .map(|n| Element::anonymous(Value::Unsigned(*n)))
                .collect(),
        )
    };
    let path = AttributePath::new(n, CL, 0);
    let add = AttributePath {
        list_append: true,
        ..path
    };
    let written = |t: &mut T| -> Vec<Value> {
        t.w.node
            .take_effects()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Effect::Written {
                    cluster: CL,
                    attribute: 0,
                    value,
                } => Some(value),
                _ => None,
            })
            .collect()
    };
    let version = t.instance(CL).data_version;
    assert_eq!(
        t.w.write(a, c, path, list(&[1])).unwrap(),
        [Status::SUCCESS]
    );
    assert_eq!(
        t.w.write(a, c, add, Value::Unsigned(2)).unwrap(),
        [Status::SUCCESS]
    );
    assert_eq!(
        t.w.write(a, c, add, Value::Unsigned(3)).unwrap(),
        [Status::SUCCESS]
    );
    assert_eq!(
        written(&mut t),
        [list(&[1]), list(&[1, 2]), list(&[1, 2, 3])]
    );
    assert_eq!(t.w.read_at(a, c, n, CL, 0), Ok(list(&[9])));
    assert_eq!(t.instance(CL).data_version, version);
    // The thing echoes the first two; one more chunk comes between.
    let now = t.w.now;
    for v in [list(&[1]), list(&[1, 2])] {
        t.w.node.report_attribute(b"thing", CL, 0, v, now).unwrap();
    }
    assert_eq!(
        t.w.write(a, c, add, Value::Unsigned(4)).unwrap(),
        [Status::SUCCESS]
    );
    assert_eq!(written(&mut t), [list(&[1, 2, 3, 4])]);
    for v in [list(&[1, 2, 3]), list(&[1, 2, 3, 4])] {
        t.w.node.report_attribute(b"thing", CL, 0, v, now).unwrap();
    }
    assert_eq!(t.w.read_at(a, c, n, CL, 0), Ok(list(&[1, 2, 3, 4])));
    // Every write echoed: an ADD adds to the list shown.
    assert_eq!(
        t.w.write(a, c, add, Value::Unsigned(5)).unwrap(),
        [Status::SUCCESS]
    );
    assert_eq!(written(&mut t), [list(&[1, 2, 3, 4, 5])]);
    assert_eq!(t.w.read_at(a, c, n, CL, 0), Ok(list(&[1, 2, 3, 4])));
}

// A following lock's SetCredential that creates a user answers with the
// user it really created when the thing completes it: here another
// client took the free user index while the thing was acting.
// req: APP-5.2.10.10.5-141, APP-5.2.10.10.5-143, CORE-9.12.4.1-001
#[test]
fn a_kept_command_answers_with_what_it_kept() {
    use door_lock::{cmd, credential, data_operation};
    let mut cfg = door_lock::Config::new(door_lock::lock_type::DEAD_BOLT);
    let mut p = door_lock::Pin::new(5);
    p.over_the_air = true;
    cfg.pin = Some(p);
    cfg.users = Some(door_lock::Users::new(4, 2));
    let mut t = setup(
        Device::new().with_door_lock(cfg).following_reports(),
        "lock",
    );
    let (a, c, n) = (t.a, t.c, t.n);
    let st = |f: Vec<(u8, Value)>| {
        Value::Structure(
            f.into_iter()
                .map(|(t, v)| Element::new(Tag::Context(t), v))
                .collect(),
        )
    };
    let u = Value::Unsigned;
    let cred = || st(vec![(0, u(credential::PIN.into())), (1, u(1))]);
    let i = t.w.start_invoke_timed_at(
        a,
        c,
        n,
        door_lock::ID,
        cmd::SET_CREDENTIAL,
        st(vec![
            (0, u(data_operation::ADD.into())),
            (1, cred()),
            (2, Value::Bytes(b"1234".to_vec())),
            (3, Value::Null),
            (4, Value::Null),
            (5, Value::Null),
        ]),
        Some(cmd::SET_CREDENTIAL_RESPONSE),
    );
    let handed = t.w.node.take_commands();
    assert_eq!(handed.len(), 1);
    // Meanwhile user 1 is set up by another request.
    let r =
        t.w.invoke_timed_at(
            a,
            c,
            n,
            door_lock::ID,
            cmd::SET_USER,
            st(vec![
                (0, u(data_operation::ADD.into())),
                (1, u(1)),
                (2, Value::Null),
                (3, Value::Null),
                (4, Value::Null),
                (5, Value::Null),
                (6, Value::Null),
            ]),
            None,
        )
        .unwrap();
    assert_eq!(support::status(&r).status, Status::SUCCESS);
    let now = t.w.now;
    t.w.node
        .complete_command(handed[0].1.ticket, Ok(()), now)
        .unwrap();
    let r =
        t.w.events_of(a, i)
            .into_iter()
            .find_map(|e| match e {
                weft_im::engine::client::ClientEvent::InvokeResponse(_, r) => Some(r),
                _ => None,
            })
            .unwrap();
    let (_, f) = support::response(&r).unwrap();
    let field = |v: &Value, tag: u8| match v {
        Value::Structure(f) => f
            .iter()
            .find(|e| e.tag == Tag::Context(tag))
            .map(|e| e.value.clone())
            .unwrap(),
        _ => panic!("{v:?}"),
    };
    assert_eq!(field(&f, 0), u(0));
    // The credential is user 2's, and the answer says so.
    let s =
        t.w.invoke_timed_at(
            a,
            c,
            n,
            door_lock::ID,
            cmd::GET_CREDENTIAL_STATUS,
            st(vec![(0, cred())]),
            Some(cmd::GET_CREDENTIAL_STATUS_RESPONSE),
        )
        .unwrap();
    let (_, s) = support::response(&s).unwrap();
    assert_eq!(field(&s, 0), Value::Bool(true));
    assert_eq!(field(&s, 1), u(2));
    assert_eq!(field(&f, 1), u(2));
}

// Every attribute of every application cluster, and of the root node
// endpoint, as a controller reads it: each integer is the TLV element type
// its declared type takes, signed for an int type and unsigned for uint,
// enum and bitmap types, whatever its sign (Core A.7, A.11.1). Strict
// readers refuse the other kind, as radiator valves refused positive
// temperatures sent unsigned.
// req: APP-2.3.4.1-001, APP-2.4.5.1-001
#[test]
fn every_value_read_has_its_declared_integer_type() {
    let mut all = cases();
    all.extend(provisional_cases());
    let mut checked = 0;
    let mut root_done = false;
    for (names, d) in all {
        let mut t = setup(d(), &format!("{names:?}"));
        let mut endpoints = vec![t.n];
        if !root_done {
            endpoints.push(0);
            root_done = true;
        }
        for ep in endpoints {
            let clusters: Vec<u32> = t.w.node.engine.model.endpoints[&ep]
                .clusters
                .keys()
                .copied()
                .collect();
            for cl in clusters {
                let inst = &t.w.node.engine.model.cluster(ep, cl).unwrap().instance;
                let def = inst.def;
                let attrs: Vec<u32> = inst.attributes.to_vec();
                for at in attrs {
                    let Some(ad) = def.attribute(at) else {
                        continue;
                    };
                    let (a, c) = (t.a, t.c);
                    let Ok(v) = t.w.read_unfiltered_at(a, c, ep, cl, at) else {
                        continue;
                    };
                    if let Err(e) = ad.ty.integer_kinds(&v) {
                        panic!("{names:?} {ep}/{cl:#06x}/{}: {e}: {v:?}", ad.name);
                    }
                    checked += 1;
                }
            }
        }
    }
    assert!(checked > 500, "{checked} values checked");
}
