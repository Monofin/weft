//! Application cluster client helpers: against weft-node where the
//! helper talks to a server, and on their own where they only read or
//! build values.

#[path = "../../weft-node/tests/support/mod.rs"]
mod support;

use std::time::{Duration, Instant};

use support::NODE;
use support::wire::*;
use weft_controller::acl::{Entry, Target, privilege};
use weft_controller::app::*;
use weft_controller::im::{AttributeCache, entries, field, field_u64, fields};
use weft_im::engine::client::{ClientEvent, Command};
use weft_im::engine::model::Endpoint;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::Device;
use weft_node::app::camera::Activity;
use weft_node::app::occupancy as oc;
use weft_node::app::smoke_co_alarm as smoke;
use weft_node::app::thread_dataset::{encode, tlv};
use weft_node::app::thread_network_directory as tnd;
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Value};

fn world(d: Device) -> (World, usize, SessionHandle, u16) {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"thing", e, now).unwrap();
    (w, a, c, n)
}

fn invoke_ok(w: &mut World, a: usize, c: SessionHandle, cmd: Command, timed: bool) -> bool {
    let t = timed.then_some(2000);
    w.invoke_commands(a, c, vec![cmd], t).iter().any(|e| {
        matches!(e, ClientEvent::InvokeResponse(_, InvokeResponse::Status(s)) if s.status.status == Status::SUCCESS)
    })
}

fn write_ok(w: &mut World, a: usize, c: SessionHandle, d: AttributeData) -> bool {
    w.write_items(a, c, vec![d], None).iter().any(|e| {
        matches!(e, ClientEvent::WriteStatuses(_, s) if s.iter().all(|x| x.status.status == Status::SUCCESS))
    })
}

fn dataset(xpan: [u8; 8]) -> Vec<u8> {
    encode(&[
        (tlv::ACTIVE_TIMESTAMP, &1u64.to_be_bytes()),
        (tlv::CHANNEL, &[0, 0, 15]),
        (tlv::CHANNEL_MASK, &[0, 4, 0x07, 0xFF, 0xF8, 0x00]),
        (tlv::EXTENDED_PAN_ID, &xpan),
        (tlv::NETWORK_KEY, &[0x11; 16]),
        (tlv::MESH_LOCAL_PREFIX, &[0xFD, 0, 0, 0, 0, 0, 0, 0]),
        (tlv::NETWORK_NAME, b"Home"),
        (tlv::PAN_ID, &[0x12, 0x34]),
        (tlv::PSKC, &[0x22; 16]),
        (tlv::SECURITY_POLICY, &[0x02, 0xA0, 0xF7, 0xF8]),
    ])
}

fn unsigned(v: u64) -> Value {
    Value::Unsigned(v)
}

// A fabric only deals with directories on endpoints whose device type
// allows them, adds networks only with the user's agreement and when they
// are reachable, takes networks from directories and border routers, puts
// a Network Infrastructure Manager's preference first, and changes a set
// preference only with consent: against the node's directory.
// req: APP-10.4.5.1-004, APP-10.4.7-001, APP-10.4.7-002, APP-10.4.7-003, APP-10.4.7-004, APP-10.4.7-005
#[test]
fn thread_network_directory() {
    let d = Device::new().with_thread_network_directory(tnd::Config {
        table_size: 10,
        prefer_first: false,
    });
    let (mut w, a, c, n) = world(d);
    let (x1, x2) = ([1u8; 8], [2u8; 8]);

    assert!(directory_allowed(&[NETWORK_INFRASTRUCTURE_MANAGER]));
    assert!(directory_allowed(&[0x0100, THREAD_BORDER_ROUTER]));
    assert!(!directory_allowed(&[0x0100]));

    assert_eq!(
        contribute(n, &dataset(x1), false, true).unwrap_err(),
        DirectoryError::NeedsConsent
    );
    assert_eq!(
        contribute(n, &dataset(x1), true, false).unwrap_err(),
        DirectoryError::Unreachable
    );
    for x in [x1, x2] {
        let cmd = contribute(n, &dataset(x), true, true).unwrap();
        assert!(invoke_ok(&mut w, a, c, cmd, true));
    }
    let nets = w
        .read_at(a, c, n, tnd::ID, tnd::attr::THREAD_NETWORKS)
        .unwrap();
    let xpans: Vec<u64> = entries(&nets)
        .iter()
        .filter_map(|e| match field(&e.value, 0) {
            Some(Value::Bytes(b)) => Some(u64::from_be_bytes(b[..].try_into().ok()?)),
            _ => None,
        })
        .collect();
    let (p1, p2) = (u64::from_be_bytes(x1), u64::from_be_bytes(x2));
    assert_eq!(xpans, vec![p1, p2]);

    // Unset, then set without asking; changing it then needs consent.
    assert!(write_ok(
        &mut w,
        a,
        c,
        set_preferred(n, None, Some(p1), false).unwrap()
    ));
    let cur = w
        .read_at(a, c, n, tnd::ID, tnd::attr::PREFERRED_EXTENDED_PAN_ID)
        .unwrap();
    assert_eq!(cur, Value::Bytes(x1.to_vec()));
    assert_eq!(
        set_preferred(n, Some(p1), Some(p2), false).unwrap_err(),
        DirectoryError::NeedsConsent
    );
    assert!(write_ok(
        &mut w,
        a,
        c,
        set_preferred(n, Some(p1), Some(p2), true).unwrap()
    ));
    let cur = w
        .read_at(a, c, n, tnd::ID, tnd::attr::PREFERRED_EXTENDED_PAN_ID)
        .unwrap();
    assert_eq!(cur, Value::Bytes(x2.to_vec()));

    let dirs = [
        Directory {
            device_types: vec![THREAD_BORDER_ROUTER],
            preferred: Some(p1),
            networks: vec![p1, p2],
        },
        Directory {
            device_types: vec![0x0100],
            preferred: Some(9),
            networks: vec![9],
        },
        Directory {
            device_types: vec![NETWORK_INFRASTRUCTURE_MANAGER],
            preferred: Some(p2),
            networks: vec![p2],
        },
    ];
    assert_eq!(available_networks(&dirs, &[7, p1]), vec![p1, p2, 7]);
    assert_eq!(preferred_network(&dirs), Some(p2));
    assert_eq!(preferred_network(&dirs[..2]), Some(p1));
}

// Every condition attribute is read beside ExpressedState; HoldTime goes
// back to the server's own default; the sensing technologies come from
// the FeatureMap: against the node's alarm and sensor.
// req: APP-2.11.6.1-005, APP-2.7.5.1.1-007, APP-2.7.1.1-003
#[test]
fn alarm_and_occupancy_readings() {
    let mut sc = smoke::Config::new(true, true);
    sc.device_muted = true;
    sc.interconnect_smoke = true;
    sc.interconnect_co = true;
    sc.contamination = true;
    let d = Device::new().with_smoke_co_alarm(sc);
    let (mut w, a, c, n) = world(d);
    let paths = alarm_paths(n);
    let reports = w.read_paths(a, c, paths.clone());
    let mut cache = AttributeCache::new();
    cache.apply(&reports);
    for p in &paths {
        assert!(
            cache.get(n, smoke::ID, p.attribute.unwrap()).is_some(),
            "{p:?}"
        );
    }

    let d = Device::new().with_occupancy(oc::Config {
        features: oc::feature::PIR,
        hold: Some(oc::HoldLimits {
            min: 1,
            max: 300,
            default: 30,
        }),
        legacy: false,
        hold_by_node: false,
    });
    let (mut w, a, c, n) = world(d);
    let hold = occupancy::HOLD_TIME;
    assert!(write_ok(
        &mut w,
        a,
        c,
        AttributeData {
            data_version: None,
            path: AttributePath::new(n, occupancy::ID, hold),
            data: unsigned(120),
        }
    ));
    let limits = w
        .read_at(a, c, n, occupancy::ID, occupancy::HOLD_TIME_LIMITS)
        .unwrap();
    assert!(write_ok(&mut w, a, c, reset_hold_time(n, &limits).unwrap()));
    assert_eq!(
        w.read_at(a, c, n, occupancy::ID, hold).unwrap(),
        unsigned(30)
    );

    let rev = w.read_at(a, c, n, occupancy::ID, 0xFFFD).unwrap();
    let fm = w.read_at(a, c, n, occupancy::ID, 0xFFFC).unwrap();
    let (Value::Unsigned(rev), Value::Unsigned(fm)) = (rev, fm) else {
        panic!()
    };
    assert!(rev >= 5);
    // The legacy bitmap is not looked at.
    assert_eq!(
        sensing(rev as u16, fm as u32, Some(0b110)),
        oc::feature::PIR
    );
    // An old server's bitmap: PIR and Ultrasonic.
    assert_eq!(sensing(4, 0, Some(0b011)), 0b110);
}

// Countdowns run on the client's own clock from the last value seen, in
// the attribute's unit; null stops them.
// req: APP-1.2.5.1-007, APP-1.6.6.3-004, APP-1.14.5.3-004, APP-3.2.7.4-004, APP-4.6.7.4-004, APP-5.4.7.1-004
#[test]
fn countdowns_run_locally() {
    let t0 = Instant::now();
    let mut s = Countdown::new(Tick::Seconds);
    assert_eq!(s.remaining(t0), None);
    s.observe(&unsigned(10), t0);
    let t = t0 + Duration::from_millis(3500);
    assert_eq!(s.remaining(t), Some(Duration::from_millis(6500)));
    assert_eq!(s.remaining_ticks(t), Some(7));
    assert_eq!(s.remaining_ticks(t0 + Duration::from_secs(20)), Some(0));
    s.observe(&Value::Null, t);
    assert_eq!(s.remaining(t), None);

    let mut l = Countdown::new(Tick::Tenths);
    l.observe(&unsigned(25), t0);
    let t = t0 + Duration::from_millis(1000);
    assert_eq!(l.remaining(t), Some(Duration::from_millis(1500)));
    assert_eq!(l.remaining_ticks(t), Some(15));
}

// Group management prefers Groupcast; AddGroup without a name sends an
// empty one; OnLevel absent or null has no effect; a multi-press is acted
// on by its count, 0 being an abandoned sequence.
// req: APP-1.3-001, APP-1.3.7.1.2-001, APP-1.3.7.1.3-034, APP-1.6.6.9.2-007, APP-1.13.6.1.1-031
#[test]
fn groups_level_and_switch() {
    let list = |ids: &[u32]| {
        Value::Array(
            ids.iter()
                .map(|i| Element::anonymous(unsigned((*i).into())))
                .collect(),
        )
    };
    assert!(use_groupcast(&list(&[0x1D, GROUPCAST])));
    assert!(!use_groupcast(&list(&[0x1D, 0x3F])));

    let c = add_group(1, 7, None);
    let f = c.data.fields.unwrap();
    assert_eq!(field(&f, 1), Some(&Value::Utf8(String::new())));
    assert_eq!(field_u64(&f, 0), Some(7));
    let c = add_group(1, 7, Some("Kitchen"));
    assert_eq!(
        field(c.data.fields.as_ref().unwrap(), 1),
        Some(&Value::Utf8("Kitchen".into()))
    );

    assert_eq!(on_level(None), None);
    assert_eq!(on_level(Some(&Value::Null)), None);
    assert_eq!(on_level(Some(&unsigned(200))), Some(200));

    let ev = |n: u64| fields(vec![(0, unsigned(1)), (1, unsigned(n))]);
    assert_eq!(multi_press(&ev(0), 3), Some(Presses::Aborted));
    assert_eq!(multi_press(&ev(1), 3), Some(Presses::Count(1)));
    assert_eq!(multi_press(&ev(3), 3), Some(Presses::Count(3)));
    assert_eq!(multi_press(&ev(4), 3), Some(Presses::Aborted));
}

// Areas are named from their location or landmark and relative
// position; completed areas come from Progress; a node's label is taken
// from whichever place has one; zone colours without alpha are
// transparent; closures are closed only when FullyClosed.
// req: APP-1.17.5.1.2-017, APP-1.17.6.6-008, APP-1.16.7.1-004, APP-2.14.5.2.3-008, APP-5.4.6.1.1-007, APP-5.4.6.1.1-008
#[test]
fn readings() {
    let landmark = |t: u8| (t == 3).then(|| "Sofa".to_string());
    let area = |info: Value| fields(vec![(0, unsigned(1)), (1, Value::Null), (2, info)]);
    let by_loc = area(fields(vec![
        (
            0,
            fields(vec![
                (0, Value::Utf8("Den".into())),
                (1, Value::Null),
                (2, Value::Null),
            ]),
        ),
        (1, Value::Null),
    ]));
    assert_eq!(area_name(&by_loc, landmark), Some("Den".into()));
    let by_mark = area(fields(vec![
        (0, Value::Null),
        (1, fields(vec![(0, unsigned(3)), (1, unsigned(1))])),
    ]));
    assert_eq!(area_name(&by_mark, landmark), Some("Next To Sofa".into()));
    let plain = area(fields(vec![
        (0, Value::Null),
        (1, fields(vec![(0, unsigned(3)), (1, Value::Null)])),
    ]));
    assert_eq!(area_name(&plain, landmark), Some("Sofa".into()));

    let progress = Value::Array(
        [(1, 3), (2, 2), (3, 3), (4, 1)]
            .iter()
            .map(|(a, s)| Element::anonymous(fields(vec![(0, unsigned(*a)), (1, unsigned(*s))])))
            .collect(),
    );
    assert_eq!(completed_areas(&progress), vec![1, 3]);

    let labels = vec![("Name".to_string(), "Hall TV".to_string())];
    assert_eq!(
        node_label(Some(""), &labels, None, Some("TV"), None),
        Some("Hall TV")
    );
    assert_eq!(
        node_label(None, &[], None, None, Some("Acme")),
        Some("Acme")
    );
    assert_eq!(
        node_label(Some("Mine"), &labels, None, None, None),
        Some("Mine")
    );

    assert_eq!(zone_color("#FF8000"), Some([0xFF, 0x80, 0, 0]));
    assert_eq!(zone_color("#FF800080"), Some([0xFF, 0x80, 0, 0x80]));
    assert_eq!(zone_color("FF8000"), None);
    assert_eq!(zone_color("#FF80"), None);

    assert_eq!(is_closed(Some(&unsigned(0))), Some(true));
    for p in 1..=5 {
        assert_eq!(is_closed(Some(&unsigned(p))), Some(false));
    }
    assert_eq!(is_closed(Some(&Value::Null)), None);
}

// Color moves too large for one step go as several; stopping uses
// StopMoveStep; the current color mode is kept where it can be.
// req: APP-3.2.8.4.5-045, APP-3.2.8.4.5-055, APP-3.2.8.2-001
#[test]
fn color_control() {
    let s = stop_color(1);
    assert_eq!(s.data.path.command, Some(color::STOP_MOVE_STEP));
    let steps = step_color(1, 80_000, -10, 30);
    assert_eq!(steps.len(), 3);
    let (mut x, mut y, mut t) = (0i64, 0i64, 0u64);
    for c in &steps {
        assert_eq!(c.data.path.command, Some(color::STEP_COLOR));
        let f = c.data.fields.as_ref().unwrap();
        let (Some(Value::Signed(dx)), Some(Value::Signed(dy))) = (field(f, 0), field(f, 1)) else {
            panic!()
        };
        assert!(i16::try_from(*dx).is_ok() && i16::try_from(*dy).is_ok());
        x += dx;
        y += dy;
        t += field_u64(f, 2).unwrap();
    }
    assert_eq!((x, y, t), (80_000, -10, 30));
    // Three steps where the even split leaves a remainder: none of them
    // may go past 32767.
    for d in [98_300, -98_300, 65_535, -65_536] {
        let steps = step_color(1, d, 0, 0);
        let mut sum = 0i64;
        for c in &steps {
            let f = c.data.fields.as_ref().unwrap();
            let Some(Value::Signed(dx)) = field(f, 0) else {
                panic!()
            };
            assert!(i16::try_from(*dx).is_ok(), "{d}: {dx}");
            sum += dx;
        }
        assert_eq!(sum, i64::from(d));
    }
    assert_eq!(step_color(1, 100, 100, 5).len(), 1);

    assert_eq!(keep_color_mode(2, &[0, 1, 2]), Some(2));
    assert_eq!(keep_color_mode(1, &[2]), Some(2));
}

// Lock settings are read one attribute at a time; an Aliro reader
// configuration is only set where none is, and only cleared with the
// user's permission.
// req: APP-5.2.9.26-002, APP-5.2.9.26-003, APP-5.2.10.10.5-190, APP-5.2.10.10.5-196
#[test]
fn door_lock() {
    let p = lock_setting_paths(1);
    assert!(
        p.iter()
            .any(|x| x.attribute == Some(door_lock::attr::SOUND_VOLUME))
    );
    assert!(
        !p.iter()
            .any(|x| x.attribute == Some(door_lock::attr::DEFAULT_CONFIGURATION_REGISTER))
    );
    let r = AliroReader {
        signing_key: [1; 32],
        verification_key: [4; 65],
        group_identifier: [2; 16],
        group_resolving_key: None,
    };
    assert_eq!(
        set_aliro_reader(1, &Value::Bytes(vec![4; 65]), &r).unwrap_err(),
        AliroError::ClearFirst
    );
    let c = set_aliro_reader(1, &Value::Null, &r).unwrap();
    assert_eq!(
        c.data.path.command,
        Some(door_lock::cmd::SET_ALIRO_READER_CONFIG)
    );
    assert_eq!(
        clear_aliro_reader(1, false).unwrap_err(),
        AliroError::NeedsPermission
    );
    let c = clear_aliro_reader(1, true).unwrap();
    assert_eq!(
        c.data.path.command,
        Some(door_lock::cmd::CLEAR_ALIRO_READER_CONFIG)
    );
}

// Account Login: identifiers long enough, PINs of 8 characters taken,
// Logout at the end of a session, and LoggedOut answered by removing the
// app's access from the node named or from every non-administrator;
// observer data dropped with a blank or unknown hint.
// req: APP-6.2.4.1.1-004, APP-6.2.4.1.1-011, APP-6.2.4.1.1-013, APP-6.2.5.1-001, APP-6.2.5.1-002, APP-6.12-002
#[test]
fn content_apps() {
    assert_eq!(temp_account_identifier(&[0xAB; 7]), None);
    let id = temp_account_identifier(&[0xAB, 0x01, 2, 3, 4, 5, 6, 7]).unwrap();
    assert_eq!(id, "AB01020304050607");
    assert!(get_setup_pin(3, &id).is_some());
    assert!(get_setup_pin(3, "short").is_none());

    let r = |s: &str| fields(vec![(0, Value::Utf8(s.into()))]);
    assert_eq!(setup_pin(&r("")), Some(SetupPin::Mismatch));
    assert_eq!(
        setup_pin(&r("20202021")),
        Some(SetupPin::Pin("20202021".into()))
    );
    assert_eq!(
        setup_pin(&r("34970112332")),
        Some(SetupPin::Pin("34970112332".into()))
    );
    assert_eq!(setup_pin(&r("1234")), None);

    let l = logout(3, Some(0x55));
    assert_eq!(l.data.path.command, Some(account_login::LOGOUT));
    assert_eq!(field_u64(l.data.fields.as_ref().unwrap(), 0), Some(0x55));

    let on = |e: u16| Target {
        cluster: None,
        endpoint: Some(e),
        device_type: None,
    };
    let admin = Entry {
        privilege: privilege::ADMINISTER,
        auth_mode: 2,
        subjects: vec![1],
        targets: vec![],
    };
    let both = Entry {
        privilege: privilege::OPERATE,
        auth_mode: 2,
        subjects: vec![0x55, 0x66],
        targets: vec![on(3)],
    };
    let wide = Entry {
        privilege: privilege::OPERATE,
        auth_mode: 2,
        subjects: vec![0x77],
        targets: vec![on(3), on(4)],
    };
    let acl = vec![admin.clone(), both.clone(), wide.clone()];
    let ev = fields(vec![(0, unsigned(0x55))]);
    let after = on_logged_out(&acl, 3, &ev);
    let reaches = |l: &[Entry], node: u64, ep: u16| {
        l.iter().any(|e| {
            e.subjects.contains(&node)
                && (e.targets.is_empty() || e.targets.iter().any(|t| t.endpoint == Some(ep)))
        })
    };
    assert!(!reaches(&after, 0x55, 3));
    assert!(reaches(&after, 0x66, 3));
    assert!(reaches(&after, 0x77, 3));
    assert!(after.contains(&admin));

    let after = on_logged_out(&acl, 3, &fields(vec![]));
    assert!(!reaches(&after, 0x55, 3) && !reaches(&after, 0x66, 3) && !reaches(&after, 0x77, 3));
    assert!(reaches(&after, 0x77, 4));
    assert!(after.contains(&admin));

    let resp = |hint: &str| {
        fields(vec![
            (0, unsigned(0)),
            (1, Value::Utf8("payload".into())),
            (2, Value::Utf8(hint.into())),
        ])
    };
    assert_eq!(observer_data(&resp("json"), &["json"]), Some("payload"));
    assert_eq!(observer_data(&resp(""), &["json"]), None);
    assert_eq!(observer_data(&resp("xml"), &["json"]), None);
}

// The energy manager asks for constraint-based forecasts with a cause,
// reads its view again after the appliance reboots, and caps the energy
// it asks an EVSE to add.
// req: APP-9.2.9.1.4-065, APP-9.2.7.10.4-007, APP-9.3.7.6.3-002
#[test]
fn energy() {
    let c = request_constraint_forecast(1, &[(1000, 3600, Some(-2000))], true);
    assert_eq!(
        c.data.path.command,
        Some(device_energy::cmd::REQUEST_CONSTRAINT_BASED_FORECAST)
    );
    let f = c.data.fields.unwrap();
    assert_eq!(
        field_u64(&f, 1),
        Some(device_energy::adjustment_cause::GRID_OPTIMIZATION.into())
    );
    assert_eq!(entries(field(&f, 0).unwrap()).len(), 1);

    let mut v = EsaView::new();
    assert!(!v.stale());
    v.subscription_lost();
    assert!(v.stale());
    v.refreshed();
    v.started_up();
    assert!(v.stale());

    assert_eq!(added_energy(90_000_000, None), TYPICAL_BATTERY_MWH);
    assert_eq!(added_energy(5_000_000, None), 5_000_000);
    assert_eq!(added_energy(90_000_000, Some(100_000_000)), 90_000_000);
    assert_eq!(added_energy(-1, None), 0);
}

// Streams are allocated once for the usages expected, push streams with
// a 4 second key frame interval; privacy pauses use the soft attributes;
// viewports keep the sensor's aspect ratio; digital pans move a tenth of
// the sensor.
// req: APP-11.2.1.1-001, APP-11.2.1.1-002, APP-11.2.1.1-003, APP-11.2.6.10.4-013, APP-11.2.7.25-002, APP-11.3.7.1.4-026
#[test]
fn camera_streams() {
    let p = VideoParams {
        codec: 0,
        frame_rate: (15, 30),
        resolution: ((640, 360), (1920, 1080)),
        bit_rate: (10_000, 2_000_000),
        push: true,
        key_frame_ms: 0,
    };
    let allocated = Value::Array(vec![Element::anonymous(fields(vec![
        (0, unsigned(1)),
        (1, unsigned(av_stream::usage::LIVE_VIEW.into())),
    ]))]);
    let plan = stream_plan(
        1,
        &[
            (av_stream::usage::LIVE_VIEW, p),
            (av_stream::usage::RECORDING, p),
        ],
        &allocated,
    );
    assert_eq!(plan.len(), 1);
    let f = plan[0].data.fields.as_ref().unwrap();
    assert_eq!(field_u64(f, 0), Some(av_stream::usage::RECORDING.into()));
    assert_eq!(field_u64(f, 8), Some(PUSH_KEY_FRAME_INTERVAL_MS.into()));
    let local = video_allocate(
        1,
        3,
        &VideoParams {
            push: false,
            key_frame_ms: 2000,
            ..p
        },
    );
    assert_eq!(
        field_u64(local.data.fields.as_ref().unwrap(), 8),
        Some(2000)
    );

    let w = soft_privacy(1, true, false);
    assert_eq!(w.len(), 2);
    assert_eq!(
        w[0].path.attribute,
        Some(av_stream::attr::SOFT_RECORDING_PRIVACY_MODE_ENABLED)
    );
    assert_eq!(w[1].data, Value::Bool(false));

    let params = fields(vec![
        (0, unsigned(1920)),
        (1, unsigned(1080)),
        (2, unsigned(30)),
    ]);
    let sensor = sensor_size(&params).unwrap();
    let v = viewport(sensor, 960, 540, 960);
    let g = |t| field_u64(&v, t).unwrap();
    let (vw, vh) = (g(2) - g(0), g(3) - g(1));
    assert_eq!((vw, vh), (960, 540));
    // Near an edge it stays on the sensor.
    let v = viewport(sensor, 1900, 10, 960);
    let g = |t| field_u64(&v, t).unwrap();
    assert!(g(2) <= 1920 && g(3) <= 1080);
    assert_eq!((g(2) - g(0)) * 1080, (g(3) - g(1)) * 1920);
    assert_eq!(
        set_viewport(1, v.clone()).path.attribute,
        Some(av_stream::attr::VIEWPORT)
    );

    let m = dptz_step(1, 5, sensor, Pan::Left);
    let f = m.data.fields.as_ref().unwrap();
    assert_eq!(field(f, 1), Some(&Value::Signed(-192)));
    assert_eq!(field(f, 2), Some(&Value::Signed(0)));
    let m = dptz_step(1, 5, sensor, Pan::Down);
    assert_eq!(
        field(m.data.fields.as_ref().unwrap(), 2),
        Some(&Value::Signed(108))
    );
}

// The Requestor keeps a session from the camera's response with the
// peer and fabric of the secure session, gathers its candidates early on
// a deferred offer, answers only an Offer received and puts every
// candidate in the Answer; screen size goes in imageattr; battery power
// is read from Power Source. The session it builds is one the node's
// Requestor cluster takes into CurrentSessions.
// req: APP-11.5.6.1.10-005, APP-11.5.6.1.10-033, APP-11.5.6.1.10-010, APP-11.5.6.1.10-037, APP-11.4.3.2-001, APP-11.4.3.2-002, APP-11.4.1-003, APP-11.4.3.4.2-001
#[test]
fn webrtc_requestor() {
    let solicit = fields(vec![
        (0, unsigned(9)),
        (1, Value::Bool(true)),
        (2, Value::Null),
        (3, unsigned(4)),
    ]);
    let mut s = RequestorSession::from_response(&solicit, true, 0x1234, 1, 1, 3).unwrap();
    assert_eq!(s.session.id, 9);
    assert_eq!((s.session.peer_node, s.session.fabric), (0x1234, 1));
    assert!(s.session.video.is_empty());
    assert_eq!(s.session.audio, vec![4]);
    assert!(s.gather_early());
    assert_eq!(s.answer(1, "v=0"), None);
    s.offered();
    assert!(!s.gather_early());
    let sdp = "v=0\r\na=candidate:1 1 UDP 1 192.0.2.1 5000 typ host\r\n";
    let c = s.answer(1, sdp).unwrap();
    assert_eq!(c.data.path.command, Some(webrtc::cmd::PROVIDE_ANSWER));
    assert_eq!(s.stage, Stage::Answered);
    assert_eq!(s.answer(1, sdp), None);

    let provide = fields(vec![(0, unsigned(10)), (1, unsigned(2)), (2, Value::Null)]);
    let p = RequestorSession::from_response(&provide, false, 0x1234, 1, 1, 3).unwrap();
    assert_eq!((p.session.id, p.session.video.clone()), (10, vec![2]));
    assert_eq!(p.stage, Stage::Offered);

    // The node's Requestor cluster takes the session.
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (fi, c) = w.commission(a, NODE);
    let (_, clusters) = w
        .node
        .device(Device::new().with_webrtc_requestor())
        .unwrap();
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"req", e, now).unwrap();
    let mut session = s.session.clone();
    session.fabric = fi;
    let now = w.now;
    w.node
        .camera_activity(
            b"req",
            Activity::RequestorSessionOpened {
                session,
                solicited: true,
            },
            now,
        )
        .unwrap();
    let cur = w.read_at(a, c, n, webrtc::REQUESTOR_ID, 0).unwrap();
    assert_eq!(entries(&cur).len(), 1);
    assert_eq!(field_u64(&entries(&cur)[0].value, 0), Some(9));

    assert_eq!(
        imageattr(96, 1280, 720),
        "a=imageattr:96 recv [x=1280,y=720]"
    );
    assert!(on_battery(&[(0b10, 1)]));
    assert!(!on_battery(&[(0b10, 1), (0b01, 1)]));
    assert!(!on_battery(&[(0b10, 2), (0b01, 1)]));
}
