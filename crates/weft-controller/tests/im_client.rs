//! The Interaction Model client's obligations (Core 7.7.8, 7.11, 7.15,
//! 7.19, 8.5, 11.1.5.23) carried out against a Weft node.

#[path = "../../weft-node/tests/support/mod.rs"]
mod support;

use std::time::Duration;

use support::wire::*;
use support::*;
use weft_controller::im::{
    AtomicNext, AtomicWrite, AttributeCache, EnumReading, ReportAssembler, ServerCluster, accepts,
    batch_commands, command, display_text, max_paths_per_invoke, read_enum, same_text,
    strict_values, subscribe_request,
};
use weft_im::engine::client::ClientEvent;
use weft_im::engine::model::Endpoint;
use weft_im::model::cluster::global;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::Device;
use weft_node::app::identify::{self as idf, IdentifyType};
use weft_node::app::thermostat::{self as th, attr as tha, feature as thf};
use weft_node::app::ui_configuration as ui;
use weft_node::clusters::basic_information as bi;
use weft_node::clusters::general_commissioning as gc;
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

fn commissioned() -> (World, usize, SessionHandle) {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    (w, a, c)
}

fn thermostat(w: &mut World, c: th::Config) -> u16 {
    let d = Device::new()
        .with_identify(idf::Config {
            identify_type: IdentifyType::Display,
            trigger_effect: false,
        })
        .with_groups(false)
        .with_thermostat(c)
        .with_ui_configuration(ui::Config::default());
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(0x0301, 4)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"thermostat", e, now).unwrap();
    w.node.take_effects();
    n
}

fn with_presets(mut c: th::Config) -> th::Config {
    use th::{Preset, PresetType, preset_features as pf, scenario};
    c.features |= thf::PRES;
    c.presets = Some(th::Presets {
        types: vec![PresetType {
            scenario: scenario::OCCUPIED,
            number: 2,
            features: pf::SUPPORTS_NAMES,
        }],
        number: 2,
        presets: vec![Preset {
            handle: Some(vec![0xA1]),
            scenario: scenario::OCCUPIED,
            name: None,
            cooling: Some(2500),
            heating: Some(2100),
            built_in: true,
        }],
    });
    c
}

// A subscription to an intermittently connected publisher asks for a
// floor of 0, whatever the client would ask of others; the node takes it.
// req: CORE-8.5.2.2-006
#[test]
fn subscriptions_to_icds_ask_for_a_zero_floor() {
    let paths = vec![AttributePath::new(0, bi::ID, bi::attr::NODE_LABEL)];
    let r = subscribe_request(paths.clone(), vec![], true, 30, 600);
    assert_eq!(r.min_interval_floor, 0);
    assert_eq!(r.max_interval_ceiling, 600);
    let r2 = subscribe_request(paths, vec![], false, 30, 600);
    assert_eq!(r2.min_interval_floor, 30);
    let (mut w, a, c) = commissioned();
    assert!(w.subscribe_request(a, c, &r).is_some());
}

// Reports are taken in whatever number they come: each replaces the value
// and data version, with nothing assumed about how often a quieter
// attribute is reported; chunked reports are joined first.
// req: CORE-7.7.8-003
#[test]
fn the_client_takes_more_reports_than_an_attribute_promises() {
    let (mut w, a, c) = commissioned();
    let path = AttributePath::new(0, bi::ID, bi::attr::NODE_LABEL);
    let req = subscribe_request(vec![path], vec![], false, 0, 3600);
    w.subscribe_request(a, c, &req).unwrap();
    let mut cache = AttributeCache::new();
    let mut asm = ReportAssembler::new();
    for i in 0..5 {
        w.write(a, c, path, Value::Utf8(format!("label {i}")))
            .unwrap();
        w.advance(Duration::from_secs(1));
        for e in std::mem::take(&mut w.admins[a].client) {
            if let Some(r) = asm.push(&e) {
                cache.apply(&r.attributes);
            }
        }
        assert_eq!(
            cache.get(0, bi::ID, bi::attr::NODE_LABEL),
            Some(&Value::Utf8(format!("label {i}")))
        );
    }
    assert!(cache.updates() >= 6, "priming and five reports");
    assert!(cache.data_version(0, bi::ID).is_some());
}

// A client invokes an optional command only where the server's
// AcceptedCommandList has it, and batches commands by the node's
// MaxPathsPerInvoke, taking 1 when the attribute is absent or zero.
// req: CORE-7.11-009, CORE-11.1.5.23-003
#[test]
fn commands_follow_what_the_server_accepts_and_its_invoke_limit() {
    let (mut w, a, c) = commissioned();
    let acl = w.read(a, c, gc::ID, global::ACCEPTED_COMMAND_LIST).unwrap();
    assert!(accepts(&acl, gc::cmd::ARM_FAIL_SAFE));
    assert!(!accepts(&acl, 0x7F));
    assert_eq!(max_paths_per_invoke(None), 1);
    assert_eq!(max_paths_per_invoke(Some(&Value::Unsigned(0))), 1);
    let limit = w.read(a, c, bi::ID, bi::attr::MAX_PATHS_PER_INVOKE).ok();
    let n = max_paths_per_invoke(limit.as_ref());
    assert_eq!(n, 1);
    let arm = |s: u64| {
        command(
            0,
            gc::ID,
            gc::cmd::ARM_FAIL_SAFE,
            weft_controller::im::fields(vec![(0, Value::Unsigned(s)), (1, Value::Unsigned(9))]),
            Some(gc::cmd::ARM_FAIL_SAFE_RESPONSE),
        )
    };
    let batches = batch_commands(vec![arm(30), arm(0)], n);
    assert_eq!(batches.len(), 2);
    for b in batches {
        let ev = w.invoke_commands(a, c, b, None);
        assert!(
            ev.iter().any(|e| matches!(
                e,
                ClientEvent::InvokeResponse(_, InvokeResponse::Command(_))
            )),
            "{ev:?}"
        );
    }
    // Two per invoke: each command gets its own reference.
    let two = batch_commands(vec![arm(1), arm(2), arm(3)], 2);
    assert_eq!(two.len(), 2);
    assert_eq!(two[0][1].data.command_ref, Some(1));
    assert_eq!(two[1][0].data.command_ref, None);
}

// A string with an INFORMATION SEPARATOR 1 carries text only before it:
// that is what a client shows and compares.
// req: CORE-7.19.2.40-004, CORE-7.19.2.40-005
#[test]
fn strings_are_read_up_to_the_separator() {
    let (mut w, a, c) = commissioned();
    let path = AttributePath::new(0, bi::ID, bi::attr::NODE_LABEL);
    w.write(a, c, path, Value::Utf8("Hall\u{1F}id=7".into()))
        .unwrap();
    let Value::Utf8(s) = w.read(a, c, bi::ID, bi::attr::NODE_LABEL).unwrap() else {
        panic!()
    };
    assert_eq!(display_text(&s), "Hall");
    assert!(same_text(&s, "Hall"));
    assert!(same_text(&s, "Hall\u{1F}other"));
    assert!(!same_text(&s, "Hall id=7"));
}

// Enumerations: a client understands every value a type defines and
// keeps an unknown one rather than failing; it offers only the values
// the server supports by its features.
// req: CORE-7.19.2.19-004, CORE-7.19.2.19-007
#[test]
fn enumerations_are_read_in_full_and_sent_strictly() {
    let (mut w, a, c) = commissioned();
    let n = thermostat(&mut w, th::Config::heating());
    let def = &th::DEF;
    let ty = def.attribute(tha::SYSTEM_MODE).unwrap().ty;
    let v = w.read_at(a, c, n, th::ID, tha::SYSTEM_MODE).unwrap();
    assert_eq!(read_enum(ty, &v).unwrap().name(), Some("Heat"));
    let weft_im::model::types::Kind::Enum { values, .. } = ty.kind else {
        panic!()
    };
    for e in values {
        assert_eq!(
            read_enum(ty, &Value::Unsigned(e.value.into()))
                .unwrap()
                .name(),
            Some(e.name)
        );
    }
    assert!(matches!(
        read_enum(ty, &Value::Unsigned(0xEE)),
        Some(EnumReading::Unknown(0xEE))
    ));
    // The server's features, from its global attributes.
    let mut cache = AttributeCache::new();
    let reports = w.read_paths(
        a,
        c,
        vec![AttributePath {
            endpoint: Some(n),
            cluster: Some(th::ID),
            ..Default::default()
        }],
    );
    cache.apply(&reports);
    let server = ServerCluster::from_cache(def, &cache, n).unwrap();
    let names: Vec<&str> = strict_values(ty, &server).iter().map(|v| v.name).collect();
    assert!(names.contains(&"Heat") && names.contains(&"EmergencyHeat"));
    assert!(!names.contains(&"Cool") && !names.contains(&"Precooling") && !names.contains(&"Auto"));
}

// An atomic write whose begin answer the client does not accept (here a
// timeout shorter than it turns out to need) is cancelled with a RollbackWrite; one it
// accepts goes on to writes and a commit.
// req: CORE-7.15.1-001
#[test]
fn an_unaccepted_atomic_begin_is_rolled_back() {
    let (mut w, a, c) = commissioned();
    let n = thermostat(&mut w, with_presets(th::Config::heating()));
    let aw = AtomicWrite {
        endpoint: n,
        cluster: th::ID,
        attributes: vec![tha::PRESETS],
        timeout_ms: 60_000,
    };
    let begin = |w: &mut World| -> weft_controller::im::BeginAnswer {
        let ev = w.invoke_commands(a, c, vec![aw.begin()], None);
        let r = ev
            .iter()
            .find_map(|e| match e {
                ClientEvent::InvokeResponse(_, InvokeResponse::Command(d)) => d.fields.clone(),
                _ => None,
            })
            .expect("AtomicResponse");
        AtomicWrite::answer(&r).unwrap()
    };
    let ans = begin(&mut w);
    assert_eq!(ans.status, Status::SUCCESS);
    let granted = ans.timeout_ms.unwrap();
    // The client finds it needs longer than it was granted.
    match aw.after_begin(&ans, |x| AtomicWrite::granted(x, granted + 1)) {
        AtomicNext::Rollback(cmd) => {
            let ev = w.invoke_commands(a, c, vec![cmd], None);
            let r = ev
                .iter()
                .find_map(|e| match e {
                    ClientEvent::InvokeResponse(_, InvokeResponse::Command(d)) => d.fields.clone(),
                    _ => None,
                })
                .unwrap();
            assert_eq!(AtomicWrite::answer(&r).unwrap().status, Status::SUCCESS);
        }
        x => panic!("{x:?}"),
    }
    // Rolled back: a new begin is accepted (none is pending), and this
    // time the client accepts what it is granted, writes and commits.
    let ans = begin(&mut w);
    assert_eq!(
        aw.after_begin(&ans, |x| AtomicWrite::granted(x, granted)),
        AtomicNext::Write
    );
    let list = w.read_at(a, c, n, th::ID, tha::PRESETS).unwrap();
    let st = w
        .write(a, c, AttributePath::new(n, th::ID, tha::PRESETS), list)
        .unwrap();
    assert!(st.iter().all(|s| *s == Status::SUCCESS));
    let ev = w.invoke_commands(a, c, vec![aw.commit()], None);
    assert!(ev.iter().any(|e| matches!(
        e,
        ClientEvent::InvokeResponse(_, InvokeResponse::Command(d))
            if weft_controller::im::field_u64(d.fields.as_ref().unwrap(), 0) == Some(0)
    )));
}
